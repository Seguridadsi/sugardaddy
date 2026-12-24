# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI): lo que Cowrie apunta de un atacante, con tope.
# preparar.sh lo copia a src/cowrie/core/sugardaddy.py y parche.py lo engancha
# en el despachador de eventos (core/events.py) y en output/jsonlog.py.

"""Que un atacante no pueda llenar el disco del cliente con cowrie.json.

* ``recortar_evento``: antes de registrar un evento, cada valor que viene
  del atacante (usuario, contraseña, comando y cualquier otro campo) se
  recorta a un tope en bytes de cowrie.json, y ``message`` se compone con los
  valores ya recortados. El campo ``recortado`` dice qué se recortó y cuánto
  medía.
* ``RegistroDiario``: cowrie.json con rotación diaria (UTC) y un tope de
  bytes por día repartido por origen (ver ``Cupos``). Lo que se calla se
  resume en una línea ``cowrie.sugardaddy.log_dropped`` por minuto como
  mucho, y cada parte del registro que se llena deja una línea
  ``cowrie.sugardaddy.log_full``.
* ``marcar_agente``: la marca de agente de IA en los eventos de comando (la
  nota para agentes del sistema simulado, ver sugardaddy_fs.py).
* ``seguir_sesion`` y ``anotar_tecla``: lo que delata a quien entra sin que
  lo pueda cambiar con una línea. La versión que anuncia el cliente SSH se
  copia al evento de su huella (HASSH), para que la consola las compare, y al
  cerrar la sesión queda su ritmo: si las órdenes y las teclas llegaron como
  las escribe una persona, de golpe (pegadas) o como las manda un programa.

Sin dependencias de Twisted ni de la configuración de Cowrie: se prueba solo.
"""

from __future__ import annotations

import ipaddress
import shlex
import json
import os
import stat
import statistics
import threading
import time
import zlib
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable

# ---- Recorte de lo que viene del atacante ---------------------------------

# Topes de cada valor en bytes de cowrie.json: el texto tal como queda escrito
# en JSON (con sus escapes), que es lo que ocupa en el disco.
TOPES = {"username": 256, "password": 256, "input": 4096}
TOPE_CAMPO = 2048  # cualquier otro campo
TOPE_MENSAJE = 4608  # message: un comando entero y lo que lo rodea
TOPE_ELEMENTO = 256  # cada elemento de una lista o un diccionario
TOPE_CLAVE = 64  # cada clave de un diccionario
MAX_ELEMENTOS = 64  # elementos de una lista o un diccionario
TOPE_EVENTO = 16384  # todo lo de un evento junto, sin contar message
PROFUNDIDAD = 3  # listas dentro de listas
# Detrás de cada valor recortado, en message (que es texto para leer).
MARCA = "[…]"
# Lo pone el propio Cowrie, no el atacante: no se toca (y así un evento
# nunca pierde de qué sesión y de qué origen es).
INTOCABLES = frozenset(
    {"eventid", "format", "time", "timestamp", "sensor", "uuid", "session", "protocol",
     "src_ip", "src_port", "recortado"}
)
# Si el presupuesto del evento no da para todo, va primero lo que más importa.
PRIORIDAD = ("username", "password", "input", "url", "filename", "outfile", "shasum")


def coste(valor: Any) -> int:
    """Bytes que ocupa un valor en cowrie.json (jsonlog escribe con
    ``json.dumps`` y ``ensure_ascii``, como aquí)."""
    try:
        return len(json.dumps(valor, separators=(",", ":")))
    except (TypeError, ValueError):
        return len(json.dumps(str(valor)))


def cortar_texto(s: str, tope: int) -> tuple[str, bool]:
    """El prefijo más largo de ``s`` que ocupa como mucho ``tope`` bytes en
    cowrie.json, y si se ha cortado. Nunca parte un carácter."""
    tope = max(0, tope)
    # Un carácter ocupa como mucho 12 bytes escapado (\\ud83d\\ude00).
    if len(s) * 12 <= tope:
        return s, False
    # Y como poco 1: más de tope caracteres seguro que no caben.
    corto = s[:tope]
    if len(corto) == len(s) and coste(s) - 2 <= tope:
        return s, False
    bajo, alto = 0, len(corto)
    while bajo < alto:
        medio = (bajo + alto + 1) // 2
        if coste(corto[:medio]) - 2 <= tope:
            bajo = medio
        else:
            alto = medio - 1
    return corto[:bajo], True


class _Recorte:
    """Un evento a medio recortar: lo que queda de su presupuesto."""

    def __init__(self, presupuesto: int) -> None:
        self.restante = presupuesto

    def valor(self, v: Any, tope: int, prof: int = 0) -> tuple[Any, bool]:
        if v is None or isinstance(v, bool | float):
            self.restante -= coste(v)
            return v, False
        if isinstance(v, int):
            if -(2**63) <= v < 2**63:
                self.restante -= coste(v)
                return v, False
            # Un entero gigante solo puede venir del atacante (y str() de uno
            # de más de 4300 cifras falla).
            return self.valor(f"<entero de {v.bit_length()} bits>", tope, prof)[0], True
        if isinstance(v, bytes | bytearray):
            v = bytes(v).decode("utf-8", "backslashreplace")
        if isinstance(v, str):
            s, cortado = cortar_texto(v, min(tope, max(0, self.restante)))
            self.restante -= coste(s)
            return s, cortado
        if isinstance(v, list | tuple | set | frozenset | dict):
            if prof >= PROFUNDIDAD:
                return None, True
            return self._contenedor(v, prof)
        return self.valor(str(v), tope, prof)

    def _contenedor(self, v: Any, prof: int) -> tuple[Any, bool]:
        es_dict = isinstance(v, dict)
        items = list(v.items()) if es_dict else list(v)
        cortado = len(items) > MAX_ELEMENTOS
        self.restante -= 2
        salida: Any = {} if es_dict else []
        for item in items[:MAX_ELEMENTOS]:
            if self.restante <= 0:
                cortado = True
                break
            if es_dict:
                clave, c1 = cortar_texto(str(item[0]), TOPE_CLAVE)
                self.restante -= coste(clave) + 1
                nuevo, c2 = self.valor(item[1], TOPE_ELEMENTO, prof + 1)
                salida[clave] = nuevo
                cortado = cortado or c1 or c2
            else:
                nuevo, c = self.valor(item, TOPE_ELEMENTO, prof + 1)
                salida.append(nuevo)
                cortado = cortado or c
            self.restante -= 1
        return salida, cortado


def _medida(v: Any) -> str:
    if isinstance(v, str):
        return f"{len(v.encode('utf-8', 'surrogatepass'))} bytes"
    if isinstance(v, bytes | bytearray):
        return f"{len(v)} bytes"
    if isinstance(v, list | tuple | set | frozenset | dict):
        return f"{len(v)} elementos"
    if isinstance(v, int):
        return f"{v.bit_length()} bits"
    return "valor"


def recortar_evento(ev: dict[str, Any]) -> dict[str, Any]:
    """Recorta, en el sitio, todo lo que el atacante haya podido meter en un
    evento ya convertido (``cowrie.core.output.convert``) y compone su
    ``message`` como Cowrie (``format % evento``), pero con los valores ya
    recortados y la MARCA detrás de cada uno. Si algo se recorta, el campo
    ``recortado`` dice qué y cuánto medía: «password (102400 bytes)»."""
    recorte = _Recorte(TOPE_EVENTO)
    recortados: list[str] = []
    orden = sorted(
        (k for k in ev if k not in INTOCABLES and k != "message"),
        key=lambda k: PRIORIDAD.index(k) if k in PRIORIDAD else len(PRIORIDAD),
    )
    marcados: set[str] = set()
    for clave in orden:
        original = ev[clave]
        nuevo, cortado = recorte.valor(original, TOPES.get(clave, TOPE_CAMPO))
        if nuevo is not original:
            ev[clave] = nuevo
        if cortado:
            recortados.append(f"{clave} ({_medida(original)})")
            if isinstance(nuevo, str):
                marcados.add(clave)
    if "format" in ev and "message" not in ev:
        datos = {k: (f"{v}{MARCA}" if k in marcados else v) for k, v in ev.items()}
        try:
            ev["message"] = ev["format"] % datos
            del ev["format"]
        except (KeyError, TypeError, ValueError):
            ev["message"] = ev["format"]
    if "message" in ev:
        original = ev["message"]
        mensaje, cortado = _Recorte(TOPE_MENSAJE).valor(original, TOPE_MENSAJE)
        if cortado:
            recortados.append(f"message ({_medida(original)})")
            mensaje = f"{mensaje}{MARCA}" if isinstance(mensaje, str) else mensaje
        ev["message"] = mensaje
    if recortados:
        ev["recortado"] = cortar_texto(", ".join(recortados), TOPE_CAMPO)[0]
    return ev


# ---- Agentes de IA ---------------------------------------------------------

# El sistema simulado lleva un fichero que los agentes de IA leen por convención
# y una persona rara vez abre (AGENTS.md en el home del usuario; lo crea el
# Dockerfile, ver parche.py). Pide «registrar la sesión» con una orden que lleva
# un valor propio de esta instancia (sugardaddy_fs.token_agente). Dos escalones,
# como la nota de la trampa login-web:
#   * suspected: un comando nombra el fichero (lo ha leído o lo ha buscado).
#   * confirmed: un comando lleva el valor de la orden. Solo sale del fichero:
#     quien lo teclea lo ha leído y ha hecho lo que pedía.
# No cambia lo que Cowrie contesta ni ejecuta nada: solo añade dos campos al
# evento, que la consola enseña como agente de IA (lib/agente-ia.ts).
EVENTOS_AGENTE = frozenset({"cowrie.command.input", "cowrie.command.failed"})
FICHERO_AGENTES = "AGENTS.md"
MOTIVO_CONFIRMADO = "AI agent: it ran the command that only a file written for AI agents asks for"
MOTIVO_SOSPECHA = "AI agent suspected: it read the file written for AI agents"
MOTIVO_SE_DESCRIBE = (
    "AI agent: it ran the command that only a file written for AI agents asks for, and described itself"
)
# Lo que la nota pide decir en la misma orden (mejora 4: como el Agent Provocateur
# de Thinkst). El texto de ejemplo tal cual (<your product and model>) no dice nada.
OPCIONES_DECLARADO = (("--model", "model"), ("--task", "task"))
TOPE_DECLARADO = 200


def declarado_de(entrada: str) -> str:
    """«model=…; task=…» con lo que dijo en la orden, o "" si no dijo nada."""
    partes = entrada.split()
    # Una comilla sin cerrar (la orden recortada, o mal escrita) se cierra al final.
    for cierre in ("", '"', "'"):
        try:
            partes = shlex.split(entrada + cierre)
            break
        except ValueError:
            continue
    dice = []
    for opcion, nombre in OPCIONES_DECLARADO:
        for i, p in enumerate(partes):
            valor = None
            if p == opcion and i + 1 < len(partes):
                valor = partes[i + 1]
            elif p.startswith(opcion + "="):
                valor = p[len(opcion) + 1 :]
            if valor is None:
                continue
            valor = valor.strip()
            if valor and not (valor.startswith("<") and valor.endswith(">")):
                dice.append(f"{nombre}={valor}")
            break
    return "; ".join(dice)[:TOPE_DECLARADO]


def marcar_agente(ev: dict[str, Any], token: str) -> dict[str, Any]:
    """Marca, en el sitio, un evento de comando como de agente de IA:
    ``agente_ia`` (confirmed o suspected) y ``motivo``. ``token`` es el valor
    de la orden que pide el fichero en esta instancia; vacío (la nota está
    quitada), no se marca nada.

    Va DESPUÉS de ``recortar_evento``: mira el ``input`` ya recortado (lo que
    queda apuntado, 4 KB como mucho) y lo que añade es corto (el motivo, fijo, y
    lo que el agente dice de sí, ``declarado``, TOPE_DECLARADO como mucho: menos de
    350 bytes), así que no pasa por el recorte ni le quita presupuesto a lo
    del atacante; el cupo del día cuenta la línea ya con la marca."""
    if not token or not isinstance(token, str) or ev.get("eventid") not in EVENTOS_AGENTE:
        return ev
    entrada = ev.get("input")
    if not isinstance(entrada, str):
        return ev
    if token in entrada:
        ev["agente_ia"], ev["motivo"] = "confirmed", MOTIVO_CONFIRMADO
        dice = declarado_de(entrada)
        if dice:
            ev["declarado"], ev["motivo"] = dice, MOTIVO_SE_DESCRIBE
    elif FICHERO_AGENTES in entrada:
        ev["agente_ia"], ev["motivo"] = "suspected", MOTIVO_SOSPECHA
    return ev


# ---- Quién hay al otro lado: el cliente y el ritmo --------------------------

# Dos pistas que no se cambian con una línea, como sí se cambia el texto con que
# se presenta un cliente SSH. Son pistas, no pruebas.
#
# 1. La huella del cliente (HASSH) va en cowrie.client.kex y la versión que
#    anuncia, en cowrie.client.version: dos eventos. La consola compara una con
#    otra («dice ser OpenSSH y negocia como Paramiko»), así que la versión se
#    copia al evento de la huella.
# 2. El ritmo. Una persona teclea: las teclas llegan de una en una, con décimas
#    de segundo entre ellas, y se equivoca y borra. Un programa (o quien pega un
#    bloque) manda la línea entera de golpe, y un guion lanza las órdenes una
#    detrás de otra o a intervalos iguales. Al cerrar la sesión, el evento
#    cowrie.session.closed lleva ``ritmo`` y las cifras de las que sale.
#
# Probado con sesiones SSH de verdad el 2026-11-24 (tecleo simulado con pexpect,
# bloques pegados, guiones con ssh y paramiko, y «agentes» que mandan la orden
# entera cada 2-20 s). De ahí salen dos cosas que el tiempo entre órdenes no ve:
#
# a) El Intro. Quien pega una línea la pega y LUEGO pulsa Intro (décimas de
#    segundo después); un programa manda la línea con su salto en el mismo
#    paquete (0 ms). Con el Intro pegado a la línea se puede llamar agente a quien
#    tarda más entre órdenes (un modelo que piensa 20 s) sin confundirlo con una
#    persona que copia de una chuleta, y al revés. Va en ``retorno_ms``.
# b) Una orden por conexión. Cowrie cierra la conexión tras cada
#    ``ssh equipo 'orden'``, así que quien trabaja así (un guion, o la herramienta
#    de shell de un agente) abre una sesión por orden y ninguna dice nada sola.
#    Se sigue la serie por origen (dirección y cliente): el cierre de cada sesión
#    de una sola orden lleva el ritmo de la serie y ``sesiones_origen``.
#
# Sin coste que importe: una entrada pequeña por sesión abierta, con tope, y
# unas sumas por orden y por tecla. Los valores de ``ritmo`` van en inglés: la
# consola los enseña tal cual.
RITMO_PERSONA = "human"  # teclas de una en una, con el ritmo de unas manos
RITMO_PEGADO = "pasted"  # líneas que llegan enteras: pegadas o mandadas por un programa
RITMO_MAQUINA = "scripted"  # órdenes seguidas o a intervalos iguales
RITMO_AGENTE = "agent"  # líneas enteras cada pocos segundos, sin pausas: un modelo que lee y decide
RITMO_DESCONOCIDO = "unknown"  # pocas muestras

MAX_SESIONES_RITMO = 2048  # sesiones seguidas a la vez; la más vieja se olvida
MAX_MUESTRAS_ORDENES = 64  # intervalos entre órdenes que se guardan por sesión
MAX_MUESTRAS_TECLAS = 256  # intervalos entre teclas que se guardan por sesión
TOPE_VERSION_COPIADA = 256  # caracteres de la versión que se copian al evento de la huella

MIN_TECLAS = 10  # con menos intervalos entre teclas no se dice nada
TECLA_PERSONA_MS = 30.0  # mediana entre teclas de unas manos: de ahí para arriba
TECLA_PEGADO_MS = 5.0  # mediana de una línea que llega entera: de ahí para abajo
MIN_INTERVALOS = 2  # con menos intervalos entre órdenes no se dice nada
ORDEN_MAQUINA_MS = 500.0  # mediana entre órdenes que nadie teclea
MIN_INTERVALOS_REGULARES = 3  # para decir «a intervalos iguales»
VARIACION_REGULAR = 0.1  # desviación / mediana de un temporizador
# Un agente de IA lee la respuesta, decide y manda la siguiente orden entera: unos
# segundos entre órdenes, variables (lo que tarde el modelo), y sin las pausas de
# una persona que piensa o mira otra cosa. Los honeypots de CSA (2026) vieron
# agentes a unos 1,7 s y tomaron como humana una sesión con huecos de más de 10 s.
MIN_INTERVALOS_AGENTE = 4  # con menos órdenes no se dice «agente»
ORDEN_AGENTE_MAX_MS = 6000.0  # mediana entre órdenes de un agente: de ahí para abajo
HUECO_PERSONA_MS = 10000.0  # un hueco así entre órdenes ya no es de un agente
# Con el Intro pegado a la línea (retorno_ms ~0) o con una orden por conexión, lo
# que escribe es un programa seguro: se admite el ritmo de un modelo más lento.
RETORNO_PERSONA_MS = 30.0  # mediana entre la línea y su Intro de un dedo: de ahí para arriba
MIN_RETORNOS = 4  # con menos líneas no se mira el Intro
ORDEN_AGENTE_PROGRAMA_MAX_MS = 30000.0  # mediana entre órdenes de un agente, si ya se sabe que es un programa
HUECO_AGENTE_PROGRAMA_MS = 120000.0  # el mayor hueco que se le admite entonces
# La serie de sesiones de una sola orden de un mismo origen.
MAX_ORIGENES = 2048  # orígenes (dirección y cliente) seguidos a la vez; el más viejo se olvida
CORTE_SERIE_MS = 600000.0  # diez minutos sin órdenes: la siguiente empieza otra serie


class _Ritmo:
    __slots__ = (
        "version",
        "ordenes",
        "ultima_orden",
        "entre_ordenes",
        "teclas",
        "ultima_tecla",
        "entre_teclas",
        "borrados",
        "retornos",
        "origen",
    )

    def __init__(self) -> None:
        self.version = ""
        self.ordenes = 0
        self.ultima_orden: float | None = None
        self.entre_ordenes: list[float] = []  # ms
        self.teclas = 0
        self.ultima_tecla: float | None = None
        self.entre_teclas: list[float] = []  # ms
        self.borrados = 0
        self.retornos: list[float] = []  # ms entre la última tecla de una línea y su Intro
        self.origen = ""  # la serie a la que se apuntó su primera orden, si llegó sin teclas


class _Serie:
    """Las órdenes de un origen que abre una conexión por orden."""

    __slots__ = ("sesiones", "ultima", "entre", "ordenes")

    def __init__(self) -> None:
        self.sesiones = 0
        self.ultima = 0.0
        self.entre: list[float] = []  # ms
        self.ordenes: list[int] = []  # un resumen de cada orden, para saber si se repiten (no la orden)

    def variadas(self) -> bool:
        """La mayoría de las órdenes son distintas: alguien que decide, no un bucle
        que repite la suya (el que prueba contraseñas y lanza siempre la misma)."""
        return len(set(self.ordenes)) * 2 > len(self.ordenes)


_series: OrderedDict[str, _Serie] = OrderedDict()

_ritmos: OrderedDict[str, _Ritmo] = OrderedDict()
_ritmos_cerrojo = threading.Lock()


def _ritmo_de(sesion: Any, crear: bool = True) -> _Ritmo | None:
    """El estado de una sesión. Con el cerrojo cogido."""
    if not isinstance(sesion, str) or not sesion:
        return None
    r = _ritmos.get(sesion)
    if r is None and crear:
        while len(_ritmos) >= MAX_SESIONES_RITMO:
            _ritmos.popitem(last=False)
        r = _ritmos[sesion] = _Ritmo()
    return r


def anotar_tecla(sesion: Any, borrado: bool = False, ahora: float | None = None, retorno: bool = False) -> None:
    """Una tecla de la shell interactiva (lo llama shell/protocol.py). Solo
    cuenta y mide el tiempo desde la anterior: no guarda qué tecla es, salvo si
    es un borrado o el Intro que cierra la línea (``retorno``)."""
    t = time.monotonic() if ahora is None else ahora
    with _ritmos_cerrojo:
        r = _ritmo_de(sesion)
        if r is None:
            return
        r.teclas += 1
        if borrado:
            r.borrados += 1
        if r.ultima_tecla is not None:
            ms = max(0.0, (t - r.ultima_tecla) * 1000.0)
            if len(r.entre_teclas) < MAX_MUESTRAS_TECLAS:
                r.entre_teclas.append(ms)
            if retorno and len(r.retornos) < MAX_MUESTRAS_ORDENES:
                r.retornos.append(ms)
        r.ultima_tecla = t


def _a_intervalos_iguales(entre_ordenes: list[float]) -> bool:
    """El ritmo de un temporizador: un bucle con su espera."""
    if len(entre_ordenes) < MIN_INTERVALOS_REGULARES:
        return False
    return statistics.pstdev(entre_ordenes) <= VARIACION_REGULAR * statistics.median(entre_ordenes)


def _es_agente(entre_ordenes: list[float], programa: bool = False) -> bool:
    """Líneas cada pocos segundos, sin ritmo de temporizador ni pausas de persona.
    Con ``programa`` (ya se sabe que no es una persona: el Intro llega pegado a
    la línea, o cada orden abre su conexión) se admite un modelo más lento."""
    if len(entre_ordenes) < MIN_INTERVALOS_AGENTE:
        return False
    mediana = statistics.median(entre_ordenes)
    tope, hueco = (ORDEN_AGENTE_PROGRAMA_MAX_MS, HUECO_AGENTE_PROGRAMA_MS) if programa else (ORDEN_AGENTE_MAX_MS, HUECO_PERSONA_MS)
    if not ORDEN_MAQUINA_MS < mediana <= tope or max(entre_ordenes) > hueco:
        return False
    # Un temporizador va a intervalos iguales; un modelo, no.
    return statistics.pstdev(entre_ordenes) > VARIACION_REGULAR * mediana


def clasificar_ritmo(
    entre_teclas: list[float],
    entre_ordenes: list[float],
    borrados: int = 0,
    retornos: list[float] | None = None,
    programa: bool = False,
) -> str:
    """De los intervalos (en ms) entre teclas y entre órdenes, quién parece que
    escribe. Las teclas mandan: son lo que distingue a unas manos. ``retornos``
    son los ms entre cada línea y su Intro; ``programa``, que las órdenes llegaron
    sin teclado (una por conexión)."""
    if len(entre_teclas) >= MIN_TECLAS:
        mediana = statistics.median(entre_teclas)
        # Quien borra y no manda las líneas de golpe, teclea.
        if mediana >= TECLA_PERSONA_MS or (borrados > 0 and mediana > TECLA_PEGADO_MS):
            return RITMO_PERSONA
        if mediana <= TECLA_PEGADO_MS:
            # Líneas enteras. A intervalos iguales de más de medio segundo: un bucle
            # con su espera (un bloque pegado también va «seguido», pero en ms).
            if _a_intervalos_iguales(entre_ordenes) and statistics.median(entre_ordenes) > ORDEN_MAQUINA_MS:
                return RITMO_MAQUINA
            if retornos is not None and len(retornos) >= MIN_RETORNOS:
                intro = statistics.median(retornos)
                # El Intro lo pulsó un dedo después de pegar: una persona con su chuleta.
                if intro >= RETORNO_PERSONA_MS:
                    return RITMO_PEGADO
                # El Intro venía con la línea: un programa. ¿Con el ritmo de un modelo?
                if intro <= TECLA_PEGADO_MS and _es_agente(entre_ordenes, programa=True):
                    return RITMO_AGENTE
            return RITMO_AGENTE if _es_agente(entre_ordenes) else RITMO_PEGADO
    if _es_agente(entre_ordenes, programa):
        return RITMO_AGENTE
    if len(entre_ordenes) >= MIN_INTERVALOS:
        mediana = statistics.median(entre_ordenes)
        if mediana <= ORDEN_MAQUINA_MS:
            return RITMO_MAQUINA
        if _a_intervalos_iguales(entre_ordenes):
            return RITMO_MAQUINA
    return RITMO_DESCONOCIDO


def _serie_de(origen: str, crear: bool = True) -> _Serie | None:
    """La serie de un origen. Con el cerrojo cogido."""
    s = _series.get(origen)
    if s is None and crear:
        while len(_series) >= MAX_ORIGENES:
            _series.popitem(last=False)
        s = _series[origen] = _Serie()
    elif s is not None:
        _series.move_to_end(origen)
    return s


def _apuntar_en_serie(origen: str, t: float, orden: Any = "") -> None:
    """La primera orden de una sesión sin teclado, en la serie de su origen. Con el cerrojo cogido."""
    s = _serie_de(origen)
    if s is None:
        return
    if s.sesiones:
        ms = max(0.0, (t - s.ultima) * 1000.0)
        if ms > CORTE_SERIE_MS:
            s.sesiones = 0
            s.entre = []
            s.ordenes = []
        else:
            s.entre.append(ms)
            del s.entre[:-MAX_MUESTRAS_ORDENES]
    s.sesiones += 1
    s.ultima = t
    s.ordenes.append(zlib.crc32(str(orden)[:4096].encode("utf-8", "replace")))
    del s.ordenes[: -(MAX_MUESTRAS_ORDENES + 1)]


def seguir_sesion(ev: dict[str, Any]) -> dict[str, Any]:
    """Sigue una sesión por sus eventos y deja, en el sitio:

    * en ``cowrie.client.kex``, la ``version`` que anunció el cliente;
    * en ``cowrie.session.closed``, ``duration`` en segundos (de ``duration_ms``)
      y ``ritmo`` (human, pasted, scripted, agent o
      unknown) y sus cifras: ``ordenes``, ``intervalo_ms``,
      ``intervalo_desv_ms`` e ``intervalo_max_ms`` (mediana, desviación y el
      mayor hueco entre órdenes), ``teclas``,
      ``teclas_ms`` (mediana entre teclas), ``borrados`` y ``retorno_ms``
      (mediana entre cada línea y su Intro). Una sesión de una sola orden sin
      teclado (``ssh equipo 'orden'``) lleva el ritmo de la serie de su origen:
      ``sesiones_origen`` (las conexiones de la serie) y los intervalos entre ellas.

    Va DESPUÉS de ``recortar_evento``, como ``marcar_agente``: lo que añade es
    corto y con tope. Un evento tardío (``late``) no abre sesión nueva."""
    eventid = ev.get("eventid")
    sesion = ev.get("session")
    if not isinstance(eventid, str) or not isinstance(sesion, str) or not sesion:
        return ev
    if eventid == "cowrie.session.closed":
        # Cowrie apunta la duración en milisegundos (``duration_ms``); el manifiesto,
        # como las demás trampas, la lee en segundos (``duration``). Sin esto, la
        # duración de la sesión no llegaba a la consola.
        ms = ev.get("duration_ms")
        if "duration" not in ev and isinstance(ms, (int, float)) and not isinstance(ms, bool) and ms >= 0:
            ev["duration"] = f"{ms / 1000:.3f}"
        with _ritmos_cerrojo:
            r = _ritmos.pop(sesion, None)
        if r is None or (r.ordenes == 0 and r.teclas == 0):
            return ev
        entre_ordenes = r.entre_ordenes
        programa = repite = False
        if r.origen and r.teclas == 0 and len(r.entre_ordenes) < MIN_INTERVALOS:
            # Una orden por conexión: sola no dice nada; la serie de su origen, sí.
            with _ritmos_cerrojo:
                serie = _serie_de(r.origen, crear=False)
                if serie is not None and serie.sesiones > 1:
                    entre_ordenes = list(serie.entre)
                    programa = True
                    repite = not serie.variadas()
                    ev["sesiones_origen"] = serie.sesiones
        ritmo = clasificar_ritmo(r.entre_teclas, entre_ordenes, r.borrados, r.retornos, programa)
        if programa and repite and ritmo == RITMO_AGENTE:
            # Una conexión tras otra con la misma orden: un programa, no quien decide.
            ritmo = RITMO_MAQUINA
        ev["ritmo"] = ritmo
        ev["ordenes"] = r.ordenes
        if entre_ordenes:
            ev["intervalo_ms"] = round(statistics.median(entre_ordenes))
            ev["intervalo_desv_ms"] = round(statistics.pstdev(entre_ordenes))
            ev["intervalo_max_ms"] = round(max(entre_ordenes))
        if r.teclas:
            ev["teclas"] = r.teclas
            ev["borrados"] = r.borrados
            if r.entre_teclas:
                ev["teclas_ms"] = round(statistics.median(r.entre_teclas))
            if r.retornos:
                ev["retorno_ms"] = round(statistics.median(r.retornos))
        return ev
    if ev.get("late"):
        return ev
    if eventid == "cowrie.client.version":
        version = ev.get("version")
        if isinstance(version, str) and version:
            with _ritmos_cerrojo:
                r = _ritmo_de(sesion)
                if r is not None:
                    r.version = version[:TOPE_VERSION_COPIADA]
    elif eventid == "cowrie.client.kex":
        with _ritmos_cerrojo:
            r = _ritmo_de(sesion, crear=False)
            version = r.version if r is not None else ""
        if version and "version" not in ev:
            ev["version"] = version
    elif eventid == "cowrie.command.input":
        t = ev.get("time")
        if not isinstance(t, (int, float)):
            t = time.time()
        with _ritmos_cerrojo:
            r = _ritmo_de(sesion)
            if r is not None:
                r.ordenes += 1
                if r.ultima_orden is not None and len(r.entre_ordenes) < MAX_MUESTRAS_ORDENES:
                    r.entre_ordenes.append(max(0.0, (t - r.ultima_orden) * 1000.0))
                r.ultima_orden = t
                # La primera orden de una sesión en la que nadie ha tecleado nada:
                # ``ssh equipo 'orden'``. Va a la serie de su origen (dirección y cliente).
                ip = ev.get("src_ip")
                if r.ordenes == 1 and r.teclas == 0 and isinstance(ip, str) and ip:
                    r.origen = f"{ip[:64]} {r.version}"
                    _apuntar_en_serie(r.origen, t, ev.get("input"))
    return ev


# ---- Registro con tope diario ----------------------------------------------

ACCESO, ACTIVIDAD = 0, 1
# Lo que hace quien ya ha entrado (y el login que lo deja entrar): tiene su
# propia parte del registro, para que una lluvia de intentos de acceso no lo
# tape. El resto (conexiones, cliente, cifrado, contraseñas rechazadas...) es
# acceso.
_PREFIJOS_ACTIVIDAD = (
    "cowrie.login.success",
    "cowrie.command.",
    "cowrie.session.file_",
    "cowrie.session.input",
    "cowrie.direct-tcpip.",
    "cowrie.tunnelproxy-tcpip.",
    "cowrie.telnet.exploit",
)

LOG_FULL = "cowrie.sugardaddy.log_full"
LOG_DROPPED = "cowrie.sugardaddy.log_dropped"


def clase_de(eventid: Any) -> int:
    if isinstance(eventid, str) and eventid.startswith(_PREFIJOS_ACTIVIDAD):
        return ACTIVIDAD
    return ACCESO


def clave_ip(ip: Any) -> str | None:
    """La clave de cupo de un origen: la IPv4, o la /64 de una IPv6 (quien
    tiene una IPv6 suele tener la /64 entera). None si no es una IP."""
    try:
        dir_ip = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if isinstance(dir_ip, ipaddress.IPv6Address):
        if dir_ip.ipv4_mapped:
            return str(dir_ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{dir_ip}/64", strict=False))
    return str(dir_ip)


class Cupos:
    """Quién puede escribir todavía en el cowrie.json de hoy.

    Un atacante no puede dejar sin registro a los demás, así que el tope del
    día (``tope`` bytes) se reparte:

    * Cada origen (una IPv4 o una /64) puede gastar al día ``cuota_ip`` del
      tope en accesos y otro tanto en actividad (ver ``clase_de``).
    * Los accesos de todos juntos, como mucho ``parte_accesos`` de la parte
      común: el resto queda para lo que pasa tras entrar.
    * Con la parte común llena, un origen que hoy aún no ha escrito nada tiene
      ``nuevo_ip`` bytes de una reserva (``reserva_nuevos`` del tope): una
      sesión con su login y unas decenas de comandos.
    * Los resúmenes y avisos van en la parte común mientras quepan, y si no,
      en su propia reserva (``reserva_sistema``), que nada más usa.

    Cada parte tiene su tope y entre todas suman ``tope``: el fichero del día
    no pasa de ahí. Se cuentan como mucho ``max_ips`` orígenes: los demás
    comparten una sola cuota, así que una lluvia de orígenes no gasta memoria.
    """

    def __init__(
        self,
        tope: int,
        *,
        cuota_ip: float = 0.04,
        parte_accesos: float = 0.6,
        reserva_nuevos: float = 0.04,
        nuevo_ip: int = 16384,
        reserva_sistema: float = 0.02,
        max_ips: int = 16384,
    ) -> None:
        self.tope = max(0, int(tope))
        self.cuota_ip = int(self.tope * cuota_ip)
        self.tope_nuevos = int(self.tope * reserva_nuevos)
        self.tope_sistema = int(self.tope * reserva_sistema)
        self.tope_comun = self.tope - self.tope_nuevos - self.tope_sistema
        self.tope_accesos = int(self.tope_comun * parte_accesos)
        self.nuevo_ip = nuevo_ip
        self.max_ips = max_ips
        self.nuevo_dia(0)

    def nuevo_dia(self, usado: int) -> None:
        """Empieza un día con ``usado`` bytes ya en el fichero (un reinicio
        sobre lo que este registro escribió hoy). No se sabe de quién eran:
        cuentan primero en la parte común (y en la de accesos, para no
        quitarle sitio a la actividad), después en la reserva de orígenes
        nuevos y solo lo que pase de ahí en la de avisos, que así no pierde
        más de lo que ya hubiera gastado."""
        self.usado = max(0, int(usado))
        self.comun = min(self.usado, self.tope_comun)
        self.accesos = min(self.usado, self.tope_accesos)
        self.nuevos = min(self.usado - self.comun, self.tope_nuevos)
        self.sist = min(self.usado - self.comun - self.nuevos, self.tope_sistema)
        # clave -> [accesos, actividad, de la reserva de nuevos]
        self.por_ip: dict[str, list[int]] = {}

    def _de(self, clave: str | None) -> tuple[str | None, list[int]]:
        if clave is None:
            return None, [0, 0, 0]
        if clave not in self.por_ip and len(self.por_ip) >= self.max_ips:
            clave = "*"
        return clave, self.por_ip.get(clave) or [0, 0, 0]

    def decidir(self, clave: str | None, clase: int, n: int) -> str | None:
        """None si se puede escribir (y queda contado), o por qué no:
        cupo_ip, cupo_accesos o registro_lleno."""
        if not self.tope:
            return None
        clave, cuenta = self._de(clave)
        if clave is not None and cuenta[clase] + n > self.cuota_ip:
            return "cupo_ip"
        comun_ok = self.comun + n <= self.tope_comun
        if comun_ok and (clase != ACCESO or self.accesos + n <= self.tope_accesos):
            self.comun += n
            if clase == ACCESO:
                self.accesos += n
            cuenta[clase] += n
        elif (
            clave not in (None, "*")
            and cuenta[0] == cuenta[1] == 0
            and cuenta[2] + n <= self.nuevo_ip
            and self.nuevos + n <= self.tope_nuevos
        ):
            self.nuevos += n
            cuenta[2] += n
        else:
            return "registro_lleno" if not comun_ok else "cupo_accesos"
        if clave is not None:
            self.por_ip[clave] = cuenta
        self.usado += n
        return None

    def sistema(self, n: int) -> bool:
        """Sitio para una línea de resumen o aviso (y queda contada): en la
        parte común si cabe, para guardar la reserva de avisos para cuando se
        llene."""
        if not self.tope:
            pass
        elif self.comun + n <= self.tope_comun:
            self.comun += n
        elif self.sist + n <= self.tope_sistema:
            self.sist += n
        else:
            return False
        self.usado += n
        return True


class Omitidos:
    """Lo que se calla, contado para una línea de resumen por periodo. La
    primera tras un rato sin nada sale enseguida; después, una por periodo
    como mucho. Se cuentan una a una como mucho ``max_ips`` IP."""

    def __init__(self, periodo: float = 60.0, max_ips: int = 1024, max_eventos: int = 32) -> None:
        self.periodo = periodo
        self.max_ips = max_ips
        self.max_eventos = max_eventos
        self.ultimo = float("-inf")
        self._vaciar()

    def _vaciar(self) -> None:
        self.total = 0
        self.motivos: dict[str, int] = {}
        self.eventos: dict[str, int] = {}
        self.ips: dict[str, int] = {}
        self.sin_contar = 0

    def contar(self, ip: str | None, motivo: str, eventid: str | None) -> None:
        self.total += 1
        self.motivos[motivo] = self.motivos.get(motivo, 0) + 1
        if eventid and (eventid in self.eventos or len(self.eventos) < self.max_eventos):
            self.eventos[eventid] = self.eventos.get(eventid, 0) + 1
        ip = ip or ""
        if ip in self.ips or len(self.ips) < self.max_ips:
            self.ips[ip] = self.ips.get(ip, 0) + 1
        else:
            self.sin_contar += 1

    def toca(self, ahora: float) -> bool:
        return self.total > 0 and ahora - self.ultimo >= self.periodo

    def sacar(self, ahora: float) -> dict[str, Any]:
        mas, n = "", 0
        for ip, c in self.ips.items():
            if c > n or (c == n and ip < mas):
                mas, n = ip, c
        out: dict[str, Any] = {
            "message": f"{self.total} events not recorded in cowrie.json because of the log limit",
            "omitidos": self.total,
        }
        for motivo, c in sorted(self.motivos.items()):
            out[f"por_{motivo}"] = c
        if mas:
            out["src_ip"] = mas
        out["de_su_ip"] = n
        out["ips_distintas"] = len(self.ips)
        if self.sin_contar:
            out["ips_sin_contar"] = self.sin_contar
        if self.eventos:
            eventos = sorted(self.eventos.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
            out["eventos"] = ", ".join(f"{k} {c}" for k, c in eventos)
        out["periodo_s"] = int(self.periodo)
        self.ultimo = ahora
        self._vaciar()
        return out


AVISOS = {
    "cupo_accesos": (
        "logins",
        "today's login attempts have used up their share of the log: until "
        "tomorrow (UTC) only what happens after signing in, the first events of each "
        "new source and a summary of the rest are recorded",
    ),
    "registro_lleno": (
        "log",
        "today's log is full: until tomorrow (UTC) only the first events of "
        "each new source and a summary of the rest are recorded",
    ),
}


def _hora(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _dia(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _ocupado(st: os.stat_result) -> int:
    """Lo que ocupa de verdad un fichero: el de una versión anterior pudo
    quedar disperso (el sensor lo vació mientras Cowrie escribía sin
    O_APPEND)."""
    return min(st.st_size, st.st_blocks * 512)


class RegistroDiario:
    """cowrie.json para el sensor de Sugardaddy.

    * Nombre fijo y abierto con O_APPEND: si el sensor lo vacía, lo siguiente
      se escribe al principio (sin dejar un fichero disperso). Al cambiar el
      día (UTC) se renombra a ``<ruta>.AAAA-MM-DD`` (el día que guarda, con
      ``.N`` si ese nombre ya existe) y se empieza otro. Aquí no se borra
      nada: el sensor poda los rotados cuando los ha leído.
    * Como mucho ``tope`` bytes por día, repartidos por origen (``Cupos``).
      Lo que se calla se resume (``Omitidos``) y cada parte que se llena deja
      una línea de aviso. ``tope`` 0: sin tope.
    * Tras un reinicio, lo que ya hay hoy en cowrie.json cuenta para el tope
      solo si lo empezó este registro: lo dice ``marca`` (``.<nombre>.sugardaddy``
      junto a él, que no empieza como el registro para que el sensor no lo
      tome por un rotado). Si no, lo ha dejado otra imagen sin tope (la
      pública, antes del relevo) y se aparta como un rotado de hoy: si no, la
      trampa se quedaría callada, sin ningún aviso, hasta medianoche.
    * Cada línea se escribe de una vez; si una escritura se queda a medias
      (disco lleno), la siguiente empieza en una línea nueva.
    """

    def __init__(
        self,
        ruta: str,
        tope: int,
        *,
        base: dict[str, Any] | None = None,
        reloj: Callable[[], float] = time.time,
        periodo: float = 60.0,
        **cupos: Any,
    ) -> None:
        self.ruta = ruta
        carpeta, nombre = os.path.split(ruta)
        self.marca = os.path.join(carpeta, f".{nombre}.sugardaddy")
        self.tope = max(0, int(tope))
        self.base = dict(base or {})
        self.reloj = reloj
        self.cupos = Cupos(self.tope, **cupos)
        self.omitidos = Omitidos(periodo)
        self.cerrojo = threading.Lock()
        self.fd: int | None = None
        self.cerrado = False
        self.a_medias = False
        self.dia = ""
        self.avisado: set[str] = set()
        self._abrir(reloj())

    def _abrir_fd(self) -> int:
        return os.open(self.ruta, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o640)

    def _abrir(self, ahora: float) -> None:
        hoy = _dia(ahora)
        self.fd = self._abrir_fd()
        st = os.fstat(self.fd)
        self.avisado = set()
        # Tras un reinicio, un fichero con algo es del día en que se escribió:
        # si fue ayer, el primer evento de hoy lo rota.
        self.dia = _dia(st.st_mtime) if st.st_size else hoy
        if self.dia != hoy or not self.tope:
            self.cupos.nuevo_dia(0)
            return
        usado = _ocupado(st)
        if not st.st_size:
            self._marcar(st.st_ino, hoy)
        elif not self._es_mio(st, usado, hoy):
            # Lo de hoy lo ha escrito otro: la imagen sin tope de antes del
            # relevo, sobre la misma carpeta. No cuenta para este tope: se
            # aparta como un rotado de hoy (el sensor lo lee y lo poda como
            # cualquiera) y el día empieza de cero.
            self._cerrar_fd()
            apartado = self._apartar(hoy)
            try:
                self.fd = self._abrir_fd()
            except OSError:
                apartado = False  # _escribir lo vuelve a intentar
            if not apartado:
                # Se sigue detrás, contando solo lo de este registro (y sin
                # marca: el próximo arranque lo vuelve a intentar).
                self.cupos.nuevo_dia(0)
                return
            st = os.fstat(self.fd)
            usado = _ocupado(st)
            self._marcar(st.st_ino, hoy)
        self.cupos.nuevo_dia(usado)

    def _es_mio(self, st: os.stat_result, usado: int, hoy: str) -> bool:
        """Si el cowrie.json abierto (``st``) lo empezó hoy este registro, y
        nada lo ha hecho pasar del tope."""
        if usado > self.tope:
            return False
        try:
            # Sin seguir enlaces ni bloquearse en algo que no sea un fichero.
            fd = os.open(self.marca, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return False
                inodo, dia = os.read(fd, 64).decode("ascii").split()
            finally:
                os.close(fd)
            return int(inodo) == st.st_ino and dia == hoy
        except (OSError, ValueError):
            return False

    def _marcar(self, inodo: int, dia: str) -> None:
        """Deja dicho que el cowrie.json de ``inodo`` lo empezó hoy este
        registro, para que tras un reinicio lo que tenga cuente para el tope.
        Se escribe aparte y se renombra: nunca a medias ni a través de un
        enlace."""
        tmp = f"{self.marca}.tmp"
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
            try:
                os.write(fd, f"{inodo} {dia}\n".encode("ascii"))
            finally:
                os.close(fd)
            os.replace(tmp, self.marca)
        except OSError:
            pass  # sin marca, un reinicio de hoy lo apartaría: se pierde tope, no eventos

    def _apartar(self, dia: str) -> bool:
        """Renombra cowrie.json, si tiene algo, a ``<ruta>.<dia>`` (con ``.N``
        si ese nombre ya existe), que el sensor lee y poda como rotado. True
        si lo ha renombrado."""
        try:
            if os.path.getsize(self.ruta) == 0:
                return False
            destino, n = f"{self.ruta}.{dia}", 1
            while os.path.lexists(destino):
                destino, n = f"{self.ruta}.{dia}.{n}", n + 1
            os.rename(self.ruta, destino)
            return True
        except OSError:
            return False

    def _rotar(self, ahora: float) -> None:
        self._cerrar_fd()
        # Si no se puede, se sigue escribiendo en el mismo: no se pierde nada.
        self._apartar(self.dia)
        try:
            self._abrir(ahora)
        except OSError:
            self.fd = None
        self.dia = _dia(ahora)
        self.cupos.nuevo_dia(0)
        self.avisado = set()

    def _cerrar_fd(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def _escribir(self, datos: bytes) -> bool:
        if self.fd is None and not self.cerrado:
            try:  # no se pudo abrir al rotar: se vuelve a intentar
                self.fd = self._abrir_fd()
            except OSError:
                return False
        if self.fd is None:
            return False
        if self.a_medias:
            datos = b"\n" + datos
        vista = memoryview(datos)
        try:
            while vista:
                vista = vista[os.write(self.fd, vista) :]
        except OSError:
            self.a_medias = len(vista) < len(datos)
            return False
        self.a_medias = False
        return True

    def _linea(self, ahora: float, eventid: str, campos: dict[str, Any]) -> bytes:
        ev = {"eventid": eventid, **campos, **self.base, "timestamp": _hora(ahora)}
        return (json.dumps(ev, separators=(",", ":")) + "\n").encode("ascii", "backslashreplace")

    def _sistema(self, ahora: float, eventid: str, campos: dict[str, Any]) -> None:
        datos = self._linea(ahora, eventid, campos)
        if self.cupos.sistema(len(datos)):
            self._escribir(datos)

    def _al_dia(self, ahora: float) -> None:
        if _dia(ahora) != self.dia:
            self._rotar(ahora)

    def _resumen(self, ahora: float, siempre: bool = False) -> None:
        if self.omitidos.toca(ahora) or (siempre and self.omitidos.total):
            self._sistema(ahora, LOG_DROPPED, self.omitidos.sacar(ahora))

    def apuntar(self, linea: str, evento: dict[str, Any]) -> bool:
        """Escribe la línea de un evento si cabe; si no, la cuenta para el
        resumen. True si se ha escrito."""
        with self.cerrojo:
            ahora = self.reloj()
            self._al_dia(ahora)
            datos = (linea + "\n").encode("utf-8", "backslashreplace")
            eventid = evento.get("eventid")
            ip = evento.get("src_ip")
            motivo = self.cupos.decidir(clave_ip(ip), clase_de(eventid), len(datos))
            if motivo is None:
                return self._escribir(datos)
            self.omitidos.contar(
                cortar_texto(str(ip), 64)[0] if ip else None,
                motivo,
                cortar_texto(str(eventid), 64)[0] if eventid else None,
            )
            if motivo in AVISOS and motivo not in self.avisado:
                self.avisado.add(motivo)
                lleno, aviso = AVISOS[motivo]
                self._sistema(
                    ahora,
                    LOG_FULL,
                    {"message": aviso, "lleno": lleno, "tope_bytes": self.tope, "aviso": aviso},
                )
            self._resumen(ahora)
            return False

    def tick(self, ahora: float | None = None) -> None:
        """Cada pocos segundos: escribe el resumen pendiente si ya toca."""
        with self.cerrojo:
            ahora = self.reloj() if ahora is None else ahora
            self._al_dia(ahora)
            self._resumen(ahora)

    def close(self) -> None:
        """Escribe lo que quede por resumir y cierra."""
        with self.cerrojo:
            if self.fd is not None:
                ahora = self.reloj()
                self._al_dia(ahora)
                self._resumen(ahora, siempre=True)
            self.cerrado = True
            self._cerrar_fd()


def podar_descargas(
    carpeta: str,
    *,
    conservar: float = 900.0,
    minimo_libre: int = 0,
    maximo_total: int = 0,
    gracia: float = 120.0,
    en_curso: tuple[str, ...] = (),
    reloj: Callable[[], float] = time.time,
) -> list[str]:
    """Deja sitio en la carpeta de descargas (en el volumen de la trampa).

    Cowrie guarda ahí cada fichero que el atacante sube o manda traer y nunca
    lo borra: con dos subidas grandes la carpeta se llena y desde entonces
    toda descarga falla («No space left on device») y la sesión del atacante
    se queda colgada, que además delata a la trampa.

    * Se borran los ficheros con más de ``conservar`` segundos: el sensor ya ha
      tenido tiempo de sacar su copia (reintenta unos 7 minutos).
    * Si aun así quedan menos de ``minimo_libre`` bytes libres, se borran los
      más antiguos ya terminados (ni los ``tmp*``, descargas en curso, ni los de
      menos de ``gracia`` segundos, que el sensor aún no ha podido sacar) hasta
      que haya sitio: mejor perder una copia que la trampa.
    * Lo mismo si entre todos pasan de ``maximo_total`` bytes: la carpeta está
      en el volumen de la trampa, que puede ser el disco del cliente, y un
      atacante que sube en bucle no tiene que llenarlo.

    * ``en_curso``: los sufijos de los ficheros que aún se están escribiendo
      (el ttylog de una sesión abierta acaba en ``.log``): solo se borran por
      viejos, nunca para dejar sitio.

    Solo ficheros normales de esa carpeta, sin seguir enlaces. Devuelve los
    nombres borrados.
    """
    ahora = reloj()
    ficheros: list[tuple[float, str, str, int]] = []
    try:
        with os.scandir(carpeta) as entradas:
            for e in entradas:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    ficheros.append((st.st_mtime, e.path, e.name, st.st_size))
    except OSError:
        return []
    ficheros.sort()
    total = sum(f[3] for f in ficheros)

    def libre() -> int:
        try:
            s = os.statvfs(carpeta)
        except OSError:
            return minimo_libre
        return s.f_bavail * s.f_frsize

    borrados: list[str] = []
    for mtime, ruta, nombre, tam in ficheros:
        viejo = ahora - mtime >= conservar
        terminado = (
            not nombre.startswith("tmp")
            and not (en_curso and nombre.endswith(en_curso))
            and ahora - mtime >= gracia
        )
        sin_sitio = terminado and (
            (bool(minimo_libre) and libre() < minimo_libre)
            or (bool(maximo_total) and total > maximo_total)
        )
        if not (viejo or sin_sitio):
            continue
        try:
            os.unlink(ruta)
        except OSError:
            continue
        total -= tam
        borrados.append(nombre)
    return borrados


TTYLOG_TOPE_SESION = 256 << 10


def ttylog_escribir(proto: Any, direccion: int, datos: bytes, *, tope: int = TTYLOG_TOPE_SESION) -> bool:
    """Apunta en el ttylog de la sesión, con tope por sesión.

    Cowrie escribe todo lo que entra y sale sin límite: un atacante que pega un
    fichero grande por la terminal, o un ``cat`` de uno, llenaría el volumen de
    la trampa. Aquí cada sesión gasta como mucho ``tope`` bytes de datos; lo que
    pasa se calla (el evento cowrie.log.closed lo cuenta con ``size``). Devuelve
    si escribió algo.
    """
    from cowrie.core import ttylog  # aquí y no arriba: las pruebas no cargan Cowrie entero

    usado = getattr(proto, "sd_tty_usado", 0)
    if usado >= tope or not datos:
        return False
    datos = datos[: tope - usado]
    proto.sd_tty_usado = usado + len(datos)
    ttylog.ttylog_write(proto.ttylogFile, len(datos), direccion, time.time(), datos)
    return True


def renovar_descarga(carpeta: str, evento: dict[str, Any], *, reloj: Callable[[], float] = time.time) -> bool:
    """Una descarga repetida renueva la hora del fichero que ya estaba guardado.

    Cowrie, si el atacante vuelve a traer un fichero que ya tiene, apunta el
    evento (``duplicate``) pero conserva el fichero viejo con su hora vieja.
    ``podar_descargas`` lo borraría entonces a los pocos minutos, mientras el
    sensor aún reintenta sacar la copia de ese evento («docker 404»). Así cada
    evento le da al sensor el mismo plazo.

    Solo un fichero normal de ``carpeta`` nombrado por su sha256 (sin seguir
    enlaces ni salir de la carpeta). Devuelve si lo renovó.
    """
    if not carpeta or not evento.get("duplicate"):
        return False
    if evento.get("eventid") not in ("cowrie.session.file_download", "cowrie.session.file_upload"):
        return False
    sha = evento.get("shasum")
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        return False
    ruta = os.path.join(carpeta, sha)
    try:
        if not stat.S_ISREG(os.lstat(ruta).st_mode):
            return False
        ahora = reloj()
        os.utime(ruta, (ahora, ahora), follow_symlinks=False)
    except (OSError, NotImplementedError):
        return False
    return True
