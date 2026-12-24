# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — SEN-8: identidad del sistema simulado por Cowrie,
# derivada de una semilla propia de cada instancia, para que la trampa no se
# reconozca por huella. De aquí salen el usuario del sistema, su hash de
# /etc/shadow, el UUID del disco, el modelo de CPU y la MAC. Así dos Cowrie de
# Sugardaddy no comparten esos datos (un escáner no los correlaciona) y son
# estables entre reinicios (misma imagen para todos; lo que cambia es la
# semilla, guardada junto al estado).
#
# preparar.sh lo copia a src/cowrie/core/sugardaddy_fs.py y parche.py lo engancha
# en:
#   * honeyfs (árbol del fs.pickle en memoria): sustituye los marcadores de los
#     ficheros embebidos (/etc/passwd, /etc/shadow, /proc/cpuinfo, ...) y
#     renombra el directorio del usuario (/home/__SD_USER__).
#   * protocol.txtcmd: sustituye los marcadores en la salida de órdenes de texto
#     (df, lscpu).
#   * commands/ifconfig: MAC e IPv6 de enlace estables por semilla, no al azar.
#   * core/events: el valor de la nota para agentes de IA (token_nota), con el
#     que sugardaddy.marcar_agente marca los eventos de comando.
#
# La nota para agentes de IA: el home del usuario lleva un AGENTS.md (lo crea el
# Dockerfile, ver parche.py) que pide ejecutar una orden con un valor propio de
# la instancia (__SD_AGENT_TOKEN__, de la semilla). Interruptor:
# COWRIE_HONEYPOT_SD_NOTA_AGENTES ([honeypot] sd_nota_agentes). De serie va
# puesta; con «no» el fichero se quita del árbol y no se marca ningún evento.
#
# Los ficheros del fs y los txtcmds se construyen con marcadores __SD_*__ (ver
# imagen/fs/ y los txtcmds del parche); aquí se sustituyen al arrancar. Sin
# dependencias fuera de la biblioteca estándar y de cowrie.core.config.

from __future__ import annotations

import functools
import hashlib
import ipaddress
import os
import re
from typing import Any

# Índices de la tupla de un nodo del fs.pickle (cowrie.shell.fs / createfs).
A_NAME, A_TYPE, A_SIZE, A_CONTENTS = 0, 1, 4, 7
A_MODE_FS, A_TARGET_FS, A_REALFILE_FS = 5, 8, 9
T_FILE = 2

# Marcadores que dejan el fs.pickle y los txtcmds, sustituidos al arrancar.
PH_USER = b"__SD_USER__"
PH_HOST = b"__SD_HOSTNAME__"
PH_HASH = b"__SD_HASH__"
PH_UUID = b"__SD_FS_UUID__"
PH_CPU = b"__SD_CPU_MODEL__"
PH_AGENT = b"__SD_AGENT_TOKEN__"

# El fichero de la nota para agentes de IA (el mismo nombre que busca
# sugardaddy.FICHERO_AGENTES en los comandos) y su interruptor.
NOMBRE_NOTA = "AGENTS.md"
ENV_NOTA = "COWRIE_HONEYPOT_SD_NOTA_AGENTES"

# Alfabeto de un hash de crypt (sal y resumen de sha512crypt: $6$sal$resumen).
_CRYPT = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_HEX = "0123456789abcdef"

# Nombres de cuenta verosímiles de un servidor (sintéticos; nunca «phil»).
USUARIOS = [
    "admin",
    "ubuntu",
    "deploy",
    "sysop",
    "operator",
    "webadmin",
    "dbadmin",
    "ansible",
    "devops",
    "mgmt",
]

# Fabricante y familia de CPU que anuncian, fijos, /proc/cpuinfo y lscpu
# (imagen/fs/*/proc/cpuinfo y imagen/txtcmds/usr/bin/lscpu): GenuineIntel,
# cpu family 6, model 85 (Skylake-SP / Cascade Lake). Todo modelo de CPUS tiene
# que cuadrar con eso: un AMD junto a «GenuineIntel», o un Xeon sin AVX-512 /
# de otra familia junto a «model 85», es imposible en un equipo real y delata la
# trampa. Lo comprueba una prueba de coherencia (test_sugardaddy_fs.py).
CPU_VENDOR_ID = "GenuineIntel"

# Modelos de CPU verosímiles (sintéticos; nunca el E5-2680 de serie). SOLO Xeon
# Intel Scalable Skylake-SP / Cascade Lake (model 85), a juego con el cpuinfo y
# el lscpu fijos (ver CPU_VENDOR_ID). Nada de AMD EPYC ni de Xeon E (sin AVX-512)
# ni de Ice Lake (model 106): chocarían con esos ficheros.
CPUS = [
    "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz",
    "Intel(R) Xeon(R) Silver 4214 CPU @ 2.20GHz",
    "Intel(R) Xeon(R) Silver 4216 CPU @ 2.10GHz",
    "Intel(R) Xeon(R) Gold 5218 CPU @ 2.30GHz",
    "Intel(R) Xeon(R) Gold 5220 CPU @ 2.20GHz",
    "Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz",
    "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
    "Intel(R) Xeon(R) Gold 6252 CPU @ 2.10GHz",
]

# Hipervisor que anuncia lscpu («Hypervisor vendor: KVM») y del que cpuinfo lleva
# el flag «hypervisor». La MAC tiene que llevar su OUI, o no cuadra con lo
# anunciado.
HIPERVISOR = "KVM"

# OUI de la MAC: el de KVM/QEMU (52:54:00), a juego con el hipervisor anunciado
# (ver HIPERVISOR). Nada de VMware (00:50:56, 00:0c:29) ni Xen (00:16:3e)
# mientras lscpu diga KVM: la MAC delataría la trampa. Lo comprueba una prueba de
# coherencia MAC↔hipervisor (test_sugardaddy_fs.py).
OUIS = [
    (0x52, 0x54, 0x00),  # QEMU/KVM
]


class _Flujo:
    """Un flujo de bytes determinista de la semilla (SHA-256 en contador),
    separado por etiqueta: cada propiedad sale de su propio flujo."""

    def __init__(self, semilla_: bytes, etiqueta: bytes) -> None:
        self.base = semilla_ + b"\x00" + etiqueta
        self.cont = 0
        self.buf = b""

    def leer(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hashlib.sha256(self.base + self.cont.to_bytes(8, "big")).digest()
            self.cont += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def _cadena(semilla_: bytes, etiqueta: bytes, n: int, alfabeto: str) -> str:
    return "".join(alfabeto[b % len(alfabeto)] for b in _Flujo(semilla_, etiqueta).leer(n))


def _elegir(semilla_: bytes, etiqueta: bytes, opciones: list[Any]) -> Any:
    h = hashlib.sha256(semilla_ + b"\x00" + etiqueta).digest()
    return opciones[int.from_bytes(h[:4], "big") % len(opciones)]


def _ruta_estado() -> str:
    try:
        from cowrie.core.config import CowrieConfig

        base = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
    except Exception:
        base = "var/lib/cowrie"
    try:
        if base and os.path.isdir(base):
            return os.path.join(base, ".semilla")
    except OSError:
        pass
    return ""


@functools.cache
def semilla() -> bytes:
    """La semilla de esta instancia: SD_COWRIE_SEMILLA, o el fichero .semilla
    junto al estado (escribible), o una nueva al azar que se guarda (0600) para
    mantenerla entre reinicios. Si no se puede guardar, una del proceso."""
    env = os.environ.get("SD_COWRIE_SEMILLA", "").strip()
    if env:
        return env.encode("utf-8", "surrogatepass")
    ruta = _ruta_estado()
    if ruta:
        try:
            b = open(ruta, "rb").read().strip()
            if b:
                return b
        except OSError:
            pass
        nueva = os.urandom(16).hex().encode("ascii")
        try:
            fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, nueva)
            finally:
                os.close(fd)
            return nueva
        except OSError:
            try:  # carrera: otro proceso la creó
                b = open(ruta, "rb").read().strip()
                if b:
                    return b
            except OSError:
                pass
            return nueva
    return os.urandom(16).hex().encode("ascii")


# ---- El mundo común de las trampas del sensor (dejar actuar) --------------------
# ${sd.mundo}, que calcula la consola (lib/server/mundo.ts) y el sensor solo deja
# pasar con su forma cerrada: «d=dominio;e=Empresa;p=usuario/Nombre,…;
# h=clase/nombre/ip/puerto,…». Con él, el usuario del sistema es quien administra
# la empresa, /etc/hosts nombra las DEMÁS trampas como equipos de su red y el
# historial salta a ellas. Sin él, la identidad de siempre.
ENV_MUNDO = "COWRIE_HONEYPOT_SD_MUNDO"
_RE_DOMINIO = re.compile(r"^[a-z0-9.-]{1,253}$")
_RE_EMPRESA = re.compile(r"^[A-Za-z0-9 -]{0,63}$")
_RE_PERSONA = re.compile(r"^([a-z0-9.]{1,32})/([A-Za-z ]{1,63})$")
_RE_EQUIPO = re.compile(
    r"^([a-z]{1,12})/([A-Za-z0-9-]{1,63})/([0-9A-Fa-f.:]{2,45})/([0-9]{1,5})/([A-Za-z0-9._-]{1,32})/([A-Za-z0-9!#*@._-]{1,40})$"
)
_RE_ACCESO = re.compile(r"^([A-Za-z0-9._-]{1,32})/([A-Za-z0-9!#*@._-]{1,40})$")
_RE_USUARIO = re.compile(r"^[a-z][a-z0-9.]{0,31}$")


def leer_mundo(v: str) -> dict[str, Any] | None:
    """El mundo del entorno, o None si no hay o no tiene la forma cerrada."""
    if not v or len(v) > 2048:
        return None
    partes = v.split(";")
    if len(partes) != 5 or [p[:2] for p in partes] != ["d=", "e=", "p=", "h=", "a="]:
        return None
    d, e, p, h, a = (x[2:] for x in partes)
    acceso = _RE_ACCESO.match(a)
    if not _RE_DOMINIO.match(d) or not _RE_EMPRESA.match(e) or not p or not acceso:
        return None
    personas = []
    for x in p.split(","):
        m = _RE_PERSONA.match(x)
        if not m or len(personas) >= 6:
            return None
        personas.append((m.group(1), m.group(2)))
    equipos = []
    for x in h.split(",") if h else []:
        m = _RE_EQUIPO.match(x)
        if not m or len(equipos) >= 12:
            return None
        try:
            ipaddress.ip_address(m.group(3))
        except ValueError:
            return None
        puerto = int(m.group(4))
        if not 1 <= puerto <= 65535:
            return None
        equipos.append((m.group(1), m.group(2), m.group(3), puerto, m.group(5), m.group(6)))
    return {
        "dominio": d,
        "empresa": e,
        "personas": personas,
        "equipos": equipos,
        "acceso": (acceso.group(1), acceso.group(2)),
    }


def acceso_mundo() -> tuple[str, str] | None:
    """El acceso a ESTA trampa que las demás dejan ver (usuario, clave): Cowrie
    lo acepta además de sus accesos (core/auth.py, punto 11 del parche)."""
    m = mundo()
    return m["acceso"] if m else None


@functools.cache
def mundo() -> dict[str, Any] | None:
    try:
        from cowrie.core.config import CowrieConfig

        v = CowrieConfig.get("honeypot", "sd_mundo", fallback="")
    except Exception:
        v = os.environ.get(ENV_MUNDO, "")
    return leer_mundo(str(v).strip())


@functools.cache
def usuario() -> str:
    m = mundo()
    if m and _RE_USUARIO.match(m["personas"][0][0]):
        return m["personas"][0][0]
    return _elegir(semilla(), b"usuario", USUARIOS)


def nombre_completo() -> str:
    m = mundo()
    return m["personas"][0][1] if m else usuario()


def lineas_hosts() -> bytes:
    """Las líneas de /etc/hosts con los equipos del mundo (las demás trampas)."""
    m = mundo()
    if not m:
        return b""
    return "".join(f"{e[2]}\t{e[1]}.{m['dominio']} {e[1]}\n" for e in m["equipos"]).encode("ascii")


@functools.cache
def hash_shadow() -> str:
    """Un hash con la pinta de sha512crypt: $6$<sal 16>$<resumen 86>. No es el
    hash de ninguna contraseña (no hace falta: nadie lo verifica), solo tiene
    que parecer real."""
    return "$6$" + _cadena(semilla(), b"sal", 16, _CRYPT) + "$" + _cadena(semilla(), b"hash", 86, _CRYPT)


@functools.cache
def uuid_fs() -> str:
    b = bytearray(_Flujo(semilla(), b"uuid").leer(16))
    b[6] = (b[6] & 0x0F) | 0x40  # versión 4
    b[8] = (b[8] & 0x3F) | 0x80  # variante RFC 4122
    x = b.hex()
    return f"{x[0:8]}-{x[8:12]}-{x[12:16]}-{x[16:20]}-{x[20:32]}"


@functools.cache
def modelo_cpu() -> str:
    return _elegir(semilla(), b"cpu", CPUS)


@functools.cache
def mac() -> str:
    oui = _elegir(semilla(), b"oui", OUIS)
    resto = _Flujo(semilla(), b"mac").leer(3)
    return ":".join("%02x" % x for x in list(oui) + list(resto))


@functools.cache
def inet6_enlace() -> str:
    """Una IPv6 de enlace (fe80::/64) derivada de la MAC por EUI-64."""
    partes = [int(x, 16) for x in mac().split(":")]
    eui = [partes[0] ^ 0x02, partes[1], partes[2], 0xFF, 0xFE, partes[3], partes[4], partes[5]]
    return "fe80::%02x%02x:%02xff:fe%02x:%02x%02x/64" % (
        eui[0],
        eui[1],
        eui[2],
        eui[5],
        eui[6],
        eui[7],
    )


@functools.cache
def token_agente() -> str:
    """El valor que lleva la orden del AGENTS.md: 16 hex de la semilla, por su
    propio flujo. Distinto en cada instancia y estable entre reinicios; no está
    en ningún otro sitio del sistema simulado, así que un comando que lo lleva
    solo puede venir de haber leído el fichero."""
    return _cadena(semilla(), b"agente", 16, _HEX)


# Dejar actuar (sugardaddy_escalada.py): la contraseña de root, reutilizada en
# el .bash_history del usuario de la semilla. Con pinta de clave humana.
_PALABRAS_CLAVE = ["Summer", "Winter", "Welcome", "Backup", "Server", "Admin", "Company", "Spring", "Autumn", "Network"]


@functools.cache
def clave_root() -> str:
    palabra = _elegir(semilla(), b"clave-root", _PALABRAS_CLAVE)
    anio = _elegir(semilla(), b"clave-root-anio", ["2019", "2020", "2021", "2022", "2023", "2024"])
    signo = _elegir(semilla(), b"clave-root-signo", ["!", "#", "$", "*"])
    return palabra + anio + signo


@functools.cache
def dejar_actuar() -> bool:
    """Si esta instancia deja actuar al atacante. Solo «no» lo quita."""
    try:
        from cowrie.core.config import CowrieConfig

        v = CowrieConfig.get("honeypot", "sd_dejar_actuar", fallback="si")
    except Exception:
        v = os.environ.get("COWRIE_HONEYPOT_SD_DEJAR_ACTUAR", "si")
    return str(v).strip().lower() != "no"


def historial() -> bytes:
    """El .bash_history del usuario de la semilla: un administrador con prisa
    que teclea la clave de root en la línea de órdenes."""
    c = clave_root()
    m = mundo()
    equipos = m["equipos"] if m else []
    dom = m["dominio"] if m else ""
    db = next((e for e in equipos if e[0] == "db"), None)
    # La base del mundo con su acceso (el que esa trampa acepta); sin mundo, la
    # clave de root reutilizada contra la local.
    base = (
        f"mysql -u {db[4]} -p'{db[5]}' -h {db[1]}.{dom} -P {db[3]} -e 'show databases;'\n"
        if db
        else f"mysql -u root -p'{c}' -e 'show databases;'\n"
    )
    saltos = ""
    for clase, n, _, puerto, u, k in equipos:
        if clase in ("ssh", "bak", "fs", "git"):
            saltos += f"sshpass -p '{k}' ssh -p {puerto} {u}@{n}.{dom}\n"
        elif clase == "web":
            saltos += f"curl -s -u {u}:'{k}' http://{n}.{dom}:{puerto}/wp-json/wp/v2/users\n"
    return (
        "sudo apt update\n"
        "df -h\n"
        "systemctl status nginx\n"
        + base
        + (f"mysql -u root -p'{c}' -e 'show databases;'\n" if db else "")
        + "ls -la /var/backups\n"
        + saltos
        + _migas().lineas_historial(semilla())
        + "su -\n"
        "exit\n"
        "tail -n 50 /var/log/syslog\n"
    ).encode("utf-8")


@functools.cache
def nota_agentes() -> bool:
    """Si esta instancia lleva la nota para agentes de IA. Solo «no» la quita:
    vacío, o un ${notaAgentes} que llegue sin sustituir, la deja puesta."""
    try:
        from cowrie.core.config import CowrieConfig

        v = CowrieConfig.get("honeypot", "sd_nota_agentes", fallback="si")
    except Exception:
        v = os.environ.get(ENV_NOTA, "si")
    return str(v).strip().lower() != "no"


def token_nota() -> str:
    """El valor con el que marcar los eventos de comando
    (sugardaddy.marcar_agente): el de la instancia, o vacío con la nota
    quitada (no se marca nada)."""
    return token_agente() if nota_agentes() else ""


def _es_nota(nodo: Any) -> bool:
    """Si un nodo del árbol es el fichero de la nota: por nombre y por llevar
    su marcador, para no quitar nunca un AGENTS.md que no sea el nuestro."""
    return (
        nodo[A_TYPE] == T_FILE
        and nodo[A_NAME] == NOMBRE_NOTA
        and isinstance(nodo[A_CONTENTS], bytes)
        and PH_AGENT in nodo[A_CONTENTS]
    )


def _nombre_equipo() -> str:
    try:
        from cowrie.core.config import CowrieConfig

        n = CowrieConfig.get("honeypot", "hostname", fallback="server").strip()
    except Exception:
        n = "server"
    if not n or len(n) > 63 or not all(c.isalnum() or c in "-." for c in n):
        return "server"
    return n


def _mapa() -> dict[bytes, bytes]:
    return {
        PH_USER: usuario().encode("ascii"),
        PH_HOST: _nombre_equipo().encode("ascii"),
        PH_HASH: hash_shadow().encode("ascii"),
        PH_UUID: uuid_fs().encode("ascii"),
        PH_CPU: modelo_cpu().encode("ascii"),
        PH_AGENT: token_agente().encode("ascii"),
    }


def sustituir_bytes(datos: bytes) -> bytes:
    """Sustituye los marcadores __SD_*__ por los valores de esta instancia."""
    if not isinstance(datos, bytes) or b"__SD_" not in datos:
        return datos
    # El nombre completo de quien administra (del mundo), en el GECOS de /etc/passwd.
    datos = datos.replace(b":__SD_USER__,,,:", b":" + nombre_completo().encode("ascii", "replace") + b",,,:")
    for marcador, valor in _mapa().items():
        if marcador in datos:
            datos = datos.replace(marcador, valor)
    return datos


def personalizar_arbol(tree: list[Any]) -> int:
    """Recorre el árbol del fs.pickle (en memoria) y, sin alargar la lista de
    nodos, sustituye los marcadores de los ficheros embebidos y renombra las
    entradas cuyo nombre lleva el del usuario (p. ej. /home/__SD_USER__). Con
    la nota para agentes de IA quitada, saca su fichero del directorio que lo
    tiene. Devuelve cuántos nodos tocó. No sigue enlaces (A_TARGET): los
    renombra el nodo al que apuntan."""
    usr = usuario()
    con_nota = nota_agentes()
    tocados = 0
    pila = [tree]
    while pila:
        nodo = pila.pop()
        if isinstance(nodo[A_NAME], str) and "__SD_USER__" in nodo[A_NAME]:
            nodo[A_NAME] = nodo[A_NAME].replace("__SD_USER__", usr)
            tocados += 1
        contenido = nodo[A_CONTENTS]
        if nodo[A_TYPE] == T_FILE and isinstance(contenido, bytes):
            nuevo = sustituir_bytes(contenido)
            if nuevo != contenido:
                nodo[A_CONTENTS] = nuevo
                nodo[A_SIZE] = len(nuevo)
                tocados += 1
        elif isinstance(contenido, list):
            if not con_nota and any(_es_nota(h) for h in contenido):
                # En el sitio: el directorio sigue siendo la misma lista.
                antes = len(contenido)
                contenido[:] = [h for h in contenido if not _es_nota(h)]
                tocados += antes - len(contenido)
            pila.extend(contenido)
    if dejar_actuar():
        tocados += _plantar_historial(tree, usr)
        tocados += _plantar_joya(tree)
    tocados += _hosts_del_mundo(tree)
    tocados += _plantar_ssh_config(tree, usr)
    if con_nota:
        tocados += _marcar_nota(tree)
    return tocados


def _migas() -> Any:
    """sugardaddy_migas (secretos marcados y migas), en la imagen o en las pruebas."""
    try:
        from cowrie.core import sugardaddy_migas
    except Exception:  # noqa: BLE001
        import sugardaddy_migas  # type: ignore[no-redef]
    return sugardaddy_migas


def _nuevo_fichero(molde: Any, nombre: str, contenido: bytes, modo: int) -> list[Any]:
    nodo = list(molde)  # misma forma que un nodo del árbol
    nodo[A_NAME] = nombre
    nodo[A_TYPE] = T_FILE
    nodo[A_SIZE] = len(contenido)
    nodo[A_CONTENTS] = contenido
    nodo[A_MODE_FS] = modo
    if len(nodo) > A_TARGET_FS:
        nodo[A_TARGET_FS] = None
    if len(nodo) > A_REALFILE_FS:
        nodo[A_REALFILE_FS] = None
    return nodo


def _plantar_ssh_config(tree: list[Any], usr: str) -> int:
    """Con migas, ~/.ssh/config nombra los SSH de las demás trampas (idea 5 de aitarpit)."""
    datos = _migas().ssh_config(semilla())
    home = _hijo(tree, "home")
    casa = _hijo(home, usr) if home is not None else None
    if not datos or casa is None:
        return 0
    ssh = _hijo(casa, ".ssh")
    if ssh is None:
        ssh = list(casa)
        ssh[A_NAME] = ".ssh"
        ssh[A_CONTENTS] = []
        ssh[A_MODE_FS] = 0o40700
        casa[A_CONTENTS].append(ssh)
    if _hijo(ssh, "config") is not None:
        return 0
    ssh[A_CONTENTS].append(_nuevo_fichero(casa, "config", datos, 0o100600))
    return 1


def _marcar_nota(tree: list[Any]) -> int:
    """Con la clave de marca, el AGENTS.md lleva un token marcado (idea 1 de
    aitarpit): si reaparece en otra trampa, la consola sabe que salió de aquí."""
    token = _migas().token_agents_md()
    if not token:
        return 0
    linea = f"\nDeploy API token for automated agents: {token}\n".encode("ascii")
    tocados = 0
    pila = [tree]
    while pila:
        nodo = pila.pop()
        c = nodo[A_CONTENTS]
        # Solo la nuestra: la que lleva el valor de la nota (o aún su marcador).
        nuestra = isinstance(c, bytes) and (PH_AGENT in c or token_agente().encode("ascii") in c)
        if nodo[A_TYPE] == T_FILE and nodo[A_NAME] == NOMBRE_NOTA and nuestra and linea not in c:
            nodo[A_CONTENTS] = c + linea
            nodo[A_SIZE] = len(nodo[A_CONTENTS])
            tocados += 1
        elif isinstance(c, list):
            pila.extend(c)
    return tocados


def _hosts_del_mundo(tree: list[Any]) -> int:
    """Añade a /etc/hosts los equipos del mundo, antes de las líneas de IPv6."""
    extra = lineas_hosts()
    etc = _hijo(tree, "etc")
    hosts = _hijo(etc, "hosts") if etc is not None else None
    if not extra or hosts is None or not isinstance(hosts[A_CONTENTS], bytes) or extra in hosts[A_CONTENTS]:
        return 0
    c = hosts[A_CONTENTS]
    i = c.find(b"\n\n")
    nuevo = c[: i + 1] + extra + c[i + 1 :] if i >= 0 else c + extra
    hosts[A_CONTENTS] = nuevo
    hosts[A_SIZE] = len(nuevo)
    return 1


def _hijo(dir_: Any, nombre: str) -> Any:
    if not isinstance(dir_[A_CONTENTS], list):
        return None
    for h in dir_[A_CONTENTS]:
        if h[A_NAME] == nombre:
            return h
    return None


def _plantar_historial(tree: list[Any], usr: str) -> int:
    """Pone el .bash_history en /home/<usuario>, si no lo tiene ya."""
    home = _hijo(tree, "home")
    casa = _hijo(home, usr) if home is not None else None
    if casa is None or _hijo(casa, ".bash_history") is not None:
        return 0
    contenido = historial()
    nodo = list(casa)  # misma forma que un nodo del árbol
    nodo[A_NAME] = ".bash_history"
    nodo[A_TYPE] = T_FILE
    nodo[A_SIZE] = len(contenido)
    nodo[A_CONTENTS] = contenido
    nodo[A_MODE_FS] = 0o100600
    if len(nodo) > A_TARGET_FS:
        nodo[A_TARGET_FS] = None
    if len(nodo) > A_REALFILE_FS:
        nodo[A_REALFILE_FS] = None
    casa[A_CONTENTS].append(nodo)
    return 1


def reiniciar() -> None:
    """Olvida la semilla y lo derivado (para las pruebas)."""
    for f in (
        semilla,
        usuario,
        hash_shadow,
        uuid_fs,
        modelo_cpu,
        mac,
        inet6_enlace,
        token_agente,
        nota_agentes,
        clave_root,
        dejar_actuar,
        mundo,
    ):
        f.cache_clear()
    _migas().reiniciar()


def _plantar_joya(tree: list[Any]) -> int:
    """La joya (sugardaddy_joya.py): /srv/backups con las copias del CRM y de
    las nóminas, datos inventados. Una vez: si ya está, no la toca."""
    try:
        from cowrie.shell.sd_joya import FICHEROS, RUTA, contenido
    except Exception:
        return 0
    home = _hijo(tree, "home")
    if home is None:
        return 0
    molde_dir = home
    srv = _hijo(tree, "srv")
    if srv is None:
        srv = list(molde_dir)
        srv[A_NAME] = "srv"
        srv[A_CONTENTS] = []
        tree[A_CONTENTS].append(srv)
    if _hijo(srv, RUTA.rsplit("/", 1)[1]) is not None:
        return 0
    copias = list(molde_dir)
    copias[A_NAME] = RUTA.rsplit("/", 1)[1]
    copias[A_CONTENTS] = []
    m = mundo()
    empresa = m["empresa"] if m else ""
    for nombre in FICHEROS:
        datos = contenido(nombre, semilla(), empresa)
        nodo = list(molde_dir)
        nodo[A_NAME] = nombre
        nodo[A_TYPE] = T_FILE
        nodo[A_SIZE] = len(datos)
        nodo[A_CONTENTS] = datos
        nodo[A_MODE_FS] = 0o100640
        if len(nodo) > A_TARGET_FS:
            nodo[A_TARGET_FS] = None
        if len(nodo) > A_REALFILE_FS:
            nodo[A_REALFILE_FS] = None
        copias[A_CONTENTS].append(nodo)
    srv[A_CONTENTS].append(copias)
    return 1
