# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — here-documents en la shell de Cowrie.
#
# Cowrie v3.1.2 no entiende «cat > f <<'EOF' ... EOF» (su analizador lo cuenta
# como dos «<» y responde «syntax error near unexpected token `<'»), y es lo
# primero que usa un agente de IA para dejar un guion o un fichero. Un servidor
# de verdad lo acepta, así que esta trampa lo delataba en una sola línea.
#
# Aquí no se toca el analizador: antes de analizar, la línea con el
# here-document (y su cuerpo, venga en el mismo texto o en las líneas
# siguientes) se reescribe a una forma que Cowrie ya sabe ejecutar:
#
#     CMD <<EOF            printf '%s' 'cuerpo' | CMD
#     CMD <<'EOF'          (comillas simples: sin expandir)
#     CMD <<-EOF           (comillas dobles: se expande $VAR y $(…), como en bash)
#
# En la shell interactiva, mientras falta el delimitador se pide la siguiente
# línea con el prompt «> » (PS2), como bash. Lo que no se sabe reescribir (más
# de un here-document en la misma línea, un << dentro de comillas) se deja como
# estaba y da el mismo error de siempre.
#
# preparar.sh lo copia a src/cowrie/shell/sd_heredoc.py y parche.py llama a
# pasar() al recibir cada línea (shell/honeypot.py).

from __future__ import annotations

import re
from typing import Any

# Operador: «<<», un «-» opcional y el delimitador (entre comillas o suelto).
_OP = re.compile(r"<<(-?)\s*(?:'([^']*)'|\"([^\"]*)\"|\\?([A-Za-z_][A-Za-z0-9_.-]*))")
_SEPARADORES = {";", "|", "(", "&"}
_PALABRAS = ("then", "do", "else", "!")


def _fuera_de_comillas(linea: str) -> list[bool]:
    """Para cada carácter, si está fuera de comillas (y de un escape)."""
    fuera: list[bool] = []
    comilla = ""
    escape = False
    for c in linea:
        if escape:
            fuera.append(False)
            escape = False
            continue
        if comilla:
            fuera.append(False)
            if c == comilla:
                comilla = ""
            elif c == "\\" and comilla == '"':
                escape = True
            continue
        if c == "\\":
            fuera.append(False)
            escape = True
        elif c in "'\"":
            fuera.append(False)
            comilla = c
        else:
            fuera.append(True)
    return fuera


def _operadores(linea: str) -> list[re.Match[str]]:
    """Los << de la línea que son here-documents (no «<<<», no entre comillas)."""
    fuera = _fuera_de_comillas(linea)
    halladas = []
    for m in _OP.finditer(linea):
        i = m.start()
        if not fuera[i]:
            continue
        if i > 0 and linea[i - 1] == "<":
            continue
        halladas.append(m)
    return halladas


def _inicio_de_orden(linea: str, hasta: int) -> int:
    """Dónde empieza la orden a la que pertenece el here-document."""
    fuera = _fuera_de_comillas(linea)
    inicio = 0
    for i in range(hasta):
        if not fuera[i]:
            continue
        c = linea[i]
        if c not in _SEPARADORES:
            continue
        # «2>&1», «>&2» y «&>f» no separan órdenes.
        if c == "&" and ((i > 0 and linea[i - 1] in "<>") or linea[i + 1 : i + 2] == ">"):
            continue
        inicio = i + 1
    while inicio < hasta and linea[inicio] in " \t":
        inicio += 1
    for palabra in _PALABRAS:
        if linea.startswith(palabra, inicio) and linea[inicio + len(palabra) : inicio + len(palabra) + 1] in (" ", "\t"):
            inicio += len(palabra)
            while inicio < hasta and linea[inicio] in " \t":
                inicio += 1
            break
    return inicio


def _entrecomillar(cuerpo: list[str], literal: bool) -> str:
    texto = "\n".join(cuerpo) + "\n"
    if literal:
        return "'" + texto.replace("'", "'\\''") + "'"
    return '"' + texto.replace('"', '\\"') + '"'


def _reescribir(linea: str, op: re.Match[str], cuerpo: list[str]) -> str:
    # Con el delimitador entre comillas, o con barra delante, el cuerpo no se expande.
    literal = op.group(2) is not None or op.group(3) is not None or "\\" in op.group(0)
    inicio = _inicio_de_orden(linea, op.start())
    quitada = linea[: op.start()] + linea[op.end() :]
    return quitada[:inicio] + "printf '%s' " + _entrecomillar(cuerpo, literal) + " | " + quitada[inicio:]


def reescribir(lineas: list[str], hasta_el_final: bool = False) -> tuple[str | None, str | None]:
    """El texto ya sin here-documents. Devuelve (texto, delimitador que falta):
    con delimitador, el texto es None y hay que pedir más líneas. Con
    hasta_el_final, lo que falta se da por cerrado (EOF), como hace bash."""
    salida: list[str] = []
    i = 0
    while i < len(lineas):
        linea = lineas[i]
        ops = _operadores(linea)
        if not ops:
            salida.append(linea)
            i += 1
            continue
        if len(ops) > 1:
            # No sabemos rehacer dos cuerpos en una orden: como estaba.
            salida.append(linea)
            i += 1
            continue
        op = ops[0]
        delimitador = op.group(2) if op.group(2) is not None else op.group(3) if op.group(3) is not None else op.group(4)
        quitar_tabs = op.group(1) == "-"
        cuerpo: list[str] = []
        j = i + 1
        cerrado = False
        while j < len(lineas):
            t = lineas[j]
            if (t.lstrip("\t") if quitar_tabs else t) == delimitador:
                cerrado = True
                break
            cuerpo.append(t.lstrip("\t") if quitar_tabs else t)
            j += 1
        if not cerrado and not hasta_el_final:
            return None, delimitador
        salida.append(_reescribir(linea, op, cuerpo))
        i = j + 1
    return "\n".join(salida), None


def _palabra(linea: str, i: int) -> int:
    """El fin de la palabra de shell que empieza en i (con sus comillas)."""
    comilla = ""
    while i < len(linea):
        c = linea[i]
        if comilla:
            if c == "\\" and comilla == '"':
                i += 1
            elif c == comilla:
                comilla = ""
        elif c in "'\"":
            comilla = c
        elif c == "\\":
            i += 1
        elif c in " \t;|&)<>":
            break
        i += 1
    return min(i, len(linea))


def _aqui_cadena(linea: str) -> str:
    """«CMD <<< palabra» pasa a «printf '%s\\n' palabra | CMD» (una por línea)."""
    for _ in range(32):
        fuera = _fuera_de_comillas(linea)
        for i in range(len(linea) - 3):
            if linea.startswith("<<<", i) and fuera[i]:
                j = i + 3
                while j < len(linea) and linea[j] in " \t":
                    j += 1
                fin = _palabra(linea, j)
                palabra = linea[j:fin]
                if not palabra:
                    return linea
                quitada = linea[:i] + linea[fin:]
                inicio = _inicio_de_orden(linea, i)
                linea = quitada[:inicio] + "printf '%s\\n' " + palabra + " | " + quitada[inicio:]
                break
        else:
            break
    return linea


def _hay_aqui_cadena(linea: str) -> bool:
    fuera = _fuera_de_comillas(linea)
    return any(linea.startswith("<<<", i) and fuera[i] for i in range(len(linea) - 2))


def tiene(texto: str) -> bool:
    return any(_operadores(linea) or _hay_aqui_cadena(linea) for linea in texto.split("\n"))


def pasar(shell: Any, linea: str) -> str | None:
    """Lo que la shell debe analizar para la línea recibida, o None si falta el
    delimitador de un here-document (se pidió ya la siguiente línea)."""
    pendiente: list[str] | None = getattr(shell, "_sd_hd", None)
    if pendiente is None and not tiene(linea):
        return linea
    lineas = (pendiente or []) + linea.split("\n")
    # Fuera de la shell interactiva (ssh host 'cat <<EOF ...') no hay más
    # líneas que esperar: lo que falta se da por cerrado.
    texto, falta = reescribir(lineas, hasta_el_final=not getattr(shell, "interactive", False))
    if texto is not None:
        texto = "\n".join(_aqui_cadena(x) for x in texto.split("\n"))
    if texto is None:
        shell._sd_hd = lineas
        shell.protocol.terminal.write(b"> ")
        return None
    shell._sd_hd = None
    return texto


def cerrar(shell: Any) -> str | None:
    """Fin de la entrada (Ctrl-D) con un here-document abierto: bash avisa y
    lo da por cerrado. Devuelve lo que hay que analizar, o None si no había."""
    pendiente: list[str] | None = getattr(shell, "_sd_hd", None)
    shell._sd_hd = None
    if not pendiente:
        return None
    texto, _ = reescribir(pendiente, hasta_el_final=True)
    return None if texto is None else "\n".join(_aqui_cadena(x) for x in texto.split("\n"))


def cancelar(shell: Any) -> None:
    shell._sd_hd = None
