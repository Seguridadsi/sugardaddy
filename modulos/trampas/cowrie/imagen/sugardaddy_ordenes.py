# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — las órdenes que un agente de IA prueba y Cowrie
# no sabía hacer.
#
# Un agente que entra en un servidor hace en los primeros minutos las mismas
# cosas: buscar con «grep -c», «grep -rn», «grep -iE», listar con «find /
# -perm -4000» o «find … -exec cat {} \;», mirar «sudo -l», probar «python3».
# Con Cowrie v3.1.2 cada una daba un resultado que un servidor de verdad no da
# (grep ignoraba casi todas sus opciones y recortaba el patrón a su basename,
# find no sabía -exec ni -perm, tee no guardaba lo que recibía, python3 existía
# para «which» pero al ejecutarlo decía «No such file or directory») y el
# agente se daba cuenta de que no era un servidor.
#
# Aquí están esas órdenes con el comportamiento de GNU, hechas con ficheros y
# clases propios, sin tocar las de Cowrie:
#
#   grep / egrep / fgrep  -i -v -n -c -l -L -H -h -o -q -s -r -R -E -F -P -w -x
#                         -e -m -A -B -C --include --exclude --exclude-dir
#   find                  -name -iname -path -type -perm -user -group -size
#                         -mtime -mmin -empty -maxdepth -mindepth, ( ) ! -a -o,
#                         -print -print0 -ls -exec -execdir -ok ({} ; y +),
#                         -delete -prune -quit
#   tee                   guarda lo que recibe (cat fichero lo devuelve) y respeta -a
#   python3               --version, -c y guiones: solo se reconoce lo que no
#                         hace falta ejecutar (print de literales, os.system,
#                         pty.spawn, subprocess); NADA se ejecuta de verdad
#
# El sistema simulado es una caja cerrada: ninguna de estas órdenes sale a la
# red ni ejecuta nada del atacante. «find -exec» y «os.system» pasan por la
# misma shell simulada que lo demás.
#
# preparar.sh lo copia a src/cowrie/commands/sd_ordenes.py y parche.py lo añade
# a command_modules (sus órdenes pisan las de grep, find y tee de Cowrie).

from __future__ import annotations

import ast
import fnmatch
import getopt
import os
import posixpath
import re
import shlex
import time
from typing import Any

from cowrie.commands import tee as _tee
from cowrie.core.artifact import temp_download_path
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CTIME, A_GID, A_MODE, A_SIZE, A_TYPE, A_UID, T_DIR, T_FILE, T_LINK

commands: dict[str, Any] = {}

# ---- Ayudas comunes -------------------------------------------------------------

_COMODINES = re.compile(r"[*?\[]")


def expandir(fs: Any, cwd: str, arg: str) -> list[str]:
    """Las rutas a las que lleva un argumento con comodines (la shell de Cowrie
    no los expande: cada orden lo hace). Sin comodines o sin coincidencias, la
    ruta tal cual."""
    if not _COMODINES.search(arg):
        return [fs.resolve_path(arg, cwd)]
    absoluta = arg.startswith("/")
    partes = [p for p in arg.split("/") if p]
    actuales = ["/" if absoluta else fs.resolve_path(".", cwd)]
    for parte in partes:
        siguientes: list[str] = []
        for base in actuales:
            if not _COMODINES.search(parte):
                siguientes.append(posixpath.join(base, parte))
                continue
            try:
                nombres = sorted(n for n in fs.listdir(base) if n not in (".", ".."))
            except Exception:  # noqa: BLE001
                continue
            for n in nombres:
                if n.startswith(".") and not parte.startswith("."):
                    continue
                if fnmatch.fnmatchcase(n, parte):
                    siguientes.append(posixpath.join(base, n))
        actuales = siguientes
    existentes = [r for r in actuales if fs.exists(r)]
    return existentes or [fs.resolve_path(arg, cwd)]


def _nodo(fs: Any, ruta: str, seguir: bool = True) -> Any:
    try:
        return fs.getfile(ruta, follow_symlinks=seguir)
    except Exception:  # noqa: BLE001
        return None


# ---- grep -----------------------------------------------------------------------

_CLASES_POSIX = {
    "alpha": "a-zA-Z",
    "digit": "0-9",
    "alnum": "a-zA-Z0-9",
    "upper": "A-Z",
    "lower": "a-z",
    "space": r" \t\n\r\f\v",
    "blank": r" \t",
    "punct": r"!-/:-@\[-`{-~",
    "xdigit": "0-9A-Fa-f",
    "word": r"\w",
}


def _corchetes(patron: str, i: int) -> tuple[str, int]:
    """Copia una expresión de corchetes ([...]) a la sintaxis de Python."""
    j = i + 1
    salida = "["
    if j < len(patron) and patron[j] == "^":
        salida += "^"
        j += 1
    if j < len(patron) and patron[j] == "]":
        salida += r"\]"
        j += 1
    while j < len(patron) and patron[j] != "]":
        if patron.startswith("[:", j):
            fin = patron.find(":]", j + 2)
            if fin > 0:
                salida += _CLASES_POSIX.get(patron[j + 2 : fin], "")
                j = fin + 2
                continue
        c = patron[j]
        salida += r"\\" if c == "\\" else "\\[" if c == "[" else c
        j += 1
    if j >= len(patron):
        raise re.error("unmatched [")
    return salida + "]", j + 1


def _fin_corchete(expr: str, i: int) -> int:
    """Dónde acaba la clase [...] de Python que empieza en i."""
    j = i + 1
    if j < len(expr) and expr[j] == "^":
        j += 1
    if j < len(expr) and expr[j] == "]":
        j += 1
    while j < len(expr) and expr[j] != "]":
        j += 2 if expr[j] == "\\" else 1
    return j + 1


def _cuantificador(expr: str, i: int) -> tuple[int, int | None] | None:
    """El cuantificador que empieza en i: (dónde acaba, máximo; None sin límite)."""
    if i < len(expr) and expr[i] in "*+?":
        fin = i + 1 + (i + 1 < len(expr) and expr[i + 1] in "?+")
        return fin, 1 if expr[i] == "?" else None
    m = re.match(r"\{(\d*)(,?)(\d*)\}", expr[i:])
    if not m or not (m.group(1) or m.group(3)):
        return None  # Python lo toma como un «{» literal
    if m.group(2) and not m.group(3):
        return i + m.end(), None
    maximo = int(m.group(3) or m.group(1))
    if maximo > 255:
        raise re.error("unsupported pattern")
    return i + m.end(), maximo


def _complejidad(expr: str) -> int:
    """Cuántas repeticiones sin límite tiene la expresión. Rechaza lo que hace que la
    búsqueda crezca de forma exponencial: referencias, grupos especiales, grupos con
    alternativas o repeticiones dentro que a su vez se repiten, y demasiadas repeticiones."""
    pila = [[0, 0, False]]  # por grupo: sin límite, cuantificadores, alternativa
    total = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        grupo = None
        if c == "\\":
            if i + 1 < len(expr) and expr[i + 1].isdigit():
                raise re.error("unsupported pattern")
            i += 2
        elif c == "[":
            i = _fin_corchete(expr, i)
        elif c == "(":
            if expr.startswith("(?", i) and not expr.startswith("(?:", i):
                raise re.error("unsupported pattern")
            pila.append([0, 0, False])
            i += 3 if expr.startswith("(?:", i) else 1
            continue
        elif c == ")":
            if len(pila) == 1:
                raise re.error("unbalanced parenthesis")
            grupo = pila.pop()
            i += 1
        elif c == "|":
            pila[-1][2] = True
            i += 1
            continue
        else:
            i += 1
        q = _cuantificador(expr, i)
        sin_limite, cuantos = (grupo[0], grupo[1]) if grupo else (0, 0)
        if q:
            i, maximo = q
            total += 1
            cuantos += 1
            if grupo and (maximo is None or maximo > 1):
                if grupo[2] or grupo[0] or (grupo[1] and (maximo is None or maximo > 16)):
                    raise re.error("unsupported pattern")
            sin_limite += maximo is None
        pila[-1][0] += sin_limite
        pila[-1][1] += cuantos
    if len(pila) != 1:
        raise re.error("missing )")
    if pila[0][0] > 6 or total > 24:
        raise re.error("unsupported pattern")
    return pila[0][0]


def _traducir(patron: str, modo: str) -> str:
    """El patrón de grep (BRE por defecto, ERE con -E, PCRE con -P) como
    expresión regular de Python."""
    if modo == "F":
        return re.escape(patron)
    salida = ""
    i = 0
    while i < len(patron):
        c = patron[i]
        if c == "[":
            trozo, i = _corchetes(patron, i)
            salida += trozo
            continue
        if c == "\\" and i + 1 < len(patron):
            n = patron[i + 1]
            i += 2
            if modo == "G" and n in "(){}|+?":
                salida += n
            elif n == "<" or n == ">":
                salida += r"\b"
            elif n in "wWsSbBdD" or n.isdigit() or modo == "P":
                salida += "\\" + n
            else:
                salida += re.escape(n)
            continue
        if modo == "G" and c in "(){}|+?":
            salida += "\\" + c
        elif modo == "G" and c == "*" and (not salida or salida.endswith(("(", "|"))):
            salida += r"\*"
        else:
            salida += c
        i += 1
    return salida


class Command_grep(HoneyPotCommand):
    """grep de GNU, con lo que de verdad se usa."""

    consumes_stdin = True
    modo_defecto = "G"

    def uso(self) -> None:
        self.errorWrite("Usage: grep [OPTION]... PATTERNS [FILE]...\n")
        self.errorWrite("Try 'grep --help' for more information.\n")

    def start(self) -> None:
        self.interactive = False
        self.hubo = False
        self.error = False
        self.pendiente = bytearray()
        try:
            opciones, args = getopt.gnu_getopt(
                self.args,
                "abcDEFGHhIiJLlnOoPqRrSsUVvwxZA:B:C:d:e:f:m:T",
                [
                    "include=", "exclude=", "exclude-dir=", "color=", "colour=", "color", "colour",
                    "null", "recursive", "dereference-recursive", "ignore-case", "no-ignore-case",
                    "invert-match", "count", "files-with-matches", "files-without-match",
                    "line-number", "only-matching", "quiet", "silent", "no-messages",
                    "extended-regexp", "fixed-strings", "basic-regexp", "perl-regexp",
                    "word-regexp", "line-regexp", "with-filename", "no-filename", "max-count=",
                    "regexp=", "after-context=", "before-context=", "context=", "binary-files=",
                    "text", "version", "help", "line-buffered", "initial-tab", "directories=",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"grep: {'invalid option -- ' + repr(err.opt) if len(err.opt) == 1 else 'unrecognized option ' + repr('--' + err.opt)}\n")
            self.uso()
            self.exit(2)
            return
        self.modo = self.modo_defecto
        self.i = self.v = self.n = self.c = self.l = self.L = self.o = self.q = self.s = False
        self.w = self.x = self.rec = False
        self.con_nombre: bool | None = None
        self.max: int | None = None
        self.despues = self.antes = 0
        self.incluir: list[str] = []
        self.excluir: list[str] = []
        self.excluir_dir: list[str] = []
        patrones: list[str] = []
        hay_e = False
        for o, a in opciones:
            if o in ("-E", "--extended-regexp"):
                self.modo = "E"
            elif o in ("-F", "--fixed-strings"):
                self.modo = "F"
            elif o in ("-G", "--basic-regexp"):
                self.modo = "G"
            elif o in ("-P", "--perl-regexp"):
                self.modo = "P"
            elif o in ("-i", "-y", "--ignore-case"):
                self.i = True
            elif o == "--no-ignore-case":
                self.i = False
            elif o in ("-v", "--invert-match"):
                self.v = True
            elif o in ("-n", "--line-number"):
                self.n = True
            elif o in ("-c", "--count"):
                self.c = True
            elif o in ("-l", "--files-with-matches"):
                self.l = True
            elif o in ("-L", "--files-without-match"):
                self.L = True
            elif o in ("-o", "--only-matching"):
                self.o = True
            elif o in ("-q", "--quiet", "--silent"):
                self.q = True
            elif o in ("-s", "--no-messages"):
                self.s = True
            elif o in ("-w", "--word-regexp"):
                self.w = True
            elif o in ("-x", "--line-regexp"):
                self.x = True
            elif o in ("-r", "-R", "--recursive", "--dereference-recursive"):
                self.rec = True
            elif o in ("-H", "--with-filename"):
                self.con_nombre = True
            elif o in ("-h", "--no-filename"):
                self.con_nombre = False
            elif o in ("-e", "--regexp"):
                patrones.extend(a.split("\n"))
                hay_e = True
            elif o == "-f":
                try:
                    patrones.extend(self.fs.file_contents(self.fs.resolve_path(a, self.cwd)).decode("utf8", "replace").split("\n")[:-1] or [""])
                except Exception:  # noqa: BLE001
                    self.errorWrite(f"grep: {a}: No such file or directory\n")
                    self.exit(2)
                    return
                hay_e = True
            elif o in ("-m", "--max-count"):
                try:
                    self.max = int(a)
                except ValueError:
                    self.errorWrite("grep: invalid max count\n")
                    self.exit(2)
                    return
            elif o in ("-A", "--after-context", "-B", "--before-context", "-C", "--context"):
                try:
                    k = int(a)
                except ValueError:
                    self.errorWrite(f"grep: {a}: invalid context length argument\n")
                    self.exit(2)
                    return
                if o in ("-A", "--after-context", "-C", "--context"):
                    self.despues = k
                if o in ("-B", "--before-context", "-C", "--context"):
                    self.antes = k
            elif o == "--include":
                self.incluir.append(a)
            elif o == "--exclude":
                self.excluir.append(a)
            elif o == "--exclude-dir":
                self.excluir_dir.append(a)
            elif o in ("-V", "--version"):
                self.write("grep (GNU grep) 3.8\nCopyright (C) 2022 Free Software Foundation, Inc.\n")
                self.exit()
                return
            elif o == "--help":
                self.write("Usage: grep [OPTION]... PATTERNS [FILE]...\nSearch for PATTERNS in each FILE.\n")
                self.exit()
                return
        if not hay_e:
            if not args:
                self.uso()
                self.exit(2)
                return
            patrones.extend(args[0].split("\n"))
            args = args[1:]
        try:
            if sum(len(p) + 1 for p in patrones) > 512:
                raise re.error("pattern too long")
            traducidos = [_traducir(p, self.modo) for p in patrones]
            # El coste de la búsqueda crece como la línea elevada al número de repeticiones
            # sin límite más uno: cuantas más, más corta la parte de la línea que se mira.
            k = _complejidad("|".join(traducidos))
            self.ancho = min(2048, int(1e10 ** (1 / (k + 1))))
            self.plazo = time.monotonic() + 2.0
            trozos = [f"(?:{p})" for p in traducidos]
            expr = "|".join(trozos)
            if self.x:
                expr = f"^(?:{expr})$"
            elif self.w:
                expr = rf"(?<!\w)(?:{expr})(?!\w)"
            self.regex = re.compile(expr.encode("utf8", "replace"), re.I if self.i else 0)
        except (re.error, RecursionError, OverflowError) as err:
            texto = "Unmatched [, [^, [:, [., or [=" if "[" in str(err) else "Invalid regular expression"
            self.errorWrite(f"grep: {texto}\n")
            self.exit(2)
            return
        self.archivos = args
        if self.con_nombre is None:
            self.con_nombre = self.rec or len(args) > 1
            self._nombre_auto = True
        else:
            self._nombre_auto = False
        if self.input_data is not None and not self.archivos:
            self.fuente("(standard input)", self.input_data)
            self.terminar()
            return
        if not self.archivos:
            if self.rec:
                self.archivos = ["."]
                self.sin_prefijo = True
            else:
                self.interactive = True
                return
        self.sin_prefijo = getattr(self, "sin_prefijo", False)
        for a in self.archivos:
            for ruta in expandir(self.fs, self.cwd, a):
                if self.q and self.hubo:
                    break
                self.recorrer(ruta, a, True)
        self.terminar()

    def terminar(self) -> None:
        if self.q and self.hubo:
            self.exit(0)
        else:
            self.exit(2 if self.error else (0 if self.hubo else 1))

    # -- recorrer ficheros --------------------------------------------------------

    def aviso(self, texto: str) -> None:
        self.error = True
        if not self.s:
            self.errorWrite(texto)

    def recorrer(self, ruta: str, mostrado: str, raiz: bool) -> None:
        fs = self.fs
        if not fs.exists(ruta):
            self.aviso(f"grep: {mostrado}: No such file or directory\n")
            return
        if fs.isdir(ruta):
            if not self.rec:
                self.aviso(f"grep: {mostrado}: Is a directory\n")
                return
            if not raiz and any(fnmatch.fnmatch(posixpath.basename(ruta), p) for p in self.excluir_dir):
                return
            if self._nombre_auto is True and raiz and len(self.archivos) == 1:
                self.con_nombre = True
            try:
                nombres = sorted(n for n in fs.listdir(ruta) if n not in (".", ".."))
            except Exception:  # noqa: BLE001
                self.aviso(f"grep: {mostrado}: Permission denied\n")
                return
            for n in nombres:
                hijo = posixpath.join(ruta, n)
                visto = n if (self.sin_prefijo and raiz) else posixpath.join(mostrado, n)
                if self.q and self.hubo:
                    return
                self.recorrer(hijo, visto, False)
            return
        base = posixpath.basename(ruta)
        if self.incluir and not any(fnmatch.fnmatch(base, p) for p in self.incluir) and not raiz:
            return
        if self.excluir and any(fnmatch.fnmatch(base, p) for p in self.excluir):
            return
        try:
            contenido = fs.file_contents(ruta)
        except Exception:  # noqa: BLE001
            self.aviso(f"grep: {mostrado}: Permission denied\n")
            return
        self.fuente(mostrado, contenido)

    # -- buscar en un texto -------------------------------------------------------

    def fuente(self, nombre: str, contenido: bytes) -> None:
        lineas = contenido.split(b"\n")
        if lineas and lineas[-1] == b"":
            lineas.pop()
        binario = b"\0" in contenido[:32768]
        prefijo = nombre.encode("utf8", "replace")
        con = bool(self.con_nombre)
        cuentan = 0
        ultimo_impreso = -1
        pendientes_despues = 0
        salida_directa = not (self.c or self.l or self.L or self.q)
        for idx, linea in enumerate(lineas):
            if time.monotonic() > self.plazo:
                break
            coincide = bool(self.regex.search(linea[: self.ancho])) != self.v
            if not coincide:
                if salida_directa and pendientes_despues > 0 and not binario:
                    pendientes_despues -= 1
                    self._imprimir(prefijo if con else None, idx + 1, linea, b"-")
                    ultimo_impreso = idx
                continue
            cuentan += 1
            self.hubo = True
            if self.q:
                return
            if self.l or self.L:
                if self.l:
                    break
                break
            if salida_directa:
                if binario:
                    continue
                if (self.antes or self.despues) and ultimo_impreso >= 0 and idx - self.antes > ultimo_impreso + 1:
                    self.writeBytes(b"--\n")
                inicio = max(ultimo_impreso + 1, idx - self.antes)
                for k in range(inicio, idx):
                    self._imprimir(prefijo if con else None, k + 1, lineas[k], b"-")
                if self.o and not self.v:
                    for m in self.regex.finditer(linea[: self.ancho]):
                        if m.group(0):
                            self._imprimir(prefijo if con else None, idx + 1, m.group(0), b":")
                else:
                    self._imprimir(prefijo if con else None, idx + 1, linea, b":")
                ultimo_impreso = idx
                pendientes_despues = self.despues
            if self.max is not None and cuentan >= self.max:
                break
        if self.c:
            self.writeBytes((prefijo + b":" if con else b"") + str(cuentan).encode() + b"\n")
        elif self.l and cuentan:
            self.writeBytes(prefijo + b"\n")
        elif self.L and not cuentan:
            self.writeBytes(prefijo + b"\n")
        elif salida_directa and binario and cuentan:
            self.errorWrite(f"grep: {nombre}: binary file matches\n")

    def _imprimir(self, nombre: bytes | None, numero: int, linea: bytes, sep: bytes) -> None:
        salida = b""
        if nombre is not None:
            salida += nombre + sep
        if self.n:
            salida += str(numero).encode() + sep
        self.writeBytes(salida + linea + b"\n")

    # -- entrada estándar sin fichero ---------------------------------------------

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="grep",
            input=line,
        )
        if self.interactive:
            self.pendiente += line.encode("utf8", "replace") + b"\n"

    def eofReceived(self) -> None:
        if self.interactive:
            terminal = self.protocol.terminal
            datos = bytes(self.pendiente)
            ruta = getattr(terminal, "stdinlogFile", "")
            if getattr(terminal, "stdinlogOpen", False) and ruta and os.path.exists(ruta):
                with open(ruta, "rb") as f:
                    datos += f.read()
            self.plazo = time.monotonic() + 2.0
            self.fuente("(standard input)", datos)
            self.terminar()
        else:
            self.exit()


class Command_egrep(Command_grep):
    modo_defecto = "E"


class Command_fgrep(Command_grep):
    modo_defecto = "F"


for _ruta in ("/bin", "/usr/bin"):
    commands[f"{_ruta}/grep"] = Command_grep
    commands[f"{_ruta}/egrep"] = Command_egrep
    commands[f"{_ruta}/fgrep"] = Command_fgrep
commands["grep"] = Command_grep
commands["egrep"] = Command_egrep
commands["fgrep"] = Command_fgrep

# ---- find -----------------------------------------------------------------------

_PREDICADOS_CON_ARG = {
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-type", "-perm",
    "-user", "-group", "-uid", "-gid", "-size", "-mtime", "-atime", "-ctime", "-mmin",
    "-amin", "-cmin", "-newer", "-regex", "-iregex", "-lname", "-links", "-inum", "-fstype",
}
_PREDICADOS_SIN_ARG = {
    "-empty", "-readable", "-writable", "-executable", "-true", "-false", "-nouser",
    "-nogroup",
}
_ACCIONES = {"-print", "-print0", "-ls", "-delete", "-prune", "-quit", "-fprint"}
_OPCIONES_GLOBALES = {"-depth", "-xdev", "-mount", "-follow", "-noleaf", "-ignore_readdir_race", "-daystart", "-nowarn", "-warn"}


class _ErrorFind(Exception):
    pass


def _modo_de_perm(texto: str, actual: int) -> int:
    """El modo de «-perm»: octal o simbólico (u=s, g+w, a=r…)."""
    if re.fullmatch(r"[0-7]{1,4}", texto):
        return int(texto, 8)
    modo = 0
    for cl in texto.split(","):
        m = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*)", cl)
        if not m:
            raise _ErrorFind(f"find: invalid mode '{texto}'")
        quienes, op, permisos = m.groups()
        quienes = quienes or "a"
        if "a" in quienes:
            quienes = "ugo"
        bits = 0
        for ch in permisos:
            for q in quienes:
                if ch == "r":
                    bits |= {"u": 0o400, "g": 0o040, "o": 0o004}[q]
                elif ch == "w":
                    bits |= {"u": 0o200, "g": 0o020, "o": 0o002}[q]
                elif ch in "xX":
                    bits |= {"u": 0o100, "g": 0o010, "o": 0o001}[q]
                elif ch == "s":
                    bits |= {"u": 0o4000, "g": 0o2000}.get(q, 0)
                elif ch == "t":
                    bits |= 0o1000
        modo |= bits
    return modo


class Command_find(HoneyPotCommand):
    """find de GNU, con lo que de verdad se usa."""

    def start(self) -> None:
        self.a_ejecutar: list[str] = []
        self.imprimidos = 0
        self.salida: list[str] = []
        self.maxprof = 10_000
        self.minprof = 0
        self.profundidad_primero = False
        self.parar = False
        self.hay_accion = False
        args = list(self.args)
        rutas: list[str] = []
        while args and not (args[0].startswith("-") and args[0] != "-") and args[0] not in ("(", "!", ")"):
            rutas.append(args.pop(0))
        if not rutas:
            rutas = ["."]
        self.ahora = time.time()
        try:
            if len(args) > 128:
                raise _ErrorFind("find: expression too long")
            self.args_expr = args
            self.pos = 0
            self.arbol = self.o_() if args else ("true",)
            if self.pos < len(args):
                raise _ErrorFind(f"find: paths must precede expression: `{args[self.pos]}'")
        except (_ErrorFind, RecursionError) as err:
            self.errorWrite(f"{err}\n")
            self.exit(1)
            return
        self.estado = 0
        for r in rutas:
            for ruta in expandir(self.fs, self.cwd, r):
                if self.parar:
                    break
                if not self.fs.exists(ruta):
                    self.errorWrite(f"find: ‘{r}’: No such file or directory\n")
                    self.estado = 1
                    continue
                self.visitar(ruta, r, 0)
        self.terminar()

    # -- analizador de la expresión: o_ (-o) > y_ (-a) > no_ (!) > atomo --------

    def _sig(self) -> str | None:
        return self.args_expr[self.pos] if self.pos < len(self.args_expr) else None

    def o_(self) -> Any:
        izq = self.y_()
        while self._sig() in ("-o", "-or"):
            self.pos += 1
            der = self.y_()
            izq = ("o", izq, der)
        return izq

    def y_(self) -> Any:
        izq = self.no_()
        while True:
            s = self._sig()
            if s in ("-a", "-and"):
                self.pos += 1
            elif s is None or s in ("-o", "-or", ")"):
                return izq
            der = self.no_()
            izq = ("y", izq, der)

    def no_(self) -> Any:
        if self._sig() in ("!", "-not"):
            self.pos += 1
            return ("no", self.no_())
        return self.atomo()

    def atomo(self) -> Any:
        s = self._sig()
        if s is None:
            raise _ErrorFind("find: expected an expression after the operator")
        self.pos += 1
        if s == "(":
            interior = self.o_()
            if self._sig() != ")":
                raise _ErrorFind("find: unmatched ( or missing )")
            self.pos += 1
            return interior
        if s in ("-maxdepth", "-mindepth"):
            valor = self._arg(s)
            try:
                n = int(valor)
            except ValueError as err:
                raise _ErrorFind(f"find: Expected a positive decimal integer argument to {s}, but got ‘{valor}’") from err
            if s == "-maxdepth":
                self.maxprof = n
            else:
                self.minprof = n
            return ("true",)
        if s in _OPCIONES_GLOBALES:
            if s == "-depth":
                self.profundidad_primero = True
            return ("true",)
        if s in _PREDICADOS_CON_ARG:
            valor = self._arg(s)
            if s == "-type":
                tipos = valor.split(",")
                if any(t not in ("f", "d", "l", "b", "c", "p", "s") for t in tipos):
                    raise _ErrorFind(f"find: Unknown argument to -type: {valor}")
            if s == "-perm":
                _modo_de_perm(valor.lstrip("-/"), 0)
            return (s, valor)
        if s in _PREDICADOS_SIN_ARG:
            return (s,)
        if s in ("-exec", "-execdir", "-ok", "-okdir"):
            orden: list[str] = []
            while True:
                t = self._sig()
                if t is None:
                    raise _ErrorFind(f"find: missing argument to `{s}'")
                self.pos += 1
                if t == ";":
                    mas = False
                    break
                if t == "+" and orden and orden[-1] == "{}":
                    mas = True
                    break
                orden.append(t)
            if not orden:
                raise _ErrorFind(f"find: missing argument to `{s}'")
            self.hay_accion = True
            return ("exec", orden, mas)
        if s in _ACCIONES:
            self.hay_accion = True
            return (s,)
        raise _ErrorFind(f"find: unknown predicate `{s}'")

    def _arg(self, s: str) -> str:
        v = self._sig()
        if v is None:
            raise _ErrorFind(f"find: missing argument to `{s}'")
        self.pos += 1
        return v

    # -- recorrido ----------------------------------------------------------------

    def visitar(self, ruta: str, mostrado: str, prof: int) -> None:
        if self.parar:
            return
        es_dir = self.fs.isdir(ruta) and not self.fs.islink(ruta)
        podar = False
        if not self.profundidad_primero and self.minprof <= prof <= self.maxprof:
            podar = self.evaluar(ruta, mostrado, prof)
        if es_dir and prof < self.maxprof and not podar:
            try:
                nombres = sorted(n for n in self.fs.listdir(ruta) if n not in (".", ".."))
            except Exception:  # noqa: BLE001
                self.errorWrite(f"find: ‘{mostrado}’: Permission denied\n")
                self.estado = 1
                nombres = []
            for n in nombres:
                self.visitar(posixpath.join(ruta, n), posixpath.join(mostrado, n), prof + 1)
                if self.parar:
                    return
        if self.profundidad_primero and self.minprof <= prof <= self.maxprof:
            self.evaluar(ruta, mostrado, prof)

    def evaluar(self, ruta: str, mostrado: str, prof: int) -> bool:
        self._podar = False
        ok = self.ev(self.arbol, ruta, mostrado)
        if ok and not self.hay_accion:
            self.salida.append(mostrado + "\n")
        return self._podar

    def ev(self, n: Any, ruta: str, mostrado: str) -> bool:  # noqa: C901
        t = n[0]
        if t == "o":
            return self.ev(n[1], ruta, mostrado) or self.ev(n[2], ruta, mostrado)
        if t == "y":
            return self.ev(n[1], ruta, mostrado) and self.ev(n[2], ruta, mostrado)
        if t == "no":
            return not self.ev(n[1], ruta, mostrado)
        if t in ("true", "-true"):
            return True
        if t == "-false":
            return False
        nodo = _nodo(self.fs, ruta, seguir=False)
        base = posixpath.basename(mostrado.rstrip("/")) or mostrado
        if t == "-name":
            return fnmatch.fnmatchcase(base, n[1])
        if t == "-iname":
            return fnmatch.fnmatchcase(base.lower(), n[1].lower())
        if t in ("-path", "-wholename"):
            return fnmatch.fnmatchcase(mostrado, n[1])
        if t in ("-ipath", "-iwholename"):
            return fnmatch.fnmatchcase(mostrado.lower(), n[1].lower())
        if t in ("-regex", "-iregex"):
            try:
                return bool(re.fullmatch(n[1], ruta, re.I if t == "-iregex" else 0))
            except re.error:
                return False
        if t == "-type":
            tipo = "d" if self.fs.isdir(ruta) and not self.fs.islink(ruta) else "l" if self.fs.islink(ruta) else "f" if self.fs.isfile(ruta) else "f"
            if nodo is not None and nodo[A_TYPE] not in (T_FILE, T_DIR, T_LINK):
                tipo = {3: "b", 4: "c", 5: "s", 6: "p"}.get(nodo[A_TYPE], "f")
            return tipo in n[1].split(",")
        if nodo is None:
            return t in ("-readable", "-writable", "-executable", "-prune", "-print", "-print0", "-ls", "-quit", "exec", "-delete")
        if t == "-perm":
            texto = n[1]
            modo = nodo[A_MODE] & 0o7777
            if texto.startswith("-"):
                bits = _modo_de_perm(texto[1:], modo)
                return modo & bits == bits
            if texto.startswith("/"):
                bits = _modo_de_perm(texto[1:], modo)
                return bits == 0 or bool(modo & bits)
            return modo == _modo_de_perm(texto, modo)
        if t == "-user":
            return str(nodo[A_UID]) == n[1] or self._nombre_uid(nodo[A_UID]) == n[1]
        if t == "-group":
            return str(nodo[A_GID]) == n[1] or self._nombre_gid(nodo[A_GID]) == n[1]
        if t == "-uid":
            return str(nodo[A_UID]) == n[1]
        if t == "-gid":
            return str(nodo[A_GID]) == n[1]
        if t == "-size":
            return self._tamano(nodo[A_SIZE], n[1])
        if t in ("-mtime", "-atime", "-ctime"):
            dias = int((self.ahora - float(nodo[A_CTIME] or 0)) // 86400)
            return self._comparar(dias, n[1])
        if t in ("-mmin", "-amin", "-cmin"):
            minutos = int((self.ahora - float(nodo[A_CTIME] or 0)) // 60)
            return self._comparar(minutos, n[1])
        if t == "-newer":
            return False
        if t == "-empty":
            if self.fs.isdir(ruta):
                try:
                    return not [x for x in self.fs.listdir(ruta) if x not in (".", "..")]
                except Exception:  # noqa: BLE001
                    return False
            return nodo[A_SIZE] == 0
        if t in ("-readable", "-writable", "-executable"):
            return True
        if t in ("-nouser", "-nogroup", "-links", "-inum", "-fstype", "-lname"):
            return False
        if t == "-prune":
            self._podar = True
            return True
        if t == "-print":
            self.salida.append(mostrado + "\n")
            return True
        if t == "-print0":
            self.salida.append(mostrado + "\0")
            return True
        if t == "-ls":
            self.salida.append(f"{self.imprimidos:>7} {nodo[A_SIZE] // 1024 + 1:>4} {self._modo_ls(nodo)} {self._nombre_uid(nodo[A_UID]):<8} {self._nombre_gid(nodo[A_GID]):<8} {nodo[A_SIZE]:>8} Jan  1  2026 {mostrado}\n")
            return True
        if t == "-quit":
            self.parar = True
            return True
        if t == "-delete":
            self.salida.append(f"__SD_RM__ {shlex.quote(ruta)}\n")
            return True
        if t == "exec":
            orden, mas = n[1], n[2]
            if mas:
                self.a_ejecutar.append(("+", orden, mostrado))  # type: ignore[arg-type]
            else:
                linea = " ".join(shlex.quote(mostrado if a == "{}" else a.replace("{}", mostrado)) for a in orden)
                self.salida.append(f"__SD_CMD__ {linea}\n")
            return True
        return False

    def _nombre_uid(self, uid: int) -> str:
        return {0: "root"}.get(uid, str(uid))

    def _nombre_gid(self, gid: int) -> str:
        return {0: "root"}.get(gid, str(gid))

    @staticmethod
    def _comparar(valor: int, texto: str) -> bool:
        try:
            if texto.startswith("+"):
                return valor > int(texto[1:])
            if texto.startswith("-"):
                return valor < int(texto[1:])
            return valor == int(texto)
        except ValueError:
            return False

    @staticmethod
    def _tamano(bytes_: int, texto: str) -> bool:
        m = re.fullmatch(r"([+-]?)(\d+)([bcwkKMGT]?)", texto)
        if not m:
            return False
        signo, n, unidad = m.groups()
        mult = {"": 512, "b": 512, "c": 1, "w": 2, "k": 1024, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}[unidad]
        bloques = -(-bytes_ // mult) if bytes_ else 0
        n_ = int(n)
        return bloques > n_ if signo == "+" else bloques < n_ if signo == "-" else bloques == n_

    @staticmethod
    def _modo_ls(nodo: Any) -> str:
        modo = nodo[A_MODE]
        tipo = "d" if nodo[A_TYPE] == T_DIR else "l" if nodo[A_TYPE] == T_LINK else "-"
        s = ""
        for i, ch in enumerate("rwxrwxrwx"):
            s += ch if modo & (0o400 >> i) else "-"
        return tipo + s

    # -- salida: lo que imprime y lo que ejecuta, en orden ------------------------

    def terminar(self) -> None:
        pendientes = [x for x in self.a_ejecutar]
        lineas: list[str] = []
        for trozo in self.salida:
            lineas.append(trozo)
        if not pendientes and not any(t.startswith(("__SD_CMD__", "__SD_RM__")) for t in lineas):
            self.write("".join(lineas))
            self.exit(self.estado)
            return
        # Con -exec: se arma un guion de la shell simulada con todo en orden.
        guion: list[str] = []
        for t in lineas:
            if t.startswith("__SD_CMD__ "):
                guion.append(t[len("__SD_CMD__ ") :].rstrip("\n"))
            elif t.startswith("__SD_RM__ "):
                guion.append("rm -rf " + t[len("__SD_RM__ ") :].rstrip("\n"))
            else:
                guion.append("printf '%s' " + shlex.quote(t))
        for _, orden, mostrado in pendientes:
            pass
        agrupados: dict[tuple[str, ...], list[str]] = {}
        for _, orden, mostrado in pendientes:
            agrupados.setdefault(tuple(orden), []).append(mostrado)
        for orden, nombres in agrupados.items():
            resto = [a for a in orden[:-1]]
            guion.append(" ".join(shlex.quote(a) for a in resto) + " " + " ".join(shlex.quote(n) for n in nombres))
        self.ejecutar_en_la_shell("\n".join(guion))

    def ejecutar_en_la_shell(self, guion: str) -> None:
        from cowrie.shell.honeypot import HoneyPotShell

        shell = HoneyPotShell(self.protocol, interactive=False)
        shell.cwd = self.cwd
        shell.user = dict(self.user)
        shell.environ.update(self.environ)
        self.protocol.cmdstack.append(shell)
        shell.lineReceived(guion)
        self.exit_code = shell.last_exit_code or self.estado
        self.exit()


commands["/bin/find"] = Command_find
commands["/usr/bin/find"] = Command_find
commands["find"] = Command_find

# ---- tee --------------------------------------------------------------------------


class Command_tee(_tee.Command_tee):
    """tee que guarda lo que recibe: «cat fichero» lo devuelve después."""

    def start(self) -> None:
        self._sd_previo: dict[str, bytes] = {}
        if "-a" in self.args or "--append" in self.args:
            for a in self.args:
                if a.startswith("-"):
                    continue
                ruta = self.fs.resolve_path(a, self.cwd)
                try:
                    if self.fs.isfile(ruta):
                        self._sd_previo[ruta] = self.fs.file_contents(ruta)
                except Exception:  # noqa: BLE001
                    pass
        super().start()

    def _sd_respaldar(self) -> None:
        if hasattr(self, "_sd_real"):
            return
        self._sd_real: dict[str, str] = {}
        for destino in self.teeFiles:
            real = temp_download_path("redir")
            with open(real, "wb") as f:
                f.write(self._sd_previo.get(destino, b""))
            self.fs.update_realfile(self.fs.getfile(destino), real)
            redir = getattr(self.protocol.terminal, "redirFiles", None)
            if redir is not None:
                redir.add((real, destino))
            self._sd_real[destino] = real

    def write_to_file(self, data: bytes) -> None:
        self._sd_respaldar()
        for real in self._sd_real.values():
            with open(real, "ab") as f:
                f.write(data)
        super().write_to_file(data)
        for destino in self._sd_real:
            total = len(self._sd_previo.get(destino, b"")) + self.writtenBytes
            self.fs.update_size(destino, total)


commands["/usr/bin/tee"] = Command_tee
commands["/bin/tee"] = Command_tee
commands["tee"] = Command_tee

# ---- python3 ----------------------------------------------------------------------


def _version_python(cmd: HoneyPotCommand) -> str:
    try:
        so = cmd.fs.file_contents("/etc/os-release").decode("utf8", "replace")
    except Exception:  # noqa: BLE001
        so = ""
    return "3.10.12" if "Ubuntu" in so else "3.11.2"


def _literal(nodo: ast.AST) -> Any:
    """Un literal o una cuenta con literales (1+1, 'a'*3, 2**8): sin ejecutar nada."""
    try:
        if isinstance(nodo, ast.BinOp) and isinstance(nodo.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)):
            a, b = _literal(nodo.left), _literal(nodo.right)
            if isinstance(nodo.op, ast.Pow) and (not isinstance(b, int) or abs(b) > 64 or not isinstance(a, (int, float))):
                raise ValueError
            # No expandir colecciones anidadas ni formatos de ancho arbitrario.
            if isinstance(a, (list, tuple, dict, set)) or isinstance(b, (list, tuple, dict, set)):
                raise ValueError
            if isinstance(nodo.op, ast.Mod) and isinstance(a, (str, bytes)):
                raise ValueError
            if isinstance(nodo.op, ast.Mult):
                for texto, veces in ((a, b), (b, a)):
                    if isinstance(texto, (str, bytes)) and isinstance(veces, int) and len(texto) * veces > 10_000:
                        raise ValueError
            op = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**"}[type(nodo.op)]
            import operator

            valor = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv, "//": operator.floordiv, "%": operator.mod, "**": operator.pow}[op](a, b)
        else:
            valor = ast.literal_eval(nodo)
        if isinstance(valor, int) and valor.bit_length() > 4096:
            raise ValueError
        if isinstance(valor, (str, bytes)) and len(valor) > 10_000:
            raise ValueError
        return valor
    except (ValueError, SyntaxError, TypeError, ZeroDivisionError, OverflowError):
        raise ValueError from None


def _texto_py(v: Any) -> str:
    return v if isinstance(v, str) else repr(v) if not isinstance(v, (int, float, bool, type(None))) else str(v)


def _evaluar(codigo: str) -> tuple[str, list[str], str | None]:
    """Lo que se reconoce de un programa de Python sin ejecutarlo: lo que
    imprime con print() de literales y las órdenes de la shell que lanza
    (os.system, pty.spawn, subprocess…). Devuelve (salida, órdenes, error)."""
    try:
        if len(codigo) > 65_536:
            return "", [], None
        arbol = ast.parse(codigo)
        # Los nodos ya están acotados por los 64 KB del código; lo que se limita es la
        # profundidad, para que las funciones recursivas de abajo no se pasen de la pila.
        pendientes = [(arbol, 0)]
        while pendientes:
            nodo, profundidad = pendientes.pop()
            if profundidad > 48:
                return "", [], None
            pendientes.extend((hijo, profundidad + 1) for hijo in ast.iter_child_nodes(nodo))
    except (RecursionError, ValueError):
        return "", [], None
    except SyntaxError as err:
        linea = (err.text or codigo).rstrip("\n")
        return "", [], (
            "  File \"<string>\", line %d\n    %s\nSyntaxError: %s\n" % (err.lineno or 1, linea.strip(), err.msg or "invalid syntax")
        )
    salida: list[str] = []
    ordenes: list[str] = []

    def nombre(f: ast.AST) -> str:
        if isinstance(f, ast.Attribute):
            return nombre(f.value) + "." + f.attr
        if isinstance(f, ast.Name):
            return f.id
        return ""

    for nodo in ast.walk(arbol):
        if not isinstance(nodo, ast.Call):
            continue
        n = nombre(nodo.func)
        try:
            if n == "print" and not nodo.keywords:
                salida.append(" ".join(_texto_py(_literal(a)) for a in nodo.args) + "\n")
            elif n in ("os.system", "os.popen", "pty.spawn", "os.execv", "os.execl") and nodo.args:
                v = _literal(nodo.args[0])
                if isinstance(v, str):
                    ordenes.append(v)
            elif n.startswith("subprocess.") and nodo.args:
                v = _literal(nodo.args[0])
                ordenes.append(v if isinstance(v, str) else " ".join(shlex.quote(str(x)) for x in v))
        except (ValueError, TypeError):
            continue
    return "".join(salida), ordenes, None


class Command_python3(HoneyPotCommand):
    consumes_stdin = True

    def start(self) -> None:
        self.interactivo = False
        self.programa = ""
        args = list(self.args)
        version = _version_python(self)
        while args and args[0].startswith("-") and args[0] not in ("-", "-c", "-m"):
            a = args.pop(0)
            if a in ("-V", "--version"):
                self.write(f"Python {version}\n")
                self.exit()
                return
            if a in ("-h", "--help"):
                self.write("usage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\n")
                self.exit()
                return
        if args and args[0] == "-c":
            if len(args) < 2:
                self.errorWrite("Argument expected for the -c option\n")
                self.errorWrite("usage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\n")
                self.exit(2)
                return
            self.correr(args[1])
            return
        if args and args[0] == "-m":
            # Un módulo (http.server, pip…): nada que enseñar.
            self.exit()
            return
        if args and args[0] != "-":
            ruta = self.fs.resolve_path(args[0], self.cwd)
            if not self.fs.exists(ruta):
                self.errorWrite(f"python3: can't open file '{ruta}': [Errno 2] No such file or directory\n")
                self.exit(2)
                return
            try:
                self.correr(self.fs.file_contents(ruta)[:65_537].decode("utf8", "replace"))
            except Exception:  # noqa: BLE001
                self.exit()
            return
        if self.input_data is not None:
            self.correr(self.input_data.decode("utf8", "replace"))
            return
        self.interactivo = True
        self.buffer = ""
        self.write(
            f"Python {version} (main, Nov  1 2026, 10:00:00) [GCC 12.2.0] on linux\n"
            'Type "help", "copyright", "credits" or "license" for more information.\n>>> '
        )

    def correr(self, codigo: str) -> None:
        salida, ordenes, error = _evaluar(codigo)
        if salida:
            self.write(salida)
        if error:
            self.errorWrite("Traceback (most recent call last):\n" + error if "SyntaxError" not in error else error)
            self.exit(1)
            return
        if ordenes:
            from cowrie.shell.honeypot import HoneyPotShell

            shell = HoneyPotShell(self.protocol, interactive=False)
            shell.cwd = self.cwd
            shell.user = dict(self.user)
            shell.environ.update(self.environ)
            self.protocol.cmdstack.append(shell)
            shell.lineReceived("\n".join(ordenes))
            self.exit_code = shell.last_exit_code
        self.exit()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="python3",
            input=line,
        )
        if not self.interactivo:
            return
        if line.strip() in ("exit()", "quit()"):
            self.exit()
            return
        salida, ordenes, error = _evaluar(line)
        if salida:
            self.write(salida)
        if error:
            self.write("  File \"<stdin>\", line 1\n" + error.split("\n", 1)[1])
        self.write(">>> ")

    def eofReceived(self) -> None:
        if self.interactivo:
            self.write("\n")
        self.exit()


commands["/usr/bin/python3"] = Command_python3
commands["/bin/python3"] = Command_python3
commands["python3"] = Command_python3

# ---- which ------------------------------------------------------------------------


class Command_which(HoneyPotCommand):
    """which de verdad: la primera coincidencia del PATH (con -a, todas). Cowrie
    imprimía /usr/bin/x y /bin/x, algo que un Debian con /bin enlazado no hace."""

    resolve_args = False

    def call(self) -> None:
        todas = "-a" in self.args
        nombres = [a for a in self.args if not a.startswith("-")]
        if not nombres or "PATH" not in self.environ:
            return
        for f in nombres:
            hallado = False
            vistos: set[str] = set()
            for ruta in self.environ["PATH"].split(":"):
                resuelta = self.fs.resolve_path(f, ruta)
                if self.fs.exists(resuelta) and not self.fs.isdir(resuelta):
                    destino = posixpath.realpath(resuelta) if resuelta.startswith("/bin/") else resuelta
                    if destino.replace("/bin/", "/usr/bin/", 1) in vistos or resuelta.replace("/bin/", "/usr/bin/", 1) in vistos:
                        continue
                    vistos.add(resuelta)
                    self.write(f"{ruta}/{f}\n")
                    hallado = True
                    if not todas:
                        break
            if not hallado:
                self.exit_code = 1


commands["which"] = Command_which
commands["/usr/bin/which"] = Command_which
commands["/bin/which"] = Command_which
