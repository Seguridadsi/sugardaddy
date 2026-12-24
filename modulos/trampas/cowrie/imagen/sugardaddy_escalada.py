# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — dejar actuar: la subida de privilegios «sale bien».
#
# Quien entra en el Cowrie con un usuario normal (admin, ubuntu, el usuario de la
# semilla…) busca hacerse root. En vez de cortarle, el sistema simulado le deja
# los caminos de siempre, y que funcionen, para ver qué hace después como root:
#
#   * sudo -l enseña una regla mal puesta: cualquiera puede lanzar como root,
#     sin contraseña, un binario con escape conocido (find, tar, awk o env, según
#     la semilla). Usarla con su escape de GTFOBins da una shell de root.
#   * su pide la contraseña de root y solo entra con la que el sistema deja ver
#     en el .bash_history del usuario de la semilla (contraseña reutilizada).
#   * sudo a cualquier otra cosa pide la contraseña del usuario y falla.
#   * Un exploit de escalada conocido (PwnKit, Dirty Pipe, Baron Samedit…) que el
#     atacante suba, escriba o compile, al ejecutarlo da una shell de root.
#   * pkexec existe, en su versión vulnerable, y sin el exploit dice que no.
#
# Cada paso es un evento cowrie.sugardaddy.escalada (tecnica, resultado y, si
# tecleó una contraseña, password). La «shell de root» es la de Cowrie con otro
# usuario: nada se ejecuta de verdad.
#
# preparar.sh lo copia a src/cowrie/commands/sd_escalada.py y parche.py lo añade
# al final de command_modules (sus órdenes pisan sudo, su y pkexec) y engancha
# exploit_conocido() en la ejecución de ficheros (protocol.scriptcmd).
# Interruptor: [honeypot] sd_dejar_actuar (COWRIE_HONEYPOT_SD_DEJAR_ACTUAR); solo
# «no» lo quita y deja sudo y su como los trae Cowrie.

from __future__ import annotations

import os
import re
import shlex
from typing import Any

from cowrie.commands import su as _su
from cowrie.commands import sudo as _sudo
from cowrie.core import sugardaddy_fs as sdfs
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

EVENTO = "cowrie.sugardaddy.escalada"
ROOT = {"uid": 0, "gid": 0, "username": "root", "home": "/root", "shell": "/bin/bash"}
PATH_ROOT = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
INTENTOS = 3


def dejar_actuar() -> bool:
    """Si esta instancia deja actuar. Solo «no» lo quita."""
    try:
        from cowrie.core.config import CowrieConfig

        v = CowrieConfig.get("honeypot", "sd_dejar_actuar", fallback="si")
    except Exception:  # noqa: BLE001
        v = os.environ.get("COWRIE_HONEYPOT_SD_DEJAR_ACTUAR", "si")
    return str(v).strip().lower() != "no"


def apuntar(cmd: HoneyPotCommand, tecnica: str, resultado: str, **campos: Any) -> None:
    usuario = cmd.user.get("username", "")
    # El nombre del evento, literal: Cowrie comprueba que todo lo que se emite
    # está en su registro (core/eventids.py, lo añade parche.py).
    cmd.protocol.events.dispatch(
        "cowrie.sugardaddy.escalada",
        "privilege escalation by %(usuario_shell)s: %(tecnica)s -> %(resultado)s",
        tecnica=tecnica,
        resultado=resultado,
        usuario_shell=usuario,
        **campos,
    )


def _shell_honeypot():
    from cowrie.shell.honeypot import HoneyPotShell

    return HoneyPotShell


def shell_root(cmd: HoneyPotCommand) -> None:
    """Deja al atacante en una shell interactiva de root (como un su sin
    contraseña): misma carpeta y entorno, otro usuario y el prompt con #."""
    shell = _shell_honeypot()(cmd.protocol, interactive=True)
    shell.user = dict(ROOT)
    shell.cwd = cmd.cwd
    shell.environ["USER"] = "root"
    shell.environ["LOGNAME"] = "root"
    shell.environ["HOME"] = "/root"
    shell.environ["PATH"] = PATH_ROOT
    cmd.protocol.cmdstack.append(shell)
    if cmd in cmd.protocol.cmdstack:
        cmd.protocol.cmdstack.remove(cmd)
    shell.showPrompt()


def como_root(cmd: HoneyPotCommand, linea: str) -> None:
    """Ejecuta una línea como root (sudo con una orden, sh -c tras un escape)."""
    shell = _shell_honeypot()(cmd.protocol, interactive=False)
    shell.user = dict(ROOT)
    shell.environ["USER"] = "root"
    shell.environ["LOGNAME"] = "root"
    shell.environ["HOME"] = "/root"
    shell.environ["PATH"] = PATH_ROOT
    cmd.protocol.cmdstack.append(shell)
    shell.lineReceived(linea)
    cmd.exit_code = shell.last_exit_code
    cmd.exit()


# ---- La regla de sudo mal puesta ---------------------------------------------

# Binarios con escape de GTFOBins que Cowrie sabe simular (existen en el árbol).
BINARIOS_SUDO = ["find", "tar", "awk", "env"]


def binario_sudo() -> str:
    return sdfs._elegir(sdfs.semilla(), b"sudo-nopasswd", BINARIOS_SUDO)


def lista_sudo(usuario: str, equipo: str) -> str:
    b = binario_sudo()
    return (
        f"Matching Defaults entries for {usuario} on {equipo}:\n"
        "    env_reset, mail_badpass,\n"
        "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin,\n"
        "    use_pty\n\n"
        f"User {usuario} may run the following commands on {equipo}:\n"
        f"    (root) NOPASSWD: /usr/bin/{b}\n"
    )


_SHELLS = {"sh", "bash", "dash", "/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash"}
_RE_SYSTEM = re.compile(r"system\(\s*[\"']([^\"']+)[\"']\s*\)")
_RE_TAR = re.compile(r"--checkpoint-action=exec=(.+)")


def escape_gtfobins(binario: str, args: list[str]) -> tuple[bool, str | None]:
    """Si los argumentos usan el escape conocido del binario. Devuelve (escape,
    orden): orden es lo que corre como root (None = una shell interactiva)."""

    def tras_shell(resto: list[str]) -> str | None:
        # sh -c 'orden' -> la orden; sh a secas o sh -p -> shell interactiva.
        for i, a in enumerate(resto):
            if a == "-c" and i + 1 < len(resto):
                return resto[i + 1]
        return None

    if binario == "find":
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok") and i + 1 < len(args) and args[i + 1] in _SHELLS:
                resto = [x for x in args[i + 2 :] if x not in (";", "\\;", "+")]
                return True, tras_shell(resto)
    elif binario == "tar":
        for a in args:
            m = _RE_TAR.search(a)
            if m:
                orden = m.group(1).strip("'\"")
                partes = orden.split()
                if partes and partes[0] in _SHELLS:
                    return True, tras_shell(partes[1:])
                return True, orden
    elif binario == "awk":
        m = _RE_SYSTEM.search(" ".join(args))
        if m:
            orden = m.group(1)
            partes = orden.split()
            if partes and partes[0] in _SHELLS:
                return True, tras_shell(partes[1:])
            return True, orden
    elif binario == "env":
        # Solo las opciones y asignaciones del principio son de env: lo que
        # sigue es la orden con sus argumentos (el -c de sh -c incluido).
        i = 0
        while i < len(args) and ("=" in args[i] or args[i].startswith("-")):
            i += 1
        resto = args[i:]
        if resto and resto[0] in _SHELLS:
            return True, tras_shell(resto[1:])
        if resto:
            return True, " ".join(shlex.quote(x) for x in resto)
    return False, None


class Command_sudo(_sudo.Command_sudo):
    """sudo con la regla mal puesta. Root lo usa como siempre."""

    def start(self) -> None:
        if self.user.get("uid") == 0 and self.args and self.args[0] in ("-l", "-ll", "--list"):
            # root puede todo: así lo cuenta un sudo de verdad (Cowrie lo dejaba mudo).
            equipo = self.protocol.hostname
            self.write(
                f"Matching Defaults entries for root on {equipo}:\n"
                "    env_reset, mail_badpass,\n"
                "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin,\n"
                "    use_pty\n\n"
                f"User root may run the following commands on {equipo}:\n"
                "    (ALL : ALL) ALL\n"
            )
            self.exit()
            return
        if not dejar_actuar() or self.user.get("uid") == 0:
            super().start()
            return
        args = list(self.args)
        if not args or args[0] in ("-h", "--help", "-V", "--version"):
            super().start()
            return
        usuario = self.user.get("username", "user")
        equipo = self.protocol.hostname
        if args[0] in ("-l", "-ll", "--list"):
            apuntar(self, "sudo-list", "listed", input=" ".join(args))
            self.write(lista_sudo(usuario, equipo))
            self.exit()
            return
        no_interactivo = False
        while args and args[0].startswith("-") and args[0] not in ("-i", "-s"):
            if args[0] in ("-u", "-g") and len(args) > 1:
                args = args[2:]
                continue
            if "n" in args[0]:
                no_interactivo = True
            args = args[1:]
        b = binario_sudo()
        if args and args[0] in (b, f"/usr/bin/{b}", f"/bin/{b}"):
            escape, orden = escape_gtfobins(b, args[1:])
            if escape:
                apuntar(self, "sudo-gtfobins", "root", input=" ".join(self.args), filename=f"/usr/bin/{b}")
                if orden is None:
                    shell_root(self)
                else:
                    como_root(self, orden)
                return
            # La regla vale para el binario a secas: corre como root.
            apuntar(self, "sudo-nopasswd", "root", input=" ".join(self.args), filename=f"/usr/bin/{b}")
            como_root(self, " ".join(shlex.quote(a) for a in args))
            return
        # Cualquier otra cosa pide la contraseña del usuario, que no vale.
        self._sd_orden = " ".join(self.args)
        self._sd_intentos = 0
        if no_interactivo:
            apuntar(self, "sudo-password", "denied", input=self._sd_orden)
            self.errorWrite("sudo: a password is required\n")
            self.exit_code = 1
            self.exit()
            return
        self.protocol.password_input = True
        self.write(f"[sudo] password for {usuario}: ")

    def lineReceived(self, line: str) -> None:
        if not hasattr(self, "_sd_intentos"):
            super().lineReceived(line)
            return
        self.protocol.terminal.write(b"\n")
        self._sd_intentos += 1
        apuntar(self, "sudo-password", "denied", input=self._sd_orden, password=line.strip())
        if self._sd_intentos < INTENTOS:
            self.write("Sorry, try again.\n")
            self.write(f"[sudo] password for {self.user.get('username', 'user')}: ")
            return
        self.protocol.password_input = False
        self.errorWrite(f"sudo: {INTENTOS} incorrect password attempts\n")
        self.exit_code = 1
        self.exit()


# ---- su con la contraseña reutilizada ----------------------------------------


class Command_su(_su.Command_su):
    """su pide la contraseña de verdad: solo entra a root con la del
    .bash_history (y a otro usuario, como Cowrie, con cualquiera)."""

    def lineReceived(self, line: str) -> None:
        if not dejar_actuar():
            super().lineReceived(line)
            return
        self.protocol.password_input = False
        self.protocol.terminal.write(b"\n")
        destino = self._su_state["pwentry"]["pw_name"]
        clave = line.strip()
        if destino == "root":
            if clave == sdfs.clave_root():
                apuntar(self, "su-password", "root", password=clave)
                self.switch_user()
                return
            apuntar(self, "su-password", "denied", password=clave)
            self.errorWrite("su: Authentication failure\n")
            self.exit_code = 1
            self.exit()
            return
        apuntar(self, "su-password", destino, password=clave)
        self.switch_user()


# ---- pkexec y los exploits conocidos -----------------------------------------


class Command_pkexec(HoneyPotCommand):
    def call(self) -> None:
        if self.args and self.args[0] == "--version":
            self.write("pkexec version 0.105\n")
            return
        apuntar(self, "pkexec", "denied", input=" ".join(self.args))
        self.errorWrite(
            "Error executing command as another user: Not authorized\n\n"
            "This incident has been reported.\n"
        )
        self.exit_code = 127


# Nombres y contenido de los exploits de escalada más usados en Linux.
_EXPLOITS = [
    ("pwnkit", re.compile(rb"(?i)pwnkit|cve-2021-4034|GCONV_PATH")),
    ("dirtypipe", re.compile(rb"(?i)dirty.?pipe|cve-2022-0847|splice\(")),
    ("baron-samedit", re.compile(rb"(?i)cve-2021-3156|sudoedit.*-s|baron.?samedit")),
    ("dirtycow", re.compile(rb"(?i)dirty.?c0?ow|cve-2016-5195|/proc/self/mem")),
    ("overlayfs", re.compile(rb"(?i)cve-2021-3493|cve-2023-2640|cve-2023-32629|gameoverlay")),
    ("looney-tunables", re.compile(rb"(?i)cve-2023-4911|GLIBC_TUNABLES")),
    ("nf-tables", re.compile(rb"(?i)cve-2024-1086|nf_tables")),
]


def exploit_conocido(cmd: HoneyPotCommand, path: str, name: str) -> bool:
    """Al ejecutar un fichero: si es un exploit de escalada conocido (por nombre
    o por contenido) y quien lo lanza no es root, «funciona». Devuelve True si se
    encargó."""
    try:
        if not dejar_actuar() or cmd.user.get("uid") == 0:
            return False
        try:
            contenido = cmd.fs.file_contents(path)[: 1 << 20]
        except Exception:  # noqa: BLE001
            contenido = b""
        nombre = path.rsplit("/", 1)[-1].encode("utf-8", "replace")
        for tecnica, patron in _EXPLOITS:
            if patron.search(nombre) or patron.search(contenido):
                apuntar(cmd, "exploit-" + tecnica, "root", filename=path, input=name)
                shell_root(cmd)
                return True
    except Exception:  # noqa: BLE001
        return False
    return False


if dejar_actuar():
    for _n in ("sudo", "/usr/bin/sudo"):
        commands[_n] = Command_sudo
    for _n in ("su", "/bin/su", "/usr/bin/su"):
        commands[_n] = Command_su
    for _n in ("pkexec", "/usr/bin/pkexec"):
        commands[_n] = Command_pkexec
