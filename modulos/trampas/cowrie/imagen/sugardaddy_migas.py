# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — secretos marcados y migas en Cowrie (ideas 1 y 5
# de las de aitarpit). preparar.sh lo copia a src/cowrie/core/sugardaddy_migas.py.
#
# Marca: lo mismo que la pieza en Go (modulos/trampas/*/imagen/fuente/
# marca_nodo.go) y que la consola (apps/consola/src/lib/server/
# marca-secretos.ts), con los mismos vectores. La clave de la trampa llega en
# ${sd.marca} (COWRIE_HONEYPOT_SD_MARCA). El sistema de ficheros de Cowrie es
# uno por proceso, no por sesión: la marca no lleva a quién se dio, sino un
# visitante fijo («fs»). Si reaparece en otra trampa, la consola sabe que
# salió de este Cowrie (no a qué dirección).
#
# Migas: las demás trampas del sensor (${sd.migas}, COWRIE_HONEYPOT_SD_MIGAS,
# «modulo,direccion,puerto;…»), nombradas en el .bash_history y en
# ~/.ssh/config con un acceso temporal «Tmp-» + 32 hex. Cowrie acepta ese
# acceso (core/auth.py, punto 13 del parche), venga de la trampa que venga.
#
# Solo biblioteca estándar; nunca revienta el honeypot.

from __future__ import annotations

import functools
import hashlib
import hmac
import ipaddress
import os
import re

VISITANTE_FS = "fs"
PREFIJO_TMP = "Tmp-"
_RE_TMP = re.compile(r"^Tmp-[0-9a-f]{32}$")
_RE_MODULO = re.compile(r"^[a-z0-9-]{1,40}$")
MAX_MIGAS = 12

# Cómo se nombra cada clase de trampa, con qué usuario y de qué forma (como
# papelesMiga en migas_nodo.go).
PAPELES = {
    "cowrie": ("jump", "deploy", "ssh"),
    "retencion-ssh": ("bastion", "deploy", "ssh"),
    "telnet-red": ("core-sw", "admin", "telnet"),
    "smb": ("files", "svc-backup", "smb"),
    "ftp": ("ftp-drop", "ftpuser", "ftp"),
    "mysql": ("billing-db", "svc_report", "mysql"),
    "postgresql": ("analytics-db", "svc_report", "psql"),
    "git": ("git", "deploy", "web"),
    "webdav": ("docs", "svc-docs", "web"),
    "login-web": ("intranet", "admin", "web"),
    "nas": ("nas", "admin", "web"),
    "web-vulnerable": ("portal", "admin", "web"),
}


def _conf(clave: str, env: str) -> str:
    try:
        from cowrie.core.config import CowrieConfig

        return str(CowrieConfig.get("honeypot", clave, fallback="")).strip()
    except Exception:
        return os.environ.get(env, "").strip()


@functools.cache
def clave_marca() -> bytes | None:
    v = _conf("sd_marca", "COWRIE_HONEYPOT_SD_MARCA")
    try:
        k = bytes.fromhex(v)
    except ValueError:
        return None
    return k if len(k) == 32 else None


def visitante_marca(ip: str) -> str:
    t = ip.strip()
    try:
        a = ipaddress.ip_address(t)
    except ValueError:
        return t
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.IPv6Network(f"{t}/64", strict=False).network_address) + "/64"
    return str(a)


def _h(k: bytes, etiqueta: str, *partes: bytes) -> bytes:
    m = hmac.new(k, b"sd-marca/1/" + etiqueta.encode(), hashlib.sha256)
    for p in partes:
        m.update(b"\x00")
        m.update(p)
    return m.digest()


def marcar(k: bytes, ip: str, uso: str) -> str:
    vis = visitante_marca(ip).encode()
    p = _h(k, "visitante", vis)[:4] + _h(k, "nonce", vis, uso.encode())[:4]
    mac = _h(k, "mac", p)[:8]
    velo = _h(k, "velo", mac)[:8]
    return (bytes(a ^ b for a, b in zip(p, velo)) + mac).hex()


def es_marca(k: bytes, m: str) -> bool:
    if len(m) != 32 or not re.fullmatch(r"[0-9a-f]{32}", m):
        return False
    b = bytes.fromhex(m)
    velo = _h(k, "velo", b[8:])[:8]
    p = bytes(a ^ c for a, c in zip(b[:8], velo))
    return hmac.compare_digest(b[8:], _h(k, "mac", p)[:8])


def es_acceso_tmp(clave: str | bytes) -> bool:
    if isinstance(clave, bytes):
        try:
            clave = clave.decode("ascii")
        except UnicodeDecodeError:
            return False
    return bool(_RE_TMP.match(clave))


def leer_migas(v: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for p in v.strip().split(";"):
        c = p.split(",")
        if len(c) != 3 or len(out) >= MAX_MIGAS or not _RE_MODULO.match(c[0]):
            continue
        try:
            ipaddress.ip_address(c[1])
            n = int(c[2])
        except ValueError:
            continue
        if 1 <= n <= 65535:
            out.append((c[0], c[1], n))
    return out


@functools.cache
def migas() -> list[tuple[str, str, int]]:
    return leer_migas(_conf("sd_migas", "COWRIE_HONEYPOT_SD_MIGAS"))


def acceso_miga(m: tuple[str, str, int], semilla: bytes) -> str:
    """El acceso temporal a un equipo: marca del nodo o, sin clave, HMAC de la semilla."""
    hp = f"[{m[1]}]:{m[2]}" if ":" in m[1] else f"{m[1]}:{m[2]}"
    uso = f"miga\x00{m[0]}\x00{hp}"
    k = clave_marca()
    if k:
        return PREFIJO_TMP + marcar(k, VISITANTE_FS, uso)
    return PREFIJO_TMP + hmac.new(semilla, b"miga\x00" + uso.encode(), hashlib.sha256).hexdigest()[:32]


def _papel(modulo: str) -> tuple[str, str, str]:
    return PAPELES.get(modulo, ("svc", "admin", "web"))


def lineas_historial(semilla: bytes) -> str:
    """Las órdenes del .bash_history que saltan a las demás trampas."""
    out = []
    for m in migas():
        nombre, u, forma = _papel(m[0])
        k = acceso_miga(m, semilla)
        if forma == "ssh":
            out.append(f"sshpass -p '{k}' ssh -p {m[2]} {u}@{m[1]}")
        elif forma == "telnet":
            out.append(f"telnet {m[1]} {m[2]}")
        elif forma == "smb":
            out.append(f"smbclient //{m[1]}/backup -p {m[2]} -U {u}%'{k}'")
        elif forma == "ftp":
            out.append(f"curl -s ftp://{u}:'{k}'@{m[1]}:{m[2]}/")
        elif forma == "mysql":
            out.append(f"mysql -u {u} -p'{k}' -h {m[1]} -P {m[2]}")
        elif forma == "psql":
            out.append(f"PGPASSWORD='{k}' psql -h {m[1]} -p {m[2]} -U {u}")
        else:
            out.append(f"curl -s -u {u}:'{k}' http://{m[1]}:{m[2]}/")
    return "".join(x + "\n" for x in out)


def ssh_config(semilla: bytes) -> bytes:
    """El ~/.ssh/config con los equipos SSH de las migas (el acceso, en un comentario)."""
    b = ""
    for i, m in enumerate(x for x in migas() if _papel(x[0])[2] == "ssh"):
        nombre, u, _ = _papel(m[0])
        b += (
            f"# migration INFRA-412, temp password {acceso_miga(m, semilla)}\n"
            f"Host {nombre}-{i + 1:02d}\n    HostName {m[1]}\n    Port {m[2]}\n    User {u}\n\n"
        )
    return b.encode("ascii")


def token_agents_md() -> str:
    """El token del AGENTS.md, marcado con la clave del nodo; vacío sin ella."""
    k = clave_marca()
    return "sdt_" + marcar(k, VISITANTE_FS, "cowrie\x00agents-md") if k else ""


def reiniciar() -> None:
    clave_marca.cache_clear()
    migas.cache_clear()
