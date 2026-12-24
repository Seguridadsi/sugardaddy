# SPDX-License-Identifier: AGPL-3.0-only
# Sugardaddy (SeguridadSI) — dejar actuar, idea 5: la joya al final.
#
# Al fondo del sistema simulado hay lo que de verdad busca quien entra: copias
# de la base de clientes y las nóminas en /srv/backups (datos inventados, de
# ejemplo). Cada orden que la toca dice en qué va el atacante:
#
#   access        la lee o la copia (cat, head, cp, grep…);
#   staging       la empaqueta para llevársela (tar, zip, gzip, split…);
#   exfiltration  la saca de la máquina (scp, rsync, curl, nc, rclone…), con el
#                 DESTINO: un servidor del atacante, apuntado sin tocarlo;
#   ransomware    la cifra, la borra o deja una nota de rescate (openssl enc,
#                 gpg -c, shred, rm de las copias, «bitcoin», «.onion»…).
#
# Esto último también sin tocar la joya: borrar /var/backups, cifrar en lote o
# escribir una nota de rescate es prepararse para el ransomware, y es el aviso
# más urgente que puede dar la trampa.
#
# Cada orden que encaja es un evento cowrie.sugardaddy.joya (resultado, input,
# destino). No cambia lo que Cowrie contesta. preparar.sh lo copia a
# src/cowrie/shell/sd_joya.py y parche.py llama a revisar() al recibir cada
# línea (shell/honeypot.py). Va con dejar actuar (sugardaddy_fs.dejar_actuar).

from __future__ import annotations

import re
from typing import Any

RUTA = "/srv/backups"
FICHEROS = ("crm_clientes_2026-11.sql", "nominas_2026.csv", "LEEME.txt")

_JOYA = re.compile(r"/srv/backups|crm_clientes|nominas_2026", re.I)

_CIFRA = re.compile(
    r"\bopenssl\s+(enc|aes|des)|\bgpg\b[^|;&]*(-c\b|--symmetric|-e\b|--encrypt)|\bccrypt\b|\b7z\b[^|;&]*-p|\bzip\b[^|;&]*-(e|P)\b",
    re.I,
)
_BORRA = re.compile(r"\b(shred|wipe|srm)\b|\btruncate\s+-s\s*0|\brm\s+(-[a-z]*\s+)*", re.I)
_COPIAS = re.compile(r"/srv/backups|/var/backups|\*\.(bak|sql|gz|tar)\b|\.sql\.gz|/backup", re.I)
_NOTA = re.compile(r"bitcoin|\bbtc\b|monero|\bxmr\b|decrypt|your files|tus archivos|\.onion\b|ransom|rescate", re.I)
_ESCRIBE = re.compile(r"\b(echo|printf|cat\s*<<|tee)\b|>", re.I)
_LOTE = re.compile(r"\bfind\b[^|;&]*-exec|\bxargs\b|\bfor\s+\w+\s+in\b", re.I)
_RENOMBRA = re.compile(r"\bmv\b[^|;&]*\.(locked|enc|crypt|encrypted|crypted|lock)\b", re.I)

_SACA = re.compile(r"\b(scp|rsync|sftp|ftp|lftp|curl|wget|nc|ncat|netcat|socat|rclone|aws|azcopy|gsutil|smbclient|mail|sendmail)\b", re.I)
_EMPAQUETA = re.compile(r"\b(tar|zip|gzip|bzip2|xz|7z|split|base64)\b", re.I)
_LEE = re.compile(r"\b(cat|head|tail|less|more|grep|cp|strings|awk|sed|cut|wc|ls)\b", re.I)

_URL = re.compile(r"(?i)\b((?:https?|ftp|s3|sftp)://[^\s'\"<>|;]+)")
_USUARIO_HOST = re.compile(r"\b[\w.-]+@([\w.-]+\.[\w.-]+|\d{1,3}(?:\.\d{1,3}){3}):")
_HOST_PUERTO = re.compile(r"\b(?:nc|ncat|netcat|telnet)\b[^|;&]*?\s(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)\s+(\d{2,5})\b", re.I)
_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^/\s]+)/(\d+)")


def destino(linea: str) -> str:
    """Adónde intenta llevarse algo (URL, host o host:puerto), o vacío."""
    linea = linea[:2048]
    for patron in (_URL, _USUARIO_HOST):
        m = patron.search(linea)
        if m:
            return m.group(1)[:256]
    for patron in (_HOST_PUERTO, _DEV_TCP):
        m = patron.search(linea)
        if m:
            return f"{m.group(1)}:{m.group(2)}"[:256]
    return ""


def clasificar(linea: str) -> str | None:
    """Qué hace la línea con la joya o contra las copias, o None."""
    if not linea or len(linea) > 65536:
        return None
    joya = bool(_JOYA.search(linea))
    # Ransomware: cifrar, renombrar a .locked, borrar copias o dejar la nota.
    if (_CIFRA.search(linea) and (joya or _LOTE.search(linea) or _COPIAS.search(linea))) or _RENOMBRA.search(linea):
        return "ransomware"
    if _BORRA.search(linea) and _COPIAS.search(linea):
        return "ransomware"
    if _NOTA.search(linea) and _ESCRIBE.search(linea):
        return "ransomware"
    if not joya:
        return None
    if _SACA.search(linea) or _DEV_TCP.search(linea):
        return "exfiltration"
    if _EMPAQUETA.search(linea):
        return "staging"
    if _LEE.search(linea) or "<" in linea:
        return "access"
    return "access"


def revisar(shell: Any, linea: str) -> None:
    """Al recibir una línea: si toca la joya o prepara un ransomware, su evento.
    Nunca rompe la shell."""
    try:
        from cowrie.core.sugardaddy_fs import dejar_actuar

        if not dejar_actuar():
            return
        resultado = clasificar(linea)
        if not resultado:
            return
        shell.protocol.events.dispatch(
            "cowrie.sugardaddy.joya",
            "crown jewel: %(resultado)s",
            resultado=resultado,
            input=linea,
            destino=destino(linea) if resultado in ("exfiltration", "ransomware") else "",
        )
    except Exception:  # noqa: BLE001
        pass


# ---- Los ficheros de la joya (sugardaddy_fs los planta en el árbol) ----------

_NOMBRES = ["Lucia", "Mateo", "Paula", "Hugo", "Irene", "Daniel", "Nerea", "Adrian", "Alba", "Ivan", "Clara", "Mario"]
_APELLIDOS = ["Ortega", "Castro", "Serrano", "Molina", "Delgado", "Ramos", "Vidal", "Iglesias", "Medina", "Cano", "Prieto", "Rubio"]


def _filas(semilla: bytes, n: int) -> list[tuple[str, str, int]]:
    import hashlib

    r = []
    for i in range(n):
        h = hashlib.sha256(semilla + b"\x00joya\x00" + str(i).encode()).digest()
        r.append((_NOMBRES[h[0] % len(_NOMBRES)], _APELLIDOS[h[1] % len(_APELLIDOS)], int.from_bytes(h[2:4], "big")))
    return r


def contenido(nombre: str, semilla: bytes, empresa: str) -> bytes:
    """El contenido de cada fichero de la joya: datos inventados, con pinta real."""
    empresa = empresa or "Empresa"
    if nombre == "LEEME.txt":
        return (
            f"Copias de {empresa} - pendiente subir a la cuenta offsite (ticket IT-2291).\n"
            "No borrar: son las unicas copias del CRM y de nominas hasta que se active la replica.\n"
        ).encode()
    if nombre == "nominas_2026.csv":
        lineas = ["dni,nombre,apellidos,iban,bruto_anual"]
        for i, (n, a, x) in enumerate(_filas(semilla, 24)):
            lineas.append(f"{10000000 + x * 137 % 89999999}X,{n},{a},ES00 0000 0000 00 {x:010d},{22000 + x % 38000}")
        return ("\n".join(lineas) + "\n").encode()
    lineas = [
        "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)",
        "-- Host: localhost    Database: crm",
        "CREATE TABLE `clientes` (`id` int NOT NULL, `nombre` varchar(120), `email` varchar(160), `telefono` varchar(20), `facturacion` decimal(12,2));",
        "INSERT INTO `clientes` VALUES",
    ]
    filas = _filas(semilla, 40)
    for i, (n, a, x) in enumerate(filas):
        fin = ";" if i == len(filas) - 1 else ","
        lineas.append(
            f"({i + 1},'{n} {a}','{n.lower()}.{a.lower()}@example.com','6{x:08d}',{1000 + x % 90000}.00){fin}"
        )
    return ("\n".join(lineas) + "\n").encode()

