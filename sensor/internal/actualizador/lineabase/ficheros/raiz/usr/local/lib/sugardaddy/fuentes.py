#!/usr/bin/python3 -I
# SPDX-License-Identifier: AGPL-3.0-only
"""Configuración desatendida del appliance: la que pone quien crea la VM.

Imprime líneas CLAVE=valor con las claves conocidas (alta, pin, ip, puerta, dns, hora y,
en la edición community, empresa),
mirando en este orden y quedándose, para cada clave, con la primera fuente
que la trae:

  1. /etc/sugardaddy/desatendido.conf  (lo puede escribir el user-data del
     cliente con write_files, pero así solo vale alta: write_files corre con
     la red ya arriba y temprano, que aplica ip, puerta y dns, va antes)
  2. Una ISO o disco con etiqueta cidata/CIDATA (NoCloud) con el fichero
     sugardaddy.conf en la raíz
  3. Propiedades OVF (vApp) de VMware: sugardaddy.alta, sugardaddy.ip…
     por guestinfo.ovfEnv (vCenter) o por una ISO con ovf-env.xml
  4. Azure (imagen PLATAFORMA=azure): los datos personalizados de la VM
     (customData, que cloud-init guarda en /var/lib/cloud/instance/user-data.txt)
     y los datos de usuario del servicio de metadatos (IMDS userData), en el
     mismo formato que sugardaddy.conf
  5. AWS (imagen PLATAFORMA=aws): los datos de usuario de la instancia (user data,
     que cloud-init guarda en el mismo user-data.txt) y, si no, los del IMDS
     con IMDSv2 (latest/user-data), en el mismo formato que sugardaddy.conf
  6. KVP de Hyper-V (pool 0, lo que manda el anfitrión): SugardaddyAlta,
     SugardaddyPin, SugardaddyIp, SugardaddyPuerta, SugardaddyDns, SugardaddyHora

Formato de sugardaddy.conf y desatendido.conf: una clave por línea,
«clave=valor»; las líneas con # se ignoran. Nunca se ejecuta nada de lo leído.

  fuentes.py            todas las fuentes
  fuentes.py --sin-kvp  sin el KVP (en el arranque temprano aún no hay demonio)
  fuentes.py --kvp F    solo el fichero de KVP F (para probar el lector)
"""

import base64
import os
import subprocess
import urllib.request
import sys
import tempfile
import xml.etree.ElementTree as ET

CLAVES = ("alta", "pin", "ip", "puerta", "dns", "empresa", "hora")
NUBE_DATOS = "/var/lib/cloud/instance/user-data.txt"
AZURE_IMDS = "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-01-01&format=text"
AWS_IMDS = "http://169.254.169.254/latest"
KVP_POOL = "/var/lib/hyperv/.kvp_pool_0"
KVP_CLAVE, KVP_VALOR = 512, 2048


def de_texto(texto):
    v = {}
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, _, valor = linea.partition("=")
        k = k.strip().lower()
        if k in CLAVES and valor.strip():
            v[k] = valor.strip()
    return v


def leer(ruta, maximo=64 * 1024):
    try:
        with open(ruta, "rb") as f:
            return f.read(maximo).decode("utf-8", "replace")
    except OSError:
        return None


def orden(*args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def dispositivos(**filtro):
    (k, v), = filtro.items()
    return [d for d in orden("blkid", "-o", "device", "-t", f"{k}={v}").split() if d]


def con_montado(dispositivo, leer_de):
    """Monta en solo lectura, sin ejecutables ni dispositivos, lee y desmonta."""
    os.makedirs("/run/sugardaddy", mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/run/sugardaddy") as punto:
        r = subprocess.run(
            ["mount", "-o", "ro,nosuid,nodev,noexec", dispositivo, punto],
            capture_output=True, timeout=30,
        )
        if r.returncode != 0:
            return None
        try:
            return leer_de(punto)
        finally:
            subprocess.run(["umount", punto], capture_output=True, timeout=30)


def cidata():
    for etiqueta in ("cidata", "CIDATA"):
        for d in dispositivos(LABEL=etiqueta):
            texto = con_montado(d, lambda p: leer(os.path.join(p, "sugardaddy.conf")))
            if texto:
                return de_texto(texto)
    return {}


def de_ovf(xml):
    try:
        raiz = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    v = {}
    for e in raiz.iter():
        if not e.tag.endswith("}Property"):
            continue
        k = next((val for a, val in e.attrib.items() if a.endswith("}key")), "")
        valor = next((val for a, val in e.attrib.items() if a.endswith("}value")), "")
        if k.startswith("sugardaddy."):
            k = k[len("sugardaddy."):]
            if k in CLAVES and valor.strip():
                v[k] = valor.strip()
    return v


def ovf():
    if orden("systemd-detect-virt").strip() == "vmware":
        xml = orden("vmware-rpctool", "info-get guestinfo.ovfEnv")
        if xml.strip():
            return de_ovf(xml)
    for d in dispositivos(TYPE="iso9660"):
        xml = con_montado(d, lambda p: leer(os.path.join(p, "ovf-env.xml")))
        if xml:
            return de_ovf(xml)
    return {}


def kvp(ruta=KVP_POOL):
    nombres = {"sugardaddyalta": "alta", "sugardaddypin": "pin", "sugardaddyip": "ip",
               "sugardaddypuerta": "puerta", "sugardaddydns": "dns", "sugardaddyhora": "hora"}
    v = {}
    try:
        with open(ruta, "rb") as f:
            datos = f.read(4 * 1024 * 1024)
    except OSError:
        return v
    paso = KVP_CLAVE + KVP_VALOR
    for i in range(0, len(datos) - paso + 1, paso):
        k = datos[i:i + KVP_CLAVE].split(b"\0", 1)[0].decode("utf-8", "replace").strip().lower()
        valor = datos[i + KVP_CLAVE:i + paso].split(b"\0", 1)[0].decode("utf-8", "replace").strip()
        if k in nombres and valor:
            v[nombres[k]] = valor
    return v


def plataforma():
    texto = leer("/etc/sugardaddy/appliance.env") or ""
    for linea in texto.splitlines():
        if linea.startswith("PLATAFORMA="):
            return linea.split("=", 1)[1].strip().strip('"')
    return "hipervisor"


def azure():
    """customData (lo guarda cloud-init) y, si no, userData del IMDS.

    Solo se buscan líneas clave=valor: un #cloud-config u otra cosa que el
    cliente haya puesto se ignora (de_texto solo toma las claves conocidas)."""
    if plataforma() != "azure":
        return {}
    v = de_texto(leer(NUBE_DATOS) or "")
    if v:
        return v
    try:
        pedido = urllib.request.Request(AZURE_IMDS, headers={"Metadata": "true"})
        # Sin proxy: el IMDS es local a la máquina y nunca va por el proxy de salida.
        abrir = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with abrir.open(pedido, timeout=3) as r:
            crudo = r.read(64 * 1024)
        return de_texto(base64.b64decode(crudo, validate=False).decode("utf-8", "replace"))
    except Exception:  # sin IMDS (no es Azure) o sin userData
        return {}


def aws():
    """user data de EC2: lo que guardó cloud-init y, si no, el IMDS con IMDSv2.

    Como en Azure, solo cuentan las líneas clave=valor conocidas."""
    if plataforma() != "aws":
        return {}
    v = de_texto(leer(NUBE_DATOS) or "")
    if v:
        return v
    try:
        # Sin proxy: el IMDS es local a la máquina y nunca va por el proxy de salida.
        abrir = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        pedido = urllib.request.Request(
            AWS_IMDS + "/api/token", method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        with abrir.open(pedido, timeout=3) as r:
            token = r.read(4096).decode("ascii", "replace").strip()
        pedido = urllib.request.Request(
            AWS_IMDS + "/user-data", headers={"X-aws-ec2-metadata-token": token})
        with abrir.open(pedido, timeout=3) as r:
            crudo = r.read(64 * 1024)
        return de_texto(crudo.decode("utf-8", "replace"))
    except Exception:  # sin IMDS (no es AWS) o sin user data (404)
        return {}


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--kvp":
        fuentes = [lambda: kvp(sys.argv[2])]  # para probar el lector con un fichero
    else:
        fuentes = [
            lambda: de_texto(leer("/etc/sugardaddy/desatendido.conf") or ""),
            cidata, ovf, azure, aws,
        ]
        if sys.argv[1:] != ["--sin-kvp"]:
            fuentes.append(kvp)
    total = {}
    for fuente in fuentes:
        for k, valor in fuente().items():
            total.setdefault(k, valor)
    for k in CLAVES:
        if k in total:
            # Una sola línea por clave, sin saltos que pudieran colar otra.
            print(f"{k}={' '.join(total[k].split())}")


if __name__ == "__main__":
    main()
