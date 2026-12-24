#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Desde un clon del repositorio Community, deja al lado del instalador un imagenes.env con
# las imágenes de la versión FIRMADA (ultima-community.json, en ghcr.io por digest), para
# no compilarlas en la máquina del cliente. Lo llama el asistente; sin esto, compila.
#
#   despliegue/nodo/imagenes-firmadas.sh
#
# El appliance Community (despliegue/appliance) lleva una copia exacta y la llama con otro
# origen por entorno: SD_FIRMADA (la versión firmada descargada), SD_CLAVES (carpeta con
# PUBLICACION_CLAVES y PUBLICACION_CLAVE_PUBLICA), SD_VERSION (la versión del árbol que va
# a instalar) y SD_DESTINO (dónde dejar imagenes.env).
#
# Solo escribe imagenes.env si a la vez:
#   - verificar-version.sh da la versión por firmada con una clave Community de SeguridadSI
#     (la misma comprobación que hace el actualizador antes de instalar una versión);
#   - la versión firmada es la de este clon (despliegue/nodo/VERSION): el compose.yml y el
#     instalador que se van a usar son los de esa versión.
# Si algo falla (sin red no hace falta red: todo está en el clon; sin openssl 3 o python3,
# firma mala, versión distinta), sale con 1 sin tocar nada y el asistente compila.
#
# Salida: 0 imagenes.env escrito; 1 no.
set -euo pipefail

AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
FIRMADA="${SD_FIRMADA:-$RAIZ/ultima-community.json}"
CLAVES_DIR="${SD_CLAVES:-$AQUI}"
DESTINO="${SD_DESTINO:-$AQUI/imagenes.env}"

[[ -s "$FIRMADA" && -s "$CLAVES_DIR/PUBLICACION_CLAVES" ]] || exit 1
[[ -n "${SD_VERSION:-}" || -f "$AQUI/VERSION" ]] || exit 1
command -v python3 >/dev/null || exit 1
# La comprobación de la firma (con gh instalado, mira también la procedencia de cada imagen).
bash "$AQUI/verificar-version.sh" "$FIRMADA" "$CLAVES_DIR/PUBLICACION_CLAVES" "$CLAVES_DIR/PUBLICACION_CLAVE_PUBLICA" >/dev/null 2>&1 || exit 1

V="${SD_VERSION:-$(tr -d '[:space:]' < "$AQUI/VERSION")}"
# Del texto firmado (el campo release), solo las tres imágenes, y solo si cada una va
# por digest en ghcr.io/seguridadsi y la versión es la del clon. Nada de él se ejecuta.
LINEAS="$(python3 -I - "$FIRMADA" "$V" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1]))
r = json.loads(d["release"])
if r.get("version") != sys.argv[2]:
    sys.exit(1)
forma = re.compile(r"^ghcr\.io/seguridadsi/sugardaddy-[a-z]+:[0-9A-Za-z._-]+@sha256:[0-9a-f]{64}$")
s = r.get("servicios", {})
imgs = {"CONSOLA_IMAGEN": s.get("consola"), "SENSOR_IMAGEN": s.get("sensor"), "ACTUALIZADOR_IMAGEN": r.get("actualizador")}
for k, v in imgs.items():
    if not isinstance(v, str) or not forma.match(v):
        sys.exit(1)
    print(f"{k}={v}")
PY
)" || exit 1

CLAVE_PUB=""
[[ -f "$CLAVES_DIR/PUBLICACION_CLAVE_PUBLICA" ]] && CLAVE_PUB="$(tr -d '[:space:]' < "$CLAVES_DIR/PUBLICACION_CLAVE_PUBLICA")"
CLAVES="$(tr -d '[:space:]' < "$CLAVES_DIR/PUBLICACION_CLAVES")"
{
	echo "SUGARDADDY_VERSION=$V"
	echo "$LINEAS"
	echo "PUBLICACION_CLAVE_PUBLICA=$CLAVE_PUB"
	echo "PUBLICACION_CLAVES=$CLAVES"
} > "$DESTINO.tmp"
mv "$DESTINO.tmp" "$DESTINO"
exit 0
