#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Construye EN LOCAL las tres imágenes del nodo (consola, sensor, actualizador)
# desde la fuente del repositorio y deja un imagenes.env al lado de instalar.sh.
# Sirve para PROBAR Sugardaddy desde un clon, sin depender de ningún registro ni
# de una versión publicada. Una instalación de verdad usa las imágenes firmadas
# de una versión (ver README / docs).
#
#   despliegue/nodo/construir-imagenes-local.sh            # la versión de despliegue/nodo/VERSION
#   despliegue/nodo/construir-imagenes-local.sh 0.16.0     # fuerza otra (semver X.Y.Z)
#
# Después:
#   sudo LOGIN_LOCAL=1 despliegue/nodo/instalar.sh /opt/sugardaddy nodo-01 "Mi empresa" consola.miempresa.local
#
# (LOGIN_LOCAL=1 enciende la entrada con usuario y contraseña; en la edición
# community ya viene encendida y no hace falta.)
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
# La versión del nodo sale de despliegue/nodo/VERSION: la MISMA fuente que usa la
# publicación de verdad (herramientas/publicar-version.sh), así un build local se
# marca con la versión real en curso y no con un número inventado. Tiene que ser
# semver limpio X.Y.Z sin sufijo: el guardia del instalador y compararVersiones los
# rechazan. El primer argumento la fuerza para un caso puntual.
V="${1:-$(tr -d '[:space:]' < "$AQUI/VERSION")}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid version: $V (it must be X.Y.Z; see despliegue/nodo/VERSION)"; exit 1; }
PLAT=linux/amd64

command -v docker >/dev/null || { echo "Docker is required."; exit 1; }
cd "$RAIZ"

# Comprueba el sha256 de un fichero contra un valor (Linux: sha256sum; si no, shasum).
verificar_sha() { # <sha> <fichero>
	if command -v sha256sum >/dev/null 2>&1; then
		echo "$1  $2" | sha256sum -c - >/dev/null 2>&1
	else
		echo "$1  $2" | shasum -a 256 -c - >/dev/null 2>&1
	fi
}

echo "==> docker-compose bundled in the updater"
# Versión y huella de docker-compose. Espejo de herramientas/compose.sha256, que
# NO viaja a la edición community; si se sube la versión, cámbialas también aquí.
COMPOSE_VER="v5.7.2"
COMPOSE_SHA="e14235d9c622c5bd57eb8adeed4a0f7308c7f3862e6812dd843f6fe27f1307cc"
COMPOSE_BIN="$RAIZ/sensor/dist/docker-compose-linux-amd64"
mkdir -p "$RAIZ/sensor/dist"
if ! verificar_sha "$COMPOSE_SHA" "$COMPOSE_BIN"; then
	curl -fsSL -o "$COMPOSE_BIN" \
		"https://github.com/docker/compose/releases/download/$COMPOSE_VER/docker-compose-linux-x86_64"
	verificar_sha "$COMPOSE_SHA" "$COMPOSE_BIN" || { echo "The docker-compose checksum does not match."; exit 1; }
	chmod +x "$COMPOSE_BIN"
fi

echo "==> Console image (with the honeypot catalog inside)"
# El mes de la construcción, para la fecha de fin de soporte que enseña la consola. En Community
# el Action construye y la firma va justo después (herramientas/publicar-community.sh).
docker build --platform "$PLAT" --build-arg "VERSION=$V" --build-arg "PUBLICADA=$(date -u +%Y-%m)" \
	-f "$RAIZ/apps/consola/Dockerfile" -t "sugardaddy-consola:$V" "$RAIZ"

echo "==> Sensor image"
docker build --platform "$PLAT" --build-arg BINARIO=sensor --build-arg "VERSION=$V" \
	-t "sugardaddy-sensor:$V" -f "$RAIZ/sensor/Dockerfile" "$RAIZ/sensor"

echo "==> Updater image"
docker build --platform "$PLAT" --build-arg "VERSION=$V" \
	-t "sugardaddy-actualizador:$V" -f "$RAIZ/sensor/Dockerfile.actualizador" "$RAIZ/sensor"

echo "==> imagenes.env (local tags; no registry, no signature)"
# Clave PÚBLICA de verificación de releases. En un build local/privado no hay
# fichero al lado y queda VACÍA (el nodo no auto-actualiza por community; mismo
# comportamiento de siempre). En la edición community, construir-community.sh deja
# aquí un fichero PUBLICACION_CLAVE_PUBLICA con la clave pública de SeguridadSI, y
# entonces se embebe: así el nodo community opted-in verifica y aplica la release
# firmada (ultima-community.json).
CLAVE_PUB=""
if [[ -f "$AQUI/PUBLICACION_CLAVE_PUBLICA" ]]; then
	CLAVE_PUB="$(tr -d '[:space:]' < "$AQUI/PUBLICACION_CLAVE_PUBLICA")"
fi
# Y la lista de claves por uso (docs/diseno/claves-y-catalogo.md), si construir-community.sh la dejó.
CLAVES=""
if [[ -f "$AQUI/PUBLICACION_CLAVES" ]]; then
	CLAVES="$(tr -d '[:space:]' < "$AQUI/PUBLICACION_CLAVES")"
fi
# Y el ancla de la raíz de firma (docs/diseno/firmas-raiz.md §2), si construir-community.sh la dejó:
# un Community nuevo la lleva desde la instalación, no solo con su primera actualización.
RAIZ=""
if [[ -f "$AQUI/PUBLICACION_RAIZ" ]]; then
	RAIZ="$(tr -d '[:space:]' < "$AQUI/PUBLICACION_RAIZ")"
	[[ -z "$RAIZ" || "$RAIZ" =~ ^[0-9]+:[A-Za-z0-9+/=,]+$ ]] || { echo "PUBLICACION_RAIZ is malformed"; exit 1; }
fi
# Y las de la marca de tiempo, si hay un fichero PUBLICACION_MARCAS al lado (solo públicas): así
# una instalación desde la fuente ya sabe comprobar la marca y no depende de la firma de legado.
# Sin fichero no se escribe nada: el nodo se queda como siempre.
MARCAS=""
if [[ -f "$AQUI/PUBLICACION_MARCAS" ]]; then
	MARCAS="$(tr -d '[:space:]' < "$AQUI/PUBLICACION_MARCAS")"
	[[ "$MARCAS" =~ ^[A-Za-z0-9+/=]+(,[A-Za-z0-9+/=]+)*$ ]] || { echo "PUBLICACION_MARCAS is malformed"; exit 1; }
fi
cat > "$AQUI/imagenes.env" <<ENV
SUGARDADDY_VERSION=$V
CONSOLA_IMAGEN=sugardaddy-consola:$V
SENSOR_IMAGEN=sugardaddy-sensor:$V
ACTUALIZADOR_IMAGEN=sugardaddy-actualizador:$V
PUBLICACION_CLAVE_PUBLICA=$CLAVE_PUB
PUBLICACION_CLAVES=$CLAVES
PUBLICACION_RAIZ=$RAIZ
$([[ -z "$MARCAS" ]] || echo "PUBLICACION_MARCAS=$MARCAS")
ENV

echo
echo "Done. Images built and imagenes.env written to $AQUI/imagenes.env"
echo "Now install (with local sign-in enabled):"
echo "  sudo LOGIN_LOCAL=1 $AQUI/instalar.sh /opt/sugardaddy nodo-01 \"My company\" console.mycompany.local"
