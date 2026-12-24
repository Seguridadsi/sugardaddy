#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prueba, en un contenedor Ubuntu como root y con --dry-run, que desinstalar.sh se niega a
# tocar una carpeta que no es de un nodo de Sugardaddy (un proyecto del cliente con su
# compose.yml y su .env), las carpetas del sistema y las rutas relativas o con «..», y que
# acepta la de un nodo y la de un sensor remoto.
#
#   despliegue/nodo/pruebas/probar-desinstalar-guardas.sh
set -uo pipefail

if [[ -z "${DENTRO:-}" ]]; then
	AQUI="$(cd "$(dirname "$0")" && pwd)"
	exec docker run --rm --platform linux/amd64 -e DENTRO=1 -v "$AQUI/..:/fuente:ro" ubuntu:24.04 \
		bash /fuente/pruebas/probar-desinstalar-guardas.sh
fi

MAL=0
mal() { echo "MAL: $*" >&2; MAL=1; }
D=/fuente/desinstalar.sh
mkdir -p /srv/otro /home/pepe/app /opt/sugardaddy /opt/sensor /opt/raro
touch /srv/otro/compose.yml /srv/otro/.env /home/pepe/app/compose.yml /home/pepe/app/.env
echo 'SUGARDADDY_VERSION=0.1.0' > /opt/sugardaddy/versiones.env
echo 'NODO_ID=nodo-1' > /opt/sugardaddy/.env
echo 'SUGARDADDY_VERSION=0.1.0' > /opt/sensor/versiones.env

nunca() { # ruta
	if bash "$D" --dry-run --yes "$1" > /tmp/salida 2>&1; then mal "$1 se ha aceptado"; cat /tmp/salida >&2; fi
	grep -q "Removing files" /tmp/salida && mal "$1: llegó a quitar ficheros"
}
nunca /srv/otro
nunca /home/pepe/app
nunca /opt
nunca /srv
nunca /tmp
nunca /
nunca /opt/sugardaddy/../..
nunca relativa/carpeta
nunca /opt/raro # existe pero no es de un nodo
nunca /opt// # barras de más: es /opt
nunca //srv/
nunca /var/lib
ln -s /home/pepe/app /opt/enlace # un enlace se juzga por su destino (el proyecto del cliente)
nunca /opt/enlace
ln -s / /opt/enlace-raiz
nunca /opt/enlace-raiz
for ok in /opt/sugardaddy /opt/sensor; do
	bash "$D" --dry-run --yes "$ok" > /tmp/salida 2>&1 || { mal "$ok no se acepta"; cat /tmp/salida >&2; }
done

[[ $MAL == 0 ]] && echo "TODO BIEN"
exit $MAL
