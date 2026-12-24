#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# La ejecuta la extensión CustomScript de la VM de Azure (main.bicep): instala la última
# Community FIRMADA. Si falla, sale con error y el despliegue del portal lo enseña.
# Lo que imprime se ve en el portal: la contraseña inicial NO sale por aquí, solo al registro.
set -euo pipefail
REGISTRO=/var/log/sugardaddy-install.log
install -m 600 /dev/null "$REGISTRO"
trap 'echo "Sugardaddy could not be installed. Last lines of $REGISTRO:" >&4; grep -v -i "password\|emergency code" "$REGISTRO" | tail -25 >&4' ERR
exec 3>&1 4>&2 >>"$REGISTRO" 2>&1
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git python3 openssl
rm -rf /opt/sugardaddy-src
git clone --filter=blob:none https://github.com/Seguridadsi/sugardaddy.git /opt/sugardaddy-src
cd /opt/sugardaddy-src
# El código de la versión firmada, no el último de main: entre subir una versión y firmarla
# pasan horas, y en ese rato main lleva una versión que aún no tiene imágenes firmadas.
git checkout -q "$(git log -1 --format=%H -- ultima-community.json)"
bash despliegue/nodo/imagenes-firmadas.sh || { echo "The signed Community version could not be verified."; false; }
LOGIN_LOCAL=1 bash despliegue/nodo/instalar.sh /opt/sugardaddy azure-node '__EMPRESA__' '__DOMINIO__'
echo "Sugardaddy $(cat despliegue/nodo/VERSION) installed: https://__DOMINIO__" >&3
