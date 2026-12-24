#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# shellcheck disable=SC2034 # NOMBRE is read by the line of instalar.sh that eval runs
# Prueba, sin instalar nada, dos cosas de instalar.sh que escriben el .env del nodo:
#   1. El nombre del cliente (texto libre) entra en el .env sin romper el entrecomillado, y
#      un salto de línea o un carácter de control se rechaza (abriría líneas nuevas del .env).
#   2. El umask 077 se pone antes de crear ningún .env.tmp, también al reinstalar encima.
#   4. Reinstalar encima renueva el acceso al registro: la contraseña nueva sustituye a la de
#      antes y el docker login se reintenta mientras el registro aún no la acepta.
#
#   despliegue/nodo/pruebas/probar-instalar-env.sh
set -uo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$AQUI/instalar.sh"
MAL=0
mal() { echo "MAL: $*" >&2; MAL=1; }

# 1. El bloque de escape, tal cual está en instalar.sh.
bloque="$(sed -n '/^# --- valor entre comillas del .env ---$/,/^# --- fin del valor entre comillas ---$/p' "$SCRIPT")"
[[ -n "$bloque" ]] || { echo "MAL: instalar.sh no tiene el bloque sd_valor_env"; exit 1; }
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
for nombre in 'Grupo Aldanza' 'Grupo O'"'"'Aldanza, S.L.' 'Café "El Rincón"' 'Precio $HOME y $(id)' 'Barra \ final\' 'a`id`b' '${X:-pwn}'; do
	{ echo "$bloque"; echo "printf 'NODO_NOMBRE=\"%s\"\n' \"\$(sd_valor_env \"\$1\")\" > \"$T/env\""; } > "$T/f.sh"
	bash "$T/f.sh" "$nombre" || mal "no se pudo escapar «$nombre»"
	# Se lee como lo lee compose: entre comillas dobles, con \\ \" y \$ escapados.
	leido="$(grep '^NODO_NOMBRE=' "$T/env" | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e 's/\\\([\\"$]\)/\1/g')"
	[[ "$leido" == "$nombre" ]] || mal "«$nombre» se lee como «$leido»"
	[[ "$(wc -l < "$T/env" | tr -d ' ')" == 1 ]] || mal "«$nombre» abre líneas nuevas en el .env"
done

# El rechazo de los saltos de línea y los caracteres de control.
rechazo="$(grep -F 'Invalid customer name' "$SCRIPT" | head -1)"
if [[ -z "$rechazo" ]]; then
	mal "instalar.sh no rechaza un nombre de cliente con saltos de línea"
else
	for nombre in $'Grupo\nCONSOLA_ACCESO=0.0.0.0/0' $'Grupo\rX' $'Grupo\tX' $'Grupo\x7fX'; do
		if (NOMBRE="$nombre"; eval "$rechazo") > /dev/null 2>&1; then mal "se acepta un nombre con caracteres de control: $(printf '%q' "$nombre")"; fi
	done
	for nombre in 'Grupo Aldanza' 'Café "El Rincón" S.L.'; do
		(NOMBRE="$nombre"; eval "$rechazo") > /dev/null 2>&1 || mal "se rechaza un nombre normal: $nombre"
	done
fi

# 2. El umask, antes de cualquier .env.tmp y fuera del «si no hay .env».
linea_umask="$(grep -n '^umask 077$' "$SCRIPT" | head -1 | cut -d: -f1)"
linea_env="$(grep -n '^ENV_ANTERIOR=""$' "$SCRIPT" | head -1 | cut -d: -f1)"
linea_primer_tmp="$(grep -n '\$DIR/\.env\.tmp' "$SCRIPT" | head -1 | cut -d: -f1)"
if [[ -z "$linea_umask" || -z "$linea_env" || $linea_umask -ge $linea_env || $linea_umask -ge ${linea_primer_tmp:-0} ]]; then
	mal "el umask 077 de instalar.sh no está antes de crear el primer .env.tmp (umask: ${linea_umask:-ninguno}, primer .env.tmp: ${linea_primer_tmp:-?})"
fi

# 3. versiones.env de una instalación limpia lleva también las imágenes de la versión firmada que
#    imagenes.env no trae (EXO_IMAGEN…), y nada que no sea de esta versión o no vaya por digest.
py="$(sed -n "/<<'PY' || true\$/,/^PY\$/p" "$SCRIPT" | sed '1d;$d')"
[[ -n "$py" ]] || mal "instalar.sh no completa versiones.env con las imágenes de la versión firmada"
H="$(printf 'a%.0s' {1..64})"
cat > "$T/firmada.json" <<JSON
{"release": "{\"version\":\"1.2.3\",\"servicios\":{\"consola\":\"r.azurecr.io/c@sha256:$H\",\"sensor\":\"r.azurecr.io/s@sha256:$H\",\"sd-motor\":\"r.azurecr.io/s@sha256:$H\",\"exo\":\"r.azurecr.io/sugardaddy-exo@sha256:$H\",\"malo\":\"r.azurecr.io/m:latest\"}}"}
JSON
salida="$(python3 -I -c "$py" "$T/firmada.json" 1.2.3)"
grep -qx "EXO_IMAGEN=r.azurecr.io/sugardaddy-exo@sha256:$H" <<< "$salida" || mal "falta EXO_IMAGEN: $salida"
grep -qx "SD_MOTOR_IMAGEN=r.azurecr.io/s@sha256:$H" <<< "$salida" || mal "falta SD_MOTOR_IMAGEN: $salida"
grep -qE '^(CONSOLA|SENSOR|MALO)_IMAGEN' <<< "$salida" && mal "sobran imágenes: $salida"
[[ -z "$(python3 -I -c "$py" "$T/firmada.json" 9.9.9)" ]] || mal "se escriben imágenes de otra versión"

# 4. La renovación del acceso al registro (365 días) es una línea de instalación nueva encima.
bloque_env="$(sed -n '/^# Reinstalar encima: el panel entrega una contraseña/,/^fi$/p' "$SCRIPT")"
bloque_login="$(sed -n '/^# Con imágenes privadas, docker necesita el token/,/^fi$/p' "$SCRIPT")"
if [[ -z "$bloque_env" || -z "$bloque_login" ]]; then
	mal "instalar.sh no tiene el bloque de la contraseña del registro o el de docker login"
else
	mkdir -p "$T/nodo/bin"
	printf 'REGISTRO=r.azurecr.io\nREGISTRO_USUARIO=cliente-a\nREGISTRO_TOKEN=vieja\nOTRA=1\n' > "$T/nodo/.env"
	# Un docker que rechaza las dos primeras veces, como el registro el primer minuto.
	cat > "$T/nodo/bin/docker" <<'DOCKER'
#!/usr/bin/env bash
n=$(($(cat "$CUENTA" 2>/dev/null || echo 0) + 1)); echo "$n" > "$CUENTA"
read -r clave; [[ "$clave" == nueva && "$*" == "login r.azurecr.io -u cliente-a --password-stdin" && $n -ge 3 ]]
DOCKER
	chmod +x "$T/nodo/bin/docker"
	(cd "$T/nodo" && DIR="$T/nodo" REGISTRO=r.azurecr.io REGISTRO_USUARIO=cliente-a REGISTRO_TOKEN=nueva \
		CUENTA="$T/nodo/cuenta" PATH="$T/nodo/bin:$PATH" bash -euc "sleep() { :; }; $bloque_env
$bloque_login") || mal "reinstalar encima no entra en el registro con la contraseña nueva"
	if [[ "$(grep -c '^REGISTRO_TOKEN=' "$T/nodo/.env")" != 1 ]] || ! grep -qx 'REGISTRO_TOKEN=nueva' "$T/nodo/.env"; then
		mal "el .env no se queda con la contraseña nueva: $(grep '^REGISTRO_TOKEN=' "$T/nodo/.env")"
	fi
	grep -qx 'OTRA=1' "$T/nodo/.env" || mal "reinstalar encima pierde el resto del .env"
	[[ "$(cat "$T/nodo/cuenta")" == 3 ]] || mal "docker login no se reintentó: $(cat "$T/nodo/cuenta") intentos"
fi

[[ $MAL == 0 ]] && echo "TODO BIEN"
exit $MAL
