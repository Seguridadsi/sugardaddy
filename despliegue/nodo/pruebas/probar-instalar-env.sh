#!/usr/bin/env bash
#
# shellcheck disable=SC2034 # NOMBRE is read by the line of instalar.sh that eval runs
# Prueba, sin instalar nada, dos cosas de instalar.sh que escriben el .env del nodo:
#   1. El nombre del cliente (texto libre) entra en el .env sin romper el entrecomillado, y
#      un salto de línea o un carácter de control se rechaza (abriría líneas nuevas del .env).
#   2. El umask 077 se pone antes de crear ningún .env.tmp, también al reinstalar encima.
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

[[ $MAL == 0 ]] && echo "TODO BIEN"
exit $MAL
