#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prueba de punta a punta de las copias firmadas (auditoría 2026-11-27, V32), con lo
# real: el age y el /app firma-copias de una imagen del actualizador construida aquí,
# un postgres de verdad y copia.sh / restaurar.sh sin tocar. Todo desechable: proyecto
# de compose y imagen con nombre único; solo se borra lo que crea esta prueba.
#
#   despliegue/nodo/pruebas/probar-copia-firmada.sh
#
# Necesita docker (con red la primera vez, para bajar postgres) y go dentro de la imagen
# de construcción. Casos: copia firmada; restaurar en el mismo nodo; copia cambiada;
# copia fabricada con la pública de age; firma de otra copia; copia de antes de las
# firmas (con y sin --unsigned); kit equivocado; máquina nueva con solo el kit; y que
# esa máquina siga firmando con la misma clave (el kit sigue valiendo).
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../../.." && pwd)"
ID="$$-$(date +%s)"
P1="sd-prueba-firma-a-$ID"
P2="sd-prueba-firma-b-$ID"
IMG="sd-prueba-firma/actualizador:$ID"
T="$(mktemp -d)"
FALLOS=0

limpiar() {
	for p in "$P1:$T/nodo1" "$P2:$T/nodo2"; do
		[[ -f "${p#*:}/compose.yml" ]] && (cd "${p#*:}" && docker compose -p "${p%%:*}" --env-file .env --env-file versiones.env down -v >/dev/null 2>&1) || true
	done
	docker rmi "$IMG" >/dev/null 2>&1 || true
	rm -rf "$T"
}
trap limpiar EXIT

ok() { echo "  ok: $1"; }
mal() { echo "  FAIL: $1"; FALLOS=$((FALLOS + 1)); }
# espero <descripción> <código esperado: 0|!0> <texto que debe salir> -- orden…
espero() {
	local desc="$1" cod="$2" texto="$3"
	shift 4
	local out rc=0
	out="$("$@" 2>&1)" || rc=$?
	if [[ "$cod" == 0 && $rc -ne 0 ]] || [[ "$cod" == '!0' && $rc -eq 0 ]]; then
		mal "$desc (exit $rc)"
		echo "$out" | sed 's/^/      /'
	elif ! grep -qF -- "$texto" <<< "$out"; then
		mal "$desc (no dice «$texto»)"
		echo "$out" | sed 's/^/      /'
	else
		ok "$desc"
	fi
}

echo "== Construyendo la imagen del actualizador ($IMG)"
mkdir "$T/ctx"
(cd "$RAIZ/sensor" && tar --exclude=.git -cf - .) | tar -C "$T/ctx" -xf -
mkdir -p "$T/ctx/dist" && : > "$T/ctx/dist/docker-compose-linux-amd64"
docker build -q -f "$T/ctx/Dockerfile.actualizador" --build-arg VERSION=0.0.0-prueba "$T/ctx" -t "$IMG" >/dev/null

nuevo_nodo() { # carpeta proyecto
	mkdir -p "$1"
	cp "$AQUI/../copia.sh" "$AQUI/../restaurar.sh" "$1/"
	cat > "$1/compose.yml" <<'YML'
services:
  postgres:
    image: docker.io/library/postgres:17-alpine
    environment:
      POSTGRES_USER: sugardaddy
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_DB: consola
    healthcheck:
      test: ['CMD-SHELL', 'pg_isready -U sugardaddy -d consola']
      interval: 2s
      retries: 30
YML
	printf 'COMPOSE_PROJECT_NAME=%s\n' "$2" > "$1/.base"
}

echo "== Nodo 1: instalado de antes (sin clave de firma), con datos"
N1="$T/nodo1"
nuevo_nodo "$N1" "$P1"
{ cat "$N1/.base"; printf 'NODO_ID=nodo-prueba-1\nPOSTGRES_PASSWORD=prueba\n'; } > "$N1/.env"
printf 'ACTUALIZADOR_IMAGEN=%s\nSUGARDADDY_VERSION=0.0.0-prueba\n' "$IMG" > "$N1/versiones.env"
cd "$N1"
D1() { docker compose --env-file .env --env-file versiones.env "$@"; }
D1 up -d --wait postgres >/dev/null
# El arranque de la imagen abre un servidor temporal que ya contesta a pg_isready: esperar a la base.
for _ in $(seq 1 60); do D1 exec -T postgres psql -U sugardaddy -d consola -tAqc 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
D1 exec -T postgres psql -U sugardaddy -d consola -q -c "CREATE TABLE marca (v text); INSERT INTO marca VALUES ('dato-original');" >/dev/null

echo "== Copia (la primera con esta versión crea la clave de firma)"
espero "copia.sh crea la clave y firma" 0 "Backup signing key created" -- ./copia.sh
COPIA="$(ls copias/sugardaddy-*.tar.age | head -1)"
[[ -s "$COPIA.firma" ]] && ok "hay $(basename "$COPIA").firma" || mal "falta la firma"
[[ "$(stat -f %Lp clave-firma-copias 2>/dev/null || stat -c %a clave-firma-copias)" == 600 ]] && ok "clave-firma-copias 0600" || mal "clave-firma-copias no es 0600"
grep -q '^# sugardaddy-signing-key: ssh-ed25519 ' clave-copias.age && ok "clave-copias.age lleva la pública de firma (el kit)" || mal "el kit no lleva la pública de firma"
PUB1="$(cut -d' ' -f1-2 clave-firma-copias.pub)"
cp clave-copias.age "$T/kit-del-cliente.age"
mkdir "$T/fuera" && cp "$COPIA" "$COPIA.firma" "$T/fuera/"

echo "== Verificación en el mismo nodo"
espero "copia buena: autenticada" 0 "Backup authenticated" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" "$COPIA"

echo "== Copia cambiada (un byte)"
cp "$COPIA" copias/cambiada.tar.age && cp "$COPIA.firma" copias/cambiada.tar.age.firma
printf '\001' | dd of=copias/cambiada.tar.age bs=1 seek=300 conv=notrunc 2>/dev/null
espero "se rechaza antes de abrir" '!0' "REJECTED" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" copias/cambiada.tar.age

echo "== Copia fabricada por quien solo tiene la pública de age"
mkdir "$T/falsa" && printf 'PUBLICACION_CLAVES=del-atacante\n' > "$T/falsa/.env" && printf 'ACTUALIZADOR_IMAGEN=x\n' > "$T/falsa/versiones.env" && printf 'PGDMP' > "$T/falsa/consola.dump"
tar -C "$T/falsa" -cf - . | docker run --rm -i --network none --entrypoint age "$IMG" -r "$(cat clave-copias.pub)" > copias/falsa.tar.age
espero "sin firma: rechazada" '!0' "REJECTED" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" copias/falsa.tar.age
cp "$COPIA.firma" copias/falsa.tar.age.firma
espero "con la firma de otra copia: rechazada" '!0' "REJECTED" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" copias/falsa.tar.age

echo "== Kit equivocado"
sed 's/^\(# sugardaddy-signing-key: ssh-ed25519 \).\{68\}/\1AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/' "$T/kit-del-cliente.age" > "$T/kit-malo.age"
espero "con otra clave de firma: rechazada" '!0' "REJECTED" -- ./restaurar.sh --comprobar -i "$T/kit-malo.age" "$COPIA"

echo "== Copia de antes de las firmas"
cp "$COPIA" copias/antigua.tar.age
espero "sin firma: rechazada y dice cómo seguir" '!0' "--unsigned" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" copias/antigua.tar.age
espero "con --unsigned: restaurable con aviso explícito" 0 "NOT authenticated" -- ./restaurar.sh --comprobar --unsigned -i "$T/kit-del-cliente.age" copias/antigua.tar.age
espero "sin escribir RESTORE UNSIGNED no se toca nada" '!0' "Cancelled" -- bash -c "echo no | ./restaurar.sh --unsigned -i '$T/kit-del-cliente.age' copias/antigua.tar.age"
rm -f copias/cambiada.tar.age* copias/falsa.tar.age* copias/antigua.tar.age*

echo "== Máquina nueva: solo la copia y el kit del cliente"
N2="$T/nodo2"
nuevo_nodo "$N2" "$P2"
printf 'ACTUALIZADOR_IMAGEN=%s\n' "$IMG" > "$N2/versiones.env"
cp "$T/fuera/"* "$N2/" && mkdir "$N2/copias" && mv "$N2"/sugardaddy-*.tar.age* "$N2/copias/"
cd "$N2"
# El .env de la copia trae el proyecto del nodo 1: este nodo usa el suyo.
export COMPOSE_PROJECT_NAME="$P2"
espero "sin kit ni pública: rechazada" '!0' "no public signing key" -- ./restaurar.sh --comprobar -i /dev/null "copias/$(basename "$COPIA")"
espero "con el kit: restaura" 0 "Restored." -- bash -c "printf 'y\n' | ./restaurar.sh -i '$T/kit-del-cliente.age' 'copias/$(basename "$COPIA")'"
D2() { docker compose --env-file .env --env-file versiones.env "$@"; }
[[ "$(D2 exec -T postgres psql -U sugardaddy -d consola -tAq -c 'SELECT v FROM marca')" == dato-original ]] && ok "los datos están en la máquina nueva" || mal "faltan los datos"
[[ "$(cut -d' ' -f1-2 clave-firma-copias.pub 2>/dev/null)" == "$PUB1" ]] && ok "la clave de firma llegó con la copia" || mal "la clave de firma no se restauró"
cp "$T/kit-del-cliente.age" clave-copias.age
espero "copia nueva en la máquina restaurada" 0 "Backup in" -- ./copia.sh
NUEVA="$(ls -t copias/sugardaddy-*.tar.age | head -1)"
espero "el kit de antes sigue valiendo (misma clave)" 0 "Backup authenticated" -- ./restaurar.sh --comprobar -i "$T/kit-del-cliente.age" "$NUEVA"

echo
[[ $FALLOS -eq 0 ]] && echo "TODO BIEN" || { echo "$FALLOS fallos"; exit 1; }
