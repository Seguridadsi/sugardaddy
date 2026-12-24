#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Restaura una copia de copia.sh. Desde la carpeta del nodo:
#
#   ./restaurar.sh copias/sugardaddy-20261115-031500.tar.age
#   ./restaurar.sh -i /media/usb/clave-copias.age copias/sugardaddy-….tar.age
#   ./restaurar.sh --comprobar copias/sugardaddy-….tar.age    solo comprueba; no toca nada
#   ./restaurar.sh -k /media/usb/kit-recuperacion.txt -i … copias/…   con el kit de recuperación
#   ./restaurar.sh --unsigned copias/…   una copia sin firma buena (pide confirmarlo por escrito)
#
# Firma (auditoría 2026-11-27, V32). Lo primero, antes de descifrar o usar nada, se
# comprueba la firma del nodo (copia.sh la deja al lado: <copia>.firma) con la pública
# de firma del cliente: la línea «# sugardaddy-signing-key: ssh-ed25519 …» del kit de
# recuperación que se da con -k o, si no, de la clave privada de -i (copia.sh la añade
# a clave-copias.age) o, si no, clave-firma-copias.pub de esta carpeta (restaurar en el
# mismo nodo). age no prueba quién cifró: sin la firma, quien conozca la pública de las
# copias y pueda escribir en el almacén fabrica una copia con su .env y su base, y
# restaurarla le da el nodo. Sin firma, con una firma mala o sin la pública, no se
# restaura; --unsigned (copias de antes de firmar, o se perdió el kit) lo hace igualmente
# tras avisar y pedir que se escriba RESTORE UNSIGNED. La firma se comprueba con la
# imagen del actualizador (versiones.env) o, en una máquina nueva sin ella, con
# ssh-keygen -Y verify de la máquina (OpenSSH 8.1 o posterior).
#
# --comprobar sin la clave privada (lo normal en el nodo: la guarda el cliente
# fuera) solo puede mirar la forma de la cabecera de age: el MAC de la cabecera
# y los de cada trozo se calculan con la clave del fichero, que solo se saca con
# la privada. Lo dice y sale con 3, nunca con 0. Lo mismo hace cada mes el
# actualizador con la última copia del destino (docs/diseno/copias-fuera.md).
#
# Sustituye la base de datos entera por la de la copia. Si es una máquina
# nueva (sin .env), recupera también los secretos y la CA del HTTPS.
#
# Una copia de age (.tar.age) se abre con la clave privada (AGE-SECRET-KEY-…):
# clave-copias.age de esta carpeta o la que se dé con -i. age comprueba cada
# trozo: si alguien cambió o cortó la copia, se para antes de tocar nada. Para
# descifrar usa age de la imagen del actualizador (versiones.env) o, en una
# máquina nueva sin ella, el age de la máquina (apt install age).
# Las .tar.enc (AES-CBC con clave-copias) se siguen leyendo: las de antes, sin
# autenticar (con aviso), y las que reescribe el actualizador, con HMAC-SHA256
# (marca SDHMAC1) que se comprueba antes de descifrar. Las que el actualizador reescribió al cambiar de CA llevan la
# firma del nodo y se comprueban igual; sin ella, se avisa de que su integridad
# no se puede comprobar.
set -euo pipefail
cd "$(dirname "$0")"
USO="Usage: restaurar.sh [--comprobar] [-i private-key] [-k recovery-kit] [--unsigned] <backup>"
COMPROBAR="" IDENTIDAD="" KIT="" SIN_FIRMA=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--comprobar) COMPROBAR=1 ;;
	-i) IDENTIDAD="${2:?$USO}" && shift ;;
	-k | --signing-key) KIT="${2:?$USO}" && shift ;;
	--unsigned | --sin-firma) SIN_FIRMA=1 ;;
	-*) echo "$USO"; exit 1 ;;
	*) break ;;
	esac
	shift
done
COPIA="${1:?$USO}"
[[ -f "$COPIA" ]] || { echo "$COPIA does not exist"; exit 1; }

# Lo descifrado (la base entera, el .env con los secretos y la CA) se queda en la
# carpeta del nodo, que solo lee su dueño, y no en /tmp, que es de todos y puede
# acabar en otro disco o sobrevivir a un corte (auditoría del 2026-11-14, §5).
TMP="$(mktemp -d "$PWD/.restaurar.XXXXXX")"
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT
IMAGEN="$(grep '^ACTUALIZADOR_IMAGEN=' versiones.env 2>/dev/null | cut -d= -f2- || true)"
# Va a «docker run» como argumento: una referencia de imagen, nunca algo que docker leería como opción.
if [[ -n "$IMAGEN" && ! "$IMAGEN" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]]; then
	echo "ACTUALIZADOR_IMAGEN in versiones.env is not an image reference: nothing was touched."
	exit 1
fi

# ---------- La firma, antes que nada ----------
MARCA_KIT='# sugardaddy-signing-key: '
# La pública de firma de un fichero: la línea del kit (o de clave-copias.age) o un .pub.
publica_de() {
	{ sed -n -e "s/^$MARCA_KIT//p" -e '/^ssh-ed25519 /p' "$1" 2>/dev/null || true; } |
		grep -E '^ssh-ed25519 [A-Za-z0-9+/]{68}( |$)' | head -1 | cut -d' ' -f1-2 || true
}
suma_sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null; then shasum -a 256 "$1" | cut -d' ' -f1
	else openssl dgst -sha256 -r "$1" | cut -d' ' -f1
	fi
}
# comprobar_firma <pública> <firma>: dice por qué no vale, si no vale.
comprobar_firma() {
	local pub="$1" firma="$2" manifiesto="$TMP/firmado" sig="$TMP/firma.sig"
	sed -n '/^-----BEGIN SSH SIGNATURE-----$/q;p' "$firma" > "$manifiesto"
	sed -n '/^-----BEGIN SSH SIGNATURE-----$/,$p' "$firma" > "$sig"
	if [[ "$(head -1 "$manifiesto")" != "sugardaddy-backup-signature v1" || ! -s "$sig" ]]; then
		echo "$(basename "$FIRMA") is not a Sugardaddy backup signature"
		return 1
	fi
	if [[ -n "$IMAGEN" ]]; then
		local dice
		dice="$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
			--user "$(id -u):$(id -g)" -v "$firma:/firma:ro" --entrypoint /app "$IMAGEN" \
			firma-copias comprobar "$pub" /firma 2> "$TMP/firma.log")" || true
		[[ "$dice" == ok ]] || { echo "$(tail -1 "$TMP/firma.log")"; return 1; }
	elif command -v ssh-keygen >/dev/null; then
		printf 'sugardaddy %s\n' "$pub" > "$TMP/firmantes"
		ssh-keygen -Y verify -f "$TMP/firmantes" -I sugardaddy -n sugardaddy-backup -s "$sig" < "$manifiesto" > "$TMP/ssh.log" 2>&1 ||
			{ echo "the signature does not match the key you gave, or the backup or its signature was changed ($(tail -1 "$TMP/ssh.log"))"; return 1; }
	else
		echo "ssh-keygen (OpenSSH 8.1 or later) is needed to check the signature: install it (apt install openssh-client) or put the node's versiones.env in this folder"
		return 1
	fi
	# Sin caracteres de control: lo que se imprime viene de un fichero, aunque esté firmado.
	campo() { sed -n "s/^$1 //p" "$manifiesto" | head -1 | tr -d '\000-\037\177'; }
	if [[ "$(wc -c < "$COPIA" | tr -d ' ')" != "$(campo bytes)" || "$(suma_sha256 "$COPIA")" != "$(campo sha256)" ]]; then
		echo "the backup is not the one that was signed (its size or SHA-256 differs): it was changed"
		return 1
	fi
	FIRMADO_NODO="$(campo node)" FIRMADO_FECHA="$(campo date)" FIRMADO_VERSION="$(campo version)" FIRMADO_FICHERO="$(campo file)"
}

FIRMA="$COPIA.firma"
PUB="" DE=""
if [[ -n "$KIT" ]]; then
	[[ -f "$KIT" ]] || { echo "$KIT does not exist"; exit 1; }
	PUB="$(publica_de "$KIT")" DE="$KIT"
	[[ -n "$PUB" ]] || { echo "$KIT has no signing key (a line \"${MARCA_KIT}ssh-ed25519 …\" or \"ssh-ed25519 …\"). Nothing was touched."; exit 1; }
else
	for f in "${IDENTIDAD:-clave-copias.age}" clave-firma-copias.pub; do
		[[ -f "$f" ]] || continue
		PUB="$(publica_de "$f")" DE="$f"
		[[ -n "$PUB" ]] && break
	done
fi
FIRMADA="" MOTIVO=""
if [[ ! -f "$FIRMA" ]]; then
	MOTIVO="it has no signature ($(basename "$FIRMA") is not next to it): it was made before backups were signed, or not by your node"
elif [[ -z "$PUB" ]]; then
	MOTIVO="there is no public signing key to check it with: give your recovery kit with -k (or, with -i, a private key file that has the line \"${MARCA_KIT}…\")"
else
	cp "$FIRMA" "$TMP/firma"
	if comprobar_firma "$PUB" "$TMP/firma" > "$TMP/motivo"; then
		FIRMADA=1
	else
		MOTIVO="$(cat "$TMP/motivo")"
	fi
fi
if [[ -n "$FIRMADA" ]]; then
	echo "Signature verified with the key from $DE: backup of node ${FIRMADO_NODO:-?}, made $FIRMADO_FECHA (version ${FIRMADO_VERSION:-?})."
	if [[ "$FIRMADO_FICHERO" != "$(basename "$COPIA")" ]]; then
		echo "WARNING: it was signed as $FIRMADO_FICHERO, not $(basename "$COPIA"): check that the date above is the backup you mean to restore."
	fi
	# Moverse a otra máquina o rehacer el nodo es legítimo: solo se avisa, no se para. Se compara
	# con el NODO_ID de esta carpeta (en una máquina nueva sin .env no hay con qué comparar).
	ACTUAL="$({ sed -n 's/^NODO_ID=//p' .env 2>/dev/null || true; } | head -1 | tr -d '\000-\037')"
	if [[ -n "$ACTUAL" && -n "${FIRMADO_NODO:-}" && "$FIRMADO_NODO" != "$ACTUAL" ]]; then
		echo "WARNING: this backup was made by node $(printf '%s' "$FIRMADO_NODO" | tr -d '\000-\037') and this folder belongs to node $ACTUAL. That is normal when you move to another machine or rebuild the node; if you did not mean to restore another node's data, stop now (Ctrl+C) and check the backup name and date."
	fi
elif [[ -z "$SIN_FIRMA" ]]; then
	echo "REJECTED: the backup signature cannot be verified: $MOTIVO."
	echo "Nothing was opened or touched. Anyone who can write to your backup storage and knows the public backup key can make a backup that decrypts; only a valid signature proves your node made it."
	echo "If you are sure where this backup comes from (a backup from before signatures, or you lost the recovery kit), run this again with --unsigned."
	exit 1
else
	echo "WARNING: this backup is NOT authenticated: $MOTIVO."
	echo "Anyone who can write to your backup storage and knows the public backup key can make a backup like this one, with their own secrets and users; restoring it gives them control of this node."
	if [[ -z "$COMPROBAR" ]]; then
		read -r -p "Type RESTORE UNSIGNED to restore it anyway: " ok || ok=""
		[[ "$ok" == "RESTORE UNSIGNED" ]] || { echo "Cancelled. Nothing was touched."; exit 1; }
	fi
fi

CABECERA="$(head -c 21 "$COPIA" | tr -d '\0')"
if [[ "$CABECERA" == "age-encryption.org/v1" ]]; then
	[[ -n "$IDENTIDAD" ]] || IDENTIDAD=clave-copias.age
	if [[ -n "$COMPROBAR" && ! -f "$IDENTIDAD" ]]; then
		cabecera="$(head -c 4096 "$COPIA" | LC_ALL=C tr -d '\0' | sed -n '1,/^--- /p')"
		destinatarios="$(printf '%s\n' "$cabecera" | grep -c '^-> X25519 ' || true)"
		if [[ "$destinatarios" -lt 1 ]] || ! grep -q '^--- ' <<< "$cabecera"; then
			echo "The backup is damaged: its age header is not complete. Nothing was touched."
			exit 1
		fi
		echo "Without the private key only the format can be checked: the age header is complete, encrypted to $destinatarios public key(s)."
		echo "Whether it decrypts and holds the database cannot be verified without the private key: run this again with -i <private key> where you keep it."
		exit 3
	fi
	[[ -f "$IDENTIDAD" ]] || { echo "$IDENTIDAD is missing: give the private backup key (AGE-SECRET-KEY-…) with -i"; exit 1; }
	IDENTIDAD="$(cd "$(dirname "$IDENTIDAD")" && pwd)/$(basename "$IDENTIDAD")"
	# Entera a un fichero antes de abrirla: age solo da por buena la copia al final.
	if [[ -n "$IMAGEN" ]]; then
		docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
			--user "$(id -u):$(id -g)" -v "$IDENTIDAD:/clave:ro" --entrypoint age "$IMAGEN" \
			-d -i /clave < "$COPIA" > "$TMP/copia.tar" \
			|| { echo "The backup cannot be opened: wrong key, or the backup was changed or is incomplete. Nothing was touched."; exit 1; }
	elif command -v age >/dev/null; then
		age -d -i "$IDENTIDAD" -o "$TMP/copia.tar" "$COPIA" \
			|| { echo "The backup cannot be opened: wrong key, or the backup was changed or is incomplete. Nothing was touched."; exit 1; }
	else
		echo "age is needed to open the backup: install it (apt install age, dnf install age) or put the node's versiones.env in this folder."
		exit 1
	fi
	if [[ -n "$FIRMADA" ]]; then
		echo "Backup authenticated: signed by your node, complete, and nobody changed it."
	else
		echo "Backup decrypted and complete, but NOT authenticated (no valid signature): restore it only if you are sure where it comes from."
	fi
elif [[ "$CABECERA" == Salted__* || "$(head -c 8 "$COPIA" | tr -d '\0')" == "SDHMAC1" ]]; then
	[[ -f clave-copias ]] || { echo "clave-copias is missing: without it this backup (old format) cannot be decrypted"; exit 1; }
	if [[ "$CABECERA" == Salted__* ]]; then
		# El formato viejo no se autentica solo; la firma del nodo (la pone el actualizador
		# al reescribirla) sí: con ella, nadie la cambió.
		if [[ -n "$FIRMADA" ]]; then
			echo "Backup in the old format (AES-CBC), authenticated by your node's signature. New backups use age."
		else
			echo "WARNING: backup in the old format (AES-CBC without authentication): its integrity cannot be checked. New backups use age."
		fi
		openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:clave-copias -in "$COPIA" -out "$TMP/copia.tar" \
			|| { echo "The backup cannot be decrypted with clave-copias. Nothing was touched."; exit 1; }
	else
		# AES-CBC + HMAC-SHA256 (encrypt-then-MAC, lo que reescribe el actualizador): marca de 8
		# bytes, cuerpo de openssl enc y 32 de etiqueta. La etiqueta se comprueba ANTES de
		# descifrar; la clave del HMAC es sha256("sugardaddy-backup-mac-v1\n" + primera línea de
		# clave-copias), como en sensor/internal/actualizador/copias.go.
		TAM="$(wc -c < "$COPIA" | tr -d ' ')"
		if [[ "$TAM" -lt 56 ]]; then
			echo "The backup is truncated. Nothing was touched."
			exit 1
		fi
		CLAVEMAC="$({ printf 'sugardaddy-backup-mac-v1\n'; head -1 clave-copias | tr -d '\n'; } | openssl dgst -sha256 -r | cut -d' ' -f1)"
		ESPERADA="$(head -c $((TAM - 32)) "$COPIA" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$CLAVEMAC" -r | cut -d' ' -f1)"
		LEIDA="$(tail -c 32 "$COPIA" | od -An -v -tx1 | tr -d ' \n')"
		if [[ -z "$ESPERADA" || "$ESPERADA" != "$LEIDA" ]]; then
			echo "The backup does not authenticate (HMAC): it was changed or is damaged, or clave-copias is not its key. Nothing was opened or touched."
			exit 1
		fi
		echo "Backup authenticated (HMAC-SHA256 checked before decrypting): nobody changed it."
		tail -c +9 "$COPIA" | head -c $((TAM - 40)) |
			openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:clave-copias -out "$TMP/copia.tar" \
			|| { echo "The backup cannot be decrypted with clave-copias. Nothing was touched."; exit 1; }
	fi
else
	echo "$COPIA is not a Sugardaddy backup"
	exit 1
fi
# El tar se extrae como root y de él se copian ficheros con cp, que sigue los enlaces: un «.env»
# o una clave de ca-nodo/ que fuera un enlace simbólico a un fichero de esta máquina acabaría
# dentro del nodo. copia.sh solo mete ficheros normales y carpetas; con cualquier otra cosa
# (enlaces, dispositivos, tuberías) no se extrae nada.
# El listado va a un fichero y grep lo lee entero: con «tar -t | grep -q» y pipefail, grep sale
# al primer enlace, tar muere por SIGPIPE si queda listado por escribir y la tubería «falla»:
# un enlace seguido de miles de ficheros se daba por bueno.
tar -tvf "$TMP/copia.tar" > "$TMP/lista" 2>/dev/null || { echo "The backup is damaged (tar). Nothing was touched."; exit 1; }
if grep -q '^[^-d]' "$TMP/lista"; then
	echo "The backup holds something that is not a plain file or folder (a link, a device or a pipe): it is unsafe to restore and was not opened. Nothing was touched."
	exit 1
fi
# Nombres: nada absoluto ni con «..» (tar de GNU ya se niega, pero otros tar no), y un tope de
# entradas como el de copias.Comprobar (20000): un almacén hostil no llena el disco de nombres.
tar -tf "$TMP/copia.tar" > "$TMP/nombres" 2>/dev/null || { echo "The backup is damaged (tar). Nothing was touched."; exit 1; }
if [[ "$(wc -l < "$TMP/nombres" | tr -d ' ')" -gt 20000 ]] || grep -qE '^/|(^|/)\.\.(/|$)' "$TMP/nombres"; then
	echo "The backup has too many entries or names that climb out of its folder: it is unsafe to restore and was not opened. Nothing was touched."
	exit 1
fi
mkdir "$TMP/c"
# --no-same-owner: como root, tar pondría de dueño de lo extraído al uid que diga la copia, y cp -a
# se lo llevaría a la carpeta del nodo.
tar -C "$TMP/c" --no-same-owner -xf "$TMP/copia.tar" || { echo "The backup is damaged (tar). Nothing was touched."; exit 1; }
rm -f "$TMP/copia.tar"
# Ni setuid ni setgid en lo extraído: cp -a de ca-nodo/ los conservaría en la carpeta del nodo.
find "$TMP/c" \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} +
for f in consola.dump .env versiones.env; do
	[[ -s "$TMP/c/$f" ]] || { echo "The backup is incomplete: $f is missing. Nothing was touched."; exit 1; }
done
if [[ -n "$COMPROBAR" ]]; then
	echo "The backup can be restored: database, .env and versiones.env are there$([[ -d "$TMP/c/ca-nodo" ]] && echo ", and the node CA")."
	exit 0
fi

if [[ ! -f .env ]]; then
	echo "New machine: restoring .env, versiones.env and the CA root"
	cp "$TMP/c/.env" "$TMP/c/versiones.env" .
	chmod 600 .env
	[[ -f "$TMP/c/ca-raiz.crt" ]] && cp "$TMP/c/ca-raiz.crt" .
	[[ -d "$TMP/c/ca-nodo" && ! -e ca-nodo ]] && cp -a "$TMP/c/ca-nodo" .
fi
# Sigue cifrando para la misma clave pública y firmando con la misma clave (el kit
# de recuperación del cliente sigue valiendo).
[[ -f "$TMP/c/clave-copias.pub" && ! -e clave-copias.pub ]] && cp "$TMP/c/clave-copias.pub" .
if [[ -s "$TMP/c/clave-firma-copias" && ! -e clave-firma-copias ]]; then
	(umask 077 && cp "$TMP/c/clave-firma-copias" clave-firma-copias)
	[[ -f "$TMP/c/clave-firma-copias.pub" ]] && cp "$TMP/c/clave-firma-copias.pub" . && chmod 644 clave-firma-copias.pub
fi
if [[ -z "$FIRMADA" && -f "$TMP/c/clave-firma-copias.pub" ]]; then
	echo "The backup carries the node signing key $(cut -d' ' -f1-2 "$TMP/c/clave-firma-copias.pub"). Once restored, download the recovery kit again (console: Settings → Backups)."
fi
# Un nodo que ya pasó a su CA propia no vuelve a recibir la de Caddy, que se
# destruyó al cambiar (docs/diseno/ca-nodo.md): una copia anterior, sacada de
# la máquina antes del cambio, aún la llevaría.
if grep -q '^CA_NODO=nodo$' .env && [[ -d "$TMP/c/caddy" ]]; then
	find "$TMP/c/caddy" -depth \( -path '*/pki/authorities/local' -o -path '*/certificates/local' \) -exec rm -rf {} +
fi
dc() { docker compose --env-file .env --env-file versiones.env "$@"; }

read -r -p "The node database will be replaced with the one in the backup. Continue? [y/N] " ok
[[ "$ok" == "y" || "$ok" == "Y" ]] || { echo "Cancelled"; exit 1; }

dc up -d --wait postgres
# Pase lo que pase a partir de aquí, el nodo vuelve a quedar en marcha, salvo si la base ya
# es la de la copia y aún no se han cerrado sus sesiones y tokens: arrancar entonces
# devolvería los que se cerraron después (falla cerrado; simulacro del 2026-12-20).
SIN_CERRAR=""
trap 'rm -rf "$TMP"
if [[ -n "$SIN_CERRAR" ]]; then
	echo "The restore stopped before the sessions and API tokens of the backup were closed: the console stays stopped. Fix it and run the restore again."
else
	dc up -d >/dev/null 2>&1 || true
fi' EXIT
dc stop consola sensor actualizador >/dev/null 2>&1 || true
# Quién puede entrar y qué sensores valen no vuelve atrás con la copia (auditoría 2026-12-14,
# 30): si la base de esta máquina es la continuación de la copia (la cabeza de la auditoría de
# la copia está en su cadena), sus usuarios, factores, llaves y códigos de emergencia, cuentas
# desactivadas y credenciales de sensores se guardan aparte y se ponen encima de los de la copia.
# En una máquina nueva o recién instalada no hay de qué: quedan los de la copia.
CABEZA="$(dc exec -T postgres pg_restore -a -t auditoria_cabeza -f - < "$TMP/c/consola.dump" 2>/dev/null |
	awk '/^COPY /{d=1; next} d && /^\\\.$/{exit} d{print $2 " " $3; exit}')" || CABEZA=""
read -r ULTIMO HASH <<< "$CABEZA"
CONSERVA=""
if [[ "${ULTIMO:-}" =~ ^[0-9]+$ && "${HASH:-}" =~ ^[0-9a-f]+$ ]] &&
	[[ "$(dc exec -T postgres psql -U sugardaddy -d consola -tAq -c \
		"SELECT EXISTS (SELECT 1 FROM auditoria WHERE id = $ULTIMO AND hash = '$HASH')" 2>/dev/null)" == t ]]; then
	if ! dc exec -T postgres psql -U sugardaddy -d consola -v ON_ERROR_STOP=1 -q <<'SQL'
DROP SCHEMA IF EXISTS restaurar_previo CASCADE;
CREATE SCHEMA restaurar_previo;
DO $$
DECLARE t text;
BEGIN
	FOREACH t IN ARRAY ARRAY['usuarios_locales', 'factores_usuario', 'codigos_recuperacion_mfa',
		'recuperaciones_clave', 'llaves_emergencia', 'usuarios_acceso', 'sensores',
		'instaladores_sensor', 'certificados_sensor'] LOOP
		IF to_regclass('public.' || t) IS NOT NULL THEN
			EXECUTE format('CREATE TABLE restaurar_previo.%I AS TABLE public.%I', t, t);
		END IF;
	END LOOP;
	CREATE TABLE restaurar_previo.ajustes AS
		SELECT * FROM ajustes WHERE clave IN ('emergencia_alta', 'emergencia_codigo');
END $$;
SQL
	then
		echo "The current users, keys and sensor credentials could not be saved. Nothing was restored."
		exit 1
	fi
	CONSERVA=1
fi
# El rol de la auditoría inmutable (drizzle 0061) es del clúster, no de la base: pg_dump no lo
# lleva y en una máquina nueva no existe aún. Sin él, pg_restore falla en sus permisos.
dc exec -T postgres psql -U sugardaddy -d consola -v ON_ERROR_STOP=1 -q <<'SQL'
DO $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sugardaddy_auditoria') THEN
		CREATE ROLE sugardaddy_auditoria NOLOGIN;
	END IF;
END $$;
SQL
SIN_CERRAR=1
dc exec -T postgres pg_restore -U sugardaddy -d consola --clean --if-exists --no-owner < "$TMP/c/consola.dump"
# --no-owner deja todo a nombre de sugardaddy; estas dos funciones son del rol de la
# auditoría (escribir la cabeza y purgar: drizzle 0061), o la purga no puede borrar.
dc exec -T postgres psql -U sugardaddy -d consola -v ON_ERROR_STOP=1 -q <<'SQL'
DO $$
BEGIN
	IF to_regprocedure('auditoria_purgar(timestamptz)') IS NOT NULL THEN
		ALTER FUNCTION auditoria_purgar(timestamptz) OWNER TO sugardaddy_auditoria;
	END IF;
	IF to_regprocedure('auditoria_encadenar()') IS NOT NULL THEN
		ALTER FUNCTION auditoria_encadenar() OWNER TO sugardaddy_auditoria;
	END IF;
END $$;
SQL
if [[ -n "$CONSERVA" ]] && ! dc exec -T postgres psql -U sugardaddy -d consola -v ON_ERROR_STOP=1 -q <<'SQL'
BEGIN;
DO $$
DECLARE
	t text;
	cols text;
	ambas boolean;
BEGIN
	-- Primero se vacían (de las que cuelgan a las que mandan), luego se llenan al revés.
	FOREACH t IN ARRAY ARRAY['recuperaciones_clave', 'codigos_recuperacion_mfa', 'factores_usuario',
		'usuarios_locales', 'llaves_emergencia', 'usuarios_acceso', 'instaladores_sensor',
		'certificados_sensor'] LOOP
		IF to_regclass('public.' || t) IS NOT NULL AND to_regclass('restaurar_previo.' || t) IS NOT NULL THEN
			EXECUTE format('DELETE FROM public.%I', t);
		END IF;
	END LOOP;
	-- Los sensores se quedan (la cadena de eventos cuelga de ellos); solo cambian sus credenciales.
	-- Uno que esta máquina ya no tenía queda retirado y con un token que nadie conoce.
	IF to_regclass('public.sensores') IS NOT NULL AND to_regclass('restaurar_previo.sensores') IS NOT NULL THEN
		SELECT string_agg(format('%1$I = q.%1$I', column_name), ', ') INTO cols
			FROM information_schema.columns a
			WHERE table_schema = 'public' AND table_name = 'sensores'
				AND column_name IN ('clave_hash', 'clave_hash_siguiente', 'clave_siguiente_desde', 'retirado')
				AND EXISTS (SELECT 1 FROM information_schema.columns b WHERE b.table_schema = 'restaurar_previo'
					AND b.table_name = 'sensores' AND b.column_name = a.column_name);
		EXECUTE format('UPDATE public.sensores p SET %s FROM restaurar_previo.sensores q WHERE p.id = q.id', cols);
		UPDATE public.sensores SET clave_hash = md5(random()::text) || md5(random()::text)
			WHERE id NOT IN (SELECT id FROM restaurar_previo.sensores);
		IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
			AND table_name = 'sensores' AND column_name = 'retirado') THEN
			UPDATE public.sensores SET retirado = coalesce(retirado, now())
				WHERE id NOT IN (SELECT id FROM restaurar_previo.sensores);
		END IF;
	END IF;
	FOREACH t IN ARRAY ARRAY['usuarios_locales', 'factores_usuario', 'codigos_recuperacion_mfa',
		'recuperaciones_clave', 'llaves_emergencia', 'usuarios_acceso', 'instaladores_sensor',
		'certificados_sensor'] LOOP
		ambas := to_regclass('public.' || t) IS NOT NULL AND to_regclass('restaurar_previo.' || t) IS NOT NULL;
		CONTINUE WHEN NOT ambas;
		SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position) INTO cols
			FROM information_schema.columns a
			WHERE table_schema = 'public' AND table_name = t
				AND EXISTS (SELECT 1 FROM information_schema.columns b WHERE b.table_schema = 'restaurar_previo'
					AND b.table_name = t AND b.column_name = a.column_name);
		EXECUTE format('INSERT INTO public.%I (%s) SELECT %s FROM restaurar_previo.%I%s', t, cols, cols, t,
			CASE WHEN t IN ('instaladores_sensor', 'certificados_sensor')
				THEN ' WHERE sensor IN (SELECT id FROM public.sensores)' ELSE '' END);
	END LOOP;
	DELETE FROM ajustes WHERE clave IN ('emergencia_alta', 'emergencia_codigo');
	INSERT INTO ajustes (clave, valor) SELECT clave, valor FROM restaurar_previo.ajustes;
END $$;
DROP SCHEMA restaurar_previo CASCADE;
COMMIT;
SQL
then
	echo "The users, keys and sensor credentials of this machine could not be put back over the backup: the console stays stopped."
	echo "They are kept in the schema restaurar_previo of the database. Fix it and run the restore again."
	trap 'rm -rf "$TMP"' EXIT
	exit 1
fi
if [[ -n "$CONSERVA" ]]; then
	echo "Users, second factors, emergency keys, disabled accounts and sensor credentials kept as they were on this machine, not as in the backup."
else
	echo "WARNING: users, emergency keys and sensor credentials come from the backup (new machine, or this database does not follow from it). Remove in Settings any access that was removed after the backup was made."
fi
# La copia es de antes: devolvería sesiones abiertas, tokens de API y códigos para
# recuperar la contraseña que se cerraron o revocaron después. Se cierran todos; quien
# los necesite entra otra vez, crea un token nuevo o pide otro código (auditoría del
# 2026-11-14, §5). Una copia de una versión sin alguna de las tablas se salta esa parte.
if ! dc exec -T postgres psql -U sugardaddy -d consola -v ON_ERROR_STOP=1 -q <<'SQL'
DO $$
BEGIN
	IF to_regclass('public.sesiones') IS NOT NULL THEN
		UPDATE sesiones SET cerrada = now() WHERE cerrada IS NULL;
	END IF;
	IF to_regclass('public.tokens_api') IS NOT NULL THEN
		UPDATE tokens_api SET revocado = now(), revocado_por = 'restore' WHERE revocado IS NULL;
	END IF;
	IF to_regclass('public.recuperaciones_clave') IS NOT NULL THEN
		UPDATE recuperaciones_clave SET cerrada = now() WHERE cerrada IS NULL;
	END IF;
END $$;
SQL
then
	echo "The console sessions and API tokens from the backup could not be closed: the console stays stopped."
	echo "Fix it and run the restore again, or close them in the database before starting it."
	trap 'rm -rf "$TMP"' EXIT
	exit 1
fi
SIN_CERRAR=""
echo "Sessions from the backup closed and its API tokens and password recovery codes revoked: sign in again and create new tokens if you need them."
if [[ -d "$TMP/c/caddy" ]]; then
	dc stop https >/dev/null 2>&1 || true
	# En una máquina nueva aún no hay contenedor al que copiar: se crea sin arrancarlo.
	dc up --no-start --no-deps https
	dc cp "$TMP/c/caddy/." https:/data
	# docker cp conserva el usuario de quien restaura; Caddy corre sin
	# capacidades y no podría leer su propia CA. Se devuelven a root con un
	# contenedor puntual con las capacidades justas para hacerlo, y nada más.
	dc run --rm --no-deps --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add DAC_READ_SEARCH --cap-add FOWNER \
		--entrypoint chown https -R 0:0 /data
fi
dc up -d --wait
echo "Restored. Check the console and the audit log."
