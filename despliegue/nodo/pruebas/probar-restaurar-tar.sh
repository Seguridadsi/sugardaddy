#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prueba, en un contenedor Ubuntu como root, que restaurar.sh no abre una copia cuyo tar lleva
# algo que no sea un fichero o una carpeta (enlaces simbólicos, enlaces duros, dispositivos): el
# tar se extrae como root y luego `cp` sigue un «.env» que apunta a un fichero de la máquina.
# Una copia normal (con ca-nodo/ y todo) sigue pasando.
#
#   despliegue/nodo/pruebas/probar-restaurar-tar.sh
set -uo pipefail

if [[ -z "${DENTRO:-}" ]]; then
	AQUI="$(cd "$(dirname "$0")" && pwd)"
	exec docker run --rm --platform linux/amd64 -e DENTRO=1 -v "$AQUI/..:/fuente:ro" ubuntu:24.04 \
		bash /fuente/pruebas/probar-restaurar-tar.sh
fi

MAL=0
mal() { echo "MAL: $*" >&2; MAL=1; }
apt-get update -qq > /dev/null && apt-get install -y -qq --no-install-recommends age openssh-client > /dev/null 2>&1 || { echo "no se pudo instalar age y openssh-client"; exit 1; }

mkdir -p /nodo /t && cd /nodo || exit 1
cp /fuente/restaurar.sh .
: > versiones.env # sin ACTUALIZADOR_IMAGEN: usa el age de la máquina
age-keygen -o clave.age 2> /dev/null
PUB="$(age-keygen -y clave.age)"

# copia <nombre> <ordenes que dejan los ficheros en el directorio actual>
copia() {
	local n="$1"
	shift
	rm -rf /t/c && mkdir /t/c && (cd /t/c && echo PGDMP > consola.dump && echo SUGARDADDY_VERSION=1.0.0 > versiones.env && echo NODO_ID=n1 > .env && "$@")
	tar --sort=name ${TAR_EXTRA:+"$TAR_EXTRA"} -C /t/c -cf - . | age -r "$PUB" > "/nodo/$n.tar.age"
}
normal() { mkdir ca-nodo && echo clave > ca-nodo/ca.key; }
con_enlace_env() { rm .env && ln -s /etc/hostname .env; }
con_enlace_ca() { mkdir ca-nodo && ln -s /etc/shadow ca-nodo/ca.key; }
con_enlace_duro() { ln /etc/hostname /t/duro 2> /dev/null; mkdir ca-nodo && ln consola.dump ca-nodo/otro; }
con_fifo() { mkfifo ca.fifo; }
# Un enlace al principio y un listado de más de 64 KB detrás: con «tar -t | grep -q» y pipefail,
# grep sale al primer enlace, tar muere por SIGPIPE y la tubería «falla» (el enlace se daba por bueno).
con_enlace_y_listado_largo() {
	ln -s /etc/hostname .env.otro
	for i in $(seq 1 3000); do : > "relleno-con-un-nombre-largo-para-que-el-listado-pese-$i-xxxxxxxxxxxxxxxxxxxxxxxx"; done
}

# Un nombre que sale de la carpeta (../fuera) y más entradas que el tope (20000): se rechazan sin abrirlas.
con_nombre_fuera() { echo x > x; }
con_demasiadas() { mkdir m && (cd m && seq 1 20100 | xargs touch); }

probar() { # nombre esperado(0|1) ordenes…
	local n="$1" esperado="$2"
	shift 2
	copia "$n" "$@"
	bash restaurar.sh --unsigned --comprobar -i clave.age "$n.tar.age" > "/t/$n.out" 2>&1
	local rc=$?
	if [[ $esperado == 0 && $rc != 0 ]]; then mal "$n: debería poder restaurarse (rc=$rc)"; cat "/t/$n.out" >&2; fi
	if [[ $esperado == 1 && $rc == 0 ]]; then mal "$n: se ha aceptado una copia con algo que no es fichero ni carpeta"; fi
	if [[ $esperado == 1 && $rc != 0 ]] && ! grep -q "unsafe" "/t/$n.out"; then mal "$n: rechazada, pero no por el motivo (debería decir «unsafe»)"; cat "/t/$n.out" >&2; fi
}
probar normal 0 normal
probar enlace-env 1 con_enlace_env
probar enlace-ca 1 con_enlace_ca
probar duro 1 con_enlace_duro
probar fifo 1 con_fifo
probar listado-largo 1 con_enlace_y_listado_largo
TAR_EXTRA='--transform=s,^\./x$,../x,' probar nombre-fuera 1 con_nombre_fuera
probar demasiadas 1 con_demasiadas

# Aviso (sin parar) al restaurar la copia de otro nodo: firmada de verdad con ssh-keygen.
ssh-keygen -q -t ed25519 -N '' -f /t/firma
cp /t/firma.pub clave-firma-copias.pub
firmar() { # copia nodo-firmado
	local f="$1" m="/t/m-$1"
	{
		echo "sugardaddy-backup-signature v1"
		echo "file $f"
		echo "bytes $(wc -c < "$f" | tr -d ' ')"
		echo "sha256 $(sha256sum "$f" | cut -d' ' -f1)"
		echo "node $2"
		echo "date 2026-12-05T00:00:00Z"
		echo "version 1.0.0"
	} > "$m"
	rm -f "$m.sig"
	ssh-keygen -q -Y sign -f /t/firma -n sugardaddy-backup "$m" && cat "$m" "$m.sig" > "$f.firma"
}
firmada() { # nodo-en-la-copia nodo-de-esta-carpeta («» = carpeta sin .env)
	copia firmada normal
	firmar firmada.tar.age "$1"
	if [[ -n $2 ]]; then echo "NODO_ID=$2" > .env; else rm -f .env; fi
	bash restaurar.sh --comprobar -i clave.age firmada.tar.age > /t/firmada.out 2>&1
	echo $?
}
rc="$(firmada n1 n2)"
{ [[ $rc == 0 ]] && grep -q "^Signature verified" /t/firmada.out; } || { mal "copia firmada de otro nodo: debería restaurarse (rc=$rc)"; cat /t/firmada.out >&2; }
grep -q "WARNING: this backup was made by node n1 and this folder belongs to node n2" /t/firmada.out || { mal "copia de otro nodo: falta el aviso"; cat /t/firmada.out >&2; }
rc="$(firmada n1 n1)"
{ [[ $rc == 0 ]] && ! grep -q "belongs to node" /t/firmada.out; } || { mal "copia del mismo nodo: no debería avisar (rc=$rc)"; cat /t/firmada.out >&2; }
rc="$(firmada n1 "")"
{ [[ $rc == 0 ]] && ! grep -q "belongs to node" /t/firmada.out; } || { mal "carpeta sin .env: no debería avisar (rc=$rc)"; cat /t/firmada.out >&2; }

[[ $MAL == 0 ]] && echo "TODO BIEN"
exit $MAL
