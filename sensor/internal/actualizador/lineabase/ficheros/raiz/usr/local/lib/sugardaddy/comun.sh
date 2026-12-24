# SPDX-License-Identifier: AGPL-3.0-only
# Funciones comunes de los scripts del appliance de Sugardaddy (se cargan con «.»).
# shellcheck shell=bash

SD_ETC=/etc/sugardaddy
SD_ESTADO=/var/lib/sugardaddy
SD_RUN=/run/sugardaddy
SD_LOG=/var/log/sugardaddy
# Lo que el cliente tiene que guardar, tras un alta desatendida (ver alta).
SD_GUARDAR=$SD_ESTADO/para-guardar
# Con el disco de datos cifrado (ver «disco»), va dentro de él: la clave de
# recuperación del disco y la contraseña inicial no quedan en el disco del sistema.
SD_DATOS=/var/lib/sugardaddy-datos
# shellcheck disable=SC2034 # used by the scripts that source this file
mountpoint -q "$SD_DATOS" 2>/dev/null && SD_GUARDAR=$SD_DATOS/para-guardar
# Lo escribe construir.sh: versión del appliance, panel por defecto y base. Se lee clave a
# clave y nunca se ejecuta: está en una carpeta que AIDE no vigila, y cargarlo con «.»
# daría a quien lo cambiase una orden de root en cada arranque (revisión del 2026-12-02).
sd_leer_appliance() {
	local k v
	[[ -r $SD_ETC/appliance.env ]] || return 0
	while IFS='=' read -r k v || [[ -n $k ]]; do
		case $k in
			APPLIANCE_VERSION | EDICION | PLATAFORMA | PANEL_POR_DEFECTO | APPLIANCE_BASE | DOCKER_VERSION | CONTAINERD_VERSION | COMPOSE_VERSION | GVISOR_VERSION | GVISOR_SHA512 | USERNS_REMAP | ALTA_DESTINOS | LINEA_BASE | APPLIANCE_COMMIT | APPLIANCE_ARBOL) ;;
			*) continue ;;
		esac
		# Como los escribe construir.sh: tal cual o entre comillas dobles.
		if [[ $v == \"*\" ]]; then v="${v:1:${#v}-2}"; fi
		printf -v "$k" '%s' "$v"
	done < "$SD_ETC/appliance.env"
}
sd_leer_appliance
APPLIANCE_VERSION="${APPLIANCE_VERSION:-unknown}"
PANEL_POR_DEFECTO="${PANEL_POR_DEFECTO:-}"
# cloud: alta con código del panel (alta); community: instala la última Community firmada (community).
EDICION="${EDICION:-cloud}"
# hipervisor (Proxmox, Hyper-V, VMware, NAS), azure (la imagen de Azure Marketplace) o
# aws (la AMI de AWS Marketplace): en las dos nubes, red, nombre y usuario de
# administración los pone la nube; ver TECNICO.md.
PLATAFORMA="${PLATAFORMA:-hipervisor}"
es_nube() { [[ $PLATAFORMA == azure || $PLATAFORMA == aws ]]; }
# En las nubes, el SSH de administración se va a este puerto al instalar Community: el
# 22 es para la trampa de SSH.
SD_SSH_PUERTO_NUBE=22022
# Cómo se llama el cortafuegos de la nube, para los avisos al cliente.
case $PLATAFORMA in
	aws) SD_CORTAFUEGOS_NUBE="the instance's security group" ;;
	*) SD_CORTAFUEGOS_NUBE="the VM's network security group" ;;
esac
# IMDS de AWS con IMDSv2 (la AMI lo exige: sin token no contesta). Imprime el valor
# de la ruta (p. ej. meta-data/public-ipv4) o nada. Sin proxy: es local a la máquina.
imds_aws() {
	local token
	token="$(curl -fsS --noproxy '*' --max-time 3 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
		http://169.254.169.254/latest/api/token 2>/dev/null)" || return 0
	curl -fsS --noproxy '*' --max-time 3 -H "X-aws-ec2-metadata-token: $token" \
		"http://169.254.169.254/latest/$1" 2>/dev/null || true
}

umask 077
mkdir -p "$SD_ESTADO" "$SD_RUN" "$SD_LOG"

# Lo que enseña la pantalla: una línea por tema (preparar, alta), escrita de golpe.
estado() {
	printf '%s\n' "$2" > "$SD_RUN/estado-$1.tmp" && mv -f "$SD_RUN/estado-$1.tmp" "$SD_RUN/estado-$1"
}
leer_estado() { cat "$SD_RUN/estado-$1" 2>/dev/null || true; }

# La primera tarjeta de red «de verdad» (eth0, ens160, enp1s0…), no las de Docker.
interfaz_lan() {
	local i
	for i in /sys/class/net/e*; do
		[[ -e $i ]] && { basename "$i"; return 0; }
	done
	return 1
}

ips_lan() { ip -4 -o addr show scope global 2>/dev/null | awk '$2 ~ /^e/ {print $4}' | paste -sd' ' -; }
puerta_lan() { ip -4 route show default 2>/dev/null | awk '{print $3; exit}'; }
dns_lan() {
	local i
	i="$(interfaz_lan)" || return 0
	resolvectl dns "$i" 2>/dev/null | sed 's/^[^:]*: *//' | tr -s ' '
}

# Una línea sin caracteres de control (escapes ANSI, retornos de carro…): lo que viene de la red
# (el panel, un proxy) y acaba en la pantalla de la consola o en un fichero de estado no puede
# redibujarla ni falsear lo que dice.
sin_control() { tr -d '\000-\037\177'; }

alta_hecha() { [[ -s $SD_ESTADO/alta ]]; }
preparada() { [[ -f $SD_ESTADO/preparado ]]; }
valor_alta() { sed -n "s/^$1=//p" "$SD_ESTADO/alta" 2>/dev/null | head -1; }

# La versión firmada que se va a instalar no puede ser anterior a la mínima de la primera
# etapa que lleva esta imagen (SD_VERSION_MINIMA de etapa1.sh, la misma que exige en Cloud):
# una versión antigua con firma buena (la sirve quien esté en medio, p. ej. un proxy que
# inspecciona TLS) dejaría la máquina con fallos ya corregidos. Número a número, como texto
# de cifras sin ceros a la izquierda: sin aritmética, sin desbordes ni octales. Sin mínima
# legible o con una versión que no es X.Y.Z, no se acepta nada.
version_aceptable() {
	local v="${1:-}" a b x y i
	[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]] || return 1
	a="${v%%-*}"
	b="$(sed -n "s/^SD_VERSION_MINIMA='\([0-9][0-9.]*\)'\$/\1/p" "${SD_ETAPA1:-/usr/local/lib/sugardaddy/etapa1.sh}" 2>/dev/null | head -1)"
	[[ $b =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
	for i in 1 2 3; do
		x="${a%%.*}" y="${b%%.*}"
		a="${a#*.}" b="${b#*.}"
		x="${x#"${x%%[!0]*}"}" y="${y#"${y%%[!0]*}"}"
		x="${x:-0}" y="${y:-0}"
		if [[ ${#x} -ne ${#y} ]]; then
			[[ ${#x} -gt ${#y} ]]
			return
		fi
		if [[ $x != "$y" ]]; then
			[[ $x > $y ]]
			return
		fi
	done
	return 0
}

# Proxy de salida (docs/diseno/proxy-salida.md): lo pone la opción 8 de la pantalla
# (o el alta desatendida) con el script «proxy». Se lee, no se ejecuta.
SD_PROXY_ENV=$SD_ETC/proxy.env
SD_PROXY_CA_FICHERO=$SD_ETC/proxy-ca.crt
valor_proxy() { sed -n "s/^$1=//p" "$SD_PROXY_ENV" 2>/dev/null | head -1; }
# Exporta lo que necesitan curl, la primera etapa y instalar.sh.
cargar_proxy() {
	local p n
	p="$(valor_proxy SUGARDADDY_PROXY)"
	n="$(valor_proxy SUGARDADDY_NO_PROXY)"
	if [[ -n $p ]]; then
		export SUGARDADDY_PROXY="$p" https_proxy="$p" HTTPS_PROXY="$p" http_proxy="$p" HTTP_PROXY="$p"
		export SUGARDADDY_NO_PROXY="${n:-none}" no_proxy="localhost,127.0.0.1${n:+,$n}" NO_PROXY="localhost,127.0.0.1${n:+,$n}"
	else
		export SUGARDADDY_PROXY=none SUGARDADDY_NO_PROXY=none
	fi
	if [[ -s $SD_PROXY_CA_FICHERO ]]; then
		export SUGARDADDY_PROXY_CA="$SD_PROXY_CA_FICHERO"
		cat /etc/ssl/certs/ca-certificates.crt "$SD_PROXY_CA_FICHERO" > "$SD_RUN/ca-curl.pem" 2>/dev/null \
			&& export CURL_CA_BUNDLE="$SD_RUN/ca-curl.pem"
	else
		export SUGARDADDY_PROXY_CA=none
	fi
}
# Lo que enseña la pantalla, sin la contraseña.
proxy_visible() {
	local p
	p="$(valor_proxy SUGARDADDY_PROXY)"
	[[ -n $p ]] || { echo "none (direct)"; return; }
	printf '%s' "$p" | sed -E 's#//[^@]*@#//***@#'
	[[ -s $SD_PROXY_CA_FICHERO ]] && printf ' · with company CA'
	echo
}
