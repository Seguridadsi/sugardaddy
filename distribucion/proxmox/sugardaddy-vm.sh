#!/usr/bin/env bash
#
# Sugardaddy Community on Proxmox VE: creates a virtual machine ready for the setup assistant.
#
# Run it in the Proxmox host shell (Datacenter → node → Shell), as root:
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/Seguridadsi/sugardaddy/main/distribucion/proxmox/sugardaddy-vm.sh)"
#
# What it does, and nothing else:
#   1. Downloads the official Ubuntu Server 24.04 LTS cloud image and checks its SHA-256.
#   2. Creates a VM (2 vCPU, 4 GB, 64 GB disk, UEFI, virtual TPM 2.0, QEMU agent) on the
#      bridge and storage you choose, with cloud-init.
#   3. On first boot the VM installs git, downloads Sugardaddy Community and, the first time
#      you sign in on its console, starts the same setup assistant as on any Ubuntu machine.
#
# Why a VM and not an LXC container: decoys are meant to be attacked. In a VM an escape stays
# inside the VM; in an LXC container it would share the Proxmox host kernel.
#
# Variables (optional): SD_VMID, SD_NOMBRE (VM name), SD_PUENTE (bridge, default vmbr0),
# SD_ALMACEN (storage for the disk), SD_SNIPPETS (storage with "snippets" content, default local),
# SD_RAM (MB, default 4096), SD_CPU (default 2), SD_DISCO (GB, default 64), SD_SI=1 (no questions).
#
# Comentario interno: script de catálogo de Community (docs/pendientes.md, «Distribución»).
# Se publica en el repositorio público por construir-community.sh. Probarlo en un Proxmox real
# antes de proponerlo a community-scripts.
set -Eeuo pipefail

ROJO=$'\e[31m' VERDE=$'\e[32m' NEGRITA=$'\e[1m' FIN=$'\e[0m'
paso() { echo "${NEGRITA}==> $*${FIN}"; }
bien() { echo "${VERDE}✓${FIN} $*"; }
fallo() { echo "${ROJO}✗ $*${FIN}" >&2; exit 1; }
trap 'fallo "Something failed on line $LINENO. Nothing else was changed; any half-created VM is listed above."' ERR

pregunta() { # texto valor-por-defecto -> respuesta
	local r
	if [[ "${SD_SI:-}" == 1 || ! -t 0 ]]; then echo "$2"; return; fi
	read -r -p "$1 [$2]: " r </dev/tty
	echo "${r:-$2}"
}

[[ $EUID -eq 0 ]] || fallo "Run it as root in the Proxmox host shell."
command -v qm >/dev/null && command -v pvesm >/dev/null || fallo "This is not a Proxmox VE host (qm and pvesm are missing)."
[[ "$(dpkg --print-architecture 2>/dev/null)" == amd64 ]] || fallo "Sugardaddy needs an x86_64 (amd64) host."

echo
echo "${NEGRITA}Sugardaddy Community — virtual machine for Proxmox VE${FIN}"
echo "Deception and honeypots for your network. Free and open source: https://github.com/Seguridadsi/sugardaddy"
echo

VMID="${SD_VMID:-$(pvesh get /cluster/nextid)}"
VMID="$(pregunta "VM ID" "$VMID")"
[[ "$VMID" =~ ^[0-9]+$ ]] || fallo "The VM ID must be a number."
qm status "$VMID" >/dev/null 2>&1 && fallo "VM $VMID already exists. Choose another ID."
NOMBRE="$(pregunta "VM name" "${SD_NOMBRE:-sugardaddy}")"
[[ "$NOMBRE" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$ ]] || fallo "The name may only have letters, digits, dots and hyphens."

# The VM must sit on the network it watches, with its own IP: a bridge to that network.
PUENTES="$(ip -o link show type bridge | awk -F': ' '{print $2}' | tr '\n' ' ')"
echo "Bridges on this host: ${PUENTES:-none}"
PUENTE="$(pregunta "Bridge on the network to watch" "${SD_PUENTE:-vmbr0}")"
ip link show "$PUENTE" >/dev/null 2>&1 || fallo "There is no bridge called $PUENTE."

ALMACENES="$(pvesm status -content images 2>/dev/null | awk 'NR>1 && $3=="active" {print $1}' | tr '\n' ' ')"
[[ -n "$ALMACENES" ]] || fallo "No active storage accepts VM disks."
echo "Storage for VM disks: $ALMACENES"
ALMACEN="$(pregunta "Storage for the disk" "${SD_ALMACEN:-$(echo "$ALMACENES" | awk '{print $1}')}")"
grep -qw -- "$ALMACEN" <<<"$ALMACENES" || fallo "$ALMACEN does not accept VM disks or is not active."

SNIPPETS="${SD_SNIPPETS:-local}"
if ! pvesm status -content snippets 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx -- "$SNIPPETS"; then
	echo "Cloud-init needs a storage with the \"snippets\" content type. \"$SNIPPETS\" does not have it."
	echo "Enable it in Datacenter → Storage → $SNIPPETS → Content → Snippets, or run:"
	echo "  pvesm set $SNIPPETS --content \"\$(pvesm config $SNIPPETS 2>/dev/null | awk '/content/ {print \$2}'),snippets\""
	fallo "Enable snippets on $SNIPPETS (or set SD_SNIPPETS to one that has them) and run this again."
fi
RUTA_SNIPPETS="$(pvesm path "$SNIPPETS:snippets/x" | sed 's#/x$##')"

RAM="${SD_RAM:-4096}" CPU="${SD_CPU:-2}" DISCO="${SD_DISCO:-64}"
echo
echo "About to create VM $VMID \"$NOMBRE\": $CPU vCPU, $RAM MB, ${DISCO} GB on $ALMACEN, network $PUENTE (DHCP)."
[[ "$(pregunta "Continue? (y/n)" y)" =~ ^[yY] ]] || fallo "Cancelled. Nothing was changed."

# 1. The Ubuntu image, checked against Canonical's checksum list.
paso "Downloading Ubuntu Server 24.04 LTS (cloud image)"
BASE="https://cloud-images.ubuntu.com/releases/noble/release"
IMG="ubuntu-24.04-server-cloudimg-amd64.img"
CACHE="/var/lib/vz/template/cache/sugardaddy"
mkdir -p "$CACHE"
curl -fsSL "$BASE/SHA256SUMS" -o "$CACHE/SHA256SUMS"
if ! (cd "$CACHE" && grep " \*\?$IMG\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c --status 2>/dev/null); then
	curl -fL --progress-bar "$BASE/$IMG" -o "$CACHE/$IMG"
	(cd "$CACHE" && grep " \*\?$IMG\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c --status) \
		|| fallo "The downloaded image does not match Ubuntu's checksum. Run it again."
fi
bien "Image checked"

# 2. First-boot instructions (cloud-init vendor data): only git, the repository and the
# hook that opens the assistant on the first console sign-in. The installer does the rest.
paso "Writing the first-boot configuration"
# Sin «tr </dev/urandom | head»: con pipefail, el SIGPIPE de tr tumbaba el script.
PASS="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc "A-HJ-NP-Za-km-z2-9" | cut -c1-16)"
[[ ${#PASS} -eq 16 ]] || fallo "Could not generate the password."
mkdir -p "$RUTA_SNIPPETS"
cat >"$RUTA_SNIPPETS/sugardaddy-$VMID.yaml" <<'YAML'
#cloud-config
package_update: true
packages: [git, qemu-guest-agent, ca-certificates, curl]
write_files:
  - path: /etc/profile.d/99-sugardaddy-setup.sh
    permissions: '0644'
    content: |
      # Opens the Sugardaddy setup assistant on the first interactive sign-in,
      # until the node is installed.
      if [ -t 0 ] && [ -t 1 ] && [ ! -f /opt/sugardaddy/.env ] && [ -x /opt/sugardaddy-src/despliegue/nodo/instalar.sh ]; then
        echo
        echo "Sugardaddy is not installed yet. Starting the setup assistant..."
        echo "(To skip it now press Ctrl+C; to run it later: sudo /opt/sugardaddy-src/despliegue/nodo/instalar.sh)"
        sleep 2
        sudo /opt/sugardaddy-src/despliegue/nodo/instalar.sh
      fi
runcmd:
  - [systemctl, enable, --now, qemu-guest-agent]
  - [git, clone, --depth, '1', 'https://github.com/Seguridadsi/sugardaddy.git', /opt/sugardaddy-src]
YAML
bien "Saved in $SNIPPETS:snippets/sugardaddy-$VMID.yaml"

# 3. The VM.
paso "Creating VM $VMID"
qm create "$VMID" --name "$NOMBRE" --description "Sugardaddy Community node. https://github.com/Seguridadsi/sugardaddy" \
	--tags sugardaddy --ostype l26 --machine q35 --bios ovmf --cpu host --cores "$CPU" --memory "$RAM" \
	--scsihw virtio-scsi-single --net0 "virtio,bridge=$PUENTE" --agent enabled=1 \
	--serial0 socket --vga serial0 --onboot 1 >/dev/null
qm set "$VMID" --efidisk0 "$ALMACEN:0,efitype=4m,pre-enrolled-keys=0" >/dev/null
# Virtual TPM: the installer can seal secrets in it when the node supports it.
qm set "$VMID" --tpmstate0 "$ALMACEN:0,version=v2.0" >/dev/null 2>&1
qm set "$VMID" --scsi0 "$ALMACEN:0,import-from=$CACHE/$IMG,discard=on,ssd=1,iothread=1" >/dev/null
qm resize "$VMID" scsi0 "${DISCO}G" >/dev/null
qm set "$VMID" --boot order=scsi0 --ide2 "$ALMACEN:cloudinit" --ipconfig0 ip=dhcp \
	--ciuser sugardaddy --cipassword "$PASS" --cicustom "vendor=$SNIPPETS:snippets/sugardaddy-$VMID.yaml" >/dev/null
bien "VM created"

paso "Starting it"
# swtpm escribe una docena de líneas al arrancar: solo se enseñan si falla.
qm start "$VMID" >/tmp/sugardaddy-qm-start.log 2>&1 || { cat /tmp/sugardaddy-qm-start.log; fallo "VM $VMID did not start."; }
bien "VM $VMID is starting (the first boot takes 2–5 minutes)"

cat <<FIN

${NEGRITA}Next step${FIN}
  1. Open the VM console: Proxmox → $NOMBRE ($VMID) → Console (or: qm terminal $VMID).
  2. When it shows the login prompt, sign in:
       user:     sugardaddy
       password: $PASS
     (shown only now; change it with "passwd" after signing in)
  3. The Sugardaddy setup assistant starts by itself. It checks the machine, asks four
     questions and shows a summary before changing anything.

The VM takes its IP from your DHCP. Decoys need that IP to be reachable from your devices.
Guide: https://github.com/Seguridadsi/sugardaddy/blob/main/docs/INSTALL.md
FIN
