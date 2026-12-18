# Sugardaddy Community

**Deception and honeypots for your network, free and open source.** Sugardaddy places services on your network that look real (an SSH server, a printer, a database) but are decoys. Nobody at your company has a reason to touch them: whoever does is an intruder, and you know it the moment it happens.

These images are the pieces of a Sugardaddy node:

| Image                     | What it is                                                          |
| ------------------------- | ------------------------------------------------------------------- |
| `sugardaddy-consola`      | The web console where you deploy decoys and see what happens        |
| `sugardaddy-sensor`       | Runs the decoys, isolated and with no internet access               |
| `sugardaddy-actualizador` | Keeps the node up to date, only with versions signed by SeguridadSI |

**Do not run them on their own with `docker run`.** A node also needs its own secrets, firewall rules, decoy isolation and a signed version file, which the installer prepares. Install it like this, on an always-on Linux x86_64 machine or VM with its own IP on the network you want to watch:

```bash
git clone https://github.com/Seguridadsi/sugardaddy.git
cd sugardaddy
sudo despliegue/nodo/instalar.sh
```

On **Proxmox VE**, run this in the host shell as root. The checksum below pins the script to the copy reviewed for this guide. If verification fails, stop and check the current Docker Hub instructions.

En **Proxmox VE**, ejecuta este bloque como root en la consola del servidor. La suma comprueba que el script coincide con la copia revisada para esta guía. Si falla, detente y consulta las instrucciones actuales de Docker Hub.

```bash
(
  set -e
  script=$(mktemp)
  trap 'rm -f "$script"' EXIT
  curl -fsSL https://raw.githubusercontent.com/Seguridadsi/sugardaddy/main/distribucion/proxmox/sugardaddy-vm.sh -o "$script"
  printf '%s  %s\n' 7d8a97baf2ae830c891905d3cae9dec0ea58a116378a1766404240a197c8ecbc "$script" | sha256sum -c -
  bash "$script"
)
```

- Source code, guide and changelog: <https://github.com/Seguridadsi/sugardaddy>
- Security policy: <https://github.com/Seguridadsi/sugardaddy/blob/main/SECURITY.md>
- License: AGPL-3.0

The same images, with the same digests and signed build provenance, are published at `ghcr.io/seguridadsi`. Installed nodes download them from there, by digest, as stated in each signed version.
