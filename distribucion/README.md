# Distribution channels

Where Sugardaddy Community can be installed from, besides `despliegue/nodo/instalar.sh` on Ubuntu or Debian.

| Channel                            | How                                                                                  | Status                            |
| ---------------------------------- | ------------------------------------------------------------------------------------ | --------------------------------- |
| Docker Hub                         | The node images, copied from ghcr.io with the same digest; overview in `docker-hub/` | Ready; copies at the next release |
| Proxmox VE                         | `proxmox/sugardaddy-vm.sh` creates a VM that opens the setup assistant               | Ready; tested on Proxmox VE 8.4   |
| TrueNAS, Synology, QNAP            | Community virtual machine image, imported in their VM managers (`vm/`)               | Ready                             |
| VMware and Hyper-V                 | Community virtual machine image, OVA and VHDX (`vm/`)                                | Ready                             |
| Azure Marketplace, AWS Marketplace | Community virtual machine image as a marketplace offer                               | Planned                           |
