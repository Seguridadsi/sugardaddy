# Sugardaddy Community as a virtual machine

A ready-made virtual machine for your hypervisor or NAS. Import it, turn it on, press **1** on its screen, type your company name, and it installs the latest Sugardaddy Community signed by SeguridadSI. There is no user, no password and nothing to configure inside: the machine's screen is the only interface, and the console is a web page.

## Download

From the [Releases](https://github.com/Seguridadsi/sugardaddy/releases) of this repository, the latest `community-vm-…`. Download only the file for your platform, and `SHA256SUMS`:

| Platform                                                               | File                                |
| ---------------------------------------------------------------------- | ----------------------------------- |
| Proxmox, KVM, TrueNAS SCALE, Synology VMM, QNAP Virtualization Station | `sugardaddy-community-….qcow2`      |
| VMware ESXi or Workstation                                             | `sugardaddy-community-….ova`        |
| Hyper-V (Windows 10/11 Pro, Windows Server)                            | `sugardaddy-community-…-hyperv.zip` |

Check the download before importing it: `sha256sum -c SHA256SUMS --ignore-missing` must say **OK** (on Windows: `Get-FileHash` and compare with the line in `SHA256SUMS`).

## What the machine needs

- 2 virtual CPUs, 4 GB of memory and a 64 GB disk (thin: about 3 GB at first).
- A network adapter **bridged** to the network you want to watch, so the machine gets its own IP on it (DHCP or static). Not NAT: attackers must reach the decoys, and you need to see their real IP.
- Outbound HTTPS (443) to `raw.githubusercontent.com`, `github.com`, `ghcr.io`, `pkg-containers.githubusercontent.com` and `registry-1.docker.io`, plus Ubuntu and Docker updates (`archive.ubuntu.com`, `security.ubuntu.com`, `download.docker.com`). An outbound proxy is supported: option **8** on the machine's screen.
- UEFI boot. A virtual **TPM 2.0** is recommended: the data disk is encrypted and its key is sealed in the TPM.

## Step by step

### Proxmox VE

Easiest: the [one-line script](../proxmox/sugardaddy-vm.sh) creates the VM for you. To import this image instead, in the host shell:

```bash
qm create 200 --name sugardaddy --memory 4096 --cores 2 --cpu host --machine q35 --bios ovmf \
  --efidisk0 local-lvm:0,efitype=4m,pre-enrolled-keys=0 --tpmstate0 local-lvm:0,version=v2.0 \
  --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-single --serial0 socket --onboot 1
qm set 200 --scsi0 local-lvm:0,import-from=/root/sugardaddy-community-<version>.qcow2 --boot order=scsi0
qm start 200
```

### TrueNAS SCALE

**Virtualization → Add**: Linux, UEFI, 2 CPUs, 4096 MB. Disk: **Import image** with the `.qcow2` (or upload it first to a dataset and choose it). Network: a **bridge** on the LAN, not the default NAT. Start it and open its **Display** or **Serial** console.

### Synology (Virtual Machine Manager)

**Image → Disk image → Add** with the `.qcow2`. Then **Virtual Machine → Create → Linux**: 2 CPUs, 4 GB, use the imported disk, a virtual switch on your LAN, firmware **UEFI**. Start it and click **Connect** to see its screen.

### QNAP (Virtualization Station)

**Import VM** with the `.qcow2` (or **Create VM** and attach it as the disk): 2 CPUs, 4 GB, **UEFI** BIOS, a virtual switch in **bridged** mode to your LAN. Start it and open its **Console**.

### VMware ESXi or Workstation

**Deploy a virtual machine from an OVF or OVA file** (ESXi) or **File → Open** (Workstation) with the `.ova`. Network: a port group or **Bridged** adapter on your LAN. For the encrypted disk with TPM, add a **Trusted Platform Module** before the first start (vSphere asks for a key provider).

### Hyper-V

Extract the zip, open **PowerShell as administrator** in that folder and run:

```powershell
PowerShell -ExecutionPolicy Bypass -File .\crear-vm.ps1
```

It creates a generation 2 VM with Secure Boot (Microsoft UEFI CA template) and a virtual TPM, on an **external** virtual switch (it creates one if there is none; the host network drops for a few seconds).

## On the machine's screen

1. Wait for **Preparation: ready** (the first start installs Docker and updates; 5–15 minutes).
2. Press **1 Install Sugardaddy Community**, type your company name and confirm. It checks the signature of the latest version, downloads it and installs it (a few minutes).
3. Press **7** and write down the **initial password** and the **emergency code**: they are shown only there.
4. Open the console address shown on the screen (`https://<IP of the machine>`) and sign in as `admin`.

Better with a static IP: option **2** on the screen, or a reservation in your DHCP.

## Cloud marketplaces

The same machine is available, free of charge, in the cloud marketplaces. You pay only the provider's infrastructure.

### AWS Marketplace

[Sugardaddy Community on AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-ha55cfeioztyy) (under review by AWS for public listing; until it is approved the page may not open for you).

1. **Continue to Subscribe**, then **Continue to Configuration** and **Launch**. Choose an instance type with NitroTPM, so the data disk key is sealed in the TPM: 2 vCPU and 4 GiB or more (`t3.medium`, `m7i.large`).
2. In **Advanced details → User data**, write one line: `empresa=Your Company`. The machine installs Sugardaddy Community by itself when it starts. Without it, connect by SSH as `ubuntu` and run `sudo sugardaddy-instalar`.
3. Security group: 443 (console) and 22022 (administration SSH), **only from your network**; plus the ports of the decoys you want to expose (22 for the SSH decoy). After installing, administration SSH moves from 22 to 22022.
4. `ssh -p 22022 ubuntu@<IP>` and `sudo sugardaddy-credenciales`: the console address, the initial password and the emergency code of `admin`, and the disk recovery key. Save them, then `sudo sugardaddy-credenciales --borrar` removes them from the machine.

### Azure Marketplace

The listing is being prepared. Until it is published, on Azure use an Ubuntu 24.04 VM and the [installer](../../docs/INSTALL.md).

## Backups

The machine makes an encrypted backup every night and keeps the last 14, like any Sugardaddy node: see [Backups](../../docs/OPERATIONS.md#5-backups).

- **Copy the private backup key and the recovery kit off the machine** the day you install. Without them a backup cannot be restored.
- **Copy the backups off the machine** too: a backup that only lives on the machine is lost with it.
- **Restore on a new machine**, not on a copy of the disk. The data disk is encrypted and its key is sealed in the TPM of this machine: a disk snapshot or a cloned VM does not open without the disk recovery key (`sudo sugardaddy-credenciales`). Install a new machine and restore the backup with `restaurar.sh`.

## Updates

You do not need a new image to get new versions: the machine installs the latest signed version and then updates like any node (see [Keep the node up to date](../../docs/OPERATIONS.md#4-keep-the-node-up-to-date)). A new image is published only when the machine itself changes (Ubuntu base, hardening); existing machines keep updating their operating system on their own.
