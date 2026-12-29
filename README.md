# Sugardaddy Community

**Deception and honeypot platform.** Sugardaddy places services on your network
that look real (an SSH server, a printer, a database) but are decoys. Nobody at
your company has a reason to touch them: whoever does is an intruder, and you know
it the moment it happens. These are **high-confidence alerts**.

The **Community** edition is free. You install it yourself, on your own network, and **your data
stays in-house**: events, passwords and what the attacker tries never leave your node.
The console, the sensor, the updater, the SSH decoy (Cowrie) and a fake AI API
(Ollama, OpenAI and Anthropic) are open source and require no registration. The
console also **tells you when the attacker is an AI agent**. Every node **installs signed security
updates automatically**, with no registration (you can turn it off). With one click in your console,
at no cost and with no email, you enable more decoys (closed-source).

![The Sugardaddy console showing events from an SSH decoy](docs/img/console-events.png)

## Get started

You need an always-on **Linux x86_64 machine** (physical or virtual) with its own IP on the network
you want to watch. On the machine:

```bash
git clone https://github.com/Seguridadsi/sugardaddy.git
cd sugardaddy
sudo despliegue/nodo/instalar.sh
```

A setup assistant checks the machine, asks four questions and shows a summary before it changes
anything. When it finishes, open the console in your browser and sign in as `admin` with the
one-time password it prints. **Local sign-in** (username and password on the node itself) is the
default and needs no Microsoft or cloud account; you can add sign-in with your company's
**Microsoft Entra ID** later.

Prefer a ready-made machine? The [Community virtual machine](distribucion/vm/README.md) imports
into Proxmox, VMware, Hyper-V, TrueNAS, Synology and QNAP, and is in
[AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-ha55cfeioztyy) and
[Azure Marketplace](https://marketplace.microsoft.com/en-us/product/seguridadsi.sugardaddy).
[Watch the Azure installation](https://youtu.be/Gm00FMsgR9Y) (4 minutes, in Spanish with English subtitles).

On Azure, this button creates an Ubuntu VM in your subscription that installs the latest signed
Community on first boot (about 5 minutes). It asks for your company name, your public IP (the only
one allowed to SSH in) and your SSH public key. When it finishes, the deployment's **Outputs** give
the console address and the command that shows the first administrator's password. If the install
fails, the deployment fails and says why. The VM has a
public IP: its decoys face the internet.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FSeguridadsi%2Fsugardaddy%2Fmain%2Fdistribucion%2Fazure%2Fazuredeploy.json)

- **Step by step:** [docs/INSTALL.md](docs/INSTALL.md)
- **Operate and maintain (deploy decoys, update, backups):**
  [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **What changed in each version:** [CHANGELOG.md](CHANGELOG.md)

### Requirements

|          |                                                                                                                    |
| -------- | ------------------------------------------------------------------------------------------------------------------ |
| Machine  | Linux on x86_64 (amd64), physical or a VM, always on. Ubuntu Server 22.04 or later, or Debian, is the easy path    |
| Docker   | Docker Engine with the Compose plugin. On Ubuntu and Debian the installer installs it if it is missing             |
| Memory   | 2 GB minimum; 4 GB or more if you run several decoys                                                               |
| Disk     | 10 GB free where Docker keeps its images (`/var/lib/docker`)                                                       |
| Network  | Its own IP on your endpoints' network, not behind NAT, so attackers can reach the decoys and you see their real IP |
| Internet | Outbound HTTPS, to download images and updates. An outbound proxy is supported                                     |

**Not supported for real use:** Docker Desktop, WSL and OrbStack. They hide the attacker's source
IP, and OrbStack does not apply the network rule that keeps decoys from reaching each other. Use a
Linux machine or VM with regular Docker.

## What a node is

- **Console:** the web UI where you manage your decoys and see what is happening.
- **Sensor:** where the decoys run, isolated and with no internet access.
- **Updater:** keeps the node up to date with signed versions.
- **Decoys without registration:** SSH (Cowrie) and a fake AI API (`api-ia`), with
  their code in this repository.
- **Decoys with free registration:** SMB, RDP, Redis, web login, DNS/NTP, network
  printer and tarpits for SSH and web. These are closed-source images: their manifest
  is here, not their code.

## What is included and what is not

**Community without registration (open source):** the console, the sensor, the updater,
the SSH and AI API decoys, AI attack agent detection, viewing events in your console's web UI and
**automatic updates**: the node installs every signed Community version on its own, with no
registration or email. You can turn them off under **Settings → Updates**.

**Community with registration (free):** additionally, the registration decoys. You enable them
under **Settings → Free registration**: accept the terms and
click **Activate free honeypots**. No email is needed. The license lasts a year and the node
renews it itself. Your email is optional: add it there if you want version notices and news.

**In Sugardaddy Cloud (not included here):** alerts to your email, Teams, Slack, webhook or SIEM
(syslog CEF/LEEF, Microsoft Sentinel); the advanced decoys (databases,
domain controller, VPN, healthcare, industrial, AI, bait files…);
and the central panel to manage several nodes. Your console's catalog
shows them all, tagged; they turn on with
Cloud, with no reinstalling. [Talk to SeguridadSI](https://www.seguridadsi.com).

## Detects AI attack agents

Attackers now send AI agents that scan, decide and exploit on their own. Every event in the
console says who is likely on the other side: a person, a script, a scanner or an **AI
agent**, with the reason. It looks at the strings that attack frameworks send by default
(ARTEX, PentAGI, HexStrike, CyberStrike, Strix and others), a TLS or SSH handshake that
contradicts what the client claims to be, the paths only an agent asks for (`llms.txt`,
`/.well-known/mcp.json`…), the pace of an SSH session (a person types; a model sends whole
lines with pauses to read and decide) and the addresses of known attack-framework panels.
It is a hint, never proof, and the console says so.

The fake AI API is the decoy agents look for: an Ollama or OpenAI-compatible server on your
network with no model behind it. It records the prompts sent to it, the AI keys tried
against it and the attempts to pull or push models.

## Your data, inside your company

Each decoy runs in its own compartment **with no internet access**. What the
intruder does is stored **on your node** and goes no further. If you activate the free decoys,
SeguridadSI receives the node's name and version (and your email, only if you add it), and the node
occasionally asks to renew its license. A registered node also shares the IP addresses of **AI
attack agents** its decoys recognise, for SeguridadSI's open threat lists: only the address, the
agent name from a closed list, the decoy type and the time. Never events, passwords or commands.
Turn it off in **Settings → Free registration**.

**Anonymous usage statistics (on by default).** Once a day the node sends SeguridadSI a summary with
a random identifier it creates for this installation (not derived from anything of your company and
not linked to your registration), its version and edition, and the day on which it reached each setup
step: installed, first decoy, free registration, a second sensor and a first integration. For example:

```json
{
	"instalacion": "3f2b8c1e-6a4d-4e9b-9c7a-2d1e5f6a7b8c",
	"version": "0.33.7",
	"edicion": "community",
	"pasos": { "instalado": "2026-11-20", "trampa": "2026-11-20", "registro": "2026-11-21" }
}
```

Nothing else: no names, domains, addresses, events or attack counts, and SeguridadSI's panel does not
store the address it comes from. Without internet access nothing happens. Turn them off in the console
(**Settings → Usage statistics**, which also shows the exact summary) or at install time with
`ESTADISTICAS_USO=no` in the node's `.env`.

## Security notes

- **Threat model:** trust boundaries, what we have built against each threat, and the gaps,
  in [THREATMODEL.md](THREATMODEL.md).
- **Signed updates:** a node applies only versions signed by SeguridadSI, with every image pinned
  by digest. Keep the updater on.
- **Check a version yourself:** `despliegue/nodo/verificar-version.sh` checks the signatures of
  the latest version (`ultima-community.json`) against the keys in this repository, the same
  check the updater makes, and lists the image digests it pins. With the GitHub CLI installed it
  also checks that this repository's GitHub Action built each image. It needs `openssl` 3 and
  `python3`, and changes nothing.
- **Isolated decoys:** each decoy runs without capabilities, with a read-only filesystem and no
  outbound access, and cannot reach the other decoys. The sensor itself runs without root and
  without the Docker socket.
- **The host is yours:** root or the Docker socket on the host is control of the node. Keep it
  minimal, patched and with few administrators.

### What not to do

- **Do not expose the console to the internet.** Restrict it to your admins' IPs in **Settings →
  Console access** (the node's firewall enforces it) and reach it from your management network or
  a VPN.
- **Do not keep the console next to the decoys beyond a first test.** An intruder who finds a
  decoy should not be one step from the console: put the decoys on remote sensors in other
  networks and keep the console on a management network.
- **Do not install it on a machine that does other work.** The node needs root on its host; a
  shared server gives the node's administrators that server, and that server's administrators the
  node.
- **Do not turn the updater off.** Fixes reach nodes only through signed versions.

## Versions and fixes

Every version is listed, with what it changes, in [CHANGELOG.md](CHANGELOG.md). Fixes ship in the
**latest version** only, and they keep coming for at least five years (see
[SECURITY.md](SECURITY.md)): with the free registration the node installs each signed version by
itself; without it, the console tells you when there is a new one and
[docs/INSTALL.md](docs/INSTALL.md#update) shows how to update by hand. A node never installs a
version older than the one it has.

## Uninstall

`sudo despliegue/nodo/desinstalar.sh` removes the node and everything it left on the machine:
containers, decoys, networks, volumes, images, the decoy disks, the firewall rules it added, the
AppArmor profile, the services it installed and its folders. It does not uninstall Docker.

```bash
sudo despliegue/nodo/desinstalar.sh --dry-run   # list what would go, change nothing
sudo despliegue/nodo/desinstalar.sh             # remove it; asks you to type the folder to confirm
```

All the node's data goes with it. If you may want it back, make a backup first and keep it, with
its key, off the machine (see [docs/OPERATIONS.md](docs/OPERATIONS.md)); `--keep-backups` leaves
the backups folder in place.

## Security and contributions

- **Found a vulnerability?** Tell us privately, as described in
  [SECURITY.md](SECURITY.md). Never in a public issue.
- **How it is built:** the security controls of the development and release
  process are described in
  [Secure software development](https://sugardaddy-docs.azurewebsites.net/security/software-security).
- **Bugs and ideas:** open an issue; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The code in this repository is released under **AGPL-3.0-only** (SPDX: `AGPL-3.0-only`; see [LICENSE](LICENSE) and [NOTICE](NOTICE), which also tells where to get the source of the GPL software inside the images). The
images of the registration decoys are closed-source and are not covered by that license. The
name "Sugardaddy", the logo and the bee are trademarks of SeguridadSI and are not covered either.

Sugardaddy is a product of [SeguridadSI](https://www.seguridadsi.com).
