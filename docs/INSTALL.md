# Install Sugardaddy Community in your environment

This guide takes you from zero to a working Sugardaddy on your network: a **node**
with your console, its sensor and the updater. From the console you deploy decoys
(fake services that look real) and, when someone touches one, you see it right
there. Everything happens on your machine; **no event is sent to SeguridadSI**.

> Sugardaddy Community is free. It includes, as open source and with no registration, the console, the
> sensor, the updater, the SSH and AI API decoys and automatic security updates. With the free registration
> you enable more decoys, closed-source. Alerts to your email,
> Teams, Slack or SIEM, the advanced decoys, the fleet panel and the ready-made
> virtual machine are part of Sugardaddy Cloud (see [what is included](#what-is-included-and-what-is-not)).

## 1. What you need

- **A Linux x86_64 (amd64) machine** (for example Ubuntu Server 22.04 or later), physical
  or a virtual machine of your own, **always on**, with at least **2 GB of memory** (4 GB or
  more for several decoys) and **10 GB free** where Docker keeps its images.
- **Docker** and **Docker Compose** installed (`docker --version`,
  `docker compose version`). The commands below use `sudo`; if you'd rather not
  type it every time, add your user to the docker group once
  (`sudo usermod -aG docker $USER`) and sign in again.
- **Its own IP on your endpoints' network** (not behind NAT): the attacker has
  to be able to reach the decoys, and you want to see their real IP.
- **Outbound HTTPS access to the internet** (to download images and
  updates).
- A way to **sign in to the console**. You choose between two (step 3):
  **local** (username and password on the node itself; you need no Microsoft account or
  anything in the cloud) or **federated** with your **Microsoft Entra ID** (your
  company account, with your MFA). Community ships with **local sign-in enabled** by default.

> **Important about the network.** Don't install the node with Docker Desktop, WSL or
> OrbStack if you can avoid it: they hide the attacker's source IP and the
> decoys will show up as "degraded". A Linux VM with regular Docker shows the
> source correctly.

## 2. Get Sugardaddy Community

**Prefer a ready-made machine?** The
[Community virtual machine](https://github.com/Seguridadsi/sugardaddy/blob/main/distribucion/vm/README.md)
imports into Proxmox, VMware, Hyper-V, TrueNAS, Synology and QNAP, and is also in
[AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-ha55cfeioztyy). It installs the same signed version, so this guide still applies from the first
sign-in onwards.

Otherwise, clone the repository on the Linux machine:

```bash
git clone https://github.com/Seguridadsi/sugardaddy.git
cd sugardaddy
```

The node's images (console, sensor and updater) are the ones of the **signed version** in
your clone, downloaded from ghcr.io by digest after checking the signature. If you prefer
not to depend on any registry, you can **build them from source** (see the end of this
guide). The images for the basic decoys are public and the node downloads them when it uses them.

## 3. Choose how to sign in to the console

Two modes. The **FIDO2 key emergency sign-in** remains available in both,
in case you get locked out.

### Option A — Local sign-in (the simplest, the default)

Username and password stored on the node itself. **You don't have to do anything in
Microsoft or register any application.** During installation (step 4), the console
creates a first administrator and shows you its one-time password; you change it
on first sign-in and, from the console, you add everyone else (**Settings → Local users**).

In Community it is enabled by default. In other editions it is turned on by setting
`LOGIN_LOCAL=1` in the node's environment.

### Option B — Federated with your Microsoft Entra ID

People sign in with your company's Microsoft account (with your MFA and your
groups). Register an application in your Entra tenant:

1. In the Azure portal → **Microsoft Entra ID → App registrations →
   New registration**.
2. Name: `Sugardaddy`. Account type: your organization only.
3. **Redirect URI** (web): `https://<your-console-url>/auth/callback`.
4. Note the **Application (client) ID** and the **Directory (tenant)
   ID**.
5. Under **Certificates & secrets → New client secret**, create one and copy
   its **value** (it is shown only once).
6. Control **who signs in and with what role**: create a **security group** (e.g.
   `Sugardaddy-Access`) with whoever should sign in, and define the **application
   roles** (reader, operator, approver, admin…) by assigning them under
   _Enterprise applications → Sugardaddy → Users and groups_. The console does not
   let in anyone who is not in the group and has a role.

Keep the tenant, the client ID, the secret and the group ID: the installer asks for them.
You can have both modes at once (local + federated); the sign-in screen
shows whatever you have configured.

## 4. Install the node

Run the installer from the repository folder, with no arguments:

```bash
sudo despliegue/nodo/instalar.sh
```

It opens a **setup assistant** that:

1. **checks the machine**: Linux x86_64, Docker and Compose (on Ubuntu and Debian it
   installs Docker if it is missing), memory, free disk space and internet access;
2. **asks four things**, each with a proposed value: the folder where the node will
   live, your company name, an identifier for the node and the **address you will
   use to reach the console**; and, optionally, which IP addresses can open the
   console, whether the machine goes out through an outbound proxy, the update policy
   (banking: an administrator approves each new version, no earlier than 72 hours after
   it is published; or automatic) and whether to send the anonymous usage statistics
   (you can change the last one later in **Settings → Usage statistics**);
3. shows a **summary** and waits for your confirmation: nothing is changed before that;
4. **installs the node** with the images of the signed version in your clone
   (`ultima-community.json`), downloaded from ghcr.io by digest after checking its signature,
   the same check the updater makes. If the signature does not check out, or your clone is not
   at a signed version, it builds the images from source instead, which takes a while.

The address is the key: you will sign in through it. The simplest is to use **the
machine's IP** (that way you connect by IP, without touching DNS or the `hosts` file).
If you have a **DNS name** that points to the machine, use it instead
(`manage.yourcompany.com`). You can change the address later by running the installer
again (it keeps your data; with the node's own CA it creates a new root, which you
need to install again on your machines).

If port 443 is already in use on the machine, the assistant asks for another port.

### Without the assistant

For an unattended installation, take the signed images (or, if that fails, build them)
and pass the four values as arguments. This is what the assistant does for you:

```bash
sudo despliegue/nodo/imagenes-firmadas.sh || sudo despliegue/nodo/construir-imagenes-local.sh
sudo despliegue/nodo/instalar.sh /opt/sugardaddy nodo-01 "Your Company" 203.0.113.10
```

Optional environment variables: `CONSOLA_PUERTO` (443 by default) and
`CONSOLA_ACCESO` (IP addresses or networks that can open the console, separated by
commas; empty means that only the machine's own network and the address you installed from
can open the console until you choose a list in **Settings → Access → Console access**).

### What the installer does

- generates the **node secrets** once (it stores them in
  `/opt/sugardaddy/.env`; if the file already exists, it keeps it);
- starts the console, the sensor, the updater and Postgres with Docker Compose;
- sets up **HTTPS**. By default it creates the node's **own CA**, whose root only
  works for the console's address, and leaves that root at
  `/opt/sugardaddy/ca-raiz.crt` so you can install it on the machines
  you sign in to the console from. If you prefer your own certificate, put the
  files at `/opt/sugardaddy/certs/certificado.pem` and `.../clave.pem` and run
  the installer with `TLS_MODO=ficheros`.

When it finishes, it prints the console URL and a box titled **SAVE THIS OUTSIDE THIS
MACHINE**, which is shown only once. Keep both values in your password manager:

- the **initial password** of the `admin` administrator;
- the **emergency code**, the way in if you ever lose the password and the recovery
  email does not arrive.

### Your first sign-in

- **Local sign-in** (the default in Community): sign in as `admin` with the initial
  password from the installer's box. The console asks you for a new password, a second
  factor (a passkey or an authenticator app) and a recovery email address, then for the IP
  addresses that can open it, and then takes
  you to **Setup**: a short list of steps (emergency code, your company, free
  registration, console certificate and your first honeypot) that you can stop and
  continue later from the menu.

  If you lost the box before changing the password, it is still in the console log:

  ```bash
  sudo sh -c 'docker logs "$(docker ps -qf name=consola)" 2>&1 | grep -A3 "FIRST CONSOLE ADMINISTRATOR"'
  ```

- **Federated with Entra**: put the tenant, the client ID, the secret and the ID of the
  group where the installer tells you to (environment variables or the node's
  environment file), and restart. If you don't want local sign-in at the same time, leave
  `LOGIN_LOCAL` empty. With neither mode, the console starts but you can only
  sign in with the emergency key.

## 5. Sign in to the console and deploy your first decoy

1. Open in the browser the address you set during installation: `https://<IP>/` (or
   `https://<your-name>/`). With the node's own CA, the browser warns that
   the certificate isn't trusted: **accept it** to continue (or install
   `/opt/sugardaddy/ca-raiz.crt` on your machine so it doesn't warn). Sign in with your
   local user (or with your Entra account, depending on the mode you chose).
2. Go to **Honeypots** and click **Deploy a honeypot**, which opens the catalog.
3. Pick a honeypot, for example **Fake SSH and Telnet** (Cowrie), click **Deploy**, choose
   the target (**Deploy here**) and, among the settings, the **port** the attacker will
   see it on (the suggested one is usually fine; avoid ports already in use), then
   click **Deploy to** the target.
4. After a few seconds it shows **Active, not verified**, and **Verified** once its
   first event arrives.

## 6. Check that it works

From **another machine on your network** (not from the node's own machine, which distorts
the source IP), attack the decoy. For the Cowrie SSH decoy:

```bash
ssh -p <port> root@<node-ip>
```

Try any password. Then, in the console, under **Events**, the entry should
appear: the IP you attacked from, the decoy, and what you did. If it
shows up, Sugardaddy works end to end.

## Update

New versions are published on GitHub, signed. **Automatic updates are on by default**, with no
registration or email: the console reads the signed version file, checks it against the
publisher's key and the updater installs it, following the update policy (**Settings → Updates**).
You can turn them off there; with **Notify me of new versions** the console still tells you at the
top of the page when there is a newer one. Security fixes only ship in the latest version, so if
you turn automatic updates off, install each new version yourself.

To update by hand, from your clone of the repository:

```bash
git pull
sudo rm -f despliegue/nodo/imagenes.env
sudo despliegue/nodo/imagenes-firmadas.sh || sudo despliegue/nodo/construir-imagenes-local.sh
sudo despliegue/nodo/instalar.sh /opt/sugardaddy <id> "<your company>" <address>
```

Reinstalling **keeps your secrets and your data**; it only swaps the images for
those of the new version. The version only moves forward: the installer won't let
you install an older one.

## Reinstall or start from scratch

Running the installer again on an already-installed node **updates** it and
keeps its secrets and its data (`/opt/sugardaddy/.env`). Reinstalling the same
build, or a newer one, just works; the installer only stops you if you try to
put an **older** version over a newer one.

If you installed an earlier version of the edition and the installer complains that the
node "already has a newer version", delete the node's version record once
and install again (it doesn't touch your data):

```bash
sudo rm /opt/sugardaddy/versiones.env
```

If you want to **start from scratch**, uninstall the node (this deletes it and ALL its
data, with no way back) and install again as in step 4:

```bash
sudo despliegue/nodo/desinstalar.sh
```

## Uninstall

`despliegue/nodo/desinstalar.sh` removes the node and everything the installer and the sensor
left on the machine: the containers (console, sensor, updater, database, decoys, probes), their
networks and volumes, the node's images and the database and web server images it pulled, the
decoy disks, the firewall rules it added (chains `SD-CONSOLA`, `SD-TRAMPAS` and `SD-TRAMPAS-SALIDA`, and the strict
host firewall's `inet sugardaddy` table if you turned it on), the AppArmor profile `sugardaddy-trampa`, the systemd units and cron entry for the
decoy disks and the nightly backups, the outbound proxy settings, and the folders
`/opt/sugardaddy`, `/var/lib/sugardaddy` and `/usr/local/lib/sugardaddy`. It does not uninstall
Docker, and it touches nothing that is not Sugardaddy's. If you built the images from source,
the base images the build pulled stay; `sudo docker image prune -a` removes them.

```bash
sudo despliegue/nodo/desinstalar.sh --dry-run   # list what would go, change nothing
sudo despliegue/nodo/desinstalar.sh             # remove it; asks you to type the folder
```

Options: a different node folder as the first argument, `--yes` for unattended runs and
`--keep-backups` to leave `/opt/sugardaddy/copias` in place. Make a backup first if you may want
the data back (see [OPERATIONS.md](OPERATIONS.md)).

## What is included and what is not

**Included without registration (open source):** the console, the sensor, the updater, the
SSH and AI API (Ollama / OpenAI / Anthropic) decoys, viewing events in your console's web UI and automatic security updates.

**With your free registration:** additionally, SMB, RDP, Redis, web login, DNS/NTP, printer,
SSH tarpit and web tarpit. These are closed-source decoys:
they are not in the repository and don't start without a signed license. You enable them
under **Settings → Free registration**: accept the terms and click **Activate free honeypots**.
No email is needed; you can add one there later if you want version notices. The license lasts a
year and the node renews it itself.
If it stops renewing, those decoys stop and the console tells you how to fix it; the open-source
decoys and the rest of the node carry on as before.

**In Sugardaddy Cloud (not in this edition):** alerts to your email, Teams, Slack,
webhook or SIEM (syslog CEF/LEEF, Microsoft Sentinel); the advanced decoys
(databases, domain controller, VPN, healthcare, industrial, AI, bait
files…); the central panel to manage several nodes; and the ready-made
virtual machine. In the Community edition you see events in the web UI; with Cloud, they
also reach you wherever you work. [Talk to SeguridadSI](https://www.seguridadsi.com).

## Build the images yourself

Everything can be **built from the repository's source**, without depending on any
registry or any SeguridadSI infrastructure. To check what we publish, use the signed
provenance below (see Risk-05 in the
[threat model](https://github.com/Seguridadsi/sugardaddy/blob/main/THREATMODEL.md)). The node's three images
are built by `despliegue/nodo/construir-imagenes-local.sh` (the assistant only does it when
the signed images cannot be used). The SSH
decoy is also built from its source (`modulos/trampas/cowrie/imagen/`). The
registration decoys are closed-source images: they are downloaded from ghcr.io.

### Check that a version is signed

`despliegue/nodo/verificar-version.sh` checks the signatures of `ultima-community.json`, the
signed version nodes install, against the publication keys in this repository
(`despliegue/nodo/PUBLICACION_CLAVES` and `PUBLICACION_CLAVE_PUBLICA`), the same check the
updater makes. It prints which key made each signature and the image digests the version pins,
and, with the GitHub CLI installed and signed in, runs the provenance check below on each image.
It needs `openssl` 3 and `python3` and changes nothing:

```bash
git pull
despliegue/nodo/verificar-version.sh
```

### Check where the published images come from

Signed Community versions use console, sensor and updater images that a GitHub Action of the
public repository, `Seguridadsi/sugardaddy`, builds and publishes in `ghcr.io/seguridadsi`.
Each one carries a signed provenance attestation that says which workflow built it and from
which commit. Check it with the GitHub CLI and the image digest (in the `*_IMAGEN` lines of
`/opt/sugardaddy/versiones.env`, when they point at `ghcr.io`; leave out the tag):

```bash
gh attestation verify oci://ghcr.io/seguridadsi/sugardaddy-consola@sha256:… \
  -R Seguridadsi/sugardaddy \
  --signer-workflow Seguridadsi/sugardaddy/.github/workflows/publicar-imagenes.yml \
  --source-ref refs/heads/main
```

Do the same with `sugardaddy-sensor` and `sugardaddy-actualizador`, and with the open-source
decoy images (`sugardaddy-trampa-cowrie`, digest in its `trampa.yaml`). SeguridadSI runs this
check before it signs a Community version: it does not sign one if an image has no
attestation, if the three node images come from different commits, or if a decoy image was
built from a commit that is not part of the signed one.

## If something fails

- The installer tells you **which step** failed; reread the message and run
  the same line again.
- A decoy that doesn't start: check its status under **Honeypots**; the console explains
  the reason (port in use, image that won't download…).
- A decoy "degraded" because "the attacker's IP is not visible": the container
  engine hides the source (Docker Desktop, WSL, OrbStack). Use a Linux
  VM with regular Docker.

## Protect your secrets

The node secrets live in `/opt/sugardaddy/.env`. Make **backups**
(see [OPERATIONS.md](OPERATIONS.md)) and keep the key outside the
machine: without it, a backup cannot be restored.
