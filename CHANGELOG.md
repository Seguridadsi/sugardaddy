# Changelog

What changes in each signed version of Sugardaddy Community, newest first. Each entry is the note
signed with that version (the oldest ones translated from Spanish). To check the signature of the
latest version yourself, run `despliegue/nodo/verificar-version.sh`.

Fixes go into the latest version only (see [SECURITY.md](SECURITY.md)): keep the updater on, or
update by hand as described in [docs/INSTALL.md](docs/INSTALL.md#update).

## 0.33.16 — 2026-12-03

- The console is quicker after a restart: the heavy summaries behind Passwords, Compliance, Settings and Home are built once when the console starts, instead of all at once on the first screens you open, and Home counts the day in the background.
- New **attacker infrastructure**, collected from every event: the endpoints, proxies, webhooks, callback addresses, out-of-band domains and keys an attacker uses. It shows on each IP's page and on each incident. Keys are kept masked, with a fingerprint, so the same key is recognized when it comes from another IP.
- The AI API honeypot (api-ia) "runs out of credit" after a few uses and sends the attacker to the model settings. Whatever they paste there (their own API key, base URL or proxy) is recorded as a critical event; the key is never used and the address is never contacted. A new option, off by default, leaves its first-run setup open: any IP can take over the honeypot's console by creating the admin account, and the password it chooses is recorded.
- **Captured passwords** marks as "same operator" a password chosen to take over a honeypot's console from two or more IPs.
- Backups: an S3 destination must now use https. Old-format backups that the updater rewrites are now signed with the node's key, and restoring one checks that signature.
- Installer: the first stage now only accepts data after checking the installer's signature, so a crafted reply can no longer replace the verified script. In an unattended install, the initial password and the emergency code are no longer written to the log.

## 0.33.14 — 2026-12-02

- Signed-in sessions now stay open for two hours without activity, instead of half an hour. A session still ends eight hours after signing in.

## 0.33.13 — 2026-12-02

- Home, Events, Sensors, Passwords, Settings and Compliance load much faster on nodes with millions of events: they no longer go through every event on each visit. The first visit after updating can still take a few seconds while the summaries are built.
- Honeypots are more tightly closed in: a compromised honeypot can no longer open new connections to your network through the Docker bridge or use Docker's DNS to send data out. Replies on the published ports still work as before.

## 0.33.12 — 2026-12-02

- Cowrie, with "Let the attacker act": the simulated system now holds a backup folder with made-up customer and payroll data. Reading it, packing it, sending it out (the destination is recorded, never contacted) and preparing a ransomware attack (mass encryption, renaming files to .locked, deleting backups, ransom note) each show up as their own event.
- Each IP's page has a new **Attack story** tab: the events placed on the MITRE ATT&CK stages, from reconnaissance to impact, with a plain summary of how far the attacker got.

## 0.33.11 — 2026-12-02

- Automatic updates are now on by default and no longer need registration or an email. A node where you never changed this setting turns them on with this version; if you turned them off, that choice is kept. You can turn them off in **Settings → Updates**. Every update is still checked against its signature before it is installed. Free registration now only unlocks the registration honeypots.
- **Settings → Updates** shows the date until which the installed version receives security fixes, as the EU Cyber Resilience Act requires.
- The Dashboard, Incidents and Known sources load much faster on nodes with many events. This update builds a summary of incidents and a new index, so on a node with many events it can take a few minutes longer than usual.
- Cowrie has a new "Let the attacker act" option, on by default. An attacker who logs in with a normal user can become root in the simulated system through the usual paths (a misconfigured sudo rule, the root password left in a shell history, or a known privilege-escalation exploit), so you can see what they do as root. Each step is recorded as an event. Nothing is executed.
- The honeypots on a sensor now describe one simulated company: in Cowrie, the system user, `/etc/hosts` and the shell history name the other honeypots of the sensor as machines on the same network. Honeypots facing the internet do not show your company's domain.
- Removing a honeypot from its own page now offers "Move and remove" when a seeded credential points to it, as the list of honeypots already did.

## 0.33.9 — 2026-12-01

- You can download the SBOM of each installed image, checked against its signature.
- Signed backups: each backup is signed and restoring checks the signature first. A recovery kit holds the signing key.
- Releases now check that the database and web server images are in place before they are signed, so an update cannot fail for that reason.

## 0.33.8 — 2026-11-30

- New menu layout: your account, time zone and Sign out are now at the top left, and the menu no longer shows a scroll bar.
- The node API and MCP server now come with Sugardaddy Community. With the new "deploy" scope, AI agents can deploy honeypots through `deploy_decoys`. Codex appears in **Settings → API → Connect**.
- The fake AI API honeypot is now part of Community.
- Seeded credentials now raise an alert when someone uses them against their target honeypot.
- Community sends anonymous usage statistics. The installer tells you, and you can turn them off in **Settings**.
- Security fixes from the latest code review: per-address memory and rate limits in many honeypots (IPv6 counted per /64), seccomp profiles for amd64, Cowrie updated to Twisted 26.10.0, and safer handling of remote sensor certificates.

## 0.33.7 — 2026-11-28

- The registration honeypots activate with one click in **Settings → Free registration**: no email needed. An email is now optional, only to receive version notices, and attaches to the same registration.
- Automatic updates no longer require an email.
- New **Compliance** page: which ENS, NIS2, ISO 27001, DORA and MITRE D3FEND measures your running honeypots help with, and what you must do yourself. The auditor report (PDF and CSV) comes with Sugardaddy Cloud.
- The SMB and RDP honeypots no longer keep the NetNTLM hash of person accounts: only who authenticated, from where and when. Hashes of computer accounts are still kept.
- Security fixes from the latest code review, warnings when a honeypot's disk is nearly full, and SBOM improvements.

## 0.33.6 — 2026-11-26

Fixes how large figures are written ("3.2MB", not "3.2mB").

## 0.33.5 — 2026-11-24

New Health tab under Sensors: CPU, memory and disk of each sensor's machine over 24 hours or 7
days, the state and restarts of each honeypot, and each sensor's outgoing queue and clock. Events
from a repeated test no longer count as an attack, and Cowrie keeps what attackers download.

## 0.33.2 — 2026-11-24

Recognises ten more AI attack agents (Cybermes, FORANG, ycode, cyber-harness, T3MP3ST, Pensar
Apex, LuaN1aoAgent, AIRecon, Incalmo and virga) and more ARTEX infrastructure from published
reports. Events from the same session as a "Test" now count as part of the test.

## 0.33.1 — 2026-11-23

Go 1.27.4, faster beacon relay quarantine and an updated MSSQL decoy.

## 0.33.0 — 2026-11-23

Registration now uses a short code sent by email, entered in the console. No link to the central
panel.

## 0.32.2 — 2026-11-19

Attack-agent panels: registered Community nodes now flag events from IPs that host known
attack-agent panels (ARTEX). Fixes node indicators being dropped, and refreshes the decoy images
(Cowrie sd11, login-web, smb).

## 0.32.1 — 2026-11-18

Nodes update themselves again.

## 0.31.1 — 2026-11-16

Signed licence end date, two-factor sign-in, full export, off-machine backups, strict host
firewall and hardened isolation.

## 0.30.1 — 2026-11-15

Hardening: signing keys in an HSM, isolated decoys, outbound proxy support, tamper-evident audit
log and security audit fixes.

## 0.29.2 — 2026-11-12

Community nodes now also update their compose file and their own updater.

## 0.29.1 — 2026-11-12

Who is attacking: SSH client fingerprints, typing rhythm on the SSH honeypot, and an AGENTS.md
lure. Verified installer groundwork.

## 0.28.1 — 2026-11-12

Setup wizard, tabbed pages, shared search, per-honeypot noise, AI-agent marking in events and a
more convincing Cowrie.

## 0.25.1 — 2026-11-10

Signed decoy catalog and per-use signing keys.

## 0.24.3 — 2026-11-09

Security update: account recovery, local sign-in and sessions are hardened, the updater refuses
older releases, and decoys keep their TLS keys and stop listening on localhost unless this machine
is registered. Cowrie moves to 3.1.2-sd5.

## 0.24.1 — 2026-11-08

The deployment map now shows only what is running: sensors with a heartbeat and deployed decoys.
Cowrie notices are in English.

## 0.24.0 — 2026-11-08

Per-user time zone, crawler hits set aside without an incident, per-sensor switch to record the
node's own machine, decoy events in English, and high-confidence alerts.

## 0.23.0 — 2026-11-06

The product is now in English. New side menu with Sign out, Dashboard cards, a Get started
checklist and a single top notice.

## 0.22.4 — 2026-11-06

New deployment map by site: each site in its own box, with its name, its IP and its decoys inside.
With many decoys, each type gets its own sector. Clicking an element opens its details.

## 0.22.3 — 2026-11-06

New Map page: how your decoy network is laid out, as a graph, with each network, its sensors and
their private IPs, and the decoys with their service and port. Clicking an element opens its
details. It can also be shown as a list.

## 0.22.0 — 2026-11-05

Community now ships Cowrie with no registration. The free email registration enables SMB, RDP,
Redis, web login, DNS/NTP, printer and the two tarpits, with new images, and automatic updates. If
you already had one of those decoys running, it stops until you register under Settings; its
events are kept.

## 0.21.19 — 2026-11-04

Known sources: IP allowlist, silences and per-IP triage in one place. The paid edition is renamed
Sugardaddy Cloud.

## 0.21.7 — 2026-11-02

Collapsible dashboard: every section and every map can be hidden and shown.

## 0.21.6 — 2026-11-02

Fix: 0.21.4 did not start. Brings the emergency code at install time, sign-in with your company's
Microsoft Entra ID from Settings, the map of Spain and "Installed" in the catalog.

## 0.21.4 — 2026-11-02

Emergency code at install time; sign-in with your company's Microsoft Entra ID from Settings; map
of Spain on the dashboard; "Installed" in the catalog. (Withdrawn: it did not start; use 0.21.6 or
later.)

## 0.21.3 — 2026-11-02

Recover your password with a code sent by email; every local user needs an email address.

## 0.17.4 — 2026-10-29

Decoys can now be deployed (free decoys are authorized without a panel); my account and a preview
of alerts and response.

## 0.17.3 — 2026-10-28

Sensors: sources and network/VLAN; DNS/NTP decoy fix.
