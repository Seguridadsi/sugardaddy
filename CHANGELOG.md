# Changelog

What changes in each signed version of Sugardaddy Community, newest first. Each entry is the note
signed with that version (the oldest ones translated from Spanish). To check the signature of the
latest version yourself, run `despliegue/nodo/verificar-version.sh`.

Fixes go into the latest version only (see [SECURITY.md](SECURITY.md)): keep the updater on, or
update by hand as described in [docs/INSTALL.md](docs/INSTALL.md#update).

## 0.33.30 — 2026-12-24

- **Decoy logs after updating to 0.33.29**: on nodes updated from an earlier version, some decoys could not write their log (and restarted in a loop) or the sensor could not read it. The sensor now repairs the ownership and permissions of the existing log folders when it starts each decoy.

## 0.33.29 — 2026-12-24

Node and Community:

- **Nothing acts on your network until you define the response.** The firewall feed (EDL) is served empty until you turn it on. If your firewalls already read it, **turn it on after updating** in Lists → Firewall feed: the console shows it as paused.
- **Container engine check**: the console warns when Docker Engine, containerd or runc are older than the minimum supported version.
- Backups are authenticated: the copy is checked before it is decrypted. Older copies are still read, with a warning.
- The updater follows a revocation list and an emergency rotation of the Central keys, both signed offline.
- Personal API tokens always expire, and a separate `test` scope lets a token test a decoy and nothing else.
- Decoys: log files are no longer readable by other users of the machine, limits per IP address are shared more fairly, and the RDP and Redis decoys answer closer to the real product.
- Every source file carries its licence header, and the source offer for the GPL software in the images is included.

Cloud only:

- **Response**: new actions for AWS WAF, AWS IAM, Sophos Central, Bitdefender GravityZone and CrowdStrike Falcon. Approving an action requires its rule to be still in force, an IPv6 attacker is blocked by its /64, and pending approvals have a limit per rule and hour.
- **Reports**: the monthly report and the SOC view include detection time, ATT&CK coverage, dwell time and what was fixed; the IP page shows what the attacker already knows.
- **Captured samples** can be exported as a password-protected ZIP with its manifest, or sent to your MISP.
- **Validation**: DNS tunnel and C2 beacon simulations.
- **Beacon receiver**: with more than one receiver, choose which one a bait document reports to when you place it. Placements shows where each copy points.

## 0.33.28 — 2026-12-19

Node and Community:

- **Faster console**: the console no longer reads every stored event on each check-in with the central panel, and the Home page counts quarantined events with an index (seconds less per page on busy machines).
- Signing in with the second factor no longer shows "Sign-in has expired" when the code is sent twice: the button waits for the answer, and a repeated code takes you in.

## 0.33.27 — 2026-12-17

Node and Community:

- **Decoys that answer like the product they imitate**: web decoys now answer malformed requests (garbage, a missing Host, an unknown HTTP version, oversized lines or headers) with the same error page and headers as the server they present (nginx, Apache, IIS, uvicorn, aiohttp or Node), instead of closing the connection.
- Fewer giveaways in the Git, Elasticsearch, package registry and remote access decoys.
- AI agents: a fake penetration test report in the hidden secrets folder of the vulnerable web app, the agent portal and the attack console; an intent registration route (`/.well-known/intent`) in the vulnerable web app and the tarpit; and, in the agent portal, an emergency-key game with a dead-end level (off by default), an optional forged conversation and verification questions in the hand-off.
- The MCP decoy raises a high alert when its seeded key is used from a plain HTTP client, with any method, path or body.

## 0.33.26 — 2026-12-16

Node and Community:

- **Hardening from a full code review**: every decoy now caps memory, sessions and response sizes for the whole request (SSH shell, BMC, camera, printer and the rest), external sign-in sessions are limited and the audit log is protected, and backups, exports and image identities are checked before they are used.
- The installer asks for two different signers when it knows more than one publication key.
- Restoring a backup no longer rolls back the machine's own credentials.
- Alerts from watched Windows files reach Sentinel and the other outputs under the decoy they belong to.
- Sign-in with Microsoft uses your own Entra ID only (Settings → Access), and it must show multi-factor authentication in the token.
- In the simulated SSH shell, `grep` accepts the usual patterns and `python3` reads long scripts.
- Settings → API: when you limit a token to some tools, none are ticked until you choose them.

## 0.33.25 — 2026-12-15

Node and Community:

- **Windows bait files and credentials run as SYSTEM again**, and reach the profile of every person on the machine: hidden sign-in accounts (service and sandbox accounts) and disabled local accounts are left out. Saved browser passwords go to each user's own Downloads folder.
- `GET /api/v1` tells a token which tools it can use (`token.allowed_tools`), the same ones `tools/list` shows over MCP.

## 0.33.24 — 2026-12-14

Node and Community:

- **Attacker fingerprints**: ZGrab 2, Metasploit and russh are now recognised, and the attacker profile gets four smaller fixes found in real attacks.
- The web tarpit writes at most 16 MiB of log a day.
- The raw webhook goes out through the proxy set in the environment (HTTPS_PROXY).
- A NUL character sent by an attacker no longer breaks the event queries.
- Live view: "By event type" groups by action, with English names.

## 0.33.21 — 2026-12-12

Node and Community:

- **Every decoy with a seccomp list now gets it**: the signed version carries each distinct list once and every decoy points to its own, so the lists of all 70 decoys fit (in 0.33.20, 24 of them ran with the common profile). Sensors before 0.33.21 keep the lists they had until they update.
- The decoys written in Go are rebuilt with Go 1.27.5, with its security fixes to `net/http`, `mime/multipart` and `encoding/json`; the internal API decoy also moves to `serde_json` 1.0.157.
- PostgreSQL notices no longer fill the console log.

## 0.33.20 — 2026-12-11

Node and Community:

- **AI agents are easier to recognise in every web decoy**: the event now keeps the names of the request headers that give an agent away, and the User-Agent is kept even in the summary written when one address sends a great many requests. The MCP decoy records the User-Agent of its clients.
- **Reports → AI agents** shows how many agents solved the calculation challenge of the agent portal decoy, in total and by decoy.
- The agent portal decoy includes a calculation challenge: an answer tells an agent that reads and reasons from a script that only follows links.
- The login decoy answers its root address with a redirect to the sign-in page, like a real portal.
- **Password recovery**: the code can be pasted with spaces, the email address is accepted as the username when it belongs to a single account, an incomplete code no longer uses up an attempt, and every rejected code is in the audit log with its reason.
- Built with Go 1.27.5, with its security fixes to `net/http`, `mime/multipart` and `encoding/json`, and `golang.org/x/net` 0.64.0 in the web tarpit decoy.

## 0.33.19 — 2026-12-10

Node and Community:

- **Console access**: a new node starts with its console reachable, as before, and you restrict it in Settings → Access → Console access. To have a node start restricted (port 443 answering only to the machine's own network and to the address you installed from), install it with `CONSOLA_NACE_CERRADA=2`. Updating never changes the access of a node you already have.
- The node `.env` settings `BUSCAR_ACTUALIZACIONES`, `SD_SILENCIO_MINUTOS`, `LISTA_COMUN_TOPE_DIA` and `ARTEFACTOS_TOPE_SENSOR_MB` now reach the console.
- Password recovery, the Community registration, usage statistics and the sensor's public IP use the central that enrolled the node (including a partner's own central), instead of always the default one.
- The updater checks that the heads of the transparency log agree with each other and warns if the log forks or shrinks.
- The updater leaves `desinstalar.sh` in the node folder; the installer, the remote sensor and the Community package record the signing root anchor.
- Source installs keep `PUBLICACION_MARCAS` in `.env` when the package carries the timestamp keys.
- The false "the decoys on this machine can see each other" warning (a firewall reset was counted as a connection) is gone.
- API and MCP: new `test_decoy` tool and `POST /api/v1/decoys/{id}/test` to touch a decoy and find out whether it detects; new `coverage_review` prompt; the MCP write tools also return attacker text only under `untrusted`.
- Origins: the "is it your scanner?" dismissals have their own table, with no limit of 500.
- The console's error page follows the theme, and Incidents uses navigation links instead of ARIA tabs; tables carry an accessible name.
- **Diagnostics**: Settings → Diagnostics downloads one small JSON file for support (node, sensors, decoys, outputs, health alerts and recent errors) with no secrets, no events and no IP addresses; administrators only, and each download is audited.
- **Placements** in the API, the CSV and the MCP server now carry `token_id`, `artifact_id`, the last end-to-end `validation` of the decoy and the `evidence` it reported while the copy was placed. A copy marked Missing is checked again every 6 hours and goes back to Placed if it reappears.
- Settings: the company domain can be removed, with confirmation and an audit entry.
- Health: Sensors → Health no longer counts retired sensors as down, and the sensor's health sample keeps the restarts of what it rebuilds, so the restart alert can fire.
- The bait-credential alert reads "presented a bait credential": a credential is presented, not used.
- The updater caps the destination list the central sends (512 names, 16 addresses each) and what a restore test downloads from storage.
- **Event contract 1.2**: events carry `evidence.source` (`direct`, `cloud_audit` or `target_log`) when it is known; the Placements CSV has an `evidence_source` column and the placement export a `placement_id` column.
- **Sensors** in the API and the console show `agent_version` and `updater_version` (`agent vX · updater vY`); the health of a sensor adds `console_version` and `version_status` (`current`, `behind`, `ahead`, `unknown`).
- The private attack detail no longer shows passwords in clear in the native line of an event; restoring a backup refuses an archive that carries links, devices or pipes.
- Installer and uninstaller: the node's `.env` is created private from the start and the customer name is escaped in it; `desinstalar.sh` only deletes folders that belong to Sugardaddy.
- The Community appliance registration will not install a signed version older than the minimum of the image's first stage.
- **API**: `GET /api/v1` lists `compatibility` (`sensor_protocol` and `min_agent_version`) and each sensor carries `meets_minimum`.
- **Outputs** carry where the proof of an event comes from: `evidence.source` in the signed webhook, syslog JSON, Sentinel, Elasticsearch and Graylog messages (event contract v1), `flexString3` (`EvidenceSource`) in CEF and `evidenceSource` in LEEF.
- The preparation scripts of the Response connectors (Cloudflare, Entra, Azure, Sophos, FortiGate) undo what they created with `--remove`; `--quitar` keeps working as an alias.
- Health: the console warns when a decoy runs out of memory (read from the container engine's events).
- **Events → Export CSV** streams the file in batches instead of building it in memory: there is no row limit, a download holds up to 200 MiB and, if it is cut there, the last line says so. The audit entry carries the number of events and the size delivered.
- **Sensors** shows a notice under a sensor whose agent is below the minimum supported version (informational: the sensor keeps working).
- The sensor reads the compatibility headers of its plan (`Sugardaddy-Protocol`, `Sugardaddy-Min-Version`) and logs a warning when it is behind; it keeps working.
- Manual deployment steps (`manual@1`) now remember what they create: removing a bait deletes only that (and only if it is left empty), leaves the files and folders you already had as they were, and deploying twice is safe. 24 baits carry a new module version.
- Response scripts: the Azure script takes `--open-ports` and the guard script on a Linux host takes `remove` (`--abrir-puertos` and `quitar` keep working as aliases, so a host prepared with an older script still answers).
- Appliance: the proxy command validates the CA before saving it, so a failure leaves nothing written; the installer and the preparation script no longer cut a pipe with `grep -q` under `pipefail`.
- Restoring a backup warns when it was made by a different node than the one in the folder, and reads the whole archive listing before extracting (a link followed by thousands of files no longer slips through).
- Health: the out-of-memory warning no longer depends on the decoy stopping: it is raised from the container engine's `oom` event with its time, even if the decoy keeps running (the system sometimes ends only one of its processes), and clears by itself 30 minutes after the last event. The container engine's `OOMKilled` flag only counts with the container stopped.
- **Sensors**: the sensor card shows the compatibility the sensor itself reports (`sensor.compatibilidad`: below the minimum version, or a different protocol), with advice to update.
- Preparation scripts: the SSH user of `sugardaddy-host.sh` is checked before it is written into the `sudo` rules (letters, digits, `.`, `_`, `-`, up to 32), and the Sophos group and address and the Azure NSG name accept only ordinary characters.
- Diagnostics: the free text of the package also drops cookies, short-name keys (`pass`, `pwd`, `sid`, `hash`, `salt`) and short JWTs.
- The sensor sets limits on what a console can ask of it: a plan with more than 1,000 decoys or 1,000 probes is rejected whole, the console client does not follow redirects to another site, each decoy's memory (up to 1 GiB) and CPU (up to 2) are capped and a published port must be in range. The decoys and probes of a plan are counted before the plan is decoded, so an oversized plan is refused without using memory, and the per-address limits of the sensor count an IPv6 address by its /64.
- Backups: `restaurar.sh` (also the updater's copy) refuses names that climb out of the backup's folder and archives of more than 20,000 entries, and extracts without the owners recorded in the backup; `desinstalar.sh` judges extra slashes and links by the real path and removes without crossing mounts. The backup check (restore test) also caps entry names at 4,096 bytes.
- Manual deployment steps (`manual@1`): the clean removal does not trust a memory file that is a link, writable by others or owned by someone else, and the PowerShell version does not follow links or junctions.
- Remote sensor and proxy: the `.env` and the apt proxy file are created private from the start. Appliance: an IPv6 DNS address with a zone is rejected, and a second registration attempt no longer spends another code.
- Bait decoys: the SSH decoy (Cowrie) handles the commands an administrator uses on a first look at a server (here-documents, `grep`, `find`, `tee`, `python3`, `sudo -l`), the web-vulnerable shell offers more common commands (`cut`, `wc`, `sort`, `tr`…) and `grep` with its usual options; the beacon receiver recognizes the call of an AI assistant to the bait gateway; the ERP decoy keeps its dates, invoice numbers and statuses consistent.
- Sign-in: the brakes by IP count an IPv6 address by its /64 (a single customer's network), and the emergency-code failures are remembered per network with a cap, so changing the last digits of an address no longer gives a new allowance. Asking for a password-recovery code always takes the same time (at least 400 ms), whether the user exists or not.
- The console refuses more kinds of destinations that point inside the machine or the cloud (IPv6 forms that carry an IPv4, 6to4, Teredo, SIIT, NAT64 and the Oracle metadata range), and **Test my detection** refuses a decoy at a link-local or cloud-internal address instead of touching it.
- The logo that the central sends is checked (PNG, JPEG or WebP, up to 1 MiB) before it is decoded.
- The updater takes its date from the last signed timestamp it has seen when the machine's clock runs behind, so an expired signed root is never accepted and the minimum delay of the update policy counts in full. It also watches the three settings that anchor its trust (`PUBLICACION_CLAVE_PUBLICA`, `PUBLICACION_RAIZ`, `PUBLICACION_MARCAS`) and reports in **Settings → Host → Integrity** if one is changed by hand, writes `.env` and `versiones.env` atomically (synced, no symbolic links followed, each write with its own temporary file so two writers cannot publish half a file), reads its state files only if they are regular files of a few KiB, and caps the gVisor download at 512 MiB.
- The beacon relay counts the simultaneous connections of an IPv6 address by its /64, like the sign-in brakes.
- The beacon relay answers every path with a fixed `Content-Length`, so a path shaped like a beacon cannot be told from another by the way the answer is framed.
- **Firewall feed (EDL)**: each list is generated at most once every 10 seconds however many firewalls read it, and a list carries up to 100,000 lines (the limit of the common firewalls); a longer one is served cut, with an `x-edl-truncated` header and a warning in the console log.
- **API**: a request that a token is not allowed to make (for example a write with a read-only token) now counts toward the token's per-minute limit.
- Enrolling a node: the address of the Central goes through the same destination guard as every other address typed in the console (cloud metadata, link-local, reserved ranges and the node itself are refused, with a message).
- Decoys: the web, agent portal, Hermes agent, OpenClaw gateway, attack console and ERP decoys keep each event line within 64 KiB whatever an attacker sends (fields are cut by their escaped size), and the beacon receiver strips control, line-separator and invisible formatting characters (such as the right-to-left override) from the path, user agent, referer and nonce it records.
- Decoys: 55 more decoys keep each event line within 64 KiB whatever an attacker sends; 61 decoys carry a new image.
- **MongoDB decoy**: real drivers can now log in with the decoy credential.
- Installer: the address you install from is now also recorded when you install as root over SSH with the command on the same line (Ansible, a script).
- **Web decoys**: the seven web decoys (login page, vulnerable web, WebDAV, VPN portal, ERP, AD certificates and internal chatbot) record what the attacker asked for and what was answered, the first 2 KiB of each.
- **AI agents**: the note for AI agents in the login page, vulnerable web and SSH decoys asks the agent for its model and its task, and what it declares is kept with the event.
- **API, MCP and SIEM**: the token of a beacon is shown shortened, so an agent in your SOC that reads its own event cannot set the beacon off again.

Cloud only:

- **Update rings**: the General ring now receives a version a week after release (five days after the pilot) instead of five days.
- **Replay**: the session replay shows the answer to each step, and a web decoy event links to "Replay session".
- **Incidents**: when the source is an AI agent, the incident shows a case card with the tool, the model it declared, what it said, what the decoy revealed and what it took.
- **Approved AI agents**: in Settings you list the AI agents your company uses, such as Claude Code or Codex, and the incident says whether the agent matches one of them.
- **API**: `POST /api/v1/decoys/{id}/steps` returns the sealed deployment script of a decoy, and the documentation carries a GitHub Actions workflow that opens the pull request with the canary.
- **Rotate credentials**: rotate a bait credential by hand, with new values, from the decoy page.
- **Integrations**: a new Admin → Integrations screen shows, in four tabs (Alert, Respond, Deploy, Intelligence), whether each tool is connected, failing or waiting for setup.
- **Response**: new Cisco Umbrella and NextDNS connectors that block domains, with expiry and undo (NextDNS handles a switched-off entry and the 5,000-entry limit); every connector now passes a contract test (expiry, undo, permissions, protected items). Cloudflare and Linux host connectors have a "Prepare" box with a script that sets the destination up, and the Umbrella field reads "API secret".
- **Alerts**: native PagerDuty (Events API v2) and Datadog (Events API v2, API key only) channels.
- Monthly report: false positives per 1,000 honeypots and by type, non-actionable alerts, per-decoy false positives and an "Analyst review" section when an event was reviewed; the investigation API returns them too.
- Central: the relay and unsigned recovery only go to nodes older than 0.30.1.
- Console inputs: every JSON request the console receives from sensors, the updater and the emergency and passkey pages is read with a limit on size, depth and number of keys.
- Responses shows the 200 most recent pending approvals.
- The git, hypervisor, MongoDB, MQTT broker and PostgreSQL decoys bound the work a single connection can cause (decompression per push, SOAP fields, SCRAM verifications, subscribe filters, statements per query message).
- Announcements: each delivery is recorded as it happens, so an interruption halfway never sends again what was already delivered. Before every send the reservation is checked and renewed, so a long run can no longer be taken over and delivered twice.
- MongoDB decoy: the bait credential now works with real drivers. The SCRAM-SHA-1 and SCRAM-SHA-256 conventions had been swapped since 2026-10-17, so no real client could authenticate and the `mongodb.auth.ok` signal never fired; fixed and checked with pymongo. The MongoDB and PostgreSQL decoys cache the bait credential's derived key instead of capping verifications, and the MQTT broker answers a SUBSCRIBE of more than 64 filters with the first 64, a summary event and the first wildcard.
- MongoDB decoy: the authentication event now carries the combined nonce (`r=`) in its SCRAM material; without it the captured proof could not be verified offline (`39d430cb`).
- MQTT broker decoy: after an MQTT 5.0 CONNECT, SUBSCRIBE, PUBLISH and UNSUBSCRIBE packets with properties are read correctly and the acknowledgements carry their own; before, a real 5.0 client never got to subscribe and the session was cut as a probe (`a91cc6b2`).
- BMC decoy: an Open Session with a cipher suite it does not offer is answered with status 0x11 (no matching cipher suite), so IPMI clients that try SHA-256 first, such as pyghmi, now log in with the bait credential.
- Off-site backups: the update report keeps the 20 most recent uploads.
- **AI agents**: many more offensive AI agents and tools are recognised by name. After updating, the console goes back over the last 30 days once and names the ones it did not know.
- **Events** can be filtered by who is attacking (AI agent, AI crawler, attack tool, internet scanner, script, person or browser), also in the CSV, the API (`attacker`) and the MCP server.
- **Incidents** (Cloud) show other IP addresses with the same TLS fingerprint and behaviour hints that suggest an automated agent. Hints never open an alert or raise the severity.
- Text written by an attacker is shown with its invisible and direction-changing characters made visible (`‹U+202E›`). Event exports, the API and the events sent to the SIEM keep the original data; incident and Response alerts carry the marked text.
- Responses and Audit logs say when there are more rows than the ones shown, and the Events CSV says so in its last line if the database takes too long and the file is cut.

## 0.33.17 — 2026-12-05

- **Canary**: the sensor's periodic self-check now touches each honeypot with a request in its own protocol, instead of only checking that the port answers, so a honeypot that is up but no longer answering properly shows up in Sensors → Health.
- Honeypot images rebuilt with Go 1.27.4 and updated `x/crypto` and `x/net` libraries (Cowrie, Git, WebDAV, SMB, RDP, VNC, MSSQL, Oracle, Redis, DNS/NTP and the rest of the catalog), and the receiver for web beacons updated too.
- Marked secrets and breadcrumbs: Git, WebDAV and Cowrie plant a per-session secret and a trail of files (an `AGENTS.md`, a `.bash_history`, an `~/.ssh/config`) that lead the attacker on. Using one of those secrets elsewhere is recognized as the same session. The incident page shows how deep the chain went.
- **Response**: Microsoft Defender for Endpoint indicators can block an IP, domain, URL or file hash, with their own expiry; **Withdraw all** now removes only what Sugardaddy created in every connector, and a new **Undo** in the response history and in a source's actions lifts a block immediately.
- Remote sensors: a renewed client certificate is now really stored, reinstalling a sensor no longer leaves it without its data folder, and `desinstalar.sh` also removes a remote sensor's volumes.
- Deploying a honeypot through the Linux or Windows steps no longer fails when the optional Entra group field is empty.
- A retired sensor is no longer listed under "Needs attention" as down, and a retired sensor's address is no longer offered as a deployment destination.
- Installer: the unattended install also reads the PIN, and a wrong PIN is not retried. The updater's baseline moves to level 4.
- Console and central updated to SvelteKit 3.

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
