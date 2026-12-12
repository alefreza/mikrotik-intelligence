# MikroTik Intelligence: user guide

This is the full guide. The short overview is in the [README](../README.md).

A small web application that reads the connection table of a MikroTik router, learns what normal traffic looks like on your network, and turns that into **visibility, findings and firewall rule proposals**. It is inspired by what VMware NSX Intelligence and NSX NDR do for data centres, scaled down to one router and one small Linux VM.

It never changes your router on its own. Every rule it proposes is shown first, created **disabled**, and enabled by you.

> Status: built and tested against a simulated router. Before trusting it on a production router, try it on a lab or off-hours first.

## What it does

| Area | What you get |
|---|---|
| **Dashboard** | Router health, connection tracking usage, collector status, traffic classes, what needs attention |
| **Attack protection** | Finds repeated connection attempts (password guessing, floods) on VPN and management services, from the Internet and from inside, and builds router guards that ban such sources automatically |
| **Security groups** | Sets of workloads (by device assignment, address, network, device name or vendor). Suggested from what workloads do: servers by the service they offer, and workstations |
| **Security policies** | Intent, independent of the router: for example *Web servers may reach App servers only on tcp/8080*. Ordered, first match wins, allow or deny |
| **Compliance** | Observed traffic checked against the policies: compliant, violation, denied, not covered, a group-to-group matrix and per-policy hits. Suggests policies for what is missing |
| **Incidents** | Findings about the same address grouped on one timeline, with indicative MITRE ATT&CK stages and advice |
| **Traffic analysis** | East-West and North-South traffic split into classes (same network, between networks, to the router, outbound, inbound to the router, inbound to the LAN) and service categories |
| **Application Topology Discovery** | Finds applications from communication patterns. Servers are grouped by role and behaviour (frontend, backend, database, shared services such as DNS, directory and file sharing), joined into applications, and shown with the dependencies between applications at application-group level instead of by address. One click creates the security groups and allow policies for an application. A *Network view* tab keeps the graph by network or device group |
| **Unusual behaviour** | Learns each device's normal destinations, ports, hours and volume, then flags clear deviations |
| **Traffic history** | What repeats most, over hours or days, labelled internal (private class A/B/C) or Internet, with service categories |
| **Policy recommendations** | Allow rules learned from East-West and outbound traffic, by client network or device group |
| **Threat intelligence** | Public blocklists matched against your traffic; block seen addresses or a whole feed |
| **Threat suggestions** | Scans, half-open floods, probing of sensitive services and blocklisted sources |
| **Detected services** | Recognises domain controllers, file servers, VoIP, RDP and printing, and proposes the matching rules |
| **Devices** | Names from DHCP leases and ARP, vendor from the MAC address, your own labels and groups |
| **Address lists** | Shows router address lists and which rules use them |
| **Search** | Find a device by address, MAC, name, vendor or group, with its recent traffic and findings |

## Application Topology Discovery

Discovery works from the stored flows, with no agents and no configuration:

1. **Servers** are hosts that several different clients use on the same service (a database needs only one client; a web service counts when the Internet or several clients use it). A host that a server calls on a web port is a server too, so a backend with a single caller is found.
2. **Tiers by behaviour:** a host serving a database port is a *database*; a host serving web ports that users or the Internet reach is a *frontend*; one reached only by other servers is a *backend*; DNS, directory, file sharing, mail and similar are *shared services*.
3. **Applications:** a frontend is joined with the backend it calls, and callers with their database. A database used by several applications stays outside them as a shared service. A call to another application's user-facing servers is a *dependency*, not a merge. Port-forwarded Internet traffic is followed to the internal server it reaches.
4. **Views:** Applications (tiers, users, exposure, dependencies), Topology (lanes per application with users, Internet, shared services and dependencies; click or drag), Dependencies, and Servers with role groups.
5. **Create groups and policies** turns an application into security groups (one per tier, plus the shared and neighbouring groups it uses) and allow policies for the traffic seen, so Compliance starts clean and shows everything new as a violation. Groups you made yourself are never overwritten. Nothing is changed on the router.

Names come from device labels; rename an application to match your own wording.

## Attack protection (brute force and floods)

Services covered: PPTP, L2TP/IPsec, SSTP, OpenVPN, WireGuard, SSH, Winbox, the RouterOS API, Telnet, FTP, RDP, VNC, SIP, SMB and common databases.

- **Detection:** at every snapshot the collector notes connections to these services that did not exist at the previous one. A source that opens more new connections than the per-hour limit of a service becomes a *Repeated connection attempts* finding (MITRE T1110, Credential Access), for sources on the Internet and inside the network. An internal device reaching 15 or more internal hosts on one port is reported as scanning.
- **Protection:** *Protect selected…* builds a guard on the router using the staged address-list pattern. Every new connection moves the source one stage up; after the chosen number of attempts within the time window it lands on a ban list for the chosen time, and a rule drops banned sources. The router counts every attempt, so it also catches attempts that a sampled snapshot misses. You choose the number of attempts, the window, the ban time, the side (Internet only, inside only, or both, using your WAN and LAN interface lists) and whether to guard services on the router, behind it, or both.
- **Custom ports:** add a service on a port of your own (for example SSH moved to 2222, or a VPN on another port) with TCP and UDP ports or ranges and a per-hour limit. It joins the list, is counted and detected like the built-in ones, and can be guarded. A port that a built-in service already covers is refused, and a custom service can only be removed after its guard is removed.
- **Failed logins from the router log:** the collector also reads the router log through the API (read policy is enough) and counts real failures: `login failure ... from <address> via ssh | winbox | api | telnet | ftp`, and VPN failures (PPTP, L2TP/IPsec, SSTP, OpenVPN) whose message contains the source address. A source with five or more failures in the recent window becomes a *Repeated failed logins* finding (MITRE T1110), from the Internet or from inside, and appears on the Attack protection page with a Ban now button. Attempted user names are not stored, because people often type their password there. The first read only sets a starting point, and a rebooted router (cleared log) restarts it. The **Router log** page shows the newest entries and how each would be counted, so you can check that your router's messages are recognised; VPN message texts differ between versions, and entries whose address was taken from the text are marked as guessed. Only what the router's logging rules send to memory can be read, and the buffer is small (default 1000 lines): raise it if failures scroll away.
- **What is counted:** new connections, not failed logins. The router and the collector cannot see whether a login succeeded, so a source that opens more new connections than the limit within the window is treated as guessing or flooding. A slow guesser below the limit is not caught, and many users behind one shared address, or a client that reconnects in a loop, can reach the limit: raise the limit or add the address to the trusted list.
- **Services behind port forwards (dst-nat):** a guard in the forward chain sees the address and port *after* translation, so it matches the service's own port on the internal host, not the public port (public 2222 forwarded to internal 22 is guarded as SSH). Attempts are counted against the internal server and the port it really uses, and the page lists the port forwards it has seen with the service behind each. If a forward ends on an unusual internal port, add that port as a custom service (one click). The public port counts only for custom services.
- **Trusted addresses** (your own VPN peers, monitoring, offices) are never counted or banned.
- Guard rules are created disabled and placed at the top of the chain after the established rules, so they see new connections first. Enable, disable or remove a guard from the page; ban sources by hand or lift a ban; the page shows who is banned now and how many packets the ban rules dropped.
- PPTP's GRE tunnel cannot be rate limited, so its guard covers the TCP control port where passwords are guessed. WireGuard ignores unauthenticated packets, so its guard limits floods only. SSTP shares port 443 with web traffic: use it only if nothing else is served there.

## Policy compliance (micro-segmentation)

1. Create **security groups** (Security groups page), or accept the suggested ones.
2. Define **security policies** between groups, the Internet, internal addresses or the router. Example: from `Web servers` to `App servers`, services `tcp/8080`, allow.
3. Open **Compliance**. Traffic to or from a protected group (a group named in any policy) is compliant when a policy allows it, a **violation** when no policy does (default deny for protected groups), and **denied** when a deny policy matches but the traffic still happened. Traffic involving no protected group is *not covered*.
4. Use **Allow…** next to a violation, or the suggested policies, to turn legitimate traffic into policy.
5. When the policies look right, **Build router rules from these policies**: one address list per group and one disabled rule per policy and service, using the lists on both sides. An optional default deny for protected groups is added only if you tick it.

Port-forwarded inbound traffic is resolved to the internal host it reaches, so *Internet to Web servers on tcp/443* works. Group membership follows current addresses: run the build again after devices change address.

## Notifications
**Notifications** (Settings) sends a message when something needs attention: new findings of the severity you choose (High by default) and new bans created by the attack-protection rules on the router. Channels: **Telegram** (bot token and chat ID, with an optional API mirror or HTTP proxy for places where Telegram is blocked), **Slack** (incoming webhook), a signed **webhook** (JSON, `X-MKINT-Signature: sha256=<HMAC-SHA256 of the body>`) and **e-mail** (SMTP with STARTTLS or SSL). Findings that appear together are sent as one message, a ban is announced once per day at most, and messages are plain text. Tokens and passwords are stored in `notify.json` next to the router config (mode 0600) and are never shown again. Each channel has a **Send test message** button and the page lists recent deliveries.

## Encrypted connection to the router (API-SSL)
Under **Router connection**, *Connection security* chooses how the API is reached: plain API (8728), or API-SSL (8729) with the certificate **verified**, **pinned** by SHA-256 fingerprint (recommended for the router's own certificate: the fingerprint is read once, shown for you to compare with `/certificate print detail`, and only saved after you confirm) or **not verified** (encrypted, but the router is not authenticated). The *API security recommendations* card generates the commands that create a certificate, assign it to `api-ssl`, restrict it to this server and switch the plain API off. Nothing is applied automatically.

## Smarter baseline: workdays and weekends
Hours, number of connections and number of destinations are compared with the same kind of day. Choose the weekend (Saturday and Sunday, Friday, Thursday and Friday, Friday and Saturday, or none) under *Unusual behaviour*. Workdays and weekends are learned separately once the baseline holds at least 2 days of each; until then all days are used together. With a one-day weekend use a baseline of 14 days or more. A device that is never active on weekends and suddenly is, is reported.

## NetFlow / IPFIX (optional)
**NetFlow (data volume)** receives MikroTik *Traffic Flow* (NetFlow v5, v9 or IPFIX, IPv4) on a UDP port (default 2055). With it:
- the connection table is no longer the only source: *first use of a service* and *first connection to a sensitive internal host* are decided from every flow, including short ones the 60-second snapshots miss (the snapshot checks stay in charge until enough flow history exists);
- real byte counts give two new findings: *unusually large amount of data sent to the Internet* (High) and *received from the Internet* (Medium), compared with the device's own hourly baseline for the same kind of day;
- the page lists the busiest devices, Internet destinations and services by volume.

The page shows the RouterOS commands to turn Traffic Flow on (review only, never executed). Only the router and addresses you allow are accepted as exporters; also restrict the UDP port to the router in this server's firewall. Detail is kept for the chosen retention; per-device hourly totals and first-use records are kept for the baseline period.

## How it works

```
 MikroTik ──API──►  collector (every 60 s)  ──►  SQLite history ──►  analysis ──►  pages
   connection table      devices (every 5 min)                         anomalies and incidents (every 15 min)
   DHCP leases, ARP      reference data (downloaded once, then cached)
```

- The collector reads `/ip firewall connection` and stores a compact summary (who, to whom, port, protocol, how many connections, half-open, port-forwarded).
- Everything else is computed from that history, so results get better the longer it runs.
- Rules are written through the RouterOS API with a `mkint|` comment prefix. Only rules with that prefix can be enabled, disabled or removed from the app.

## Requirements

- A small Linux VM (Ubuntu 22.04 or 24.04, 1 vCPU, 512 MB to 1 GB RAM) that the router can reach
- Python 3.10 or newer
- MikroTik RouterOS 6.43+ or 7.x with the API service enabled (port 8728), or api-ssl (port 8729, recommended)
- Internet access on the VM is optional (see Data sources)

## Install

```bash
sudo apt update && sudo apt install -y python3-venv unzip
sudo useradd -r -m -d /opt/mkint mkint
sudo unzip mkint.zip -d /opt && sudo chown -R mkint: /opt/mkint
cd /opt/mkint && sudo -u mkint python3 -m venv .venv
sudo -u mkint .venv/bin/pip install -r requirements.txt
```

Run it by hand to try it:

```bash
cd /opt/mkint/app && ../.venv/bin/uvicorn main:app --host 0.0.0.0 --port 8080
```

Or as a service, `/etc/systemd/system/mkint.service`:

```ini
[Unit]
Description=MikroTik Intelligence
After=network-online.target

[Service]
User=mkint
WorkingDirectory=/opt/mkint/app
ExecStart=/opt/mkint/.venv/bin/uvicorn main:app --host 0.0.0.0 --port 8080
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now mkint
```

Run **one** worker only (the collector runs inside the process). Put the app behind a reverse proxy with HTTPS if it is reachable from more than a trusted LAN.

## First run

1. Open `http://<vm-ip>:8080`. The app asks you to create the admin account.
2. It asks for a **setup code**, printed to the log when the service starts: `sudo journalctl -u mkint | grep "setup code"` (or the terminal, if you started it by hand). This stops anyone else on the network from claiming the panel first.
3. Enter the router details on the **Router connection** page: RouterOS version, IP, API port, user and password. Choose the connection security (plain API, or API-SSL with the certificate verified or pinned). The connection is tested before it is saved, and write access is checked.
4. After the first successful connection, the **Router connection** page shows a review-only API hardening recommendation. It detects the application server's IPv4 address as seen by the router and can generate commands to move the RouterOS API to a different port, restrict the `/ip service` API address to that server `/32`, create an API allow-list, and add input-chain allow/drop rules. The commands are suggestions only; they are never run by the application. Verify the address, port availability and existing firewall rule order, and keep an alternate management path before applying them.

Forgot the password? On the server: `sudo -u mkint /opt/mkint/.venv/bin/python /opt/mkint/app/reset_admin.py`

## Prepare the router

Allow the API from the VM only, and use dedicated users (replace `VM-IP`):

```
/ip service set api disabled=no address=VM-IP/32
/user group add name=mkint-ro policy=read,api,!local,!telnet,!ssh,!ftp,!reboot,!write,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon
/user group add name=mkint-rw policy=read,write,api,!local,!telnet,!ssh,!ftp,!reboot,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon
/user add name=mkint group=mkint-ro password="CHOOSE-A-PASSWORD" address=VM-IP/32
/user add name=mkint-writer group=mkint-rw password="CHOOSE-ANOTHER" address=VM-IP/32
```

Use `mkint` as the main account and `mkint-writer` in **Separate account for adding rules**. If a user other than `admin` is refused, the usual causes are the user's `address` not matching the VM address the router sees, a group without the `api` policy, or a wrong password. RouterOS reports all three as "invalid user name or password"; the app shows the checklist and the exact commands.

## Safety model

- Rules are created **disabled**, with a comment that says why, and placed above your final drop rule.
- You review them first, next to your existing rules, with a step bar (Select, Review, Apply).
- After writing, the app **reads back** from the router and warns if an address list or rule is missing.
- If the account cannot write, you get the exact RouterOS commands to type instead.
- Source addresses are exact hosts. You choose per recommendation: one rule per host, one rule using an **address list** (the app asks for its name and creates it), or the whole range.
- Whole-feed blocking always leaves out private and special ranges and refuses feeds that cover too much of the Internet.
- The login uses a salted PBKDF2 hash, a signed session cookie, and locks an address for 5 minutes after 5 failed attempts. Changes are written to an `audit` table.

## Data sources (online and offline)

Reference data is downloaded **once**, then used from the cache until you press **Update now**. In **Offline** mode nothing is downloaded: import files instead.

| Data | Default source |
|---|---|
| MAC vendors | IEEE registry (`oui.csv`); a system copy from the `ieee-data` package is used if present |
| Countries | DB-IP Lite Country (CC BY 4.0, attribution required) |
| Threat feeds | Feodo Tracker, FireHOL level 1, blocklist.de (on); CINS Army, Emerging Threats (off). Add your own by address or file |

Feeds belong to their publishers: check their terms. The ATT&CK labels on incidents are indicative, not a verified detection.

## Files

| File | Contents |
|---|---|
| `config.json` | Router details and passwords (mode 600) |
| `notify.json` | Notification settings, tokens and SMTP password (mode 600) |
| `mkint.db` | History, findings, devices, settings, audit log, admin account hash |
| `data/` | Cached reference data |
| `profiles.yaml` | Your edited service profiles (the defaults ship in `app/profiles.default.yaml`) |

Optional environment variables: `MKINT_CONFIG`, `MKINT_NOTIFY`, `DB`, `MKINT_DATA`, `MKINT_PROFILES`.

## Limits to know about

- The router only shows traffic that passes through it. Traffic between two devices on the same switch or VLAN is invisible.
- The connection table is sampled, so very short connections can be missed. Turn on the optional NetFlow/IPFIX receiver to see every flow and real byte counts. Syslog is not used.
- Compliance reflects what the router sees, and group lists on the router are a snapshot of current members.
- IPv4 only (NetFlow records for IPv6 are skipped). No policy recommendations for inbound (port-forwarded) traffic, because the internal target is not in the table.
- One admin account; no roles. Recommendations are allow rules: they only restrict traffic once a deny rule follows them, and the app does not add that deny for you.

## Troubleshooting

| Problem | Check |
|---|---|
| Login refused for a non-admin user | User address, group `api` policy, password (see above) |
| "not enough permissions" | The account needs `read`; adding rules needs `write` |
| Pages are empty | Does traffic pass through the router? `/ip firewall connection tracking print`; the collector chip in the header shows errors |
| No vendor names or flags | Open Data sources; download once or import a file |
| Feed download fails | Use Offline mode and import the file |

Logs: `sudo journalctl -u mkint -f`

## Development

```
app/        FastAPI application (main.py), analysis modules, templates
tests/      smoke_test.py: runs every page, alerts, baseline and NetFlow against simulated inputs
            tls_pin_test.py: API-SSL modes against a local TLS server (needs the openssl command)
```

```bash
python3 tests/smoke_test.py
python3 tests/tls_pin_test.py
```

The test stubs FastAPI and librouteros, so it needs only `jinja2` and `pyyaml`. It checks pages and logic, not a real RouterOS.
