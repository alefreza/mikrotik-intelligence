<h1 align="center">MikroTik Intelligence</h1>

<p align="center">
Learn what normal looks like on your MikroTik network. Get findings and firewall rule proposals.<br>
It never changes your router on its own.
</p>

<p align="center">
<a href="https://github.com/YOUR-USER/mikrotik-intelligence/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/YOUR-USER/mikrotik-intelligence/actions/workflows/ci.yml/badge.svg"></a>
<img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue">
<img alt="RouterOS 6.43+ and 7" src="https://img.shields.io/badge/RouterOS-6.43%2B%20%7C%207-informational">
<a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green"></a>
</p>

<p align="center"><a href="README.fa.md">فارسی</a> · <a href="docs/GUIDE.md">Full guide</a> · <a href="SECURITY.md">Security</a> · <a href="CONTRIBUTING.md">Contributing</a></p>

<p align="center"><img src="docs/images/unusual.png" alt="Unusual behaviour page with findings" width="900"></p>

A small web application that reads the connection table of a MikroTik router, learns each device's normal behaviour, and turns that into **visibility, findings and firewall rule proposals**. It is inspired by what VMware NSX Intelligence and NSX NDR do for data centres, scaled down to one router and one small Linux VM.

> **Status:** built and tested against a simulated router and local test servers, not yet against a production RouterOS. Try it on a lab router or off-hours first. Reports from real networks are very welcome.

## Highlights

- **Unusual behaviour.** Each device's usual destinations, services, active hours, connection counts and data volume are learned. Workdays and weekends are learned separately, so a quiet Sunday is not judged by a busy Monday.
- **Notifications.** Telegram, Slack, signed webhook or e-mail for new High findings and new router bans.
- **Attack protection.** Detects password guessing and floods on VPN and management services and builds router guards that ban sources automatically (created disabled, enabled by you).
- **Application topology.** Finds applications (frontend, backend, database, shared services) from communication patterns alone. No agents.
- **Zero-trust policies.** Security groups and policies, a compliance view of real traffic against them, and router rules built from the policies.
- **Threat intelligence.** Public blocklists matched against your traffic.
- **Encrypted API.** API-SSL with a pinned certificate fingerprint, and review-only commands to set it up.
- **NetFlow / IPFIX (optional).** Real byte counts, every short connection, and "first time this device did this" checks from all flows.
- **Incidents.** Findings about one address on a single timeline with indicative MITRE ATT&CK stages.

<table>
<tr>
<td width="50%"><img src="docs/images/topology.png" alt="Application topology discovery"><br><sub>Application topology discovery</sub></td>
<td width="50%"><img src="docs/images/netflow.png" alt="NetFlow data volume page"><br><sub>NetFlow: data volume and router setup commands</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/alerts.png" alt="Notifications page"><br><sub>Notifications</sub></td>
<td width="50%"><img src="docs/images/setup.png" alt="Router connection with API-SSL pinning"><br><sub>API-SSL with fingerprint pinning</sub></td>
</tr>
</table>

<sub>Screenshots show demo data from the test suite's simulated router.</sub>

## Quick start

Needs a small Linux VM (Ubuntu 22.04 or 24.04, 1 vCPU, 512 MB to 1 GB RAM) that the router can reach, and Python 3.10+.

```bash
git clone https://github.com/YOUR-USER/mikrotik-intelligence.git
cd mikrotik-intelligence
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cd app && ../.venv/bin/uvicorn main:app --host 0.0.0.0 --port 8080
```

Open `http://<vm-ip>:8080`, create the admin account with the setup code printed in the terminal, then enter the router details. Run **one** worker only: the collector runs inside the process. The [full guide](docs/GUIDE.md) has the systemd service, the dedicated read-only and rule-writing router users, and the HTTPS advice.

## How it stays safe

- It **never changes the router by itself**. Every rule it proposes is shown first, created **disabled**, and enabled by you. Only rules whose comment starts with `mkint|` can be enabled, disabled or removed from the app.
- Router hardening, API-SSL and NetFlow setup are shown as **commands to review**; the app never runs them.
- After writing, it reads back from the router and warns if something is missing.
- Passwords and tokens are kept in files readable only by the service user (mode 600). Login uses a salted PBKDF2 hash, a signed session cookie and a lockout after repeated failures.
- Whole-feed blocking leaves out private and special ranges and refuses feeds that cover too much of the Internet.

## Limits to know about

- The router only shows traffic that passes through it. Traffic between two devices on the same switch or VLAN is invisible.
- Without NetFlow the connection table is sampled every 60 seconds, so very short connections can be missed.
- IPv4 only. One admin account, no roles.
- Findings need several days of history to be trusted.

More in the [full guide](docs/GUIDE.md#limits-to-know-about).

## Documentation

| | |
|---|---|
| [User guide](docs/GUIDE.md) | Every feature, install, router preparation, safety model, troubleshooting |
| [فارسی](README.fa.md) | Persian documentation |
| [Changelog notes](CHANGELOG-UI-SECURITY.md) | Recent UI and security changes |

## Development

```bash
pip install jinja2 pyyaml
python3 tests/smoke_test.py      # every page, alerts, baseline and NetFlow against simulated inputs
python3 tests/tls_pin_test.py    # API-SSL modes against a local TLS server (needs openssl)
```

The tests stub FastAPI and librouteros, so they need only `jinja2` and `pyyaml`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Reference data keeps its own terms: IP geolocation by DB-IP.com (CC BY 4.0), vendor names from the IEEE registry, and threat feeds belong to their publishers.
