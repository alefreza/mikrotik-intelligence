# UI and first-setup security update

- Reworked the desktop collapsed sidebar to a 64px icon rail with centered icons, consistent spacing and native title tooltips.
- Prevented the desktop mini-sidebar state from shrinking the mobile navigation drawer.
- Improved mobile drawer accessibility and close behaviour (Escape and outside click).
- Added a review-only first-setup API hardening recommendation: detected application-server IPv4, configurable suggested API port, API service address restriction, RouterOS address-list and input-chain allow/drop rules.
- The application only generates and displays commands; it does not execute them on the router.
- Updated English and Persian setup documentation.

## Follow-up: acknowledgement + UI fixes

- First-setup API security card now has a "I have read these recommendations" checkbox. The choice is saved on the server (who + when), written to the audit log, kept when the same router is re-saved, reset when the router address/port changes, and can be withdrawn. The card badge shows "Not yet acknowledged" / "Reviewed". (Self-attestation only; it does not verify the commands were applied.)
- Collapsed sidebar: the saved state is applied before first paint, so pages no longer open at 248px and animate down to 64px on every navigation; the hidden scrollbar no longer eats into the 64px rail on Windows/Linux.
- `input[type=number]` was unstyled (tiny default box, label inline) – now styled like the other fields, which fixes the API port fields.
- The "Review only" badge used a non-existent `label-warn` class and rendered unstyled.

## Follow-up 2: alerts, API-SSL, weekend baseline, NetFlow

- **Notifications** page and `app/notify.py`: Telegram, Slack, signed webhook, e-mail; findings by minimum severity and new router bans; test buttons, delivery log, secrets in a 0600 file, plain-text messages with line breaks stripped from network-supplied text.
- **API-SSL**: Router connection offers plain, verify, pin (fingerprint confirmed before saving) and no-verify; certificate commands and a "switch the plain API off" step in the security recommendation; TLS-specific diagnostics.
- **Baseline by day type**: workday/weekend histograms for active hours, fan-out and connection counts, weekend choice setting, learning status shown; fixes the false alarm for devices with a regular weekend routine and reports weekend activity from weekday-only devices.
- **NetFlow v5/v9/IPFIX receiver** (`app/netflow.py`): exporter allow-list, template handling, per-device hourly byte totals, first-seen records for new-service and new-internal-peer checks, new findings `bytes_out` and `bytes_in`, NetFlow page with router commands and top talkers.
- New settings keys: `an_weekend`, `nf_enabled`, `nf_port`, `nf_allow`. New tables: `notified`, `notify_log`, `nflows`, `nhourly`, `nseen`.
