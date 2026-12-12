# Security policy

MikroTik Intelligence holds router credentials and sees your network's traffic, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead:
**Security tab → Report a vulnerability** on this repository. Include the version or commit, what you did, and what happened.
You can expect an acknowledgement within a few days.

## What is in scope

- Authentication, session handling and the first-run setup code
- Anything that lets a page or request change the router without the user's approval
- Leaking router passwords, notification tokens or SMTP passwords
- Injection through data that comes from the network (device names, router log text)
- The NetFlow receiver accepting data from sources that are not allowed

## Design points worth knowing

- The app never applies firewall rules on its own; rules are created disabled and only those with the `mkint|` comment prefix can be changed from the app.
- Secrets live in `config.json` and `notify.json` (mode 600). Keep them out of backups you share and out of git (the provided `.gitignore` does this).
- Run it on a trusted network or behind an HTTPS reverse proxy. Prefer API-SSL with a pinned certificate between the app and the router.
- UDP flow data can be forged. Allow the NetFlow port only from the router in the host firewall.
