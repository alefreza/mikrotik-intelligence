# Contributing

Thanks for helping. The project is small and aims to stay easy to read.

## Getting set up

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt jinja2 pyyaml
python3 tests/smoke_test.py
python3 tests/tls_pin_test.py      # needs the openssl command; skipped without it
```

The smoke test stubs FastAPI and librouteros and runs every page and the main logic against simulated inputs. It must pass before a pull request is merged.

## Guidelines

- **Safety first.** Nothing may change the router without the user seeing it first. New rules are created disabled and carry the `mkint|` comment prefix.
- Treat everything that comes from the network (device names, log messages, flow data) as untrusted text. Escape it in pages and strip control characters in messages.
- Keep dependencies minimal. Notifications and NetFlow use only the standard library on purpose.
- Add a check to `tests/smoke_test.py` for new behaviour, in the same style: print what is checked and let failures exit non-zero.
- User interface text is plain English, short, and says what will happen before it happens.

## Reporting results from a real router

The most useful contribution right now is feedback from real RouterOS 6 and 7 devices: which version, what worked, what did not (without passwords or public addresses).
