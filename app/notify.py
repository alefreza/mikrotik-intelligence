"""Alerts: send new High findings and new bans to Telegram, Slack, a webhook or e-mail.

Standard library only. Settings (including tokens and passwords) live in a separate file that only the
service user can read (mode 0600), next to the router config. Sending never raises into the collector:
every result is recorded and shown on the Notifications page.
"""
import hashlib, hmac, json, os, re, smtplib, ssl, threading, time, urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

import mt, store

PATH = os.getenv("MKINT_NOTIFY", os.path.join(os.path.dirname(os.path.abspath(mt.CFG)), "notify.json"))
SEV = {"Low": 0, "Medium": 1, "High": 2}
CHANNELS = ("telegram", "slack", "webhook", "email")
DEFAULT = {
    "min_sev": "High", "bans": True, "base_url": "", "proxy": "",
    "telegram": {"enabled": False, "token": "", "chat_id": "", "api_base": "https://api.telegram.org"},
    "slack": {"enabled": False, "url": ""},
    "webhook": {"enabled": False, "url": "", "secret": ""},
    "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "user": "", "password": "", "sender": "", "to": ""},
}
SECRETS = {"telegram": ("token",), "slack": ("url",), "webhook": ("secret",), "email": ("password",)}
MAX_ITEMS = 12                      # items listed in one message; the rest is summarised
BAN_REPEAT_H = 24                   # the same ban is not announced again within this time
STATE = {}                          # channel -> {"ts", "ok", "detail"}; last delivery result

# ---------- settings ----------
def load():
    cfg = json.loads(json.dumps(DEFAULT))
    try:
        with open(PATH) as f:
            got = json.load(f)
    except (FileNotFoundError, ValueError):
        return cfg
    for k, v in got.items():
        if isinstance(cfg.get(k), dict) and isinstance(v, dict):
            cfg[k].update(v)
        elif k in cfg:
            cfg[k] = v
    return cfg

def save(cfg):
    fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    os.chmod(PATH, 0o600)

def active(cfg=None):
    cfg = cfg or load()
    return [n for n in CHANNELS if cfg[n].get("enabled")]

def view(cfg):
    """Settings for the page: secrets are never sent back to the browser, only whether one is stored."""
    v = json.loads(json.dumps(cfg))
    for ch, names in SECRETS.items():
        for n in names:
            v[ch]["has_" + n] = bool(v[ch].get(n))
            v[ch][n] = ""
    return v

def _url_ok(u, what):
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError(f"{what}: the address must start with http:// or https://")
    return u

def update(cfg, f):
    """Apply the submitted form (a dict of strings) to cfg. Empty secret fields keep the stored value. Returns (cfg, error)."""
    cfg = json.loads(json.dumps(cfg))
    g = lambda k: (f.get(k) or "").strip()
    try:
        cfg["min_sev"] = g("min_sev") if g("min_sev") in SEV else "High"
        cfg["bans"] = bool(f.get("bans"))
        cfg["base_url"] = g("base_url").rstrip("/")
        if cfg["base_url"]:
            _url_ok(cfg["base_url"], "Application address")
        cfg["proxy"] = g("proxy")
        if cfg["proxy"]:
            _url_ok(cfg["proxy"], "Proxy")
        t = cfg["telegram"]
        t.update(enabled=bool(f.get("tg_enabled")), chat_id=g("tg_chat"), api_base=(g("tg_base") or DEFAULT["telegram"]["api_base"]).rstrip("/"))
        _url_ok(t["api_base"], "Telegram API address")
        if g("tg_token"):
            if not re.fullmatch(r"\d{3,15}:[A-Za-z0-9_-]{20,}", g("tg_token")):
                raise ValueError("Telegram: the bot token looks wrong. It has the form 123456789:AA… from @BotFather.")
            t["token"] = g("tg_token")
        if t["chat_id"] and not re.fullmatch(r"-?\d{1,20}|@[A-Za-z0-9_]{4,64}", t["chat_id"]):
            raise ValueError("Telegram: the chat ID is a number (for example 123456789 or -1001234567890) or @channelname.")
        s = cfg["slack"]
        s["enabled"] = bool(f.get("sl_enabled"))
        if g("sl_url"):
            s["url"] = _url_ok(g("sl_url"), "Slack")
        w = cfg["webhook"]
        w.update(enabled=bool(f.get("wh_enabled")), url=g("wh_url"))
        if w["url"]:
            _url_ok(w["url"], "Webhook")
        if g("wh_secret"):
            w["secret"] = g("wh_secret")
        if f.get("wh_secret_clear"):
            w["secret"] = ""
        e = cfg["email"]
        e.update(enabled=bool(f.get("em_enabled")), host=g("em_host"), user=g("em_user"), sender=g("em_from"), to=g("em_to"),
                 security=g("em_sec") if g("em_sec") in ("starttls", "ssl", "none") else "starttls")
        try:
            e["port"] = int(g("em_port") or 587)
            assert 1 <= e["port"] <= 65535
        except (ValueError, AssertionError):
            raise ValueError("E-mail: the port must be a number from 1 to 65535.")
        if g("em_pass"):
            e["password"] = g("em_pass")
        for n in ("em_host", "em_user", "em_from", "em_to"):
            if re.search(r"[\r\n]", f.get(n) or ""):
                raise ValueError("E-mail: line breaks are not allowed in these fields.")
        for a in [x.strip() for x in e["to"].split(",") if x.strip()] + ([e["sender"]] if e["sender"] else []):
            if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", a):
                raise ValueError(f"E-mail: '{a}' is not a valid address.")
        # a channel can only be switched on when it has what it needs
        for ch, need in (("telegram", ("token", "chat_id")), ("slack", ("url",)), ("webhook", ("url",)), ("email", ("host", "to", "sender"))):
            if cfg[ch]["enabled"] and not all(cfg[ch].get(k) for k in need):
                raise ValueError(f"{ch.capitalize()}: fill in {', '.join(need).replace('_', ' ')} before switching it on.")
    except ValueError as ex:
        return cfg, str(ex)
    return cfg, None

# ---------- text ----------
def _clean(s, n=400):
    """Plain text only: no control characters (device names and log text can come from the network), capped length."""
    s = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", str(s))      # line breaks too, so a device name cannot add fake lines to a message
    return s if len(s) <= n else s[: n - 1] + "…"

def format_findings(items, labels, base_url=""):
    items = sorted(items, key=lambda i: -SEV.get(i["severity"], 0))
    lines = []
    for i in items[:MAX_ITEMS]:
        lines.append(f"[{i['severity']}] {labels.get(i['kind'], i['kind'])}: {_clean(i['ip'], 64)}\n    {_clean(i['evidence'])}")
    if len(items) > MAX_ITEMS:
        lines.append(f"… and {len(items) - MAX_ITEMS} more.")
    n = len(items)
    subject = f"{n} new finding{'s' if n != 1 else ''}" + (f" (highest: {items[0]['severity']})" if items else "")
    text = f"MikroTik Intelligence: {subject}\n\n" + "\n".join(lines)
    if base_url:
        text += f"\n\nOpen: {base_url}/anomalies"
    return subject, text

def format_bans(entries, base_url=""):
    lines = [f"{_clean(e['address'], 64)}  ({_clean(e['name'], 60)}{', ' + e['timeout'] if e.get('timeout') else ''})" for e in entries[:MAX_ITEMS]]
    if len(entries) > MAX_ITEMS:
        lines.append(f"… and {len(entries) - MAX_ITEMS} more.")
    n = len(entries)
    subject = f"{n} new ban{'s' if n != 1 else ''} on the router"
    text = f"MikroTik Intelligence: {subject}\n\n" + "\n".join(lines)
    if base_url:
        text += f"\n\nOpen: {base_url}/guard"
    return subject, text

# ---------- delivery ----------
def _http(cfg, url, body, headers, timeout=10):
    _url_ok(url, "Address")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    handlers = [urllib.request.ProxyHandler({"http": cfg["proxy"], "https": cfg["proxy"]})] if cfg.get("proxy") else []
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as r:
        return r.status, r.read(4000).decode("utf-8", "replace")

def _send_telegram(cfg, subject, text, event, items):
    t = cfg["telegram"]
    status, body = _http(cfg, f"{t['api_base']}/bot{t['token']}/sendMessage",
                         json.dumps({"chat_id": t["chat_id"], "text": text[:3800], "disable_web_page_preview": True}).encode(),
                         {"Content-Type": "application/json"})
    if not json.loads(body).get("ok"):
        raise RuntimeError(f"Telegram answered: {body[:200]}")
    return "delivered"

def _send_slack(cfg, subject, text, event, items):
    esc = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    status, body = _http(cfg, cfg["slack"]["url"], json.dumps({"text": esc[:3500]}).encode(), {"Content-Type": "application/json"})
    if body.strip() not in ("ok", ""):
        raise RuntimeError(f"Slack answered: {body[:200]}")
    return "delivered"

def _send_webhook(cfg, subject, text, event, items):
    w = cfg["webhook"]
    body = json.dumps({"app": "mikrotik-intelligence", "event": event, "ts": int(time.time()), "subject": subject, "text": text, "items": items}).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "mikrotik-intelligence"}
    if w.get("secret"):
        headers["X-MKINT-Signature"] = "sha256=" + hmac.new(w["secret"].encode(), body, hashlib.sha256).hexdigest()
    status, _ = _http(cfg, w["url"], body, headers)
    return f"HTTP {status}"

def _send_email(cfg, subject, text, event, items):
    e = cfg["email"]
    m = EmailMessage()
    m["Subject"] = "[MikroTik Intelligence] " + _clean(subject, 150).replace("\n", " ")
    m["From"], m["To"] = e["sender"], ", ".join(x.strip() for x in e["to"].split(",") if x.strip())
    m.set_content(text)
    ctx = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(e["host"], e["port"], timeout=15, context=ctx) if e["security"] == "ssl" else smtplib.SMTP(e["host"], e["port"], timeout=15)
    with smtp:
        if e["security"] == "starttls":
            smtp.starttls(context=ctx)
        if e["user"]:
            smtp.login(e["user"], e["password"])
        smtp.send_message(m)
    return "delivered"

SENDERS = {"telegram": _send_telegram, "slack": _send_slack, "webhook": _send_webhook, "email": _send_email}

def _mask(msg, cfg):
    """Errors from the network libraries can contain the bot token or webhook address: never show or store them."""
    for ch, names in SECRETS.items():
        for n in names:
            s = cfg[ch].get(n)
            if s and len(s) > 3:
                msg = msg.replace(s, "***")
    return msg

def _record(channel, event, ok, detail):
    STATE[channel] = {"ts": int(time.time()), "ok": ok, "detail": detail}
    try:
        c = store.conn()
        try:
            c.execute("insert into notify_log values(?,?,?,?,?)", (int(time.time()), channel, event, int(ok), detail[:300]))
            c.commit()
        finally:
            c.close()
    except Exception:
        pass

def _deliver(cfg, channel, subject, text, event, items):
    try:
        detail = SENDERS[channel](cfg, subject, text, event, items)
        _record(channel, event, True, detail)
        return True, detail
    except Exception as ex:
        detail = _mask(f"{type(ex).__name__}: {ex}", cfg)
        _record(channel, event, False, detail)
        return False, detail

def _fanout(cfg, subject, text, event, items, wait=False):
    chans = active(cfg)
    if not chans:
        return
    def run():
        for ch in chans:
            _deliver(cfg, ch, subject, text, event, items)
    if wait:
        run()
    else:
        threading.Thread(target=run, daemon=True, name="notify").start()

def send_test(channel, cfg=None):
    """Send one test message to a single channel right now. Returns (ok, detail)."""
    cfg = cfg or load()
    if channel not in CHANNELS:
        return False, "Unknown channel."
    items = [{"ip": "192.0.2.10", "kind": "test", "severity": "Low", "evidence": "This is a test message from MikroTik Intelligence."}]
    subject, text = "Test message", "MikroTik Intelligence: test message.\nIf you can read this, alerts to this channel work."
    if not all(cfg[channel].get(k) for k in {"telegram": ("token", "chat_id"), "slack": ("url",), "webhook": ("url",), "email": ("host", "to", "sender")}[channel]):
        return False, "Save the settings for this channel first."
    return _deliver(cfg, channel, subject, text, "test", items)

# ---------- triggers ----------
def findings(new, labels):
    """Called with the findings a detection run has just created (each one is new, so nothing repeats)."""
    try:
        cfg = load()
        if not active(cfg):
            return 0
        keep = [i for i in new if SEV.get(i["severity"], 0) >= SEV[cfg["min_sev"]]]
        if not keep:
            return 0
        subject, text = format_findings(keep, labels, cfg["base_url"])
        _fanout(cfg, subject, text, "findings", [{k: i[k] for k in ("ip", "kind", "severity", "evidence")} for i in keep[:50]])
        return len(keep)
    except Exception:
        return 0

def new_bans(c, entries):
    """entries: [{'list', 'address', 'name', 'timeout'}] currently on the router's ban lists. Announces the ones not announced lately."""
    try:
        cfg = load()
        if not cfg["bans"] or not active(cfg):
            return 0
        now, fresh = int(time.time()), []
        for e in entries:
            key = f"ban|{e['list']}|{e['address']}"
            r = c.execute("select ts from notified where key = ?", (key,)).fetchone()
            if not r or now - r[0] > BAN_REPEAT_H * 3600:
                fresh.append(e)
                c.execute("insert into notified values(?,?) on conflict(key) do update set ts = excluded.ts", (key, now))
        c.commit()
        if not fresh:
            return 0
        subject, text = format_bans(fresh, cfg["base_url"])
        _fanout(cfg, subject, text, "bans", [{"address": e["address"], "service": e["name"], "list": e["list"]} for e in fresh[:50]])
        return len(fresh)
    except Exception:
        return 0

def check_bans(c, a):
    """Read the router's ban lists (created by the attack-protection guards) and announce new entries. First run only records them."""
    import guard
    st = guard.status(mt.filter_rules(a))
    entries = []
    for sid in st:
        for e in mt.list_entries(a, f"mkint-ban-{sid}"):
            if e.get("address"):
                entries.append({"list": f"mkint-ban-{sid}", "address": e["address"], "timeout": e.get("timeout") or "",
                                "name": guard.BY_ID[sid]["name"] if sid in guard.BY_ID else sid})
    if store.get(c, "ban_alerts_primed") != "1":          # do not announce everything that was banned before alerts were set up
        now = int(time.time())
        for e in entries:
            c.execute("insert or ignore into notified values(?,?)", (f"ban|{e['list']}|{e['address']}", now))
        store.put(c, "ban_alerts_primed", "1")
        c.commit()
        return 0
    return new_bans(c, entries)

def recent(c, n=15):
    return [dict(ts=r[0], channel=r[1], event=r[2], ok=bool(r[3]), detail=r[4])
            for r in c.execute("select ts, channel, event, ok, detail from notify_log order by ts desc, rowid desc limit ?", (n,))]
