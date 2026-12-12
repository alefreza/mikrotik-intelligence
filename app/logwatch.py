"""Failed logins from the router log, read through the API (/log). The log records the address a login came from and the
service, so unlike connection counting it sees real failures. Attempted user names are not stored: people often type
their password into the user name field."""
import ipaddress, re, time
from collections import Counter
import guard, rules as R, store

LOGIN = re.compile(r"login failure for(?: user)? (?P<user>.+?) from (?P<ip>[0-9a-fA-F:.]+) via (?P<via>[A-Za-z0-9-]+)", re.I)
LOGIN2 = re.compile(r"login failure from (?P<ip>[0-9a-fA-F:.]+) via (?P<via>[A-Za-z0-9-]+)", re.I)
FAIL_WORDS = re.compile(r"fail|denied|invalid|reject|wrong|not allowed|no suitable proposal|authentication", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
VIA = {"ssh": "ssh", "winbox": "winbox", "telnet": "telnet", "ftp": "ftp", "api": "api", "api-ssl": "api",
       "web": "web", "www": "web", "http": "web", "https": "web"}
VPN_TOPICS = {"pptp": "pptp", "l2tp": "l2tp", "ipsec": "l2tp", "ike": "l2tp", "sstp": "sstp", "ovpn": "ovpn", "ppp": "vpn"}
NAMES = {"web": "Web (WebFig)", "vpn": "VPN (PPP)"}

def service_name(svc):
    return guard.BY_ID[svc]["name"] if svc in guard.BY_ID else NAMES.get(svc, svc)

def _valid(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def parse(entry, router_ips=(), known=()):
    """Is this log entry a failed login? -> {"src", "svc", "conf"} or None. conf is exact (the router wrote 'login failure ... from ... via ...'),
    guess (a VPN failure whose address was found in the text) or none (a VPN failure without an address)."""
    msg, topics = str(entry.get("message", "")), str(entry.get("topics", ""))
    m = LOGIN.search(msg) or LOGIN2.search(msg)
    if m and _valid(m.group("ip")):
        via = m.group("via").lower()
        return {"src": m.group("ip"), "svc": VIA.get(via, via), "conf": "exact"}
    tset = {t.strip().lower() for t in topics.split(",")}
    if tset & set(VPN_TOPICS) and FAIL_WORDS.search(msg):
        svc = next((VPN_TOPICS[t] for t in ("pptp", "l2tp", "sstp", "ovpn", "ipsec", "ike", "ppp") if t in tset), "vpn")
        ips = [i for i in IPV4.findall(msg) if _valid(i) and i not in router_ips]
        pick = next((i for i in ips if i in known), None) or next((i for i in ips if R.classify(i)[0] != "lan"), None) or (ips[0] if ips else None)
        return {"src": pick, "svc": svc, "conf": "guess" if pick else "none"}
    return None

def context(c, host=""):
    """Addresses that are the router or servers behind it (never the attacker) and sources already seen attacking, to read VPN failure messages that hold two addresses."""
    own = {r[0] for r in c.execute("select distinct dst from attempts where ts >= ?", (int(time.time()) - 86400,))} | ({host} if host else set())
    known = {r[0] for r in c.execute("select distinct src from attempts where ts >= ?", (int(time.time()) - 86400,))}
    return own, known

def _id(e):
    try:
        return int(str(e.get(".id", "")).lstrip("*"), 16)
    except ValueError:
        return None

def poll(c, a, router_ips=(), known=()):
    """Read the log and store failures that appeared since the last read. The first read, or a cleared buffer, only sets the starting point."""
    ids = [(i, e) for e in a.path("log") for i in [_id(e)] if i is not None]
    if not ids:
        return {"n": 0, "unattributed": 0}
    top, last = max(i for i, _ in ids), int(store.get(c, "log_last") or -1)
    if last < 0 or top < last:
        store.put(c, "log_last", top)
        c.commit()
        return {"n": 0, "unattributed": 0, "start": True}
    rows, lost = Counter(), 0
    for i, e in sorted(ids, key=lambda t: t[0]):
        if i > last and (r := parse(e, router_ips, known)):
            if r["src"]:
                rows[(r["src"], r["svc"], r["conf"])] += 1
            else:
                lost += 1
    now = int(time.time())
    store.add_loginfail(c, now, [(s, v, n, cf) for (s, v, cf), n in rows.items()] + ([("", "vpn", lost, "none")] if lost else []))
    store.put(c, "log_last", top)
    c.commit()
    return {"n": sum(rows.values()), "unattributed": lost}

def failures(c, since):
    """Failed logins per source and service, internal and external, most first, plus the number that had no address."""
    trusted, out = guard.trusted_checker(c), []
    for src, svc, n, last, exact in c.execute("select src, svc, sum(n), max(ts), max(conf = 'exact') from loginfail where ts >= ? and src != '' group by src, svc", (since,)):
        if not trusted(src):
            out.append({"src": src, "svc": svc, "name": service_name(svc), "n": n, "last": last, "exact": bool(exact),
                        "scope": "internal" if R.classify(src)[0] == "lan" else "external", "bannable": svc in guard.BY_ID})
    lost = c.execute("select coalesce(sum(n), 0) from loginfail where ts >= ? and src = ''", (since,)).fetchone()[0]
    return sorted(out, key=lambda r: -r["n"]), lost
