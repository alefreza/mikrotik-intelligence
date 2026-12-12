"""Threat intelligence: match the stored traffic against blocklists (public IP addresses and ranges)."""
import bisect, ipaddress, os, re, threading, time
import datasets, geo, store, rules as R

_c = {}                           # feed name -> (mtime, starts, ends)
_lock = threading.Lock()

def parse(text):
    out = []
    for line in text.splitlines():
        tok = re.split(r"[#;]", line, 1)[0].strip().split(",")[0].split()
        if not tok:
            continue
        try:
            net = ipaddress.ip_network(tok[0], strict=False)
        except ValueError:
            continue
        if net.version == 4:
            out.append((int(net.network_address), int(net.broadcast_address)))
    out.sort()
    merged = []
    for s, e in out:
        if merged and s <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged

def _load(name):
    p = datasets.dest("feed", name)
    if not os.path.exists(p):
        return None
    mt = os.path.getmtime(p)
    with _lock:
        if name not in _c or _c[name][0] != mt:
            with open(p, encoding="utf-8", errors="replace") as f:
                m = parse(f.read())
            _c[name] = (mt, [x[0] for x in m], [x[1] for x in m])
        return _c[name]

def count(name):
    d = _load(name)
    return len(d[1]) if d else 0

def active(c):
    """Names of enabled feeds that have a cached file."""
    return [f["name"] for f in datasets.feeds(c) if f.get("enabled") and os.path.exists(datasets.dest("feed", f["name"]))]

_names = {"t": 0.0, "v": []}
SPECIAL = [ipaddress.ip_network(x) for x in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                                              "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
                                              "203.0.113.0/24", "224.0.0.0/3")]

def names():
    """Enabled feeds that have data, cached briefly because the badges ask on every page."""
    if time.time() - _names["t"] > 30:
        c = store.conn()
        try:
            _names.update(t=time.time(), v=active(c))
        finally:
            c.close()
    return _names["v"]

def listed(ip):
    n = names()
    return lookup(ip, n) if n and R.classify(ip)[0] == "internet" else []

def entries(name):
    """The feed as CIDR strings for a router address list. Private, special and multicast space is always left out."""
    d = _load(name)
    out, skipped, addrs = [], 0, 0
    for s, e in (zip(d[1], d[2]) if d else []):
        for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e)):
            if any(net.overlaps(x) for x in SPECIAL):
                skipped += 1
                continue
            out.append(str(net.network_address) if net.prefixlen == 32 else str(net))
            addrs += net.num_addresses
    return out, {"ranges": len(out), "addresses": addrs, "pct": addrs * 100 / 2 ** 32, "skipped": skipped}

def lookup(ip, names):
    try:
        n = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return []
    hit = []
    for name in names:
        d = _load(name)
        if d:
            i = bisect.bisect_right(d[1], n) - 1
            if i >= 0 and n <= d[2][i]:
                hit.append(name)
    return hit

def matches(c, since, names=None, limit=200):
    """Listed public addresses seen in the stored traffic. 'out': a LAN host talked to it (High). 'in': it talked to us (Medium)."""
    names = active(c) if names is None else names
    if not names:
        return []
    found, memo = {}, {}
    def feeds_of(ip):
        if ip not in memo:
            memo[ip] = lookup(ip, names) if R.classify(ip)[0] == "internet" else []
        return memo[ip]
    for src, dst, n, seen, last in c.execute("select src, dst, sum(n), count(distinct ts), max(ts) from flows where ts >= ? group by src, dst", (since,)):
        for ip, other, direction in ((dst, src, "out"), (src, dst, "in")):
            hit = feeds_of(ip)
            if hit and (direction == "in" or R.classify(other)[0] == "lan"):
                m = found.setdefault(ip, {"ip": ip, "feeds": set(), "dirs": set(), "hosts": set(), "conns": 0, "seen": 0, "last": 0})
                m["feeds"].update(hit); m["dirs"].add(direction); m["hosts"].add(other)
                m["conns"] += n or 0; m["seen"] = max(m["seen"], seen); m["last"] = max(m["last"], last or 0)
    out = sorted(found.values(), key=lambda m: ("out" not in m["dirs"], -m["conns"]))[:limit]
    for m in out:
        m.update(sev="High" if "out" in m["dirs"] else "Medium", cc=geo.country(m["ip"]), hosts=sorted(m["hosts"]), feeds=sorted(m["feeds"]), dirs=sorted(m["dirs"]))
    return out

def rsc(name, list_name, limit=50000):
    """RouterOS script that creates an address list from a feed (import it on the router with /import)."""
    ents, _ = entries(name)
    if not ents:
        return ""
    return "/ip firewall address-list\n" + "".join(f'add list={list_name} address={e} comment="mkint|list|{list_name}"\n' for e in ents[:limit])
