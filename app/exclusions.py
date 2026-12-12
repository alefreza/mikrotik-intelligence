"""Addresses the analysis must not consider: your own VPN peers, monitoring servers, lab ranges, and this router's own addresses.
Entries can be single addresses, networks (10.0.5.0/24) or ranges (10.10.34.36-43 or 10.10.34.36-10.10.34.43), also on the Internet."""
import ipaddress, re
import devices, store

KEY = "trusted"                       # the same list the attack protection page calls trusted addresses

def parse(text):
    """Entries as canonical text: 'a.b.c.d', 'a.b.c.d/nn' or 'a.b.c.d-a.b.c.e'. The short form 10.10.34.36-43 is accepted."""
    out = []
    for tok in re.split(r"[\s,;]+", text or ""):
        if not tok:
            continue
        try:
            if "-" in tok:
                a, _, b = tok.partition("-")
                lo = ipaddress.IPv4Address(a)
                hi = ipaddress.IPv4Address(b) if "." in b else ipaddress.IPv4Address(".".join(a.split(".")[:3] + [b]))
                if hi < lo:
                    raise ValueError("the end of the range is before its start")
                out.append(str(lo) if lo == hi else f"{lo}-{hi}")
            elif "/" in tok:
                out.append(str(ipaddress.ip_network(tok, strict=False)))
            else:
                out.append(str(ipaddress.ip_address(tok)))
        except ValueError as e:
            raise ValueError(f"'{tok}' is not an address, network or range ({e}).")
    if len(out) > 300:
        raise ValueError("At most 300 entries.")
    return out

def _spans(tokens):
    spans, v6 = [], set()
    for t in tokens:
        if "-" in t:
            a, _, b = t.partition("-")
            spans.append((int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))))
        elif "/" in t:
            n = ipaddress.ip_network(t)
            if n.version == 4:
                spans.append((int(n.network_address), int(n.broadcast_address)))
        elif ":" in t:
            v6.add(t)
        else:
            spans.append((int(ipaddress.IPv4Address(t)),) * 2)
    return spans, v6

def text(c):
    return store.get(c, KEY, "") or ""

def save(c, raw):
    clean = " ".join(parse(raw))
    store.put(c, KEY, clean)
    c.commit()
    return clean

def checker(c, with_router=True):
    """A function that says whether an address is excluded (or is one of this router's own addresses)."""
    spans, v6 = _spans(parse(text(c)))
    routers = set(devices.router_ips(c)) if with_router else set()
    def excluded(ip):
        if ip in routers:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if a.version == 4:
            n = int(a)
            return any(lo <= n <= hi for lo, hi in spans)
        return ip in v6
    return excluded
