import os
import re
from collections import defaultdict
import ipaddress
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PATH = os.path.join(HERE, "profiles.default.yaml")
USER_PATH = os.getenv("MKINT_PROFILES", os.path.join(HERE, "..", "profiles.yaml"))
PROFILES = {}
_PORT = re.compile(r"^\d{1,5}(-\d{1,5})?$")

def _ports_ok(ports):
    a, _, b = ports.partition("-")
    return 1 <= int(a) <= int(b or a) <= 65535

def validate(d):
    if not isinstance(d, dict) or not d:
        raise ValueError("The file must contain at least one profile.")
    out = {}
    for name, p in d.items():
        name = str(name)
        if not re.fullmatch(r"[a-z0-9_]+", name):
            raise ValueError(f"Profile name '{name}': use lowercase letters, digits and _ only.")
        if not isinstance(p, dict) or not str(p.get("title", "")).strip():
            raise ValueError(f"{name}: a title is required.")
        keys, groups = p.get("key") or [], p.get("groups") or {}
        if not isinstance(keys, list) or not keys:
            raise ValueError(f"{name}: 'key' must be a list such as [445/tcp].")
        for k in keys:
            port, _, proto = str(k).partition("/")
            if not (port.isdigit() and _ports_ok(port) and proto in ("tcp", "udp")):
                raise ValueError(f"{name}: bad key port '{k}' (use for example 445/tcp).")
        if not isinstance(groups, dict) or not groups:
            raise ValueError(f"{name}: 'groups' must list at least one service.")
        for g, spec in groups.items():
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", str(g)):
                raise ValueError(f"{name}: group name '{g}' may only contain letters, digits and _ . -")
            ports, _, protos = str(spec).partition("/")
            plist = [x for x in protos.split(",") if x]
            if not (_PORT.match(ports) and _ports_ok(ports) and plist and set(plist) <= {"tcp", "udp"}):
                raise ValueError(f"{name} / {g}: bad value '{spec}' (use for example 53/tcp,udp or 49152-65535/tcp).")
        out[name] = {"title": str(p["title"]).strip(), "key": [str(k) for k in keys],
                     "groups": {str(g): str(sp) for g, sp in groups.items()}}
    return out

def _parse(text):
    try:
        return validate(yaml.safe_load(text))
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML: {e}")

def current_text():
    with open(USER_PATH if os.path.exists(USER_PATH) else DEFAULT_PATH, encoding="utf-8") as f:
        return f.read()

def _set(data):
    PROFILES.clear(); PROFILES.update(data)

def save_text(text):
    data = _parse(text)
    with open(USER_PATH, "w", encoding="utf-8") as f:
        f.write(text)
    _set(data)

def merge_text(text):
    save_text(yaml.safe_dump({**PROFILES, **_parse(text)}, sort_keys=False, allow_unicode=True))

def reset():
    if os.path.exists(USER_PATH):
        os.remove(USER_PATH)
    with open(DEFAULT_PATH, encoding="utf-8") as f:
        _set(_parse(f.read()))

try:
    _set(_parse(current_text()))
except Exception:
    with open(DEFAULT_PATH, encoding="utf-8") as f:
        _set(_parse(f.read()))

def is_lan(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False
TAG = "mkint|"

def is_on(v):
    return str(v).lower() in ("true", "yes")

def detect(conns):
    """Return [(server_ip, profile, confidence%, client_count, client_ips)] for LAN hosts that look like a known service."""
    seen = defaultdict(lambda: defaultdict(set))
    for c in conns:
        dst, _, dport = c.get("dst-address", "").rpartition(":")
        src, _, _ = c.get("src-address", "").rpartition(":")
        if is_lan(dst) and src and src != dst:
            seen[dst][f"{dport}/{c.get('protocol', '')}"].add(src)
    out = []
    for host, ports in seen.items():
        for name, p in PROFILES.items():
            hit = [k for k in p["key"] if k in ports]
            who = set().union(*(ports[k] for k in hit)) if hit else set()
            clients = max((len(ports[k]) for k in hit), default=0)
            score = len(hit) / len(p["key"])
            if score >= 0.66 and clients >= 2:
                out.append((host, name, round(score * 100), clients, sorted(who, key=lambda h: tuple(int(x) for x in h.split(".")) if h.count(".") == 3 else (0,))))
    return sorted(out, key=lambda x: (x[0], -x[2]))

def templates(profile, server, only=None):
    """One disabled accept rule per service group per protocol, each with its own comment. The source is added later."""
    rules = []
    for group, spec in PROFILES[profile]["groups"].items():
        if only is not None and group not in only:
            continue
        ports, _, protos = spec.partition("/")
        for proto in protos.split(","):
            rules.append({"chain": "forward", "action": "accept", "protocol": proto, "dst-address": server,
                          "dst-port": ports, "comment": f"{TAG}{profile}|{server}|{group} {ports}/{proto}", "disabled": "yes"})
    return rules

def insert_point(rules):
    """.id of the final 'drop everything' rule in forward chain; new rules go before it."""
    plain = ("src-address", "dst-address", "connection-state", "protocol", "dst-port", "in-interface", "out-interface")
    last = None
    for r in rules:
        if r.get("chain") == "forward" and r.get("action") == "drop" and not any(k in r for k in plain):
            last = r[".id"]
    return last

def overview(conns, top=30):
    """Most-used LAN destinations in the table: connections and distinct clients per host/port/proto."""
    agg = {}
    for c in conns:
        dst, _, dport = c.get("dst-address", "").rpartition(":")
        src, _, _ = c.get("src-address", "").rpartition(":")
        if dport and is_lan(dst):
            n, s = agg.setdefault((dst, dport, c.get("protocol", "")), [0, set()])
            agg[(dst, dport, c.get("protocol", ""))][0] = n + 1
            s.add(src)
    rows = [(h, p, pr, n, len(s)) for (h, p, pr), (n, s) in agg.items()]
    return sorted(rows, key=lambda x: -x[3])[:top]

_NETS = [(ipaddress.ip_network("10.0.0.0/8"), "LAN · class A"),
         (ipaddress.ip_network("172.16.0.0/12"), "LAN · class B"),
         (ipaddress.ip_network("192.168.0.0/16"), "LAN · class C")]

def classify(ip):
    """Return (group, label). group is 'lan' (private class A/B/C), 'internet' or 'other'."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "other", "Unknown"
    for net, label in _NETS:
        if a in net:
            return "lan", label
    if a.is_global and not (a.is_multicast or a.is_reserved):
        return "internet", "Internet"
    return "other", "Other (loopback, link-local, CGNAT, multicast)"
