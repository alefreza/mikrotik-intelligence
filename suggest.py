"""Suggestions: find suspicious internet sources (live table or stored history) and propose drop rules."""
import ipaddress
from collections import defaultdict
from rules import is_lan, TAG

SCAN_MIN_TARGETS = 15    # distinct destination ip:port pairs from one source
EXPOSED_MIN_CONNS = 5    # simultaneous connections from one source to a sensitive port
HALFOPEN_MIN = 20        # half-open TCP connections from one source
MAX_ITEMS = 30
EXPOSED = {"21", "22", "23", "135", "139", "161", "445", "1433", "2000", "3306", "3389", "5432",
           "5900", "5985", "6379", "8291", "8728", "8729", "27017"}
LABELS = {"scan": "Port scan", "halfopen": "Half-open connections", "exposed": "Probing sensitive services", "listed": "Blocklisted address"}
STATE_ONLY = {"established", "related", "invalid", "untracked"}

def _ip(addr):
    return addr.rpartition(":")[0]

def _port(addr):
    return addr.rpartition(":")[2]

def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_global and not (a.is_multicast or a.is_reserved)
    except ValueError:
        return False

def stats_from_conns(conns):
    per = defaultdict(lambda: {"targets": set(), "conns": 0, "half": 0, "hot": defaultdict(int), "fwd": False})
    for c in conns:
        src, dst = _ip(c.get("src-address", "")), c.get("dst-address", "")
        if not is_public(src):
            continue
        p = per[src]
        p["targets"].add(dst)
        p["conns"] += 1
        if c.get("tcp-state") in ("syn-sent", "syn-received"):
            p["half"] += 1
        if _port(dst) in EXPOSED:
            p["hot"][_port(dst)] += 1
        if is_lan(_ip(c.get("reply-src-address", ""))):    # port-forwarded to a LAN host
            p["fwd"] = True
    return {ip: {**p, "targets": len(p["targets"]), "hot": dict(p["hot"])} for ip, p in per.items()}

def judge(stats, rules, lookup=None):
    blocked = {r.get("src-address") for r in rules if r.get("action") == "drop"}
    out = []
    for ip, p in stats.items():
        if not is_public(ip) or ip in blocked:
            continue
        kinds, why = [], []
        if p["targets"] >= SCAN_MIN_TARGETS:
            kinds.append("scan"); why.append(f"{p['targets']} distinct targets")
        if p["half"] >= HALFOPEN_MIN:
            kinds.append("halfopen"); why.append(f"up to {p['half']} half-open TCP connections")
        hot = {k: v for k, v in p["hot"].items() if v >= EXPOSED_MIN_CONNS}
        if hot:
            kinds.append("exposed")
            why.append(f"up to {sum(hot.values())} simultaneous connections to port " + ", ".join(sorted(hot, key=int)))
        hit = lookup(ip) if lookup else []
        if hit:
            kinds.append("listed"); why.append("Listed by " + ", ".join(hit))
        if not kinds:
            continue
        chains = ["input"] + (["forward"] if p["fwd"] else [])
        evidence = "; ".join(why)
        comment = f"{TAG}suggest|{'+'.join(kinds)}|{ip}|{evidence}"
        out.append({"id": ip, "ip": ip, "kinds": kinds, "detail": dict(zip(kinds, why)), "evidence": evidence, "conns": p["conns"], "chains": chains,
                    "rules": [{"chain": ch, "action": "drop", "src-address": ip, "comment": comment, "disabled": "yes"}
                              for ch in chains]})
    return sorted(out, key=lambda s: -s["conns"])[:MAX_ITEMS]

def analyze(conns, rules, lookup=None):
    return judge(stats_from_conns(conns), rules, lookup)

def insert_point(rows, chain):
    """.id of the first rule in the chain that is not a plain connection-state rule (established/related/invalid)."""
    for r in rows:
        if r.get("chain") != chain:
            continue
        st = {x.strip() for x in str(r.get("connection-state", "")).split(",") if x.strip()}
        if st and st <= STATE_ONLY:
            continue
        return r[".id"]
    return None

def tracking(a):
    try:
        t = list(a.path("ip", "firewall", "connection", "tracking"))[0]
        used, cap = int(t["total-entries"]), int(t["max-entries"])
        return (used, cap) if cap else None
    except Exception:
        return None
