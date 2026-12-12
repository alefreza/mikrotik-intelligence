"""Policy compliance: compare the traffic that was observed with the security policies you define (intent),
independent of what the router currently allows. Policies are evaluated in order, first match wins.
A flow with a group at either end that matches no policy is a violation (default deny for protected groups)."""
import re, time
from collections import Counter, defaultdict
import categories, secgroups
import rules as R
import store

SPECIAL = {"any", "internet", "internal", "router"}
STATUSES = ("violation", "denied", "compliant", "uncovered")
_cache = {"v": 0, "k": None, "t": 0.0, "r": None}

def bump():
    _cache["v"] += 1

# ---------- services ----------
def parse_services(text):
    """'tcp/80,443; udp/53; icmp' -> list of (proto, [(lo, hi)]), or None for any."""
    t = (text or "").strip().lower()
    if t in ("", "any", "*"):
        return None
    out = []
    for tok in re.split(r"[;\n]+", t):
        tok = tok.strip()
        if not tok:
            continue
        if tok == "icmp":
            out.append(("icmp", None))
            continue
        proto, _, ports = tok.partition("/")
        if proto not in ("tcp", "udp") or not ports:
            raise ValueError("Services: use any, icmp, or protocol/ports such as tcp/8080, tcp/80,443 or udp/53. Separate groups with ;")
        rngs = []
        for p in ports.split(","):
            lo, _, hi = p.strip().partition("-")
            if not lo.isdigit() or (hi and not hi.isdigit()) or not 1 <= int(lo) <= int(hi or lo) <= 65535:
                raise ValueError(f"Services: '{p}' is not a valid port or range (1 to 65535).")
            rngs.append((int(lo), int(hi or lo)))
        out.append((proto, rngs))
    return out or None

def svc_match(spec, port, proto):
    if spec is None:
        return True
    for p, rngs in spec:
        if p == "icmp":
            if proto == "icmp":
                return True
        elif p == proto and str(port).isdigit() and any(lo <= int(port) <= hi for lo, hi in rngs):
            return True
    return False

# ---------- policies ----------
def policies(c, enabled_only=False):
    q = "select id, pos, name, src, dst, services, action, enabled, descr from policies" + (" where enabled = 1" if enabled_only else "") + " order by pos, id"
    return [dict(id=r[0], pos=r[1], name=r[2], src=r[3], dst=r[4], services=r[5], action=r[6], enabled=bool(r[7]), descr=r[8]) for r in c.execute(q)]

def validate_policy(c, name, src, dst, services, action, descr):
    name = (name or "").strip()
    if not 1 <= len(name) <= 60:
        raise ValueError("Give the policy a name (up to 60 characters).")
    refs = SPECIAL | set(secgroups.Resolver(c).names())
    for ref, what in ((src, "From"), (dst, "To")):
        if ref not in refs:
            raise ValueError(f"{what}: choose any, internal, internet, router or an existing security group.")
    if action not in ("allow", "deny"):
        raise ValueError("Action must be allow or deny.")
    if src == "router" and dst == "router":
        raise ValueError("From and To cannot both be the router.")
    services = (services or "").strip() or "any"
    parse_services(services)
    return {"name": name, "src": src, "dst": dst, "services": services, "action": action, "descr": (descr or "").strip()[:200]}

def save_policy(c, p, pid=None):
    if pid:
        c.execute("update policies set name=?, src=?, dst=?, services=?, action=?, descr=? where id=?",
                  (p["name"], p["src"], p["dst"], p["services"], p["action"], p["descr"], pid))
    else:
        pos = (c.execute("select max(pos) from policies").fetchone()[0] or 0) + 1
        c.execute("insert into policies(pos, name, src, dst, services, action, enabled, descr) values(?,?,?,?,?,?,1,?)",
                  (pos, p["name"], p["src"], p["dst"], p["services"], p["action"], p["descr"]))
    c.commit()
    bump()

def move(c, pid, delta):
    rows = policies(c)
    i = next((k for k, r in enumerate(rows) if r["id"] == pid), None)
    if i is not None and 0 <= i + delta < len(rows):
        a, b = rows[i], rows[i + delta]
        c.execute("update policies set pos=? where id=?", (b["pos"], a["id"]))
        c.execute("update policies set pos=? where id=?", (a["pos"], b["id"]))
        c.commit()
        bump()

def set_enabled(c, pid, on):
    c.execute("update policies set enabled=? where id=?", (1 if on else 0, pid))
    c.commit()
    bump()

def delete_policy(c, pid):
    c.execute("delete from policies where id=?", (pid,))
    c.commit()
    bump()

# ---------- evaluation ----------
class Engine:
    def __init__(self, c, router_ip=""):
        self.res, self.router = secgroups.Resolver(c), (set(router_ip) if isinstance(router_ip, (set, frozenset, list, tuple)) else {router_ip} - {""})
        self.pol = policies(c, enabled_only=True)
        self.spec = {p["id"]: parse_services(p["services"]) for p in self.pol}
        self.nat = {(d, p, pr): (rd, rp) for d, p, pr, rd, rp in c.execute("select dst, dport, proto, rdst, rport from portfwd")}
        self.scope = {r for p in self.pol for r in (p["src"], p["dst"]) if r not in SPECIAL}

    def ref(self, ref, ip):
        if ref == "any":
            return True
        if ref == "internet":
            return R.classify(ip)[0] == "internet"
        if ref == "internal":
            return R.classify(ip)[0] == "lan"
        if ref == "router":
            return ip in self.router
        return ref in self.res.groups_of(ip)

    def label(self, ip, gs):
        if gs:
            return sorted(gs)[0]
        cl = R.classify(ip)[0]
        return "Router" if ip in self.router else "Internet" if cl == "internet" else "Unassigned" if cl == "lan" else "Other"

    def check(self, src, dst, port, proto, fwd=0):
        """-> (status, policy or None, effective destination, effective port, source groups, destination groups)"""
        d, dp = dst, port
        if fwd and (dst, port, proto) in self.nat:
            d, dp = self.nat[(dst, port, proto)]
        sg, dg = self.res.groups_of(src), self.res.groups_of(d)
        for p in self.pol:
            if self.ref(p["src"], src) and self.ref(p["dst"], d) and svc_match(self.spec[p["id"]], dp, proto):
                return ("compliant" if p["action"] == "allow" else "denied"), p, d, dp, sg, dg
        return ("violation" if (sg | dg) & self.scope else "uncovered"), None, d, dp, sg, dg

    def reason(self, src, d, sg):
        if sg & self.scope:
            allows = [p for p in self.pol if p["action"] == "allow" and self.ref(p["src"], src)]
            if not allows:
                return "No policy allows traffic from this source."
            return "Allowed from this source: " + "; ".join(f"{p['dst']} ({p['services']})" for p in allows[:3]) + (" …" if len(allows) > 3 else "")
        allows = [p for p in self.pol if p["action"] == "allow" and self.ref(p["dst"], d)]
        if not allows:
            return "No policy allows traffic to this destination."
        return "Allowed to this destination: " + "; ".join(f"{p['src']} ({p['services']})" for p in allows[:3]) + (" …" if len(allows) > 3 else "")

def _fmt_services(counter):
    by = defaultdict(list)
    for (proto, port), n in counter.most_common():
        by[proto].append((port, n))
    out = []
    for proto, items in by.items():
        if proto == "icmp":
            out.append("icmp")
            continue
        ports, high = [], False
        for port, n in items:
            if str(port).isdigit() and int(port) >= 49152:
                high = True
            elif str(port).isdigit() and port not in ports:
                ports.append(port)
        ports = ports[:14] + (["49152-65535"] if high else [])
        if ports:
            out.append(f"{proto}/{','.join(ports)}")
    return "; ".join(out)

def analyze(c, since, router_ip=""):
    eng = Engine(c, router_ip)
    totals, flows, hits = Counter(), Counter(), {}
    rows, matrix, pairs = {s: [] for s in STATUSES}, defaultdict(lambda: defaultdict(Counter)), defaultdict(lambda: defaultdict(Counter))
    q = ("select src, dst, dport, proto, sum(n), count(distinct ts), max(ts), max(fwd) from flows where ts >= ? group by src, dst, dport, proto")
    for src, dst, dport, proto, n, seen, last, fwd in c.execute(q, (since,)):
        n = n or 0
        status, pol, d, dp, sg, dg = eng.check(src, dst, dport, proto, fwd)
        totals[status] += n
        flows[status] += 1
        sl, dl = eng.label(src, sg), eng.label(d, dg)
        matrix[sl][dl][status] += n
        pairs[(sl, dl)][status][(proto, dp)] += n
        if pol:
            h = hits.setdefault(pol["id"], {"conns": 0, "flows": 0, "last": 0})
            h["conns"] += n; h["flows"] += 1; h["last"] = max(h["last"], last or 0)
        rows[status].append({"src": src, "dst": d, "port": dp, "proto": proto, "cat": categories.category(dp, proto), "conns": n, "seen": seen,
                             "last": last, "sg": sorted(sg), "dg": sorted(dg), "policy": pol["name"] if pol else "",
                             "svc": f"{proto}/{dp}" if dp else proto, "sl": sl, "dl": dl,
                             "reason": eng.reason(src, d, sg) if status == "violation" else ""})
    for s in STATUSES:
        rows[s] = sorted(rows[s], key=lambda r: -r["conns"])[:300]
    inscope = totals["compliant"] + totals["violation"] + totals["denied"]
    labels = sorted({k for k in matrix} | {k for m in matrix.values() for k in m}, key=lambda x: (x in ("Internet", "Unassigned", "Other", "Router"), x))
    return {"totals": dict(totals), "flows": dict(flows), "rows": rows, "hits": hits, "labels": labels,
            "cells": {a: {b: dict(v) for b, v in m.items()} for a, m in matrix.items()}, "pairs": pairs,
            "score": round(totals["compliant"] * 100 / inscope) if inscope else None, "policies": len(eng.pol),
            "names": set(eng.res.names())}

def analyze_cached(c, since, router_ip=""):
    key = (since // 60, router_ip, _cache["v"])
    if _cache["k"] != key or time.time() - _cache["t"] > 60:
        _cache.update(k=key, t=time.time(), r=analyze(c, since, router_ip))
    return _cache["r"]

# ---------- suggestions ----------
def suggest_policies(res, limit=12):
    """Allow policies that would make the observed violations compliant, for pairs of groups."""
    ref_of = lambda lab: lab if lab in res["names"] else {"Internet": "internet", "Router": "router"}.get(lab)
    out = []
    for (sl, dl), by in res["pairs"].items():
        viol = by.get("violation")
        sr, dr = ref_of(sl), ref_of(dl)
        if not viol or not sr or not dr or (sr in SPECIAL and dr in SPECIAL):
            continue
        out.append({"src": sr, "dst": dr, "services": _fmt_services(viol), "conns": sum(viol.values()), "flows": len(viol), "name": f"{sl} to {dl}"})
    return sorted(out, key=lambda x: -x["conns"])[:limit]

def suggest_groups(c, since, resolver):
    """Groups of workloads by what they do: servers by the service they offer, and workstations that browse the Internet."""
    serve, internet, lan_src = defaultdict(set), set(), set()
    skip = {"Other", "High ports", "Discovery", "Time and DHCP", "ICMP"}
    for src, dst, dport, proto in c.execute("select src, dst, dport, proto from flows where ts >= ? group by src, dst, dport, proto", (since,)):
        if R.classify(src)[0] != "lan":
            continue
        lan_src.add(src)
        if R.classify(dst)[0] == "lan" and src != dst:
            cat = categories.category(dport, proto)
            if cat not in skip:
                serve[(dst, cat)].add(src)
        elif R.classify(dst)[0] == "internet":
            internet.add(src)
    role = {}
    for (host, cat), clients in serve.items():
        if len(clients) >= 2 and (host not in role or len(clients) > role[host][1]):
            role[host] = (cat, len(clients))
    groups = defaultdict(set)
    for host, (cat, k) in role.items():
        groups[f"{cat} servers"].add(host)
    ws = internet - set(role)
    if ws:
        groups["Workstations"] = ws
    have = set(resolver.names())
    return [{"name": n, "ips": sorted(ips, key=lambda x: tuple(int(p) for p in x.split(".")) if x.count(".") == 3 else (0,))}
            for n, ips in sorted(groups.items()) if n not in have]
