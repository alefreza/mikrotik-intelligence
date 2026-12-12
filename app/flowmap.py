"""Flow map: who talks to whom, grouped by network or device group, as nodes and edges for the interactive graph."""
from collections import Counter
import categories, devices, policy
import rules as R

GROUPS = {"ew": "East-West", "out": "Outbound", "in": "Inbound", "other": "Other"}

def _grp(klass):
    return "ew" if klass.startswith("ew_") else "out" if klass == "ns_out" else "in" if klass.startswith("ns_in") else "other"

def build(c, since, router_ip="", by="net24", keep=14):
    names = policy._names()
    gmap = devices.groups_map(c) if by == "group" else {}
    def node(ip):
        cls = R.classify(ip)[0]
        if categories._is_router(ip, router_ip):
            return ("router", "Router")
        if cls == "internet":
            return ("internet", "Internet")
        if cls != "lan":
            return ("other", "Other (multicast, special)")
        if by == "group":
            return ("lan", gmap.get(ip) or "(no group)")
        return ("lan", categories._net_label(ip, 16 if by == "net16" else 24))
    raw, size, hosts = {}, Counter(), {}
    q = "select src, dst, dport, proto, sum(n), max(fwd) from flows where ts >= ? group by src, dst, dport, proto"
    for src, dst, port, proto, n, fwd in c.execute(q, (since,)):
        n, a, b = n or 0, node(src), node(dst)
        for k, ip in ((a, src), (b, dst)):
            if k[0] == "lan":
                hosts.setdefault(k, set()).add(ip)
        size[a] += n
        size[b] += n
        g = _grp(categories.classify_flow(src, dst, fwd, router_ip))
        if a == b:
            continue
        e = raw.setdefault((a, b, g), {"conns": 0, "cats": Counter(), "svc": Counter()})
        e["conns"] += n
        e["cats"][categories.category(port, proto)] += n
        label = f"{port}/{proto}" + (f" {names.get(int(port), '')}" if str(port).isdigit() and int(port) in names else "")
        e["svc"][label.strip()] += n
    fixed = {k for k in size if k[0] != "lan"}
    top = fixed | set([k for k, _ in size.most_common() if k[0] == "lan"][:keep])
    more = ("lan", "More networks")
    remap = lambda k: k if k in top else more
    merged = {}
    for (a, b, g), e in raw.items():
        a2, b2 = remap(a), remap(b)
        if a2 == b2:
            continue
        m = merged.setdefault((a2, b2, g), {"conns": 0, "cats": Counter(), "svc": Counter()})
        m["conns"] += e["conns"]
        m["cats"].update(e["cats"])
        m["svc"].update(e["svc"])
    keys = {k for ab in merged for k in ab[:2]}
    ids = {k: f"n{i}" for i, k in enumerate(sorted(keys, key=lambda k: (k[0], k[1])))}
    tot = Counter()
    for (a, b, g), e in merged.items():
        tot[a] += e["conns"]
        tot[b] += e["conns"]
    nodes = [{"id": ids[k], "type": k[0], "label": k[1], "hosts": len(hosts.get(k, ())), "list": sorted(hosts.get(k, ()))[:30],
              "conns": tot[k]} for k in ids]
    edges = sorted(({"a": ids[a], "b": ids[b], "grp": g, "conns": e["conns"], "cats": e["cats"].most_common(4), "svc": e["svc"].most_common(8)}
                    for (a, b, g), e in merged.items()), key=lambda e: -e["conns"])[:80]
    return {"nodes": nodes, "edges": edges, "groups": GROUPS}
