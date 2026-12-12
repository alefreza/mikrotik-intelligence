"""Application topology discovery. From the stored flows it finds the servers, groups them by role and behaviour,
joins servers that depend on each other into applications, and shows frontend, backend, database and the shared
services they use, at application-group level instead of by address."""
import json, re, time
from collections import Counter, defaultdict
from functools import lru_cache
import categories, compliance, devices
import rules as R
import sources, store

INFRA = {"DNS", "Directory and auth", "File sharing", "Mail", "Time and DHCP", "Printing", "Management", "Discovery", "Remote access"}
SKIP = {"Other", "High ports", "ICMP"}
TIERS = ["frontend", "backend", "database", "other"]
TIER_LABEL = {"frontend": "Frontend", "backend": "Backend", "database": "Database", "other": "Other"}
NAME_OK = re.compile(r"^[A-Za-z0-9 ._-]{1,40}$")
_cache = {"v": 0, "k": None, "t": 0.0, "r": None}

@lru_cache(maxsize=65536)
def _kind(ip):
    return R.classify(ip)[0]

def bump():
    _cache["v"] += 1

def _qualifies(cat, clients):
    k = len(clients)
    if cat == "Databases":
        return k >= 1
    if cat == "Web":
        return k >= 2 or any(_kind(x) != "lan" for x in clients)
    return k >= 2

def _flows(c, since):
    nat = {(d, p, pr): (rd, rp) for d, p, pr, rd, rp in c.execute("select dst, dport, proto, rdst, rport from portfwd")}
    out = []
    for src, dst, dport, proto, n, fwd in c.execute("select src, dst, dport, proto, sum(n), max(fwd) from flows where ts >= ? and dport != '' "
                                                     "group by src, dst, dport, proto", (since,)):
        d, dp = nat.get((dst, dport, proto), (dst, dport)) if fwd else (dst, dport)
        out.append((src, d, dp, proto, n or 0, categories.category(dp, proto)))
    return out

def _names(c):
    try:
        return json.loads(store.get(c, "app_names") or "{}")
    except ValueError:
        return {}

def rename(c, key, name):
    name = (name or "").strip()
    if not NAME_OK.match(name):
        raise ValueError("Application name: 1 to 40 characters (letters, digits, space, . _ -).")
    names = _names(c)
    names[key] = name
    store.put(c, "app_names", json.dumps(names))
    c.commit()
    bump()

def discover(c, since, router_ip=""):
    flows = _flows(c, since)
    # 1. who serves what: a server answers a service to enough different clients
    serve = defaultdict(lambda: defaultdict(lambda: {"clients": set(), "n": 0, "ports": Counter()}))
    for src, dst, dp, proto, n, cat in flows:
        if cat not in SKIP and src != dst and _kind(dst) == "lan":
            e = serve[dst][cat]
            e["clients"].add(src); e["n"] += n; e["ports"][f"{dp}/{proto}"] += n
    roles = {h: {cat: e for cat, e in cats.items() if _qualifies(cat, e["clients"])} for h, cats in serve.items()}
    roles = {h: r for h, r in roles.items() if r}
    servers = set(roles)
    for _ in range(3):                      # a host that a server calls on a web port is a server too (a backend has a single caller)
        grew = False
        for h, cats in serve.items():
            if h not in servers and "Web" in cats and cats["Web"]["clients"] & servers:
                roles[h] = {"Web": cats["Web"]}; servers.add(h); grew = True
        if not grew:
            break
    # 2. tier of each server by behaviour: who reaches it and what it serves
    tier, user_facing = {}, {}
    for h, cats in roles.items():
        users = {x for x in cats["Web"]["clients"] if x not in servers} if "Web" in cats else set()
        user_facing[h] = bool(users)
        tier[h] = "database" if "Databases" in cats else ("frontend" if users else "backend") if "Web" in cats else "shared" if set(cats) <= INFRA else "other"
    # 3. join servers into applications: frontend to the backend it calls, and callers to their database
    parent = {h: h for h in servers if tier[h] != "shared"}
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    def union(a, b):
        parent[find(a)] = find(b)
    web_dep, db_calls = [], defaultdict(set)
    for src, dst, dp, proto, n, cat in flows:
        if src in parent and dst in parent and src != dst:
            if cat == "Web":
                if tier[dst] == "backend":
                    union(src, dst)
                elif tier[dst] == "frontend":
                    web_dep.append((src, dst))
            elif cat == "Databases":
                db_calls[dst].add(src)
    shared_db = set()
    for d, callers in db_calls.items():
        if len({find(x) for x in callers}) == 1:
            union(next(iter(callers)), d)
        else:
            shared_db.add(d)                 # used by several applications: a shared service, not part of one of them
    for d in shared_db:
        del parent[d]
    comp = defaultdict(list)
    for h in parent:
        comp[find(h)].append(h)
    shared_of = {}
    for h in servers:
        if tier[h] == "shared" or h in shared_db:
            infra = {cat: e for cat, e in roles[h].items() if cat in INFRA or cat == "Databases"}
            shared_of[h] = max(infra, key=lambda k: len(infra[k]["clients"]))
    ipk = lambda x: sources.ip_key(x)
    names = _names(c)
    app_list = []
    for hosts in comp.values():
        hosts.sort(key=ipk)
        tiers = {t: [h for h in hosts if tier[h] == t] for t in TIERS}
        primary = (tiers["frontend"] or tiers["backend"] or tiers["database"] or hosts)[0]
        label = devices.name(primary)
        nm = names.get(hosts[0]) or (label if NAME_OK.match(label or "") else "") or f"App {primary}"
        app_list.append({"key": hosts[0], "name": nm, "servers": hosts, "tiers": tiers})
    app_of = {}
    # 4. the graph: every flow between two known nodes, aggregated
    def build_nodes(apps):
        for a in apps:
            for h in a["servers"]:
                app_of[h] = a
    build_nodes(app_list)
    def node_of(ip):
        if ip in app_of:
            return f"{app_of[ip]['id']}:{tier[ip]}" if "id" in app_of[ip] else None
        if ip in shared_of:
            return "sh:" + shared_of[ip]
        k = _kind(ip)
        return "internet" if k == "internet" else "users" if k == "lan" else None
    # first pass for ordering applications by traffic, then assign stable ids
    weight = Counter()
    for src, dst, dp, proto, n, cat in flows:
        for ip in (src, dst):
            if ip in app_of:
                weight[app_of[ip]["key"]] += n
    app_list.sort(key=lambda a: -weight[a["key"]])
    for i, a in enumerate(app_list):
        a["id"], a["conns"] = f"a{i}", weight[a["key"]]
    edges, users_seen, user_clients = {}, set(), defaultdict(set)
    for src, dst, dp, proto, n, cat in flows:
        a, b = node_of(src), node_of(dst)
        if not a or not b or a == b or b == "users" or (a == "users" and b == "internet") or (a == "internet" and b == "users"):
            continue
        if a == "users":
            users_seen.add(src)
            if b[0] == "a":
                user_clients[b.split(":")[0]].add(src)
        kind = ("shared" if a.startswith("sh:") or b.startswith("sh:") else "external" if b == "internet" else
                "access" if a in ("users", "internet") else "tier" if a.split(":")[0] == b.split(":")[0] else "dependency")
        e = edges.setdefault((a, b), {"conns": 0, "svc": Counter(), "cats": Counter(), "ports": Counter(), "kind": kind})
        e["conns"] += n
        e["cats"][cat] += n
        e["svc"][f"{dp}/{proto}"] += n
        e["ports"][(proto, dp)] += n
    # 5. nodes
    nodes, used = {}, set()
    for (a, b) in edges:
        used |= {a, b}
    def server_info(h):
        cats = roles.get(h, {})
        top = Counter({f"{p}": n for e in cats.values() for p, n in e["ports"].items()}).most_common(3)
        return {"ip": h, "name": devices.name(h), "ports": ", ".join(p for p, _ in top),
                "clients": len(set().union(*(e["clients"] for e in cats.values()))) if cats else 0}
    for a in app_list:
        for t in TIERS:
            if a["tiers"][t]:
                nid = f"{a['id']}:{t}"
                nodes[nid] = {"id": nid, "type": t, "app": a["id"], "label": TIER_LABEL[t], "servers": [server_info(h) for h in a["tiers"][t]]}
    for h, cat in shared_of.items():
        nid = "sh:" + cat
        nodes.setdefault(nid, {"id": nid, "type": "shared", "app": None, "label": cat if cat != "Databases" else "Shared databases", "servers": []})["servers"].append(server_info(h))
    nodes["users"] = {"id": "users", "type": "users", "app": None, "label": "Users", "servers": [], "hosts": len(users_seen)}
    nodes["internet"] = {"id": "internet", "type": "internet", "app": None, "label": "Internet", "servers": []}
    tot = Counter()
    for (a, b), e in edges.items():
        tot[a] += e["conns"]; tot[b] += e["conns"]
    nodes = {k: {**v, "conns": tot[k]} for k, v in nodes.items() if k in used or v["type"] in TIERS}
    edge_list = sorted(({"a": a, "b": b, "kind": e["kind"], "conns": e["conns"], "svc": e["svc"].most_common(8), "cats": e["cats"].most_common(4)}
                        for (a, b), e in edges.items()), key=lambda e: -e["conns"])
    # 6. dependencies between applications and on shared services
    aname = {a["id"]: a["name"] for a in app_list}
    merged = {}
    for (a, b), e in edges.items():
        if e["kind"] in ("dependency", "shared", "external"):
            src_app = a.split(":")[0] if a[0] == "a" else None
            if src_app is None:
                continue
            tgt = aname.get(b.split(":")[0]) if b[0] == "a" else ("Internet" if b == "internet" else b[3:])
            tgt = "Shared databases" if tgt == "Databases" else tgt
            m = merged.setdefault((src_app, tgt, e["kind"]), {"conns": 0, "svc": Counter(), "cats": Counter()})
            m["conns"] += e["conns"]; m["svc"].update(e["svc"]); m["cats"].update(e["cats"])
    deps = [{"app": aname[a_], "app_id": a_, "to": t_, "kind": k_, "conns": m["conns"], "svc": m["svc"].most_common(4), "cats": [x for x, _ in m["cats"].most_common(3)]}
            for (a_, t_, k_), m in merged.items()]
    deps.sort(key=lambda d: (d["app"], -d["conns"]))
    for a in app_list:
        a["uses"] = sorted({d["to"] for d in deps if d["app_id"] == a["id"] and d["kind"] == "shared"})
        a["depends_on"] = sorted({d["to"] for d in deps if d["app_id"] == a["id"] and d["kind"] == "dependency"})
        a["used_by"] = sorted({d["app"] for d in deps if d["kind"] == "dependency" and d["to"] == a["name"]})
        a["exposed"] = any(x == "internet" for (x, y) in edges if y.split(":")[0] == a["id"])
        a["users"] = len(user_clients[a["id"]])
        a["tier_counts"] = {t: len(a["tiers"][t]) for t in TIERS if a["tiers"][t]}
    # 7. server list and role groups
    srv = []
    for h in sorted(servers, key=ipk):
        cats = roles[h]
        top = sorted(cats.items(), key=lambda kv: -len(kv[1]["clients"]))
        srv.append({"ip": h, "name": devices.name(h), "tier": tier[h] if h not in shared_db else "shared", "serves": [(k, len(v["clients"])) for k, v in top[:3]],
                    "clients": len(set().union(*(v["clients"] for v in cats.values()))), "conns": sum(v["n"] for v in cats.values()),
                    "where": (app_of[h]["name"] if h in app_of else "Shared: " + shared_of.get(h, "")), "app_id": app_of[h]["id"] if h in app_of else ""})
    groups = defaultdict(list)
    for s in srv:
        cat = s["where"][8:]
        groups[f"{TIER_LABEL[s['tier']]} servers" if s["tier"] in TIER_LABEL else "Shared database servers" if cat == "Databases" else f"{cat} servers"].append(s["ip"])
    return {"apps": app_list, "nodes": list(nodes.values()), "edges": edge_list, "deps": deps, "servers": srv,
            "role_groups": [{"name": n, "ips": ips} for n, ips in sorted(groups.items())], "app_names": aname, "tier_label": TIER_LABEL}

def discover_cached(c, since, router_ip=""):
    key = (since // 60, router_ip, _cache["v"])
    if _cache["k"] != key or time.time() - _cache["t"] > 60:
        _cache.update(k=key, t=time.time(), r=discover(c, since, router_ip))
    return _cache["r"]

def focus(d, app_id):
    """Only one application with the nodes and edges around it."""
    keep = {n["id"] for n in d["nodes"] if n["app"] == app_id}
    edges = [e for e in d["edges"] if e["a"] in keep or e["b"] in keep]
    ids = keep | {e["a"] for e in edges} | {e["b"] for e in edges}
    nodes = [n for n in d["nodes"] if n["id"] in ids]
    return {**d, "nodes": nodes, "edges": edges, "apps": [a for a in d["apps"] if a["id"] == app_id or any(n["app"] == a["id"] for n in nodes)]}

def _base(app, d):
    clean = lambda a: (re.sub(r"[^A-Za-z0-9 ._-]", "", a["name"])[:22].strip() or "App")
    base = clean(app)
    if sum(1 for a in d["apps"] if clean(a) == base) > 1:
        base = f"{base[:16]} {app['key'].rsplit('.', 1)[-1]}"
    return base

def intent(app, d):
    """Security groups and allow policies for everything this application was seen doing: users and the Internet reaching it,
    traffic between its tiers, and what it uses (shared services, other applications, outside services)."""
    nodes, apps, groups = {n["id"]: n for n in d["nodes"]}, {a["id"]: a for a in d["apps"]}, {}
    def ref(nid):
        if nid == "users":
            return "internal"
        if nid == "internet":
            return "internet"
        n = nodes.get(nid)
        if not n:
            return None
        if n["type"] == "shared":
            name = "Shared database servers" if n["label"] == "Shared databases" else f"{n['label']} servers"
            ips = [x["ip"] for x in n["servers"]]
        elif n["app"] in apps:
            name, ips = f"{_base(apps[n['app']], d)} {n['type']}", apps[n["app"]]["tiers"][n["type"]]
        else:
            return None
        groups[name[:40]] = ips
        return name[:40]
    pols = []
    for e in d["edges"]:
        a_app = e["a"].split(":")[0] if e["a"][0] == "a" else None
        b_app = e["b"].split(":")[0] if e["b"][0] == "a" else None
        mine = (a_app == app["id"] and e["kind"] in ("tier", "shared", "dependency", "external")) or (b_app == app["id"] and e["kind"] in ("access", "tier"))
        src, dst = ref(e["a"]), ref(e["b"])
        if not mine or not src or not dst:
            continue
        ports = Counter()
        for label, n in e["svc"]:
            port, _, proto = label.partition("/")
            ports[(proto, port)] += n
        pols.append({"name": f"{app['name'][:20]}: {src} to {dst}"[:60], "src": src, "dst": dst, "services": compliance._fmt_services(ports)})
    return {"groups": groups, "policies": pols}
