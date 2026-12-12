"""Classify traffic as east-west or north-south and group services into categories."""
import ipaddress
from functools import lru_cache
import rules as R

CATS = [("Web", "80 443 8000 8080 8443 8888"), ("DNS", "53 853"), ("Mail", "25 110 143 465 587 993 995"),
        ("Remote access", "22 23 3389 5900 5985 5986"), ("File sharing", "21 69 139 445 548 873 2049"),
        ("Directory and auth", "88 389 464 636 3268 3269"), ("Databases", "1433 1521 3306 5432 6379 9200 27017"),
        ("VoIP and media", "554 1720 5004 5005 5060 5061"), ("VPN and tunnels", "500 1194 1701 1723 4500 51820"),
        ("Management", "161 162 514 2000 8291 8728 8729 9090"), ("Time and DHCP", "67 68 123"),
        ("Discovery", "137 138 1900 5353 5355"), ("Printing", "515 631 9100")]
PORT = {int(p): name for name, ports in CATS for p in ports.split()}
CLASSES = [("ew_same", "East-West", "Same network"), ("ew_between", "East-West", "Between networks"),
           ("ew_router", "East-West", "To the router"), ("ns_out", "North-South", "Outbound to the Internet"),
           ("ns_in_router", "North-South", "Inbound to the router"), ("ns_in_lan", "North-South", "Inbound to the LAN"),
           ("other", "Other", "Multicast and special")]
LABEL = {k: f"{g}: {s}" for k, g, s in CLASSES}
GROUPS = [("ew", "East-West"), ("ns", "North-South"), ("other", "Other")]

def _net_label(ip, prefix):
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))

def category(port, proto=""):
    if proto == "icmp":
        return "ICMP"
    if not str(port).isdigit():
        return "Other"
    p = int(port)
    return PORT.get(p) or ("High ports" if p >= 49152 else "Other")

def group_of(klass):
    return "ew" if klass.startswith("ew_") else "ns" if klass.startswith("ns_") else "other"

def _is_router(ip, router):
    return ip in router if isinstance(router, (set, frozenset, list, tuple)) else bool(router) and ip == router

@lru_cache(maxsize=100000)
def _k(ip):
    return R.classify(ip)[0]

def classify_flow(src, dst, fwd, router_ip=""):
    s, d = _k(src), _k(dst)
    if "other" in (s, d):
        return "other"
    if s == "lan" and _is_router(dst, router_ip):
        return "ew_router"
    if s == "lan" and d == "lan":
        if _is_router(dst, router_ip):
            return "ew_router"
        return "ew_same" if ipaddress.ip_network(f"{src}/24", strict=False) == ipaddress.ip_network(f"{dst}/24", strict=False) else "ew_between"
    if s == "lan":
        return "ns_out"
    return "ns_in_lan" if fwd else "ns_in_router"

def analyze(c, since, router_ip="", cls="all", cat="", limit=200):
    """Totals per class, a category x class matrix, and the busiest flows for the chosen filter."""
    totals, matrix, rows = {k: 0 for k, _, _ in CLASSES}, {}, []
    q = ("select src, dst, dport, proto, sum(n), count(distinct ts), max(fwd), max(ts) from flows "
         "where ts >= ? group by src, dst, dport, proto")
    for src, dst, port, proto, n, seen, fwd, last in c.execute(q, (since,)):
        n, k, cg = n or 0, classify_flow(src, dst, fwd, router_ip), category(port, proto)
        totals[k] += n
        matrix.setdefault(cg, {x: 0 for x, _, _ in CLASSES})[k] += n
        if (cls == "all" or cls == k or cls == group_of(k) or (cls == "ns_in" and k.startswith("ns_in"))) and (not cat or cat == cg):
            rows.append({"src": src, "dst": dst, "port": port, "proto": proto, "cat": cg, "cls": k, "label": LABEL[k],
                         "conns": n, "seen": seen, "last": last})
    rows.sort(key=lambda r: -r["conns"])
    mat = sorted(({"cat": k, "by": v, "total": sum(v.values())} for k, v in matrix.items()), key=lambda m: -m["total"])
    return {"totals": totals, "matrix": mat, "rows": rows[:limit], "groups": {g: sum(v for k, v in totals.items() if group_of(k) == g) for g, _ in GROUPS}}
