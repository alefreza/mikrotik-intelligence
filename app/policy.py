"""Policy recommendations from observed flows (NSX Intelligence style):
group clients by network, group services by destination, and propose allow rules."""
import ipaddress
from functools import lru_cache
import rules as R
import categories
import devices
import sources

COMMON = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP",
          88: "Kerberos", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
          161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP", 631: "IPP",
          636: "LDAPS", 853: "DoT", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL", 1900: "SSDP",
          2049: "NFS", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
          8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Print", 51820: "WireGuard"}
BASELINE_OUT = {"53", "80", "123", "443"}     # usual outbound services; other ports are split out for review
DYNAMIC_FROM = 49152                           # ephemeral / RPC range is collapsed into one entry
MAX_ITEMS = 100
ORDER = {"High": 0, "Medium": 1, "Low": 2}

@lru_cache(maxsize=100000)
def _cls(ip):
    return R.classify(ip)[0]

def _net(ip, prefix):
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))

def _names():
    m = dict(COMMON)
    for p in R.PROFILES.values():                  # names from the editable Protocols & ports profiles win
        for g, spec in p["groups"].items():
            port = spec.partition("/")[0]
            if port.isdigit():
                m[int(port)] = g
    return m

def _item(scope, net, target, proto, part, hosts, ports, names, snaps):
    order = sorted(ports.items(), key=lambda kv: -kv[1]["conns"])
    ratio = max(v["seen"] for _, v in order) / snaps if snaps else 0
    nm = lambda p: names.get(int(p), "") if p.isdigit() else ""
    shown = ", ".join(f"{nm(p) + ' ' if nm(p) else ''}{p}/{proto} ×{v['conns']}" for p, v in order[:8])
    label = ", ".join(nm(p) or p for p, _ in order[:5])
    templates = []
    for i in range(0, len(order), 15):             # RouterOS allows at most 15 entries in a dst-port list
        t = {"chain": "forward", "action": "accept", "protocol": proto}
        if scope == "east-west":
            t["dst-address"] = target
        t.update({"dst-port": ",".join(p for p, _ in order[i:i + 15]), "disabled": "yes",
                  "comment": f"{R.TAG}policy|{scope}|{target}|{label} {proto}"[:100]})
        templates.append(t)
    return {"id": f"{scope}|{net or '*'}|{target}|{proto}|{part}", "net": net, "hosts": hosts, "dst": target, "proto": proto,
            "rng": net if "/" in net else sources.common_range(hosts),
            "name": sources.default_name(*(["grp", net] if net and "/" not in net else []), label.split(",")[0], target, part if part != "all" else "", net if "/" in net else ""),
            "cats": sorted({categories.category(p.split("-")[0], proto) for p, _ in order}),
            "services": shown + (f" +{len(order) - 8} more" if len(order) > 8 else ""),
            "conns": sum(v["conns"] for _, v in order),
            "conf": "High" if ratio >= 0.5 else "Medium" if ratio >= 0.1 else "Low",
            "review": part == "other", "templates": templates}

def recommend(c, since, scope, prefix, snaps):
    """Return (recommendations, communication_map) from stored flows.
    scope: 'east-west' or 'outbound'. prefix: 0 keeps all clients together, 24 or 16 splits them by network."""
    names, groups, cmap = _names(), {}, {}
    gmap = devices.groups_map(c) if prefix == -1 else {}
    q = ("select src, dst, dport, proto, sum(n), count(*) from flows where ts >= ? and dport != '' "
         "and proto in ('tcp','udp') group by src, dst, dport, proto")
    want = "lan" if scope == "east-west" else "internet"
    for src, dst, dport, proto, conns, seen in c.execute(q, (since,)):
        conns = conns or 0
        if src == dst or _cls(src) != "lan":
            continue
        g = _cls(dst)
        m = cmap.setdefault((_net(src, 24), _net(dst, 24) if g == "lan" else "Internet" if g == "internet" else "Other"), [0, set()])
        m[0] += conns
        m[1].add((proto, dport))
        if g != want:
            continue
        port = "49152-65535" if dport.isdigit() and int(dport) >= DYNAMIC_FROM else dport
        grp = groups.setdefault((_net(src, prefix) if prefix > 0 else gmap.get(src, "(no group)") if prefix == -1 else "", dst if scope == "east-west" else "Internet", proto),
                                {"clients": set(), "ports": {}})
        grp["clients"].add(src)
        p = grp["ports"].setdefault(port, {"conns": 0, "seen": 0})
        p["conns"] += conns
        p["seen"] = max(p["seen"], seen)
    items = []
    for (net, target, proto), g in groups.items():
        parts = {"all": g["ports"]}
        if scope == "outbound":
            common = {k: v for k, v in g["ports"].items() if k in BASELINE_OUT}
            other = {k: v for k, v in g["ports"].items() if k not in BASELINE_OUT}
            parts = {k: v for k, v in (("common", common), ("other", other)) if v}
        hosts = sorted(g["clients"], key=sources.ip_key)
        for part, ports in parts.items():
            items.append(_item(scope, net, target, proto, part, hosts, ports, names, snaps))
    items.sort(key=lambda i: (ORDER[i["conf"]], -i["conns"]))
    cm = sorted(({"src": s, "dst": d, "conns": v[0], "svcs": len(v[1])} for (s, d), v in cmap.items()),
                key=lambda x: -x["conns"])[:15]
    return items[:MAX_ITEMS], cm
