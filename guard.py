"""Attack protection: find repeated connection attempts (brute force or flood) on VPN and management services,
from internal and external sources, and build router-side guards that block such sources automatically.
The guard uses the well-known staged address-list pattern: every new connection to the service moves the source
one stage up, and the last stage puts it on a ban list for a while."""
import ipaddress, json, re, threading, time
import exclusions
import rules as R
import store
from rules import TAG

BUILTIN = [
    {"id": "pptp", "name": "PPTP VPN", "ports": {"tcp": "1723"}, "per_hour": 6, "note": "Guards the TCP control port, which is where passwords are guessed. The GRE tunnel itself cannot be rate limited."},
    {"id": "l2tp", "name": "L2TP/IPsec VPN", "ports": {"udp": "500,4500,1701"}, "per_hour": 20, "note": "IKE (500), NAT-T (4500) and L2TP (1701)."},
    {"id": "sstp", "name": "SSTP VPN", "ports": {"tcp": "443"}, "per_hour": 40, "router_only": True,
     "note": "Counted only when the SSTP server is enabled on the router, on its configured port, and only for connections to the router itself. Port 443 anywhere else is web."},
    {"id": "ovpn", "name": "OpenVPN", "ports": {"tcp": "1194", "udp": "1194"}, "per_hour": 20, "note": ""},
    {"id": "wg", "name": "WireGuard", "ports": {"udp": "51820"}, "per_hour": 60, "note": "WireGuard ignores unauthenticated packets, so a guard here limits floods, not password guessing."},
    {"id": "ssh", "name": "SSH", "ports": {"tcp": "22"}, "per_hour": 10, "note": ""},
    {"id": "winbox", "name": "Winbox", "ports": {"tcp": "8291"}, "per_hour": 6, "note": ""},
    {"id": "api", "name": "RouterOS API", "ports": {"tcp": "8728,8729"}, "per_hour": 6, "note": ""},
    {"id": "telnet", "name": "Telnet", "ports": {"tcp": "23"}, "per_hour": 6, "note": ""},
    {"id": "ftp", "name": "FTP", "ports": {"tcp": "21"}, "per_hour": 10, "note": ""},
    {"id": "rdp", "name": "Remote Desktop", "ports": {"tcp": "3389", "udp": "3389"}, "per_hour": 10, "note": ""},
    {"id": "vnc", "name": "VNC", "ports": {"tcp": "5900"}, "per_hour": 10, "note": ""},
    {"id": "sip", "name": "SIP (VoIP)", "ports": {"udp": "5060", "tcp": "5060"}, "per_hour": 30, "note": ""},
    {"id": "smb", "name": "SMB file sharing", "ports": {"tcp": "445"}, "per_hour": 30, "note": "Mostly an internal service: guard it on the internal side."},
    {"id": "db", "name": "Databases", "ports": {"tcp": "1433,3306,5432"}, "per_hour": 15, "note": "SQL Server, MySQL and PostgreSQL."},
]
TRUSTED_LIST = "mkint-trusted"
CUSTOM_KEY = "guard_custom"
SERVICES, BY_ID, PORTS = list(BUILTIN), {}, {}      # built-in services plus the custom ones; rebuilt in place by reload()
_lock = threading.Lock()

def _expand(text):
    out = []
    for part in text.split(","):
        lo, _, hi = part.strip().partition("-")
        out.extend(range(int(lo), int(hi or lo) + 1))
    return out

def _rebuild(custom, detected=None):
    """Built-in services follow the router's own configuration when it has been read: a disabled service is not counted, a moved port is followed.
    SSTP is never assumed: it is counted only when the router says it is enabled (port 443 is usually web)."""
    det = (detected or {}).get("services", {})
    svcs = []
    for b in BUILTIN:
        d = det.get(b["id"])
        active = {} if (d is None and b["id"] == "sstp") or (d is not None and not d["enabled"]) else (b["ports"] if d is None else (d["ports"] or b["ports"]))
        svcs.append({**b, "active": active, "router": d})
    svcs += [{**c, "custom": True, "note": "", "active": c["ports"], "router": None} for c in custom]
    ports = {(proto, p): s["id"] for s in svcs for proto, text in s["active"].items() for p in _expand(text)}
    with _lock:
        SERVICES[:] = svcs
        BY_ID.clear(); BY_ID.update({s["id"]: s for s in svcs})
        PORTS.clear(); PORTS.update(ports)

def detected(c):
    try:
        return json.loads(store.get(c, "router_services") or "{}")
    except ValueError:
        return {}

def save_detected(c, data):
    store.put(c, "router_services", json.dumps(data))
    c.commit()
    reload(c)

# ---------- custom ports ----------
def custom(c):
    try:
        return json.loads(store.get(c, CUSTOM_KEY) or "[]")
    except ValueError:
        return []

def reload(c):
    _rebuild(custom(c), detected(c))

def parse_ports(text):
    """'2222, 8000-8010' -> '2222,8000-8010'. Empty is allowed."""
    parts = [p for p in re.split(r"[,\s]+", text or "") if p]
    total = 0
    for p in parts:
        lo, _, hi = p.partition("-")
        if not lo.isdigit() or (hi and not hi.isdigit()) or not 1 <= int(lo) <= int(hi or lo) <= 65535:
            raise ValueError(f"'{p}' is not a port (1 to 65535) or a range such as 8000-8010.")
        total += int(hi or lo) - int(lo) + 1
    if total > 1000:
        raise ValueError("At most 1000 ports per protocol.")
    return ",".join(parts)

def validate_custom(c, name, tcp, udp, per_hour, cid=""):
    name = (name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", name):
        raise ValueError("Name: 1 to 40 characters (letters, digits, space, . _ -).")
    ports = {proto: parse_ports(text) for proto, text in (("tcp", tcp), ("udp", udp))}
    ports = {k: v for k, v in ports.items() if v}
    if not ports:
        raise ValueError("Enter at least one TCP or UDP port.")
    if not 1 <= per_hour <= 10000:
        raise ValueError("New connections per hour: 1 to 10000.")
    mine = {(proto, p) for proto, text in ports.items() for p in _expand(text)}
    reload(c)
    for other in [x for x in SERVICES if x["id"] != cid]:
        clash = mine & {(proto, p) for proto, text in other.get("active", other["ports"]).items() for p in _expand(text)}
        if clash:
            proto, p = sorted(clash)[0]
            raise ValueError(f"{proto}/{p} is already covered by {other['name']}.")
    if cid:
        sid = cid
    else:
        base = "x-" + (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:14] or "custom")
        taken, sid, k = {x["id"] for x in BUILTIN + custom(c)}, base, 2
        while sid in taken:
            sid, k = f"{base[:14]}-{k}", k + 1
    return {"id": sid, "name": name, "ports": ports, "per_hour": per_hour}

def save_custom(c, svc):
    items = [x for x in custom(c) if x["id"] != svc["id"]] + [svc]
    store.put(c, CUSTOM_KEY, json.dumps(items))
    c.commit()
    reload(c)

def delete_custom(c, cid):
    store.put(c, CUSTOM_KEY, json.dumps([x for x in custom(c) if x["id"] != cid]))
    c.commit()
    reload(c)

_rebuild([], None)

def service_of(proto, port):
    return PORTS.get((proto, int(port))) if str(port).isdigit() else None

def service_for_forward(proto, rport, dport):
    """Service behind a port forward. The port the internal server really uses decides; the public port counts only when it
    belongs to a custom service you defined. (A forward of public 443 to an internal port 7777 is not an SSTP VPN.)"""
    sid = service_of(proto, rport)
    if sid:
        return sid, "internal"
    sid = service_of(proto, dport)
    return (sid, "public") if sid and BY_ID[sid].get("custom") else (None, "")

def threshold(sid, hours):
    return max(3, int(BY_ID[sid]["per_hour"] * hours))

# ---------- trusted addresses (never counted, never banned) ----------
def trusted_text(c):
    return exclusions.text(c)

def parse_trusted(text):
    return exclusions.parse(text)

def save_trusted(c, text):
    return exclusions.save(c, text)

def trusted_checker(c):
    return exclusions.checker(c)

# ---------- what was observed ----------
def attempts(c, since):
    """Sources that opened new connections to guarded services, internal and external, busiest first."""
    trusted, out = trusted_checker(c), []
    for src, port, proto, n, targets, last in c.execute(
            "select src, dport, proto, sum(new), count(distinct dst), max(ts) from attempts where ts >= ? group by src, dport, proto", (since,)):
        sid = service_of(proto, port)
        if sid and not trusted(src):
            out.append({"src": src, "id": sid, "name": BY_ID[sid]["name"], "port": port, "proto": proto, "attempts": n, "targets": targets,
                        "last": last, "scope": "internal" if R.classify(src)[0] == "lan" else "external"})
    return sorted(out, key=lambda r: -r["attempts"])

def per_service(rows, hours):
    out = {s["id"]: {"sources": set(), "attempts": 0, "offenders": 0} for s in SERVICES}
    for r in rows:
        o = out[r["id"]]
        o["sources"].add(r["src"]); o["attempts"] += r["attempts"]
        o["offenders"] += r["attempts"] >= threshold(r["id"], hours)
    return out

# ---------- what the router has ----------
def status(rows):
    """Guard rules found on the router, per service."""
    out = {}
    for r in rows:
        cm = str(r.get("comment", ""))
        if cm.startswith(TAG + "guard|"):
            sid = cm.split("|")[2]
            o = out.setdefault(sid, {"rules": 0, "on": 0, "packets": 0, "ids": [], "chains": set(), "chains_on": set()})
            o["chains"].add(cm.split("|")[3])
            if not R.is_on(r.get("disabled")):
                o["chains_on"].add(cm.split("|")[3])
            o["rules"] += 1
            o["on"] += not R.is_on(r.get("disabled"))
            o["ids"].append(r[".id"])
            if "drop banned" in cm:
                o["packets"] += int(r.get("packets") or 0)
    return out

# ---------- the guard rules ----------
def _chunks(text, size=15):
    parts = text.split(",")
    return [",".join(parts[i:i + size]) for i in range(0, len(parts), size)]

def build(c, ids, n=4, window="1m", ban="1d", where=("router", "forward"), side="both", wan="WAN", lan="LAN", skip=()):
    """Rules and trusted-list entries for the chosen services. n is the number of new connections within the window that triggers a ban."""
    trusted = parse_trusted(trusted_text(c))
    iface = {"both": {}, "wan": {"in-interface-list": wan}, "lan": {"in-interface-list": lan}}[side]
    chains = [ch for ch, w in (("input", "router"), ("forward", "forward")) if w in where]
    rules, entries = [], [(TRUSTED_LIST, t) for t in trusted]
    for sid in ids:
        if sid in skip or sid not in BY_ID:
            continue
        ban_list, stages = f"mkint-ban-{sid}", [f"mkint-g-{sid}-s{k}" for k in range(1, n)]
        for chain in chains:
            for proto, ports in (BY_ID[sid].get("active") or BY_ID[sid]["ports"]).items():
                for chunk in _chunks(ports):
                    cm = lambda what: f"{TAG}guard|{sid}|{chain}|{what}"
                    rules.append({"chain": chain, "action": "drop", "protocol": proto, "dst-port": chunk, "src-address-list": ban_list,
                                  **iface, "comment": cm("drop banned sources"), "disabled": "yes"})
                    for k in range(n - 1, 0, -1):                     # highest stage first, as the staged pattern requires
                        rules.append({"chain": chain, "action": "add-src-to-address-list", "protocol": proto, "dst-port": chunk,
                                      "connection-state": "new", "src-address-list": stages[k - 1],
                                      "address-list": ban_list if k == n - 1 else stages[k],
                                      "address-list-timeout": ban if k == n - 1 else window, **iface,
                                      "comment": cm(f"attempt {k + 1}" + (" bans" if k == n - 1 else "")), "disabled": "yes"})
                    first = {"chain": chain, "action": "add-src-to-address-list", "protocol": proto, "dst-port": chunk, "connection-state": "new"}
                    if trusted:
                        first["src-address-list"] = "!" + TRUSTED_LIST
                    rules.append({**first, "address-list": stages[0], "address-list-timeout": window, **iface, "comment": cm("attempt 1"), "disabled": "yes"})
    return rules, entries

def portforwards(c, st):
    """Port forwards (dst-nat) seen in the connection table, the service behind each, and whether it is guarded."""
    out = []
    for dst, dport, proto, rdst, rport, last in c.execute("select dst, dport, proto, rdst, rport, last from portfwd order by last desc limit 60"):
        sid, _ = service_for_forward(proto, rport, dport)
        g = st.get(sid) if sid else None
        out.append({"public": f"{dst}:{dport}", "proto": proto, "internal": f"{rdst}:{rport}", "rport": rport, "sid": sid, "service": BY_ID[sid]["name"] if sid else "",
                    "guarded": bool(g and "forward" in g["chains_on"]), "created": bool(g and "forward" in g["chains"]), "last": last})
    return out
