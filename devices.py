"""Device inventory from the router (DHCP leases and ARP), enriched with MAC vendor names, user labels and groups."""
import json, threading, time
import oui, store

_n = {"t": 0.0, "v": {}}
_r = {"t": 0.0, "v": {}}
_lock = threading.Lock()

def refresh(c, a):
    """Read DHCP leases and the ARP table from the router and update the inventory. Returns the number of devices seen."""
    seen = {}
    for l in a.path("ip", "dhcp-server", "lease"):
        mac, ip = (l.get("mac-address") or "").upper(), l.get("active-address") or l.get("address") or ""
        if mac and ip:
            seen[mac] = (ip, l.get("host-name") or l.get("comment") or "", "dhcp")
    for r in a.path("ip", "arp"):
        mac, ip = (r.get("mac-address") or "").upper(), r.get("address") or ""
        if mac and ip and mac not in seen:
            seen[mac] = (ip, r.get("comment") or "", "arp")
    now = int(time.time())
    for mac, (ip, host, src) in seen.items():
        c.execute("insert into devices(mac, ip, hostname, vendor, source, first_seen, last_seen) values(?,?,?,?,?,?,?) "
                  "on conflict(mac) do update set ip=excluded.ip, vendor=excluded.vendor, source=excluded.source, last_seen=excluded.last_seen, "
                  "hostname=case when excluded.hostname != '' then excluded.hostname else hostname end",
                  (mac, ip, host, oui.lookup(mac), src, now, now))
    c.commit()
    _n["t"] = 0.0
    return len(seen)

def listing(c):
    rows = c.execute("select mac, ip, hostname, vendor, label, grp, source, first_seen, last_seen from devices order by last_seen desc, ip").fetchall()
    return [dict(mac=r[0], ip=r[1], hostname=r[2], vendor=r[3], label=r[4], grp=r[5], source=r[6], first=r[7], last=r[8]) for r in rows]

def groups(c):
    return c.execute("select grp, count(*) from devices where grp != '' group by grp order by grp").fetchall()

def groups_map(c):
    return dict(c.execute("select ip, grp from devices where grp != ''").fetchall())

def members(c, grp):
    return [r[0] for r in c.execute("select ip from devices where grp = ? and ip != '' order by ip", (grp,))]

def save(c, mac, label, grp):
    c.execute("update devices set label = ?, grp = ? where mac = ?", (label.strip()[:60], grp.strip()[:40], mac.upper()))
    _n["t"] = 0.0

def _names():
    if time.time() - _n["t"] > 20:
        with _lock:
            c = store.conn()
            try:
                v = {}
                for ip, host, vendor, label, grp in c.execute("select ip, hostname, vendor, label, grp from devices order by last_seen"):
                    v[ip] = (label or host or (vendor if vendor and not vendor.startswith("Private") else ""), grp)
            finally:
                c.close()
            for ip, info in router_map().items():
                v.setdefault(ip, (f"Router · {info['iface']}", ""))
            _n.update(t=time.time(), v=v)
    return _n["v"]

def name(ip):
    return _names().get(ip, ("", ""))[0]

def group(ip):
    return _names().get(ip, ("", ""))[1]


def save_router(c, addrs):
    """addrs: [{"ip", "iface", "net"}] read from the router's interface addresses."""
    store.put(c, "router_ips", json.dumps({a["ip"]: {"iface": a["iface"], "net": a["net"]} for a in addrs}))
    c.commit()
    _r["t"] = 0.0
    _n["t"] = 0.0

def router_map(c=None):
    """This router's own addresses with the interface they sit on."""
    if time.time() - _r["t"] > 30:
        own = c is None
        c = store.conn() if own else c
        try:
            try:
                v = json.loads(store.get(c, "router_ips") or "{}")
            except ValueError:
                v = {}
        finally:
            if own:
                c.close()
        _r.update(t=time.time(), v=v)
    return _r["v"]

def router_ips(c=None):
    return set(router_map(c))
