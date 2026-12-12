"""Security groups: sets of workloads treated alike. Members come from device assignments, addresses, networks,
device names or vendors. A group is a name that policies refer to."""
import ipaddress, re
from collections import defaultdict
import rules as R
import sources

RESERVED = {"any", "internet", "internal", "router"}
NAME_OK = re.compile(r"^[A-Za-z0-9 ._-]{1,40}$")

def _words(text):
    return [x for x in re.split(r"[\s,;]+", text or "") if x]

def _terms(text):
    return [x.strip() for x in re.split(r"[,;\n]+", text or "") if x.strip()]

def validate(name, descr, ips, cidrs, name_has, vendor_has, list_name):
    name = (name or "").strip()
    if not NAME_OK.match(name) or name.lower() in RESERVED:
        raise ValueError("Group name: 1 to 40 characters (letters, digits, space, . _ -). The names any, internet, internal and router are reserved.")
    try:
        ip_list = [str(ipaddress.ip_address(x)) for x in _words(ips)]
        net_list = [str(ipaddress.ip_network(x, strict=False)) for x in _words(cidrs)]
    except ValueError as e:
        raise ValueError(f"Addresses and networks must be valid, for example 192.168.10.5 and 192.168.20.0/24 ({e}).")
    nh, vh = _terms(name_has), _terms(vendor_has)
    if len(ip_list) + len(net_list) > 500 or any(len(t) > 40 for t in nh + vh):
        raise ValueError("Too many addresses, or a search word is longer than 40 characters.")
    ln = (list_name or "").strip()
    if ln and not sources.NAME.match(ln):
        raise ValueError("Router address list name: 1 to 40 characters, letters, digits and . _ - only.")
    return {"name": name, "descr": (descr or "").strip()[:200], "ips": " ".join(ip_list), "cidrs": " ".join(net_list),
            "name_has": ", ".join(nh), "vendor_has": ", ".join(vh), "list_name": ln}

def save(c, d):
    c.execute("insert into groups(name, descr, ips, cidrs, name_has, vendor_has, list_name) values(?,?,?,?,?,?,?) "
              "on conflict(name) do update set descr=excluded.descr, ips=excluded.ips, cidrs=excluded.cidrs, "
              "name_has=excluded.name_has, vendor_has=excluded.vendor_has, list_name=excluded.list_name",
              (d["name"], d["descr"], d["ips"], d["cidrs"], d["name_has"], d["vendor_has"], d["list_name"]))
    c.commit()

def delete(c, name):
    c.execute("delete from groups where name = ?", (name,))
    c.commit()

def get(c, name):
    r = c.execute("select name, descr, ips, cidrs, name_has, vendor_has, list_name from groups where name = ?", (name,)).fetchone()
    return dict(zip(("name", "descr", "ips", "cidrs", "name_has", "vendor_has", "list_name"), r)) if r else None

class Resolver:
    """Works out which groups an address belongs to, using the stored groups and the device inventory."""
    def __init__(self, c):
        self.g, self.stored = {}, set()
        for r in c.execute("select name, descr, ips, cidrs, name_has, vendor_has, list_name from groups"):
            self.stored.add(r[0])
            self.g[r[0]] = {"descr": r[1], "ips": set(_words(r[2])), "nets": [ipaddress.ip_network(x) for x in _words(r[3])],
                            "nh": [t.lower() for t in _terms(r[4])], "vh": [t.lower() for t in _terms(r[5])], "list_name": r[6]}
        devs = c.execute("select ip, hostname, label, vendor, grp from devices where ip != ''").fetchall()
        self.manual = set()
        for ip, host, label, vendor, grp in devs:
            if grp and grp not in self.g:
                self.g[grp] = {"descr": "", "ips": set(), "nets": [], "nh": [], "vh": [], "list_name": ""}
            if grp:
                self.manual.add(grp)
        self.byip, self._c = defaultdict(set), {}
        for ip, host, label, vendor, grp in devs:
            if grp:
                self.byip[ip].add(grp)
            text, vend = f"{label} {host}".lower(), (vendor or "").lower()
            for name, g in self.g.items():
                if any(t in text for t in g["nh"]) or any(t in vend for t in g["vh"]):
                    self.byip[ip].add(name)

    def names(self):
        return sorted(self.g)

    def groups_of(self, ip):
        if ip not in self._c:
            s = set(self.byip.get(ip, ()))
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None
            for name, g in self.g.items():
                if ip in g["ips"] or (addr is not None and any(addr in n for n in g["nets"])):
                    s.add(name)
            self._c[ip] = frozenset(s)
        return self._c[ip]

    def list_name(self, name):
        return self.g[name]["list_name"] or sources.default_name("grp", name)

    def entries(self, name):
        """Addresses and networks that go into the router address list for this group."""
        g, out = self.g[name], set(self.g[name]["ips"])
        out |= {ip for ip, gs in self.byip.items() if name in gs}
        out |= {str(n) for n in g["nets"]}
        return sorted(out, key=lambda x: (("/" in x), sources.ip_key(x.split("/")[0])))

def listing(c):
    r = Resolver(c)
    out = []
    for name in r.names():
        g = r.g[name]
        how = ([f"{len([1 for gs in r.byip.values() if name in gs])} device(s) by assignment or name"] if name in r.manual or g["nh"] or g["vh"] else [])
        how += ([f"{len(g['ips'])} address(es)"] if g["ips"] else []) + ([f"{len(g['nets'])} network(s)"] if g["nets"] else [])
        out.append({"name": name, "descr": g["descr"], "members": r.entries(name), "how": how, "stored": name in r.stored,
                    "list_name": r.list_name(name)})
    return out
