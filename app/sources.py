"""Source addresses for generated rules: exact hosts, an address list, or a whole range (the user chooses)."""
import ipaddress, re
from rules import TAG

NAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")

def ip_key(h):
    a = ipaddress.ip_address(h)
    return (a.version, int(a))

def parse_hosts(csv, limit=500):
    out = set()
    for h in csv.split(","):
        h = h.strip()
        if h:
            out.add(str(ipaddress.ip_address(h)))        # raises ValueError for anything that is not an address
    return sorted(out, key=ip_key)[:limit]

def common_range(hosts):
    """The /24 that contains all hosts, or '' when they are spread over several networks."""
    nets = {str(ipaddress.ip_network(f"{h}/24", strict=False)) for h in hosts if ":" not in h}
    return nets.pop() if len(nets) == 1 else ""

def slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower()

def default_name(*parts):
    return ("mkint-" + "-".join(slug(p) for p in parts if slug(p)))[:40].rstrip("-")

def options(hosts, rng):
    n = len(hosts)
    opts = [("hosts", f"The single address {hosts[0]}" if n == 1 else f"One rule per host ({n} rules per service)"),
            ("list", "One rule that uses an address list")]
    if rng and n > 1:
        opts.append(("range", f"One rule for the whole range {rng} (also covers devices not seen)"))
    return opts

def _with(t, key, val):
    out = {}
    for k, v in t.items():
        out[k] = v
        if k == "protocol":
            out[key] = val
    return out

def plan(templates, hosts, rng, mode, list_name, default):
    """Build the rules and address-list entries for the chosen source mode. templates are rules without a source."""
    opts = options(hosts, rng)
    if mode not in {k for k, _ in opts}:
        mode = "hosts" if len(hosts) <= 3 else "list"
    name, err, rules, entries = (list_name or "").strip() or default, None, [], []
    if mode == "list" and not NAME.match(name):
        err = "Address list name: 1 to 40 characters, letters, digits and . _ - only."
    elif mode == "hosts":
        rules = [_with({**t, "comment": f"{t['comment'][:100]}|{h}"}, "src-address", h) for h in hosts for t in templates]
    elif mode == "list":
        rules, entries = [_with({**t, "comment": f"{t['comment'][:100]}|list={name}"}, "src-address-list", name) for t in templates], [(name, h) for h in hosts]
    else:
        rules = [_with(t, "src-address", rng) for t in templates]
    return {"mode": mode, "list_name": name, "options": opts, "rng": rng, "rules": rules, "entries": entries, "error": err}

def add_list_entries(a, name, hosts, timeout=None):
    """Create the address list entries that do not exist yet. Returns how many were added."""
    from librouteros.query import Key
    path = a.path("ip", "firewall", "address-list")
    have = {r.get("address") for r in path.select(Key("address")).where(Key("list") == name)}
    added = 0
    for h in hosts:
        if h not in have:
            path.add(list=name, address=h, comment=f"{TAG}list|{name}", **({"timeout": timeout} if timeout else {}))
            added += 1
    return added

def verify(a, rules, entries):
    """Read back from the router and report anything that is not there as intended."""
    from librouteros.query import Key
    problems = []
    for n in sorted({n for n, _ in entries}):
        have = {r.get("address") for r in a.path("ip", "firewall", "address-list").select(Key("address")).where(Key("list") == n)}
        miss = sorted({h for nn, h in entries if nn == n} - have)
        if miss:
            problems.append(f"Address list {n} is missing {len(miss)} address(es), for example {miss[0]}.")
    live = list(a.path("ip", "firewall", "filter"))
    keys = ("chain", "action", "protocol", "src-address", "src-address-list", "dst-address-list", "dst-address", "dst-port")
    for r in rules:
        if not any(x.get("comment") == r["comment"] and all(str(x.get(k)) == str(r[k]) for k in keys if k in r) for x in live):
            problems.append(f"The router has no matching rule for: {r['comment']}")
    return problems
