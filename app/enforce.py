"""Turn the security policies into router rules: one address list per group, and one rule per policy and service.
Everything is created disabled. Optionally add a default deny for the protected groups (after the allow rules)."""
import secgroups, compliance
import sources
from rules import TAG

PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"]
PRIVATE_LIST = "mkint-private"

def _side(ref, key, names):
    if ref in ("any", "router"):
        return {}
    if ref == "internal":
        return {f"{key}-address-list": PRIVATE_LIST}
    if ref == "internet":
        return {f"{key}-address-list": "!" + PRIVATE_LIST}
    return {f"{key}-address-list": names[ref]}

def build(c, deny=False):
    """Returns (rules, address list entries, warnings)."""
    res, pols = secgroups.Resolver(c), compliance.policies(c, enabled_only=True)
    used = []
    for p in pols:
        for ref in (p["src"], p["dst"]):
            if ref not in compliance.SPECIAL and ref not in used:
                used.append(ref)
    names = {g: res.list_name(g) for g in used}
    entries, warns, rules = [], [], []
    for g in used:
        members = res.entries(g)
        if not members:
            warns.append(f"Group {g} has no members yet, so its address list {names[g]} will be empty.")
        entries += [(names[g], m) for m in members]
    if any(r in ("internal", "internet") for p in pols for r in (p["src"], p["dst"])):
        entries += [(PRIVATE_LIST, n) for n in PRIVATE]
    for p in pols:
        chain = "input" if p["dst"] == "router" else "output" if p["src"] == "router" else "forward"
        spec = compliance.parse_services(p["services"])
        base = {"chain": chain, "action": "accept" if p["action"] == "allow" else "drop"}
        sides = {**(_side(p["src"], "src", names) if chain != "output" else {}), **(_side(p["dst"], "dst", names) if chain != "input" else {})}
        comment = f"{TAG}intent|{p['name']}"[:100]
        if spec is None:
            rules.append({**base, **sides, "comment": comment, "disabled": "yes"})
            continue
        for proto, rngs in spec:
            if proto == "icmp":
                rules.append({**base, "protocol": "icmp", **sides, "comment": comment, "disabled": "yes"})
                continue
            ports = [f"{lo}-{hi}" if hi != lo else str(lo) for lo, hi in rngs]
            for i in range(0, len(ports), 15):                      # RouterOS allows 15 entries in a port list
                rules.append({**base, "protocol": proto, **sides, "dst-port": ",".join(ports[i:i + 15]), "comment": comment, "disabled": "yes"})
    if deny:
        for g in sorted({r for p in pols for r in (p["src"], p["dst"]) if r in names}):
            rules += [{"chain": "forward", "action": "drop", "src-address-list": names[g], "comment": f"{TAG}intent|default deny from {g}"[:100], "disabled": "yes"},
                      {"chain": "forward", "action": "drop", "dst-address-list": names[g], "comment": f"{TAG}intent|default deny to {g}"[:100], "disabled": "yes"}]
    if not pols:
        warns.append("There are no enabled policies yet.")
    if deny and not used:
        warns.append("A default deny only applies to groups that policies refer to.")
    return rules, entries, warns
