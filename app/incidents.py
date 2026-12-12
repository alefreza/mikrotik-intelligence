"""Incidents: findings about the same address that belong together, shown as one timeline.
The MITRE ATT&CK labels are indicative: they describe the kind of behaviour, they are not a verified detection."""
import anomalies
import rules as R

GAP = 12 * 3600                       # findings further apart than this start a new incident
TACTICS = {"TA0043": ("Reconnaissance", 1), "TA0001": ("Initial Access", 2), "TA0006": ("Credential Access", 3), "TA0011": ("Command and Control", 4),
           "TA0007": ("Discovery", 5), "TA0008": ("Lateral Movement", 6), "TA0040": ("Impact", 7)}
ATTACK = {"scan": ("TA0043", "T1595", "Active Scanning"), "listed_in": ("TA0043", "T1595", "Active Scanning"),
          "exposed": ("TA0001", "T1133", "External Remote Services"), "halfopen": ("TA0040", "T1498", "Network Denial of Service"),
          "threat": ("TA0011", "T1071", "Application Layer Protocol"), "newport": ("TA0011", "T1571", "Non-Standard Port"),
          "fanout": ("TA0007", "T1046", "Network Service Discovery"), "lateral_scan": ("TA0007", "T1046", "Network Service Discovery"),
          "bruteforce": ("TA0006", "T1110", "Brute Force"), "loginfail": ("TA0006", "T1110", "Brute Force"), "lateral": ("TA0008", "T1021", "Remote Services")}
SEV = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
ADVICE = {"loginfail": "Block the source (ban it on the guard for that service) and check that no account is using a weak password.",
          "bruteforce": "Block the source and protect the service with a guard (Attack protection), so repeated attempts are banned automatically.",
          "lateral_scan": "An internal device scanning other hosts is a strong sign of infection. Inspect it and consider isolating it.",
          "threat": "Inspect the device and consider isolating it. Block the listed address (Threat intelligence).",
          "lateral": "Check that the connection is expected. Limit SMB, RDP and SSH between networks (Policy recommendations).",
          "fanout": "A device contacting many destinations can be scanning or infected. Check it.",
          "newport": "Find out which program uses this service. Unexpected ports are a common sign of tunnelling.",
          "scan": "Block the source (Threat suggestions).", "exposed": "Block the source and close or restrict the exposed service.",
          "halfopen": "Block the source, and consider per-source connection limits.", "listed_in": "Block the source (Threat suggestions).",
          "offhours": "Check whether this is a scheduled job or a person.", "volume": "Check whether a backup, update or transfer explains it.",
          "new_host": "Confirm the device is known and give it a label and group (Devices)."}

def _finish(i):
    ev = i["events"]
    kinds = {e["kind"] for e in ev}
    top = max(SEV[e["sev"]] for e in ev)
    if len(kinds) >= 3 or {"threat", "lateral"} <= kinds:
        sev = "Critical"
    elif top >= 3 or len(kinds) >= 2:
        sev = "High" if top >= 2 else "Medium"
    else:
        sev = {1: "Low", 2: "Medium", 3: "High"}[top]
    order, seen = [], set()
    for e in ev:
        if e["kind"] not in seen:
            seen.add(e["kind"]); order.append(e["kind"])
    tactics = sorted({ATTACK[k][0] for k in kinds if k in ATTACK}, key=lambda t: TACTICS[t][1])
    i.update(sev=sev, rank=SEV[sev], kinds=order, open=any(e["status"] == "new" for e in ev),
             scope="internal" if R.classify(i["ip"])[0] == "lan" else "external",
             tactics=[(t, TACTICS[t][0]) for t in tactics],
             techniques=sorted({ATTACK[k][1:] for k in kinds if k in ATTACK}),
             title=" → ".join(anomalies.KINDS[k][0] for k in order[:3]) + (" …" if len(order) > 3 else ""))

def build(c, since):
    """All incidents since a time, most serious and most recent first."""
    out, cur = [], None
    for id_, ts, ip, kind, sev, detail, ev, st in c.execute(
            "select id, ts, ip, kind, severity, detail, evidence, status from anomalies where ts >= ? order by ip, ts", (since,)):
        e = {"id": id_, "ts": ts, "kind": kind, "sev": sev, "detail": detail, "evidence": ev, "status": st}
        if cur and cur["ip"] == ip and ts - cur["last"] <= GAP:
            cur["events"].append(e)
            cur["last"] = ts
        else:
            cur = {"ip": ip, "first": ts, "last": ts, "events": [e]}
            out.append(cur)
    for i in out:
        _finish(i)
    return sorted(out, key=lambda i: (-i["rank"], -i["last"]))

def count_open(c, since):
    return sum(1 for i in build(c, since) if i["open"] and i["scope"] == "internal")
