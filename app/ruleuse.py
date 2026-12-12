"""Track firewall filter and NAT rule counters over time, find unused rules and quiet hours."""
import hashlib
from collections import defaultdict

# How often the collector should take a rule-counter snapshot (seconds)
INTERVAL = 900

def _s(v):
    return "" if v is None else str(v)

def _off(r):
    return 1 if str(r.get("disabled", "")).lower() in ("true", "yes", "1") else 0

def fingerprint(kind, r):
    """Stable identity for a rule across reboots (RouterOS .id is not stable)."""
    parts = [
        kind,
        _s(r.get("chain")),
        _s(r.get("action")),
        _s(r.get("protocol") or r.get("ipsec-policy")),
        _s(r.get("src-address")),
        _s(r.get("dst-address")),
        _s(r.get("src-port")),
        _s(r.get("dst-port")),
        _s(r.get("in-interface") or r.get("in-interface-list")),
        _s(r.get("out-interface") or r.get("out-interface-list")),
        _s(r.get("src-address-list")),
        _s(r.get("dst-address-list")),
        _s(r.get("connection-state")),
        _s(r.get("comment")),
        _s(r.get("to-addresses")),
        _s(r.get("to-ports")),
        _s(r.get("jump-target")),
    ]
    raw = "|".join(parts)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]

def _row(kind, r):
    return (
        kind,
        fingerprint(kind, r),
        _s(r.get("chain")),
        _s(r.get("action")),
        _s(r.get("protocol")),
        _s(r.get("src-address")),
        _s(r.get("dst-address")),
        _s(r.get("src-port")),
        _s(r.get("dst-port")),
        _s(r.get("comment")),
        _off(r),
        int(r.get("packets") or 0),
        int(r.get("bytes") or 0),
    )

def collect(a):
    """Read filter + NAT rules with packet/byte counters. Returns rows for store.add_rule_stats."""
    import mt
    rows = []
    for r in mt.filter_rules(a):
        rows.append(_row("filter", r))
    try:
        for r in mt.nat_rules(a):
            rows.append(_row("nat", r))
    except Exception:
        pass  # older RouterOS or missing policy
    return rows

def analyze(c, since, kind="all", show="all"):
    """
    Compare consecutive snapshots of the same rule key to get deltas.
    Returns:
      rules: list of rule summaries sorted by least used
      hours: per hour-of-day (0-23) how many rule-intervals had zero hits (across all rules)
      meta: snapshot count, coverage
    """
    import store
    raw = store.rule_stat_rows(c, since)
    times = sorted({r[0] for r in raw})
    if len(times) < 2:
        return {
            "rules": [],
            "hours": [{"h": h, "quiet": 0, "samples": 0, "pct": 0} for h in range(24)],
            "meta": {"snaps": len(times), "rules": 0, "since": since, "need": 2},
        }

    # group by rkey → list of (ts, packets, bytes, meta...)
    by_key = defaultdict(list)
    meta_of = {}
    for ts, k, rkey, chain, action, proto, src, dst, sport, dport, comment, disabled, packets, bytes_ in raw:
        if kind != "all" and k != kind:
            continue
        by_key[rkey].append((ts, packets, bytes_))
        meta_of[rkey] = {
            "kind": k, "chain": chain, "action": action, "proto": proto,
            "src": src, "dst": dst, "sport": sport, "dport": dport,
            "comment": comment, "disabled": disabled,
        }

    # hour bins: for each hour-of-day, count intervals with zero delta (per rule) and total intervals
    hour_quiet = [0] * 24
    hour_samples = [0] * 24
    rules_out = []

    for rkey, series in by_key.items():
        series.sort()
        total_delta = 0
        total_bytes = 0
        quiet_hours = set()  # hours of day that had at least one zero-delta interval
        active_hours = set()
        intervals = 0
        zero_intervals = 0
        last_hit_ts = None
        first_ts, last_ts = series[0][0], series[-1][0]
        prev_p, prev_b = series[0][1], series[0][2]

        for ts, packets, bytes_ in series[1:]:
            # counters can reset on reboot → treat negative delta as "unknown", skip
            if packets < prev_p:
                prev_p, prev_b = packets, bytes_
                continue
            dp = packets - prev_p
            db = bytes_ - prev_b
            prev_p, prev_b = packets, bytes_
            intervals += 1
            h = int(__import__("datetime").datetime.fromtimestamp(ts).hour)
            hour_samples[h] += 1
            if dp == 0:
                zero_intervals += 1
                quiet_hours.add(h)
                hour_quiet[h] += 1
            else:
                total_delta += dp
                total_bytes += db
                active_hours.add(h)
                last_hit_ts = ts

        if intervals == 0:
            continue

        m = meta_of[rkey]
        status = "unused" if total_delta == 0 else ("low" if zero_intervals / intervals >= 0.7 else "active")
        if show == "unused" and status != "unused":
            continue
        if show == "low" and status not in ("unused", "low"):
            continue
        if show == "active" and status != "active":
            continue
        if m["disabled"] and show == "enabled":
            continue

        rules_out.append({
            "rkey": rkey,
            **m,
            "hits": total_delta,
            "bytes": total_bytes,
            "intervals": intervals,
            "quiet_intervals": zero_intervals,
            "quiet_pct": round(100 * zero_intervals / intervals) if intervals else 0,
            "quiet_hours": sorted(quiet_hours - active_hours),  # hours never active
            "active_hours": sorted(active_hours),
            "last_hit": last_hit_ts,
            "first_seen": first_ts,
            "last_seen": last_ts,
            "status": status,
            "label": _label(m),
        })

    rules_out.sort(key=lambda r: (0 if r["status"] == "unused" else 1 if r["status"] == "low" else 2, r["hits"], -r["quiet_pct"]))

    hours = []
    for h in range(24):
        samples = hour_samples[h]
        quiet = hour_quiet[h]
        hours.append({
            "h": h,
            "quiet": quiet,
            "samples": samples,
            "pct": round(100 * quiet / samples) if samples else 0,
        })

    return {
        "rules": rules_out,
        "hours": hours,
        "meta": {
            "snaps": len(times),
            "rules": len(rules_out),
            "tracked": len(by_key),
            "since": since,
            "first": times[0] if times else None,
            "last": times[-1] if times else None,
            "need": 2,
        },
    }

def _label(m):
    parts = [m["kind"], m["chain"], m["action"]]
    if m["proto"]:
        parts.append(m["proto"])
    ports = "/".join(p for p in (m["sport"], m["dport"]) if p)
    if ports:
        parts.append(ports)
    if m["comment"]:
        parts.append(m["comment"][:60])
    return " · ".join(parts)
