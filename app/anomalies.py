"""Unusual behaviour: learn what each LAN device normally does (destinations, ports, hours, volume)
from the stored history, then flag clear deviations in the most recent hours."""
import datetime, math, time
from collections import defaultdict
from functools import lru_cache
import guard
import intel
import logwatch
import rules as R
import store

SENSITIVE = {"21", "22", "23", "135", "139", "445", "1433", "3306", "3389", "5432", "5900", "5985", "6379", "27017"}
COMMON = {"53", "80", "123", "443"}
SENS = {"low": (5, 6, 0.01), "medium": (3, 4, 0.02), "high": (2, 3, 0.05)}   # fan-out factor, volume sigma, quiet-hour share
MIN_SNAPS = 30                                                              # snapshots a device needs in the baseline
KINDS = {"new_host": ("New device on the network", "Low"),
         "lateral": ("New connection to a sensitive internal service", "High"),
         "newport": ("Service it has not used before", "Medium"),
         "fanout": ("Contacting unusually many destinations", "High"),
         "offhours": ("Active at an unusual hour", "Medium"),
         "volume": ("Unusual number of connections", "Medium"),
         "threat": ("Contacted a blocklisted address", "High"),
         "scan": ("Port scan from the Internet", "Medium"), "halfopen": ("Half-open connection flood", "Medium"),
         "exposed": ("Probing sensitive services from the Internet", "Medium"), "listed_in": ("Blocklisted address contacted this network", "Medium"),
         "bruteforce": ("Repeated connection attempts (brute force or flood)", "High"),
         "lateral_scan": ("Scanning internal hosts", "High"),
         "loginfail": ("Repeated failed logins", "High"),
         "bytes_out": ("Unusually large amount of data sent to the Internet", "High"),
         "bytes_in": ("Unusually large amount of data received from the Internet", "Medium")}
DAILY = ("fanout", "offhours", "volume", "scan", "halfopen", "exposed", "listed_in", "bruteforce", "lateral_scan", "loginfail", "bytes_out", "bytes_in")
# Weekend choices, as SQLite %w numbers (0 = Sunday ... 6 = Saturday)
WEEKENDS = {"off": ("No weekend (treat every day the same)", set()), "sat_sun": ("Saturday and Sunday", {6, 0}),
            "fri": ("Friday", {5}), "thu_fri": ("Thursday and Friday", {4, 5}), "fri_sat": ("Friday and Saturday", {5, 6})}
MIN_TYPE_DAYS = 2              # calendar days of a day type (workdays / weekend) the baseline needs before that type is learned on its own
INTERNAL_SCAN_MIN = 15
LOGIN_FAIL_MIN = 5             # failed logins from one source to one service within the recent window         # distinct internal hosts on one port within the recent window      # at most one finding per device per day; "ignore" covers every day

@lru_cache(maxsize=65536)
def _lan(ip):
    return R.classify(ip)[0] == "lan"

def _port(p):
    return "49152+" if p.isdigit() and int(p) >= 49152 else p

def learning(c, s, now):
    """How much history there is compared with what is needed before findings are trusted."""
    oldest = c.execute("select min(ts) from flows").fetchone()[0]
    rf, bf = now - int(s["an_recent_h"]) * 3600, now - int(s["an_days"]) * 86400
    span = max(0.0, (rf - max(oldest, bf)) / 86400) if oldest else 0.0
    need = int(s["an_min_days"])
    wd, we = _type_days(c, s, bf, rf)
    return {"span_days": span, "need": need, "ready": span >= need, "weekend": s["an_weekend"], "days_work": wd, "days_weekend": we,
            "weekend_ready": we >= MIN_TYPE_DAYS and wd >= MIN_TYPE_DAYS}

def _weekend_set(s):
    return WEEKENDS.get(s.get("an_weekend"), WEEKENDS["sat_sun"])[1]

def _is_weekend(dow, wk):
    return dow in wk

def _type_days(c, s, bf, rf):
    """Calendar days of each type that the baseline window contains: (workdays, weekend days)."""
    wk = _weekend_set(s)
    if not wk:
        return 0, 0
    wd = we = 0
    for dow, n in c.execute("select cast(strftime('%w', ts, 'unixepoch', 'localtime') as int), count(distinct date(ts, 'unixepoch', 'localtime')) "
                            "from flows where ts >= ? and ts < ? group by 1", (bf, rf)):
        if _is_weekend(dow, wk):
            we += n
        else:
            wd += n
    return wd, we

def new_count(c):
    return c.execute("select count(*) from anomalies where status = 'new'").fetchone()[0]

def listing(c, show):
    q = "select id, ts, ip, kind, severity, detail, evidence, status from anomalies"
    q += "" if show == "all" else " where status = ?"
    rows = c.execute(q + " order by ts desc, id desc limit 500", () if show == "all" else (show,)).fetchall()
    return [dict(id=r[0], ts=r[1], ip=r[2], kind=r[3], sev=r[4], detail=r[5], evidence=r[6], status=r[7]) for r in rows]

def act(c, ids, do):
    """ack, ignore (also silences the same pattern in future) or reopen."""
    n = 0
    for i in ids:
        r = c.execute("select ip, kind, detail from anomalies where id = ?", (i,)).fetchone()
        if not r:
            continue
        if do == "ignore":
            c.execute("insert or ignore into an_ignore values(?,?,?)", (r[0], r[1], "*" if r[1] in DAILY else r[2]))
        c.execute("update anomalies set status = ? where id = ?", ({"ack": "ack", "ignore": "ignored"}.get(do, "new"), i))
        n += 1
    c.commit()
    return n

def _threat_findings(c, rf):
    """LAN devices that talked to an address on an enabled blocklist. Works without any learning period."""
    names = intel.active(c)
    out, memo = [], {}
    for src, dst, n in (c.execute("select src, dst, sum(n) from flows where ts >= ? group by src, dst", (rf,)) if names else []):
        if _lan(src):
            if dst not in memo:
                memo[dst] = intel.lookup(dst, names) if R.classify(dst)[0] == "internet" else []
            if memo[dst]:
                out.append((src, "threat", "High", dst, f"Contacted {dst} ({n}x), which is on the blocklist: {', '.join(memo[dst])}."))
    return out

def _inbound_findings(c, rf, today, cap=100):
    """Suspicious sources on the Internet in the recent window (same rules as Threat suggestions)."""
    import suggest as S
    names = intel.active(c)
    stats = store.src_stats(c, rf, S.EXPOSED)
    out = []
    for item in sorted(S.judge(stats, [], (lambda ip: intel.lookup(ip, names)) if names else None), key=lambda i: -i["conns"])[:cap]:
        for k, why in item["detail"].items():
            kind = "listed_in" if k == "listed" else k
            out.append((item["ip"], kind, KINDS[kind][1], today, why))
    return out

def _attempt_findings(c, rf, today, hours):
    """Repeated new connections to a guarded service from one source, internal or external."""
    out = []
    for r in guard.attempts(c, rf):
        if r["attempts"] >= guard.threshold(r["id"], hours):
            out.append((r["src"], "bruteforce", KINDS["bruteforce"][1], f"{r['id']}|{today}",
                        f"{r['attempts']} new connection attempts to {r['name']} ({r['proto']}/{r['port']}) in the last {hours} h, "
                        f"{'from inside the network' if r['scope'] == 'internal' else 'from the Internet'}."))
    return out

def _login_findings(c, rf, today, hours):
    """Repeated failed logins, read from the router log. Internal and external sources."""
    out = []
    rows, _ = logwatch.failures(c, rf)
    for r in rows:
        if r["n"] >= LOGIN_FAIL_MIN:
            out.append((r["src"], "loginfail", KINDS["loginfail"][1], f"{r['svc']}|{today}",
                        f"{r['n']} failed logins to {r['name']} in the last {hours} h, "
                        f"{'from inside the network' if r['scope'] == 'internal' else 'from the Internet'} (read from the router log"
                        f"{'' if r['exact'] else '; the address was taken from the message text'})."))
    return out

def _internal_scan_findings(c, rf, today, hours):
    """An internal device reaching many internal hosts on the same port."""
    trusted, out = guard.trusted_checker(c), []
    cand = c.execute("select src, dport, proto from flows where ts >= ? and dport != '' group by src, dport, proto having count(distinct dst) >= ?",
                     (rf, INTERNAL_SCAN_MIN)).fetchall()
    for src, port, proto in cand:
        if _lan(src) and not trusted(src):
            hosts = {d for (d,) in c.execute("select distinct dst from flows where ts >= ? and src = ? and dport = ? and proto = ?", (rf, src, port, proto)) if _lan(d)}
            if len(hosts) >= INTERNAL_SCAN_MIN:
                out.append((src, "lateral_scan", KINDS["lateral_scan"][1], f"{proto}/{port}|{today}",
                            f"Connected to {len(hosts)} different internal hosts on {proto}/{port} in the last {hours} h."))
    return out

def _baseline(c, s, now, new_from_flows=True):
    """Compare the last few hours with each device's own baseline. Hours, volume and fan-out are compared with the same kind of day
    (workday or weekend) once the baseline holds enough days of that kind; before that all days are used together."""
    recent_h = int(s["an_recent_h"])
    rf, bf = now - recent_h * 3600, now - int(s["an_days"]) * 86400
    fan_mult, sigma, quiet = SENS.get(s["an_sens"], SENS["medium"])
    B = (bf, rf)
    wk = _weekend_set(s)
    kind_of = lambda dow: "we" if dow in wk else "wd"
    now_kind = kind_of((datetime.datetime.fromtimestamp(now).weekday() + 1) % 7)
    wd_days, we_days = _type_days(c, s, bf, rf)
    learned = {"wd": bool(wk) and wd_days >= MIN_TYPE_DAYS, "we": bool(wk) and we_days >= MIN_TYPE_DAYS}
    days_of = {"wd": wd_days, "we": we_days}
    scope_name = {"wd": "workdays", "we": "weekends", "all": "all days"}
    base_ports, base_dsts, fan_hist = defaultdict(set), defaultdict(set), defaultdict(lambda: defaultdict(list))
    base_hours = defaultdict(lambda: {"all": defaultdict(int), "wd": defaultdict(int), "we": defaultdict(int)})
    vol = defaultdict(lambda: {"all": [0.0, 0.0, 0], "wd": [0.0, 0.0, 0], "we": [0.0, 0.0, 0]})
    for src, proto, port in c.execute("select src, proto, dport from flows where ts >= ? and ts < ? group by src, proto, dport", B):
        base_ports[src].add(f"{proto}/{_port(port)}")
    for src, dst in c.execute("select src, dst from flows where ts >= ? and ts < ? group by src, dst", B):
        base_dsts[src].add(dst)
    for src, dow, h, n in c.execute("select src, cast(strftime('%w', ts, 'unixepoch', 'localtime') as int), "
                                    "cast(strftime('%H', ts, 'unixepoch', 'localtime') as int), count(distinct ts) "
                                    "from flows where ts >= ? and ts < ? group by 1, 2, 3", B):
        k = kind_of(dow)
        base_hours[src]["all"][h] += n
        base_hours[src][k][h] += n
    for src, dow, k_ in c.execute("select src, cast(strftime('%w', max(ts), 'unixepoch', 'localtime') as int), count(distinct dst || ':' || dport) "
                                  "from flows where ts >= ? and ts < ? group by src, ts / 3600", B):
        fan_hist[src]["all"].append(k_)
        fan_hist[src][kind_of(dow)].append(k_)
    for src, dow, sm, sq, cnt in c.execute("select src, dw, sum(cn), sum(cn * cn), count(*) from (select src, ts, sum(n) cn, "
                                           "cast(strftime('%w', ts, 'unixepoch', 'localtime') as int) dw from flows where ts >= ? and ts < ? "
                                           "group by src, ts) group by src, dw", B):
        for k in ("all", kind_of(dow)):
            v = vol[src][k]
            v[0] += sm; v[1] += sq; v[2] += cnt
    def vstat(src, kind):
        sm, sq, cnt = vol[src][kind]
        if not cnt:
            return None
        mean = sm / cnt
        return mean, math.sqrt(max(sq / cnt - mean * mean, 0)), cnt
    r_flows = c.execute("select src, dst, dport, proto, sum(n) from flows where ts >= ? group by src, dst, dport, proto", (rf,)).fetchall()
    r_fan = dict(c.execute("select src, count(distinct dst || ':' || dport) from flows where ts >= ? group by src", (rf,)).fetchall())
    r_hours = c.execute("select src, cast(strftime('%w', ts, 'unixepoch', 'localtime') as int), "
                        "cast(strftime('%H', ts, 'unixepoch', 'localtime') as int), sum(n) from flows where ts >= ? group by 1, 2, 3", (rf,)).fetchall()
    r_vol = dict(c.execute("select src, max(cn) from (select src, ts, sum(n) cn from flows where ts >= ? group by src, ts) group by src", (rf,)).fetchall())
    today, found = datetime.date.fromtimestamp(now).isoformat(), []
    total = lambda ip: sum(base_hours[ip]["all"].values()) if ip in base_hours else 0
    ok = lambda ip: _lan(ip) and total(ip) >= MIN_SNAPS
    add = lambda ip, kind, detail, ev: found.append((ip, kind, KINDS[kind][1], detail, ev))
    for ip in {r[0] for r in r_flows if _lan(r[0]) and ip_unknown(base_ports, r[0], total)}:
        add(ip, "new_host", "", "First time this address was seen on the network")
    if new_from_flows:              # with NetFlow the same checks run on every connection instead (see netflow.findings)
        for src, dst, port, proto, n in r_flows:
            if not ok(src):
                continue
            key = f"{proto}/{_port(port)}"
            if port in SENSITIVE and _lan(dst) and dst not in base_dsts[src]:
                add(src, "lateral", f"{dst}:{port}", f"First connection to {dst}:{port}/{proto} ({n}x). It normally talks to {len(base_dsts[src])} destinations.")
            elif port not in COMMON and key not in base_ports[src]:
                add(src, "newport", key, f"First use of {proto}/{port}, towards {dst} ({n}x)")
    for src, k in r_fan.items():
        if ok(src):
            use = now_kind if learned[now_kind] and len(fan_hist[src][now_kind]) >= 5 else "all"
            hist = sorted(fan_hist[src][use] or [0])
            p95 = hist[int(0.95 * (len(hist) - 1))]
            if k > max(20, fan_mult * p95):
                add(src, "fanout", today, f"{k} different destinations in the last {recent_h} h. Its usual peak on {scope_name[use]} is {p95} per hour.")
    for src, dow, h, n in r_hours:
        if not ok(src) or n < 5:
            continue
        rk = kind_of(dow)
        pool, scope = base_hours[src]["all"], "all"
        if learned[rk]:
            tot_k = sum(base_hours[src][rk].values())
            if tot_k >= MIN_SNAPS:
                pool, scope = base_hours[src][rk], rk
            elif tot_k == 0:        # a full set of days of this kind and the device never showed up on any of them
                add(src, "offhours", today, f"Active on a {'weekend' if rk == 'we' else 'workday'} ({n} connections around {h:02d}:00), "
                                            f"but it was not active on any of the {days_of[rk]} {'weekend days' if rk == 'we' else 'workdays'} it has been watched.")
                continue
        share = pool.get(h, 0) / max(sum(pool.values()), 1)
        if share < quiet:
            add(src, "offhours", today, f"Active around {h:02d}:00 ({n} connections), when it is usually quiet ({share:.1%} of its activity on {scope_name[scope]}).")
    for src, peak in r_vol.items():
        if not ok(src) or peak <= 50:
            continue
        st = vstat(src, now_kind) if learned[now_kind] else None
        use = now_kind if st and st[2] >= 30 else "all"
        st = vstat(src, use)
        if st and peak > st[0] + sigma * max(st[1], 1):
            add(src, "volume", today, f"Up to {peak} simultaneous connections. Its usual average on {scope_name[use]} is {st[0]:.0f}.")
    return found

def detect(c, now=None):
    """Returns (new_findings, learning_info). Blocklist contacts need no baseline; the rest wait until enough history exists."""
    s, now = store.settings(c), now or int(time.time())
    info = learning(c, s, now)
    if s["an_enabled"] != "1":
        return [], info
    rf = now - int(s["an_recent_h"]) * 3600
    today, hours = datetime.date.fromtimestamp(now).isoformat(), int(s["an_recent_h"])
    found = (_threat_findings(c, rf) + _inbound_findings(c, rf, today) + _attempt_findings(c, rf, today, hours)
             + _internal_scan_findings(c, rf, today, hours) + _login_findings(c, rf, today, hours))
    import netflow
    nf_ready = s["nf_enabled"] == "1" and netflow.learning(c, s, now)["ready"]
    if info["ready"]:
        found += _baseline(c, s, now, new_from_flows=not nf_ready)      # with NetFlow, first-use checks run on every flow instead
    if nf_ready:
        found += netflow.findings(c, s, now, KINDS, _weekend_set(s))
    ignored = set(c.execute("select ip, kind, detail from an_ignore").fetchall())
    new = []
    for ip, kind, sev, detail, ev in found:
        if (ip, kind, detail) in ignored or (ip, kind, "*") in ignored:
            continue
        cur = c.execute("insert or ignore into anomalies(ts, ip, kind, severity, detail, evidence, key) values(?,?,?,?,?,?,?)",
                        (now, ip, kind, sev, detail, ev, f"{kind}|{ip}|{detail}"))
        if cur.rowcount:
            new.append({"ip": ip, "kind": kind, "severity": sev, "evidence": ev})
    c.commit()
    if new:
        import notify
        notify.findings(new, {k: v[0] for k, v in KINDS.items()})
    return new, info

def ip_unknown(base_ports, ip, total):
    """True for an address that never appeared in the baseline (not even a little)."""
    return ip not in base_ports and total(ip) == 0
