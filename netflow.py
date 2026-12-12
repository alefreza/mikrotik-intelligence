"""NetFlow v5, NetFlow v9 and IPFIX receiver (MikroTik "Traffic Flow").

The connection-table snapshots taken every 60 s miss short connections and know nothing about data volume. When the router
exports its flows to this server, this module adds:

* real byte counts: how much each device sends to and receives from the Internet, per hour, for "unusual amount of data" findings;
* every connection, however short: "first time this device used this service / reached this internal host" is decided from all
  flows, not from a sample;
* top talkers and top destinations by volume.

Only IPv4 flows are used. Only packets from known exporters (the router, plus any address you allow) are read. Standard library only.
"""
import datetime, ipaddress, math, socket, struct, threading, time
from collections import defaultdict

import rules as R
import store

STATE = {"on": False, "port": None, "err": None, "packets": 0, "flows": 0, "bytes": 0, "dropped": 0, "bad": 0, "v6": 0, "no_template": 0,
         "last": None, "versions": {}, "exporters": {}, "rejected": {}}
BUCKET = 300                    # seconds per detail bucket in nflows
FLUSH_EVERY = 30
MAX_KEYS = 150_000              # distinct keys held in memory between two flushes; flows beyond that are counted as dropped
MAX_TEMPLATES = 2048
MIN_DEVICE_HOURS = 12           # hours of history a device needs before "first seen" and volume findings are trusted
MIN_BYTES_OUT = 20 * 2 ** 20    # a finding about data sent needs at least this much in the window
MIN_BYTES_IN = 100 * 2 ** 20
PROTO = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "icmpv6"}
SENSITIVE = {"21", "22", "23", "135", "139", "445", "1433", "3306", "3389", "5432", "5900", "5985", "6379", "27017"}
COMMON = {"53", "80", "123", "443"}

_lock = threading.Lock()
_agg, _hour, _seen = {}, {}, {}
_templates = {}                 # (exporter, domain, template id) -> [(information element or None, length)]
_cur = {"ev": None, "sock": None, "threads": []}
_allowed = {"ips": set(), "ts": 0.0}

# ---------- parsing ----------
def _u(b):
    return int.from_bytes(b, "big")

def parse_v5(data):
    if len(data) < 24:
        raise ValueError("short v5 header")
    count, samp = struct.unpack("!H", data[2:4])[0], struct.unpack("!H", data[22:24])[0]
    rate = (samp & 0x3FFF) or 1
    out = []
    for i in range(min(count, (len(data) - 24) // 48)):
        o = 24 + 48 * i
        src, dst, _nh, _i, _o, pk, oc, _f, _l, sp, dp, _pad, _fl, proto, _tos = struct.unpack("!4s4s4sHHIIIIHHBBBB", data[o:o + 40])
        out.append((socket.inet_ntoa(src), socket.inet_ntoa(dst), sp, dp, proto, oc * rate, pk * rate))
    return out

def _read_templates(exp, domain, body, ipfix):
    off = 0
    while off + 4 <= len(body):
        tid, n = struct.unpack("!HH", body[off:off + 4])
        off += 4
        fields = []
        for _ in range(n):
            if off + 4 > len(body):
                return
            ie, ln = struct.unpack("!HH", body[off:off + 4])
            off += 4
            if ipfix and ie & 0x8000:                       # enterprise-specific field: skip its 4-byte enterprise number
                off += 4
                ie = None
            fields.append((ie, ln))
        key = (exp, domain, tid)
        if ipfix and n == 0:
            _templates.pop(key, None)                       # template withdrawal
        elif len(_templates) < MAX_TEMPLATES or key in _templates:
            _templates[key] = fields

def _records(exp, domain, tid, body, ipfix):
    fields = _templates.get((exp, domain, tid))
    if fields is None:
        STATE["no_template"] += 1
        return []
    fixed = sum(ln for _, ln in fields) if all(ln != 0xFFFF for _, ln in fields) else None
    out, off = [], 0
    while off < len(body) and (fixed is None or off + fixed <= len(body)):
        vals = {}
        try:
            for ie, ln in fields:
                if ln == 0xFFFF:                            # IPFIX variable length
                    ln = body[off]
                    off += 1
                    if ln == 255:
                        ln = struct.unpack("!H", body[off:off + 2])[0]
                        off += 2
                if off + ln > len(body):
                    raise IndexError
                if ie in (1, 2, 4, 7, 8, 11, 12, 27, 28, 85, 86):
                    vals[ie] = body[off:off + ln]
                off += ln
        except (IndexError, struct.error):
            break
        if 8 in vals and 12 in vals and len(vals[8]) == 4 and len(vals[12]) == 4:
            b = _u(vals.get(1) or vals.get(85) or b"\0")
            p = _u(vals.get(2) or vals.get(86) or b"\0")
            out.append((socket.inet_ntoa(vals[8]), socket.inet_ntoa(vals[12]), _u(vals.get(7, b"\0")), _u(vals.get(11, b"\0")),
                        _u(vals.get(4, b"\0")), b, p))
        elif 27 in vals or 28 in vals:
            STATE["v6"] += 1
        if fixed == 0:
            break
    return out

def parse_v9(data, exp):
    if len(data) < 20:
        raise ValueError("short v9 header")
    sid = struct.unpack("!I", data[16:20])[0]
    off, out = 20, []
    while off + 4 <= len(data):
        fid, ln = struct.unpack("!HH", data[off:off + 4])
        if ln < 4 or off + ln > len(data):
            break
        body = data[off + 4:off + ln]
        if fid == 0:
            _read_templates(exp, sid, body, False)
        elif fid >= 256:
            out += _records(exp, sid, fid, body, False)
        off += ln
    return out

def parse_ipfix(data, exp):
    if len(data) < 16:
        raise ValueError("short IPFIX header")
    total, dom = struct.unpack("!H", data[2:4])[0], struct.unpack("!I", data[12:16])[0]
    data = data[:total]
    off, out = 16, []
    while off + 4 <= len(data):
        sid, ln = struct.unpack("!HH", data[off:off + 4])
        if ln < 4 or off + ln > len(data):
            break
        body = data[off + 4:off + ln]
        if sid == 2:
            _read_templates(exp, dom, body, True)
        elif sid >= 256:
            out += _records(exp, dom, sid, body, True)
        off += ln
    return out

def parse(data, exp):
    """One export packet -> (version, [(src, dst, sport, dport, proto, bytes, packets)])."""
    if len(data) < 4:
        raise ValueError("too short")
    ver = struct.unpack("!H", data[:2])[0]
    if ver == 5:
        return 5, parse_v5(data)
    if ver == 9:
        return 9, parse_v9(data, exp)
    if ver == 10:
        return 10, parse_ipfix(data, exp)
    raise ValueError(f"unsupported NetFlow version {ver}")

# ---------- aggregation ----------
def _lan(ip):
    return R.classify(ip)[0] == "lan"

def ingest(recs, now=None):
    """Add parsed flow records to the in-memory aggregates (written to the database by flush())."""
    now = int(now or time.time())
    bucket, hr = now - now % BUCKET, now - now % 3600
    with _lock:
        for src, dst, sp, dp, proto, b, pk in recs:
            if len(_agg) >= MAX_KEYS:
                STATE["dropped"] += 1
                continue
            name = PROTO.get(proto, str(proto))
            # the service port is the lower of the two, so a reply flow (server port -> client's random port) is counted under the service too
            port = (str(min(sp, dp)) if min(sp, dp) < 49152 else str(dp)) if proto in (6, 17) else ""
            k = (bucket, src, dst, port, name)
            v = _agg.setdefault(k, [0, 0, 0])
            v[0] += b; v[1] += pk; v[2] += 1
            sl, dl = _lan(src), _lan(dst)
            if sl and R.classify(dst)[0] == "internet":
                h = _hour.setdefault((src, hr), [0, 0, 0, 0]); h[0] += b; h[2] += 1
            elif dl and R.classify(src)[0] == "internet":
                h = _hour.setdefault((dst, hr), [0, 0, 0, 0]); h[1] += b; h[3] += 1
            # client -> server direction: the destination port is the service (the lower, non-ephemeral port)
            if sl and proto in (6, 17) and dp < sp and dp < 49152:
                _seen[("port", src, f"{name}/{dp}")] = now
                if dl:
                    _seen[("dst", src, dst)] = now
        STATE["flows"] += len(recs)
        STATE["bytes"] += sum(r[5] for r in recs)

def flush(c):
    """Write what has been collected since the last call. Returns the number of detail rows written."""
    global _agg, _hour, _seen
    with _lock:
        agg, hour, seen = _agg, _hour, _seen
        _agg, _hour, _seen = {}, {}, {}
    if agg:
        c.executemany("insert into nflows values(?,?,?,?,?,?,?,?)", [(k[0], k[1], k[2], k[3], k[4], v[0], v[1], v[2]) for k, v in agg.items()])
        if store.get(c, "nf_since") is None:
            store.put(c, "nf_since", int(time.time()))
    if hour:
        c.executemany("insert into nhourly values(?,?,?,?,?,?) on conflict(ip, hr) do update set out_b = out_b + excluded.out_b, "
                      "in_b = in_b + excluded.in_b, out_f = out_f + excluded.out_f, in_f = in_f + excluded.in_f",
                      [(ip, hr, v[0], v[1], v[2], v[3]) for (ip, hr), v in hour.items()])
    if seen:
        c.executemany("insert into nseen values(?,?,?,?,?) on conflict(kind, src, a) do update set last = max(last, excluded.last)",
                      [(k[0], k[1], k[2], t, t) for k, t in seen.items()])
    c.commit()
    return len(agg)

# ---------- receiver ----------
def exporters(c):
    """Addresses whose export packets are accepted: the router, plus the ones listed in the settings."""
    import mt
    s = store.settings(c)
    ips = set()
    host = (mt.load() or {}).get("host", "")
    for h in [host] + [x.strip() for x in s["nf_allow"].split(",") if x.strip()]:
        try:
            ips.add(str(ipaddress.ip_address(h)))
        except ValueError:
            try:
                ips.add(socket.gethostbyname(h)) if h else None
            except OSError:
                pass
    return ips

def _refresh_allowed():
    if time.time() - _allowed["ts"] > 30:
        c = store.conn()
        try:
            _allowed["ips"], _allowed["ts"] = exporters(c), time.time()
        finally:
            c.close()

def handle(data, addr, now=None):
    """Process one datagram from addr (an IP string). Never raises."""
    if addr not in _allowed["ips"]:
        r = STATE["rejected"]
        if addr in r or len(r) < 20:
            r[addr] = r.get(addr, 0) + 1
        return
    try:
        ver, recs = parse(data, addr)
    except Exception:
        STATE["bad"] += 1
        return
    STATE["packets"] += 1
    STATE["last"] = int(now or time.time())
    STATE["versions"][ver] = STATE["versions"].get(ver, 0) + 1
    e = STATE["exporters"].setdefault(addr, {"packets": 0, "last": 0})
    e["packets"] += 1; e["last"] = STATE["last"]
    ingest(recs, now)

def _serve(sock, ev):
    sock.settimeout(1.0)
    while not ev.is_set():
        try:
            data, (addr, _) = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        _refresh_allowed()
        handle(data, addr)

def _flusher(ev):
    while not ev.wait(FLUSH_EVERY):
        try:
            c = store.conn()
            try:
                flush(c)
            finally:
                c.close()
        except Exception as e:
            STATE["err"] = f"{type(e).__name__}: {e}"

def stop():
    ev, sock = _cur["ev"], _cur["sock"]
    if ev:
        ev.set()
    if sock:
        try:
            sock.close()
        except OSError:
            pass
    for t in _cur["threads"]:
        t.join(timeout=3)
    _cur.update(ev=None, sock=None, threads=[])
    STATE.update(on=False)
    try:
        c = store.conn()
        try:
            flush(c)
        finally:
            c.close()
    except Exception:
        pass

def start():
    """(Re)start the receiver according to the settings. Safe to call at any time."""
    stop()
    c = store.conn()
    try:
        s = store.settings(c)
    finally:
        c.close()
    if s["nf_enabled"] != "1":
        STATE.update(on=False, err=None, port=None)
        return
    port = int(s["nf_port"])
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 2 ** 20)
        except OSError:
            pass
        sock.bind(("0.0.0.0", port))
    except OSError as e:
        STATE.update(on=False, port=port, err=f"Cannot listen on UDP port {port}: {e}")
        return
    _allowed["ts"] = 0.0
    ev = threading.Event()
    threads = [threading.Thread(target=_serve, args=(sock, ev), daemon=True, name="netflow-rx"),
               threading.Thread(target=_flusher, args=(ev,), daemon=True, name="netflow-flush")]
    _cur.update(ev=ev, sock=sock, threads=threads)
    for t in threads:
        t.start()
    STATE.update(on=True, port=port, err=None)

# ---------- analysis ----------
def learning(c, s, now):
    since = store.get(c, "nf_since")
    span = (now - int(since)) / 86400 if since else 0.0
    need = int(s["an_min_days"])
    return {"since": int(since) if since else None, "span_days": span, "need": need, "ready": span >= need}

def _hb(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024

def findings(c, s, now, kinds, wk):
    """Findings from NetFlow: first use of a service or internal host (from every flow), and unusual data volume.
    Returns [(ip, kind, severity, detail, evidence)]. Empty until enough NetFlow history exists."""
    info = learning(c, s, now)
    if s["nf_enabled"] != "1" or not info["ready"]:
        return []
    recent_h = int(s["an_recent_h"])
    rf, bf = now - recent_h * 3600, now - int(s["an_days"]) * 86400
    sens = {"low": 6, "medium": 4, "high": 3}.get(s["an_sens"], 4)
    out = []
    # devices with enough history of their own
    first = dict(c.execute("select ip, min(hr) from nhourly group by ip"))
    nh = dict(c.execute("select ip, count(*) from nhourly where hr < ? group by ip", (rf // 3600,)))
    trusted = lambda ip: first.get(ip) is not None and first[ip] <= rf - 3600 and nh.get(ip, 0) >= MIN_DEVICE_HOURS
    # first use of a service / first connection to an internal host (the port and peer were not seen at any time in the baseline)
    for kind, src, a, t0 in c.execute("select kind, src, a, first from nseen where first >= ?", (rf,)):
        if not trusted(src):
            continue
        if kind == "port":
            proto, _, port = a.partition("/")
            if port not in COMMON:
                to = c.execute("select dst from nflows where src = ? and dport = ? and proto = ? and ts >= ? limit 1", (src, port, proto, rf - BUCKET)).fetchone()
                out.append((src, "newport", kinds["newport"][1], f"{proto}/{port}", f"First use of {proto}/{port}" + (f", towards {to[0]}" if to else "") + " (seen in the router's flow data)."))
        elif kind == "dst":
            ports = {p for (p,) in c.execute("select distinct dport from nflows where src = ? and dst = ? and ts >= ?", (src, a, rf - BUCKET)) if p in SENSITIVE}
            n = c.execute("select count(*) from nseen where kind = 'dst' and src = ? and first < ?", (src, rf)).fetchone()[0]
            for p in sorted(ports):
                out.append((src, "lateral", kinds["lateral"][1], f"{a}:{p}", f"First connection to {a}:{p} (seen in the router's flow data). It normally talks to {n} internal hosts."))
    # unusual amount of data to / from the Internet
    rows = c.execute("select ip, hr, out_b, in_b from nhourly where hr >= ?", (bf // 3600,)).fetchall()
    per = defaultdict(list)
    for ip, hr, ob, ib in rows:
        per[ip].append((hr, ob, ib))
    r0 = rf // 3600
    now_kind = "we" if (datetime.datetime.fromtimestamp(now).weekday() + 1) % 7 in wk else "wd"
    for ip, lst in per.items():
        if not trusted(ip):
            continue
        base = [x for x in lst if x[0] < r0]
        recent = [x for x in lst if x[0] >= r0]
        if not base or not recent:
            continue
        for idx, kind, floor, label in ((1, "bytes_out", MIN_BYTES_OUT, "sent to the Internet"), (2, "bytes_in", MIN_BYTES_IN, "received from the Internet")):
            tot = sum(x[idx] for x in recent)
            if tot < floor:
                continue
            kind_of = lambda hr: "we" if (datetime.datetime.fromtimestamp(hr * 3600).weekday() + 1) % 7 in wk else "wd"
            same = [x for x in base if kind_of(x[0]) == now_kind] if wk else base
            use, scope = (same, "weekends" if now_kind == "we" else "workdays") if wk and len(same) >= 24 else (base, "all days")
            span = max(r0 - min(x[0] for x in use), len(use))   # silent hours count as zero
            vals = [x[idx] for x in use]
            mean = sum(vals) / span
            std = math.sqrt(max(sum(v * v for v in vals) / span - mean * mean, 0))
            rate = tot / max(recent_h, 1)
            if rate > mean + sens * max(std, mean * 0.25, 1):
                out.append((ip, kind, kinds[kind][1], str(now // 86400),
                            f"{_hb(tot)} {label} in the last {recent_h} h. Its usual amount on {scope} is {_hb(mean)} per hour."))
    return out

# ---------- reports for the page ----------
def top_devices(c, hours=24, limit=15):
    cut = (int(time.time()) - hours * 3600) // 3600
    return c.execute("select ip, sum(out_b), sum(in_b), sum(out_f + in_f) from nhourly where hr >= ? group by ip order by sum(out_b) + sum(in_b) desc limit ?", (cut, limit)).fetchall()

def top_destinations(c, hours=24, limit=15):
    cut = int(time.time()) - hours * 3600
    rows = c.execute("select dst, sum(bytes), sum(flows) from nflows where ts >= ? group by dst order by 2 desc limit 3000", (cut,)).fetchall()
    return [r for r in rows if R.classify(r[0])[0] == "internet"][:limit]

def top_services(c, hours=24, limit=15):
    cut = int(time.time()) - hours * 3600
    rows = c.execute("select proto, dport, sum(bytes), sum(flows) from nflows where ts >= ? and dport != '' and cast(dport as int) < 49152 "
                     "group by proto, dport order by 3 desc limit ?", (cut, limit)).fetchall()
    return rows

def router_commands(server_ip, port, version="9", lan_iface="all"):
    ver = {"9": "9", "ipfix": "ipfix", "5": "5"}.get(version, "9")
    return "\n".join([
        "# Review before applying. MikroTik Intelligence never runs these.",
        "# interfaces: use the LAN bridge or VLAN interfaces so flows show the private (not the translated) addresses",
        f"/ip traffic-flow set enabled=yes interfaces={lan_iface} cache-entries=16k active-flow-timeout=1m inactive-flow-timeout=15s",
        f"/ip traffic-flow target add dst-address={server_ip} port={port} version={ver}",
    ])
