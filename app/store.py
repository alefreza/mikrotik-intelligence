"""SQLite storage for the traffic history: one row per (snapshot, src, dst, port, proto)."""
import os, sqlite3, time

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.getenv("DB", os.path.join(HERE, "..", "mkint.db"))
DEFAULTS = {"enabled": "1", "interval": "60", "retention_h": "24",
            "an_enabled": "1", "an_days": "7", "an_recent_h": "1", "an_min_days": "2", "an_sens": "medium", "data_mode": "online",
            "an_weekend": "sat_sun",                     # which days count as the weekend when learning what is normal
            "nf_enabled": "0", "nf_port": "2055", "nf_allow": ""}   # NetFlow / IPFIX receiver

def conn():
    c = sqlite3.connect(PATH, timeout=30)
    c.execute("pragma journal_mode=wal")
    return c

def init():
    c = conn()
    c.executescript("""
    create table if not exists flows(ts int, src text, dst text, dport text, proto text, n int, half int, fwd int);
    create index if not exists flows_ts on flows(ts);
    create table if not exists kv(k text primary key, v text);
    create table if not exists anomalies(id integer primary key autoincrement, ts int, ip text, kind text, severity text,
        detail text, evidence text, key text unique, status text default 'new');
    create table if not exists devices(mac text primary key, ip text, hostname text default '', vendor text default '', label text default '',
        grp text default '', source text, first_seen int, last_seen int);
    create table if not exists groups(name text primary key, descr text default '', ips text default '', cidrs text default '',
        name_has text default '', vendor_has text default '', list_name text default '');
    create table if not exists policies(id integer primary key autoincrement, pos int, name text, src text, dst text, services text,
        action text, enabled int default 1, descr text default '');
    create table if not exists portfwd(dst text, dport text, proto text, rdst text, rport text, last int, primary key(dst, dport, proto));
    create table if not exists attempts(ts int, src text, dst text, dport text, proto text, new int);
    create index if not exists attempts_ts on attempts(ts);
    create table if not exists loginfail(ts int, src text, svc text, n int, conf text);
    create index if not exists loginfail_ts on loginfail(ts);
    create table if not exists an_ignore(ip text, kind text, detail text, unique(ip, kind, detail));
    create table if not exists rule_stats(
        ts int, kind text, rkey text, chain text, action text, proto text,
        src text, dst text, sport text, dport text, comment text, disabled int,
        packets int, bytes int);
    create index if not exists rule_stats_ts on rule_stats(ts);
    create index if not exists rule_stats_key on rule_stats(rkey, ts);
    create table if not exists notified(key text primary key, ts int);
    create table if not exists notify_log(ts int, channel text, event text, ok int, detail text);
    create index if not exists notify_log_ts on notify_log(ts);
    -- NetFlow / IPFIX: detail in 5-minute buckets, per-device totals per hour, and "first seen" records for new-port / new-peer detection
    create table if not exists nflows(ts int, src text, dst text, dport text, proto text, bytes int, pkts int, flows int);
    create index if not exists nflows_ts on nflows(ts);
    create table if not exists nhourly(ip text, hr int, out_b int, in_b int, out_f int, in_f int, primary key(ip, hr));
    create index if not exists nhourly_hr on nhourly(hr);
    create table if not exists nseen(kind text, src text, a text, first int, last int, primary key(kind, src, a));
    create index if not exists nseen_last on nseen(last);""")
    c.commit(); c.close()

def settings(c):
    got = dict(c.execute("select k, v from kv"))
    return {k: got.get(k, d) for k, d in DEFAULTS.items()}

def get(c, k, default=None):
    r = c.execute("select v from kv where k=?", (k,)).fetchone()
    return r[0] if r else default

def put(c, k, v):
    c.execute("insert into kv values(?,?) on conflict(k) do update set v=excluded.v", (k, str(v)))

def add_snapshot(c, ts, rows):
    c.executemany("insert into flows values(?,?,?,?,?,?,?,?)", [(ts,) + tuple(r) for r in rows])

def keep_hours(c, retention_h):
    """How long rows are kept in total: the chosen retention, or longer when unusual-behaviour detection needs its baseline."""
    s = settings(c)
    need = int(s["an_days"]) * 24 + int(s["an_recent_h"]) if s["an_enabled"] == "1" else 0
    return max(int(retention_h), need)

def prune(c, retention_h):
    cut = int(time.time()) - keep_hours(c, retention_h) * 3600
    c.execute("delete from flows where ts < ?", (cut,))
    c.execute("delete from attempts where ts < ?", (cut,))
    c.execute("delete from loginfail where ts < ?", (cut,))
    c.execute("delete from notify_log where ts < ?", (int(time.time()) - 14 * 86400,))
    c.execute("delete from notified where ts < ?", (int(time.time()) - 3 * 86400,))
    c.execute("delete from nflows where ts < ?", (int(time.time()) - int(retention_h) * 3600,))
    c.execute("delete from nhourly where hr < ?", (cut // 3600,))
    c.execute("delete from nseen where last < ?", (cut,))
    # Rule-usage history is kept longer (14 days) so quiet hours can be seen across weeks
    rule_cut = int(time.time()) - 14 * 86400
    c.execute("delete from rule_stats where ts < ?", (rule_cut,))

def thin(c, retention_h):
    """Rows older than the chosen retention are only needed as baseline: keep one snapshot per hour of them."""
    cut = int(time.time()) - int(retention_h) * 3600
    if keep_hours(c, retention_h) > int(retention_h):
        c.execute("delete from flows where ts < ? and ts not in (select min(ts) from flows where ts < ? group by ts / 3600)", (cut, cut))

def add_attempts(c, ts, rows):
    c.executemany("insert into attempts values(?,?,?,?,?,?)", [(ts,) + tuple(r) for r in rows])

def add_loginfail(c, ts, rows):
    c.executemany("insert into loginfail values(?,?,?,?,?)", [(ts,) + tuple(r) for r in rows])

def save_nat(c, nat):
    """Remember which internal host and port each port-forwarded public address and port leads to."""
    now = int(time.time())
    c.executemany("insert into portfwd values(?,?,?,?,?,?) on conflict(dst, dport, proto) do update set rdst=excluded.rdst, rport=excluded.rport, last=excluded.last",
                  [(d, p, pr, rd, rp, now) for (d, p, pr), (rd, rp) in nat.items()])

def clear(c):
    c.execute("delete from flows")

def snapshots(c, since):
    return c.execute("select count(*) from (select distinct ts from flows where ts >= ?)", (since,)).fetchone()[0]

def overview(c):
    rows = c.execute("select count(*) from flows").fetchone()[0]
    snaps, oldest = c.execute("select count(*), min(ts) from (select distinct ts from flows)").fetchone()
    size = os.path.getsize(PATH) / 1e6 if os.path.exists(PATH) else 0
    return {"rows": rows, "snapshots": snaps, "oldest": oldest, "size_mb": round(size, 1)}

def top(c, since, view, limit=3000):
    q = {"destinations": "select dst, dport, proto, sum(n), count(distinct ts), count(distinct src), max(ts) from flows "
                         "where ts >= ? group by dst, dport, proto order by 4 desc limit ?",
         "flows": "select src, dst, dport, proto, sum(n), count(*), max(ts), max(fwd) from flows "
                  "where ts >= ? group by src, dst, dport, proto order by 5 desc limit ?",
         "sources": "select src, sum(n), count(distinct ts), count(distinct dst || ':' || dport), max(ts) from flows "
                    "where ts >= ? group by src order by 2 desc limit ?"}[view]
    return c.execute(q, (since, limit)).fetchall()

def dst_totals(c, since):
    return c.execute("select dst, sum(n) from flows where ts >= ? group by dst", (since,)).fetchall()

def src_stats(c, since, exposed):
    """Per source address over the window: distinct targets, peak simultaneous connections, peak half-open, peaks per sensitive port."""
    per = {}
    def p(ip):
        return per.setdefault(ip, {"targets": 0, "conns": 0, "half": 0, "hot": {}, "fwd": False})
    for ip, t, f in c.execute("select src, count(distinct dst || ':' || dport), max(fwd) from flows where ts >= ? group by src", (since,)):
        p(ip).update(targets=t, fwd=bool(f))
    for ip, cc, h in c.execute("select src, max(cn), max(h) from (select ts, src, sum(n) cn, sum(half) h from flows "
                               "where ts >= ? group by ts, src) group by src", (since,)):
        p(ip).update(conns=cc, half=h)
    ports = sorted(exposed)
    q = ",".join("?" * len(ports))
    for ip, port, v in c.execute(f"select src, dport, max(cn) from (select ts, src, dport, sum(n) cn from flows "
                                 f"where ts >= ? and dport in ({q}) group by ts, src, dport) group by src, dport", (since, *ports)):
        p(ip)["hot"][port] = v
    return per

def add_rule_stats(c, ts, rows):
    """rows: list of (kind, rkey, chain, action, proto, src, dst, sport, dport, comment, disabled, packets, bytes)."""
    c.executemany(
        "insert into rule_stats values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(ts,) + tuple(r) for r in rows],
    )

def rule_stat_times(c, since):
    return [r[0] for r in c.execute("select distinct ts from rule_stats where ts >= ? order by ts", (since,))]

def rule_stat_rows(c, since):
    return c.execute(
        "select ts, kind, rkey, chain, action, proto, src, dst, sport, dport, comment, disabled, packets, bytes "
        "from rule_stats where ts >= ? order by ts, kind, chain",
        (since,),
    ).fetchall()
