"""Background collector: reads the router's connection table on a schedule and stores a compact summary."""
import threading, time
from librouteros.query import Key
import anomalies, datasets, devices, guard, logwatch, mt, notify, ruleuse, store
from rules import classify, is_lan

MAX_ROWS = 20000                      # flows kept per snapshot (busiest first)
STATE = {"ts": None, "rows": 0, "ms": 0, "err": None, "an": None, "log": None, "rules": None}
DETECT_EVERY = 900                    # seconds between unusual-behaviour checks
_last = {"detect": 0.0, "thin": 0.0, "dev": 0.0, "data": 0.0, "rules": 0.0, "bans": 0.0}
_stop = threading.Event()

def _split(addr):
    ip, sep, port = addr.rpartition(":")
    return (ip, port) if sep else (addr, "")

_prev = {"keys": None}                # connections to guarded services seen in the previous snapshot

def snapshot(routers=frozenset()):
    a = mt.api()
    keys = (Key("src-address"), Key("dst-address"), Key("protocol"), Key("tcp-state"), Key("reply-src-address"))
    agg, nat, cur, new = {}, {}, set(), {}
    for c in a.path("ip", "firewall", "connection").select(*keys):
        src, _ = _split(c.get("src-address", ""))
        dst, dport = _split(c.get("dst-address", ""))
        if not src or not dst:
            continue
        v = agg.setdefault((src, dst, dport, c.get("protocol", "")), [0, 0, 0])
        v[0] += 1
        if c.get("tcp-state") in ("syn-sent", "syn-received"):
            v[1] += 1
        proto = c.get("protocol", "")
        rip, rport = _split(c.get("reply-src-address", ""))
        fwd = is_lan(rip) and not is_lan(dst)                   # port forward (dst-nat): public address and port lead to an internal host
        if is_lan(rip):
            v[2] = 1
            if fwd:
                nat[(dst, dport, proto)] = (rip, rport)
        # a guarded service is recognised by the port the server really uses (after dst-nat); the public port only for custom services
        if fwd:
            sid, which = guard.service_for_forward(proto, rport, dport)
            target = (rip, rport) if which == "internal" else (dst, dport) if which == "public" else None
        else:
            target = (dst, dport) if dport.isdigit() and (proto, int(dport)) in guard.PORTS else None
        if target:
            svc = guard.BY_ID.get(guard.service_of(proto, target[1]))
            if svc and svc.get("router_only") and target[0] not in routers:
                target = None                                # for example port 443 to anything but the router itself is web, not an SSTP VPN
            elif routers and classify(target[0])[0] == "internet" and target[0] not in routers:
                target = None                                # a connection out to a service on the Internet is not an attack on ours
        if target:
            k = (c.get("src-address"), c.get("dst-address"), proto)           # count connections that did not exist at the previous snapshot
            cur.add(k)
            if _prev["keys"] is not None and k not in _prev["keys"]:
                new[(src,) + target + (proto,)] = new.get((src,) + target + (proto,), 0) + 1
    top = sorted(agg.items(), key=lambda kv: -kv[1][0])[:MAX_ROWS]
    _prev["keys"] = cur
    return [k + tuple(v) for k, v in top], nat, [k + (n,) for k, n in new.items()]

def _loop():
    while not _stop.is_set():
        c = store.conn()
        try:
            s = store.settings(c)
        finally:
            c.close()
        wait = max(10, int(s["interval"]))
        if not mt.load():
            wait = 5                                  # router not configured yet
        elif s["enabled"] == "1":
            t0 = time.time()
            try:
                host = (mt.load() or {}).get("host", "")
                rows, nat, attempts = snapshot(frozenset(devices.router_ips() | ({host} if host else set())))
                c = store.conn()
                try:
                    store.add_snapshot(c, int(t0), rows)
                    store.save_nat(c, nat)
                    store.add_attempts(c, int(t0), attempts)
                    store.prune(c, s["retention_h"])
                    if time.time() - _last["thin"] >= 3600:
                        _last["thin"] = time.time()
                        store.thin(c, s["retention_h"])
                    c.commit()
                finally:
                    c.close()
                STATE.update(ts=int(t0), rows=len(rows), ms=int((time.time() - t0) * 1000), err=None)
                c = store.conn()
                try:                                                     # failed logins from the router log
                    own, known = logwatch.context(c, (mt.load() or {}).get("host", ""))
                    STATE["log"] = {"ts": int(t0), "err": None, **logwatch.poll(c, mt.api(), own, known)}
                except Exception as e:
                    STATE["log"] = {"ts": int(t0), "n": 0, "err": f"{type(e).__name__}: {e}"}
                finally:
                    c.close()
                if time.time() - _last["dev"] >= 300:
                    _last["dev"] = time.time()
                    c = store.conn()
                    try:
                        ra = mt.api()
                        STATE["dev"] = {"ts": int(time.time()), "n": devices.refresh(c, ra)}
                        for fn in (lambda: devices.save_router(c, mt.interface_addresses(ra)), lambda: guard.save_detected(c, mt.router_services(ra))):
                            try:
                                fn()
                            except Exception as e2:
                                STATE["dev"]["err2"] = f"{type(e2).__name__}: {e2}"
                    except Exception as e:
                        STATE["dev"] = {"ts": int(time.time()), "n": 0, "err": f"{type(e).__name__}: {e}"}
                    finally:
                        c.close()
                if time.time() - _last["data"] >= 600:
                    _last["data"] = time.time()
                    datasets.ensure_async()
                if time.time() - _last["detect"] >= DETECT_EVERY:
                    _last["detect"] = time.time()
                    c = store.conn()
                    try:
                        new, info = anomalies.detect(c)
                        STATE["an"] = {"ts": int(time.time()), "new": len(new), "ready": info["ready"]}
                    except Exception as e:
                        STATE["an"] = {"ts": int(time.time()), "new": 0, "ready": False, "err": str(e)}
                    finally:
                        c.close()
                if time.time() - _last["bans"] >= 60 and notify.active() and notify.load()["bans"]:
                    _last["bans"] = time.time()                           # announce new bans on the router's ban lists
                    c = store.conn()
                    try:
                        STATE["bans"] = {"ts": int(time.time()), "new": notify.check_bans(c, mt.api()), "err": None}
                    except Exception as e:
                        STATE["bans"] = {"ts": int(time.time()), "new": 0, "err": f"{type(e).__name__}: {e}"}
                    finally:
                        c.close()
                if time.time() - _last["rules"] >= ruleuse.INTERVAL:
                    _last["rules"] = time.time()
                    try:
                        a = mt.api()
                        rows = ruleuse.collect(a)
                        c = store.conn()
                        try:
                            store.add_rule_stats(c, int(time.time()), rows)
                            c.commit()
                        finally:
                            c.close()
                        STATE["rules"] = {"ts": int(time.time()), "n": len(rows), "err": None}
                    except Exception as e:
                        STATE["rules"] = {"ts": int(time.time()), "n": 0, "err": f"{type(e).__name__}: {e}"}
            except Exception as e:
                STATE["err"] = f"{type(e).__name__}: {e}"
        _stop.wait(wait)

def start():
    store.init()
    c = store.conn()
    try:
        guard.reload(c)                      # custom ports for attack protection
    finally:
        c.close()
    _stop.clear()
    threading.Thread(target=_loop, daemon=True, name="collector").start()

def stop():
    _stop.set()
