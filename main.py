import datetime, ipaddress, os, re, secrets, sqlite3, time
from fastapi import FastAPI, Request, Depends, Form, HTTPException, File, UploadFile
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
import mt, rules as R, suggest as S, policy, sources, anomalies, collector, store, datasets, categories, devices, flowmap, geo, incidents, intel, oui
import appmap, compliance, enforce, exclusions, guard, logwatch, netflow, notify, ruleuse, secgroups
import accounts as AC
from contextlib import asynccontextmanager
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
@asynccontextmanager
async def lifespan(app):
    collector.start()
    netflow.start()
    AC.announce()
    yield
    netflow.stop()
    collector.stop()

app = FastAPI(lifespan=lifespan)
T = Jinja2Templates(directory=os.path.join(HERE, "templates"))
def ago(ts):
    if not ts:
        return "never"
    d = int(time.time()) - int(ts)
    return f"{d}s ago" if d < 90 else f"{d // 60} min ago" if d < 5400 else f"{d // 3600} h ago" if d < 172800 else f"{d // 86400} d ago"

T.env.filters["ago"] = ago
T.env.filters["fp"] = mt.fmt_fp
T.env.filters["hb"] = lambda n: netflow._hb(int(n or 0))
T.env.globals["tls_labels"] = mt.TLS_LABELS
T.env.filters["dt"] = lambda ts: datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M")

def chrome(req):
    cfg = mt.load() or {}
    c = store.conn()
    try:
        s = store.settings(c)
    finally:
        c.close()
    st = collector.STATE
    col = (("Collector stopped", "off") if s["enabled"] != "1" else ("Collector error", "bad") if st.get("err")
           else (f"Collecting · {ago(st['ts'])}", "ok") if st.get("ts") else ("Collector starting", "warn"))
    router = (f"{cfg['host']}:{cfg['port']}" + (f" · v{cfg['version']}" if cfg.get("version") else "")) if cfg else None
    return {"router": router, "col": col, "user": AC.read_token(req.cookies.get(AC.COOKIE, "")) or ""}

T.env.globals["chrome"] = chrome
def donut(parts):
    """CSS conic-gradient for a donut chart from (percent, css variable) pairs."""
    out, acc = [], 0
    for pct, var in parts:
        out.append(f"var({var}) {acc}% {acc + pct}%")
        acc += pct
    if acc < 100:
        out.append(f"var(--line) {acc}% 100%")
    return "conic-gradient(" + ", ".join(out) + ")"

def _excl():
    c = store.conn()
    try:
        return exclusions.checker(c)
    finally:
        c.close()

def _router_ip():
    """All of this router's own addresses (read from its interfaces) plus the one the app connects to."""
    host = (mt.load() or {}).get("host", "")
    return frozenset(devices.router_ips() | ({host} if host else set()))

def _parts(t):
    """East-west / outbound / inbound / other shares from per-class connection totals."""
    raw = [("East-West", sum(v for k, v in t.items() if k.startswith("ew_")), "--act", "ew"), ("Outbound", t.get("ns_out", 0), "--c2", "ns_out"),
           ("Inbound", t.get("ns_in_router", 0) + t.get("ns_in_lan", 0), "--c4", "ns_in"), ("Other", t.get("other", 0), "--mut", "other")]
    tot = sum(r[1] for r in raw)
    return [{"name": n, "n": v, "pct": round(v * 100 / tot) if tot else 0, "var": var, "key": key} for n, v, var, key in raw]

T.env.globals.update(dev=devices.name, cc=geo.country, flag=geo.flag, listed=intel.listed, donut=donut)
db = sqlite3.connect(os.getenv("DB", os.path.join(HERE, "..", "mkint.db")), check_same_thread=False)
db.execute("create table if not exists audit(ts int, who text, action text, detail text)")

def auth(req: Request):
    if not AC.configured():
        raise HTTPException(303, headers={"Location": "/first-run"})
    user = AC.read_token(req.cookies.get(AC.COOKIE, ""))
    if not user:
        nxt = req.url.path if req.method == "GET" else "/"
        raise HTTPException(303, headers={"Location": "/login?next=" + quote(nxt)})
    return user

def ready(user: str = Depends(auth)):
    if not mt.load():                      # first run: ask for router details
        raise HTTPException(303, headers={"Location": "/setup"})
    return user

def log(who, action, detail):
    db.execute("insert into audit values(?,?,?,?)", (int(time.time()), who, action, detail)); db.commit()

def page(req, name, **ctx):
    return T.TemplateResponse(req, name, ctx)

@app.exception_handler(Exception)
async def failure(req: Request, exc: Exception):
    cfg = mt.load()
    diag = mt.diagnose(exc, cfg) if cfg else None
    if diag and diag["kind"] == "other":
        diag = None
    return T.TemplateResponse(req, "error.html", {"msg": f"{type(exc).__name__}: {exc}", "diag": diag}, status_code=502)

# ---------- setup ----------


def _api_security_recommendation(cfg, proposed_port=18728):
    """Build review-only RouterOS commands; never execute them from this page."""
    host = (cfg or {}).get("host", "")
    current_port = int((cfg or {}).get("port") or 8728)
    encrypted = mt.tls_mode(cfg) != "plain"
    svc = "api-ssl" if encrypted else "api"
    try:
        server_ip = mt.local_ip(host, current_port)
        ip = ipaddress.ip_address(server_ip)
        if ip.version != 4:
            raise ValueError("Only IPv4 source addresses are supported in this recommendation.")
    except Exception as e:
        return {"server_ip": None, "current_port": current_port, "proposed_port": proposed_port,
                "commands": "", "error": str(e), "ack": (cfg or {}).get("api_security_ack")}
    try:
        proposed_port = int(proposed_port)
        if not 1 <= proposed_port <= 65535:
            raise ValueError("The proposed API port must be between 1 and 65535.")
        if proposed_port == current_port:
            raise ValueError("Choose a port different from the current API connection port.")
    except Exception as e:
        return {"server_ip": str(ip), "current_port": current_port, "proposed_port": proposed_port,
                "commands": "", "error": str(e), "ack": (cfg or {}).get("api_security_ack")}
    source = f"{ip}/32"
    commands = "\n".join([
        "# Review these commands before applying. They are NOT run by MikroTik Intelligence.",
        f'/ip service set [find where name="{svc}"] port={proposed_port} address={source}',
        '/ip firewall address-list add list=MKINT-API-ALLOWED address=' + source + ' comment="MikroTik Intelligence API source"',
        f'/ip firewall filter add chain=input action=drop protocol=tcp dst-port={proposed_port} src-address-list=!MKINT-API-ALLOWED comment="Drop API from other sources" place-before=0',
        f'/ip firewall filter add chain=input action=accept protocol=tcp dst-port={proposed_port} src-address-list=MKINT-API-ALLOWED comment="Allow API from MikroTik Intelligence" place-before=0',
    ])
    ssl_commands = ""
    if encrypted:
        commands += '\n# The unencrypted API is no longer needed: switch it off\n/ip service set [find where name="api"] disabled=yes'
    else:
        ssl_commands = "\n".join([mt.cert_commands(host), f'/ip service set [find where name="api-ssl"] port=8729 address={source}',
                                  "# Then choose an API-SSL option under Router connection above and press Test connection and save.",
                                  "# Once it connects, the unencrypted API can be switched off:",
                                  '/ip service set [find where name="api"] disabled=yes'])
    return {"server_ip": str(ip), "current_port": current_port, "proposed_port": proposed_port, "encrypted": encrypted,
            "commands": commands, "ssl_commands": ssl_commands, "error": None, "ack": (cfg or {}).get("api_security_ack")}

@app.get("/setup")
def setup_form(req: Request, who=Depends(auth)):
    cfg = mt.load() or {}
    security = _api_security_recommendation(cfg) if cfg.get("host") else None
    return page(req, "setup.html", cfg=cfg, msg=None, err=None, security=security)

@app.post("/setup")
def setup_save(req: Request, version: str = Form(...), host: str = Form(...), port: int = Form(8728),
               user: str = Form(...), password: str = Form(""), wuser: str = Form(""),
               wpassword: str = Form(""), transport: str = Form("plain"), fingerprint: str = Form(""), who=Depends(auth)):
    old = mt.load() or {}
    user, wuser = user.strip(), wuser.strip()
    mode = transport if transport in mt.TLS_MODES else "plain"
    cfg = {"version": version, "host": host.strip(), "port": port, "user": user,
           "tls": mode, "tls_fp": mt.norm_fp(fingerprint) if mode == "pin" else "",
           "password": password or (old.get("password", "") if old.get("user") == user else ""),
           "wuser": wuser,
           "wpassword": wpassword or (old.get("wpassword", "") if old.get("wuser") == wuser else "")}
    # A new router needs a fresh review; the same router keeps its acknowledgement.
    if old.get("api_security_ack") and (old.get("host"), old.get("port")) == (cfg["host"], port):
        cfg["api_security_ack"] = old["api_security_ack"]
    if mode == "pin" and not cfg["tls_fp"]:
        # First contact: show the fingerprint the router presents and let the person compare it before anything is saved.
        try:
            cfg["tls_fp"] = mt.fetch_fingerprint(cfg["host"], port)
        except Exception as e:
            return page(req, "setup.html", cfg=cfg, msg=None, err=f"Could not read the router's certificate: {e}", diag=mt.diagnose(e, cfg))
        return page(req, "setup.html", cfg=cfg, msg=None, fp_confirm=True, need_password=not cfg["password"], security=None,
                    err="Check the fingerprint below against the router (/certificate print detail) and press the button again to trust it. Nothing has been saved yet.")
    info = None
    for write in ((False, True) if wuser else (False,)):
        try:
            r = mt.resource(mt.api(write=write, cfg=cfg))
            info = info or r
        except Exception as e:
            who_ = "rule-writing" if write else "main"
            return page(req, "setup.html", cfg=cfg, msg=None, err=f"Could not connect with the {who_} account: {e}",
                        diag=mt.diagnose(e, cfg, write=write))
    can, why = mt.probe_write(mt.api(write=True, cfg=cfg))
    cfg["can_write"] = can
    mt.save(cfg)
    log(who, "setup", f"{cfg['host']}:{port} user={user} write={can}")
    det = str(info.get("version", ""))
    notes, diag = [], None
    if det and not det.startswith(version):
        notes.append("The router reports a different major version than the one you selected.")
    if can is False:
        notes.append("Connected, but this account cannot add rules or address lists. Fill in the separate rule-writing account below, or give the user the write policy (commands below).")
        diag = mt.diagnose(Exception("not enough permissions (9)"), cfg, write=True)
    elif can is None:
        notes.append(f"Connected, but write access could not be verified: {why}")
    security = _api_security_recommendation(cfg)
    return page(req, "setup.html", cfg=cfg, err=" ".join(notes) or None, diag=diag, security=security,
                msg=f"Connected to RouterOS {det} ({info.get('board-name', '')}). Settings saved."
                    + (" Rule writing is allowed." if can else ""))

@app.post("/setup/security-recommendation")
def setup_security_recommendation(req: Request, proposed_port: int = Form(18728), who=Depends(auth)):
    cfg = mt.load() or {}
    if not cfg.get("host"):
        return page(req, "setup.html", cfg=cfg, msg=None, err="Save and test the router connection before generating security recommendations.", security=None)
    security = _api_security_recommendation(cfg, proposed_port)
    err = security.get("error")
    return page(req, "setup.html", cfg=cfg, msg=None, err=err, security=security)

@app.post("/setup/security-ack")
def setup_security_ack(req: Request, understood: str = Form(""), who=Depends(auth)):
    """Record that an administrator has read the API hardening recommendation (self-attestation, audit-logged)."""
    cfg = mt.load() or {}
    if not cfg.get("host"):
        return page(req, "setup.html", cfg=cfg, msg=None, err="Save and test the router connection first.", security=None)
    if understood == "1":
        cfg["api_security_ack"] = {"by": str(who), "ts": int(time.time())}
        msg = "Recorded: the API security recommendation was reviewed."
    else:
        cfg.pop("api_security_ack", None)
        msg = "Acknowledgement removed."
    mt.save(cfg)
    log(who, "api-security-ack", f"{cfg['host']}:{cfg.get('port')} acknowledged={understood == '1'}")
    return page(req, "setup.html", cfg=cfg, msg=msg, err=None, security=_api_security_recommendation(cfg))

@app.post("/setup/writer")
def setup_writer(req: Request, wuser: str = Form(...), wpassword: str = Form(...), back: str = Form("/"), user=Depends(ready)):
    cfg = {**(mt.load() or {}), "wuser": wuser.strip(), "wpassword": wpassword}
    back = _safe(back)
    try:
        mt.resource(mt.api(write=True, cfg=cfg))
        can, why = mt.probe_write(mt.api(write=True, cfg=cfg))
    except Exception as e:
        return page(req, "write_failed.html", err=f"Could not connect with that account: {e}", writer=True, back=back,
                    diag=mt.diagnose(e, cfg, write=True), commands="")
    if not can:
        return page(req, "write_failed.html", err=f"That account cannot add rules: {why}", writer=True, back=back,
                    diag=mt.diagnose(Exception("not enough permissions (9)"), cfg, write=True), commands="")
    cfg["can_write"] = True
    mt.save(cfg)
    log(user, "setup-writer", f"user={cfg['wuser']}")
    return RedirectResponse(back, 303)

# ---------- dashboard ----------
_dash = {"t": 0.0, "v": None}

def _insights(rows):
    if _dash["v"] and time.time() - _dash["t"] < 120:
        return _dash["v"]
    since = int(time.time()) - 24 * 3600
    c = store.conn()
    try:
        s, ov, snaps = store.settings(c), store.overview(c), store.snapshots(c, since)
        tops, totals = store.top(c, since, "destinations", 8), store.dst_totals(c, since)
        sugg = len(S.judge(store.src_stats(c, since, S.EXPOSED), rows)) if snaps else 0
        pol = sum(len(policy.recommend(c, since, sc, 24, snaps)[0]) for sc in ("east-west", "outbound")) if snaps else 0
        anom = anomalies.new_count(c)
        inc = incidents.count_open(c, since - 29 * 86400)
        cmp = compliance.analyze_cached(c, since, _router_ip())
        att = guard.attempts(c, since)
        flow = _parts(categories.analyze(c, since, _router_ip(), limit=0)["totals"])
        try:
            thr = len(intel.matches(c, since))
        except Exception:
            thr = 0
        ndev = c.execute("select count(*) from devices").fetchone()[0]
    finally:
        c.close()
    share = {"lan": 0, "internet": 0, "other": 0}
    for dst, n in totals:
        share[R.classify(dst)[0]] += n or 0
    tot = sum(share.values())
    v = {"s": s, "ov": ov, "snaps": snaps, "sugg": sugg, "pol": pol, "anom": anom, "inc": inc, "guard": {"off": sum(1 for r in att if r["attempts"] >= guard.threshold(r["id"], 1)), "on": sum(1 for v in guard.status(rows).values() if v["on"])}, "cmp": {"score": cmp["score"], "viol": cmp["totals"].get("violation", 0), "policies": cmp["policies"]}, "thr": thr, "ndev": ndev, "flow": flow,
         "pct": {k: round(x * 100 / tot) for k, x in share.items()} if tot else {},
         "tops": [dict(dst=t[0], port=t[1], proto=t[2], where=R.classify(t[0])[1], conns=t[3]) for t in tops]}
    _dash.update(t=time.time(), v=v)
    return v

@app.get("/")
def dashboard(req: Request, user=Depends(ready)):
    d, rows = {"errors": [], "res": None, "track": None, "mem": None, "cpu": None}, []
    try:
        a = mt.api()
        d["res"], d["track"], rows = mt.resource(a), S.tracking(a), mt.filter_rules(a)
    except Exception as e:
        d["errors"].append(f"{type(e).__name__}: {e}")
    if d["res"]:
        tm, fm = int(d["res"].get("total-memory") or 0), int(d["res"].get("free-memory") or 0)
        d["mem"] = round(100 - fm * 100 / tm) if tm else None
        d["cpu"] = d["res"].get("cpu-load")
    mk = [x for x in rows if str(x.get("comment", "")).startswith(R.TAG)]
    d["rules"] = {"total": len(rows), "managed": len(mk), "pending": sum(1 for x in mk if R.is_on(x.get("disabled")))}
    return page(req, "dashboard.html", d=d, i=_insights(rows), col=collector.STATE, can_write=(mt.load() or {}).get("can_write"))

# ---------- pages ----------
@app.get("/services")
def services(req: Request, user=Depends(ready)):
    found = R.detect(mt.connections(mt.api()))
    return page(req, "services.html", found=found, profiles=R.PROFILES)

@app.get("/traffic")
def traffic(req: Request, user=Depends(ready)):
    conns = mt.connections(mt.api())
    return page(req, "traffic.html", total=len(conns), rows=R.overview(conns))

@app.get("/rules")
def all_rules(req: Request, msg: str = "", warn: str = "", user=Depends(ready)):
    return page(req, "rules.html", rows=mt.filter_rules(mt.api()), insert_ids=[], manage=True, tag=R.TAG, msg=msg, warn=warn)

@app.get("/rule-usage")
def rule_usage(req: Request, win: str = "168", kind: str = "all", show: str = "all", user=Depends(ready)):
    """Firewall filter and NAT rules that had little or no hits, and quiet hours of day."""
    hours = {"24": 24, "72": 72, "168": 168, "336": 336, "all": 24 * 30}.get(win, 168)
    since = 0 if win == "all" else int(time.time()) - hours * 3600
    c = store.conn()
    try:
        data = ruleuse.analyze(c, since, kind=kind, show=show)
    finally:
        c.close()
    st = collector.STATE.get("rules") or {}
    wins = [("24", "Last 24 hours"), ("72", "Last 3 days"), ("168", "Last 7 days"),
            ("336", "Last 14 days"), ("all", "All stored (up to 30 days)")]
    kinds = [("all", "Filter + NAT"), ("filter", "Filter only"), ("nat", "NAT only")]
    shows = [("all", "All rules"), ("unused", "Unused only"), ("low", "Unused and low"), ("active", "Active only")]
    return page(req, "rule_usage.html", data=data, win=win, kind=kind, show=show,
                wins=wins, kinds=kinds, shows=shows, st=st, interval=ruleuse.INTERVAL)

def _fail(req, exc, rules=(), entries=(), before=None, back="/rules", extra=""):
    """The router refused a change: explain why and give the RouterOS commands to type instead."""
    cfg = mt.load() or {}
    return page(req, "write_failed.html", err=f"{type(exc).__name__}: {exc}", back=back, writer=True,
                diag=mt.diagnose(exc, cfg, write=True) if cfg else None,
                commands=extra or mt.commands(rules, entries, before))

def _write(a, before, rules, entries, timeout=None):
    """Create address list entries, then the rules (placed before `before`, a rule id or a {chain: id} dict)."""
    lists = {}
    for name, host in entries:
        lists.setdefault(name, []).append(host)
    added = sum(sources.add_list_entries(a, n, hs, timeout) for n, hs in lists.items())
    fw = a.path("ip", "firewall", "filter")
    for r in rules:
        rid = fw.add(**r)
        b = before.get(r["chain"]) if isinstance(before, dict) else before
        if b:
            tuple(a("/ip/firewall/filter/move", numbers=rid, destination=b))
    try:
        problems = sources.verify(a, rules, entries)          # read back what the router really has
    except Exception as e:
        problems = [f"Could not verify on the router: {e}"]
    return added, problems

def _done(rules, entries, added, problems=()):
    msg = f"Added {len(rules)} rule(s) and {added} new address list entr{'y' if added == 1 else 'ies'}, all disabled. Enable them when you are ready."
    if not problems:
        msg += " Checked on the router: the address lists and rules are there" + (" and the rules use the lists." if entries else ".")
    return RedirectResponse("/rules?msg=" + quote(msg) + ("&warn=" + quote(" ".join(problems)) if problems else ""), 303)

def _service_ctx(profile, server, hosts_csv, groups, first, mode, list_name):
    if profile not in R.PROFILES:
        raise HTTPException(404, "Unknown profile")
    try:
        ipaddress.ip_address(server)
        hosts = sources.parse_hosts(hosts_csv)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not hosts:
        raise HTTPException(400, "No client addresses")
    tmpl = R.templates(profile, server, None if first else set(groups))
    return hosts, sources.plan(tmpl, hosts, sources.common_range(hosts), mode, list_name, sources.default_name(profile, server))

def _service_page(req, profile, server, hosts, pl, first, groups, err=None):
    rows = mt.filter_rules(mt.api())
    ins = R.insert_point(rows)
    return page(req, "preview.html", rows=rows, insert_ids=[ins] if ins else [], manage=False, tag=R.TAG, profile=profile,
                title=R.PROFILES[profile]["title"], server=server, hosts=hosts, plan=pl, err=err or pl["error"],
                groups=R.PROFILES[profile]["groups"], chosen=None if first else set(groups),
                commands=mt.commands(pl["rules"], pl["entries"], ins))

@app.post("/preview")
def preview(req: Request, profile: str = Form(...), server: str = Form(...), hosts: str = Form(""),
            groups: list[str] = Form(default=[]), first: str = Form(""), mode: str = Form(""),
            list_name: str = Form(""), user=Depends(ready)):
    hs, pl = _service_ctx(profile, server, hosts, groups, first, mode, list_name)
    return _service_page(req, profile, server, hs, pl, first, groups)

@app.post("/apply")
def apply(req: Request, profile: str = Form(...), server: str = Form(...), hosts: str = Form(""),
          groups: list[str] = Form(default=[]), first: str = Form(""), mode: str = Form(""),
          list_name: str = Form(""), user=Depends(ready)):
    hs, pl = _service_ctx(profile, server, hosts, groups, first, mode, list_name)
    if pl["error"] or not pl["rules"]:
        return _service_page(req, profile, server, hs, pl, first, groups, err=pl["error"] or "Select at least one service group.")
    before = R.insert_point(mt.filter_rules(mt.api()))
    try:
        added, problems = _write(mt.api(write=True), before, pl["rules"], pl["entries"])
    except Exception as e:
        return _fail(req, e, pl["rules"], pl["entries"], before, back="/services")
    log(user, "apply", f"{profile} {server} mode={pl['mode']} rules={len(pl['rules'])}")
    return _done(pl["rules"], pl["entries"], added, problems)

def managed(a, rid):
    for r in mt.filter_rules(a):
        if r[".id"] == rid and str(r.get("comment", "")).startswith(R.TAG):
            return r
    raise HTTPException(404, "Not a rule managed by this tool")

@app.post("/toggle")
def toggle(req: Request, rid: str = Form(...), user=Depends(ready)):
    r = managed(mt.api(), rid)
    new = "no" if R.is_on(r.get("disabled")) else "yes"
    try:
        mt.api(write=True).path("ip", "firewall", "filter").update(**{".id": rid, "disabled": new})
    except Exception as e:
        return _fail(req, e, extra=f"/ip firewall filter {'enable' if new == 'no' else 'disable'} numbers={rid}")
    log(user, "toggle", f"{rid} disabled={new} {r.get('comment')}")
    return RedirectResponse("/rules", 303)

@app.post("/remove")
def remove(req: Request, rid: str = Form(...), user=Depends(ready)):
    r = managed(mt.api(), rid)
    try:
        mt.api(write=True).path("ip", "firewall", "filter").remove(rid)
    except Exception as e:
        return _fail(req, e, extra=f"/ip firewall filter remove numbers={rid}")
    log(user, "remove", f"{rid} {r.get('comment')}")
    return RedirectResponse("/rules", 303)

# ---------- suggestions ----------
WINDOWS = [("live", "Now (current table)"), ("1", "Last hour"), ("6", "Last 6 hours"),
           ("24", "Last 24 hours"), ("168", "Last 7 days"), ("all", "All stored history")]

def _win(win):
    return win if win in dict(WINDOWS) else "all"

def _since(win):
    return 0 if win == "all" else int(time.time()) - int(win) * 3600

def _lookup():
    names = intel.names()
    return (lambda ip: intel.lookup(ip, names)) if names else None

def _items(a, win):
    """Suggestions from stored history when available, otherwise from the live connection table."""
    rows = mt.filter_rules(a)
    if win != "live":
        c = store.conn()
        try:
            snaps = store.snapshots(c, _since(win))
            if snaps:
                stats = store.src_stats(c, _since(win), S.EXPOSED)
                return rows, S.judge(stats, rows, _lookup()), f"{snaps} stored snapshots"
        finally:
            c.close()
    conns = mt.connections(a)
    return rows, S.analyze(conns, rows, _lookup()), f"the current connection table ({len(conns)} connections)"

@app.get("/suggestions")
def suggestions(req: Request, win: str = "all", user=Depends(ready)):
    win, a = _win(win), mt.api()
    rows, items, source = _items(a, win)
    return page(req, "suggestions.html", items=items, source=source, win=win, windows=WINDOWS,
                track=S.tracking(a), labels=S.LABELS, t=S)

@app.post("/suggest/preview")
def suggest_preview(req: Request, ids: list[str] = Form(default=[]), win: str = Form("all"), user=Depends(ready)):
    win = _win(win)
    rows, items, source = _items(mt.api(), win)
    items = [s for s in items if s["id"] in ids]
    points = {ch: S.insert_point(rows, ch) for ch in {c for s in items for c in s["chains"]}}
    return page(req, "suggest_preview.html", rows=rows, items=items, tag=R.TAG, manage=False, win=win,
                insert_ids=[v for v in points.values() if v], missing=sorted(c for c, v in points.items() if not v),
                commands=mt.commands([r for s in items for r in s["rules"]], (), {c: v for c, v in points.items() if v}))

@app.post("/suggest/apply")
def suggest_apply(req: Request, ids: list[str] = Form(default=[]), win: str = Form("all"), user=Depends(ready)):
    win = _win(win)
    rows, items, source = _items(mt.api(), win)
    items = [s for s in items if s["id"] in ids]
    before = {ch: S.insert_point(rows, ch) for ch in {c for s in items for c in s["chains"]}}
    rules = [r for s in items for r in s["rules"]]
    try:
        added, problems = _write(mt.api(write=True), before, rules, [])
    except Exception as e:
        return _fail(req, e, rules, (), before, back=f"/suggestions?win={win}")
    log(user, "suggest-apply", f"ids={ids} rules={len(rules)}")
    return _done(rules, [], added, problems)

# ---------- protocols and ports (profiles) ----------
def show_profiles(req, text=None, msg=None, err=None):
    return page(req, "profiles.html", text=R.current_text() if text is None else text,
                profiles=R.PROFILES, msg=msg, err=err)

@app.get("/profiles")
def profiles_page(req: Request, user=Depends(auth)):
    return show_profiles(req)

@app.post("/profiles/save")
def profiles_save(req: Request, text: str = Form(...), user=Depends(auth)):
    try:
        R.save_text(text)
    except ValueError as e:
        return show_profiles(req, text=text, err=str(e))
    log(user, "profiles-save", f"{len(R.PROFILES)} profiles")
    return show_profiles(req, msg="Saved.")

@app.get("/profiles/export")
def profiles_export(user=Depends(auth)):
    return Response(R.current_text(), media_type="text/yaml; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="mkint-profiles.yaml"'})

@app.post("/profiles/import")
def profiles_import(req: Request, file: UploadFile = File(...), mode: str = Form("replace"), user=Depends(auth)):
    try:
        text = file.file.read(300_000).decode("utf-8")
        (R.merge_text if mode == "merge" else R.save_text)(text)
    except ValueError as e:
        return show_profiles(req, err=f"Import failed: {e}")
    log(user, "profiles-import", f"mode={mode} {len(R.PROFILES)} profiles")
    return show_profiles(req, msg=f"Imported ({'merged with existing' if mode == 'merge' else 'replaced'}).")

@app.post("/profiles/reset")
def profiles_reset(req: Request, user=Depends(auth)):
    R.reset()
    log(user, "profiles-reset", "")
    return show_profiles(req, msg="Default profiles restored.")


# ---------- traffic history ----------
VIEWS = [("destinations", "Most contacted destinations"), ("flows", "Most repeated flows"), ("sources", "Most active sources")]
SCOPES = [("all", "All"), ("lan", "Internal networks"), ("internet", "Internet")]
SHORT = {"lan": "LAN", "internet": "Internet", "other": "Other"}

@app.get("/history")
def history(req: Request, view: str = "destinations", win: str = "all", scope: str = "all",
            msg: str = "", err: str = "", user=Depends(auth)):
    view = view if view in dict(VIEWS) else "destinations"
    scope = scope if scope in dict(SCOPES) else "all"
    win = win if win in dict(WINDOWS) and win != "live" else "all"
    since = _since(win)
    c = store.conn()
    try:
        s, ov, snaps = store.settings(c), store.overview(c), store.snapshots(c, since)
        raw, totals = store.top(c, since, view), store.dst_totals(c, since)
    finally:
        c.close()
    share = {"lan": 0, "internet": 0, "other": 0}
    for dst, n in totals:
        share[R.classify(dst)[0]] += n or 0
    tot = sum(share.values())
    pct = {k: round(v * 100 / tot) for k, v in share.items()} if tot else {}
    rows = []
    for r in raw:
        if view == "destinations":
            g, label = R.classify(r[0])
            x = dict(dst=r[0], port=r[1], proto=r[2], conns=r[3], seen=r[4], peers=r[5], last=r[6], cat=categories.category(r[1], r[2]))
        elif view == "flows":
            g, label = R.classify(r[1])
            x = dict(src=r[0], dst=r[1], port=r[2], proto=r[3], conns=r[4], seen=r[5], last=r[6], cat=categories.category(r[2], r[3]),
                     path=categories.LABEL[categories.classify_flow(r[0], r[1], r[7], _router_ip())])
        else:
            g, label = R.classify(r[0])
            x = dict(src=r[0], conns=r[1], seen=r[2], targets=r[3], last=r[4])
        if scope == "all" or g == scope:
            rows.append({**x, "where": label})
    h = int(s["retention_h"])
    return page(req, "history.html", s=s, ov=ov, st=collector.STATE, snaps=snaps, rows=rows[:50], view=view, win=win,
                scope=scope, views=VIEWS, scopes=SCOPES, windows=[w for w in WINDOWS if w[0] != "live"], pct=pct,
                ret_val=h // 24 if h % 24 == 0 and h >= 24 else h, ret_unit="days" if h % 24 == 0 and h >= 24 else "hours",
                msg=msg, err=err)

@app.post("/history/settings")
def history_settings(enabled: str = Form(""), interval: int = Form(60), retention_value: int = Form(24),
                     retention_unit: str = Form("hours"), user=Depends(auth)):
    hours = retention_value * (24 if retention_unit == "days" else 1)
    if not (10 <= interval <= 3600 and 1 <= hours <= 24 * 90):
        return RedirectResponse("/history?err=" + quote("Interval must be 10 to 3600 seconds and retention 1 hour to 90 days."), 303)
    c = store.conn()
    try:
        store.put(c, "enabled", "1" if enabled else "0")
        store.put(c, "interval", interval)
        store.put(c, "retention_h", hours)
        store.prune(c, hours)
        c.commit()
    finally:
        c.close()
    log(user, "history-settings", f"enabled={bool(enabled)} every={interval}s keep={hours}h")
    return RedirectResponse("/history?msg=" + quote("Settings saved."), 303)

@app.post("/history/clear")
def history_clear(user=Depends(auth)):
    c = store.conn()
    try:
        store.clear(c); c.commit()
    finally:
        c.close()
    log(user, "history-clear", "")
    return RedirectResponse("/history?msg=" + quote("History cleared."), 303)


# ---------- policy recommendations ----------
POLICY_SCOPES = [("east-west", "East-West: internal to internal"), ("outbound", "North-South: internal to Internet (outbound)")]
PREFIXES = [("0", "All clients together"), ("g", "By device group"), ("24", "Split by /24 network"), ("16", "Split by /16 network")]

def _pp(win, scope, prefix):
    return (win if win in dict(WINDOWS) and win != "live" else "all",
            scope if scope in dict(POLICY_SCOPES) else "east-west",
            prefix if prefix in dict(PREFIXES) else "0")

def _policy(win, scope, prefix):
    c = store.conn()
    try:
        snaps = store.snapshots(c, _since(win))
        items, cmap = policy.recommend(c, _since(win), scope, -1 if prefix == "g" else int(prefix), snaps)
        return snaps, items, cmap
    finally:
        c.close()

@app.get("/recommend")
def recommend_page(req: Request, win: str = "all", scope: str = "east-west", prefix: str = "0", user=Depends(auth)):
    win, scope, prefix = _pp(win, scope, prefix)
    snaps, items, cmap = _policy(win, scope, prefix)
    return page(req, "rec.html", items=items, cmap=cmap, snaps=snaps, win=win, scope=scope, prefix=prefix,
                windows=[w for w in WINDOWS if w[0] != "live"], scopes=POLICY_SCOPES, prefixes=PREFIXES)

def _plans(items, ids, modes, lists):
    """For each selected recommendation, build the rules for the source mode chosen on the review page."""
    m, l = dict(zip(ids, modes)), dict(zip(ids, lists))
    return [{"item": i, "plan": sources.plan(i["templates"], i["hosts"], i["rng"], m.get(i["id"], ""), l.get(i["id"], ""), i["name"])}
            for i in items if i["id"] in ids]

def _rec_page(req, plans, win, scope, prefix, err=None):
    rows = mt.filter_rules(mt.api())
    ins = R.insert_point(rows)
    new_rules = [r for p in plans for r in p["plan"]["rules"]]
    entries = [e for p in plans for e in p["plan"]["entries"]]
    errors = [p["plan"]["error"] for p in plans if p["plan"]["error"]] + ([err] if err else [])
    return page(req, "rec_preview.html", rows=rows, insert_ids=[ins] if ins else [], manage=False, tag=R.TAG, plans=plans,
                errors=errors, new_rules=new_rules, nrules=len(new_rules), entries=entries, win=win, scope=scope, prefix=prefix,
                commands=mt.commands(new_rules, entries, ins))

@app.post("/recommend/preview")
def recommend_preview(req: Request, ids: list[str] = Form(default=[]), modes: list[str] = Form(default=[]),
                      lists: list[str] = Form(default=[]), win: str = Form("all"), scope: str = Form("east-west"),
                      prefix: str = Form("0"), user=Depends(ready)):
    win, scope, prefix = _pp(win, scope, prefix)
    snaps, items, cmap = _policy(win, scope, prefix)
    return _rec_page(req, _plans(items, ids, modes, lists), win, scope, prefix)

@app.post("/recommend/apply")
def recommend_apply(req: Request, ids: list[str] = Form(default=[]), modes: list[str] = Form(default=[]),
                    lists: list[str] = Form(default=[]), win: str = Form("all"), scope: str = Form("east-west"),
                    prefix: str = Form("0"), user=Depends(ready)):
    win, scope, prefix = _pp(win, scope, prefix)
    snaps, items, cmap = _policy(win, scope, prefix)
    plans = _plans(items, ids, modes, lists)
    rules = [r for p in plans for r in p["plan"]["rules"]]
    entries = [e for p in plans for e in p["plan"]["entries"]]
    if any(p["plan"]["error"] for p in plans) or not rules:
        return _rec_page(req, plans, win, scope, prefix, err=None if rules or plans else "Nothing selected.")
    before = R.insert_point(mt.filter_rules(mt.api()))
    try:
        added, problems = _write(mt.api(write=True), before, rules, entries)
    except Exception as e:
        return _fail(req, e, rules, entries, before, back=f"/recommend?win={win}&scope={scope}&prefix={prefix}")
    log(user, "policy-apply", f"{scope} ids={ids} rules={len(rules)} lists={len(entries)}")
    return _done(rules, entries, added, problems)

# ---------- login, first run, account ----------
def _cookie(resp, req):
    resp.set_cookie(AC.COOKIE, AC.make_token(), max_age=AC.TTL, httponly=True, samesite="lax",
                    secure=req.url.scheme == "https")
    return resp

def _safe(nxt):
    return nxt if nxt.startswith("/") and not nxt.startswith("//") else "/"

def _ip(req):
    return req.client.host if req.client else "?"

@app.get("/first-run")
def first_run_form(req: Request):
    if AC.configured():
        return RedirectResponse("/login", 303)
    AC.setup_code()
    return page(req, "first_run.html", err=None, username="")

@app.post("/first-run")
def first_run_save(req: Request, code: str = Form(...), username: str = Form(...),
                   password: str = Form(...), confirm: str = Form(...)):
    if AC.configured():
        return RedirectResponse("/login", 303)
    if AC.blocked(_ip(req)):
        return page(req, "first_run.html", err="Too many attempts. Wait a few minutes.", username=username)
    err = AC.check_setup(code, username, password, confirm)
    if err:
        AC.fail(_ip(req))
        return page(req, "first_run.html", err=err, username=username)
    AC.set_credentials(username, password)
    log(username.strip(), "first-run", "admin account created")
    return _cookie(RedirectResponse("/", 303), req)

@app.get("/login")
def login_form(req: Request, next: str = "/"):
    if not AC.configured():
        return RedirectResponse("/first-run", 303)
    return page(req, "login.html", err=None, next=_safe(next))

@app.post("/login")
def login(req: Request, username: str = Form(...), password: str = Form(...), next: str = Form("/")):
    if not AC.configured():
        return RedirectResponse("/first-run", 303)
    ip = _ip(req)
    if AC.blocked(ip):
        return page(req, "login.html", err="Too many failed attempts. Try again in a few minutes.", next=_safe(next))
    if not AC.verify(username.strip(), password):
        AC.fail(ip)
        log("-", "login-failed", f"{ip} user={username[:32]}")
        return page(req, "login.html", err="Wrong username or password.", next=_safe(next))
    AC.ok(ip)
    log(username.strip(), "login", ip)
    return _cookie(RedirectResponse(_safe(next), 303), req)

@app.post("/logout")
def logout():
    r = RedirectResponse("/login", 303)
    r.delete_cookie(AC.COOKIE)
    return r

@app.get("/account")
def account_form(req: Request, user=Depends(auth)):
    return page(req, "account.html", user=user, msg=None, err=None)

@app.post("/account")
def account_save(req: Request, current: str = Form(...), username: str = Form(...), password: str = Form(""),
                 confirm: str = Form(""), user=Depends(auth)):
    username = username.strip()
    if not AC.verify(user, current):
        return page(req, "account.html", user=user, msg=None, err="The current password is wrong.")
    err = AC.validate_new(username, password, confirm, need_password=bool(password))
    if err:
        return page(req, "account.html", user=user, msg=None, err=err)
    AC.update(username, password or None)
    log(username, "account-update", "credentials changed")
    return _cookie(page(req, "account.html", user=username, msg="Saved. Other sessions were signed out.", err=None), req)


# ---------- unusual behaviour ----------
@app.get("/anomalies")
def anomalies_page(req: Request, show: str = "new", msg: str = "", user=Depends(auth)):
    show = show if show in ("new", "ack", "ignored", "all") else "new"
    c = store.conn()
    try:
        s = store.settings(c)
        info, rows = anomalies.learning(c, s, int(time.time())), anomalies.listing(c, show)
    finally:
        c.close()
    return page(req, "anomalies.html", s=s, info=info, rows=rows, show=show, kinds=anomalies.KINDS, msg=msg, st=collector.STATE, weekends=anomalies.WEEKENDS)

@app.post("/anomalies/settings")
def anomalies_settings(enabled: str = Form(""), days: int = Form(7), recent_h: int = Form(1), min_days: int = Form(2),
                       sens: str = Form("medium"), weekend: str = Form("sat_sun"), user=Depends(auth)):
    if weekend not in anomalies.WEEKENDS:
        weekend = "sat_sun"
    if not (2 <= days <= 60 and 1 <= recent_h <= 24 and 1 <= min_days <= min(14, days - 1) and sens in anomalies.SENS):
        return RedirectResponse("/anomalies?msg=" + quote("Check the values: baseline 2 to 60 days, recent window 1 to 24 hours, minimum history 1 day up to one less than the baseline."), 303)
    c = store.conn()
    try:
        for k, v in (("an_enabled", "1" if enabled else "0"), ("an_days", days), ("an_recent_h", recent_h),
                     ("an_min_days", min_days), ("an_sens", sens), ("an_weekend", weekend)):
            store.put(c, k, v)
        c.commit()
    finally:
        c.close()
    log(user, "anomaly-settings", f"days={days} recent={recent_h}h min={min_days}d sens={sens}")
    return RedirectResponse("/anomalies?msg=" + quote("Settings saved."), 303)

@app.post("/anomalies/action")
def anomalies_action(ids: list[str] = Form(default=[]), do: str = Form("ack"), show: str = Form("new"), user=Depends(auth)):
    c = store.conn()
    try:
        n = anomalies.act(c, [int(i) for i in ids if i.isdigit()], do)
    finally:
        c.close()
    log(user, "anomaly-" + do, f"{n} item(s)")
    return RedirectResponse(f"/anomalies?show={quote(show)}", 303)

@app.post("/anomalies/run")
def anomalies_run(user=Depends(auth)):
    c = store.conn()
    try:
        new, info = anomalies.detect(c)
    finally:
        c.close()
    msg = (f"Check finished: {len(new)} new finding(s)." if info["ready"]
           else f"Still learning: {info['span_days']:.1f} of {info['need']} days of history so far.")
    return RedirectResponse("/anomalies?msg=" + quote(msg), 303)



# ---------- notifications ----------
def _alerts_page(req, msg="", err=""):
    c = store.conn()
    try:
        log_rows = notify.recent(c)
    finally:
        c.close()
    return page(req, "alerts.html", n=notify.view(notify.load()), rows=log_rows, msg=msg, err=err, state=notify.STATE, st=collector.STATE)

@app.get("/alerts")
def alerts_form(req: Request, msg: str = "", err: str = "", user=Depends(auth)):
    return _alerts_page(req, msg, err)

@app.post("/alerts/save")
async def alerts_save(req: Request, user=Depends(auth)):
    form = {k: v for k, v in (await req.form()).items() if isinstance(v, str)}
    cfg, e = notify.update(notify.load(), form)
    if e:
        return _alerts_page(req, err=e)
    notify.save(cfg)
    log(user, "alerts-save", "channels: " + (", ".join(notify.active(cfg)) or "none"))
    return _alerts_page(req, msg="Notification settings saved.")

@app.post("/alerts/test")
def alerts_test(req: Request, channel: str = Form(...), user=Depends(auth)):
    ok, detail = notify.send_test(channel)
    log(user, "alerts-test", f"{channel}: {'ok' if ok else 'failed'}")
    return _alerts_page(req, msg=f"Test message to {channel}: {detail}" if ok else "", err="" if ok else f"Test message to {channel} failed: {detail}")

# ---------- NetFlow / IPFIX ----------
NF_WINDOWS = [(1, "Last hour"), (6, "Last 6 hours"), (24, "Last 24 hours")]

def _netflow_page(req, hours=24, msg="", err="", version="9"):
    cfg = mt.load() or {}
    c = store.conn()
    try:
        s = store.settings(c)
        d = dict(devs=netflow.top_devices(c, hours), dests=netflow.top_destinations(c, hours), svcs=netflow.top_services(c, hours),
                 info=netflow.learning(c, s, int(time.time())), names={ip: n for ip, n in c.execute("select ip, coalesce(nullif(label,''), nullif(hostname,'')) from devices where coalesce(nullif(label,''), nullif(hostname,'')) is not null")})
    finally:
        c.close()
    ip = mt.local_ip(cfg["host"], cfg.get("port", 8728)) if cfg.get("host") else "THIS-SERVER-IP"
    version = version if version in ("9", "ipfix", "5") else "9"
    return page(req, "netflow.html", s=s, nf=netflow.STATE, hours=hours, windows=NF_WINDOWS, msg=msg, err=err, version=version,
                commands=netflow.router_commands(ip, s["nf_port"], version), server_ip=ip, **d)

@app.get("/netflow")
def netflow_page(req: Request, hours: int = 24, version: str = "9", msg: str = "", err: str = "", user=Depends(auth)):
    return _netflow_page(req, hours if hours in dict(NF_WINDOWS) else 24, msg, err, version)

@app.post("/netflow/settings")
def netflow_settings(req: Request, enabled: str = Form(""), port: int = Form(2055), allow: str = Form(""), user=Depends(auth)):
    ips = []
    for x in [a.strip() for a in allow.replace(";", ",").split(",") if a.strip()]:
        try:
            ips.append(str(ipaddress.ip_address(x)))
        except ValueError:
            return _netflow_page(req, err=f"'{x}' is not an IP address. Give the addresses the router exports from, separated by commas.")
    if not 1024 <= port <= 65535:
        return _netflow_page(req, err="The port must be from 1024 to 65535 (the receiver does not run as root).")
    c = store.conn()
    try:
        for k, v in (("nf_enabled", "1" if enabled else "0"), ("nf_port", port), ("nf_allow", ",".join(ips))):
            store.put(c, k, v)
        c.commit()
    finally:
        c.close()
    netflow.start()
    log(user, "netflow-settings", f"enabled={bool(enabled)} port={port} allow={','.join(ips)}")
    st = netflow.STATE
    return _netflow_page(req, msg="NetFlow receiver is listening." if st["on"] else "NetFlow receiver is switched off.", err=st["err"] or "")

@app.post("/netflow/allow")
def netflow_allow(req: Request, ip: str = Form(...), user=Depends(auth)):
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return _netflow_page(req, err="That is not an IP address.")
    c = store.conn()
    try:
        cur = [x for x in store.get(c, "nf_allow", "").split(",") if x]
        if ip not in cur:
            store.put(c, "nf_allow", ",".join(cur + [ip]))
            c.commit()
    finally:
        c.close()
    netflow._allowed["ts"] = 0.0
    netflow.STATE["rejected"].pop(ip, None)
    log(user, "netflow-allow", ip)
    return _netflow_page(req, msg=f"{ip} may now send flow data.")

# ---------- data sources ----------
def _flash(path, msg="", err=""):
    return RedirectResponse(path + "?" + "&".join(f"{k}={quote(v)}" for k, v in (("msg", msg), ("err", err)) if v), 303)

def _data_ctx():
    c = store.conn()
    try:
        mode, fl = datasets.mode(c), datasets.feeds(c)
    finally:
        c.close()
    o = datasets.status("oui")
    if not o["ready"] and oui.available():
        o = {**o, "ready": True, "entries": oui.count(), "system": oui.source_path()}
    ds = [{"kind": "oui", "name": "", "title": "MAC address vendors", "src": "IEEE registry (oui.csv). A system copy (ieee-data package) is used if present.", "st": o},
          {"kind": "geoip", "name": "", "title": "GeoIP country", "src": "DB-IP Lite Country database (free, CC BY 4.0).", "st": datasets.status("geoip")}]
    return mode, ds, [{**f, "st": datasets.status("feed", f["name"])} for f in fl]

@app.get("/data")
def data_page(req: Request, msg: str = "", err: str = "", user=Depends(auth)):
    mode, ds, fl = _data_ctx()
    return page(req, "data.html", mode=mode, ds=ds, feeds=fl, msg=msg, err=err)

@app.post("/data/mode")
def data_mode(mode: str = Form("online"), user=Depends(auth)):
    c = store.conn()
    try:
        store.put(c, "data_mode", "online" if mode == "online" else "offline")
        c.commit()
    finally:
        c.close()
    if mode == "online":
        datasets.ensure_async()
    return _flash("/data", msg="Online: missing data is downloaded once, then used from the cache." if mode == "online" else "Offline: nothing is downloaded.")

def _kind(kind, name):
    if kind not in ("oui", "geoip", "feed") or (kind == "feed" and not re.fullmatch(r"[a-z0-9_]{1,30}", name)):
        raise HTTPException(400, "Unknown data set")

@app.post("/data/update")
def data_update(kind: str = Form(...), name: str = Form(""), user=Depends(auth)):
    _kind(kind, name)
    try:
        n = datasets.update(kind, name)
    except Exception as e:
        return _flash("/data", err=f"Download failed: {e}. You can import the file instead.")
    log(user, "data-update", f"{kind} {name} {n} bytes")
    return _flash("/data", msg=f"Downloaded {n // 1024} KB.")

@app.post("/data/import")
def data_import(kind: str = Form(...), name: str = Form(""), file: UploadFile = File(...), user=Depends(auth)):
    _kind(kind, name)
    try:
        n = datasets.import_file(kind, name, file.file.read(datasets.MAX_BYTES + 1))
    except Exception as e:
        return _flash("/data", err=f"Import failed: {e}")
    log(user, "data-import", f"{kind} {name} {n} bytes")
    return _flash("/data", msg=f"Imported {n // 1024} KB.")

@app.post("/data/feed")
def data_feed_add(name: str = Form(...), title: str = Form(""), url: str = Form(""), user=Depends(auth)):
    name, url = name.strip().lower(), url.strip()
    if not re.fullmatch(r"[a-z0-9_]{1,30}", name) or (url and not url.startswith(("http://", "https://"))):
        return _flash("/data", err="Feed name: lowercase letters, digits and _ (up to 30). The address must start with http:// or https://.")
    c = store.conn()
    try:
        fl = datasets.feeds(c)
        if any(f["name"] == name for f in fl):
            return _flash("/data", err="A feed with that name already exists.")
        datasets.save_feeds(c, fl + [{"name": name, "title": title.strip()[:60] or name, "url": url, "enabled": True}])
    finally:
        c.close()
    log(user, "feed-add", name)
    return _flash("/data", msg="Feed added. Use Update now, or Import to load a file.")

@app.post("/data/feed/toggle")
def data_feed_toggle(name: str = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        fl = datasets.feeds(c)
        for f in fl:
            if f["name"] == name:
                f["enabled"] = not f.get("enabled")
        datasets.save_feeds(c, fl)
    finally:
        c.close()
    return _flash("/data")

@app.post("/data/feed/remove")
def data_feed_remove(name: str = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        datasets.save_feeds(c, [f for f in datasets.feeds(c) if f["name"] != name])
    finally:
        c.close()
    if re.fullmatch(r"[a-z0-9_]{1,30}", name) and os.path.exists(datasets.dest("feed", name)):
        os.remove(datasets.dest("feed", name))
    log(user, "feed-remove", name)
    return _flash("/data", msg="Feed removed.")

@app.get("/data/rsc")
def data_rsc(name: str, list_name: str = "", user=Depends(auth)):
    ln = list_name.strip() or f"mkint-{name}"
    text = intel.rsc(name, ln) if sources.NAME.match(ln) and re.fullmatch(r"[a-z0-9_]{1,30}", name) else ""
    if not text:
        raise HTTPException(404, "No data for that feed")
    return Response(text, media_type="text/plain", headers={"Content-Disposition": f'attachment; filename="{ln}.rsc"'})

# ---------- devices ----------
GROUP_OK = re.compile(r"^[A-Za-z0-9 ._-]{0,40}$")

@app.get("/devices")
def devices_page(req: Request, msg: str = "", err: str = "", user=Depends(auth)):
    c = store.conn()
    try:
        rows, grps = devices.listing(c), devices.groups(c)
    finally:
        c.close()
    return page(req, "devices.html", rows=rows, msg=msg, err=err, oui_ready=oui.available(), st=collector.STATE.get("dev"),
                grps=[(g, n, sources.default_name("grp", g)) for g, n in grps])

@app.post("/devices/refresh")
def devices_refresh(user=Depends(ready)):
    c = store.conn()
    try:
        n = devices.refresh(c, mt.api())
    finally:
        c.close()
    return _flash("/devices", msg=f"Read {n} devices from the router.")

@app.post("/devices/bulk")
def devices_bulk(all_macs: list[str] = Form(default=[]), labels: list[str] = Form(default=[]), grps: list[str] = Form(default=[]), user=Depends(auth)):
    if any(not GROUP_OK.match(g) for g in grps):
        return _flash("/devices", err="Group names: letters, digits, space and . _ - only (up to 40).")
    c = store.conn()
    try:
        for mac, lab, g in zip(all_macs, labels, grps):
            devices.save(c, mac, lab, g)
        c.commit()
    finally:
        c.close()
    log(user, "devices-save", f"{len(all_macs)} rows")
    return _flash("/devices", msg="Saved.")

@app.post("/devices/assign")
def devices_assign(macs: list[str] = Form(default=[]), group: str = Form(""), user=Depends(auth)):
    group = group.strip()
    if not GROUP_OK.match(group):
        return _flash("/devices", err="Group names: letters, digits, space and . _ - only (up to 40).")
    c = store.conn()
    try:
        for m in macs:
            c.execute("update devices set grp = ? where mac = ?", (group, m.upper()))
        c.commit()
    finally:
        c.close()
    devices._n["t"] = 0.0
    log(user, "devices-assign", f"{len(macs)} -> {group}")
    return _flash("/devices", msg=f"{len(macs)} device(s) assigned to '{group}'." if group else f"Group cleared on {len(macs)} device(s).")

@app.post("/devices/sync")
def devices_sync(req: Request, group: str = Form(...), list_name: str = Form(""), user=Depends(ready)):
    c = store.conn()
    try:
        hosts = devices.members(c, group)
    finally:
        c.close()
    name = list_name.strip() or sources.default_name("grp", group)
    if not sources.NAME.match(name) or not hosts:
        return _flash("/devices", err="Give the address list a name (letters, digits and . _ -) and make sure the group has devices.")
    try:
        added = sources.add_list_entries(mt.api(write=True), name, hosts)
    except Exception as e:
        return _fail(req, e, (), [(name, h) for h in hosts], None, back="/devices")
    log(user, "devices-sync", f"{group} -> {name} +{added}")
    return _flash("/devices", msg=f"Address list {name}: {added} new address(es) added, {len(hosts) - added} already there.")

# ---------- threat intelligence ----------
def _twin(win):
    return win if win in dict(WINDOWS) and win != "live" else "24"

@app.get("/threats")
def threats_page(req: Request, win: str = "24", user=Depends(auth)):
    win = _twin(win)
    c = store.conn()
    try:
        names = intel.active(c)
        items, fl, snaps = intel.matches(c, _since(win), names), datasets.feeds(c), store.snapshots(c, _since(win))
    finally:
        c.close()
    return page(req, "threats.html", items=items, names=names, feeds=fl, win=win, snaps=snaps, windows=[w for w in WINDOWS if w[0] != "live"])

def _threat_plan(win, ips, list_name):
    c = store.conn()
    try:
        items = [m for m in intel.matches(c, _since(win)) if m["ip"] in ips]
    finally:
        c.close()
    name = (list_name or "").strip() or "mkint-threat"
    err = None if sources.NAME.match(name) else "Address list name: 1 to 40 characters, letters, digits and . _ - only."
    mk = lambda chain, key, what: {"chain": chain, "action": "drop", key: name, "comment": f"{R.TAG}threat|{name}|{what}", "disabled": "yes"}
    rules = []
    if any("in" in m["dirs"] for m in items):
        rules += [mk("input", "src-address-list", "inbound to the router"), mk("forward", "src-address-list", "inbound to the LAN")]
    if any("out" in m["dirs"] for m in items):
        rules.append(mk("forward", "dst-address-list", "LAN to listed host"))
    return items, name, err, ([] if err else rules), [] if err else [(name, m["ip"]) for m in items]

@app.post("/threats/preview")
def threats_preview(req: Request, ips: list[str] = Form(default=[]), list_name: str = Form(""), win: str = Form("24"), user=Depends(ready)):
    win = _twin(win)
    items, name, err, rules, entries = _threat_plan(win, set(ips), list_name)
    rows = mt.filter_rules(mt.api())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    return page(req, "threat_preview.html", rows=rows, insert_ids=[v for v in before.values() if v], manage=False, tag=R.TAG,
                items=items, lname=name, err=err, new_rules=rules, entries=entries, win=win,
                commands=mt.commands(rules, entries, {c: v for c, v in before.items() if v}))

@app.post("/threats/apply")
def threats_apply(req: Request, ips: list[str] = Form(default=[]), list_name: str = Form(""), win: str = Form("24"), user=Depends(ready)):
    win = _twin(win)
    items, name, err, rules, entries = _threat_plan(win, set(ips), list_name)
    if err or not items:
        return threats_preview(req, ips, list_name, win, user)
    rows = mt.filter_rules(mt.api())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    try:
        added, problems = _write(mt.api(write=True), before, rules, entries)
    except Exception as e:
        return _fail(req, e, rules, entries, before, back=f"/threats?win={win}")
    log(user, "threat-apply", f"{name} {len(entries)} addresses")
    return _done(rules, entries, added, problems)

# ---------- address lists on the router ----------
@app.get("/lists")
def lists_page(req: Request, msg: str = "", err: str = "", user=Depends(ready)):
    a = mt.api()
    by, rows = {}, mt.filter_rules(a)
    for e in mt.address_lists(a):
        x = by.setdefault(e.get("list"), {"name": e.get("list"), "n": 0, "managed": 0, "used": []})
        x["n"] += 1
        x["managed"] += str(e.get("comment", "")).startswith(R.TAG)
    for i, r in enumerate(rows):
        for k in ("src-address-list", "dst-address-list"):
            if r.get(k) in by:
                by[r[k]]["used"].append(f"#{i} {r.get('chain')} {r.get('action')} ({k.split('-')[0]})")
    return page(req, "lists.html", lists=sorted(by.values(), key=lambda x: x["name"] or ""), msg=msg, err=err)

@app.post("/lists/remove")
def lists_remove(req: Request, name: str = Form(...), user=Depends(ready)):
    a = mt.api()
    ents = [e for e in mt.address_lists(a) if e.get("list") == name and str(e.get("comment", "")).startswith(R.TAG)]
    used = [r for r in mt.filter_rules(a) if name in (r.get("src-address-list"), r.get("dst-address-list"))]
    if not ents or used:
        return _flash("/lists", err="That list has no entries made by this tool, or a firewall rule still uses it. Remove the rule first.")
    try:
        w = mt.api(write=True)
        ids = [e[".id"] for e in ents]
        for i in range(0, len(ids), 200):
            tuple(w("/ip/firewall/address-list/remove", numbers=",".join(ids[i:i + 200])))
    except Exception as e:
        return _fail(req, e, back="/lists", extra=f'/ip firewall address-list remove [find where list={mt.q(name)} comment~"^mkint"]')
    log(user, "list-remove", f"{name} {len(ents)} entries")
    return _flash("/lists", msg=f"Removed {len(ents)} entries from {name}.")


# ---------- traffic analysis: east-west and north-south ----------
@app.get("/flows")
def flows_page(req: Request, win: str = "24", cls: str = "all", cat: str = "", user=Depends(auth)):
    win = _twin(win)
    cls = cls if cls in ({"all", "ew", "ns", "ns_in", "other"} | {k for k, _, _ in categories.CLASSES}) else "all"
    c = store.conn()
    try:
        snaps = store.snapshots(c, _since(win))
        data = categories.analyze(c, _since(win), _router_ip(), cls, cat)
    finally:
        c.close()
    return page(req, "flows.html", data=data, parts=_parts(data["totals"]), tot=sum(data["totals"].values()), win=win, cls=cls, cat=cat,
                snaps=snaps, windows=[w for w in WINDOWS if w[0] != "live"], classes=categories.CLASSES, groups=categories.GROUPS)

# ---------- search ----------
def _is_ip(q):
    try:
        ipaddress.ip_address(q)
        return True
    except ValueError:
        return False

@app.get("/search")
def search_page(req: Request, q: str = "", user=Depends(auth)):
    q, res = q.strip()[:60], {"devices": [], "flows": [], "findings": [], "ip": ""}
    if q:
        like, since = f"%{q}%", int(time.time()) - 7 * 86400
        c = store.conn()
        try:
            res["devices"] = c.execute("select ip, mac, hostname, vendor, label, grp from devices where ip like ? or mac like ? or hostname like ? "
                                       "or vendor like ? or label like ? or grp like ? order by ip limit 50", (like,) * 6).fetchall()
            res["ip"] = q if _is_ip(q) else (res["devices"][0][0] if len(res["devices"]) == 1 else "")
            if res["ip"]:
                res["flows"] = c.execute("select src, dst, dport, proto, sum(n), max(ts) from flows where (src = ? or dst = ?) and ts >= ? "
                                         "group by src, dst, dport, proto order by 5 desc limit 40", (res["ip"], res["ip"], since)).fetchall()
            res["findings"] = c.execute("select id, ts, ip, kind, severity, evidence, status from anomalies where ip like ? order by ts desc limit 20", (like,)).fetchall()
        finally:
            c.close()
    return page(req, "search.html", q=q, res=res, kinds=anomalies.KINDS,
                feeds=intel.listed(res["ip"]) if res["ip"] else [], country=geo.country(res["ip"]) if res["ip"] else "")

# ---------- block a whole feed ----------
def _feed_plan(name, list_name, inbound, outbound, expire):
    if not re.fullmatch(r"[a-z0-9_]{1,30}", name):
        raise HTTPException(400, "Unknown feed")
    ents, st = intel.entries(name)
    ln, exp, err, rules = (list_name or "").strip() or f"mkint-feed-{name}"[:40], expire if expire in ("", "1d", "7d", "30d") else "7d", None, []
    if not ents:
        err = "That feed has no usable entries. Download or import it first."
    elif not sources.NAME.match(ln):
        err = "Address list name: 1 to 40 characters, letters, digits and . _ - only."
    elif st["pct"] > 2:
        err = (f"This feed covers {st['pct']:.1f}% of the IPv4 address space. Blocking all of it could cut off normal traffic. "
               "Block the addresses actually seen in your traffic instead (Threat intelligence page).")
    elif len(ents) > 20000:
        err = f"{len(ents)} entries is too many to add through the API. Download the router script from Data sources and import it on the router."
    elif not (inbound or outbound):
        err = "Choose at least one direction."
    if not err:
        mk = lambda chain, key, what: {"chain": chain, "action": "drop", key: ln, "comment": f"{R.TAG}feed|{ln}|{what}", "disabled": "yes"}
        if inbound:
            rules += [mk("input", "src-address-list", "inbound to the router"), mk("forward", "src-address-list", "inbound to the LAN")]
        if outbound:
            rules.append(mk("forward", "dst-address-list", "LAN to listed host"))
    return ents, st, ln, exp, err, rules

def _feed_page(req, name, plan, inbound, outbound):
    ents, st, ln, exp, err, rules = plan
    rows = mt.filter_rules(mt.api())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    return page(req, "feed_block.html", rows=rows, insert_ids=[v for v in before.values() if v], manage=False, tag=R.TAG, feed=name,
                st=st, n=len(ents), lname=ln, exp=exp, err=err, new_rules=rules, inbound=inbound, outbound=outbound,
                commands=mt.commands(rules, [], {c: v for c, v in before.items() if v}))

@app.post("/feeds/preview")
def feeds_preview(req: Request, name: str = Form(...), list_name: str = Form(""), inbound: str = Form(""), outbound: str = Form(""),
                  expire: str = Form("7d"), first: str = Form(""), user=Depends(ready)):
    if first:
        inbound = outbound = "1"
    return _feed_page(req, name, _feed_plan(name, list_name, bool(inbound), bool(outbound), expire), bool(inbound), bool(outbound))

@app.post("/feeds/apply")
def feeds_apply(req: Request, name: str = Form(...), list_name: str = Form(""), inbound: str = Form(""), outbound: str = Form(""),
                expire: str = Form("7d"), user=Depends(ready)):
    plan = _feed_plan(name, list_name, bool(inbound), bool(outbound), expire)
    ents, st, ln, exp, err, rules = plan
    if err:
        return _feed_page(req, name, plan, bool(inbound), bool(outbound))
    before = {ch: S.insert_point(mt.filter_rules(mt.api()), ch) for ch in {r["chain"] for r in rules}}
    entries = [(ln, e) for e in ents]
    try:
        added, problems = _write(mt.api(write=True), before, rules, entries, exp or None)
    except Exception as e:
        return _fail(req, e, rules, (), before, back="/data")
    log(user, "feed-block", f"{name} -> {ln} {len(ents)} entries expire={exp or 'never'}")
    return _done(rules, entries, added, problems)


# ---------- incidents ----------
@app.get("/incidents")
def incidents_page(req: Request, state: str = "open", scope: str = "internal", days: int = 30, user=Depends(auth)):
    state = state if state in ("open", "closed", "all") else "open"
    scope = scope if scope in ("internal", "external", "all") else "internal"
    days = days if days in (7, 30, 90) else 30
    c = store.conn()
    try:
        inc = incidents.build(c, int(time.time()) - days * 86400)
    finally:
        c.close()
    by_state = [i for i in inc if state == "all" or (state == "open") == i["open"]]
    counts = {k: sum(1 for i in by_state if k == "all" or i["scope"] == k) for k in ("internal", "external", "all")}
    return page(req, "incidents.html", rows=[i for i in by_state if scope == "all" or i["scope"] == scope], counts=counts,
                state=state, scope=scope, days=days)

@app.get("/incident")
def incident_page(req: Request, ip: str, first: int, user=Depends(auth)):
    c = store.conn()
    try:
        inc = next((i for i in incidents.build(c, 0) if i["ip"] == ip and i["first"] == first), None)
        dev_row = c.execute("select mac, hostname, vendor, label, grp from devices where ip = ? order by last_seen desc limit 1", (ip,)).fetchone()
    finally:
        c.close()
    if not inc:
        raise HTTPException(404, "Incident not found")
    return page(req, "incident.html", i=inc, device=dev_row, feeds=intel.listed(ip), country=geo.country(ip), kinds=anomalies.KINDS,
                attack=incidents.ATTACK, advice=incidents.ADVICE)

@app.post("/incidents/action")
def incidents_action(ids: list[str] = Form(default=[]), do: str = Form("ack"), back: str = Form("/incidents"), user=Depends(auth)):
    c = store.conn()
    try:
        n = anomalies.act(c, [int(i) for i in ids if i.isdigit()], do if do in ("ack", "ignore", "reopen") else "ack")
    finally:
        c.close()
    log(user, "incident-" + do, f"{n} finding(s)")
    return RedirectResponse(_safe(back), 303)

# ---------- flow map ----------
@app.get("/map")
def map_redirect(user=Depends(auth)):
    return RedirectResponse("/topology?view=network", 303)

@app.get("/topology")
def topology_page(req: Request, win: str = "24", view: str = "apps", app: str = "", by: str = "net24", msg: str = "", err: str = "", user=Depends(auth)):
    win = _twin(win)
    view = view if view in ("apps", "topology", "dependencies", "servers", "network") else "apps"
    by = by if by in ("net24", "net16", "group") else "net24"
    c = store.conn()
    try:
        snaps = store.snapshots(c, _since(win))
        d = appmap.discover_cached(c, _since(win), _router_ip())
        graph = flowmap.build(c, _since(win), _router_ip(), by) if view == "network" else None
    finally:
        c.close()
    focus = app if any(a["id"] == app for a in d["apps"]) else ""
    shown = appmap.focus(d, focus) if focus else d
    topo = {"win": win, "apps": [{"id": a["id"], "name": a["name"]} for a in shown["apps"]], "nodes": shown["nodes"], "edges": shown["edges"]}
    return page(req, "topology.html", d=d, shown=shown, topo=topo, graph=graph, view=view, win=win, by=by, app=focus, snaps=snaps, msg=msg, err=err,
                windows=[w for w in WINDOWS if w[0] != "live"])

@app.post("/topology/rename")
def topology_rename(key: str = Form(...), name: str = Form(...), win: str = Form("24"), user=Depends(auth)):
    c = store.conn()
    try:
        appmap.rename(c, key, name)
    except ValueError as e:
        return _flash("/topology", err=str(e))
    finally:
        c.close()
    log(user, "app-rename", f"{key} -> {name.strip()}")
    return RedirectResponse(f"/topology?win={_twin(win)}&msg=" + quote("Application renamed."), 303)

@app.post("/topology/intent")
def topology_intent(key: str = Form(...), win: str = Form("24"), user=Depends(auth)):
    c = store.conn()
    try:
        d = appmap.discover_cached(c, _since(_twin(win)), _router_ip())
        application = next((a for a in d["apps"] if a["key"] == key), None)
        if not application:
            raise HTTPException(404, "Application not found. Its servers may not have appeared in this period.")
        plan = appmap.intent(application, d)
        existing_groups = set(secgroups.Resolver(c).names())
        made_groups = 0
        for name, ips in plan["groups"].items():
            if name not in existing_groups:                      # never overwrite a group you made yourself
                secgroups.save(c, secgroups.validate(name, f"Discovered from traffic ({application['name']})", " ".join(ips), "", "", "", ""))
                made_groups += 1
        have, made = {p["name"] for p in compliance.policies(c)}, 0
        for p in plan["policies"]:
            if p["name"] not in have:
                compliance.save_policy(c, compliance.validate_policy(c, p["name"], p["src"], p["dst"], p["services"], "allow", "From application topology"))
                made += 1
    except ValueError as e:
        return RedirectResponse(f"/topology?win={_twin(win)}&err=" + quote(str(e)), 303)
    finally:
        c.close()
    compliance.bump()
    log(user, "app-intent", f"{key}: {made_groups} groups, {made} policies")
    return RedirectResponse(f"/topology?win={_twin(win)}&msg=" + quote(
        f"{application['name']}: created {made_groups} security group(s) and {made} allow policy(ies). Review them under Security groups and Security policies, then check Compliance. Nothing was changed on the router."), 303)


# ---------- security groups ----------
@app.get("/groups")
def groups_page(req: Request, edit: str = "", msg: str = "", err: str = "", user=Depends(auth)):
    c = store.conn()
    try:
        res = secgroups.Resolver(c)
        rows, cur = secgroups.listing(c), secgroups.get(c, edit) if edit else None
        sug = compliance.suggest_groups(c, int(time.time()) - 7 * 86400, res)
        used = {r for p in compliance.policies(c) for r in (p["src"], p["dst"])}
    finally:
        c.close()
    return page(req, "groups.html", rows=rows, cur=cur, sug=sug, used=used, msg=msg, err=err)

@app.post("/groups/save")
def groups_save(name: str = Form(...), descr: str = Form(""), ips: str = Form(""), cidrs: str = Form(""), name_has: str = Form(""),
                vendor_has: str = Form(""), list_name: str = Form(""), user=Depends(auth)):
    c = store.conn()
    try:
        secgroups.save(c, secgroups.validate(name, descr, ips, cidrs, name_has, vendor_has, list_name))
    except ValueError as e:
        return _flash("/groups", err=str(e))
    finally:
        c.close()
    compliance.bump()
    log(user, "group-save", name)
    return _flash("/groups", msg=f"Group {name.strip()} saved.")

@app.post("/groups/delete")
def groups_delete(name: str = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        if any(name in (p["src"], p["dst"]) for p in compliance.policies(c)):
            return _flash("/groups", err="A policy still uses this group. Change or delete the policy first.")
        secgroups.delete(c, name)
    finally:
        c.close()
    compliance.bump()
    log(user, "group-delete", name)
    return _flash("/groups", msg=f"Group {name} deleted.")

# ---------- policies ----------
def _policy_ctx():
    c = store.conn()
    try:
        pols, res = compliance.policies(c), secgroups.Resolver(c)
        since = int(time.time()) - 24 * 3600
        analysis = compliance.analyze_cached(c, since, _router_ip())
    finally:
        c.close()
    return pols, res.names(), analysis

@app.get("/policies")
def policies_page(req: Request, edit: int = 0, src: str = "", dst: str = "", svc: str = "", name: str = "", msg: str = "", err: str = "", user=Depends(auth)):
    pols, names, analysis = _policy_ctx()
    cur = next((p for p in pols if p["id"] == edit), None) or {"id": 0, "name": name, "src": src or "any", "dst": dst or "any", "services": svc,
                                                              "action": "allow", "descr": ""}
    return page(req, "policies.html", pols=pols, refs=["any", "internal", "internet", "router"] + names, cur=cur, hits=analysis["hits"],
                sug=compliance.suggest_policies(analysis), score=analysis["score"], msg=msg, err=err)

@app.post("/policies/save")
def policies_save(pid: int = Form(0), name: str = Form(""), src: str = Form("any"), dst: str = Form("any"), services: str = Form(""),
                  action: str = Form("allow"), descr: str = Form(""), user=Depends(auth)):
    c = store.conn()
    try:
        p = compliance.validate_policy(c, name, src, dst, services, action, descr)
        compliance.save_policy(c, p, pid or None)
    except ValueError as e:
        return _flash("/policies", err=str(e))
    finally:
        c.close()
    log(user, "policy-save", f"{p['name']}: {p['src']} -> {p['dst']} {p['services']} {p['action']}")
    return _flash("/policies", msg=f"Policy {p['name']} saved.")

@app.post("/policies/move")
def policies_move(pid: int = Form(...), delta: int = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        compliance.move(c, pid, -1 if delta < 0 else 1)
    finally:
        c.close()
    return RedirectResponse("/policies", 303)

@app.post("/policies/toggle")
def policies_toggle(pid: int = Form(...), on: str = Form(""), user=Depends(auth)):
    c = store.conn()
    try:
        compliance.set_enabled(c, pid, bool(on))
    finally:
        c.close()
    return RedirectResponse("/policies", 303)

@app.post("/policies/delete")
def policies_delete(pid: int = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        compliance.delete_policy(c, pid)
    finally:
        c.close()
    log(user, "policy-delete", str(pid))
    return _flash("/policies", msg="Policy deleted.")

@app.post("/groups/suggested")
def groups_suggested(name: str = Form(...), ips: str = Form(""), user=Depends(auth)):
    c = store.conn()
    try:
        secgroups.save(c, secgroups.validate(name, "Suggested from observed traffic", ips, "", "", "", ""))
    except ValueError as e:
        return _flash("/groups", err=str(e))
    finally:
        c.close()
    compliance.bump()
    log(user, "group-suggested", name)
    return _flash("/groups", msg=f"Group {name} created.")

@app.post("/policies/accept")
def policies_accept(name: str = Form(...), src: str = Form(...), dst: str = Form(...), services: str = Form(...), user=Depends(auth)):
    return policies_save(0, name, src, dst, services, "allow", "Suggested from observed traffic", user)

# ---------- compliance ----------
@app.get("/compliance")
def compliance_page(req: Request, win: str = "24", show: str = "violation", user=Depends(auth)):
    win = _twin(win)
    show = show if show in ("violation", "denied", "compliant", "uncovered", "matrix", "policies") else "violation"
    c = store.conn()
    try:
        res, pols, snaps = compliance.analyze_cached(c, _since(win), _router_ip()), compliance.policies(c), store.snapshots(c, _since(win))
    finally:
        c.close()
    t = res["totals"]
    parts = [{"name": n, "n": t.get(k, 0), "var": var, "key": k} for n, k, var in
             (("Compliant", "compliant", "--ok"), ("Violation", "violation", "--bad"), ("Denied by policy", "denied", "--c4"), ("Not covered", "uncovered", "--mut"))]
    tot = sum(p["n"] for p in parts)
    for p in parts:
        p["pct"] = round(p["n"] * 100 / tot) if tot else 0
    return page(req, "compliance.html", res=res, pols=pols, show=show, win=win, snaps=snaps, parts=parts, tot=tot,
                windows=[w for w in WINDOWS if w[0] != "live"])

# ---------- build router rules from the policies ----------
def _enforce_page(req, deny):
    c = store.conn()
    try:
        rules, entries, warns = enforce.build(c, deny)
    finally:
        c.close()
    rows = mt.filter_rules(mt.api())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    lists = {}
    for n, h in entries:
        lists[n] = lists.get(n, 0) + 1
    return page(req, "enforce_preview.html", rows=rows, insert_ids=[v for v in before.values() if v], manage=False, tag=R.TAG, new_rules=rules,
                lists=sorted(lists.items()), n_entries=len(entries), warns=warns, deny=deny,
                commands=mt.commands(rules, entries if len(entries) <= 120 else [], {c: v for c, v in before.items() if v}))

@app.post("/policies/enforce")
def policies_enforce(req: Request, deny: str = Form(""), user=Depends(ready)):
    return _enforce_page(req, bool(deny))

@app.post("/policies/enforce/apply")
def policies_enforce_apply(req: Request, deny: str = Form(""), user=Depends(ready)):
    c = store.conn()
    try:
        rules, entries, warns = enforce.build(c, bool(deny))
    finally:
        c.close()
    if not rules:
        return _enforce_page(req, bool(deny))
    rows = mt.filter_rules(mt.api())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    try:
        added, problems = _write(mt.api(write=True), before, rules, entries)
    except Exception as e:
        return _fail(req, e, rules, entries if len(entries) <= 120 else [], before, back="/policies")
    log(user, "policy-enforce", f"{len(rules)} rules, {len(entries)} list entries, default deny={bool(deny)}")
    return _done(rules, entries, added, problems)


# ---------- attack protection ----------
WINDOWS_G = [("1", "Last hour"), ("6", "Last 6 hours"), ("24", "Last 24 hours"), ("168", "Last 7 days")]
BAN_TIMES = [("1h", "1 hour"), ("6h", "6 hours"), ("1d", "1 day"), ("7d", "7 days"), ("30d", "30 days")]
WINDOW_TIMES = [("30s", "30 seconds"), ("1m", "1 minute"), ("2m", "2 minutes"), ("5m", "5 minutes"), ("10m", "10 minutes")]

def _guard_router():
    """Guard rules, ban lists and interface lists from the router. Never raises: the page still works from stored data."""
    try:
        a = mt.api()
        rows = mt.filter_rules(a)
        st, bans = guard.status(rows), []
        for sid in st:
            for e in mt.list_entries(a, f"mkint-ban-{sid}"):
                bans.append({"sid": sid, "name": guard.BY_ID[sid]["name"] if sid in guard.BY_ID else sid, "address": e.get("address"),
                             "timeout": e.get("timeout") or "", "auto": bool(e.get("dynamic")), "id": e.get(".id"), "list": f"mkint-ban-{sid}"})
        return rows, st, bans, mt.interface_lists(a), ""
    except Exception as e:
        return [], {}, [], [], f"{type(e).__name__}: {e}"

@app.get("/guard")
def guard_page(req: Request, win: str = "24", scope: str = "all", edit: str = "", name: str = "", tcp: str = "", udp: str = "", msg: str = "", err: str = "", user=Depends(auth)):
    win = win if win in dict(WINDOWS_G) else "24"
    scope = scope if scope in ("all", "external", "internal") else "all"
    c = store.conn()
    try:
        guard.reload(c)
        rows_ = guard.attempts(c, int(time.time()) - int(win) * 3600)
        trusted, customs = guard.trusted_text(c), guard.custom(c)
        _, st, bans, ifaces, rerr = _guard_router()
        forwards = guard.portforwards(c, st)
        fails, lost = logwatch.failures(c, int(time.time()) - int(win) * 3600)
        cfg_ = guard.detected(c)
    finally:
        c.close()
    summ = guard.per_service(rows_, 1)
    svcs = [{**s_, "ports_text": ", ".join(f"{p}/{x}" for p, x in (s_.get("active") or s_["ports"]).items()), "sources": len(summ[s_["id"]]["sources"]),
             "attempts": summ[s_["id"]]["attempts"], "offenders": summ[s_["id"]]["offenders"], "guard": st.get(s_["id"])} for s_ in guard.SERVICES]
    shown = [r for r in rows_ if scope == "all" or r["scope"] == scope][:100]
    for r in shown:
        r["repeated"] = r["attempts"] >= guard.threshold(r["id"], 1)
    return page(req, "guard.html", svcs=svcs, rows=shown, scope=scope, win=win, windows=WINDOWS_G, bans=bans, trusted=trusted, rerr=rerr,
                customs=customs, forwards=forwards, router_cfg=cfg_, fails=[f for f in fails if scope == "all" or f["scope"] == scope][:100], lost=lost, logstate=collector.STATE.get("log"),
                cur=next((x for x in customs if x["id"] == edit), None) or ({"id": "", "name": name[:40], "ports": {"tcp": tcp[:80], "udp": udp[:80]}, "per_hour": 10} if (name or tcp or udp) else None),
                packets=sum(v["packets"] for v in st.values()), active=sum(1 for v in st.values() if v["on"]), ban_times=BAN_TIMES,
                offenders=sum(1 for r in rows_ if r["attempts"] >= guard.threshold(r["id"], 1)), msg=msg, err=err)

def _guard_plan(ids, n, window, ban, where, side, wan, lan):
    ids = [i for i in ids if i in guard.BY_ID]
    where = tuple(w for w in where if w in ("router", "forward")) or ("router", "forward")
    err = None
    if not ids:
        err = "Choose at least one service."
    elif not 2 <= n <= 10:
        err = "Attempts before a ban: 2 to 10."
    elif window not in dict(WINDOW_TIMES) or ban not in dict(BAN_TIMES) or side not in ("both", "wan", "lan"):
        err = "Check the time window, ban time and side."
    elif not (sources.NAME.match(wan) and sources.NAME.match(lan)):
        err = "Interface list names: letters, digits and . _ - only."
    rows = mt.filter_rules(mt.api())
    skip = set(guard.status(rows))
    rules, entries = ([], [])
    if not err:
        c = store.conn()
        try:
            rules, entries = guard.build(c, ids, n, window, ban, where, side, wan, lan, skip=skip)
        finally:
            c.close()
        if not rules:
            err = "These services already have guard rules on the router. Remove or change them on the Attack protection page first."
    return rows, rules, entries, err, sorted(skip & set(ids)), ids, where

def _guard_page(req, ids, n, window, ban, where, side, wan, lan):
    rows, rules, entries, err, skipped, ids, where = _guard_plan(ids, n, window, ban, where, side, wan, lan)
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    _, _, _, ifaces, _ = _guard_router()
    return page(req, "guard_preview.html", rows=rows, insert_ids=[v for v in before.values() if v], manage=False, tag=R.TAG, new_rules=rules,
                entries=entries, err=err, skipped=skipped, ids=ids, n=n, window=window, ban=ban, where=where, side=side, wan=wan, lan=lan,
                names={i: guard.BY_ID[i]["name"] for i in ids}, ifaces=ifaces, window_times=WINDOW_TIMES, ban_times=BAN_TIMES,
                commands=mt.commands(rules, entries, {c: v for c, v in before.items() if v}))

@app.post("/guard/preview")
def guard_preview(req: Request, ids: list[str] = Form(default=[]), n: int = Form(4), window: str = Form("1m"), ban: str = Form("1d"),
                  where: list[str] = Form(default=[]), side: str = Form("both"), wan: str = Form("WAN"), lan: str = Form("LAN"), user=Depends(ready)):
    return _guard_page(req, ids, n, window, ban, where, side, wan.strip(), lan.strip())

@app.post("/guard/apply")
def guard_apply(req: Request, ids: list[str] = Form(default=[]), n: int = Form(4), window: str = Form("1m"), ban: str = Form("1d"),
                where: list[str] = Form(default=[]), side: str = Form("both"), wan: str = Form("WAN"), lan: str = Form("LAN"), user=Depends(ready)):
    rows, rules, entries, err, skipped, ids, where = _guard_plan(ids, n, window, ban, where, side, wan.strip(), lan.strip())
    if err:
        return _guard_page(req, ids, n, window, ban, where, side, wan.strip(), lan.strip())
    before = {ch: S.insert_point(rows, ch) for ch in {r["chain"] for r in rules}}
    try:
        added, problems = _write(mt.api(write=True), before, rules, entries)
    except Exception as e:
        return _fail(req, e, rules, entries, before, back="/guard")
    log(user, "guard-apply", f"{ids} n={n} window={window} ban={ban} side={side}")
    return _done(rules, entries, added, problems)

def _guard_ids(sid):
    if sid not in guard.BY_ID:
        raise HTTPException(400, "Unknown service")
    return guard.status(mt.filter_rules(mt.api())).get(sid, {}).get("ids", [])

@app.post("/guard/toggle")
def guard_toggle(req: Request, sid: str = Form(...), on: str = Form(""), user=Depends(ready)):
    ids, new = _guard_ids(sid), "no" if on else "yes"
    try:
        w = mt.api(write=True).path("ip", "firewall", "filter")
        for i in ids:
            w.update(**{".id": i, "disabled": new})
    except Exception as e:
        return _fail(req, e, back="/guard", extra=f'/ip firewall filter {"enable" if on else "disable"} [find where comment~"^mkint\\\\|guard\\\\|{sid}\\\\|"]')
    log(user, "guard-toggle", f"{sid} enabled={bool(on)} rules={len(ids)}")
    return _flash("/guard", msg=f"{guard.BY_ID[sid]['name']}: {len(ids)} rule(s) {'enabled' if on else 'disabled'}.")

@app.post("/guard/remove")
def guard_remove(req: Request, sid: str = Form(...), user=Depends(ready)):
    ids = _guard_ids(sid)
    try:
        w = mt.api(write=True).path("ip", "firewall", "filter")
        for i in ids:
            w.remove(i)
    except Exception as e:
        return _fail(req, e, back="/guard", extra=f'/ip firewall filter remove [find where comment~"^mkint\\\\|guard\\\\|{sid}\\\\|"]')
    log(user, "guard-remove", f"{sid} rules={len(ids)}")
    return _flash("/guard", msg=f"{guard.BY_ID[sid]['name']}: {len(ids)} guard rule(s) removed. Ban lists are kept.")

@app.post("/guard/ban")
def guard_ban(req: Request, src: str = Form(...), sid: str = Form(...), timeout: str = Form("1d"), user=Depends(ready)):
    try:
        ip = str(ipaddress.ip_address(src.strip()))
    except ValueError:
        return _flash("/guard", err="That is not a valid address.")
    if sid not in guard.BY_ID or timeout not in dict(BAN_TIMES):
        raise HTTPException(400, "Unknown service or time")
    c = store.conn()
    try:
        if guard.trusted_checker(c)(ip):
            return _flash("/guard", err="That address is in the trusted list and is never banned.")
    finally:
        c.close()
    name = f"mkint-ban-{sid}"
    try:
        added = sources.add_list_entries(mt.api(write=True), name, [ip], timeout)
    except Exception as e:
        return _fail(req, e, back="/guard", extra=f'/ip firewall address-list add list={name} address={ip} timeout={timeout} comment="mkint|list|{name}"')
    log(user, "guard-ban", f"{ip} {name} {timeout}")
    active = guard.status(mt.filter_rules(mt.api())).get(sid, {}).get("on")
    return _flash("/guard", msg=f"{ip} added to {name} for {timeout}." + ("" if active else " The guard for this service is not enabled on the router, so the list has no effect yet."))

@app.post("/guard/unban")
def guard_unban(req: Request, lst: str = Form(...), eid: str = Form(...), user=Depends(ready)):
    if not lst.startswith("mkint-ban-"):
        raise HTTPException(400, "Not a ban list")
    if not any(e.get(".id") == eid for e in mt.list_entries(mt.api(), lst)):
        return _flash("/guard", err="That entry is no longer on the router.")
    try:
        mt.api(write=True).path("ip", "firewall", "address-list").remove(eid)
    except Exception as e:
        return _fail(req, e, back="/guard", extra=f"/ip firewall address-list remove numbers={eid}")
    log(user, "guard-unban", f"{lst} {eid}")
    return _flash("/guard", msg="Removed from the ban list.")

@app.post("/guard/trusted")
def guard_trusted(text: str = Form(""), user=Depends(auth)):
    c = store.conn()
    try:
        clean = guard.save_trusted(c, text)
    except ValueError as e:
        return _flash("/guard", err=f"Trusted addresses must be valid addresses or networks ({e}).")
    finally:
        c.close()
    log(user, "guard-trusted", f"{len(clean.split())} entries")
    return _flash("/guard", msg="Trusted addresses saved. Build or rebuild a guard to put them on the router.")


@app.post("/guard/refresh")
def guard_refresh(user=Depends(ready)):
    c = store.conn()
    try:
        a = mt.api()
        devices.save_router(c, mt.interface_addresses(a))
        guard.save_detected(c, mt.router_services(a))
    finally:
        c.close()
    return _flash("/guard", msg="Read the router's addresses and service settings.")

@app.post("/guard/custom")
def guard_custom_save(cid: str = Form(""), name: str = Form(""), tcp: str = Form(""), udp: str = Form(""), per_hour: int = Form(10), user=Depends(auth)):
    c = store.conn()
    try:
        svc = guard.validate_custom(c, name, tcp, udp, per_hour, cid)
        guard.save_custom(c, svc)
    except ValueError as e:
        return _flash("/guard", err=str(e))
    finally:
        c.close()
    log(user, "guard-custom", f"{svc['id']} {svc['ports']}")
    return _flash("/guard", msg=f"{svc['name']} saved. New connections to these ports are counted from now on. Select it in the list and choose Protect to build its guard.")

@app.post("/guard/custom/delete")
def guard_custom_delete(cid: str = Form(...), user=Depends(auth)):
    c = store.conn()
    try:
        if cid not in {x["id"] for x in guard.custom(c)}:
            raise HTTPException(404, "No such custom service")
    finally:
        c.close()
    _, st, _, _, rerr = _guard_router()
    if cid in st:
        return _flash("/guard", err="This service still has guard rules on the router. Remove its guard first.")
    c = store.conn()
    try:
        guard.delete_custom(c, cid)
    finally:
        c.close()
    log(user, "guard-custom-delete", cid)
    return _flash("/guard", msg="Custom service removed.")


# ---------- router log ----------
@app.get("/logs")
def logs_page(req: Request, q: str = "", only: str = "all", n: int = 200, user=Depends(auth)):
    n, only, q = (n if n in (100, 200, 500) else 200), (only if only in ("all", "failures") else "all"), q.strip()[:80]
    rows, err, total = [], "", 0
    try:
        entries = list(mt.api().path("log"))
        total = len(entries)
        c = store.conn()
        try:
            own, known = logwatch.context(c, (mt.load() or {}).get("host", ""))
        finally:
            c.close()
        for e in reversed(entries):                                   # newest first
            r = logwatch.parse(e, own, known)
            if (only == "failures" and not r) or (q and q.lower() not in f"{e.get('topics', '')} {e.get('message', '')}".lower()):
                continue
            rows.append({"time": e.get("time", ""), "topics": e.get("topics", ""), "message": e.get("message", ""), "parsed": r,
                         "name": logwatch.service_name(r["svc"]) if r else ""})
            if len(rows) >= n:
                break
    except Exception as ex:
        err = f"{type(ex).__name__}: {ex}"
    return page(req, "logs.html", rows=rows, q=q, only=only, n=n, err=err, total=total, logstate=collector.STATE.get("log"))
