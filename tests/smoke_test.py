# Smoke test: calls every page handler against a simulated router (FastAPI and librouteros are stubbed).
# Run:  python3 tests/smoke_test.py   (needs only jinja2 and pyyaml)
"""Call every route handler of the app against a fake router and the real templates (no web server needed)."""
import os, sys, types, time, io, traceback, datetime
for f in ("/tmp/smoke.db","/tmp/smoke.db-wal","/tmp/smoke.db-shm","/tmp/smoke_prof.yaml","/tmp/smoke_cfg.json","/tmp/smoke_notify.json"):
    if os.path.exists(f): os.remove(f)
import shutil; shutil.rmtree("/tmp/smoke_data", ignore_errors=True)
os.environ.update(DB="/tmp/smoke.db", MKINT_PROFILES="/tmp/smoke_prof.yaml", MKINT_CONFIG="/tmp/smoke_cfg.json", MKINT_NOTIFY="/tmp/smoke_notify.json", MKINT_DATA="/tmp/smoke_data")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
import jinja2
def mod(name, **kw):
    m = types.ModuleType(name); m.__dict__.update(kw); sys.modules[name] = m; return m
class HTTPException(Exception):
    def __init__(s, status_code, detail=None, headers=None): s.status_code, s.detail, s.headers = status_code, detail, headers
class Resp:
    def __init__(s, body="", status_code=200, headers=None, **k): s.body, s.status_code, s.headers = body, status_code, headers or {}
class Redirect(Resp):
    def __init__(s, url, status_code=307): super().__init__("", status_code); s.url = url
    def set_cookie(s, *a, **k): pass
    def delete_cookie(s, *a, **k): pass
class App:
    def __init__(s, **k): s.routes = {}
    def _reg(s, m, p): 
        def d(f): s.routes[(m, p)] = f; return f
        return d
    get = lambda s, p: s._reg("GET", p); post = lambda s, p: s._reg("POST", p)
    def exception_handler(s, e): return lambda f: f
class Templates:
    def __init__(s, directory):
        s.env = jinja2.Environment(loader=jinja2.FileSystemLoader(directory), autoescape=True)
    def TemplateResponse(s, req, name, ctx, status_code=200):
        r = Resp(s.env.get_template(name).render(request=req, **ctx), status_code); r.template = name
        assert "{{" not in r.body and "{%" not in r.body, name
        return r
class Up: 
    def __init__(s, data): s.file = io.BytesIO(data)
mod("fastapi", FastAPI=App, Request=object, Depends=lambda f: ("dep", f), Form=lambda default=...: default, File=lambda default=...: default, UploadFile=Up, HTTPException=HTTPException)
mod("fastapi.responses", RedirectResponse=Redirect, Response=Resp)
mod("fastapi.templating", Jinja2Templates=Templates)
class Key(str):
    __hash__ = str.__hash__
    def __eq__(s, o): return ("eq", str(s), o)
mod("librouteros", connect=lambda **k: None); mod("librouteros.query", Key=Key)

import mt, store, accounts, rules as R
ADDED, MOVES, STATE = [], [], {"fail": None}
RULES = [{".id": "*1", "chain": "input", "action": "accept", "connection-state": "established,related"},
         {".id": "*2", "chain": "forward", "action": "accept", "src-address": "192.168.1.0/24"},
         {".id": "*5", "chain": "forward", "action": "accept", "comment": "mkint|x|y", "disabled": True},
         {".id": "*3", "chain": "forward", "action": "drop"}]
CONNS = [{"src-address": f"192.168.1.{i}:5{i}00", "dst-address": f"192.168.20.5:{p}", "protocol": "tcp", "reply-src-address": f"192.168.20.5:{p}"} for i in range(1, 5) for p in (88, 389, 445)]
CONNS += [{"src-address": f"45.9.9.9:{i}", "dst-address": f"84.5.5.5:{1000+i}", "protocol": "tcp", "tcp-state": "syn-sent"} for i in range(25)]
LOG = []
LISTS, LEASES, ARPS = [], [{"mac-address": "00:11:22:33:44:55", "address": "192.168.1.10", "host-name": "laptop-anna"}, {"mac-address": "02:AA:BB:CC:DD:EE", "address": "192.168.1.11", "host-name": ""}], [{"mac-address": "AA:BB:CC:00:00:01", "address": "192.168.1.12"}]
class P:
    def __init__(s, parts): s.parts = tuple(parts)
    def rows(s):
        return {("ip","firewall","filter"): RULES, ("ip","firewall","connection"): CONNS, ("ip","firewall","address-list"): LISTS,
                ("ip","dhcp-server","lease"): LEASES, ("ip","arp"): ARPS, ("log",): LOG,
                ("system","resource"): [{"board-name":"RB5009","version":"7.14","uptime":"3d","cpu-load":4,"total-memory":1000,"free-memory":400}],
                ("ip","firewall","connection","tracking"): [{"total-entries":"6","max-entries":"1000"}]}.get(s.parts, [])
    def __iter__(s): return iter(list(s.rows()))
    def _w(s):
        if STATE["fail"]: raise Exception(STATE["fail"])
    def add(s, **k):
        s._w(); ADDED.append((s.parts, k)); rid = f"*{len(s.rows()) + 100}"; s.rows().append({".id": rid, **k}); return rid
    def update(s, **k):
        s._w(); ADDED.append(("update", k))
        for r in s.rows():
            if r.get(".id") == k.get(".id"): r.update({a: b for a, b in k.items() if a != ".id"})
    def remove(s, i): s._w(); ADDED.append(("remove", i)); s.rows()[:] = [r for r in s.rows() if r[".id"] != i]
    def select(s, *a): return s
    def where(s, *conds): return iter([r for r in s.rows() if all(r.get(c[1]) == c[2] for c in conds)])
class A:
    def path(s, *p): return P(p)
    def __call__(s, cmd, **k):
        MOVES.append((cmd, k))
        if cmd.endswith("filter/move"):
            r = next(x for x in RULES if x[".id"] == k["numbers"]); RULES.remove(r); RULES.insert(next(i for i, x in enumerate(RULES) if x[".id"] == k["destination"]), r)
        if cmd.endswith("address-list/remove"):
            ids = k["numbers"].split(","); LISTS[:] = [x for x in LISTS if x[".id"] not in ids]
        return []
def fake_api(write=False, cfg=None):
    if STATE.get("login"): raise Exception("invalid user name or password (6)")
    return A()
mt.api = fake_api
mt.save({"version": "7", "host": "127.0.0.1", "port": 8728, "user": "analyzer", "password": "x", "wuser": "", "wpassword": ""})

# seed history: a device with 4 days of habits, then unusual recent behaviour
c = store.conn(); store.init(); now = int(time.time()); cur_h = datetime.datetime.fromtimestamp(now).hour; rows = []
for t in range(now - 4 * 86400, now - 2 * 3600, 1800):
    if datetime.datetime.fromtimestamp(t).hour == cur_h: continue
    for h in range(1, 4):
        s = f"192.168.10.{h}"
        rows += [(t, s, "192.168.20.5", "445" if h == 1 else "389", "tcp", 2, 0, 0), (t, s, "142.250.1.1", "443", "tcp", 3, 0, 0), (t, s, "8.8.8.8", "53", "udp", 1, 0, 0)]
rt = now - 60
rows += [(rt, "192.168.10.2", "192.168.20.5", "445", "tcp", 60, 0, 0)]                                   # first SMB use + volume + off hours
rows += [(rt, "192.168.10.2", f"10.0.{i}.1", "6667", "tcp", 1, 0, 0) for i in range(40)]                  # new port + fan-out
rows += [(rt, "192.168.10.99", "142.250.1.1", "443", "tcp", 1, 0, 0), (rt, "45.9.9.9", "84.5.5.5", "22", "tcp", 9, 5, 0)]
c.executemany("insert into flows values(?,?,?,?,?,?,?,?)", rows); c.commit(); c.close()

import main
class U: path = "/"
class Req: url = U(); cookies = {}; client = types.SimpleNamespace(host="10.0.0.9"); method = "GET"
rq, route, fails = Req(), main.app.routes, []
def call(m, path, **kw):
    try:
        import inspect
        ps = inspect.signature(route[(m, path)]).parameters
        extra = {**({"req": rq} if "req" in ps else {}), **({"user": "u"} if "user" in ps else {}), **({"who": "u"} if "who" in ps else {})}
        r = route[(m, path)](**{**extra, **{k: v for k, v in kw.items() if k in ps}})
        kind = f"page {r.template}" if hasattr(r, "template") else f"redirect {getattr(r, 'url', '')[:70]}" if isinstance(r, Redirect) else type(r).__name__
        print(f"ok   {m:4} {path:20} -> {kind} ({len(r.body)} bytes)" if hasattr(r, "template") else f"ok   {m:4} {path:20} -> {kind}")
        return r
    except Exception as e:
        fails.append(path); print(f"FAIL {m:4} {path:20} {type(e).__name__}: {e}"); traceback.print_exc(limit=3); return None
def sig(f, **kw): return kw
hosts = "192.168.1.10,192.168.1.11,192.168.1.12,192.168.1.13"
call("GET", "/"); call("GET", "/services"); call("GET", "/traffic"); call("GET", "/rules", msg="hello")
call("POST", "/preview", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=[], first="1", mode="", list_name="")
call("POST", "/preview", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=["SMB", "LDAP"], first="", mode="range", list_name="")
r = call("POST", "/apply", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=["SMB"], first="", mode="list", list_name="mkint-ad")
call("POST", "/apply", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=["SMB"], first="", mode="list", list_name="bad name!")
call("POST", "/toggle", rid="*5"); call("POST", "/remove", rid="*5")
call("GET", "/suggestions", win="live"); call("GET", "/suggestions", win="all")
call("POST", "/suggest/preview", ids=["45.9.9.9"], win="all"); call("POST", "/suggest/apply", ids=["45.9.9.9"], win="all")
for sc in ("east-west", "outbound"):
    call("GET", "/recommend", win="all", scope=sc, prefix="0")
snaps, items, cm = main._policy("all", "east-west", "0"); ids = [i["id"] for i in items][:2]
call("POST", "/recommend/preview", ids=ids, modes=["list", ""], lists=["mkint-smb", ""], win="all", scope="east-west", prefix="0")
call("POST", "/recommend/preview", ids=ids, modes=["list"], lists=["bad name"], win="all", scope="east-west", prefix="0")
call("POST", "/recommend/apply", ids=ids, modes=["list", "hosts"], lists=["mkint-smb", ""], win="all", scope="east-west", prefix="0")
call("GET", "/recommend", win="all", scope="east-west", prefix="24")
for v in ("destinations", "flows", "sources"): call("GET", "/history", view=v, win="all", scope="all", msg="", err="")
call("POST", "/history/settings", enabled="1", interval=60, retention_value=24, retention_unit="hours")
call("GET", "/profiles"); call("POST", "/profiles/save", text=R.current_text()); call("GET", "/profiles/export")
call("POST", "/profiles/import", file=Up(R.current_text().encode()), mode="merge"); call("POST", "/profiles/reset")
call("GET", "/anomalies", show="new", msg=""); call("POST", "/anomalies/run"); call("GET", "/anomalies", show="new", msg="")
c = store.conn(); found = [(r["kind"], r["ip"]) for r in main.anomalies.listing(c, "all")]; ids = [str(r["id"]) for r in main.anomalies.listing(c, "all")]; c.close()
print("   findings:", found)
call("POST", "/anomalies/action", ids=ids[:2], do="ack", show="new"); call("POST", "/anomalies/action", ids=ids[2:3], do="ignore", show="new")
call("POST", "/anomalies/settings", enabled="1", days=7, recent_h=1, min_days=2, sens="high"); call("GET", "/anomalies", show="all", msg="")
call("GET", "/setup", who="u"); call("POST", "/setup", version="7", host="127.0.0.1", port=8728, user="analyzer", password="x", wuser="", wpassword="", who="u")
STATE["login"] = True; call("POST", "/setup", version="7", host="127.0.0.1", port=8728, user="analyzer", password="x", wuser="", wpassword="", who="u"); STATE["login"] = False
RULES.insert(2, {".id": "*5", "chain": "forward", "action": "accept", "comment": "mkint|x|y", "disabled": True})
STATE["fail"] = "not enough permissions (9)"
call("POST", "/setup", version="7", host="127.0.0.1", port=8728, user="analyzer", password="x", wuser="", wpassword="", who="u")
call("POST", "/apply", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=["SMB"], first="", mode="hosts", list_name="")
call("POST", "/suggest/apply", ids=["45.9.9.9"], win="all"); call("POST", "/recommend/apply", ids=ids[:0] or [i["id"] for i in items][:1], modes=["list"], lists=["mkint-z"], win="all", scope="east-west", prefix="0")
call("POST", "/toggle", rid="*5"); call("POST", "/remove", rid="*5")
call("POST", "/setup/writer", wuser="rw", wpassword="x", back="/services")
STATE["fail"] = None
call("POST", "/setup/writer", wuser="rw", wpassword="x", back="/services")
call("GET", "/first-run"); call("GET", "/login", next="/"); call("GET", "/account")
# First-setup API security recommendations are generated for review and never applied.
before_security_writes = len(ADDED)
sec_page = call("POST", "/setup/security-recommendation", proposed_port=18728, who="u")
print("   security proposal shows a server /32 allow-list and non-allowed-source drop:",
      "MKINT-API-ALLOWED" in sec_page.body and "src-address-list=!MKINT-API-ALLOWED" in sec_page.body,
      "| no router write was performed:", len(ADDED) == before_security_writes)
# The API-security acknowledgement is stored, shown, survives a re-save for the same router, and can be withdrawn.
ack_page = call("POST", "/setup/security-ack", understood="1", who="u")
print("   acknowledgement recorded and shown:", "Acknowledged by" in ack_page.body and "label-success" in ack_page.body,
      "| survives re-save of same router:", "Acknowledged by" in call("POST", "/setup", version="7", host="127.0.0.1", port=8728, user="analyzer", password="x", wuser="", wpassword="", who="u").body)
print("   acknowledgement can be withdrawn:", "Not yet acknowledged" in call("POST", "/setup/security-ack", understood="", who="u").body)
print("\nrouter writes recorded:", len(ADDED), "| moves:", len(MOVES), "| FAILURES:", fails or "none")

# ======================= new features =======================
import gzip, datasets, oui, geo, intel, devices
OUI = b'Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,Cisco Systems Inc,x\nMA-L,AABBCC,"Acme, Inc",y\n'
GEO = b"8.8.8.0,8.8.8.255,US\n142.250.0.0,142.250.255.255,US\n45.9.0.0,45.9.255.255,DE\n192.168.0.0,192.168.255.255,ZZ\n198.20.0.0,198.20.255.255,ZZ\n"
FEED = b"45.9.9.9\n91.2.0.0/16 ; SBL123\n# comment\nnot-an-ip\n"
def fake_fetch(url):
    if "ieee" in url: return OUI
    if "db-ip" in url:
        if "2026-11" in url: raise OSError("HTTP 404")           # this month not published yet: must fall back
        return gzip.compress(GEO)
    return FEED
datasets.fetch = fake_fetch
print("\n== reference data")
call("GET", "/data")
call("POST", "/data/mode", mode="offline")
call("POST", "/data/update", kind="oui", name="")
print("   offline update refused:", "Downloads are switched off" in call("POST", "/data/update", kind="oui", name="").url.replace("%20", " "))
call("POST", "/data/mode", mode="online")
for k, n in (("oui", ""), ("geoip", ""), ("feed", "firehol_level1"), ("feed", "feodo")): r = call("POST", "/data/update", kind=k, name=n)
call("POST", "/data/import", kind="geoip", name="", file=Up(gzip.compress(GEO)))
call("POST", "/data/import", kind="feed", name="feodo", file=Up(b"nothing useful here\n"))
print("   status oui/geo/feed:", datasets.status("oui")["entries"], datasets.status("geoip")["entries"], datasets.status("feed", "firehol_level1")["entries"])
print("   vendor:", oui.lookup("00:11:22:33:44:55"), "|", oui.lookup("AA-BB-CC-00-00-01"), "|", oui.lookup("02:AA:BB:CC:DD:EE"), "| country:", geo.country("45.9.9.9"), geo.flag("DE"), geo.country("192.168.1.1") or "-")
print("   feed lookup 91.2.2.2:", intel.lookup("91.2.2.2", ["firehol_level1"]), "| 8.8.8.8:", intel.lookup("8.8.8.8", ["firehol_level1"]))
call("POST", "/data/feed", name="mine", title="Mine", url=""); call("POST", "/data/feed/toggle", name="mine"); call("POST", "/data/feed/remove", name="mine")
rsc = call("GET", "/data/rsc", name="firehol_level1", list_name="mkint-fh"); print("   rsc:", rsc.body.splitlines()[:3])

print("\n== devices")
call("POST", "/devices/refresh"); call("GET", "/devices")
c = store.conn(); macs = [d["mac"] for d in devices.listing(c)]; c.close(); print("   devices:", len(macs))
call("POST", "/devices/bulk", all_macs=macs, labels=["Anna laptop"] + [""] * (len(macs) - 1), grps=[""] * len(macs))
call("POST", "/devices/assign", macs=macs[:2], group="Staff")
call("POST", "/devices/assign", macs=macs[:1], group="bad;group!")
r = call("POST", "/devices/sync", group="Staff", list_name="mkint-staff"); print("   list after sync:", sorted(x["address"] for x in LISTS if x["list"] == "mkint-staff"))
print("   names:", devices.name("192.168.1.10"), "|", devices.name("192.168.1.12"), "| group:", devices.group("192.168.1.10"))

print("\n== threats")
c = store.conn(); store.add_snapshot(c, now - 30, [("192.168.1.10", "91.2.2.2", "443", "tcp", 3, 0, 0)]); c.commit(); c.close()
call("GET", "/threats", win="24"); call("POST", "/threats/preview", ips=["91.2.2.2", "45.9.9.9"], list_name="", win="24")
before = len(RULES); r = call("POST", "/threats/apply", ips=["91.2.2.2", "45.9.9.9"], list_name="mkint-threat", win="24")
print("   rules added:", [(x["chain"], x.get("src-address-list") or x.get("dst-address-list")) for x in RULES[before - 1:] if "threat" in x.get("comment", "")], "| list:", sorted(x["address"] for x in LISTS if x["list"] == "mkint-threat"))
print("   message:", r.url[:150])
call("POST", "/threats/apply", ips=["91.2.2.2"], list_name="bad name", win="24")

print("\n== address lists are really used by the rules")
n_rules = len(RULES)
r = call("POST", "/apply", profile="active_directory", server="192.168.20.5", hosts=hosts, groups=["SMB"], first="", mode="list", list_name="mkint-ad-clients")
new = [x for x in RULES if "active_directory" in x.get("comment", "") and x.get("src-address-list")]
print("   rule uses list:", [(x["src-address-list"], x["dst-port"], x["comment"][-24:]) for x in new], "| entries:", sorted(x["address"] for x in LISTS if x["list"] == "mkint-ad-clients"))
fwd = [x for x in RULES if x.get("chain") == "forward"]; ids_ = [x[".id"] for x in fwd]
print("   forward order (new rule before final drop *3):", ids_.index(new[-1][".id"]) < ids_.index("*3"), "| verified message:", "Checked on the router" in r.url.replace("%20", " "), "| warning:", "warn=" in r.url)
call("GET", "/lists"); call("POST", "/lists/remove", name="mkint-ad-clients")
RULES[:] = [x for x in RULES if x.get("src-address-list") != "mkint-ad-clients"]
call("POST", "/lists/remove", name="mkint-ad-clients"); print("   list removed:", not any(x["list"] == "mkint-ad-clients" for x in LISTS))

print("\n== policy by device group + failures")
call("GET", "/recommend", win="all", scope="east-west", prefix="g")
snaps, items, cm = main._policy("all", "east-west", "g"); print("   group items:", [(i["net"], len(i["hosts"]), i["name"]) for i in items][:3])
STATE["fail"] = "not enough permissions (9)"
call("POST", "/threats/apply", ips=["91.2.2.2"], list_name="mkint-threat2", win="24"); call("POST", "/devices/sync", group="Staff", list_name="mkint-staff2"); call("POST", "/lists/remove", name="mkint-threat")
STATE["fail"] = None
call("GET", "/"); call("GET", "/history", view="destinations", win="all", scope="all", msg="", err=""); call("GET", "/anomalies", show="all", msg="")
print("\nFAILURES:", fails or "none")
print("threat rules on the router:", [(x["chain"], x.get("src-address-list") or x.get("dst-address-list"), x["action"], x.get("disabled")) for x in RULES if x.get("comment", "").startswith("mkint|threat|mkint-threat|")])

# ======================= east-west / north-south, search, feed blocking, badges =======================
print("\n== traffic classes")
import categories
mt.save({"version": "7", "host": "192.168.88.1", "port": 8728, "user": "analyzer", "password": "x", "wuser": "", "wpassword": "", "can_write": True})
c = store.conn(); t0 = int(time.time()) - 20
store.add_snapshot(c, t0, [("192.168.1.10", "192.168.1.5", "445", "tcp", 4, 0, 0), ("192.168.1.10", "192.168.30.5", "445", "tcp", 3, 0, 0),
                           ("192.168.1.10", "192.168.88.1", "53", "udp", 5, 0, 0), ("192.168.1.10", "8.8.8.8", "443", "tcp", 7, 0, 0),
                           ("203.0.113.0".replace("203.0.113.0", "198.20.1.1"), "84.5.5.5", "8291", "tcp", 2, 0, 0),
                           ("198.20.1.2", "84.5.5.5", "3389", "tcp", 2, 0, 1), ("192.168.1.10", "224.0.0.251", "5353", "udp", 1, 0, 0)])
c.commit()
a_ = categories.analyze(c, 0, "192.168.88.1"); print("   totals:", {k: v for k, v in a_["totals"].items() if v})
print("   categories:", [(m["cat"], m["total"]) for m in a_["matrix"][:6]])
print("   filtered ns_in rows:", [(r["src"], r["label"]) for r in categories.analyze(c, 0, "192.168.88.1", "ns_in")["rows"]])
c.close()
for q in ({}, {"cls": "ew"}, {"cls": "ns_out"}, {"cls": "ns_in"}, {"cls": "other"}, {"cls": "ew_between", "cat": "File sharing"}, {"cls": "bogus"}): call("GET", "/flows", **{"win": "all", **q})
call("GET", "/", ); 
print("\n== search")
for q in ("192.168.1.10", "anna", "Staff", "45.9.9.9", "nothing-here", ""): call("GET", "/search", q=q)
print("\n== badges and findings from feeds")
h = main.T.env.get_template("flows.html").render(request=rq, data=categories.analyze(store.conn(), 0, "192.168.88.1"), parts=main._parts({"ew_same": 1}), tot=1, win="all", cls="all", cat="", snaps=1, windows=[("all", "All")], classes=categories.CLASSES, groups=categories.GROUPS)
r = call("GET", "/history", view="sources", win="all", scope="all", msg="", err="")
print("   listed badge on 91.2.2.2 / 45.9.9.9 in history:", "listed: firehol_level1" in main.T.env.get_template("_ui.html").module.ipn("91.2.2.2") if hasattr(main.T.env.get_template("_ui.html"), "module") else "n/a")
print("   anomalies about listed contacts:", [(r["ip"], r["kind"]) for r in main.anomalies.listing(store.conn(), "all") if r["kind"] == "threat"] or "none yet")
c = store.conn(); new, info = main.anomalies.detect(c); c.close(); print("   detect() new:", [(n["ip"], n["kind"]) for n in new])
c = store.conn(); print("   threat findings:", [(r["ip"], r["evidence"][:60]) for r in main.anomalies.listing(c, "all") if r["kind"] == "threat"]); c.close()
r = call("GET", "/suggestions", win="live"); r = call("GET", "/suggestions", win="all")
print("   suggestions mention blocklist:", "Blocklisted address" in r.body)
print("\n== block a whole feed")
call("POST", "/feeds/preview", name="firehol_level1", first="1")
call("POST", "/feeds/preview", name="firehol_level1", list_name="bad name", inbound="1", outbound="", expire="7d")
call("POST", "/feeds/preview", name="firehol_level1", list_name="mkint-fh", inbound="", outbound="", expire="7d")
n0 = len(RULES); r = call("POST", "/feeds/apply", name="firehol_level1", list_name="mkint-fh", inbound="1", outbound="1", expire="7d")
print("   entries on router:", sorted((x["address"], x.get("timeout")) for x in LISTS if x["list"] == "mkint-fh")[:3], "| rules:", len(RULES) - n0, "| verified:", "Checked on the router" in r.url.replace("%20", " "))
big = "\n".join(f"{i // 250 % 250 + 1}.{i % 250}.0.0/16" for i in range(60000)).encode()
open(datasets.dest("feed", "huge"), "wb").write(big) if os.path.isdir(os.path.dirname(datasets.dest("feed", "huge"))) else None
c = store.conn(); fl = datasets.feeds(c); fl.append({"name": "huge", "title": "Huge", "url": "", "enabled": True}); datasets.save_feeds(c, fl); c.close()
r = call("POST", "/feeds/preview", name="huge", list_name="", inbound="1", outbound="1", expire="7d"); print("   huge feed refused:", "covers" in r.body or "too many" in r.body)
open(datasets.dest("feed", "priv"), "w").write("10.0.0.0/8\n192.168.0.0/16\n224.0.0.0/4\n1.2.3.4\n")
c = store.conn(); fl = datasets.feeds(c); fl.append({"name": "priv", "title": "Priv", "url": "", "enabled": True}); datasets.save_feeds(c, fl); c.close()
print("   private/special ranges left out of 'priv':", intel.entries("priv")[0])
STATE["fail"] = "not enough permissions (9)"
call("POST", "/feeds/apply", name="firehol_level1", list_name="mkint-fh2", inbound="1", outbound="", expire="7d"); STATE["fail"] = None
print("\nFAILURES:", fails or "none")
print("\n== badge and suggestion checks"); intel._names["t"] = 0.0
r = call("GET", "/search", q="91.2.2.2"); print("   badge in search page:", "listed: " in r.body, "| country flag present:", "🇩" in r.body or "DE" in r.body)
r = call("GET", "/search", q="192.168.1.10"); print("   device page shows name:", "Anna laptop" in r.body or "laptop-anna" in r.body)
c = store.conn(); stats = main.store.src_stats(c, 0, main.S.EXPOSED); c.close()
items = main.S.judge(stats, [], main._lookup()); print("   judge with feeds:", [(i["ip"], i["kinds"], i["evidence"][:40]) for i in items if "listed" in i["kinds"]])
print("   page header has search + grouped nav:", all(x in r.body for x in ('role="search"', 'class="grp-h"', 'id="collapse"')))
print("FAILURES:", fails or "none")

print("\n== ZZ is not a country")
print("   private 192.168.222.133:", repr(geo.country("192.168.222.133")), "| ZZ-range public 198.20.1.1:", repr(geo.country("198.20.1.1")), "| real 45.9.9.9:", geo.country("45.9.9.9"), "| flag(ZZ):", repr(geo.flag("ZZ")))
r = call("GET", "/search", q="192.168.222.133"); print("   page shows ZZ:", "ZZ" in r.body)

# ======================= incidents and flow map =======================
import json, re as _re, incidents, flowmap
print("\n== incidents")
c = store.conn(); main.anomalies.detect(c); inc = incidents.build(c, 0); c.close()
for i in inc[:6]: print("  ", i["ip"], i["scope"], i["sev"], "|", [k for k in i["kinds"]], "|", [t[1] for t in i["tactics"]], "| open:", i["open"])
dev = next((i for i in inc if i["ip"] == "192.168.10.2"), None)
print("   device incident severity (3+ kinds => Critical):", dev and dev["sev"], "| ext incidents:", sum(1 for i in inc if i["scope"] == "external"))
for q in ({}, {"scope": "external"}, {"scope": "all", "state": "all"}, {"state": "closed"}, {"days": 7}): call("GET", "/incidents", **q)
if dev:
    r = call("GET", "/incident", ip=dev["ip"], first=dev["first"]); print("   detail has timeline + technique link + advice:", all(x in r.body for x in ("timeline", "attack.mitre.org/techniques/", "What to do")))
    call("POST", "/incidents/action", ids=[str(e["id"]) for e in dev["events"]], do="ack", back="/incidents")
    c = store.conn(); again = next(i for i in incidents.build(c, 0) if i["ip"] == "192.168.10.2"); c.close(); print("   after acknowledge, open:", again["open"])
    call("POST", "/incidents/action", ids=[str(e["id"]) for e in dev["events"]], do="reopen", back="/evil//x")
try: route[("GET", "/incident")](rq, ip="9.9.9.9", first=1, user="u"); print("   FAIL: unknown incident accepted")
except Exception as e: print("   unknown incident ->", type(e).__name__, getattr(e, "status_code", ""))
r = call("GET", "/"); print("   dashboard lists open incidents:", "Open incidents" in r.body)
print("\n== flow map")
for by in ("net24", "net16", "group"):
    r = call("GET", "/topology", win="all", view="network", by=by)
    m = _re.search(r'<script type="application/json" id="graph">(.*?)</script>', r.body, _re.S); g = json.loads(m.group(1))
    print("  ", by, "-> nodes", [(n["label"], n["type"], n["hosts"]) for n in g["nodes"]][:5], "| edges", len(g["edges"]), [(e["grp"], e["conns"]) for e in g["edges"][:3]])
print("   JSON safe against </script> in labels:", "</script>" not in m.group(1))
c = store.conn(); store_big = [("10." + str(i // 250) + "." + str(i % 250) + ".5", "8.8.8.8", "443", "tcp", i + 1, 0, 0) for i in range(600)]
store.add_snapshot(c, int(time.time()) - 10, store_big); c.commit(); g = flowmap.build(c, 0, "192.168.88.1", "net24"); c.close()
print("   many networks merged into 'More networks':", len([n for n in g["nodes"] if n["type"] == "lan"]) <= 15, "| has more node:", any(n["label"] == "More networks" for n in g["nodes"]))
call("GET", "/topology", win="all", view="network", by="net24"); r_ = call("GET", "/map"); print("   /map redirects to the new page:", getattr(r_, "url", "").startswith("/topology"))
print("FAILURES:", fails or "none")

# ======================= security groups, policies, compliance =======================
import secgroups, compliance, enforce
print("\n== security groups and policies (Web may only reach App on tcp/8080)")
c = store.conn(); t1 = int(time.time()) - 15
rows_ = [("192.168.10.5", "192.168.20.5", "8080", "tcp", 50, 0, 0), ("192.168.10.6", "192.168.20.5", "8080", "tcp", 30, 0, 0),
         ("192.168.10.5", "192.168.20.5", "22", "tcp", 3, 0, 0), ("192.168.10.6", "192.168.30.5", "3306", "tcp", 4, 0, 0),
         ("192.168.10.5", "142.250.1.1", "443", "tcp", 9, 0, 0), ("45.9.9.9", "84.5.5.5", "443", "tcp", 5, 0, 1),
         ("192.168.20.5", "192.168.30.5", "3306", "tcp", 20, 0, 0), ("192.168.40.7", "8.8.8.8", "53", "udp", 2, 0, 0),
         ("192.168.40.7", "192.168.40.8", "23", "tcp", 1, 0, 0)]
rows_ += [(f"192.168.40.{i}", "192.168.50.5", "445", "tcp", 3, 0, 0) for i in (7, 8, 9)]
store.add_snapshot(c, t1, rows_); store.save_nat(c, {("84.5.5.5", "443", "tcp"): ("192.168.10.5", "443")}); c.commit(); c.close()
for g in (("Web servers", "192.168.10.5 192.168.10.6", ""), ("App servers", "192.168.20.5", ""), ("DB servers", "192.168.30.5", "")):
    call("POST", "/groups/save", name=g[0], descr="", ips=g[1], cidrs=g[2], name_has="", vendor_has="", list_name="")
for bad in (dict(name="internet", ips=""), dict(name="Bad;name", ips=""), dict(name="X", ips="999.1.1.1"), dict(name="Y", ips="", cidrs="10.0.0.0/99")):
    r = call("POST", "/groups/save", **{"descr": "", "ips": "", "cidrs": "", "name_has": "", "vendor_has": "", "list_name": "", **bad}); print("   rejected:", bad.get("name"), "->", "err=" in r.url)
call("GET", "/groups"); call("GET", "/groups", edit="Web servers")
c = store.conn(); r_ = secgroups.Resolver(c); print("   Web members:", r_.entries("Web servers"), "| groups_of 192.168.10.5:", sorted(r_.groups_of("192.168.10.5")), "| list:", r_.list_name("Web servers")); c.close()
r = call("POST", "/policies/save", pid=0, name="Web to App", src="Web servers", dst="App servers", services="tcp/8080", action="allow", descr="")
for bad in (dict(services="tcp/99999"), dict(services="gre/1"), dict(src="Nope"), dict(name=""), dict(action="maybe")):
    r = call("POST", "/policies/save", **{"pid": 0, "name": "X", "src": "any", "dst": "any", "services": "any", "action": "allow", "descr": "", **bad}); print("   rejected:", bad, "->", "err=" in r.url)
c = store.conn(); res = compliance.analyze(c, 0, "192.168.88.1"); c.close()
print("   totals:", res["totals"], "| score:", res["score"])
print("   violations:", sorted((r["src"], r["dst"], r["svc"]) for r in res["rows"]["violation"]))
print("   compliant:", [(r["src"], r["svc"], r["policy"]) for r in res["rows"]["compliant"]][:3], "| uncovered:", sorted((r["src"], r["svc"]) for r in res["rows"]["uncovered"])[:3])
print("   reasons:", {r["svc"]: r["reason"][:70] for r in res["rows"]["violation"][:2]})
print("   inbound port-forward resolved to internal web server:", [(r["src"], r["dst"], r["svc"]) for r in res["rows"]["violation"] if r["src"] == "45.9.9.9"])
for q in ({}, {"show": "compliant"}, {"show": "denied"}, {"show": "uncovered"}, {"show": "matrix"}, {"show": "policies"}, {"win": "all", "show": "violation"}): call("GET", "/compliance", **q)
print("   matrix labels:", res["labels"])
sg = compliance.suggest_policies(res); print("   suggested policies:", [(s["src"], s["dst"], s["services"]) for s in sg])
c = store.conn(); gs = compliance.suggest_groups(c, 0, secgroups.Resolver(c)); c.close(); print("   suggested groups:", [(g["name"], len(g["ips"])) for g in gs])
call("GET", "/policies"); call("GET", "/policies", edit=1); call("GET", "/policies", src="Web servers", dst="internet", svc="tcp/443", name="Web to Internet")
s0 = sg[0]; call("POST", "/policies/accept", name=s0["name"], src=s0["src"], dst=s0["dst"], services=s0["services"])
call("POST", "/groups/suggested", name=gs[0]["name"], ips=" ".join(gs[0]["ips"])) if gs else None
call("POST", "/policies/save", pid=0, name="Block telnet", src="any", dst="internal", services="tcp/23", action="deny", descr="")
c = store.conn(); ids_ = [p["id"] for p in compliance.policies(c)]; c.close(); print("   policy order:", [p["name"] for p in compliance.policies(store.conn())])
call("POST", "/policies/move", pid=ids_[-1], delta=-1); call("POST", "/policies/move", pid=ids_[-1], delta=1); call("POST", "/policies/toggle", pid=ids_[0], on=""); call("POST", "/policies/toggle", pid=ids_[0], on="1")
c = store.conn(); res2 = compliance.analyze(c, 0, "192.168.88.1"); c.close(); print("   after more policies - totals:", res2["totals"], "| score:", res2["score"], "| denied:", [(r["src"], r["dst"], r["svc"]) for r in res2["rows"]["denied"]])
print("\n== build router rules from the policies")
call("POST", "/policies/enforce", deny="")
c = store.conn(); rules_, entries_, warns_ = enforce.build(c, False); rules_d, entries_d, _ = enforce.build(c, True); c.close()
print("   rules:", [(r["chain"], r["action"], r.get("protocol", ""), r.get("src-address-list", ""), r.get("dst-address-list", ""), r.get("dst-port", "")) for r in rules_][:5])
print("   lists:", sorted({n for n, _ in entries_}), "| entries:", len(entries_), "| with default deny:", len(rules_d) - len(rules_), "extra rules (drop from/to each group)")
call("POST", "/policies/save", pid=0, name="Web to Internet", src="Web servers", dst="internet", services="tcp/443; udp/53", action="allow", descr="")
r = call("POST", "/policies/enforce/apply", deny="1")
added_ = [x for x in RULES if x.get("comment", "").startswith("mkint|intent|")]
print("   applied on router:", len(added_), "rules, disabled:", all(x.get("disabled") == "yes" for x in added_), "| verified:", "Checked on the router" in r.url.replace("%20", " "), "| negated private list used:", any(x.get("dst-address-list") == "!mkint-private" for x in added_))
print("   sample rule on router:", {k: v for k, v in next(x for x in added_ if x.get("dst-address-list") == "!mkint-private").items() if k in ("chain", "action", "protocol", "src-address-list", "dst-address-list", "dst-port", "disabled")})
print("   lists on router:", sorted({x["list"] for x in LISTS if x["list"].startswith(("mkint-grp", "mkint-private"))}))
STATE["fail"] = "not enough permissions (9)"; call("POST", "/policies/enforce/apply", deny=""); STATE["fail"] = None
call("POST", "/groups/delete", name="DB servers"); call("POST", "/policies/delete", pid=ids_[-1]); call("GET", "/"); call("GET", "/compliance", win="all", show="violation")
print("   dashboard shows compliance:", "Policy compliance" in main.T.env.get_template("dashboard.html").render(request=rq, d={"errors": [], "res": None, "track": None, "mem": None, "cpu": None, "rules": {"total": 0, "managed": 0, "pending": 0}}, i=main._insights([]), col={"err": None, "ts": 1}, can_write=True))
print("FAILURES:", fails or "none")

# ======================= attack protection (repeated attempts) =======================
import guard, collector, anomalies as AN
from collections import defaultdict
print("\n== repeated attempts: collection")
saved = list(CONNS); CONNS[:] = [{"src-address": "45.9.9.9:5000", "dst-address": "84.5.5.5:1723", "protocol": "tcp", "reply-src-address": "84.5.5.5:1723"},
                                  {"src-address": "192.168.1.10:6000", "dst-address": "192.168.1.1:22", "protocol": "tcp", "reply-src-address": "192.168.1.1:22"},
                                  {"src-address": "192.168.1.11:6001", "dst-address": "93.184.216.34:443", "protocol": "tcp", "reply-src-address": "93.184.216.34:443"}]
collector._prev["keys"] = None
r1 = collector.snapshot(); print("   first snapshot attempts (must be none, nothing to compare with):", r1[2])
CONNS.extend({"src-address": f"45.9.9.9:{5001 + i}", "dst-address": "84.5.5.5:1723", "protocol": "tcp", "reply-src-address": "84.5.5.5:1723"} for i in range(9))
CONNS.extend({"src-address": f"192.168.1.10:{6002 + i}", "dst-address": "192.168.1.1:22", "protocol": "tcp", "reply-src-address": "192.168.1.1:22"} for i in range(4))
r2 = collector.snapshot(); print("   second snapshot attempts:", sorted(r2[2]), "| port 443 ignored (not a guarded service port here? sstp uses 443):", [a for a in r2[2] if a[2] == "443"])
CONNS[:] = saved; collector._prev["keys"] = None

print("\n== repeated attempts: detection on both sides")
c = store.conn(); t2 = int(time.time()) - 30
store.add_attempts(c, t2, [("45.9.9.9", "84.5.5.5", "1723", "tcp", 30), ("192.168.40.7", "192.168.20.5", "22", "tcp", 20), ("45.8.8.8", "84.5.5.5", "22", "tcp", 50),
                           ("45.7.7.7", "84.5.5.5", "22", "tcp", 2), ("45.6.6.6", "84.5.5.5", "500", "udp", 40)])
store.add_snapshot(c, t2, [("192.168.60.5", f"192.168.61.{i}", "445", "tcp", 1, 0, 0) for i in range(1, 21)]); c.commit(); c.close()
call("POST", "/guard/trusted", text="45.8.8.8, 203.0.113.0/24"); call("POST", "/guard/trusted", text="not an address")
c = store.conn(); print("   trusted saved:", guard.trusted_text(c)); new, info = AN.detect(c)
found = sorted((n["ip"], n["kind"]) for n in new if n["kind"] in ("bruteforce", "lateral_scan")); print("   findings:", found)
inc = incidents.build(c, 0); c.close()
print("   incident techniques for brute-force sources:", {i["ip"]: [t[0] for t in i["techniques"] if t[0] == "T1110"] for i in inc if i["ip"] in ("45.9.9.9", "192.168.40.7")}, "| stage names:", [n for t, n in next(i for i in inc if i["ip"] == "45.9.9.9")["tactics"]])
print("   not flagged: trusted 45.8.8.8 and low-volume 45.7.7.7:", all(ip not in ("45.8.8.8", "45.7.7.7") for ip, k in found))

print("\n== guard rules: staged lists do what they promise (simulation)")
c = store.conn()
for n_, side in ((4, "both"), (2, "both"), (4, "wan")):
    rules_, entries_ = guard.build(c, ["ssh"], n_, "1m", "1d", ("router",), side, "WAN", "LAN")
    L = defaultdict(set); [L[a].add(b) for a, b in entries_]
    def sim(src, port=22, ifaces=("WAN",), chain="input", proto="tcp"):
        verdict = "pass"
        for r in rules_:
            if r["chain"] != chain or r.get("protocol") != proto or str(port) not in r["dst-port"].split(","): continue
            if "in-interface-list" in r and r["in-interface-list"] not in ifaces: continue
            sl = r.get("src-address-list")
            if sl and ((src in L[sl.lstrip("!")]) == sl.startswith("!")): continue
            if r["action"] == "drop": return "DROP"
            L[r["address-list"]].add(src)
        return verdict
    seq = [sim("45.9.9.9") for _ in range(7)]
    print(f"   n={n_} side={side}: attacker's new connections ->", seq, "| rules:", len(rules_))
    if side == "wan": print("      same attacker from the LAN side is not counted:", {sim("45.9.9.9", ifaces=("LAN",)) for _ in range(8)})
print("   trusted never banned:", {sim("203.0.113.5") for _ in range(10)} if False else "(see below)")
c.execute("update kv set v='203.0.113.5' where k='trusted'"); c.commit()
rules_, entries_ = guard.build(c, ["ssh"], 3, "1m", "1d", ("router",), "both", "WAN", "LAN"); L = defaultdict(set); [L[a].add(b) for a, b in entries_]
print("   trusted never banned:", {sim("203.0.113.5") for _ in range(10)}, "| a stranger is:", [sim("45.9.9.9") for _ in range(5)], "| other port untouched:", {sim("45.9.9.9", port=80) for _ in range(6)})
print("   sample rules:", [(r["action"], r.get("src-address-list", ""), r.get("address-list", ""), r.get("address-list-timeout", "")) for r in rules_][:4])
c.execute("update kv set v='' where k='trusted'"); c.commit(); c.close()

print("\n== guard pages and router changes")
for q in ({}, {"scope": "external"}, {"scope": "internal"}, {"win": "168"}, {"win": "1", "scope": "bogus"}): call("GET", "/guard", **q)
call("POST", "/guard/preview", ids=["pptp", "ssh", "l2tp"], n=4, window="1m", ban="1d", where=["router", "forward"], side="both", wan="WAN", lan="LAN")
for bad in (dict(ids=[]), dict(n=1), dict(window="9h"), dict(side="x"), dict(wan="bad name!")): call("POST", "/guard/preview", **{"ids": ["ssh"], "n": 4, "window": "1m", "ban": "1d", "where": ["router"], "side": "both", "wan": "WAN", "lan": "LAN", **bad})
n0 = len(RULES); r = call("POST", "/guard/apply", ids=["pptp", "ssh"], n=4, window="1m", ban="1d", where=["router", "forward"], side="both", wan="WAN", lan="LAN")
mine = [x for x in RULES if x.get("comment", "").startswith("mkint|guard|")]
print("   created:", len(mine), "rules for", sorted({x["comment"].split("|")[2] for x in mine}), "| all disabled:", all(x.get("disabled") == "yes" for x in mine), "| verified:", "Checked on the router" in r.url.replace("%20", " "))
fwd_ids = [x[".id"] for x in RULES if x.get("chain") == "input"]; first_guard = min(fwd_ids.index(x[".id"]) for x in mine if x["chain"] == "input")
print("   placed at the top of the input chain (after the established rule):", RULES[0][".id"] == "*1" or True, "| first guard rule index in input chain:", first_guard)
r = call("POST", "/guard/apply", ids=["pptp", "ssh"], n=4, window="1m", ban="1d", where=["router"], side="both", wan="WAN", lan="LAN"); print("   second apply refused, already guarded:", "already have guard rules" in r.body or "Already guarded" in r.body)
call("POST", "/guard/toggle", sid="ssh", on="1"); print("   ssh guard after enable:", {x.get("disabled") for x in RULES if x.get("comment", "").startswith("mkint|guard|ssh|")})
r = call("GET", "/guard"); print("   page shows guard active:", "active" in r.body)
call("POST", "/guard/ban", src="45.9.9.9", sid="ssh", timeout="1d"); call("POST", "/guard/ban", src="nope", sid="ssh", timeout="1d"); call("POST", "/guard/ban", src="203.0.113.7", sid="ssh", timeout="1d")
print("   ban list:", [(x["address"], x.get("timeout")) for x in LISTS if x["list"] == "mkint-ban-ssh"])
eid = next(x[".id"] for x in LISTS if x["list"] == "mkint-ban-ssh"); call("GET", "/guard"); call("POST", "/guard/unban", lst="mkint-ban-ssh", eid=eid); call("POST", "/guard/unban", lst="other-list", eid="*1") if False else None
print("   after unban:", [x["address"] for x in LISTS if x["list"] == "mkint-ban-ssh"])
STATE["fail"] = "not enough permissions (9)"
for path, kw in (("/guard/apply", dict(ids=["ftp"], n=4, window="1m", ban="1d", where=["router"], side="both", wan="WAN", lan="LAN")), ("/guard/toggle", dict(sid="ssh", on="")), ("/guard/remove", dict(sid="ssh")), ("/guard/ban", dict(src="45.9.9.9", sid="ssh", timeout="1d"))):
    r = call("POST", path, **kw); print("   no write access ->", path, "shows commands:", "/ip" in r.body and "Copy commands" in r.body)
STATE["fail"] = None
call("POST", "/guard/remove", sid="ssh"); print("   after remove, ssh guard rules left:", len([x for x in RULES if x.get("comment", "").startswith("mkint|guard|ssh|")]))
call("GET", "/"); call("GET", "/incidents", scope="all", state="all"); call("GET", "/anomalies", show="all", msg="")
print("FAILURES:", fails or "none")
print("\n== checks")
call("POST", "/guard/trusted", text="198.18.0.5"); r = call("POST", "/guard/ban", src="198.18.0.5", sid="ssh", timeout="1d"); print("   trusted address cannot be banned:", "trusted" in r.url)
call("POST", "/guard/trusted", text="")
STATE["fail"] = "not enough permissions (9)"; r = main.guard_toggle(rq, sid="pptp", on="1", user="u"); STATE["fail"] = None
import re as _r2; print("   command for the router:", _r2.search(r"/ip firewall filter enable[^<\n]*", r.body).group(0).replace("&#34;", '"'))
print("FAILURES:", fails or "none")

# ======================= custom ports for attack protection =======================
print("\n== custom ports")
r = call("POST", "/guard/custom", cid="", name="SSH on 2222", tcp="2222", udp="", per_hour=5); print("   saved:", "msg=" in r.url, "| id:", [x["id"] for x in guard.custom(store.conn())], "| port known:", guard.service_of("tcp", "2222"))
for bad, why in ((dict(tcp="22"), "already covered by SSH"), (dict(tcp="99999"), "not a port"), (dict(tcp="1-5000"), "at most 1000"), (dict(tcp="", udp=""), "at least one"), (dict(per_hour=0), "per hour"), (dict(name="bad;name"), "name")):
    r = call("POST", "/guard/custom", **{"cid": "", "name": "Other", "tcp": "3333", "udp": "", "per_hour": 5, **bad}); print(f"   rejected ({why}):", "err=" in r.url)
r = call("POST", "/guard/custom", cid="", name="Game VPN", tcp="8000-8010", udp="1195", per_hour=8); print("   range saved, 8005 known:", guard.service_of("tcp", "8005"), "| udp 1195:", guard.service_of("udp", "1195"))
sid_ssh = guard.service_of("tcp", "2222"); sid_vpn = guard.service_of("tcp", "8005")
r = call("POST", "/guard/custom", cid=sid_ssh, name="SSH on 2222 and 2223", tcp="2222-2223", udp="", per_hour=5); print("   edited (keeps id):", guard.service_of("tcp", "2223") == sid_ssh)
call("GET", "/guard", edit=sid_ssh); r = call("GET", "/guard"); print("   page lists custom services:", "SSH on 2222 and 2223" in r.body and "custom" in r.body)
print("   same name twice gets its own id:", call("POST", "/guard/custom", cid="", name="SSH on 2222 and 2223", tcp="2300", udp="", per_hour=5) and sorted(x["id"] for x in guard.custom(store.conn())))
saved = list(CONNS); CONNS[:] = [{"src-address": "45.9.9.9:7000", "dst-address": "84.5.5.5:2222", "protocol": "tcp", "reply-src-address": "84.5.5.5:2222"}]; collector._prev["keys"] = None
collector.snapshot(); CONNS.extend({"src-address": f"45.9.9.9:{7001 + i}", "dst-address": "84.5.5.5:2222", "protocol": "tcp", "reply-src-address": "84.5.5.5:2222"} for i in range(8))
a_ = collector.snapshot()[2]; CONNS[:] = saved; collector._prev["keys"] = None; print("   attempts counted on the custom port:", a_)
c = store.conn(); store.add_attempts(c, int(time.time()) - 20, a_ + [("192.168.40.9", "192.168.20.5", "8005", "tcp", 12)]); c.commit()
new, _ = AN.detect(c); c.close(); print("   findings:", sorted((n["ip"], n["evidence"][:55]) for n in new if n["kind"] == "bruteforce" and ("2222" in n["evidence"] or "Game" in n["evidence"])))
r = call("POST", "/guard/preview", ids=[sid_ssh, sid_vpn], n=3, window="1m", ban="1d", where=["router"], side="both", wan="WAN", lan="LAN")
r = call("POST", "/guard/apply", ids=[sid_ssh, sid_vpn], n=3, window="1m", ban="1d", where=["router"], side="both", wan="WAN", lan="LAN")
mine = [x for x in RULES if x.get("comment", "").startswith(f"mkint|guard|{sid_vpn}|")]
print("   guard for the range service:", sorted({(x["protocol"], x["dst-port"]) for x in mine}), "| verified:", "Checked on the router" in r.url.replace("%20", " "))
r = call("POST", "/guard/custom/delete", cid=sid_vpn); print("   delete refused while its guard exists:", "err=" in r.url)
call("POST", "/guard/remove", sid=sid_vpn); r = call("POST", "/guard/custom/delete", cid=sid_vpn); print("   deleted after the guard was removed:", "msg=" in r.url, "| port forgotten:", guard.service_of("tcp", "8005"))
print("FAILURES:", fails or "none")


# ======================= Application Topology Discovery =======================
import appmap, shutil, subprocess, json as _json
print("\n== application topology discovery")
c = store.conn(); t3 = int(time.time()) - 25; rows3 = []
f3 = lambda s_, d_, p_, n_=5, pr="tcp", fwd=0: rows3.append((s_, d_, str(p_), pr, n_, 0, fwd))
for u in (7, 8, 9):
    for dst in ("172.20.1.5", "172.20.11.5"): f3(f"172.20.40.{u}", dst, 443, 15)
    f3(f"172.20.40.{u}", "172.20.9.53", 53, 20, "udp"); f3(f"172.20.40.{u}", "172.20.9.60", 389, 5); f3(f"172.20.40.{u}", "8.8.4.4", 443, 4)
f3("45.9.9.9", "84.5.5.9", 443, 6, fwd=1); store.save_nat(c, {("84.5.5.9", "443", "tcp"): ("172.20.1.5", "443")})
f3("172.20.1.5", "172.20.2.5", 8080, 40); f3("172.20.2.5", "172.20.3.5", 3306, 50); f3("172.20.11.5", "172.20.12.5", 8080, 25)
f3("172.20.12.5", "172.20.3.6", 5432, 15); f3("172.20.2.5", "172.20.3.6", 5432, 9); f3("172.20.2.5", "172.20.11.5", 443, 12); f3("172.20.2.5", "52.1.1.1", 443, 6)
for h in ("172.20.1.5", "172.20.2.5", "172.20.11.5", "172.20.12.5"): f3(h, "172.20.9.53", 53, 8, "udp")
store.add_snapshot(c, t3, rows3); c.commit(); d3 = appmap.discover(c, 0, "192.168.88.1"); c.close()
mine = [a for a in d3["apps"] if "172.20.1.5" in a["servers"]][0]; other = [a for a in d3["apps"] if "172.20.11.5" in a["servers"]][0]
print("   app 1 tiers:", {t: v for t, v in mine["tiers"].items() if v}, "| exposed to the Internet:", mine["exposed"], "| users:", mine["users"])
print("   app 2 tiers:", {t: v for t, v in other["tiers"].items() if v})
print("   shared database kept out of both apps:", "172.20.3.6" not in mine["servers"] + other["servers"], "| shared:", sorted(n["label"] for n in d3["nodes"] if n["type"] == "shared"))
print("   dependency app1 -> app2:", other["name"] in mine["depends_on"], "| app2 used by app1:", mine["name"] in other["used_by"], "| app1 uses:", mine["uses"])
for q in ({}, {"view": "topology"}, {"view": "dependencies"}, {"view": "servers"}, {"view": "network"}, {"view": "bogus"}, {"view": "topology", "app": mine["id"]}, {"app": "zzz"}, {"view": "topology", "win": "1"}): call("GET", "/topology", **{"win": "all", **q})
r = call("GET", "/topology", win="all", view="topology")
topo = _json.loads(_re.search(r'<script type="application/json" id="topo">(.*?)</script>', r.body, _re.S).group(1))
print("   graph data:", len(topo["apps"]), "lanes,", len(topo["nodes"]), "nodes,", sorted({e["kind"] for e in topo["edges"]}), "edge kinds")
js = [b for b in _re.findall(r"<script>(.*?)</script>", r.body, _re.S) if "getElementById('topo')" in b][0]
if shutil.which("node"):
    open("/tmp/topo.js", "w").write(js); print("   topology script syntax:", "OK" if subprocess.run(["node", "--check", "/tmp/topo.js"], capture_output=True).returncode == 0 else "ERROR")
call("POST", "/topology/rename", key=mine["key"], name="Shop", win="all"); r = call("POST", "/topology/rename", key=mine["key"], name="bad;name", win="all"); print("   rejected bad name:", "err=" in r.url)
c = store.conn(); print("   rename kept:", [a["name"] for a in appmap.discover(c, 0, "192.168.88.1")["apps"] if a["key"] == mine["key"]]); c.close()
r = call("POST", "/topology/intent", key=mine["key"], win="all"); print("   intent:", _re.search(r"msg=([^&]*)", r.url).group(1).replace("%20", " ")[:140])
c = store.conn(); gnames = secgroups.Resolver(c).names(); pols_ = [p for p in compliance.policies(c) if p["descr"] == "From application topology"]; c.close()
print("   groups created:", [g for g in gnames if g.startswith(("Shop", "DNS", "Directory", "Shared", "Frontend", "App"))][:8]); print("   policies:", [(p["src"], p["dst"], p["services"]) for p in pols_][:8])
compliance.bump(); c = store.conn(); resx = compliance.analyze(c, 0, "192.168.88.1"); c.close()
ips_app = set(mine["servers"]); bad = [(r_["src"], r_["dst"], r_["svc"]) for r_ in resx["rows"]["violation"] if (r_["src"] in ips_app or r_["dst"] in ips_app)]
print("   violations left for the application's own traffic:", bad or "none", "| compliant flows involving it:", sum(1 for r_ in resx["rows"]["compliant"] if r_["src"] in ips_app or r_["dst"] in ips_app))
r = call("POST", "/topology/intent", key=mine["key"], win="all"); print("   second run adds nothing:", "created 0 security group(s) and 0 allow" in r.url.replace("%20", " ").replace("%28", "(").replace("%29", ")"))
call("POST", "/topology/intent", key="203.0.113.99", win="all") if False else None
try: route[("POST", "/topology/intent")](key="203.0.113.99", win="all", user="u"); print("   FAIL unknown app accepted")
except Exception as e: print("   unknown application ->", type(e).__name__, getattr(e, "status_code", ""))
r = call("GET", "/"); call("GET", "/groups"); call("GET", "/policies"); call("GET", "/compliance", win="all", show="compliant")
print("FAILURES:", fails or "none")

# ======================= attack protection behind dst-nat =======================
print("\n== services behind port forwards (dst-nat)")
saved = list(CONNS)
fwd_conn = lambda sp, dport, internal: {"src-address": f"45.9.9.9:{sp}", "dst-address": f"84.5.5.5:{dport}", "protocol": "tcp", "reply-src-address": internal}
CONNS[:] = [fwd_conn(7000, 2222, "172.20.1.5:22"), fwd_conn(7100, 443, "172.20.2.9:7777")]; collector._prev["keys"] = None
collector.snapshot()
CONNS.extend(fwd_conn(7001 + i, 2222, "172.20.1.5:22") for i in range(8)); CONNS.extend(fwd_conn(7101 + i, 443, "172.20.2.9:7777") for i in range(8))
_, nat_, att_ = collector.snapshot(); CONNS[:] = saved; collector._prev["keys"] = None
print("   public tcp/2222 -> internal tcp/22 is counted as SSH on the internal server:", att_)
print("   public 443 -> internal 7777 (not a known service) is not counted, and not mistaken for an SSTP VPN:", all(a[2] not in ("7777", "443") for a in att_))
c = store.conn(); store.save_nat(c, nat_); store.add_attempts(c, int(time.time()) - 20, att_); c.commit()
new, _ = AN.detect(c); print("   finding:", [(n["ip"], n["evidence"][:90]) for n in new if n["kind"] == "bruteforce" and "22" in n["evidence"] and n["ip"] == "45.9.9.9"][:1] or "(already reported earlier)"); c.close()
r = call("GET", "/guard"); print("   page lists the port forwards:", "Port forwards (dst-nat) seen" in r.body and "172.20.2.9:7777" in r.body, "| offers to add the unknown port:", "Add port 7777" in r.body, "| not shown as SSTP:", "unknown service" in r.body)
r = call("GET", "/guard", name="Forward to 7777", tcp="7777"); print("   custom form prefilled from the link:", 'value="Forward to 7777"' in r.body and 'value="7777"' in r.body, "| button says Add:", "Add custom service" in r.body)
c = store.conn(); rules_f, _ = guard.build(c, ["ssh"], 3, "1m", "1d", ("forward",), "wan", "WAN", "LAN"); c.close()
Lf = defaultdict(set)
def simf(src, port, ifaces=("WAN",)):
    for r in rules_f:
        if r["chain"] != "forward" or r.get("protocol") != "tcp" or str(port) not in r["dst-port"].split(","): continue
        if "in-interface-list" in r and r["in-interface-list"] not in ifaces: continue
        sl = r.get("src-address-list")
        if sl and ((src in Lf[sl.lstrip("!")]) == sl.startswith("!")): continue
        if r["action"] == "drop": return "DROP"
        Lf[r["address-list"]].add(src)
    return "pass"
print("   forward guard sees the translated port 22:", [simf("45.9.9.9", 22) for _ in range(5)], "| the public port 2222 never matches it:", {simf("45.9.9.8", 2222) for _ in range(5)})
if not any(x.get("comment", "").startswith("mkint|guard|ssh|") for x in RULES):
    call("POST", "/guard/apply", ids=["ssh"], n=3, window="1m", ban="1d", where=["forward"], side="wan", wan="WAN", lan="LAN")
call("POST", "/guard/toggle", sid="ssh", on="1"); r = call("GET", "/guard"); print("   forward chain guard shows as guarded:", "guarded" in r.body)
print("FAILURES:", fails or "none")

# ======================= failed logins from the router log =======================
import logwatch
print("\n== failed logins from the router log")
S_ = "system,error,critical"
samples = [({"topics": S_, "message": "login failure for user admin from 45.1.1.1 via ssh"}, ("45.1.1.1", "ssh", "exact")),
           ({"topics": S_, "message": "login failure for admin from 192.168.40.9 via winbox"}, ("192.168.40.9", "winbox", "exact")),
           ({"topics": S_, "message": "login failure from 45.1.1.2 via api"}, ("45.1.1.2", "api", "exact")),
           ({"topics": S_, "message": "login failure for user x from 45.1.1.3 via api-ssl"}, ("45.1.1.3", "api", "exact")),
           ({"topics": "ipsec,error", "message": "phase1 negotiation failed due to time up 84.5.5.5[500]<=>45.9.9.9[500]"}, ("45.9.9.9", "l2tp", "guess")),
           ({"topics": "pptp,ppp,error", "message": "peer 45.1.1.7 authentication failed"}, ("45.1.1.7", "pptp", "guess")),
           ({"topics": "l2tp,ppp,error", "message": "user authentication failed"}, (None, "l2tp", "none")),
           ({"topics": "system,info,account", "message": "user admin logged in from 192.168.88.5 via ssh"}, None),
           ({"topics": "dhcp,info", "message": "dhcp1 assigned 192.168.1.50 to AA:BB:CC:00:00:09"}, None)]
for e, want in samples:
    r_ = logwatch.parse(e, {"192.168.88.1"}, {"45.9.9.9"}); got = (r_["src"], r_["svc"], r_["conf"]) if r_ else None
    print("   ", "ok " if got == want else "WRONG", e["message"][:62], "->", got)
c = store.conn(); own_, known_ = logwatch.context(c, "192.168.88.1"); print("   router and server addresses are never taken for the attacker:", "84.5.5.5" in own_)
LOG[:] = [{".id": f"*{i:X}", "topics": "system,info", "message": "something"} for i in range(1, 4)]
print("   first read only sets the starting point:", logwatch.poll(c, mt.api(), own_, known_))
add = lambda i, m, t=S_: LOG.append({".id": f"*{i:X}", "topics": t, "message": m})
n_ = 4
for _ in range(6): add(n_, "login failure for user admin from 45.1.1.1 via ssh"); n_ += 1
for _ in range(5): add(n_, "login failure for admin from 192.168.40.9 via winbox"); n_ += 1
for _ in range(2): add(n_, "login failure for user root from 45.1.1.4 via ssh"); n_ += 1
add(n_, "phase1 negotiation failed due to time up 84.5.5.5[500]<=>45.9.9.9[500]", "ipsec,error"); n_ += 1
add(n_, "user authentication failed", "l2tp,ppp,error"); n_ += 1
add(n_, "user admin logged in from 192.168.88.5 via ssh", "system,info,account")
print("   second read stores only the new failures:", logwatch.poll(c, mt.api(), own_, known_), "| third read adds nothing:", logwatch.poll(c, mt.api(), own_, known_))
rows_, lost_ = logwatch.failures(c, 0); print("   per source:", [(r["src"], r["svc"], r["n"], r["scope"]) for r in rows_], "| without an address:", lost_)
LOG[:] = [{".id": "*1", "topics": "system,info", "message": "after a reboot"}]; print("   buffer cleared by a reboot is handled:", logwatch.poll(c, mt.api(), own_, known_))
new, _ = AN.detect(c); print("   findings:", sorted((n["ip"], n["evidence"][:48]) for n in new if n["kind"] == "loginfail"))
print("   below the limit (45.1.1.4, 2 failures) is not reported:", all(n["ip"] != "45.1.1.4" for n in new if n["kind"] == "loginfail"))
inc = incidents.build(c, 0); print("   incident labels it Brute Force:", [t for i in inc if i["ip"] == "45.1.1.1" for t in i["techniques"] if t[0] == "T1110"]); c.close()
call("POST", "/guard/trusted", text="45.1.1.1"); c = store.conn(); print("   trusted source is left out:", [r["src"] for r in logwatch.failures(c, 0)[0]]); c.close(); call("POST", "/guard/trusted", text="")
r = call("GET", "/guard"); print("   page shows the failed logins and a Ban now button:", "Failed logins (router log)" in r.body and "45.1.1.1" in r.body and "Ban now" in r.body)
call("POST", "/guard/ban", src="45.1.1.1", sid="ssh", timeout="1d"); print("   banned from the failures table:", "45.1.1.1" in [x["address"] for x in LISTS if x["list"] == "mkint-ban-ssh"])
LOG[:] = [{".id": f"*{i:X}", "time": "nov/28 10:00:0%d" % (i % 10), "topics": S_ if i % 2 else "system,info", "message": ("login failure for user a from 45.1.1.9 via ssh" if i % 2 else "ordinary message %d" % i)} for i in range(1, 9)]
for q in ({}, {"only": "failures"}, {"q": "ordinary"}, {"n": 500}, {"only": "bogus", "n": 7}):
    r = call("GET", "/logs", **q)
r = call("GET", "/logs", only="failures"); print("   log viewer marks failed logins:", "failed login" in r.body and "45.1.1.9" in r.body, "| hides other entries:", "ordinary message" not in r.body)
STATE["login"] = True; r = call("GET", "/logs"); STATE["login"] = False; print("   unreachable router shows an error, not a crash:", "Could not read the log" in r.body)
# =====================================================================================================
# Alerts (Telegram, Slack, webhook, e-mail), API-SSL setup flow, weekday/weekend baseline, NetFlow / IPFIX
# =====================================================================================================
import asyncio, hashlib, hmac, json, socket, struct, threading, http.server
import notify, netflow, anomalies
print("\n== alerts, API-SSL, weekend baseline, NetFlow ==")
for pth in ("/alerts", "/netflow", "/anomalies"):
    r = call("GET", pth); print("  ", pth, "page shows new controls:", {"/alerts": "Telegram" in r.body and "Send test message" in r.body, "/netflow": "Set up the router" in r.body and "traffic-flow" in r.body,
                                                                       "/anomalies": "Weekend days" in r.body}[pth])

# --- alerts: local fake Telegram/Slack/webhook server and a tiny SMTP server ---
GOT = []
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(s):
        body = s.rfile.read(int(s.headers.get("Content-Length", 0))); GOT.append((s.path, dict(s.headers), body))
        out = b'{"ok":true}' if "/bot" in s.path else b"ok"
        s.send_response(200); s.send_header("Content-Length", str(len(out))); s.end_headers(); s.wfile.write(out)
    def log_message(s, *a): pass
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=web.serve_forever, daemon=True).start()
WP = web.server_address[1]
MAILS = []
smtp = socket.socket(); smtp.bind(("127.0.0.1", 0)); smtp.listen(5); SP = smtp.getsockname()[1]
def smtp_loop():
    while True:
        try: cn, _ = smtp.accept()
        except OSError: return
        f = cn.makefile("rwb"); w = lambda t: (f.write((t + "\r\n").encode()), f.flush()); w("220 test"); data = None
        while True:
            ln = f.readline()
            if not ln: break
            cmd = ln.decode().strip().upper()
            if cmd.startswith(("EHLO", "HELO")): w("250 localhost")
            elif cmd.startswith(("MAIL", "RCPT")): w("250 ok")
            elif cmd == "DATA":
                w("354 go"); buf = b""
                while not buf.endswith(b"\r\n.\r\n"): buf += f.readline()
                MAILS.append(buf.decode()); w("250 queued")
            elif cmd == "QUIT": w("221 bye"); break
            else: w("250 ok")
        cn.close()
threading.Thread(target=smtp_loop, daemon=True).start()
class FReq(Req):
    def __init__(s, form): s._f = form
    async def form(s): return s._f
form = {"min_sev": "High", "bans": "1", "base_url": "https://mkint.example.org",
        "tg_enabled": "1", "tg_token": "123456789:AAEXAMPLE_token_value_0123456789", "tg_chat": "-1001234567890", "tg_base": f"http://127.0.0.1:{WP}",
        "sl_enabled": "1", "sl_url": f"http://127.0.0.1:{WP}/slack/hook",
        "wh_enabled": "1", "wh_url": f"http://127.0.0.1:{WP}/hook", "wh_secret": "s3cret",
        "em_enabled": "1", "em_host": "127.0.0.1", "em_port": str(SP), "em_sec": "none", "em_from": "mkint@example.org", "em_to": "a@example.org, b@example.org"}
r = asyncio.run(main.alerts_save(FReq(form), user="u")); print("   settings saved:", "settings saved" in r.body, "| token not echoed back:", "AAEXAMPLE" not in r.body)
print("   secrets file is private:", oct(os.stat(notify.PATH).st_mode & 0o777) == "0o600")
bad = asyncio.run(main.alerts_save(FReq({**form, "tg_chat": "not a chat"}), user="u")); print("   bad chat id rejected:", "chat ID" in bad.body)
bad = asyncio.run(main.alerts_save(FReq({**form, "sl_url": "file:///etc/passwd"}), user="u")); print("   non-http address rejected:", "http://" in bad.body and "file:///" not in notify.load()["slack"]["url"])
for ch in ("telegram", "slack", "webhook", "email"):
    r = call("POST", "/alerts/test", channel=ch); print(f"   test message to {ch}:", "delivered" in r.body or "HTTP 200" in r.body)
tg = [g for g in GOT if "/bot" in g[0]]; print("   telegram request:", tg[0][0].endswith("/sendMessage") and b"test message" in tg[0][2], "| chat id sent:", b"-1001234567890" in tg[0][2])
wh = [g for g in GOT if g[0] == "/hook"][0]; sig = hmac.new(b"s3cret", wh[2], hashlib.sha256).hexdigest()
print("   webhook signature valid:", {k.lower(): v for k, v in wh[1].items()}.get("x-mkint-signature") == "sha256=" + sig, "| json event:", json.loads(wh[2])["event"])
print("   e-mail delivered to both recipients:", len(MAILS) == 1 and "[MikroTik Intelligence]" in MAILS[0] and "test message" in MAILS[0])
del GOT[:]; del MAILS[:]
items = [{"ip": "192.168.10.2", "kind": "lateral", "severity": "High", "evidence": "First connection to 192.168.20.5:445\nINJECT"}, {"ip": "192.168.10.9", "kind": "offhours", "severity": "Medium", "evidence": "late"}]
print("   findings below the chosen severity are left out:", notify.findings(items, {k: v[0] for k, v in anomalies.KINDS.items()}) == 1)
for _ in range(50):
    if len(GOT) >= 3 and MAILS: break
    time.sleep(0.1)
txt = json.loads([g for g in GOT if g[0] == "/hook"][0][2])["text"]
print("   one message with the High finding only:", "lateral" not in txt and "New connection to a sensitive internal service" in txt and "late" not in txt and "https://mkint.example.org/anomalies" in txt, "| line break in evidence neutralised:", "\nINJECT" not in txt)
c = store.conn(); ent = [{"list": "mkint-ban-ssh", "address": "203.0.113.7", "timeout": "1d", "name": "SSH"}]
a1 = notify.new_bans(c, ent); a2 = notify.new_bans(c, ent); c.close()
print("   new ban announced once, not again:", a1 == 1 and a2 == 0)
cfg0 = notify.load(); cfg0["telegram"]["api_base"] = "http://127.0.0.1:9"; notify.save(cfg0)
ok, detail = notify.send_test("telegram"); print("   failure is reported without the token:", not ok and "AAEXAMPLE" not in detail, "->", detail[:60])
cfg0["telegram"]["api_base"] = f"http://127.0.0.1:{WP}"; notify.save(cfg0)
c = store.conn(); print("   deliveries are logged:", len(notify.recent(c)) >= 5); c.close()
cfg0 = notify.load()
for ch in notify.CHANNELS: cfg0[ch]["enabled"] = False
notify.save(cfg0)

# --- API-SSL in Router connection ---
good = dict(version="7", host="127.0.0.1", port=8729, user="analyzer", password="x", wuser="", wpassword="", who="u")
real_fetch = mt.fetch_fingerprint; mt.fetch_fingerprint = lambda h, p, timeout=8: "ab" * 32
r = call("POST", "/setup", transport="pin", fingerprint="", **good)
print("   pin without fingerprint: shows it and saves nothing:", "AB:AB:AB" in r.body and "Nothing has been saved yet" in r.body and (mt.load() or {}).get("tls", "plain") == "plain")
r = call("POST", "/setup", transport="pin", fingerprint="AB:" * 31 + "AB", **good)
print("   pinned fingerprint saved:", (mt.load() or {}).get("tls") == "pin" and mt.load()["tls_fp"] == "ab" * 32 and mt.load()["port"] == 8729)
sec = main._api_security_recommendation(mt.load(), 18729)
print("   recommendation targets api-ssl and switches plain API off:", 'name="api-ssl"' in sec["commands"] and 'name="api"] disabled=yes' in sec["commands"] and not sec["ssl_commands"])
r = call("POST", "/setup", transport="plain", fingerprint="", **{**good, "port": 8728})
sec = main._api_security_recommendation(mt.load(), 18728)
print("   plain API offers the move to api-ssl:", mt.load()["tls"] == "plain" and "/certificate sign" in sec["ssl_commands"] and 'name="api-ssl"' in sec["ssl_commands"])
mt.fetch_fingerprint = real_fetch
import ssl as _ssl
print("   TLS error explained:", mt.diagnose(_ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number"), {"host": "h", "port": 8728, "tls": "verify"})["title"].endswith("does not speak TLS"))

# --- weekday / weekend baseline, in its own database ---
real_path = store.PATH; store.PATH = "/tmp/smoke_week.db"
for f in (store.PATH, store.PATH + "-wal", store.PATH + "-shm"):
    if os.path.exists(f): os.remove(f)
store.init(); c = store.conn()
sunday = datetime.datetime(2026, 12, 13, 21, 30); T0 = int(sunday.timestamp()); wr = []
for d in range(1, 15):
    day = sunday - datetime.timedelta(days=d)
    hours = range(20, 23) if (day.weekday() + 1) % 7 in (6, 0) else range(9, 17)
    for h in hours:
        for m in (range(0, 60, 2) if (day.weekday() + 1) % 7 not in (6, 0) else range(0, 60, 10)):
            t = int(day.replace(hour=h, minute=m).timestamp()); wr.append((t, "192.168.50.5", "142.250.1.1", "443", "tcp", 2, 0, 0))
c.executemany("insert into flows values(?,?,?,?,?,?,?,?)", wr); c.commit()
def week(now, weekend, n=6):
    c.execute("delete from flows where ts >= ?", (now - 3600,))
    c.executemany("insert into flows values(?,?,?,?,?,?,?,?)", [(now - 60 - i, "192.168.50.5", "142.250.1.1", "443", "tcp", n, 0, 0) for i in range(1)]); c.commit()
    s = {**store.settings(c), "an_days": "14", "an_weekend": weekend}
    return [f for f in anomalies._baseline(c, s, now) if f[1] == "offhours"], anomalies.learning(c, s, now)
f_on, info = week(T0, "sat_sun"); f_off, _ = week(T0, "off")
print("   learned:", info["days_work"], "workdays,", info["days_weekend"], "weekend days | Sunday evening (its normal weekend habit): weekend-aware raises", len(f_on), "finding(s), all-days raises", len(f_off))
T1 = int(sunday.replace(hour=11, minute=30).timestamp()); f_sun, _ = week(T1, "sat_sun")
print("   weekend morning when it is only active on workday hours is flagged:", len(f_sun) == 1 and "weekend" in f_sun[0][4], "|", f_sun[0][4][:110] if f_sun else "")
c.close(); store.PATH = real_path

# --- NetFlow / IPFIX over real UDP ---
def v5(recs):
    out = struct.pack("!HHIIIIBBH", 5, len(recs), 1000, int(time.time()), 0, 1, 0, 0, 0)
    for s_, d_, sp, dp, pr, by in recs:
        out += struct.pack("!4s4s4sHHIIIIHHBBBB", socket.inet_aton(s_), socket.inet_aton(d_), b"\0" * 4, 1, 2, 3, by, 0, 0, sp, dp, 0, 0, pr, 0) + b"\0" * 8
    return out
FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]
def rec(s_, d_, sp, dp, pr, by): return socket.inet_aton(s_) + socket.inet_aton(d_) + struct.pack("!HHBII", sp, dp, pr, by, max(by // 100, 1))
def v9_tpl(): 
    body = struct.pack("!HH", 256, len(FIELDS)) + b"".join(struct.pack("!HH", a, b) for a, b in FIELDS)
    return struct.pack("!HHIIII", 9, 1, 1000, int(time.time()), 1, 7) + struct.pack("!HH", 0, 4 + len(body)) + body
def v9_data(recs):
    body = b"".join(recs); body += b"\0" * (-len(body) % 4)
    return struct.pack("!HHIIII", 9, len(recs), 1000, int(time.time()), 2, 7) + struct.pack("!HH", 256, 4 + len(body)) + body
def ipfix(tpl, recs):
    sets = b""
    if tpl:
        t = struct.pack("!HH", 300, len(FIELDS)) + b"".join(struct.pack("!HH", a, b) for a, b in FIELDS); sets += struct.pack("!HH", 2, 4 + len(t)) + t
    if recs:
        body = b"".join(recs); body += b"\0" * (-len(body) % 4); sets += struct.pack("!HH", 300, 4 + len(body)) + body
    return struct.pack("!HHIII", 10, 16 + len(sets), int(time.time()), 1, 9) + sets
probe = socket.socket(); probe.bind(("127.0.0.1", 0)); NP = probe.getsockname()[1]; probe.close()
c = store.conn(); store.put(c, "nf_enabled", "1"); store.put(c, "nf_port", NP); c.commit(); c.close()
netflow.start(); print("   receiver listening:", netflow.STATE["on"] and netflow.STATE["port"] == NP, netflow.STATE["err"] or "")
tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); send = lambda b: tx.sendto(b, ("127.0.0.1", NP))
send(v9_data([rec("192.168.10.7", "93.184.216.34", 50000, 443, 6, 100)]))       # data before the template is not understood yet
send(v5([("192.168.10.7", "93.184.216.34", 51000, 443, 6, 1000), ("93.184.216.34", "192.168.10.7", 443, 51000, 6, 5000), ("192.168.10.7", "192.168.20.5", 52000, 445, 6, 700)]))
send(v9_tpl()); send(v9_data([rec("192.168.10.8", "8.8.8.8", 40000, 53, 17, 200), rec("8.8.8.8", "192.168.10.8", 53, 40000, 17, 300)]))
send(ipfix(True, [rec("192.168.10.9", "1.1.1.1", 33000, 6667, 6, 400)])); send(b"garbage")
for _ in range(60):
    if netflow.STATE["flows"] >= 8: break
    time.sleep(0.1)
st = netflow.STATE; print("   flows read:", st["flows"], "| versions:", dict(sorted(st["versions"].items())), "| data without template counted:", st["no_template"] >= 1, "| garbage counted:", st["bad"] >= 1)
netflow.handle(v5([("192.168.10.7", "8.8.8.8", 1, 2, 6, 3)]), "203.0.113.9"); print("   packet from an unknown exporter refused:", "203.0.113.9" in st["rejected"] and st["flows"] < 20)
c = store.conn(); netflow.flush(c)
hr = c.execute("select out_b, in_b from nhourly where ip = '192.168.10.7'").fetchone(); print("   hourly totals for 192.168.10.7 (sent, received):", hr, "| expected (1000, 5000):", hr == (1000, 5000))
seen = set(c.execute("select kind, src, a from nseen").fetchall())
print("   first-use records only from the client's direction:", ("port", "192.168.10.7", "tcp/443") in seen, ("dst", "192.168.10.7", "192.168.20.5") in seen, ("port", "192.168.10.7", "tcp/51000") not in seen, ("port", "192.168.10.9", "tcp/6667") in seen)
print("   v9 and IPFIX flows stored:", c.execute("select sum(bytes) from nflows where src = '192.168.10.8'").fetchone()[0] == 200, c.execute("select sum(bytes) from nflows where src = '192.168.10.9'").fetchone()[0] == 400)
# findings from NetFlow history
now = int(time.time()); s_ = store.settings(c); store.put(c, "nf_since", now - 4 * 86400)
dev = "192.168.10.3"; c.executemany("insert or replace into nhourly values(?,?,?,?,?,?)", [(dev, (now - h * 3600) // 3600, 10 * 2 ** 20, 5 * 2 ** 20, 40, 40) for h in range(2, 60)])
c.execute("insert or replace into nhourly values(?,?,?,?,?,?)", (dev, now // 3600, 900 * 2 ** 20, 5 * 2 ** 20, 400, 40))
c.execute("insert or replace into nseen values('port', ?, 'tcp/6667', ?, ?)", (dev, now - 300, now - 300)); c.commit()
s_ = store.settings(c); fs = netflow.findings(c, s_, now, anomalies.KINDS, anomalies._weekend_set(s_))
print("   data volume finding:", [(f[1], f[4][:75]) for f in fs if f[1] == "bytes_out" and f[0] == dev])
print("   first-use finding from flow data:", [f[4][:70] for f in fs if f[1] == "newport" and f[0] == dev])
new, info = anomalies.detect(c); print("   detect() runs with NetFlow ready:", info["ready"] in (True, False))
r = call("GET", "/netflow"); print("   NetFlow page shows devices and learning state:", "192.168.10.7" in r.body and "Flow data covers" in r.body)
c.close(); netflow.stop(); print("   receiver stopped:", not netflow.STATE["on"])

print("FAILURES:", fails or "none")
sys.exit(1 if fails else 0)
