"""Reference data (MAC vendors, GeoIP, threat feeds): downloaded once, then used offline from the cache.
Files can also be imported by hand. Downloads only happen while the data mode is Online."""
import datetime, gzip, json, os, re, threading, time, urllib.request
import store

DATA = os.getenv("MKINT_DATA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
MAX_BYTES = 150 * 1024 * 1024
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
DEFAULT_FEEDS = [
    {"name": "feodo", "title": "Feodo Tracker botnet servers", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "enabled": True},
    {"name": "firehol_level1", "title": "FireHOL level 1", "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "enabled": True},
    {"name": "blocklist_de", "title": "blocklist.de attackers", "url": "https://lists.blocklist.de/lists/all.txt", "enabled": True},
    {"name": "cins", "title": "CINS Army", "url": "https://cinsscore.com/list/ci-badguys.txt", "enabled": False},
    {"name": "et_compromised", "title": "Emerging Threats compromised hosts", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "enabled": False}]
STATE = {}                                    # "kind:name" -> {"err": text or None, "ts": time of last try}
_busy = {"on": False}

def mode(c):
    return store.settings(c)["data_mode"]

def feeds(c):
    try:
        return json.loads(store.get(c, "feeds") or "null") or [dict(f) for f in DEFAULT_FEEDS]
    except ValueError:
        return [dict(f) for f in DEFAULT_FEEDS]

def save_feeds(c, fl):
    store.put(c, "feeds", json.dumps(fl))
    c.commit()

def dest(kind, name=""):
    return os.path.join(DATA, {"oui": "oui.csv", "geoip": "geoip.csv"}.get(kind) or os.path.join("feeds", f"{name}.txt"))

def geo_urls():
    d, out = datetime.date.today().replace(day=1), []
    for _ in range(3):                         # this month's file may not be published yet: fall back to earlier months
        out.append(f"https://download.db-ip.com/free/dbip-country-lite-{d:%Y-%m}.csv.gz")
        d = (d - datetime.timedelta(days=1)).replace(day=1)
    return out

def count(kind, name=""):
    """How many entries the cached file holds (0 when missing or unreadable)."""
    import geo, intel, oui
    try:
        return {"oui": oui.count, "geoip": geo.count}.get(kind, lambda: intel.count(name))()
    except Exception:
        return 0

def _write(kind, name, data):
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    path = dest(kind, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    old = os.path.exists(path) and open(path, "rb").read()
    os.replace(tmp, path)
    if not count(kind, name):                  # nothing usable inside: put the previous file back
        if old:
            with open(path, "wb") as f:
                f.write(old)
        else:
            os.remove(path)
        raise ValueError("The file has no usable entries.")
    return len(data)

def import_file(kind, name, data):
    if len(data) > MAX_BYTES:
        raise ValueError("The file is too large.")
    n = _write(kind, name, data)
    STATE[f"{kind}:{name}"] = {"err": None, "ts": time.time()}
    return n

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (mkint)"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("The download is too large.")
    return data

def update(kind, name=""):
    c = store.conn()
    try:
        if mode(c) != "online":
            raise RuntimeError("Downloads are switched off (Offline mode). Import a file instead.")
        if kind == "oui":
            urls = [store.get(c, "oui_url") or OUI_URL]
        elif kind == "geoip":
            urls = [store.get(c, "geo_url")] if store.get(c, "geo_url") else geo_urls()
        else:
            f = next((x for x in feeds(c) if x["name"] == name), None)
            if not f:
                raise KeyError(f"No feed named {name}")
            urls = [f["url"]]
    finally:
        c.close()
    last = None
    for u in urls:
        try:
            n = _write(kind, name, fetch(u))
            STATE[f"{kind}:{name}"] = {"err": None, "ts": time.time(), "url": u}
            return n
        except Exception as e:
            last = e
    STATE[f"{kind}:{name}"] = {"err": f"{type(last).__name__}: {last}", "ts": time.time()}
    raise last

def status(kind, name=""):
    p, st = dest(kind, name), STATE.get(f"{kind}:{name}", {})
    ok = os.path.exists(p)
    return {"ready": ok, "size": os.path.getsize(p) if ok else 0, "mtime": int(os.path.getmtime(p)) if ok else 0,
            "entries": count(kind, name) if ok else 0, "err": st.get("err")}

def ensure():
    """First-time download of anything that is missing (only while Online). Afterwards the cache is used offline."""
    if _busy["on"]:
        return
    _busy["on"] = True
    try:
        import oui
        c = store.conn()
        try:
            online = mode(c) == "online"
            need = [("oui", ""), ("geoip", "")] + [("feed", f["name"]) for f in feeds(c) if f.get("enabled")]
        finally:
            c.close()
        for kind, name in need if online else []:
            st = STATE.get(f"{kind}:{name}")
            if os.path.exists(dest(kind, name)) or (kind == "oui" and oui.available()) or (st and time.time() - st["ts"] < 3600):
                continue
            try:
                update(kind, name)
            except Exception:
                pass
    finally:
        _busy["on"] = False

def ensure_async():
    threading.Thread(target=ensure, daemon=True, name="datasets").start()
