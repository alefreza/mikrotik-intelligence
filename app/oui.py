"""MAC address vendor lookup from the IEEE registry (cache, imported file, or a system copy such as the ieee-data package)."""
import csv, io, os, re, threading
import datasets

LOCAL = ["/usr/share/ieee-data/oui.csv", "/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.csv",
         "/usr/share/wireshark/manuf", "/usr/share/nmap/nmap-mac-prefixes"]
_c = {"key": None, "map": {}}
_lock = threading.Lock()

def parse(text):
    m = {}
    if text.lstrip().lower().startswith("registry,"):
        for row in csv.reader(io.StringIO(text)):
            if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1]):
                m[row[1].upper()] = row[2].strip()
        return m
    for line in text.splitlines():
        a = re.match(r"^\s*([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", line)         # IEEE oui.txt
        b = re.match(r"^([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})\t+(\S+)(?:\t+(.*))?$", line)           # Wireshark manuf
        d = re.match(r"^([0-9A-Fa-f]{6})\s+(.+)$", line)                                                          # nmap
        if a:
            m["".join(a.group(1, 2, 3)).upper()] = a.group(4).strip()
        elif b:
            m["".join(b.group(1, 2, 3)).upper()] = (b.group(5) or b.group(4)).strip()
        elif d:
            m[d.group(1).upper()] = d.group(2).strip()
    return m

def source_path():
    for p in [datasets.dest("oui")] + LOCAL:
        if os.path.exists(p):
            return p
    return None

def available():
    return source_path() is not None

def table():
    p = source_path()
    if not p:
        return {}
    key = (p, os.path.getmtime(p))
    with _lock:
        if _c["key"] != key:
            with open(p, encoding="utf-8", errors="replace") as f:
                _c.update(key=key, map=parse(f.read()))
        return _c["map"]

def count():
    return len(table())

def lookup(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(h) < 6:
        return ""
    if int(h[1], 16) & 2:
        return "Private (randomized) address"
    return table().get(h[:6], "")
