"""Country of an IPv4 address from the DB-IP Lite country database (cache or imported file)."""
import bisect, csv, ipaddress, os, socket, struct, threading
import datasets

UNKNOWN = {"ZZ", "XX", ""}          # DB-IP uses ZZ for private, reserved and unknown ranges: not a country
_g = {"key": None, "starts": [], "ends": [], "cc": []}
_lock = threading.Lock()

def _n(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]

def _load():
    p = datasets.dest("geoip")
    if not os.path.exists(p):
        return False
    key = (p, os.path.getmtime(p))
    with _lock:
        if _g["key"] != key:
            rows = []
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                for r in csv.reader(f):
                    if len(r) >= 3 and "." in r[0] and len(r[2]) == 2:
                        try:
                            rows.append((_n(r[0]), _n(r[1]), r[2].upper()))
                        except OSError:
                            pass
            rows.sort()
            _g.update(key=key, starts=[r[0] for r in rows], ends=[r[1] for r in rows], cc=[r[2] for r in rows])
    return True

def count():
    return len(_g["starts"]) if _load() else 0

def country(ip):
    """Two-letter country code for a public IPv4 address, or '' (private, reserved or unknown)."""
    if not ip or not _load():
        return ""
    try:
        n, addr = _n(ip), ipaddress.ip_address(ip)
    except (OSError, ValueError):
        return ""
    if not addr.is_global:
        return ""
    i = bisect.bisect_right(_g["starts"], n) - 1
    code = _g["cc"][i] if i >= 0 and n <= _g["ends"][i] else ""
    return "" if code in UNKNOWN else code

def flag(code):
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code.upper()) if len(code) == 2 and code.isalpha() and code.upper() not in UNKNOWN else ""
