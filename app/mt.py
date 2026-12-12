import hashlib, ipaddress, json, os, re, socket, ssl, time
from librouteros import connect
from rules import TAG

CFG = os.getenv("MKINT_CONFIG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config.json"))
RO_POLICY = "read,api,!local,!telnet,!ssh,!ftp,!reboot,!write,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon"
RW_POLICY = "read,write,api,!local,!telnet,!ssh,!ftp,!reboot,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon"

def load():
    try:
        with open(CFG) as f:
            return json.load(f)
    except FileNotFoundError:
        return None

def save(cfg):
    fd = os.open(CFG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    os.chmod(CFG, 0o600)

# ---------- encrypted API (api-ssl) ----------
# tls: "plain"    the normal API (port 8728), everything including the password travels unencrypted
#      "verify"   api-ssl; the certificate must be signed by a CA this server trusts and match the address
#      "pin"      api-ssl; the certificate must have the SHA-256 fingerprint saved in tls_fp (best for the router's own certificate)
#      "insecure" api-ssl; encrypted but the router is not authenticated (protects against listening, not against an active attacker)
TLS_MODES = ("plain", "verify", "pin", "insecure")
TLS_LABELS = {"plain": "Plain API (unencrypted)", "verify": "API-SSL, verify the certificate",
              "pin": "API-SSL, pin the certificate fingerprint (recommended)", "insecure": "API-SSL, do not verify (encrypted only)"}

def norm_fp(s):
    return re.sub(r"[^0-9a-fA-F]", "", s or "").lower()

def fmt_fp(s):
    h = norm_fp(s).upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))

def tls_mode(cfg):
    m = (cfg or {}).get("tls") or "plain"
    return m if m in TLS_MODES else "plain"

def default_port(mode):
    return 8728 if mode == "plain" else 8729

class PinError(ssl.SSLError):
    def __str__(self):
        return str(self.args[0]) if self.args else ""

def tls_wrapper(cfg):
    """A function that wraps the connected socket in TLS the way the chosen mode requires, or None for the plain API."""
    mode = tls_mode(cfg)
    if mode == "plain":
        return None
    host = cfg["host"]
    if mode == "verify":
        ctx = ssl.create_default_context()
        return lambda sock: ctx.wrap_socket(sock, server_hostname=host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:ADH:@SECLEVEL=0")      # a router without a certificate uses anonymous Diffie-Hellman
    except ssl.SSLError:
        pass
    if mode == "insecure":
        return ctx.wrap_socket
    want = norm_fp(cfg.get("tls_fp"))
    def pinned(sock):
        s = ctx.wrap_socket(sock)
        der = s.getpeercert(binary_form=True)
        got = hashlib.sha256(der).hexdigest() if der else ""
        if not want or got != want:
            s.close()
            raise PinError("The router's certificate does not match the pinned fingerprint" if got else
                           "The router sent no certificate: assign one to the api-ssl service, or the pin cannot be checked")
        return s
    return pinned

def fetch_fingerprint(host, port, timeout=8):
    """SHA-256 fingerprint of the certificate the router presents on this port (no trust is established by this)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:ADH:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    with socket.create_connection((host, int(port)), timeout) as raw:
        with ctx.wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("The router sent no certificate: assign one to the api-ssl service first")
    return hashlib.sha256(der).hexdigest()

def api(write=False, cfg=None):
    c = cfg or load()
    user, pw = c["user"], c["password"]
    if write and c.get("wuser"):
        user, pw = c["wuser"], c["wpassword"]
    extra = {}
    w = tls_wrapper(c)
    if w:
        extra["ssl_wrapper"] = w
    return connect(username=user, password=pw, host=c["host"], port=int(c["port"]), timeout=8, **extra)

def resource(a):
    return list(a.path("system", "resource"))[0]

def filter_rules(a):
    return list(a.path("ip", "firewall", "filter"))

def nat_rules(a):
    return list(a.path("ip", "firewall", "nat"))

def address_lists(a):
    from librouteros.query import Key
    return list(a.path("ip", "firewall", "address-list").select(Key(".id"), Key("list"), Key("address"), Key("comment")))

def interface_addresses(a):
    """The router's own addresses: [{"ip", "iface", "net"}] from /ip address (enabled entries only)."""
    out = []
    for r in a.path("ip", "address"):
        if str(r.get("disabled", "")).lower() in ("true", "yes"):
            continue
        ip = str(r.get("address", "")).partition("/")[0]
        if ip:
            out.append({"ip": ip, "iface": r.get("actual-interface") or r.get("interface") or "", "net": r.get("network") or ""})
    return out

def _flag(v):
    return str(v).lower() in ("true", "yes")

def router_services(a):
    """How the router's own services are configured: enabled or not and on which port. Anything the router does not answer is left out."""
    ips, sv = [], {}
    try:
        for r in a.path("ip", "service"):
            ips.append({"name": r.get("name"), "port": str(r.get("port", "")), "enabled": not _flag(r.get("disabled")), "address": r.get("address") or ""})
    except Exception:
        pass
    by = {s["name"]: s for s in ips}
    for sid, names in (("ssh", ["ssh"]), ("winbox", ["winbox"]), ("telnet", ["telnet"]), ("ftp", ["ftp"]), ("api", ["api", "api-ssl"])):
        have = [by[n] for n in names if n in by]
        if have:
            on = [s for s in have if s["enabled"]]
            sv[sid] = {"enabled": bool(on), "ports": {"tcp": ",".join(sorted({s["port"] for s in on}))} if on else {}}
    def one(*path):
        try:
            rows = list(a.path(*path))
            return rows[0] if rows else None
        except Exception:
            return None
    r = one("interface", "sstp-server", "server")
    if r is not None:
        sv["sstp"] = {"enabled": _flag(r.get("enabled")), "ports": {"tcp": str(r.get("port") or "443")}}
    r = one("interface", "pptp-server", "server")
    if r is not None:
        sv["pptp"] = {"enabled": _flag(r.get("enabled")), "ports": {"tcp": "1723"}}
    r = one("interface", "l2tp-server", "server")
    if r is not None:
        ipsec = str(r.get("use-ipsec", "no")).lower() != "no"
        sv["l2tp"] = {"enabled": _flag(r.get("enabled")), "ports": {"udp": "1701" + (",500,4500" if ipsec else "")}}
    r = one("interface", "ovpn-server", "server")
    if r is not None:
        proto = "udp" if str(r.get("protocol", "tcp")).lower() == "udp" else "tcp"
        sv["ovpn"] = {"enabled": _flag(r.get("enabled")), "ports": {proto: str(r.get("port") or "1194")}}
    try:
        rows = list(a.path("interface", "wireguard"))
        wg = sorted({str(x.get("listen-port")) for x in rows if x.get("listen-port") and not _flag(x.get("disabled"))})
        if rows:
            sv["wg"] = {"enabled": bool(wg), "ports": {"udp": ",".join(wg)} if wg else {}}
    except Exception:
        pass
    return {"services": sv, "ip_services": ips, "ts": int(time.time())}

def interface_lists(a):
    return [r.get("name") for r in a.path("interface", "list") if r.get("name")]

def list_entries(a, name):
    from librouteros.query import Key
    return list(a.path("ip", "firewall", "address-list").select(Key(".id"), Key("address"), Key("timeout"), Key("dynamic")).where(Key("list") == name))

def connections(a):
    return list(a.path("ip", "firewall", "connection"))

def probe_write(a):
    """Try a harmless write: an address list entry that expires after 10 seconds and is removed again.
    Returns (True, '') when allowed, (False, text) when the account lacks permission, (None, text) when unsure."""
    try:
        p = a.path("ip", "firewall", "address-list")
        rid = p.add(list="mkint-write-test", address="192.0.2.123", timeout="10s", comment="mkint write test")
        try:
            p.remove(rid)
        except Exception:
            pass
        return True, ""
    except Exception as e:
        return (False if "not enough permissions" in str(e).lower() else None), str(e)

# ---------- RouterOS command text (for people who prefer to type it, or whose account cannot write) ----------
def q(v):
    v = str(v)
    if re.fullmatch(r"[A-Za-z0-9_.,:/*-]+", v):
        return v
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'

def commands(rules, entries=(), before=None):
    """Return the RouterOS terminal commands equivalent to creating these address-list entries and filter rules."""
    out = []
    if entries:
        out.append("# Address list entries")
        out += [f"/ip firewall address-list add list={q(n)} address={h} comment={q(TAG + 'list|' + n)}" for n, h in entries]
    if rules:
        out.append("# Firewall rules (added disabled; enable them after checking)")
        for r in rules:
            parts = [f"{k}={q(v)}" for k, v in r.items()]
            b = before.get(r["chain"]) if isinstance(before, dict) else before
            if b:
                parts.append(f"place-before={b}")
            out.append("/ip firewall filter add " + " ".join(parts))
    return "\n".join(out)

# ---------- explain connection and permission problems ----------
def local_ip(host, port=8728):
    """The address of this server as the router sees it."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, int(port)))
        return s.getsockname()[0]
    except OSError:
        return "THIS-SERVER-IP"
    finally:
        s.close()

def cert_commands(host):
    """RouterOS commands that create a certificate for the router and give it to api-ssl."""
    try:
        ipaddress.ip_address(host)
        san = f"IP:{host}"
    except ValueError:
        san = f"DNS:{host}"
    return ("# Create a certificate for the API-SSL service and use it\n"
            f"/certificate add name=mkint-api common-name={q(host)} subject-alt-name={q(san)} days-valid=825 key-usage=digital-signature,key-encipherment,tls-server\n"
            "/certificate sign mkint-api\n"
            "/ip service set api-ssl certificate=mkint-api disabled=no\n"
            "# Show the fingerprint to compare with the one this tool displays\n"
            "/certificate print detail where name=mkint-api")

def diagnose(exc, cfg, write=False):
    """Turn an API error into causes and RouterOS commands that fix it."""
    msg, ip = str(exc).lower(), local_ip(cfg["host"], cfg.get("port", 8728))
    name = (cfg.get("wuser") if write and cfg.get("wuser") else cfg.get("user")) or "USER"
    if isinstance(exc, ssl.SSLError) or (tls_mode(cfg) != "plain" and ("[ssl" in msg or "certificate" in msg or "tls" in msg)):
        port = cfg.get("port", 8729)
        if "wrong version number" in msg or "unknown protocol" in msg or "record layer" in msg or "packet length" in msg:
            return {"kind": "tls", "title": f"{cfg['host']}:{port} does not speak TLS",
                    "causes": ["This port is the plain API, or the api-ssl service is disabled. api-ssl uses port 8729 by default.",
                               "Choose 'Plain API' above if you meant to connect without encryption."],
                    "commands": f"/ip service print\n/ip service enable api-ssl\n/ip service set api-ssl port={port}"}
        if "pinned fingerprint" in msg or "no certificate" in msg:
            return {"kind": "tls", "title": "The router's certificate is not the one that was pinned",
                    "causes": ["The certificate was replaced or renewed on the router: compare the fingerprint below and pin the new one.",
                               "If you did not change the certificate, someone may be intercepting the connection. Do not continue until you know why.",
                               "If the router sent no certificate, assign one to the api-ssl service."],
                    "commands": cert_commands(cfg["host"])}
        if "verify failed" in msg or "self-signed" in msg or "self signed" in msg or "hostname" in msg:
            return {"kind": "tls", "title": "This server does not trust the router's certificate",
                    "causes": ["RouterOS certificates are usually self-signed. Use 'pin the certificate fingerprint' instead of 'verify'.",
                               "For 'verify', the certificate must be signed by a CA this server trusts and contain the address you connect to."],
                    "commands": cert_commands(cfg["host"])}
        return {"kind": "tls", "title": "The encrypted connection failed", "causes": [str(exc)], "commands": cert_commands(cfg["host"])}
    if "invalid user name or password" in msg or "cannot log in" in msg:
        return {"kind": "login", "title": f"The router refused the login for '{name}'",
                "causes": [f"The user's allowed address must include this server, which the router sees as {ip}. The built-in admin user has no address limit, which is the usual reason only admin works.",
                           "The user's group must have the api policy.",
                           "The password may be wrong. RouterOS gives the same error in all three cases."],
                "commands": f"# Check the user: look at 'group' and 'address'\n/user print detail where name={q(name)}\n"
                            f"# Allow this server (keeps the other settings; add other addresses with commas)\n/user set [find name={q(name)}] address={ip}/32\n"
                            f"# Or create a dedicated user for this tool\n/user group add name=mkint-{'rw' if write else 'ro'} policy={RW_POLICY if write else RO_POLICY}\n"
                            f"/user add name=mkint group=mkint-{'rw' if write else 'ro'} password=\"CHOOSE-A-PASSWORD\" address={ip}/32"}
    if "not enough permissions" in msg:
        return {"kind": "perm", "title": f"'{name}' is connected but has no permission for this",
                "causes": ["Reading needs the read policy. Creating address lists and rules needs the write policy."],
                "commands": f"# See the groups and their policies\n/user group print detail\n# A group that can read and add rules\n"
                            f"/user group add name=mkint-rw policy={RW_POLICY}\n/user set [find name={q(name)}] group=mkint-rw"}
    if any(w in msg for w in ("timed out", "timeout", "refused", "unreachable", "no route", "name or service")) or isinstance(exc, (TimeoutError, ConnectionError, socket.timeout)):
        port = cfg.get("port", 8728)
        svc = "api" if tls_mode(cfg) == "plain" else "api-ssl"
        return {"kind": "net", "title": f"Cannot reach {cfg['host']}:{port}",
                "causes": [f"The {svc} service may be disabled, on another port, or limited to other addresses.",
                           f"A firewall rule on the router may block {ip} from reaching the API port."],
                "commands": f"/ip service print\n/ip service enable {svc}\n/ip service set {svc} address={ip}/32 port={port}\n"
                            f"/ip firewall filter add chain=input protocol=tcp src-address={ip} dst-port={port} action=accept place-before=0 comment=\"mkint api\""}
    return {"kind": "other", "title": "The router returned an error", "causes": [str(exc)], "commands": ""}
