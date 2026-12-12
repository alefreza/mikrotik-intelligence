"""Web login: one admin account kept in SQLite (salted PBKDF2 hash), signed session cookie, simple brute-force limit."""
import hashlib, hmac, re, secrets, time
import store

COOKIE = "mkint_session"
TTL = 12 * 3600                 # session lifetime in seconds
_fails = {}                     # ip -> timestamps of recent failures
_code = None                    # one-time first-run setup code (printed to the service log)

def _hash(pw, salt=None, iters=240_000):
    salt = salt or secrets.token_bytes(16)
    return f"pbkdf2${iters}${salt.hex()}${hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, iters).hex()}"

def _check(pw, stored):
    try:
        _, it, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it)).hex()
        return hmac.compare_digest(calc, h)
    except Exception:
        return False

def _secret(c):
    k = store.get(c, "secret")
    if not k:
        k = secrets.token_hex(32)
        store.put(c, "secret", k)
    return k

def configured():
    c = store.conn()
    try:
        return bool(store.get(c, "admin_user"))
    finally:
        c.close()

def setup_code():
    global _code
    if _code is None:
        _code = secrets.token_urlsafe(6)
        print(f"[mkint] First-run setup code: {_code}", flush=True)
    return _code

def announce():
    if not configured():
        setup_code()

def validate_new(username, password, confirm, need_password=True):
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,32}", username.strip()):
        return "Username: 3 to 32 characters, letters, digits and . _ - only."
    if need_password:
        if len(password) < 8:
            return "Password must be at least 8 characters."
        if password != confirm:
            return "The two passwords do not match."
        if password.lower() == username.strip().lower():
            return "Password must differ from the username."
    return None

def check_setup(code, username, password, confirm):
    if not hmac.compare_digest(code.strip(), setup_code()):
        return "Wrong setup code. It is printed in the service log (see the hint above)."
    return validate_new(username, password, confirm)

def _bump(c):
    store.put(c, "auth_ver", int(store.get(c, "auth_ver", "0")) + 1)

def set_credentials(username, password):
    c = store.conn()
    try:
        store.put(c, "admin_user", username.strip())
        store.put(c, "admin_hash", _hash(password))
        _secret(c); _bump(c); c.commit()
    finally:
        c.close()

def update(username, password=None):
    """Change username and optionally password; signs out all other sessions."""
    c = store.conn()
    try:
        store.put(c, "admin_user", username.strip())
        if password:
            store.put(c, "admin_hash", _hash(password))
        _bump(c); c.commit()
    finally:
        c.close()

def verify(username, password):
    c = store.conn()
    try:
        user, h = store.get(c, "admin_user", ""), store.get(c, "admin_hash", "")
    finally:
        c.close()
    ok_pw = _check(password, h)                         # always hash, so timing does not reveal the username
    return bool(user) and hmac.compare_digest(username, user) and ok_pw

def make_token():
    c = store.conn()
    try:
        user, ver, key = store.get(c, "admin_user"), store.get(c, "auth_ver", "0"), _secret(c)
        c.commit()
    finally:
        c.close()
    body = f"{user}|{ver}|{int(time.time()) + TTL}".encode().hex()
    return f"{body}.{hmac.new(key.encode(), body.encode(), 'sha256').hexdigest()}"

def read_token(tok):
    try:
        body, sig = tok.rsplit(".", 1)
        c = store.conn()
        try:
            user, ver, key = store.get(c, "admin_user"), store.get(c, "auth_ver", "0"), store.get(c, "secret", "")
        finally:
            c.close()
        if not key or not hmac.compare_digest(sig, hmac.new(key.encode(), body.encode(), "sha256").hexdigest()):
            return None
        u, v, exp = bytes.fromhex(body).decode().split("|")
        return u if u == user and v == ver and int(exp) > time.time() else None
    except Exception:
        return None

def blocked(ip):
    now = time.time()
    _fails[ip] = [t for t in _fails.get(ip, []) if now - t < 300]
    return len(_fails[ip]) >= 5

def fail(ip):
    _fails.setdefault(ip, []).append(time.time())

def ok(ip):
    _fails.pop(ip, None)
