"""TLS modes of the router connection against a local TLS server (needs the openssl command; skipped without it)."""
import hashlib, os, shutil, socket, ssl, subprocess, sys, tempfile, threading, types
if not shutil.which("openssl"):
    print("openssl not found: skipped"); sys.exit(0)
os.environ["MKINT_CONFIG"] = os.path.join(tempfile.gettempdir(), "tls_test_cfg.json")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
m = types.ModuleType("librouteros"); m.connect = lambda **k: k; sys.modules["librouteros"] = m
import mt
d = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k.pem", "-out", d + "/c.pem", "-days", "2",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(d + "/c.pem", d + "/k.pem")
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
def serve():
    while True:
        try:
            c, _ = srv.accept()
            try: ctx.wrap_socket(c, server_side=True).close()
            except Exception: pass
        except Exception: return
threading.Thread(target=serve, daemon=True).start()
real = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(d + "/c.pem").read())).hexdigest()
def attempt(**cfg):
    w = mt.tls_wrapper(dict(host="127.0.0.1", **cfg)); s = socket.create_connection(("127.0.0.1", port), 3)
    try: w(s).close(); return True
    except ssl.SSLError: return False
res = {"fingerprint read": mt.fetch_fingerprint("127.0.0.1", port) == real, "pin right": attempt(tls="pin", tls_fp=mt.fmt_fp(real)),
       "pin wrong refused": not attempt(tls="pin", tls_fp="00" * 32), "pin empty refused": not attempt(tls="pin"),
       "no verification works": attempt(tls="insecure"), "self-signed refused by verify": not attempt(tls="verify")}
for k, v in res.items(): print(("ok   " if v else "FAIL ") + k)
sys.exit(0 if all(res.values()) else 1)
