#!/usr/bin/env python3
"""Smoke test of security controls and core flows. Run: python tests/smoke_test.py (exit code 1 on failure)."""
import http.client, json, os, socket, sqlite3, subprocess, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import server
sk = socket.socket(); sk.bind(("127.0.0.1", 0)); PORT = sk.getsockname()[1]; sk.close()
tmp = tempfile.mkdtemp()
ORIGIN = "https://site.github.io"
env = {**os.environ, "GT_DEV": "1", "GT_DB": tmp + "/gt.db", "GT_ADMIN_EMAIL": "a@gt.ke", "GT_ADMIN_PASSWORD": "correct-horse-battery", "GT_PORT": str(PORT), "GT_ALLOW_ORIGINS": ORIGIN}
srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py")], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
bad = []
def chk(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok: bad.append(name)
def rq(m, path, body=None, h=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    c.request(m, path, raw if raw is not None else (json.dumps(body) if body is not None else None), {"Content-Type": "application/json", **(h or {})})
    r = c.getresponse(); d = r.read()
    try: d = json.loads(d)
    except ValueError: pass
    return r.status, d, r
try:
    for _ in range(50):
        try: rq("GET", "/api/events"); break
        except OSError: time.sleep(0.1)
    O = {"name": "T", "phone": "0712345678", "email": "t@x.ke", "fulfil": "Delivery", "items": [{"id": "wb", "qty": 2, "opt": ""}], "price": 1}
    chk("products listed", len(rq("GET", "/api/products")[1]) == 8)
    chk("order priced by server, client price ignored", rq("POST", "/api/orders", O)[1].get("total") == 300)
    chk("overselling rejected", rq("POST", "/api/orders", {**O, "items": [{"id": "wb", "qty": 999}]})[0] == 409)
    chk("non-JSON rejected", rq("POST", "/api/enquiries", raw="x=1", h={"Content-Type": "text/plain"})[0] == 415)
    chk("foreign origin rejected", rq("POST", "/api/enquiries", {"kind": "Get involved", "fields": {"a": "b"}}, {"Origin": "http://evil.com"})[0] == 403)
    s, _, r = rq("OPTIONS", "/api/enquiries", h={"Origin": ORIGIN})
    chk("CORS preflight allowed origin", s == 204 and r.getheader("Access-Control-Allow-Origin") == ORIGIN)
    chk("CORS preflight unknown origin refused", rq("OPTIONS", "/api/enquiries", h={"Origin": "http://evil.com"})[0] == 403)
    chk("CORS never granted to admin", rq("OPTIONS", "/api/admin/login", h={"Origin": ORIGIN})[0] == 403)
    chk("allowed origin can post enquiry", rq("POST", "/api/enquiries", {"kind": "Get involved", "fields": {"a": "b"}}, {"Origin": ORIGIN})[0] == 201)
    chk("path traversal blocked", rq("GET", "/static/../server.py")[0] == 404 and rq("GET", "/static/%2e%2e/server.py")[0] == 404)
    chk("static asset served with CSP", rq("GET", "/static/admin.js")[0] == 200 and bool(rq("GET", "/")[2].getheader("Content-Security-Policy")))
    chk("admin requires session", rq("GET", "/api/admin/orders")[0] == 401)
    chk("bad login rejected", rq("POST", "/api/admin/login", {"email": "a@gt.ke", "password": "wrong"})[0] == 401)
    s, me, r = rq("POST", "/api/admin/login", {"email": "a@gt.ke", "password": "correct-horse-battery"})
    ck = r.getheader("Set-Cookie")
    chk("login sets HttpOnly SameSite=Strict cookie", s == 200 and "HttpOnly" in ck and "SameSite=Strict" in ck)
    cookie = {"Cookie": ck.split(";")[0]}; csrf = {**cookie, "X-CSRF": me["csrf"]}
    chk("CSRF token required", rq("POST", "/api/admin/orders/status", {"id": 1, "status": "cancelled"}, cookie)[0] == 403)
    chk("cancel works with CSRF token", rq("POST", "/api/admin/orders/status", {"id": 1, "status": "cancelled"}, csrf)[0] == 200)
    chk("cancel restores stock", [p["stock"] for p in rq("GET", "/api/products")[1] if p["sku"] == "wb"] == [120])
    chk("negative price rejected", rq("POST", "/api/admin/products", {"id": 1, "price": -5}, csrf)[0] == 400)
    db = sqlite3.connect(tmp + "/gt.db"); db.execute("INSERT INTO users(email,pw,role) VALUES(?,?,?)", ("p@gt.ke", server.hpw("project-user-pass1"), "project")); db.commit()
    s, me2, r = rq("POST", "/api/admin/login", {"email": "p@gt.ke", "password": "project-user-pass1"})
    pc = {"Cookie": r.getheader("Set-Cookie").split(";")[0]}
    chk("RBAC: project manager blocked from orders", rq("GET", "/api/admin/orders", h=pc)[0] == 403)
    chk("RBAC: project manager can read enquiries", rq("GET", "/api/admin/enquiries", h=pc)[0] == 200)
finally:
    srv.kill()
    log = srv.stderr.read().decode()
chk("no server tracebacks", "Traceback" not in log)
print("%d failed" % len(bad) if bad else "all passed")
sys.exit(1 if bad else 0)
