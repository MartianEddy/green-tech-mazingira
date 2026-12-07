#!/usr/bin/env python3
"""Green Tech Mazingira secure server. Standard library only, Python 3.9+.
Run:   GT_ADMIN_EMAIL=you@org.ke GT_ADMIN_PASSWORD='12+ characters' python3 server.py
Staff: python3 server.py adduser EMAIL ROLE   (super|website|editor|market|project|event)
Env:   GT_HOST (127.0.0.1)  GT_PORT (8080)  GT_DB  GT_TRUST_PROXY=1 (behind TLS proxy)  GT_DEV=1 (plain-http local test only)
       GT_ALLOW_ORIGINS=https://you.github.io (comma list; lets a static site call the PUBLIC api, never admin)
Without GT_ADMIN_PASSWORD a random one is printed once on first start. Never expose this port directly: terminate TLS at Caddy/nginx."""
import collections, getpass, hashlib, hmac, json, os, re, secrets, sqlite3, sys, threading, time, traceback
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

os.umask(0o077)
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DB = os.environ.get("GT_DB", str(ROOT / "data" / "gt.db"))
DEV, PROXY = os.environ.get("GT_DEV") == "1", os.environ.get("GT_TRUST_PROXY") == "1"
MAXBODY, TTL = 64 * 1024, 8 * 3600
PERMS = {"super": {"*"}, "website": {"enquiries", "articles", "events"}, "editor": {"articles"},
         "market": {"products", "orders"}, "project": {"enquiries"}, "event": {"events"}}
CATS = {"Indigenous Trees", "Bamboo", "Medicinal Plants & Herbs", "Seeds", "Sustainable Agriculture",
        "Headwear", "Apparel", "Eco-friendly", "Corporate merchandise"}
KINDS = {"Partnership enquiry", "Bulk quotation", "Corporate merchandise", "Village enquiry", "Get involved"}
ALLOW = set(filter(None, os.environ.get("GT_ALLOW_ORIGINS", "").split(",")))
FULFIL = {"Delivery", "Collection (location to be confirmed)"}
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
SEC = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
       "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin",
       "Cross-Origin-Resource-Policy": "same-origin", "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
       "Strict-Transport-Security": "max-age=63072000; includeSubDomains"}
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".ico": "image/x-icon", ".json": "application/json"}
# Admin-editable tables: name -> (permission, {column: type}); s=short text, b=long text, i=integer
T = {"products": ("products", {"sku": "s", "shop": "s", "name": "s", "cat": "s", "sci": "s", "descr": "s", "price": "i", "stock": "i", "active": "i"}),
     "articles": ("articles", {"slug": "s", "title": "s", "body": "b", "status": "s"}),
     "events": ("events", {"title": "s", "descr": "s", "starts": "s", "venue": "s", "status": "s", "capacity": "i"})}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,pw TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('super','website','editor','market','project','event')),active INTEGER NOT NULL DEFAULT 1,fails INTEGER NOT NULL DEFAULT 0,locked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(h TEXT PRIMARY KEY,uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,csrf TEXT NOT NULL,exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,sku TEXT UNIQUE NOT NULL,shop TEXT NOT NULL CHECK(shop IN('market','store')),name TEXT NOT NULL,cat TEXT NOT NULL,sci TEXT NOT NULL DEFAULT '',descr TEXT NOT NULL DEFAULT '',price INTEGER NOT NULL CHECK(price>=0),stock INTEGER NOT NULL CHECK(stock>=0),active INTEGER NOT NULL DEFAULT 1 CHECK(active IN(0,1)));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,ref TEXT UNIQUE NOT NULL,name TEXT NOT NULL,phone TEXT NOT NULL,email TEXT NOT NULL,fulfil TEXT NOT NULL,notes TEXT NOT NULL DEFAULT '',total INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'new' CHECK(status IN('new','confirmed','fulfilled','cancelled')),created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS order_items(order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,product_id INTEGER NOT NULL REFERENCES products(id),opt TEXT NOT NULL DEFAULT '',qty INTEGER NOT NULL CHECK(qty>0),price INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS enquiries(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,data TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new',created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS articles(id INTEGER PRIMARY KEY,slug TEXT UNIQUE NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN('draft','published')),author INTEGER REFERENCES users(id),created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,title TEXT NOT NULL,descr TEXT NOT NULL DEFAULT '',starts TEXT NOT NULL,venue TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'upcoming' CHECK(status IN('upcoming','completed','postponed','cancelled')),capacity INTEGER NOT NULL DEFAULT 0 CHECK(capacity>=0));
CREATE TABLE IF NOT EXISTS registrations(id INTEGER PRIMARY KEY,event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,name TEXT NOT NULL,email TEXT NOT NULL,created INTEGER NOT NULL,UNIQUE(event_id,email));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,uid INTEGER,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '');
"""
# DEMO DATA: placeholder prices and stock. Replace in the admin dashboard.
SEED = [("wb", "market", "Water Berry", "Indigenous Trees", "Syzygium guineense", "Indigenous tree suited to wet sites and restoration planting.", 150, 120),
        ("rc", "market", "Red Cedar", "Indigenous Trees", "Species to confirm", "Indigenous conifer for restoration and highland planting.", 200, 80),
        ("nf", "market", "Nandi Flame", "Indigenous Trees", "Spathodea campanulata", "Flowering indigenous shade and ornamental tree.", 180, 60),
        ("gb", "market", "Giant Bamboo seedling", "Bamboo", "Dendrocalamus giganteus", "Fast-growing bamboo for restoration, farms and products.", 350, 200),
        ("hb", "market", "Herb seedling", "Medicinal Plants & Herbs", "Variety to confirm", "Culinary or medicinal herb seedling.", 100, 150),
        ("sd", "market", "Indigenous tree seed pack", "Seeds", "Mixed species", "Seed pack for nursery or direct sowing. Species list to confirm.", 250, 90),
        ("av", "market", "Avocado seedling", "Sustainable Agriculture", "Persea americana", "Avocado planting material for agroforestry. Variety to confirm.", 300, 100),
        ("mc", "market", "Macadamia seedling", "Sustainable Agriculture", "Macadamia sp.", "Macadamia planting material. Variety to confirm.", 350, 70),
        ("cp", "store", "Forest-green cap", "Headwear", "", "Baseball cap in brand green.", 1200, 40),
        ("bh", "store", "Bucket hat", "Headwear", "", "Lightweight outdoor bucket hat.", 1300, 30),
        ("hd", "store", "Hoodie", "Apparel", "", "Warm hoodie with Green Tech branding.", 3200, 25),
        ("po", "store", "Polo shirt", "Apparel", "", "Polo shirt for field days and events.", 1800, 35),
        ("ts", "store", "T-shirt", "Apparel", "", "Everyday cotton T-shirt.", 1200, 50),
        ("bm", "store", "Bamboo lifestyle item", "Eco-friendly", "", "Bamboo household accessory. Product to confirm.", 600, 45)]


class Err(Exception):
    def __init__(s, c, m): s.c, s.m = c, m


def conn():
    c = sqlite3.connect(DB, isolation_level=None, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


@contextmanager
def tx(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def sha(t): return hashlib.sha256(t.encode()).hexdigest()
def scr(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()
def hpw(pw):
    salt = secrets.token_bytes(16)
    return "s1$%s$%s" % (salt.hex(), scr(pw, salt))
def vpw(pw, stored):
    try:
        _, s, h = stored.split("$")
        return hmac.compare_digest(scr(pw, bytes.fromhex(s)), h)
    except Exception:
        return False
DUMMY = hpw("timing-equaliser")

_rl, _lk = collections.defaultdict(collections.deque), threading.Lock()
def rl(key, n, win):
    now = time.time()
    with _lk:
        if len(_rl) > 20000: _rl.clear()
        q = _rl[key]
        while q and q[0] < now - win: q.popleft()
        if len(q) >= n: return False
        q.append(now)
        return True


def audit(db, uid, action, detail=""):
    db.execute("INSERT INTO audit(ts,uid,action,detail) VALUES(?,?,?,?)", (int(time.time()), uid, action, detail[:200]))
def need(u, perm):
    p = PERMS[u["role"]]
    if "*" not in p and perm not in p: raise Err(403, "Forbidden")
def sv(b, k, n):
    v = b.get(k)
    if type(v) is not str or not 0 < len(v.strip()) <= n: raise Err(400, "Invalid " + k)
    return v.strip()


def session(s, db):
    try:
        t = SimpleCookie(s.headers.get("Cookie", "")).get("gt_s")
    except Exception:
        t = None
    r = t and db.execute("SELECT u.id,u.email,u.role,x.csrf,x.h FROM sessions x JOIN users u ON u.id=x.uid WHERE x.h=? AND x.exp>? AND u.active=1", (sha(t.value), int(time.time()))).fetchone()
    if not r: raise Err(401, "Login required")
    return r


def me(u): return {"email": u["email"], "role": u["role"], "csrf": u["csrf"], "perms": sorted(PERMS[u["role"]])}


def login(s, db, b):
    if not rl("login:" + s.ip(), 10, 300): raise Err(429, "Too many attempts. Try again later.")
    email, pw = sv(b, "email", 254).lower(), sv(b, "password", 200)
    u, now = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone(), int(time.time())
    ok = vpw(pw, u["pw"] if u else DUMMY) and u and u["active"] and u["locked"] <= now
    if not ok:
        if u: db.execute("UPDATE users SET fails=CASE WHEN fails+1>=5 THEN 0 ELSE fails+1 END,locked=CASE WHEN fails+1>=5 THEN ? ELSE locked END WHERE id=?", (now + 900, u["id"]))
        audit(db, u and u["id"], "login.fail", email)
        raise Err(401, "Invalid credentials")
    tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    db.execute("DELETE FROM sessions WHERE exp<?", (now,))
    db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sha(tok), u["id"], csrf, now + TTL))
    db.execute("UPDATE users SET fails=0 WHERE id=?", (u["id"],))
    audit(db, u["id"], "login.ok")
    ck = "gt_s=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d%s" % (tok, TTL, "" if DEV else "; Secure")
    return 200, me({"email": u["email"], "role": u["role"], "csrf": csrf}), (("Set-Cookie", ck),)


def upsert(db, u, name, b):
    perm, cols = T[name]
    need(u, perm)
    vals = {}
    for k, t in cols.items():
        if k in b:
            v = b[k]
            if t == "i":
                if type(v) is not int or not 0 <= v <= 10**9: raise Err(400, "Invalid " + k)
            elif type(v) is not str or not v.strip() or len(v) > (50000 if t == "b" else 2000): raise Err(400, "Invalid " + k)
            vals[k] = v
    if not vals: raise Err(400, "Nothing to save")
    if name == "products":
        if "sku" in vals and not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", vals["sku"]): raise Err(400, "Invalid sku")
        if "cat" in vals and vals["cat"] not in CATS: raise Err(400, "Unknown category")
    if name == "articles" and "slug" in vals and not re.fullmatch(r"[a-z0-9-]{1,80}", vals["slug"]): raise Err(400, "Invalid slug")
    rid = b.get("id")
    try:
        if rid is None:
            if name == "articles": vals.update(created=int(time.time()), author=u["id"])
            rid = db.execute("INSERT INTO %s(%s) VALUES(%s)" % (name, ",".join(vals), ",".join("?" * len(vals))), list(vals.values())).lastrowid
        else:
            if type(rid) is not int: raise Err(400, "Invalid id")
            if db.execute("UPDATE %s SET %s WHERE id=?" % (name, ",".join(k + "=?" for k in vals)), [*vals.values(), rid]).rowcount != 1: raise Err(404, "Not found")
    except sqlite3.IntegrityError:
        raise Err(400, "Invalid or duplicate data")
    audit(db, u["id"], name + ".save", str(rid))
    return 200, {"id": rid}, ()


def enquiry(db, b):
    k, f = b.get("kind"), b.get("fields")
    if k not in KINDS or not isinstance(f, dict) or not 0 < len(f) <= 30: raise Err(400, "Invalid enquiry")
    for a, v in f.items():
        if type(v) is not str or len(a) > 80 or len(v) > 2000: raise Err(400, "Invalid field")
    d = json.dumps({a: v.strip() for a, v in f.items()})
    if len(d) > 12000: raise Err(413, "Too large")
    db.execute("INSERT INTO enquiries(kind,data,created) VALUES(?,?,?)", (k, d, int(time.time())))
    return 201, {"ok": True}, ()


def order(db, b):
    name, phone, email, ful = sv(b, "name", 120), sv(b, "phone", 30), sv(b, "email", 254), sv(b, "fulfil", 80)
    notes, items = b.get("notes") or "", b.get("items")
    if not EMAIL.match(email) or not re.fullmatch(r"[0-9+()\- ]{7,30}", phone) or ful not in FULFIL: raise Err(400, "Invalid contact details")
    if type(notes) is not str or len(notes) > 1000 or not isinstance(items, list) or not 0 < len(items) <= 50: raise Err(400, "Invalid order")
    with tx(db):
        total, lines = 0, []
        for it in items:
            sku, q, opt = (it.get("id"), it.get("qty"), it.get("opt", "")) if isinstance(it, dict) else (None, None, None)
            if type(sku) is not str or type(q) is not int or not 1 <= q <= 1000 or type(opt) is not str or len(opt) > 80: raise Err(400, "Invalid item")
            p = db.execute("SELECT id,price FROM products WHERE sku=? AND active=1", (sku,)).fetchone()
            if not p: raise Err(400, "Unknown product")
            if db.execute("UPDATE products SET stock=stock-? WHERE id=? AND stock>=?", (q, p["id"], q)).rowcount != 1: raise Err(409, "Not enough stock: " + sku)
            total += p["price"] * q
            lines.append((p["id"], opt, q, p["price"]))
        ref = "GT-" + secrets.token_hex(4).upper()
        oid = db.execute("INSERT INTO orders(ref,name,phone,email,fulfil,notes,total,created) VALUES(?,?,?,?,?,?,?,?)", (ref, name, phone, email, ful, notes, total, int(time.time()))).lastrowid
        db.executemany("INSERT INTO order_items VALUES(?,?,?,?,?)", [(oid, *l) for l in lines])
    return 201, {"ref": ref, "total": total}, ()


def register(db, b):
    eid, name, email = b.get("event_id"), sv(b, "name", 120), sv(b, "email", 254).lower()
    if type(eid) is not int or not EMAIL.match(email): raise Err(400, "Invalid registration")
    try:
        with tx(db):
            e = db.execute("SELECT status,capacity,(SELECT COUNT(*) FROM registrations WHERE event_id=events.id) n FROM events WHERE id=?", (eid,)).fetchone()
            if not e or e["status"] != "upcoming": raise Err(400, "Registration is closed")
            if e["capacity"] and e["n"] >= e["capacity"]: raise Err(409, "Event is full")
            db.execute("INSERT INTO registrations(event_id,name,email,created) VALUES(?,?,?,?)", (eid, name, email, int(time.time())))
    except sqlite3.IntegrityError:
        raise Err(409, "Already registered")
    return 201, {"ok": True}, ()


def set_status(db, u, b):
    need(u, "orders")
    oid, st = b.get("id"), b.get("status")
    if type(oid) is not int or st not in ("new", "confirmed", "fulfilled", "cancelled"): raise Err(400, "Invalid request")
    with tx(db):
        o = db.execute("SELECT status FROM orders WHERE id=?", (oid,)).fetchone()
        if not o: raise Err(404, "Not found")
        if o["status"] == "cancelled": raise Err(409, "Cancelled orders cannot change")
        if st == "cancelled":
            db.execute("UPDATE products SET stock=stock+(SELECT SUM(qty) FROM order_items WHERE order_id=? AND product_id=products.id) WHERE id IN(SELECT product_id FROM order_items WHERE order_id=?)", (oid, oid))
        db.execute("UPDATE orders SET status=? WHERE id=?", (st, oid))
        audit(db, u["id"], "order.status", "%d>%s" % (oid, st))
    return 200, {"ok": True}, ()


class H(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "gt", "", 15

    def log_message(s, f, *a): sys.stderr.write("%s %s\n" % (s.ip(), f % a))

    def ip(s):
        if PROXY:
            x = s.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
            if x: return x
        return s.client_address[0]

    def send(s, code, body, ctype="application/json", extra=()):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        s.send_response(code)
        for k, v in {**SEC, "Content-Type": ctype, "Content-Length": str(len(b))}.items(): s.send_header(k, v)
        for k, v in extra: s.send_header(k, v)
        s.end_headers()
        if s.command != "HEAD": s.wfile.write(b)

    def body(s):
        if "application/json" not in s.headers.get("Content-Type", "").lower(): raise Err(415, "JSON required")
        o = s.headers.get("Origin")
        if o and urlsplit(o).netloc != s.headers.get("Host") and o not in ALLOW: raise Err(403, "Bad origin")
        try: n = int(s.headers.get("Content-Length", ""))
        except ValueError: raise Err(411, "Length required")
        if not 0 < n <= MAXBODY: raise Err(413, "Body too large")
        try: b = json.loads(s.rfile.read(n))
        except ValueError: raise Err(400, "Bad JSON")
        if not isinstance(b, dict): raise Err(400, "Bad JSON")
        return b

    def cors(s, p):
        o = s.headers.get("Origin")
        return (("Access-Control-Allow-Origin", o), ("Vary", "Origin")) if o in ALLOW and p.startswith("/api/") and not p.startswith("/api/admin/") else ()

    def do_OPTIONS(s):
        h = s.cors(urlsplit(s.path).path)
        s.send(204 if h else 403, b"", "text/plain", h + (("Access-Control-Allow-Methods", "GET, POST"), ("Access-Control-Allow-Headers", "Content-Type"), ("Access-Control-Max-Age", "600")) if h else ())

    do_GET = do_HEAD = do_POST = lambda s: s.go()

    def go(s):
        nc = (("Cache-Control", "no-store"),)
        try:
            p = urlsplit(s.path).path
            nc += s.cors(p)
            if p.startswith("/api/"):
                db = conn()
                try: code, obj, ex = s.api(db, p, parse_qs(urlsplit(s.path).query))
                finally: db.close()
                s.send(code, obj, extra=ex + nc)
            elif s.command in ("GET", "HEAD"): s.static(p)
            else: raise Err(405, "Method not allowed")
        except Err as e:
            s.send(e.c, {"error": e.m}, extra=nc)
        except Exception:
            traceback.print_exc()
            s.send(500, {"error": "Server error"}, extra=nc)

    def static(s, p):
        rel = {"/": "index.html", "/admin": "admin.html"}.get(p, p[8:] if p.startswith("/static/") else None)
        try:
            f = (STATIC / rel).resolve() if rel else None
            if not f or STATIC not in f.parents or f.suffix not in MIME or not f.is_file(): raise Err(404, "Not found")
            data = f.read_bytes()
        except (ValueError, OSError):
            raise Err(404, "Not found")
        s.send(200, data, MIME[f.suffix], (("Cache-Control", "no-cache"),))

    def api(s, db, p, q):
        m = "GET" if s.command == "HEAD" else s.command
        if m == "GET" and p == "/api/products":
            return 200, [dict(r) for r in db.execute("SELECT sku,shop,name,cat,sci,descr,price,stock FROM products WHERE active=1 AND shop=?", (q.get("shop", ["market"])[0],))], ()
        if m == "GET" and p == "/api/events":
            return 200, [dict(r) for r in db.execute("SELECT id,title,descr,starts,venue,status,capacity FROM events WHERE status!='cancelled' ORDER BY starts")], ()
        if m == "GET" and p == "/api/articles":
            return 200, [dict(r) for r in db.execute("SELECT slug,title,body,created FROM articles WHERE status='published' ORDER BY created DESC LIMIT 50")], ()
        if m == "POST" and p in ("/api/enquiries", "/api/orders", "/api/registrations"):
            if not rl("pub:" + s.ip(), 10, 60) or not rl("pubd:" + s.ip(), 200, 86400): raise Err(429, "Too many requests")
            return {"/api/enquiries": enquiry, "/api/orders": order, "/api/registrations": register}[p](db, s.body())
        if p.startswith("/api/admin/"): return s.admin(db, m, p[11:])
        raise Err(404, "Not found")

    def admin(s, db, m, p):
        if p == "login" and m == "POST": return login(s, db, s.body())
        u = session(s, db)
        if m == "POST" and not hmac.compare_digest(s.headers.get("X-CSRF", ""), u["csrf"]): raise Err(403, "Bad CSRF token")
        if m == "GET" and p == "me": return 200, me(u), ()
        if m == "POST" and p == "logout":
            db.execute("DELETE FROM sessions WHERE h=?", (u["h"],))
            return 200, {"ok": True}, (("Set-Cookie", "gt_s=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),)
        if m == "GET" and p == "enquiries":
            need(u, "enquiries")
            return 200, [{**dict(r), "data": json.loads(r["data"])} for r in db.execute("SELECT * FROM enquiries ORDER BY id DESC LIMIT 200")], ()
        if m == "GET" and p == "orders":
            need(u, "orders")
            return 200, [dict(r) for r in db.execute("SELECT o.*,(SELECT group_concat(p.name||' x'||i.qty,', ') FROM order_items i JOIN products p ON p.id=i.product_id WHERE i.order_id=o.id) items FROM orders o ORDER BY o.id DESC LIMIT 200")], ()
        if m == "GET" and p in T:
            need(u, T[p][0])
            return 200, [dict(r) for r in db.execute("SELECT * FROM %s ORDER BY id DESC LIMIT 200" % p)], ()
        if m == "POST" and p == "orders/status": return set_status(db, u, s.body())
        if m == "POST" and p in T: return upsert(db, u, p, s.body())
        raise Err(404, "Not found")


def init():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    db = conn()
    db.executescript(SCHEMA)
    db.execute("PRAGMA journal_mode=WAL")
    if not db.execute("SELECT 1 FROM products").fetchone():
        db.executemany("INSERT INTO products(sku,shop,name,cat,sci,descr,price,stock) VALUES(?,?,?,?,?,?,?,?)", SEED)
    if not db.execute("SELECT 1 FROM users").fetchone():
        email = os.environ.get("GT_ADMIN_EMAIL", "admin@example.org").lower()
        pw = os.environ.get("GT_ADMIN_PASSWORD") or secrets.token_urlsafe(16)
        if not 12 <= len(pw) <= 200: sys.exit("GT_ADMIN_PASSWORD must be 12 to 200 characters")
        db.execute("INSERT INTO users(email,pw,role) VALUES(?,?,'super')", (email, hpw(pw)))
        if not os.environ.get("GT_ADMIN_PASSWORD"): print("FIRST RUN. Admin: %s  Password: %s  (shown once; change by creating a new user)" % (email, pw), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "adduser":
        init()
        pw = getpass.getpass("Password (12-200 characters): ")
        if not 12 <= len(pw) <= 200: sys.exit("Password length invalid")
        conn().execute("INSERT INTO users(email,pw,role) VALUES(?,?,?)", (sys.argv[2].lower(), hpw(pw), sys.argv[3]))
        sys.exit("User created")
    init()
    srv = ThreadingHTTPServer((os.environ.get("GT_HOST", "127.0.0.1"), int(os.environ.get("GT_PORT", "8080"))), H)
    srv.daemon_threads = True
    print("Green Tech Mazingira on http://%s:%s" % srv.server_address, file=sys.stderr)
    srv.serve_forever()
