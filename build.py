#!/usr/bin/env python3
"""Build the static site (GitHub Pages, Netlify, Cloudflare Pages, any static host) into dist/.
  python build.py            -> dist/ with relative paths, meta CSP, config.js
  python build.py --inline   -> dist/preview.html (single self-contained file)
Env (all optional):
  GT_API_BASE       https://api.example.org  connect the static site to your deployed server (else static preview mode)
  GT_CONTACT_EMAIL  adds an "Email this" button after a form is filled in static mode
  GT_WHATSAPP       international number, digits only, adds a "WhatsApp this" button
  GT_DEMO           set to 0 to hide demo-data labels once real products and prices are in"""
import json, os, re, shutil, sys
from pathlib import Path

def check_records(d):
    """Fail the build if a batch claims more than its evidence supports."""
    for b in d["batches"]:
        st, bid = b["stage"], b["id"]
        if st not in ("Reported", "Recorded", "Checked", "Attested"): sys.exit("records.json %s: unknown stage %r" % (bid, st))
        if st != "Reported" and not (b.get("date") and b.get("photos")): sys.exit("records.json %s: %s needs a date and photos" % (bid, st))
        if st in ("Checked", "Attested") and not b.get("checkedBy"): sys.exit("records.json %s: %s needs checkedBy" % (bid, st))
        if st == "Attested" and not str(b.get("attestation", "")).startswith("https://"): sys.exit("records.json %s: Attested needs an https attestation link" % bid)
        for c in b.get("checks", []):
            if c.get("months") not in (3, 6, 12) or not 0 <= c.get("alive", -1) <= c.get("planted", -2): sys.exit("records.json %s: invalid survival check %r" % (bid, c))


R = Path(__file__).resolve().parent
S, D = R / "static", R / "dist"
api = os.environ.get("GT_API_BASE", "").strip().rstrip("/") or None
mail, wa = os.environ.get("GT_CONTACT_EMAIL", "").strip(), os.environ.get("GT_WHATSAPP", "").strip()
if api and not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?", api): sys.exit("GT_API_BASE must look like https://api.example.org")
if mail and not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", mail): sys.exit("GT_CONTACT_EMAIL is not a valid email")
if wa and not re.fullmatch(r"\+?\d{7,15}", wa): sys.exit("GT_WHATSAPP must be 7-15 digits")
demo = os.environ.get("GT_DEMO", "1") != "0"
rec = json.loads((S / "records.json").read_text())
check_records(rec)
config = "window.GT_CONFIG=%s;\n" % json.dumps({"apiBase": api, "contactEmail": mail, "whatsapp": wa, "demo": demo})
html, css, js = (S / "index.html").read_text(), (S / "site.css").read_text(), (S / "site.js").read_text()
if not demo: html = re.sub(r'<div class="demo">.*?</div>\n?', "", html)
shutil.rmtree(D, ignore_errors=True)
D.mkdir()
if "--inline" in sys.argv:
    assert "</script" not in js and "</script" not in config
    html = html.replace('<link rel="stylesheet" href="/static/site.css">', "<style>%s</style>" % css)
    html = html.replace('<script src="/static/config.js"></script><script src="/static/site.js"></script>', "<script>%s%s</script>" % (config + "window.GT_RECORDS=%s;\n" % json.dumps(rec).replace("</", "<\\/"), js))
    (D / "preview.html").write_text(html)
    print("wrote dist/preview.html", len(html), "bytes")
else:
    csp = ("default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; "
           "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'%s; base-uri 'none'; form-action 'none'") % (" " + api if api else "")
    html = html.replace('"/static/', '"./').replace('<meta charset="utf-8">', '<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="%s">' % csp, 1)
    for name, text in (("index.html", html), ("404.html", html), ("site.css", css), ("site.js", js), ("config.js", config), ("records.json", json.dumps(rec, indent=1)), (".nojekyll", ""), ("robots.txt", "User-agent: *\nAllow: /\n")):
        (D / name).write_text(text)
    dom = os.environ.get("GT_DOMAIN", "").strip()
    if dom:
        if not re.fullmatch(r"([a-z0-9-]+\.)+[a-z]{2,}", dom): sys.exit("GT_DOMAIN must be a bare domain such as www.example.org")
        (D / "CNAME").write_text(dom + "\n")
    print("wrote dist/:", ", ".join(sorted(p.name for p in D.iterdir())), "| mode:", "connected to " + api if api else "static preview")
