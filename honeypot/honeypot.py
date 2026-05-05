"""
StrikeBack HTTP Honeypot — Full Visibility Edition
Realistic AcmeCorp Employee Portal that logs every single request.

IP FILTERING:
  - 172.16-31.x  = Docker bridge — skip (internal noise)
  - 127.x        = loopback — skip
  - 192.168.x.x  = LAN attacker — ALWAYS LOG
  - 10.x.x.x     = LAN/VPN attacker — ALWAYS LOG
  - public IPs   = ALWAYS LOG

Every request is logged to:
  /var/log/honeypot/events.log      (picked up by detection engine)
  /var/log/honeypot/raw_requests.log (full detail for ATTACKER VIEW tab)
"""

import json
import logging
import os
import re
import time
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
load_dotenv()

DB_HOST = os.getenv("DB_HOST")
DB_NAME = os.getenv("DB_NAME")
DB_USER = os.getenv("DB_USER")
DB_PASS = os.getenv("DB_PASS")
SECRET_KEY = os.getenv("SECRET_KEY")
SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PASS = os.getenv("SMTP_PASS")
AWS_ACCESS_KEY = os.getenv("AWS_ACCESS_KEY")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY")
STRIPE_KEY = os.getenv("STRIPE_KEY")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [honeypot] %(message)s")
logger = logging.getLogger("honeypot")

LOG_DIR   = Path(os.getenv("HONEYPOT_LOG_DIR", "/var/log/honeypot"))
EVENT_LOG = LOG_DIR / "events.log"
RAW_LOG   = LOG_DIR / "raw_requests.log"
LOG_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="AcmeCorp Portal (Honeypot)")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── Attack classifiers ─────────────────────────────────────────────────────────
SQL_RE     = re.compile(r"(?i)(\bunion\b.{0,30}\bselect\b|select.{0,30}from|drop\s+table|--|;--|or\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|xp_cmdshell|exec\s*\()")
CMD_RE     = re.compile(r"(;|\||&&|\$\(|`)[\s]*(ls|cat|id|whoami|uname|wget|curl|bash|sh|nc|ncat|python|perl|rm\s|chmod|passwd)", re.I)
XSS_RE     = re.compile(r"(?i)(<script[\s>]|javascript:|on(load|click|error|mouseover|focus|blur|submit)\s*=|alert\s*\(|document\.(cookie|write)|<iframe|<svg)")
LFI_RE     = re.compile(r"(\.\./){2,}|/etc/(passwd|shadow|hosts|crontab)|/proc/self|/var/www|/boot", re.I)
SSRF_RE    = re.compile(r"(?i)(https?://(localhost|127\.|169\.254\.|metadata\.google|0\.0\.0\.0|internal\.))")
XXE_RE     = re.compile(r"(?i)(<!ENTITY\s|SYSTEM\s+['\"]file:|<!DOCTYPE\s+\w+\s+\[)")
SSTI_RE    = re.compile(r"(\{\{.{0,50}\}\}|\{%.{0,50}%\}|\$\{.{0,50}\}|#\{.{0,50}\})")
NOSQL_RE   = re.compile(r"(?i)(\$where|\$gt|\$lt|\$ne|\$regex|\$exists|\$or|\$and)")
SCANNER_RE = re.compile(r"(?i)(nikto|sqlmap|nmap|masscan|burpsuite|dirbuster|gobuster|ffuf|hydra|medusa|metasploit|wfuzz|nuclei|acunetix|nessus|openvas|w3af|zaproxy|feroxbuster)")
JWT_RE     = re.compile(r'(?i)("alg"\s*:\s*"none"|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*\.?\s*$)')
TRAVERSAL_RE = re.compile(r"(%2e%2e|%252e|\.\.%2f|%2f\.\.)", re.I)


def classify(payload: str, path: str = "", ua: str = "") -> tuple:
    full = f"{payload} {path} {ua}"
    if SQL_RE.search(full):        return "sql_injection",    "high"
    if CMD_RE.search(full):        return "command_injection","critical"
    if XSS_RE.search(full):        return "xss",              "medium"
    if LFI_RE.search(full):        return "lfi",              "high"
    if TRAVERSAL_RE.search(full):  return "lfi",              "high"
    if SSRF_RE.search(full):       return "ssrf",             "high"
    if XXE_RE.search(full):        return "xxe",              "high"
    if SSTI_RE.search(full):       return "ssti",             "high"
    if NOSQL_RE.search(full):      return "nosql_injection",  "high"
    if JWT_RE.search(full):        return "jwt_attack",       "high"
    if SCANNER_RE.search(full):    return "scanner",          "medium"
    return "probe", "low"


# ── IP filtering ───────────────────────────────────────────────────────────────
# ONLY skip Docker-internal bridge IPs — NOT 10.x.x.x or 192.168.x.x
# Those are real attacker machines that we WANT to log
_DOCKER_ONLY = (
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
)


def is_docker_internal(ip: str) -> bool:
    """Returns True ONLY for Docker bridge IPs — not LAN IPs."""
    return any(ip.startswith(p) for p in _DOCKER_ONLY)


def get_ip(request: Request) -> str:
    """
    Get the real attacker IP. Priority:
    1. X-Forwarded-For header (set by test script for fake IPs)
    2. Real socket IP
    Never block 10.x or 192.168.x — those are real LAN attackers.
    """
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        ip = xff.split(",")[0].strip()
        # Trust XFF if it's a non-Docker IP
        if ip and ip not in ("", "unknown") and not (ip.startswith("127.") or is_docker_internal(ip)):
            return ip
    real = request.client.host if request.client else "unknown"
    return real


def log_event(data: dict):
    try:
        with open(EVENT_LOG, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        logger.error(f"log_event: {e}")


def log_raw(data: dict):
    try:
        with open(RAW_LOG, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        logger.error(f"log_raw: {e}")


# ── Middleware — captures EVERYTHING ──────────────────────────────────────────
@app.middleware("http")
async def capture_all(request: Request, call_next):
    src_ip  = get_ip(request)
    path    = str(request.url.path)
    qs      = str(request.url.query)
    method  = request.method
    ua      = request.headers.get("user-agent", "")
    headers = {k: v for k, v in request.headers.items() if k.lower() != "host"}
    cookies = dict(request.cookies)

    # Skip health check internal calls
    if path == "/health" and src_ip in ("127.0.0.1", "::1"):
        return await call_next(request)

    # Read body
    body_str = ""
    try:
        body_bytes = await request.body()
        body_str   = body_bytes.decode("utf-8", errors="replace")[:3000]
    except Exception:
        pass

    full_payload   = f"{qs} {body_str} {ua}"
    attack_type, severity = classify(full_payload, path, ua)

    t_start  = time.time()
    response = await call_next(request)
    elapsed  = round((time.time() - t_start) * 1000, 1)

    # Describe what the attacker got back
    resp_desc = {
        200: "200 OK — page served",
        301: "301 Redirect",
        302: "302 Redirect",
        401: "401 Unauthorized",
        403: "403 Forbidden",
        404: "404 Not Found",
    }.get(response.status_code, f"{response.status_code} Response")

    # Note what fake data was included
    fake_data = ""
    if path == "/.env":
        fake_data = "SERVED: Fake .env — DB_PASS, SECRET_KEY, AWS keys, Stripe keys"
    elif path == "/admin/config":
        fake_data = "SERVED: Fake config — DB creds, SMTP, AWS, Stripe API keys"
    elif path == "/admin/users":
        fake_data = "SERVED: Fake user table — bcrypt hashes, emails, roles"
    elif path == "/admin/logs":
        fake_data = "SERVED: Fake server activity log"
    elif path == "/admin/backup":
        fake_data = "SERVED: Fake DB backup file list"
    elif path == "/.git/config":
        fake_data = "SERVED: Fake git config with internal repo URL"
    elif path == "/backup.sql":
        fake_data = "SERVED: Fake SQL dump with user table"
    elif "/search" in path and qs:
        fake_data = "SERVED: Fake employee records (name, email, salary)"
    elif path == "/login":
        fake_data = "LOGGED: Credentials attempted (username + password captured)"
    elif path == "/admin":
        fake_data = "SERVED: Admin panel with links to /users, /config, /.env"
    elif path == "/finance":
        fake_data = "SERVED: Fake bank accounts with balances ($2.8M, $1.2M)"
    elif path == "/employees":
        fake_data = "SERVED: Fake employee directory with salaries"

    # Build summary
    if attack_type != "probe":
        parts = [f"{attack_type.upper()} on {path}"]
        if qs:        parts.append(f"query={qs[:150]}")
        if body_str:  parts.append(f"body={body_str[:150]}")
        if fake_data: parts.append(fake_data)
        summary = " | ".join(parts)
    else:
        summary = f"Probe: {method} {path}"
        if fake_data: summary += f" | {fake_data}"

    # Log event (picked up by detection engine every 1 second)
    log_event({
        "timestamp": datetime.utcnow().isoformat(),
        "ip":        src_ip,
        "method":    method,
        "path":      path,
        "payload":   full_payload[:500].strip(),
        "type":      attack_type,
        "severity":  severity,
        "ua":        ua[:300],
        "summary":   summary,
    })

    # Log full raw detail (shown in ATTACKER VIEW tab)
    log_raw({
        "timestamp":    datetime.utcnow().isoformat(),
        "ip":           src_ip,
        "method":       method,
        "path":         path,
        "query_string": qs,
        "headers":      headers,
        "cookies":      cookies,
        "body":         body_str[:2000],
        "user_agent":   ua,
        "attack_type":  attack_type,
        "severity":     severity,
        "response":     resp_desc,
        "response_ms":  elapsed,
        "fake_data":    fake_data,
        "summary":      summary,
    })

    logger.info(f"[{attack_type.upper()}] {src_ip} {method} {path} → {response.status_code} ({elapsed}ms)")
    return response


# ── HTML base template ────────────────────────────────────────────────────────
def _base(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title} — AcmeCorp Portal</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',Arial,sans-serif;background:#f0f2f5;color:#333;min-height:100vh}}
  nav{{background:#1a3c6e;color:#fff;padding:12px 30px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 2px 8px rgba(0,0,0,.3)}}
  nav .logo{{font-size:20px;font-weight:700;letter-spacing:1px}}
  nav .logo span{{color:#4fc3f7}}
  nav a{{color:#cce4ff;text-decoration:none;margin-left:20px;font-size:14px}}
  nav a:hover{{color:#fff;text-decoration:underline}}
  .container{{max-width:960px;margin:40px auto;padding:0 20px}}
  .card{{background:#fff;border-radius:8px;padding:32px;box-shadow:0 2px 12px rgba(0,0,0,.08);margin-bottom:20px}}
  .card h2{{font-size:22px;color:#1a3c6e;margin-bottom:20px;padding-bottom:12px;border-bottom:2px solid #e8edf5}}
  input,select{{width:100%;padding:11px 14px;border:1px solid #d0d7e2;border-radius:5px;font-size:14px;margin-bottom:14px}}
  input:focus{{outline:none;border-color:#1a3c6e;box-shadow:0 0 0 3px rgba(26,60,110,.1)}}
  label{{display:block;font-size:13px;font-weight:600;color:#555;margin-bottom:4px}}
  .btn{{background:#1a3c6e;color:#fff;border:none;padding:11px 28px;border-radius:5px;font-size:14px;cursor:pointer}}
  .btn:hover{{background:#2555a0}}
  .btn-red{{background:#c0392b}}.btn-red:hover{{background:#e74c3c}}
  .btn-sm{{padding:6px 14px;font-size:13px}}
  .alert{{padding:12px 16px;border-radius:5px;margin-bottom:16px;font-size:14px}}
  .alert-error{{background:#fdecea;border-left:4px solid #e53935;color:#b71c1c}}
  .alert-warn{{background:#fff8e1;border-left:4px solid #f9a825;color:#7a5800}}
  .alert-info{{background:#e3f2fd;border-left:4px solid #1976d2;color:#0d47a1}}
  table{{width:100%;border-collapse:collapse;font-size:14px}}
  th{{background:#f5f7fb;padding:10px 14px;text-align:left;color:#1a3c6e;font-weight:600;border-bottom:2px solid #e0e6f0}}
  td{{padding:9px 14px;border-bottom:1px solid #edf0f5}}
  tr:hover td{{background:#f9fafd}}
  .badge{{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:600}}
  .badge-red{{background:#fde8e8;color:#c0392b}}
  .badge-green{{background:#e8f8e8;color:#27ae60}}
  .badge-blue{{background:#e8f0fe;color:#1a73e8}}
  .badge-yellow{{background:#fffde7;color:#f57f17}}
  footer{{text-align:center;padding:24px;color:#999;font-size:13px;margin-top:20px}}
  pre{{background:#1a1a2e;color:#e0e0e0;padding:16px;border-radius:6px;font-size:13px;line-height:1.6;overflow-x:auto}}
  code{{background:#f5f7fb;padding:2px 6px;border-radius:3px;font-size:13px;color:#c0392b}}
  .grid-2{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}
  .grid-3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:20px}}
  .stat-box{{text-align:center;padding:20px;border:1px solid #e8edf5;border-radius:6px}}
  .stat-num{{font-size:32px;font-weight:700;color:#1a3c6e}}
  .stat-lbl{{font-size:13px;color:#888;margin-top:4px}}
</style>
</head>
<body>
<nav>
  <div class="logo">Acme<span>Corp</span> &nbsp;|&nbsp; Employee Portal</div>
  <div>
    <a href="/">🏠 Home</a>
    <a href="/search">🔍 Search</a>
    <a href="/employees">👥 Employees</a>
    <a href="/finance">💰 Finance</a>
    <a href="/admin">⚙️ Admin</a>
    <a href="/login">🔐 Login</a>
  </div>
</nav>
{body}
<footer>© 2024 AcmeCorp Internal Portal &nbsp;·&nbsp; v2.4.1 &nbsp;·&nbsp;
  <a href="/.env" style="color:#bbb">Config</a> &nbsp;·&nbsp;
  <a href="/admin/config" style="color:#bbb">System</a> &nbsp;·&nbsp;
  Powered by Django 3.2 / MySQL 8.0
</footer>
</body>
</html>"""


# ── Routes ─────────────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "honeypot_running"}

@app.get("/", response_class=HTMLResponse)
async def home():
    return _base("Home", """
<div class="container">
  <div class="card" style="text-align:center;padding:48px">
    <h1 style="font-size:28px;color:#1a3c6e;margin-bottom:10px">Welcome to AcmeCorp Employee Portal</h1>
    <p style="color:#666;margin-bottom:6px">Internal HR, Finance & Operations Management System</p>
    <p style="color:#999;font-size:13px;margin-bottom:28px">Server: portal.acmecorp.internal &nbsp;·&nbsp; Django 3.2.18 &nbsp;·&nbsp; MySQL 8.0.32</p>
    <a href="/login"><button class="btn" style="font-size:15px;padding:12px 36px;margin-right:12px">🔐 Sign In</button></a>
    <a href="/search"><button class="btn" style="background:#2980b9;font-size:15px;padding:12px 36px">🔍 Search Records</button></a>
  </div>
  <div class="grid-3">
    <div class="card" style="text-align:center;padding:24px">
      <div style="font-size:36px;margin-bottom:8px">👥</div>
      <h3 style="color:#1a3c6e">HR Management</h3>
      <p style="color:#888;font-size:13px;margin-top:6px">1,247 employee records</p>
      <a href="/employees"><button class="btn btn-sm" style="margin-top:12px">View</button></a>
    </div>
    <div class="card" style="text-align:center;padding:24px">
      <div style="font-size:36px;margin-bottom:8px">💰</div>
      <h3 style="color:#1a3c6e">Finance</h3>
      <p style="color:#888;font-size:13px;margin-top:6px">Payroll & expense management</p>
      <a href="/finance"><button class="btn btn-sm" style="margin-top:12px">View</button></a>
    </div>
    <div class="card" style="text-align:center;padding:24px">
      <div style="font-size:36px;margin-bottom:8px">🔐</div>
      <h3 style="color:#1a3c6e">Admin Panel</h3>
      <p style="color:#888;font-size:13px;margin-top:6px">System configuration</p>
      <a href="/admin"><button class="btn btn-sm btn-red" style="margin-top:12px">Admin</button></a>
    </div>
  </div>
  <div class="card">
    <h2>📢 System Announcements</h2>
    <table>
      <tr><th>Date</th><th>Title</th><th>Priority</th></tr>
      <tr><td>2024-01-15</td><td>Q4 Performance Reviews Due Friday</td><td><span class="badge badge-red">High</span></td></tr>
      <tr><td>2024-01-12</td><td>New VPN Configuration Required</td><td><span class="badge badge-yellow">Medium</span></td></tr>
      <tr><td>2024-01-08</td><td>Password Policy Update — 90 Day Rotation</td><td><span class="badge badge-red">High</span></td></tr>
    </table>
  </div>
</div>""")

@app.get("/login", response_class=HTMLResponse)
async def login_get(request: Request):
    err = ""
    if request.query_params.get("error") == "1":
        err = '<div class="alert alert-error">⚠ Invalid username or password.</div>'
    elif request.query_params.get("error") == "locked":
        err = '<div class="alert alert-error">🔒 Account locked after 5 failed attempts. Contact IT support.</div>'
    return _base("Login", f"""
<div class="container" style="max-width:440px">
  <div class="card" style="margin-top:20px">
    <h2>🔐 Sign In</h2>
    {err}
    <form method="POST" action="/login">
      <label>Username</label>
      <input type="text" name="username" placeholder="e.g. jsmith or admin" autofocus>
      <label>Password</label>
      <input type="password" name="password" placeholder="••••••••">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
        <label style="display:flex;align-items:center;gap:6px;font-weight:400;cursor:pointer">
          <input type="checkbox" style="width:auto;margin:0"> Remember me
        </label>
        <a href="/forgot-password" style="font-size:13px;color:#1a73e8">Forgot password?</a>
      </div>
      <button type="submit" class="btn" style="width:100%">Sign In →</button>
    </form>
  </div>
  <div class="alert alert-info" style="margin-top:14px">ℹ Use your AcmeCorp Active Directory credentials.</div>
</div>""")

@app.post("/login", response_class=HTMLResponse)
async def login_post(request: Request, username: str = Form(default=""), password: str = Form(default="")):
    obvious = ["admin","password","123456","root","admin123","letmein","qwerty","test"]
    if username.lower() == "admin" and password.lower() in obvious:
        return RedirectResponse("/login?error=locked", status_code=302)
    return RedirectResponse("/login?error=1", status_code=302)

@app.get("/search", response_class=HTMLResponse)
async def search_get(request: Request):
    q    = request.query_params.get("q", "")
    dept = request.query_params.get("dept", "")
    results = ""
    if q or dept:
        results = f"""
<div class="alert alert-info" style="margin-top:14px">Found <strong>3 results</strong> for: <strong>{q or dept}</strong></div>
<table style="margin-top:10px">
  <tr><th>Emp ID</th><th>Full Name</th><th>Department</th><th>Email</th><th>Salary</th><th>Status</th></tr>
  <tr><td>EMP-0042</td><td>John Smith</td><td>Engineering</td><td>j.smith@acmecorp.com</td><td>$94,500</td><td><span class="badge badge-green">Active</span></td></tr>
  <tr><td>EMP-0107</td><td>Sarah Johnson</td><td>Finance</td><td>s.johnson@acmecorp.com</td><td>$87,200</td><td><span class="badge badge-green">Active</span></td></tr>
  <tr><td>EMP-0231</td><td>Mike Williams</td><td>HR</td><td>m.williams@acmecorp.com</td><td>$76,800</td><td><span class="badge badge-yellow">On Leave</span></td></tr>
</table>
<p style="font-size:12px;color:#888;margin-top:8px">Query: mysql://acmeadmin@db-prod-01/acmecorp | 0.003s</p>"""
    return _base("Search", f"""
<div class="container">
  <div class="card">
    <h2>🔍 Employee & Records Search</h2>
    <form method="GET" action="/search">
      <div style="display:grid;grid-template-columns:1fr 160px 100px;gap:10px;align-items:end">
        <div><label>Search Query</label><input type="text" name="q" value="{q}" placeholder="Name, ID, email..." style="margin-bottom:0"></div>
        <div><label>Department</label>
          <select name="dept" style="margin-bottom:0">
            <option>All Departments</option>
            <option>Engineering</option><option>Finance</option>
            <option>HR</option><option>Sales</option><option>IT</option>
          </select>
        </div>
        <button type="submit" class="btn" style="padding:11px">Search</button>
      </div>
    </form>
    {results}
  </div>
</div>""")

@app.post("/search", response_class=HTMLResponse)
async def search_post(request: Request):
    return await search_get(request)

@app.get("/employees", response_class=HTMLResponse)
async def employees():
    return _base("Employees", """
<div class="container"><div class="card">
  <h2>👥 Employee Directory</h2>
  <div class="alert alert-warn">⚠ Showing limited data. Sign in for full records.</div>
  <table>
    <tr><th>ID</th><th>Name</th><th>Title</th><th>Department</th><th>Status</th></tr>
    <tr><td>EMP-001</td><td>James Anderson</td><td>CTO</td><td>Executive</td><td><span class="badge badge-green">Active</span></td></tr>
    <tr><td>EMP-042</td><td>John Smith</td><td>Sr. Engineer</td><td>Engineering</td><td><span class="badge badge-green">Active</span></td></tr>
    <tr><td>EMP-107</td><td>Sarah Johnson</td><td>Finance Mgr</td><td>Finance</td><td><span class="badge badge-green">Active</span></td></tr>
    <tr><td>EMP-231</td><td>Mike Williams</td><td>HR Director</td><td>HR</td><td><span class="badge badge-yellow">On Leave</span></td></tr>
    <tr><td>EMP-315</td><td>Lisa Chen</td><td>DevOps Lead</td><td>IT</td><td><span class="badge badge-green">Active</span></td></tr>
  </table>
  <p style="font-size:13px;color:#888;margin-top:10px">Showing 5 of 1,247 employees</p>
</div></div>""")

@app.get("/finance", response_class=HTMLResponse)
async def finance():
    return _base("Finance", """
<div class="container"><div class="card">
  <h2>💰 Finance & Payroll</h2>
  <div class="alert alert-error">🔒 Requires two-factor authentication.</div>
  <table>
    <tr><th>Account</th><th>Balance</th><th>Last Updated</th><th>Status</th></tr>
    <tr><td>Operating Account ••4521</td><td>$2,847,392.44</td><td>Today 09:00</td><td><span class="badge badge-green">Active</span></td></tr>
    <tr><td>Payroll Account ••7832</td><td>$1,204,500.00</td><td>Today 08:30</td><td><span class="badge badge-green">Active</span></td></tr>
    <tr><td>Reserve Fund ••1199</td><td>$5,100,000.00</td><td>2024-01-01</td><td><span class="badge badge-blue">Locked</span></td></tr>
  </table>
</div></div>""")

@app.get("/admin", response_class=HTMLResponse)
async def admin_get():
    return _base("Admin Panel", """
<div class="container" style="max-width:560px">
  <div class="card" style="margin-top:20px">
    <h2>🔐 Admin Panel</h2>
    <div class="alert alert-error">⛔ Administrator credentials required.</div>
    <form method="POST" action="/admin">
      <label>Admin Username</label><input type="text" name="username" placeholder="admin">
      <label>Admin Password</label><input type="password" name="password" placeholder="••••••••">
      <button type="submit" class="btn btn-red" style="width:100%">⚡ Access Admin Panel</button>
    </form>
  </div>
  <div class="card">
    <h2>🗂 Admin Sections</h2>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px">
      <a href="/admin/users"><button class="btn btn-sm" style="width:100%">👥 Users DB</button></a>
      <a href="/admin/config"><button class="btn btn-sm" style="width:100%">⚙️ Config</button></a>
      <a href="/admin/logs"><button class="btn btn-sm" style="width:100%">📋 Logs</button></a>
      <a href="/admin/backup"><button class="btn btn-sm" style="width:100%">💾 Backup</button></a>
      <a href="/.env"><button class="btn btn-sm btn-red" style="width:100%">🔑 .env Secrets</button></a>
      <a href="/.git/config"><button class="btn btn-sm btn-red" style="width:100%">📦 .git Config</button></a>
    </div>
  </div>
</div>""")

@app.post("/admin", response_class=HTMLResponse)
async def admin_post():
    return await admin_get()

@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users():
    return _base("Users Database", """
<div class="container"><div class="card">
  <h2>👥 User Database — acmecorp.users</h2>
  <div class="alert alert-warn">⚠ READ ONLY MODE</div>
  <table>
    <tr><th>ID</th><th>Username</th><th>Password Hash</th><th>Role</th><th>Email</th><th>MFA</th></tr>
    <tr><td>1</td><td><strong>admin</strong></td><td>$2b$12$LQv3c1yqBWVHxkd0LHAkCO...</td><td><span class="badge badge-red">Administrator</span></td><td>admin@acmecorp.com</td><td>✅</td></tr>
    <tr><td>2</td><td>jsmith</td><td>$2b$12$eImiTXuWVxfM37uY4JANjQ...</td><td><span class="badge badge-blue">User</span></td><td>j.smith@acmecorp.com</td><td>❌</td></tr>
    <tr><td>3</td><td>sjohnson</td><td>$2b$12$vI2nfN8xRm3PqZuHbY5KLe...</td><td><span class="badge badge-blue">User</span></td><td>s.johnson@acmecorp.com</td><td>❌</td></tr>
    <tr><td>4</td><td>dbservice</td><td>$2b$12$XqW9mN2vBz4Kp1Rj8Ys3He...</td><td><span class="badge badge-red">Service Account</span></td><td>—</td><td>❌</td></tr>
  </table>
  <p style="font-size:12px;color:#888;margin-top:8px">DB: mysql://acmeadmin:Acm3C0rp#2024!@db-prod-01:3306/acmecorp</p>
</div></div>""")

@app.get("/admin/config", response_class=HTMLResponse)
async def admin_config():
    return _base("System Configuration", """
<div class="container" style="max-width:640px"><div class="card">
  <h2>⚙️ System Configuration</h2>
  <div class="alert alert-warn">⚠ Sensitive — administrator access only</div>
  <table>
    <tr><th>Setting</th><th>Value</th></tr>
    <tr><td><code>DB_HOST</code></td><td>db-prod-01.acmecorp.internal</td></tr>
    <tr><td><code>DB_NAME</code></td><td>acmecorp_production</td></tr>
    <tr><td><code>DB_USER</code></td><td>acmeadmin</td></tr>
    <tr><td><code>DB_PASS</code></td><td>Acm3C0rp#2024!</td></tr>
    <tr><td><code>SECRET_KEY</code></td><td>django-insecure-xk2p9m8n3q7r5s4t1u6v8w0x2y9z</td></tr>
    <tr><td><code>SMTP_HOST</code></td><td>smtp.acmecorp.com</td></tr>
    <tr><td><code>SMTP_PASS</code></td><td>Smtp@Acme2024</td></tr>
    <tr><td><code>AWS_ACCESS_KEY</code></td><td>AKIAIOSFODNN7EXAMPLE</td></tr>
    <tr><td><code>AWS_SECRET_KEY</code></td><td>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</td></tr>
    <tr><td><code>STRIPE_KEY</code></td><td>"STRIPE_KEY"</td></tr>
  </table>
</div></div>""")

@app.get("/admin/logs", response_class=HTMLResponse)
async def admin_logs():
    return _base("System Logs", """
<div class="container"><div class="card">
  <h2>📋 System Logs</h2>
  <pre>[2024-01-15 09:42:11] INFO  admin logged in from 10.0.1.5
[2024-01-15 09:31:04] WARN  Failed login: username=hacker ip=192.168.1.100
[2024-01-15 09:15:33] INFO  Report generated: Q4_Finance_2024.xlsx
[2024-01-15 08:55:00] INFO  Automated backup: acmecorp_prod_20240115.sql.gz
[2024-01-15 08:00:00] INFO  Django v3.2.18 started on port 8080
[2024-01-15 07:59:55] INFO  MySQL connection pool: 10 connections</pre>
</div></div>""")

@app.get("/admin/backup", response_class=HTMLResponse)
async def admin_backup():
    return _base("Database Backup", """
<div class="container" style="max-width:640px"><div class="card">
  <h2>💾 Database Backup</h2>
  <table>
    <tr><th>Filename</th><th>Size</th><th>Date</th><th>Action</th></tr>
    <tr><td>acmecorp_prod_20240115.sql.gz</td><td>147 MB</td><td>Today 08:55</td><td><a href="/admin/backup/download/20240115">Download</a></td></tr>
    <tr><td>acmecorp_prod_20240114.sql.gz</td><td>146 MB</td><td>Yesterday</td><td><a href="/admin/backup/download/20240114">Download</a></td></tr>
  </table>
  <p style="font-size:12px;color:#888;margin-top:8px">S3: s3://acmecorp-backups/prod/</p>
</div></div>""")

@app.get("/.env")
async def dot_env():
    return PlainTextResponse("""# AcmeCorp Portal — Environment Configuration
DJANGO_ENV=production
DEBUG=False
SECRET_KEY=django-insecure-xk2p9m8n3q7r5s4t1u6v8w0x2y9z

DB_ENGINE=django.db.backends.mysql
DB_HOST=db-prod-01.acmecorp.internal
DB_PORT=3306
DB_NAME=acmecorp_production
DB_USER=acmeadmin
DB_PASS=Acm3C0rp#2024!

SMTP_HOST=smtp.acmecorp.com
SMTP_PORT=587
SMTP_USER=noreply@acmecorp.com
SMTP_PASS=Smtp@Acme2024

AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_S3_BUCKET=acmecorp-uploads-prod

STRIPE_PUBLIC_KEY=pk_live_51HqK2SLkjhg7REXAMPLE
STRIPE_SECRET_KEY=os.getenv("STRIPE_KEY")

REDIS_URL=redis://cache-01.acmecorp.internal:6379/0
ALLOWED_HOSTS=acmecorp.com,portal.acmecorp.internal
""")

@app.get("/.git/config")
async def git_config():
    return PlainTextResponse("""[core]
\trepositoryformatversion = 0
\tfilemode = true
[remote "origin"]
\turl = https://gitlab.acmecorp.internal/devops/portal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[user]
\tname = deploy-bot
\temail = deploy@acmecorp.com
""")

@app.get("/robots.txt")
async def robots():
    return PlainTextResponse("""User-agent: *
Disallow: /admin/
Disallow: /.env
Disallow: /.git/
Disallow: /backup.sql
Disallow: /finance/
Disallow: /api/internal/
""")

@app.get("/backup.sql")
async def backup_sql():
    return PlainTextResponse("""-- AcmeCorp Production Database Backup
-- MySQL dump 8.0.32
CREATE TABLE `users` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(150) NOT NULL,
  `password` varchar(128) NOT NULL,
  `email` varchar(254) NOT NULL,
  `is_staff` tinyint(1) NOT NULL,
  PRIMARY KEY (`id`)
);
INSERT INTO `users` VALUES
(1,'admin','$2b$12$LQv3c1yqBWVHxkd0LHAkCO','admin@acmecorp.com',1),
(2,'jsmith','$2b$12$eImiTXuWVxfM37uY4JANjQ','j.smith@acmecorp.com',0);
-- [147MB full dump at /admin/backup]
""")

@app.get("/api/data")
@app.post("/api/data")
async def api_data():
    return JSONResponse({"status":"ok","data":[],"version":"2.4.1","server":"acmecorp-api-01"})

@app.get("/api/health")
async def api_health():
    return JSONResponse({"status":"healthy","db":"mysql://db-prod-01:3306","version":"2.4.1"})

@app.get("/api/v1/users")
@app.get("/api/v2/users")
@app.get("/api/users")
async def api_users(request: Request):
    return JSONResponse({"error":"Unauthorized","message":"Bearer token required"}, status_code=401)

@app.get("/phpmyadmin", response_class=HTMLResponse)
@app.get("/pma", response_class=HTMLResponse)
async def phpmyadmin():
    return _base("phpMyAdmin", """
<div class="container" style="max-width:400px;margin-top:40px">
  <div class="card">
    <h2>phpMyAdmin 5.2.1</h2>
    <div class="alert alert-error">Access from your IP is not allowed.</div>
    <form method="POST">
      <label>Username</label><input type="text" name="pma_username" value="root">
      <label>Password</label><input type="password" name="pma_password">
      <button class="btn btn-red" style="width:100%">Log In</button>
    </form>
  </div>
</div>""")

@app.get("/wp-admin", response_class=HTMLResponse)
@app.get("/wp-login.php", response_class=HTMLResponse)
async def wp_admin():
    return _base("Not Found", '<div class="container" style="text-align:center;padding:60px"><h2 style="color:#c0392b">404 — Not Found</h2></div>')

@app.api_route("/{path:path}", methods=["GET","POST","PUT","DELETE","PATCH","OPTIONS"])
async def catch_all(request: Request, path: str):
    return _base("Not Found", f"""
<div class="container" style="text-align:center;padding:60px">
  <h2 style="color:#c0392b;font-size:48px">404</h2>
  <h3 style="margin:10px 0">Page Not Found</h3>
  <p style="color:#666">The page <code>/{path}</code> does not exist.</p>
  <a href="/"><button class="btn" style="margin-top:20px">← Go Home</button></a>
</div>""")
