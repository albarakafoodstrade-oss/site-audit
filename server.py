#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""سيرفر فاحص الأمان.

- القفل بكود الدخول إلزامي: لو ACCESS_CODE مش متظبط، السيرفر بيرفض يخدم أي حاجة.
- إثبات ملكية النطاق بـDNS TXT إلزامي قبل أي فحص (مفيش طريق تاني يفتح الفحص).
- حدود معدّل في مخزن مشترك (Supabase RPC) بيتشارك بين النسخ وبيفضل بعد إعادة التشغيل،
  ولو المخزن المشترك مش متظبط أو وقع، بيرجع لمخزن على القرص محمي بقفل ملفات.
- الملفات الثابتة بقائمة مسموحة بس (مفيش سيرفر كود ولا تقارير مكشوفة).
"""
import fcntl
import hashlib
import hmac
import json
import os
import re
import socket
import tempfile
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote, parse_qs

import scan as engine

BASE = os.path.dirname(os.path.abspath(__file__))
ACCESS_CODE = os.environ.get("ACCESS_CODE", "").strip()
CONFIGURED = bool(ACCESS_CODE)
OWNERSHIP_SECRET = os.environ.get("OWNERSHIP_SECRET", "").strip()
GATE_COOKIE = "sa_gate"
VERIFY_UA = "SiteAuditOwnershipCheck/1.0"

RATE_LIMIT_HOUR = int(os.environ.get("RATE_LIMIT_HOUR", "6"))
SCAN_GLOBAL_HOUR = int(os.environ.get("SCAN_GLOBAL_HOUR", "40"))
UNLOCK_PER_HOUR = int(os.environ.get("UNLOCK_PER_HOUR", "10"))
UNLOCK_GLOBAL_HOUR = int(os.environ.get("UNLOCK_GLOBAL_HOUR", "60"))
VERIFY_PER_HOUR = int(os.environ.get("VERIFY_PER_HOUR", "30"))
SCAN_DELAY = float(os.environ.get("SCAN_DELAY", "0.4"))

# مخزن الحدود المشترك: supabase (افتراضي لو المفاتيح متظبطة) أو file
RATE_STORE_MODE = os.environ.get("RATE_STORE", "").strip().lower()
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "").strip()
SUPABASE_RPC = os.environ.get("SUPABASE_RPC", "sa_rate_hit").strip() or "sa_rate_hit"
SHARED_TIMEOUT = float(os.environ.get("RATE_STORE_TIMEOUT", "4"))

TXT_PREFIX = "_site-audit"
TXT_VALUE_PREFIX = "site-audit-verify="

# الملفات المسموح تقديمها: القايمة دي بس، وأي مسار تاني بيرجع 404.
ASSET_TYPES = {
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/maskable-512.png": ("maskable-512.png", "image/png"),
}
# ملفات مالهاش أي بيانات: لازم تفضل مفتوحة عشان الـservice worker يتحدّث والتطبيق يفضل شغال
PUBLIC_ASSETS = ("/sw.js", "/style.css", "/app.js", "/manifest.webmanifest",
                 "/icon-192.png", "/icon-512.png", "/maskable-512.png")

SAFE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}
HTML_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class LimitStore:
    """عدّاد محاولات متخزن في ملف، محمي بقفل ملفات.

    عشان يفضل بعد إعادة التشغيل، ولو أكتر من عملية بتخدم في نفس الوقت تشوف نفس العدّاد.
    لو التخزين على القرص فشل، بنرجع لذاكرة العملية (وبنطبع تحذير) بدل ما نقفل التطبيق.
    """

    def __init__(self):
        d = os.environ.get("RATE_LIMIT_DIR", "").strip()
        if not d:
            d = os.path.join(tempfile.gettempdir(), "site-audit-rate")
        try:
            os.makedirs(d, exist_ok=True)
            probe = os.path.join(d, ".w")
            with open(probe, "w") as f:
                f.write("1")
            os.unlink(probe)
        except Exception:
            d = os.path.join(BASE, ".ratelimit")
            os.makedirs(d, exist_ok=True)
        self.dir = d
        self.path = os.path.join(d, "buckets.json")
        self.lockpath = os.path.join(d, "buckets.lock")
        self._mem = {}
        self._warned = False

    def _hit_file(self, key, limit, window):
        now = time.time()
        with open(self.lockpath, "a+") as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
            try:
                data = {}
                try:
                    with open(self.path, "r") as f:
                        data = json.load(f) or {}
                except Exception:
                    data = {}
                arr = [t for t in data.get(key) or [] if isinstance(t, (int, float)) and now - t < window]
                allowed = len(arr) < limit
                if allowed:
                    arr.append(now)
                data[key] = arr
                data = {k: v for k, v in data.items() if v}
                if len(data) > 3000:
                    data = dict(list(data.items())[-1500:])
                tmp = self.path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(data, f)
                os.replace(tmp, self.path)
                left = max(0, limit - len(arr))
            finally:
                fcntl.flock(lk.fileno(), fcntl.LOCK_UN)
        return allowed, left

    def hit(self, key, limit, window=3600):
        """يسجل محاولة ويرجع (مسموح؟, الفاضل)."""
        try:
            return self._hit_file(key, limit, window)
        except Exception:
            if not self._warned:
                self._warned = True
                print("rate-limit store unavailable, falling back to memory: %s" % self.dir, flush=True)
            now = time.time()
            arr = [t for t in self._mem.get(key, []) if now - t < window]
            allowed = len(arr) < limit
            if allowed:
                arr.append(now)
            self._mem[key] = arr
            return allowed, max(0, limit - len(arr))


class SharedStore:
    """عدّاد حدود مشترك بين كل النسخ، متخزن بره السيرفر (Supabase RPC)."""

    def __init__(self):
        self.url = SUPABASE_URL
        self.key = SUPABASE_ANON_KEY
        self.rpc = SUPABASE_RPC
        self.enabled = bool(self.url and self.key) and RATE_STORE_MODE in ("", "supabase", "shared")
        self.last_error = ""
        self.last_error_at = 0.0

    def hit(self, key, limit, window=3600):
        body = json.dumps({"p_key": key, "p_limit": int(limit), "p_window": int(window)}).encode("utf-8")
        req = urllib.request.Request(
            "%s/rest/v1/rpc/%s" % (self.url, self.rpc), data=body, method="POST",
            headers={"apikey": self.key, "Authorization": "Bearer " + self.key,
                     "Content-Type": "application/json", "Accept": "application/json",
                     "User-Agent": "SiteAudit/2.2 rate-store"})
        with urllib.request.urlopen(req, timeout=SHARED_TIMEOUT) as r:
            raw = r.read(20000).decode("utf-8", "replace")
        data = json.loads(raw or "{}")
        if isinstance(data, list):
            data = data[0] if data else {}
        if not isinstance(data, dict) or "allowed" not in data:
            raise ValueError("rate-store reply missing allowed")
        return bool(data.get("allowed")), int(data.get("remaining") or 0)

    def note_error(self, exc):
        now = time.time()
        if now - self.last_error_at > 60:
            self.last_error_at = now
            self.last_error = "%s: %s" % (type(exc).__name__, str(exc)[:120])
            print("rate-store shared backend failed, falling back to disk: %s" % self.last_error, flush=True)


STORE = LimitStore()
SHARED = SharedStore()


def hit(key, limit, window=3600):
    """حد المعدّل: المخزن المشترك الأول (بيتشارك بين النسخ)، وبعده القرص."""
    if SHARED.enabled:
        try:
            return SHARED.hit(key, limit, window)
        except Exception as e:
            SHARED.note_error(e)
    return STORE.hit(key, limit, window)


def client_ip(handler):
    return (handler.headers.get("x-forwarded-for") or handler.client_address[0]).split(",")[0].strip()


def gate_token():
    """قيمة الكوكي: مشتقة من الكود بمفتاح، والكود نفسه ما بيتخزنش في المتصفح."""
    return hmac.new(ACCESS_CODE.encode("utf-8"), b"site-audit-gate-v2", hashlib.sha256).hexdigest()[:32]


def _verify_secret():
    # سر مستقل لإثبات الملكية: تغيير كود الدخول ما يبطّلش سجلات DNS اللي اتنشرت.
    seed = (OWNERSHIP_SECRET or ACCESS_CODE).encode("utf-8")
    return hmac.new(seed, b"site-audit-verify-v1", hashlib.sha256).digest()


def verify_token(host):
    """توكن إثبات الملكية لنطاق معين — ثابت ومشتق من سر السيرفر."""
    mac = hmac.new(_verify_secret(), host.encode("utf-8"), hashlib.sha256).digest()
    import base64 as _b64
    return _b64.b32encode(mac).decode("ascii").rstrip("=")[:32]


def dns_txt(name, timeout=6.0):
    """قراءة سجلات TXT عبر DNS-over-HTTPS. بيرجع (قايمة القيم, رسالة الخطأ)."""
    q = urllib.parse.quote(name)
    last = ""
    for url in ("https://cloudflare-dns.com/dns-query?name=%s&type=TXT" % q,
                "https://dns.google/resolve?name=%s&type=TXT" % q):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                                       "User-Agent": VERIFY_UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read(200000).decode("utf-8", "replace"))
            vals = []
            for a in (data.get("Answer") or []):
                if int(a.get("type", 0)) == 16:
                    v = str(a.get("data", "")).strip()
                    if v.startswith('"'):
                        v = v.strip('"').replace('" "', "")
                    vals.append(v)
            return vals, ""
        except Exception as e:
            last = "%s: %s" % (type(e).__name__, e)
    return None, last


def ownership(host):
    """بيتحقق من سجل TXT للنطاق (أو للنطاق من غير www)."""
    names = [host]
    if host.startswith("www."):
        names.append(host[4:])
    info = {"verified": False, "domain": names[0], "record_name": "%s.%s" % (TXT_PREFIX, names[0]),
            "record_value": TXT_VALUE_PREFIX + verify_token(names[0]), "dns_error": ""}
    for name in names:
        want = (TXT_VALUE_PREFIX + verify_token(name)).upper()
        vals, err = dns_txt("%s.%s" % (TXT_PREFIX, name))
        if vals:
            for v in vals:
                if v.strip().upper() == want:
                    info.update({"verified": True, "domain": name,
                                 "record_name": "%s.%s" % (TXT_PREFIX, name),
                                 "record_value": TXT_VALUE_PREFIX + verify_token(name)})
                    return info
        elif err:
            info["dns_error"] = err
    return info


PAGE_HEAD = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b1f33"><meta name="robots" content="noindex,nofollow">
<title>فاحص أمان المواقع — دخول</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;
background:#0b1f33;color:#eaf2f8;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;line-height:1.7}
.card{width:100%;max-width:420px;background:#12283d;border:1px solid #1e3c56;border-radius:18px;padding:26px}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:6px}
h1{font-size:19px;margin:0}
p{color:#b8cbdb;font-size:14px;margin:8px 0}
input{width:100%;padding:13px;border-radius:11px;border:1px solid #2a4a66;background:#0e2233;
color:#eaf2f8;font-size:16px;margin:14px 0 10px;direction:ltr;text-align:center;letter-spacing:2px}
button{width:100%;padding:13px;border-radius:11px;border:0;background:#38d39f;color:#062018;
font-weight:700;font-size:16px;cursor:pointer}
.err{background:#3a1a1a;border:1px solid #7a2b2b;color:#ffb4b4;border-radius:10px;padding:10px 12px;font-size:14px;margin:10px 0}
.foot{color:#6f8ba3;font-size:12px;margin-top:14px;text-align:center}
</style></head><body><div class="card">
<div class="logo"><svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true"><path fill="#38d39f" d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/><path fill="#0b1f33" d="m10.6 15.4-3-3 1.4-1.4 1.6 1.6 4-4L16 10l-5.4 5.4Z"/></svg>
<div><h1>فاحص أمان المواقع</h1><p style="margin:0">__SUBTITLE__</p></div></div>
"""

LOGIN_HTML = (PAGE_HEAD.replace("__SUBTITLE__", "التطبيق مقفول بكود دخول") + """<p>اكتب كود الدخول اللي اتفقت عليه. الكود بيتحفظ على الجهاز ده، فمش هتحتاج تكتبه كل مرة.</p>
__ERROR__
<form method="post" action="/api/unlock">
<input name="code" type="password" inputmode="text" autocomplete="current-password" placeholder="كود الدخول" required autofocus>
<button type="submit">دخول</button>
</form>
<p class="foot">لو مش معاك الكود، كلّم اللي إداهولك.</p>
</div></body></html>""")

SETUP_HTML = (PAGE_HEAD.replace("__SUBTITLE__", "التطبيق مش متهيّأ") + """<p>السيرفر مش بيشتغل من غير كود دخول. خلّي متغير البيئة <b>ACCESS_CODE</b> متظبط، وبعدها اعمل نشر تاني.</p>
<p class="foot">مفيش أي فحص هيتنفّذ قبل كده.</p>
</div></body></html>""")


class Handler(BaseHTTPRequestHandler):
    server_version = "SiteAudit/2.0"
    sys_version = ""

    def log_message(self, *a):
        pass

    # ---------------------------------------------------------------- أدوات رد
    def _send(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SAFE_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        hdrs = {"Cache-Control": "no-store"}
        hdrs.update(extra or {})
        return self._send(code, body, "application/json; charset=utf-8", hdrs)

    def _html(self, code, text, extra=None):
        hdrs = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
                "Content-Security-Policy": HTML_CSP}
        hdrs.update(extra or {})
        return self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", hdrs)

    def _redirect(self, loc):
        self.send_response(303)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    # ---------------------------------------------------------------- القفل
    def gate_open(self):
        if not CONFIGURED:
            return False
        raw = self.headers.get("Cookie") or ""
        m = re.search(r"(?:^|;\s*)" + GATE_COOKIE + r"=([0-9a-f]{32})", raw)
        return bool(m) and hmac.compare_digest(m.group(1), gate_token())

    def refuse_unconfigured(self):
        if (self.headers.get("Accept") or "").lower().startswith("application/json") or \
                urlparse(self.path).path.startswith("/api/"):
            return self._json(503, {"ok": False, "error": "التطبيق مش متهيّأ: ACCESS_CODE مش متظبط."})
        return self._html(503, SETUP_HTML)

    def login_page(self, error=""):
        block = ('<div class="err">%s</div>' % error) if error else ""
        return self._html(200, LOGIN_HTML.replace("__ERROR__", block))

    def unlock(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n > 0 else b""
        except Exception:
            raw = b""
        if "json" in (self.headers.get("Content-Type") or "").lower():
            try:
                code = str(json.loads(raw or b"{}").get("code", ""))
            except Exception:
                code = ""
        else:
            code = (parse_qs(raw.decode("utf-8", "replace")).get("code") or [""])[0]
        if not CONFIGURED:
            return self.refuse_unconfigured()
        ip = client_ip(self)
        ok_ip, _ = hit("unlock:ip:" + ip, UNLOCK_PER_HOUR)
        ok_all, _ = hit("unlock:all", UNLOCK_GLOBAL_HOUR)
        if not ok_ip or not ok_all:
            return self._redirect("/?e=" + urllib.parse.quote("محاولات كتير. استنى شوية وجرّب تاني."))
        if not code.strip() or not hmac.compare_digest(code.strip().encode("utf-8"), ACCESS_CODE.encode("utf-8")):
            time.sleep(0.6)  # بطّء المحاولة الغلط
            return self._redirect("/?e=" + urllib.parse.quote("الكود غلط."))
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", "%s=%s; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax"
                         % (GATE_COOKIE, gate_token()))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    # ---------------------------------------------------------------- ملفات ثابتة
    def _static(self, path):
        if path in ("/", ""):
            path = "/index.html"
        entry = ASSET_TYPES.get(path)
        if not entry:
            return self._json(404, {"ok": False, "error": "not found"})
        fname, ctype = entry
        full = os.path.join(BASE, fname)
        try:
            with open(full, "rb") as f:
                body = f.read()
        except Exception:
            return self._json(404, {"ok": False, "error": "not found"})
        # ملفات هيكل التطبيق: دايمًا يتأكد من النسخة الجديدة (عشان التحديثات توصل)
        cache = "no-cache"
        extra = {"Cache-Control": cache}
        if fname == "index.html":
            extra["Content-Security-Policy"] = HTML_CSP
            extra["X-Robots-Tag"] = "noindex, nofollow"
        return self._send(200, body, ctype, extra)

    def healthz(self):
        """فحص جاهزية عام: حزمة الشهادات + اتصال TLS حقيقي بنفس إعدادات الفاحص."""
        info = {"service": "site-audit", "ca_source": getattr(engine, "CA_SOURCE", "system"),
                "rate_limit_hour": RATE_LIMIT_HOUR, "scan_global_hour": SCAN_GLOBAL_HOUR,
                "rate_store": ("shared:supabase" if SHARED.enabled else ("file" if os.path.isdir(STORE.dir) else "memory")),
                "rate_store_error": SHARED.last_error}
        host = "site-audit-wk4r.onrender.com"
        try:
            pin = engine.resolve_public_host(host, 443)
            ctx = engine._tls_ctx()
            with socket.create_connection((pin, 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    info["tls"] = "ok"
                    info["tls_version"] = ss.version()
                    info["ca_loaded"] = len(ctx.get_ca_certs())
        except Exception as e:
            info["tls"] = "failed"
            info["error"] = "%s: %s" % (type(e).__name__, str(e)[:140])
        return self._json(200, info)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/healthz":
            return self.healthz()
        if not CONFIGURED:
            return self.refuse_unconfigured()
        if not self.gate_open() and path not in PUBLIC_ASSETS:
            return self.login_page(error=(parse_qs(parsed.query).get("e") or [""])[0])
        return self._static(path)

    def do_HEAD(self):
        # HEAD ماشي على نفس قواعد GET بالظبط (كان قبل كده بيتخطى القفل)
        parsed = urlparse(self.path)
        if not CONFIGURED:
            return self.refuse_unconfigured()
        if not self.gate_open() and parsed.path not in PUBLIC_ASSETS:
            return self.login_page()
        return self._static(parsed.path)

    def do_OPTIONS(self):
        # مفيش CORS مفتوح: التطبيق بيستخدم نفس الأصل بس
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _read_json(self, limit=20000):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("too big")
        raw = self.rfile.read(n) if n > 0 else b"{}"
        return json.loads(raw or b"{}")

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/")
        if not CONFIGURED:
            return self.refuse_unconfigured()
        if path == "/api/unlock":
            return self.unlock()
        if path in ("/api/verify", "/api/verify/check"):
            return self.api_verify()
        if path not in ("/api/scan", "/api/scan.py"):
            return self._json(404, {"ok": False, "error": "not found"})
        return self.api_scan()

    # ---------------------------------------------------------------- إثبات الملكية
    def api_verify(self):
        if not self.gate_open():
            return self._json(401, {"ok": False, "locked": True,
                                    "error": "التطبيق مقفول. افتح الصفحة واكتب كود الدخول الأول."})
        ip = client_ip(self)
        ok, _ = hit("verify:ip:" + ip, VERIFY_PER_HOUR)
        if not ok:
            return self._json(429, {"ok": False, "error": "محاولات تحقق كتير. استنى شوية."})
        try:
            payload = self._read_json(4000)
        except Exception:
            return self._json(400, {"ok": False, "error": "طلب غير صالح"})
        host = engine._norm_host(str(payload.get("url", "")).strip())
        if not host:
            return self._json(400, {"ok": False, "error": "اكتب عنوان الموقع."})
        info = ownership(host)
        info["ok"] = True
        return self._json(200, info)

    # ---------------------------------------------------------------- الفحص
    def api_scan(self):
        if not self.gate_open():
            return self._json(401, {"ok": False, "locked": True,
                                    "error": "التطبيق مقفول. افتح الصفحة واكتب كود الدخول الأول."})
        try:
            payload = self._read_json()
        except ValueError:
            return self._json(413, {"ok": False, "error": "الطلب كبير"})
        except Exception:
            return self._json(400, {"ok": False, "error": "طلب غير صالح"})

        url = str(payload.get("url", "")).strip()
        confirm = str(payload.get("confirm", "")).strip()
        if not url:
            return self._json(400, {"ok": False, "error": "اكتب عنوان الموقع."})
        if not confirm:
            return self._json(400, {"ok": False, "error": "لازم تأكد إن الموقع ملكك أو معاك تصريح بفحصه."})
        if engine._norm_host(confirm) != engine._norm_host(url):
            return self._json(400, {"ok": False, "error": "التأكيد مش مطابق للنطاق."})

        # شكل العنوان الأول (رخيص، من غير DNS)
        try:
            _u = url if re.match(r"^https?://", url, re.I) else "https://" + url
            _hp = urllib.parse.urlsplit(_u)
            _host = (_hp.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
            _port = _hp.port or (443 if _hp.scheme.lower() == "https" else 80)
        except Exception:
            return self._json(400, {"ok": False, "error": "عنوان غير صالح؛ استخدم http أو https."})

        # الحدود الأول، وبعدها أي استعلام DNS (عشان السيرفر ما يبقاش أداة استعلام DNS مجانية)
        ip = client_ip(self)
        ok_ip, left_ip = hit("scan:ip:" + ip, RATE_LIMIT_HOUR)
        ok_all, _ = hit("scan:all", SCAN_GLOBAL_HOUR)
        if not ok_ip:
            return self._json(429, {"ok": False, "error": "وصلت لحد الفحوصات المسموح في الساعة (%d)." % RATE_LIMIT_HOUR})
        if not ok_all:
            return self._json(429, {"ok": False, "error": "السيرفر مشغول بالحد الأقصى من الفحوصات دلوقتي. جرّب بعد شوية."})

        # فحص العنوان نفسه (داخلي/محجوز/بورت مش مسموح) قبل أي اتصال
        try:
            engine.resolve_public_host(_host, _port)
        except PermissionError as e:
            return self._json(403, {"ok": False, "error": str(e)})
        except Exception:
            return self._json(400, {"ok": False, "error": "عنوان غير صالح؛ استخدم http أو https."})

        host = engine._norm_host(url)
        # إثبات الملكية بـDNS TXT إلزامي قبل أي فحص. التأكيد المكتوب بقى خطوة تانية بس.
        own = ownership(host)
        own["mode"] = "dns-txt"
        if not own["verified"]:
            return self._json(403, {
                "ok": False,
                "needs_verification": True,
                "record_name": own["record_name"],
                "record_value": own["record_value"],
                "domain": own["domain"],
                "dns_error": own.get("dns_error") or "",
                "error": ("قبل أي فحص لازم تثبت ملكية النطاق %s بسجل DNS. ضيف سجل من نوع TXT "
                          "بالاسم %s وبالقيمة %s، استنى دقيقة، وبعدها افحص تاني."
                          % (own["domain"], own["record_name"], own["record_value"])),
            })

        try:
            data = engine.run_scan(url, allow_private=False, delay=SCAN_DELAY, timeout=9.0,
                                   max_requests=80, label=str(payload.get("label", "")).strip() or None)
        except PermissionError as e:
            return self._json(403, {"ok": False, "error": str(e)})
        except Exception as e:
            return self._json(500, {"ok": False, "error": "الفحص وقف: %s" % e})

        c = engine.counts(data["findings"])
        return self._json(200, {
            "ok": True, "score": data["score"], "grade": data["grade"], "counts": c,
            "ownership": {"verified": True, "mode": own.get("mode", "declaration"),
                          "domain": own["domain"], "record": own.get("record_name")},
            "meta": {k: data["meta"].get(k) for k in ("url", "label", "host", "finished", "requests", "https")},
            "findings": [{"severity": f["severity"], "title": f["title"], "category": f["category"],
                          "why": f["why"], "fix": f["fix"], "evidence": f["evidence"]}
                         for f in data["findings"]],
            "passes": data["passes"],
            "report_html": engine.render_html(data),
        }, extra={"X-RateLimit-Remaining": str(left_ip)})


if __name__ == "__main__":
    if not CONFIGURED:
        print("REFUSING TO SERVE: ACCESS_CODE is not set.", flush=True)
    port = int(os.environ.get("PORT", "8000"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.daemon_threads = True
    print("listening on %d (configured=%s, rate store=%s, shared=%s)"
          % (port, CONFIGURED, STORE.dir, SHARED.enabled), flush=True)
    srv.serve_forever()
