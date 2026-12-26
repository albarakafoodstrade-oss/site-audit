#!/usr/bin/env python3
# HARDENED_V2_BASE — أساس v2.1 (scan_core) + فلترة عناوين أوسع
# -*- coding: utf-8 -*-
"""
فاحص أمان المواقع — أداة فحص غير تدخّلي (Non-intrusive) لموقع تملكه أو لديك تصريح كتابي بفحصه.

ما تفعله: تفتح الصفحة وتقرأ الردود فقط (طلبات GET/HEAD/OPTIONS عادية، بحد أقصى للطلبات
وبفاصل زمني بينها)، ثم تطلع تقرير بالعربي: كل ملاحظة وخطورتها وإزاي تتصلح.
ما لا تفعله: لا تحاول استغلال أي ثغرة، ولا ترسل أي كود خبيث أو أوامر، ولا ترفع أي ملف،
ولا تلمس أي نموذج أو تسجيل دخول.

التشغيل:
  python3 scan.py --url https://example.com --confirm-ownership example.com
  python3 scan.py --url https://example.com --confirm-ownership example.com --out report.html --json report.json

المتطلبات: بايثون 3.8 أو أحدث فقط. لا تحتاج تثبيت أي حاجة.
"""
import argparse
import datetime
import html
import ipaddress

# التحقق من الشهادات شغال دايمًا، وحزمة الشهادات من certifi صريحة عشان ما نعتمدش
# على وجود ca-certificates جوه الكونتينر.
try:
    import certifi as _certifi
    CAFILE = _certifi.where()
    CA_SOURCE = "certifi"
except Exception:
    CAFILE = None
    CA_SOURCE = "system"


def _tls_ctx():
    if CAFILE:
        return ssl.create_default_context(cafile=CAFILE)
    return ssl.create_default_context()
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.parse

try:
    import http.client as httplib
except ImportError:  # pragma: no cover
    raise SystemExit("Python 3 required")

UA = "AlBarakaSiteAudit/1.0 (owner-authorised bounded active read-only security review)"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_AR = {
    "critical": "خطير جدًا",
    "high": "خطير",
    "medium": "متوسط",
    "low": "منخفض",
    "info": "ملاحظة",
}
SEV_PENALTY = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}


def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


class Budget(Exception):
    pass


class Resp:
    def __init__(self, url, status, headers, body, elapsed, error=None, tls=None):
        self.url = url
        self.status = status
        self.headers = headers or []          # list of (name, value)
        self.body = body or b""
        self.elapsed = elapsed
        self.error = error
        self.tls = tls

    def h(self, name):
        name = name.lower()
        vals = [v for k, v in self.headers if k.lower() == name]
        return vals[0] if vals else None

    def hall(self, name):
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self):
        try:
            return self.body.decode("utf-8", "replace")
        except Exception:
            return ""


# عناوين إضافية ممنوعة: multicast، فضاء مشترك، NAT64، نطاقات توثيق/اختبار، و IPv4 جوه IPv6
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96",
    "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "ff00::/8",
)]


def _addr_public(addr):
    """عنوان عام فعلاً؟ (is_global لوحدها بتسمح بـmulticast و NAT64 و 192.0.0.0/24)"""
    if addr.version == 6:
        if addr.ipv4_mapped is not None and not _addr_public(addr.ipv4_mapped):
            return False
        if addr.sixtofour is not None and not _addr_public(addr.sixtofour):
            return False
    for net in _EXTRA_BLOCKED:
        if addr.version == net.version and addr in net:
            return False
    return bool(addr.is_global) and not (addr.is_multicast or addr.is_reserved
                                         or addr.is_loopback or addr.is_link_local)


def resolve_public_host(host, port):
    """Resolve once per request and reject every non-global destination IP."""
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise PermissionError("تعذر التحقق من عنوان DNS بأمان.") from exc
        addresses = []
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(info[4][0].split('%')[0]))
            except ValueError:
                continue
    if not addresses:
        raise PermissionError("النطاق لا يملك عنوان IP صالحًا.")
    # Fail closed if ANY DNS answer is private, reserved, loopback, link-local, etc.
    if any(not _addr_public(addr) for addr in addresses):
        raise PermissionError("تم منع عنوان داخلي أو غير عام (حماية SSRF).")
    return str(addresses[0])


class _PinnedHTTPConnection(httplib.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(httplib.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self):
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class Fetcher:
    """عميل HTTP محدود، يتحقق من كل وجهة ويثبت IP الاتصال لمنع DNS rebinding."""

    def __init__(self, delay=0.8, timeout=10.0, max_requests=90, allow_private=False):
        self.delay = max(0.25, float(delay))
        self.timeout = min(max(float(timeout), 2.0), 12.0)
        self.max_requests = min(max(int(max_requests), 1), 100)
        self.allow_private = allow_private
        self.count = 0
        self.last = 0.0
        self.log = []

    def _pace(self):
        if self.count >= self.max_requests:
            raise Budget()
        wait = self.delay - (time.time() - self.last)
        if wait > 0:
            time.sleep(wait)

    def request(self, url, method="GET", headers=None, want_body=True, max_bytes=120000,
                verify=True, redirects=0):
        self._pace()
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("عنوان URL غير صالح")
        if parts.username or parts.password:
            raise ValueError("بيانات الدخول داخل URL غير مسموح بها")
        host = parts.hostname.encode("idna").decode("ascii")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if (parts.scheme == "https" and port != 443) or (parts.scheme == "http" and port != 80):
            raise PermissionError("مسموح فقط بمنافذ HTTP/HTTPS القياسية 80 و443.")
        ip = resolve_public_host(host, port) if not self.allow_private else socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
        self.count += 1
        self.last = time.time()
        path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        hdrs = {
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ar,en;q=0.8",
            "Connection": "close",
            "Host": host if port in (80, 443) else "%s:%d" % (host, port),
        }
        if headers:
            hdrs.update(headers)
        ctx = _tls_ctx() if parts.scheme == "https" and verify else None
        if parts.scheme == "https" and not verify:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        t0 = time.time()
        conn = None
        try:
            if parts.scheme == "https":
                conn = _PinnedHTTPSConnection(host, port, ip, self.timeout, ctx)
            else:
                conn = _PinnedHTTPConnection(host, port, ip, self.timeout)
            conn.request(method, path, headers=hdrs)
            raw = conn.getresponse()
            body = raw.read(min(max(int(max_bytes), 0), 200000)) if want_body else b""
            hdrs_out = raw.getheaders()
            status = raw.status
            tls = getattr(conn.sock, "version", lambda: None)() if conn.sock else None
            elapsed = int((time.time() - t0) * 1000)
            self.log.append({"method": method, "url": url, "status": status, "ms": elapsed})
            r = Resp(url, status, hdrs_out, body, elapsed, tls=tls)
            if 300 <= status < 400:
                loc = r.h("location")
                if loc:
                    r.redirect_to = urllib.parse.urljoin(url, loc)
            return r
        except (PermissionError, ValueError):
            raise
        except ssl.SSLError as e:
            elapsed = int((time.time() - t0) * 1000)
            self.log.append({"method": method, "url": url, "status": "SSL error", "ms": elapsed})
            return Resp(url, 0, [], b"", elapsed, error="ssl: %s" % e)
        except Exception as e:
            elapsed = int((time.time() - t0) * 1000)
            self.log.append({"method": method, "url": url, "status": "error", "ms": elapsed})
            return Resp(url, 0, [], b"", elapsed, error="%s: %s" % (type(e).__name__, e))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def follow(self, url, **kw):
        """يتبع التحويلات العامة فقط؛ كل قفزة يعاد فحص DNS وIP قبل الاتصال."""
        chain = []
        cur = url
        original_host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        for _ in range(5):
            r = self.request(cur, **kw)
            chain.append((cur, r.status))
            nxt = getattr(r, "redirect_to", None)
            if not nxt or not (300 <= r.status < 400):
                r.chain = chain
                return r
            next_host = (urllib.parse.urlsplit(nxt).hostname or "").lower().rstrip(".")
            # Do not let an authorized site turn this scanner into a cross-site scanner.
            if next_host != original_host:
                r.chain = chain
                r.redirect_blocked = True
                return r
            cur = nxt
        r.chain = chain
        return r


def finding(fid, sev, cat, title, evidence, why, fix, refs=None):
    return {
        "id": fid,
        "severity": sev,
        "category": cat,
        "title": title,
        "evidence": evidence,
        "why": why,
        "fix": fix,
        "refs": refs or [],
    }


def passing(fid, cat, title, detail):
    return {"id": fid, "category": cat, "title": title, "detail": detail}


def is_private_host(host):
    try:
        resolve_public_host(host, 443)
        return False
    except Exception:
        return True


# ---------------------------------------------------------------- DNS عبر HTTPS
DOH_TYPES = {"A": 1, "MX": 15, "TXT": 16, "CAA": 257}


def doh(fetcher, name, rtype):
    """استعلام DNS عبر HTTPS (بدون أي مكتبات إضافية). يرجع قائمة نصوص أو None لو فشل."""
    want = DOH_TYPES.get(rtype, 16)
    for tmpl in ("https://cloudflare-dns.com/dns-query?name=%s&type=%s",
                 "https://dns.google/resolve?name=%s&type=%s"):
        url = tmpl % (urllib.parse.quote(name), rtype)
        r = fetcher.request(url, headers={"Accept": "application/dns-json"}, max_bytes=60000)
        if r.status == 200:
            try:
                data = json.loads(r.text)
            except Exception:
                continue
            out = []
            for a in (data.get("Answer") or []):
                if a.get("type") in (want, 5):
                    out.append(str(a.get("data", "")).strip('"').strip())
            return out
    return None


# ---------------------------------------------------------------- النقل و TLS
def check_transport(fetcher, host, base_scheme, findings, passes):
    https_ok = False
    if base_scheme == "https":
        r = fetcher.request("http://%s/" % host, method="HEAD")
        if r.status in (301, 302, 307, 308):
            loc = (r.h("location") or "")
            if loc.startswith("https://"):
                passes.append(passing("t-http-redirect", "النقل",
                                      "الموقع بيحوّل HTTP إلى HTTPS",
                                      "أي زائر يكتب العنوان من غير s بيتم تحويله تلقائيًا لنسخة مشفّرة."))
            else:
                findings.append(finding("t-http-redirect-odd", "medium", "النقل",
                                        "تحويل HTTP بيروح لمكان مش مشفّر",
                                        "http://%s/ بيرد %s إلى %s" % (host, r.status, loc or "(بدون عنوان)"),
                                        "التحويل موجود بس مش بيوصل لنسخة HTTPS، فالمتصفح ممكن يفضل على اتصال مكشوف.",
                                        "خلّي التحويل يروح على نفس العنوان بس بـ https، وبكود 301."))
        elif r.status == 0:
            passes.append(passing("t-http-off", "النقل", "HTTP مقفول",
                                  "الموقع مش بيرد على HTTP العادي (%s)." % (r.error or "لا اتصال")))
        elif r.status == 200:
            findings.append(finding("t-http-open", "high", "النقل",
                                    "الموقع بيفتح على HTTP من غير تحويل لـ HTTPS",
                                    "http://%s/ بيرد 200 OK مباشرة." % host,
                                    "الزائر اللي بيكتب العنوان من غير s بيبعت كل حاجة (بما فيها كلمات السر) على اتصال غير مشفّر، وأي حد على نفس شبكة الواي فاي يقدر يقراها أو يعدّلها.",
                                    "اعمل تحويل دائم 301 من HTTP لـ HTTPS على السيرفر أو الـ CDN، وشغّل HSTS بعدها.",
                                    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]))
    else:
        r = fetcher.request("https://%s/" % host, method="HEAD")
        if r.status and r.status != 0 and not r.error:
            findings.append(finding("t-http-no-redirect", "high", "النقل",
                                    "الموقع بيفتح على HTTP من غير تحويل إجباري",
                                    "http://%s/ شغال، وhttps://%s/ شغال كمان — يعني مفيش تحويل إجباري لنسخة مشفّرة." % (host, host),
                                    "الزائر اللي بيكتب العنوان من غير s بيفضل على اتصال غير مشفّر، وأي حد على نفس شبكة الواي فاي يقدر يقرا أو يعدّل اللي بيتبعت.",
                                    "اعمل تحويل دائم 301 من HTTP لـ HTTPS على السيرفر أو الـ CDN، وشغّل HSTS بعدها.",
                                    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]))
        else:
            findings.append(finding("t-no-https", "critical", "النقل",
                                    "الموقع بيشتغل على HTTP بس",
                                    "https://%s/ مش بيرد بشكل سليم (%s)، بينما http شغال." % (host, r.error or "بدون رد"),
                                    "كل اللي بيتبادله الزوار مع الموقع مكشوف: كلمات السر، بيانات العملاء، ورسايل النماذج. والمتصفحات بتظهر الموقع كغير آمن.",
                                    "ركّب شهادة SSL مجانية من Let's Encrypt، وفعّل تحويل 301 من HTTP لـ HTTPS.",
                                    ["https://letsencrypt.org/"]))
    return https_ok


def tls_probe(host, port=443, timeout=1.0):
    info = {"cert": None, "version": None, "cipher": None, "error": None, "versions": {}}
    pinned_ip = None
    try:
        ctx = _tls_ctx()
        pinned_ip = resolve_public_host(host, port)
        with socket.create_connection((pinned_ip, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                info["cert"] = ss.getpeercert()
                info["version"] = ss.version()
                c = ss.cipher()
                info["cipher"] = c[0] if c else None
    except ssl.SSLCertVerificationError as e:
        info["error"] = "شهادة غير موثوقة: %s" % e.verify_message
    except Exception as e:
        info["error"] = "%s: %s" % (type(e).__name__, e)
    if not pinned_ip:
        return info
    for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            except Exception:
                pass
            with socket.create_connection((pinned_ip, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    neg = ss.version() or ""
                    info["versions"][name] = neg
        except Exception:
            info["versions"][name] = ""
        if name not in info["versions"]:
            info["versions"][name] = ""
    return info


def check_tls(host, findings, passes):
    info = tls_probe(host)
    if info["error"]:
        findings.append(finding("tls-invalid", "critical", "الشهادة",
                                "شهادة الأمان غير سليمة",
                                info["error"],
                                "المتصفح بيظهر تحذير أحمر للزائر إن الاتصال غير آمن، وده بيخلي معظم الناس تقفل الصفحة فورًا. وكمان أي بيانات بتتبعت مش مضمونة.",
                                "جدد الشهادة (Let's Encrypt مجانية) وتأكد إن سلسلة الشهادة كاملة على السيرفر.",
                                ["https://www.ssllabs.com/ssltest/"]))
        return info
    cert = info["cert"] or {}
    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
            days = (exp - datetime.datetime.now(datetime.timezone.utc)).days
            issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "غير معروف")
            if days < 0:
                findings.append(finding("tls-expired", "critical", "الشهادة",
                                        "الشهادة منتهية", "تاريخ الانتهاء: %s" % not_after,
                                        "المتصفح بيمنع الزائر من الدخول أو بيحذّره بشدة، فالموقع عمليًا واقف.",
                                        "جدد الشهادة فورًا وفعّل التجديد التلقائي."))
            elif days < 15:
                findings.append(finding("tls-soon", "high", "الشهادة",
                                        "الشهادة هتنتهي قريب جدًا", "فاضل %d يوم (تنتهي %s)" % (days, not_after),
                                        "لو الشهادة انتهت والموقع مش متجدد تلقائيًا، الموقع هيقف للزوار.",
                                        "فعّل التجديد التلقائي (certbot renew) وراقب التنبيهات."))
            elif days < 30:
                findings.append(finding("tls-30", "medium", "الشهادة",
                                        "الشهادة هتنتهي خلال شهر", "فاضل %d يوم" % days,
                                        "لازم تجديد قبل الانتهاء.", "جدول تجديد الشهادة أو خليها تلقائية."))
            else:
                passes.append(passing("tls-valid", "الشهادة", "الشهادة سليمة",
                                      "صادرة من %s وتنتهي بعد %d يوم." % (issuer, days)))
        except Exception:
            pass
    v = info["versions"]
    weak = [k for k in ("TLSv1", "TLSv1.1") if str(v.get(k, "")).upper() in ("TLSV1", "TLSV1.1")]
    if weak:
        findings.append(finding("tls-weak", "high", "الشهادة",
                                "السيرفر بيقبل إصدارات تشفير قديمة",
                                "الإصدارات المقبولة: " + ", ".join([k for k, ok in v.items() if ok]) +
                                "\n(لو الفحص اتعمل من شبكة شركة أو ورا بروكسي، النتيجة دي ممكن تكون من البروكسي مش من الموقع — أعد الفحص من اتصال مباشر قبل ما تعدّل إعدادات السيرفر.)",
                                "إصدارات TLS 1.0 و1.1 فيها ثغرات معروفة (POODLE وBEAST) ومتصفحات كتير سايبتها. قبولها معناه إن مهاجم يقدر ينزل بمستوى التشفير.",
                                "اقصر على TLS 1.2 و1.3 فقط في إعدادات السيرفر أو الـ CDN.",
                                ["https://ssl-config.mozilla.org/"]))
    elif v.get("TLSv1.2") or v.get("TLSv1.3"):
        passes.append(passing("tls-versions", "الشهادة", "إصدارات التشفير حديثة",
                              "الإصدارات المتفاوض عليها: " + ", ".join([str(x) for x in v.values() if x])))
    return info


# ---------------------------------------------------------------- ترويسات الحماية
def check_headers(resp, is_https, findings, passes):
    g = resp.h
    hsts = g("strict-transport-security")
    if is_https:
        if not hsts:
            findings.append(finding("h-hsts", "medium", "ترويسات الحماية",
                                    "ترويسة HSTS غير موجودة",
                                    "Strict-Transport-Security: غير موجودة في رد الصفحة الرئيسية.",
                                    "من غير HSTS، أول زيارة للموقع ممكن تتم على HTTP قبل التحويل، ومهاجم على نفس الشبكة يقدر يعترضها وياخد الجلسة.",
                                    "أضف الترويسة على كل الردود: nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;  (Apache: Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\")",
                                    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts or "")
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                findings.append(finding("h-hsts-short", "low", "ترويسات الحماية",
                                        "مدة HSTS قصيرة",
                                        "Strict-Transport-Security: %s" % hsts,
                                        "المدة القصيرة معناها إن الحماية بتنسى بسرعة، وفترة أول زيارة تفضل مكشوفة.",
                                        "ارفع max-age لسنة على الأقل (31536000 ثانية)."))
            else:
                extra = "includeSubDomains" in hsts
                passes.append(passing("h-hsts-ok", "ترويسات الحماية", "HSTS مفعّلة",
                                      "المدة %d يوم%s." % (age // 86400, " وبتشمل النطاقات الفرعية" if extra else "")))

    csp = g("content-security-policy")
    if not csp:
        findings.append(finding("h-csp", "medium", "ترويسات الحماية",
                                "ترويسة CSP غير موجودة",
                                "Content-Security-Policy: غير موجودة.",
                                "من غير CSP، أي كود JavaScript بيتحشر في صفحتك (من إضافة قديمة، أو تعليق، أو ثغرة إدخال) بيشتغل بصلاحية كاملة ويسرق بيانات الزوار.",
                                "ابدأ بسياسة مقيّدة: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'. جرّبها على مراحل وراقب أخطاء الكونسول.",
                                ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]))
    else:
        low = csp.lower()
        problems = []
        if "unsafe-inline" in low:
            problems.append("'unsafe-inline'")
        if "unsafe-eval" in low:
            problems.append("'unsafe-eval'")
        if re.search(r"(script-src|default-src)[^;]*\*", low):
            problems.append("مصدر مفتوح (*)")
        if problems:
            findings.append(finding("h-csp-weak", "medium", "ترويسات الحماية",
                                    "CSP موجودة بس ضعيفة",
                                    "السياسة: %s\nمشاكل: %s" % (csp, ", ".join(problems)),
                                    "وجود CSP ضعيفة شكليًا بس مش بيحمي: unsafe-inline معناه إن أي سكربت جوه الصفحة بيشتغل، والمصدر المفتوح معناه أي سيرفر في الدنيا.",
                                    "شيل unsafe-inline وحدد المصادر بالاسم. لو محتاج سكربت داخلي استخدم nonce أو hash.",
                                    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"]))
        else:
            passes.append(passing("h-csp-ok", "ترويسات الحماية", "CSP موجودة", csp[:160]))

    xfo = g("x-frame-options")
    fa = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not fa:
        findings.append(finding("h-xfo", "medium", "ترويسات الحماية",
                                "الصفحة قابلة للتضمين في موقع تاني (Clickjacking)",
                                "X-Frame-Options غير موجودة، ومفيش frame-ancestors في CSP.",
                                "أي حد يقدر يحط موقعك جوه صفحته بإطار شفاف ويخلي الزائر يدوس أزرار في موقعك وهو فاكر إنه بيدوس في مكان تاني (زرار حذف، تحويل فلوس، تغيير إيميل).",
                                "أضف: X-Frame-Options: SAMEORIGIN  أو  Content-Security-Policy: frame-ancestors 'self'.",
                                ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"]))
    else:
        passes.append(passing("h-xfo-ok", "ترويسات الحماية", "الحماية من Clickjacking موجودة",
                              xfo or "عبر frame-ancestors في CSP"))

    nosniff = g("x-content-type-options")
    if not nosniff or nosniff.lower() != "nosniff":
        findings.append(finding("h-nosniff", "low", "ترويسات الحماية",
                                "ترويسة nosniff غير موجودة",
                                "X-Content-Type-Options: %s" % (nosniff or "غير موجودة"),
                                "من غيرها المتصفح ممكن يخمّن نوع الملف غلط وينفّذ ملف مرفوع (صورة مثلًا) كأنه سكربت.",
                                "أضف: X-Content-Type-Options: nosniff"))
    else:
        passes.append(passing("h-nosniff-ok", "ترويسات الحماية", "nosniff مفعّلة", "المتصفح مش بيخمّن نوع الملفات."))

    ref = g("referrer-policy")
    if not ref:
        findings.append(finding("h-referrer", "low", "ترويسات الحماية",
                                "ترويسة Referrer-Policy غير موجودة",
                                "Referrer-Policy: غير موجودة.",
                                "بدونها المتصفح بيبعت رابط صفحتك الداخلي كامل لأي موقع خارجي الزائر بيدوس عليه، وده بيسرّب مسارات داخلية زي /admin/ أو /invoices/123.",
                                "أضف: Referrer-Policy: strict-origin-when-cross-origin"))
    else:
        passes.append(passing("h-referrer-ok", "ترويسات الحماية", "Referrer-Policy موجودة", ref))

    perm = g("permissions-policy")
    if not perm:
        findings.append(finding("h-perm", "info", "ترويسات الحماية",
                                "ترويسة Permissions-Policy غير موجودة",
                                "Permissions-Policy: غير موجودة.",
                                "من غيرها أي كود جوه صفحتك (أو إطار مضمّن) يقدر يطلب الكاميرا والمايك والموقع من الزائر.",
                                "أضف: Permissions-Policy: geolocation=(), microphone=(), camera=()  (اسمح فقط باللي محتاجه فعلًا)"))

    coop = g("cross-origin-opener-policy")
    if not coop:
        findings.append(finding("h-coop", "info", "ترويسات الحماية",
                                "Cross-Origin-Opener-Policy غير موجودة",
                                "COOP: غير موجودة.",
                                "عزل النوافذ بيقلل قدرة صفحة خارجية فتحتها على التحكم في صفحتك.",
                                "أضف: Cross-Origin-Opener-Policy: same-origin"))

    # كشف نسخ السيرفر والتقنيات
    leaks = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-drupal-cache", "x-runtime"):
        v = g(name)
        if v and (re.search(r"\d+\.\d+", v) or name in ("x-powered-by", "x-aspnet-version", "x-generator")):
            leaks.append("%s: %s" % (name, v))
    if leaks:
        findings.append(finding("h-banner", "low", "كشف معلومات",
                                "السيرفر بيكشف اسمه وإصداره",
                                "\n".join(leaks),
                                "لما السيرفر يقول اسمه ونسخته، المهاجم بيدور على الثغرات المعروفة للنسخة دي بالتحديد بدل ما يجرب عشوائي. دي مش ثغرة في حد ذاتها لكنها بتسهّل الهجوم.",
                                "nginx: server_tokens off;  |  Apache: ServerTokens Prod و ServerSignature Off  |  PHP: expose_php = Off  |  وامسح ترويسات X-Powered-By."))
    else:
        passes.append(passing("h-banner-ok", "كشف معلومات", "السيرفر مش بيكشف نسخته",
                              "مفيش ترويسات بتعلن اسم أو إصدار السيرفر."))


def check_cookies(resp, is_https, findings, passes):
    cookies = resp.hall("set-cookie")
    if not cookies:
        passes.append(passing("c-none", "الكوكيز", "الصفحة الرئيسية مش بتحط كوكيز",
                              "مفيش Set-Cookie في رد الصفحة الرئيسية (ممكن تظهر بعد تسجيل الدخول)."))
        return
    seen = {}
    for raw in cookies:
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        seen[name] = raw
        problems = []
        if is_https and "secure" not in low:
            problems.append("من غير Secure")
        if "httponly" not in low:
            problems.append("من غير HttpOnly")
        if "samesite" not in low:
            problems.append("من غير SameSite")
        if problems:
            sev = "high" if (is_https and "secure" not in low) else "medium"
            findings.append(finding("c-" + name, sev, "الكوكيز",
                                    "كوكي «%s» ناقصها حماية" % name,
                                    raw[:300] + "\nناقص: " + "، ".join(problems),
                                    "الكوكي اللي من غير Secure ممكن تتبعت على اتصال غير مشفّر، ومن غير HttpOnly أي سكربت في الصفحة يقدر يقراها (وده اللي بيحصل في هجمات سرقة الجلسة)، ومن غير SameSite المتصفح بيبعتها مع طلبات جاية من مواقع تانية (CSRF).",
                                    "أضف للكوكي: Secure; HttpOnly; SameSite=Lax  (أو Strict لكوكي الجلسة). في PHP: session_set_cookie_params(['secure'=>true,'httponly'=>true,'samesite'=>'Lax']);"))
    if not any(f["category"] == "الكوكيز" for f in findings):
        passes.append(passing("c-ok", "الكوكيز", "كوكيز الصفحة عليها الحمايات",
                              "Secure وHttpOnly وSameSite موجودين."))


def check_methods(fetcher, base, findings, passes):
    r = fetcher.request(base, method="OPTIONS")
    allow = r.h("allow") or ""
    if r.status == 0:
        return
    methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
    bad = [m for m in methods if m in ("TRACE", "TRACK", "PUT", "DELETE", "CONNECT")]
    if bad:
        sev = "medium" if "TRACE" in bad or "TRACK" in bad else "low"
        findings.append(finding("m-allow", sev, "طرق HTTP",
                                "السيرفر بيعلن طرق غير لازمة",
                                "OPTIONS بيرد %s وAllow: %s" % (r.status, allow),
                                "TRACE بيرجع الطلب كما هو وبيستخدم في هجمات XST، وPUT/DELETE لو مفتوحين على مجلدات حقيقية ممكن تسمح بتعديل أو حذف ملفات.",
                                "اقصر الطرق المسموحة على GET وHEAD وPOST اللي موقعك محتاجها فعلًا، واقفل TRACE في إعدادات السيرفر.",
                                ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods"]))
    elif methods:
        passes.append(passing("m-ok", "طرق HTTP", "طرق HTTP مقصورة", "Allow: %s" % allow))
    else:
        passes.append(passing("m-none", "طرق HTTP", "مفيش إعلان لطرق خطيرة",
                              "OPTIONS بيرد %s من غير Allow." % r.status))


def check_cors(fetcher, base, findings, passes):
    origin = "https://probe.example.org"
    r = fetcher.request(base, headers={"Origin": origin})
    if r.status == 0:
        return
    acao = r.h("access-control-allow-origin")
    acac = (r.h("access-control-allow-credentials") or "").lower()
    if acao:
        if acao.strip() == "*" and acac == "true":
            findings.append(finding("cors-bad", "high", "CORS",
                                    "إعداد CORS خطير",
                                    "Access-Control-Allow-Origin: * مع Allow-Credentials: true",
                                    "المتصفح بيرفض الحالة دي عادةً، لكن وجودها معناه إن الإعداد غلط وممكن يتحول لقراءة بيانات المستخدم من أي موقع تاني.",
                                    "حدد النطاقات المسموحة بالاسم بدل *، وما تسمحش بالكريدنشيالز إلا لموقعك."))
        elif acao.strip() == origin:
            findings.append(finding("cors-reflect", "high", "CORS",
                                    "الموقع بيرد على أي مصدر (انعكاس Origin)",
                                    "طلبت بـ Origin: %s فرد بنفس القيمة في Access-Control-Allow-Origin%s" % (origin, " مع Allow-Credentials: true" if acac == "true" else ""),
                                    "معناه أي موقع يقدر يطلب بيانات المستخدم من موقعك بجلسة المستخدم نفسها ويقراها.",
                                    "رد بس على النطاقات بتاعتك: قارن Origin بقائمة ثابتة، ولو مش موجودة متبعتش الترويسة.",
                                    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"]))
        elif acao.strip() == "*":
            findings.append(finding("cors-star", "low", "CORS",
                                    "CORS مفتوح للجميع (*)",
                                    "Access-Control-Allow-Origin: *",
                                    "لو الصفحة دي فيها بيانات محتاجة تسجيل دخول فده خطر. لو محتوى عام (زي ملفات ثابتة) فده مقبول.",
                                    "اقصر CORS على النطاقات اللي فعلاً بتقرا البيانات."))
        else:
            passes.append(passing("cors-ok", "CORS", "CORS مقصور على نطاق محدد", acao))
    else:
        passes.append(passing("cors-none", "CORS", "مفيش CORS مفتوح",
                              "الموقع مش بيرد بترويسة CORS على مصدر خارجي."))


# ---------------------------------------------------------------- مسارات مكشوفة
def _t(b):
    return b.decode("utf-8", "replace")


SIGS = {
    "git": lambda s, b: s == 200 and (b[:120].startswith(b"ref:") or b"refs/heads" in b[:400]),
    "env": lambda s, b: s == 200 and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.{1,200}$", _t(b)[:4000])),
    "svn": lambda s, b: s == 200 and (b"svn://" in b or _t(b).strip() in ("dir", "file") or "\ndir\n" in _t(b)[:500]),
    "ds": lambda s, b: s == 200 and b.startswith(b"\x00\x00\x00\x01Bud1"),
    "status": lambda s, b: s == 200 and (b"Apache Server Status" in b or b"Server Status" in b[:3000]),
    "phpinfo": lambda s, b: s == 200 and (b"phpinfo()" in b or b"PHP Version" in b[:4000]),
    "zip": lambda s, b: s == 200 and b[:2] == b"PK",
    "sql": lambda s, b: s == 200 and (b"CREATE TABLE" in b[:8000] or b"INSERT INTO" in b[:8000]),
    "adminer": lambda s, b: s == 200 and b"adminer" in b[:6000].lower(),
    "pma": lambda s, b: s == 200 and b"phpMyAdmin" in b[:6000],
    "json": lambda s, b: s == 200 and _t(b).strip().startswith("{") and '"name"' in _t(b)[:3000],
    "wp": lambda s, b: s == 200 and b"WordPress" in b[:6000],
    "xmlrpc": lambda s, b: s in (200, 405) and (b"XML-RPC" in b[:3000] or b"xmlrpc" in b[:800]),
    "sectxt": lambda s, b: s == 200 and b"Contact:" in b[:2000],
    "crossdomain": lambda s, b: s == 200 and b"allow-access-from" in b[:2000],
}

PATH_CHECKS = [
    ("/.git/HEAD", "git", "critical", "مجلد Git مكشوف على الموقع",
     "المجلد اللي فيه تاريخ الكود كله متاح للتحميل. أي حد يقدر ينزّل كل تعديلاتك وملفاتك القديمة، وكثير من الأحيان فيها كلمات سر ومفاتيح.",
     "اقفل الوصول لـ /.git/ على السيرفر أو الـ CDN فورًا، وبعدها غيّر أي كلمة سر أو مفتاح كان مكتوب في الكود."),
    ("/.env", "env", "critical", "ملف .env مكشوف",
     "ملف الإعدادات ده بيحتوي عادةً على كلمات سر قاعدة البيانات ومفاتيح API. لو اتفتح، كل بياناتك في خطر.",
     "امنع الوصول للملفات اللي تبدأ بنقطة، ونقل الملف خارج مجلد الموقع، وغيّر كل المفاتيح اللي فيه."),
    ("/.svn/entries", "svn", "high", "مجلد SVN مكشوف",
     "نسخة قديمة من نظام إدارة الكود مرفوعة بالغلط، وممكن تكشف ملفات المصدر.",
     "امنع الوصول لـ /.svn/ أو احذف المجلد من السيرفر."),
    ("/.DS_Store", "ds", "low", "ملف .DS_Store مكشوف",
     "ملف من ماك بيكشف أسماء الملفات والمجلدات الداخلية، وده بيساعد أي حد يدور على مسارات مخفية.",
     "احذف ملفات .DS_Store من السيرفر ومنع رفعها."),
    ("/server-status", "status", "high", "صفحة حالة السيرفر مفتوحة",
     "صفحة Apache دي بتوضح كل الطلبات الجارية وعناوين IP للزوار، وممكن تكشف مسارات داخلية.",
     "اقصر /server-status على localhost في إعدادات Apache (Require local)."),
    ("/phpinfo.php", "phpinfo", "high", "صفحة phpinfo مفتوحة",
     "بتكشف إصدار PHP وكل الإضافات والمسارات على السيرفر، وده خريطة كاملة للمهاجم.",
     "احذف الملف من السيرفر نهائيًا."),
    ("/wp-config.php.bak", "zip", "critical", "نسخة احتياطية من إعدادات ووردبريس",
     "نسخة .bak من ملف إعدادات ووردبريس معناها كلمة سر قاعدة البيانات ومفاتيح الموقع متاحة للتحميل.",
     "احذف أي نسخة احتياطية من جوه مجلد الموقع، وغيّر كلمة سر القاعدة والمفاتيح."),
    ("/config.php.bak", "zip", "critical", "نسخة احتياطية من ملف إعدادات",
     "ملف إعدادات بنسخة احتياطية متاح للتحميل، وفيه عادةً بيانات اتصال حساسة.",
     "احذف النسخة الاحتياطية وغيّر البيانات اللي كانت فيها."),
    ("/backup.zip", "zip", "critical", "ملف نسخة احتياطية متاح للتحميل",
     "أي حد يقدر ينزّل نسخة كاملة من موقعك وبياناتك.",
     "انقل النسخ الاحتياطية خارج مجلد الموقع (مكان محمي أو تخزين خارجي)."),
    ("/db.sql", "sql", "critical", "ملف قاعدة بيانات مكشوف",
     "ملف SQL فيه بيانات العملاء والطلبات، وده أخطر حاجة ممكن تتكشف.",
     "احذف الملف فورًا من السيرفر وراجع سجلات الوصول، وغيّر كلمات السر."),
    ("/adminer.php", "adminer", "high", "أداة إدارة قاعدة بيانات مفتوحة",
     "أداة إدارة قواعد البيانات متاحة على الإنترنت، وده بيدي أي حد صفحة دخول لقاعدة بياناتك.",
     "احذف الأداة من السيرفر أو اقصرها على IP محدد."),
    ("/phpmyadmin/", "pma", "medium", "phpMyAdmin متاح على الإنترنت",
     "صفحة إدارة قاعدة البيانات ظاهرة. مش ثغرة في نفسها لكنها هدف مباشر لتجربة كلمات السر.",
     "اقصر الوصول على IP محدد أو VPN، وفعّل التحقق بخطوتين."),
    ("/composer.json", "json", "low", "ملف composer.json مكشوف",
     "الملف بيكشف مكتبات PHP وإصداراتها، وده بيسهّل البحث عن ثغرات معروفة في النسخ دي.",
     "امنع الوصول للملف أو انقله خارج المسار العام."),
    ("/readme.html", "wp", "low", "ملف readme لووردبريس مكشوف",
     "الملف ده بيكشف إصدار ووردبريس، وأي حد يعرف النسخة يدور على ثغراتها.",
     "احذف readme.html وحدّث ووردبريس والإضافات."),
    ("/xmlrpc.php", "xmlrpc", "medium", "xmlrpc.php شغال",
     "الملف ده بيستخدم في تجربة كلمات السر بكميات كبيرة (Brute force) وفي هجمات حجب الخدمة.",
     "اقفل xmlrpc.php لو مش محتاجه (بلجن أو قاعدة في السيرفر)، وفعّل حماية من المحاولات المتكررة."),
    ("/crossdomain.xml", "crossdomain", "medium", "ملف crossdomain.xml مفتوح للجميع",
     "الملف ده بيسمح لأي موقع Flash/قديم يقرا محتوى موقعك.",
     "احذف الملف أو اقصر allow-access-from على نطاقك."),
]

DIR_WORDS = ["/images/", "/uploads/", "/files/", "/backup/", "/assets/", "/tmp/"]

SENSITIVE_ROBOTS = re.compile(r"(admin|backup|private|config|secret|db|database|test|old|staging|dev|\.git|\.env|\.sql|invoice|panel|cpanel|phpmyadmin|wp-admin)", re.I)


def check_paths(fetcher, base, findings, passes):
    rnd = "".join(random.choice(string.ascii_lowercase) for _ in range(10))
    probe = fetcher.request(base.rstrip("/") + "/" + rnd, max_bytes=20000)
    soft404 = probe.status in (200, 302, 301) and len(probe.body) > 400
    found = 0
    try:
        for path, sig, sev, title, why, fix in PATH_CHECKS:
            r = fetcher.request(base.rstrip("/") + path, max_bytes=60000)
            if r.status == 0:
                continue
            if SIGS[sig](r.status, r.body):
                found += 1
                ev = "%s → %s (حجم الرد %d بايت)" % (path, r.status, len(r.body))
                findings.append(finding("p" + path.replace("/", "-"), sev, "ملفات ومسارات",
                                        title, ev, why, fix))
    except Budget:
        findings.append(finding("p-budget", "info", "ملفات ومسارات",
                                "الفحص وقف عند حد الطلبات المسموح",
                                "وصلنا لسقف %d طلب قبل ما نكمل كل المسارات." % fetcher.max_requests,
                                "ده حد أمان في الأداة نفسها عشان ما نضغطش على السيرفر.",
                                "شغّل الأداة تاني بحد أعلى لو محتاج: --max-requests"))
    if found == 0:
        passes.append(passing("p-none", "ملفات ومسارات", "مفيش ملفات حساسة مكشوفة",
                              "جرّبنا %d مسار معروف (Git وenv ونسخ احتياطية وقواعد بيانات) وكلهم مردوش بمحتوى حساس.%s"
                              % (len(PATH_CHECKS), " (الموقع بيرد 200 على أي مسار عشوائي، فاعتمدنا على محتوى الرد مش على الكود.)" if soft404 else "")))
    for d in DIR_WORDS:
        r = fetcher.request(base.rstrip("/") + d, max_bytes=30000)
        if r.status == 200 and (b"Index of /" in r.body[:3000] or b"<title>Index of" in r.body[:3000]):
            findings.append(finding("dl" + d.replace("/", "-"), "medium", "ملفات ومسارات",
                                    "قائمة مجلد مفتوحة: %s" % d,
                                    "%s → 200 مع صفحة «Index of»" % d,
                                    "أي زائر يقدر يشوف كل الملفات اللي في المجلد وينزّل أي واحدة فيها، وده بيكشف ملفات مؤقتة أو نسخ قديمة.",
                                    "اقفل عرض قائمة الملفات: nginx: autoindex off;  |  Apache: Options -Indexes"))


def check_robots(fetcher, base, findings, passes):
    r = fetcher.request(base.rstrip("/") + "/robots.txt", max_bytes=40000)
    if r.status == 200 and r.body:
        txt = _t(r.body)
        dis = [ln.split(":", 1)[1].strip() for ln in txt.splitlines()
               if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip() not in ("", "/")]
        hot = [d for d in dis if SENSITIVE_ROBOTS.search(d)]
        if hot:
            findings.append(finding("robots-leak", "low", "ملفات ومسارات",
                                    "robots.txt بيكشف مسارات حساسة",
                                    "مسارات ممنوعة على محركات البحث:\n" + "\n".join(hot[:12]),
                                    "robots.txt مش وسيلة حماية: أي حد بيقراه، وبياخد منه خريطة بالمسارات اللي إنت عايز تخفيها (لوحة التحكم، نسخ احتياطية، صفحات قديمة).",
                                    "ما تحطش مسارات حساسة في robots.txt، واحميها بالتحقق من الهوية بدل ذلك. الأفضل تحط قاعدة عامة Disallow: /admin فقط لو المسار محمي فعلاً."))
        else:
            passes.append(passing("robots-ok", "ملفات ومسارات", "robots.txt مش بيكشف مسارات حساسة",
                                  "عدد المسارات الممنوعة: %d" % len(dis)))
    else:
        passes.append(passing("robots-none", "ملفات ومسارات", "مفيش robots.txt",
                              "مفيش ملف robots.txt (مش مشكلة في حد ذاته)."))
    sm = fetcher.request(base.rstrip("/") + "/sitemap.xml", max_bytes=60000)
    if sm.status == 200 and b"<urlset" in sm.body[:3000]:
        passes.append(passing("sitemap", "ملفات ومسارات", "خريطة الموقع موجودة",
                              "sitemap.xml متاح (طبيعي ومفيد لمحركات البحث)."))


def check_dns_email(fetcher, host, findings, passes):
    base_dom = host.split(":")[0]
    labels = base_dom.split(".")
    if len(labels) > 2:
        base_dom = ".".join(labels[-2:])
    mx = doh(fetcher, base_dom, "MX")
    if mx is None:
        findings.append(finding("dns-unavailable", "info", "البريد والدومين",
                                "تعذّر فحص سجلات الدومين",
                                "استعلام DNS عبر HTTPS فشل (ممكن الشبكة بتمنعه).",
                                "ده مش عيب في موقعك، بس معناه إن فحص سجلات البريد (SPF/DMARC) مش متاح من هنا.",
                                "شغّل الأداة تاني من شبكة تانية لو محتاج الفحص ده."))
        return
    has_mail = bool(mx)

    txt = doh(fetcher, base_dom, "TXT") or []
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        if has_mail:
            findings.append(finding("dns-spf", "medium", "البريد والدومين",
                                    "مفيش سجل SPF",
                                    "الدومين %s بيستخدم في البريد (%d سيرفر MX) لكن مفيش سجل TXT بيبدأ بـ v=spf1." % (base_dom, len(mx)),
                                    "من غير SPF أي حد يقدر يبعت إيميلات باسم دومينك، وتوصل للعميل كأنها منك فعلًا. ده بيستخدم في التصيّد والاحتيال.",
                                    "أضف سجل TXT: v=spf1 include:<مزوّد بريدك> -all  (ابدأ بـ ~all أسبوع للاختبار وبعدها -all)."))
        else:
            passes.append(passing("dns-nomail", "البريد والدومين", "الدومين مش بيستخدم للبريد",
                                  "مفيش سجلات MX، فمخاطر انتحال البريد أقل."))
    else:
        if len(spf) > 1:
            findings.append(finding("dns-spf-multi", "medium", "البريد والدومين",
                                    "أكثر من سجل SPF",
                                    "\n".join(spf),
                                    "وجود أكتر من سجل SPF بيخلي الفحص غير محدد، ومزوّدي البريد بيرفضوه أو بيتجاهلوه، فالحماية بتضيع.",
                                    "خلي سجل SPF واحد بس وضمّ كل المصادر جواه."))
        elif "+all" in spf[0]:
            findings.append(finding("dns-spf-open", "high", "البريد والدومين",
                                    "سجل SPF بيسمح لأي سيرفر يبعت باسمك",
                                    spf[0],
                                    "+all معناه إن أي سيرفر في الدنيا مسموح له يبعت إيميلات باسم دومينك، وكأنك إنت اللي بعتّها.",
                                    "غيّر النهاية لـ -all (أو ~all مؤقتًا) وحدد المصادر المسموحة بالاسم."))
        else:
            passes.append(passing("dns-spf-ok", "البريد والدومين", "سجل SPF موجود", spf[0][:200]))

    dmarc = [t for t in (doh(fetcher, "_dmarc." + base_dom, "TXT") or []) if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        if has_mail:
            findings.append(finding("dns-dmarc", "medium", "البريد والدومين",
                                    "مفيش سجل DMARC",
                                    "_dmarc.%s مالوش سجل TXT." % base_dom,
                                    "DMARC هو اللي بيقول لمزوّد البريد يتصرف إزاي مع الإيميل المزوّر: يرفضه ولا يحطه في السبام. من غيره الانتحال بيمر.",
                                    "أضف سجل TXT على _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s; fo=1  (ابدأ بـ p=none لو خايف من تأثير على إيميلاتك الحالية)." % base_dom))
    else:
        low = dmarc[0].lower()
        if "p=none" in low:
            findings.append(finding("dns-dmarc-none", "low", "البريد والدومين",
                                    "DMARC موجود بس على وضع المراقبة فقط",
                                    dmarc[0],
                                    "p=none معناه إنك بتستلم تقارير بس، لكن الإيميل المزوّر بيفضل يوصل للعميل.",
                                    "لما تتأكد إن كل إيميلاتك بتمر، غيّرها لـ p=quarantine وبعدها p=reject."))
        else:
            passes.append(passing("dns-dmarc-ok", "البريد والدومين", "DMARC مفعّل", dmarc[0][:200]))

    caa = doh(fetcher, base_dom, "CAA")
    if caa is not None and not caa:
        findings.append(finding("dns-caa", "low", "البريد والدومين",
                                "مفيش سجل CAA",
                                "%s مالوش سجلات CAA." % base_dom,
                                "سجل CAA بيحدد أي جهة إصدار شهادات مسموح لها تصدر شهادة لدومينك، وبيمنع إصدار شهادة مزوّرة لدومينك من جهة تانية.",
                                "أضف سجل CAA يسمح بجهة إصدارك فقط، مثال: %s. CAA 0 issue \"letsencrypt.org\"" % base_dom))
    elif caa:
        passes.append(passing("dns-caa-ok", "البريد والدومين", "سجل CAA موجود", "; ".join(caa)[:200]))



def _inspect_data_response(body, content_type):
    """Extract evidence metadata only; never return or persist field values."""
    text = body.decode("utf-8", "replace")
    parsed = None
    if "json" in (content_type or "").lower() or text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
    keys = set()
    record_count = 0

    def walk(node, depth=0):
        nonlocal record_count
        if depth > 6:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(key, str):
                    keys.add(key[:80])
                if isinstance(value, (dict, list)):
                    walk(value, depth + 1)
        elif isinstance(node, list):
            record_count += sum(1 for item in node if isinstance(item, dict))
            for item in node[:50]:
                walk(item, depth + 1)

    if parsed is not None:
        walk(parsed)
    else:
        key_re = re.compile(r'"([A-Za-z_][A-Za-z0-9_ -]{1,50})"\s*:')
        keys.update(m.group(1) for m in key_re.finditer(text[:12000]))

    sensitive_re = re.compile(
        r"(?i)(email|e_mail|phone|mobile|password|passwd|token|secret|api.?key|"
        r"address|national.?id|customer.?id|user.?id|birth.?date|iban|card.?number)")
    sensitive = sorted({k for k in keys if sensitive_re.search(k)})[:20]
    return {"record_count": min(record_count, 10000),
            "field_names": sorted(keys)[:40],
            "sensitive_fields": sensitive,
            "is_json": parsed is not None}


def check_public_data_exposure(fetcher, base, findings, passes):
    """Bounded active read-only verification of unauthenticated data exposure."""
    paths = (
        "/api/users", "/api/customers", "/api/orders",
        "/api/v1/users", "/api/v1/customers", "/api/v1/orders",
        "/api/export", "/export", "/export.csv",
        "/backup", "/dump", "/debug", "/actuator/env",
        "/swagger.json", "/openapi.json",
    )
    exposed, checked = [], 0
    for path in paths:
        try:
            r = fetcher.request(base.rstrip("/") + path, method="GET",
                                max_bytes=12288, redirects=0)
        except Budget:
            break
        except (PermissionError, ValueError):
            continue
        checked += 1
        if r.status != 200 or not r.body:
            continue
        ctype = (r.h("content-type") or "").lower()
        if not any(x in ctype for x in ("json", "text", "xml", "csv")) and not r.text.lstrip().startswith(("{", "[")):
            continue
        meta = _inspect_data_response(r.body, ctype)
        if meta["record_count"] > 0 or meta["sensitive_fields"]:
            exposed.append({"path": path, "status": r.status,
                            "records": meta["record_count"],
                            "fields": meta["sensitive_fields"] or meta["field_names"][:12]})

    if exposed:
        evidence = "\n".join(
            "%s → HTTP %d؛ سجلات كائنات مرصودة: %d؛ أسماء حقول فقط: %s" %
            (item["path"], item["status"], item["records"],
             ", ".join(item["fields"]) if item["fields"] else "لا توجد أسماء حقول واضحة")
            for item in exposed[:10])
        findings.append(finding(
            "data-access-confirmed", "high", "اختبار وصول البيانات النشط",
            "تمكن الفاحص من قراءة استجابة بيانات عامة دون تسجيل دخول", evidence,
            "أرسل الفاحص طلبات GET فعلية دون بيانات اعتماد، واستلم استجابات تشبه بيانات API أو التصدير. تم تحليل الاستجابة داخل الذاكرة واستخراج عدد السجلات وأسماء الحقول فقط؛ لم تُحفظ أو تُعرض قيم السجلات.",
            "اجعل واجهات البيانات تتطلب مصادقة وتفويضًا على مستوى كل سجل. أوقف التصدير العام، وراجع سجلات الوصول، وغيّر أي أسرار مكشوفة. أعد الاختبار ببيانات وهمية وحسابات اختبار."))
    else:
        passes.append(passing(
            "data-access-not-observed", "اختبار وصول البيانات النشط",
            "لم يتمكن الفاحص من تأكيد قراءة بيانات عبر المسارات المختبرة",
            "أُرسلت طلبات GET فعلية دون تسجيل دخول إلى %d مسارًا؛ لم تظهر استجابة بيانات مؤكدة. لا يشمل ذلك المسارات غير المعروفة أو البيانات خلف تسجيل الدخول." % checked))


def check_content(resp, base, findings, passes):
    if not resp or not resp.body:
        return
    txt = resp.text
    is_html = "html" in (resp.h("content-type") or "").lower() or "<html" in txt[:2000].lower()
    if not is_html:
        return
    mixed = sorted(set(re.findall(r'(?:src|href)\s*=\s*["\'](http://[^"\']{4,120})["\']', txt, re.I)))
    mixed = [m for m in mixed if "w3.org" not in m]
    if mixed:
        findings.append(finding("c-mixed", "medium", "المحتوى",
                                "الموقع بيحمّل ملفات على HTTP من غير تشفير",
                                "\n".join(mixed[:10]) + ("\n...(و%d غيرهم)" % (len(mixed) - 10) if len(mixed) > 10 else ""),
                                "الصفحة نفسها على HTTPS لكن الصور أو السكربتات دي بتيجي على اتصال مكشوف، فأي حد على الشبكة يقدر يستبدلها بمحتوى خطير (سكربت بدل صورة).",
                                "حوّل كل الروابط لـ https، وفعّل Content-Security-Policy: upgrade-insecure-requests."))
    forms = re.findall(r'<form[^>]*action\s*=\s*["\'](http://[^"\']+)["\']', txt, re.I)
    if forms:
        findings.append(finding("c-form-http", "high", "المحتوى",
                                "نموذج في الصفحة بيبعت البيانات على HTTP",
                                "\n".join(sorted(set(forms))[:5]),
                                "بيانات النموذج (اسم، إيميل، رسالة، وممكن كلمة سر) بتتبعت غير مشفّرة وتقدر تتقرا في الطريق.",
                                "خلّي action النموذج https، وتأكد إن التحويل لـ HTTPS حاصل قبل أي إرسال."))
    gen = re.search(r'<meta[^>]+name\s*=\s*["\']generator["\'][^>]*>', txt, re.I)
    if gen:
        findings.append(finding("c-generator", "low", "كشف معلومات",
                                "الصفحة بتعلن اسم ونسخة النظام اللي شغّلها",
                                gen.group(0)[:200],
                                "النسخة المعلنة بتسهّل على المهاجم يدور على ثغراتها بالتحديد.",
                                "شيل وسم generator من القالب، وحدّث النظام (ووردبريس مثلًا) لآخر نسخة."))
    if re.search(r"wp-content|wp-includes", txt) and not re.search(r"wp-content/plugins/[^\"]+\.css\?ver=[\d.]+", txt):
        pass
    if "PHPSESSID" in (resp.h("set-cookie") or ""):
        findings.append(finding("c-phpsessid", "low", "الكوكيز",
                                "الكوكي الافتراضي لـ PHP مستخدم",
                                "Set-Cookie فيها PHPSESSID، وده بيكشف إن الموقع PHP.",
                                "مشكلة صغيرة، لكن تغيير اسم الجلسة بيقلل المعلومات المتاحة للمهاجم.",
                                "في php.ini: session.name = SITE_SESSION"))
    if not any(f["id"] == "c-mixed" for f in findings) and not forms:
        passes.append(passing("c-clean", "المحتوى", "الصفحة مش بتحمّل حاجة على HTTP",
                              "كل الموارد والنماذج في الصفحة الرئيسية بتستخدم HTTPS."))


# ---------------------------------------------------------------- تشغيل الفحص
def run_scan(url, allow_private=False, delay=0.8, timeout=10.0, max_requests=90, label=None,
             progress=None):
    """ينفّذ الفحص ويرجع قاموس التقرير كامل (بدون طباعة)."""
    if not re.match(r"^https?://", url or "", re.I):
        url = "https://" + (url or "").strip()
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    if not host or parts.scheme.lower() not in ("http", "https"):
        raise ValueError("عنوان غير صالح؛ استخدم http أو https.")
    if parts.username or parts.password or not host or len(url) > 2048:
        raise ValueError("عنوان URL غير مقبول.")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    if (parts.scheme.lower() == "https" and port != 443) or (parts.scheme.lower() == "http" and port != 80):
        raise PermissionError("مسموح فقط بمنافذ 80 و443.")
    host = host.encode("idna").decode("ascii").lower().rstrip(".")
    if not allow_private:
        resolve_public_host(host, port)
    scheme = parts.scheme.lower()
    netloc = host
    base = "%s://%s" % (scheme, netloc)
    fetcher = Fetcher(delay=delay, timeout=timeout, max_requests=max_requests,
                      allow_private=allow_private)
    findings, passes = [], []
    started = now_iso()

    def say(msg):
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    say("بفتح الصفحة الرئيسية")
    main_resp = fetcher.follow(base + "/", max_bytes=200000)
    if main_resp.status == 0 or main_resp.error:
        return {
            "meta": {"url": base, "label": label or host, "started": started,
                     "finished": now_iso(), "requests": fetcher.count, "reachable": False},
            "score": 0, "grade": "-",
            "findings": [finding("reach", "critical", "الاتصال", "الموقع مش بيرد",
                                 "%s\n%s" % (base, main_resp.error or "لا رد"),
                                 "مفيش اتصال، فمفيش فحص. ممكن الموقع واقف، أو العنوان غلط، أو في حجب من الشبكة.",
                                 "اتأكد إن العنوان صحيح والموقع بيفتح في المتصفح، وبعدها أعد الفحص.")],
            "passes": [], "log": fetcher.log, "tls": {},
        }

    is_https = base.startswith("https")
    say("بفحص الشهادة والتشفير")
    tls = check_tls(host, findings, passes) if is_https else {}
    say("بفحص التحويل لـ HTTPS")
    check_transport(fetcher, host, scheme, findings, passes)
    say("بفحص ترويسات الحماية")
    check_headers(main_resp, is_https, findings, passes)
    check_cookies(main_resp, is_https, findings, passes)
    say("بفحص طرق HTTP و CORS")
    check_methods(fetcher, base, findings, passes)
    check_cors(fetcher, base, findings, passes)
    say("بيختبر إتاحة بيانات عامة بدون تسجيل دخول (بيانات الاستجابة لا تُحفظ)")
    check_public_data_exposure(fetcher, base, findings, passes)
    say("بدور على ملفات ومسارات مكشوفة")
    check_paths(fetcher, base, findings, passes)
    check_robots(fetcher, base, findings, passes)
    say("بفحص سجلات البريد والدومين")
    try:
        check_dns_email(fetcher, host, findings, passes)
    except Budget:
        pass
    say("بفحص محتوى الصفحة")
    check_content(main_resp, base, findings, passes)

    score = 100
    for f in findings:
        score -= SEV_PENALTY.get(f["severity"], 0)
    score = max(0, min(100, score))
    grade = "أ" if score >= 90 else "ب" if score >= 75 else "ج" if score >= 60 else "د" if score >= 40 else "هـ"
    findings.sort(key=lambda f: SEV_ORDER.index(f["severity"]))
    return {
        "meta": {"url": base, "label": label or host, "host": host, "started": started,
                 "finished": now_iso(), "requests": fetcher.count,
                 "reachable": True, "https": is_https,
                 "server": main_resp.h("server") or "", "status": main_resp.status,
                 "tls": {"version": (tls or {}).get("version"),
                         "cipher": (tls or {}).get("cipher")}},
        "score": score, "grade": grade, "findings": findings, "passes": passes,
        "log": fetcher.log, "tls": tls or {},
    }


def counts(findings):
    c = {k: 0 for k in SEV_ORDER}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


# ---------------------------------------------------------------- تقرير HTML
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#14181f;--muted:#5b6472;--line:#e4e7ec;
--critical:#b3261e;--high:#d9480f;--medium:#b45309;--low:#0b7285;--info:#5b6472;--pass:#2f9e44;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font-family:system-ui,-apple-system,"Segoe UI",Tahoma,"Noto Sans Arabic",Arial,sans-serif;
line-height:1.75;font-size:16px;-webkit-text-size-adjust:100%}
.wrap{max-width:820px;margin:0 auto;padding:14px 14px 40px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;margin:0 0 14px}
h1{font-size:22px;margin:0 0 4px;line-height:1.4}
h2{font-size:18px;margin:26px 0 10px}
h3{font-size:16px;margin:0 0 8px;line-height:1.5}
.sub{color:var(--muted);font-size:14px;margin:0}
.url{font-family:ui-monospace,Menlo,Consolas,monospace;direction:ltr;text-align:left;font-size:13px;
background:#f2f4f7;border-radius:8px;padding:6px 8px;display:block;overflow-wrap:anywhere;margin-top:8px}
.score{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-top:6px}
.gauge{width:104px;height:104px;border-radius:50%;display:grid;place-items:center;flex:0 0 auto;
background:conic-gradient(var(--gc) calc(var(--p)*1%), #eceff3 0)}
.gauge>div{width:80px;height:80px;border-radius:50%;background:#fff;display:grid;place-items:center;
font-size:26px;font-weight:700;line-height:1}
.gauge small{display:block;font-size:11px;color:var(--muted);font-weight:400}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.chip{border-radius:999px;padding:3px 10px;font-size:13px;color:#fff;font-weight:600}
.chip.critical,.tag.critical{background:var(--critical)}.chip.high,.tag.high{background:var(--high)}
.chip.medium,.tag.medium{background:var(--medium)}.chip.low,.tag.low{background:var(--low)}
.chip.info,.tag.info{background:var(--info)}.chip.pass,.tag.pass{background:var(--pass)}
.f{border-right:5px solid var(--line)}
.f.critical{border-color:var(--critical)}.f.high{border-color:var(--high)}
.f.medium{border-color:var(--medium)}.f.low{border-color:var(--low)}.f.info{border-color:var(--info)}
.f .top{display:flex;justify-content:space-between;gap:8px;align-items:flex-start;flex-wrap:wrap}
.tag{font-size:12px;font-weight:700;color:#fff;border-radius:999px;padding:2px 10px;white-space:nowrap}
.cat{font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:1px 8px}
.lbl{font-size:13px;font-weight:700;color:var(--muted);margin:12px 0 2px}
p{margin:0 0 6px}
pre{background:#f4f6f9;border:1px solid var(--line);border-radius:10px;padding:10px;margin:4px 0;
font-size:12.5px;direction:ltr;text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;
font-family:ui-monospace,Menlo,Consolas,monospace;max-height:260px;overflow:auto}
.passlist{margin:0;padding:0;list-style:none}
.passlist li{padding:8px 0;border-bottom:1px dashed var(--line);font-size:14.5px}
.passlist li:last-child{border:0}
.passlist b{display:block}
.ok{color:var(--pass);font-weight:700}
details{margin-top:8px}
summary{cursor:pointer;font-weight:600;font-size:14px;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:12px;direction:ltr;text-align:left}
td,th{border-bottom:1px solid var(--line);padding:4px 6px;overflow-wrap:anywhere}
.note{background:#fff8e6;border:1px solid #f0d9a0}
.foot{color:var(--muted);font-size:12.5px;text-align:center;margin-top:18px}
@media print{body{background:#fff}.card{break-inside:avoid;border-color:#ccc}}
@media (min-width:700px){body{font-size:17px}.wrap{padding:24px}}
"""


def esc(x):
    return html.escape(str(x if x is not None else ""))


def render_html(data):
    m = data["meta"]
    f_all = data["findings"]
    c = counts(f_all)
    score = data["score"]
    gc = "#b3261e" if score < 40 else "#d9480f" if score < 60 else "#b45309" if score < 75 else "#0b7385" if score < 90 else "#2f9e44"
    out = []
    out.append("<!DOCTYPE html><html dir='rtl' lang='ar'><head><meta charset='utf-8'>")
    out.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    out.append("<title>تقرير فحص أمان %s</title>" % esc(m.get("label")))
    out.append("<meta name='theme-color' content='#0b1f33'>")
    out.append("<style>%s</style></head><body><div class='wrap'>" % CSS)

    out.append("<div class='card'><h1>تقرير فحص أمان الموقع</h1>")
    fin = m.get("finished", "")
    try:
        dt = datetime.datetime.fromisoformat(fin)
        fin = dt.strftime("%d/%m/%Y - %H:%M")
    except Exception:
        pass
    out.append("<p class='sub'>%s — تم الفحص <span dir='ltr'>%s</span></p>" % (esc(m.get("label")), esc(fin)))
    out.append("<span class='url'>%s</span>" % esc(m.get("url")))
    out.append("<div class='score'><div class='gauge' style='--p:%d;--gc:%s'><div>%d<small>من 100</small></div></div>" % (score, gc, score))
    out.append("<div><h3>التقدير العام: %s</h3>" % esc(data["grade"]))
    worst = c["critical"] + c["high"]
    msg = ("في مشاكل خطيرة محتاجة تدخل فورًا." if c["critical"] else
           "في مشاكل مهمة لازم تتصلح." if worst else
           "الوضع كويس، وفي تحسينات بسيطة." if (c["medium"] + c["low"]) else
           "مفيش مشاكل ملحوظة في الفحص ده.")
    out.append("<p class='sub'>%s</p></div></div>" % esc(msg))
    out.append("<div class='chips'>")
    for sev in SEV_ORDER:
        if c[sev]:
            out.append("<span class='chip %s'>%s: %d</span>" % (sev, SEV_AR[sev], c[sev]))
    out.append("<span class='chip pass'>نقاط سليمة: %d</span></div></div>" % len(data["passes"]))

    out.append("<div class='card note'><h3>قبل ما تقرا</h3>")
    out.append("<p>الفحص ده <b>غير تدخّلي</b>: بيقرا ردود الموقع بس (طلبات عادية، %d طلب بإجمالي وقت قصير)، "
               "وما بيحاولش يستغل أي ثغرة ولا يرفع ملفات ولا يدخل نماذج. النتيجة بتوضح <b>نقاط الضعف الشائعة</b> "
               "اللي صاحب الموقع يقدر يصلحها، ومش بديل عن اختبار اختراق كامل.</p>" % m.get("requests", 0))
    out.append("<p class='sub'>الموقع المسؤول عن الفحص: %s. لو الموقع مش ملكك ومش معاك تصريح بفحصه، "
               "الفحص ده غير مسموح قانونيًا.</p></div>" % esc(m.get("host")))

    if f_all:
        out.append("<h2>الملاحظات (%d)</h2>" % len(f_all))
        for i, f in enumerate(f_all, 1):
            out.append("<div class='card f %s'>" % f["severity"])
            out.append("<div class='top'><h3>%d. %s</h3><div><span class='tag %s'>%s</span> "
                       "<span class='cat'>%s</span></div></div>" % (i, esc(f["title"]), f["severity"], SEV_AR[f["severity"]], esc(f["category"])))
            out.append("<div class='lbl'>اللي لقيناه</div><pre>%s</pre>" % esc(f["evidence"]))
            out.append("<div class='lbl'>ليه ده مهم</div><p>%s</p>" % esc(f["why"]))
            out.append("<div class='lbl'>إزاي تتصلح</div><pre>%s</pre>" % esc(f["fix"]))
            if f.get("refs"):
                out.append("<p class='sub'>مرجع: " + " — ".join("<a href='%s'>%s</a>" % (esc(r), esc(r)) for r in f["refs"]) + "</p>")
            out.append("</div>")

    if data["passes"]:
        out.append("<h2>حاجات سليمة (تأكدنا منها)</h2><div class='card'><ul class='passlist'>")
        for p in data["passes"]:
            out.append("<li><b>%s</b><span class='ok'>✔</span> %s</li>" % (esc(p["title"]), esc(p["detail"])))
        out.append("</ul></div>")

    out.append("<h2>تفاصيل تقنية</h2><div class='card'>")
    out.append("<table><tr><th>الطلب</th><th>الرابط</th><th>الرد</th><th>مدة</th></tr>")
    for row in data["log"][:120]:
        out.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%sms</td></tr>"
                   % (esc(row["method"]), esc(row["url"]), esc(row["status"]), esc(row["ms"])))
    out.append("</table><p class='sub' style='margin-top:8px'>إجمالي الطلبات: %d — "
               "فاصل ثابت بين كل طلب وطلب لمنع أي ضغط على السيرفر.</p>" % len(data["log"]))
    out.append("</div>")
    out.append("<p class='foot'>اتعمل بـ «فاحص أمان المواقع» — فحص آلي لنقاط الضعف الشائعة. "
               "التقرير ده مش توصية قانونية ولا بديل عن مراجعة متخصص.</p>")
    out.append("</div></body></html>")
    return "".join(out)


# ---------------------------------------------------------------- سطر الأوامر
def _norm_host(u):
    raw = (u or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw if "://" in raw else "https://" + raw)
        host = parsed.hostname or ""
        return host.encode("idna").decode("ascii").lower().rstrip(".").removeprefix("www.")
    except Exception:
        return ""



def main(argv=None):
    ap = argparse.ArgumentParser(description="فاحص أمان المواقع — فحص غير تدخّلي")
    ap.add_argument("--url", required=True, help="عنوان الموقع، مثال https://example.com")
    ap.add_argument("--confirm-ownership", default=None,
                    help="اكتب اسم النطاق هنا للتأكيد إنك مالك الموقع أو معاك تصريح بفحصه")
    ap.add_argument("--out", default=None, help="ملف تقرير HTML")
    ap.add_argument("--json", default=None, help="ملف تقرير JSON")
    ap.add_argument("--label", default=None, help="اسم يظهر في التقرير بدل النطاق")
    ap.add_argument("--delay", type=float, default=0.8, help="ثواني بين كل طلب (افتراضي 0.8)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max-requests", type=int, default=90)
    ap.add_argument("--allow-private", action="store_true", help="السماح بفحص عنوان محلي (للاختبار على جهازك فقط)")
    args = ap.parse_args(argv)

    host = _norm_host(args.url)
    conf = _norm_host(args.confirm_ownership) if args.confirm_ownership else None
    if not conf:
        print("=" * 60)
        print("فحص أمان المواقع — فحص غير تدخّلي")
        print("=" * 60)
        print("الفحص ده مسموح بس لموقع تملكه أو معاك تصريح كتابي بفحصه.")
        print("لو الموقع مش بتاعك، الفحص ممكن يتحسب دخول غير مصرح بيه.")
        print()
        try:
            conf = _norm_host(input("اكتب اسم النطاق (%s) للتأكيد إنه بتاعك: " % host))
        except (EOFError, KeyboardInterrupt):
            print("\nاتلغى.")
            return 2
    if conf != host:
        print("❌ التأكيد مش مطابق: كتبت «%s» والنطاق هو «%s». الفحص ما اشتغلش." % (conf, host))
        return 2
    print("✔ تم تأكيد الملكية/التصريح للنطاق: %s" % host)

    data = run_scan(args.url, allow_private=args.allow_private, delay=args.delay,
                    timeout=args.timeout, max_requests=args.max_requests, label=args.label,
                    progress=lambda m: print("·", m))
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    out = args.out or "report-%s-%s.html" % (host.replace(".", "-"), stamp)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(render_html(data))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    c = counts(data["findings"])
    print("\nالنتيجة: %d/100 (تقدير %s) — خطير جدًا %d، خطير %d، متوسط %d، منخفض %d، ملاحظات %d"
          % (data["score"], data["grade"], c["critical"], c["high"], c["medium"], c["low"], c["info"]))
    print("التقرير: %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())


# ---------------------------------------------------------------- Vercel / serverless
# انقل هذا الملف إلى api/scan.py كواجهة، واستورد handler من scan_core.py.
import json as _json
import os as _os
import time as _time
from http.server import BaseHTTPRequestHandler as _Base

_V_ACCESS = _os.environ.get("ACCESS_CODE", "").strip()
_V_RATE = min(max(int(_os.environ.get("RATE_LIMIT_HOUR", "4")), 1), 20)
_V_DELAY = min(max(float(_os.environ.get("SCAN_DELAY", "0.5")), 0.5), 3.0)
_V_HITS = {}
_V_AUTH_HITS = {}


def _rate_ok(ip):
    # Best-effort per-instance guard. For a public deployment, also enable Vercel Firewall
    # rate limiting because serverless memory is not shared between instances.
    now = _time.time()
    arr = [t for t in _V_HITS.get(ip, []) if now - t < 3600]
    if len(arr) >= _V_RATE:
        _V_HITS[ip] = arr
        return False
    arr.append(now)
    _V_HITS[ip] = arr
    return True


class handler(_Base):
    server_version = ""
    sys_version = ""

    def log_message(self, *a):
        pass

    def _json(self, code, obj):
        body = _json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        return self._json(200, {"ok": True, "service": "site-audit", "version": "2.1"})

    def do_OPTIONS(self):
        self.send_response(405)
        self.send_header("Allow", "POST, GET")
        self.end_headers()

    def do_POST(self):
        if not _V_ACCESS:
            return self._json(503, {"ok": False, "error": "الخدمة غير مهيأة: اضبط ACCESS_CODE في إعدادات الاستضافة أولًا."})
        if self.headers.get("Transfer-Encoding"):
            return self._json(400, {"ok": False, "error": "نوع نقل الطلب غير مسموح."})
        if "application/json" not in (self.headers.get("Content-Type") or "").lower():
            return self._json(415, {"ok": False, "error": "استخدم application/json."})
        try:
            n = int(self.headers.get("Content-Length") or "0")
            if n <= 0 or n > 8000:
                return self._json(413, {"ok": False, "error": "حجم الطلب غير مقبول."})
            payload = _json.loads(self.rfile.read(n))
            if not isinstance(payload, dict):
                raise ValueError("object required")
        except Exception:
            return self._json(400, {"ok": False, "error": "طلب JSON غير صالح."})

        ip = (self.headers.get("x-real-ip") or self.headers.get("x-vercel-forwarded-for") or self.client_address[0]).split(",")[0].strip()
        auth_now = _time.time()
        failed = [t for t in _V_AUTH_HITS.get(ip, []) if auth_now - t < 3600]
        if len(failed) >= 10:
            _V_AUTH_HITS[ip] = failed
            return self._json(429, {"ok": False, "error": "محاولات الدخول كثيرة؛ حاول لاحقًا."})
        if not __import__("hmac").compare_digest(str(payload.get("access_code", "")), _V_ACCESS):
            failed.append(auth_now)
            _V_AUTH_HITS[ip] = failed
            return self._json(401, {"ok": False, "error": "كود الدخول غير صحيح."})

        url = str(payload.get("url", "")).strip()
        confirm = str(payload.get("confirm", "")).strip()
        if not url or len(url) > 2048 or not confirm or len(confirm) > 253:
            return self._json(400, {"ok": False, "error": "أدخل رابطًا ونطاق تأكيد صالحين."})
        try:
            parts = urllib.parse.urlsplit(url if re.match(r"^https?://", url, re.I) else "https://" + url)
            if parts.scheme.lower() not in ("http", "https") or not parts.hostname or parts.username or parts.password:
                raise ValueError()
            target_host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
            confirm_parts = urllib.parse.urlsplit(confirm if "://" in confirm else "https://" + confirm)
            confirm_host = (confirm_parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
            if not confirm_host or not __import__("hmac").compare_digest(target_host, confirm_host):
                return self._json(400, {"ok": False, "error": "نطاق التأكيد لا يطابق النطاق المطلوب."})
            # Ownership checkbox/name is not proof. Keep service behind a mandatory secret.
            resolve_public_host(target_host, parts.port or (443 if parts.scheme == "https" else 80))
        except PermissionError as e:
            return self._json(403, {"ok": False, "error": str(e)})
        except Exception:
            return self._json(400, {"ok": False, "error": "عنوان الموقع غير صالح."})

        # Prefer platform-provided client IP; never trust the leftmost arbitrary X-Forwarded-For.
        if not _rate_ok(ip):
            return self._json(429, {"ok": False, "error": "تم بلوغ حد الفحوصات في الساعة."})
        try:
            data = run_scan(url, allow_private=False, delay=_V_DELAY, timeout=8.0,
                            max_requests=38, label=str(payload.get("label", ""))[:80].strip() or None)
        except PermissionError as e:
            return self._json(403, {"ok": False, "error": str(e)})
        except Exception:
            return self._json(500, {"ok": False, "error": "تعذر إكمال الفحص. راجع إعدادات الاستضافة وسجلات التشغيل."})

        c = counts(data["findings"])
        return self._json(200, {
            "ok": True, "score": data["score"], "grade": data["grade"], "counts": c,
            "meta": {k: data["meta"].get(k) for k in ("url", "label", "host", "finished", "requests", "https")},
            "findings": [{"severity": f["severity"], "title": f["title"], "category": f["category"],
                          "why": f["why"], "fix": f["fix"], "evidence": f["evidence"]}
                         for f in data["findings"]],
            "passes": data["passes"],
            "report_html": render_html(data),
        })

