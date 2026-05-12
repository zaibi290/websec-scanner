import requests
import ssl
import socket
from urllib.parse import urlparse, urljoin

TIMEOUT = 8
UA = {"User-Agent": "WebSecScanner/1.0 (Educational Security Tool)"}


# ── 1. Security Headers ──────────────────────────────────────────────────────

REQUIRED_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "high",
        "title": "Missing HSTS Header",
        "description": (
            "HTTP Strict Transport Security (HSTS) is not set. "
            "This allows downgrade attacks and cookie hijacking over plain HTTP."
        ),
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "severity": "medium",
        "title": "Missing Content-Security-Policy Header",
        "description": (
            "No CSP header found. Without CSP, the browser has no restrictions "
            "on which resources can be loaded, increasing XSS risk."
        ),
        "remediation": "Define a strict CSP that whitelists only trusted sources.",
    },
    "X-Content-Type-Options": {
        "severity": "low",
        "title": "Missing X-Content-Type-Options Header",
        "description": (
            "Without 'nosniff', browsers may MIME-sniff responses and execute "
            "content as a different type than declared."
        ),
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "title": "Missing X-Frame-Options Header",
        "description": "The page may be embeddable in iframes, enabling clickjacking attacks.",
        "remediation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
    },
    "Referrer-Policy": {
        "severity": "low",
        "title": "Missing Referrer-Policy Header",
        "description": "Referrer information may be leaked to third-party sites.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "low",
        "title": "Missing Permissions-Policy Header",
        "description": "Browser features (camera, mic, geolocation) are not explicitly restricted.",
        "remediation": "Add: Permissions-Policy: geolocation=(), camera=(), microphone=()",
    },
}

def check_security_headers(url, response, parsed):
    findings = []
    resp_headers = {k.lower(): v for k, v in response.headers.items()}
    for header, meta in REQUIRED_HEADERS.items():
        if header.lower() not in resp_headers:
            findings.append({
                "check": "Security Headers",
                "severity": meta["severity"],
                "title": meta["title"],
                "description": meta["description"],
                "remediation": meta["remediation"],
            })
    return findings


# ── 2. SSL / TLS ─────────────────────────────────────────────────────────────

def check_ssl_tls(url, response, parsed):
    findings = []
    if parsed.scheme != "https":
        findings.append({
            "check": "SSL/TLS",
            "severity": "high",
            "title": "Site Not Using HTTPS",
            "description": "The target is served over plain HTTP. All data is transmitted unencrypted.",
            "remediation": "Obtain a TLS certificate (e.g. Let's Encrypt) and redirect all HTTP traffic to HTTPS.",
        })
        return findings

    host = parsed.hostname
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.create_connection((host, 443), timeout=5), server_hostname=host) as s:
            cipher = s.cipher()
            version = s.version()
            if version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                findings.append({
                    "check": "SSL/TLS",
                    "severity": "high",
                    "title": f"Outdated TLS Version: {version}",
                    "description": f"The server supports {version} which is deprecated and vulnerable.",
                    "remediation": "Configure server to use TLS 1.2 or TLS 1.3 only.",
                })
    except ssl.SSLCertVerificationError:
        findings.append({
            "check": "SSL/TLS",
            "severity": "high",
            "title": "Invalid or Untrusted SSL Certificate",
            "description": "The SSL certificate could not be verified. This may indicate an expired, self-signed, or misconfigured certificate.",
            "remediation": "Ensure your certificate is valid, not expired, and issued by a trusted CA.",
        })
    except Exception:
        pass

    return findings


# ── 3. XSS Reflection ────────────────────────────────────────────────────────

XSS_PAYLOAD = "<script>alert('xss')</script>"

def check_xss_reflection(url, response, parsed):
    test_url = url + ("&" if "?" in url else "?") + f"q={XSS_PAYLOAD}"
    try:
        r = requests.get(test_url, headers=UA, timeout=TIMEOUT, verify=False, allow_redirects=True)
        if XSS_PAYLOAD in r.text:
            csp = r.headers.get("Content-Security-Policy", "")
            severity = "medium" if csp else "high"
            return {
                "check": "XSS",
                "severity": severity,
                "title": "Reflected XSS Payload Not Sanitised",
                "description": (
                    f"A basic XSS payload was reflected verbatim in the response body. "
                    f"{'CSP header is present which may partially mitigate this.' if csp else 'No CSP header found.'}"
                ),
                "remediation": "Encode all user-supplied input before rendering in HTML. Use a strict CSP.",
            }
    except Exception:
        pass
    return None


# ── 4. SQL Injection Hints ───────────────────────────────────────────────────

SQL_PAYLOADS = ["'", "1' OR '1'='1", "\" OR 1=1--"]
SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query()",
    "sqlite3.operationalerror",
    "ora-01756",
    "microsoft ole db provider for sql server",
]

def check_sql_injection(url, response, parsed):
    for payload in SQL_PAYLOADS:
        test_url = url + ("&" if "?" in url else "?") + f"id={payload}"
        try:
            r = requests.get(test_url, headers=UA, timeout=TIMEOUT, verify=False, allow_redirects=True)
            body_lower = r.text.lower()
            for err in SQL_ERRORS:
                if err in body_lower:
                    return {
                        "check": "SQL Injection",
                        "severity": "critical",
                        "title": "Possible SQL Injection — Database Error Leaked",
                        "description": (
                            f"Injecting a SQL metacharacter triggered a database error message in the response. "
                            f"Error hint: '{err}'"
                        ),
                        "remediation": "Use parameterised queries or prepared statements. Never expose raw DB errors.",
                    }
        except Exception:
            continue
    return None


# ── 5. Open Redirect ─────────────────────────────────────────────────────────

REDIRECT_PARAMS = ["url", "redirect", "next", "return", "goto", "dest", "destination", "redirect_uri"]
REDIRECT_TARGET = "https://evil.example.com"

def check_open_redirect(url, response, parsed):
    for param in REDIRECT_PARAMS:
        test_url = url + ("&" if "?" in url else "?") + f"{param}={REDIRECT_TARGET}"
        try:
            r = requests.get(test_url, headers=UA, timeout=TIMEOUT, verify=False, allow_redirects=False)
            location = r.headers.get("Location", "")
            if REDIRECT_TARGET in location or "evil.example.com" in location:
                return {
                    "check": "Open Redirect",
                    "severity": "medium",
                    "title": f"Open Redirect via '{param}' Parameter",
                    "description": (
                        f"The parameter '{param}' redirects to an arbitrary external URL without validation. "
                        "This can be abused for phishing."
                    ),
                    "remediation": "Validate redirect targets against an allowlist of trusted domains.",
                }
        except Exception:
            continue
    return None


# ── 6. Clickjacking ──────────────────────────────────────────────────────────

def check_clickjacking(url, response, parsed):
    xfo = response.headers.get("X-Frame-Options", "")
    csp = response.headers.get("Content-Security-Policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not xfo and not has_frame_ancestors:
        return {
            "check": "Clickjacking",
            "severity": "medium",
            "title": "Clickjacking Protection Not Configured",
            "description": "No X-Frame-Options or CSP frame-ancestors directive found. The page can be embedded in malicious iframes.",
            "remediation": "Add X-Frame-Options: DENY or CSP: frame-ancestors 'none'",
        }
    return None


# ── 7. Sensitive Files ───────────────────────────────────────────────────────

SENSITIVE_PATHS = [
    "/.git/config",
    "/.env",
    "/wp-config.php",
    "/config.php",
    "/phpinfo.php",
    "/server-status",
    "/robots.txt",
    "/.htaccess",
    "/backup.zip",
    "/dump.sql",
    "/admin",
    "/admin/login",
]

def check_sensitive_files(url, response, parsed):
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings = []
    for path in SENSITIVE_PATHS:
        target = base + path
        try:
            r = requests.get(target, headers=UA, timeout=6, verify=False, allow_redirects=False)
            if r.status_code == 200 and len(r.text) > 10:
                severity = "critical" if path in ("/.git/config", "/.env", "/dump.sql", "/backup.zip") else "medium"
                findings.append({
                    "check": "Sensitive Files",
                    "severity": severity,
                    "title": f"Sensitive Path Accessible: {path}",
                    "description": f"The path {path} returned HTTP 200 with non-empty content. This may expose credentials, config, or source code.",
                    "remediation": f"Restrict access to {path} via server config or remove the file from the web root.",
                })
        except Exception:
            continue
    return findings


# ── 8. CORS Misconfiguration ─────────────────────────────────────────────────

def check_cors(url, response, parsed):
    origin_header = "https://evil.example.com"
    try:
        r = requests.get(url, headers={**UA, "Origin": origin_header}, timeout=TIMEOUT, verify=False)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == "*" and acac.lower() == "true":
            return {
                "check": "CORS",
                "severity": "high",
                "title": "CORS Wildcard with Credentials Allowed",
                "description": "The server responds with Access-Control-Allow-Origin: * combined with Allow-Credentials: true. This is a dangerous misconfiguration.",
                "remediation": "Never use wildcard ACAO with credentials. Specify exact trusted origins.",
            }
        if acao == origin_header:
            return {
                "check": "CORS",
                "severity": "medium",
                "title": "CORS Reflects Arbitrary Origin",
                "description": "The server mirrors any supplied Origin header without validation. Cross-site requests from attacker-controlled pages may succeed.",
                "remediation": "Validate Origin against an allowlist of trusted domains.",
            }
    except Exception:
        pass
    return None


# ── 9. CSRF Token Check ──────────────────────────────────────────────────────

def check_csrf_tokens(url, response, parsed):
    body_lower = response.text.lower()
    has_form = "<form" in body_lower
    if not has_form:
        return None
    has_csrf = any(token in body_lower for token in [
        "csrf", "_token", "authenticity_token", "csrfmiddlewaretoken", "__requestverificationtoken"
    ])
    if not has_csrf:
        return {
            "check": "CSRF",
            "severity": "medium",
            "title": "Form Found Without Apparent CSRF Token",
            "description": "An HTML form was detected but no CSRF token field was identified. State-changing requests may be forgeable.",
            "remediation": "Include a unique, unpredictable CSRF token in all state-changing forms and validate it server-side.",
        }
    return None


# ── 10. Information Disclosure ───────────────────────────────────────────────

LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]

def check_info_disclosure(url, response, parsed):
    findings = []
    for h in LEAKY_HEADERS:
        val = response.headers.get(h, "")
        if val:
            findings.append({
                "check": "Info Disclosure",
                "severity": "low",
                "title": f"Server Info Exposed via '{h}' Header",
                "description": f"The header '{h}: {val}' reveals software/version details that aid fingerprinting.",
                "remediation": f"Remove or genericise the '{h}' header in your server configuration.",
            })
    return findings
