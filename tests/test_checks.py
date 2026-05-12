"""
Unit tests for WebSec Scanner checks.
Run: pytest tests/ -v
"""
import pytest
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse
from scanner.checks import (
    check_security_headers,
    check_clickjacking,
    check_info_disclosure,
    check_cors,
    check_csrf_tokens,
)


def make_response(headers=None, text="", status_code=200, url="https://example.com"):
    r = MagicMock()
    r.headers = headers or {}
    r.text = text
    r.status_code = status_code
    r.url = url
    return r


def parsed(url="https://example.com"):
    return urlparse(url)


# ── Security Headers ──────────────────────────────────────────────────────────

class TestSecurityHeaders:
    def test_all_headers_missing(self):
        r = make_response(headers={})
        findings = check_security_headers("https://example.com", r, parsed())
        assert len(findings) == 6  # all 6 required headers missing

    def test_hsts_present(self):
        r = make_response(headers={"Strict-Transport-Security": "max-age=31536000"})
        findings = check_security_headers("https://example.com", r, parsed())
        titles = [f["title"] for f in findings]
        assert "Missing HSTS Header" not in titles

    def test_all_headers_present(self):
        r = make_response(headers={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        })
        findings = check_security_headers("https://example.com", r, parsed())
        assert findings == []

    def test_severity_of_hsts(self):
        r = make_response(headers={})
        findings = check_security_headers("https://example.com", r, parsed())
        hsts = next(f for f in findings if "HSTS" in f["title"])
        assert hsts["severity"] == "high"


# ── Clickjacking ──────────────────────────────────────────────────────────────

class TestClickjacking:
    def test_no_protection(self):
        r = make_response(headers={})
        result = check_clickjacking("https://example.com", r, parsed())
        assert result is not None
        assert result["severity"] == "medium"

    def test_xfo_deny(self):
        r = make_response(headers={"X-Frame-Options": "DENY"})
        result = check_clickjacking("https://example.com", r, parsed())
        assert result is None

    def test_csp_frame_ancestors(self):
        r = make_response(headers={"Content-Security-Policy": "frame-ancestors 'none'"})
        result = check_clickjacking("https://example.com", r, parsed())
        assert result is None


# ── Info Disclosure ───────────────────────────────────────────────────────────

class TestInfoDisclosure:
    def test_server_header_leaks(self):
        r = make_response(headers={"Server": "Apache/2.4.51 (Ubuntu)"})
        findings = check_info_disclosure("https://example.com", r, parsed())
        assert any("Server" in f["title"] for f in findings)

    def test_x_powered_by_leaks(self):
        r = make_response(headers={"X-Powered-By": "PHP/8.1.0"})
        findings = check_info_disclosure("https://example.com", r, parsed())
        assert any("X-Powered-By" in f["title"] for f in findings)

    def test_no_leaky_headers(self):
        r = make_response(headers={})
        findings = check_info_disclosure("https://example.com", r, parsed())
        assert findings == []


# ── CORS ──────────────────────────────────────────────────────────────────────

class TestCors:
    @patch("scanner.checks.requests.get")
    def test_wildcard_with_credentials(self, mock_get):
        mock_resp = make_response(headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        })
        mock_get.return_value = mock_resp
        result = check_cors("https://example.com", make_response(), parsed())
        assert result is not None
        assert result["severity"] == "high"

    @patch("scanner.checks.requests.get")
    def test_reflected_origin(self, mock_get):
        mock_resp = make_response(headers={
            "Access-Control-Allow-Origin": "https://evil.example.com",
        })
        mock_get.return_value = mock_resp
        result = check_cors("https://example.com", make_response(), parsed())
        assert result is not None
        assert result["severity"] == "medium"

    @patch("scanner.checks.requests.get")
    def test_safe_cors(self, mock_get):
        mock_resp = make_response(headers={
            "Access-Control-Allow-Origin": "https://trusted.com",
        })
        mock_get.return_value = mock_resp
        result = check_cors("https://example.com", make_response(), parsed())
        assert result is None


# ── CSRF ──────────────────────────────────────────────────────────────────────

class TestCsrf:
    def test_form_without_csrf(self):
        r = make_response(text='<html><body><form action="/submit"><input name="email"></form></body></html>')
        result = check_csrf_tokens("https://example.com", r, parsed())
        assert result is not None
        assert result["severity"] == "medium"

    def test_form_with_csrf(self):
        r = make_response(text='<form><input name="csrfmiddlewaretoken" value="abc123"></form>')
        result = check_csrf_tokens("https://example.com", r, parsed())
        assert result is None

    def test_no_form(self):
        r = make_response(text='<html><body><p>No forms here.</p></body></html>')
        result = check_csrf_tokens("https://example.com", r, parsed())
        assert result is None
