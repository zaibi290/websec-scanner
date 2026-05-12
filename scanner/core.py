import requests
import time
from urllib.parse import urlparse, urljoin, urlencode
from .checks import (
    check_security_headers,
    check_ssl_tls,
    check_xss_reflection,
    check_sql_injection,
    check_open_redirect,
    check_clickjacking,
    check_sensitive_files,
    check_cors,
    check_csrf_tokens,
    check_info_disclosure,
)

TIMEOUT = 10
HEADERS = {
    "User-Agent": "WebSecScanner/1.0 (Educational Security Tool)"
}

def run_scan(url: str, scan_id: str) -> dict:
    start_time = time.time()
    parsed = urlparse(url)

    if not parsed.scheme or not parsed.netloc:
        return {"error": "Invalid URL format"}

    try:
        response = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True, verify=True)
    except requests.exceptions.SSLError:
        try:
            response = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True, verify=False)
        except Exception as e:
            return {"error": f"Could not reach target: {str(e)}"}
    except Exception as e:
        return {"error": f"Could not reach target: {str(e)}"}

    findings = []

    checks = [
        check_security_headers,
        check_ssl_tls,
        check_clickjacking,
        check_cors,
        check_info_disclosure,
        check_sensitive_files,
        check_xss_reflection,
        check_sql_injection,
        check_open_redirect,
        check_csrf_tokens,
    ]

    for check in checks:
        try:
            result = check(url, response, parsed)
            if result:
                if isinstance(result, list):
                    findings.extend(result)
                else:
                    findings.append(result)
        except Exception as e:
            findings.append({
                "check": "Error",
                "severity": "info",
                "title": f"Check failed: {check.__name__}",
                "description": str(e),
            })

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: severity_order.get(x.get("severity", "info"), 4))

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1

    score = compute_score(counts)

    return {
        "scan_id": scan_id,
        "url": url,
        "status_code": response.status_code,
        "final_url": response.url,
        "duration": round(time.time() - start_time, 2),
        "findings": findings,
        "summary": counts,
        "score": score,
        "grade": score_to_grade(score),
    }

def compute_score(counts: dict) -> int:
    score = 100
    score -= counts.get("critical", 0) * 30
    score -= counts.get("high", 0) * 15
    score -= counts.get("medium", 0) * 7
    score -= counts.get("low", 0) * 3
    return max(0, score)

def score_to_grade(score: int) -> str:
    if score >= 90: return "A"
    if score >= 75: return "B"
    if score >= 60: return "C"
    if score >= 40: return "D"
    return "F"
