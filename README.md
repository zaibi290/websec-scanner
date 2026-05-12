# 🔍 WebSec Scanner

A passive web security analysis tool built with Python (Flask) and vanilla JS. Designed as an educational portfolio project for cybersecurity students.

![Python](https://img.shields.io/badge/python-3.10+-blue)
![Flask](https://img.shields.io/badge/flask-3.0-green)
![License](https://img.shields.io/badge/license-MIT-purple)

---

## ⚠️ Legal Disclaimer

> Only scan hosts you **own** or have **explicit written permission** to test.
> Unauthorised scanning may violate computer misuse laws (UK Computer Misuse Act 1990, US CFAA, etc.).
> This tool is for **educational and authorised testing purposes only**.

---

## Features

| Check | Description |
|---|---|
| **Security Headers** | Detects missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **SSL/TLS** | Checks for HTTPS usage, outdated TLS versions, invalid certificates |
| **XSS Reflection** | Tests if basic payloads are reflected unsanitised |
| **SQL Injection** | Sends metacharacters and looks for database error leakage |
| **Open Redirect** | Tests common redirect parameters for unvalidated redirects |
| **Clickjacking** | Checks X-Frame-Options and CSP frame-ancestors |
| **Sensitive Files** | Probes for `.git/config`, `.env`, `phpinfo.php`, backups, etc. |
| **CORS Misconfiguration** | Tests for wildcard ACAO with credentials, reflected origins |
| **CSRF** | Detects forms lacking CSRF token fields |
| **Info Disclosure** | Flags Server, X-Powered-By, and other leaky headers |

Results are scored 0–100 and graded A–F.

---

## Tech Stack

- **Backend:** Python 3.10+, Flask 3, Requests
- **Frontend:** Vanilla JS, CSS custom properties, JetBrains Mono + Syne fonts
- **Tests:** pytest + unittest.mock

---

## Quick Start

### 1. Clone the repo

```bash
git clone https://github.com/YOUR_USERNAME/websec-scanner.git
cd websec-scanner
```

### 2. Create a virtual environment

```bash
python -m venv venv
source venv/bin/activate      # macOS/Linux
venv\Scripts\activate         # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the app

```bash
python app.py
```

Open [http://localhost:5000](http://localhost:5000) in your browser.

---

## Running Tests

```bash
pytest tests/ -v
```

---

## Project Structure

```
websec-scanner/
├── app.py                  # Flask entry point
├── requirements.txt
├── README.md
├── scanner/
│   ├── __init__.py
│   ├── core.py             # Scan orchestration + scoring
│   └── checks.py           # All 10 security check functions
├── templates/
│   └── index.html          # Single-page frontend
└── tests/
    └── test_checks.py      # Unit tests
```

---

## How It Works

1. User submits a URL via the web UI
2. Flask receives it at `/api/scan`
3. The scanner makes HTTP requests to the target using the `requests` library
4. Each check function analyses the response headers, body, and behaviour
5. Findings are aggregated, scored, and returned as JSON
6. The frontend renders results with severity-coded findings

---

## Extending the Scanner

Add a new check in `scanner/checks.py`:

```python
def check_my_new_thing(url, response, parsed):
    # your logic here
    if something_bad:
        return {
            "check": "My Check",
            "severity": "medium",   # critical | high | medium | low | info
            "title": "Short title",
            "description": "What was found and why it matters.",
            "remediation": "How to fix it.",
        }
    return None
```

Then import and add it to the `checks` list in `scanner/core.py`. That's it.

---

## Ideas for Further Development

- [ ] PDF report export
- [ ] Scan history (SQLite)
- [ ] Rate limiting & job queue (Celery + Redis)
- [ ] Port scanning integration (python-nmap)
- [ ] Subdomain enumeration
- [ ] Authentication header testing
- [ ] Docker containerisation

---

## License

MIT — see `LICENSE` for details.
