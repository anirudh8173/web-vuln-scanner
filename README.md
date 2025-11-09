# WebVulnScanner

A lightweight Python web vulnerability scanner that crawls web pages, detects forms, injects common SQLi/XSS payloads, and reports potential vulnerabilities.

## 🚀 Features
- Authenticated and unauthenticated scanning
- SQLi and XSS test payloads
- Crawling with BeautifulSoup
- CSV/HTML reporting
- Verbose mode for debugging
- Testable on DVWA or included Flask test app

## 🧰 Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
