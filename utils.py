# utils.py
import time
import requests
from urllib.parse import urljoin

DEFAULT_HEADERS = {
    "User-Agent": "WebVulnScanner/1.0 (+https://example.com)"
}

def make_session():
    s = requests.Session()
    s.headers.update(DEFAULT_HEADERS)
    return s

def safe_get(url, session=None, **kwargs):
    s = session or requests
    try:
        r = s.get(url, timeout=10, **kwargs)
        return r
    except requests.RequestException as e:
        print(f"[!] GET error for {url}: {e}")
        return None

def safe_post(url, data=None, session=None, **kwargs):
    s = session or requests
    try:
        r = s.post(url, data=data, timeout=10, **kwargs)
        return r
    except requests.RequestException as e:
        print(f"[!] POST error for {url}: {e}")
        return None

def join_url(base, link):
    return urljoin(base, link)

def rate_limit_sleep(delay=0.3):
    time.sleep(delay)
