# crawler.py
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from utils import safe_get, join_url, rate_limit_sleep, make_session

def same_domain(base, url):
    try:
        return urlparse(base).netloc == urlparse(url).netloc
    except Exception:
        return False

def extract_links_and_forms(base_url, html):
    soup = BeautifulSoup(html, "lxml")
    links = set()
    forms = []

    # anchors
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        full = join_url(base_url, href)
        links.add(full)

    # forms
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        method = (form.get("method") or "get").lower()
        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if name:
                inputs.append({
                    "name": name,
                    "type": inp.get("type"),
                    "value": inp.get("value", "")
                })
        forms.append({
            "action": join_url(base_url, action),
            "method": method,
            "inputs": inputs
        })

    return links, forms

def crawl(start_url, max_pages=100, delay=0.3, session=None, verbose=False):
    session = session or make_session()
    visited = set()
    to_visit = [start_url]
    found_forms = []

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop(0)
        if url in visited:
            continue
        if verbose:
            print(f"[crawl] GET {url}")
        r = safe_get(url, session=session)
        if r is None:
            continue
        visited.add(url)
        links, forms = extract_links_and_forms(url, r.text)
        for link in links:
            if same_domain(start_url, link) and link not in visited and link not in to_visit:
                to_visit.append(link)
        found_forms.extend(forms)
        rate_limit_sleep(delay)
    return list(visited), found_forms
