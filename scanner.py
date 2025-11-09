# scanner.py
import argparse
import os
from utils import make_session
from crawler import crawl
from injector import run_injections
from reporter import save_csv, save_html

def simple_login(session, base, login_path="/login.php", username="admin", password="password", username_field="username", password_field="password", submit_field=None, verbose=False):
    """
    Basic form login helper for sites like DVWA. Attempts to GET login page then POST credentials.
    Adjust parameters for the target app.
    """
    from urllib.parse import urljoin
    login_url = urljoin(base, login_path)
    if verbose:
        print(f"[login] GET {login_url}")
    try:
        r = session.get(login_url, timeout=10)
    except Exception as e:
        if verbose:
            print("[!] login GET failed:", e)
        return False
    payload = {username_field: username, password_field: password}
    if submit_field:
        payload[submit_field] = "Login"
    if verbose:
        print(f"[login] POST {login_url} payload={payload}")
    try:
        r2 = session.post(login_url, data=payload, timeout=10, allow_redirects=True)
    except Exception as e:
        if verbose:
            print("[!] login POST failed:", e)
        return False
    text = (r2.text or "").lower()
    if "logout" in text or "dvwa" in text or r2.status_code in (200,302):
        if verbose:
            print("[login] Looks like login succeeded")
        return True
    if verbose:
        print("[login] Login may have failed (check credentials or form fields)")
    return False

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Base URL to scan (include scheme)")
    parser.add_argument("--max-pages", type=int, default=50)
    parser.add_argument("--output", default="reports/report.csv")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--login", action="store_true", help="Attempt a default DVWA-style login (admin/password at /login.php)")
    args = parser.parse_args()

    base = args.target.rstrip("/")
    session = make_session()

    if args.login:
        ok = simple_login(session, base, verbose=args.verbose)
        if not ok and args.verbose:
            print("[!] login attempt failed / may not be required; continuing unauthenticated")

    if args.verbose:
        print(f"[+] Crawling {base} (max {args.max_pages} pages)")
    pages, forms = crawl(base, max_pages=args.max_pages, session=session, verbose=args.verbose)
    if args.verbose:
        print(f"[+] Found {len(pages)} pages and {len(forms)} forms")

    if args.verbose:
        print("[+] Running injections (improved detection)")
    results = run_injections(pages, forms, session=session, verbose=args.verbose)
    if args.verbose:
        print(f"[+] Found {len(results)} potential issues")

    csv_out = args.output
    html_out = csv_out.replace(".csv", ".html")
    save_csv(results, csv_out)
    save_html(results, html_out)
    print(f"[+] Reports written to {csv_out} and {html_out}")

if __name__ == "__main__":
    main()
