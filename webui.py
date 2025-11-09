# webui.py
from flask import Flask, request, render_template_string, send_from_directory
import os, time
from utils import make_session
from crawler import crawl
from injector import run_injections
from reporter import save_csv, save_html

app = Flask(__name__)

TEMPLATE = '''
<!doctype html>
<title>WebVulnScanner</title>
<h1>WebVulnScanner</h1>
<form method="post">
  Target URL: <input name="target" size="60" placeholder="https://example.com"><br>
  Max pages: <input name="max_pages" value="30" size="4"><br>
  Login? <input type="checkbox" name="login"><br>
  Verbose? <input type="checkbox" name="verbose"><br>
  <input type="submit" value="Scan">
</form>
{% if report %}
<hr>
<h2>Report</h2>
<a href="/reports/{{ report_csv }}">Download CSV</a> |
<a href="/reports/{{ report_html }}">View HTML</a>
{% endif %}
'''

@app.route('/', methods=['GET', 'POST'])
def index():
    report = False
    report_csv = report_html = None
    if request.method == 'POST':
        target = request.form.get('target')
        max_pages = int(request.form.get('max_pages') or 30)
        login = True if request.form.get('login') else False
        verbose = True if request.form.get('verbose') else False
        ts = int(time.time()*1000)
        csv_out = f"reports/report_{ts}.csv"
        html_out = f"reports/report_{ts}.html"
        os.makedirs('reports', exist_ok=True)
        session = make_session()
        if login:
            # attempt default DVWA login
            from scanner import simple_login
            simple_login(session, target, verbose=verbose)
        pages, forms = crawl(target, max_pages=max_pages, session=session, verbose=verbose)
        results = run_injections(pages, forms, session=session, verbose=verbose)
        save_csv(results, csv_out)
        save_html(results, html_out)
        report = True
        report_csv = os.path.basename(csv_out)
        report_html = os.path.basename(html_out)
    return render_template_string(TEMPLATE, report=report, report_csv=report_csv, report_html=report_html)

@app.route('/reports/<path:filename>')
def reports(filename):
    return send_from_directory('reports', filename)

if __name__ == '__main__':
    os.makedirs('reports', exist_ok=True)
    app.run(debug=True)
