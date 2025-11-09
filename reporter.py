# reporter.py
import csv
import os
from datetime import datetime
import pandas as pd

def save_csv(results, filename):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    if not results:
        # create an empty CSV with headers
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["time","type","url_or_action","param","payload","status"])
        return
    # unify keys for CSV
    rows = []
    for r in results:
        row = {}
        row["time"] = datetime.utcnow().isoformat()
        row["type"] = r.get("type","")
        row["url_or_action"] = r.get("url") or r.get("action") or ""
        row["param"] = r.get("param","")
        row["payload"] = r.get("payload","")
        row["status"] = r.get("status","")
        rows.append(row)
    fieldnames = ["time","type","url_or_action","param","payload","status","vulnerable"]
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

def save_html(results, filename):
    os.makedirs(os.path.dirname(filename), exist_ok=True)
    try:
        df = pd.DataFrame(results)
        df.to_html(filename, index=False, escape=False)
    except Exception:
        # minimal HTML fallback
        html = "<html><body><h2>Findings</h2><pre>{}</pre></body></html>".format(str(results))
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)
