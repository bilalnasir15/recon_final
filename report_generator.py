#!/usr/bin/env python3
"""
report_generator.py
- write_txt(path, target, data)
- write_html(path, target, data)
Creates human-readable text and simple HTML reports from the collected JSON.
"""
import json
from tabulate import tabulate
from datetime import datetime

def _to_str(obj):
    if obj is None: return ""
    if isinstance(obj, str): return obj
    try:
        return json.dumps(obj, indent=2, ensure_ascii=False)
    except Exception:
        return str(obj)

def write_txt(path, target, data):
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"Recon Report for {target}\nGenerated: {datetime.utcnow().isoformat()}Z\n\n")
        f.write("=== WHOIS ===\n")
        f.write(_to_str(data.get("whois","")) + "\n\n")
        f.write("=== DNS ===\n")
        f.write(_to_str(data.get("dns","")) + "\n\n")
        f.write("=== SUBDOMAINS ===\n")
        subs = data.get("subdomains", [])
        if isinstance(subs, list) and subs:
            for s in subs[:500]:
                f.write(f"- {s}\n")
        else:
            f.write(_to_str(subs) + "\n")
        f.write("\n=== WEBINFO ===\n")
        wi = data.get("webinfo", {})
        rows = []
        for e in wi.get("entries", []):
            rows.append([
                e.get("url",""),
                e.get("status",""),
                (e.get("title") or "")[:80],
                e.get("server",""),
                e.get("content_type",""),
                f"{e.get('elapsed_ms','?')} ms"
            ])
        if rows:
            f.write(tabulate(rows, headers=["URL","Status","Title","Server","Type","Latency"], tablefmt="grid") + "\n\n")
        else:
            f.write(_to_str(wi) + "\n\n")
        f.write("=== PORTS ===\n")
        ports = data.get("ports", [])
        prow = []
        for p in ports:
            prow.append([p.get("port"), "open" if p.get("open") else "closed", (p.get("banner") or "")[:140], p.get("scanned_at")])
        if prow:
            f.write(tabulate(prow, headers=["Port","State","Banner (snip)","Scanned At"], tablefmt="grid") + "\n\n")
        else:
            f.write(_to_str(ports) + "\n\n")

def write_html(path, target, data):
    html = []
    html.append("<!doctype html><html><head><meta charset='utf-8'><title>Recon Report</title></head><body>")
    html.append(f"<h1>Recon Report for {target}</h1>")
    html.append(f"<p>Generated: {datetime.utcnow().isoformat()}Z</p>")
    html.append("<h2>WHOIS</h2><pre>{}</pre>".format(_to_str(data.get("whois",""))))
    html.append("<h2>DNS</h2><pre>{}</pre>".format(_to_str(data.get("dns",""))))
    html.append("<h2>Subdomains</h2><pre>{}</pre>".format(_to_str(data.get("subdomains",""))))
    html.append("<h2>Webinfo</h2>")
    html.append("<table border='1' cellpadding='4' cellspacing='0'><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th><th>Type</th><th>Latency</th></tr>")
    for e in data.get('webinfo',{}).get('entries',[]):
        html.append("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} ms</td></tr>".format(
            e.get('url',''), e.get('status',''), (e.get('title') or '')[:200], e.get('server',''), e.get('content_type',''), e.get('elapsed_ms','?')
        ))
    html.append("</table>")
    html.append("<h2>Ports</h2>")
    html.append("<table border='1' cellpadding='4' cellspacing='0'><tr><th>Port</th><th>State</th><th>Banner (snip)</th><th>Scanned At</th></tr>")
    for p in data.get('ports',[]):
        html.append("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            p.get('port'), ('open' if p.get('open') else 'closed'), (p.get('banner') or '')[:400], p.get('scanned_at','')
        ))
    html.append("</table>")
    html.append("</body></html>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(html))
