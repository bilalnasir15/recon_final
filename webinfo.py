#!/usr/bin/env python3
"""
webinfo.py
- fetch(target, verify=False) -> returns dict with entries for https and http
- entries include: url, timestamp, status, title, headers, server, x_powered_by,
  content_type, elapsed_ms, tech_hints, tls (basic cert summary) or error
- CLI: python3 webinfo.py domain
"""
import requests, datetime, ssl, socket, logging, json
from bs4 import BeautifulSoup

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("webinfo")
# comments: we disable warnings for verify=False by default; you can enable verify=True
requests.packages.urllib3.disable_warnings()

def _get_title(text):
    try:
        soup = BeautifulSoup(text, "html.parser")
        return soup.title.string.strip() if soup.title and soup.title.string else "N/A"
    except Exception:
        return "N/A"

def _cert_info(host, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                # normalize useful fields
                return {
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "notBefore": cert.get("notBefore"),
                    "notAfter": cert.get("notAfter"),
                    "subjectAltName": cert.get("subjectAltName", [])
                }
    except Exception as e:
        logger.debug("cert info failed for %s:%s -> %s", host, port, e)
        return {}

def fetch(target, verify=False, timeout=8, user_agent="ReconTool/1.0"):
    results = {"target": target, "timestamp": datetime.datetime.utcnow().isoformat()+"Z", "entries": []}
    headers = {"User-Agent": user_agent}
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        entry = {"url": url, "timestamp": datetime.datetime.utcnow().isoformat()+"Z"}
        try:
            r = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, verify=verify)
            entry["status"] = r.status_code
            entry["title"] = _get_title(r.text or "")
            entry["headers"] = dict(r.headers)
            entry["server"] = r.headers.get("Server", "")
            entry["x_powered_by"] = r.headers.get("X-Powered-By", "")
            entry["content_type"] = r.headers.get("Content-Type", "")
            entry["elapsed_ms"] = int(r.elapsed.total_seconds()*1000) if getattr(r, "elapsed", None) else None
            body = r.text or ""
            hints = []
            if "wp-content" in body or "/wp-admin" in body: hints.append("WordPress")
            if "Drupal.settings" in body: hints.append("Drupal")
            if "Shopify.theme" in body: hints.append("Shopify")
            # header heuristics
            if r.headers.get("X-Powered-By"): hints.append("X-Powered-By:"+r.headers.get("X-Powered-By"))
            if r.headers.get("Server"): hints.append("Server:"+r.headers.get("Server"))
            entry["tech_hints"] = hints
            # TLS info only for https
            if scheme == "https":
                try:
                    host = r.url.split("://",1)[1].split("/",1)[0].split(":")[0]
                    entry["tls"] = _cert_info(host)
                except Exception:
                    entry["tls"] = {}
            results["entries"].append(entry)
        except Exception as e:
            entry["error"] = str(e)
            results["entries"].append(entry)
    return results

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python3 webinfo.py <domain> [--verify]")
        raise SystemExit(1)
    verify_flag = ("--verify" in sys.argv)
    out = fetch(sys.argv[1], verify=verify_flag)
    print(json.dumps(out, indent=2, ensure_ascii=False))
