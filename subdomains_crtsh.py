#!/usr/bin/env python3
"""
subdomains_crtsh.py
- Query crt.sh for certificate entries and extract subdomains
- Usage: python3 subdomains_crtsh.py example.com
- Returns sorted unique list of hostnames (strips leading *.)
"""
import requests, logging, json, sys

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("crtsh")

def crtsh(domain, timeout=15):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent":"ReconTool/1.0"})
        r.raise_for_status()
        arr = r.json()
        subs = set()
        for e in arr:
            nv = e.get("name_value")
            if not nv:
                continue
            # name_value can be newline-separated hostnames
            for line in str(nv).splitlines():
                line = line.strip()
                if not line:
                    continue
                # remove wildcard prefix
                subs.add(line.lstrip("*."))
        return sorted(subs)
    except Exception as exc:
        logger.debug("crt.sh request failed: %s", exc)
        return []

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: subdomains_crtsh.py <domain>")
        raise SystemExit(1)
    domain = sys.argv[1]
    out = crtsh(domain)
    print(json.dumps(out, indent=2))
