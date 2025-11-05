#!/usr/bin/env python3
# whois_lookup.py
# Tries python-whois first, falls back to system `whois`.
import subprocess
import logging
import json

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("whois_lookup")

def whois_python(domain):
    try:
        import whois as pywhois
        w = pywhois.whois(domain)
        # Convert to simple serializable dict of strings
        return {k: (str(v) if v is not None else "") for k, v in dict(w).items()}
    except Exception as e:
        logger.debug("python-whois failed: %s", e)
        return None

def whois_system(domain):
    try:
        p = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=25)
        return p.stdout.strip()
    except Exception as e:
        logger.debug("system whois failed: %s", e)
        return None

def lookup(domain):
    """
    Return dict if python-whois works, otherwise return {'raw': text} or {'error':...}
    """
    result = whois_python(domain)
    if result:
        return result
    raw = whois_system(domain)
    if raw:
        return {"raw": raw}
    return {"error": "whois lookup failed"}

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: whois_lookup.py <domain>")
        raise SystemExit(1)
    out = lookup(sys.argv[1])
    print(json.dumps(out, indent=2, ensure_ascii=False))
