#!/usr/bin/env python3
"""
dns_enum.py
- Query DNS record types: A, AAAA, MX, NS, TXT
- Return resolved_ips using socket.gethostbyname_ex
- Simple CLI: python3 dns_enum.py example.com
"""
import dns.resolver
import socket
import logging
import json

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("dns_enum")

def query(domain, rtype):
    try:
        answers = dns.resolver.resolve(domain, rtype, lifetime=5)
        # return unique sorted strings
        return sorted({str(r).strip() for r in answers})
    except Exception as e:
        logger.debug("DNS %s lookup failed: %s", rtype, e)
        return []

def resolved_ips(domain):
    try:
        return socket.gethostbyname_ex(domain)[2]
    except Exception as e:
        logger.debug("IP resolution failed: %s", e)
        return []

def enum_all(domain):
    out = {}
    for r in ("A","AAAA","MX","NS","TXT"):
        out[r] = query(domain, r)
    out["resolved_ips"] = resolved_ips(domain)
    return out

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: dns_enum.py <domain>")
        raise SystemExit(1)
    d = enum_all(sys.argv[1])
    print(json.dumps(d, indent=2, ensure_ascii=False))
