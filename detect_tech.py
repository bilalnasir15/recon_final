#!/usr/bin/env python3
"""
detect_tech.py
- Async heuristics to detect Server/X-Powered-By headers and WordPress paths
- Exposes: async def detect(domain) -> dict
"""
import asyncio, aiohttp, logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("detect_tech")

async def fetch(session, url):
    try:
        async with session.head(url, allow_redirects=True, timeout=8) as r:
            return r.status, dict(r.headers)
    except Exception:
        try:
            async with session.get(url, allow_redirects=True, timeout=8) as r:
                return r.status, dict(r.headers)
        except Exception as e:
            logger.debug("fetch failed %s: %s", url, e)
            return None, {}

async def check_wp(session, base):
    paths = ["/wp-login.php", "/wp-admin/", "/readme.html"]
    found = []
    for p in paths:
        try:
            async with session.get(base.rstrip("/") + p, allow_redirects=False, timeout=5) as r:
                if r.status in (200,302,401,403):
                    found.append(p)
        except Exception:
            pass
    return found

async def detect(domain):
    base = f"http://{domain}"
    async with aiohttp.ClientSession() as session:
        status, headers = await fetch(session, base)
        heuristics = []
        if headers.get("Server"):
            heuristics.append(("Server", headers.get("Server")))
        if headers.get("X-Powered-By"):
            heuristics.append(("X-Powered-By", headers.get("X-Powered-By")))
        wp_paths = await check_wp(session, base)
        return {"status": status, "headers": headers, "wp_paths": wp_paths, "heuristics": heuristics}

if __name__ == "__main__":
    import sys, json, asyncio
    if len(sys.argv) < 2:
        print("Usage: detect_tech.py <domain>")
        raise SystemExit(1)
    out = asyncio.run(detect(sys.argv[1]))
    print(json.dumps(out, indent=2))
