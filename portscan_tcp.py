#!/usr/bin/env python3
"""
portscan_tcp.py
- scan(host, ports, threads=100, timeout=3) -> list of port result dicts
  each result: {port, open (bool), banner (str), scanned_at (iso)}
- CLI: python3 portscan_tcp.py host --ports 22 80 443
- Writes logs to portscan_log.txt via logging module
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket, requests, argparse, json, logging
from datetime import datetime, timezone

logging.basicConfig(filename="portscan_log.txt", level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
console = logging.StreamHandler(); console.setLevel(logging.INFO); logging.getLogger('').addHandler(console)
logger = logging.getLogger("portscan")

def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()

def http_head_banner(domain, port, scheme="http", timeout=4):
    url = f"{scheme}://{domain}"
    if port not in (80,443):
        url = f"{scheme}://{domain}:{port}"
    try:
        # prefer HEAD to be lightweight
        r = requests.head(url, timeout=timeout, allow_redirects=True, verify=False)
        # some servers don't respond to HEAD properly; fallback to GET
        if not r.headers or r.status_code == 405:
            r = requests.get(url, timeout=timeout, allow_redirects=True, verify=False)
        server = r.headers.get("Server")
        desc = f"{scheme.upper()} {r.status_code}"
        if server:
            desc += f" | Server: {server}"
        return desc
    except Exception as e:
        logger.debug("HTTP head failed %s:%s -> %s", domain, port, e)
        return None

def raw_tcp_banner(ip, port, timeout=2):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # send minimal data to elicit banner
            try:
                s.sendall(b"\\r\\n")
            except Exception:
                pass
            try:
                data = s.recv(2048)
                if data:
                    return data.decode(errors="ignore").strip()
            except Exception as e:
                logger.debug("recv failed for %s:%s -> %s", ip, port, e)
                return ""
    except Exception as e:
        logger.debug("raw connect failed %s:%s -> %s", ip, port, e)
        return None
    return ""

def probe(ip, domain, port, timeout=3):
    result = {"port": int(port), "open": False, "banner": "", "scanned_at": utc_now_iso()}
    try:
        # attempt to connect
        with socket.create_connection((ip, port), timeout=timeout) as s:
            result["open"] = True
            # HTTP special-case
            if port == 80:
                b = http_head_banner(domain, port, scheme="http", timeout=timeout)
                if b: result["banner"] = b; return result
            if port == 443:
                b = http_head_banner(domain, port, scheme="https", timeout=timeout)
                if b: result["banner"] = b; return result
            # generic banner read
            try:
                s.settimeout(2)
                try: s.sendall(b"\\r\\n")
                except: pass
                data = s.recv(2048)
                if data:
                    result["banner"] = data.decode(errors="ignore").strip()
            except Exception as e:
                logger.debug("post-connect read error %s:%s -> %s", ip, port, e)
    except Exception as e:
        # closed/unreachable
        result["open"] = False
        result["error"] = str(e)
        return result
    return result

def scan(host, ports, threads=100, timeout=3):
    # resolve host->ip
    try:
        resolved_ip = socket.gethostbyname(host)
    except Exception:
        resolved_ip = host
    logging.info("Scanning host=%s resolved_ip=%s ports=%s", host, resolved_ip, ports)
    results = []
    with ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as ex:
        futures = {ex.submit(probe, resolved_ip, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            try:
                r = fut.result()
                results.append(r)
                logger.info("port %s -> open=%s", r["port"], r.get("open"))
            except Exception as e:
                logger.error("scan task error: %s", e)
    # sort by port number
    return sorted(results, key=lambda x: x["port"])

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Simple TCP port scanner with banner grab")
    p.add_argument("host", help="host or domain to scan")
    p.add_argument("--ports", nargs="+", type=int, help="ports to scan (space separated)")
    p.add_argument("-t","--threads", type=int, default=100, help="max parallel threads")
    p.add_argument("--timeout", type=int, default=3, help="connect timeout seconds")
    args = p.parse_args()
    ports = args.ports or [21,22,25,53,80,110,143,443,3306,3389,8080]
    out = scan(args.host, ports, threads=args.threads, timeout=args.timeout)
    print(json.dumps(out, indent=2))
