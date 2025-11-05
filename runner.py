#!/usr/bin/env python3
"""
runner.py - orchestrator for recon_final
Usage:
  python3 runner.py target --ports 80 443
  ./show_all.sh target 80 443
"""
import argparse, json, logging, asyncio, datetime, subprocess, shutil
# local modules (must exist in this folder)
from whois_lookup import lookup as whois_lookup
from dns_enum import enum_all as dns_enum
from subdomains_crtsh import crtsh as crtsh_enum
from webinfo import fetch as webinfo_fetch
from detect_tech import detect as detect_tech
from portscan_tcp import scan as port_scan
from report_generator import write_txt, write_html

# logging to file + console
logging.basicConfig(filename='scan_log.txt', level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
console = logging.StreamHandler(); console.setLevel(logging.INFO)
formatter = logging.Formatter('%(levelname)s: %(message)s'); console.setFormatter(formatter)
logging.getLogger('').addHandler(console)

def run_nmap(target, ports):
    if not shutil.which('nmap'):
        logging.warning('nmap not found on PATH')
        return {}
    ports_str = ','.join(str(p) for p in ports) if ports else None
    cmd = ['nmap','-sV','-Pn','-p', ports_str, target] if ports_str else ['nmap','-sV','-Pn', target]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=300)
        return {'nmap_raw': out}
    except Exception as e:
        logging.error('nmap failed: %s', e)
        return {'nmap_error': str(e)}

def gather(target, ports=None, use_nmap=False, verbose=False):
    start = datetime.datetime.utcnow().isoformat()+'Z'
    logging.info("Scan start for %s", target)
    data = {'scan_started': start}
    # WHOIS
    try:
        data['whois'] = whois_lookup(target)
    except Exception as e:
        data['whois_error'] = str(e); logging.error("whois failed: %s", e)
    # DNS
    try:
        data['dns'] = dns_enum(target)
    except Exception as e:
        data['dns_error'] = str(e); logging.error("dns failed: %s", e)
    # Subdomains
    try:
        data['subdomains'] = crtsh_enum(target)
    except Exception as e:
        data['subdomains_error'] = str(e); logging.error("crt.sh failed: %s", e)
    # Web info
    try:
        data['webinfo'] = webinfo_fetch(target)
    except Exception as e:
        data['webinfo_error'] = str(e); logging.error("webinfo failed: %s", e)
    # Tech heuristics (async)
    try:
        data['tech_raw'] = asyncio.run(detect_tech(target))
    except Exception as e:
        data['tech_error'] = str(e); logging.debug("detect_tech failed: %s", e)
    # choose host (resolved IP) for port scan
    ips = data.get('dns',{}).get('resolved_ips') or []
    host = ips[0] if ips else target
    try:
        data['ports'] = port_scan(host, ports or [21,22,25,53,80,110,143,443,3306,3389,8080])
    except Exception as e:
        data['ports_error'] = str(e); logging.error("portscan failed: %s", e)
    # optional nmap
    if use_nmap:
        data['nmap'] = run_nmap(host, ports or [])
    data['scan_finished'] = datetime.datetime.utcnow().isoformat()+'Z'
    # duration
    try:
        s = datetime.datetime.fromisoformat(start.replace('Z',''))
        e = datetime.datetime.fromisoformat(data['scan_finished'].replace('Z',''))
        data['scan_duration'] = str(e-s)
    except Exception:
        data['scan_duration'] = None
    logging.info("Scan finished for %s", target)
    return data

if __name__=='__main__':
    p = argparse.ArgumentParser(description="ReconFinal - modular recon tool")
    p.add_argument("target", help="domain or host to scan")
    p.add_argument("--ports", nargs="+", type=int, help="list of ports to scan")
    p.add_argument("--nmap", action="store_true", help="run nmap -sV and include output (requires nmap installed)")
    p.add_argument("-v","--verbose", action="store_true", help="verbose logging to console")
    args = p.parse_args()
    if args.verbose:
        logging.getLogger('').setLevel(logging.DEBUG)
    collected = gather(args.target, ports=args.ports, use_nmap=args.nmap, verbose=args.verbose)
    fname = f"collected_{args.target}.json"
    with open(fname,'w',encoding='utf-8') as fh:
        json.dump(collected, fh, indent=2)
    logging.info("Saved data to %s", fname)
    # write reports (report_generator must exist)
    try:
        write_txt(f"report_{args.target}.txt", args.target, collected)
        write_html(f"report_{args.target}.html", args.target, collected)
    except Exception as e:
        logging.error("report generation failed: %s", e)
    print("Saved data to", fname)
    print("Reports generated.")
