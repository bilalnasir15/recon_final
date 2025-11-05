#!/usr/bin/env bash
set -euo pipefail
if [ -z "${1:-}" ]; then echo "Usage: $0 <target> [ports...]"; exit 1; fi
TARGET="$1"; shift || true
PORTS=("$@")
# activate venv if present
if [ -f ".venv/bin/activate" ]; then
  source .venv/bin/activate
fi
CMD=(python3 runner.py "$TARGET")
if [ "${#PORTS[@]}" -gt 0 ]; then CMD+=(--ports "${PORTS[@]}"); fi
echo "Running: ${CMD[*]}"
"${CMD[@]}"

COL="collected_${TARGET}.json"
if [ ! -f "$COL" ]; then
  echo "Error: expected output $COL not found"
  exit 2
fi

# Use jq & python for pretty parts but keep shell variables outside python
echo "== SUMMARY =="
jq '.scan_started, .scan_finished, .scan_duration' "$COL"

echo
echo "== WHOIS (partial) =="
jq '.whois' "$COL" | sed -n '1,40p'

echo
echo "== DNS =="
jq '.dns' "$COL"

echo
echo "== SUBDOMAINS (first 200) =="
jq -r '.subdomains[]?' "$COL" | sed -n '1,200p'

echo
echo "== WEBINFO =="
jq '.webinfo' "$COL"

echo
echo "== PORTS =="
jq '.ports' "$COL"

echo
echo "Text report: report_${TARGET}.txt"
echo "HTML report: report_${TARGET}.html"
