#!/usr/bin/env bash
# Walks through the three things tripwire does, end to end.
set -u
cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
LOCK="$WORK/tripwire.lock.json"
AUDIT="$WORK/audit.jsonl"
PY="${PYTHON:-python3}"

line() { printf '\n\033[1m%s\033[0m\n\n' "$1"; }

line "1. Scan a deliberately unsafe MCP server"
$PY -m mcp_tripwire.cli scan --lockfile "$LOCK" -- $PY examples/vulnerable_server.py

line "2. Approve the safe server, then watch the catalogue change under us"
$PY -m mcp_tripwire.cli pin --lockfile "$LOCK" --server demo -- $PY examples/safe_server.py
$PY -m mcp_tripwire.cli scan --lockfile "$LOCK" --server demo -- $PY examples/vulnerable_server.py \
  | grep -A3 -E 'PIN00[12]' || true

line "3. Proxy a call whose tool description is clean but whose output is poisoned"
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_ticket","arguments":{"ticket_id":"42"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_config","arguments":{}}}' \
  | $PY -m mcp_tripwire.cli run --mode enforce --lockfile "$WORK/empty.json" \
        --audit-log "$AUDIT" -- $PY examples/vulnerable_server.py

line "4. The audit log is hash chained, so edits are detectable"
$PY -m mcp_tripwire.cli verify "$AUDIT"
sed -i'' -e 's/"call_allowed"/"call_denied"/' "$AUDIT" 2>/dev/null || true
$PY -m mcp_tripwire.cli verify "$AUDIT" || true

rm -rf "$WORK"
