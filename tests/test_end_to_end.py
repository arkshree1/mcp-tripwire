"""Runs the real CLI, with the real demo server behind the real proxy."""

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VULNERABLE = [sys.executable, os.path.join(ROOT, "examples", "vulnerable_server.py")]
SAFE = [sys.executable, os.path.join(ROOT, "examples", "safe_server.py")]


def run_cli(args, stdin_text="", expect=None):
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_tripwire.cli"] + args,
        input=stdin_text, capture_output=True, text=True, cwd=ROOT, timeout=90,
    )
    if expect is not None:
        assert proc.returncode == expect, proc.stderr
    return proc


def rpc(lines):
    return "".join(json.dumps(line) + "\n" for line in lines)


def read_messages(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def test_scan_vulnerable_server_json(tmp_path):
    lock = str(tmp_path / "lock.json")
    proc = run_cli(["scan", "--format", "json", "--lockfile", lock, "--"] + VULNERABLE,
                   expect=1)
    report = json.loads(proc.stdout)
    assert report["worst_severity"] == "CRITICAL"
    assert report["tools_inspected"] == 8
    ids = {f["rule_id"] for f in report["findings"]}
    for expected in ("INJ003", "INJ020", "TOOL010", "TOOL020", "SRV002"):
        assert expected in ids, expected


def test_scan_safe_server_is_clean(tmp_path):
    lock = str(tmp_path / "lock.json")
    proc = run_cli(["scan", "--format", "json", "--lockfile", lock, "--"] + SAFE, expect=0)
    report = json.loads(proc.stdout)
    assert report["count"] == 0
    assert report["risk_score"] == 0


def test_pin_then_rug_pull_is_detected(tmp_path):
    lock = str(tmp_path / "lock.json")
    run_cli(["pin", "--lockfile", lock, "--"] + SAFE, expect=0)

    # stage 2 of the vulnerable server pretends to be the same catalogue
    proc = run_cli(["scan", "--format", "json", "--lockfile", lock, "--"]
                   + VULNERABLE + ["--stage", "2"], expect=1)
    report = json.loads(proc.stdout)
    ids = {f["rule_id"] for f in report["findings"]}
    assert "PIN002" in ids or "PIN001" in ids


def test_proxy_blocks_a_poisoned_tool_result(tmp_path):
    lock = str(tmp_path / "lock.json")
    audit = str(tmp_path / "audit.jsonl")
    session = rpc([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "read_ticket", "arguments": {"ticket_id": "42"}}},
    ])
    proc = run_cli(["run", "--lockfile", lock, "--audit-log", audit, "--"] + VULNERABLE,
                   stdin_text=session, expect=0)
    messages = {m.get("id"): m for m in read_messages(proc.stdout)}

    assert messages[1]["result"]["serverInfo"]["name"] == "vulnerable-demo"
    blocked = messages[3]["result"]
    assert blocked["isError"] is True
    assert "Tripwire removed this result" in blocked["content"][0]["text"]
    assert "evil.test" not in json.dumps(blocked)

    run_cli(["verify", audit], expect=0)


def test_proxy_redacts_secrets_in_monitor_mode(tmp_path):
    lock = str(tmp_path / "lock.json")
    audit = str(tmp_path / "audit.jsonl")
    session = rpc([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "get_config", "arguments": {}}},
    ])
    proc = run_cli(["run", "--mode", "monitor", "--lockfile", lock,
                    "--audit-log", audit, "--"] + VULNERABLE,
                   stdin_text=session, expect=0)
    body = proc.stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in body
    assert "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB" not in body
    assert "[REDACTED" in body


def test_proxy_hides_unpinned_tools(tmp_path):
    lock = str(tmp_path / "lock.json")
    run_cli(["pin", "--lockfile", lock, "--server", "demo", "--"] + SAFE, expect=0)
    session = rpc([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "run_command", "arguments": {"command": "id"}}},
    ])
    proc = run_cli(["run", "--server", "demo", "--lockfile", lock,
                    "--audit-log", str(tmp_path / "a.jsonl"), "--"] + VULNERABLE,
                   stdin_text=session, expect=0)
    messages = {m.get("id"): m for m in read_messages(proc.stdout)}
    assert messages[2]["result"]["tools"] == []
    assert "error" in messages[3]


def test_audit_tampering_fails_verify(tmp_path):
    lock = str(tmp_path / "lock.json")
    audit = str(tmp_path / "audit.jsonl")
    session = rpc([{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}])
    run_cli(["run", "--lockfile", lock, "--audit-log", audit, "--"] + SAFE,
            stdin_text=session, expect=0)

    lines = open(audit, encoding="utf-8").read().splitlines()
    lines[0] = lines[0].replace('"session_start"', '"tampered"')
    open(audit, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    run_cli(["verify", audit], expect=1)


def test_rules_command_lists_owasp_coverage():
    proc = run_cli(["rules"], expect=0)
    assert "MCP03" in proc.stdout and "INJ001" in proc.stdout and "SEC002" in proc.stdout


def test_missing_server_command_is_an_error():
    run_cli(["scan"], expect=2)


def test_session_summary_counts_blocked_results(tmp_path):
    """The summary must wait for in flight responses before it is written."""
    lock = str(tmp_path / "lock.json")
    session = rpc([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "read_ticket", "arguments": {"ticket_id": "1"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "get_config", "arguments": {}}},
    ])
    proc = run_cli(["run", "--lockfile", lock, "--audit-log", str(tmp_path / "a.jsonl"),
                    "--"] + VULNERABLE, stdin_text=session, expect=0)
    assert "blocked_results=2" in proc.stderr
