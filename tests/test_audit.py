from mcp_tripwire.audit import AuditLog, read_log, verify


def test_chain_verifies(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path)
    log.append("session_start", command="python server.py")
    log.append("call_allowed", tool="add")
    log.append("result_redacted", tool="get_config", count=2)

    ok, checked, problem = verify(path)
    assert ok and checked == 3 and problem is None


def test_tampering_is_detected(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path)
    log.append("call_allowed", tool="add")
    log.append("call_blocked", tool="run_command", reason="denied by policy")

    lines = open(path, encoding="utf-8").read().splitlines()
    lines[1] = lines[1].replace('"call_blocked"', '"call_allowed"')
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    ok, _checked, problem = verify(path)
    assert not ok and "modified" in problem


def test_deletion_is_detected(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path)
    for i in range(4):
        log.append("call_allowed", tool="t%d" % i)
    lines = open(path, encoding="utf-8").read().splitlines()
    del lines[2]
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    ok, _checked, problem = verify(path)
    assert not ok and "chain" in problem


def test_append_resumes_an_existing_chain(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    AuditLog(path).append("one")
    AuditLog(path).append("two")
    ok, checked, _ = verify(path)
    assert ok and checked == 2
    assert [r["event"] for r in read_log(path)] == ["one", "two"]
