"""Audit log tests: append, hash chain integrity, tamper detection."""

from __future__ import annotations

from core.audit.audit_log import AuditLog


def test_record_and_entries(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    log.record("policy.decision", decision={"allowed": True})
    log.record("tool.execution", capability="dns.discover")
    entries = log.entries()
    assert len(entries) == 2
    assert entries[0]["type"] == "policy.decision"
    assert entries[1]["prev_hash"] == entries[0]["hash"]


def test_verify_empty_log(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    assert log.verify() is True


def test_verify_intact_chain(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    for i in range(5):
        log.record("event", n=i)
    assert log.verify() is True


def test_tamper_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.record("event", n=1)
    log.record("event", n=2)
    entries = log.entries()
    entries[1]["data"]["n"] = 999
    import json

    with path.open("w") as f:
        for entry in entries:
            f.write(json.dumps(entry) + "\n")
    assert log.verify() is False


def test_last_entry(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    log.record("first", a=1)
    log.record("last", b=2)
    assert log.last_entry()["type"] == "last"


def test_append_continues_existing_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    first = log.record("event", n=1)
    reopened = AuditLog(str(path))
    second = reopened.record("event", n=2)
    assert second["prev_hash"] == first["hash"]
    assert reopened.verify() is True
