"""Tool Broker tests: enforcement, validation, timeouts, receipts, audit."""

from __future__ import annotations

import time


def test_allowed_call_returns_ok_receipt(broker, mission):
    broker.register("dns.discover", lambda ctx: {"records": ["www.example.test"]})
    receipt = broker.call("dns.discover", mission, "recon", "staging-app.example.test")
    assert receipt.ok() is True
    assert receipt.status == "ok"
    assert receipt.output == {"records": ["www.example.test"]}
    assert receipt.mission_id == "test-mission"


def test_denied_call_never_touches_adapter(broker, mission):
    called = []
    broker.register("dns.discover", lambda ctx: called.append(True) or {"records": []})
    receipt = broker.call("dns.discover", mission, "recon", "production-payment.example.test")
    assert receipt.status == "denied"
    assert receipt.reason == "production-payment.example.test"  # scope failure detail
    assert called == []


def test_approval_gated_capability_denied(broker, mission):
    broker.register("exploit.validate", lambda ctx: {"exploited": True})
    receipt = broker.call(
        "exploit.validate", mission, "vulnerability_analyst", "staging-app.example.test"
    )
    assert receipt.status == "denied"
    assert receipt.reason == "approval-required"


def test_unregistered_adapter_returns_not_registered(broker, mission):
    receipt = broker.call("dns.discover", mission, "recon", "staging-app.example.test")
    assert receipt.status == "not-registered"


def test_input_validation_failure(broker, mission):
    broker.register("web.http.request", lambda ctx: {"status": 200})
    receipt = broker.call(
        "web.http.request", mission, "web_mapper", "staging-app.example.test", params={}
    )
    assert receipt.status == "error"
    assert "path" in (receipt.error or "")


def test_input_validation_passes(broker, mission):
    broker.register("web.http.request", lambda ctx: {"status": 200})
    receipt = broker.call(
        "web.http.request", mission, "web_mapper", "staging-app.example.test", params={"path": "/"}
    )
    assert receipt.ok() is True


def test_adapter_error_captured(broker, mission):
    def boom(ctx):
        raise RuntimeError("adapter exploded")

    broker.register("dns.discover", boom)
    receipt = broker.call("dns.discover", mission, "recon", "staging-app.example.test")
    assert receipt.status == "error"
    assert "adapter exploded" in (receipt.error or "")


def test_timeout_enforced(broker, mission):
    def slow(ctx):
        time.sleep(5)
        return {"slow": True}

    broker.register("dns.discover", slow)
    receipt = broker.call("dns.discover", mission, "recon", "staging-app.example.test", timeout=0.1)
    assert receipt.status == "timeout"


def test_audit_events_recorded(broker, mission, audit):
    broker.register("dns.discover", lambda ctx: {"records": []})
    broker.call("dns.discover", mission, "recon", "staging-app.example.test")
    broker.call("dns.discover", mission, "recon", "production-payment.example.test")
    completed = [e for e in audit.entries() if e["type"] == "tool.execution.completed"]
    denied = [e for e in audit.entries() if e["type"] == "tool.execution.denied"]
    assert len(completed) == 1
    assert len(denied) == 1
    assert audit.verify() is True


def test_hermes_adapter_is_gated_by_broker(broker, mission):
    from mcp.tool_broker import hermes_adapter

    broker.register("hermes.run", hermes_adapter)
    receipt = broker.call(
        "hermes.run",
        mission,
        "recon",
        "staging-app.example.test",
        params={"agent_manifest": {"name": "recon"}},
    )
    # Hermes runtime is high-risk and not granted by default policy -> gated.
    assert receipt.status == "denied"
    assert receipt.reason in ("no-allow-rule", "approval-required")
