"""Policy engine tests: deny-by-default, scope, approval, rate limits, audit."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.audit.audit_log import AuditLog
from core.policy.policy_engine import AuthorizationRequest, PolicyEngine

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def engine(capabilities, audit):
    return PolicyEngine(
        str(REPO / "core/policy/policies"),
        capabilities=capabilities,
        audit=audit,
    )


def test_in_scope_capability_allowed(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is True
    assert decision.reason == "allowed"


def test_out_of_scope_target_denied(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="production-payment.example.test",
        )
    )
    assert decision.allowed is False
    assert any(c["name"] == "scope" and not c["ok"] for c in decision.checks)


def test_excluded_target_denied(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="internal.example.test",
        )
    )
    assert decision.allowed is False


def test_unknown_capability_denied(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="totally.bogus",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False
    assert decision.reason == "unknown capability 'totally.bogus'"


def test_unknown_agent_denied(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="rogue_agent",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False


def test_agent_not_in_mission_denied(engine, mission):
    mission = dict(mission, agents=["commander"])
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False


def test_approval_required_capability_denied(engine, mission):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="vulnerability_analyst",
            capability="exploit.validate",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False
    assert decision.reason == "approval-required"
    assert decision.approval_required is True


def test_no_scope_denied(engine):
    decision = engine.evaluate(
        AuthorizationRequest(
            mission={}, agent="recon", capability="dns.discover", target="example.test"
        )
    )
    assert decision.allowed is False


def test_expired_authorization_denied(engine, mission):
    mission = dict(mission)
    mission["authorization"] = {"reference": "AUTH-1", "expires": "2000-01-01"}
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False
    assert decision.reason == "authorization-expired"


def test_deny_rule_beats_allow(engine, mission):
    # default policy explicitly denies exploit.validate via a deny rule.
    decision = engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="exploit.validate",
            target="staging-app.example.test",
        )
    )
    assert decision.allowed is False


def test_rate_limit_enforced(tmp_path, capabilities):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / "default.yaml").write_text(
        """
id: default
rules:
  - effect: allow
    capabilities: [dns.discover]
limits:
  requests_per_minute: 1
"""
    )
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    engine = PolicyEngine(str(policy_dir), capabilities=capabilities, audit=audit)
    mission = {
        "id": "rate-mission",
        "state": "authorized",
        "objective": {"type": "authorized_security_assessment"},
        "scope": {"targets": ["example.test"]},
        "authorization": {"reference": "AUTH-R", "expires": "2099-01-01"},
        "agents": ["recon"],
    }
    first = engine.evaluate(
        AuthorizationRequest(
            mission=mission, agent="recon", capability="dns.discover", target="example.test"
        )
    )
    assert first.allowed is True
    second = engine.evaluate(
        AuthorizationRequest(
            mission=mission, agent="recon", capability="dns.discover", target="example.test"
        )
    )
    assert second.allowed is False
    assert any(c["name"] == "rate-limit" and not c["ok"] for c in second.checks)


def test_simulate_does_not_consume_rate_limit(tmp_path, capabilities):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / "default.yaml").write_text(
        """
id: default
rules:
  - effect: allow
    capabilities: [dns.discover]
limits:
  requests_per_minute: 1
"""
    )
    engine = PolicyEngine(str(policy_dir), capabilities=capabilities, audit=None)
    mission = {
        "id": "sim-mission",
        "state": "authorized",
        "objective": {"type": "authorized_security_assessment"},
        "scope": {"targets": ["example.test"]},
        "authorization": {"reference": "AUTH-S", "expires": "2099-01-01"},
        "agents": ["recon"],
    }
    request = AuthorizationRequest(
        mission=mission, agent="recon", capability="dns.discover", target="example.test"
    )
    assert engine.simulate(request).allowed is True
    assert engine.simulate(request).allowed is True
    assert engine.evaluate(request).allowed is True


def test_explain_returns_text(engine, mission):
    request = AuthorizationRequest(
        mission=mission, agent="recon", capability="dns.discover", target="staging-app.example.test"
    )
    explanation = engine.explain(request)
    assert isinstance(explanation, str)
    assert "ALLOW" in explanation


def test_check_permission_compat(engine, mission):
    allowed, reason = engine.check_permission(
        mission, "recon", "dns.discover", "staging-app.example.test"
    )
    assert allowed is True
    assert reason == "allowed"


def test_audit_records_decision(engine, mission, audit):
    engine.evaluate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    events = [e for e in audit.entries() if e["type"] == "policy.decision"]
    assert len(events) == 1
    assert events[0]["data"]["decision"]["allowed"] is True


def test_simulate_records_no_audit(engine, mission, audit):
    engine.simulate(
        AuthorizationRequest(
            mission=mission,
            agent="recon",
            capability="dns.discover",
            target="staging-app.example.test",
        )
    )
    assert audit.count() == 0


def test_policy_engine_without_registry_fails_closed(tmp_path):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / "default.yaml").write_text(
        """
id: default
rules:
  - effect: allow
    capabilities: [dns.discover]
"""
    )
    engine = PolicyEngine(str(policy_dir))
    decision = engine.evaluate(
        AuthorizationRequest(
            mission={
                "id": "m",
                "state": "authorized",
                "objective": {"type": "authorized_security_assessment"},
                "scope": {"targets": ["example.test"]},
                "authorization": {"reference": "A", "expires": "2099-01-01"},
                "agents": ["recon"],
            },
            agent="recon",
            capability="dns.discover",
            target="example.test",
        )
    )
    # Without a capability registry the risk is unclassified -> fail closed.
    assert decision.allowed is False
    assert any(c["name"] == "risk" and not c["ok"] for c in decision.checks)
