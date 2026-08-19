"""Shared fixtures for the Hermes Security test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.audit.audit_log import AuditLog
from core.capabilities.registry import CapabilityRegistry
from core.policy.policy_engine import PolicyEngine
from mcp.tool_broker import ToolBroker

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def mission():
    return {
        "id": "test-mission",
        "state": "authorized",
        "objective": {"type": "authorized_security_assessment"},
        "scope": {
            "targets": ["staging-app.example.test", "10.0.0.0/8"],
            "exclusions": ["production-payment.example.test"],
        },
        "authorization": {"reference": "AUTH-TEST-1", "expires": "2099-01-01"},
        "agents": [
            "commander",
            "recon",
            "web_mapper",
            "vulnerability_analyst",
            "evidence",
            "reviewer",
        ],
    }


@pytest.fixture
def capabilities():
    return CapabilityRegistry.load(str(REPO / "core/capabilities/registry.yaml"))


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.jsonl"))


@pytest.fixture
def policy_engine(capabilities, audit):
    return PolicyEngine(
        str(REPO / "core/policy/policies"),
        capabilities=capabilities,
        audit=audit,
    )


@pytest.fixture
def broker(policy_engine, capabilities, audit):
    return ToolBroker(policy_engine, capabilities=capabilities, audit=audit)
