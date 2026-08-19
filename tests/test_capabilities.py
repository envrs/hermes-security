"""Capability registry tests."""

from __future__ import annotations

import pytest

from core.capabilities.registry import (
    CapabilityError,
    CapabilityRegistry,
    RiskClass,
)


@pytest.fixture
def registry():
    return CapabilityRegistry.load("core/capabilities/registry.yaml")


def test_load_registry_contains_known_capabilities(registry):
    assert registry.exists("web.http.request")
    assert registry.exists("dns.discover")
    assert registry.exists("exploit.validate")
    assert registry.exists("evidence.collect")


def test_unknown_capability_returns_none(registry):
    assert registry.get("no.such.capability") is None


def test_risk_class_assignment(registry):
    cap = registry.get("web.http.request")
    assert cap is not None
    assert cap.risk == RiskClass.NETWORK
    assert cap.approval_required is False


def test_privileged_requires_approval_by_default(registry):
    cap = registry.get("exploit.validate")
    assert cap is not None
    assert cap.risk == RiskClass.PRIVILEGED
    assert cap.approval_required is True


def test_required_evidence(registry):
    cap = registry.get("exploit.validate")
    assert cap is not None
    assert cap.required_evidence is True


def test_capabilities_for_agent_excludes_approved_only(registry):
    usable = {c.id for c in registry.capabilities_for_agent("recon")}
    assert "exploit.validate" not in usable
    assert "dns.discover" in usable


def test_duplicate_ids_rejected(tmp_path):
    data = tmp_path / "registry.yaml"
    data.write_text(
        """
- id: a.b
  name: A
  risk_class: read
- id: a.b
  name: A2
  risk_class: read
"""
    )
    with pytest.raises(CapabilityError):
        CapabilityRegistry.load(str(data), schema_path=None)


def test_invalid_risk_rejected(tmp_path):
    data = tmp_path / "registry.yaml"
    data.write_text(
        """
- id: a.b
  name: A
  risk_class: apocalyptic
"""
    )
    with pytest.raises(CapabilityError):
        CapabilityRegistry.load(str(data), schema_path=None)


def test_invalid_id_rejected(tmp_path):
    data = tmp_path / "registry.yaml"
    data.write_text(
        """
- id: "UPPER CASE!"
  name: A
  risk_class: read
"""
    )
    with pytest.raises(CapabilityError):
        CapabilityRegistry.load(str(data), schema_path=None)


def test_unknown_dependency_rejected(tmp_path):
    data = tmp_path / "registry.yaml"
    data.write_text(
        """
- id: a.b
  name: A
  risk_class: read
  dependencies: [missing.dep]
"""
    )
    with pytest.raises(CapabilityError):
        CapabilityRegistry.load(str(data), schema_path=None)
