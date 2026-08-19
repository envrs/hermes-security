"""Capability registry: the set of actions agents may request.

A capability is the smallest unit of authorization. Capabilities are declared in
``core/capabilities/registry.yaml``, validated against a JSON schema, and loaded
into a :class:`CapabilityRegistry`. Declaring a capability grants **nothing** —
an explicit allow rule in the policy engine is required for execution.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from core.scope.scope import ScopeError

_VALID_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


class RiskClass(str, Enum):
    """Risk classification of a capability."""

    READ = "read"
    ANALYSIS = "analysis"
    NETWORK = "network"
    EXECUTION = "execution"
    PRIVILEGED = "privileged"
    DESTRUCTIVE = "destructive"


RISK_CLASSES = {r.value for r in RiskClass}

# Default approval requirement per risk class. Explicit ``approval_required``
# in the capability declaration overrides these.
DEFAULT_APPROVAL_BY_RISK: dict[str, bool] = {
    RiskClass.READ.value: False,
    RiskClass.ANALYSIS.value: False,
    RiskClass.NETWORK.value: False,
    RiskClass.EXECUTION.value: True,
    RiskClass.PRIVILEGED.value: True,
    RiskClass.DESTRUCTIVE.value: True,
}

# Legacy risk values (low/medium/high) mapped to risk classes.
_LEGACY_RISK_MAP = {
    "low": RiskClass.ANALYSIS,
    "medium": RiskClass.NETWORK,
    "high": RiskClass.PRIVILEGED,
}


class CapabilityError(ScopeError):
    """Raised when the capability registry cannot be built."""


@dataclass(frozen=True)
class Capability:
    """A registered, versioned, owned capability."""

    id: str
    name: str
    description: str = ""
    risk: RiskClass = RiskClass.READ
    approval_required: bool = False
    version: str = "1.0.0"
    owner: str | None = None
    required_evidence: bool = False
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    dependencies: list[str] = field(default_factory=list)
    deprecated: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "risk": self.risk.value,
            "approval_required": self.approval_required,
            "version": self.version,
            "required_evidence": self.required_evidence,
            "deprecated": self.deprecated,
        }
        if self.owner is not None:
            out["owner"] = self.owner
        if self.input_schema is not None:
            out["input_schema"] = self.input_schema
        if self.output_schema is not None:
            out["output_schema"] = self.output_schema
        if self.dependencies:
            out["dependencies"] = self.dependencies
        return out


class CapabilityRegistry:
    """Loads and serves capability declarations."""

    def __init__(self, capabilities: Iterable[Capability] = ()):
        self._capabilities: dict[str, Capability] = {cap.id: cap for cap in capabilities}

    @classmethod
    def load(
        cls,
        path: str | Path = "core/capabilities/registry.yaml",
        schema_path: str | Path | None = "core/capabilities/capability_schema.json",
    ) -> CapabilityRegistry:
        """Load capabilities from YAML, validating against the JSON schema."""
        data = yaml.safe_load(Path(path).read_text()) or []
        if not isinstance(data, list):
            raise CapabilityError(f"capability registry {path} must be a list")

        if schema_path and Path(schema_path).exists():
            _validate_schema(data, schema_path)

        capabilities = [cls._from_dict(item, path) for item in data]
        registry = cls(capabilities)
        registry._check_duplicates(data, path)
        registry._check_dependencies()
        return registry

    @staticmethod
    def _from_dict(item: dict[str, Any], path: str | Path) -> Capability:
        raw_id = str(item.get("id", "")).strip()
        if not _VALID_ID_RE.match(raw_id):
            raise CapabilityError(f"{path}: invalid capability id {raw_id!r}")

        risk_raw = item.get("risk_class") or item.get("risk")
        risk: RiskClass
        if risk_raw in RISK_CLASSES:
            risk = RiskClass(risk_raw)
        elif risk_raw in _LEGACY_RISK_MAP:
            risk = _LEGACY_RISK_MAP[risk_raw]
        else:
            raise CapabilityError(f"{path}: {raw_id}: unknown risk {risk_raw!r}")

        explicit_approval = item.get("approval_required")
        if explicit_approval is None:
            approval_required = DEFAULT_APPROVAL_BY_RISK[risk.value]
        else:
            approval_required = bool(explicit_approval)

        deps = item.get("dependencies") or []
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise CapabilityError(f"{path}: {raw_id}: dependencies must be a list of ids")

        return Capability(
            id=raw_id,
            name=str(item.get("name", raw_id)),
            description=str(item.get("description", "")),
            risk=risk,
            approval_required=approval_required,
            version=str(item.get("version", "1.0.0")),
            owner=item.get("owner"),
            required_evidence=bool(item.get("required_evidence", False)),
            input_schema=item.get("input_schema"),
            output_schema=item.get("output_schema"),
            dependencies=list(deps),
            deprecated=bool(item.get("deprecated", False)),
        )

    def _check_duplicates(self, data: list[Any], path: str | Path) -> None:
        seen: dict[str, int] = {}
        for item in data:
            cid = str(item.get("id", "")).strip()
            seen[cid] = seen.get(cid, 0) + 1
        dupes = [cid for cid, count in seen.items() if count > 1]
        if dupes:
            raise CapabilityError(f"{path}: duplicate capability ids: {dupes}")

    def _check_dependencies(self) -> None:
        missing = {
            dep
            for cap in self._capabilities.values()
            for dep in cap.dependencies
            if dep not in self._capabilities
        }
        if missing:
            raise CapabilityError(f"unknown capability dependencies: {sorted(missing)}")

    def get(self, capability_id: str) -> Capability | None:
        return self._capabilities.get(capability_id)

    def exists(self, capability_id: str) -> bool:
        return capability_id in self._capabilities

    def all(self) -> list[Capability]:
        return sorted(self._capabilities.values(), key=lambda c: c.id)

    def capabilities_for_agent(self, agent: str) -> list[Capability]:
        """Capabilities that require no approval — usable by an agent directly."""
        return [c for c in self.all() if not c.approval_required]

    def ids(self) -> list[str]:
        return sorted(self._capabilities)


def _validate_schema(data: list[Any], schema_path: str | Path) -> None:
    """Validate registry data against the JSON schema.

    Uses a tiny internal validator (the project avoids heavyweight deps); the
    loader enforces the critical invariants directly as well.
    """
    schema = json.loads(Path(schema_path).read_text())
    allowed_risk = set(
        schema.get("properties", {})
        .get("items", {})
        .get("items", {})
        .get("properties", {})
        .get("risk_class", {})
        .get("enum", [])
    )
    for item in data:
        if not isinstance(item, dict):
            raise CapabilityError(f"capability registry entries must be objects, got {item!r}")
        risk_raw = item.get("risk_class") or item.get("risk")
        if risk_raw is not None and allowed_risk and risk_raw not in allowed_risk:
            raise CapabilityError(
                f"capability {item.get('id')!r}: risk_class {risk_raw!r} not allowed"
            )
