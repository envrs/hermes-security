"""Deny-by-default policy engine for mission-scoped capability authorization.

A request is allowed only if every stage of the decision chain passes:

    REQUEST -> IDENTITY -> MISSION -> SCOPE -> CAPABILITY -> POLICY -> RISK
        -> APPROVAL -> ALLOW / DENY

There is no implicit allow. Unknown capabilities, unknown agents, missing or
expired authorization, out-of-scope targets, missing allow rules, and approval
gates all produce a deny. Every evaluation produces a structured decision that
can be simulated (no side effects) or recorded to the audit log.
"""

from __future__ import annotations

import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from core.audit.audit_log import AuditLog
from core.capabilities.registry import Capability, CapabilityRegistry
from core.scope.scope import (
    MissionScope,
    ScopeError,
    entry_matches,
    parse_entry,
    validate_authorization,
)

KNOWN_AGENTS = {
    "commander",
    "recon",
    "web_mapper",
    "vulnerability_analyst",
    "evidence",
    "reviewer",
}

_EXECUTABLE_STATES = {"authorized", "running"}

_WINDOW_SECONDS = 60.0


@dataclass
class AuthorizationRequest:
    """A request to execute a capability against a target within a mission."""

    mission: dict[str, Any]
    agent: str
    capability: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))


@dataclass
class PolicyDecision:
    """Structured result of a policy evaluation."""

    allowed: bool
    reason: str
    decision_id: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    risk: str | None = None
    approval_required: bool = False
    policy_id: str | None = None
    capability_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "allowed": self.allowed,
            "reason": self.reason,
            "checks": self.checks,
            "risk": self.risk,
            "approval_required": self.approval_required,
            "policy_id": self.policy_id,
            "capability_id": self.capability_id,
        }

    def explanation(self) -> str:
        lines = [f"decision: {'ALLOW' if self.allowed else 'DENY'} ({self.reason})"]
        for check in self.checks:
            mark = "ok" if check["ok"] else "FAIL"
            lines.append(f"  [{mark}] {check['name']}: {check.get('detail', '')}")
        return "\n".join(lines)


class PolicyEngine:
    """Evaluates :class:`AuthorizationRequest` objects against mission scope,
    the capability registry, and policy rule files."""

    def __init__(
        self,
        policy_dir: str = "core/policy/policies",
        capabilities: CapabilityRegistry | None = None,
        audit: AuditLog | None = None,
    ):
        self.policy_dir = Path(policy_dir)
        self.capabilities = capabilities
        self.audit = audit
        self.policies: dict[str, dict[str, Any]] = {}
        self._rate_buckets: dict[tuple[str, str], list[float]] = {}
        self.load_policies()

    def load_policies(self) -> None:
        self.policies = {}
        if not self.policy_dir.exists():
            return
        for f in self.policy_dir.glob("*.yaml"):
            try:
                policy = yaml.safe_load(f.read_text())
            except Exception as exc:  # noqa: BLE001 - invalid policy files are skipped
                print(f"warning: skipping invalid policy file {f}: {exc}", file=sys.stderr)
                policy = None
            if isinstance(policy, dict) and policy.get("id"):
                self.policies[str(policy["id"])] = policy

    def _capability(self, capability_id: str) -> Capability | None:
        if self.capabilities is None:
            return None
        return self.capabilities.get(capability_id)

    def _policy_for(self, capability_id: str) -> dict[str, Any] | None:
        return self.policies.get(capability_id) or self.policies.get("default")

    def evaluate(
        self,
        request: AuthorizationRequest,
        *,
        simulate: bool = False,
    ) -> PolicyDecision:
        """Evaluate a request. Simulated evaluations record no audit entries and
        consume no rate-limit budget."""
        decision_id = str(uuid.uuid4())
        checks: list[dict[str, Any]] = []

        def check(name: str, ok: bool, detail: str = "") -> bool:
            checks.append({"name": name, "ok": bool(ok), "detail": detail})
            return bool(ok)

        mission = request.mission if isinstance(request.mission, dict) else {}
        agent = request.agent
        capability_id = request.capability
        target = request.target

        # IDENTITY — must be a known agent of this platform.
        check("identity", agent in KNOWN_AGENTS, agent)
        check("mission-membership", agent in (mission.get("agents") or []), agent)

        # MISSION — must be in an executable state.
        state = mission.get("state", "authorized")
        check("mission-state", state in _EXECUTABLE_STATES, str(state))

        # AUTHORIZATION — must carry a reference and not be expired.
        auth_error = validate_authorization(mission)
        check("authorization", auth_error is None, auth_error or "ok")

        # SCOPE — target must be inside mission scope and not excluded.
        try:
            scope = MissionScope.from_mission(mission)
            in_scope = scope.matches(target)
            check("scope", in_scope, target)
        except ScopeError as exc:
            in_scope = False
            check("scope", False, str(exc))

        # CAPABILITY — must exist in the registry and not be deprecated.
        cap = self._capability(capability_id)
        if self.capabilities is not None:
            if cap is None:
                check("capability", False, f"unknown capability {capability_id!r}")
            elif cap.deprecated:
                check("capability", False, f"deprecated capability {capability_id!r}")
            else:
                check("capability", True, capability_id)
        else:
            check("capability", True, "registry-disabled")

        # POLICY — resolve policy and apply allow/deny rules.
        policy = self._policy_for(capability_id)
        policy_id: str | None = None
        rule_result = "unknown"
        if policy is None:
            check("policy", False, "no-policy")
        else:
            policy_id = str(policy.get("id"))
            rule_result = self._apply_rules(policy, request, cap)
            if rule_result == "deny":
                check("policy", False, "deny-rule")
            elif rule_result == "allow":
                check("policy", True, f"policy={policy_id}")
            else:
                check("policy", False, "no-allow-rule")

        # RISK — classify the requested capability.
        risk = cap.risk.value if cap is not None else None
        check("risk", risk is not None, risk or "unclassified")

        # APPROVAL — high-risk or explicitly gated capabilities need approval.
        approval_required = False
        if cap is not None:
            approval_required = cap.approval_required
            if policy is not None and policy.get("approval", {}).get("required"):
                approval_required = True
        if approval_required:
            check("approval", False, "approval-required")
        else:
            check("approval", True, "not-required")

        # RATE LIMIT — per mission+capability sliding window.
        limit = None
        if policy is not None:
            limit = policy.get("limits", {}).get("requests_per_minute")
        if limit is not None:
            if simulate:
                check("rate-limit", True, f"limit {int(limit)}/min (simulated)")
            else:
                ok = self._consume_rate(str(mission.get("id")), capability_id, int(limit))
                check("rate-limit", ok, f"limit {int(limit)}/min")

        allowed = all(c["ok"] for c in checks)
        reason = "allowed" if allowed else _first_failure_detail(checks)

        decision = PolicyDecision(
            allowed=allowed,
            reason=reason,
            decision_id=decision_id,
            checks=checks,
            risk=risk,
            approval_required=approval_required,
            policy_id=policy_id,
            capability_id=capability_id,
        )

        if not simulate and self.audit is not None:
            self.audit.record(
                "policy.decision",
                decision=decision.to_dict(),
                request={
                    "request_id": request.request_id,
                    "mission_id": mission.get("id"),
                    "agent": agent,
                    "capability": capability_id,
                    "target": target,
                },
            )
        return decision

    def simulate(self, request: AuthorizationRequest) -> PolicyDecision:
        return self.evaluate(request, simulate=True)

    def explain(self, request: AuthorizationRequest) -> str:
        return self.simulate(request).explanation()

    def check_permission(
        self,
        mission: dict[str, Any],
        agent: str,
        capability: str,
        target: str,
    ) -> tuple[bool, str]:
        """Compatibility wrapper returning ``(allowed, reason)``."""
        decision = self.evaluate(
            AuthorizationRequest(mission=mission, agent=agent, capability=capability, target=target)
        )
        return decision.allowed, decision.reason

    def _apply_rules(
        self,
        policy: dict[str, Any],
        request: AuthorizationRequest,
        cap: Capability | None,
    ) -> str:
        """Evaluate rules; a matching deny always wins over a matching allow."""
        deny_match = False
        allow_match = False
        for rule in policy.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            effect = rule.get("effect")
            if effect not in ("allow", "deny"):
                continue
            if self._rule_matches(rule, request, cap):
                if effect == "deny":
                    deny_match = True
                else:
                    allow_match = True
        if deny_match:
            return "deny"
        if allow_match:
            return "allow"
        return "unknown"

    def _rule_matches(
        self,
        rule: dict[str, Any],
        request: AuthorizationRequest,
        cap: Capability | None,
    ) -> bool:
        caps = rule.get("capabilities")
        if caps and "*" not in caps and request.capability not in caps:
            return False

        agents = rule.get("agents")
        if agents and "*" not in agents and request.agent not in agents:
            return False

        missions = rule.get("missions")
        if missions and "*" not in missions:
            objective = request.mission.get("objective") or {}
            obj_type = objective.get("type") if isinstance(objective, dict) else None
            if obj_type not in missions:
                return False

        risks = rule.get("risk")
        if risks and "*" not in risks:
            cap_risk = cap.risk.value if cap is not None else None
            if cap_risk not in risks:
                return False

        targets = rule.get("targets")
        if targets:
            matched = False
            for raw in targets:
                try:
                    entry = parse_entry(str(raw))
                except ScopeError:
                    continue
                if entry_matches(entry, request.target):
                    matched = True
                    break
            if not matched:
                return False

        return True

    def _consume_rate(self, mission_id: str, capability_id: str, limit: int) -> bool:
        key = (mission_id, capability_id)
        now = time.monotonic()
        bucket = self._rate_buckets.setdefault(key, [])
        bucket[:] = [t for t in bucket if now - t < _WINDOW_SECONDS]
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


def _first_failure_detail(checks: list[dict[str, Any]]) -> str:
    for check in checks:
        if not check["ok"]:
            return str(check.get("detail") or check["name"])
    return "denied"
