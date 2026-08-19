"""Tool Broker — the sole execution ingress for agent capabilities.

The golden rule:

    Agent -> Broker -> Policy -> Scope -> Capability -> Sandbox -> Tool

Agents never hold direct tool references. Every call is authorized by the
policy engine (deny-by-default) against the mission scope, validated, run under
a timeout, and produces an :class:`ExecutionReceipt` that is audited.

The MVP intentionally ships **no unrestricted host execution adapter** — there is
no sandbox yet, so arbitrary command execution is prohibited (see SECURITY.md §5).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from core.audit.audit_log import AuditLog
from core.capabilities.registry import CapabilityRegistry
from core.policy.policy_engine import AuthorizationRequest, PolicyEngine

Adapter = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass
class ExecutionReceipt:
    """Structured, auditable result of a broker call."""

    request_id: str
    capability: str
    agent: str
    mission_id: str | None
    target: str
    status: str  # ok | denied | not-registered | timeout | error
    started_at: str
    duration_ms: int
    decision_id: str | None = None
    reason: str | None = None
    output: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "capability": self.capability,
            "agent": self.agent,
            "mission_id": self.mission_id,
            "target": self.target,
            "status": self.status,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "decision_id": self.decision_id,
            "reason": self.reason,
            "output": self.output,
            "error": self.error,
        }

    def ok(self) -> bool:
        return self.status == "ok"


class ToolBroker:
    """Authorizes, dispatches, and audits every capability call."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        capabilities: CapabilityRegistry | None = None,
        audit: AuditLog | None = None,
        default_timeout: float = 30.0,
        max_workers: int = 4,
    ):
        self.policy_engine = policy_engine
        self.capabilities = capabilities
        self.audit = audit
        self.default_timeout = default_timeout
        self.adapters: dict[str, Adapter] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="toolbroker"
        )

    def register(
        self,
        capability: str,
        adapter: Adapter,
        timeout: float | None = None,
    ) -> None:
        self.adapters[capability] = adapter

    def unregister(self, capability: str) -> None:
        self.adapters.pop(capability, None)

    def call(
        self,
        capability: str,
        mission: dict[str, Any],
        agent: str,
        target: str,
        params: dict[str, Any] | None = None,
        request_id: str | None = None,
        timeout: float | None = None,
    ) -> ExecutionReceipt:
        started = time.time()
        request_id = request_id or str(uuid.uuid4())
        params = dict(params or {})
        mission_id = (mission or {}).get("id")

        def build(status: str, **kwargs: Any) -> ExecutionReceipt:
            return ExecutionReceipt(
                request_id=request_id,
                capability=capability,
                agent=agent,
                mission_id=mission_id,
                target=target,
                status=status,
                started_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=int((time.time() - started) * 1000),
                **kwargs,
            )

        # 1. POLICY + SCOPE AUTHORIZATION (deny-by-default)
        request = AuthorizationRequest(
            mission=mission or {},
            agent=agent,
            capability=capability,
            target=target,
            params=params,
            request_id=request_id,
        )
        decision = self.policy_engine.evaluate(request)
        if not decision.allowed:
            receipt = build("denied", decision_id=decision.decision_id, reason=decision.reason)
            self._audit("tool.execution.denied", receipt)
            return receipt

        # 2. CAPABILITY REGISTRATION
        if capability not in self.adapters:
            receipt = build(
                "not-registered",
                decision_id=decision.decision_id,
                error=f"no adapter for {capability}",
            )
            self._audit("tool.execution.failed", receipt)
            return receipt

        # 3. INPUT VALIDATION
        validation_error = self._validate_input(capability, params)
        if validation_error is not None:
            receipt = build("error", decision_id=decision.decision_id, error=validation_error)
            self._audit("tool.execution.failed", receipt)
            return receipt

        # 4. DISPATCH WITH TIMEOUT
        ctx: dict[str, Any] = {
            "request_id": request_id,
            "mission": mission or {},
            "agent": agent,
            "capability": capability,
            "target": target,
            "params": params,
        }
        try:
            future: Future = self._executor.submit(self.adapters[capability], ctx)
            output = future.result(timeout=timeout or self.default_timeout)
            status = "ok"
            error: str | None = None
        except TimeoutError:
            output = None
            status = "timeout"
            error = f"timeout after {timeout or self.default_timeout}s"
        except Exception as exc:  # noqa: BLE001 - adapters may raise anything
            output = None
            status = "error"
            error = str(exc)

        receipt = build(
            status,
            decision_id=decision.decision_id,
            output=output
            if isinstance(output, dict)
            else {"result": output}
            if output is not None
            else None,
            error=error,
        )
        self._audit("tool.execution.completed", receipt)
        return receipt

    def _validate_input(self, capability: str, params: dict[str, Any]) -> str | None:
        if self.capabilities is None:
            return None
        cap = self.capabilities.get(capability)
        if cap is None or cap.input_schema is None:
            return None
        schema = cap.input_schema
        required = schema.get("required") or []
        for key in required:
            if key not in params:
                return f"missing required parameter {key!r}"
        properties = schema.get("properties") or {}
        for key, value in params.items():
            expected = properties.get(key, {})
            param_type = expected.get("type")
            if param_type == "string" and not isinstance(value, str):
                return f"parameter {key!r} must be a string"
            if param_type == "integer" and not isinstance(value, int):
                return f"parameter {key!r} must be an integer"
            if param_type == "boolean" and not isinstance(value, bool):
                return f"parameter {key!r} must be a boolean"
        return None

    def _audit(self, event_type: str, receipt: ExecutionReceipt) -> None:
        if self.audit is not None:
            self.audit.record(event_type, receipt=receipt.to_dict())


def simple_http_adapter(ctx: dict[str, Any]) -> dict[str, Any]:
    """Simulated HTTP request adapter."""
    target = ctx["target"]
    path = str(ctx.get("params", {}).get("path", "/"))
    return {"status": 200, "path": path, "body": f"ok from {target}{path}"}


def simple_dns_adapter(ctx: dict[str, Any]) -> dict[str, Any]:
    """Simulated DNS discovery adapter."""
    target = ctx["target"]
    return {"records": ["www." + target, "api." + target]}


def hermes_adapter(ctx: dict[str, Any]) -> dict[str, Any]:
    """Simulate invoking the Hermes agent runtime.

    In the MVP this returns a simulated run result; replace with an RPC/HTTP
    client to the real Hermes runtime. Still fully gated by the broker.
    """
    manifest = ctx.get("params", {}).get("agent_manifest", {})
    return {
        "status": "launched",
        "agent": manifest.get("name"),
        "mission_id": (ctx.get("mission") or {}).get("id"),
        "params": manifest,
    }
