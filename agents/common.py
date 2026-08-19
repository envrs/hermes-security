from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine
from mcp.tool_broker import ExecutionReceipt, ToolBroker


class BaseAgent:
    def __init__(self, name: str) -> None:
        self.name = name

    def request_capability(
        self,
        policy_engine: PolicyEngine,
        mission: dict[str, Any],
        capability: str,
        target: str,
    ) -> tuple[bool, str]:
        allowed, reason = policy_engine.check_permission(mission, self.name, capability, target)
        return allowed, reason

    def call_broker(
        self,
        broker: ToolBroker,
        capability: str,
        mission: dict[str, Any],
        target: str,
        params: dict[str, Any] | None = None,
    ) -> ExecutionReceipt:
        """Authorized tool invocation through the broker (the only execution path)."""
        return broker.call(capability, mission, self.name, target, params=params)

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError()
