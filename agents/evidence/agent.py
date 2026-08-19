from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine

from ..common import BaseAgent


class EvidenceAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__("evidence")

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        target = mission.get("scope", {}).get("targets", [None])[0]
        capability = "evidence.collect"
        broker = registry.get("broker")
        if not broker:
            raise RuntimeError("broker not available")
        receipt = self.call_broker(broker, capability, mission, target)
        print(
            f"[evidence] request {capability} for mission {mission.get('id')}"
            f" -> status={receipt.status} reason={receipt.reason}"
        )
        if receipt.ok():
            return {"artifacts": (receipt.output or {}).get("artifacts", [])}
        return {"artifacts": [], "status": receipt.status, "reason": receipt.reason}
