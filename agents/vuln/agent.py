from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine

from ..common import BaseAgent


class VulnerabilityAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__("vulnerability_analyst")

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        target = mission.get("scope", {}).get("targets", [None])[0]
        capability = "exploit.validate"
        broker = registry.get("broker")
        if not broker:
            raise RuntimeError("broker not available")
        receipt = self.call_broker(broker, capability, mission, target)
        print(
            f"[vuln] request {capability} for {target}"
            f" -> status={receipt.status} reason={receipt.reason}"
        )
        if receipt.ok():
            return {"findings": [{"severity": "high", "confidence": 0.6, "capability": capability}]}
        return {"findings": [], "status": receipt.status, "reason": receipt.reason}
