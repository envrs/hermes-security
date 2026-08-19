from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine

from ..common import BaseAgent


class WebMapperAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__("web_mapper")

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        target = mission.get("scope", {}).get("targets", [None])[0]
        capability = "web.http.request"
        broker = registry.get("broker")
        if not broker:
            raise RuntimeError("broker not available")
        receipt = self.call_broker(broker, capability, mission, target, params={"path": "/"})
        print(
            f"[web_mapper] request {capability} for {target}"
            f" -> status={receipt.status} reason={receipt.reason}"
        )
        if receipt.ok():
            return {
                "endpoints": ["/", "/login"],
                "technology": ["nginx"],
                "response": receipt.output,
            }
        return {"endpoints": [], "status": receipt.status, "reason": receipt.reason}
