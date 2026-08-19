from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine

from ..common import BaseAgent


class ReviewerAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__("reviewer")

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        print(f"[reviewer] reviewing findings for mission {mission.get('id')}")
        return {"review": "ok"}
