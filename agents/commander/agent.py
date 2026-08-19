from __future__ import annotations

from typing import Any

from core.policy.policy_engine import PolicyEngine

from ..common import BaseAgent


class CommanderAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__("commander")

    def run(
        self,
        mission: dict[str, Any],
        policy_engine: PolicyEngine,
        registry: dict[str, Any],
    ) -> dict[str, Any]:
        print(f"[commander] Mission {mission.get('id')} planning: agents={mission.get('agents')}")
        return {"status": "planned", "agents": mission.get("agents")}
