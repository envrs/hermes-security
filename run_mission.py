"""End-to-end mission runner for the MVP security boundary.

Flow:

    Mission -> scope & authorization gates -> agents -> broker
        (policy deny-by-default + scope) -> tool -> receipt -> evidence

Any execution that fails scope or policy never reaches a tool.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import yaml

from agents.commander.agent import CommanderAgent
from agents.evidence.agent import EvidenceAgent
from agents.recon.agent import ReconAgent
from agents.reviewer.agent import ReviewerAgent
from agents.vuln.agent import VulnerabilityAgent
from agents.web_mapper.agent import WebMapperAgent
from core.audit.audit_log import AuditLog
from core.capabilities.registry import CapabilityRegistry
from core.evidence.store import EvidenceStore
from core.policy.policy_engine import PolicyEngine
from core.scope.scope import MissionScope, ScopeError, validate_authorization
from mcp.tool_broker import ToolBroker, hermes_adapter, simple_dns_adapter, simple_http_adapter

POLICY_DIR = "core/policy/policies"
CAPABILITY_REGISTRY = "core/capabilities/registry.yaml"


def load_mission(path: str) -> dict[str, Any]:
    with open(path) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"mission {path} must be a mapping")
    return data


def simple_evidence_adapter(ctx: dict[str, Any]) -> dict[str, Any]:
    return {
        "artifacts": [
            {"name": "screenshot-1.png", "type": "image/png"},
            {"name": "req-1.json", "type": "application/json"},
        ]
    }


def main() -> None:
    mission = load_mission("core/missions/example_mission.yaml")

    # Security contract gates: no scope, no execution.
    try:
        MissionScope.from_mission(mission)
    except ScopeError as exc:
        print(f"[fatal] mission rejected: {exc}")
        sys.exit(1)
    auth_error = validate_authorization(mission)
    if auth_error is not None:
        print(f"[fatal] mission rejected: {auth_error}")
        sys.exit(1)

    # Authorities: audit, capability registry, policy engine, broker.
    audit = AuditLog("core/audit/audit_log.jsonl")
    capabilities = CapabilityRegistry.load(CAPABILITY_REGISTRY)
    policy = PolicyEngine(POLICY_DIR, capabilities=capabilities, audit=audit)
    broker = ToolBroker(policy, capabilities=capabilities, audit=audit)

    broker.register("web.http.request", simple_http_adapter)
    broker.register("dns.discover", simple_dns_adapter)
    broker.register("evidence.collect", simple_evidence_adapter)
    broker.register("hermes.run", hermes_adapter)

    evidence_store = EvidenceStore("core/evidence/store_data")

    agents = [
        CommanderAgent(),
        ReconAgent(),
        WebMapperAgent(),
        VulnerabilityAgent(),
        EvidenceAgent(),
        ReviewerAgent(),
    ]

    results: dict[str, Any] = {}
    for agent in agents:
        if agent.name not in mission.get("agents", []):
            print(f"[skip] {agent.name} not assigned to mission")
            continue
        res = agent.run(mission, policy, {"broker": broker})
        results[agent.name] = res

    # Persist evidence produced during the mission.
    for agent_name, out in results.items():
        artifacts = out.get("artifacts") or []
        for artifact in artifacts:
            payload = json.dumps(artifact).encode("utf-8")
            name = artifact.get("name", "artifact") if isinstance(artifact, dict) else "artifact"
            filename = f"{mission.get('id')}-{agent_name}-{name}.json"
            evidence_store.save_artifact(
                filename,
                payload,
                str(mission.get("id")),
                agent_name,
                {"capability": "evidence.collect"},
            )

    print("\nMission results:")
    for agent_name, res in results.items():
        print(f"  {agent_name}: {json.dumps(res)}")

    print(f"\nAudit log integrity: {audit.verify()} ({audit.count()} events)")
    print(f"Evidence artifacts: {len(evidence_store.list_artifacts())}")

    allowed, reason = policy.check_permission(
        mission, "recon", "dns.discover", "staging-app.example.test"
    )
    print(f"demo in-scope check: allowed={allowed} reason={reason}")
    allowed, reason = policy.check_permission(
        mission, "recon", "dns.discover", "production-payment.example.test"
    )
    print(f"demo out-of-scope check: allowed={allowed} reason={reason}")


if __name__ == "__main__":
    main()
