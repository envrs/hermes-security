# Hermes Security OS

AI-native security orchestration platform built around Hermes Agent.

Mission → Scope → Policy → Capability → Agent → Tool → Evidence → Finding → Review

## Security model

The security boundary is the product. Every execution flows through a single
enforcement chain owned by Hermes Security OS:

```
Agent → Broker → Policy → Scope → Capability → Sandbox → Tool
```

- **No mission scope = No execution** — scope is typed (domain, IP/CIDR, URL,
  repository, cloud account) with exclusions that always win.
- **Deny-by-default policy** — an unknown capability, unknown agent, missing
  authorization, or missing allow rule is a denial.
- **Tool Broker is the sole execution ingress** — agents hold no direct tool
  references.
- **Audit trail** — every policy decision and tool execution is recorded in a
  hash-chained, tamper-evident audit log.
- **High-risk capabilities require human approval** (e.g. `exploit.validate`).

See [SECURITY.md](SECURITY.md) and [docs/adr/](docs/adr/) for the threat model,
trust boundaries, and architecture decisions.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python run_mission.py
```

Run the checks:

```bash
python tools/run_tests.py   # lightweight runner
python -m pytest            # full suite
ruff check .
mypy
```

## Repository layout

- `core/scope/` — mission scope model & matching engine
- `core/policy/` — deny-by-default policy engine and policy rules
- `core/capabilities/` — capability registry and schema
- `core/audit/` — hash-chained audit log
- `core/evidence/` — evidence store
- `mcp/tool_broker.py` — the broker (sole execution ingress)
- `agents/` — mission agent stubs (Commander, Recon, Web Mapper, Vuln, Evidence, Reviewer)
- `docs/adr/` — architecture decision records
- `docs/integrations/hermes.md` — Hermes runtime integration notes