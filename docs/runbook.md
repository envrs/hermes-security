# Hermes Security OS — Example Mission Runbook

This runbook demonstrates running an example mission end-to-end using the MVP
components and the P0 security boundary.

## Prereqs

- Python 3.10+ installed
- Virtualenv recommended

## Quickstart

1. Create and activate virtualenv

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
```

2. Run the example mission

```bash
python run_mission.py
```

You should see the security gates working:

- Recon and web mapper capabilities are authorized against the mission scope and
  run through the broker (status `ok`).
- The high-risk `exploit.validate` capability is **denied** (`approval-required`) —
  no approval has been granted.
- The audit log is verified (`Audit log integrity: True`) and evidence is
  persisted.

3. Inspect generated evidence and graph

- Evidence artifacts are stored under `core/evidence/store_data/artifacts`.
- Example graph produced by `core/graph/example_ingest.py` is
  `core/graph/example_graph.json`:

```bash
python core/graph/example_ingest.py
```

## Running the checks

```bash
python tools/run_tests.py
python -m pytest -q
ruff check .
mypy
```

## Security notes

- High-risk capabilities are gated by `core/policy/policy_engine.py` and require
  approval in the policy artifacts (`core/policy/policies/exploit.validate.yaml`).
- Use `mcp/tool_broker.py` to register adapters for real tools when integrating
  the Hermes runtime — every adapter is gated by the broker's policy and scope
  checks.
- There is no unrestricted host command execution in the MVP. The previous
  `exec_adapter` was removed until a real sandbox exists (see SECURITY.md §5).

## Extending the mission

Add targets, exclusions, or agents in `core/missions/example_mission.yaml`. The
mission schema lives in `core/missions/mission_schema.json`.