# Hermes Security OS — TODO

> AI-native security orchestration platform built around Hermes Agent, with
> capability-based authorization, isolated execution, evidence-first findings,
> attack-surface intelligence, and human approval controls.

## Status Legend

- [ ] Not started
- [-] In progress
- [x] Completed
- [!] Blocked / requires decision

---

# 0. MVP Definition & Security Contract

## MVP Goal

Mission → Scope → Policy → Capability → Agent → Tool → Evidence → Finding → Review

### Success Criteria

- [x] Define MVP scope & success criteria.
- [x] Define baseline mission lifecycle.
- [x] Define initial agent roster.
- [x] Define initial capability model.
- [x] Define evidence-first architecture.
- [x] Define explicit security threat model.
- [x] Define trust boundaries between Hermes, broker, agents, tools, and host.
- [x] Define production security invariants.
- [x] Define prohibited operations for MVP.
- [x] Define human-approval requirements.
- [x] Define authorization/scope contract.
- [x] Add `SECURITY.md`.
- [x] Add security architecture decision records (`docs/adr/`).

### MVP Security Invariants

- [x] Agents cannot bypass the Tool Broker.
- [ ] Hermes cannot expand its own capabilities.
- [x] Every execution has a mission context.
- [x] Every execution is scope-checked.
- [x] Every privileged execution is policy-checked.
- [x] High-risk operations require explicit approval.
- [ ] Evidence is immutable after finalization.
- [x] Every security action is auditable.
- [ ] Credentials never enter agent prompts unnecessarily.
- [x] Tool outputs cannot redefine authorization policy.

---

# 1. Repository Foundation

- [x] Scaffold `hermes-security/`.
- [x] Establish monorepo/package structure.
- [x] Add README.
- [x] Add development documentation.
- [x] Add CI workflow.
- [x] Add lightweight test runner.
- [x] Add `pyproject.toml`.
- [x] Standardize Python version (>=3.10).
- [x] Add dependency locking (`requirements.txt` + `requirements-dev.txt`).
- [ ] Add pre-commit configuration.
- [x] Add Ruff.
- [x] Add MyPy/Pyright.
- [x] Add security linting (Ruff security rule set).
- [ ] Add dependency vulnerability scanning.
- [ ] Add SBOM generation.
- [ ] Add release/versioning policy.

---

# 2. Mission System

- [x] Create mission object schema.
- [x] Add example mission.
- [x] Add mission runbook.
- [x] Add mission state machine (state field + executable-state gate in policy engine).
- [ ] Add mission lifecycle events.
- [ ] Add mission cancellation.
- [ ] Add mission timeout.
- [ ] Add mission budget.
- [ ] Add mission concurrency limits.
- [x] Add mission scope inheritance (scope model + authorization contract).
- [ ] Add mission snapshots.
- [ ] Add mission replay.
- [ ] Add mission export/import.
- [ ] Add mission validation API.

### Mission States

- [x] `draft` (declared in state machine)
- [ ] `pending_authorization`
- [x] `authorized` (executable)
- [x] `running` (executable)
- [ ] `paused`
- [x] `approval_required` (gating deny in policy engine)
- [ ] `completed`
- [ ] `failed`
- [ ] `cancelled`
- [ ] `expired` (enforced via authorization expiration)

---

# 3. Scope & Authorization

- [x] Implement first-class target scope model (`core/scope/`).
- [x] Support domain scope.
- [x] Support IP/CIDR scope.
- [x] Support URL scope.
- [x] Support repository scope.
- [x] Support cloud-account scope.
- [x] Support explicit exclusions.
- [x] Support authorization expiration.
- [x] Support authorization reference/ID.
- [x] Implement scope matching engine.
- [x] Add scope normalization.
- [x] Add scope conflict detection (exclusions always win).
- [x] Add out-of-scope execution tests.
- [x] Add authorization verification before execution.

### Security Rule

`No mission scope = No execution`

---

# 4. Policy Engine

- [x] Implement policy engine skeleton.
- [x] Add capability permissions model.
- [x] Implement deny-by-default.
- [x] Implement allow rules.
- [x] Implement deny rules.
- [x] Implement priority/order evaluation (deny wins over allow).
- [x] Implement mission-aware policies.
- [x] Implement agent-aware policies.
- [x] Implement target-aware policies.
- [x] Implement risk levels (risk classes in capability registry).
- [x] Implement approval requirements.
- [x] Implement rate limits.
- [ ] Implement concurrency limits.
- [ ] Implement time restrictions.
- [ ] Implement credential restrictions.
- [ ] Implement network restrictions.
- [x] Implement policy simulation.
- [x] Implement policy explanation.
- [x] Add policy decision audit records.

### Policy Decision

```text
REQUEST
   ↓
IDENTITY
   ↓
MISSION
   ↓
SCOPE
   ↓
CAPABILITY
   ↓
POLICY
   ↓
RISK
   ↓
APPROVAL
   ↓
ALLOW / DENY
```

---

# 5. Capability Registry

- [x] Create capability registry (`core/capabilities/registry.py`).
- [x] Define permission model.
- [x] Define capability schema (`capability_schema.json`).
- [x] Add capability versioning.
- [x] Add capability ownership.
- [x] Add capability risk classification (six risk classes).
- [ ] Add required permissions.
- [x] Add required evidence policy.
- [x] Add input/output schemas.
- [x] Add capability dependencies.
- [ ] Add capability lifecycle.
- [x] Add capability deprecation (schema + registry flag).
- [x] Add capability test suite.

### Risk Classes

- `read`
- `analysis`
- `network`
- `execution`
- `privileged`
- `destructive`

---

# 6. Capability Tokens

- Design short-lived capability token.
- Bind token to mission.
- Bind token to agent.
- Bind token to capability.
- Bind token to target scope.
- Add expiration.
- Add nonce/request ID.
- Add token revocation.
- Add token delegation.
- Add token audit trail.
- Prevent capability escalation.
- Add replay protection.
- Add token validation tests.

---

# 7. Tool Broker

- [x] Implement MCP tool broker simulation.
- [x] Add registered adapters.
- [x] Add ToolBroker tests.
- [ ] Implement production broker interface.
- [x] Implement request validation.
- [x] Implement capability authorization.
- [x] Implement scope enforcement.
- [x] Implement input sanitization (schema-validated params).
- [x] Implement output validation.
- [x] Implement timeout handling.
- [ ] Implement cancellation.
- [ ] Implement retry policy.
- [x] Implement rate limiting (via policy engine).
- [ ] Implement tool health checks.
- [ ] Implement tool version tracking.
- [x] Implement execution receipts.

### Golden Rule

```
Agent → Broker → Policy → Capability → Sandbox → Tool
```

Never:

```
Agent → arbitrary tool
```

---

# 8. Hermes Runtime Integration

- [x] Add Hermes adapter POC.
- [x] Add Hermes integration documentation.
- [ ] Replace POC with real Hermes runtime integration.
- [ ] Implement HTTP/RPC client where appropriate.
- [ ] Implement authentication.
- [ ] Implement connection lifecycle.
- [ ] Implement Hermes health checks.
- [ ] Implement request correlation IDs.
- [ ] Implement runtime telemetry.
- [ ] Implement runtime timeout/cancellation.
- [ ] Implement Hermes failure recovery.
- [ ] Implement Hermes session isolation.
- [ ] Implement Hermes capability restrictions (gated via broker policy).
- [ ] Implement Hermes execution receipts.

### Important Boundary

Hermes is an **agent runtime**.

Hermes must not become the:

- authorization authority
- scope authority
- credential authority
- evidence authority
- audit authority
Those belong to Hermes Security OS.

---

# 9. Agent Framework

- Add Commander stub.
- Add Recon stub.
- Add Web Mapper stub.
- Add Vulnerability Analyst stub.
- Add Evidence Agent stub.
- Add Reviewer stub.
- Define agent manifest schema.
- Define agent lifecycle.
- Define agent identity.
- Define agent capabilities.
- Define agent resource limits.
- Define agent memory boundaries.
- Define agent trust levels.
- Define agent tool permissions.
- Implement agent registration.
- Implement agent health.
- Implement agent cancellation.
- Implement agent execution receipts.

---

# 10. Agent Team Orchestration

- Implement task model.
- Implement task state machine.
- Implement task dependencies.
- Implement task priority.
- Implement task timeout.
- Implement task retry.
- Implement task cancellation.
- Implement task budgets.
- Implement task ownership.
- Implement task delegation.
- Implement parallel execution.
- Implement task deduplication.
- Implement task result correlation.
- Implement task graph.

### Initial Team

```
Commander
├── Recon
├── Web Mapper
├── Vulnerability Analyst
├── Evidence Agent
└── Reviewer
```

Do not add dozens of agents until the orchestration primitives are stable.

---

# 11. Security Sandbox

- Harden `exec_adapter`.
- Remove unrestricted host execution.
- Implement container execution.
- Implement read-only filesystem mode.
- Implement ephemeral workspace.
- Implement network isolation.
- Implement egress allowlist.
- Implement CPU limits.
- Implement memory limits.
- Implement process limits.
- Implement execution timeout.
- Implement filesystem quotas.
- Implement artifact extraction.
- Implement sandbox cleanup.
- Add sandbox escape tests.
- Evaluate Firecracker for higher-isolation workloads.

### Execution Boundary

```
Agent
  ↓
Broker
  ↓
Policy
  ↓
Sandbox
  ↓
Tool
  ↓
Artifact
```

---

# 12. Credentials & Secrets

- Define secret-handling policy.
- Prevent secrets in prompts.
- Prevent secrets in logs.
- Implement secret references.
- Implement short-lived credentials.
- Implement credential injection inside sandbox.
- Implement credential scope.
- Implement credential expiration.
- Implement secret redaction.
- Add secret-leak tests.
- Integrate external secret manager later.

---

# 13. Evidence Fabric

- [x] Implement EvidenceStore.
- [x] Define artifact schema (metadata entry schema).
- [x] Add evidence IDs (entry id).
- [x] Add evidence hashes (sha256).
- [x] Add provenance (agent + capability metadata).
- [x] Add timestamps.
- [x] Add mission linkage.
- [x] Add agent linkage.
- [x] Add capability linkage (metadata).
- [ ] Add tool linkage.
- [ ] Add immutable finalization.
- [ ] Add evidence chain.
- [ ] Add evidence retention policy.
- [ ] Add evidence search API.
- [ ] Add evidence export.
- [x] Add evidence integrity verification (sha256).

---

# 14. Finding System

- Define finding schema.
- Define finding lifecycle.
- Link finding → evidence.
- Link finding → asset.
- Link finding → mission.
- Link finding → agent.
- Link finding → capability.
- Add severity.
- Add confidence.
- Add CWE mapping.
- Add CVE mapping.
- Add CVSS support.
- Add remediation.
- Add duplicate detection.
- Add false-positive state.
- Add verification state.
- Add remediation state.
- Add retest state.

### Finding Lifecycle

```
candidate
   ↓
triaged
   ↓
validated
   ↓
confirmed
   ↓
reported
   ↓
remediation
   ↓
retest
   ↓
resolved
```

---

# 15. Attack Surface Graph

- Define attack-surface schema.
- Add example ingestion.
- Define canonical asset model.
- Define graph relationships.
- Add graph versioning.
- Add asset deduplication.
- Add asset confidence.
- Add asset provenance.
- Add asset lifecycle.
- Add graph diffing.
- Add attack-surface change detection.
- Persist graph in production database.
- Add graph query API.
- Add graph visualization API.

### Initial Nodes

```
Organization
Domain
Subdomain
IP
Certificate
Service
Application
Endpoint
API
Repository
Technology
Cloud Resource
Vulnerability
Finding
Evidence
```

---

# 16. Persistence

## PostgreSQL

- Define relational schema.
- Add migrations.
- Persist missions.
- Persist agents.
- Persist tasks.
- Persist policies.
- Persist capabilities.
- Persist findings.
- Persist audit events.

## Graph

Evaluate:

- PostgreSQL graph extension
- Neo4j
- Other graph backend
Do not commit to a graph database until the graph query requirements are proven.

## Object Storage

- Store large evidence artifacts.
- Store screenshots.
- Store tool outputs.
- Store reports.
- Implement retention policies.

---

# 17. Event System

- Define event envelope.
- Define event IDs.
- Define correlation IDs.
- Define causation IDs.
- Define event versioning.
- Implement event bus.
- Implement event persistence.
- Implement event replay.
- Implement dead-letter queue.
- Implement idempotent consumers.

### Core Events

```
MissionCreated
MissionAuthorized
TaskCreated
TaskStarted
CapabilityRequested
CapabilityDenied
CapabilityApproved
ToolExecutionStarted
ToolExecutionCompleted
EvidenceCreated
FindingCreated
FindingValidated
ApprovalRequested
ApprovalGranted
ApprovalDenied
MissionCompleted
```

---

# 18. Human Approval System

- Define approval request schema.
- Define approval states.
- Add approval expiration.
- Add approver identity.
- Add approval reason.
- Add approval audit record.
- Add approval UI/API.
- Add emergency cancellation.
- Add approval policy rules.
- Add high-risk capability gating.

### Rule

```
High-risk capability
        ↓
Approval Request
        ↓
Human Decision
        ↓
Short-lived Capability Token
        ↓
Execution
```

---

# 19. Observability & Audit

- [ ] Structured application logs.
- [x] Security audit log (`core/audit/audit_log.py`, hash-chained, tamper-evident).
- [ ] Agent execution telemetry.
- [ ] Tool execution telemetry.
- [ ] Mission metrics.
- [ ] Capability metrics.
- [ ] Finding metrics.
- [ ] Policy decision metrics.
- [ ] Hermes runtime metrics.
- [ ] OpenTelemetry integration.
- [ ] Trace correlation.
- [ ] Error tracking.
- [ ] Security event dashboard.

---

# 20. API

- Mission API.
- Agent API.
- Task API.
- Capability API.
- Policy API.
- Evidence API.
- Finding API.
- Approval API.
- Graph API.
- Audit API.
- Health API.
- Metrics API.

---

# 21. Web Console

## MVP UI

- Mission dashboard.
- Mission detail.
- Agent status.
- Task graph.
- Live execution timeline.
- Evidence explorer.
- Finding inbox.
- Approval queue.
- Attack-surface graph.
- Audit log.

## Later

- Policy editor.
- Capability explorer.
- Agent builder.
- Skill registry.
- Mission designer.
- Graph exploration.
- Security analytics.

---

# 22. External Security Tools

Add integrations only after the broker/security boundary is stable.

- DNS intelligence.
- HTTP analysis.
- Browser automation.
- Technology detection.
- Source-code analysis.
- Dependency analysis.
- Secret detection.
- Vulnerability intelligence.
- Cloud configuration analysis.
- Container security.
- IaC security.
All integrations must use:

```
Capability
→ Policy
→ Scope
→ Broker
→ Sandbox
→ Evidence
```

---

# 23. Knowledge & Intelligence

- CVE ingestion.
- CWE knowledge.
- CVSS knowledge.
- Technology fingerprint database.
- Security taxonomy.
- Finding classification.
- Attack-pattern knowledge.
- Threat-intelligence ingestion.
- Knowledge graph enrichment.
- Agent context retrieval.
- Evidence-aware retrieval.

---

# 24. Security Testing

## Unit

- [x] PolicyEngine tests.
- [x] EvidenceStore tests.
- [x] ToolBroker tests.
- [x] Mission tests (scope + authorization).
- [x] Scope tests.
- [x] Capability tests.
- [ ] Token tests.
- [ ] Finding tests.
- [x] Approval tests (gating + approval-required deny).

## Integration

- [ ] Broker → sandbox.
- [ ] Broker → Hermes.
- [ ] Hermes → agent.
- [x] Agent → capability (through broker).
- [x] Capability → tool (adapters).
- [x] Tool → evidence (persisted in run_mission).
- [ ] Evidence → finding.
- [ ] Finding → reviewer.

## Security

- [x] Out-of-scope target tests.
- [x] Capability escalation tests (deny-beats-allow).
- [ ] Token replay tests.
- [ ] Prompt-injection resistance tests.
- [ ] Tool-output injection tests.
- [ ] Sandbox isolation tests.
- [ ] Secret leakage tests.
- [x] Audit integrity tests.
- [x] Approval bypass tests (unknown/unauthorized agents).
- [x] Agent impersonation tests (unknown-agent deny).

---

# 25. End-to-End MVP

- [x] Create authorized test mission.
- [x] Validate scope.
- [x] Start Commander.
- [x] Commander creates tasks (plan).
- [x] Delegate to Recon.
- [x] Discover test assets.
- [x] Delegate to Web Mapper.
- [x] Analyze test application.
- [ ] Generate candidate finding.
- [x] Collect evidence.
- [ ] Reviewer validates finding.
- [ ] Generate final report.
- [x] Persist all artifacts.
- [x] Verify complete audit trail.
- [x] Demonstrate policy denial.
- [x] Demonstrate approval gate.
- [ ] Demonstrate cancellation.
- [ ] Demonstrate sandbox isolation.

### MVP Demo

```
Authorized Test Target
        ↓
Mission
        ↓
Commander
        ↓
Recon
        ↓
Web Mapper
        ↓
Candidate Finding
        ↓
Evidence
        ↓
Reviewer
        ↓
Finding
        ↓
Report
```

---

# 26. Production Hardening

- Threat model review.
- Dependency audit.
- Container image scanning.
- SBOM.
- Supply-chain verification.
- Signed releases.
- Secret management.
- TLS everywhere.
- Authentication.
- RBAC.
- Tenant isolation.
- Database encryption.
- Evidence encryption.
- Backup/restore.
- Disaster recovery.
- Rate limiting.
- Abuse prevention.
- Security incident response plan.

---

# 27. Documentation

- Basic runbook.
- Hermes integration documentation.
- Architecture overview.
- Security model.
- Threat model.
- Mission specification.
- Capability specification.
- Policy specification.
- Agent specification.
- Tool Broker specification.
- Evidence specification.
- Finding specification.
- Approval specification.
- API documentation.
- Developer guide.
- Operator guide.
- Deployment guide.
- Security guide.

---

# 28. Backlog

- Multi-tenant architecture.
- Distributed workers.
- Kubernetes deployment.
- Firecracker execution backend.
- Multi-model routing.
- Local model support.
- Agent memory service.
- Long-term security memory.
- Continuous attack-surface monitoring.
- CI/CD security integration.
- GitHub App integration.
- Cloud account integrations.
- Slack/Discord/Telegram notifications.
- Scheduled missions.
- Security posture scoring.
- Organization-wide risk graph.
- AI-generated remediation patches.
- Automated remediation verification.
- Skill evaluation framework.
- Skill versioning.
- Skill improvement pipeline.
- Agent evaluation benchmark.
- Security-agent benchmark suite.

---

# 29. Definition of Done

A feature is not considered complete until:

- Schema/API defined.
- Authorization rules defined.
- Unit tests added.
- Integration tests added where applicable.
- Audit events implemented.
- Error handling implemented.
- Security boundaries tested.
- Documentation updated.
- Example/runbook updated.
- CI passes.
- No unrestricted execution introduced.

---

# 30. Local Development

```
python run_mission.py

python tools/run_tests.py

pytest

ruff check .

python -m mypy .
```

Future:

```
docker compose up

python -m hermes_security.missions.run \
  --mission examples/missions/demo.yaml
```

---

# 31. Current Priority Order

P0 — Security Boundary

- [x] 1. Scope engine
- [x] 2. Deny-by-default policy
- [x] 3. Capability model
- [x] 4. Tool Broker enforcement
- [ ] 5. Sandbox (unrestricted `exec_adapter` removed until a real sandbox exists)
- [ ] 6. Secrets boundary
- [x] 7. Audit trail
P1 — Runtime
- [ ] 8. Real Hermes integration
- [ ] 9. Agent manifests
- [ ] 10. Task orchestration
- [ ] 11. Capability tokens
- [ ] 12. Approval system

P2 — Intelligence
13. Evidence lifecycle
14. Finding lifecycle
15. Attack-surface persistence
16. Knowledge graph
17. Security intelligence

P3 — Product
18. API
19. Web console
20. Observability
21. External tools

P4 — Scale
22. Distributed workers
23. Multi-tenancy
24. Continuous monitoring
25. Skill/agent evaluation
26. Self-improvement pipeline

---

# 32. Next Actions (short-term)

- [x] Lock P0: finalize `SECURITY.md` + mission security contract.
- [x] Implement scope model & reject executions without scope.
- [x] Harden `exec_adapter` or remove it from CI until sandboxed. *(removed)*
- [x] Gate Hermes adapter behind broker policy checks and short-lived tokens. *(policy-gated; short-lived tokens pending)*
- [x] Add ADRs describing the security boundary & execution flow.

## Next up (after P0)

1. Approval system (approval request/decision objects + UI/API) so high-risk
   capabilities can actually be granted.
2. Short-lived capability tokens bound to mission/agent/capability/scope with
   revocation and replay protection.
3. Sandbox backend (container execution, read-only fs, egress allowlist,
   resource limits) to replace the removed `exec_adapter`.
4. Mission state machine with lifecycle events and cancellation/timeout.
5. Secrets boundary: secret references, injection inside sandbox, redaction.

---

# 33. Notes

The main architectural change is to make the security contract and enforcement the hard gate before integrating the Hermes runtime. This prevents Hermes from becoming the authorization or audit authority and keeps the Security OS in control of sensitive operations.

Refer to the runbook and `docs/integrations/hermes.md` for adapter POCs and integration notes.

---

# 34. Definition of Done reminder

Follow the checklist under section 29 for each feature to be considered complete.
