# Security

Hermes Security OS is an AI-native security orchestration platform. The security
model is the product: every execution, capability, and finding flows through an
enforcement boundary controlled by Hermes Security OS, never by the agent
runtime.

This document defines the threat model, trust boundaries, invariants, prohibited
operations, and human-approval requirements for the MVP.

---

## 1. Security Rule

> **No mission scope = No execution.**
> **No capability policy = No execution.**

There is no default allow. If a request cannot be positively authorized against
a mission scope and a capability policy, it is denied.

---

## 2. Trust Boundaries

```
                ┌───────────────────────────────────────────┐
                │            Hermes Security OS             │
                │  (authorization, scope, credential,       │
                │   evidence, audit authority)              │
                └───────────────────────────────────────────┘
                                    │
                    ┌───────────────┴───────────────┐
                    │        Tool Broker            │
                    │  (sole execution ingress)     │
                    └───────────────┬───────────────┘
                                    │
                    ┌───────────────┴───────────────┐
                    │            Sandbox            │
                    │  (isolated execution, egress  │
                    │   allowlist, ephemeral fs)    │
                    └───────────────┬───────────────┘
                                    │
                    ┌───────────────┴───────────────┐
                    │   Tool / Adapter / Hermes     │
                    │   agent runtime               │
                    └───────────────────────────────┘
```

Boundaries:

| # | Trust boundary | Owner | Enforcement |
|---|---|---|---|
| 1 | Hermes Security OS ↔ Broker | Security OS | Broker only accepts requests carrying a valid mission + capability + scope |
| 2 | Broker ↔ Sandbox | Security OS | Policy decision gates every dispatch; sandbox enforces OS/network/fs isolation |
| 3 | Sandbox ↔ Tool | Security OS | Tool receives only scoped inputs; outputs are validated before acceptance |
| 4 | Hermes runtime ↔ Security OS | Security OS | Hermes is an agent runtime, never an authorization/audit authority |

---

## 3. MVP Security Invariants

Every invariant is a hard requirement for MVP acceptance:

- [x] Agents cannot bypass the Tool Broker. *(enforced in `mcp/tool_broker.py`)*
- [ ] Hermes cannot expand its own capabilities.
- [x] Every execution has a mission context.
- [x] Every execution is scope-checked.
- [x] Every privileged execution is policy-checked.
- [x] High-risk operations require explicit approval.
- [ ] Evidence is immutable after finalization.
- [x] Every security action is auditable.
- [ ] Credentials never enter agent prompts unnecessarily.
- [x] Tool outputs cannot redefine authorization policy.

Status notes: items marked `[ ]` are in progress (evidence finalization,
credential handling, capability self-modification guard). Items marked `[x]` are
enforced in code for the P0 boundary.

---

## 4. Threat Model (MVP)

### 4.1 Assets at risk

- Mission authorization & scope definitions
- Capability registry and policy rules
- Capability tokens
- Evidence artifacts
- Audit log
- Target credentials/secrets
- Findings

### 4.2 Adversaries

| Adversary | Capabilities | Primary risk |
|---|---|---|
| Malicious agent (prompt-injected Hermes agent) | Full control of its own prompt/context | Capability escalation, out-of-scope targets, data exfiltration |
| Compromised tool/adapter | Arbitrary execution inside its sandbox | Sandbox escape, egress abuse |
| Compromised broker process | Process-level control of the broker | Bypass policy, forge audit |
| Insider operator | Legit access to console/API | Abuse approvals, unauthorized missions |

### 4.3 Principal threats

- **T-1 Capability escalation**: an agent requests a capability it was not granted,
  or a capability bound to a broader scope than its mission.
- **T-2 Out-of-scope execution**: an agent targets assets outside the mission scope
  (or inside an exclusion).
- **T-3 Policy bypass**: direct tool invocation without going through the broker.
- **T-4 Token replay**: replaying a short-lived capability token after expiry or
  after revocation.
- **T-5 Evidence tampering**: modifying evidence after finalization without
  detection.
- **T-6 Audit forgery**: rewriting or removing audit records.
- **T-7 Secret leakage**: credentials entering agent prompts, logs, or evidence.
- **T-8 Sandbox escape**: tool code escaping the execution sandbox.
- **T-9 Prompt injection / tool-output injection**: injected instructions or
  output causing the agent to act outside scope/policy.

### 4.4 Mitigations (P0)

- **T-1** → capability registry + policy rules + capability tokens bound to
  mission/agent/capability/scope; deny-by-default.
- **T-2** → scope engine with exclusions; broker enforces scope before dispatch.
- **T-3** → sole ingress: agents hold no direct tool reference, only the broker.
- **T-4** → short-lived tokens with nonce + revocation list + replay protection
  (post-P0, pending capability tokens).
- **T-5** → content-addressed evidence (sha256), immutable finalization.
- **T-6** → append-only hash-chained audit log (`core/audit/audit_log.py`).
- **T-7** → secret references only; redaction at log/evidence boundaries.
- **T-8** → sandbox with read-only fs, ephemeral workspace, egress allowlist,
  resource limits; no unrestricted host execution in MVP.
- **T-9** → output validation, no credentials in prompts, policy is
  code-only (tool outputs cannot define policy).

---

## 5. Prohibited Operations for MVP

The following are **never permitted** in the MVP, regardless of policy:

- [x] Unrestricted host command execution (`exec_adapter` removed until sandboxed).
- [ ] Writing to the authorization/scope/evidence/audit authorities from a tool
      or agent output.
- [ ] Modifying or deleting finalized evidence.
- [ ] Expanding a capability's own permissions or token scope.
- [ ] Accessing credentials outside an approved, scoped, short-lived reference.
- [ ] Targeting assets not in mission scope, or in an exclusion.
- [ ] Running a mission without an explicit authorization reference.

---

## 6. Human-Approval Requirements

High-risk capabilities (e.g. `exploit.validate`) require a human approval before
execution:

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

Rules:

1. Approval is per-request and carries an approver identity + reason.
2. Approvals expire and cannot be reused silently.
3. Denied approvals are audited and never silently retried.
4. A mission may define capabilities as `constraints` (e.g. destructive actions
   disabled), which the policy engine enforces as deny.

---

## 7. Reporting

Report security issues privately to the maintainers. Do not open a public issue
for active exploits. Include: affected component, reproduction steps, impact,
and any proposed fix.
