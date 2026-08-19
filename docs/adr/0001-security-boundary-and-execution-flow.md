# ADR-0001: Security Boundary & Execution Flow

- **Status:** Accepted
- **Date:** 2026-08-19

## Context

Hermes is an agent runtime. If Hermes (or any agent) is allowed to invoke tools,
authorize capabilities, or define scope directly, the security model collapses:
prompt injection or a compromised agent becomes a full compromise.

## Decision

All executions must pass through a single enforcement chain owned by Hermes
Security OS:

```
Agent → Broker → Policy → Scope → Capability → Sandbox → Tool
```

- The **Tool Broker** is the sole execution ingress. Agents hold no direct tool
  references.
- The **Policy Engine** is deny-by-default. There is no implicit allow.
- The **Scope engine** is the scope authority. `No mission scope = No execution`.
- **Hermes Security OS** is the authorization, scope, credential, evidence, and
  audit authority. Hermes is only an agent runtime.

## Consequences

- Adding a new execution path (a tool, adapter, or runtime) requires touching the
  broker — this is by design and is reviewed as a security boundary change.
- Agent runtime failures cannot bypass authorization because the broker is a
  separate component.
- Simpler to reason about: there is exactly one place where policy is enforced.

## References

- `SECURITY.md` §2 trust boundaries
- `mcp/tool_broker.py` (enforcement point)
