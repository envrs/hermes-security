# ADR-0003: Deny-By-Default Policy Engine

- **Status:** Accepted
- **Date:** 2026-08-19

## Context

The original policy engine fell back to a `default` policy and only denied when a
target was out of scope or approval was explicitly required. Any capability not
in the registry, any agent not in the mission, or any gap in the rules silently
became an allow — an unacceptable default for a security platform.

## Decision

The policy engine is **deny-by-default**. A request is allowed only if every
stage passes, in order:

```
REQUEST → IDENTITY → MISSION → SCOPE → CAPABILITY → POLICY → RISK → APPROVAL → ALLOW/DENY
```

- Unknown capability → deny (`unknown-capability`).
- Unknown agent, or agent not a member of the mission → deny.
- Missing/expired authorization, missing scope → deny.
- Out-of-scope target → deny.
- No matching `allow` rule, or any matching `deny` rule → deny.
- `deny` rules take precedence over `allow` rules.
- Approval-gated capabilities produce `approval-required` (a gating deny until a
  human approves).
- Rate limits are enforced per mission+capability.
- Every evaluation produces a structured decision that can be explained
  (`explain()`) and simulated without side effects (`simulate()`), and is
  recorded to the audit log when not simulated.

## Consequences

- Adding a capability to the registry does **not** grant anything by itself; an
  explicit allow rule must also exist.
- Policy gaps fail closed instead of open.
- `check_permission()` remains as a compatibility wrapper over `evaluate()`.

## References

- `core/policy/policy_engine.py`
- `core/policy/policies/*.yaml`
- `SECURITY.md` §4.4 (T-1 mitigation)
