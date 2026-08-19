# ADR-0002: Mission Scope & Authorization Model

- **Status:** Accepted
- **Date:** 2026-08-19

## Context

The MVP must guarantee that every execution targets an authorized asset.
Historically, scope was a flat list of strings with exact-match semantics, which
allowed trivial bypasses (e.g. `api.example.test` when only `example.test` was
scoped).

## Decision

Introduce a typed scope model (`core/scope/scope.py`):

- **Target types:** `domain`, `ip`, `cidr`, `url`, `repository`, `cloud_account`.
- **Wildcard domains:** `*.example.test` matches subdomains but not the apex;
  `example.test` matches the apex and its subdomains.
- **CIDR matching** via `ipaddress`; URL targets match on extracted hostname.
- **Exclusions always win**: an excluded target is out of scope regardless of any
  inclusion.
- **Authorization contract:** a mission must carry an authorization reference and
  must not be expired. Missions without scope or with empty targets are invalid
  and cannot execute.
- Scope entries are normalized before matching (lowercase, scheme stripped, path
  canonicalized).

## Consequences

- `MissionScope.from_mission()` validates and normalizes scope at load time.
- The policy engine and broker both call the scope matcher; a target that is
  out-of-scope is denied before any capability or tool logic runs.
- Authorization expiration is checked at decision time, not load time.

## References

- `core/scope/scope.py`
- `SECURITY.md` §1 security rule
