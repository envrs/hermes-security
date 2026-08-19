# Hermes Runtime Integration

This document describes the minimal approach used in the MVP to integrate the
Hermes agent runtime with the Tool Broker.

## Boundary

Hermes is an **agent runtime**. It must never become the authorization, scope,
credential, evidence, or audit authority. Those belong to Hermes Security OS.

Every Hermes invocation is routed through the Tool Broker, which enforces policy
and scope before the runtime is reached.

```
Agent → Broker → Policy → Scope → Capability → hermes.run → Hermes runtime
```

## Adapter

`mcp/tool_broker.py` provides `hermes_adapter(ctx)`, a simulated Hermes runtime
launcher. It is registered as the `hermes.run` capability and is gated by the
broker like any other tool: it is denied by default policy (no allow rule) and
classified as high-risk (execution) requiring approval.

```py
from mcp.tool_broker import ToolBroker, hermes_adapter

broker = ToolBroker(policy_engine, capabilities=capabilities, audit=audit)
broker.register("hermes.run", hermes_adapter)

receipt = broker.call(
    "hermes.run",
    mission,
    agent,
    target,
    params={"agent_manifest": {"name": "recon"}},
)
# receipt.status == "denied" unless a policy allow rule + approval exist
```

## Wiring a real Hermes runtime

1. Replace the `hermes_adapter` implementation with an RPC/HTTP client that talks
   to the Hermes control plane.
2. Negotiate authentication with Hermes using short-lived capability tokens scoped
   to the mission, agent, capability, and target.
3. Keep the broker as the only caller of the adapter. Never expose the Hermes
   client to agents.

## Security notes

- The current adapter is a POC and not hardened; do not run it against production
  credentials.
- Tool outputs are treated as untrusted data: they can never redefine policy or
  expand scope.