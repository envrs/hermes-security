"""Example ingestion: convert agent outputs into a simple graph JSON.

Conforms to attack_surface_schema.json.

This is a tiny helper for the MVP to demonstrate how recon/web_mapper outputs
map to nodes/edges.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_graph_from_outputs(outputs: dict[str, Any]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add_node(
        nid: str,
        ntype: str,
        props: dict[str, Any] | None = None,
        labels: list[str] | None = None,
    ) -> None:
        if nid in seen:
            return
        seen.add(nid)
        nodes.append({"id": nid, "type": ntype, "labels": labels or [], "properties": props or {}})

    for agent, out in outputs.items():
        if not out:
            continue
        # simple domain asset
        asset = out.get("asset") or out.get("domain") or out.get("target")
        if asset:
            add_node(asset, "domain", {"discovered_by": agent})
        endpoints = out.get("endpoints")
        if endpoints:
            for ep in endpoints:
                ep_id = f"{asset}{ep}"
                add_node(ep_id, "endpoint", {"path": ep})
                edges.append({"source": asset, "target": ep_id, "relation": "serves"})
        # evidence blobs
        evidence = out.get("evidence") or out.get("response")
        if evidence:
            ev_id = f"evidence:{agent}"
            add_node(ev_id, "evidence", {"from": agent})
            if asset:
                edges.append({"source": asset, "target": ev_id, "relation": "has_evidence"})

    return {"nodes": nodes, "edges": edges, "metadata": {"generated_by": "example_ingest"}}


if __name__ == "__main__":
    example = {
        "recon": {
            "asset": "example.test",
            "type": "domain",
            "evidence": [{"records": ["www.example.test"]}],
        },
        "web_mapper": {
            "endpoints": ["/", "/login"],
            "technology": ["nginx"],
            "response": {"status": 200},
        },
    }
    g = build_graph_from_outputs(example)
    p = Path("core/graph/example_graph.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(g, indent=2))
    print("wrote", p)
