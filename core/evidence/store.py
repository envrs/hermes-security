from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class EvidenceStore:
    def __init__(self, base_dir: str = "core/evidence/store_data"):
        self.base_dir = Path(base_dir)
        self.artifacts_dir = self.base_dir / "artifacts"
        self.meta_file = self.base_dir / "metadata.jsonl"
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    def save_artifact(
        self,
        filename: str,
        data_bytes: bytes,
        mission_id: str,
        agent: str,
        meta: dict | None = None,
    ) -> dict[str, Any]:
        path = self.artifacts_dir / filename
        with open(path, "wb") as f:
            f.write(data_bytes)

        sha = hashlib.sha256(data_bytes).hexdigest()
        entry: dict[str, Any] = {
            "mission_id": mission_id,
            "agent": agent,
            "artifact_path": str(path.relative_to(self.base_dir)),
            "filename": filename,
            "sha256": sha,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if meta:
            entry["meta"] = meta

        with open(self.meta_file, "a") as mf:
            mf.write(json.dumps(entry) + "\n")

        return entry

    def list_artifacts(self) -> list[dict[str, Any]]:
        if not self.meta_file.exists():
            return []
        out: list[dict[str, Any]] = []
        with open(self.meta_file) as mf:
            for line in mf:
                line = line.strip()
                if not line:
                    continue
                out.append(json.loads(line))
        return out

    def get_artifact(self, filename: str) -> bytes | None:
        path = self.artifacts_dir / filename
        if not path.exists():
            return None
        return path.read_bytes()
