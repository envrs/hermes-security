"""Append-only, tamper-evident audit log.

Every security-relevant action (policy decision, tool execution, approval,
mission event) is recorded here. Entries are chained: each record carries the
hash of the previous record, so rewriting or deleting an entry breaks the chain
and is detectable via :meth:`AuditLog.verify`.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditError(Exception):
    """Raised for audit log integrity or IO failures."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_entry(entry: dict[str, Any]) -> str:
    to_hash = {k: v for k, v in entry.items() if k != "hash"}
    payload = json.dumps(to_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class AuditLog:
    """Append-only hash-chained audit log stored as JSONL."""

    def __init__(self, path: str | Path = "core/audit/audit_log.jsonl"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return ""
        with self.path.open() as f:
            lines = f.readlines()
        last_line = lines[-1] if lines else ""
        try:
            return str(json.loads(last_line)["hash"])
        except (KeyError, json.JSONDecodeError) as exc:
            raise AuditError("audit log tail is corrupted") from exc

    def record(self, event_type: str, **data: Any) -> dict[str, Any]:
        """Append a single audit record and return it."""
        entry: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "timestamp": _now_iso(),
            "type": event_type,
            "data": data,
            "prev_hash": self._last_hash,
        }
        entry["hash"] = _hash_entry(entry)
        with self.path.open("a") as f:
            f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()
        self._last_hash = entry["hash"]
        return entry

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise AuditError(f"corrupt audit entry: {exc}") from exc
        return out

    def verify(self) -> bool:
        """Recompute the hash chain; True only if every link is intact."""
        prev = ""
        for entry in self.entries():
            if entry.get("prev_hash") != prev:
                return False
            expected = _hash_entry(entry)
            if entry.get("hash") != expected:
                return False
            prev = entry["hash"]
        return True

    def count(self) -> int:
        return len(self.entries())

    def last_entry(self) -> dict[str, Any] | None:
        entries = self.entries()
        return entries[-1] if entries else None
