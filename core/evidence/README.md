# Evidence Store (MVP)

Simple evidence store for mission artifacts. Stores binary artifacts under `artifacts/` and writes a `metadata.jsonl` manifest with per-artifact metadata (mission, agent, sha256, timestamp).

API (Python): `EvidenceStore(base_dir)` with `save_artifact(filename, data_bytes, mission_id, agent, meta)` and `list_artifacts()`.
