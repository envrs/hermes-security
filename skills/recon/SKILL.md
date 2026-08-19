# Recon Skill — template

Purpose: asset discovery, DNS/subdomain enumeration, basic fingerprinting.

Structure:
- `manifest.yaml` — metadata (id, version, author)
- `permissions.yaml` — capability & scope requirements
- `input.schema.json` — input contract
- `output.schema.json` — output contract
- `SKILL.md` — human-facing guidance (this file)

Examples and tests should live under `tests/` inside the skill folder.
