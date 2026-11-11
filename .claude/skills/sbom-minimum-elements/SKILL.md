---
name: sbom-minimum-elements
description: Use whenever work touches an SBOM, an AI SBOM (AIBOM), CycloneDX or SPDX output, supply-chain inventory, model or dataset provenance, or any claim about "CISA", "NTIA", "minimum elements", "SBOM compliance" or "SBOM for AI" in this repository, its Grafana dashboards, docs site, prompts or agents. Holds the house standard: CISA 2026 SBOM Minimum Elements (v2.1) for all software plus the G7 SBOM for AI Minimum Elements for AI systems, read from standards/*.json, built and checked by the shared aibom tool (tools/aibom), never claimed as compliance.
---

# SBOM minimum elements

## The standard

Every SBOM, AI SBOM, dashboard panel, document and agent answer in this repository measures against two documents, stored as data in `standards/`:

| File | Document | Applies to |
|---|---|---|
| `standards/cisa-sbom-2026.json` | CISA, 2026 Minimum Elements for a Software Bill of Materials (SBOM), version 2.1, 29 July 2026. Replaces NTIA 2021 and the CISA 2025 draft. | All software: 17 data fields (9 SBOM Metadata, 8 Component Data) and 6 practices |
| `standards/g7-sbom-for-ai-2026.json` | G7 Cybersecurity Working Group, Software Bill of Materials for AI: Minimum Elements, 2026 (BSI publication). | AI systems, on top of CISA: 50 elements in 7 clusters (Metadata, System Level Properties, Models, Datasets Properties, Infrastructure, Security Properties, Key Performance Indicators) |

The JSON files are the one home for element names, definitions, page numbers and source hashes. Do not retype element lists anywhere else: load them (`unitedcyber_aibom.coverage.standard(id)`, the docs site's `scripts/sync-content.mjs`). The tool ships a copy so other repositories work; a test keeps the copies identical.

## Rules

1. **Coverage, never compliance.** Neither document creates requirements (CISA Disclaimer p. 17; G7 Executive summary p. 1). Never write "compliant", "CISA certified" or a fixed percentage. Report element states from `coverage.assess()`: `complete`, `declared` (every gap stated as unknown), `missing`, or `not applicable` (the project has nothing of that kind).
2. **Use exact element names** from the JSON files. The 2021 names are gone: Supplier Name is now Component Producer, Author of SBOM Data is SBOM Author, Other Unique Identifiers is Component Identifiers, Depth is Coverage, Known Unknowns is Explicitly Identifying Unknown Information, Automation Support is Machine-Processable Data, and Access Control was removed.
3. **Register every AI item in the same commit that adds it**, in the project's `ai-bom/inventory.yaml`: skills (`.claude/skills`, `.agents/skills`, `skills-lock.json`), agents, prompts (system prompts and prompt documents, matched by `config.prompt_files`), models (`aibom import-ollama`), MCP servers, datasets, AI systems, build and security tools, container images. `aibom check` fails on an unregistered one.
4. **State unknowns, never guess.** Write `unknown` or `"unknown: <reason>"`. The BOM then carries a `minimum-elements:unknown` property naming the element id. Do not infer a producer from a package scope, a model family or a name.
5. **One organization name:** SBOM Author and first-party Producer are `United Cyber LLC`.
6. **Hashes:** IANA names (`SHA-256`, `SHA-512`); SHA-1 and MD5 are recorded but do not count. A model hash is the weights blob digest, not a manifest digest.
7. **No secrets or personal data in a BOM:** no e-mail addresses, local paths, tokens or license texts. Never point the registry at secret files.
8. **Sign with the company key**, never commit it: `aibom build` signs with `UNITEDCYBER_COSIGN_KEY` (default `~/.config/unitedcyber/cosign.key`), detached, no transparency-log upload. Each repository commits `ai-bom/cosign.pub`.
9. **Pin tools** exactly and use releases at least 7 days old (`tools/aibom/pyproject.toml`, `[tool.uv] exclude-newer`).

## The shared tool

`~/ai-observability/tools/aibom` (package `unitedcyber-aibom`) serves every United Cyber LLC project: CircleCI AI Observability, the MicroK8s AI/ML platform and KubeSearch AI. Run it from a project root:

```bash
uv run --frozen --project ~/ai-observability/tools/aibom aibom import-ollama  # after pulling or rebuilding a model
uv run --frozen --project ~/ai-observability/tools/aibom aibom build          # rebuild when sources change, then sign
uv run --frozen --project ~/ai-observability/tools/aibom aibom check          # pre-commit hook and CI gate
uv run --frozen --project ~/ai-observability/tools/aibom aibom report         # coverage per standard
```

| Concern | Path |
|---|---|
| Registry and per-project settings | `ai-bom/inventory.yaml` (`config:` block), generated `ai-bom/models.yaml`, committed cache `ai-bom/npm-metadata.json` (`aibom refresh-npm`) |
| Build (Trivy for packages, registry for AI items) | `tools/aibom/src/unitedcyber_aibom/build.py`, `software.py`, `ollama.py` |
| Element checks, shared with the agent | `tools/aibom/src/unitedcyber_aibom/coverage.py` (standard library only) |
| Gate | `validate.py`, `aibom check` in `.circleci/config.yml` and `run_local_pipeline.py`, `.githooks/pre-commit` |
| Signing | `sign.py` (Cosign 2.6.5) |
| Dashboard and API (CircleCI AI Observability) | `circleci-agent/minimum_elements.py`, `GET /api/v1/sbom`, `/signature`, `/public-key`, `/coverage` |
| Prometheus metrics | `circleci_sbom_minimum_elements`, `circleci_sbom_practice_met` |
| Docs | `docs-site/docs/circleci/sbom.mdx`, `docs-site/docs/develop/sbom-toolchain.mdx`, generated `docs-site/docs/reference/sbom-minimum-elements.mdx` |

## Updating a standard

1. Download the PDF into the session scratchpad, extract text with `pdftotext -layout`, record its SHA-256.
2. Edit `standards/<id>.json` (verbatim names and definitions, pages), copy it to `tools/aibom/src/unitedcyber_aibom/standards/`; `test_vendored_standards_match_the_source_of_truth` fails until both match.
3. Add a check for each new element id in `coverage.py`; `test_every_element_has_a_check` fails until every element has one.
4. Rebuild and re-sign every project's BOM.
