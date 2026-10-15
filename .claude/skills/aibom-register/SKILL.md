---
name: aibom-register
description: Use when adding, updating or removing any AI tool, skill, agent, subagent, MCP server, model, dataset or container image in the KubeSearch AI repository. Registers it in ai-bom/inventory.yaml and rebuilds the signed CycloneDX BOM so it meets the CISA 2026 SBOM minimum elements and the G7 SBOM-for-AI elements.
version: 1.0.0
license: Apache-2.0
---

# Register AI components in the BOM

Read `docs/SBOM_STANDARD.md` first. Do this in the same change that adds the component.

1. Open `ai-bom/inventory.yaml` and add or edit one entry. Required for every entry: `id`, `kind`
   (`skill`, `agent`, `tool`, `model`, `mcp-server`, `dataset`, `ai-system`, `infrastructure`),
   `name`, `version`, `producer`, `license`, `origin` (`first-party` or `third-party`),
   `identifiers.purl`, and either `path` (a repo path, hashed automatically) or `hash`.
2. For a skill or agent from a third party, take producer, license and version from its own files or
   repository. For a model, take the weights digest from `ollama show <tag> --modelfile` (the
   `FROM` blob) and add `properties.ollama-tag`. For an image, pin the digest and add `properties.image`.
3. **Write `unknown` for anything you cannot verify.** Never invent a producer, version, license or
   hash. Text beginning `unknown:` keeps your reason.
4. Models need `g7.identifier`, `timestamp`, `properties`, `input_output`, `training`, a
   `description`, and at least one `external_references` entry. Datasets need `g7.content`,
   `provenance`, `statistics`, `sensitivity`. The AI system entry lists its components in `depends_on`.
5. For a skill from `npx skills add`, copy `computedHash` from `skills-lock.json` into
   `properties.skills-lock-hash`.
6. Run, from the repository root:
   `scripts/bom.sh build` then `scripts/bom.sh check`. Signing (`scripts/bom.sh sign`) needs the key passphrase and is run by the owner in a terminal.
   Fix every error. Commit `ai-bom/` together with the change.

Python in this repository always runs through `uv`.
