# SBOM and AI-BOM standard

KubeSearch AI publishes one signed CycloneDX 1.7 bill of materials, `ai-bom/kubesearch-ai.cdx.json`.
It covers the software dependencies and every AI tool, skill, agent, model, MCP server, dataset
and AI system the project uses. It is built to meet:

- **CISA, *2026 Minimum Elements for a Software Bill of Materials*, v2.1, 29 July 2026**
  (co-authored with NSA, FBI and 15 other agencies). Replaces the 2021 NTIA elements.
- **G7 Cybersecurity Working Group, *Software Bill of Materials for AI: Minimum Elements*,
  May 2026.** CISA's document says it adds no AI fields of its own and points here. The G7 elements
  are *in addition to* the CISA ones, and they are voluntary.

Neither document is a compliance regime and this project has not been audited against either.

## The rule for every AI tool, skill and agent

1. **Register it in the same commit that adds it**, in `ai-bom/inventory.yaml`. That covers
   `.claude/skills/*`, `.claude/agents/*.md`, `skills-lock.json` entries, `.mcp.json` servers, any
   Ollama model named in `services/src/kubesearch/config.py`, container images in `k8s/`,
   datasets and runbooks, and the agents and MCP servers this project ships.
2. **Never guess a value.** Write `unknown`. The BOM then declares the field unknown explicitly, as
   CISA's *Explicitly Identifying Unknown Information* requires. Do not invent a producer, a
   version, a license or a hash.
3. **Run `uv run --package kubesearch-aibom aibom build`** after changing the registry, a lockfile,
   or any registered file. It rewrites and re-signs the BOM only if the content changed.
4. **`aibom check` must pass before a commit.** `.githooks/pre-commit` runs it
   (`git config core.hooksPath .githooks`). CI should run the same command.
5. A new skill or agent that Claude Code (or any other coding agent) installs is not exempt. Whoever
   installs it registers it. `aibom check` fails on an unregistered one.

`aibom check` verifies registration, that the stored BOM matches its sources, every element below,
the CycloneDX schema, and the detached cosign signature.

## Commands

```bash
uv sync --package kubesearch-aibom            # once
uv run --package kubesearch-aibom aibom build        # regenerate when sources changed, then sign
uv run --package kubesearch-aibom aibom check        # what the hook and CI run
uv run --package kubesearch-aibom aibom report       # coverage and declared-unknown counts
uv run --package kubesearch-aibom aibom refresh-npm  # re-read licenses/authors from web/node_modules
```

## CISA 2026 minimum elements: where each one lives

Data fields (Appendix A of the CISA document):

| Element | CycloneDX field | How it is filled | Rule |
|---|---|---|---|
| SBOM Author | `metadata.authors[].name` | `sbom.author` in the registry | `CISA-SBOM-AUTHOR` |
| SBOM Author Signature | detached cosign signature `kubesearch-ai.cdx.json.sig`, verified with `ai-bom/cosign.pub`; referenced from `metadata.component.externalReferences` | `aibom sign` | `CISA-SBOM-SIGNATURE` |
| SBOM Data Format Name / Version | `bomFormat`, `specVersion` (1.7; 1.6 also accepted, older rejected) | fixed | `CISA-FORMAT-*` |
| SBOM Generation Context | `metadata.lifecycles[].phase` | `pre-build` (source and lockfiles, before any artifact exists) | `CISA-GEN-CONTEXT` |
| SBOM Timestamp | `metadata.timestamp` (RFC 3339, a subset of RFC 9557) | time of the last content change | `CISA-TIMESTAMP` |
| SBOM Tool Name / Version | `metadata.tools.components[]` | trivy and kubesearch-aibom, with versions | `CISA-TOOL` |
| SBOM Version | `serialNumber` (RFC 9562 UUID URN) plus integer `version` | version +1 only when content changes | `CISA-SBOM-VERSION` |
| Component Producer | `manufacturer.name` | registry; Go module host org and npm package author where proven, flagged `kubesearch:producer-source` | `CISA-C-PRODUCER` |
| Component Name | `name` | | `CISA-C-NAME` |
| Component Version | `version` | | `CISA-C-VERSION` |
| Component Identifiers | `purl`, `cpe`, `swhid` | purl for everything | `CISA-C-IDENTIFIER` |
| Component License | `licenses[]` (SPDX id, expression, or name) | registry, trivy, `ai-bom/npm-metadata.json` | `CISA-C-LICENSE` |
| Component Hash Value / Algorithm | `hashes[]` (`SHA-256`, `SHA-512`; MD5 and SHA-1 rejected) | model weights blob, binary, image manifest, lockfile integrity, or a directory digest | `CISA-C-HASH` |
| Component Dependency Relationship | `dependencies[]` | every component has an entry, even an empty one | `CISA-C-DEPENDENCY` |

Practices and processes:

| Element | How it is met |
|---|---|
| Coverage | Transitive dependencies from `go.mod`, `web/package-lock.json` (dev dependencies included) and `uv.lock`, plus every registered AI item. `CISA-COVERAGE` fails on dangling or unreachable components. |
| Explicitly Identifying Unknown Information | Property `kubesearch:unknown` lists the fields the author does not know (for example `producer,hash`). `aibom report` counts them. A missing field that is not declared is an error. |
| Machine-Processable Data | CycloneDX 1.7 JSON (ECMA-424), validated against the schema on every check. |
| Frequency | Every content change produces a new BOM version. The pre-commit hook blocks a commit while the BOM is stale. |
| Accommodation of Updates | The BOM is regenerated and re-signed; version and timestamp record the correction. |
| Distribution and Delivery | In the repository, and from the server at `GET /api/sbom` for authenticated users. |

The *Component Hash Value* element is defined for an executable component artifact. For a lockfile
dependency we record the artifact hash the lockfile proves (npm `integrity`, uv wheel hash). Go
modules and anything without a provable artifact are declared unknown. The target itself is
`unknown` at the pre-build phase.

## G7 SBOM for AI: where each cluster lives

The Metadata cluster is the CISA SBOM metadata above. Elements with a native CycloneDX field use it;
the rest are properties named `g7:<kind>:<element>` and `aibom check` requires each one to be present
or declared unknown (`G7-ELEMENT`).

| Cluster | Registry kind | Native fields | `g7:` properties |
|---|---|---|---|
| Models | `model` | name, version, producer, license, hash and algorithm, description, `externalReferences`, `modelCard.modelParameters` | `identifier`, `timestamp`, `properties`, `input-output`, `training` |
| Datasets | `dataset` | name, description, license, hash, dependency relationship, `data[]` | `content`, `provenance`, `statistics`, `sensitivity` |
| System level | `ai-system` | name, version, producer, `dependencies` (the system's components) | `timestamp`, `data-flow`, `data-usage`, `input-output`, `intended-application-area` |
| Infrastructure | `infrastructure`, `tool` | software components (images, runtimes, tools) | |
| Security properties | `ai-system` | | `security-controls`, `security-compliance`, `cybersecurity-policy`, `vulnerability-referencing` |
| KPIs | `ai-system` | | `security-metrics`, `operational-kpis` |

Skills and agents (Claude Code or this project's own) are registered as kinds `skill` and `agent`.
They use the CISA component fields; the hash is a directory digest (`kubesearch-dirhash-v1`: SHA-256
over `path\0file-sha256\n` lines of the files git tracks under the directory).

## Known gaps

- Component producers are unknown for about a fifth of the dependencies and licenses for a few; the
  BOM says so. Hashes are unknown for Go modules.
- The signing key is a project key held outside the repository. There is no transparency-log entry
  and no identity binding beyond the public key in `ai-bom/cosign.pub`. Release signing should move
  to keyless signing in CI.
- No VEX or CSAF statements are published yet. Scan the BOM with `trivy sbom` or Grype.
- G7 model `timestamp` and `training` are unknown for third-party models, and the security metrics and
  KPIs are unknown until the evaluation suite produces numbers.
- Generated from a developer machine, not a clean build. A post-build SBOM of the released image is
  still to do.
