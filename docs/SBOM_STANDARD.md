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

> **Status: the commit gate is held (ADR-058).** While `ai-bom/CHECKS_HELD` exists, the pre-commit hook does not run
> `scripts/bom.sh check`, and an SBOM is not required for a commit. Keep `ai-bom/inventory.yaml` accurate anyway. Delete the
> file to turn the gate back on once the open vulnerabilities are fixed.

## The rule for every AI tool, skill and agent

1. **Register it in the same commit that adds it**, in `ai-bom/inventory.yaml`. That covers
   `.claude/skills/*`, `.claude/agents/*.md`, `skills-lock.json` entries, `.mcp.json` servers, any
   Ollama model named in `services/src/kubesearch/config.py`, container images in `k8s/`,
   datasets and runbooks, and the agents and MCP servers this project ships.
2. **Never guess a value.** Write `unknown`. The BOM then declares the field unknown explicitly, as
   CISA's *Explicitly Identifying Unknown Information* requires. Do not invent a producer, a
   version, a license or a hash.
3. **Run `scripts/bom.sh build`** after changing the registry, a lockfile,
   or any registered file. It rewrites and re-signs the BOM only if the content changed.
4. **`aibom check` must pass before a commit.** `.githooks/pre-commit` runs it
   (`git config core.hooksPath .githooks`). CI should run the same command.
5. A new skill or agent that Claude Code (or any other coding agent) installs is not exempt. Whoever
   installs it registers it. `aibom check` fails on an unregistered one.

`aibom check` verifies registration, that the stored BOM matches its sources, every element below,
the CycloneDX schema, and the detached cosign signature.

## Commands

```bash
scripts/bom.sh build      # regenerate when sources changed (no signing)
scripts/bom.sh check      # what the hook and CI run
scripts/bom.sh report     # coverage and declared-unknown counts per standard
scripts/bom.sh score      # optional: sbomqs and cyclonedx-cli, if installed
scripts/bom.sh release    # build, sign (asks for the key passphrase), check, verify: run it in your own terminal
```

`scripts/bom.sh` runs the shared aibom tool (`~/ai-observability/tools/aibom`, override with `AIBOM_TOOL`). Signing uses the
United Cyber LLC key `~/.config/unitedcyber/cosign.key`; the passphrase is typed once, held in that process's environment and
never written down. Until that key signs the BOM, `ai-bom/cosign.pub` is the project's older key and the signature on disk is
from it.

## Automation: what runs when

| Step | When | Command | Needs a person |
|---|---|---|---|
| Rebuild from the registry, lockfiles and registered files | every commit that touches them | `scripts/bom.sh build` (the pre-commit hook fails if the BOM is stale) | no |
| Check registration, freshness, every minimum element, schema, signature | every commit | `scripts/bom.sh check` (pre-commit hook) | no |
| Score quality | on demand, and in CI | `scripts/bom.sh score` (sbomqs, cyclonedx-cli when installed) | no |
| Sign and verify | at release, never in a hook | `scripts/bom.sh release` | yes: the passphrase |
| Rebuild, check and sign unattended | in CI | `.forgejo/workflows/bom.yml` (configuration only, not run; see below) | a CI secret |

Signing stays out of the commit hook on purpose: a hook cannot prompt safely, and a key that a hook can use without a prompt is a
key that anything running as you can use. For unattended signing, use a self-hosted CI runner that holds the key as a secret, or
cosign keyless signing if the project moves to a host with an OIDC identity (it needs outbound access to Sigstore and the public
Rekor log).

### What is available in October 2026 (research, 2026-10-15; verify before relying on it)

- **Format.** CycloneDX 1.7 is the latest ratified version (released 2025-10-21, standardized as ECMA-424 2nd edition in December
  2025). A 2.0 is a stated direction, not released. This BOM is 1.7.
- **Generators.** cdxgen (Apache-2.0) covers many ecosystems, emits 1.7, can sign (JSF) and has an `aibom` mode that finds models,
  prompts and MCP configurations. cyclonedx-python, cyclonedx-npm and cyclonedx-gomod each do one ecosystem; a corpus study found
  cyclonedx-npm and cyclonedx-py output often lacks hashes. Syft and Trivy generate from source and images.
- **Scoring.** sbomqs (Apache-2.0) scores 0 to 10 against NTIA, BSI TR-03183-2, FSCT and other profiles. Its README does not mention
  CISA 2026, so treat CISA 2026 scoring there as unverified and read its release notes. `sbom-truth-check` (MIT, created
  2026-09-24, no releases) grades a BOM against the 2026 CISA elements and diffs it against lockfiles; it is new, so pin a commit
  and read the code first. No official CISA conformance checker was found.
- **AI-BOM.** G7 "SBOM for AI: Minimum Elements" was published 2026-05-12 (seven clusters, no serialization defined). Tools that
  emit AI-BOMs as CycloneDX: the OWASP AIBOM Generator (Hugging Face models), cdxgen `aibom`, BomLens (advisory G7 check). The
  direction of travel is discovery of unregistered models, prompts, MCP configurations and agents, which is what this
  registry's `config.model_sources` and the skill/agent directories do for this project.
- **Signing and attestation.** cosign 3.x defaults to the bundle format; SLSA v1.2 is current (provenance predicate is still v1);
  `cosign attest --type cyclonedx` attaches a BOM to an image. Key-based `cosign sign-blob` works without a transparency log, at
  the cost of managing the key yourself.

The in-repo tool this project used before (`tools/aibom`) was retired in favour of the shared one; its history is in git.


## CISA 2026 minimum elements: where each one lives

Data fields (Appendix A of the CISA document):

| Element | CycloneDX field | How it is filled | Rule |
|---|---|---|---|
| SBOM Author | `metadata.authors[].name` | `sbom.author` in the registry | `CISA-SBOM-AUTHOR` |
| SBOM Author Signature | detached cosign signature `kubesearch-ai.cdx.json.sig`, verified with `ai-bom/cosign.pub`; referenced from `metadata.component.externalReferences` | `aibom sign` | `CISA-SBOM-SIGNATURE` |
| SBOM Data Format Name / Version | `bomFormat`, `specVersion` (1.7; 1.6 also accepted, older rejected) | fixed | `CISA-FORMAT-*` |
| SBOM Generation Context | `metadata.lifecycles[].phase` | `pre-build` (source and lockfiles, before any artifact exists) | `CISA-GEN-CONTEXT` |
| SBOM Timestamp | `metadata.timestamp` (RFC 3339, a subset of RFC 9557) | time of the last content change | `CISA-TIMESTAMP` |
| SBOM Tool Name / Version | `metadata.tools.components[]` | trivy and unitedcyber-aibom, with versions | `CISA-TOOL` |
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
