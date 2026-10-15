# kubesearch CLI: recommendations and implementation plan

Status: **built in part** (see ADR-022). The CLI, API tokens, the status endpoint, the alerts, findings, approvals,
`ask` and `ingest` APIs, and the commands that use them exist and are tested end to end. What is still a plan is marked
below. The CLI is a second client of the same API as the console and does not invent its own.

## Goal

One static Go binary, `kubesearch`, for the engineer or SOC analyst who is already in a
terminal: search and tail logs, triage alerts, read findings, and approve or reject
agent proposals, against a KubeSearch AI server inside the cluster.

## Banner

Shown by `kubesearch version` and `kubesearch login`, and by the root help on a
terminal. Never shown when stdout is not a TTY, with `--no-banner`, or with `NO_COLOR`
set to anything other than the plain version line.

```text
█   █  █   █  ████   █████   ████  █████   ███   ████    ████  █   █
█  █   █   █  █   █  █      █      █      █   █  █   █  █      █   █
███    █   █  ████   ████    ███   ████   █████  ████   █      █████
█  █   █   █  █   █  █          █  █      █   █  █  █   █      █   █
█   █   ███   ████   █████  ████   █████  █   █  █   █   ████  █   █
                      AI observability for Kubernetes
```

## Recommendations

**Structure**
- Keep it in this repository under `cmd/kubesearch/` with its own `internal/cli/`
  package. Talk to the server over HTTP only. Do not import server packages
  (`pkg/core`, `pkg/meta`): the CLI should not pull the search engine into its binary.
- Generate a typed client from the server's OpenAPI document (`docs/swagger.*`,
  produced by swag) so the CLI and console cannot drift. swag emits Swagger 2.0;
  convert to OpenAPI 3 before running `oapi-codegen`.
- Use `cobra` for commands and completion. Add `charmbracelet/bubbletea` and `lipgloss`
  only for `logs tail` and an approvals review screen; every command must also work
  non-interactively.

**Output**
- `--output table|json|ndjson`. Table by default on a TTY, NDJSON when piped.
- Honor `NO_COLOR`, detect the TTY, and keep exit codes stable (0 ok, 1 error, 2 usage,
  3 unauthorized, 4 not found, 5 server unreachable).
- Strip terminal control sequences from anything that came from logs, alerts or model
  output before printing. Log lines are attacker-controlled; an escape sequence in a
  log must not be able to rewrite the analyst's screen. Fuzz this sanitizer.

**Authentication**
- Config holds only the server URL and the active context (`$XDG_CONFIG_HOME/kubesearch/config.yaml`).
  Credentials go in the OS keyring (`zalando/go-keyring`), never in a plaintext file or in
  shell history. Accept `KUBESEARCH_USER` and `KUBESEARCH_PASSWORD` for CI only.
- The server has no API tokens yet. Until it does, the CLI would send HTTP Basic on every
  request, which is the weakest option. **Recommended server work first:** scoped,
  revocable API tokens (read-only versus approver), shown once, stored hashed, like the
  existing session tokens.
- TLS verification on by default. `--ca-file` to trust the cluster CA. `--insecure`
  exists, prints a warning every run, and is refused for `approvals approve`.

**Approvals and autonomy**
- The CLI is a client of the same L0 to L3 policy as the console. It never approves on
  its own and offers no `--yes` for L3 actions. Approve and reject require a reason,
  show the evidence keys, and are written to the audit log with the CLI as the source.

**Distribution and supply chain**
- GoReleaser for static binaries (linux, darwin, windows; amd64 and arm64).
- Sign release artifacts with cosign and publish a CycloneDX SBOM from Syft. Run Trivy
  and Grype on the release. These are the same tools the platform recommends to users,
  so the project should hold itself to them.
- Offer a `kubectl` plugin name (`kubectl-kubesearch`) through krew once stable.
- No telemetry, no update check that phones home. `kubesearch version --check` may query
  the release API only when the user runs it.

**Testing**
- `httptest` server for command tests, golden files for table output, fuzz tests for the
  sanitizer and the query parser.

## Proposed commands

| Command | Purpose | Needs |
|---|---|---|
| `kubesearch login / logout / context` | Manage servers and credentials | API tokens |
| `kubesearch status` | Server health, ingest rate, model reachable | `/healthz` plus a status endpoint |
| `kubesearch logs search "<query>" --since 1h` | Search with the console's syntax | existing `_search` API |
| `kubesearch logs tail --ns shop` | Follow new documents | server streaming or polling |
| `kubesearch alerts ls / show <id>` | Triage | alerts API |
| `kubesearch findings ls --severity high` | Trivy, Grype and cosign results | findings API |
| `kubesearch approvals ls / approve <id> / reject <id>` | Human gate for proposals | approvals API plus audit log |
| `kubesearch ask "<question>"` | Ask the agent; answer lists evidence keys | agent API |
| `kubesearch ingest trivy report.json` | Push a scanner report | ingest endpoint |
| `kubesearch doctor` | Check URL, TLS, auth, clock skew | none |
| `kubesearch completion bash/zsh/fish` | Shell completion | none |

## Phasing

1. Freeze the API v1 contract and publish its OpenAPI document. **Done:** `docs/API.md`, `docs/api/core-openapi.json`.
2. Server: API tokens and the audit log. **Done** (ADR-017, ADR-020).
3. CLI skeleton: config, keyring, `login`, `status`, `logs search`, output formats, sanitizer, tests. **Done.**
4. Triage commands: `alerts`, `findings`, `approvals`. **Done.**
5. `ask` and `ingest`. **Done.** Also `logs tail` (polling), `doctor`, `sbom`, `context`.
6. Release pipeline: GoReleaser, cosign signing of the binary, SBOM of the release, krew. **Not done.**

Differences from the plan above: `login --user` exchanges a password for a scoped token (the plan assumed tokens existed
already); `approve` requires retyping the proposal id rather than offering `--yes`; `logs tail` polls `_search` because
the server has no streaming endpoint; `kubesearch mcp serve` was not added (the MCP server is `kubesearch-mcp` in the
services package).

## Open questions

- Is `logs tail` worth building before the server has a streaming endpoint, or should it
  poll `_search` every few seconds?
- Should `approve` from a terminal be allowed at all for L3, or only in the console?
- One binary or a separate `kubesearch-mcp`? Recommendation: `kubesearch mcp serve` is a
  subcommand, but only after the MCP server in the build prompt exists.
