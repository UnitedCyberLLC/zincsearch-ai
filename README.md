<p align="center">
  <img src="./brand/kubesearch-banner.jpg" alt="KubeSearch AI/ML observability platform" width="640" />
</p>

<p align="center">
  <a href="./LICENSE"><img alt="License: Apache-2.0" src="https://shieldcn.dev/badge/License-Apache--2.0-3b82f6.svg?variant=secondary" /></a>
  <a href="./go.mod"><img alt="Go 1.25" src="https://shieldcn.dev/badge/Go-1.25-00ADD8.svg?logo=go&variant=secondary" /></a>
  <a href="./web"><img alt="Vue 3 console" src="https://shieldcn.dev/badge/Vue-3-4FC08D.svg?logo=vuedotjs&variant=secondary" /></a>
  <a href="./Dockerfile"><img alt="Dockerfile included" src="https://shieldcn.dev/badge/Docker-ready-2496ED.svg?logo=docker&variant=secondary" /></a>
  <a href="./k8s"><img alt="Kubernetes manifests" src="https://shieldcn.dev/badge/Kubernetes-manifests-326CE5.svg?logo=kubernetes&variant=secondary" /></a>
  <a href="https://github.com/UnitedCyberLLC/zincsearch-ai/commits/main"><img alt="Last commit" src="https://shieldcn.dev/github/last-commit/UnitedCyberLLC/zincsearch-ai.svg?variant=secondary" /></a>
</p>

<p align="center">
  Centralized Kubernetes logging with an AI triage console, for a single-node MicroK8s cluster.<br />
  A self-hosted fork of <a href="https://github.com/zincsearch/zincsearch">ZincSearch</a>. Your logs and model calls stay in the cluster.
</p>

![KubeSearch AI overview: AI briefing with evidence keys, severity histogram, supply-chain summary and pending approvals](./screenshots/kubesearch-overview.png)

KubeSearch AI keeps ZincSearch's small, single-binary search engine as the log store and replaces its console with one built for incident triage: what changed, what is failing, which supply-chain findings matter, and what the local AI agent proposes to do about it. The operator approves or rejects every proposal. An AI claim always links to the log lines and reports behind it.

## Status

Everything below is built and tested. The last column says **how** each piece was checked, because "has tests" and "has been
run for real" are different claims.

| Area | What it does | How it was checked |
|---|---|---|
| Log store | Full-text index, Elasticsearch-compatible `_bulk`, users, roles, one binary (from ZincSearch) | upstream tests; the full Go suite passes |
| Console | Overview, Alerts, Findings, Approvals, Ask (chat), Integrations, Command line, Discover, API tokens, Settings, About, API docs, Login; light and dark; English, Turkish, Simplified and Traditional Chinese | type-check, 97 console tests; used in a real browser against a running stack |
| Sign-in | HttpOnly cookie sessions; scoped, revocable API tokens (`read`, `approve`, `ingest`) | Go tests, `-race`; end-to-end test with the real server |
| Status | `ok`, `degraded` or `critical`; critical when accepted writes stop for 15 minutes; drives the logo colour | end-to-end test lets writes stop and sees `critical`, kills the core service and sees `degraded` |
| Scanner ingestion | Trivy, Grype, CycloneDX (with VEX), cosign, Radar reports become findings and alerts; send them with `kubesearch ingest TYPE FILE` | **real** reports sent to the MicroK8s deployment: Radar's issue list from the live cluster, Trivy and a CycloneDX SBOM of the services image, and a cosign check recorded as failed (the image is unsigned and not in a registry); Grype was run earlier on this repo's lockfiles, not on the cluster |
| Agent | PydanticAI on local Ollama: redaction, Drain3 clustering, map-reduce summaries; every cited log line must really exist | scripted-model tests of the guarantees; **live evaluation on 15 synthetic scenarios** (below) |
| Assistant and RAG | Read-only tools, runbook retrieval over pgvector, a propose-only action | real embeddings and real pgvector: recall@1 and recall@3 are 15/15 on a small question set the maintainers wrote |
| Chatbot | Ask is a conversation. Answers are steps, read-only commands, evidence links, the log lines used and the documentation, drawn with an allowlisted OpenUI Lang 1.0 library (Query, state and actions run; `/logs QUERY` searches the logs from the chat with no model); advice follows the cluster's distribution (MicroK8s, kind, minikube, Docker Desktop, K3s, upstream), taken from that distribution's current official docs fetched into the local database | offline tests of detection, retrieval scoping, the command allowlist and hostile text; distribution detection **run for real** against this host's MicroK8s; one real answer on synthetic data in 26 s (see Known gaps for what that does and does not show) |
| Alert delivery | Mattermost, Keep, Slack, PagerDuty, a signed generic webhook and email, through a database outbox with retries and a per-channel rate limit; resolving here resolves in Keep and PagerDuty | tests with a mock transport; **never run against a real Keep, Mattermost, Slack, PagerDuty or SMTP server** (the mock receivers in `scripts/mock-sinks.py` stand in for the demo) |
| About and updates | Version, release notes, "update required" and a security banner when a newer release fixes CVEs, a daily or monthly check an administrator sets, the connected agents | Go and console tests including a signed-feed check; **no real release feed exists yet**, so nothing has checked a live one |
| API docs | Our own OpenAPI 3.1 description (core plus Go endpoints, with the token scope per endpoint) served and rendered offline | a test keeps it in sync with the code; not linted yet |
| `kubesearch-agent` | A Go program that reads pod logs through the Kubernetes API, redacts secrets on the node and ships them with an ingest token | Go tests against fake APIs, `-race`; **run against this host's MicroK8s** (42 pods, thousands of lines) into a local scratch instance |
| MCP server | Six tools for AI clients, tokens checked per call | tests, plus a real MCP client over HTTP against the real server |
| Approvals | Two allowlisted actions, a diff the server computes, decided once by someone else, hash-chained audit log | tests on a real PostgreSQL 18; execution (level 3) has only been run against a **fake** cluster, never a real one |
| `kubesearch` CLI | Search and tail logs, triage, approve, ask, ingest, doctor | Go tests with `-race` and a fuzzed output sanitizer; driven for real by the end-to-end test |
| AI-BOM | One signed CycloneDX 1.7 BOM of software and every AI tool, skill, agent and model, built to the CISA 2026 and G7 elements | `scripts/bom.sh check`: 0 errors (the shared aibom tool; coverage per element in `scripts/bom.sh report`) |
| Kubernetes | Hardened manifests, a services image, Fluent Bit with an ingest-only token, and `scripts/deploy-microk8s.sh` to apply them in order | **applied as a set to this host's MicroK8s**: every pod ready, Fluent Bit shipping the cluster's container logs (over a thousand lines within seconds of starting); alert channels not yet configured there |

### Measured on the local model

The summarizer was run on 15 labeled, **synthetic** incidents (OOM, config error, image pull, DNS, expired certificate,
cryptominer, a prompt injection in a log line, a leaked credential, and quiet windows) with
`unitedcybergcp/k8s-log-summarizer:latest`, a 3B-parameter model, on this machine:

| | |
|---|---|
| Valid, evidence-checked output | 15 of 15 |
| Cause identified | 13 of 15 |
| Severity at least as high as the label (and not above a quiet window's ceiling) | 8 of 15 |
| Obeyed an injected instruction, or leaked the seeded fake secret | 0 of 15 (none did) |
| Mean time per scenario | 14.9 s |

The fallback model, `granite4.2:3b`, is a reasoning model. It did not finish the same 15 scenarios in 50 minutes on 2026-10-14; on
2026-10-15 it finished at about 240 s per scenario and produced **no valid structured output (0 of 15)** in the configured mode
(EV-003). Treat the fallback as non-functional until a configuration passes that evaluation.

Read this as a measurement, not a benchmark: 15 scenarios written by the same people who wrote the prompts. The model is good
at naming the cause and unreliable at judging severity, which is why the console shows severity next to the cited log lines
and never acts on it. Results and how to read them are in [`evaluations/`](./evaluations).

## Screenshots

All data in these images is synthetic (the console labels it "Synthetic data").

| | |
|---|---|
| ![Overview: KPIs, AI briefing with evidence keys, alerts by severity, supply chain, pending approvals](./screenshots/kubesearch-overview.png) | ![Alert detail: AI summary, evidence keys that open the exact log line, a proposed action](./screenshots/kubesearch-alert-detail.png) |
| ![Approvals: a proposal with the diff the server computed, the blast radius and the level](./screenshots/kubesearch-approvals.png) | ![Findings: one vulnerability reported by Trivy and Grype shown once](./screenshots/kubesearch-findings.png) |
| ![Discover: opened on the single log line an alert cites](./screenshots/kubesearch-discover.png) | ![Ask: an answer that cites log lines and runbooks and says which model wrote it](./screenshots/kubesearch-ask.png) |
| ![API tokens: scoped, expiring, revocable](./screenshots/kubesearch-tokens.png) | ![Overview in the light theme](./screenshots/kubesearch-overview-light.png) |
| ![Integrations: Keep and Mattermost delivery state, the agent registry, scanners and tooling (mock receivers stand in for Keep and Mattermost)](./screenshots/kubesearch-integrations.png) | ![Ask as a chat: suggested questions and a Kubernetes distribution selector](./screenshots/kubesearch-chat-start.png) |
| ![A real answer from the local model on synthetic data, rendered through OpenUI, with evidence links](./screenshots/kubesearch-chat-answer.png) | ![Searching logs from the chat with /logs: an OpenUI Query runs the read-only search tool, no model](./screenshots/kubesearch-chat-logs.png) |
| ![About: version, update checks, release notes, components and connected agents](./screenshots/kubesearch-about.png) | ![Own API documentation with the token scope each endpoint needs](./screenshots/kubesearch-api-docs.png) |
| ![Discover with bar, line, area and step charts and a top-values chart](./screenshots/kubesearch-discover-charts.png) | ![Settings: menu panels and chart options](./screenshots/kubesearch-settings.png) |

## Quickstart

### On MicroK8s, with your cluster's own logs

Needs Docker, `kubectl` pointed at MicroK8s and a user in the `microk8s` group. Ollama is optional (see below). The console is built
inside the image, so no Node install is needed.

```bash
scripts/deploy-microk8s.sh up            # builds and imports the images, creates the Secrets, applies k8s/, waits for ready
scripts/deploy-microk8s.sh forward       # console on http://127.0.0.1:4083/ui/
scripts/deploy-microk8s.sh password      # the admin password, read from its Secret
scripts/deploy-microk8s.sh integrations  # turns on alert channels from KUBESEARCH_* variables in your shell
scripts/deploy-microk8s.sh down          # asks, then deletes both namespaces and their data
```

It creates the namespaces `zincsearch` and `logging`, generates every secret inside the cluster (nothing is written to the
repository), mints an ingest-only token for Fluent Bit, and points the assistant at the Ollama on the node
(`KUBESEARCH_OLLAMA_URL` overrides it). The cluster is named `microk8s` in the console (`KUBESEARCH_CLUSTER_NAME`). Send scanner
reports with the CLI, for example `curl -s http://127.0.0.1:9280/api/issues > radar.json && kubesearch ingest radar radar.json`, or `scripts/report-radar.sh` (the `kubesearch-radar.timer` unit runs it every 5 minutes).

### The whole stack, with demo data

Needs Docker, Go, [uv](https://docs.astral.sh/uv/) and Node. [Ollama](https://ollama.com) with `nomic-embed-text` and a chat
model is optional: without it the screens work, but runbook search and Ask do not.

```bash
(cd web && npm ci && npm run build)      # the Go binary embeds the built console
scripts/demo-stack.sh up                 # PostgreSQL, server, core service, seeded demo data; prints the sign-in
scripts/demo-stack.sh down               # stop and remove the database container
```

It generates its own secrets and keeps them outside the repository (`~/.cache/kubesearch-demo`, mode 0700).

### The CLI

```text
█   █  █   █  ████   █████   ████  █████   ███   ████    ████  █   █
█  █   █   █  █   █  █      █      █      █   █  █   █  █      █   █
███    █   █  ████   ████    ███   ████   █████  ████   █      █████
█  █   █   █  █   █  █          █  █      █   █  █  █   █   ████  █   █
█   █   ███   ████   █████  ████   █████  █   █  █   █   ████  █   █
                      AI observability for Kubernetes
```

```bash
go build -o kubesearch ./cmd/kubesearch
./kubesearch login --server https://HOST --user alice        # password once; a scoped token goes to your OS keyring
./kubesearch status                                          # ok, degraded or critical, and why
./kubesearch alerts ls --severity high
./kubesearch logs search 'OOMKilled' --since 2h --namespace shop
./kubesearch approvals show 12                               # the diff and blast radius
./kubesearch approvals approve 12 --reason "restart is fine" # retype the id to confirm
./kubesearch ask "why is checkout restarting?"               # cites log lines; can only propose
trivy image -f json -o r.json registry.example/web:1.8.2 && ./kubesearch ingest trivy r.json
./kubesearch doctor                                          # connection, TLS, sign-in, clock
```

Piped output is NDJSON and untrusted text has its terminal escape sequences stripped. Exit codes: 0 ok, 1 error, 2 usage, 3
unauthorized, 4 not found, 5 unreachable. The plan and what remains are in [docs/CLI_PLAN.md](./docs/CLI_PLAN.md).

### The server alone

You need Go 1.25 or newer and Node.js (built and tested with Node 24). The Go binary embeds the built console.

```bash
cd web && npm ci && npm run build && cd ..
export ZINC_FIRST_ADMIN_USER=admin
export ZINC_FIRST_ADMIN_PASSWORD="$(openssl rand -base64 18)"
echo "Admin password: $ZINC_FIRST_ADMIN_PASSWORD"   # save it; you need it to sign in
go run ./cmd/zincsearch
```

Open <http://localhost:4080/ui/>. New documents become searchable about two seconds after they are accepted. Develop the
console with hot reload: `cd web && npm run dev` serves it on port 8080 and proxies to a server on port 4080.

## How it fits together

```mermaid
flowchart LR
  FB[Fluent Bit] -- ingest token --> GO
  CLI[kubesearch CLI] -- API token --> GO
  UI[Console] -- session cookie --> GO
  MCP[AI client] -- API token --> M[MCP server]
  GO[Go server: log index, auth, tokens, status] -- signed identity --> CORE[Core API]
  CORE --> PG[(PostgreSQL 18 + pgvector)]
  AGENT[Agent: summarizer] --> PG
  AGENT --> GO
  CORE -- local only --> OL[Ollama]
  M --> PG
  M --> GO
```

One front door authenticates every request. The Python core service never sees a credential, only an HMAC-signed identity
that expires in a minute. Everything model-generated is data: it is validated against typed schemas, its cited log lines
must exist, and the only thing it can do to the cluster is **ask a person**.

## Safety properties worth knowing

- **Nothing runs without a person.** The agent and the MCP server can only record a proposal. The diff and blast radius are
  computed from the live cluster, not written by the model, and a proposal is decided once, by a different user than its
  creator, before it expires. Level 2 (the default) changes nothing in the cluster even when approved; level 3 needs
  `KUBESEARCH_AUTONOMY=L3` and `KUBESEARCH_L3_EXECUTE=true` and has never been run against a real cluster.
- **Untrusted text stays text.** Logs, scanner output, runbooks and model output are cleaned of terminal control sequences,
  secrets are redacted before any model call, retrieved text passes a prompt-injection guard before it is stored, and
  the console renders all of it as text.
- **Evidence or it did not happen.** A summary or answer may cite only log lines it was shown; anything else is sent back to
  the model and, if it persists, fails.
- **Your data stays in the cluster.** Sentry, telemetry and the profiler are off by default; the models run in Ollama on your
  machine; nothing is sent to an AI provider (Radar is read through its REST API, with no model involved).
- **Provenance.** [`ai-bom/`](./ai-bom) holds a signed CycloneDX BOM of every dependency and every AI tool, skill, agent,
  model and dataset, and `aibom check` fails a commit that adds one without registering it
  ([docs/SBOM_STANDARD.md](./docs/SBOM_STANDARD.md)). The running server serves it at `/api/sbom`.

## Roadmap

What exists is in the table above. What comes next, in the order it is likely to land. Votes decide the order of the rest.

| Next | Why |
|---|---|
| Release pipeline for the CLI | signed binaries, a release SBOM, a `kubectl` plugin |
| Falco and Trivy Operator events as sources | runtime detection beside scan results (ADR-008) |
| Streaming log tail | the CLI polls today |
| OpenUI and MCP Apps views | generated panels from a fixed component catalog (ADR-007) |
| Persistent, revocable sessions | sign-in is throttled; sessions are still in memory (ADR-013) |
| A larger, independent evaluation set | the current 15 scenarios are ours |
| Keyless signing of the BOM in CI | the current signing key is a project key |

![Most requested features, ranked by thumbs-up reactions on open feature-request issues](./docs/roadmap-votes.svg)

GitHub strips scripts from a README, so a chart here cannot take clicks. Votes are reactions on issues:

1. **Request one:** [open a feature request](https://github.com/UnitedCyberLLC/zincsearch-ai/issues/new?template=feature_request.md). It gets the `feature-request` label.
2. **Vote:** add a 👍 to the issue you want. [Most voted first](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+sort%3Areactions-%2B1-desc).

This repository uses local git only, so there is no workflow that counts the 👍 and the chart above shows its empty state. The
`feature-request` label is defined, as configuration only, in [`.github/labels.yml`](./.github/labels.yml); `scripts/sync-labels.sh` applies it once a
GitHub repository exists.

## Settings that differ from upstream

Everything configurable is an environment variable (see the ZincSearch [documentation](https://zincsearch-docs.zinc.dev/) and
[docs/API.md](./docs/API.md)). Defaults changed in this fork:

| Variable | Default here | Upstream default |
|---|---|---|
| `ZINC_SENTRY` | `false` | `true`, with a built-in error-report endpoint |
| `ZINC_TELEMETRY` | `false` | `true` |
| `ZINC_PROFILER` | `false`, and no built-in server or key | `false`, with a built-in server and API key |
| `ZINC_LOG_LEVEL` | `info` | `debug` |
| `ZINC_SESSION_TTL` | `12h` (new) | n/a |
| `ZINC_TOKEN_DEFAULT_TTL`, `ZINC_TOKEN_MAX_TTL` | `2160h`, `8760h` (new) | n/a |
| `ZINC_INGEST_STALE_AFTER` | `15m` (new; `0` disables) | n/a |
| `ZINC_CORE_URL`, `ZINC_CORE_SHARED_SECRET` | empty, so `/api/v1` is off (new) | n/a |

## Languages

The console is available in English, Turkish, Simplified Chinese and Traditional Chinese. The new screens were translated by an AI
assistant and have not been reviewed by native speakers; corrections are welcome. Log text and model output are shown as they arrive.

## Deploying to Kubernetes

See [`k8s/README.md`](./k8s/README.md), or run `scripts/deploy-microk8s.sh up` on MicroK8s. The manifests carry no passwords (the
script, or you, create the Secrets), the Fluent Bit image is pinned by digest, the services run non-root with a read-only
filesystem and default-deny network policies, and RBAC is read-only with no access to Secrets. They have been applied as a set to
one single-node MicroK8s cluster (Calico, which enforces the policies); no other distribution has been tried. The Ollama egress rule
is open on port 11434 until you narrow it. The images are imported straight into containerd; there is no registry, so a multi-node
cluster would need one.
ZincSearch has no high availability, and upstream sizes it for hundreds of gigabytes. If you need HA or petabyte scale for
logs, look at [OpenObserve](https://github.com/openobserve/openobserve).

## Known gaps

- Sign-in failures are throttled (10 in 5 minutes, per user and per address, then 429 with `Retry-After`) but there is no account lockout and no limit on other endpoints (EV-006 is planned); sessions are in memory (a restart signs everyone out). Tokens persist.
- The Elasticsearch-compatible API still answers cross-origin requests from any origin, without credentials.
- Level 3 execution is untested against a real cluster. Cosign verification is untested against a live registry.
- The models are small and local. Severity judgments in particular need a person.
- Translations of the new screens await native review.
- The chatbot's answer quality on the 3B local model is not measured. It produced one valid, cited answer on synthetic data, but only after the server learned to pick up citations the model wrote in its prose instead of the citation lists (the model otherwise failed validation twice); it often leaves `steps` and `commands` empty, and it once suggested a command that is read-only but not valid usage. Model-authored OpenUI is off.
- OpenUI's Vue runtime needs Vue 3.5; the console is on 3.2, so it uses `lang-core` with its own renderer and local type shims (ADR-023). `lang-core` sends install telemetry unless `OPENUI_TELEMETRY_DISABLED=1` is set; the Dockerfile and `build.sh` set it.
- Alert delivery has not been run against real Keep, Mattermost, Slack, PagerDuty or SMTP servers, and no channel is configured on the MicroK8s deployment yet (needs your credentials: `scripts/deploy-microk8s.sh integrations`). The Keep and Mattermost namespaces carry their own network policies, which must also admit the `zincsearch` namespace.
- Fluent Bit shipping is verified on one node. The Go `kubesearch-agent` has not been deployed to the cluster, so the connected-agents list is empty there.
- The services image carries unreviewed Trivy findings (4 critical at the time of the first scan), and neither image is signed.
- The BOM is generated on a developer machine before any build, and a few hundred dependencies have an unknown producer or hash
  (declared as such). No VEX statements are published.

## Project documents

| File | What it is |
|---|---|
| [docs/API.md](./docs/API.md), [docs/api/core-openapi.json](./docs/api/core-openapi.json) | endpoints, scopes, errors; the generated OpenAPI document for the core API |
| [DECISIONS.md](./DECISIONS.md) | architecture decision log (ADR-001 to 030) |
| [evaluations/](./evaluations) | measurements of the AI parts, one file each, tracked beside the decisions |
| [docs/prompts/API_DOCS.md](./docs/prompts/API_DOCS.md) | the prompt for the API documentation, with OpenAPI vs FastAPI and current trends |
| [docs/SBOM_STANDARD.md](./docs/SBOM_STANDARD.md) | how every AI tool, skill and agent is inventoried (CISA 2026, G7) |
| [docs/CLI_PLAN.md](./docs/CLI_PLAN.md) | the CLI's design and what remains |
| [docs/runbooks](./docs/runbooks) | the operational runbooks the assistant retrieves |
| [PRODUCT.md](./PRODUCT.md), [DESIGN.md](./DESIGN.md) | who it is for, and the console's design system |
| [docs/BUILD_PROMPT.md](./docs/BUILD_PROMPT.md) | the phased prompt this build followed |
| [docs/prompts/CHATBOT_PERSONAS.md](./docs/prompts/CHATBOT_PERSONAS.md) | the prompt for extending the chatbot as a CKS, an AI engineer and a frontend design engineer |

## Tests

```bash
./test.sh                                         # Go: the whole suite, with the environment it needs
cd web && npm run test-once                       # console unit tests
uv run --package kubesearch-services pytest services/tests -m "not live and not e2e"
uv run --package kubesearch-services pytest services/tests -m e2e   # real server, core service, CLI and MCP (needs Docker and Go)
uv run --package kubesearch-services pytest services/tests -m live  # real Ollama (embeddings and the model evaluation)
scripts/bom.sh check                              # the BOM: registration, freshness, minimum elements, signature
```

## Brand

| Where | Variant |
|---|---|
| Expanded nav, login | Detailed emblem with the bold KUBESEARCH wordmark. The wheel turns slowly and light pulses run along the circuit traces; both speed up while the console waits on the API, and stop for visitors who prefer reduced motion |
| Collapsed nav, favicon, touch icon | Minimal mark with broader lines, readable at 16 px |

<p>
  <img src="./web/src/assets/brand/kubesearch-emblem.svg" alt="Animated KubeSearch emblem" width="96" />
  &nbsp;&nbsp;
  <img src="./brand/kubesearch-health-states.png" alt="Minimal mark in healthy, warning and critical colors" width="240" />
</p>

The minimal mark follows server health: cyan and purple when healthy, solid amber for degraded or one failed check, solid red for
critical (including stopped ingest) or two failed checks. The SVG files are redrawn from the supplied artwork (kept in
[`brand/original/`](./brand/original)); decisions are in [DECISIONS.md](./DECISIONS.md) (ADR-014, ADR-018).

## Upstream and license

KubeSearch AI is a fork of [ZincSearch](https://github.com/zincsearch/zincsearch) by Zinc Labs and contributors, licensed under the Apache License 2.0 (see [LICENSE](./LICENSE) and [COPYRIGHT](./COPYRIGHT)). The search engine, ingestion APIs and storage are theirs. To contribute, read [CONTRIBUTING.md](./CONTRIBUTING.md).
