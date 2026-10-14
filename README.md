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

This is early work. Please read this table before relying on anything.

| Area | State |
|---|---|
| Full-text log index, Elasticsearch-compatible `_bulk` ingest, users and roles, single binary | **Working** (inherited from ZincSearch) |
| New console: Overview, Alerts, Findings, Approvals, Discover, Login; light and dark themes | **Built in this fork** |
| Overview, Alerts, Findings and Approvals data | **Synthetic demo data** (`web/src/mock/demo.ts`), labelled as such in the UI. Not connected to a backend yet |
| Cookie-based login, privacy-by-default settings, deep links, 4 languages | **Built in this fork** (see below) |
| Log summarization agent (PydanticAI + Ollama), pgvector RAG | Planned, not built |
| FastMCP server, kubernetes-mcp / k8sgpt integration | Planned, not built |
| Trivy, Grype, CycloneDX and cosign report ingestion | Planned, not built |
| Approvals backend and audit log, normalized event schema | Planned, not built |
| `kubesearch` command-line client | Planned, plan written ([docs/CLI_PLAN.md](./docs/CLI_PLAN.md)) |

The reasoning behind each planned piece is recorded in [DECISIONS.md](./DECISIONS.md).

## Roadmap

Planned work, in the order it is likely to land. Nothing below is built yet.

| Feature | What it adds | Vote |
|---|---|---|
| Log summarization agent | PydanticAI and Ollama, with evidence keys back to log lines | [Vote](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+agent+sort%3Areactions-%2B1-desc) |
| Scanner ingestion | Trivy, Grype, CycloneDX and cosign reports in Findings | [Vote](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+scanner+sort%3Areactions-%2B1-desc) |
| Approvals backend | Audit log and the L0 to L3 autonomy policy | [Vote](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+approvals+sort%3Areactions-%2B1-desc) |
| **`kubesearch` CLI** (Go) | Search, tail, triage and approve from a terminal | [Vote](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+cli+sort%3Areactions-%2B1-desc) |
| MCP server | FastMCP tools for Kubernetes and the log index | [Vote](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+mcp+sort%3Areactions-%2B1-desc) |

### `kubesearch` CLI

A single static Go binary for people who live in a terminal. The recommendations and phased plan are in [docs/CLI_PLAN.md](./docs/CLI_PLAN.md); it starts after the console design and the API contract are settled.

```text
█   █  █   █  ████   █████   ████  █████   ███   ████    ████  █   █
█  █   █   █  █   █  █      █      █      █   █  █   █  █      █   █
███    █   █  ████   ████    ███   ████   █████  ████   █      █████
█  █   █   █  █   █  █          █  █      █   █  █  █   █      █   █
█   █   ███   ████   █████  ████   █████  █   █  █   █   ████  █   █
                      AI observability for Kubernetes
```

### Ask for the next feature

GitHub strips scripts from a README, so a chart on this page cannot take clicks. Votes live in the issue tracker instead, where they are real and public:

1. **Request one:** [open a feature request](https://github.com/UnitedCyberLLC/zincsearch-ai/issues/new?template=feature_request.md). It gets the `feature-request` label.
2. **Vote:** add a 👍 to the issue you want. The Vote links above list matching requests, most 👍 first. All requests, ranked: [most voted](https://github.com/UnitedCyberLLC/zincsearch-ai/issues?q=is%3Aissue+is%3Aopen+label%3Afeature-request+sort%3Areactions-%2B1-desc).

A generated vote chart (a scheduled workflow that counts 👍 and commits an SVG) is a possible next step once there are requests to count.

## Screenshots

| | |
|---|---|
| ![Alert detail with an AI summary, evidence keys, framework mapping and a proposed L3 action](./screenshots/kubesearch-alert-detail.png) | ![Discover: histogram and documents shown as field and value pairs](./screenshots/kubesearch-discover.png) |
| ![Overview in the light theme](./screenshots/kubesearch-overview-light.png) | |

All alerts, findings, CVE identifiers and approvals in these images are synthetic.

## Quickstart

You need Go 1.25 or newer and Node.js (the console is built and tested with Node 24). The Go binary embeds the built console, so build the console first.

```bash
# 1. Build the console
cd web && npm ci && npm run build && cd ..

# 2. Choose first-admin credentials (used only on the first start) and run
export ZINC_FIRST_ADMIN_USER=admin
export ZINC_FIRST_ADMIN_PASSWORD="$(openssl rand -base64 18)"
echo "Admin password: $ZINC_FIRST_ADMIN_PASSWORD"   # save it; you need it to sign in
go run ./cmd/zincsearch
```

Open <http://localhost:4080/ui/> and sign in.

Send a log line to try Discover. New documents become searchable about two seconds after they are accepted.

```bash
printf '%s\n' \
  '{"index":{"_index":"k8s-logs"}}' \
  '{"@timestamp":"2026-10-13T20:00:00Z","kubernetes":{"namespace_name":"shop"},"level":"error","log":"OOMKilled exit 137"}' |
curl -s -u "admin:$ZINC_FIRST_ADMIN_PASSWORD" -X POST http://localhost:4080/api/_bulk --data-binary @-
```

Develop the console with hot reload: `cd web && npm run dev` serves it on port 8080 and proxies API calls to a server on port 4080.

## Settings that matter

Everything configurable is an environment variable, as in upstream ZincSearch (see its [documentation](https://zincsearch-docs.zinc.dev/)). These defaults differ in this fork:

| Variable | Default here | Upstream default |
|---|---|---|
| `ZINC_SENTRY` | `false` | `true`, with a built-in error-report endpoint |
| `ZINC_TELEMETRY` | `false` | `true` |
| `ZINC_PROFILER` | `false`, and no built-in server or key | `false`, with a built-in server and API key |
| `ZINC_LOG_LEVEL` | `info` | `debug` |
| `ZINC_SESSION_TTL` | `12h` (new) | n/a |

Nothing is sent outside your cluster unless you turn it on.

## How sign-in works

- The console signs in once with your user ID and password. The server answers with an **HttpOnly, SameSite=Strict** cookie. The page never stores your password, and scripts cannot read the session.
- Sessions live in server memory. A restart signs everyone out. Changing a user's password or deleting the user ends their sessions immediately.
- State-changing requests made with the cookie must carry an `X-Requested-With` header, which the console sends.
- API and ingest clients (Fluent Bit, `curl`) keep using HTTP Basic authentication, unchanged.
- Run it behind TLS in anything but a local test. Behind a proxy that terminates TLS, forward `X-Forwarded-Proto: https` so the cookie is marked `Secure`.

Not done yet: login rate limiting or lockout, and the Elasticsearch-compatible API still answers cross-origin requests from any origin (without credentials).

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

The minimal mark follows server health: cyan and purple when healthy, solid amber after one failed or slow check, solid red after two failed checks. The expanded nav shows the same state in its status row. The check only asks `/healthz` whether the server answers; stopped ingest is not detected yet. The SVG files are redrawn from the supplied artwork (kept in [`brand/original/`](./brand/original)); decisions are in [DECISIONS.md](./DECISIONS.md) (ADR-014).

## Languages

The console is available in English, Turkish, Simplified Chinese and Traditional Chinese. The new screens were translated by an AI assistant and have not been reviewed by native speakers; corrections are welcome. The synthetic demo records are left in English because they stand in for model and scanner output.

## Deploying to Kubernetes

[`k8s/`](./k8s) and [`helm/zincsearch`](./helm/zincsearch) come from upstream and have not been validated on a live MicroK8s cluster in this fork. Before production use, note that `k8s/ingest-fluent-bit.yaml` ships as the `admin` user and the deployment uses a `:latest` image tag. Both are tracked in [DECISIONS.md](./DECISIONS.md) (ADR-002 and ADR-003). ZincSearch has no high availability, and upstream sizes it for hundreds of gigabytes. If you need HA or petabyte scale for logs, look at [OpenObserve](https://github.com/openobserve/openobserve).

## Project documents

| File | What it is |
|---|---|
| [DECISIONS.md](./DECISIONS.md) | Architecture decision log: components, security tools, schema, autonomy levels |
| [PRODUCT.md](./PRODUCT.md) | Who it is for and what it must do |
| [DESIGN.md](./DESIGN.md) | The console's design system: colors, type, components |
| [docs/CLI_PLAN.md](./docs/CLI_PLAN.md) | Recommendations and phased plan for the `kubesearch` CLI |
| [docs/BUILD_PROMPT.md](./docs/BUILD_PROMPT.md) | A phased prompt for building out the planned pieces with a coding agent |

## Tests

```bash
./test.sh                      # Go: the whole suite, with the environment it needs
cd web && npm run test-once    # console unit tests
cd web && npm run build        # type-check and production build
```

## Upstream and license

KubeSearch AI is a fork of [ZincSearch](https://github.com/zincsearch/zincsearch) by Zinc Labs and contributors, licensed under the Apache License 2.0 (see [LICENSE](./LICENSE) and [COPYRIGHT](./COPYRIGHT)). The search engine, ingestion APIs and storage are theirs. To contribute, read [CONTRIBUTING.md](./CONTRIBUTING.md).
