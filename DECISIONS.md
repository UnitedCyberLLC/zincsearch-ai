# DECISIONS.md — Self-Driving Kubernetes AI Observability Dashboard + RAG

Architecture Decision Log for the kubesearch-ai redesign. Each entry is short and
dated, and records its status: **Proposed**, **Accepted**, **Superseded**, or **Rejected**.
Keep entries immutable once Accepted. To change one, add a new entry that supersedes it.

Template:

```
## ADR-NNN: <title>
- Date: YYYY-MM-DD
- Status: Proposed | Accepted | Superseded by ADR-XXX | Rejected
- Context: <the forces and constraints>
- Decision: <what we will do>
- Alternatives: <what we considered and why it lost>
- Consequences: <trade-offs, follow-ups, risks>
- Verify: <how we'll know it works: a test, metric, or benchmark>
```

---

## Guiding constraints (apply to every ADR)

1. **Minimal footprint.** The target is a single-node MicroK8s cluster. Every component needs
   resource requests and limits, and we prefer static Go or Rust binaries over JVM stacks.
2. **Open source only** for security tooling. Every image is pinned by digest, never `:latest`.
3. **Data stays in-cluster.** No log, prompt, or embedding leaves the cluster. Ollama is local.
4. **LLM output is untrusted.** It must pass schema validation (PydanticAI) before anything
   acts on it. Generated UI may only use allowlisted components (OpenUI). Any write or
   remediation action needs human approval.
5. **Compliance mapping.** Normalized events carry fields for OWASP Logging, ASVS V16, and
   MITRE ATT&CK/ATLAS (see ADR-009).

---

## ADR-001: Fork and reverse engineer ZincSearch as the log store
- Date: 2026-10-13
- Status: Proposed
- Context: ZincSearch (Go, bluge index, embedded Vue 3 + Quasar console via `embed.go`) is a
  single-binary, ES-compatible search engine. It has no high availability. This repo's go.mod
  says Go 1.25. The deployment in `k8s/kube-deployment.yaml` uses `zincsearch:latest`
  (requests 32m CPU / 50Mi, limits 1 CPU / 2Gi).
- Decision: Keep ZincSearch as the hot log index (7–14 days). Map the code before changing
  anything: `pkg/routes` (API surface), `pkg/core` (index and shard lifecycle),
  `pkg/bluge` + `pkg/uquery` (query DSL), `pkg/wal` (durability), `pkg/auth` (users and roles),
  `pkg/config/config.go` (all `ZINC_*` env knobs).
- Alternatives: OpenObserve (the ZincSearch successor; more features, heavier, AGPL);
  Loki (label-only index, weak for full-text summarization); OpenSearch (JVM, too heavy).
- Consequences: Single-replica StatefulSet. Retention and backup are our job. ES-compatible
  `_bulk` keeps Fluent Bit integration trivial.
- Verify: Ingest 1k events/s from MicroK8s with ZincSearch RSS under 512Mi.

## ADR-002: Harden and slim ZincSearch defaults
- Date: 2026-10-13
- Status: Partially implemented (2026-10-14). Done: `ZINC_SENTRY`, `ZINC_TELEMETRY` and
  `ZINC_PROFILER` default off; the upstream Sentry DSN and profiler server/API-key defaults are
  removed; `ZINC_LOG_LEVEL` defaults to `info` (`pkg/config/config.go`, with tests). Not done:
  Swagger stays on because the console's OpenAPI link points at it; shard/goroutine tuning and
  `ZINC_PROMETHEUS_ENABLE` are still to do.
- Context: `pkg/config/config.go` turns on **Sentry error reporting, usage telemetry, and Swagger
  by default**, and sets `ZINC_LOG_LEVEL=debug`. It also ships an optional external profiler
  with built-in defaults. All of these violate constraint 3 and waste resources.
- Decision: In the fork, change the defaults to `ZINC_SENTRY=false`, `ZINC_TELEMETRY=false`,
  `ZINC_PROFILER=false`, `ZINC_SWAGGER_ENABLE=false`, and `ZINC_LOG_LEVEL=info`, and remove the
  hard-coded external DSN and API-key defaults. Set `ZINC_SHARD_NUM=1`,
  `ZINC_SHARD_GOROUTINE_NUM=1`, and a lower `ZINC_MAX_RESULTS` for single-node use. Turn on
  `ZINC_PROMETHEUS_ENABLE=true` for self-metrics.
- Consequences: The fork's behavior diverges from upstream. Document it in the README.
- Verify: A NetworkPolicy egress deny-all on the ZincSearch pod causes no errors.

## ADR-003: Log collection with Fluent Bit (already in repo)
- Date: 2026-10-13
- Status: Partially implemented (2026-10-14): the shipper now uses an ingest-scoped token and a digest-pinned image
  (ADR-021). Not done: the K8s API audit log source and the `modify` normalization for ADR-009.
- Context: `k8s/ingest-fluent-bit.yaml` already tails `kube.*` and ships to ZincSearch, but it
  authenticates as `admin`.
- Decision: Run Fluent Bit as a DaemonSet with the kubernetes filter, multiline parsers, and a
  Lua or `modify` filter for normalization (ADR-009). Create a **dedicated ingest-only ZincSearch
  user** with credentials in a K8s Secret. Add the K8s API audit log as a source (MicroK8s:
  `--audit-policy-file` in kube-apiserver args).
- Alternatives: Vector (Rust, great VRL transforms, a bit heavier); OTel Collector (pick it if
  we add traces later); Alloy.
- Verify: Fluent Bit stays under 64Mi per node, and admin credentials appear nowhere in manifests.

## ADR-004: Summarization agent on PydanticAI + Ollama
- Date: 2026-10-13
- Status: Proposed
- Decision: A Python service (`agents/log-summarizer`) uses PydanticAI with Ollama
  (OpenAI-compatible endpoint). Typed output models: `LogSummary`, `Incident`,
  `AtlasTechnique`, `RemediationProposal`. Tools are read-only: `search_logs` (ZincSearch),
  `retrieve_runbooks` (pgvector), `get_k8s_events` (read-only ServiceAccount).
  The pipeline: deterministic pre-processing (dedupe, template-mine with Drain3, redact)
  → windowed map-reduce summaries → structured incident output.
- Model candidates (benchmark on our own logs before accepting): small instruct models in the
  3–8B range at Q4 quantization (e.g. Qwen3, Gemma 3, Granite, Llama 3.x families). For
  embeddings, `nomic-embed-text`, `embeddinggemma`, or `qwen3-embedding:0.6b`.
- Consequences: CPU-only inference is slow, so summarize on a schedule and on alert rather than
  per event. Set Ollama's `OLLAMA_KEEP_ALIVE` and `OLLAMA_MAX_LOADED_MODELS=1` to cap RAM.
- Verify: An eval set of 50 labeled incidents (summary faithfulness, ATLAS tag accuracy) runs in CI.

## ADR-005: RAG store — PostgreSQL 18 + pgvector
- Date: 2026-10-13
- Status: Proposed
- Decision: Use the `pgvector/pgvector:pg18` image (pinned by digest). Tables: `runbooks`,
  `incident_summaries` (embedding + ZincSearch doc refs for provenance), `audit_log`
  (append-only), `decisions` (agent actions plus human approvals). Use HNSW indexes.
  The vector store holds summaries and runbooks, **not raw logs**. Raw logs stay in ZincSearch.
- Alternatives: Qdrant (another service to run); ZincSearch vectors (not supported in this version).
- Verify: Retrieval recall@5 is at least 0.8 on the runbook QA set.

## ADR-006: Tool/agent interface — FastMCP server with MCP Apps
- Date: 2026-10-13
- Status: Proposed
- Context: FastMCP 3.x supports MCP Apps (`io.modelcontextprotocol/ui`, `ui://` resources, rendered
  in sandboxed iframes). The Python-native app framework was announced for 3.1. Check which
  release is current before relying on it.
- Decision: A `fastmcp` server exposes the same read-only tools as ADR-004, plus MCP App views
  (log timeline, incident card). The PydanticAI agent consumes it as an MCP client. Write tools
  such as `propose_remediation` only *create* a pending approval and never touch the cluster.
  Optionally run it under ToolHive (Stacklok's K8s operator for containerized MCP servers).
- Verify: An AI-Infra-Guard MCP scan passes, and per-tool authorization is covered by tests.

## ADR-007: Frontend — OpenUI generative panels inside the existing Vue console
- Date: 2026-10-13
- Status: Proposed (the Vue-runtime check is answered in ADR-023)
- Context: The existing console is Vue 3.2 + Quasar 2.8 + ApexCharts, with outdated pins.
  Thesys OpenUI (MIT) streams OpenUI Lang and renders only registered components. React is
  official, and a Vue runtime is listed. **Check how mature the Vue runtime is before we
  commit.** Note: `wandb/openui` is a different project, an HTML prototyping tool.
- Decision: Keep a deterministic core (search, live tail, index admin, saved queries). Add an
  "Ask / Summarize" panel where the agent returns OpenUI Lang, rendered against an
  **allowlisted catalog**: `IncidentCard`, `LogTable`, `TimeSeries`, `AtlasMatrix`,
  `ApprovalPrompt`, `PodGraph`. Upgrade Vue, Quasar, Vite, and axios first.
- Alternatives: Rewrite in React with shadcn/ui (more OpenUI maturity, but a full rewrite);
  CopilotKit/AG-UI.
- Verify: Fuzzing shows untrusted log text never renders as HTML or links, and CSP blocks inline script.

## ADR-008: Open-source security integrations
- Date: 2026-10-13
- Status: Proposed
- Decision (phase 1, lightweight): **Falco** (eBPF runtime detection, alerts into ZincSearch via
  falcosidekick), **Trivy Operator** (image and config vulnerabilities), **kube-bench** (CIS),
  **Kubescape** (posture). For AI-specific work: **Agent Threat Rules** as a detection-rule
  format, **OWASP Agent Memory Guard** in front of pgvector reads and writes, and
  **AI-Infra-Guard** to scan Ollama and the MCP server.
- Phase 2 (only if resources allow): **StackRox** (full platform, heavy), **Tetragon**
  (an alternative to Falco), **Agent Beacon** (agent telemetry), **Praxen** (agent behavior
  verification), **Prismor** (policy for coding agents in dev).
- Verify: Each integration lands normalized events in a `security-*` index.

## ADR-009: Normalized event schema + compliance mapping
- Date: 2026-10-13
- Status: Proposed
- Decision: Use an ECS/OTel-semantic-convention-aligned schema with the following fields:
  `@timestamp` (UTC), `event.id` (stable), `event.kind/category/outcome`, `severity`,
  `k8s.namespace/pod/container`, `source`, `tenant`, `user.id`, `trace.id`,
  `threat.framework` (ATT&CK|ATLAS), `threat.technique.id`, `ai.model`, `ai.prompt_hash`
  (never the raw prompt), `ai.tool.name`, `ai.decision` (allow|deny|pending), and `provenance`.
  Separate indexes: `k8s-logs-*`, `security-*`, `ai-telemetry-*`, `audit-*`.
- OWASP: The Logging Cheat Sheet sets which events to log (authn/z, input validation failures,
  admin actions) and what to exclude (secrets, tokens, PII → redact before indexing).
  We also map to ASVS 5.0 V16 (security logging) and the OWASP Top 10 for LLM Apps
  (prompt injection, sensitive info disclosure, excessive agency).
- MITRE ATLAS: The agent tags suspected AI-system attacks (prompt injection, model or tool
  abuse, data exfiltration via the LLM). It logs every model call and tool call as AI telemetry.
- Verify: A schema contract test runs in CI, and the redaction tests use seeded fake secrets.

## ADR-010: "Self-driving" means propose, not act
- Date: 2026-10-13
- Status: Proposed
- Decision: Automation levels are **L0** observe, **L1** summarize and alert, **L2** propose
  remediation with a diff, and **L3** execute after human approval. L3 is limited to an
  allowlist (restart pod, scale deployment) through a dedicated ServiceAccount. Every action is
  written to `audit-*` and to Postgres `decisions`. Fully autonomous execution stays out of
  scope until the eval suite and audit trail have shipped.

## ADR-011: Integration review — Help Net Security Sep/Oct 2026 + CNCF AI-native
- Date: 2026-10-13
- Status: Proposed
- Context: The operator wants integrations with kubernetes-mcp/k8sgpt-mcp and reporting from
  Trivy, Grype, CycloneDX, and cosign. Sources: Help Net Security open-source coverage from
  2026-09-01 to 10-12 and the CNCF landscape (`landscape.yml`, AI categories). Repo URLs and
  licenses come from the articles. Verify each one before adopting.
- Decision:

  | Tool | Source | Verdict | Why / caveat |
  |---|---|---|---|
  | ToolHive (stacklok/toolhive, Apache-2.0) | HNS 09-07 | **Adopt** | Its K8s operator runs FastMCP and k8s MCP servers in containers, with OTel + Prometheus. Needs an IdP to be more than a sandbox. |
  | K8sGPT (k8sgpt-ai/k8sgpt) | CNCF sandbox | **Adopt** | Cluster diagnostics with an Ollama backend and an MCP server mode. Its findings feed the Overview briefing. |
  | Kubernetes MCP server | operator choice | **Adopt (read-only SA)** | The CNCF landscape lists `rohitg00/kubectl-mcp-server`; `containers/kubernetes-mcp-server` is a common alternative. Bind it to a read-only ServiceAccount either way. |
  | Trivy, Grype, Syft/CycloneDX, cosign (Sigstore) | CNCF / Anchore / OpenSSF | **Adopt** | Reports are ingested into the `security-*` index (vulnerabilities, SBOM components, signature-verify results). |
  | AI-Infra-Guard (Tencent) | HNS 09-09 | **Trial** | Periodic scan of Ollama and the MCP server. **No auth**, so never expose it. LLM-judge false positive rate is 1–19%. |
  | CrowdSec 1.8.0 | HNS 09-01 | **Trial** | New K8s apiserver datasource; its decisions stream into the console. Review the community-blocklist sharing (phone-home). |
  | Halo-record (bkuan001/halo-record) | HNS 08-31 | **Trial** | Hash-chained audit of agent tool calls. Has no runtime dependencies, and fits ADR-010's audit trail. |
  | AI Agent Gateway (Tuskira) | HNS 10-07 | **Trial** | Per-tool MCP policy plus credential injection. Ollama is not a listed provider. Turn off prompt-body storage and egress in its Compose file. |
  | Prismor | HNS 09-23 | Watch (dev only) | Policy for coding agents, not for the runtime agent. |
  | Strands Box (AWS) | HNS 10-12 | Watch | Kernel-enforced agent sandbox; macOS only for now. |
  | Agentgateway / Envoy AI Gateway | CNCF AI-native | Watch | MCP-aware gateways if we outgrow the Tuskira trial. |
  | OpenLLMetry / OpenLIT / Langfuse | CNCF AI-native | Trial (pick one) | Agent trace export over OTel. OpenLLMetry is the lightest. |
  | LLM Guard / NeMo Guardrails | CNCF AI-native | Watch | Prompt-injection screening ahead of Ollama if ATR rules aren't enough. |
  | Sift, Keyorix, OWASP Noir, Authorizer, Permify, Gopass | HNS Sep/Oct | Skip | Outside the console's scope. |
- Consequences: The October roundup isn't out yet (expected ~10-30). Re-review then.

## ADR-012: Console visual direction — lite Security Onion / Kibana, Open Sans
- Date: 2026-10-13
- Status: Accepted (user decision)
- Context: The impeccable design flow offered two rounds of bespoke directions (Triage Tag,
  Concourse Board, Pulse Sleeve, Night Chart, Helicorder, and others). The user rejected all of
  them in favour of a conventional modern SOC console.
- Decision: Category convention executed at full craft:
  - Open Sans (self-hosted via `@fontsource-variable/open-sans`, no external font requests).
  - Dark by default with a light toggle.
  - One action blue; a five-step severity scale used only for severity.
  - Kibana-style shell: a 48 px top bar with ⌘K search, plus a grouped left nav.
  - New routes: Overview (AI briefing with evidence keys, KPIs, severity histogram), Alerts
    (Security Onion-style filters plus a detail drawer), Findings (Trivy/Grype, cosign,
    CycloneDX), and Approvals (L3 human approval; history keeps rejected and expired entries).
  - Discover/Index/Template/User/Role are reskinned with their behaviour unchanged.
  - Overview is the post-login landing page.
  - Shared time range (1 h / 6 h / 24 h / 7 d) lives in the top bar; Discover follows it read-only.
  - On phones the time range becomes a compact select and the wordmark is hidden.
- Consequences: Alerts, Findings, Approvals, and the briefing use `web/src/mock/demo.ts`
  (labelled synthetic in the UI) until ADR-004/006 APIs exist. The interface text is translated into
  Turkish, Simplified and Traditional Chinese (AI-drafted, needs native review; a test keeps all
  locales in step with English). Design system recorded in `DESIGN.md` and `.impeccable/design.json`.
- Resolved 2026-10-14: deep links such as `/ui/alerts` now open the page (server fallback in
  `pkg/routes/spa.go`, router base derived from the `/ui/` marker, login returns the user to the
  page they asked for through a validated `redirect` parameter).
- Known gaps:
  - The bundle is about 2 MB; it needs code-splitting.
  - The synthetic demo records stay English by design; real model and scanner output will not be
    translated by the console.

## ADR-013: Security debt found during the redesign
- Date: 2026-10-13
- Status: Mostly resolved (2026-10-14); see "Remaining".
- Found, and fixed:
  1. The console stored `base64(user:password)` in `localStorage` and sent it as Basic auth on
     every request, so any script injection could read the password. Now login returns an
     HttpOnly, SameSite=Strict session cookie (`pkg/auth/session.go`, `pkg/handlers/auth/login.go`);
     the browser keeps no credential. Tokens are 256-bit random values and only their SHA-256 is
     held, in memory, for `ZINC_SESSION_TTL` (default 12 h). Cookie-authenticated writes need an
     `X-Requested-With` header. Basic auth for API and ingest clients is unchanged.
  2. CORS answered `Allow-Origin: *` together with `Allow-Credentials: true`; credentials are now
     off.
  3. Sentry, telemetry and the profiler defaulted on and shipped with upstream endpoints and keys
     (see ADR-002); defaults are now off with no built-in destinations.
  4. `go.mod` had a `golang.org/x/crypto` bump without a matching `go.sum`; `go mod tidy` fixed it
     and pulled in the matching `x/sync`, `x/text`, `x/net`, `x/sys` and `x/tools`.
- Found by an independent review of this change, and fixed:
  5. Deleting a user did not remove them from the in-memory user cache, so a deleted user could
     keep signing in until the server restarted (pre-existing upstream bug). `DeleteUser` now
     removes the user and ends their sessions; a password change also ends sessions.
  6. `GeneratePassword` cached every attempt, wrong guesses included, in an unbounded map keyed by
     the plaintext password. It is now bounded (4096 entries) and keyed by an HMAC under a
     per-process secret, and hashes are compared in constant time.
  7. A failure to create a session no longer reports a successful login; re-login ends any
     session the browser already held.
- Remaining (not done):
  - No login rate limiting or lockout. Needs decisions on thresholds and on trusting proxy
    headers for the client address.
  - Sessions are in memory: a restart signs everyone out, and there is no screen to list or
    revoke sessions.
  - The Elasticsearch-compatible API still answers cross-origin requests from any origin
    (without credentials).
  - `Secure` on the cookie relies on TLS or a forwarded `X-Forwarded-Proto: https`.
  - The Fluent Bit manifest still authenticates as `admin` and the deployment uses `:latest`
    (ADR-003).
- Verify: `go test ./pkg/auth/... ./pkg/routes/... ./pkg/handlers/auth/... ./pkg/config/...` (also
  clean under `-race`); `web` tests cover redirect validation and locale parity.

---

## ADR-014: Brand, logo variants and health signal
- Status: accepted (2026-10-14). Source art: `brand/original/` (two images supplied by the owner).
- Decision:
  1. Two variants. The **emblem** (brain, circuit traces, wheel, hexagon) is detailed and animated and
     is paired with the bold "KUBESEARCH" wordmark when the nav is expanded. The **mark** (wheel,
     hexagon facets, magnifier and arrow, broad strokes) replaces it when the nav is collapsed and is
     the only favicon source (`web/public/favicon.svg`, PNG and ICO sizes, touch icon).
  2. Sources are hand-redrawn SVGs in `web/src/assets/brand/`, not traces of the JPGs, so they scale
     and animate. They approximate the supplied art; replace them if a designer delivers vectors.
  3. Emblem motion: the wheel turns slowly behind a fixed divider, and light pulses run along the
     circuit traces toward the lens. Both speed up while API requests are in flight. All motion stops
     under `prefers-reduced-motion`.
  4. The mark's colour follows server health, polled from `/healthz` every 10 s while the tab is
     visible: cyan to purple when healthy, solid amber after one failed or a slow (>1.5 s) probe,
     solid red after two failed probes. The expanded nav shows the same state in its status row.
- Limits: `/healthz` only says the server answers. "Data dropout" (ingest stopped, a cluster
  unhealthy) needs a status endpoint that does not exist yet, so red does not yet cover it.
- Not done: dark and light favicon variants, a monochrome mark for print, and a maskable PWA icon.

---

## ADR-015: One signed BOM for software and AI components (CISA 2026 + G7)
- Date: 2026-10-14
- Status: Accepted
- Context: CISA and 17 partner agencies published the *2026 Minimum Elements for an SBOM* (v2.1,
  29 July 2026). It adds author signature, tool name and version, generation context, hashes,
  licenses and explicit unknowns, and says AI systems need more. The G7 *SBOM for AI: Minimum
  Elements* (May 2026) defines those AI clusters. This project installs and ships AI skills, agents,
  models and MCP servers, so their provenance has to be inventoried the same way as libraries.
- Decision: A registry (`ai-bom/inventory.yaml`) plus lockfiles generate one CycloneDX 1.7 BOM,
  signed with a detached cosign signature. Registration is enforced by `aibom check`, a pre-commit
  hook and a project `CLAUDE.md`, so any agent that adds a component must register it. Unknown
  values are declared, never guessed. Rules, field mapping and gaps: `docs/SBOM_STANDARD.md`.
- Alternatives: SPDX (equally valid; CycloneDX has native ML-BOM fields and the tooling already in
  use, trivy and Grype, reads it); trivy output alone (no AI items, no producers or hashes);
  hand-maintained list (drifts).
- Consequences: Every AI-related change touches `ai-bom/`. Python tooling uses `uv`. The signing key
  is a project key outside the repo; keyless CI signing is the follow-up.
- Verify: `scripts/bom.sh check` (shared `unitedcyber-aibom` tool at `~/ai-observability/tools/aibom`).

---

## ADR-016: A Python core service behind the Go server, with a signed identity
- Date: 2026-10-14
- Status: Accepted
- Context: Alerts, findings, approvals, the assistant and report ingestion need PostgreSQL, PydanticAI and FastMCP, which
  are Python. Authentication, roles, sessions and the log index already live in the Go server and must stay the single place
  where a credential is judged.
- Decision: The Go server remains the only entry point. `/api/v1/*` is proxied to the core service (FastAPI) after the caller is
  authenticated. The core service never sees a credential: the server forwards `X-KS-Identity` (user, role, scope, method,
  timestamp) with an HMAC-SHA256 signature over a shared secret, valid for 60 seconds. The core service fails closed without the
  secret. The permission needed is chosen from the method and path; a request path that is not canonical (dot segments, empty
  segments, backslash, control characters) is refused so the check and the forwarded request cannot disagree. The MCP server
  and the scheduled agent are separate processes from the same image.
- Alternatives: port everything to Go (no PydanticAI or FastMCP equivalent; large rewrite); let the core service authenticate
  (a second credential system to keep in step); OIDC/mTLS between the two (heavier than one in-cluster hop needs, and
  NetworkPolicy already restricts who can reach the core).
- Consequences: One more pod and a shared secret to rotate. A bug in the path check or the signature check is an
  authorisation bug, so both have tests on each side with a shared signature vector, and an end-to-end test drives the real
  chain. The proxy found and fixed a path-traversal risk during review (commit bb31780).
- Verify: `go test ./pkg/routes ./pkg/auth`, `pytest services/tests/test_security.py`, `pytest -m e2e`.

## ADR-017: API tokens with scopes
- Date: 2026-10-14
- Status: Accepted
- Context: The CLI, scripts, Fluent Bit and the MCP server need credentials that are not a person's password and not an
  admin account (ADR-003, ADR-013).
- Decision: Tokens `ksat_<id>.<secret>` with 256-bit secrets, stored as SHA-256 only, with an expiry (90 days by default, one
  year at most), at most 20 live per user, and revoked when the user is deleted. Three scopes narrow the owner's role:
  `read`, `approve` (read, ask, decide) and `ingest` (write logs and reports, read nothing). A token cannot create tokens.
  Scope is enforced in the middleware in addition to the role check, so a token never exceeds its owner.
- Alternatives: reuse HTTP Basic with a service user (all-or-nothing, password in manifests); JWTs (no revocation without
  state); OAuth client credentials (an authorization server we do not run).
- Consequences: Tokens are persisted in the metadata store and survive restarts, unlike sessions. Last-used time is in memory
  only. There is no per-token rate limit yet and login still has no lockout (ADR-013).
- Verify: `go test ./pkg/auth ./pkg/routes`; the end-to-end test checks that a read token cannot ingest, an ingest token cannot
  read, and neither can mint tokens.

## ADR-018: Data dropout as a first-class status
- Date: 2026-10-14
- Status: Accepted
- Context: A log pipeline that stops silently is worse than one that fails loudly. The logo's red state was meant to cover
  "data dropout", and `/healthz` only says the process is alive.
- Decision: The server counts accepted writes per index (`core.Index` create and update) and `GET /api/status` reports
  `ok`, `degraded` (the core service is configured but unreachable) or `critical` (nothing accepted for longer than
  `ZINC_INGEST_STALE_AFTER`, 15 minutes by default, 0 disables). A fresh server reports ingest `never`, which is not a fault.
  The console polls `/api/status` every 10 seconds when signed in and `/healthz` otherwise; the minimal logo is cyan and
  purple when healthy, amber for degraded or one failed probe, red for critical or two failed probes.
- Alternatives: derive staleness from index document timestamps (needs a query per poll and trusts the log's own clock);
  Prometheus alerts only (not visible in the console).
- Consequences: The tracker is in memory, so a restart returns to `never` until the next write. A namespace that is quiet but
  healthy is not detected separately; staleness is global per server.
- Verify: `go test ./pkg/status ./pkg/handlers/status`; the end-to-end test lets writes stop and sees `critical`.

## ADR-020: Approvals are decided by someone else, from a diff the server computed
- Date: 2026-10-14
- Status: Accepted (refines ADR-010)
- Context: ADR-010 says the system proposes and a human approves. Two failure modes remained: a model or caller could write
  the text the human reads, and the same person could approve what they proposed through a second credential.
- Decision: Proposals are limited to two typed actions (`restart_pod` for a pod that has a controller, `scale_deployment` to
  1 to 10 replicas), never in `kube-system`, `kube-public` or `kube-node-lease`. The diff and blast radius are computed from the
  live cluster; a request that supplies them is rejected. A proposal can be decided once, before it expires, by a different
  *user* than its creator (compared by user, so session, token and Basic credentials of one person count as one). These checks
  live in `decide()`, so the API, MCP and CLI all get them. Level 2 (default) records the decision and changes nothing.
  Level 3 executes only when `KUBESEARCH_AUTONOMY=L3` and `KUBESEARCH_L3_EXECUTE=true`, checked again at approval time.
  Every step is appended to a hash-chained audit log that the database refuses to update or delete.
- Alternatives: allow self-approval with a second confirmation (weaker); free-form kubectl actions (unbounded).
- Consequences: A one-person cluster cannot approve its own proposals made through the console or CLI; agent proposals have no
  human creator, so the sole operator can approve those. The audit chain detects tampering by a database superuser but cannot
  prevent it. Two automated security reviews of earlier commits found the traversal and the self-approval holes; both are fixed.
- Verify: `pytest services/tests/test_repo.py`, `test_api.py`, `test_e2e.py`.

## ADR-021: Ship logs with an ingest-only token; run the services hardened
- Date: 2026-10-14
- Status: Accepted (resolves ADR-003 for the shipper and the committed passwords)
- Decision: Fluent Bit uses the `http` output to `/api/k8s-logs/_multi` with a bearer token from a Secret; the image is pinned by
  digest and limited to 64 Mi. The manifests no longer contain a password (the StatefulSet and Helm chart require one), and the
  server image is built from this repository instead of the upstream `latest` image. The services have a digest-pinned base
  image, run as a non-root user with a read-only root filesystem and all capabilities dropped, each with requests and limits,
  default-deny NetworkPolicies, and read-only RBAC with no access to Secrets. Autonomy stays L2.
- Verified: Fluent Bit v5.1.4 shipped lines to a running server with an ingest token and they were indexed with `@timestamp`;
  the services image ran read-only against PostgreSQL and rejected an unsigned request; every manifest passes a client-side
  dry run against a MicroK8s API server. **Not** verified: applying the manifests as a set on a cluster, the NetworkPolicies in
  a CNI that enforces them, and the egress rules for Ollama (left open on port 11434, to be narrowed).
- Consequences: One index (`k8s-logs`) instead of daily indexes, because the HTTP output cannot template the name; retention is
  a periodic delete-by-query. Fluent Bit still runs as root to read `/var/log/containers`.

## ADR-022: The `kubesearch` CLI
- Date: 2026-10-14
- Status: Accepted (implements docs/CLI_PLAN.md phases 3 and 4, and `ask` and `ingest` from phase 5)
- Decision: One Go binary (`cmd/kubesearch`, cobra) that talks to the public API only. Tokens live in the OS keyring, never a
  file; the config file holds the server URL and TLS options. `login --user` exchanges a password for a scoped token and
  discards the password; `login --token-stdin` stores an existing one. Output is a table on a terminal and NDJSON when piped.
  Everything that came from the server is stripped of terminal control sequences and bidirectional characters before it is
  printed (fuzzed). `approve` shows the diff and demands the proposal id be retyped (or `--confirm ID` without a terminal), and
  refuses a connection with TLS verification off. Exit codes are stable (0, 1, 2 usage, 3 unauthorized, 4 not found, 5
  unreachable).
- Not built yet from the plan: `logs tail` uses polling rather than streaming, no `kubectl` plugin or krew entry, no release
  pipeline (GoReleaser, cosign signing of the binary), no shell-completion packaging beyond cobra's.
- Verify: `go test ./internal/cli` (including `-race` and a 15 s fuzz run, 277k executions), and the end-to-end test drives the
  real binary.

## ADR-023: OpenUI in the chat, through `lang-core` and a deterministic renderer
- Date: 2026-10-15
- Status: Accepted (resolves the check ADR-007 asked for)
- Context: OpenUI (MIT) has a Vue runtime, `@openuidev/vue-lang` 0.4.2, but it needs Vue 3.5 and lang-core 0.4 (OpenUI Lang 0.5).
  The console is on Vue 3.2 with a 2022 toolchain (Vite 2, TypeScript 4.7, vue-tsc 0.38), and TypeScript 4.7 cannot even parse the
  declaration files of lang-core 1.x or zod 4. `lang-core` 1.0.1 is framework-agnostic: parser, streaming parser, library
  definition and prompt generator. Its install script sends pseudonymous telemetry to PostHog unless
  `OPENUI_TELEMETRY_DISABLED=1` or `DO_NOT_TRACK=1` is set; runtime telemetry is opt-in.
- Decision: Use `@openuidev/lang-core` 1.0.1 (pinned, with zod 3.25.76's `zod/v4`) for the component library, parser and prompt, and
  render the parsed tree with a 60-line Vue renderer (`web/src/openui/Render.vue`) over nine allowlisted components. Do not
  upgrade Vue and the whole toolchain for one dependency. The assistant's typed answer (validated, citation-checked) is
  converted to an OpenUI Lang program in the browser with JSON-encoded strings; a program with an unknown component or a bad
  prop is not rendered and the plain text is shown instead. Model-authored OpenUI Lang stays off: a 3B local model is not
  trusted to write it, and `library.prompt()` is kept for a model that passes the check in docs/prompts/CHATBOT_PERSONAS.md.
  Type declarations for the two packages are local shims (`web/src/openui/shims`, wired with tsconfig `paths`) until the
  toolchain is upgraded. The install must run with `OPENUI_TELEMETRY_DISABLED=1`; Dockerfile and build.sh set it.
- Update (same day): the renderer now runs OpenUI Lang 1.0's runtime, not only the parser: `$state`, `Query()` through a tool provider,
  and action steps. The one tool is `search_logs` (read-only, run with the signed-in user's own session, arguments validated and
  capped, fixed index). `@ToAssistant` sends the text as the user's next, visible message and only on a click; `@OpenUrl` opens
  only this app's own paths; `run` re-runs a query; other steps are ignored. "/logs QUERY" in the chat is an OpenUI program that
  queries that tool, so logs can be searched without a model. `lang-core` leaves `deps` out of a query that reads no state, which
  the renderer allows for. `vue-lang` (0.4.2) is still not used: it is behind lang-core on the language version (0.5 vs 1.0).
- Consequences: Behaviour is covered by tests that mount the renderer with hostile text. The shims hide type errors at the
  two package boundaries. Moving to `vue-lang` later means upgrading Vue 3.5, Quasar and the toolchain first.

## ADR-024: Alert delivery to Mattermost and Keep
- Date: 2026-10-15
- Status: Accepted
- Decision: Alerts write rows to a `notifications` outbox in the same transaction as the alert change (firing, escalated,
  reopened, resolved); a worker in the core service sends them with retries (six attempts, exponential backoff) and
  `FOR UPDATE SKIP LOCKED`. Mattermost gets an incoming-webhook message; Keep gets `POST /alerts/event` with `X-API-KEY`, the
  alert fingerprint (so "resolved" closes the same alert in Keep), a mapped severity (medium becomes warning) and labels. The
  webhook URL and API key come from the environment only and are never stored in the database, the outbox or an error. Alert
  text is untrusted: control characters, markdown and @mentions are neutralized before it enters a chat message. URLs must be
  http(s), carry no credentials, and not resolve to a link-local address (cloud metadata); redirects are not followed.
  Demo data never notifies, and alerts below `KUBESEARCH_NOTIFY_MIN_SEVERITY` (default high) are not sent.
- Verified: unit tests with a mock transport (formats, retries, redirects, secrets absent from the outbox). **Not** verified:
  delivery to a real Keep or Mattermost server; Keep's field names come from its published model and OpenAPI 0.24.5.

## ADR-025: The `kubesearch-agent` log shipper and the agent registry
- Date: 2026-10-15
- Status: Accepted
- Decision: A Go program (`cmd/kubesearch-agent`, `internal/agent`) reads pod logs through the Kubernetes API (service
  account in a cluster, kubeconfig token or client certificate outside; no exec plugins), removes secrets on the node,
  and ships NDJSON to `/api/k8s-logs/_multi` in the same document shape as Fluent Bit, with an ingest-scoped token read from
  the environment or a file (never a flag). Cursors advance only after a successful send. A heartbeat to
  `POST /api/v1/agents/heartbeat` (ingest scope) feeds the Integrations page. It complements Fluent Bit: it needs no host
  path or root access, so it works where `/var/log/pods` is not readable (this host), at the cost of polling the API.
  It uses plain `net/http` rather than client-go to keep the server module small.
- Interpretation: "go-agent integration" was taken to mean this. If a different Go agent was meant, say so.
- Agent or Fluent Bit, and what a shipper must do (2026-10-15): keep both and do not embed Fluent Bit in the agent. Embedding would ship a
  C binary, a second configuration language and its vulnerability surface inside a small Go program. They fit different places:
  Fluent Bit as a DaemonSet for volume on nodes where `/var/log` is readable; `kubesearch-agent` where it is not (MicroK8s as a
  non-root user, managed clusters that hide node files) and for small clusters. Either way a shipper has to: authenticate with an
  ingest-only token and nothing else; redact secrets before a line leaves the node (the agent does; Fluent Bit would need a filter,
  which is a gap in the shipped manifest); send `@timestamp` and the `kubernetes.*` fields the console and the assistant search;
  not lose lines on a failed send (cursors move after success); batch and cap sizes; exclude noisy namespaces; and report in
  (heartbeat) so the console can show what is connected. To make connecting easy, Integrations has a "Connect" button that mints an
  ingest token (shown once, then dropped from the page) and prints the agent command, a Fluent Bit `[OUTPUT]` block and a curl check
  for this server's address.

## ADR-026: Distribution-aware answers from fetched official documentation
- Date: 2026-10-15
- Status: Accepted
- Evidence: EV-004 (not measured)
- Decision: The assistant detects the distribution (MicroK8s, kind, minikube, Docker Desktop, K3s, upstream) from node facts,
  the `KUBESEARCH_DISTRO` setting or the console selector, and the user's own words. The words win, then the selector or setting, then detection.
  `kubesearch-docs` fetches the official pages listed in `distro.py` from seven allowlisted hosts over https, strips format
  characters, runs the memory guard and stores each page with URL, licence and fetch time in the runbook tables; retrieval for
  a question searches runbooks, upstream Kubernetes and the cluster's own distribution only. Pages are never committed.
  Answers carry steps, read-only commands (allowlisted verbs, no shell syntax, no Secrets) and the documentation used.
- Licences (read 2026-10-15): Kubernetes, kind and K3s docs CC-BY-4.0; MicroK8s docs CC-BY-SA-3.0 (generic footer); minikube and
  Docker docs Apache-2.0. Attribution is shown with every cited page. robots.txt allowed the docs paths for generic agents.
- Not verified: answer quality. Retrieval and detection were run for real (MicroK8s detected from this host's node labels; its docs and
  the upstream docs came back for a kubelet-logs question). The first live attempts failed with `UnexpectedModelBehavior` after
  retries: the 3B model wrote its citations in the prose or under the wrong field, and filled `commands` instead. The server now
  moves exact matches of provided evidence keys and runbook or doc slugs into the right lists, and picks up exact matches named in
  the prose; an invented citation still fails. With that, one question on synthetic data returned a valid, cited answer in 26 s.
  That is one answer, not a measurement: run the retrieval, schema-validity and citation-validity evaluation in
  docs/prompts/CHATBOT_PERSONAS.md before relying on it. (Part of the delay in the first attempts was my own full test run holding
  Ollama for an hour.)
- Found while building it: K3s pages carry zero-width spaces after headings, which the memory guard rightly refused (44 chunks
  quarantined). The fetcher now removes format characters from fetched text.

## ADR-027: Evaluations live in their own folder and are tracked beside decisions
- Date: 2026-10-15
- Status: Accepted
- Decision: Measurements move out of `services/tests/eval_results/` into `evaluations/` (one `EV-NNN` file per evaluation, raw JSON in
  `evaluations/results/`, an index in `evaluations/README.md`). A decision here cites its evidence (`Evidence: EV-002`) and an evaluation
  cites the decisions it affects, so the two files change independently. Each evaluation has a run table, a status ("Measured",
  "Planned", "Not measured") and a Limits section. A re-run adds a row.
- Evidence: EV-001 retrieval (15/15), EV-002 summarizer primary model (valid 15/15, cause 13/15, severity 8/15, leaks 0/15), EV-003
  fallback model (**0/15 valid**, 240 s each: the configured fallback does not work in native output mode), EV-004 chatbot per
  distribution (not measured), EV-005 promptfoo red team (planned), EV-006 API rate limits (planned).
- Consequence for ADR-004: the fallback model is non-functional as configured until a configuration passes EV-003.

## ADR-028: Update checks, the About page and the security banner
- Date: 2026-10-15
- Status: Accepted
- Decision: The Go server compares its version (default `0.1.0`, overridable by ldflags) with a release feed: the releases embedded
  in the binary (`releases/feed.json`), plus an optional remote feed (`ZINC_UPDATE_FEED_URL`, https or loopback http only, no
  redirects, 512 KiB) that is used only if its detached cosign signature (`<url>.sig`) verifies against the configured public key
  (default: the key that signs the BOM). With no feed URL nothing leaves the server. An administrator chooses how often to check:
  **daily or monthly, nothing else**; the choice and the last verified remote feed live in one 0600 JSON file in the data directory.
  A failed or tampered fetch keeps the last good feed, so an outage cannot clear a security notice. States: up to date, update
  available, update required (below the feed's minimum supported version), security update required (a newer release lists CVEs,
  which wins over the others) and unknown version (a development build). A security state drops a banner down in the console,
  hidden until the next browser session when dismissed and back for a different release. Feed text is validated strictly (unknown
  fields, bad versions, non-CVE ids are rejected) and shown as text.
- Not done: the project has no release host yet, so no real remote feed exists; the signing step for a feed is the same
  `cosign sign-blob` used for the BOM and is not scripted.
- Also fixed: when the core service is the problem the console now says whether it is not configured (no `ZINC_CORE_URL`) or
  configured but not answering, instead of one message for both.

## ADR-029: KubeSearch's own API documentation
- Date: 2026-10-15
- Status: Accepted
- Decision: The header "OpenAPI" link no longer opens ZincSearch's upstream Swagger page (it describes the engine, not this product).
  `scripts/build_openapi.py` merges the FastAPI-generated core description with a hand-written description of the Go endpoints into
  `docs/api/kubesearch-openapi.json` (OpenAPI 3.1, with `x-ks-scope`, the lowest API-token scope for each operation, mirroring the
  Go proxy's rules). The Go server embeds it and `docs/API.md` and serves them at `/api/openapi.json` and `/api/docs.md` to any
  signed-in caller; the console renders it at `/ui/api-docs` with its own small renderer (no CDN, no third-party script, text only).
  OpenAPI is a specification and FastAPI is the Python framework that produces one; the Go server is not FastAPI, which is why the
  two descriptions are merged. Scalar, Redoc and Swagger UI were considered; a first-party renderer avoids vendoring a multi-megabyte
  bundle with default CDN fonts, a proxy and an optional AI agent. The prompt for extending this is `docs/prompts/API_DOCS.md`.
- Not done: the `/es/*` Elasticsearch-compatible surface is only partly described; no linting has been run; rate limits (EV-006).

## ADR-030: The shared aibom tool and an automated BOM process
- Date: 2026-10-15
- Status: Accepted (the owner asked for it in this session)
- Decision: The project uses the shared `aibom` tool (`~/ai-observability/tools/aibom`, schema `unitedcyber-aibom-inventory/1`
  with a `config:` block) through `scripts/bom.sh`; the in-repo copy (`tools/aibom`) is retired. The pre-commit hook runs
  `scripts/bom.sh check` (registration, freshness, minimum elements, schema, signature). `build` never signs, because the shared
  tool's default build prompts for the key passphrase and hangs without a terminal. Signing is `scripts/bom.sh release`, run by the
  owner (passphrase typed once, held in that process's environment). `.forgejo/workflows/bom.yml` is configuration only for
  unattended signing on a tag with a CI secret. Until the United Cyber LLC key signs it, the BOM on disk is signed with the
  project's older key, which has an empty passphrase and verifies against `ai-bom/cosign.pub`; that key is not retired yet.
- Research (2026-10-15, in docs/SBOM_STANDARD.md): CycloneDX 1.7 is current; cdxgen has an AI-BOM mode; sbomqs scores quality but
  its CISA 2026 coverage is unverified; no official CISA checker was found; G7 SBOM for AI was published 2026-05-12.
- Not done: sbomqs and cyclonedx-cli are optional (`scripts/bom.sh score`) and not installed here; no 2026 CISA scoring was run.

## ADR-031: Risk acceptance, tool upgrade requests and per-cluster Trivy results
- Date: 2026-11-13
- Status: Accepted (the owner chose each point below in this session)
- Decision: Findings carry a nullable `cluster` column (migration 006). Rows ingested before it existed are reported under the
  configured cluster name; nothing is back-filled. The Overview and Findings pages show Trivy results by cluster and severity
  (critical, high, medium, low), and only for the MicroK8s cluster and the applications it runs; Docker-host images are not
  ingested into these panels. Ingest takes `?cluster=`. OWASP CVE Lite is a fourth scanner value. The tool on this host only
  relabels the Trivy and OSV reports in a repository and adds waiver status, so the console says that and stores a waived entry
  as `accepted` with the waiver reason in `data`.
- Risk acceptance and tool upgrade requests live in a new `governance_requests` table, not in `approvals`. Approvals release the
  two cluster actions an approver may allow (restart a pod, scale a deployment); these requests change a finding's status or
  record a decision and never touch the cluster. The rules match approvals: the requester cannot decide their own request,
  approving needs a reason, the token needs the approve scope, every step is audited. A risk acceptance lasts 1 to 90 days
  (`risk_acceptance_max_days`), needs a reason of at least 10 characters, applies only to an open vulnerability, and when a fix
  exists needs at least 20 characters on why it cannot be used. When it ends or is revoked the finding reopens.
- The Update button on Integrations creates a `tool_upgrade` request. Nothing is executed: the request holds server-built
  instructions for a person to follow. Installed versions come from reports, from `PUT /v1/tools/{id}/version`, or from asking
  Ollama and k8sgpt directly; otherwise the console shows "unknown". The newest release comes from the GitHub releases API,
  cached for 24 hours, and a major-version change is flagged for reading the release notes first.
- Deviation to note: the owner was told the Update button would "create an approval". It creates a governance request instead,
  decided on the Risk Acceptance and Integrations pages, because the approvals allowlist is deliberately narrow.
- Consequences: Negative: two request tables and two decision screens to maintain. An approved upgrade is only a record, so
  nothing proves the upgrade happened; the next reported version does. Pre-migration findings are labelled with the configured
  cluster name, which is wrong if they came from another cluster. The console has no data until a report is ingested with an
  ingest-scope token and `?cluster=`.
- Instead of: reusing `approvals` with new actions - it would widen what an approver can release to include status changes and
  upgrades. Executing upgrades from the button - a button that changes tooling needs its own review of what runs and as whom.
- Not done: the new images are not built, signed or rolled out; no data has been ingested; cosign 3 (a major upgrade) is untested.

## ADR-032: Keep the k8s-log-summarizer model; remove the failing fallback; show a quiet window once
- Date: 2026-11-14
- Status: Accepted (the owner asked to fix the briefing, rename it to "CKS Summary", and find a tool-calling model under 8 GB of RAM)
- Decision: The summarizer stays on `unitedcybergcp/k8s-log-summarizer:latest` (2.0 GB on disk, reports the `tools`
  capability). The live fallback is set to the same model (`KUBESEARCH_FALLBACK_MODEL` in the ConfigMap), so a failed run is
  tried once, not a second time on a model that cannot finish. The console panel is named "CKS Summary" and shows a quiet
  window as one line.
- Evidence (2026-11-14, this host: 8 cores, load average about 20, CPU inference; synthetic scenarios, 5 of 15, so small samples):
  tool-call probe, 5 prompts, right tool / right arguments: granite4.2:3b 5/5 and 5/5; qwen3:0.6b 5/5 and 4/5 (about 1 GB
  loaded, the smallest that works); granite4:350m 4/5 and 4/5 (calls a tool for a question that needs none); qwen3:1.7b,
  qwen3:4b and granite4:1b 4/5 with read timeouts; llama3.2:3b and the current primary 4/5, both call a tool for a plain
  question; functiongemma:270m 3/5 and 1/5. Summarizer eval, tool-output mode: granite4.2:3b and qwen3:0.6b returned no valid
  structured summary within the 240 s limit on all 5 scenarios. The current primary, native mode: 0.8 valid, 0.6 severity,
  0.8 cause, 1.0 forbidden content absent, 77 s mean.
- The empty briefing was two separate things. The primary model works but, on a quiet window, repeats "no incidents" in
  several wordings. And from 04:39 to 05:11 UTC the Ollama URL pointed at a service that does not exist, because older
  manifests were applied over the ConfigMap; every call then failed and the fallback hung about 23 minutes per attempt (20
  failures, mean 1940 s).
- Consequences: Negative: there is no second model if the primary fails. The tool-calling candidates are measured on five
  prompts and five scenarios, which cannot separate close results. The summarizer is still weak on severity (0.6). A
  smaller tool-calling model is not adopted because none produced valid summaries in time on this host.
  Neutral: granite4.2:3b stays registered in the BOM; qwen3, granite4 and functiongemma models were pulled for the
  test only and are not registered or used.
- Instead of: switching the summarizer to qwen3:0.6b (5/5 tool calls, 1 GB) - it did not produce valid summaries within the
  limit. Keeping granite4.2:3b as fallback - it has failed 20 of 21 runs.
- Not done: the other 10 scenarios; a run on a quiet host; disabling the model's thinking mode, which may be why granite and
  qwen3 time out; a prompt or model change to improve severity.

## ADR-033: Upgrade third-party images to the newest upstream release to clear fixable findings
- Status: Accepted. Date: 2026-11-15. Deciders: the platform owner (approved the three batches in the session).
  Update 2026-11-19: Argo CD and Dex were removed from the cluster (ADR-035), so everything below about them is history.
- Context: about 4,400 fixable Trivy findings were open on the MicroK8s cluster, mostly in third-party images whose
  upstream releases are newer (Go standard library and `golang.org/x/*` modules). KubeSearch's own two images had 0 and 5
  (all 5 in the upstream k8sgpt binary, v0.4.41 is the newest release).
- Decision: upgrade to the newest upstream release where a scan of that release showed fewer fixable HIGH/CRITICAL
  findings, in batches, each with a backup and a rollback. Measured with Trivy `--ignore-unfixed`, before to after:
  Traefik v3.6.2 to v3.7.19 (83 to 0); cert-manager v1.19.1 to v1.21.3 via v1.20.5 (55 to 2); MLflow v3.17.2 to v3.18.0
  (66 to 6); CoreDNS 1.13.1 to 1.15.0 (68 to 12); metrics-server v0.8.0 to v0.9.1 (54 to 6). All five were applied and
  checked (ingress answering, certificates Ready, MLflow health, DNS resolution from a pod, `kubectl top`).
  Mattermost Team Edition 11.11.1 to 11.11.4 (7 to 1; same series, after a pg_dumpall of its database), ready and answering,
  and KubeSearch reads its version (11.11.4) from the ping header. Its 12.1.0 release (1 finding) is a major version and was not
  taken. In the logs, the Playbooks plugin reports that it needs a professional license, and Mattermost AI reports no ffmpeg;
  neither is a regression I can attribute to the upgrade.
  Argo CD v3.4.2 to v3.6.1 (187 to 24) and Dex were attempted and **rolled back** on the first try (a Helm 4 server-side-apply
  conflict with fields set by hand); a second attempt succeeded after those fields were written as chart values
  (`redis.serviceAccount`, `redis.automountServiceAccountToken: false`, no `extraTls`, `global.networkPolicy.create: false`),
  the release was taken over with `--force-conflicts`, and one Service was adopted into the release. Argo CD v3.6.1 and Dex
  v2.46.1 now run, the ingress answers and the release is `deployed`. First attempt, as it happened: Helm 4 applies with server-side
  apply and the chart upgrade conflicted with fields set earlier by `kubectl patch` (the TLS section of the
  `argocd-server` Ingress, the service account of `argocd-redis`). The cluster is back on v3.4.2 with every pod Ready;
  Helm's record for the release says `failed`. Keep v0.54.3 to v0.55.0 was not changed (83 to 85, no gain). The AMD GPU
  operator chart (Node Feature Discovery, Argo workflow controller) was not in the approved batches.
- Consequences: Negative (resolved 2026-11-19 by removing both, ADR-035): Argo CD and Dex still carried about 187 and 127 fixable findings until the manual patches are
  expressed as chart values and the upgrade is retried (owner: platform owner). Traefik was changed by overriding the image
  tag on chart 37.4.0 rather than moving to chart 42 (five chart majors), and its DaemonSet now uses `maxSurge: 0,
  maxUnavailable: 1` because a host-port pod cannot surge on a one-node cluster; ingress is down for a few seconds on each
  rollout. CoreDNS and metrics-server are not Helm releases, so a MicroK8s add-on re-enable can revert them. Findings
  stay open on the Findings page until the new images are scanned and ingested.
  Neutral: backups of the Helm values, manifests and the MLflow database dump are in the session scratchpad (not committed).
- Instead of: leaving the findings and accepting them. Against that: a newer release removes most of them at low cost.
  Upgrading Traefik to chart 42: rejected for now, five majors of values changes.
- Rollback: `helm rollback traefik -n ingress`; `helm rollback cert-manager -n cert-manager` (CRDs are kept);
  `kubectl -n mlflow set image deploy/mlflow-server mlflow=ghcr.io/mlflow/mlflow:v3.17.2` (restore the database dump first if
  3.18.0 migrated its schema); `kubectl -n kube-system set image deploy/coredns coredns=coredns/coredns:1.13.1`; metrics-server
  `registry.k8s.io/metrics-server/metrics-server:v0.8.0`.

---

## ADR-034: Upgrade Mattermost Team Edition from 11.11.4 to 12.1.0

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-15 |
| **Deciders** | The platform owner ("We can still upgrade mattermost as I have not used it as much yet") |

## Context
ADR-033 left Mattermost on 11.11.4 because 12.1.0 is a major version. The platform owner has used the instance little, so the
data at risk is small. Trivy `--ignore-unfixed` shows 1 fixable HIGH/CRITICAL finding on both 11.11.4 and 12.1.0. A sandbox
run of 12.1.0 against a restored copy of the production database migrated the schema from 213 to 242. The v12 changelog
removes the Slack import, `AppsEnabled`, `MoveThreadsEnabled` and `EnableConcurrentReact`, and stops accepting post identity
overrides from user and token sessions. The approval bridge posts through an incoming webhook, which stays allowed.

## Decision
We run `mattermost/mattermost-team-edition@sha256:35927b9c535a9eb74f0e45385d3fe5d8308b16e0464031f157a834da8af3ee73`
(12.1.0), applied with `kubectl set image` after a `pg_dumpall` of `mattermost-db-0`.

## Consequences
**Positive:** the instance is on the current major, so later patch releases apply without a major jump.
**Negative:** the fixable finding count does not fall (1 before, 1 after). The schema migration is one way: rolling back the
image needs the database restored from the dump. The approval bridge's button and webhook flow has not been exercised end to end
since the upgrade (owner: platform owner). The Playbooks plugin needs a professional license and Mattermost AI has no ffmpeg;
both log errors at startup.
**Neutral:** the manifest is not in this repository, so the image is recorded here only.

## Alternatives considered
**Stay on 11.11.4** - For: no migration, no gain lost. Against: a later forced major jump with more data. Why not chosen: the owner
chose to upgrade while the instance is lightly used.

## References
ADR-033; ADR-024; pg_dumpall and the 11.11.4 Deployment manifest are in the session scratchpad (not committed).
Rollback: restore the dump into `mattermost-db-0`, then `kubectl -n mattermost set image deploy/mattermost
mattermost=mattermost/mattermost-team-edition:11.11.4@sha256:80314a833cfc8113bc0be508113cf7a8d91ad1a394a7a74866ac728b29d84762`.

---

## ADR-035: Replace Argo CD with Flux v2.10.0, fed from an in-cluster OCI registry

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-19 |
| **Deciders** | The platform owner ("Migrate Argo CD to Flux") |

- Context: Argo CD v3.6.1 ran with no Application and no ApplicationSet, so it deployed nothing. The repository must not be
  pushed (see CLAUDE.md), and the host registry on `127.0.0.1:32000` is not reachable from pods.
- Decision: Flux v2.10.0 runs only the source-controller and kustomize-controller in `flux-system`. `k8s/` is published by
  `scripts/flux_publish.sh` as an OCI artifact to `manifest-registry` (registry:2, a ClusterIP Service whose NetworkPolicy admits
  only the source-controller). `gitops/flux-sync.yaml` holds the OCIRepository and the Kustomization `kubesearch`. Argo CD was
  removed with `helm uninstall argocd` and its namespace was deleted; the `argoproj.io` CRDs were kept because the Argo
  Workflows CRDs belong to the AMD GPU operator.
- Consequences: Positive: the cluster is reconciled from `k8s/` every 10 minutes; the drift check reports 0 of 35 objects.
  Negative: the first apply restarted the kubesearch pods. The registry has no login, so anyone with `pods/portforward` in `flux-system` can push to it, but
  Flux applies only artifacts signed with the BOM key (`spec.verify`, cosign, public key `ai-bom/cosign.pub`; `scripts/flux_publish.sh` signs).
  The Argo CD findings in ADR-033 no longer apply.
- Instead of: a GitRepository on the GitHub remote (needs a push), an in-cluster Git server (one more component), rebinding the
  host registry to the LAN (an open registry).
- Rollback: `flux uninstall`; re-install Argo CD with `helm install argocd argo/argo-cd -n argocd --version 10.18.0`.

---

## ADR-036: Patch the remaining fixable images: NFD, ROCm exporter and device plugin, Postgres

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-19 |
| **Deciders** | The platform owner ("We need to patch all of these") |

- Context: a rescan of the 50 images the cluster runs (Trivy, remote registries, fixable HIGH/CRITICAL) left six components with
  many findings that ADR-033 had not covered: Node Feature Discovery v0.18.3 (157), ROCm device-metrics-exporter v1.5.1 (123),
  Keep 0.54.3 (92 API, 62 UI), ROCm GPU operator v1.5.1 (74), `postgres:17-alpine` (46) and the ROCm device plugin and labeller (7 each).
- Decision: upgrade where a scan of the newer release showed fewer findings, with a backup first (Helm values, the DeviceConfig,
  node labels and a pg_dumpall of each database, in `~/backups/cve-remediation-2026-11-19/`, mode 700). Applied, before to after:
  NFD v0.18.3 to v0.20.1 (157 to 18, image tag overridden on the operator release, Helm revision 2); metrics exporter v1.5.1 to
  v1.5.3 (123 to 76); device plugin and labeller `latest` to `1.31.0.12` and `labeller-1.31.0.12` (7 to 6, now pinned, set in the
  DeviceConfig); `postgres:17-alpine` pinned to `sha256:526f86d93c6ea08fd3f1fe5605650cacc781b2c6013169a0ad8f42c7d3d84f32`
  (PostgreSQL 17.12) in `keep-db`, `mattermost-db` and `mlflow-db` (46 to 27).
- Not changed: Keep stays on 0.54.3, because 0.55.0 scans worse (93 and 68). The ROCm GPU operator, KMM operator and webhook
  already run the newest release, v1.5.1 (74 and 10 each remain).
- Consequences: Positive: about 207 fewer fixable HIGH/CRITICAL findings (counting each image once). The node kept all 65 NFD labels (4 were added), the GPU
  is still allocatable, Mattermost answers `OK`, MLflow data is intact. Negative: the three databases restarted once; Keep logged
  database errors for the second of its restart. NFD runs a version newer than the chart's default (the chart's CRDs were not
  updated). Findings stay open on the Findings page until the new images are ingested.
- Rollback: `helm rollback amd-gpu-operator 1 -n kube-amd-gpu`; restore the DeviceConfig from
  `~/backups/cve-remediation-2026-11-19/deviceconfig.yaml`; `kubectl -n <ns> set image sts/<ns>-db postgres=postgres:17-alpine`
  per database (restore the dump first only if a database is damaged).

---

## ADR-037: Upgrade the console's frontend toolchain and dependencies in tested phases

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-20 |
| **Deciders** | The platform owner ("Can we fix the Frontend dependencies ... and not break the application") |

- Context: CVE Lite reported 65 findings in `web/` (10 critical), on a 2022 stack (Vue 3.2, Vite 2, vitest 0.23, TypeScript 4.9). Of 39
  test files, 29 could not load on Node 26, so the suite could not guard an upgrade.
- Decision: upgrade in phases, each ending with `npm run build`, `vitest run` and a browser check of the Overview page with a mocked
  API (5 KPI panels, 2 charts, 8 panels, no console errors, no sparkline overflowing its panel). 1) Test stack: vitest 3.2.6 then 4.1.12,
  happy-dom 21.0.4, an in-memory `localStorage` fallback in the test setup (Node 25+ ships a stub that hides happy-dom's), and
  `legacy: false` stated in `createI18n`. The suite went from 39 tests running to 128, all passing. 2) TypeScript 5.9.3, vue-tsc 3.3.14,
  Vue 3.5.45, vue-router 4.6.4. 3) Vite 6.4.6, plugin-vue 5.2.4, `@quasar/vite-plugin` 1.12.0, Quasar 2.32.2, with an absolute
  `sassVariables` path (Vite 6 uses the modern Sass API) and named setup values in `MainLayout.vue` instead of the global `$q` and `$route`.
  4) axios 1.20.0, zod 4.6.6, vue-i18n 11.4.18, Cypress 15.15.0. The unused webpack-era packages `@cypress/vue`,
  `@cypress/webpack-dev-server` and `sass-loader` were removed (Cypress uses the Vite bundler; nothing references them).
  The Docker web stage moved from `node:18.18.2-slim` to `node:22.23.5-slim` (vue-i18n 11, Vite 6 and vitest 4 need Node 20 or newer);
  that stage was built in Docker.
- Not changed: apexcharts stays on 3.36.3 and vue3-apexcharts on 1.4.1; the newest vue3-apexcharts needs apexcharts 5, a chart-library
  major that no finding asks for. ESLint 8 and prettier 2 stay; the 1,403 prettier errors in `src/` predate this work (an untouched
  file has 54 at HEAD) and were not reformatted.
- Consequences: Positive: CVE Lite findings in `web/` fell from 65 to 3, none of them runtime (`extract-zip` with no fixed release, and
  `glob` and `minimatch` inside `@vue/test-utils` and vue-tsc). Negative: Cypress's binary was not downloaded (`--ignore-scripts`), so
  the two e2e specs were not run; run `npx cypress install` before using them. The console image must be rebuilt for any of this to
  reach the cluster. The Overview browser check is not in the repository yet.
- Rollback: restore `web/package.json`, `web/package-lock.json`, the two Dockerfiles and the five edited source files from the commit before this one.

---

## ADR-038: The Overview separates findings from distinct CVEs, says how old the scan is, and draws the Log ingest trend

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-20 |
| **Deciders** | The platform owner ("Not sure what the true count is now for vulnerability management") |

- Context: the Overview showed 40 critical, 1,039 high, "834 have a fix" and 2,244 fixable, and none of them said what it counted. Measured on
  2026-11-20: 834 is critical and high findings with a fixed version, one per CVE and image, so the same CVE in 30 images counts 30 times.
  It is 296 distinct CVEs. 2,244 is the same count over all four severities. Every finding was last seen on 11-14 or 11-15, before the
  NFD, ROCm, Postgres and Argo CD changes, and the 50 reports from the rescan had not been ingested. A fresh Trivy scan of the 50 running
  images found 46 critical and 1,442 high findings, 370 distinct critical and high CVEs (343 with a fix) and 911 fixable critical and high
  findings, on 45 images. The page was out of date and understated the risk, because Trivy's database had also moved on.
- Decision: `trivy_by_cluster` returns, per cluster and in total, the distinct critical and high CVEs, how many have a fix, the images they
  affect, and each cluster's newest scan time. The totals count a CVE once across clusters. The page shows the distinct CVEs beside the
  findings, labels "fixable" as findings, and warns when the newest scan is more than 24 hours old. The Go ingest tracker keeps accepted
  writes in twelve 5-minute buckets (`series`) so the Log ingest panel can draw a trend. It counts from the process start and the
  panel draws nothing while every bucket is zero.
- Not decided here: findings are not hidden or auto-resolved by age. A retired image is retired with the console's audited Retire action
  (`scripts/retire-stale-images.sh`), and the counts then follow the scans that are ingested.
- Consequences: Positive: the three numbers are no longer confusable, and a stale scan is visible on the page. Negative: the Go server and
  the services image both changed, so both are rebuilt and re-pinned (console `final19`, services `final21`). The ingest series resets on a
  restart. The page cannot yet tell a retired image from one that is simply not rescanned.
- Rollback: pin the previous digests (console `4cb6b11e`, services `306c9c49`) and publish. The added API fields are optional for the web UI.

---

## ADR-039: Turn off Flux artifact signature verification until the open vulnerabilities are fixed

| | |
|---|---|
| **Status** | Superseded by ADR-040 (the same day) |
| **Date** | 2026-11-23 |
| **Deciders** | The platform owner ("disable cosign for now as we need to get all the vulnerabilities fixed first before we enable cosign") |

- Context: ADR-035 made Flux apply only artifacts signed with the BOM key (`spec.verify`, cosign). Every publish needs the key passphrase,
  which slows the image and manifest changes needed to clear the findings in the 2026-11-23 evaluation (registry 3.1.2, fluent-bit, services).
- Decision: remove `verify` from the OCIRepository `kubesearch-manifests` (manifest and live object) and make `scripts/flux_publish.sh`
  push unsigned by default (`--sign` signs and verifies). The Secret `cosign-pub` and `ai-bom/cosign.pub` stay. BOM signing and its commit hook are unchanged.
- Consequences: Negative: Flux now applies whatever artifact the pinned digest names, and anyone with `pods/portforward` in `flux-system`
  can push to the registry (the registry has no login) and, with `patch` on the OCIRepository, move the pin. The NetworkPolicy still limits who reaches
  the registry in-cluster. Findings stay open on the Findings page until the new images are ingested.
- Re-enable: restore `verify: {provider: cosign, secretRef: {name: cosign-pub}}` in `gitops/flux-sync.yaml`, apply it, and publish with `scripts/flux_publish.sh --sign`.
  Do this once the fixes land, and sign the first artifact before applying the verify block, or Flux will reject the current unsigned one.
- Rollback: the re-enable steps above.

---

## ADR-040: Sign Flux artifacts with their own passphrase-free key and turn verification back on

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-23 |
| **Deciders** | The platform owner (chose a separate passphrase-free key over Vault/OpenBao or leaving verification off) |

- Context: ADR-039 turned verification off because every publish needed the BOM key's passphrase. A security review of that change flagged the
  loss of the control. The real friction was the passphrase, not the signature.
- Decision: a new cosign key pair, used only for the manifest artifact, with an empty passphrase. The private key is
  `~/.config/unitedcyber/flux-artifact.key` (mode 600, outside the repository). The public key is `gitops/flux-artifact.pub` and the Secret
  `cosign-pub` in `flux-system`. `scripts/flux_publish.sh` signs with it by default (`--no-sign` skips) and verifies before moving the pin.
  `verify` is back on the OCIRepository. The artifact Flux was pinned to (`b6d65d79`) was signed with the new key before `verify` was applied, so Flux never
  saw an unverifiable artifact. The BOM key keeps its passphrase and still signs only the BOM.
- Consequences: Positive: publishing needs no passphrase and Flux again applies only signed artifacts. Negative: whoever can read
  the private key file can sign an artifact, and it is not hardware-backed. Anyone with `patch` on the OCIRepository can still move the
  pin to a digest that is signed (verification checks the signature, not who asked). Rotate by generating a new pair, signing the pinned
  artifact, and updating `cosign-pub` before changing the key in the script.
- Instead of: Vault or OpenBao in the cluster (a new service to run), keyless signing (an identity provider and a public transparency log), a
  passphrase held in an environment variable.
- Rollback: remove `verify` from `gitops/flux-sync.yaml` and the live object, as in ADR-039.

---

## ADR-041: Remove the remaining Argo components (workflow controller and CRDs)

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-23 |
| **Deciders** | The platform owner ("I am not using argocd, we should be using flux-cd, so argo should be completely removed") |

- Context: ADR-035 replaced Argo CD with Flux but kept the `argoproj.io` CRDs and the AMD GPU operator's Argo workflow controller
  (`quay.io/argoproj/workflow-controller:v4.0.3`), which the operator installs from its `remediation` subchart. Remediation was
  not in use (`DeviceConfig.spec.remediationWorkflow.enable: false`, 0 Workflow objects), and the controller held 63 fixable critical/high findings.
- Decision: `helm upgrade amd-gpu-operator rocm/gpu-operator-charts --version v1.5.1 --reuse-values --set remediation.enabled=false` (revision 3), then delete the
  11 `argoproj.io` CRDs (3 from Argo CD, 8 from Argo Workflows; all had 0 objects). NFD (v0.20.1), the operator (v1.5.1) and the DeviceConfig were not changed.
- Consequences: Positive: no Argo workload or CRD remains, and the workflow controller's findings go away once its image is retired in the console.
  Negative: the GPU operator's node remediation workflow can no longer be enabled until `remediation.enabled=true` is set again and its CRDs are
  restored. The Radar cluster viewer still tries to watch the deleted CRDs and logs errors until its pod restarts.
- Verified: the operator and KMM deployments are available, `amd.com/gpu` allocatable is still 1, and the operator logs show no Workflow errors.
- Rollback: `helm rollback amd-gpu-operator 2 -n kube-amd-gpu` (reinstalls the controller and the chart's CRDs). Backups of the release values, history, the
  DeviceConfig and the old CRDs are in `~/backups/argo-removal-2026-11-23/` (mode 700).

---

## ADR-042: Upgrade Ollama and the Caddy gateway of the RAG backend

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-23 |
| **Deciders** | The platform owner ("Upgrade caddy and ollama") |

- Context: the StatefulSet `ollama-rag` in `rag-system` (an `ollama` container and a `gateway` Caddy sidecar) held 53 and 33 fixable critical/high findings.
  A Trivy scan of the newest release outside the 7-day cooldown showed 3 for Ollama 0.40.16 and 1 for Caddy 2.11.9.
- Decision: pin by digest, `ollama/ollama@sha256:910d0d81...` (0.40.2 to 0.40.16) and `library/caddy@sha256:4851e54a...` (2.11.4 to 2.11.9), with `kubectl set image`.
  Ollama 0.40.17 (11-21) and the rebuilt `postgres:17-alpine` (11-21) are inside the cooldown and were not taken. The StatefulSet is not in this repository; it was applied by hand.
- Consequences: Positive: about 80 fewer fixable findings. Negative: one restart of the single replica (about a minute without the RAG backend; `rag-api` was not ready until it was back, then recovered). The
  `kubectl.kubernetes.io/last-applied-configuration` annotation still names the old tags. Findings stay open until the new images are ingested and the old tags retired.
- Verified: pod 2/2 Ready, `ollama --version` 0.40.16, both models (`gemma3:1b`, `embeddinggemma:300m-qat-q8_0`) still listed from the PVC, `rag-api` 1/1 Ready.
- Rollback: `kubectl -n rag-system apply -f ~/backups/ollama-caddy-2026-11-23/ollama-rag-sts.yaml` (the earlier tags `ollama/ollama:0.40.2`, `caddy:2.11.4`).

## ADR-043: Run patched derived images for the Python and curl workloads

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-24 |
| **Deciders** | The platform owner ("Yes, build the derived Python and curl images") |

- Context: `python:3.12-alpine` (Mattermost approval bridge, `k8sgpt-analyze`, `k8sgpt-explain`; one digest) and `curlimages/curl:8.12.1` (init container `model-policy` of `ollama-rag`) carried 16 and 35 fixable critical/high findings.
  Both are Alpine packages that the upstream base images have not rebuilt yet. Upstream has no newer tag that fixes them.
- Decision: build `images/python/Dockerfile` (pinned base digest `1b668429...` plus `apk upgrade --no-cache`) and `images/curl/Dockerfile` (curl 8.23.0, pinned digest `3fb7e13e...`, plus `apk upgrade`, runs as uid 100), push to `localhost:32000`, pin by digest:
  `kubesearch-python@sha256:66a3c044...` and `kubesearch-curl@sha256:eb2e30fb...`. Trivy shows 0 critical/high for both. Applied with `kubectl set image`; none of the four objects is in `k8s/`.
  A `postgres:17-alpine` derived image was tried and removed from the plan: 26 of its 27 findings are not Alpine packages.
- Consequences: Positive: about 70 fewer fixable findings (16 bridge, about 19 per k8sgpt CronJob image, 35 curl). Negative: we own two images and must rebuild when the base digest or Alpine packages change.
  Registering both in `ai-bom/inventory.yaml` and releasing the BOM is still to do; the working tree holds another session's staged BOM changes, so it waits for them to be committed.
- Verified: bridge pod 1/1 Ready on the new digest, CronJobs point at it, `ollama-rag-0` 2/2 Ready and the `model-policy` init container exited 0.
- Addendum 2026-11-24: `images/uv/Dockerfile` (uv base digest `e5b65587...`, Debian 12, plus `apt-get upgrade`) now runs `rag-api` and its `uv-sync` init container, `kubesearch-uv@sha256:7df681b0...`. Fixable critical/high findings 41 to 0 (103 remain, none with a fix). `rag-api` 1/1 Ready, startup complete.
- Rollback: `kubectl apply -f ~/backups/derived-images-2026-11-24/{bridge.yaml,k8sgpt-cronjobs.yaml,ollama-rag-sts.yaml,rag-api.yaml}`.

## ADR-044: Patched derived images for Keep, the ROCm stack and pgvector

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-24 |
| **Deciders** | The platform owner ("Perform all upgrades, fix all old python digests and fix remaining issues") |

- Context: no newer upstream release was outside the 7-day cooldown for these images. Upgrading the OS packages in each image (`images/<name>/Dockerfile`, a pinned upstream digest plus `apk`, `microdnf` or `apt-get upgrade`) removes the findings that have a fix in the distribution.
  Trivy fixable critical/high before and after: Keep API 93 to 62, Keep UI 68 to 61, ROCm gpu-operator 95 to 43, device-metrics-exporter 82 to 24, device plugin and labeller 5 to 2 each, pgvector 83 to 26.
  What remains is Go standard-library and module findings compiled into the binaries, and Python or Node packages: only a rebuilt upstream release fixes those.
- Decision: push each as `localhost:32000/kubesearch-<name>@sha256:...` and apply: `kubectl set image` for Keep (`keep-backend`, `keep-frontend`), the GPU operator controller, and the `rag-db` and `kubesearch-postgres` StatefulSets (pgvector, PostgreSQL stays 18.7); `DeviceConfig/default` for the exporter, device plugin and node labeller.
  The Helm release `amd-gpu-operator` and `keep` now differ from the live objects. Not changed: KMM operator and webhook, NFD, hostpath-provisioner, fluent-bit, Mattermost and k8sgpt images (no shell or package manager), Calico (CNI change on the only node, needs a decision), registry and fluent-bit (cooldown ends 2026-11-24 18:54 UTC).
  A finished k8sgpt job pod that still held the old Python digest was deleted so that digest can be retired.
- Consequences: Positive: roughly 200 fewer fixable findings. Negative: we own seven more images and must rebuild them when bases move; the operators re-apply the Helm values on a chart upgrade (re-run the image overrides).
  The Postgres pods restarted once (about 20 seconds each, data on the PVC); a pg_dump of the findings database was taken first.
- Verified: Keep pods 1/1, GPU still allocatable (1), device plugin, labeller, exporter and operator Running, both PostgreSQL pods Ready, 19255 findings rows present.
- Rollback: `kubectl apply -f ~/backups/derived-images-2026-11-24/<file>.yaml` (`keep`, `deviceconfig`, `gpu-operator-controller`, `rag-db`, `kubesearch-postgres`); the findings dump is `findings.dump` in the same folder.

## ADR-045: Upgrade registry 3.1.2, fluent-bit 5.2.0 (rebuilt digest) and Calico v3.33.1

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("I want to ensure I have the latest updates installed. If the python and go binaries will break application then do not update") |

- Context: the 7-day cooldown ended 2026-11-24 18:54 UTC for the registry 3.1.2 and fluent-bit 5.2.0 rebuild; Calico v3.33.1 and tigera operator v1.44.1 were published 2026-11-16.
- Decision: pin `registry@sha256:82f6ff4a...` (`gitops/flux-registry.yaml`, applied with kubectl: the file is not part of the Flux artifact) and `fluent-bit@sha256:e2718c47...` (`k8s/fluent-bit-daemonset.yaml`, rolled out by Flux).
  The artifact was published from a clean checkout of the last commit plus these two edits, so another session's staged `kube-deployment.yaml` did not reach the cluster. The registry swap emptied its storage, so the artifact was published a second time.
  Calico: `kubectl apply --server-side` of the upstream `operator-crds.yaml` and `tigera-operator.yaml` for v3.33.1; the operator rolled the data plane.
  No Python or Go packages were upgraded inside images: raising individual libraries (Keep API's Python packages, the Go modules in the ROCm binaries) can break the applications, so only OS-package layers were taken (ADR-043, ADR-044).
- Consequences: Positive: fluent-bit fixable critical/high 90 to 56 rows, registry 32 to 8, Calico v3.33.1 images 0 fixable except 1 in `node`. Negative: Flux signed publishing now depends on the registry being re-populated after any pod restart (the storage is an emptyDir).
- Verified: Flux `OCIRepository` and `Kustomization` Ready with signature verification on, all 50 pods Running/Completed, `tigerastatus` all Available, GPU allocatable 1.
- Rollback: registry `kubectl apply -f ~/backups/fluentbit-registry-2026-11-25/registry.yaml`, then `scripts/flux_publish.sh`; Calico `kubectl apply -f ~/backups/calico-2026-11-25/operator.yaml` (v1.42.8; also re-apply the v3.32.4 CRDs if the operator complains); fluent-bit pin `a48190bf...`.

## ADR-046: Keep 0.55.0 and Flux v2.10.1 ahead of the release cooldown

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("I want to update Keep and Keep UI to 0.55.0. I also want to update flux to v2.10.1 ... Clear remaining fixable issues") |

- Context: Flux v2.10.1 was published 2026-11-20, inside the 7-day cooldown; the owner asked for it explicitly, so this is a recorded exception. Keep v0.55.0 (2026-11-03) is outside the cooldown but scans the same as 0.54.3 (62 and 61 fixable with the OS layer), so it was taken for currency, not for findings.
- Flux: the export of `flux install --components=source-controller,kustomize-controller` differs between v2.10.0 and v2.10.1 only in the two controller images (v1.10.1 to v1.10.2) and version labels; the live objects matched the v2.10.0 export exactly, so nothing was customised. CLI v2.10.1 verified against the release checksums, applied server-side.
  Trivy: source-controller v1.10.2 0 fixable, kustomize-controller v1.10.2 1.
- Keep: `images/keep-api` and `images/keep-ui` rebuilt on the 0.55.0 digests plus `apk upgrade`, pushed as `kubesearch-keep-api@sha256:f2e21fa8...` and `kubesearch-keep-ui@sha256:af7df4c2...`; `kubectl set image` on `keep-backend` and `keep-frontend`. The Helm chart (0.1.97, app 0.54.3) now differs from the live objects.
- Consequences: Positive: current upstream versions, 15 plus 2 Flux findings cleared. Negative: Keep findings did not fall; the system `flux` CLI on the host is still v2.10.0 until it is replaced.
- Verified: `flux check` passes, OCIRepository and Kustomization Ready, `kubectl diff` of the v2.10.1 manifests empty; Keep pods Ready, `/healthcheck` 200.
- Rollback: Flux `kubectl apply --server-side --force-conflicts -f` the v2.10.0 export (`flux install --components=source-controller,kustomize-controller --export` with CLI v2.10.0), backups in `~/backups/flux-2.10.1-2026-11-25/`; Keep `kubectl apply -f ~/backups/keep-0.55.0-2026-11-25/keep-deploys.yaml` (database dump `keep-db.sql` in the same folder).

## ADR-047: Scrape the Flux controllers and replace the Flux2 Grafana dashboard

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Rebuild the Grafana Flux dashboard. Perform the recommendations from the proposal") |

- Context: Prometheus had no Flux job, and the imported Flux2 dashboard (uid `eM7_f4V7z`) queries `gotk_reconcile_condition` and `gotk_suspend_status`, which Flux v2.10 no longer exports. Eight of its twelve panels could never show data.
- Decision: `gitops/flux-metrics.yaml` adds a metrics Service for source-controller and kustomize-controller and a NetworkPolicy `allow-host-prometheus-scraping` (172.18.0.0/16, the Prometheus Docker network, port 8080 only, those two controllers only). Flux's own `allow-scraping` policy is unchanged.
  The host Prometheus gets a `flux` job on the two Service ClusterIPs (`dockprom-ai/prometheus/prometheus.yml`). A new dashboard `Flux Controllers` (uid `flux-controllers`, `dockprom-ai/grafana/provisioning/dashboards/flux2_controllers.json`) covers health, reconcile rate and errors, latency (p50/p95/p99 and a heatmap), work queues and controller resources. The old dashboard is left in place.
  Not done: kube-state-metrics for per-object readiness (a new cluster component); it would restore the Ready, Suspended and failing-object panels.
- Consequences: Positive: Flux errors, latency and queue depth are visible and queryable for alerts. Negative: the Service ClusterIPs are written into `prometheus.yml` and must be updated if the Services are recreated; per-object readiness is still missing.
- Verified: both `flux` targets `up`; all 26 dashboard queries return data; `flux check` passes after the policy was applied.
- Rollback: `kubectl delete -f gitops/flux-metrics.yaml`, remove the `flux` job and the provisioned file, then reload Prometheus (`prometheus.yml.pre-flux-2026-11-25` is in `~/backups/`).

## ADR-048: Deliver alerts to Mattermost, Keep and the Grafana Alertmanager

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Alerts should go to mattermost and grafana alertmanager", "We should send alerts to keep as well") |

- Context: the host Alertmanager had one receiver, `null`, so alerts were visible but nobody was notified. `keep-isolation` and `mattermost-isolation` blocked the Docker network that Alertmanager runs in.
- Decision: `dockprom-ai/alertmanager/config.yml` routes every alert to Keep (`/alerts/event/prometheus`, basic auth with a key read from a file) and critical and warning alerts to Mattermost (a Slack-format incoming webhook, URL read from a file). Both files live in `alertmanager/secrets/` (mode 600, git-ignored, readable by the container user through an ACL on that one uid).
  `gitops/alertmanager-access.yaml` adds two NetworkPolicies that admit 172.18.0.0/16 to `keep-backend:8080` and `mattermost:8065` only. Grafana's Alertmanager datasource sets `handleGrafanaManagedAlerts: true` and `alertmanagersChoice` is `all`, so Grafana-managed alerts go to Grafana's own Alertmanager and to the host one.
- Consequences: Positive: alerts now notify; Grafana-managed alerts (for example the Flux signature check) take the same route. Negative: info alerts reach Keep only; four alerts that were already firing notified when this went live; Grafana's own `grafana-default-email` receiver still fails because no SMTP is configured.
- Verified: Mattermost received 7 notifications with 0 failures, including a temporary Grafana alert that was deleted afterwards. Keep returns `401 Invalid API Key` for the stored key, so delivery to Keep is not working yet.
- Rollback: restore `~/backups/alertmanager-config.yml.pre-delivery-2026-11-25`, reload Alertmanager (`POST /-/reload` inside the container), and `kubectl delete -f gitops/alertmanager-access.yaml`.

## ADR-049: Enable the Kubernetes and Ollama providers and a dashboard in Keep

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner (asked for the Kubernetes and Ollama providers, the most-used providers and a Keep dashboard) |

- Context: Keep had no providers and no dashboard. Its API key for Alertmanager has the `webhook` role only, so it cannot list or create providers, and the admin keys in `keep-auth` are secrets that were not read.
- Decision: provision through Keep's startup variables. `gitops/keep-integrations.yaml` adds ConfigMaps `keep-providers` (provider `kubernetes-microk8s` with `use_in_cluster_config`, provider `ollama-rag` at `ollama-rag.rag-system.svc.cluster.local:11434`) and `keep-dashboards` (dashboard "KubeSearch operations": critical, warning, Flux and all firing alerts), plus ClusterRole `keep-kubernetes-readonly`. `gitops/keep-integrations-patch.yaml` sets `KEEP_PROVIDERS_DIRECTORY` and `KEEP_DASHBOARDS` on `keep-backend`. Both files are applied with kubectl; the Deployment change is outside the Helm release and a `helm upgrade` reverts it.
- Verified: Keep logged both providers and the dashboard as provisioned; it reaches Ollama and the API server; Secrets are not readable by the service account. Not verified: the dashboard widgets and CEL filters in the UI, and each provider's connectivity scope test (needs a signed-in session).
- Consequences: Positive: no token or password is stored for either provider. Negative: the new role is redundant, because the Helm chart's `keep-cluster-role` is bound to the same service account cluster-wide and grants `pods/exec`, `create`, `update`, `patch` and `delete` on pods, deployments, statefulsets and daemonsets, and Secrets access in `keep`. A compromised Keep can act on the whole cluster. Narrowing it is BL-005.
- Not enabled: Grafana, Prometheus and Mattermost providers need a token, a password or a webhook URL; they wait for the owner to supply those as files.
- Correction to ADR-048: Keep delivery works with a new key (6 successful sends after the key was replaced); the "not working yet" line was true when written. A first Mattermost test failed because `chmod 600` cleared the ACL mask on the secret file.
- Rollback: `kubectl -n keep apply -f ~/backups/keep-integrations-2026-11-25/keep-backend.yaml`, then `kubectl delete -f gitops/keep-integrations.yaml`.

## ADR-050: Let the requester decide their own risk acceptance in a single-operator setup

| | |
|---|---|
| **Status** | Accepted, to be reviewed when a second approver exists |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Lets disable roles for now ... admin is allowed to approve") |

- Context: ADR-031 requires a person other than the requester to decide a risk acceptance. The 155 pending no-fix groups (2,160 findings) could not be decided: the `compliance` approver account was created, but approvals did not land and the cause was not found before the owner chose to stop.
- Decision: a new setting `KUBESEARCH_ALLOW_SELF_APPROVAL` (default off) lets the requester decide their own request. It is on for `kubesearch-core` only. Each self-decision needs a reason of at least 20 characters, and the audit entry carries `self_approved: true`. Image `kubesearch-services` moves to `sha256:b0b24783…` (tag final22); Trivy counts are identical to the previous image (3 critical, 110 high).
- Consequences: Positive: one operator can close no-fix findings within the 30-day terms. Negative: a self-approved acceptance is weaker evidence than a two-person one and an auditor can see that in the log; the 30-day expiry, the no-fix-only rule and the audit trail are unchanged. The `compliance` user and the `compliance-approver` role still exist and are unused.
- Rollback: set the variable to `false` (or remove it) in `k8s/kubesearch-services.yaml` and re-apply, or restore `~/backups/self-approval-2026-11-25/deployments.yaml`. Acceptances already made stay until their expiry unless revoked.

---

## ADR-051: Reach Ollama in rag-system from the KubeSearch services

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("the AI Log Analytics Agent is showing unreachable") |

- Context: `KUBESEARCH_OLLAMA_URL` named `ollama.ai.svc.cluster.local`, which does not exist. Ollama runs as `ollama-rag` in `rag-system`, behind a gateway (service port 11434, container port 8080) whose NetworkPolicy admits only namespaces labelled `dockprom-ai/rag-client=true`.
- Decision: point the URL at `ollama-rag.rag-system.svc.cluster.local:11434`; label the `zincsearch` namespace `dockprom-ai/rag-client=true` (the documented mechanism, already used by `keep`); limit the egress rule of `kubesearch-core`, `-agent` and `-mcp` to the `rag-system` namespace on ports 11434 and 8080 (it was open to any address on 11434, and the policy sees the pod port 8080 after the Service translation).
- Consequences: Positive: the agent connects (`/api/tags` returns 200) and egress is narrower than before. Negative: any pod in `zincsearch` can now call the Ollama gateway. Open: the summariser model `unitedcybergcp/k8s-log-summarizer:latest` is not on this Ollama (allowed: `gemma3:1b`, `embeddinggemma:300m-qat-q8_0`), so summaries return 404 until the model is added or `KUBESEARCH_SUMMARIZER_MODEL` is changed.
- Rollback: `kubectl label ns zincsearch dockprom-ai/rag-client-`; restore the earlier manifest from git. The namespace was backed up to `~/backups/zincsearch-ns-2026-11-25.yaml`.

---

## ADR-052: Fluent Bit 5.2.1 and the four approved tool upgrades

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Override the cooldown for fluent-bit 5.2.1", "Perform the 4 upgrades") |

- Context: Fluent Bit 5.2.0 (the running image) has 57 fixable critical or high findings in OS packages; 5.2.1 (published 2026-11-24) has 1 (`libzstd1`), by a Trivy scan of both. The 7-day cooldown ends 2026-12-01, and the owner overrode it. Upgrade requests 354 to 357 (ollama, grype, cosign, owasp-cve-lite) were approved by `admin` as self-approvals (ADR-050).
- Decision: pin `fluent/fluent-bit` to the 5.2.1 index digest `8db4e4fc...` in `k8s/fluent-bit-daemonset.yaml` and the inventory. Install grype v0.122.1 (checksum verified; released 2026-11-18, past the cooldown), cosign v3.1.5 (release signature verified with the previous cosign against the Sigstore project identity) and OWASP CVE Lite v1.43.0 (npm integrity, `--ignore-scripts`) in `~/.local`. The owner's override covers cosign and CVE Lite, which are also under 7 days old. Ollama v0.40.18 on the host needs `sudo` and is left to the owner.
- Consequences: Positive: about 56 fewer fixable findings once the next scan is ingested. Negative: three tools run versions under a week old. The host `cosign` that the BOM tool uses first on `PATH` is now v3.1.5, while the inventory records 2.6.5 for `~/go/bin/cosign`; that entry is out of date and is not changed here. Verified: Fluent Bit ships logs (HTTP 200 from ZincSearch); `scan --json` output has the same top-level fields on 1.42.0 and 1.43.0; `scripts/bom.sh verify` passes with cosign v3.1.5.
- Rollback: Fluent Bit: `kubectl apply -f ~/backups/fluent-bit-2026-11-25/ds.yaml` (or pin `e2718c47...`). Tools: restore from `~/backups/tools-2026-11-25/`.

---

## ADR-053: Keep self-approval as it is (option A)

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Lets go with A") |

- Context: an automated security review of ADR-050 flagged that `KUBESEARCH_ALLOW_SELF_APPROVAL=true` weakens separation of duties. Three hardening options were offered: A keep as is; B limit self-approval to signed-in people and alert on every self-approval; C B plus no self-approval for critical findings.
- Decision: A. The setting stays on for `kubesearch-core`, with the 20-character reason and the `self_approved` audit field from ADR-050. B and C are not built.
- Consequences: Positive: no further image rebuild or BOM signing. Negative: a token or agent with the approve scope can still approve a request it filed, and nothing alerts on a self-approval. Review again when a second human approver exists; then set the variable to `false` (ADR-050 rollback).
- Rollback: not applicable; to tighten later, build B or C.

---

## ADR-054: Pod Security baseline on five namespaces and Keep's write access removed (BL-001 step 1, BL-005)

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-11-25 |
| **Deciders** | The platform owner ("Fix all the open items") |

- Context: Trivy's CIS scan reported no admission control on five namespaces, and `keep/keep` held cluster-wide create, patch and delete on pods, pods/exec and workloads through `keep-cluster-rolebinding`, although no Keep workflow needs them (`docs/BACKLOG.md`, BL-001 and BL-005).
- Decision: label `cert-manager`, `default`, `flux-system`, `radar` and `zincsearch` with `pod-security.kubernetes.io/enforce=baseline` and `warn=restricted` (a server-side dry-run showed no existing pod violates `baseline`); delete `keep-cluster-rolebinding`, leaving `keep-kubernetes-readonly`.
- Consequences: Positive: a new privileged pod in those namespaces is refused; a compromised Keep pod can no longer delete pods, exec into them or patch workloads. Checked with `kubectl auth can-i --as=system:serviceaccount:keep:keep`: delete pods, create pods/exec and patch deployments now `no`; get and list pods and deployments still `yes`. The three Keep pods stayed Running. Negative: a Keep workflow that restarts or deletes workloads fails; none are provisioned. A future privileged pod in the five namespaces needs a label change first. `warn=restricted` prints warnings on apply.
- Not changed: BL-001 steps 2 to 4 (per-workload security contexts, kubelet `--authorization-mode=Webhook`, the `radar` ClusterRole), and the documented exceptions (CNI, GPU, logging, storage, Traefik HostPort, cluster-admin bindings).
- Rollback: `kubectl label ns <name> pod-security.kubernetes.io/enforce- pod-security.kubernetes.io/warn-`; `kubectl apply -f ~/backups/cis-keep-2026-11-25/keep-cluster-rolebinding.yaml` (strip `resourceVersion` and `uid` first).

---

## ADR-055: Rebuild local images, layer fixes onto Keep, and accept the gosu and unsigned-image findings for a limited time
| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-12 |
| **Deciders** | The platform owner (the recommendations of the CKS, Kubernetes engineer, detection engineer, ML engineer and program manager analyses) |

- Context: 234 distinct Critical and High CVEs (776 findings, 33 images) were open. 96 findings sat on two digests that no longer run. The local images already run `apk upgrade` or `apt-get upgrade` on a digest-pinned base, but their layers predated newer packages.
- Decision:
  1. Rebuild the local images with `--no-cache`. Measured with `trivy --ignore-unfixed` before any rollout: python 10 to 0, curl 7 to 0, uv 16 to 0, node-labeller 8 to 1, device-plugin 15 to 1, registry 12 to 5, postgres-alpine 30 to 23, pgvector 29 to 23.
  2. keep-api gets a pinned layer (`images/keep-api/upgrades.txt`, 15 packages, lowest fixed version, none newer than 7 days, `pip check` in the build). 68 findings to 29 on a rescan of the built image. Not upgraded, with the cause: cryptography and pyOpenSSL (auth0-python caps cryptography below 44), starlette (fastapi 0.115 caps it below 0.42), urllib3 and python-multipart (keep 0.55.0 caps them below 2.7 and 0.19), snowflake-connector-python (3.18.1 has no musl wheel; the code path loads only with a Snowflake integration), aiohttp 3.14.4 (under 7 days). keep-ui needs a newer Keep release.
  3. The Go standard library inside `gosu` (postgres-alpine, pgvector, 19 findings each) is accepted until 2026-12-26 (14 days). The Dockerfiles forbid binary swaps; the postgres process is C and does not run the vulnerable Go code. Re-decide on 2026-12-26: swap the helper or use an upstream image built on a fixed Go.
  4. Third-party images that are digest-pinned or low privilege and carry no signature from our key are listed in `services/config/cosign-accepted.yaml` until 2027-01-11 (30 days). Tag-only images in privileged or cluster-wide workloads (calico, tigera, hostpath-provisioner, NFD, KMM, traefik, flux, cert-manager) are real gaps and stay at high until pinned and verified.
  5. Traefik moves straight to v3.7.22 on 2026-12-17; GPU DaemonSets, the Postgres StatefulSets and the manifest registry roll out one at a time in the weekday evening window 2026-12-14 to 12-17, each after a backup.
- Consequences: Positive: about 90 findings cleared by rebuilds alone and 39 more on keep-api. Negative: the local-image pins are set with `kubectl set image` and are not in the repo manifests, as before (ADR-046 and the 2026-11-24 addendum), so `kubectl apply -k deploy/microk8s` would revert them until the manifests carry the digests.
- Rollback: `kubectl set image` back to the previous digests recorded in the change log tickets.

---

## ADR-056: Every first-party image is signed as UnitedCyberLLC, automatically

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-12 |
| **Deciders** | The platform owner ("a global signage with all images going forward using UnitedCyberLLC"; "very tedious to keep signing each image") |

- Context: first-party images (`localhost:32000/*`) were signed by hand with `scripts/sign-images.sh` after a rollout. New digests (services, python, uv, keep-api) were running unsigned, and the signature carried no builder identity.
- Decision: every signature carries the annotation `signer=UnitedCyberLLC` and verification requires it, so a signature made with the key but without the identity does not count. Signing happens without a manual step in two places. `scripts/build-image.sh` builds, pushes, signs by digest and verifies, and prints the digest pin. A user timer (`scripts/systemd/`, installed with `scripts/systemd/install.sh`) runs `scripts/sign-images.sh` every ten minutes and signs any first-party image that is running and unsigned. The image-signing key has no passphrase (see `scripts/sign-images.sh`), so neither path prompts.
- Scope: first-party images only. Third-party images are not signed by us; they follow the cosign accepted-risk list (ADR-055) until mirrored to `localhost:32000` and signed.
- Consequences: Positive: a new digest is signed within ten minutes of running, or at build time. Negative: signing is after the fact for images deployed by `kubectl set image`, so an unsigned image can run for up to ten minutes; admission-time enforcement (a Kyverno `verifyImages` policy in audit mode first) is the next step and is not part of this decision. The key sits on the same host as the cluster, so the signature proves provenance from this host, not from a separate build system.
- Rollback: `systemctl --user disable --now kubesearch-sign-images.timer`. Signatures stay valid and harmless.

---

## ADR-057: Fixes that wait on an upstream release are deferred for 30 days, and a newer version the owner names may be used

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-15 |
| **Deciders** | The platform owner ("vulnerabilities are not counted due to an upstream release; vulnerabilities are only checked every 30 days; an explicit newer release version should be allowed as long as testing is implemented") |

- Context: 340 fixable critical and high findings were reported on images the project cannot fix itself: 144 on third-party images (a newer upstream release is needed, and ADR-046 holds new releases for 7 days) and about 195 on application packages in first-party derived images (ADR-044 forbids raising single packages). They kept the Fixable count and the alerts high although no action was possible.
- Decision: a finding with a fixed version is **deferred** when its image is third-party (reason `upstream-release`) or when it is an application package in a first-party image (`application-package`). Only OS packages in first-party images stay **fixable**. Deferred findings leave the Fixable counts and are shown as a separate Deferred count, with the window in `data.deferred` (`since`, `until`). The window is 30 days from the first deferral; a rescan does not restart it. After `until` the finding counts as fixable again, which is the re-check: `scripts/vulnerability_patch_agent.py --recheck` starts a new window for images the plan still cannot fix. The rule is in `services/src/kubesearch/deferral.py`.
- Explicit version: `scripts/vulnerability_patch_agent.py --use OLD=NEW` rolls a running image to a newer image the owner names. The 7-day cooldown and the policy skip do not apply to a version the owner chose; the gates do: one digest each, same first-party repository, NEW verifies as signed by UnitedCyberLLC, Trivy shows fewer fixable findings on NEW than on OLD, a rollout that completes, a 60 s smoke check (every pod Ready, no restart), and rollback when any step fails. Without `--apply` only the scan gate runs. Stateful, operator- and Flux-managed workloads are never changed automatically.
- Consequences: Positive: the Fixable count shows work this project can do; nothing is hidden, because deferred findings stay listed and filterable (`deferred=true`). Negative: a CVE with a published fix can stay open for up to 30 days without anyone looking at it, and the risk acceptance rule (a finding with a fix cannot be accepted) is unchanged, so deferral is not acceptance. A third-party image must first be mirrored to `localhost:32000` and signed before `--use` can name it.
- Rollback: revert `deferral.py` and migration 010's effect with `UPDATE findings SET data = data - 'deferred'`.

---

## ADR-058: The SBOM and AI-BOM gate is held until the open vulnerabilities are fixed

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-17 |
| **Deciders** | The platform owner ("disable the SBOM for now ... SBOM is not required until all vulnerabilities have been fixed") |

- Context: every image rollout changes the digests in `k8s/`, and the commit hook then refused the commit until the BOM was rebuilt and signed with a passphrase only the owner can enter. While the open critical and high vulnerabilities are being fixed, that step slows each fix and adds no security.
- Decision: the pre-commit hook skips `scripts/bom.sh check` while `ai-bom/CHECKS_HELD` exists. The file is tracked, so the hold is visible in review and in history. SBOM and AI-BOM are not required for a commit until the Fixable critical and high count is back to zero and the owner deletes the file.
- What stays: `ai-bom/inventory.yaml` is still kept accurate in the commit that changes an image or model, and `scripts/bom.sh build`, `check`, `verify` and `sign` still work by hand. Nothing here changes the standard in `docs/SBOM_STANDARD.md`, and no compliance is claimed either way.
- Consequences: Positive: image fixes commit without a signing step. Negative: until the hold ends, the signed BOM can be older than the registry and the running images, so it must not be used as evidence of what runs. The first commit after the hold needs `scripts/bom.sh build` and an owner signature.
- Rollback: `git rm ai-bom/CHECKS_HELD`, then `scripts/bom.sh build` and, in your own terminal, `scripts/bom.sh sign`.

---

## ADR-059: Patches and upgrades are reported, not approved

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-18 |
| **Deciders** | The platform owner ("approvals will not be required ... replace with patch upgrade reporting") |

- Context: an integration upgrade needed a request and a different person to approve it, but an approved upgrade only recorded steps for a person to follow, and nothing ran. Retiring a replaced image needed an approve-scope token. Accepted held 104 vulnerabilities that have a fix. In a one-operator setup these steps added delay and hid work.
- Decision: (1) An upgrade request is recorded already decided by `policy:no-approval`, with its steps, so it shows in the report and nobody approves it. (2) The agent retires the findings of images that no longer run, and takes an accepted vulnerability back to open when a fix exists, each with an audit entry (`agent:steward`). Accepted is for vulnerabilities with nothing to upgrade to. (3) `GET /v1/patch-report` (and the `get_patch_report` MCP tool) reports fixable and deferred counts, retired images, reopened findings and each integration's installed and latest version.
- Safety: the steward retires only when it is certain. It never acts on an empty or unreadable running-image list, a non-image target, or another cluster, and it matches images by normalized reference and by the digest the pod really runs. Anything uncertain is kept.
- Not changed: actions that change a workload (restart, scale) proposed by the Ask assistant still wait for a person. This decision covers patching and upgrading only. Risk acceptance by a person still works, but a fixable vulnerability goes back to open.
- Consequences: Positive: no queue to clear; the report shows what happened. Negative: nobody reviews an upgrade before it is reported, so the report must be read, and a wrong "image no longer runs" would hide findings until the next scan reopens them.
- Rollback: revert `stewardship.py` and the `request_tool_upgrade` change; restore pending requests with `UPDATE governance_requests SET status='pending' WHERE decided_by='policy:no-approval'`.

---

## ADR-060: First-party images are not signed until the open vulnerabilities are fixed

| | |
|---|---|
| **Status** | Accepted; supersedes ADR-056 and the signing parts of ADR-040 |
| **Date** | 2026-12-29 |
| **Deciders** | The platform owner ("remove the option to sign images as we need to get the vulnerabilities fixed first") |

- Context: ADR-056 signed every first-party image at build time and on a ten-minute timer. Signing adds a step to every image fix while the open critical and high vulnerabilities are the priority.
- Decision: `scripts/build-image.sh` builds and pushes only and prints the digest pin. `scripts/sign-images.sh` and the `kubesearch-sign-images` timer and service are removed. The patch agent's `--use OLD=NEW` no longer requires a signature; its other gates (one digest, same first-party repository, fewer fixable findings, smoke check with rollback) are unchanged.
- Flux artifact: `scripts/flux_publish.sh` pushes unsigned, and `spec.verify` is removed from the OCIRepository `kubesearch-manifests` (manifest and live object). The Secret `cosign-pub` and `gitops/flux-artifact.pub` stay. The BOM signature is held by ADR-058 and unchanged. `scripts/scan-cluster-images.sh` still reports whether an image verifies, so first-party images will show as unsigned.
- Consequences: Positive: no signing step on an image fix. Negative: nothing proves a first-party image came from this build, and signatures already made are no longer refreshed for new digests. Revisit signing, and admission-time verification, once the fixable critical and high count is zero.
- Rollback: restore `scripts/sign-images.sh`, the two systemd units and the signing in `scripts/flux_publish.sh` from git history, re-add the call in `scripts/build-image.sh`, then restore `verify: {provider: cosign, secretRef: {name: cosign-pub}}` in `gitops/flux-sync.yaml` and apply it.

---

## ADR-061: A written, approved reason keeps an accepted vulnerability that has a fix

| | |
|---|---|
| **Status** | Accepted; narrows ADR-059 |
| **Date** | 2026-12-30 |
| **Deciders** | The platform owner ("cant update as it will break application functionality") |

- Context: ADR-059 has the steward reopen any accepted vulnerability that has a fixed version. Keep 0.55.0, the newest release, pins starlette, python-multipart, urllib3, cryptography and pyOpenSSL below their fixed versions, and the owner has decided the upgrade would break Keep. Fourteen high findings in `kubesearch-keep-api` have a fix that cannot be used.
- Decision: the steward does not reopen a finding covered by an approved, unexpired risk acceptance whose `fix_unusable_reason` is filled in. The acceptance is requested with that reason (`scripts/request-keep-api-risk-acceptance.sh`), lasts 30 days (the maximum is 90), and is approved by a person other than the requester. When it ends the finding reopens. Every other accepted finding with a fix still reopens.
- Not changed: findings with no fix are still accepted automatically (ADR-060 and the no-fix policy); nothing is accepted without a request and an approval.
- Consequences: Positive: a documented, time-limited exception instead of a finding that keeps reopening. Negative: fourteen findings with fixes stay out of the open count for up to 30 days; the claim that upgrading breaks Keep is the owner's and was not tested.
- Rollback: revoke the acceptances in the console (the findings reopen); revert the `NOT EXISTS` clause in `stewardship.reopen_fixable_accepted`.
- Update 2027-01-02: the owner chose to fix the starlette CVE (CVE-2026-48710, in CISA KEV) instead of accepting it, and `scripts/request-keep-api-risk-acceptance.sh` was removed. No acceptance was ever requested. The steward rule above still applies to any future acceptance made in the console.

---

## ADR-062: Four secret-scan matches in the Keep UI image are ignored by rule and path

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-30 |
| **Deciders** | The platform owner (asked for the ignore entry and this record after the matches were checked) |

- Context: `trivy image --scanners secret` reports six lines (four matches, two counted twice) in `kubesearch-keep-ui`: two critical `stripe-secret-token` rows in the settings page source maps and two medium `jwt-token` rows in the copilotkit route files. They are identical in the upstream Keep 0.55.0 image. Checked with masked output: the Stripe rows are the `mockApiKeys` demo row in Keep's `settings.client.tsx` (AdminKey, john@example.com, a 40-character sample string starting `sk_t`); the JWT rows are `graphql-scalars` `mocks.js` `JWT()`, the public jwt.io example token.
- Decision: `.trivyignore.yaml` ignores those two rules for those paths only. Use it with `--ignorefile .trivyignore.yaml`; the tested result is 0 remaining secret findings on the image. The plain `.trivyignore` is unchanged because it can only ignore a rule everywhere.
- Not changed: the cluster scan runs `--scanners vuln`, so these rows never reached the Overview counts. A secret match on any other path, or from a different rule, still reports. The image keeps its source maps.
- Consequences: Positive: ad-hoc and CI secret scans of the Keep UI image are clean without hiding real matches. Negative: a Keep release that changes those file names or paths needs the entries updated; the file paths contain a build hash that the glob covers only for the page chunk.
- Rollback: delete `.trivyignore.yaml`.

---

## ADR-063: Radar replaces k8sgpt as the cluster-health scanner

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-31 |
| **Deciders** | The platform owner (asked to remove k8sgpt and its MCP server and use Radar and Radar MCP) |

- Context: the services image bundled the `k8sgpt` binary and the agent ran `k8sgpt analyze` on a schedule. The owner retired k8sgpt and its MCP server and deployed Radar (`skyhook-io/radar`) instead. Radar's network policy admits only the host, so a pod cannot reach it.
- Decision: a new `radar` scanner parses Radar's `GET /api/issues`. `scripts/report-radar.sh` reads it through the host port-forward and posts it to `/v1/ingest/radar`; `scripts/systemd/kubesearch-radar.timer` runs it every 5 minutes once installed. Radar's rating maps to critical, high, medium or low, and a warning is raised to high for crash loops, image pull failures, evictions and unschedulable pods. High and critical issues become alerts with source `radar` and fingerprint prefix `radar:v1:`; an alert absent from two consecutive whole-cluster reports resolves quietly. The agent no longer runs a scanner and the image no longer carries the k8sgpt binary. Migration 012 adds `radar` to the scanner list and resolves the open `k8sgpt` findings and alerts; the old rows stay for history.
- Consequences: Positive: one read-only source for the console, Grafana and MCP clients; the image drops a binary and a digest-pinned base image. Negative: cluster health now depends on a host-side timer and the Radar port-forward, so a stopped timer leaves findings stale until the "last result" age on Agent & MCP Observability shows it; the endpoint-not-ready grace period is gone, so rollouts can raise a short-lived high alert; the scanner-run skip record is gone because nothing runs in the pod. Neutral: the `ClusterRole` `kubesearch-analyze` stays because the agent still lists workload images.
- Not changed: the `k8sgpt` value stays valid in the database constraint and the API filter so history remains readable.
- Rollback: revert the commit, rebuild the services image and re-add the k8sgpt image pin; migration 012 is not reversible for the findings it resolved, which the next k8sgpt report would reopen.

## ADR-064: Vulnerabilities are ordered by CISA BOD 26-04 risk, not by severity or CVE count

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2027-01-01 |
| **Deciders** | The platform owner (asked for risk-based vulnerability management on a Security page, citing BOD 26-04) |

- Context: the Findings page led with severity counts and CVE totals. CISA BOD 26-04 (2026-06-10) supersedes BOD 19-02 and 22-01 and no longer requires CVSS for prioritization. It sets the remediation timeline from four variables: asset exposure, KEV status, exploit automation and technical impact (Table 1: 3 days with forensic triage, 3, 14, 60 days, or fix on system upgrade).
- Decision: the page is now the Security page and leads with the Table 1 timeline of each open Trivy vulnerability. `risk.py` holds Table 1 row for row (tested). KEV status comes from the CISA KEV catalog and automatable and technical impact from CISA Vulnrichment, fetched by the host-side `scripts/report-risk-enrichment.sh` and stored in `vuln_enrichment` (migration 013). The clock starts at the earlier of the KEV date and the date this system first saw the finding. A CVE nobody has looked up is shown as not assessed, not as low risk. Where Vulnrichment has no value, CISA's fallback applies (not in KEV: automatable no, impact total); a KEV CVE with no value is assumed worst case and marked as assumed.
- Exposure is a declaration, not a guess: every image counts as internal until a credential that may approve marks it public, with a reason (`PUT /v1/security/exposure`, table `asset_exposure`). There is no page for it yet.
- Consequences: Positive: the list that matters is short and dated (on 2027-01-01: 1 finding due in 14 days and overdue, 669 in 60 days, 607 at the next system upgrade, out of 1,277 open). The overdue one is CVE-2026-48710 (starlette in keep-api), in the KEV since 2026-09-02, and it is one of the packages the pending Keep risk acceptances cover. Negative: the timelines depend on a job that needs internet access from the host; if it stops, new CVEs show as not assessed. Severity labels stay on each row but no longer set order. Accepted-risk findings are excluded from the timelines, so an acceptance hides a KEV CVE from the deadline view; reviewers of an acceptance should check the KEV status first.
- Review follow-up (same day): exposure is looked up per (target, cluster) with the any-cluster entry as fallback. Every exposure change and every enrichment batch is written to the audit log; taking a target off public needs a reason. Enrichment rows record who stored them (`set_by`, migration 014), and a CVE already in the KEV stays there unless the caller may approve, so the shared ingest credential cannot push a KEV CVE out of the urgent timelines; the held ids are in the audit entry and the job's output. The rule is enforced inside the upsert (a KEV CVE keeps its status and its earlier KEV date), and the enrichment route never allows a KEV removal: the ingest permission is the only gate there, and a token's approve scope is not checked on that route. Lowered automatable or technical impact values are stored and written to the audit entry old to new. A dedicated scope for the enrichment job was not added: it would need a new token permission in the Go proxy. Rows stored before 014 have an empty `set_by`.
- Not changed: the Overview page and Grafana still show severity counts.
- Rollback: revert the commit and the image pins; migration 013 only adds tables.

---

## Open questions
- [ ] Is a GPU available on the MicroK8s node? This decides the model size in ADR-004.
- [ ] Do we stay on Vue (ADR-007) or rewrite in React?
- [ ] What retention do compliance needs require (hot in ZincSearch vs. cold archive)?
- [ ] What is the single-user vs. multi-tenant requirement?
