# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
One security-minded engineer runs a single-node MicroK8s cluster. They want to know what is
happening in the cluster and what the AI agent recommends, without having to read raw logs.
They use the console for incident triage and for gathering evidence against MITRE ATLAS and
OWASP logging requirements. They also act as the human approver for any action the agent
proposes. The console must also work for a SOC analyst doing the same triage, hunting, and
evidence work they would do in Security Onion, applied to centralized Kubernetes logs
(confirmed 2026-10-13). There is no multi-tenant audience.

## Product Purpose
KubeSearch AI is the self-hosted console for a fork of ZincSearch. It centralizes Kubernetes
logs and turns them into answers the operator can act on:
- what changed
- what is failing
- which security or supply-chain findings matter
- what the local AI agent suggests doing about it

The operator approves or rejects each suggestion. Success means the operator can understand an
incident and its evidence in minutes and can defend every AI claim by pointing to the source log
lines and scanner reports.

## Positioning
KubeSearch AI has everything on one small, self-contained node: the log index, the AI
summarization, and the security evidence all live together and stay in-cluster. The local models
run through Ollama, and the console runs from the same Go binary as the search engine. Every AI
summary links back to the indexed events that justify it.

## Operating Context
- Single-node MicroK8s. Fluent Bit ships pod logs and the K8s API audit log to the ZincSearch
  fork. The deployment needs to fit a minimal resource budget.
- A PydanticAI summarization agent runs against local Ollama models. Postgres 18 + pgvector
  provides RAG over runbooks and past incident summaries.
- A FastMCP server exposes the tools. The integration targets are kubernetes-mcp and/or the
  Radar read-only MCP server (`/mcp-readonly`).
- Supply-chain and vulnerability reporting ingests output from Trivy, Grype, CycloneDX SBOMs,
  and cosign signature verification.
- Candidate CNCF AI-native components and Help Net Security-reviewed tools are recorded in
  DECISIONS.md (ADR-008 and later ADRs).

## Capabilities and Constraints
- Existing console views: Search (full-text, time range, index picker, syntax guide), Index
  management, Templates, Users, Roles, Login, About. The stack is Vue 3 + Quasar + ApexCharts,
  embedded in the Go binary via `embed.go`. Locales: en, tr, zh-cn, zh-tw.
- Stack decision (2026-10-13): keep Vue 3 + Quasar, upgrade the dependencies, and redesign in
  place. Add the following new views, backed by mocked data until their APIs exist:
  - Overview
  - Incidents / AI Summary
  - Approvals
  - Security findings (vulnerabilities, SBOM, signatures)
- AI output is untrusted. Generated UI may only render allowlisted components (OpenUI), and
  untrusted log text must render as text only.
- Agent actions follow autonomy levels L0–L3. An L3 action runs only after explicit human
  approval, and every action is audited.
- Data stays in-cluster. No external telemetry.
- Open: retention policy; whether a GPU is available; OpenUI Vue runtime maturity.

## Brand Commitments
- Product name: **KubeSearch AI** (confirmed 2026-10-13).
- The fork must keep upstream ZincSearch Apache-2.0 attribution (LICENSE, COPYRIGHT).
- **Standing visual preference (user-chosen 2026-10-13):** a modern, conventional SOC console
  in the class of **Security Onion** and a **lite Kibana / Elasticsearch Dashboards**, executed
  at full craft. Typeface: **Google Open Sans**. The user rejected bespoke "world" directions,
  so future work stays within this category convention.

## Evidence on Hand
- The upstream console source is in `web/src`, and upstream screenshots are in `screenshots/`.
- There are no customers, testimonials, benchmarks, or production metrics. Do not invent any.
  Demo data must be clearly synthetic.

## Product Principles
1. **Answer first, evidence one click away.** Lead with the summary and the recommendation, and
   never show an AI claim without a link to its source events.
2. **The human approves.** The UI makes autonomy level, blast radius, and approval state
   unmistakable. Nothing runs silently.
3. **Small and local.** Every feature has to justify its CPU, memory, and dependency cost on a
   single node.
4. **Untrusted by default.** Log content, retrieved documents, and model output are data, never
   markup or instructions.
5. **Operator speed.** The console is keyboard-friendly, dense where the work is dense, and
   quiet when the cluster is healthy.

## Accessibility & Inclusion
Target WCAG 2.2 AA. Keep the existing four locales working.
