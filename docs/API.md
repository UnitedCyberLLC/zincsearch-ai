# API

KubeSearch AI has one front door, the Go server (default port 4080). It authenticates every request, then either answers it
(logs, indexes, users, tokens, status, SBOM) or forwards it to the core service (`/api/v1/*`: alerts, findings, approvals,
the assistant, scanner ingestion). The core service is not exposed to clients.

- Reference for the core API: [`docs/api/core-openapi.json`](./api/core-openapi.json), generated from the application
  (`uv run --package kubesearch-services python -m kubesearch.api.openapi`) and kept in sync by a test.
- Reference for the inherited ZincSearch endpoints (`/api/_bulk`, `/api/:index/_search`, `/es/...`):
  [ZincSearch documentation](https://zincsearch-docs.zinc.dev/api/).
- A terminal client for all of this: [`kubesearch`](./CLI_PLAN.md).

## Signing in

| Method | Used by | How |
|---|---|---|
| Session cookie | the console | `POST /api/login` with `{"_id","password"}` sets an HttpOnly, SameSite=Strict cookie. Writes also need the header `X-Requested-With: KubeSearch` |
| API token | the CLI, scripts, log shippers, the MCP server | `Authorization: Bearer ksat_...` |
| HTTP Basic | bootstrap and legacy ingest clients | `Authorization: Basic ...` |

### API tokens

A token acts as its owner but is narrowed to a **scope**. It can never do more than the owner's role allows, and a token
**cannot create tokens**. The secret is shown once; only its SHA-256 is stored.

| Scope | May |
|---|---|
| `read` | search logs, list indexes, read status and the SBOM, read alerts, findings, approvals and runbooks |
| `approve` | everything in `read`, ask the assistant, approve or reject proposals |
| `ingest` | write log documents and scanner reports. It cannot read anything back |

```bash
# create a read token (password is used once, not stored)
curl -s -u alice:PASSWORD -H 'Content-Type: application/json' \
  -d '{"name":"laptop cli","scope":"read","ttl_hours":720}' https://HOST/api/tokens
# {"token":"ksat_0123abcd....","info":{"id":"0123abcd...","scope":"read","expires_at":"..."}}

curl -s -H "Authorization: Bearer $TOKEN" https://HOST/api/status
curl -s -H "Authorization: Bearer $TOKEN" https://HOST/api/session     # who am I, and my scope
curl -s -H "Authorization: Bearer $TOKEN" https://HOST/api/tokens      # my tokens (admin: ?all=true)
curl -s -X DELETE -H "Authorization: Bearer $OTHER" https://HOST/api/tokens/0123abcd...   # revoke (needs a session or Basic)
```

Lifetime defaults to 90 days (`ZINC_TOKEN_DEFAULT_TTL`) and is capped at one year (`ZINC_TOKEN_MAX_TTL`). Up to 20 live
tokens per user. Deleting a user revokes their tokens.

## Endpoints served by the Go server

| Method and path | Permission | What |
|---|---|---|
| `GET /healthz` | none | `{"status":"ok"}` while the process is up |
| `GET /version` | none | build version |
| `POST /api/login`, `POST /api/logout` | none | console sign-in and sign-out |
| `GET /api/session` | any credential | `{validated, user, method, scope}`: how you are signed in |
| `GET /api/status` | `status.Get` | health summary, below |
| `GET /api/sbom`, `/api/sbom/signature`, `/api/sbom/key` | `sbom.Get` | the signed CycloneDX bill of materials, its cosign signature and the public key |
| `POST/GET /api/tokens`, `DELETE /api/tokens/:id` | `auth.ManageTokens` | API tokens |
| `/api/user`, `/api/role`, `/api/index`, `/api/:index/_search`, `/api/_bulk`, `/es/...` | as before | inherited from ZincSearch |
| `/api/v1/*` | see below | proxied to the core service |

### `GET /api/status`

```json
{
  "status": "critical",
  "reasons": ["no log or scanner data accepted for longer than the stale threshold"],
  "version": "v0.1.0", "uptime_seconds": 3700, "indexes": 2,
  "ingest": {"state": "stale", "last_event_at": "...", "age_seconds": 1200, "stale_after_seconds": 900,
             "accepted_since_start": 48211, "indexes": [{"name": "k8s-logs", "last_write_at": "...", "accepted": 48000}]},
  "core": {"configured": true, "state": "ok", "latency_ms": 4}
}
```

`status` is **ok**, **degraded** (the core service is configured but not answering: logs still work) or **critical**
(data dropout: nothing accepted for longer than `ZINC_INGEST_STALE_AFTER`, default 15 minutes; `0` disables it).
`ingest.state` is `never` on a fresh server (not a fault), `ok`, or `stale`. The console's logo colour follows this.
The tracker lives in memory, so it restarts at `never`.

## Core API (`/api/v1`)

Every route needs a credential. The permission is chosen from the method and path:

| Request | Permission | Token scopes that include it |
|---|---|---|
| `GET /api/v1/...` | `core.Read` | read, approve |
| `POST /api/v1/ask`, `POST /api/v1/summarize` | `core.Ask` | approve |
| `POST /api/v1/approvals/:id/approve`, `.../reject` | `core.Approve` | approve |
| `POST /api/v1/ingest/:kind` | `core.Ingest` | ingest |
| `POST /api/v1/agents/heartbeat` | `core.Ingest` | ingest (a log-shipping agent holds this scope and nothing else) |
| any other `POST`, `PUT`, `PATCH`, `DELETE` (for example `POST /api/v1/approvals`, `POST /api/v1/alerts/:id/status`) | `core.Write` | none: a session or Basic credential with a role that has it |

Paths with `..`, `//`, a backslash or control characters are refused with 400 before authentication: the permission
decision and the forwarded request must see the same path.

| Path | Purpose |
|---|---|
| `GET /alerts`, `GET /alerts/:id`, `POST /alerts/:id/status` | alerts (`open`, `acknowledged`, `resolved`, `suppressed`); filters `status`, `severity`, `q`, `limit`, `offset` |
| `GET /findings`, `GET /findings/summary` | scanner findings; filters `scanner`, `severity`, `status`, `target`, `q` |
| `POST /ingest/{trivy,grype,cyclonedx,cosign,k8sgpt}?target=` | send a report (JSON body, up to 64 MiB) |
| `GET /approvals`, `GET /approvals/:id`, `POST /approvals`, `POST /approvals/:id/{approve,reject}` | the human gate |
| `POST /ask` | ask the assistant; body `{question, history?, distro?}`. `history` is up to 8 earlier turns (`{role, text}`) used as context, never as instructions. `distro` is `auto` (default) or `kubernetes`, `microk8s`, `kind`, `minikube`, `docker-desktop`, `k3s`. The answer has `text`, `evidence`, `runbooks`, `steps`, `commands` (read-only, allowlisted, never run) and an optional proposal; beside it come `distro`, `sources` (documentation pages used, with URL and licence) and `proposals` (pending approval ids). It can only *propose* an action |
| `GET /integrations`, `POST /integrations/{mattermost,keep}/test`, `GET /notifications` | which alert channels are configured (never their secrets), delivery counts and the last error; send a test message (write permission); recent deliveries |
| `GET /agents`, `POST /agents/heartbeat` | the log-shipping agents that have reported in; the heartbeat body is `{name, kind?, version?, node?, cluster?, pods, lines_total, errors_total}` |
| `POST /summarize` | summarize the last `minutes` of logs now |
| `GET /runbooks/search?q=&k=` | semantic search over the runbooks |
| `GET /overview?hours=` | what the Overview screen shows |
| `GET /audit`, `GET /audit/verify` | the append-only, hash-chained audit log, and a check of the chain |
| `GET /status` | cluster name, model, autonomy level, Ollama and cluster reachability, demo-data flag |

### Reports and what re-sending means

A report is treated as the **complete** picture of its `(scanner, target)`. Re-sending it updates what is still present
and marks findings that disappeared as `resolved`; a finding that comes back is reopened. Send partial reports under a
different `target`. A VEX `not_affected` statement in a CycloneDX report marks that finding `accepted`.
Scanner text is cleaned of terminal control characters on the way in, and secret values found by Trivy are counted but
never stored.

```bash
trivy image --format json -o report.json registry.example/web:1.8.2
kubesearch ingest trivy report.json --target registry.example/web:1.8.2
# or
curl -s -X POST -H "Authorization: Bearer $INGEST_TOKEN" -H 'Content-Type: application/json' \
  --data-binary @report.json "https://HOST/api/v1/ingest/trivy?target=registry.example/web:1.8.2"
# {"scanner":"trivy","target":"...","inserted":42,"updated":0,"resolved":0,"alerts":0,"zinc_indexed":42,"zinc_error":null}
```

### Evidence keys

An alert, summary or answer cites log lines as `index/document-id`, for example `k8s-logs/abc123`. The assistant and the
summarizer may only cite keys that were in the data they were shown; anything else is sent back to the model and, if it
persists, fails. Open one in Discover with the query `_id:abc123`.

### Approvals

`pending` becomes `approved` or `rejected` exactly once, by someone other than the person who proposed it (compared by
user, so a second credential for the same person does not help), before it expires (24 hours by default). The diff and
blast radius are computed by the server from the live cluster, never taken from the caller, and a proposal that tries to
supply them is rejected. Only two actions exist: `restart_pod` (the pod must have a controller) and `scale_deployment`
(1 to 10 replicas), neither in `kube-system`, `kube-public` or `kube-node-lease`.

Level 2 (the default): approving records the decision and changes nothing. Level 3 runs the action after approval, only
when `KUBESEARCH_AUTONOMY=L3` **and** `KUBESEARCH_L3_EXECUTE=true`, and re-checks both at the moment of approval.

## Limits and errors

| Limit | Value |
|---|---|
| Report body through the proxy | 64 MiB |
| Token lifetime | at most 1 year |
| Assistant and summarizer | a local model can take minutes; the proxy waits up to 10 minutes |

| Status | Meaning |
|---|---|
| 400 | malformed request or non-canonical path |
| 401 | no credential, or it is invalid or expired |
| 403 | the role or token scope does not allow it, or the CSRF header is missing |
| 404 | no such object |
| 409 | the request conflicts with the current state (already decided, target unsafe) |
| 422 | the body or a report is not what the endpoint accepts |
| 502, 503 | the core service is unreachable or not configured |

## The MCP server

`kubesearch-mcp --transport http` serves six tools (`search_logs`, `list_alerts`, `get_incident`, `list_findings`,
`retrieve_runbooks`, `propose_remediation`) to an AI client. It accepts the same `ksat_` tokens, checks each one against
`/api/session`, and enforces scope per tool: `propose_remediation` needs `approve`, the rest need `read` or `approve`.
It has no tool that approves, rejects or executes. Over stdio there is no token; the local process gets the scope in
`KUBESEARCH_MCP_STDIO_SCOPE` (default `read`).

## Alert delivery

Set these on the core service to send alerts out. Both are off until configured, and secrets are read from the environment only.

| Variable | Meaning |
|---|---|
| `KUBESEARCH_MATTERMOST_WEBHOOK_URL` | an incoming webhook URL (the URL is the credential) |
| `KUBESEARCH_KEEP_URL`, `KUBESEARCH_KEEP_API_KEY` | Keep's backend (for example `http://keep-backend.keep.svc:8080`) and a key that may write alerts; sent as `X-API-KEY` |
| `KUBESEARCH_NOTIFY_MIN_SEVERITY` | lowest severity to send, default `high` |
| `KUBESEARCH_CONSOLE_URL` | the console's address, used for the link in a message |

An alert sends a message when it first appears, when its severity rises, when it reopens and when it is resolved. Keep receives
`POST /alerts/event` with the alert's fingerprint, so resolving it here resolves it there. Demo data never notifies.

## The log-shipping agent

`kubesearch-agent` reads pod logs through the Kubernetes API (no host access) and ships them with an ingest token:

```bash
go build -o kubesearch-agent ./cmd/kubesearch-agent
export KUBESEARCH_INGEST_TOKEN=ksat_...        # or --token-file; never a flag
kubesearch-agent --server https://HOST --cluster my-cluster --exclude-namespaces kube-system
kubesearch-agent --server https://HOST --dry-run --once    # read and redact, send nothing, print counts
```

Secrets are removed on the node before a line leaves it, and a failed send is retried without losing lines.

## Documentation for the assistant

`uv run --package kubesearch-services kubesearch-docs [DISTRO ...]` fetches the official pages for upstream Kubernetes, MicroK8s,
kind, minikube, Docker Desktop and K3s into the local database (`--list` shows the sources and licences). Set
`KUBESEARCH_DISTRO` to pin the distribution, or leave it on `auto`.
