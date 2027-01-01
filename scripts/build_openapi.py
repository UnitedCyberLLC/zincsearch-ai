#!/usr/bin/env python3
"""Build docs/api/kubesearch-openapi.json: one OpenAPI 3.1 description of the whole KubeSearch AI API.

It merges two things:
  - the core API, generated from the running FastAPI application (docs/api/core-openapi.json), served by the Go server under /api/v1;
  - the Go server's own endpoints, described here (sign-in, tokens, status, about, bill of materials, log search and ingest).
Each operation carries x-ks-scope: the lowest API-token scope that may call it ("session" means a console session or
Basic credential only, no token scope). The rules for core paths are the ones in pkg/handlers/core/proxy.go.

    python3 scripts/build_openapi.py            # write the file
    python3 scripts/build_openapi.py --check    # exit 1 if the file is out of date
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "api" / "kubesearch-openapi.json"

ERR = {"description": "Error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}


def op(summary, scope, tag, description="", params=None, body=None, ok=None, ok_desc="OK", ctype="application/json", extra=None):
    o = {"summary": summary, "tags": [tag], "x-ks-scope": scope, "responses": {"401": {"description": "Not signed in"}, "403": {"description": "Not allowed for this role or token scope"}}}
    if description:
        o["description"] = description
    if params:
        o["parameters"] = params
    if body:
        o["requestBody"] = {"required": True, "content": {body[0]: {"schema": body[1]}}}
    if ok is None:
        o["responses"]["200"] = {"description": ok_desc}
    else:
        o["responses"]["200"] = {"description": ok_desc, "content": {ctype: {"schema": ok}}}
    if extra:
        o["responses"].update(extra)
    return o


def path_param(name, desc="", schema=None):
    return {"name": name, "in": "path", "required": True, "description": desc, "schema": schema or {"type": "string"}}


OBJ = {"type": "object"}
INDEX = path_param("index", "Index name, for example k8s-logs")

SERVER_PATHS = {
    "/api/login": {"post": {**op("Sign in with a password", "none", "Sign-in", "Sets the HttpOnly session cookie `ks_session`. Failed attempts are counted per user and per address: after 10 in 5 minutes the answer is 429 with `Retry-After`.", body=("application/json", {"type": "object", "required": ["_id", "password"], "properties": {"_id": {"type": "string"}, "password": {"type": "string", "format": "password"}}}), ok={"$ref": "#/components/schemas/Session"}, extra={"429": {"description": "Too many failed sign-in attempts; see Retry-After"}}), "security": []}},
    "/api/session": {"get": op("Who am I", "read", "Sign-in", "Returns the user, role and how the request was authenticated (`session`, `token` or `basic`) with the token scope.", ok={"$ref": "#/components/schemas/Session"})},
    "/api/logout": {"post": op("Sign out", "session", "Sign-in", "Destroys the session and clears the cookie. State-changing session requests need an `X-Requested-With` header.")},
    "/api/tokens": {
        "get": op("List my API tokens", "session", "API tokens", "Administrators may add `?all=true`. The secret is never returned again.", ok={"type": "array", "items": {"$ref": "#/components/schemas/TokenInfo"}}),
        "post": op("Create an API token", "session", "API tokens", "The secret is shown once. A token cannot create tokens. Scopes: `read`, `approve` (read, ask, approve or reject) and `ingest` (write logs and scanner reports only).",
                   body=("application/json", {"type": "object", "required": ["name", "scope"], "properties": {"name": {"type": "string", "maxLength": 80}, "scope": {"enum": ["read", "approve", "ingest"]}, "ttl_hours": {"type": "integer", "minimum": 1}}}),
                   ok={"type": "object", "properties": {"token": {"type": "string", "description": "ksat_<id>.<secret>"}, "info": {"$ref": "#/components/schemas/TokenInfo"}}}, extra={}),
    },
    "/api/tokens/{id}": {"delete": op("Revoke an API token", "session", "API tokens", params=[path_param("id")])},
    "/api/status": {"get": op("Server status", "read", "Status", "`ok`, `degraded` (core service down) or `critical` (accepted writes stopped for longer than the stale threshold). The console's logo colour follows it.", ok={"$ref": "#/components/schemas/ServerStatus"})},
    "/api/about": {"get": op("Version, update state and update schedule", "read", "Status", "State is one of `up_to_date`, `update_available`, `update_required` (below the minimum supported version), `security_update_required` (a newer release fixes CVEs) and `unknown_version`.", ok={"$ref": "#/components/schemas/About"})},
    "/api/about/updates": {"put": op("Set the update check frequency", "session", "Status", "Administrators only. `daily` or `monthly`, nothing else.", body=("application/json", {"type": "object", "required": ["frequency"], "properties": {"frequency": {"enum": ["daily", "monthly"]}}}), ok={"$ref": "#/components/schemas/About"})},
    "/api/about/updates/check": {"post": op("Check for updates now", "session", "Status", "Administrators only; at most once a minute. 409 when no feed is configured.", ok={"$ref": "#/components/schemas/About"})},
    "/api/sbom": {"get": op("Signed bill of materials", "read", "Supply chain", "CycloneDX 1.7 covering the software and every AI component (CISA 2026 and G7 SBOM for AI elements).", ok=OBJ, ctype="application/vnd.cyclonedx+json")},
    "/api/sbom/signature": {"get": op("Detached cosign signature of the bill of materials", "read", "Supply chain", ok={"type": "string"}, ctype="text/plain")},
    "/api/sbom/key": {"get": op("Public key that verifies the signature", "read", "Supply chain", ok={"type": "string"}, ctype="text/plain")},
    "/version": {"get": {**op("Build version", "none", "Status", ok={"type": "object"}), "security": []}},
    "/healthz": {"get": {**op("Liveness", "none", "Status", ok={"type": "object"}), "security": []}},
    "/api/openapi.json": {"get": op("This description", "read", "Documentation", ok=OBJ)},
    "/api/docs.md": {"get": op("API guide as Markdown (for people and for AI agents)", "read", "Documentation", ok={"type": "string"}, ctype="text/markdown")},
    "/api/{index}/_multi": {"post": op("Ingest newline-delimited JSON documents", "ingest", "Logs", "One JSON document per line. This is what Fluent Bit and `kubesearch-agent` send. Add `@timestamp` (ISO 8601) so time-range search works.",
                                         params=[INDEX], body=("application/x-ndjson", {"type": "string", "example": "{\"@timestamp\":\"2026-10-15T12:00:00Z\",\"log\":\"error: connection refused\",\"kubernetes\":{\"namespace_name\":\"shop\",\"pod_name\":\"checkout-1\"}}\n"}), ok={"type": "object"})},
    "/api/{index}/_search": {"post": op("Search an index (Zinc query format)", "read", "Logs", "Lucene query strings go in `query.term` with `search_type` `querystring`. See the search hints in Discover.", params=[INDEX],
                                          body=("application/json", {"type": "object", "properties": {"search_type": {"enum": ["match", "matchall", "querystring", "term", "prefix", "wildcard", "fuzzy", "daterange"]}, "query": {"type": "object", "properties": {"term": {"type": "string"}, "start_time": {"type": "string"}, "end_time": {"type": "string"}}}, "from": {"type": "integer"}, "max_results": {"type": "integer"}, "sort_fields": {"type": "array", "items": {"type": "string"}}}}), ok=OBJ)},
    "/es/{index}/_search": {"post": op("Search an index (Elasticsearch query DSL)", "read", "Logs", "A subset of the Elasticsearch search API, so existing clients and the CLI work.", params=[INDEX], body=("application/json", OBJ), ok=OBJ)},
    "/api/index_name": {"get": op("List index names", "read", "Logs", ok={"type": "array", "items": {"type": "string"}})},
    "/api/index": {"get": op("List indexes with their sizes and settings", "read", "Logs", ok={"type": "array", "items": OBJ})},
}

SCHEMAS = {
    "Error": {"type": "object", "properties": {"error": {"type": "string"}, "detail": {"type": "string"}}},
    "Session": {"type": "object", "properties": {"validated": {"type": "boolean"}, "user": {"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string"}, "role": {"type": "string"}}}, "method": {"enum": ["session", "token", "basic"]}, "scope": {"type": "string"}}},
    "TokenInfo": {"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string"}, "user_id": {"type": "string"}, "scope": {"enum": ["read", "approve", "ingest"]}, "created_at": {"type": "string", "format": "date-time"}, "expires_at": {"type": "string", "format": "date-time"}, "last_used_at": {"type": "string", "format": "date-time"}}},
    "ServerStatus": {"type": "object", "properties": {"status": {"enum": ["ok", "degraded", "critical"]}, "reasons": {"type": "array", "items": {"type": "string"}}, "version": {"type": "string"}, "uptime_seconds": {"type": "integer"}, "indexes": {"type": "integer"}, "ingest": OBJ, "core": {"type": "object", "properties": {"configured": {"type": "boolean"}, "state": {"enum": ["ok", "down", "not_configured"]}}}}},
    "About": {"type": "object", "properties": {"version": OBJ, "frequency_options": {"type": "array", "items": {"enum": ["daily", "monthly"]}}, "update": {"type": "object", "properties": {"state": {"enum": ["up_to_date", "update_available", "update_required", "security_update_required", "unknown_version"]}, "current": {"type": "string"}, "latest": {"type": "string"}, "newer": {"type": "array", "items": OBJ}, "security": OBJ, "source": {"enum": ["embedded", "remote"]}, "verified": {"type": "boolean"}, "frequency": {"enum": ["daily", "monthly"]}}}}},
}


def scope_for_core(method: str, path: str) -> str:
    """Mirror corehandler.Permission: the lowest token scope that may call a core path."""
    segs = path.strip("/").split("/")[1:]  # drop "v1"
    if method == "get":
        return "read"
    if method == "post" and len(segs) == 1 and segs[0] in ("ask", "summarize"):
        return "approve"
    if method == "post" and len(segs) == 3 and segs[0] == "approvals" and segs[2] in ("approve", "reject"):
        return "approve"
    if method == "post" and len(segs) == 2 and segs[0] == "ingest":
        return "ingest"
    if method == "post" and segs == ["agents", "heartbeat"]:
        return "ingest"
    if method == "post" and segs in (["risk", "enrichment"], ["risk", "pending"]):
        return "ingest"
    if method == "put" and segs == ["security", "exposure"]:
        return "approve"
    return "session"


def build() -> dict:
    core = json.loads((ROOT / "docs" / "api" / "core-openapi.json").read_text())
    paths: dict = {}
    for p, ops in SERVER_PATHS.items():
        paths[p] = json.loads(json.dumps(ops))
    for p, ops in core["paths"].items():
        merged = {}
        for m, o in ops.items():
            o = json.loads(json.dumps(o))
            o["x-ks-scope"] = scope_for_core(m, p)
            o.setdefault("responses", {}).setdefault("401", {"description": "Not signed in"})
            o["responses"].setdefault("403", {"description": "Not allowed for this role or token scope"})
            o["tags"] = [t for t in o.get("tags", [])] or ["core"]
            merged[m] = o
        paths["/api" + p] = merged
    schemas = {**SCHEMAS, **core.get("components", {}).get("schemas", {})}
    tags = [{"name": n, "description": d} for n, d in [
        ("Sign-in", "Console sessions, Basic credentials and who you are."), ("API tokens", "Scoped, expiring, revocable tokens for the CLI, scripts and log shippers."),
        ("Status", "Health, version, update state."), ("Supply chain", "The signed bill of materials."), ("Documentation", "This description and the API guide."),
        ("Logs", "Ingest and search log documents."), ("alerts", "Alerts raised by the agent, scanners and people."), ("findings", "Scanner results (Trivy, Grype, CycloneDX, cosign, Radar)."),
        ("approvals", "The human gate for any change to the cluster."), ("agent", "The assistant and on-demand summaries."), ("ingest", "Scanner report ingestion."),
        ("rag", "Runbook search."), ("integrations", "Alert channels (Mattermost, Keep) and delivery state."), ("agents", "Log-shipping agents that have reported in."),
        ("audit", "The append-only, hash-chained audit log."), ("status", "Core service status and overview.")]]
    return {
        "openapi": "3.1.0",
        "info": {"title": "KubeSearch AI API", "version": "0.1.0", "summary": "Logs, alerts, findings, approvals and an assistant for a small Kubernetes cluster.",
                 "description": "One front door authenticates every request (a console session cookie, an API token `ksat_...` or HTTP Basic). Each operation lists `x-ks-scope`, the lowest API-token scope that may call it: `read`, `approve`, `ingest`, or `session` (a signed-in user with the right role; no token scope grants it). Everything model-generated or taken from logs is data; the assistant can only propose actions for a person to approve.",
                 "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"}},
        "servers": [{"url": "/", "description": "This server"}],
        "security": [{"bearer": []}, {"session": []}, {"basic": []}],
        "tags": tags,
        "paths": dict(sorted(paths.items())),
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer", "description": "An API token: `Authorization: Bearer ksat_<id>.<secret>`. Create one on the API tokens page."},
                "session": {"type": "apiKey", "in": "cookie", "name": "ks_session", "description": "The HttpOnly cookie set by /api/login. State-changing requests also need `X-Requested-With`."},
                "basic": {"type": "http", "scheme": "basic", "description": "HTTP Basic. For bootstrap and legacy clients."},
            },
        },
    }


def main() -> int:
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("docs/api/kubesearch-openapi.json is out of date: run python3 scripts/build_openapi.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(build()['paths'])} paths)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
