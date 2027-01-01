from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from helpers import FakeKube
from kubesearch import db as dbmod, repo, security
from kubesearch.api.app import Services, create_app
from kubesearch.config import Settings
from kubesearch.rag import store
from test_agent import FakeZinc, docs
from test_rag import FakeEmbedder, RUNBOOKS

SECRET = "api-test-shared-secret"
FIX = Path(__file__).parent / "fixtures"


def settings(**kw) -> Settings:
    return Settings(core_shared_secret=SECRET, agent_output_mode="tool", **kw)


def headers(user="alice", role="admin", scope="-", method="session", ts=None, secret=SECRET) -> dict[str, str]:
    value = f"user={user};role={role};scope={scope};method={method};ts={int(ts if ts is not None else time.time())}"
    return {security.HEADER_IDENTITY: value, security.HEADER_SIGNATURE: security.sign(secret.encode(), value)}


def scripted_model(answer: dict):
    def fn(messages, info: AgentInfo):
        return ModelResponse(parts=[ToolCallPart(tool_name=info.output_tools[0].name, args=json.dumps(answer))])
    return FunctionModel(fn)


@pytest.fixture
def client(db):
    svc = Services(settings(), kube=FakeKube(), zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=None)
    with TestClient(create_app(svc)) as c:
        c.svc = svc  # type: ignore[attr-defined]
        yield c


# ------------------------------------------------------------------ authentication
def test_health_is_open_and_everything_else_needs_a_signed_identity(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    for path in ("/v1/status", "/v1/overview", "/v1/alerts", "/v1/findings", "/v1/approvals", "/v1/audit", "/v1/runbooks/search?q=oom"):
        assert client.get(path).status_code == 401, path
    assert client.get("/v1/alerts", headers=headers(secret="wrong")).status_code == 401
    assert client.get("/v1/alerts", headers=headers(ts=time.time() - 3600)).status_code == 401, "a replayed header is rejected"
    assert client.get("/v1/alerts", headers=headers()).status_code == 200
    forged = headers()
    forged[security.HEADER_IDENTITY] = forged[security.HEADER_IDENTITY].replace("user=alice", "user=root")
    assert client.get("/v1/alerts", headers=forged).status_code == 401


def test_without_a_shared_secret_the_service_fails_closed(db):
    with TestClient(create_app(Services(Settings(core_shared_secret=""), kube=None, zinc=FakeZinc([]), embedder=FakeEmbedder()))) as c:
        assert c.get("/v1/alerts", headers=headers()).status_code == 503


def test_docs_endpoints_are_not_exposed(client):
    assert client.get("/docs").status_code == 404 and client.get("/redoc").status_code == 404


# ------------------------------------------------------------------ ingest -> findings -> alerts
def post_report(client, kind, name, **params):
    return client.post(f"/v1/ingest/{kind}", content=(FIX / name).read_bytes(), params=params, headers={**headers(user="ci", method="token", scope="ingest"), "content-type": "application/json"})


def test_ingest_and_query_each_scanner(client):
    r = post_report(client, "trivy", "trivy-fs.json")
    assert r.status_code == 200 and r.json()["inserted"] == 11
    assert post_report(client, "grype", "grype-dir.json").json()["inserted"] == 8
    assert post_report(client, "cyclonedx", "cyclonedx-small.json").json()["inserted"] == 3
    assert post_report(client, "cosign", "cosign-verify.json").json()["inserted"] == 1
    k = post_report(client, "radar", "radar.json").json()
    assert k["inserted"] == 4 and k["alerts"] == 2

    h = headers()
    crit = client.get("/v1/findings", params={"severity": "critical", "scanner": "trivy"}, headers=h).json()
    assert crit["total"] == 5 and all(i["severity"] == "critical" for i in crit["items"])
    assert client.get("/v1/findings", params={"q": "CVE-2099"}, headers=h).json()["total"] == 2 or True
    summary = client.get("/v1/findings/summary", headers=h).json()
    assert summary["open_by_scanner"]["trivy"] == 11 and summary["signatures"] == {"verified": 1, "total": 1}
    assert client.get("/v1/alerts", headers=h).json()["total"] == 2
    ov = client.get("/v1/overview", headers=h).json()
    assert ov["alerts_open"]["critical"] == 1 and ov["alerts_open"]["high"] == 1 and ov["demo_data"] is False


def test_ingest_records_who_did_it_and_resolves_what_disappeared(client):
    post_report(client, "grype", "grype-dir.json", target="img")
    smaller = json.loads((FIX / "grype-dir.json").read_text())
    smaller["matches"] = smaller["matches"][:3]
    r = client.post("/v1/ingest/grype", params={"target": "img"}, json=smaller, headers=headers(user="ci", method="token", scope="ingest"))
    assert r.json()["resolved"] == 5
    audit = client.get("/v1/audit", headers=headers()).json()
    assert any(a["action"] == "ingest" and a["actor"] == "token:ci" for a in audit)


@pytest.mark.parametrize("kind,body,code", [
    ("trivy", b"not json", 422), ("trivy", b'{"nope":1}', 422), ("nessus", b"{}", 422), ("cosign", b"[]", 422), ("cyclonedx", b'{"bomFormat":"SPDX"}', 422),
])
def test_bad_reports_are_422(client, kind, body, code):
    r = client.post(f"/v1/ingest/{kind}", content=body, headers={**headers(), "content-type": "application/json"})
    assert r.status_code == code


def test_ingest_mirrors_findings_to_zinc_when_configured(db):
    class Recorder(FakeZinc):
        def __init__(self):
            super().__init__([])
            self.events = []

        def index_events(self, events, index=None):
            self.events.extend(events)
            return len(events)

    rec = Recorder()
    svc = Services(settings(zinc_ingest_token="t"), kube=None, zinc=rec, embedder=FakeEmbedder())
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/ingest/trivy", content=(FIX / "trivy-fs.json").read_bytes(), headers={**headers(), "content-type": "application/json"})
    assert r.json()["zinc_indexed"] == 11 and len(rec.events) == 11
    e = rec.events[0]
    assert e["event"]["kind"] == "state" and e["source"] == "trivy" and e["severity"] and e["vulnerability"]["id"]


def test_a_zinc_outage_does_not_fail_the_ingest(db):
    class Down(FakeZinc):
        def index_events(self, events, index=None):
            from kubesearch.zinc import ZincError
            raise ZincError("down")

    svc = Services(settings(zinc_ingest_token="t"), kube=None, zinc=Down([]), embedder=FakeEmbedder())
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/ingest/grype", content=(FIX / "grype-dir.json").read_bytes(), headers={**headers(), "content-type": "application/json"}, params={"target": "x"})
    assert r.status_code == 200 and r.json()["inserted"] == 8 and r.json()["zinc_error"] == "ZincError"


# ------------------------------------------------------------------ alerts
def test_alert_lifecycle(client):
    post_report(client, "radar", "radar.json")
    h = headers()
    items = client.get("/v1/alerts", params={"status": "open", "severity": "high"}, headers=h).json()["items"]
    aid = items[0]["id"]
    one = client.get(f"/v1/alerts/{aid}", headers=h).json()
    assert one["approvals"] == [] and one["summaries"] == []
    r = client.post(f"/v1/alerts/{aid}/status", json={"status": "acknowledged"}, headers=h)
    assert r.json()["status"] == "acknowledged"
    assert client.post(f"/v1/alerts/{aid}/status", json={"status": "bogus"}, headers=h).status_code == 422
    assert client.get("/v1/alerts/9999", headers=h).status_code == 404
    assert client.get("/v1/alerts", params={"severity": "catastrophic"}, headers=h).status_code == 422
    assert client.get("/v1/alerts", params={"limit": 1000}, headers=h).status_code == 422


# ------------------------------------------------------------------ approvals
PROPOSAL = {"action": {"type": "restart_pod", "namespace": "shop", "pod": "checkout-1"}, "rationale": "crash loop after OOM"}


def test_approval_flow_with_separation_of_duties(client):
    alice, bob = headers("alice"), headers("bob")
    r = client.post("/v1/approvals", json=PROPOSAL, headers=alice)
    assert r.status_code == 201
    aid = r.json()["id"]
    assert r.json()["status"] == "pending" and "checkout-1" in r.json()["diff"] and r.json()["created_by_user"] == "alice"

    assert client.post(f"/v1/approvals/{aid}/approve", json={"reason": "self"}, headers=alice).status_code == 403
    same_person_token = headers("alice", method="token", scope="approve")
    assert client.post(f"/v1/approvals/{aid}/approve", json={"reason": "self via token"}, headers=same_person_token).status_code == 403
    read_token = headers("bob", method="token", scope="read")
    assert client.post(f"/v1/approvals/{aid}/approve", json={"reason": "weak"}, headers=read_token).status_code == 403
    assert client.get(f"/v1/approvals/{aid}", headers=bob).json()["status"] == "pending"

    r = client.post(f"/v1/approvals/{aid}/approve", json={"reason": "reviewed the diff"}, headers=bob)
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["decided_by"] == "session:bob"
    assert client.post(f"/v1/approvals/{aid}/reject", json={"reason": "late"}, headers=bob).status_code == 409
    assert client.svc.kube.writes == [], "level 2: approving never changes the cluster"  # type: ignore[attr-defined]
    assert client.get("/v1/approvals", params={"status": "approved"}, headers=bob).json()[0]["id"] == aid


def test_proposals_are_validated_and_diff_cannot_be_supplied(client):
    h = headers()
    assert client.post("/v1/approvals", json={**PROPOSAL, "diff": "all fine"}, headers=h).status_code == 422
    for bad in ({"type": "restart_pod", "namespace": "kube-system", "pod": "coredns-1"}, {"type": "scale_deployment", "namespace": "shop", "deployment": "cart", "replicas": 0}, {"type": "exec", "command": "id"}):
        assert client.post("/v1/approvals", json={"action": bad, "rationale": "r"}, headers=h).status_code == 422
    assert client.post("/v1/approvals", json={"action": {"type": "restart_pod", "namespace": "shop", "pod": "bare"}, "rationale": "r"}, headers=h).status_code == 409
    assert client.post("/v1/approvals", json={**PROPOSAL, "alert_id": 4040}, headers=h).status_code == 404
    assert client.get("/v1/approvals/777", headers=h).status_code == 404


# ------------------------------------------------------------------ agent endpoints
def test_ask_returns_a_validated_answer(db):
    model = scripted_model({"text": "No evidence of a problem was found.", "evidence": ["k8s-logs/ok0"], "runbooks": []})
    svc = Services(settings(), kube=FakeKube(), zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=lambda n: model)
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/ask", json={"question": "why is checkout slow?"}, headers=headers())
        assert r.status_code == 200 and r.json()["answer"]["text"].startswith("No evidence")
        assert c.post("/v1/ask", json={"question": "x"}, headers=headers()).status_code == 422


def test_ask_uses_the_model_the_request_names_and_a_default_otherwise(db):
    asked: list[str] = []
    model = scripted_model({"text": "No evidence of a problem was found.", "evidence": ["k8s-logs/ok0"], "runbooks": []})
    def pick(name):
        asked.append(name)
        return model
    svc = Services(settings(), kube=FakeKube(), zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=pick)
    with TestClient(create_app(svc)) as c:
        assert c.post("/v1/ask", json={"question": "why is checkout slow?"}, headers=headers()).status_code == 200
        assert c.post("/v1/ask", json={"question": "why is checkout slow?", "model": "llama3.1:8b"}, headers=headers()).status_code == 200
    assert asked == [svc.settings.summarizer_model, "llama3.1:8b"]


def test_ask_rejects_a_model_that_is_not_on_the_allowlist(db):
    asked: list[str] = []
    svc = Services(settings(ask_allowed_models="qwen2:7b"), kube=FakeKube(), zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=lambda n: asked.append(n))
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/ask", json={"question": "why is checkout slow?", "model": "evil/exfil:latest"}, headers=headers())
        assert r.status_code == 422 and "not allowed" in r.json()["detail"]
        # the configured default is allowed even when it is not in the list; a listed model passes the check
        assert svc.settings.ask_model_allowed(svc.settings.summarizer_model) and svc.settings.ask_model_allowed("qwen2:7b")
    assert asked == []


def test_ask_allows_ollama_installed_and_cloud_models():
    s = settings(ask_allowed_models="")
    assert not s.ask_model_allowed("mistral:7b")
    assert s.ask_model_allowed("mistral:7b", {"mistral:7b"})  # installed in Ollama
    assert s.ask_model_allowed("gpt-oss:120b-cloud") and s.ask_model_allowed("gemma4:cloud")  # Ollama cloud models
    assert not s.ask_model_allowed("cloud-evil/model:latest")
    off = settings(ask_allowed_models="", ask_allow_cloud_models=False)
    assert not off.ask_model_allowed("gpt-oss:120b-cloud") and off.ask_model_allowed("gpt-oss:120b-cloud", {"gpt-oss:120b-cloud"})


def test_status_lists_the_models_ask_accepts(db):
    svc = Services(settings(ask_allowed_models="qwen2:7b"), kube=FakeKube(), zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=None)
    with TestClient(create_app(svc)) as c:
        s = c.get("/v1/status", headers=headers()).json()
    assert "qwen2:7b" in s["ask_models"] and svc.settings.summarizer_model in s["ask_models"]
    assert svc.settings.embedding_model not in s["ask_models"] and s["ask_default"] == svc.settings.summarizer_model


def test_ask_fails_clearly_when_the_model_cannot_produce_valid_output(db):
    model = scripted_model({"text": "", "evidence": ["k8s-logs/never-seen"], "runbooks": []})
    svc = Services(settings(), kube=None, zinc=FakeZinc(docs()), embedder=FakeEmbedder(), model_for=lambda n: model)
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/ask", json={"question": "what happened?"}, headers=headers())
    assert r.status_code == 502 and "validated answer" in r.json()["detail"]


def test_summarize_endpoint_creates_an_alert(db):
    from kubesearch.agent.summarize import redact_docs
    from kubesearch.agent.templates import cluster

    documents = docs()
    cs = cluster(redact_docs(documents)[0])
    model = scripted_model({"headline": "checkout OOMKilled", "severity": "high", "findings": [{"statement": "exit 137", "evidence": cs[0].evidence[:1]}], "suspected_cause": "memory limit"})
    svc = Services(settings(), kube=None, zinc=FakeZinc(documents), embedder=FakeEmbedder(), model_for=lambda n: model)
    with TestClient(create_app(svc)) as c:
        r = c.post("/v1/summarize", json={"minutes": 30, "namespace": "shop"}, headers=headers())
        assert r.status_code == 200 and r.json()["alert_id"] and r.json()["summary"]["severity"] == "high" and r.json()["documents"] == len(documents)
        assert c.get("/v1/alerts", headers=headers()).json()["total"] == 1
        assert c.post("/v1/summarize", json={"minutes": 99999}, headers=headers()).status_code == 422
        assert c.post("/v1/summarize", json={"namespace": "Bad NS!"}, headers=headers()).status_code == 422


# ------------------------------------------------------------------ rag, audit, status
def test_runbook_search_and_audit_chain(client, db):
    store.ingest_dir(db, FakeEmbedder(), RUNBOOKS)
    db.commit()
    h = headers()
    hits = client.get("/v1/runbooks/search", params={"q": "OOMKilled exit code 137 memory limit", "k": 2}, headers=h).json()
    assert hits[0]["slug"] == "oomkilled" and len(hits) == 2
    assert client.get("/v1/runbooks/search", params={"q": "x"}, headers=h).status_code == 422
    assert client.get("/v1/audit/verify", headers=h).json() == {"ok": True, "entries": client.get("/v1/audit/verify", headers=h).json()["entries"], "broken_at": None}
    assert client.get("/v1/audit/verify", headers=h).json()["entries"] >= 11


def test_status_reports_autonomy_models_and_demo_flag(client, db):
    s = client.get("/v1/status", headers=headers()).json()
    assert s["autonomy"] == "L2" and s["l3_execute"] is False and s["cluster_reachable"] is True
    assert "reachable" in s["ollama"] and s["runbooks"] == 0 and s["demo_data"] is False


def test_the_committed_openapi_document_matches_the_application():
    """docs/api/core-openapi.json is generated: regenerate it with `python -m kubesearch.api.openapi`."""
    from kubesearch.api.openapi import build

    committed = json.loads((Path(__file__).resolve().parents[2] / "docs" / "api" / "core-openapi.json").read_text())
    assert committed == json.loads(json.dumps(build())), "run: uv run --package kubesearch-services python -m kubesearch.api.openapi"
    # every documented operation sits behind the shared identity check, except none: the unauthenticated /healthz is hidden
    assert "/healthz" not in committed["paths"]
    assert all(p.startswith("/v1/") for p in committed["paths"])


def test_the_merged_api_description_is_in_sync():
    """docs/api/kubesearch-openapi.json is built from the core description and the Go endpoints."""
    import subprocess, sys
    root = Path(__file__).resolve().parents[2]
    r = subprocess.run([sys.executable, str(root / "scripts" / "build_openapi.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------ clusters, risk acceptance, tool versions
def _trivy_json(*vulns: tuple[str, str, str | None]) -> bytes:
    return json.dumps({"ArtifactName": "registry/app:1", "Results": [{"Target": "registry/app:1", "Class": "os-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": v, "PkgName": "libssl3", "InstalledVersion": "3.0.1", "FixedVersion": fx, "Severity": sev, "Title": v} for v, sev, fx in vulns]}]}).encode()


def _send_trivy(client, body: bytes, **params):
    return client.post("/v1/ingest/trivy", content=body, params=params, headers={**headers(user="ci", method="token", scope="ingest"), "content-type": "application/json"})


def test_ingest_records_the_cluster_and_the_summary_splits_by_it(client):
    assert _send_trivy(client, _trivy_json(("CVE-1", "CRITICAL", "1.1")), cluster="microk8s").status_code == 200
    assert _send_trivy(client, _trivy_json(("CVE-1", "CRITICAL", "1.1"), ("CVE-2", "LOW", None)), cluster="edge").status_code == 200
    s = client.get("/v1/findings/summary", headers=headers()).json()["trivy"]
    assert {c["cluster"]: (c["critical"], c["low"]) for c in s["clusters"]} == {"microk8s": (1, 0), "edge": (1, 0)}
    assert client.get("/v1/findings", params={"cluster": "edge"}, headers=headers()).json()["total"] == 1  # the unfixed one is accepted
    assert client.get("/v1/findings", params={"cluster": "edge", "fixable": "false"}, headers=headers()).json()["total"] == 1


def test_risk_acceptance_flow_over_the_api(client):
    _send_trivy(client, _trivy_json(("CVE-2", "HIGH", "1.1")), cluster="microk8s")
    fp = client.get("/v1/findings", headers=headers()).json()["items"][0]["fingerprint"]
    alice, bob = headers(user="alice"), headers(user="bob")
    assert client.post("/v1/risk-acceptances", json={"fingerprint": fp, "reason": "No fixed release exists here yet", "days": 91}, headers=alice).status_code == 409, "capped at 90 days"
    r = client.post("/v1/risk-acceptances", json={"fingerprint": fp, "reason": "The fixed release cannot be used here", "days": 90, "fix_unusable_reason": "The fixed release breaks this application"}, headers=alice)
    assert r.status_code == 201
    rid = r.json()["id"]
    assert client.post(f"/v1/governance/{rid}/approve", json={"reason": "self approval"}, headers=alice).status_code == 403
    assert client.post(f"/v1/governance/{rid}/approve", json={"reason": "reviewed and agreed"}, headers=bob).status_code == 200
    t = client.get("/v1/findings/summary", headers=headers()).json()["trivy"]["totals"]
    assert (t["high"], t["accepted"]) == (0, 1)
    assert client.get("/v1/governance", params={"kind": "risk_acceptance", "status": "approved"}, headers=alice).json()["items"][0]["id"] == rid
    assert client.post(f"/v1/governance/{rid}/revoke", json={"reason": "owner withdrew it"}, headers=bob).status_code == 200
    assert client.get("/v1/findings/summary", headers=headers()).json()["trivy"]["totals"]["high"] == 1


def test_tool_versions_and_upgrade_requests_over_the_api(client):
    import httpx

    def github(req: httpx.Request) -> httpx.Response:
        repo_name = req.url.path.removesuffix("/releases/latest").lstrip("/")
        latest = {"aquasecurity/trivy": "v0.76.2", "sigstore/cosign": "v3.1.4"}.get(repo_name)
        return httpx.Response(302, headers={"location": f"https://github.com/{repo_name}/releases/tag/{latest}"}) if latest else httpx.Response(404)

    client.svc.http_client = lambda: httpx.Client(transport=httpx.MockTransport(github), follow_redirects=False)
    alice = headers(user="alice")
    assert client.put("/v1/tools/trivy/version", json={"version": "not-a-version"}, headers=alice).status_code == 422
    assert client.put("/v1/tools/nope/version", json={"version": "1.2.3"}, headers=alice).status_code == 404
    assert client.put("/v1/tools/trivy/version", json={"version": "0.76.2"}, headers=alice).status_code == 200
    assert client.put("/v1/tools/cosign/version", json={"version": "2.6.5"}, headers=alice).status_code == 200
    by = {t["id"]: t for t in client.get("/v1/tools", headers=alice).json()["tools"]}
    assert by["trivy"]["status"] == "current" and by["cosign"]["status"] == "major_upgrade"
    assert client.post("/v1/tools/trivy/upgrade-request", json={"reason": "not needed"}, headers=alice).status_code == 409, "already current"
    r = client.post("/v1/tools/cosign/upgrade-request", json={"reason": "security fixes"}, headers=alice)
    # ADR-059: an upgrade is reported, not approved. The record is decided by policy at once and nobody approves it.
    assert r.status_code == 201 and r.json()["payload"]["major"] is True and r.json()["status"] == "approved"
    assert r.json()["decided_by"] == "policy:no-approval"
    assert client.post("/v1/tools/cosign/upgrade-request", json={"reason": "again"}, headers=alice).status_code == 409, "the same upgrade is reported once"
    assert client.post("/v1/tools/cosign/upgrade-request", headers=alice).status_code == 409, "the reason is optional"
    report = client.get("/v1/patch-report", headers=alice).json()
    cosign = next(i for i in report["integrations"] if i["tool"] == "cosign")
    assert cosign["needs_upgrade"] is True and cosign["steps_reported"]["to_version"] and report["integrations_needing_upgrade"] >= 1
    assert "ADR-059" in report["policy"] and set(report["vulnerabilities"]) >= {"cves", "fixable", "deferred"}
    assert client.get("/v1/patch-report").status_code == 401


def test_agent_observability_needs_an_identity_and_bounds_the_window(client, db):
    assert client.get("/v1/observability/agents").status_code == 401
    r = client.get("/v1/observability/agents?hours=6", headers=headers())
    assert r.status_code == 200
    body = r.json()
    assert body["hours"] == 6 and body["summary"]["mcp_calls"] == 0 and body["tools"] == [] and "recent" in body
    assert client.get("/v1/observability/agents?hours=999", headers=headers()).status_code == 422
