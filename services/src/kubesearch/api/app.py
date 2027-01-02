"""The core HTTP API. It sits behind the Go server, which authenticates callers and signs their identity."""

from __future__ import annotations

import logging

import asyncio
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from pydantic_ai.models import Model

from .. import db, governance, notify, patch_report as patch_report_mod, repo, tools
from ..agent import alert_summary, assistant, mlflow_tracing, summarize
from ..config import Settings, get_settings
from ..ingest import ReportError, parse_report
from ..kube import Kube
from ..models import ProposalIn
from ..rag import store
from ..rag.embed import Embedder, OllamaEmbedder
from ..security import Identity, current_identity
from ..zinc import Zinc, ZincError, finding_event

MAX_BODY = 64 << 20


class Services:
    """The outside world, created once and replaceable in tests."""

    def __init__(self, settings: Settings, kube: Kube | None = None, zinc: Zinc | None = None,
                 embedder: Embedder | None = None, model_for: Callable[[str], Model] | None = None) -> None:
        self.settings = settings
        self._kube, self._kube_tried = kube, kube is not None
        self.zinc = zinc if zinc is not None else Zinc(settings)
        self.embedder = embedder if embedder is not None else OllamaEmbedder(settings)
        self.model_for = model_for

    @property
    def kube(self) -> Kube | None:
        if not self._kube_tried:
            self._kube_tried = True
            try:
                from ..kube import RealKube

                self._kube = RealKube()
            except Exception:  # noqa: BLE001 - no cluster credentials: read-only features degrade
                self._kube = None
        return self._kube


class StatusBody(BaseModel):
    status: Literal["open", "acknowledged", "resolved", "suppressed"]


class DecisionBody(BaseModel):
    reason: str = Field(default="", max_length=1000)


class Turn(BaseModel):
    role: Literal["user", "assistant"]
    text: str = Field(max_length=1500)


class RiskAcceptanceBody(BaseModel):
    fingerprint: str = Field(min_length=8, max_length=64)
    reason: str = Field(min_length=1, max_length=2000)
    days: int = Field(ge=1, le=365)  # the real cap is risk_acceptance_max_days, enforced in governance
    fix_unusable_reason: str | None = Field(default=None, max_length=2000)


class BulkRiskAcceptanceBody(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)
    days: int = Field(ge=1, le=365)
    cluster: str | None = Field(default=None, max_length=100)
    components: list[str] | None = Field(default=None, max_length=200)  # needed to include findings that have a fix
    fix_unusable_reason: str | None = Field(default=None, max_length=2000)


class RetireBody(BaseModel):
    target: str = Field(min_length=1, max_length=500)
    reason: str = Field(min_length=1, max_length=1000)
    cluster: str | None = Field(default=None, max_length=100)


class EnrichmentItem(BaseModel):
    vuln_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=40)
    kev: bool = False
    kev_added: date | None = None
    automatable: Literal["yes", "no"] | None = None
    technical_impact: Literal["partial", "total"] | None = None
    source: str = Field(default="", max_length=200)

    @field_validator("kev_added")
    @classmethod
    def _plausible_kev_date(cls, v: date | None) -> date | None:
        if v is not None and not (date(2021, 11, 3) <= v <= date.today()):  # the KEV catalog began on 2021-11-03
            raise ValueError("kev_added must be between 2021-11-03 and today")
        return v


class EnrichmentBody(BaseModel):
    items: list[EnrichmentItem] = Field(max_length=5000)


class ExposureBody(BaseModel):
    target: str = Field(min_length=1, max_length=500)
    exposure: Literal["public", "internal"]
    reason: str = Field(default="", max_length=1000)
    cluster: str | None = Field(default=None, max_length=100)


class VersionBody(BaseModel):
    version: str = Field(min_length=1, max_length=40)


class ReasonBody(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


class OptionalReasonBody(BaseModel):
    reason: str = Field("", max_length=1000)


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    history: list[Turn] = Field(default_factory=list, max_length=8)
    distro: Literal["auto", "kubernetes", "microk8s", "kind", "minikube", "docker-desktop", "k3s"] = "auto"
    model: str | None = Field(default=None, max_length=100)


class HeartbeatBody(BaseModel):
    name: str = Field(min_length=1, max_length=63, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    kind: str = Field(default="kubesearch-agent", max_length=40, pattern=r"^[A-Za-z0-9._-]+$")
    version: str | None = Field(default=None, max_length=40)
    node: str | None = Field(default=None, max_length=253)
    cluster: str | None = Field(default=None, max_length=100)
    pods: int = Field(default=0, ge=0, le=100000)
    lines_total: int = Field(default=0, ge=0)
    errors_total: int = Field(default=0, ge=0)


class SummarizeBody(BaseModel):
    minutes: int = Field(default=15, ge=1, le=1440)
    namespace: str | None = Field(default=None, max_length=63, pattern=r"^[a-z0-9-]*$")
    query: str | None = Field(default=None, max_length=500)


def _http(e: Exception) -> HTTPException:
    if isinstance(e, repo.NotFound):
        return HTTPException(404, str(e))
    if isinstance(e, repo.Forbidden):
        return HTTPException(403, str(e))
    if isinstance(e, repo.Conflict):
        return HTTPException(409, str(e))
    return HTTPException(500, "internal error")


log = logging.getLogger(__name__)

def create_app(services: Services | None = None, migrate_on_start: bool = False) -> FastAPI:
    svc = services or Services(get_settings())

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        mlflow_tracing.configure_mlflow_tracing(svc.settings.mlflow_tracking_uri, svc.settings.mlflow_experiment_id)
        if migrate_on_start:
            with db.pool().connection() as conn:
                db.migrate(conn)
        task = asyncio.create_task(_deliver_loop()) if any(notify.configured(svc.settings).values()) else None
        yield
        if task:
            task.cancel()
        mlflow_tracing.flush()
        db.close_pool()

    async def _deliver_loop() -> None:  # pragma: no cover - timing loop; run_due is tested directly
        while True:
            try:
                def once() -> None:
                    with db.connection() as conn:
                        notify.run_due(conn, svc.settings)
                await asyncio.to_thread(once)
            except Exception:  # noqa: BLE001 - delivery problems must not take the API down
                pass
            await asyncio.sleep(15)

    app = FastAPI(title="KubeSearch AI core", version="0.1.0", docs_url=None, redoc_url=None, openapi_url="/v1/openapi.json", lifespan=lifespan)
    app.state.services = svc

    # current_identity reads settings through this dependency, so the app's own settings apply.
    app.dependency_overrides[get_settings] = lambda: svc.settings

    # ------------------------------------------------------------------ unauthenticated liveness
    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        try:
            with db.connection() as conn:
                conn.execute("SELECT 1")
            return JSONResponse({"status": "ok"})
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "database unavailable"}, status_code=503)

    # ------------------------------------------------------------------ everything below needs a signed identity
    tags_cache: dict[str, Any] = {"at": 0.0, "names": None}

    async def _ollama_tags() -> set[str] | None:
        """Names Ollama reports (local and cloud models), cached for 30 s. None when Ollama cannot be reached."""
        if time.monotonic() - tags_cache["at"] < 30:
            return tags_cache["names"]
        try:
            async with httpx.AsyncClient(timeout=3) as c:
                r = await c.get(svc.settings.ollama_url.rstrip("/") + "/api/tags")
            names: set[str] | None = {m["name"] for m in r.json().get("models", [])}
        except Exception:  # noqa: BLE001
            names = None
        tags_cache.update(at=time.monotonic(), names=names)
        return names

    async def _installed_models() -> set[str]:
        return await _ollama_tags() or set()

    @app.get("/v1/status", tags=["status"])
    async def status(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        def counts() -> dict[str, Any]:
            with db.connection() as conn:
                row = conn.execute("SELECT (SELECT count(*) FROM alerts) AS alerts, (SELECT count(*) FROM findings) AS findings, "
                                   "(SELECT count(*) FROM runbooks) AS runbooks, (SELECT count(*) FROM quarantined_chunks) AS quarantined").fetchone()
                demo = conn.execute(repo.DEMO_SQL).fetchone()["n"]  # type: ignore[index]
                return {**row, "demo_data": demo > 0}  # type: ignore[arg-type]

        async def ollama() -> dict[str, Any]:
            names = await _ollama_tags()
            if names is None:
                return {"reachable": False, "models_ready": [], "models_missing": []}
            want = {svc.settings.summarizer_model, svc.settings.fallback_model, svc.settings.embedding_model}
            have = {w for w in want if w in names or f"{w}:latest" in names}
            return {"reachable": True, "models_ready": sorted(have), "models_missing": sorted(want - have)}

        c, o = await asyncio.gather(asyncio.to_thread(counts), ollama())
        return {"cluster_name": svc.settings.cluster_name, "model": svc.settings.summarizer_model, "autonomy": svc.settings.autonomy, "l3_execute": svc.settings.l3_execute, "cluster_reachable": bool(svc.kube and svc.kube.reachable()),
                "ollama": o, "ask_models": sorted((svc.settings.ask_models_static() | await _installed_models()) - {svc.settings.embedding_model}), "ask_default": svc.settings.ask_model or svc.settings.summarizer_model, **c}

    @app.get("/v1/overview", tags=["status"])
    def overview(hours: int = Query(6, ge=1, le=720), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        try:
            running = {w["image"] for w in svc.kube.workload_images()} if svc.kube is not None and hasattr(svc.kube, "workload_images") else set()
        except Exception:  # noqa: BLE001 - the Overview still loads; without the list every image on record is counted
            log.warning("overview: could not list running pods", exc_info=True)
            running = set()
        with db.connection() as conn, conn.transaction():
            return repo.overview(conn, hours, running)

    @app.get("/v1/alerts", tags=["alerts"])
    def alerts(status: str | None = Query(None, pattern="^(open|acknowledged|resolved|suppressed)$"), severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
               q: str | None = Query(None, max_length=200), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return repo.list_alerts(conn, status, severity, q, limit, offset)

    @app.post("/v1/alerts/summary", tags=["alerts"])
    async def alerts_summary(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Exact counts for the open alerts, plus a written summary from the alert summary agent when a model can produce one."""
        r = await alert_summary.summarize_alerts(svc.settings, svc.embedder, svc.model_for)
        return {"stats": r.stats, "summary": r.summary.model_dump(mode="json") if r.summary else None, "alerts_shown": r.alerts_shown,
                "model": r.model, "error": r.error}

    @app.get("/v1/alerts/{alert_id}", tags=["alerts"])
    def alert(alert_id: int, _: Identity = Depends(current_identity)) -> dict[str, Any]:
        try:
            with db.connection() as conn:
                return repo.get_alert(conn, alert_id)
        except repo.NotFound as e:
            raise _http(e)

    @app.post("/v1/alerts/{alert_id}/status", tags=["alerts"])
    def alert_status(alert_id: int, body: StatusBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        try:
            with db.connection() as conn, conn.transaction():
                return repo.set_alert_status(conn, alert_id, body.status, who.actor)
        except repo.NotFound as e:
            raise _http(e)

    @app.get("/v1/findings", tags=["findings"])
    def findings(scanner: str | None = Query(None, pattern="^(trivy|grype|cyclonedx|cosign|k8sgpt|radar|owasp-cve-lite|drift)$"), severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
                 status: str | None = Query("open", pattern="^(open|resolved|accepted)$"), target: str | None = Query(None, max_length=300), q: str | None = Query(None, max_length=200),
                 limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), cluster: str | None = Query(None, max_length=100),
                 fixable: bool | None = Query(None), kind: str | None = Query(None, pattern="^(vulnerability|misconfiguration|signature|sbom|analysis|drift)$"),
                 deferred: bool | None = Query(None), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn, conn.transaction():
            governance._expire(conn)
            return repo.list_findings(conn, scanner, severity, status, target, q, limit, offset, cluster, fixable, kind, deferred)

    @app.get("/v1/findings/summary", tags=["findings"])
    def findings_summary(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn, conn.transaction():
            governance._expire(conn)
            return repo.findings_summary(conn)

    @app.get("/v1/security/overview", tags=["security"])
    def security_overview(cluster: str | None = Query(None, max_length=100), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Open vulnerabilities by CISA BOD 26-04 remediation timeline (exposure, KEV, automation, technical impact), not by severity or count."""
        with db.connection() as conn, conn.transaction():
            return repo.security_overview(conn, cluster)

    @app.post("/v1/risk/pending", tags=["security"])
    def risk_pending(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """CVE ids the enrichment job should look up: open and never fetched or older than a day, plus past ones to check against the KEV."""
        with db.connection() as conn:
            return {"cves": repo.pending_cves(conn), "history": repo.history_cves(conn)}

    @app.post("/v1/risk/enrichment", tags=["security"])
    def risk_enrichment(body: EnrichmentBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Store KEV status and CISA Vulnrichment values (automatable, technical impact) fetched by the host-side job."""
        with db.connection() as conn, conn.transaction():
            # Route-level permission is ingest; may_approve() only looks at the token scope, so never use it to allow a KEV removal here.
            out = repo.upsert_enrichment(conn, [i.model_dump() for i in body.items], who.actor, may_downgrade=False)
        return {**out, "by": who.actor}

    @app.put("/v1/security/exposure", tags=["security"])
    def security_exposure(body: ExposureBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Declare an image public or internal. Public needs a reason and a credential that may approve; internal is the default."""
        if not who.may_approve():
            raise HTTPException(403, "declaring exposure needs a credential that may approve")
        if body.exposure == "public" and not body.reason.strip():
            raise HTTPException(422, "a reason is required to mark a target public")
        return _gov(lambda c: repo.set_exposure(c, body.target, body.cluster or svc.settings.cluster_name, body.exposure, body.reason.strip(), who.actor))

    @app.get("/v1/security/trend", tags=["security"])
    def security_trend(days: int = Query(30, ge=1, le=365), cluster: str | None = Query(None, max_length=100), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Per day: findings open in each BOD 26-04 band and how many were past due, for one cluster (default: the configured cluster)."""
        with db.connection() as conn, conn.transaction():
            return repo.security_trend(conn, days, cluster)

    @app.get("/v1/findings/trend", tags=["findings"])
    def findings_trend(days: int = Query(30, ge=1, le=365), cluster: str | None = Query(None, max_length=100), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Open Trivy vulnerabilities per day and severity for one cluster (default: the configured cluster)."""
        with db.connection() as conn, conn.transaction():
            return repo.vulnerability_trend(conn, days, cluster)

    @app.get("/v1/inventory", tags=["inventory"])
    def inventory(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Container images from scans and the running cluster: placement, open findings, signature, SBOM and update notes."""
        try:
            running = svc.kube.workload_images() if svc.kube is not None and hasattr(svc.kube, "workload_images") else []
        except Exception:  # noqa: BLE001 - an unreachable cluster must not break the page
            log.warning("inventory: could not list running pods", exc_info=True)
            running = []
        with db.connection() as conn, conn.transaction():
            return repo.inventory(conn, running)

    @app.post("/v1/inventory/retire", tags=["inventory"])
    def inventory_retire(body: RetireBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Close the open Trivy findings of an image that no longer runs. Needs a credential that may approve, and a reason."""
        return _gov(lambda c: governance.retire_target(c, body.target, body.reason, who, body.cluster, svc.settings.cluster_name))

    @app.get("/v1/approvals", tags=["approvals"])
    def approvals(status: str | None = Query(None, pattern="^(pending|approved|rejected|expired|executed|failed)$"), limit: int = Query(100, ge=1, le=500), _: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        with db.connection() as conn, conn.transaction():
            return repo.list_approvals(conn, status, limit)

    @app.get("/v1/approvals/{approval_id}", tags=["approvals"])
    def approval(approval_id: int, _: Identity = Depends(current_identity)) -> dict[str, Any]:
        try:
            with db.connection() as conn, conn.transaction():
                return repo.get_approval(conn, approval_id)
        except repo.NotFound as e:
            raise _http(e)

    @app.post("/v1/approvals", status_code=201, tags=["approvals"])
    def propose(body: ProposalIn, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """A person proposes an action. It is recorded as pending and decided by someone else."""
        try:
            with db.connection() as conn, conn.transaction():
                return repo.create_approval(conn, body, who.actor, svc.settings, svc.kube, source="user", created_by_user=who.user)
        except (repo.Conflict, repo.NotFound) as e:
            raise _http(e)

    def _decide(approval_id: int, approve: bool, body: DecisionBody, who: Identity) -> dict[str, Any]:
        try:
            with db.connection() as conn, conn.transaction():
                return repo.decide(conn, approval_id, approve, who, body.reason, svc.settings, svc.kube)
        except (repo.NotFound, repo.Forbidden, repo.Conflict) as e:
            raise _http(e)

    @app.post("/v1/approvals/{approval_id}/approve", tags=["approvals"])
    def approve(approval_id: int, body: DecisionBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        return _decide(approval_id, True, body, who)

    @app.post("/v1/approvals/{approval_id}/reject", tags=["approvals"])
    def reject(approval_id: int, body: DecisionBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        return _decide(approval_id, False, body, who)

    # ---------------------------------------------------------------- risk acceptance and tool upgrades
    def _gov(fn: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
        try:
            with db.connection() as conn, conn.transaction():
                return fn(conn)
        except (repo.NotFound, repo.Forbidden, repo.Conflict) as e:
            raise _http(e)

    @app.get("/v1/governance", tags=["governance"])
    def governance_list(kind: str | None = Query(None, pattern="^(risk_acceptance|tool_upgrade)$"),
                        status: str | None = Query(None, pattern="^(pending|approved|rejected|expired|revoked)$"), limit: int = Query(100, ge=1, le=500),
                        _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn, conn.transaction():
            return {"items": governance.list_requests(conn, kind, status, limit), "max_days": svc.settings.risk_acceptance_max_days,
                    "allow_self_approval": svc.settings.allow_self_approval}

    @app.post("/v1/risk-acceptances", status_code=201, tags=["governance"])
    def risk_acceptance_request(body: RiskAcceptanceBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """A person asks to accept the risk of one open finding for a limited time. Someone else decides."""
        return _gov(lambda c: governance.request_risk_acceptance(c, body.fingerprint, body.reason, body.days, body.fix_unusable_reason, who, svc.settings))

    @app.post("/v1/risk-acceptances/bulk", status_code=201, tags=["governance"])
    def risk_acceptance_bulk(body: BulkRiskAcceptanceBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Ask to accept every open Trivy finding that has no fix, grouped by cluster and package. Someone else decides each group."""
        return _gov(lambda c: governance.request_bulk_risk_acceptance(
            c, body.reason, body.days, who, svc.settings, body.cluster, body.components, body.fix_unusable_reason))

    @app.post("/v1/governance/{request_id}/approve", tags=["governance"])
    def governance_approve(request_id: int, body: DecisionBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        return _gov(lambda c: governance.decide(c, request_id, True, who, body.reason, svc.settings.allow_self_approval))

    @app.post("/v1/governance/{request_id}/reject", tags=["governance"])
    def governance_reject(request_id: int, body: DecisionBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        return _gov(lambda c: governance.decide(c, request_id, False, who, body.reason, svc.settings.allow_self_approval))

    @app.post("/v1/governance/{request_id}/revoke", tags=["governance"])
    def governance_revoke(request_id: int, body: ReasonBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        return _gov(lambda c: governance.revoke(c, request_id, who, body.reason))

    def _http_client() -> httpx.Client:
        return svc.http_client() if getattr(svc, "http_client", None) else httpx.Client(follow_redirects=False)

    @app.get("/v1/tools", tags=["tools"])
    async def tools_list(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Each tool's version in use, the newest release, and whether an upgrade is due. The newest release is cached for a day."""
        def run() -> list[dict[str, Any]]:
            with _http_client() as client, db.connection() as conn, conn.transaction():
                tools.record_detected(conn, svc.settings, client, svc.kube)
                on = tools.enabled_tools(svc.settings)
                tools.check_latest(conn, client, only=on)
                return tools.list_tools(conn, on)
        return {"tools": await asyncio.to_thread(run)}

    @app.post("/v1/tools/check", tags=["tools"])
    async def tools_check(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Look up the newest releases now instead of waiting for the daily refresh."""
        def run() -> list[dict[str, Any]]:
            with _http_client() as client, db.connection() as conn, conn.transaction():
                tools.record_detected(conn, svc.settings, client, svc.kube)
                on = tools.enabled_tools(svc.settings)
                tools.check_latest(conn, client, force=True, only=on)
                return tools.list_tools(conn, on)
        return {"tools": await asyncio.to_thread(run)}

    @app.put("/v1/tools/{tool}/version", tags=["tools"])
    def tool_version(tool: str, body: VersionBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Record the version of a tool that runs outside the cluster (Trivy, cosign, ...), as reported by whoever runs it."""
        if tool not in tools.TOOLS:
            raise HTTPException(404, f"unknown tool {tool!r}")
        if tools.parse_version(body.version) is None:
            raise HTTPException(422, "version must look like 1.2.3")
        with db.connection() as conn, conn.transaction():
            tools.set_reported_version(conn, tool, body.version)
            db.audit(conn, who.actor, "tool.version", "tool", tool, {"version": body.version})
        return {"tool": tool, "version": body.version}

    @app.post("/v1/tools/{tool}/upgrade-request", status_code=201, tags=["tools"])
    def tool_upgrade_request(tool: str, body: OptionalReasonBody | None = None, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Report an upgrade (ADR-059): the record holds the steps and is already decided by policy, so nobody approves it. Nothing is run."""
        def make(conn: Any) -> dict[str, Any]:
            row = next((t for t in tools.list_tools(conn) if t["id"] == tool), None)
            if row is None:
                raise repo.NotFound(f"tool {tool}")
            if row["status"] not in ("update", "major_upgrade"):
                raise repo.Conflict(f"{tool} does not need an upgrade (status: {row['status']})")
            return governance.request_tool_upgrade(conn, tool, tools.upgrade_payload(row), body.reason if body else "", who, svc.settings)
        return _gov(make)

    @app.get("/v1/patch-report", tags=["tools"])
    def patch_report(days: int = Query(7, ge=1, le=90), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        """What was fixed, what can be fixed and which integrations need an upgrade. Replaces the approval queue (ADR-059)."""
        with db.connection() as conn, conn.transaction():
            return patch_report_mod.build(conn, days)

    @app.post("/v1/ask", tags=["agent"])
    async def ask(body: AskBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        if body.model and not svc.settings.ask_model_allowed(body.model, await _installed_models()):
            raise HTTPException(422, "model is not allowed; see KUBESEARCH_ASK_ALLOWED_MODELS")
        settings = svc.settings if body.distro == "auto" else svc.settings.model_copy(update={"distro": body.distro})
        if body.model:
            settings = settings.model_copy(update={"ask_model": body.model})
        deps = assistant.AssistantDeps(settings=settings, zinc=svc.zinc, embedder=svc.embedder, kube=svc.kube, actor="agent:assistant", actor_user=who.user)
        name = body.model or svc.settings.ask_model or svc.settings.summarizer_model
        model = svc.model_for(name) if svc.model_for else None
        try:
            answer, meta = await assistant.ask(settings, body.question, deps, model, [t.model_dump() for t in body.history])
        except Exception as e:  # noqa: BLE001 - the caller needs a clear failure, not a stack trace
            raise HTTPException(502, f"the assistant could not produce a validated answer ({type(e).__name__})")
        return {"answer": answer.model_dump(), **meta}

    @app.post("/v1/summarize", tags=["agent"])
    async def summarize_now(body: SummarizeBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        end = datetime.now(timezone.utc)
        try:
            r = await summarize.summarize_window(svc.settings, svc.zinc, svc.embedder, end - timedelta(minutes=body.minutes), end, body.namespace, body.query,
                                                 actor=f"agent:log-summarizer", model_for=svc.model_for)
        except (RuntimeError, ZincError) as e:
            raise HTTPException(502, str(e))
        return {"summary": r.summary.model_dump(mode="json"), "model": r.model, "documents": r.documents, "clusters": r.clusters,
                "redactions": r.redactions, "alert_id": r.alert_id, "summary_id": r.summary_id}

    @app.post("/v1/ingest/{kind}", tags=["ingest"])
    async def ingest(kind: str, request: Request, target: str | None = Query(None, max_length=300), cluster: str | None = Query(None, max_length=100),
                     who: Identity = Depends(current_identity)) -> dict[str, Any]:
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_BODY:
            raise HTTPException(413, "report too large")
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise HTTPException(413, "report too large")
        try:
            import json

            report = json.loads(raw)
            parsed = parse_report(kind, report, target)
            parsed.cluster = cluster or svc.settings.cluster_name  # one report is one cluster's picture
        except (ValueError, ReportError) as e:  # json errors and unsupported reports are the caller's to fix
            raise HTTPException(422, str(e)[:300])

        def store_it() -> dict[str, Any]:
            with db.connection() as conn, conn.transaction():
                stored = repo.upsert_report(conn, parsed, who.actor)
                governance.sync_no_fix_acceptances(conn)
                return stored

        result = await asyncio.to_thread(store_it)
        result["zinc_indexed"], result["zinc_error"] = None, None
        if svc.settings.zinc_ingest_token.get_secret_value():
            events = [finding_event({**f.model_dump(), "fingerprint": f.fingerprint, "last_seen": datetime.now(timezone.utc)}) for f in parsed.findings]
            try:
                result["zinc_indexed"] = await asyncio.to_thread(svc.zinc.index_events, events)
            except (ZincError, httpx.HTTPError) as e:  # searchable copy is best-effort; the report is already stored
                result["zinc_error"] = type(e).__name__
        return result

    @app.get("/v1/runbooks/search", tags=["rag"])
    async def runbook_search(q: str = Query(min_length=2, max_length=500), k: int = Query(4, ge=1, le=10), _: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            with db.connection() as conn:
                return store.search_runbooks(conn, svc.embedder, q, k)

        try:
            return await asyncio.to_thread(run)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"runbook search unavailable ({type(e).__name__})")

    # ------------------------------------------------------------------ integrations, notifications, agents
    @app.get("/v1/integrations", tags=["integrations"])
    def integrations(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        """Which alert channels are configured (never their secrets) and how their deliveries are going."""
        on = notify.configured(svc.settings)
        with db.connection() as conn:
            st = notify.stats(conn)
            # What the scanner cards report: open findings, and for Trivy only this cluster's (a vulnerability counted once per image and package).
            scanners = {r["scanner"]: r["n"] for r in conn.execute("SELECT scanner, count(*) AS n FROM findings WHERE status='open' GROUP BY 1")}
            scanners["trivy"] = repo.trivy_by_cluster(conn, only=svc.settings.cluster_name)["totals"]["total"]
        host = lambda u: (u.split("://", 1)[-1].split("/", 1)[0] if u else None)  # noqa: E731
        where = {"keep": host(svc.settings.keep_url), "webhook": host(svc.settings.webhook_url), "email": svc.settings.smtp_host or None,
                 "pagerduty": host(svc.settings.pagerduty_url)}
        return {
            "min_severity": svc.settings.notify_min_severity,
            "rate_per_minute": svc.settings.notify_rate_per_minute,
            "channels": {c: {"configured": on[c], **({"host": where[c]} if c in where and on[c] else {}), **st[c]} for c in notify.CHANNELS},
            "scanners": scanners,
            "cluster": svc.settings.cluster_name,
        }

    @app.post("/v1/integrations/{kind}/test", tags=["integrations"])
    async def integration_test(kind: Literal["mattermost", "keep", "slack", "webhook", "pagerduty", "email"], who: Identity = Depends(current_identity)) -> dict[str, Any]:
        if not notify.configured(svc.settings)[kind]:
            raise HTTPException(409, f"{kind} is not configured")
        payload = {"event": "test", "alert_id": None, "title": "KubeSearch AI test notification", "severity": "info", "status": "open", "namespace": None,
                   "workload": None, "fingerprint": "kubesearch-ai:test", "source": "manual", "summary": f"Sent by {who.user} from the console."}
        error: str | None = None
        try:
            await asyncio.to_thread(notify.deliver, svc.settings, kind, payload)
        except notify.NotifyError as e:
            error = str(e)
        with db.connection() as conn, conn.transaction():  # a test is recorded like any delivery, so the page shows it
            conn.execute(
                "INSERT INTO notifications (alert_id, channel, event, dedupe_key, payload, status, attempts, last_error, sent_at) "
                "VALUES (NULL,%s,'test','test',%s,%s,1,%s,CASE WHEN %s THEN now() END)",
                (kind, db.jsonb({k: payload[k] for k in ("title", "severity")}), "failed" if error else "sent", error, error is None),
            )
            db.audit(conn, who.actor, "integration.test", "integration", kind, {"ok": error is None})
        if error:
            raise HTTPException(502, error)
        return {"sent": True}

    @app.get("/v1/notifications", tags=["integrations"])
    def notifications(limit: int = Query(50, ge=1, le=200), _: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        with db.connection() as conn:
            return notify.list_recent(conn, limit)

    @app.get("/v1/observability/agents", tags=["agents"])
    def agent_observability(hours: int = Query(24, ge=1, le=168), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return repo.agent_observability(conn, hours)

    @app.get("/v1/agents", tags=["agents"])
    def agents(_: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        with db.connection() as conn:
            return conn.execute("SELECT name, kind, version, node, cluster, pods, lines_total, errors_total, started_at, last_seen FROM agents ORDER BY last_seen DESC LIMIT 200").fetchall()

    @app.post("/v1/agents/heartbeat", tags=["agents"])
    def heartbeat(body: HeartbeatBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn, conn.transaction():
            conn.execute(
                """INSERT INTO agents (name, kind, version, node, cluster, pods, lines_total, errors_total, registered_by)
                   VALUES (%(name)s,%(kind)s,%(version)s,%(node)s,%(cluster)s,%(pods)s,%(lines_total)s,%(errors_total)s,%(by)s)
                   ON CONFLICT (name) DO UPDATE SET kind=EXCLUDED.kind, version=EXCLUDED.version, node=EXCLUDED.node, cluster=EXCLUDED.cluster,
                       pods=EXCLUDED.pods, lines_total=EXCLUDED.lines_total, errors_total=EXCLUDED.errors_total, last_seen=now()""",
                {**body.model_dump(), "by": who.actor},
            )
        return {"ok": True}

    @app.get("/v1/audit", tags=["audit"])
    def audit(limit: int = Query(100, ge=1, le=500), _: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        with db.connection() as conn:
            return repo.list_audit(conn, limit)

    @app.get("/v1/audit/verify", tags=["audit"])
    def audit_verify(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return db.verify_audit(conn)

    return app
