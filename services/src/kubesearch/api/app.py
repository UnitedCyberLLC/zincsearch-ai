"""The core HTTP API. It sits behind the Go server, which authenticates callers and signs their identity."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from pydantic_ai.models import Model

from .. import db, repo
from ..agent import assistant, summarize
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


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=2000)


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


def create_app(services: Services | None = None, migrate_on_start: bool = False) -> FastAPI:
    svc = services or Services(get_settings())

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        if migrate_on_start:
            with db.pool().connection() as conn:
                db.migrate(conn)
        yield
        db.close_pool()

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
    @app.get("/v1/status", tags=["status"])
    async def status(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        def counts() -> dict[str, Any]:
            with db.connection() as conn:
                row = conn.execute("SELECT (SELECT count(*) FROM alerts) AS alerts, (SELECT count(*) FROM findings) AS findings, "
                                   "(SELECT count(*) FROM runbooks) AS runbooks, (SELECT count(*) FROM quarantined_chunks) AS quarantined").fetchone()
                demo = conn.execute(repo.DEMO_SQL).fetchone()["n"]  # type: ignore[index]
                return {**row, "demo_data": demo > 0}  # type: ignore[arg-type]

        async def ollama() -> dict[str, Any]:
            try:
                async with httpx.AsyncClient(timeout=3) as c:
                    r = await c.get(svc.settings.ollama_url.rstrip("/") + "/api/tags")
                names = {m["name"] for m in r.json().get("models", [])}
                want = {svc.settings.summarizer_model, svc.settings.fallback_model, svc.settings.embedding_model}
                have = {w for w in want if w in names or f"{w}:latest" in names}
                return {"reachable": True, "models_ready": sorted(have), "models_missing": sorted(want - have)}
            except Exception:  # noqa: BLE001
                return {"reachable": False, "models_ready": [], "models_missing": []}

        c, o = await asyncio.gather(asyncio.to_thread(counts), ollama())
        return {"cluster_name": svc.settings.cluster_name, "model": svc.settings.summarizer_model, "autonomy": svc.settings.autonomy, "l3_execute": svc.settings.l3_execute, "cluster_reachable": bool(svc.kube and svc.kube.reachable()),
                "ollama": o, **c}

    @app.get("/v1/overview", tags=["status"])
    def overview(hours: int = Query(6, ge=1, le=720), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn, conn.transaction():
            return repo.overview(conn, hours)

    @app.get("/v1/alerts", tags=["alerts"])
    def alerts(status: str | None = Query(None, pattern="^(open|acknowledged|resolved|suppressed)$"), severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
               q: str | None = Query(None, max_length=200), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return repo.list_alerts(conn, status, severity, q, limit, offset)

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
    def findings(scanner: str | None = Query(None, pattern="^(trivy|grype|cyclonedx|cosign|k8sgpt)$"), severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
                 status: str | None = Query("open", pattern="^(open|resolved|accepted)$"), target: str | None = Query(None, max_length=300), q: str | None = Query(None, max_length=200),
                 limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), _: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return repo.list_findings(conn, scanner, severity, status, target, q, limit, offset)

    @app.get("/v1/findings/summary", tags=["findings"])
    def findings_summary(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return repo.findings_summary(conn)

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

    @app.post("/v1/ask", tags=["agent"])
    async def ask(body: AskBody, who: Identity = Depends(current_identity)) -> dict[str, Any]:
        deps = assistant.AssistantDeps(settings=svc.settings, zinc=svc.zinc, embedder=svc.embedder, kube=svc.kube, actor="agent:assistant", actor_user=who.user)
        model = svc.model_for(svc.settings.summarizer_model) if svc.model_for else None
        try:
            answer, meta = await assistant.ask(svc.settings, body.question, deps, model)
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
    async def ingest(kind: str, request: Request, target: str | None = Query(None, max_length=300), who: Identity = Depends(current_identity)) -> dict[str, Any]:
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
        except (ValueError, ReportError) as e:  # json errors and unsupported reports are the caller's to fix
            raise HTTPException(422, str(e)[:300])

        def store_it() -> dict[str, Any]:
            with db.connection() as conn, conn.transaction():
                return repo.upsert_report(conn, parsed, who.actor)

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

    @app.get("/v1/audit", tags=["audit"])
    def audit(limit: int = Query(100, ge=1, le=500), _: Identity = Depends(current_identity)) -> list[dict[str, Any]]:
        with db.connection() as conn:
            return repo.list_audit(conn, limit)

    @app.get("/v1/audit/verify", tags=["audit"])
    def audit_verify(_: Identity = Depends(current_identity)) -> dict[str, Any]:
        with db.connection() as conn:
            return db.verify_audit(conn)

    return app
