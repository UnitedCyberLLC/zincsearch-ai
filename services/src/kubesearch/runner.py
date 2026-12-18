"""The scheduled work: k8sgpt analysis, runbook loading and periodic log summarization.

`kubesearch-agent run` loops; `kubesearch-agent once` does one pass (cron, tests, a first look).
Autonomy levels (ADR-010): L0 only observes (k8sgpt findings in, no model calls); L1 and above also summarize.
Nothing here acts on the cluster: proposals come from the assistant and wait for a person.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import alert_hygiene, db, repo, stewardship
from .agent import mlflow_tracing, summarize
from .api.app import Services
from .config import Settings, get_settings
from .ingest import ReportError, parse_report
from .rag import store

log = logging.getLogger("kubesearch.agent")

# k8sgpt walks every default analyzer over the whole cluster. On this node (1 CPU limit) it ran past 180 s, so the pass
# reported "k8sgpt did not run (TimeoutExpired)" and its findings went stale. Raise it with KUBESEARCH_K8SGPT_TIMEOUT_S.
K8SGPT_TIMEOUT_S = int(os.getenv("KUBESEARCH_K8SGPT_TIMEOUT_S", "300"))
HEARTBEAT_INTERVAL_S = 60


def _note_skip(result: dict[str, Any]) -> dict[str, Any]:
    """Keep a record of a k8sgpt run that produced nothing, so Agent & MCP Observability can show it. Never raises."""
    try:
        with db.connection() as conn, conn.transaction():
            db.audit(conn, "agent:k8sgpt", "k8sgpt.skipped", "cluster", "k8s", {"reason": str(result.get("skipped", ""))[:200]})
    except Exception:  # noqa: BLE001 - bookkeeping must not break the pass
        log.warning("could not record the k8sgpt skip")
    return result


def run_k8sgpt(settings: Settings, binary: str | None = None, runner: Any = subprocess.run) -> dict[str, Any]:
    """Run `k8sgpt analyze` (no AI backend, nothing explained) and store what it finds."""
    result = _run_k8sgpt(settings, binary, runner)
    return _note_skip(result) if "skipped" in result and "not installed" not in str(result["skipped"]) else result


def _run_k8sgpt(settings: Settings, binary: str | None, runner: Any) -> dict[str, Any]:
    exe = binary or shutil.which("k8sgpt")
    if not exe:
        return {"skipped": "k8sgpt is not installed"}
    try:
        # --explain is deliberately absent: k8sgpt would otherwise send cluster details to an AI provider.
        proc = runner([exe, "analyze", "--output", "json", "--no-cache"], capture_output=True, text=True, timeout=K8SGPT_TIMEOUT_S, check=False)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"skipped": f"k8sgpt did not run ({type(e).__name__})"}
    if proc.returncode != 0:
        return {"skipped": f"k8sgpt exited {proc.returncode}"}
    try:
        parsed = parse_report("k8sgpt", json.loads(proc.stdout), "k8s:cluster")
    except (ValueError, ReportError) as e:
        return {"skipped": f"unusable k8sgpt output: {str(e)[:120]}"}
    with db.connection() as conn, conn.transaction():
        stored = repo.upsert_report(conn, parsed, "agent:k8sgpt")
        # A k8sgpt run is a snapshot of the whole cluster: what it no longer reports is fixed, whatever target it was filed under.
        # An empty report counts only when k8sgpt says so itself ("problems": 0); a report with no results and no count could be a
        # partial or failed run, and must not close everything.
        said_clean = parsed.meta.get("problems") == 0
        closed = repo.close_unseen(conn, "k8sgpt", "agent:k8sgpt", "ingest", parsed.cluster or settings.cluster_name) if (parsed.findings or said_clean) else 0
        return {**stored, "closed": closed, "problems": parsed.meta.get("problems")}


def load_runbooks(svc: Services, directory: Path) -> dict[str, Any]:
    if not directory.is_dir():
        return {"skipped": f"no runbook directory at {directory}"}
    try:
        with db.connection() as conn:
            results = store.ingest_dir(conn, svc.embedder, directory, "agent:runbooks")
    except Exception as e:  # noqa: BLE001 - Ollama may be down; try again next pass
        return {"skipped": f"runbooks not loaded ({type(e).__name__})"}
    return {"runbooks": len(results), "changed": sum(1 for r in results if r["status"] != "unchanged")}


def tidy_alerts() -> dict[str, Any]:
    """Fold duplicate agent alerts and resolve the ones not seen for two days. A failure here never stops the pass."""
    try:
        with db.connection() as conn, conn.transaction():
            return alert_hygiene.tidy(conn)
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail a pass
        return {"skipped": f"alert housekeeping failed ({type(e).__name__})"}


def steward(svc: Services) -> dict[str, Any]:
    """Retire findings of images that no longer run, and reopen accepted vulnerabilities that have a fix (ADR-059). A failure here
    never stops the pass, and a cluster that cannot be read retires nothing."""
    try:
        pods = svc.kube.workload_images() if svc.kube is not None and hasattr(svc.kube, "workload_images") else []
        # The spec's references only. A digest read from a pod's imageID is not used: it can be an index digest where a scan reports
        # a platform digest, and treating that mismatch as "stale" would hide a running image's findings. A tag-form pod therefore
        # keeps every scan of its repository, and only a digest-pinned pod can prove an old digest is gone.
        running = {w["image"] for w in pods}
    except Exception as e:  # noqa: BLE001 - no permission to list pods: retire nothing
        log.warning("steward: could not list running pods (%s)", type(e).__name__)
        running = set()
    try:
        with db.connection() as conn, conn.transaction():
            return stewardship.run(conn, running, svc.settings.cluster_name)
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail a pass
        return {"skipped": f"steward failed ({type(e).__name__})"}


async def summarize_recent(svc: Services, minutes: int) -> dict[str, Any]:
    if svc.settings.autonomy == "L0":
        return {"skipped": "autonomy L0 observes only"}
    end = datetime.now(timezone.utc)
    try:
        r = await summarize.summarize_window(svc.settings, svc.zinc, svc.embedder, end - timedelta(minutes=minutes), end, model_for=svc.model_for)
    except Exception as e:  # noqa: BLE001 - a bad window must not stop the loop
        return {"skipped": f"summarization failed ({type(e).__name__})"}
    return {"severity": r.summary.severity, "documents": r.documents, "alert_id": r.alert_id}


def record_heartbeat(settings: Settings, summary_res: dict[str, Any] | None = None) -> None:
    import socket

    node = os.environ.get("KUBESEARCH_NODE") or socket.gethostname()
    name = (os.environ.get("KUBESEARCH_AGENT_NAME") or f"kubesearch-agent-{node}")[:63]
    docs = int((summary_res or {}).get("documents") or 0)
    try:
        with db.connection() as conn, conn.transaction():
            conn.execute(
                """INSERT INTO agents (name, kind, version, node, cluster, pods, lines_total, errors_total, registered_by)
                   VALUES (%(name)s, 'kubesearch-agent', '0.1.0', %(node)s, %(cluster)s, 0, %(lines)s, 0, 'agent:runner')
                   ON CONFLICT (name) DO UPDATE SET version=EXCLUDED.version, node=EXCLUDED.node, cluster=EXCLUDED.cluster,
                       lines_total=agents.lines_total + EXCLUDED.lines_total, last_seen=now()""",
                {"name": name, "node": node, "cluster": settings.cluster_name, "lines": docs},
            )
    except Exception:  # noqa: BLE001 - heartbeat recording must never fail a pass
        pass


async def _heartbeat_loop(settings: Settings, interval_s: int = HEARTBEAT_INTERVAL_S) -> None:
    """Keep last_seen fresh between long summarization passes so the console reflects liveness accurately."""
    while True:
        await asyncio.to_thread(record_heartbeat, settings)
        await asyncio.sleep(interval_s)


async def once(svc: Services, runbook_dir: Path, minutes: int = 15) -> dict[str, Any]:
    runbooks = await asyncio.to_thread(load_runbooks, svc, runbook_dir)
    k8sgpt = await asyncio.to_thread(run_k8sgpt, svc.settings)
    summary = await summarize_recent(svc, minutes)
    await asyncio.to_thread(record_heartbeat, svc.settings, summary)
    hygiene = await asyncio.to_thread(tidy_alerts)
    stewardship_result = await asyncio.to_thread(steward, svc)
    return {
        "runbooks": runbooks,
        "k8sgpt": k8sgpt,
        "summary": summary,
        "hygiene": hygiene,
        "steward": stewardship_result,
    }


async def run_forever(svc: Services, runbook_dir: Path, every_s: int = 900) -> None:  # pragma: no cover - long-running loop
    hb = asyncio.create_task(_heartbeat_loop(svc.settings))
    try:
        while True:
            try:
                result = await once(svc, runbook_dir, max(1, every_s // 60))
                log.info("pass complete: %s", json.dumps(result, default=str))
            except Exception:  # noqa: BLE001
                log.exception("pass failed; will retry")
            await asyncio.sleep(every_s)
    finally:
        hb.cancel()
        try:
            await hb
        except asyncio.CancelledError:
            pass


def main() -> None:  # pragma: no cover - entry point `kubesearch-agent`
    import argparse

    ap = argparse.ArgumentParser(prog="kubesearch-agent")
    ap.add_argument("mode", choices=["run", "once"])
    ap.add_argument("--runbooks", type=Path, default=Path(os.environ.get("KUBESEARCH_RUNBOOK_DIR", "docs/runbooks")))
    ap.add_argument("--every", type=int, default=int(os.environ.get("KUBESEARCH_SUMMARIZE_EVERY_S", "900")), help="seconds between passes (run)")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    mlflow_tracing.configure_mlflow_tracing(settings.mlflow_tracking_uri, settings.mlflow_experiment_id)
    svc = Services(settings)
    with db.pool().connection() as conn:
        db.migrate(conn)
    try:
        if args.mode == "once":
            print(json.dumps(asyncio.run(once(svc, args.runbooks, max(1, args.every // 60))), indent=1, default=str))
        else:
            asyncio.run(run_forever(svc, args.runbooks, args.every))
    finally:
        mlflow_tracing.flush()
