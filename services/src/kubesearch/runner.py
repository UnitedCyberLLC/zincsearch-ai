"""The scheduled work: runbook loading and periodic log summarization.

`kubesearch-agent run` loops; `kubesearch-agent once` does one pass (cron, tests, a first look).
Autonomy levels (ADR-010): L0 only observes (scanner findings in, no model calls); L1 and above also summarize.
Nothing here acts on the cluster: proposals come from the assistant and wait for a person.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import alert_hygiene, db, repo, stewardship
from .agent import mlflow_tracing, summarize
from .api.app import Services
from .config import Settings, get_settings
from .rag import store

log = logging.getLogger("kubesearch.agent")

HEARTBEAT_INTERVAL_S = 60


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
    summary = await summarize_recent(svc, minutes)
    await asyncio.to_thread(record_heartbeat, svc.settings, summary)
    hygiene = await asyncio.to_thread(tidy_alerts)
    stewardship_result = await asyncio.to_thread(steward, svc)
    return {
        "runbooks": runbooks,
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
