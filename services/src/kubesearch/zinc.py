"""ZincSearch client: read logs back for summarization, write security events for search."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from .config import Settings
from .textutil import clean


@dataclass(frozen=True)
class LogDoc:
    index: str
    doc_id: str
    timestamp: str
    namespace: str
    pod: str
    level: str
    message: str  # untrusted, cleaned of control sequences

    @property
    def key(self) -> str:
        """Evidence key: the pointer back to the document in ZincSearch."""
        return f"{self.index}/{self.doc_id}"


def _dig(src: dict[str, Any], *paths: str) -> Any:
    for p in paths:
        cur: Any = src
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, ""):
            return cur
    return None


def to_logdoc(index: str, hit: dict[str, Any]) -> LogDoc:
    src = hit.get("_source") or {}
    return LogDoc(
        index=hit.get("_index") or index,
        doc_id=str(hit.get("_id", "")),
        timestamp=str(_dig(src, "@timestamp", "timestamp", "time") or ""),
        namespace=clean(_dig(src, "kubernetes.namespace_name", "k8s.namespace", "namespace") or "", 100),
        pod=clean(_dig(src, "kubernetes.pod_name", "k8s.pod", "pod") or "", 200),
        level=clean(_dig(src, "level", "severity", "log.level", "log_processed.level", "log_processed.levelname", "log_processed.severity") or "", 20).lower(),
        message=clean(_dig(src, "log", "message", "msg", "body") or "", 2000),
    )


class ZincError(RuntimeError):
    pass


class Zinc:
    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self._s = settings
        self._client = client or httpx.Client(base_url=settings.zinc_url, timeout=30.0)

    def _auth(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"} if token else {}

    def search_logs(self, start: datetime, end: datetime, query: str | None = None, namespace: str | None = None,
                    size: int | None = None, index: str | None = None) -> list[LogDoc]:
        index = index or self._s.log_index
        size = min(size or self._s.max_log_docs, self._s.max_log_docs)
        must: list[dict[str, Any]] = [{"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}]
        if query:
            must.append({"query_string": {"query": query}})
        if namespace:
            must.append({"match_phrase": {"kubernetes.namespace_name": namespace}})
        body = {"query": {"bool": {"must": must}}, "size": size, "sort": ["-@timestamp"]}
        r = self._client.post(f"/es/{index}/_search", json=body, headers=self._auth(self._s.zinc_read_token.get_secret_value()))
        if r.status_code != 200:
            raise ZincError(f"ZincSearch search failed: HTTP {r.status_code}")
        return [to_logdoc(index, h) for h in r.json().get("hits", {}).get("hits", [])]

    def fetch_by_keys(self, keys: list[str], size: int = 25) -> list[LogDoc]:
        """Documents named by evidence keys ("index/doc-id"), for building context from what an alert already cites."""
        by_index: dict[str, list[str]] = {}
        for k in keys[:size]:
            index, _, doc = k.partition("/")
            if index and doc and all(c.isalnum() or c in "-_.:" for c in index + doc):
                by_index.setdefault(index, []).append(doc)
        out: list[LogDoc] = []
        for index, ids in by_index.items():
            body = {"query": {"query_string": {"query": " OR ".join(f"_id:{i}" for i in ids)}}, "size": len(ids)}
            r = self._client.post(f"/es/{index}/_search", json=body, headers=self._auth(self._s.zinc_read_token.get_secret_value()))
            if r.status_code == 200:
                out += [to_logdoc(index, h) for h in r.json().get("hits", {}).get("hits", [])]
        return out

    def index_events(self, events: list[dict[str, Any]], index: str | None = None) -> int:
        """Write normalized security events (ADR-009) so they are searchable next to the logs."""
        if not events:
            return 0
        index = index or self._s.security_index
        lines: list[str] = []
        for e in events:
            lines.append(json.dumps({"index": {"_index": index}}))
            lines.append(json.dumps(e, default=str))
        r = self._client.post(f"/api/{index}/_bulk", content="\n".join(lines) + "\n",
                              headers={**self._auth(self._s.zinc_ingest_token.get_secret_value()), "Content-Type": "application/x-ndjson"})
        if r.status_code != 200:
            raise ZincError(f"ZincSearch bulk failed: HTTP {r.status_code}")
        return len(events)


def finding_event(f: dict[str, Any]) -> dict[str, Any]:
    """A finding as an ECS-aligned security event (ADR-009)."""
    return {
        "@timestamp": (f.get("last_seen") or datetime.utcnow()).isoformat() if hasattr(f.get("last_seen"), "isoformat") else str(f.get("last_seen")),
        "event": {"kind": "state", "category": ["vulnerability"] if f["kind"] == "vulnerability" else ["configuration"], "id": f["fingerprint"], "outcome": "failure" if f["status"] == "open" else "success"},
        "severity": f["severity"],
        "source": f["scanner"],
        "vulnerability": {"id": f.get("vuln_id")},
        "package": {"name": f.get("component"), "version": f.get("version"), "fixed_version": f.get("fixed_version")},
        "target": f["target"],
        "message": f.get("title"),
    }
