"""Alert delivery to Mattermost and Keep, through a database outbox.

An event is written to `notifications` in the same transaction as the alert change, so it cannot be lost or sent
for a change that rolled back. A worker sends due rows, retries with backoff, and gives up after MAX_ATTEMPTS.

Alert text can come from logs and models, so it is untrusted: it is stripped of control characters, markdown and
mentions before it goes into a Mattermost message. Webhook URLs and API keys come from the environment, are never
stored in the outbox and never appear in an error.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
import psycopg
from psycopg.types.json import Jsonb

from .config import Settings
from .models import SEVERITY_ORDER

log = logging.getLogger("kubesearch.notify")

CHANNELS = ("mattermost", "keep")
MAX_ATTEMPTS = 6
TIMEOUT_S = 10.0
Conn = psycopg.Connection[dict[str, Any]]

_KEEP_SEVERITY = {"critical": "critical", "high": "high", "medium": "warning", "low": "low", "info": "info"}
_CONTROL = re.compile(r"[\x00-\x1f\x7f​-‏‪-‮⁦-⁩]")
_MD = re.compile(r"([\\`*_{}\[\]()#+!|<>~])")


class NotifyError(RuntimeError):
    """A delivery failure whose message is safe to store and show."""


# ------------------------------------------------------------------ configuration
def configured(settings: Settings) -> dict[str, bool]:
    return {
        "mattermost": bool(settings.mattermost_webhook_url.get_secret_value()),
        "keep": bool(settings.keep_url) and bool(settings.keep_api_key.get_secret_value()),
    }


def validate_url(url: str) -> str:
    """http(s) only, no credentials in the URL, and never a link-local address (cloud metadata, 169.254.0.0/16)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise NotifyError("the URL must be http or https")
    if parts.username or parts.password:
        raise NotifyError("the URL must not contain credentials")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError:
        raise NotifyError("the host does not resolve") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise NotifyError("the host resolves to a link-local, multicast or unspecified address")
    return url


# ------------------------------------------------------------------ text safety
def clean(text: str | None, limit: int) -> str:
    """Plain text for a chat message: control characters, markdown and @mentions neutralized."""
    t = _CONTROL.sub(" ", text or "")
    t = _MD.sub(r"\\\1", t)
    t = re.sub(r"@(?=\w)", "@⁠", t)  # a word joiner stops @channel / @all / @user from mentioning anyone
    t = re.sub(r"\s+", " ", t).strip()
    return t if len(t) <= limit else t[: limit - 1] + "…"


def mattermost_message(p: dict[str, Any], console_url: str) -> dict[str, Any]:
    icon = {"firing": ":rotating_light:", "escalated": ":rotating_light:", "reopened": ":rotating_light:", "resolved": ":white_check_mark:", "test": ":wrench:"}[p["event"]]
    lines = [f"{icon} **{p['event'].upper()}** · {p['severity']} · {clean(p['title'], 200)}"]
    where = " / ".join(x for x in (clean(p.get("namespace"), 63), clean(p.get("workload"), 100)) if x)
    if where:
        lines.append(f"Where: {where}")
    if p.get("summary"):
        lines.append(f"> {clean(p['summary'], 500)}")
    if console_url and p.get("alert_id"):
        lines.append(f"[Open in KubeSearch AI]({console_url.rstrip('/')}/alerts/{int(p['alert_id'])})")
    return {"username": "KubeSearch AI", "text": "\n".join(lines)}


def keep_event(p: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Keep's generic alert: the same fingerprint with status "resolved" closes the alert there."""
    url = f"{settings.console_url.rstrip('/')}/alerts/{int(p['alert_id'])}" if settings.console_url and p.get("alert_id") else None
    body: dict[str, Any] = {
        "name": p["title"][:300],
        "status": "resolved" if p["event"] == "resolved" else "firing",
        "severity": _KEEP_SEVERITY[p["severity"]],
        "lastReceived": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "source": ["kubesearch-ai"],
        "fingerprint": p["fingerprint"],
        "environment": settings.cluster_name,
        "service": p.get("workload") or p.get("namespace"),
        "description": (p.get("summary") or "")[:1000],
        "labels": {k: v for k, v in {"namespace": p.get("namespace"), "workload": p.get("workload"), "origin": p.get("source")}.items() if v},
    }
    if url:
        body["url"] = url
    return body


# ------------------------------------------------------------------ outbox
def enqueue(conn: Conn, settings: Settings, alert: dict[str, Any], event: str) -> int:
    """Queue `event` for every configured channel. Returns how many rows were queued. Demo data never notifies."""
    if alert["fingerprint"].startswith("seed-demo:"):
        return 0
    if SEVERITY_ORDER[alert["severity"]] < SEVERITY_ORDER.get(settings.notify_min_severity, 3):
        return 0
    payload = {k: alert.get(k) for k in ("title", "severity", "namespace", "workload", "fingerprint", "source")}
    payload.update(event=event, alert_id=alert["id"], status=alert["status"], summary=(alert.get("summary") or "")[:1000])
    stamp = "" if event in ("firing", "escalated") else f":{datetime.now(timezone.utc).timestamp():.0f}"
    n = 0
    for channel, on in configured(settings).items():
        if not on:
            continue
        cur = conn.execute(
            "INSERT INTO notifications (alert_id, channel, event, dedupe_key, payload) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            (alert["id"], channel, event, f"{event}:{alert['severity']}{stamp}", Jsonb(payload)),
        )
        n += cur.rowcount
    return n


def _post(client: httpx.Client, channel: str, payload: dict[str, Any], settings: Settings) -> None:
    if channel == "mattermost":
        url = validate_url(settings.mattermost_webhook_url.get_secret_value())
        r = client.post(url, json=mattermost_message(payload, settings.console_url))
    else:
        url = validate_url(settings.keep_url.rstrip("/") + "/alerts/event")
        r = client.post(url, json=keep_event(payload, settings), headers={"X-API-KEY": settings.keep_api_key.get_secret_value()})
    if r.status_code >= 300:  # redirects are not followed
        raise NotifyError(f"{channel} answered HTTP {r.status_code}")


def deliver(settings: Settings, channel: str, payload: dict[str, Any], client: httpx.Client | None = None) -> None:
    """Send one message. Raises NotifyError with a safe message on any failure."""
    own = client is None
    c = client or httpx.Client(timeout=TIMEOUT_S, follow_redirects=False)
    try:
        _post(c, channel, payload, settings)
    except NotifyError:
        raise
    except httpx.HTTPError as e:
        raise NotifyError(f"{channel} is unreachable ({type(e).__name__})") from None
    finally:
        if own:
            c.close()


def run_due(conn: Conn, settings: Settings, client: httpx.Client | None = None, limit: int = 20) -> dict[str, int]:
    """Send due notifications, once each. Safe to run from several replicas (rows are claimed with SKIP LOCKED)."""
    sent = failed = retried = 0
    with conn.transaction():
        rows = conn.execute(
            "SELECT * FROM notifications WHERE status='pending' AND next_attempt_at <= now() ORDER BY id LIMIT %s FOR UPDATE SKIP LOCKED", (limit,)
        ).fetchall()
        for row in rows:
            try:
                if not configured(settings)[row["channel"]]:
                    raise NotifyError(f"{row['channel']} is no longer configured")
                deliver(settings, row["channel"], row["payload"], client)
            except NotifyError as e:
                attempts = row["attempts"] + 1
                if attempts >= MAX_ATTEMPTS:
                    conn.execute("UPDATE notifications SET status='failed', attempts=%s, last_error=%s WHERE id=%s", (attempts, str(e)[:300], row["id"]))
                    failed += 1
                else:
                    delay = timedelta(seconds=min(30 * 2 ** attempts, 3600))
                    conn.execute("UPDATE notifications SET attempts=%s, last_error=%s, next_attempt_at=%s WHERE id=%s",
                                 (attempts, str(e)[:300], datetime.now(timezone.utc) + delay, row["id"]))
                    retried += 1
            else:
                conn.execute("UPDATE notifications SET status='sent', attempts=attempts+1, sent_at=now(), last_error=NULL WHERE id=%s", (row["id"],))
                sent += 1
    return {"sent": sent, "retried": retried, "failed": failed}


def list_recent(conn: Conn, limit: int = 50) -> list[dict[str, Any]]:
    return conn.execute(
        "SELECT id, alert_id, channel, event, status, attempts, last_error, created_at, sent_at FROM notifications ORDER BY id DESC LIMIT %s", (limit,)
    ).fetchall()


def stats(conn: Conn) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {c: {"sent": 0, "pending": 0, "failed": 0, "last_sent_at": None, "last_error": None} for c in CHANNELS}
    for r in conn.execute("SELECT channel, status, count(*) AS n, max(sent_at) AS last_sent FROM notifications GROUP BY channel, status").fetchall():
        out[r["channel"]][r["status"]] = r["n"]
        if r["status"] == "sent":
            out[r["channel"]]["last_sent_at"] = r["last_sent"]
    for r in conn.execute("SELECT DISTINCT ON (channel) channel, last_error FROM notifications WHERE last_error IS NOT NULL ORDER BY channel, id DESC").fetchall():
        out[r["channel"]]["last_error"] = r["last_error"]
    return out
