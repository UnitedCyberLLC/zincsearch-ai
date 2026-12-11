"""Alert delivery to Mattermost and Keep, through a database outbox.

An event is written to `notifications` in the same transaction as the alert change, so it cannot be lost or sent
for a change that rolled back. A worker sends due rows, retries with backoff, and gives up after MAX_ATTEMPTS.

Alert text can come from logs and models, so it is untrusted: it is stripped of control characters, markdown and
mentions before it goes into a Mattermost message. Webhook URLs and API keys come from the environment, are never
stored in the outbox and never appear in an error.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
import psycopg
from psycopg.types.json import Jsonb

from .config import Settings
from .models import SEVERITY_ORDER

log = logging.getLogger("kubesearch.notify")

CHANNELS = ("mattermost", "keep", "slack", "webhook", "pagerduty", "email")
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
        "slack": bool(settings.slack_webhook_url.get_secret_value()),
        "webhook": bool(settings.webhook_url) and bool(settings.webhook_secret.get_secret_value()),
        "pagerduty": bool(settings.pagerduty_routing_key.get_secret_value()),
        "email": bool(settings.smtp_host and settings.smtp_from and _recipients(settings)),
    }


def _recipients(settings: Settings) -> list[str]:
    return [a.strip() for a in settings.smtp_to.split(",") if re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+", a.strip())]


def validate_url(url: str) -> str:
    """http(s) only, no credentials in the URL, and never a link-local address (cloud metadata, 169.254.0.0/16)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise NotifyError("the URL must be http or https")
    if parts.username or parts.password:
        raise NotifyError("the URL must not contain credentials")
    validate_host(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    return url


def validate_host(host: str, port: int = 25) -> None:
    """Refuse a host that resolves to a link-local (cloud metadata), multicast or unspecified address."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        raise NotifyError("the host does not resolve") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise NotifyError("the host resolves to a link-local, multicast or unspecified address")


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


def slack_message(p: dict[str, Any], console_url: str) -> dict[str, Any]:
    """Slack mrkdwn: <, > and & are the only characters with a meaning, so they are escaped; mentions are broken up as for Mattermost."""
    def esc(t: str | None, limit: int) -> str:
        t = _CONTROL.sub(" ", t or "")
        t = re.sub(r"\s+", " ", t).strip()
        t = t if len(t) <= limit else t[: limit - 1] + "…"
        t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        t = re.sub(r"([*_~`])", "\\1\u2060", t)  # an invisible joiner after each formatting mark stops *bold* and `code`
        return re.sub(r"@(?=\w)", "@\u2060", t)
    icon = {"firing": ":rotating_light:", "escalated": ":rotating_light:", "reopened": ":rotating_light:", "resolved": ":white_check_mark:", "test": ":wrench:"}[p["event"]]
    lines = [f"{icon} *{p['event'].upper()}* · {p['severity']} · {esc(p['title'], 200)}"]
    where = " / ".join(x for x in (esc(p.get("namespace"), 63), esc(p.get("workload"), 100)) if x)
    if where:
        lines.append(f"Where: {where}")
    if p.get("summary"):
        lines.append(f"> {esc(p['summary'], 500)}")
    if console_url and p.get("alert_id"):
        lines.append(f"<{console_url.rstrip('/')}/alerts/{int(p['alert_id'])}|Open in KubeSearch AI>")
    return {"username": "KubeSearch AI", "text": "\n".join(lines)}


def webhook_body(p: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """The generic webhook: plain JSON fields, nothing to render. The receiver decides how to treat the text."""
    url = f"{settings.console_url.rstrip('/')}/alerts/{int(p['alert_id'])}" if settings.console_url and p.get("alert_id") else None
    return {"event": p["event"], "alert_id": p.get("alert_id"), "fingerprint": p.get("fingerprint"), "title": p["title"][:300], "severity": p["severity"],
            "status": "resolved" if p["event"] == "resolved" else "open", "namespace": p.get("namespace"), "workload": p.get("workload"),
            "source": p.get("source"), "summary": (p.get("summary") or "")[:1000], "url": url, "cluster": settings.cluster_name,
            "sent_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


_PD_SEVERITY = {"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info"}


def pagerduty_event(p: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Events API v2. The alert fingerprint is the dedup_key, so a resolve closes the incident a trigger opened."""
    body: dict[str, Any] = {
        "routing_key": settings.pagerduty_routing_key.get_secret_value(),
        "event_action": "resolve" if p["event"] == "resolved" else "trigger",
        "dedup_key": (p.get("fingerprint") or "kubesearch-ai:test")[:255],
    }
    if body["event_action"] == "trigger":
        body["payload"] = {"summary": p["title"][:1024], "source": settings.cluster_name or "kubesearch-ai", "severity": _PD_SEVERITY[p["severity"]],
                           "component": p.get("workload") or p.get("namespace") or "cluster", "custom_details": {"namespace": p.get("namespace"), "summary": (p.get("summary") or "")[:1000]}}
        if settings.console_url and p.get("alert_id"):
            body["links"] = [{"href": f"{settings.console_url.rstrip('/')}/alerts/{int(p['alert_id'])}", "text": "Open in KubeSearch AI"}]
    return body


def email_message(p: dict[str, Any], settings: Settings) -> EmailMessage:
    """Plain text only. Header values come from the alert, so line breaks and control characters are removed from them."""
    subject = re.sub(r"[\r\n\x00-\x1f]+", " ", f"[KubeSearch AI] {p['event']} {p['severity']}: {p['title']}")[:200]
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, settings.smtp_from, ", ".join(_recipients(settings))
    lines = [f"{p['event'].upper()} · {p['severity']} · {_CONTROL.sub(' ', p['title'])[:200]}"]
    where = " / ".join(x for x in (p.get("namespace"), p.get("workload")) if x)
    if where:
        lines.append(f"Where: {_CONTROL.sub(' ', where)}")
    if p.get("summary"):
        lines.append("\n" + _CONTROL.sub(" ", p["summary"])[:1000])
    if settings.console_url and p.get("alert_id"):
        lines.append(f"\n{settings.console_url.rstrip('/')}/alerts/{int(p['alert_id'])}")
    m.set_content("\n".join(lines))
    return m


def sign_webhook(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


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


def queueable(settings: Settings) -> dict[str, bool]:
    """Channels to queue for: those configured here, plus those named in notify_channels (delivery checks again)."""
    named = {c.strip() for c in settings.notify_channels.split(",") if c.strip()}
    return {channel: on or channel in named for channel, on in configured(settings).items()}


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
    for channel, on in queueable(settings).items():
        if not on:
            continue
        cur = conn.execute(
            "INSERT INTO notifications (alert_id, channel, event, dedupe_key, payload) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            (alert["id"], channel, event, f"{event}:{alert['severity']}{stamp}", Jsonb(payload)),
        )
        n += cur.rowcount
    return n


def _send_email(settings: Settings, p: dict[str, Any]) -> None:
    validate_host(settings.smtp_host)
    msg = email_message(p, settings)
    try:
        if settings.smtp_tls == "ssl":
            conn: smtplib.SMTP = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=TIMEOUT_S, context=ssl.create_default_context())
        else:
            conn = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=TIMEOUT_S)
        with conn:
            if settings.smtp_tls == "starttls":
                conn.starttls(context=ssl.create_default_context())  # certificates are verified; a bad one is a failure, not a downgrade
            if settings.smtp_user:
                conn.login(settings.smtp_user, settings.smtp_password.get_secret_value())
            conn.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        raise NotifyError(f"email could not be sent ({type(e).__name__})") from None


_SAFE_REASON = re.compile(r"[A-Za-z0-9_. -]{1,100}")


def _reason(r: httpx.Response) -> str:
    """Why a receiver refused a message, in words that are safe to show: Mattermost's error `id`
    (for example web.incoming_webhook.general.app_error) or a short `detail` such as Keep's. Anything else, and
    anything that could hold a URL or a key, is dropped; so is the rest of the body."""
    try:
        body = r.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    for key in ("id", "detail"):
        v = body.get(key)
        if isinstance(v, str) and _SAFE_REASON.fullmatch(v):
            return v
    return ""


def _post(client: httpx.Client, channel: str, payload: dict[str, Any], settings: Settings) -> None:
    if channel == "email":
        _send_email(settings, payload)
        return
    if channel == "mattermost":
        url = validate_url(settings.mattermost_webhook_url.get_secret_value())
        r = client.post(url, json=mattermost_message(payload, settings.console_url))
    elif channel == "slack":
        url = validate_url(settings.slack_webhook_url.get_secret_value())
        r = client.post(url, json=slack_message(payload, settings.console_url))
    elif channel == "webhook":
        url = validate_url(settings.webhook_url)
        body = json.dumps(webhook_body(payload, settings), separators=(",", ":")).encode()
        ts = str(int(datetime.now(timezone.utc).timestamp()))
        r = client.post(url, content=body, headers={"Content-Type": "application/json", "X-KubeSearch-Timestamp": ts,
                                                     "X-KubeSearch-Signature": sign_webhook(settings.webhook_secret.get_secret_value(), ts, body)})
    elif channel == "pagerduty":
        url = validate_url(settings.pagerduty_url)
        r = client.post(url, json=pagerduty_event(payload, settings))
    else:
        url = validate_url(settings.keep_url.rstrip("/") + "/alerts/event")
        r = client.post(url, json=keep_event(payload, settings), headers={"X-API-KEY": settings.keep_api_key.get_secret_value()})
    if r.status_code >= 300:  # redirects are not followed
        why = _reason(r)
        raise NotifyError(f"{channel} answered HTTP {r.status_code}" + (f" ({why})" if why else ""))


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
        sent_now: dict[str, int] = {}
        for row in rows:
            ch = row["channel"]
            if ch not in sent_now:  # how many this channel already sent in the last minute
                sent_now[ch] = conn.execute("SELECT count(*) AS n FROM notifications WHERE channel=%s AND status='sent' AND sent_at > now() - interval '1 minute'", (ch,)).fetchone()["n"]  # type: ignore[index]
            if sent_now[ch] >= max(1, settings.notify_rate_per_minute):
                # Over the channel's rate: wait a minute, and do not count it as a failed attempt.
                conn.execute("UPDATE notifications SET next_attempt_at = now() + interval '1 minute' WHERE id=%s", (row["id"],))
                retried += 1
                continue
            sent_now[ch] += 1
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
