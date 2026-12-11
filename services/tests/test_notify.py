from __future__ import annotations

import json

import httpx
import pytest

from kubesearch import notify, repo
from kubesearch.config import Settings
from kubesearch.models import AlertIn

MM = "http://127.0.0.1:8065/hooks/abc123"
KEEP = "http://127.0.0.1:8080"


def cfg(monkeypatch, **kw):
    from kubesearch import config

    env = {"KUBESEARCH_MATTERMOST_WEBHOOK_URL": MM, "KUBESEARCH_KEEP_URL": KEEP, "KUBESEARCH_KEEP_API_KEY": "keepkey-123",
           "KUBESEARCH_CONSOLE_URL": "https://ks.example.test", **kw}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    config.get_settings.cache_clear()
    return Settings(core_shared_secret="x")


def alert(**kw):
    base = dict(fingerprint="fp-n1", title="Pod shop/checkout: CrashLoopBackOff", severity="high", source="k8sgpt", namespace="shop", workload="checkout")
    return AlertIn(**{**base, **kw})


def test_alert_lifecycle_queues_each_event_once_per_channel(db, monkeypatch):
    cfg(monkeypatch)
    with db.transaction():
        aid, _ = repo.upsert_alert(db, alert(severity="high"), "system")
        repo.upsert_alert(db, alert(severity="high"), "system")  # same alert again: no new notification
        repo.upsert_alert(db, alert(severity="critical"), "system")  # escalation
        repo.set_alert_status(db, aid, "resolved", "user:a")
        repo.upsert_alert(db, alert(severity="critical"), "system")  # reopened
    rows = db.execute("SELECT channel, event FROM notifications ORDER BY id").fetchall()
    events = [(r["channel"], r["event"]) for r in rows]
    for ch in ("mattermost", "keep"):
        assert [e for c, e in events if c == ch] == ["firing", "escalated", "resolved", "reopened"]


def test_below_threshold_demo_and_unconfigured_do_not_notify(db, monkeypatch):
    cfg(monkeypatch)
    with db.transaction():
        repo.upsert_alert(db, alert(fingerprint="low1", severity="medium"), "system")
        repo.upsert_alert(db, alert(fingerprint="seed-demo:x", severity="critical"), "system")
    assert db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"] == 0
    for k in ("KUBESEARCH_MATTERMOST_WEBHOOK_URL", "KUBESEARCH_KEEP_URL", "KUBESEARCH_KEEP_API_KEY"):
        monkeypatch.delenv(k)
    from kubesearch import config

    config.get_settings.cache_clear()
    with db.transaction():
        repo.upsert_alert(db, alert(fingerprint="crit1", severity="critical"), "system")
    assert db.execute("SELECT count(*) AS n FROM notifications").fetchone()["n"] == 0


def test_delivery_formats_and_secrets(db, monkeypatch):
    s = cfg(monkeypatch)
    with db.transaction():
        repo.upsert_alert(db, alert(title="@channel `rm -rf` [click](http://evil.test) **now**", summary="line1\nline2 @all"), "system")
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with db.transaction():
            out = notify.run_due(db, s, client)
    assert out == {"sent": 2, "retried": 0, "failed": 0}
    mm = next(r for r in seen if r.url.port == 8065)
    keep = next(r for r in seen if r.url.port == 8080)
    text = json.loads(mm.content)["text"]
    assert "@channel" not in text and "@all" not in text, "mentions are broken up"
    assert "[click](" not in text and "\\`rm" in text and "\\[click\\]" in text, "markdown from alert text is escaped"
    assert "https://ks.example.test/alerts/" in text
    assert keep.headers["X-API-KEY"] == "keepkey-123" and keep.url.path == "/alerts/event"
    body = json.loads(keep.content)
    assert body["status"] == "firing" and body["severity"] == "high" and body["fingerprint"] == "fp-n1" and body["source"] == ["kubesearch-ai"]
    stored = json.dumps(db.execute("SELECT payload, last_error FROM notifications").fetchall(), default=str)
    assert "keepkey-123" not in stored and "abc123" not in stored, "secrets never reach the outbox"


def test_resolve_sends_resolved_to_keep(db, monkeypatch):
    s = cfg(monkeypatch)
    with db.transaction():
        aid, _ = repo.upsert_alert(db, alert(), "system")
        repo.set_alert_status(db, aid, "resolved", "user:a")
    bodies = []

    def handler(req):
        if req.url.port == 8080:
            bodies.append(json.loads(req.content))
        return httpx.Response(202)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with db.transaction():
            notify.run_due(db, s, client)
    assert sorted(b["status"] for b in bodies) == ["firing", "resolved"]
    assert len({b["fingerprint"] for b in bodies}) == 1


def test_failures_retry_with_backoff_then_give_up(db, monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_KEEP_URL="")
    with db.transaction():
        repo.upsert_alert(db, alert(), "system")
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500, text="boom secret-in-body")))
    with db.transaction():
        assert notify.run_due(db, s, client)["retried"] == 1
    row = db.execute("SELECT * FROM notifications").fetchone()
    assert row["status"] == "pending" and row["attempts"] == 1 and row["last_error"] == "mattermost answered HTTP 500"
    assert "secret-in-body" not in row["last_error"]
    with db.transaction():
        assert notify.run_due(db, s, client)["retried"] == 0, "not due yet"
        db.execute("UPDATE notifications SET attempts=%s, next_attempt_at=now()", (notify.MAX_ATTEMPTS - 1,))
        assert notify.run_due(db, s, client)["failed"] == 1
    assert db.execute("SELECT status FROM notifications").fetchone()["status"] == "failed"


def test_redirects_are_not_followed_and_bad_urls_refused(db, monkeypatch):
    s = cfg(monkeypatch)
    calls = []

    def handler(req):
        calls.append(str(req.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    with pytest.raises(notify.NotifyError, match="HTTP 302"):
        notify.deliver(s, "mattermost", {"event": "test", "title": "t", "severity": "info", "alert_id": None}, client)
    assert calls == [MM]
    for bad in ("ftp://example.test/x", "http://169.254.169.254/latest", "http://user:pw@127.0.0.1/x", "http:///x"):
        with pytest.raises(notify.NotifyError):
            notify.validate_url(bad)
    assert notify.validate_url("http://127.0.0.1:8080/x")


def test_clean_text():
    assert notify.clean("a\x00b‮txt", 50) == "a b txt"
    assert "@⁠here" in notify.clean("@here", 50)
    assert len(notify.clean("x" * 1000, 20)) == 20


def test_a_test_message_is_recorded_as_a_delivery(db, monkeypatch):
    """The integrations endpoint sends through notify.deliver and records the result so the page can show it."""
    from fastapi.testclient import TestClient
    from kubesearch import notify as n
    from kubesearch.api.app import Services, create_app
    from kubesearch.security import HEADER_IDENTITY, HEADER_SIGNATURE, sign
    import time

    s = cfg(monkeypatch, KUBESEARCH_KEEP_URL="")
    sent = []
    monkeypatch.setattr(n, "deliver", lambda settings, kind, payload, client=None: sent.append(kind))
    app = create_app(Services(Settings(core_shared_secret="x", mattermost_webhook_url=MM), kube=None, zinc=object(), embedder=object()))  # type: ignore[arg-type]
    value = f"user=admin;role=admin;scope=-;method=session;ts={int(time.time())}"
    hdr = {HEADER_IDENTITY: value, HEADER_SIGNATURE: sign(b"x", value)}
    c = TestClient(app)
    assert c.post("/v1/integrations/keep/test", headers=hdr).status_code == 409, "an unconfigured channel cannot be tested"
    assert c.post("/v1/integrations/mattermost/test", headers=hdr).json() == {"sent": True}
    assert sent == ["mattermost"]
    row = db.execute("SELECT channel, event, status, alert_id FROM notifications").fetchone()
    assert row == {"channel": "mattermost", "event": "test", "status": "sent", "alert_id": None}
    ints = c.get("/v1/integrations", headers=hdr).json()
    assert ints["channels"]["mattermost"]["configured"] is True and ints["channels"]["mattermost"]["sent"] == 1
    assert ints["channels"]["keep"]["configured"] is False
    # a failing test is a 502 with the safe message, and is recorded as failed
    def boom(settings, kind, payload, client=None):
        raise n.NotifyError("mattermost answered HTTP 500")
    monkeypatch.setattr(n, "deliver", boom)
    r = c.post("/v1/integrations/mattermost/test", headers=hdr)
    assert r.status_code == 502 and r.json()["detail"] == "mattermost answered HTTP 500"
    assert db.execute("SELECT count(*) AS n FROM notifications WHERE status='failed'").fetchone()["n"] == 1


# ------------------------------------------------------------------ more channels
def test_slack_message_escapes_markup_and_mentions():
    p = {"event": "firing", "severity": "high", "title": "<!channel> *bold* <http://evil.test|click> & more", "alert_id": 4, "namespace": "shop", "workload": "web", "summary": "line\n@here"}
    text = notify.slack_message(p, "https://ks.example.test")["text"]
    assert "<!channel>" not in text and "<http://evil.test|click>" not in text, "Slack's special <...> forms are escaped"
    assert "&lt;!channel&gt;" in text and "&amp;" in text
    assert "*bold*" not in text and "@here" not in text and "\\" not in text.split("\n")[0], "no formatting survives, and no stray backslashes show"
    assert "<https://ks.example.test/alerts/4|Open in KubeSearch AI>" in text, "our own link is the only live one"


def test_webhook_is_signed_over_the_exact_body(db, monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_KEEP_URL="", KUBESEARCH_MATTERMOST_WEBHOOK_URL="", KUBESEARCH_WEBHOOK_URL="http://127.0.0.1:9000/in", KUBESEARCH_WEBHOOK_SECRET="s3cret")
    seen = []
    client = httpx.Client(transport=httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(204))[1]))
    notify.deliver(s, "webhook", {"event": "firing", "title": "t", "severity": "high", "alert_id": 1, "fingerprint": "fp"}, client)
    req = seen[0]
    ts, sig = req.headers["X-KubeSearch-Timestamp"], req.headers["X-KubeSearch-Signature"]
    assert sig == notify.sign_webhook("s3cret", ts, req.content), "the receiver can verify timestamp.body with the shared secret"
    assert json.loads(req.content)["fingerprint"] == "fp" and "s3cret" not in req.content.decode()


def test_pagerduty_trigger_and_resolve_share_a_dedup_key(monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_PAGERDUTY_ROUTING_KEY="rk-123")
    trig = notify.pagerduty_event({"event": "firing", "severity": "medium", "title": "disk", "fingerprint": "fp9", "alert_id": 2}, s)
    res = notify.pagerduty_event({"event": "resolved", "severity": "medium", "title": "disk", "fingerprint": "fp9", "alert_id": 2}, s)
    assert trig["event_action"] == "trigger" and res["event_action"] == "resolve" and trig["dedup_key"] == res["dedup_key"] == "fp9"
    assert trig["payload"]["severity"] == "warning" and "payload" not in res and trig["routing_key"] == "rk-123"


def test_email_headers_cannot_be_injected(monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_SMTP_HOST="127.0.0.1", KUBESEARCH_SMTP_FROM="ks@example.test", KUBESEARCH_SMTP_TO="ops@example.test, not-an-address, a@b.test")
    m = notify.email_message({"event": "firing", "severity": "high", "title": "x\r\nBcc: evil@example.test", "alert_id": 1, "summary": "s"}, s)
    assert "\n" not in m["Subject"] and "\r" not in m["Subject"] and m["Bcc"] is None
    assert m["To"] == "ops@example.test, a@b.test", "malformed recipients are dropped"
    assert notify.configured(s)["email"] is True
    assert notify.configured(cfg(monkeypatch, KUBESEARCH_SMTP_TO=""))["email"] is False


def test_each_channel_is_rate_limited_without_burning_attempts(db, monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_KEEP_URL="", KUBESEARCH_NOTIFY_RATE_PER_MINUTE="2")
    with db.transaction():
        for i in range(5):
            repo.upsert_alert(db, alert(fingerprint=f"fp-rate-{i}", title=f"t{i}"), "system")
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    with db.transaction():
        out = notify.run_due(db, s, client)
    assert out["sent"] == 2 and out["retried"] == 3 and out["failed"] == 0
    rows = db.execute("SELECT status, attempts FROM notifications ORDER BY id").fetchall()
    assert [r["status"] for r in rows].count("sent") == 2
    assert all(r["attempts"] == 0 for r in rows if r["status"] == "pending"), "waiting for the rate is not a failed attempt"


def test_a_refusal_says_why_without_leaking_the_url_or_key(monkeypatch):
    cfg(monkeypatch)
    settings = Settings(core_shared_secret="x")

    def answer(code, body):
        return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(code, json=body)))

    with pytest.raises(notify.NotifyError, match=r"mattermost answered HTTP 400 \(web\.incoming_webhook\.general\.app_error\)"):
        notify.deliver(settings, "mattermost", {"event": "test", "title": "t", "severity": "info"}, answer(400, {"id": "web.incoming_webhook.general.app_error", "message": f"Failed for {MM}"}))
    with pytest.raises(notify.NotifyError, match=r"keep answered HTTP 401 \(Invalid API key\)"):
        notify.deliver(settings, "keep", {"event": "test", "title": "t", "severity": "info", "fingerprint": "f"}, answer(401, {"detail": "Invalid API key"}))
    # A reason that could carry a URL or a key is dropped, and so is a body that is not JSON.
    with pytest.raises(notify.NotifyError) as e:
        notify.deliver(settings, "mattermost", {"event": "test", "title": "t", "severity": "info"}, answer(400, {"id": f"see {MM}"}))
    assert str(e.value) == "mattermost answered HTTP 400"
    with pytest.raises(notify.NotifyError) as e:
        notify.deliver(settings, "keep", {"event": "test", "title": "t", "severity": "info", "fingerprint": "f"}, httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(502, text="<html>keepkey-123</html>"))))
    assert str(e.value) == "keep answered HTTP 502"


def test_a_process_without_credentials_queues_only_for_named_channels(monkeypatch):
    s = cfg(monkeypatch, KUBESEARCH_MATTERMOST_WEBHOOK_URL="", KUBESEARCH_KEEP_URL="", KUBESEARCH_KEEP_API_KEY="",
            KUBESEARCH_NOTIFY_CHANNELS="keep, mattermost")
    assert not any(notify.configured(s).values())
    assert {c for c, on in notify.queueable(s).items() if on} == {"keep", "mattermost"}
