from __future__ import annotations

import httpx
from pydantic import SecretStr

from kubesearch import notify, tools
from kubesearch.config import Settings


def test_mattermost_version_is_shown_as_the_release_number(monkeypatch):
    """Mattermost sends X-Version-Id as "12.1.0.<build>.<hash>.<flag>"; the page shows 12.1.0."""
    monkeypatch.setattr(notify, "validate_url", lambda u: u)
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(200, json={"status": "OK"}, headers={"X-Version-Id": "12.1.0.41996731193.9e97cbe28d4f.false"})

    s = Settings(mattermost_webhook_url=SecretStr("http://mm.example:8065/hooks/the-credential"), core_shared_secret="x")
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        assert tools._detect_mattermost(s, c) == "12.1.0"
    assert seen == ["http://mm.example:8065/api/v4/system/ping"], "the webhook path is the credential and is never requested"
    assert tools.compare("12.1.0", "v12.1.0") == "current"


def test_a_missing_or_odd_version_header_is_unknown_not_a_guess(monkeypatch):
    monkeypatch.setattr(notify, "validate_url", lambda u: u)
    s = Settings(mattermost_webhook_url=SecretStr("http://mm.example:8065/hooks/x"), core_shared_secret="x")
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, headers={"X-Version-Id": "dev"}))) as c:
        assert tools._detect_mattermost(s, c) is None


def _keep_settings():
    return Settings(keep_url="http://keep.example:8080", keep_api_key=SecretStr("k"), core_shared_secret="x")


def test_keep_version_falls_back_to_the_openapi_document(monkeypatch):
    monkeypatch.setattr(notify, "validate_url", lambda u: u)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/about":
            return httpx.Response(404, json={"detail": "Not Found"})
        return httpx.Response(200, json={"info": {"title": "Keep API", "version": "0.55.0"}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        assert tools._detect_keep(_keep_settings(), c) == "0.55.0"


def test_keep_version_prefers_about_and_gives_up_cleanly(monkeypatch):
    monkeypatch.setattr(notify, "validate_url", lambda u: u)
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"keep_version": "0.56.1"}))) as c:
        assert tools._detect_keep(_keep_settings(), c) == "0.56.1"
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as c:
        assert tools._detect_keep(_keep_settings(), c) is None


class _Kube:
    def __init__(self, label):
        self.label, self.asked = label, []

    def workload_label(self, kind, ns, name, label):
        self.asked.append((kind, ns, name, label))
        if isinstance(self.label, Exception):
            raise self.label
        return self.label


def test_flux_version_comes_from_the_controller_label():
    k = _Kube("v2.10.1")
    assert tools._detect_flux(k) == "v2.10.1"
    assert k.asked == [("deployment", "flux-system", "source-controller", "app.kubernetes.io/version")]
    assert tools._detect_flux(_Kube("latest")) is None, "a label that is not a version is not a guess"
    assert tools._detect_flux(_Kube(RuntimeError("down"))) is None and tools._detect_flux(None) is None
