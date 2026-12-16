from kubesearch import deferral

FP = "localhost:32000/kubesearch-keep-api@sha256:" + "a" * 64


def test_reason():
    assert deferral.reason(FP, "os-pkgs", "1.2") is None  # this project can rebuild it
    assert deferral.reason(FP, "lang-pkgs", "1.2") == "application-package"
    assert deferral.reason("docker.io/library/caddy@sha256:" + "b" * 64, "os-pkgs", "2.0") == "upstream-release"
    assert deferral.reason("docker.io/library/caddy", "lang-pkgs", "") is None  # no fix: nothing to defer
    assert deferral.reason(FP, None, "1.2") == "application-package"


def test_window_is_thirty_days():
    w = deferral.window()
    from datetime import datetime

    assert (datetime.fromisoformat(w["until"]) - datetime.fromisoformat(w["since"])).days == deferral.DEFER_DAYS == 30
