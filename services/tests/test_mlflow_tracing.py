"""Tests for optional MLflow GenAI tracing in KubeSearch AI (:4083/ui)."""

from __future__ import annotations

from kubesearch.agent import mlflow_tracing


def test_disabled_by_default(monkeypatch):
    monkeypatch.delenv("KUBESEARCH_MLFLOW_TRACKING_URI", raising=False)
    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    assert mlflow_tracing.configure_mlflow_tracing() is False
    assert mlflow_tracing.is_enabled() is False
    with mlflow_tracing.start_span("kubesearch.assistant", "AGENT", inputs={"question": "hi"}) as s:
        assert s is None
        mlflow_tracing.set_span_output(s, {"answer": "ok"})


def test_redact_value_masks_secret_keys_and_tokens():
    sample = {
        "question": "check pod with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb",
        "api_key": "super-secret-value",
        "nested": {"database_url": "postgresql://u:p@host/db", "safe": 42},
    }
    cleaned = mlflow_tracing.redact_value(sample)
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["database_url"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == 42
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in cleaned["question"]
