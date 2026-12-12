"""Optional MLflow GenAI tracing for KubeSearch AI agents (:4083/ui).

Enabled when KUBESEARCH_MLFLOW_TRACKING_URI or MLFLOW_TRACKING_URI is set.
Binds strictly to an existing experiment ID (default "4", `agents/kubesearch-4083`)
via MlflowExperimentLocation so it never creates ad-hoc experiments and is not hijacked
by inherited OTEL_EXPORTER_OTLP_* variables. All span inputs and outputs are redacted
through `kubesearch.agent.redact` and `SECRET_KEYS` prior to export.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .redact import redact

log = logging.getLogger("kubesearch.mlflow")

AGENT_SURFACE = "kubesearch-4083"

SECRET_KEYS = frozenset({
    "password", "passwd", "api_key", "apikey", "token", "access_token",
    "refresh_token", "secret", "client_secret", "credentials", "authorization",
    "cookie", "private_key", "shared_secret", "database_url",
})

_enabled = False
_mlflow: Any = None
_span_types: dict[str, Any] = {}


def _redact_str(text: str, max_str: int = 2000) -> str:
    return redact(text).text[:max_str]


def redact_value(value: Any, *, max_str: int = 2000) -> Any:
    """Recursively mask secret keys and redact free-text secrets before export."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_str(value, max_str=max_str)
    if isinstance(value, dict):
        return {
            str(k): "[REDACTED]" if str(k).casefold() in SECRET_KEYS else redact_value(v, max_str=max_str)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_value(v, max_str=max_str) for v in value]
    return _redact_str(str(value), max_str=max_str)


def redact_span(span: Any) -> None:
    """MLflow span processor: sanitize inputs and outputs before export."""
    if span is None:
        return
    if span.inputs is not None:
        span.set_inputs(redact_value(span.inputs))
    if span.outputs is not None:
        span.set_outputs(redact_value(span.outputs))


def configure_mlflow_tracing(tracking_uri: str = "", experiment_id: str = "") -> bool:
    """Configure MLflow GenAI tracing when tracking URI is set. Fail-open if unavailable."""
    global _enabled, _mlflow, _span_types
    uri = (
        tracking_uri
        or os.getenv("KUBESEARCH_MLFLOW_TRACKING_URI", "")
        or os.getenv("MLFLOW_TRACKING_URI", "")
    ).strip()
    if not uri:
        _enabled = False
        return False

    exp_id = (
        experiment_id
        or os.getenv("KUBESEARCH_MLFLOW_EXPERIMENT_ID", "")
        or os.getenv("MLFLOW_EXPERIMENT_ID", "")
        or "4"
    ).strip()
    if not exp_id:
        log.warning("MLflow tracking URI set but experiment ID is empty; tracing disabled")
        _enabled = False
        return False

    try:
        # Prevent inherited OTEL_EXPORTER_OTLP_* vars from hijacking MLflow's span exporter.
        os.environ.pop("OTEL_EXPORTER_OTLP_ENDPOINT", None)
        os.environ.pop("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", None)
        import mlflow
        from mlflow.entities import SpanType
        from mlflow.tracing.destination import MlflowExperimentLocation

        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment(experiment_id=exp_id)
        mlflow.tracing.set_destination(MlflowExperimentLocation(experiment_id=exp_id))
        mlflow.tracing.configure(span_processors=[redact_span])

        pydantic_mod = getattr(mlflow, "pydantic_ai", None)
        if pydantic_mod is not None and hasattr(pydantic_mod, "autolog"):
            try:
                pydantic_mod.autolog()
            except Exception as exc:  # noqa: BLE001 - manual spans still capture full agent telemetry
                log.debug("mlflow.pydantic_ai.autolog skipped: %s", exc)

        _mlflow = mlflow
        _span_types = {
            "AGENT": SpanType.AGENT,
            "CHAIN": SpanType.CHAIN,
            "LLM": SpanType.LLM,
            "TOOL": SpanType.TOOL,
            "RETRIEVER": SpanType.RETRIEVER,
            "GUARDRAIL": SpanType.GUARDRAIL,
            "TASK": SpanType.TASK,
        }
        _enabled = True
        log.info("MLflow tracing enabled -> %s (experiment_id=%s, surface=%s)", uri, exp_id, AGENT_SURFACE)
        return True
    except ImportError:
        log.warning("MLflow tracking URI set but mlflow-tracing is not installed; tracing disabled")
    except Exception as exc:  # noqa: BLE001 - tracing must never prevent service startup
        log.warning("MLflow tracing initialization failed: %s", exc)
    _enabled = False
    return False


def is_enabled() -> bool:
    return _enabled and _mlflow is not None


@contextmanager
def start_span(
    name: str,
    kind: str = "AGENT",
    *,
    inputs: Any = None,
    attributes: dict[str, Any] | None = None,
) -> Iterator[Any]:
    """Open an MLflow span with explicit span_type, redacted inputs, and KubeSearch surface tags."""
    if not is_enabled():
        yield None
        return
    span_type = _span_types.get(kind.upper(), "UNKNOWN")
    with _mlflow.start_span(name=name, span_type=span_type) as mspan:
        if inputs is not None:
            mspan.set_inputs(redact_value(inputs))
        if attributes:
            safe_attrs = {
                k: (v if isinstance(v, (int, float, bool)) else _redact_str(str(v), max_str=500))
                for k, v in attributes.items()
                if v is not None
            }
            if safe_attrs:
                mspan.set_attributes(safe_attrs)
        mspan.set_attribute("agent.surface", AGENT_SURFACE)
        mspan.set_attribute("agent.name", name)
        if mspan.parent_id is None and hasattr(_mlflow, "update_current_trace"):
            try:
                _mlflow.update_current_trace(tags={"agent.surface": AGENT_SURFACE, "agent.name": name})
            except Exception as exc:  # noqa: BLE001 - a missing trace tag must not break the agent
                log.debug("update_current_trace skipped: %s", exc)
        yield mspan


def set_span_output(
    mspan: Any,
    output: Any,
    *,
    usage: dict[str, Any] | None = None,
    attributes: dict[str, Any] | None = None,
) -> None:
    """Attach redacted outputs, token usage, and safe attributes to an active MLflow span."""
    if mspan is None:
        return
    if output is not None:
        mspan.set_outputs(redact_value(output))
    if usage:
        prompt = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
        completion = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
        if prompt or completion:
            mspan.set_attribute("mlflow.chat.tokenUsage", {
                "input_tokens": prompt,
                "output_tokens": completion,
                "total_tokens": prompt + completion,
            })
    if attributes:
        for k, v in attributes.items():
            if v is not None:
                mspan.set_attribute(k, v if isinstance(v, (int, float, bool)) else _redact_str(str(v), max_str=500))


def last_trace_id() -> str | None:
    if not is_enabled():
        return None
    try:
        return _mlflow.get_last_active_trace_id()
    except Exception:  # noqa: BLE001
        return None


def flush() -> None:
    """Flush pending async MLflow traces on graceful shutdown."""
    if not is_enabled():
        return
    try:
        _mlflow.flush_trace_async_logging()
    except Exception as exc:  # noqa: BLE001
        log.warning("MLflow trace flush failed: %s", exc)
