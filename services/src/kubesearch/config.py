"""Settings. Every value comes from the environment (prefix KUBESEARCH_); secrets are never logged."""

from __future__ import annotations

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Models the project is allowed to use. Each must be registered in ai-bom/inventory.yaml
# (properties.ollama-tag); `aibom check` fails on a model named here that is not.
DEFAULT_MODEL = "unitedcybergcp/k8s-log-summarizer:latest"
FALLBACK_MODEL = "granite4.2:3b"
# Models the Ask page offers. A request may name only these, the configured defaults, or what KUBESEARCH_ASK_ALLOWED_MODELS adds.
ASK_MODELS = (
    "granite4.2-3b-32k", "granite4.2:3b", "qwen2:7b", "llama3.1:8b",
    "unitedcybergcp/k8s-log-summarizer:latest", "unitedcybergcp/gemma4-log-analysis:latest", "gemma4:cloud",
)
EMBEDDING_MODEL = "nomic-embed-text"
EMBEDDING_DIM = 768  # nomic-embed-text


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KUBESEARCH_", env_file=None, extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://kubesearch@localhost:5432/kubesearch")
    ollama_url: str = "http://localhost:11434"
    zinc_url: str = "http://localhost:4080"
    zinc_read_token: SecretStr = SecretStr("")  # scope "read": search logs
    zinc_ingest_token: SecretStr = SecretStr("")  # scope "ingest": write security events back
    core_shared_secret: SecretStr = SecretStr("")  # HMAC key shared with the Go server
    summarizer_model: str = DEFAULT_MODEL
    ask_model: str = ""  # model the Ask assistant uses when the request names none; empty means summarizer_model
    ask_allow_cloud_models: bool = True  # accept any Ollama cloud name (name:cloud, name:size-cloud); the prompt then leaves this host. False: only listed or installed ones
    ask_allowed_models: str = ",".join(ASK_MODELS)  # comma-separated; the models a request may name
    fallback_model: str = FALLBACK_MODEL
    embedding_model: str = EMBEDDING_MODEL
    cluster_name: str = "this cluster"  # shown in the console header
    # Which Kubernetes distribution the advice assumes: auto (detect from the nodes), or kubernetes, microk8s, kind, minikube, docker-desktop, k3s.
    distro: str = "auto"
    log_index: str = "k8s-logs"
    security_index: str = "security-findings"
    # L0 observe, L1 summarize, L2 propose, L3 execute after human approval (ADR-010).
    autonomy: str = "L2"
    # Executing an approved action also needs this explicit switch. Off by default.
    l3_execute: bool = False
    approval_ttl_hours: int = 24
    # Lets the person who filed a risk acceptance or tool-upgrade request decide it. Off: someone else must. For a single-operator setup only.
    allow_self_approval: bool = False
    # The longest a risk acceptance may last. A waiver ends on its date and the finding reopens.
    risk_acceptance_max_days: int = 90
    # How the model returns structured output: "native" (JSON schema constrained by Ollama) or "tool".
    agent_output_mode: str = "native"
    # The assistant calls tools, and Ollama's native structured output constrains every reply to the schema, so it
    # cannot call a tool. It returns its answer through a tool call instead.
    assistant_output_mode: str = "tool"
    # "pipeline": the server gathers alerts, cited log lines and runbooks and the model answers from them with no tools
    # (reliable on small local models). "tools": the model chooses tool calls itself (needs a model that follows the
    # tool protocol well).
    assistant_mode: str = "pipeline"
    # Alert delivery. Both are off until configured. The secrets are read from the environment only and never stored.
    mattermost_webhook_url: SecretStr = SecretStr("")  # an incoming webhook (the URL is the credential)
    keep_url: str = ""  # e.g. http://keep-backend.keep.svc:8080
    keep_api_key: SecretStr = SecretStr("")  # sent as X-API-KEY
    slack_webhook_url: SecretStr = SecretStr("")  # a Slack incoming webhook (the URL is the credential)
    webhook_url: str = ""  # a generic receiver: gets signed JSON
    webhook_secret: SecretStr = SecretStr("")  # HMAC-SHA256 key for the generic webhook's signature header
    pagerduty_routing_key: SecretStr = SecretStr("")  # an Events API v2 integration key
    pagerduty_url: str = "https://events.pagerduty.com/v2/enqueue"
    smtp_host: str = ""  # email: host, port, optional login, sender and recipients (comma-separated)
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_tls: str = "starttls"  # starttls | ssl | none (none only for a local relay)
    notify_rate_per_minute: int = 30  # most messages sent to one channel in a minute; the rest wait
    notify_min_severity: str = "high"  # alerts below this are not sent
    # Channels a process may queue messages for without holding their credentials (comma-separated, not secret). The
    # agent sets this so it holds no webhook URL or API key; the core still checks its own credentials before every send.
    notify_channels: str = ""
    console_url: str = ""  # used to link back from a notification
    max_log_docs: int = 2000  # documents fetched per summarization window
    request_timeout_s: float = 600.0  # a CPU-only model can take minutes
    mlflow_tracking_uri: str = ""  # optional MLflow GenAI tracing destination (e.g. http://mlflow-service.mlflow.svc.cluster.local:5000)
    mlflow_experiment_id: str = "4"  # existing MLflow experiment ID (agents/kubesearch-4083)
    # YAML list of accepted cosign risks ({repo, reason, expires}). Empty: config/cosign-accepted.yaml beside the package sources.
    cosign_accepted_path: str = ""
    # How long a k8sgpt "Service ... not ready endpoints" finding is held back (no notification) before it becomes an open alert.
    k8sgpt_endpoint_grace_min: int = 10

    def ask_models_static(self) -> set[str]:
        """Configured models and those listed in ask_allowed_models; Ollama's installed models are added by the caller."""
        listed = {m.strip() for m in self.ask_allowed_models.split(",") if m.strip()}
        return listed | ({self.ask_model, self.summarizer_model, self.fallback_model} - {""})

    def ask_model_allowed(self, name: str, installed: set[str] | frozenset[str] = frozenset()) -> bool:
        """Allowed: configured or listed models, models installed in Ollama, and Ollama cloud models (name:cloud, name:size-cloud)."""
        cloud = self.ask_allow_cloud_models and (name.endswith(":cloud") or name.endswith("-cloud"))
        return name in self.ask_models_static() or name in installed or cloud


@lru_cache
def get_settings() -> Settings:
    return Settings()
