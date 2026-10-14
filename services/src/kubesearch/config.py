"""Settings. Every value comes from the environment (prefix KUBESEARCH_); secrets are never logged."""

from __future__ import annotations

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Models the project is allowed to use. Each must be registered in ai-bom/inventory.yaml
# (properties.ollama-tag); `aibom check` fails on a model named here that is not.
DEFAULT_MODEL = "unitedcybergcp/k8s-log-summarizer:latest"
FALLBACK_MODEL = "granite4.2:3b"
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
    fallback_model: str = FALLBACK_MODEL
    embedding_model: str = EMBEDDING_MODEL
    log_index: str = "k8s-logs"
    security_index: str = "security-findings"
    # L0 observe, L1 summarize, L2 propose, L3 execute after human approval (ADR-010).
    autonomy: str = "L2"
    # Executing an approved action also needs this explicit switch. Off by default.
    l3_execute: bool = False
    approval_ttl_hours: int = 24
    max_log_docs: int = 2000  # documents fetched per summarization window
    request_timeout_s: float = 600.0  # a CPU-only model can take minutes


@lru_cache
def get_settings() -> Settings:
    return Settings()
