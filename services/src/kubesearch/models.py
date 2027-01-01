"""Typed records shared by the API, the ingesters, the agent and the MCP server."""

from __future__ import annotations

import hashlib
import re
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# DNS-1123 label: what a Kubernetes namespace or object name may be.
_DNS = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_POD = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")

# Namespaces no automated action may touch.
PROTECTED_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


class FindingIn(BaseModel):
    """One normalized scanner result."""

    scanner: Literal["trivy", "grype", "cyclonedx", "cosign", "k8sgpt", "radar", "owasp-cve-lite", "drift"]
    kind: Literal["vulnerability", "signature", "sbom", "misconfiguration", "analysis", "drift"]
    target: str
    component: str | None = None
    version: str | None = None
    vuln_id: str | None = None
    severity: Severity
    fixed_version: str | None = None
    title: str | None = None
    status: Literal["open", "accepted"] = "open"
    cluster: str | None = None  # set at ingest; part of the fingerprint so two clusters running one image stay separate
    data: dict[str, Any] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        key = "\x1f".join(
            (self.scanner, self.kind, self.target, self.component or "", self.version or "", self.vuln_id or "", self.title if self.kind in ("analysis", "misconfiguration") else "")
        )
        if self.cluster:  # absent for rows stored before clusters existed, so their fingerprints do not change
            key += "\x1f" + self.cluster
        return hashlib.sha256(key.encode()).hexdigest()


class AlertIn(BaseModel):
    fingerprint: str
    title: str
    severity: Severity
    source: str
    namespace: str | None = None
    workload: str | None = None
    summary: str | None = None
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    threat: list[dict[str, Any]] = Field(default_factory=list)
    hold: bool = False  # a new alert starts 'suppressed' (no notification) until repo.upsert_report promotes it


class ParsedReport(BaseModel):
    """What an ingester extracts from a report."""

    scanner: str
    target: str
    findings: list[FindingIn] = Field(default_factory=list)
    alerts: list[AlertIn] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)
    cluster: str | None = None
    tool_version: str | None = None  # what the report says produced it, when it says


# ---------------------------------------------------------------- remediation actions (L2 / L3)
class RestartPod(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["restart_pod"] = "restart_pod"
    namespace: str
    pod: str

    @field_validator("namespace")
    @classmethod
    def _ns(cls, v: str) -> str:
        return _validate_namespace(v)

    @field_validator("pod")
    @classmethod
    def _pod(cls, v: str) -> str:
        if not _POD.match(v):
            raise ValueError("pod is not a valid Kubernetes name")
        return v


class ScaleDeployment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["scale_deployment"] = "scale_deployment"
    namespace: str
    deployment: str
    replicas: int = Field(ge=1, le=10)  # never to zero: that is an outage, not a remediation

    @field_validator("namespace")
    @classmethod
    def _ns(cls, v: str) -> str:
        return _validate_namespace(v)

    @field_validator("deployment")
    @classmethod
    def _dep(cls, v: str) -> str:
        if not _DNS.match(v):
            raise ValueError("deployment is not a valid Kubernetes name")
        return v


Action = Annotated[Union[RestartPod, ScaleDeployment], Field(discriminator="type")]


def _validate_namespace(v: str) -> str:
    if not _DNS.match(v):
        raise ValueError("namespace is not a valid Kubernetes name")
    if v in PROTECTED_NAMESPACES:
        raise ValueError(f"namespace {v} is protected: no automated action may target it")
    return v


class ProposalIn(BaseModel):
    """A remediation proposal. Diff and blast radius are NOT accepted from the caller: the server computes
    them, and a request that tries to supply them is refused rather than quietly ignored."""

    model_config = ConfigDict(extra="forbid")

    alert_id: int | None = None
    action: Action
    rationale: str = Field(min_length=1, max_length=2000)
    evidence: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
