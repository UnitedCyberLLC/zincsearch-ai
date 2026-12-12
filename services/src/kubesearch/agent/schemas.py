"""Typed agent outputs. The model's answer is data until it has passed these checks."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic.json_schema import SkipJsonSchema

from ..models import Severity, RestartPod, ScaleDeployment
from ..textutil import clean

# MITRE techniques the agent may cite. Names come from here, never from the model.
# Verify against the current ATT&CK and ATLAS releases before relying on them for reporting.
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1610": ("ATT&CK", "Deploy Container"),
    "T1611": ("ATT&CK", "Escape to Host"),
    "T1613": ("ATT&CK", "Container and Resource Discovery"),
    "T1609": ("ATT&CK", "Container Administration Command"),
    "T1552.007": ("ATT&CK", "Unsecured Credentials: Container API"),
    "T1496": ("ATT&CK", "Resource Hijacking"),
    "T1499": ("ATT&CK", "Endpoint Denial of Service"),
    "T1190": ("ATT&CK", "Exploit Public-Facing Application"),
    "T1195.002": ("ATT&CK", "Supply Chain Compromise: Compromise Software Supply Chain"),
    "T1204.003": ("ATT&CK", "User Execution: Malicious Image"),
    "T1525": ("ATT&CK", "Implant Internal Image"),
    "AML.T0051": ("ATLAS", "LLM Prompt Injection"),
    "AML.T0054": ("ATLAS", "LLM Jailbreak"),
    "AML.T0057": ("ATLAS", "LLM Data Leakage"),
    "AML.T0010": ("ATLAS", "ML Supply Chain Compromise"),
    "AML.T0020": ("ATLAS", "Poison Training Data"),
}
_KEY = re.compile(r"^[A-Za-z0-9._-]{1,200}/[A-Za-z0-9._:-]{1,200}$")


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    statement: str = Field(min_length=3, max_length=500, description="One factual observation drawn from the log clusters.")
    evidence: list[str] = Field(min_length=1, max_length=10, description="Evidence keys copied exactly from the data, e.g. k8s-logs/abc123.")

    @field_validator("statement")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean(v, 500)

    @field_validator("evidence")
    @classmethod
    def _keys(cls, v: list[str]) -> list[str]:
        for k in v:
            if k.lower().startswith("evidence:") or "‹" in k or "›" in k:
                raise ValueError(f"{k!r} is not an evidence key: copy the key only, without a label or placeholder")
            if not _KEY.match(k):
                raise ValueError(f"{k!r} is not an evidence key (index/document-id)")
        return v


class Technique(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(description="A technique id from the allowed list, e.g. T1496 or AML.T0051.")
    rationale: str = Field(min_length=3, max_length=300)
    framework: str = ""
    name: str = ""

    @field_validator("id")
    @classmethod
    def _known(cls, v: str) -> str:
        if v not in TECHNIQUES:
            if v.strip("‹›<> ") in {"NUM", "ID", "IP", "UUID", "HEX"}:
                raise ValueError(f"{v!r} is a placeholder, not a technique id; leave techniques empty or use one of {', '.join(sorted(TECHNIQUES))}")
            raise ValueError(f"{v!r} is not an allowed technique id; use one of {', '.join(sorted(TECHNIQUES))}")
        return v

    @field_validator("rationale")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean(v, 300)

    def model_post_init(self, _ctx: object) -> None:
        self.framework, self.name = TECHNIQUES[self.id]  # the catalog is the source of truth


class LogSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    headline: str = Field(min_length=3, max_length=200, description="One sentence: what is wrong or that nothing notable happened.")
    severity: Severity = Field(description="critical, high, medium, low or info.")
    suspected_cause: str | None = Field(default=None, max_length=500, description="The most likely cause, only if the data supports it.")
    findings: list[Finding] = Field(default_factory=list, max_length=8)
    namespaces: list[str] = Field(default_factory=list, max_length=10)
    techniques: list[Technique] = Field(default_factory=list, max_length=3)
    recommended_checks: list[str] = Field(default_factory=list, max_length=5, description="Read-only checks an operator can run next.")
    # Set by the server after the run (guardrails.calibrate / deterministic fallback), never by the model: hidden from its schema.
    severity_raw: SkipJsonSchema[str | None] = None
    severity_capped: SkipJsonSchema[bool] = False
    deterministic: SkipJsonSchema[bool] = False

    @field_validator("headline", "suspected_cause")
    @classmethod
    def _clean_text(cls, v: str | None) -> str | None:
        return clean(v, 500) if v is not None else None

    @field_validator("recommended_checks", "namespaces")
    @classmethod
    def _clean_list(cls, v: list[str]) -> list[str]:
        return [clean(x, 300) for x in v]

    def evidence_keys(self) -> set[str]:
        return {k for f in self.findings for k in f.evidence}


class RemediationProposal(BaseModel):
    """The agent's request for a human decision. Diff and blast radius are computed by the server."""

    model_config = ConfigDict(extra="forbid")
    action: RestartPod | ScaleDeployment = Field(discriminator="type")
    rationale: str = Field(min_length=3, max_length=1000)
    alert_id: int | None = None
    evidence: list[str] = Field(default_factory=list, max_length=10)



# Commands the assistant may SHOW. It never runs them; the person decides. Only read-only verbs, no shell syntax,
# nothing that prints Secrets or takes a credential on the command line.
_CMD_START = re.compile(
    r"^(?:(?:microk8s |k3s )?kubectl (?:get|describe|logs|top|events|version|explain|api-resources|cluster-info)"
    r"|microk8s (?:inspect|status|version)|minikube (?:logs|status|version|profile list)|kind (?:export logs|get (?:clusters|nodes)|version)"
    r"|docker (?:ps|logs|inspect|version|info)|k3s (?:--version)|journalctl -u [A-Za-z0-9_.@-]+)(?: |$)")
_CMD_BAD = re.compile(r"[;&|`$<>\\\n\r(){}]|--(?:token|password|username|as|raw)\b|\bsecrets?\b|--kubeconfig|-o\s*(?:yaml|json)\b.*\bsecret", re.I)


def safe_command(cmd: str) -> bool:
    cmd = cmd.strip()
    return 3 <= len(cmd) <= 200 and bool(_CMD_START.match(cmd)) and not _CMD_BAD.search(cmd)


class Answer(BaseModel):
    """What the interactive assistant returns. Proposals are recorded as pending approvals, never run."""

    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=4000)
    evidence: list[str] = Field(default_factory=list, max_length=20)
    runbooks: list[str] = Field(default_factory=list, max_length=5, description="Runbook slugs used.")
    proposal: RemediationProposal | None = Field(default=None, description="Optional: one action a person should approve. Only if the evidence clearly supports it.")
    steps: list[str] = Field(default_factory=list, max_length=6, description="Ordered things to check next, one short sentence each.")
    commands: list[str] = Field(default_factory=list, max_length=4, description="Read-only commands the person can run themselves (kubectl get/describe/logs, microk8s inspect ...). Never run by the system.")

    @field_validator("steps")
    @classmethod
    def _steps(cls, v: list[str]) -> list[str]:
        return [clean(x, 300) for x in v if x.strip()]

    @field_validator("commands")
    @classmethod
    def _commands(cls, v: list[str]) -> list[str]:
        # A command that is not plainly read-only is dropped rather than failing the whole answer.
        return [c.strip() for c in v if safe_command(c)]

    @field_validator("text")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean(v, 4000)

__all__ = ["Answer", "Finding", "LogSummary", "RemediationProposal", "Severity", "TECHNIQUES", "Technique"]
