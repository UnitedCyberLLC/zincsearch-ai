"""Cosign verification results.

Accepts the JSON `cosign verify` prints on success (an array of signature payloads), or an envelope
`{"image": "...", "verified": false, "error": "..."}` for a failed or recorded check.
"""

from __future__ import annotations

import os
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from ..config import get_settings
from ..models import AlertIn, FindingIn, ParsedReport
from .common import ReportError, as_list, text

MAX_ACCEPT_DAYS = 365
ACCEPTED_PREFIX = "Accepted risk: "
_DEFAULT_ACCEPTED = Path(__file__).resolve().parents[3] / "config" / "cosign-accepted.yaml"


def image_repo(image: str) -> str:
    """The image reference without @digest and without a trailing :tag (a colon before the last '/' is a registry port)."""
    ref = image.split("@", 1)[0]
    head, slash, last = ref.rpartition("/")
    return head + slash + last.split(":", 1)[0]


def _today() -> date:
    return date.today()


def load_accepted(path: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    """Read and validate the accepted-risk file. A missing file is an empty list; a bad entry raises ReportError."""
    p = Path(path) if path else (Path(get_settings().cosign_accepted_path or _DEFAULT_ACCEPTED))
    if not p.is_file():
        return []
    try:
        raw = yaml.safe_load(p.read_text()) or []
    except (yaml.YAMLError, OSError) as e:
        raise ReportError(f"cosign: cannot read accepted-risk file: {e}") from e
    if not isinstance(raw, list):
        raise ReportError("cosign: accepted-risk file must be a list")
    today, out = _today(), []
    for i, e in enumerate(raw):
        if not isinstance(e, dict):
            raise ReportError(f"cosign: accepted entry {i} is not a mapping")
        repo, reason, exp = str(e.get("repo") or "").strip(), str(e.get("reason") or "").strip(), e.get("expires")
        if not repo:
            raise ReportError(f"cosign: accepted entry {i} has no repo")
        if not reason:
            raise ReportError(f"cosign: accepted entry {repo} has no reason")
        try:
            expires = exp if isinstance(exp, date) else date.fromisoformat(str(exp))
        except ValueError as err:
            raise ReportError(f"cosign: accepted entry {repo} has no valid expires date") from err
        if (expires - today).days > MAX_ACCEPT_DAYS:
            raise ReportError(f"cosign: accepted entry {repo} expires more than {MAX_ACCEPT_DAYS} days from today")
        out.append({"repo": repo, "reason": reason, "expires": expires})
    return out


def accepted_entry(repo: str, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The unexpired entry that covers `repo` (exact, or a trailing '/*' prefix), or None."""
    today = _today()
    for e in entries:
        if e["expires"] < today:
            continue
        pat = e["repo"]
        if pat == repo or (pat.endswith("/*") and repo.startswith(pat[:-1])):
            return e
    return None


def parse(report: Any, target: str | None = None) -> ParsedReport:
    if isinstance(report, dict) and "image" in report:
        image = text(report.get("image"), 300)
        verified = bool(report.get("verified"))
        err = text(report.get("error"), 300)
        sigs = len(as_list(report.get("signatures")))
        checked_at = text(report.get("checked_at"), 40)
    elif isinstance(report, list) and report and all(isinstance(x, dict) for x in report):
        refs = {text((x.get("critical") or {}).get("identity", {}).get("docker-reference"), 300) for x in report if isinstance(x.get("critical"), dict)}
        digests = {text((x.get("critical") or {}).get("image", {}).get("docker-manifest-digest"), 100) for x in report if isinstance(x.get("critical"), dict)}
        refs.discard(None), digests.discard(None)
        if not refs:
            raise ReportError("cosign: not a `cosign verify` result (no critical.identity)")
        image = target or sorted(refs)[0]
        if digests:
            image = f"{image}@{sorted(digests)[0]}"
        verified, err, sigs, checked_at = True, None, len(report), None
    else:
        raise ReportError("cosign: expected a `cosign verify` JSON array or an {image, verified} object")
    image = target or image
    if not image:
        raise ReportError("cosign: no image; pass ?target=")

    sev = "info" if verified else "high"
    title = f"Signature verified ({sigs} signature(s))" if verified else f"Signature verification FAILED: {err or 'no valid signature'}"
    finding = FindingIn(
        scanner="cosign", kind="signature", target=image, component=image, severity=sev, title=title,
        data={"verified": verified, "signatures": sigs, "checked_at": checked_at},
    )
    alerts = []
    if not verified:
        repo = image_repo(image)
        ref_tag = image.split("@", 1)[0][len(repo):].lstrip(":") or None
        digest = image.split("@", 1)[1] if "@" in image else None
        summary = f"{image}: {err or 'No valid cosign signature was found for this image.'}"
        title, sev_alert = f"Unsigned or invalid image signature: {repo}", "high"
        accepted = accepted_entry(repo, load_accepted())
        if accepted:
            title, sev_alert = ACCEPTED_PREFIX + title, "info"
            summary += f" Accepted until {accepted['expires'].isoformat()}: {accepted['reason']}"
        alerts.append(
            AlertIn(
                fingerprint=f"cosign:unsigned:{repo}|", title=title, severity=sev_alert, source="cosign", summary=summary,
                evidence=[{"image": image, "tag": ref_tag, "digest": digest}],
            )
        )
    return ParsedReport(scanner="cosign", target=image, findings=[finding], alerts=alerts, meta={"verified": verified})
