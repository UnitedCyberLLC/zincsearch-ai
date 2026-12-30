"""Housekeeping the agent does on its own, with a record, instead of waiting for an approval (ADR-059).

- Retire the findings of images that no longer run, so a replaced image stops counting and appears once in the inventory.
- Take an accepted vulnerability back to open when a fix exists, so Accepted holds only vulnerabilities with nothing to upgrade to.

Each action writes an audit entry (actor `agent:steward`) that the patch report reads. Nothing here touches a cluster workload.
"""

from __future__ import annotations

import re
from typing import Any

from . import db
from .repo import Conn

ACTOR = "agent:steward"
# Scan targets that are not container images (cluster benchmark, source tree, repository): never retired.
_NOT_IMAGES = re.compile(r"^(cis|source|k8s|repo|fs|config|sbom):", re.I)


def is_image(target: str) -> bool:
    return bool(target) and not _NOT_IMAGES.match(target)


def _digest(ref: str) -> str | None:
    return ref.partition("@")[2] or None


_HUB = {"docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}


def canonical(ref: str) -> tuple[str, str | None, str | None]:
    """(repository, tag, digest) with the registry spelled out, so `busybox`, `library/busybox:latest` and
    `docker.io/library/busybox:latest` are one image. A reference with neither tag nor digest means :latest."""
    name, _, digest = ref.strip().lower().partition("@")
    head, _, last = name.rpartition("/")
    last, _, tag = last.partition(":")
    first = head.partition("/")[0]
    has_registry = bool(head) and ("." in first or ":" in first or first == "localhost")
    if not has_registry:
        head = f"{head}/" if head else "library/"
        head = "docker.io/" + head.rstrip("/")  # `busybox` is docker.io/library/busybox, `user/image` is docker.io/user/image
    elif first in _HUB:
        head = "docker.io" + head[len(first):]
        if head == "docker.io":
            head = "docker.io/library"  # docker.io/busybox
    repo = f"{head}/{last}".lower()
    return repo, (tag or ("latest" if not digest else None)), digest or None


def still_running(target: str, running: set[str]) -> bool:
    """False only when the image certainly does not run. Whenever the comparison is uncertain it says True, because retiring an
    image that runs would hide its vulnerabilities. `running` holds the pods' image references and, as `repo@sha256:...`, the
    digests the pods actually run (their imageID)."""
    t_repo, t_tag, t_digest = canonical(target)
    entries = [canonical(r) for r in running]
    same_repo = [e for e in entries if e[0] == t_repo]
    if not same_repo:
        return False  # no running image has this repository
    if t_digest:
        if any(e[2] == t_digest for e in same_repo):
            return True
        # A digest differs. That is certain only when every running copy of this repository has a known digest.
        return any(e[2] is None for e in same_repo)
    if any(e[1] == t_tag for e in same_repo):
        return True
    # A tag-form scan of a repository that runs only digest-pinned: the report may have been sent under the tag name. Keep it.
    return any(e[1] is None for e in same_repo)


def retire_stale_images(conn: Conn, running: set[str], default_cluster: str) -> dict[str, Any]:
    """Close the open and auto-accepted Trivy findings of images that no longer run on the configured cluster.

    An empty `running` set means the cluster could not be read, not that nothing runs: nothing is retired then."""
    if not running:
        return {"skipped": "the running images could not be listed", "retired": []}
    targets = [r["target"] for r in conn.execute(
        "SELECT DISTINCT target FROM findings WHERE scanner='trivy' AND kind='vulnerability' AND status IN ('open','accepted') "
        "AND coalesce(cluster, %s) = %s", (default_cluster, default_cluster)).fetchall()]
    stale = [t for t in targets if is_image(t) and not still_running(t, running)]
    retired = []
    for t in stale:
        rows = conn.execute(
            "UPDATE findings SET status='resolved', resolved_at=now() WHERE scanner='trivy' AND kind='vulnerability' AND target=%s "
            "AND status IN ('open','accepted') AND coalesce(cluster, %s) = %s RETURNING fingerprint", (t, default_cluster, default_cluster)).fetchall()
        conn.execute("UPDATE governance_requests SET status='expired' WHERE kind='risk_acceptance' AND status IN ('pending','approved') AND subject = ANY(%s)",
                     ([r["fingerprint"] for r in rows],))
        db.audit(conn, ACTOR, "inventory.retire_stale", "image", t[:200], {"findings": len(rows), "cluster": default_cluster, "why": "image no longer runs"})
        retired.append({"image": t, "findings": len(rows)})
    return {"retired": retired}


def reopen_fixable_accepted(conn: Conn) -> dict[str, Any]:
    """Accepted is for vulnerabilities that cannot be patched. One that has a fixed version goes back to open, and any approved
    risk acceptance for it is expired, so the fix is counted and reported instead of hidden. The exception is a finding covered by
    an approved, unexpired acceptance that states why the fix cannot be used here (ADR-061): it stays accepted until that ends."""
    rows = conn.execute(
        "UPDATE findings SET status='open', data = data || jsonb_build_object('reopened_by_policy', to_jsonb(now()::text)) "
        "WHERE scanner IN ('trivy','grype') AND kind='vulnerability' AND status='accepted' AND coalesce(fixed_version,'') <> '' "
        # An owner-approved acceptance that explains in writing why the fix cannot be used (ADR-061) holds until it expires.
        "AND NOT EXISTS (SELECT 1 FROM governance_requests g WHERE g.kind='risk_acceptance' AND g.status='approved' "
        "AND (g.valid_until IS NULL OR g.valid_until > now()) AND g.payload->>'has_fix' = 'true' "
        "AND coalesce(g.payload->>'fix_unusable_reason','') <> '' "
        "AND (g.subject = findings.fingerprint OR g.payload->'fingerprints' ? findings.fingerprint)) "
        "RETURNING fingerprint").fetchall()
    if rows:
        conn.execute("UPDATE governance_requests SET status='expired' WHERE kind='risk_acceptance' AND status IN ('pending','approved') AND subject = ANY(%s)",
                     ([r["fingerprint"] for r in rows],))
        db.audit(conn, ACTOR, "findings.reopen_fixable", "findings", "accepted-with-fix", {"findings": len(rows), "why": "a fix exists; Accepted is for no-fix only"})
    return {"reopened": len(rows)}


def run(conn: Conn, running: set[str], default_cluster: str) -> dict[str, Any]:
    out = {**retire_stale_images(conn, running, default_cluster), **reopen_fixable_accepted(conn)}
    from . import governance  # local import: governance imports repo, as this module does
    out["no_fix_acceptances"] = governance.sync_no_fix_acceptances(conn)
    return out
