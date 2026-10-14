"""What an approved proposal would change, and the only two things it may do (L3).

The diff and blast radius shown to the approver are computed here from the live cluster, never taken
from the proposal: a model or a caller cannot write the text a human approves.
"""

from __future__ import annotations

from typing import Any

from .kube import Kube, KubeError
from .models import RestartPod, ScaleDeployment

CONTROLLED_BY = {"ReplicaSet", "StatefulSet", "DaemonSet", "Job"}


class ActionRejected(ValueError):
    """The proposal is not allowed or its target does not exist."""


def describe(action: RestartPod | ScaleDeployment, kube: Kube | None) -> tuple[str, str]:
    """Return (diff, blast_radius). Raises ActionRejected if the target is missing or unsafe."""
    try:
        reachable = kube is not None and kube.reachable()
    except Exception:  # noqa: BLE001 - an unreachable cluster must not crash proposal creation
        reachable = False

    if isinstance(action, RestartPod):
        diff = f"- pod {action.namespace}/{action.pod} (running)\n+ pod {action.namespace}/{action.pod} deleted; its controller creates a replacement"
        if not reachable:
            return diff, "Unknown: the cluster was not reachable, so the pod's controller could not be checked."
        try:
            info = kube.pod_info(action.namespace, action.pod)  # type: ignore[union-attr]
        except KubeError as e:
            raise ActionRejected(str(e)) from e
        if info is None:
            raise ActionRejected(f"pod {action.namespace}/{action.pod} does not exist")
        if info.owner_kind not in CONTROLLED_BY:
            raise ActionRejected(f"pod {action.pod} has no controller ({info.owner_kind or 'bare pod'}); deleting it would destroy it for good")
        return diff, (
            f"1 pod in {action.namespace}, owned by {info.owner_kind}/{info.owner_name}; phase {info.phase}, "
            f"{info.restarts} restart(s). Traffic to this replica is interrupted until the replacement is ready."
        )

    diff = f"~ deployment {action.namespace}/{action.deployment}: replicas -> {action.replicas}"
    if not reachable:
        return diff, "Unknown: the cluster was not reachable, so the current replica count could not be checked."
    try:
        d = kube.deployment_info(action.namespace, action.deployment)  # type: ignore[union-attr]
    except KubeError as e:
        raise ActionRejected(str(e)) from e
    if d is None:
        raise ActionRejected(f"deployment {action.namespace}/{action.deployment} does not exist")
    note = " A HorizontalPodAutoscaler manages it and may change this back." if d.has_hpa else ""
    return (
        f"~ deployment {d.namespace}/{d.name}: replicas {d.replicas} -> {action.replicas}",
        f"Changes capacity of {d.namespace}/{d.name} from {d.replicas} ({d.ready} ready) to {action.replicas}.{note}",
    )


def execute(action: RestartPod | ScaleDeployment, kube: Kube) -> dict[str, Any]:
    """Run an approved action. Callers must have checked autonomy, the switch and the approval."""
    if isinstance(action, RestartPod):
        return kube.delete_pod(action.namespace, action.pod)
    return kube.scale_deployment(action.namespace, action.deployment, action.replicas)
