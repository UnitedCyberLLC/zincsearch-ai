from __future__ import annotations

from typing import Any

from kubesearch.kube import DeploymentInfo, KubeError, PodInfo


class FakeKube:
    """In-memory cluster. Records every write so tests can prove what was (not) executed."""

    def __init__(self, up: bool = True) -> None:
        self.up = up
        self.pods = {("shop", "checkout-1"): PodInfo("shop", "checkout-1", "Running", "ReplicaSet", "checkout-abc", 4),
                     ("shop", "bare"): PodInfo("shop", "bare", "Running", None, None, 0)}
        self.deployments = {("shop", "checkout"): DeploymentInfo("shop", "checkout", 2, 2, False),
                            ("shop", "cart"): DeploymentInfo("shop", "cart", 3, 1, True)}
        self.writes: list[tuple[str, tuple]] = []

    def reachable(self) -> bool:
        return self.up

    def pod_info(self, namespace: str, name: str) -> PodInfo | None:
        return self.pods.get((namespace, name))

    def deployment_info(self, namespace: str, name: str) -> DeploymentInfo | None:
        return self.deployments.get((namespace, name))

    def events(self, namespace: str, limit: int = 50) -> list[dict[str, Any]]:
        return [{"type": "Warning", "reason": "BackOff", "object": "Pod/checkout-1", "message": "Back-off restarting failed container", "count": 9}]

    def delete_pod(self, namespace: str, name: str) -> dict[str, Any]:
        if not self.up:
            raise KubeError("cluster unreachable")
        self.writes.append(("delete_pod", (namespace, name)))
        return {"deleted": f"{namespace}/{name}"}

    def scale_deployment(self, namespace: str, name: str, replicas: int) -> dict[str, Any]:
        self.writes.append(("scale", (namespace, name, replicas)))
        return {"scaled": f"{namespace}/{name}", "replicas": replicas}
