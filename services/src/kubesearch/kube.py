"""Kubernetes access. Reads use a read-only ServiceAccount; the only writes are the two L3 actions."""

from __future__ import annotations

import re

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class PodInfo:
    namespace: str
    name: str
    phase: str
    owner_kind: str | None  # ReplicaSet, StatefulSet, DaemonSet, Job ... None for a bare pod
    owner_name: str | None
    restarts: int


@dataclass(frozen=True)
class DeploymentInfo:
    namespace: str
    name: str
    replicas: int
    ready: int
    has_hpa: bool


class KubeError(RuntimeError):
    pass


class Kube(Protocol):
    """What the service needs from a cluster. Tests substitute a fake; nothing else touches the API."""

    def reachable(self) -> bool: ...
    def pod_info(self, namespace: str, name: str) -> PodInfo | None: ...
    def deployment_info(self, namespace: str, name: str) -> DeploymentInfo | None: ...
    def events(self, namespace: str, limit: int = 50) -> list[dict[str, Any]]: ...
    def delete_pod(self, namespace: str, name: str) -> dict[str, Any]: ...
    def scale_deployment(self, namespace: str, name: str, replicas: int) -> dict[str, Any]: ...


class RealKube:
    """kubernetes-client wrapper. Credentials come from the in-cluster ServiceAccount or kubeconfig."""

    def __init__(self) -> None:
        from kubernetes import client, config  # imported lazily: the module is heavy

        try:
            config.load_incluster_config()
        except Exception:
            config.load_kube_config()
        self._core = client.CoreV1Api()
        self._apps = client.AppsV1Api()
        self._hpa = client.AutoscalingV2Api()

    def reachable(self) -> bool:
        try:
            self._core.get_api_resources()
            return True
        except Exception:
            return False

    def pod_info(self, namespace: str, name: str) -> PodInfo | None:
        from kubernetes.client.rest import ApiException

        try:
            p = self._core.read_namespaced_pod(name, namespace)
        except ApiException as e:
            if e.status == 404:
                return None
            raise KubeError(f"reading pod: HTTP {e.status}") from e
        owner = next((o for o in (p.metadata.owner_references or []) if o.controller), None)
        restarts = sum(cs.restart_count for cs in (p.status.container_statuses or []))
        return PodInfo(namespace, name, p.status.phase or "Unknown", owner.kind if owner else None, owner.name if owner else None, restarts)

    def deployment_info(self, namespace: str, name: str) -> DeploymentInfo | None:
        from kubernetes.client.rest import ApiException

        try:
            d = self._apps.read_namespaced_deployment(name, namespace)
        except ApiException as e:
            if e.status == 404:
                return None
            raise KubeError(f"reading deployment: HTTP {e.status}") from e
        try:
            hpas = self._hpa.list_namespaced_horizontal_pod_autoscaler(namespace).items
            has_hpa = any(h.spec.scale_target_ref.kind == "Deployment" and h.spec.scale_target_ref.name == name for h in hpas)
        except Exception:
            has_hpa = False
        return DeploymentInfo(namespace, name, d.spec.replicas or 0, d.status.ready_replicas or 0, has_hpa)

    def workload_label(self, kind: str, namespace: str, name: str, label: str) -> str | None:
        """One label from a workload's pod template (read-only; used to learn a pinned version)."""
        from kubernetes.client.rest import ApiException

        try:
            w = self._apps.read_namespaced_daemon_set(name, namespace) if kind == "daemonset" else self._apps.read_namespaced_deployment(name, namespace)
        except ApiException as e:
            if e.status == 404:
                return None
            raise KubeError(f"reading {kind}: HTTP {e.status}") from e
        return (w.spec.template.metadata.labels or {}).get(label)

    def workload_images(self) -> list[dict[str, str]]:
        """Every container image running in the cluster, with its namespace, owning resource and container name."""
        out = []
        for p in self._core.list_pod_for_all_namespaces().items:
            owner = next((o for o in (p.metadata.owner_references or []) if o.controller), None)
            kind, name = (owner.kind, owner.name) if owner else ("Pod", p.metadata.name)
            suffix = (p.metadata.labels or {}).get("pod-template-hash")
            if kind == "ReplicaSet" and suffix and name.endswith("-" + suffix):
                kind, name = "Deployment", name[: -len(suffix) - 1]
            ids = {}
            for st in [*(p.status.init_container_statuses or []), *(p.status.container_statuses or [])]:
                m = re.search(r"sha256:[0-9a-f]{64}", st.image_id or "")
                if m:
                    ids[st.name] = m.group(0)
            for c in [*(p.spec.init_containers or []), *p.spec.containers]:
                out.append({"namespace": p.metadata.namespace, "resource": f"{kind}/{name}", "component": c.name, "image": c.image,
                            "digest": ids.get(c.name, "")})
        return out

    def events(self, namespace: str, limit: int = 50) -> list[dict[str, Any]]:
        evs = self._core.list_namespaced_event(namespace, limit=limit).items
        evs.sort(key=lambda e: e.last_timestamp or e.event_time or e.metadata.creation_timestamp, reverse=True)
        return [
            {"type": e.type, "reason": e.reason, "object": f"{e.involved_object.kind}/{e.involved_object.name}", "message": (e.message or "")[:500], "count": e.count}
            for e in evs[:limit]
        ]

    def nodes(self) -> list[dict[str, Any]]:
        """Facts that identify the distribution. Labels are filtered to a short allowlist; nothing else is read."""
        out = []
        for n in self._core.list_node().items:
            labels = n.metadata.labels or {}
            info = n.status.node_info
            out.append({
                "name": n.metadata.name,
                "labels": {k: v for k, v in labels.items() if k.startswith(("microk8s.io/", "minikube.k8s.io/", "node.kubernetes.io/instance-type"))},
                "kubelet_version": getattr(info, "kubelet_version", "") or "",
                "os_image": getattr(info, "os_image", "") or "",
                "provider_id": (n.spec.provider_id or ""),
            })
        return out

    def delete_pod(self, namespace: str, name: str) -> dict[str, Any]:
        self._core.delete_namespaced_pod(name, namespace)
        return {"deleted": f"{namespace}/{name}"}

    def scale_deployment(self, namespace: str, name: str, replicas: int) -> dict[str, Any]:
        self._apps.patch_namespaced_deployment_scale(name, namespace, {"spec": {"replicas": replicas}})
        return {"scaled": f"{namespace}/{name}", "replicas": replicas}
