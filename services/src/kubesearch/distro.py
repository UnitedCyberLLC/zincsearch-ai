"""Kubernetes distributions the assistant knows, and the official documentation it reads for each.

The advice for "why is my pod pending" is the same everywhere; where to find logs, how to reach a node and which
add-ons exist differ per distribution. The assistant therefore detects the distribution (or is told it), and
retrieves that distribution's current official documentation next to the generic Kubernetes pages.

Documentation is fetched from the sources below at the operator's request (`kubesearch-docs fetch`), stored in the
local database with its URL, licence and fetch time, and never committed to the repository. Licences were read from
each project's repository or site on 2026-10-15; `unverified` means they could not be confirmed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Source:
    url: str
    license: str
    license_url: str


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    aliases: tuple[str, ...]
    sources: tuple[Source, ...]
    # Short, stable facts the assistant may state without retrieval. Anything version-specific comes from the fetched docs.
    log_hints: tuple[str, ...] = field(default_factory=tuple)


K8S_LICENSE = ("CC-BY-4.0", "https://github.com/kubernetes/website/blob/main/LICENSE")

PROFILES: dict[str, Profile] = {
    "kubernetes": Profile(
        "kubernetes", "Kubernetes (upstream)", ("kubernetes", "k8s", "kubeadm", "kubectl"),
        tuple(Source(f"https://kubernetes.io/docs/{p}", *K8S_LICENSE) for p in (
            "tasks/debug/debug-application/debug-pods/",
            "tasks/debug/debug-application/debug-running-pod/",
            "tasks/debug/debug-application/determine-reason-pod-failure/",
            "tasks/debug/debug-application/debug-service/",
            "concepts/cluster-administration/logging/",
            "tasks/debug/debug-cluster/",
        )),
        ("kubectl logs POD -c CONTAINER --previous shows the last terminated container",
         "kubectl describe pod POD lists events and last state"),
    ),
    "microk8s": Profile(
        "microk8s", "MicroK8s", ("microk8s", "micro k8s", "snap.microk8s"),
        (Source("https://microk8s.io/docs/troubleshooting", "CC-BY-SA-3.0", "https://canonical.com/microk8s/docs"),
         Source("https://microk8s.io/docs/command-reference", "CC-BY-SA-3.0", "https://canonical.com/microk8s/docs")),
        ("kubectl is run as `microk8s kubectl`", "`microk8s inspect` collects service logs and checks the node"),
    ),
    "kind": Profile(
        "kind", "kind", ("kind", "kubernetes in docker", "kind-control-plane"),
        (Source("https://kind.sigs.k8s.io/docs/user/quick-start/", "CC-BY-4.0", "https://github.com/kubernetes-sigs/kind/blob/main/site/LICENSE"),
         Source("https://kind.sigs.k8s.io/docs/user/known-issues/", "CC-BY-4.0", "https://github.com/kubernetes-sigs/kind/blob/main/site/LICENSE")),
        ("nodes are Docker containers", "`kind export logs` collects cluster logs"),
    ),
    "minikube": Profile(
        "minikube", "minikube", ("minikube",),
        (Source("https://minikube.sigs.k8s.io/docs/handbook/troubleshooting/", "Apache-2.0", "https://github.com/kubernetes/minikube/blob/master/LICENSE"),
         Source("https://minikube.sigs.k8s.io/docs/commands/logs/", "Apache-2.0", "https://github.com/kubernetes/minikube/blob/master/LICENSE"),
         Source("https://minikube.sigs.k8s.io/docs/start/", "Apache-2.0", "https://github.com/kubernetes/minikube/blob/master/LICENSE")),
        ("`minikube logs` prints the logs of the cluster components",),
    ),
    "docker-desktop": Profile(
        "docker-desktop", "Docker Desktop Kubernetes", ("docker desktop", "docker-desktop", "docker for desktop"),
        (Source("https://docs.docker.com/desktop/use-desktop/kubernetes/", "Apache-2.0", "https://github.com/docker/docs/blob/main/LICENSE"),
         Source("https://docs.docker.com/desktop/troubleshoot-and-support/troubleshoot/", "Apache-2.0", "https://github.com/docker/docs/blob/main/LICENSE")),
        ("a single node named docker-desktop", "Kubernetes is switched on in Docker Desktop settings"),
    ),
    "k3s": Profile(
        "k3s", "K3s", ("k3s", "rancher k3s"),
        (Source("https://docs.k3s.io/faq", "CC-BY-4.0", "https://github.com/k3s-io/docs/blob/main/LICENSE"),
         Source("https://docs.k3s.io/advanced", "CC-BY-4.0", "https://github.com/k3s-io/docs/blob/main/LICENSE")),
        ("kubectl is available as `k3s kubectl`",),
    ),
}

# Hosts the fetcher may contact (and be redirected to). Anything else is refused.
ALLOWED_HOSTS = frozenset({"kubernetes.io", "microk8s.io", "canonical.com", "kind.sigs.k8s.io", "minikube.sigs.k8s.io", "docs.docker.com", "docs.k3s.io"})

SPECIFIC = tuple(i for i in PROFILES if i != "kubernetes")


def mentioned(text: str) -> str | None:
    """A distribution the user named, if exactly one distinguishable name appears (not just 'kubectl')."""
    low = text.lower()
    hits = [pid for pid in SPECIFIC if any(re.search(rf"(?<![a-z0-9]){re.escape(a)}(?![a-z0-9])", low) for a in PROFILES[pid].aliases)]
    return hits[0] if len(hits) == 1 else None


def detect(nodes: list[dict[str, Any]]) -> str | None:
    """Identify the distribution from node facts. Returns None when the nodes look like plain upstream or are unknown."""
    for n in nodes:
        labels, kubelet = n.get("labels") or {}, str(n.get("kubelet_version") or "")
        name, os_image, pid = str(n.get("name") or ""), str(n.get("os_image") or ""), str(n.get("provider_id") or "")
        if any(k.startswith("microk8s.io/") for k in labels):
            return "microk8s"
        if any(k.startswith("minikube.k8s.io/") for k in labels):
            return "minikube"
        if pid.startswith("kind://"):
            return "kind"
        if "+k3s" in kubelet:
            return "k3s"
        if name == "docker-desktop" or "docker desktop" in os_image.lower():
            return "docker-desktop"
    return None


def resolve(setting: str, nodes: list[dict[str, Any]] | None, question: str = "") -> str:
    """What to assume: the user's words win, then the operator's setting, then what the nodes show, then upstream."""
    named = mentioned(question)
    if named:
        return named
    if setting and setting != "auto":
        return setting if setting in PROFILES else "kubernetes"
    return (detect(nodes) if nodes else None) or "kubernetes"
