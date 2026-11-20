#!/usr/bin/env bash
# Publish k8s/ to the in-cluster registry that Flux watches, then reconcile.
# usage: scripts/flux_publish.sh   (needs the flux CLI and kubectl; pushes nothing outside the cluster)
set -euo pipefail
cd "$(dirname "$0")/.."
kubectl -n flux-system port-forward svc/manifest-registry 15000:5000 >/dev/null 2>&1 & pf=$!
trap 'kill $pf 2>/dev/null' EXIT
sleep 3
flux push artifact oci://localhost:15000/kubesearch-manifests:latest --path=k8s \
  --source="local://kubesearch-ai" --revision="$(git rev-parse --abbrev-ref HEAD)@sha1:$(git rev-parse HEAD)" --insecure-registry
flux reconcile source oci kubesearch-manifests -n flux-system
flux reconcile kustomization kubesearch -n flux-system
