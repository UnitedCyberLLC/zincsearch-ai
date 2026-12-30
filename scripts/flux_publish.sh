#!/usr/bin/env bash
# Publish k8s/ to the in-cluster registry that Flux watches, then reconcile.
# usage: scripts/flux_publish.sh
# The artifact is not signed (ADR-060): the open vulnerabilities are fixed first. The OCIRepository has no spec.verify.
# Needs flux and kubectl. Nothing leaves the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=oci://localhost:15000/kubesearch-manifests

kubectl -n flux-system port-forward svc/manifest-registry 15000:5000 >/dev/null 2>&1 & pf=$!
trap 'kill $pf 2>/dev/null' EXIT
sleep 3

out=$(flux push artifact "$REPO:latest" --path=k8s --source="local://kubesearch-ai" \
  --revision="$(git rev-parse --abbrev-ref HEAD)@sha1:$(git rev-parse HEAD)" --insecure-registry --output json)
digest=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
echo "pushed $digest"

# The OCIRepository is pinned by digest, so a new artifact is ignored until the pin moves to it.
kubectl -n flux-system patch ocirepository kubesearch-manifests --type merge -p "{\"spec\":{\"ref\":{\"digest\":\"$digest\"}}}"
flux reconcile source oci kubesearch-manifests -n flux-system
flux reconcile kustomization kubesearch -n flux-system
