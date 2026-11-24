#!/usr/bin/env bash
# Publish k8s/ to the in-cluster registry that Flux watches, sign the artifact, then reconcile.
# usage: scripts/flux_publish.sh [--no-sign]
# Needs flux, kubectl and cosign. The artifact is signed with its own key (KUBESEARCH_FLUX_KEY, default
# ~/.config/unitedcyber/flux-artifact.key), which has no passphrase so publishing does not prompt (ADR-040). It is a different
# key from the BOM key. The public key is gitops/flux-artifact.pub and the Secret cosign-pub in flux-system. Nothing leaves the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${KUBESEARCH_FLUX_KEY:-$HOME/.config/unitedcyber/flux-artifact.key}"
PUB="${KUBESEARCH_FLUX_PUB:-gitops/flux-artifact.pub}"
REPO=oci://localhost:15000/kubesearch-manifests
sign=1; [ "${1:-}" = "--no-sign" ] && sign=0

if [ "$sign" = 1 ]; then
  command -v cosign >/dev/null || { echo "flux_publish.sh: cosign is required (or pass --no-sign)" >&2; exit 1; }
  [ -r "$KEY" ] || { echo "flux_publish.sh: signing key not found: $KEY" >&2; exit 1; }
  export COSIGN_PASSWORD="${COSIGN_PASSWORD-}"  # the artifact key has an empty passphrase
fi

kubectl -n flux-system port-forward svc/manifest-registry 15000:5000 >/dev/null 2>&1 & pf=$!
trap 'kill $pf 2>/dev/null' EXIT
sleep 3

out=$(flux push artifact "$REPO:latest" --path=k8s --source="local://kubesearch-ai" \
  --revision="$(git rev-parse --abbrev-ref HEAD)@sha1:$(git rev-parse HEAD)" --insecure-registry --output json)
digest=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
echo "pushed $digest"

if [ "$sign" = 1 ]; then
  # Signed by digest, so the signature covers exactly what was pushed. No transparency log: the registry is private.
  cosign sign --yes --key "$KEY" --tlog-upload=false --allow-insecure-registry \
    --new-bundle-format=false --use-signing-config=false "${REPO#oci://}@$digest"
  cosign verify --key "$PUB" --insecure-ignore-tlog=true --allow-insecure-registry \
    "${REPO#oci://}@$digest" >/dev/null && echo "signature verifies against $PUB"
fi

# The OCIRepository is pinned by digest, so a new artifact is ignored until the pin moves to it. The signature was checked above.
kubectl -n flux-system patch ocirepository kubesearch-manifests --type merge -p "{\"spec\":{\"ref\":{\"digest\":\"$digest\"}}}"
flux reconcile source oci kubesearch-manifests -n flux-system
flux reconcile kustomization kubesearch -n flux-system
