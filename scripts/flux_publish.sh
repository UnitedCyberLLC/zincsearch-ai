#!/usr/bin/env bash
# Publish k8s/ to the in-cluster registry that Flux watches, sign the artifact, then reconcile.
# usage: scripts/flux_publish.sh [--sign]
# Artifact signing is OFF by default (ADR-039): the OCIRepository has no `verify` block while the open vulnerabilities are fixed.
# Pass --sign to sign (and verify) the artifact; that only helps once spec.verify is restored in gitops/flux-sync.yaml.
# Needs flux and kubectl, and cosign with --sign. A signed artifact is signed with the same key as the BOM
# (KUBESEARCH_BOM_KEY, default ~/.config/unitedcyber/cosign.key); the public key is ai-bom/cosign.pub.
# Signing prompts for the key passphrase unless COSIGN_PASSWORD is set. Nothing leaves the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${KUBESEARCH_BOM_KEY:-$HOME/.config/unitedcyber/cosign.key}"
PUB="${KUBESEARCH_BOM_PUB:-ai-bom/cosign.pub}"
REPO=oci://localhost:15000/kubesearch-manifests
sign=0; [ "${1:-}" = "--sign" ] && sign=1

if [ "$sign" = 1 ]; then
  command -v cosign >/dev/null || { echo "flux_publish.sh: cosign is required (or omit --sign)" >&2; exit 1; }
  [ -r "$KEY" ] || { echo "flux_publish.sh: signing key not found: $KEY" >&2; exit 1; }
  if [ -z "${COSIGN_PASSWORD+x}" ]; then
    [ -t 0 ] || { echo "flux_publish.sh: set COSIGN_PASSWORD or run it in a terminal" >&2; exit 1; }
    read -r -s -p "Passphrase for $KEY: " COSIGN_PASSWORD; echo
    export COSIGN_PASSWORD
  fi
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

# The OCIRepository is pinned by digest, so a new artifact is ignored until the pin moves to it. With --sign the signature was checked above.
kubectl -n flux-system patch ocirepository kubesearch-manifests --type merge -p "{\"spec\":{\"ref\":{\"digest\":\"$digest\"}}}"
flux reconcile source oci kubesearch-manifests -n flux-system
flux reconcile kustomization kubesearch -n flux-system
