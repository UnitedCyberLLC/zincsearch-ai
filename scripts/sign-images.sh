#!/usr/bin/env bash
# Sign the first-party images that run in the cluster (localhost:32000/*) with the image-signing key,
# then verify each signature. Images that already verify are skipped.
#
#   scripts/sign-images.sh              # sign and verify every running first-party image
#   scripts/sign-images.sh --check      # only verify; sign nothing, exit 1 if any image is unsigned
#   scripts/sign-images.sh --ask-passphrase   # prompt for the key passphrase (only if you gave the key one)
#   scripts/sign-images.sh IMAGE...     # act on the given images instead of the running ones
#
# Keys (create once; the private key never enters the repository):
#   COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix ~/.config/unitedcyber/image-signing
#   chmod 600 ~/.config/unitedcyber/image-signing.key
#   cp ~/.config/unitedcyber/image-signing.pub ai-bom/image-signing.pub
# Every signature carries the annotation signer=UnitedCyberLLC (override: KUBESEARCH_IMAGE_SIGNER) and verification
# requires it, so a signature made with the same key but without the identity does not count.
# Environment: KUBESEARCH_IMAGE_KEY, KUBESEARCH_IMAGE_PUB, KUBESEARCH_IMAGE_SIGNER, COSIGN_PASSWORD (empty by default; set it or use
# --ask-passphrase if the key has a passphrase). Third-party images are never signed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEY="${KUBESEARCH_IMAGE_KEY:-$HOME/.config/unitedcyber/image-signing.key}"
PUB="${KUBESEARCH_IMAGE_PUB:-$ROOT/ai-bom/image-signing.pub}"
REGISTRY_PREFIX="localhost:32000/"
SIGNER="${KUBESEARCH_IMAGE_SIGNER:-UnitedCyberLLC}"
CHECK_ONLY=0
ASK=0
images=()

for arg in "$@"; do
  case "$arg" in
    --check)   CHECK_ONLY=1 ;;
    --ask-passphrase) ASK=1 ;;
    -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*)        echo "unknown option: $arg" >&2; exit 2 ;;
    *)         images+=("$arg") ;;
  esac
done

command -v cosign >/dev/null || { echo "cosign is required on PATH" >&2; exit 1; }
[ -f "$PUB" ] || { echo "public key not found: $PUB (see the header for how to create it)" >&2; exit 1; }
if [ "$CHECK_ONLY" -eq 0 ]; then
  [ -f "$KEY" ] || { echo "private key not found: $KEY (see the header for how to create it)" >&2; exit 1; }
  # The key made by the header's command has no passphrase, so signing runs unattended by default.
  if [ "$ASK" -eq 1 ]; then read -r -s -p "key passphrase: " COSIGN_PASSWORD; echo; fi
  export COSIGN_PASSWORD="${COSIGN_PASSWORD-}"
fi

if [ "${#images[@]}" -eq 0 ]; then
  command -v kubectl >/dev/null || { echo "kubectl is required on PATH" >&2; exit 1; }
  mapfile -t images < <(kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{range .spec.initContainers[*]}{.image}{"\n"}{end}{end}' | grep "^$REGISTRY_PREFIX" | sort -u)
fi
[ "${#images[@]}" -gt 0 ] || { echo "no first-party images found" >&2; exit 1; }

verify() { cosign verify --key "$PUB" -a "signer=$SIGNER" --insecure-ignore-tlog=true --allow-insecure-registry "$1" >/dev/null 2>&1; }

signed=0; skipped=0; unsigned=0; failed=0
for img in "${images[@]}"; do
  case "$img" in "$REGISTRY_PREFIX"*) ;; *) echo "skip (not first-party)  $img"; continue ;; esac
  case "$img" in *@sha256:*) ;; *) echo "skip (not pinned by digest; sign by digest)  $img"; continue ;; esac
  if verify "$img"; then echo "already signed   $img"; skipped=$((skipped + 1)); continue; fi
  if [ "$CHECK_ONLY" -eq 1 ]; then echo "UNSIGNED         $img"; unsigned=$((unsigned + 1)); continue; fi
  # Signed by digest, no transparency log (private registry). Cosign 3 needs the two flags below for a key
  # signature in the classic format, which is what `cosign verify --key` and flux_publish.sh read.
  if err="$(cosign sign --yes --key "$KEY" -a "signer=$SIGNER" --tlog-upload=false --allow-insecure-registry \
        --new-bundle-format=false --use-signing-config=false "$img" 2>&1)" && verify "$img"; then
    echo "signed+verified  $img"; signed=$((signed + 1))
  else
    echo "FAILED           $img" >&2; printf '%s\n' "$err" | grep -v '^$' | tail -3 | sed 's/^/    /' >&2
    failed=$((failed + 1))
  fi
done

echo "done: $signed signed, $skipped already signed, $unsigned unsigned, $failed failed"
[ "$failed" -eq 0 ] && [ "$unsigned" -eq 0 ]
