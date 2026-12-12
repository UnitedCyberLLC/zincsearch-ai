#!/usr/bin/env bash
# Build a first-party image, push it to the local registry, sign it by digest as UnitedCyberLLC and verify the signature.
# Every first-party image is built through this script (or signed afterwards with scripts/sign-images.sh), so none is
# deployed unsigned.
#
#   scripts/build-image.sh images/python python:20261212                  # context dir, repository name:tag
#   scripts/build-image.sh -f Dockerfile.services . services:20261212     # explicit Dockerfile
#   scripts/build-image.sh --no-cache images/uv uv:20261212
#
# The repository is localhost:32000/kubesearch-<name>. The last line printed is the digest pin to put in a manifest:
#   localhost:32000/kubesearch-<name>@sha256:...
# Keys, signer and passphrase handling are those of scripts/sign-images.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
dockerfile=(); extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    -f) dockerfile=(-f "$2"); shift 2 ;;
    --no-cache) extra+=(--no-cache); shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || { echo "usage: build-image.sh [-f Dockerfile] [--no-cache] CONTEXT NAME:TAG" >&2; exit 2; }
context="$1"; nametag="$2"
case "$nametag" in *:*) ;; *) echo "NAME:TAG needs a tag" >&2; exit 2 ;; esac
ref="localhost:32000/kubesearch-${nametag#kubesearch-}"

export OPENUI_TELEMETRY_DISABLED=1
(cd "$ROOT" && docker build -q "${extra[@]}" "${dockerfile[@]}" -t "$ref" "$context" >/dev/null)
digest="$(cd "$ROOT" && docker push "$ref" | awk '/digest: sha256:/ {print $3}')"
[ -n "$digest" ] || { echo "build-image: push did not report a digest" >&2; exit 1; }
pin="${ref%:*}@${digest}"
"$ROOT/scripts/sign-images.sh" "$pin" >&2
echo "$pin"
