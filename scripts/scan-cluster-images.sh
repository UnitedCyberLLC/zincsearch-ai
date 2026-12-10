#!/usr/bin/env bash
# Scan every container and initContainer image currently running in the cluster with Trivy
# and (optionally) ingest the JSON reports into KubeSearch AI.
#
#   scripts/scan-cluster-images.sh --scan-only              # scan all running images into OUT_DIR (no token needed)
#   KUBESEARCH_TOKEN=<ingest token> scripts/scan-cluster-images.sh
#   KUBESEARCH_TOKEN=<ingest token> scripts/scan-cluster-images.sh --ingest-only  # ingest existing reports in OUT_DIR
#
# Besides vulnerabilities it records, per image, a CycloneDX SBOM (Trivy) and, for images in the local registry,
# the result of `cosign verify` against ai-bom/image-signing.pub, else ai-bom/cosign.pub (override: KUBESEARCH_COSIGN_PUB). "Unsigned" means
# no signature verifies with that key, so third-party images normally show as unsigned.
#
# Ingest sign-in, in order: KUBESEARCH_TOKEN; the token file ($TOKEN_FILE, default
# ~/.config/unitedcyber/kubesearch-ingest.token); else a prompt for console Basic auth.
#   scripts/scan-cluster-images.sh --setup-token   # one-time: sign in once, save an ingest-scope token (mode 600)
# An ingest token can only write reports; it cannot read anything back or create tokens. It expires
# (KUBESEARCH_TOKEN_TTL_HOURS, default 2160 = 90 days); run --setup-token again to renew it.
# Never stores or echoes the console password.
set -euo pipefail

SERVER="${KUBESEARCH_SERVER:-http://127.0.0.1:4083}"
API="${SERVER%/}"; [[ "$API" != */api ]] && API="$API/api"
CLUSTER="${KUBESEARCH_CLUSTER:-microk8s}"
OUT_DIR="${TRIVY_OUT_DIR:-/home/cyberseconion/ai-observability/test-results/kubesearch-trivy}"
MODE="both"
TOKEN_FILE="${KUBESEARCH_TOKEN_FILE:-$HOME/.config/unitedcyber/kubesearch-ingest.token}"
TOKEN_TTL="${KUBESEARCH_TOKEN_TTL_HOURS:-2160}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Prefer the image-signing key (scripts/sign-images.sh); fall back to the BOM key
COSIGN_PUB="${KUBESEARCH_COSIGN_PUB:-$ROOT/ai-bom/image-signing.pub}"
[ -f "$COSIGN_PUB" ] || COSIGN_PUB="$ROOT/ai-bom/cosign.pub"

for arg in "$@"; do
  case "$arg" in
    --scan-only)   MODE="scan" ;;
    --ingest-only) MODE="ingest" ;;
    --setup-token) MODE="token" ;;
    -h|--help)     sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$MODE" = "token" ]; then
  [ -t 0 ] || { echo "--setup-token needs an interactive terminal" >&2; exit 1; }
  read -r -p "console user [admin]: " KS_USER; KS_USER="${KS_USER:-admin}"
  read -r -s -p "console password: " KS_PASS; echo
  CURLRC="$(mktemp)"; chmod 600 "$CURLRC"; trap 'rm -f "$CURLRC"' EXIT
  printf 'user = "%s:%s"\n' "$KS_USER" "$KS_PASS" > "$CURLRC"; unset KS_PASS
  resp="$(curl -sS -w '\n%{http_code}' -K "$CURLRC" -H 'X-Requested-With: KubeSearch' -H 'Content-Type: application/json' \
    -d "{\"name\":\"scan-cluster-images\",\"scope\":\"ingest\",\"ttl_hours\":$TOKEN_TTL}" "$API/tokens")"
  code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
  [ "$code" = "200" ] || [ "$code" = "201" ] || { echo "token request failed: HTTP $code $(printf '%s' "$body" | head -c 160)" >&2; exit 1; }
  mkdir -p "$(dirname "$TOKEN_FILE")"; umask 077
  printf '%s' "$body" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  echo "saved an ingest token to $TOKEN_FILE (expires in ${TOKEN_TTL}h)"
  exit 0
fi

mkdir -p "$OUT_DIR"
MANIFEST="$OUT_DIR/manifest.tsv"

# --- Phase 1: Scan ---
if [ "$MODE" = "scan" ] || [ "$MODE" = "both" ]; then
  command -v trivy >/dev/null || { echo "trivy is required on PATH" >&2; exit 1; }
  command -v kubectl >/dev/null || { echo "kubectl is required on PATH" >&2; exit 1; }

  images="$(kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{range .spec.initContainers[*]}{.image}{"\n"}{end}{end}' | sort -u)"
  [ -n "$images" ] || { echo "no running images found" >&2; exit 1; }

  echo "Updating Trivy vulnerability DB once..."
  trivy image --download-db-only --quiet || true

  : > "$MANIFEST.tmp"
  ok=0; fail=0; idx=0
  total=$(printf '%s\n' "$images" | wc -l)

  while IFS= read -r img; do
    [ -n "$img" ] || continue
    idx=$((idx + 1))
    slug="$(printf '%s' "$img" | sha256sum | cut -c1-16)"
    out="$OUT_DIR/${slug}.json"
    extra=()
    [[ "$img" == localhost:* || "$img" == 127.0.0.1:* ]] && extra+=(--insecure)

    printf '[%2d/%d] scanning %s ... ' "$idx" "$total" "$img"
    if trivy image --skip-db-update --scanners vuln --format json --quiet "${extra[@]}" -o "$out" "$img" 2>"$OUT_DIR/${slug}.err"; then
      rm -f "$OUT_DIR/${slug}.err"
      printf '%s\t%s\n' "$img" "$out" >> "$MANIFEST.tmp"
      size="$(stat -c%s "$out")"
      echo "ok (${size} bytes)"
      # SBOM (best effort: a failure here must not fail the vulnerability scan)
      if ! trivy image --skip-db-update --format cyclonedx --quiet "${extra[@]}" -o "$OUT_DIR/${slug}.cdx.json" "$img" 2>/dev/null; then
        rm -f "$OUT_DIR/${slug}.cdx.json"; echo "        (no SBOM for $img)"
      fi
      # Signature check against this repository's key, for every image
      rm -f "$OUT_DIR/${slug}.cosign.json"
      if command -v cosign >/dev/null && [ -f "$COSIGN_PUB" ]; then
        verdict="$(cosign verify --key "$COSIGN_PUB" --insecure-ignore-tlog=true --allow-insecure-registry "$img" 2>&1)" && v=true || v=false
        python3 - "$img" "$v" "$verdict" > "$OUT_DIR/${slug}.cosign.json" <<'PY'
import json, sys, datetime
img, v, out = sys.argv[1], sys.argv[2] == "true", sys.argv[3]
sigs = 0
if v:
    try: sigs = len(json.loads(out[out.index("["):]))
    except Exception: sigs = 1
err = None if v else ([l for l in out.splitlines() if l.startswith("Error")] or ["no valid signature"])[0][:250]
if err: err += " (checked against this repository's key)"
print(json.dumps({"image": img, "verified": v, "error": err, "signatures": [{}] * sigs,
                  "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}))
PY
        echo "        signature: $v"
      fi
      ok=$((ok + 1))
    else
      echo "FAILED ($(head -n 1 "$OUT_DIR/${slug}.err"))"
      rm -f "$out"
      fail=$((fail + 1))
    fi
  done <<<"$images"

  mv "$MANIFEST.tmp" "$MANIFEST"
  echo "Scan complete: $ok succeeded, $fail failed (manifest: $MANIFEST)"
fi

# --- Phase 2: Ingest ---
if [ "$MODE" = "ingest" ] || [ "$MODE" = "both" ]; then
  [ -s "$MANIFEST" ] || { echo "manifest not found or empty: $MANIFEST (run with --scan-only first)" >&2; exit 1; }

  AUTH=()
  if [ -z "${KUBESEARCH_TOKEN:-}" ] && [ -s "$TOKEN_FILE" ]; then KUBESEARCH_TOKEN="$(cat "$TOKEN_FILE")"; fi
  if [ -n "${KUBESEARCH_TOKEN:-}" ]; then
    AUTH=(-H "Authorization: Bearer $KUBESEARCH_TOKEN")
  else
    [ -t 0 ] || { echo "no ingest token: run --setup-token once, set KUBESEARCH_TOKEN, or run in an interactive terminal to sign in" >&2; exit 1; }
    read -r -p "console user: " KS_USER
    read -r -s -p "console password: " KS_PASS; echo
    CURLRC="$(mktemp)"; chmod 600 "$CURLRC"; trap 'rm -f "$CURLRC"' EXIT
    printf 'user = "%s:%s"\n' "$KS_USER" "$KS_PASS" > "$CURLRC"; unset KS_PASS
    AUTH=(-K "$CURLRC" -H "X-Requested-With: KubeSearch")
  fi

  ingested=0; errors=0
  while IFS=$'\t' read -r img file; do
    [ -n "$img" ] && [ -f "$file" ] || continue
    enc_target="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$img")"
    enc_cluster="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$CLUSTER")"
    resp="$(curl -sS -w '\n%{http_code}' -X POST "$API/v1/ingest/trivy?target=${enc_target}&cluster=${enc_cluster}" \
      "${AUTH[@]}" -H 'Content-Type: application/json' --data-binary "@$file")"
    code="${resp##*$'\n'}"
    body="${resp%$'\n'*}"
    if [ "$code" = "200" ] || [ "$code" = "201" ]; then
      echo "$code  $img  $(printf '%s' "$body" | head -c 140)"
      ingested=$((ingested + 1))
    else
      echo "ERR $code  $img  $(printf '%s' "$body" | head -c 140)" >&2
      errors=$((errors + 1))
    fi
    base="${file%.json}"
    for kind in cyclonedx:"$base.cdx.json" cosign:"$base.cosign.json"; do
      k="${kind%%:*}"; f="${kind#*:}"; [ -f "$f" ] || continue
      code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$API/v1/ingest/$k?target=${enc_target}&cluster=${enc_cluster}" \
        "${AUTH[@]}" -H 'Content-Type: application/json' --data-binary "@$f")"
      if [ "$code" = "200" ] || [ "$code" = "201" ]; then ingested=$((ingested + 1)); else echo "ERR $code  $k  $img" >&2; errors=$((errors + 1)); fi
    done
  done < "$MANIFEST"
  echo "Ingest complete: $ingested ingested, $errors error(s)"
  [ "$errors" -eq 0 ]
fi
