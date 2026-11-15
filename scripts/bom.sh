#!/usr/bin/env bash
# One entry point for the SBOM and AI-BOM: rebuild, check, score, sign, verify.
#
#   scripts/bom.sh build      rebuild the BOM if its sources changed (no signing)
#   scripts/bom.sh check      registration, freshness, signature and every minimum element (what the pre-commit hook runs)
#   scripts/bom.sh report     element coverage per standard (CISA 2026, G7 SBOM for AI): measured, not a compliance claim
#   scripts/bom.sh score      optional quality scores if sbomqs / cyclonedx-cli are installed
#   scripts/bom.sh sign       sign with the United Cyber LLC key (asks for its passphrase on a terminal)
#   scripts/bom.sh verify     verify the signature with ai-bom/cosign.pub (needs cosign)
#   scripts/bom.sh release    build, check, sign, verify, then print the commit command. Run it in your own terminal.
#
# The tool is the shared aibom (default ~/ai-observability/tools/aibom; override with AIBOM_TOOL). The passphrase is read
# once into this process's environment and never written anywhere. KUBESEARCH_BOM_KEY picks another key (for example the
# project's old key, which has an empty passphrase: set KUBESEARCH_BOM_KEY_EMPTY_PASSPHRASE=1).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
TOOL="${AIBOM_TOOL:-$HOME/ai-observability/tools/aibom}"
KEY="${KUBESEARCH_BOM_KEY:-$HOME/.config/unitedcyber/cosign.key}"
BOM="$REPO/ai-bom/kubesearch-ai.cdx.json"

PATH="$PATH:$HOME/go/bin"
command -v uv >/dev/null || { echo "bom.sh: uv is required" >&2; exit 1; }
[ -d "$TOOL" ] || { echo "bom.sh: the aibom tool is not at $TOOL (set AIBOM_TOOL)" >&2; exit 1; }
aibom() { uv run --quiet --frozen --project "$TOOL" aibom --root "$REPO" "$@"; }

passphrase() {
  if [ "${KUBESEARCH_BOM_KEY_EMPTY_PASSPHRASE:-0}" = "1" ]; then export COSIGN_PASSWORD=""; return; fi
  if [ -z "${COSIGN_PASSWORD+x}" ]; then
    [ -t 0 ] || { echo "bom.sh: signing needs the key passphrase; run this in an interactive terminal" >&2; exit 1; }
    read -r -s -p "Passphrase for $KEY: " COSIGN_PASSWORD; echo
    export COSIGN_PASSWORD
  fi
}

case "${1:-}" in
  build)  aibom build --no-sign ;;
  check)  aibom check ;;
  report) aibom report ;;
  score)
    ran=0
    if command -v sbomqs >/dev/null; then sbomqs score "$BOM" || true; ran=1; else echo "sbomqs not installed (https://github.com/interlynk-io/sbomqs): skipped"; fi
    if command -v cyclonedx >/dev/null; then cyclonedx validate --input-file "$BOM" --fail-on-errors || true; ran=1; else echo "cyclonedx-cli not installed: skipped"; fi
    [ "$ran" = 1 ] || exit 0 ;;
  sign)   passphrase; aibom sign --key "$KEY" ;;
  verify)
    command -v cosign >/dev/null || { echo "bom.sh: cosign is required to verify" >&2; exit 1; }
    # A Sigstore bundle is JSON; a signature from before the move is a bare base64 string. Accept both.
    if head -c1 "$BOM.sig" | grep -q '{'; then sigflag=--bundle; else sigflag=--signature; fi
    cosign verify-blob --insecure-ignore-tlog=true --key "$REPO/ai-bom/cosign.pub" "$sigflag" "$BOM.sig" "$BOM" ;;
  release)
    "$0" build; passphrase; aibom sign --key "$KEY"; "$0" check; "$0" verify
    echo; echo "Signed and verified. Commit: git add ai-bom && git commit" ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
