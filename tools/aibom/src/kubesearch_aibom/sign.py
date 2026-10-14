"""Detached cosign signature for the BOM (SBOM Author Signature)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

BOM_PATH = "ai-bom/kubesearch-ai.cdx.json"
SIG_PATH = BOM_PATH + ".sig"
PUB_PATH = "ai-bom/cosign.pub"
# The private key lives outside the repository.
DEFAULT_KEY = Path(os.environ.get("KUBESEARCH_COSIGN_KEY", Path.home() / ".config" / "kubesearch" / "cosign.key"))


def _cosign() -> str | None:
    found = shutil.which("cosign")
    if found:
        return found
    gobin = Path(os.environ.get("GOBIN") or Path(os.environ.get("GOPATH", Path.home() / "go")) / "bin") / "cosign"
    return str(gobin) if gobin.exists() else None


def sign(repo: Path, key: Path = DEFAULT_KEY) -> str:
    cosign = _cosign()
    if cosign is None:
        return "cosign is not installed"
    if not key.is_file():
        return f"signing key not found at {key} (set KUBESEARCH_COSIGN_KEY)"
    env = dict(os.environ)
    env.setdefault("COSIGN_PASSWORD", "")
    r = subprocess.run(
        [cosign, "sign-blob", "--yes", "--key", str(key), "--output-signature", str(repo / SIG_PATH), "--tlog-upload=false", str(repo / BOM_PATH)],
        capture_output=True, text=True, env=env,
    )
    return "" if r.returncode == 0 else (r.stderr.strip().splitlines() or ["cosign failed"])[-1]


def verify(repo: Path) -> tuple[bool | None, str]:
    """(True, '') verified; (False, why) failed; (None, why) could not be checked."""
    sig, pub = repo / SIG_PATH, repo / PUB_PATH
    if not sig.is_file():
        return False, "signature file is missing; run `aibom sign`"
    if not pub.is_file():
        return False, "ai-bom/cosign.pub is missing"
    cosign = _cosign()
    if cosign is None:
        return None, "cosign is not installed, so the signature was not verified"
    r = subprocess.run(
        [cosign, "verify-blob", "--key", str(pub), "--signature", str(sig), "--insecure-ignore-tlog=true", str(repo / BOM_PATH)],
        capture_output=True, text=True,
    )
    if r.returncode == 0:
        return True, ""
    return False, "signature does not verify against ai-bom/cosign.pub"
