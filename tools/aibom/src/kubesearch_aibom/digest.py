"""Content digests for registry items that live in the repository."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

ALGORITHM = "SHA-256"  # IANA hash function textual name: sha-256


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _tracked_files(repo: Path, rel: str) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", rel],
        capture_output=True,
        check=True,
    ).stdout
    return sorted(p for p in out.decode().split("\0") if p)


def path_digest(repo: Path, rel: str) -> str:
    """SHA-256 over a file or a directory.

    A directory digest is `kubesearch-dirhash-v1`: the SHA-256 of the lines
    "<relative path>\\0<file sha256>\\n" for every file git would track under it
    (ignored files such as downloaded binaries are left out), sorted by path.
    """
    target = repo / rel
    if target.is_file():
        return file_sha256(target)
    if not target.is_dir():
        raise FileNotFoundError(rel)
    h = hashlib.sha256()
    for name in _tracked_files(repo, rel):
        p = repo / name
        if p.is_file():
            h.update(f"{name}\0{file_sha256(p)}\n".encode())
    return h.hexdigest()
