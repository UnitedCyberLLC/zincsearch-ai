#!/usr/bin/env bash
# Print the version a build should carry. Never empty.
#   1. the newest git tag, when the repository has one (`git describe --tags`)
#   2. otherwise the newest release in releases/feed.json, which is the version the update checker compares against
# The commit and build date are separate fields (CommitHash, BuildDate), so the version stays a clean MAJOR.MINOR.PATCH.
set -euo pipefail
cd "$(dirname "$0")/.."
if v=$(git describe --tags --abbrev=0 2>/dev/null) && [ -n "$v" ]; then echo "${v#v}"; exit 0; fi
python3 - <<'PY'
import json, re
rel = json.load(open("releases/feed.json"))["releases"]
key = lambda r: tuple(int(x) for x in re.findall(r"\d+", r["version"])[:3])
print(max(rel, key=key)["version"].lstrip("v"))
PY
