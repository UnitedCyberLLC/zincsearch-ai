#!/usr/bin/env python3
"""Compare the manifests in k8s/ with the objects running in the cluster and write a drift report.

    uv run --package kubesearch-services python scripts/drift_check.py [--manifests k8s] [--out drift.json]
    KUBESEARCH_TOKEN=<ingest token> uv run ... python scripts/drift_check.py --send

It only reads: `kubectl get` for each object the manifests declare, never apply or patch. Secrets are not read.
Without --out the report goes to standard output; with --send it is posted to /api/v1/ingest/drift.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

from kubesearch.drift import SKIP_KINDS, compare, show

CLUSTER_SCOPED = {"Namespace", "ClusterRole", "ClusterRoleBinding", "CustomResourceDefinition", "PersistentVolume", "StorageClass", "ClusterIssuer"}


KIND = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,62}$")
DNS = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")  # DNS-1123: cannot start with "-", so it cannot be read as an option


def live_object(kind: str, name: str, namespace: str | None) -> dict | None:
    if not KIND.match(kind) or not DNS.match(name) or (namespace and not DNS.match(namespace)):
        raise SystemExit(f"refusing to query {kind!r} {name!r} {namespace!r}: not a valid Kubernetes kind, name or namespace")
    cmd = ["kubectl", "get", "-o", "json"] + ([f"--namespace={namespace}"] if namespace and kind not in CLUSTER_SCOPED else []) + ["--", f"{kind.lower()}/{name}"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode == 0:
        return json.loads(p.stdout)
    if "NotFound" in p.stderr or "not found" in p.stderr:
        return None
    raise SystemExit(f"kubectl get {kind} {name}: {p.stderr.strip()[:200]}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifests", default=str(Path(__file__).resolve().parents[1] / "k8s"))
    ap.add_argument("--out")
    ap.add_argument("--send", action="store_true", help="post the report to the console (needs KUBESEARCH_TOKEN, ingest scope)")
    ap.add_argument("--server", default=os.environ.get("KUBESEARCH_SERVER", "http://127.0.0.1:4083"))
    args = ap.parse_args()

    drift: list[dict] = []
    checked = 0
    for f in sorted(Path(args.manifests).glob("*.y*ml")):
        for doc in yaml.safe_load_all(f.read_text()):
            if not isinstance(doc, dict) or "kind" not in doc or not doc.get("metadata", {}).get("name"):
                continue
            kind, meta = doc["kind"], doc["metadata"]
            if kind in SKIP_KINDS or kind == "List":
                continue
            ns = meta.get("namespace")
            obj = f"{ns + '/' if ns else ''}{kind}/{meta['name']}"
            checked += 1
            live = live_object(kind, meta["name"], ns)
            if live is None:
                drift.append({"object": obj, "change": "object-missing"})
                continue
            for d in compare(doc, live):
                drift.append({"object": obj, "path": d.path, "declared": show(d.path, d.declared), "live": show(d.path, d.live), "change": d.change})
    report = {"source": f"{Path(args.manifests).resolve().name}/ (repository manifests)", "checked": checked, "drift": drift}

    if args.send:
        token = os.environ.get("KUBESEARCH_TOKEN")
        if not token:  # same file scripts/scan-cluster-images.sh --setup-token writes (mode 600, ingest scope)
            tf = Path(os.environ.get("KUBESEARCH_TOKEN_FILE", Path.home() / ".config/unitedcyber/kubesearch-ingest.token"))
            token = tf.read_text().strip() if tf.is_file() else None
        if not token:
            print("set KUBESEARCH_TOKEN (ingest scope) to use --send", file=sys.stderr)
            return 2
        base = args.server.rstrip("/")
        base = base if base.endswith("/api") else base + "/api"
        req = urllib.request.Request(f"{base}/v1/ingest/drift", data=json.dumps(report).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        print(urllib.request.urlopen(req, timeout=60).read().decode())
    elif args.out:
        Path(args.out).write_text(json.dumps(report, indent=2))
        print(f"{checked} objects checked, {len(drift)} drifted -> {args.out}")
    else:
        json.dump(report, sys.stdout, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
