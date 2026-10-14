"""aibom: build, validate and sign the KubeSearch AI SBOM / AI-BOM."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import build as build_mod
from . import inventory as inv_mod
from .sign import DEFAULT_KEY, sign
from .validate import Finding, check_registration, validate_document


def _repo(arg: str | None) -> Path:
    if arg:
        return Path(arg).resolve()
    top = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return Path(top.stdout.strip() or ".").resolve()


def _report(findings: list[Finding], strict: bool) -> int:
    for f in findings:
        print(f)
    errors = [f for f in findings if f.level == "error"]
    warns = [f for f in findings if f.level == "warn"]
    print(f"{len(errors)} error(s), {len(warns)} warning(s)")
    return 1 if errors or (strict and warns) else 0


def _load_current(repo: Path) -> dict | None:
    p = repo / build_mod.BOM_PATH
    return json.loads(p.read_text()) if p.is_file() else None


def cmd_build(repo: Path, args: argparse.Namespace) -> int:
    inv = inv_mod.load(repo)
    problems = check_registration(inv)
    if problems:
        return _report(problems, strict=False)
    doc, changed = build_mod.finalize(build_mod.build_document(inv), _load_current(repo))
    if not changed:
        print(f"{build_mod.BOM_PATH} is up to date (version {doc['version']}).")
        return 0
    build_mod.write(repo, doc)
    print(f"wrote {build_mod.BOM_PATH}: version {doc['version']}, {len(doc['components'])} components")
    if not args.no_sign:
        why = sign(repo, Path(args.key))
        print("signed " + build_mod.SIG_PATH if not why else f"NOT signed: {why}")
        if why:
            return 1
    return 0


def cmd_check(repo: Path, args: argparse.Namespace) -> int:
    """Registration, freshness and every minimum element. What the pre-commit hook runs."""
    inv = inv_mod.load(repo)
    findings = check_registration(inv)
    current = _load_current(repo)
    if current is None:
        findings.append(Finding("BOM-FRESH", "error", build_mod.BOM_PATH, "no BOM yet; run `aibom build`"))
    else:
        fresh = build_mod.build_document(inv)
        stored = next((p["value"] for p in current["metadata"]["properties"] if p["name"] == build_mod.FP_PROP), "")
        if build_mod.fingerprint(fresh) != stored:
            findings.append(Finding("BOM-FRESH", "error", build_mod.BOM_PATH, "sources changed since the BOM was built; run `aibom build`"))
        findings += validate_document(current, repo, strict_signature=not args.allow_unverified)
    return _report(findings, args.strict)


def cmd_validate(repo: Path, args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.file).read_text()) if args.file else _load_current(repo)
    if doc is None:
        print("no BOM found", file=sys.stderr)
        return 1
    return _report(validate_document(doc, repo, strict_signature=not args.allow_unverified), args.strict)


def cmd_sign(repo: Path, args: argparse.Namespace) -> int:
    why = sign(repo, Path(args.key))
    print("signed" if not why else f"NOT signed: {why}")
    return 1 if why else 0


def cmd_refresh_npm(repo: Path, args: argparse.Namespace) -> int:
    from .software import refresh_npm

    n = refresh_npm(repo)
    print(f"recorded license and author for {n} npm packages in ai-bom/npm-metadata.json")
    return 0


def cmd_report(repo: Path, args: argparse.Namespace) -> int:
    doc = _load_current(repo)
    if doc is None:
        return 1
    comps = doc["components"]
    flagged: dict[str, int] = {}
    for c in comps:
        for p in c.get("properties", []):
            if p["name"] == "kubesearch:unknown":
                for k in p["value"].split(","):
                    flagged[k] = flagged.get(k, 0) + 1
    kinds: dict[str, int] = {}
    for c in comps:
        k = next((p["value"] for p in c.get("properties", []) if p["name"] == "kubesearch:kind"), "software-dependency")
        kinds[k] = kinds.get(k, 0) + 1
    print(f"BOM version {doc['version']}  {doc['serialNumber']}  {doc['metadata']['timestamp']}")
    print(f"components: {len(comps)} ({', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))})")
    print("declared unknown (explicit, per CISA 'Explicitly Identifying Unknown Information'):")
    for k, v in sorted(flagged.items()):
        print(f"  {k:28} {v:4} of {len(comps)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aibom", description=__doc__)
    ap.add_argument("--repo", help="repository root (default: git top level)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="regenerate ai-bom/kubesearch-ai.cdx.json when sources changed, then sign")
    b.add_argument("--no-sign", action="store_true")
    b.add_argument("--key", default=str(DEFAULT_KEY))
    c = sub.add_parser("check", help="registration + freshness + minimum elements")
    c.add_argument("--strict", action="store_true", help="warnings fail too")
    c.add_argument("--allow-unverified", action="store_true", help="do not fail when cosign is missing")
    v = sub.add_parser("validate", help="validate a BOM file")
    v.add_argument("file", nargs="?")
    v.add_argument("--strict", action="store_true")
    v.add_argument("--allow-unverified", action="store_true")
    s = sub.add_parser("sign", help="(re)sign the current BOM")
    s.add_argument("--key", default=str(DEFAULT_KEY))
    sub.add_parser("report", help="coverage summary")
    sub.add_parser("refresh-npm", help="record npm licenses and authors from an installed web/node_modules")
    args = ap.parse_args(argv)
    repo = _repo(args.repo)
    return {"build": cmd_build, "check": cmd_check, "validate": cmd_validate, "sign": cmd_sign, "report": cmd_report, "refresh-npm": cmd_refresh_npm}[args.cmd](repo, args)


if __name__ == "__main__":
    raise SystemExit(main())
