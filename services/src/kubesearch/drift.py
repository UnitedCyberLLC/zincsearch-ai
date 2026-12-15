"""Drift configuration checks: does the cluster still match the manifests in the repository?

`compare` walks a declared object and the live object together. Every field the manifest sets must hold the same
value in the cluster; fields the manifest does not set (defaults the API server added, status, managed fields) are
ignored, so a manifest that is applied unchanged reports no drift. Lists of named items (containers, env, ports,
volumes) are matched by name, other lists by position.

Secrets are never compared: a manifest can name one, but its values are not read here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

SKIP_KINDS = {"Secret"}
# Fields the API server or a controller owns. A manifest that sets one is not drifting when it changes.
IGNORED = {"status", "creationTimestamp", "resourceVersion", "uid", "generation", "managedFields", "selfLink"}
IGNORED_ANNOTATIONS = ("kubectl.kubernetes.io/", "deployment.kubernetes.io/")
SENSITIVE = re.compile(r"(pass(word|wd)?|secret|token|api[-_]?key|private[-_]?key|credential)", re.I)


@dataclass(frozen=True)
class Drift:
    path: str
    declared: Any
    live: Any
    change: str  # "changed" | "missing"


_QUANTITY = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$")
_FACTOR = {None: 1, "m": Fraction(1, 1000), "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "P": 10**15, "E": 10**18,
           "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}


# RBAC rule lists are sets: the API server may return them in another order than the manifest.
_UNORDERED = {"resources", "verbs", "apiGroups", "resourceNames"}


def _quantity(v: Any) -> Fraction | None:
    """A Kubernetes quantity ("2Gi", "500m", "2048Mi", 1) as an exact number, or None when it is not one."""
    m = _QUANTITY.match(str(v).strip())
    return Fraction(m.group(1)) * _FACTOR[m.group(2)] if m else None


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if str(a) == str(b):
        return True
    qa, qb = _quantity(a), _quantity(b)  # 2048Mi and 2Gi are the same memory
    return qa is not None and qa == qb


def _named(items: list[Any]) -> bool:
    return bool(items) and all(isinstance(i, dict) and "name" in i for i in items)


def compare(declared: Any, live: Any, path: str = "") -> list[Drift]:
    if declared is None:
        return []
    if isinstance(declared, dict):
        if not isinstance(live, dict):
            return [Drift(path, "(object)", live, "changed")]
        out: list[Drift] = []
        for key, want in declared.items():
            if key in IGNORED:
                continue
            here = f"{path}.{key}" if path else str(key)
            if key == "annotations" and isinstance(want, dict):
                want = {k: v for k, v in want.items() if not k.startswith(IGNORED_ANNOTATIONS)}
            if key not in live:
                if want not in (None, {}, []):
                    out.append(Drift(here, want, None, "missing"))
                continue
            out.extend(compare(want, live[key], here))
        return out
    if isinstance(declared, list):
        if not isinstance(live, list):
            return [Drift(path, "(list)", live, "changed")]
        out = []
        if path.rsplit(".", 1)[-1] in _UNORDERED and all(isinstance(x, str) for x in (*declared, *live)):
            return [] if sorted(declared) == sorted(live) else [Drift(path, declared, live, "changed")]
        if _named(declared) and _named(live):
            by_name = {i["name"]: i for i in live}
            for item in declared:
                here = f"{path}[{item['name']}]"
                if item["name"] not in by_name:
                    out.append(Drift(here, "(declared)", None, "missing"))
                else:
                    out.extend(compare(item, by_name[item["name"]], here))
            return out
        for i, item in enumerate(declared):
            here = f"{path}[{i}]"
            if i >= len(live):
                out.append(Drift(here, item, None, "missing"))
            else:
                out.extend(compare(item, live[i], here))
        return out
    return [] if _same(declared, live) else [Drift(path, declared, live, "changed")]


def classify(path: str, change: str) -> tuple[str, str]:
    """(check id, severity). An image, a security setting or a missing field changes what runs, so it ranks above a label."""
    p = path.lower()
    if p.endswith(".image"):
        return "image", "high"
    if "securitycontext" in p or "serviceaccount" in p or "hostnetwork" in p or "privileged" in p:
        return "security", "high"
    if change == "missing":
        return "missing-field", "medium"
    if ".resources" in p or p.endswith("replicas"):
        return "resources", "medium"
    if ".env" in p or p.endswith((".args", ".command")) or "[args" in p:
        return "runtime", "medium"
    if ".labels" in p or ".annotations" in p:
        return "metadata", "low"
    return "field", "medium"


# Places where a person puts free text that may hold a credential: environment values, arguments, ConfigMap data.
FREE_TEXT = re.compile(r"(\.env\[|\.args|\.command|^data\.|^binaryData\.|\.data\.)")
USERINFO = re.compile(r"://[^/@\s]+@")  # https://user:password@host
TOKENISH = re.compile(r"^[A-Za-z0-9+/=_.\-]{20,}$")  # one long word with no spaces: a key, a token, a hash
PEM = re.compile(r"-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)")


def show(path: str, value: Any, limit: int = 160) -> str:
    """A value fit to store and display. Hidden: anything under a sensitive-looking name, and, in free-text fields
    (env values, arguments, ConfigMap data), a URL with credentials, a key block or one long token-like word."""
    if value is None:
        return "(absent)"
    if SENSITIVE.search(path):
        return "(hidden)"
    s = str(value) if not isinstance(value, (dict, list)) else "(structure)"
    if FREE_TEXT.search(path) and (USERINFO.search(s) or PEM.search(s) or TOKENISH.match(s) or SENSITIVE.search(s)):
        return "(hidden)"
    return s if len(s) <= limit else s[: limit - 1] + "…"
