"""Caller identity. The Go server authenticates; this service verifies its signed header."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status

from .config import Settings, get_settings

HEADER_IDENTITY = "X-KS-Identity"
HEADER_SIGNATURE = "X-KS-Signature"
MAX_AGE_S = 60  # must equal auth.IdentityMaxAge in the Go server


@dataclass(frozen=True)
class Identity:
    user: str
    role: str
    scope: str  # "-" unless the caller used an API token
    method: str

    @property
    def actor(self) -> str:
        return f"{self.method}:{self.user}"

    def may_approve(self) -> bool:
        """A token can approve only with scope approve; sessions and Basic carry the user's role."""
        return self.method != "token" or self.scope == "approve"


def sign(secret: bytes, value: str) -> str:
    return hmac.new(secret, value.encode(), hashlib.sha256).hexdigest()


def verify(secret: bytes, value: str, signature: str, now: float | None = None) -> Identity | None:
    """Return the identity if the signature is valid and fresh, else None."""
    if not secret or not value or not signature:
        return None
    if not hmac.compare_digest(sign(secret, value), signature.lower()):
        return None
    fields: dict[str, str] = {}
    for part in value.split(";"):
        k, sep, v = part.partition("=")
        if not sep:
            return None
        fields[k] = v
    try:
        age = (now if now is not None else time.time()) - int(fields["ts"])
        ident = Identity(fields["user"], fields["role"], fields["scope"], fields["method"])
    except (KeyError, ValueError):
        return None
    if abs(age) > MAX_AGE_S or not all((ident.user, ident.role, ident.scope, ident.method)):
        return None
    return ident


def current_identity(
    identity: str | None = Header(default=None, alias=HEADER_IDENTITY),
    signature: str | None = Header(default=None, alias=HEADER_SIGNATURE),
    settings: Settings = Depends(get_settings),
) -> Identity:
    secret = settings.core_shared_secret.get_secret_value().encode()
    if not secret:
        # Fail closed: without the shared secret nothing can be authenticated.
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "core shared secret is not configured")
    ident = verify(secret, identity or "", signature or "")
    if ident is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing or invalid identity")
    return ident
