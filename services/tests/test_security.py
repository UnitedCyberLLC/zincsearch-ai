from __future__ import annotations

import hashlib
import hmac

from kubesearch import security

SECRET = b"vector-secret"
NOW = 1792000000


def test_matches_the_go_servers_test_vector():
    # auth.TestSignAndVerifyIdentity "shared test vector" computes the same signature in Go.
    value = "user=alice;role=admin;scope=read;method=token;ts=1792000000"
    want = hmac.new(SECRET, value.encode(), hashlib.sha256).hexdigest()
    assert security.sign(SECRET, value) == want
    ident = security.verify(SECRET, value, want, now=NOW + 5)
    assert ident == security.Identity("alice", "admin", "read", "token")


def test_rejects_tampering_staleness_and_garbage():
    value = "user=alice;role=admin;scope=read;method=token;ts=1792000000"
    sig = security.sign(SECRET, value)
    assert security.verify(SECRET, value.replace("read", "approve"), sig, now=NOW) is None
    assert security.verify(b"other", value, sig, now=NOW) is None
    assert security.verify(SECRET, value, sig, now=NOW + security.MAX_AGE_S + 1) is None
    assert security.verify(SECRET, value, sig, now=NOW - security.MAX_AGE_S - 1) is None
    assert security.verify(SECRET, value, "not-hex", now=NOW) is None
    assert security.verify(SECRET, "", "", now=NOW) is None
    assert security.verify(b"", value, sig, now=NOW) is None
    bad = "user=alice;role=admin;scope=read;method=token"  # no timestamp
    assert security.verify(SECRET, bad, security.sign(SECRET, bad), now=NOW) is None
    bad = "user=;role=admin;scope=read;method=token;ts=1792000000"
    assert security.verify(SECRET, bad, security.sign(SECRET, bad), now=NOW) is None


def test_only_approve_scope_tokens_may_approve():
    assert security.Identity("a", "admin", "-", "session").may_approve()
    assert security.Identity("a", "admin", "-", "basic").may_approve()
    assert security.Identity("a", "admin", "approve", "token").may_approve()
    assert not security.Identity("a", "admin", "read", "token").may_approve()
    assert not security.Identity("a", "admin", "ingest", "token").may_approve()
