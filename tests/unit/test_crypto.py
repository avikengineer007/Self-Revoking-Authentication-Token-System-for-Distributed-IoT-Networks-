"""Unit tests for M1: Ed25519 token format, signing, verification, and key rotation."""

import time
import pytest

from shared.crypto import (
    KeyRing,
    TokenError,
    TokenExpiredError,
    TokenNotYetValidError,
    TokenSignatureError,
    constant_time_equals,
    generate_ed25519_keypair,
    issue_token,
    verify_token,
)
from shared.models import TrustState


def test_issue_and_verify_token():
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)

    now = int(time.time())
    token, claims = issue_token(
        keyring=ring,
        subject="dev-001",
        scopes=["telemetry:write"],
        ttl_seconds=300,
        nonce="nonce-1234",
        family_id="fam-1",
        state=TrustState.NORMAL,
        now=now,
    )
    assert token.startswith("v1.")
    verified = verify_token(token, ring, now=now)
    assert verified.sub == "dev-001"
    assert verified.jti == claims.jti
    assert verified.scope == ["telemetry:write"]


def test_tampered_token_rejected():
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)

    token, _ = issue_token(
        keyring=ring,
        subject="dev-001",
        scopes=["telemetry:write"],
        ttl_seconds=300,
        nonce="nonce-1234",
        family_id="fam-1",
    )
    parts = token.split(".")
    # Tamper payload character
    tampered_payload = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    tampered = f"{parts[0]}.{parts[1]}.{tampered_payload}.{parts[3]}"
    with pytest.raises(TokenSignatureError):
        verify_token(tampered, ring)


def test_expired_and_not_yet_valid_with_clock_skew():
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)

    now = 1_700_000_000
    token, _ = issue_token(
        keyring=ring,
        subject="dev-001",
        scopes=["telemetry:write"],
        ttl_seconds=60,
        nonce="n1",
        family_id="f1",
        now=now,
    )
    # Within 15s skew
    assert verify_token(token, ring, clock_skew_seconds=15, now=now + 70).sub == "dev-001"
    # Past skew
    with pytest.raises(TokenExpiredError):
        verify_token(token, ring, clock_skew_seconds=15, now=now + 76)
    # Before nbf - skew
    with pytest.raises(TokenNotYetValidError):
        verify_token(token, ring, clock_skew_seconds=15, now=now - 16)


def test_key_rotation_preserves_old_tokens_until_retired():
    ring = KeyRing()
    seed1, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed1, make_active=True)

    now = int(time.time())
    t1, _ = issue_token(ring, "dev-1", ["telemetry:write"], 300, "n1", "f1", now=now)

    # Rotate to k2
    ring.rotate_key("k2")
    assert ring.active_kid == "k2"
    t2, _ = issue_token(ring, "dev-2", ["telemetry:write"], 300, "n2", "f2", now=now)

    # Both verify
    assert verify_token(t1, ring, now=now).sub == "dev-1"
    assert verify_token(t2, ring, now=now).sub == "dev-2"

    # Retire k1 -> t1 fails, t2 still works
    ring.retire_key("k1")
    with pytest.raises(TokenSignatureError):
        verify_token(t1, ring, now=now)
    assert verify_token(t2, ring, now=now).sub == "dev-2"


def test_private_key_not_in_repr():
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)
    text = repr(ring._keys["k1"])
    assert seed not in text
    assert "k1" in text


def test_malformed_token_and_constant_time():
    ring = KeyRing()
    with pytest.raises(TokenError):
        verify_token("not.a.valid.token.format", ring)
    assert constant_time_equals("abc", "abc")
    assert not constant_time_equals("abc", "abd")
