"""Unit tests for M3: Revocation Service, Bloom filter, and Gateway cache/staleness."""

import time

import fakeredis.aioredis
import pytest

from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import (
    GatewayStaleError,
    GatewayVerifier,
    InsufficientScopeError,
    TokenRevokedError,
)
from services.revocation.bloom import BloomFilter
from services.revocation.service import RevocationService
from shared.crypto import KeyRing, generate_ed25519_keypair, issue_token
from shared.models import RevocationReason, RevocationRequest, TrustState


def test_bloom_filter_add_and_lookup():
    bf = BloomFilter.create(expected_items=200, fp_rate=0.01)
    bf.add("jti:abc-123")
    bf.add("dev:sensor-9")
    assert bf.might_contain("jti:abc-123")
    assert bf.might_contain("dev:sensor-9")
    # Round-trip serialization
    bf2 = BloomFilter.from_dict(bf.to_dict())
    assert bf2.might_contain("jti:abc-123")


@pytest.mark.asyncio
async def test_revocation_pubsub_snapshot_and_gateway_fail_closed():
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    rev = RevocationService(redis=redis)
    cache = LocalRevocationCache(
        max_staleness_seconds=5.0, revocation_pub_key_b64=rev.public_key_b64
    )

    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)
    verifier = GatewayVerifier(keyring=ring, cache=cache, stale_mode="fail_closed")

    now = time.time()
    token, claims = issue_token(
        ring, "dev-1", ["telemetry:write"], 300, "n1", "f1", TrustState.NORMAL, now=int(now)
    )

    # Fresh cache -> verifies OK
    verified = verifier.verify_request(token, required_scope="telemetry:write", now=now)
    assert verified.sub == "dev-1"

    # Missing scope -> InsufficientScopeError
    with pytest.raises(InsufficientScopeError):
        verifier.verify_request(token, required_scope="commands:admin", now=now)

    # Revoke and apply signed snapshot
    await rev.revoke(
        RevocationRequest(jti=claims.jti, reason=RevocationReason.TRUST_THRESHOLD, ttl_seconds=60)
    )
    snap = rev.get_snapshot(include_bloom=True)
    assert "bloom_filter" in snap["payload"]
    cache.apply_snapshot(snap, now=now)

    with pytest.raises(TokenRevokedError):
        verifier.verify_request(token, required_scope="telemetry:write", now=now)

    # Partitioned / stale cache -> fail-closed (503)
    with pytest.raises(GatewayStaleError):
        verifier.verify_request(token, required_scope="telemetry:write", now=now + 10.0)

    await redis.aclose()
