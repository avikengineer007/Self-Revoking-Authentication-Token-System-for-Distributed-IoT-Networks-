"""Property-based tests using Hypothesis."""

import asyncio
import hashlib
import time

import pytest
from hypothesis import given, settings, strategies as st

from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import GatewayVerifier, TokenRevokedError
from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityError, TokenAuthorityService
from services.trust_engine.engine import TrustEngine
from shared.crypto import KeyRing, generate_ed25519_keypair, issue_token, load_private_key, sign_bytes
from shared.models import (
    DeviceEnrollRequest,
    RevocationReason,
    RevocationRequest,
    TelemetryEvent,
    TokenIssueRequest,
    TokenRefreshRequest,
    TrustState,
)


@given(
    device_id=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=3, max_size=24),
    revoke_by=st.sampled_from(["jti", "device_id", "family_id"]),
)
@settings(max_examples=30)
def test_property_revoked_token_never_verifies(device_id: str, revoke_by: str):
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)

    now = int(time.time())
    token, claims = issue_token(
        ring, device_id, ["telemetry:write"], 300, "n1", "fam-prop", TrustState.NORMAL, now=now
    )
    rev = RevocationService()
    cache = LocalRevocationCache(max_staleness_seconds=60.0)
    rev.subscribe_local(lambda ev: _sync_apply(cache, ev))
    verifier = GatewayVerifier(keyring=ring, cache=cache)

    req = RevocationRequest(
        jti=claims.jti if revoke_by == "jti" else None,
        device_id=device_id if revoke_by == "device_id" else None,
        family_id=claims.fid if revoke_by == "family_id" else None,
        reason=RevocationReason.TRUST_THRESHOLD,
        ttl_seconds=300,
    )
    asyncio.run(rev.revoke(req))

    with pytest.raises(TokenRevokedError):
        verifier.verify_request(token, required_scope="telemetry:write", now=now)


async def _sync_apply(cache: LocalRevocationCache, ev) -> None:
    cache.apply_event(ev)


@given(rotations=st.integers(min_value=1, max_value=4))
@settings(max_examples=15)
def test_property_refresh_reuse_always_revokes_family(rotations: int):
    async def _run() -> None:
        store = RegistryStore(":memory:")
        await store.init()
        rev = RevocationService()
        ta = TokenAuthorityService(registry=store, revocation=rev)

        seed, pub = generate_ed25519_keypair()
        priv = load_private_key(seed)
        fw = hashlib.sha256(b"fw").hexdigest()
        sec = await store.create_enrollment_secret()
        await store.enroll_device(
            DeviceEnrollRequest(
                device_id="prop-dev", public_key_b64=pub, enrollment_secret=sec, firmware_hash=fw
            )
        )

        chal = await ta.create_challenge("prop-dev")
        sig = sign_bytes(priv, f"auth:prop-dev:{chal.nonce}".encode("utf-8"))
        pair = await ta.issue_tokens(
            TokenIssueRequest(device_id="prop-dev", nonce=chal.nonce, signature_b64=sig)
        )
        old_refresh = pair.refresh_token
        current = pair
        for _ in range(rotations):
            current = await ta.refresh_tokens(
                TokenRefreshRequest(device_id="prop-dev", refresh_token=current.refresh_token)
            )

        with pytest.raises(TokenAuthorityError):
            await ta.refresh_tokens(
                TokenRefreshRequest(device_id="prop-dev", refresh_token=old_refresh)
            )
        assert await rev.is_revoked(device_id="prop-dev")
        await store.close()

    asyncio.run(_run())


@given(
    rates=st.lists(st.floats(min_value=0.0, max_value=500.0, allow_nan=False), min_size=1, max_size=15),
    dts=st.lists(st.floats(min_value=0.1, max_value=120.0, allow_nan=False), min_size=1, max_size=15),
)
@settings(max_examples=25)
def test_property_trust_scores_stay_within_bounds(rates: list[float], dts: list[float]):
    async def _run() -> None:
        store = RegistryStore(":memory:")
        await store.init()
        rev = RevocationService()
        engine = TrustEngine(registry=store, revocation=rev)

        ts = 1_700_000_000.0
        for i, rate in enumerate(rates):
            ts += dts[i % len(dts)]
            st_resp = await engine.process_event(
                TelemetryEvent(
                    device_id="bound-dev",
                    timestamp=ts,
                    msg_rate_per_min=rate,
                    payload_bytes=256,
                ),
                now=ts,
            )
            assert 0.0 <= st_resp.score <= 100.0
        await store.close()

    asyncio.run(_run())
