"""End-to-end tests for all 7 required attack, fail-safe, and false-positive scenarios."""

import asyncio
import hashlib
import time

import fakeredis.aioredis
import pytest

from agent.client import DeviceAgent
from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import (
    GatewayStaleError,
    GatewayVerificationError,
    GatewayVerifier,
    TokenRevokedError,
)
from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityError, TokenAuthorityService
from services.trust_engine.engine import TrustEngine
from shared.crypto import verify_token
from shared.models import TelemetryEvent, TokenRefreshRequest, TrustState
from simulator.fleet import InProcessTransport


async def _build_stack(max_staleness: float = 30.0):
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    registry = RegistryStore(":memory:")
    await registry.init()
    revocation = RevocationService(redis=redis)
    cache = LocalRevocationCache(max_staleness_seconds=max_staleness)
    await cache.start_redis_listener(redis, revocation.channel)
    await asyncio.sleep(0.03)

    ta = TokenAuthorityService(registry=registry, revocation=revocation)
    gateway = GatewayVerifier(keyring=ta.keyring, cache=cache, stale_mode="fail_closed")
    trust = TrustEngine(registry=registry, revocation=revocation)
    transport = InProcessTransport(registry, ta, gateway, trust)
    return redis, registry, revocation, cache, ta, gateway, trust, transport


async def _teardown(redis, registry, cache):
    await cache.stop_redis_listener()
    await registry.close()
    await redis.aclose()


@pytest.mark.asyncio
async def test_e2e_1_flooding_device():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    agent = DeviceAgent(device_id="e2e-flood-1")
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    await agent.authenticate(transport)

    t0 = time.perf_counter()
    for i in range(6):
        code, body = await agent.send_telemetry(
            transport,
            TelemetryEvent(
                device_id=agent.device_id,
                timestamp=time.time() + i,
                msg_rate_per_min=500.0,
                payload_bytes=8192,
                topic="admin/dump",
                requested_scope="commands:admin",
                source_ip=agent.source_ip,
                firmware_hash=agent.firmware_hash,
            ),
        )
        if body.get("trust_state") == "REVOKED":
            break

    await asyncio.sleep(0.05)
    time_to_revoke = time.perf_counter() - t0
    assert time_to_revoke < 2.0
    assert trust.get_status(agent.device_id).state == TrustState.REVOKED

    with pytest.raises(TokenRevokedError):
        gateway.verify_request(agent.access_token or "", required_scope="telemetry:write")
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_2_stolen_token_replayed_from_new_ip():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    victim = DeviceAgent(device_id="e2e-victim-2", source_ip="10.0.0.10")
    sec = await registry.create_enrollment_secret()
    await victim.enroll(transport, sec)
    await victim.authenticate(transport)

    # Legitimate request from 10.0.0.10
    code1, _ = await victim.send_telemetry(
        transport,
        TelemetryEvent(
            device_id=victim.device_id,
            timestamp=time.time(),
            msg_rate_per_min=10.0,
            payload_bytes=200,
            source_ip="10.0.0.10",
            firmware_hash=victim.firmware_hash,
        ),
    )
    assert code1 == 200

    # Attacker replays the exact same token from a different IP
    t0 = time.perf_counter()
    code2, body2 = await transport.send_telemetry(
        victim.access_token or "",
        TelemetryEvent(
            device_id=victim.device_id,
            timestamp=time.time() + 1,
            msg_rate_per_min=10.0,
            payload_bytes=200,
            source_ip="203.0.113.99",
            firmware_hash=victim.firmware_hash,
        ),
    )
    assert code2 == 200
    assert body2["trust_state"] == "REVOKED"

    await asyncio.sleep(0.05)
    assert (time.perf_counter() - t0) < 2.0
    with pytest.raises(TokenRevokedError):
        gateway.verify_request(victim.access_token or "", required_scope="telemetry:write")
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_3_refresh_token_reuse_after_rotation():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    agent = DeviceAgent(device_id="e2e-refresh-3")
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    pair1 = await agent.authenticate(transport)
    stolen_refresh = pair1.refresh_token

    # Legitimate rotation
    pair2 = await agent.refresh(transport)
    assert pair2.refresh_token != stolen_refresh

    # Attacker reuses old refresh token
    t0 = time.perf_counter()
    with pytest.raises(TokenAuthorityError):
        await ta.refresh_tokens(
            TokenRefreshRequest(device_id=agent.device_id, refresh_token=stolen_refresh)
        )

    await asyncio.sleep(0.05)
    assert (time.perf_counter() - t0) < 2.0

    # Both the rotated token and any token in the family are now rejected at gateway
    with pytest.raises(TokenRevokedError):
        gateway.verify_request(pair2.access_token, required_scope="telemetry:write")
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_4_firmware_hash_mismatch():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    agent = DeviceAgent(device_id="e2e-fw-4")
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    await agent.authenticate(transport)

    t0 = time.perf_counter()
    tampered_fw = hashlib.sha256(b"malicious-fw").hexdigest()
    code, body = await agent.send_telemetry(
        transport,
        TelemetryEvent(
            device_id=agent.device_id,
            timestamp=time.time(),
            msg_rate_per_min=10.0,
            payload_bytes=200,
            source_ip=agent.source_ip,
            firmware_hash=tampered_fw,
        ),
    )
    assert code == 200
    assert body["trust_state"] == "REVOKED"

    await asyncio.sleep(0.05)
    assert (time.perf_counter() - t0) < 2.0
    with pytest.raises(TokenRevokedError):
        gateway.verify_request(agent.access_token or "", required_scope="telemetry:write")
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_5_control_plane_unreachable_device_self_revokes():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    agent = DeviceAgent(device_id="e2e-self-5", grace_period_seconds=5.0)
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    await agent.authenticate(transport)

    # Simulate control plane unreachable: first within grace period (ConnectionError),
    # then beyond grace period (PermissionError + local credential wipe)
    transport.reachable = False
    within_grace = agent.last_control_plane_contact + 2.0
    with pytest.raises(ConnectionError):
        await agent.send_telemetry(
            transport,
            TelemetryEvent(
                device_id=agent.device_id,
                timestamp=within_grace,
                msg_rate_per_min=10.0,
                payload_bytes=200,
            ),
            now=within_grace,
        )
    assert agent.revoked_locally is False

    future_now = agent.last_control_plane_contact + 10.0
    with pytest.raises(PermissionError):
        await agent.send_telemetry(
            transport,
            TelemetryEvent(
                device_id=agent.device_id,
                timestamp=future_now,
                msg_rate_per_min=10.0,
                payload_bytes=200,
            ),
            now=future_now,
        )

    assert agent.revoked_locally is True
    assert agent.access_token is None
    assert agent.refresh_token is None
    assert agent.self_revocation_reason == "control_plane_unreachable_grace_exceeded"
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_6_gateway_partitioned_fails_closed_after_max_staleness():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack(max_staleness=2.0)
    agent = DeviceAgent(device_id="e2e-gw-6")
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    pair = await agent.authenticate(transport)

    # Partition: simulate no sync for > 2.0s
    stale_now = cache.last_sync_at + 5.0
    with pytest.raises(GatewayStaleError):
        gateway.verify_request(pair.access_token, required_scope="telemetry:write", now=stale_now)
    await _teardown(redis, registry, cache)


@pytest.mark.asyncio
async def test_e2e_7_legitimate_device_transient_anomaly_not_revoked():
    redis, registry, rev, cache, ta, gateway, trust, transport = await _build_stack()
    agent = DeviceAgent(device_id="e2e-fp-7")
    sec = await registry.create_enrollment_secret()
    await agent.enroll(transport, sec)
    await agent.authenticate(transport)

    # Send 15 normal events to build baseline
    base_ts = time.time()
    for i in range(15):
        code, _ = await agent.send_telemetry(
            transport,
            TelemetryEvent(
                device_id=agent.device_id,
                timestamp=base_ts + i,
                msg_rate_per_min=12.0,
                payload_bytes=256,
                source_ip=agent.source_ip,
                firmware_hash=agent.firmware_hash,
            ),
        )
        assert code == 200

    # Inject a single transient spike (within max_msg_per_min or brief rate spike)
    code_spike, body_spike = await agent.send_telemetry(
        transport,
        TelemetryEvent(
            device_id=agent.device_id,
            timestamp=base_ts + 20,
            msg_rate_per_min=75.0,
            payload_bytes=256,
            source_ip=agent.source_ip,
            firmware_hash=agent.firmware_hash,
        ),
    )
    assert code_spike == 200
    assert body_spike["trust_state"] != "REVOKED"

    # Subsequent normal traffic continues to succeed and device is NOT revoked
    code_after, body_after = await agent.send_telemetry(
        transport,
        TelemetryEvent(
            device_id=agent.device_id,
            timestamp=base_ts + 25,
            msg_rate_per_min=12.0,
            payload_bytes=256,
            source_ip=agent.source_ip,
            firmware_hash=agent.firmware_hash,
        ),
    )
    assert code_after == 200
    assert body_after["trust_state"] != "REVOKED"
    assert not await rev.is_revoked(device_id=agent.device_id)
    await _teardown(redis, registry, cache)
