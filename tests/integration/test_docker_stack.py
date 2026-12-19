"""Integration tests for Redis Pub/Sub revocation fan-out and HTTP FastAPI apps."""

import asyncio
import os
import time

import fakeredis.aioredis
import pytest
from fastapi.testclient import TestClient

from services.audit.app import app as audit_app
from services.gateway.cache import LocalRevocationCache
from services.revocation.service import RevocationService
from shared.models import RevocationReason, RevocationRequest


@pytest.mark.asyncio
async def test_redis_pubsub_revocation_fanout_multiple_gateways():
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    rev = RevocationService(redis=redis)
    gateways = [LocalRevocationCache(max_staleness_seconds=30.0) for _ in range(5)]
    for gw in gateways:
        await gw.start_redis_listener(redis, rev.channel)
    await asyncio.sleep(0.05)

    t0 = time.perf_counter()
    await rev.revoke(
        RevocationRequest(
            jti="jti-int-1",
            device_id="dev-int-1",
            reason=RevocationReason.TRUST_THRESHOLD,
            ttl_seconds=60,
        )
    )
    for _ in range(100):
        if all(gw.is_revoked(jti="jti-int-1", device_id="dev-int-1") for gw in gateways):
            break
        await asyncio.sleep(0.01)

    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0
    assert all(gw.is_revoked(jti="jti-int-1", device_id="dev-int-1") for gw in gateways)

    for gw in gateways:
        await gw.stop_redis_listener()
    await redis.aclose()


def test_audit_fastapi_endpoints():
    with TestClient(audit_app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        m = client.get("/metrics")
        assert m.status_code == 200
        v = client.get("/v1/audit/verify")
        assert v.status_code == 200
        assert v.json()["valid"] is True


@pytest.mark.skipif(
    not os.getenv("LIVE_REDIS_URL"),
    reason="Set LIVE_REDIS_URL=redis://localhost:6379/0 with Docker Compose running to test live Redis",
)
@pytest.mark.asyncio
async def test_live_docker_redis_connectivity():
    from redis.asyncio import Redis

    r = Redis.from_url(os.environ["LIVE_REDIS_URL"], decode_responses=True)
    assert await r.ping() is True
    await r.aclose()
