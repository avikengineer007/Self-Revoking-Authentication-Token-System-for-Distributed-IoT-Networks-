"""Performance benchmark script measuring gateway latency, revocation propagation, and 1,000-device sim."""

from __future__ import annotations

import asyncio
import statistics
import time

import fakeredis.aioredis

from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import GatewayVerifier
from services.revocation.service import RevocationService
from shared.crypto import KeyRing, generate_ed25519_keypair, issue_token
from shared.models import RevocationReason, RevocationRequest, TrustState
from simulator.fleet import run_fleet_simulation


def _percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(len(ordered) * pct / 100.0)))
    return ordered[idx]


async def run_benchmarks() -> None:
    print("=== Performance Benchmarks ===")

    # 1. Gateway local cache verification latency (1,000 calls)
    ring = KeyRing()
    seed, _ = generate_ed25519_keypair()
    ring.add_private_key("k1", seed, make_active=True)
    cache = LocalRevocationCache(max_staleness_seconds=60.0)
    verifier = GatewayVerifier(keyring=ring, cache=cache)
    token, _ = issue_token(ring, "bench-dev", ["telemetry:write"], 300, "n1", "f1", TrustState.NORMAL)

    latencies_ms: list[float] = []
    for _ in range(1000):
        t0 = time.perf_counter()
        verifier.verify_request(token, required_scope="telemetry:write")
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    print(
        f"Gateway local verification (1000 reqs): "
        f"p50={statistics.median(latencies_ms):.3f}ms, "
        f"p95={_percentile(latencies_ms, 95):.3f}ms, "
        f"p99={_percentile(latencies_ms, 99):.3f}ms (target: <2ms p95)"
    )

    # 2. Revocation propagation latency over Redis Pub/Sub across 5 gateways
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    rev = RevocationService(redis=redis)
    caches = [LocalRevocationCache(max_staleness_seconds=60.0) for _ in range(5)]
    for c in caches:
        await c.start_redis_listener(redis, rev.channel)
    await asyncio.sleep(0.05)

    prop_latencies_ms: list[float] = []
    for i in range(50):
        dev_id = f"prop-dev-{i}"
        t0 = time.perf_counter()
        await rev.revoke(
            RevocationRequest(device_id=dev_id, reason=RevocationReason.TRUST_THRESHOLD, ttl_seconds=60)
        )
        while not all(c.is_revoked(device_id=dev_id) for c in caches):
            await asyncio.sleep(0.001)
        prop_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    print(
        f"Revocation propagation (50 events -> 5 gateways): "
        f"p50={statistics.median(prop_latencies_ms):.2f}ms, "
        f"p95={_percentile(prop_latencies_ms, 95):.2f}ms (target: <2000ms p95)"
    )
    for c in caches:
        await c.stop_redis_listener()
    await redis.aclose()

    # 3. 1,000-device fleet simulation
    sim = await run_fleet_simulation(num_devices=1000, rounds=2, concurrency=100)
    print(
        f"1,000-device simulation: {sim.total_events} events in {sim.elapsed_seconds:.2f}s "
        f"({sim.throughput_eps:.1f} events/s), false revocations={len(sim.revoked_devices)}"
    )


if __name__ == "__main__":
    asyncio.run(run_benchmarks())
