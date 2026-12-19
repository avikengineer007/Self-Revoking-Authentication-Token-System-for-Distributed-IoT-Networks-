"""End-to-end demo: enrolls 50 devices, injects an attack, prints timeline & propagation."""

from __future__ import annotations

import asyncio
import hashlib
import time

import fakeredis.aioredis

from agent.client import DeviceAgent
from services.audit.log import AuditLog
from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import GatewayVerificationError, GatewayVerifier
from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityService
from services.trust_engine.engine import TrustEngine
from shared.models import TelemetryEvent
from simulator.fleet import InProcessTransport


async def run_demo() -> None:
    print("=== Self-Revoking IoT Authentication System Demo ===")
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    registry = RegistryStore(":memory:")
    await registry.init()
    audit = AuditLog(":memory:")
    await audit.init()

    revocation = RevocationService(redis=redis)
    gateways = [LocalRevocationCache(max_staleness_seconds=30.0) for _ in range(3)]
    for gw in gateways:
        await gw.start_redis_listener(redis, revocation.channel)
    await asyncio.sleep(0.05)

    ta = TokenAuthorityService(registry=registry, revocation=revocation)
    verifiers = [GatewayVerifier(keyring=ta.keyring, cache=gw) for gw in gateways]

    async def _audit_cb(etype: str, dev: str, reason: str, sigs: list) -> None:
        await audit.append(etype, "trust_engine", dev, reason, signals=sigs)

    trust = TrustEngine(registry=registry, revocation=revocation, audit_callback=_audit_cb)
    transport = InProcessTransport(registry, ta, verifiers[0], trust)

    fw_hash = hashlib.sha256(b"fw-v1.0.0").hexdigest()
    agents = [
        DeviceAgent(device_id=f"iot-sensor-{i:02d}", firmware_hash=fw_hash, source_ip=f"10.1.0.{i+1}")
        for i in range(50)
    ]

    t_start = time.perf_counter()
    for a in agents:
        sec = await registry.create_enrollment_secret()
        await a.enroll(transport, sec)
        await a.authenticate(transport)
    print(f"[+0.000s] Enrolled & authenticated 50 devices in {time.perf_counter() - t_start:.3f}s")

    # Normal baseline traffic
    victim = agents[7]
    code, body = await victim.send_telemetry(
        transport,
        TelemetryEvent(
            device_id=victim.device_id,
            timestamp=time.time(),
            msg_rate_per_min=12.0,
            payload_bytes=256,
            source_ip=victim.source_ip,
            firmware_hash=victim.firmware_hash,
        ),
    )
    print(f"[BASELINE] {victim.device_id} normal telemetry -> HTTP {code}, score={body['score']:.1f}, state={body['trust_state']}")

    # Inject attack: flooding + forbidden topic + scope violation
    t_attack = time.perf_counter()
    for step in range(1, 5):
        code, body = await victim.send_telemetry(
            transport,
            TelemetryEvent(
                device_id=victim.device_id,
                timestamp=time.time() + step,
                msg_rate_per_min=450.0,
                payload_bytes=8192,
                topic="admin/firmware/flash",
                requested_scope="commands:admin",
                source_ip=victim.source_ip,
                firmware_hash=victim.firmware_hash,
            ),
        )
        dt = (time.perf_counter() - t_attack) * 1000
        print(f"[+{dt:6.2f}ms] Attack step {step} -> HTTP {code}, body={body}")
        if body.get("trust_state") == "REVOKED":
            break

    # Wait briefly for Redis Pub/Sub fan-out to all 3 gateways
    await asyncio.sleep(0.05)
    t_prop = (time.perf_counter() - t_attack) * 1000

    rejected_all = True
    for idx, v in enumerate(verifiers):
        try:
            v.verify_request(victim.access_token or "", required_scope="telemetry:write")
            rejected_all = False
        except GatewayVerificationError as exc:
            print(f"[GATEWAY-{idx+1}] Rejected {victim.device_id}: {exc} (HTTP {exc.status_code})")

    assert rejected_all, "Expected all gateways to reject revoked device!"
    valid_chain, count = await audit.verify_chain()
    print(f"[SUMMARY] Revocation propagated to all 3 gateways in {t_prop:.2f}ms; audit chain valid={valid_chain} ({count} entries)")

    for gw in gateways:
        await gw.stop_redis_listener()
    await audit.close()
    await registry.close()
    await redis.aclose()


if __name__ == "__main__":
    asyncio.run(run_demo())
