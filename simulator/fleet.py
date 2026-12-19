"""In-process fleet simulator supporting 1,000+ devices and attack injection."""

from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass
from typing import Any

from agent.client import AgentTransport, DeviceAgent
from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import GatewayVerificationError, GatewayVerifier
from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityService
from services.trust_engine.engine import TrustEngine
from shared.models import (
    ChallengeResponse,
    DeviceEnrollRequest,
    DeviceRecord,
    TelemetryEvent,
    TokenIssueRequest,
    TokenPairResponse,
    TokenRefreshRequest,
)


class InProcessTransport(AgentTransport):
    """Connects DeviceAgent directly to the control-plane & gateway services."""

    def __init__(
        self,
        registry: RegistryStore,
        ta: TokenAuthorityService,
        gateway: GatewayVerifier,
        trust_engine: TrustEngine,
        reachable: bool = True,
    ) -> None:
        self.registry = registry
        self.ta = ta
        self.gateway = gateway
        self.trust_engine = trust_engine
        self.reachable = reachable

    async def enroll(self, req: DeviceEnrollRequest) -> DeviceRecord:
        return await self.registry.enroll_device(req)

    async def request_challenge(self, device_id: str) -> ChallengeResponse:
        if not self.reachable:
            raise ConnectionError("Control plane unreachable")
        return await self.ta.create_challenge(device_id)

    async def issue_token(self, req: TokenIssueRequest) -> TokenPairResponse:
        if not self.reachable:
            raise ConnectionError("Control plane unreachable")
        return await self.ta.issue_tokens(req)

    async def refresh_token(self, req: TokenRefreshRequest) -> TokenPairResponse:
        if not self.reachable:
            raise ConnectionError("Control plane unreachable")
        return await self.ta.refresh_tokens(req)

    async def send_telemetry(
        self, access_token: str, event: TelemetryEvent
    ) -> tuple[int, dict[str, Any]]:
        if not self.reachable:
            raise ConnectionError("Control plane unreachable")
        try:
            claims = self.gateway.verify_request(access_token, required_scope="telemetry:write")
        except GatewayVerificationError as exc:
            return exc.status_code, {"detail": str(exc)}

        event.token_jti = claims.jti
        trust_status = await self.trust_engine.process_event(event)
        return 200, {"accepted": True, "trust_state": trust_status.state.value, "score": trust_status.score}


@dataclass
class SimulationResult:
    device_count: int
    total_events: int
    elapsed_seconds: float
    throughput_eps: float
    revoked_devices: list[str]


async def run_fleet_simulation(
    num_devices: int = 1000,
    rounds: int = 2,
    concurrency: int = 100,
) -> SimulationResult:
    """Spawn N devices, enroll, authenticate, and send normal telemetry."""
    registry = RegistryStore(":memory:")
    await registry.init()
    revocation = RevocationService()
    cache = LocalRevocationCache(max_staleness_seconds=60.0)
    revocation.subscribe_local(lambda ev: _async_apply(cache, ev))

    ta = TokenAuthorityService(registry=registry, revocation=revocation)
    gateway = GatewayVerifier(keyring=ta.keyring, cache=cache)
    trust = TrustEngine(registry=registry, revocation=revocation)
    transport = InProcessTransport(registry, ta, gateway, trust)

    fw_hash = hashlib.sha256(b"fw-v1.0.0").hexdigest()
    agents = [
        DeviceAgent(device_id=f"sim-dev-{i:04d}", firmware_hash=fw_hash, source_ip=f"10.0.{i // 250}.{i % 250}")
        for i in range(num_devices)
    ]

    sem = asyncio.Semaphore(concurrency)

    async def _setup_and_run(agent: DeviceAgent) -> int:
        async with sem:
            secret = await registry.create_enrollment_secret()
            await agent.enroll(transport, secret)
            await agent.authenticate(transport)
            sent = 0
            for r in range(rounds):
                ev = TelemetryEvent(
                    device_id=agent.device_id,
                    timestamp=time.time() + r,
                    msg_rate_per_min=12.0,
                    payload_bytes=256,
                    source_ip=agent.source_ip,
                    firmware_hash=agent.firmware_hash,
                )
                code, _ = await agent.send_telemetry(transport, ev)
                if code == 200:
                    sent += 1
            return sent

    t0 = time.perf_counter()
    counts = await asyncio.gather(*(_setup_and_run(a) for a in agents))
    elapsed = time.perf_counter() - t0
    total_events = sum(counts)
    revoked = [a.device_id for a in agents if trust.get_status(a.device_id).state.value == "REVOKED"]
    await registry.close()
    return SimulationResult(
        device_count=num_devices,
        total_events=total_events,
        elapsed_seconds=elapsed,
        throughput_eps=total_events / max(elapsed, 1e-6),
        revoked_devices=revoked,
    )


async def _async_apply(cache: LocalRevocationCache, ev: Any) -> None:
    cache.apply_event(ev)
