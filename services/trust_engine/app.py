"""FastAPI application for the Trust Engine & Behavior Monitor."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from redis.asyncio import Redis

from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.trust_engine.engine import TrustEngine
from shared.config import Settings, load_yaml_config
from shared.logging import get_logger
from shared.models import TelemetryEvent, TrustStatusResponse

settings = Settings()
logger = get_logger("trust_engine", settings.log_level)

registry_store = RegistryStore(settings.registry_db_url)
revocation_svc = RevocationService(channel=settings.revocation_channel)
policy = load_yaml_config(settings.trust_policy_path)
engine = TrustEngine(registry=registry_store, revocation=revocation_svc, policy=policy)
_redis: Redis | None = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _redis
    await registry_store.init()
    try:
        _redis = Redis.from_url(settings.redis_url, decode_responses=True)
        await _redis.ping()
        revocation_svc.redis = _redis
    except Exception:
        _redis = None
    logger.info("Trust Engine started")
    yield
    if _redis is not None:
        await _redis.aclose()
    await registry_store.close()


app = FastAPI(title="IoT Trust Engine", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "trust_engine"}


@app.post("/v1/telemetry/ingest", response_model=TrustStatusResponse)
async def ingest_telemetry(event: TelemetryEvent) -> TrustStatusResponse:
    return await engine.process_event(event)


@app.get("/v1/trust/{device_id}", response_model=TrustStatusResponse)
async def get_trust(device_id: str) -> TrustStatusResponse:
    return engine.get_status(device_id)


@app.post("/v1/trust/{device_id}/reset")
async def reset_trust(device_id: str) -> dict[str, str]:
    engine.reset_device(device_id)
    return {"device_id": device_id, "state": "NORMAL"}


@app.get("/v1/trust/alerts/dos")
async def get_dos_alerts() -> dict[str, Any]:
    return {"alerts": engine.mass_revocation_alerts}
