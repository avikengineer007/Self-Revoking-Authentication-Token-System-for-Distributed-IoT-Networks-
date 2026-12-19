"""FastAPI application for the Revocation Service."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from redis.asyncio import Redis

from services.revocation.service import RevocationService
from shared.config import Settings
from shared.logging import get_logger
from shared.models import RevocationEvent, RevocationRequest

settings = Settings()
logger = get_logger("revocation", settings.log_level)

redis_client: Redis | None = None
revocation_service = RevocationService(
    redis=None,
    channel=settings.revocation_channel,
    signing_seed_b64=settings.revocation_signing_seed_b64 or None,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global redis_client
    try:
        redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
        await redis_client.ping()
        revocation_service.redis = redis_client
        logger.info("Revocation service connected to Redis")
    except Exception as exc:
        logger.warning("Redis unavailable; running in-memory revocation store", extra={"extra": {"err": str(exc)}})
        redis_client = None
    yield
    if redis_client is not None:
        await redis_client.aclose()


app = FastAPI(title="IoT Revocation Service", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "revocation"}


@app.post("/v1/revocations", response_model=RevocationEvent)
async def create_revocation(req: RevocationRequest) -> RevocationEvent:
    try:
        event = await revocation_service.revoke(req)
        logger.info(
            "Revocation issued",
            extra={"extra": {"device_id": req.device_id, "jti": req.jti, "reason": req.reason.value}},
        )
        return event
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v1/revocations/snapshot")
async def get_snapshot(include_bloom: bool = True) -> dict[str, Any]:
    return revocation_service.get_snapshot(include_bloom=include_bloom)


@app.get("/v1/revocations/check")
async def check_revocation(
    jti: str | None = None,
    device_id: str | None = None,
    family_id: str | None = None,
) -> dict[str, bool]:
    revoked = await revocation_service.is_revoked(jti=jti, device_id=device_id, family_id=family_id)
    return {"revoked": revoked}


@app.get("/v1/revocations/public-key")
async def get_public_key() -> dict[str, str]:
    return {"public_key_b64": revocation_service.public_key_b64}
