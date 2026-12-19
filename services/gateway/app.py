"""FastAPI Verification Gateway / Reference Resource Server."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from redis.asyncio import Redis

from services.gateway.cache import LocalRevocationCache
from services.gateway.verifier import GatewayVerificationError, GatewayVerifier
from shared.config import Settings
from shared.crypto import KeyRing
from shared.logging import get_logger
from shared.models import TokenClaims

settings = Settings()
logger = get_logger("gateway", settings.log_level)

keyring = KeyRing()
cache = LocalRevocationCache(max_staleness_seconds=settings.gateway_max_staleness_seconds)
verifier = GatewayVerifier(
    keyring=keyring,
    cache=cache,
    issuer=settings.token_issuer,
    clock_skew_seconds=settings.clock_skew_seconds,
    stale_mode=settings.gateway_stale_mode,
)

TA_URL = "http://token_authority:8002"
REVOCATION_URL = "http://revocation:8003"
_sync_task: asyncio.Task[None] | None = None
_redis: Redis | None = None


async def _periodic_sync() -> None:
    while True:
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                jwks_resp = await client.get(f"{TA_URL}/v1/auth/jwks")
                if jwks_resp.status_code == 200:
                    for k in jwks_resp.json().get("keys", []):
                        keyring.add_public_key(k["kid"], k["x"])
                snap_resp = await client.get(f"{REVOCATION_URL}/v1/revocations/snapshot?include_bloom=false")
                if snap_resp.status_code == 200:
                    cache.apply_snapshot(snap_resp.json())
        except Exception as exc:
            logger.warning("Gateway sync failed", extra={"extra": {"err": str(exc)}})
        await asyncio.sleep(3.0)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _redis, _sync_task
    try:
        _redis = Redis.from_url(settings.redis_url, decode_responses=True)
        await _redis.ping()
        await cache.start_redis_listener(_redis, settings.revocation_channel)
        logger.info("Gateway subscribed to Redis revocation channel")
    except Exception as exc:
        logger.warning("Gateway Redis listener unavailable", extra={"extra": {"err": str(exc)}})
        _redis = None
    _sync_task = asyncio.create_task(_periodic_sync())
    yield
    if _sync_task is not None:
        _sync_task.cancel()
    await cache.stop_redis_listener()
    if _redis is not None:
        await _redis.aclose()


app = FastAPI(title="IoT Verification Gateway", version="0.1.0", lifespan=lifespan)


class TelemetryPayload(BaseModel):
    topic: str = "telemetry/default"
    reading: dict[str, Any]


def _extract_bearer(authorization: str) -> str:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    return authorization[7:].strip()


def _verify_or_401(authorization: str, scope: str) -> TokenClaims:
    token = _extract_bearer(authorization)
    try:
        return verifier.verify_request(token, required_scope=scope)
    except GatewayVerificationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "gateway", "cache_stale": cache.is_stale()}


@app.post("/v1/resource/telemetry")
async def post_telemetry(
    payload: TelemetryPayload, authorization: str = Header(default="")
) -> dict[str, Any]:
    claims = _verify_or_401(authorization, "telemetry:write")
    return {
        "accepted": True,
        "device_id": claims.sub,
        "jti": claims.jti,
        "state": claims.state.value,
        "topic": payload.topic,
    }


@app.get("/v1/resource/config")
async def get_config(authorization: str = Header(default="")) -> dict[str, Any]:
    claims = _verify_or_401(authorization, "config:read")
    return {"device_id": claims.sub, "report_interval_sec": 5}
