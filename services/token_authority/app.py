"""FastAPI application for Token Authority."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityError, TokenAuthorityService
from shared.config import Settings
from shared.crypto import KeyRing, constant_time_equals
from shared.logging import get_logger
from shared.models import (
    ChallengeRequest,
    ChallengeResponse,
    TokenIssueRequest,
    TokenPairResponse,
    TokenRefreshRequest,
    TrustState,
)
from shared.rate_limit import RateLimiter

settings = Settings()
logger = get_logger("token_authority", settings.log_level)

registry_store = RegistryStore(settings.registry_db_url)
revocation_svc = RevocationService(channel=settings.revocation_channel)
keyring = KeyRing.from_env(settings.ta_signing_keys_json, settings.ta_active_kid)
token_limiter = RateLimiter(limit=settings.token_rate_limit_per_min, window_seconds=60)

TRUST_ENGINE_URL = "http://trust_engine:8004"


async def fetch_trust_state(device_id: str) -> TrustState:
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            resp = await client.get(f"{TRUST_ENGINE_URL}/v1/trust/{device_id}")
            if resp.status_code == 200:
                return TrustState(resp.json()["state"])
    except Exception:
        pass
    return TrustState.NORMAL


ta_service = TokenAuthorityService(
    registry=registry_store,
    revocation=revocation_svc,
    keyring=keyring,
    issuer=settings.token_issuer,
    access_ttl_seconds=settings.access_token_ttl_seconds,
    restricted_ttl_seconds=settings.restricted_token_ttl_seconds,
    refresh_ttl_seconds=settings.refresh_token_ttl_seconds,
    challenge_ttl_seconds=settings.challenge_ttl_seconds,
    trust_state_provider=fetch_trust_state,
)


class RotateKeyRequest(BaseModel):
    new_kid: str


@asynccontextmanager
async def lifespan(_: FastAPI):
    await registry_store.init()
    logger.info("Token Authority started", extra={"extra": {"active_kid": keyring.active_kid}})
    yield
    await registry_store.close()


app = FastAPI(title="IoT Token Authority", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "token_authority"}


@app.post("/v1/auth/challenge", response_model=ChallengeResponse)
async def request_challenge(req: ChallengeRequest, request: Request) -> ChallengeResponse:
    client_ip = request.client.host if request.client else "unknown"
    if not token_limiter.allow(f"chal:{client_ip}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    try:
        return await ta_service.create_challenge(req.device_id)
    except TokenAuthorityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/v1/auth/token", response_model=TokenPairResponse)
async def issue_token_pair(req: TokenIssueRequest, request: Request) -> TokenPairResponse:
    client_ip = request.client.host if request.client else "unknown"
    if not token_limiter.allow(f"tok:{client_ip}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    try:
        return await ta_service.issue_tokens(req)
    except TokenAuthorityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/v1/auth/refresh", response_model=TokenPairResponse)
async def refresh_token_pair(req: TokenRefreshRequest, request: Request) -> TokenPairResponse:
    client_ip = request.client.host if request.client else "unknown"
    if not token_limiter.allow(f"ref:{client_ip}"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    try:
        return await ta_service.refresh_tokens(req)
    except TokenAuthorityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.get("/v1/auth/jwks")
async def jwks() -> dict[str, Any]:
    return keyring.export_jwks()


@app.post("/v1/auth/rotate-key")
async def rotate_key(
    req: RotateKeyRequest, x_admin_key: str = Header(default="")
) -> dict[str, str]:
    if not constant_time_equals(x_admin_key, settings.enrollment_admin_key):
        raise HTTPException(status_code=401, detail="Invalid admin key")
    new_kid = keyring.rotate_key(req.new_kid)
    return {"active_kid": new_kid}
