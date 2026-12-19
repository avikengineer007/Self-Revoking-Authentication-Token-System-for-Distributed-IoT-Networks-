"""FastAPI application for Device Registry & Enrollment Service."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel

from services.registry.store import RegistryStore
from shared.config import Settings
from shared.crypto import constant_time_equals
from shared.logging import get_logger
from shared.models import DeviceEnrollRequest, DeviceRecord, DeviceStatus, ReinstateRequest
from shared.rate_limit import RateLimiter

settings = Settings()
logger = get_logger("registry", settings.log_level)
store = RegistryStore(settings.registry_db_url)
enroll_limiter = RateLimiter(limit=settings.enroll_rate_limit_per_min, window_seconds=60)


class SecretCreateRequest(BaseModel):
    ttl_seconds: int = 600


class StatusUpdateRequest(BaseModel):
    status: DeviceStatus


@asynccontextmanager
async def lifespan(_: FastAPI):
    await store.init()
    logger.info("Registry service started")
    yield
    await store.close()


app = FastAPI(title="IoT Device Registry", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "registry"}


@app.post("/v1/devices/secrets")
async def create_secret(
    req: SecretCreateRequest,
    x_admin_key: str = Header(default=""),
) -> dict[str, str | int]:
    if not constant_time_equals(x_admin_key, settings.enrollment_admin_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid admin key")
    secret = await store.create_enrollment_secret(ttl_seconds=req.ttl_seconds)
    return {"enrollment_secret": secret, "ttl_seconds": req.ttl_seconds}


@app.post("/v1/devices/enroll", response_model=DeviceRecord, status_code=status.HTTP_201_CREATED)
async def enroll_device(req: DeviceEnrollRequest, request: Request) -> DeviceRecord:
    client_ip = request.client.host if request.client else "unknown"
    if not enroll_limiter.allow(client_ip):
        raise HTTPException(status_code=429, detail="Enrollment rate limit exceeded")
    try:
        record = await store.enroll_device(req)
        logger.info("Device enrolled", extra={"extra": {"device_id": record.device_id}})
        return record
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.get("/v1/devices", response_model=list[DeviceRecord])
async def list_devices() -> list[DeviceRecord]:
    return await store.list_devices()


@app.get("/v1/devices/{device_id}", response_model=DeviceRecord)
async def get_device(device_id: str) -> DeviceRecord:
    rec = await store.get_device(device_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return rec


@app.post("/v1/devices/{device_id}/status")
async def update_status(device_id: str, req: StatusUpdateRequest) -> dict[str, str]:
    ok = await store.set_device_status(device_id, req.status)
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"device_id": device_id, "status": req.status.value}


@app.post("/v1/devices/{device_id}/reinstate", response_model=DeviceRecord)
async def reinstate_device(device_id: str, req: ReinstateRequest) -> DeviceRecord:
    try:
        return await store.reinstate_device(device_id, req)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
