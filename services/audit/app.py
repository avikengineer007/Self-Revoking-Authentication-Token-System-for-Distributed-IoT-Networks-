"""FastAPI application for Audit Log & Prometheus Metrics."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel

from services.audit.log import AuditLog
from shared.config import Settings
from shared.logging import get_logger
from shared.models import AuditEntry

settings = Settings()
logger = get_logger("audit", settings.log_level)
audit_log = AuditLog(settings.audit_db_url)


class AuditAppendRequest(BaseModel):
    event_type: str
    actor: str
    device_id: str | None = None
    reason: str
    signals: list[dict[str, Any]] = []
    metadata: dict[str, Any] = {}


@asynccontextmanager
async def lifespan(_: FastAPI):
    await audit_log.init()
    logger.info("Audit service started")
    yield
    await audit_log.close()


app = FastAPI(title="IoT Audit & Metrics Service", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "audit"}


@app.post("/v1/audit/events", response_model=AuditEntry)
async def append_event(req: AuditAppendRequest) -> AuditEntry:
    return await audit_log.append(
        event_type=req.event_type,
        actor=req.actor,
        device_id=req.device_id,
        reason=req.reason,
        signals=req.signals,
        metadata=req.metadata,
    )


@app.get("/v1/audit/events", response_model=list[AuditEntry])
async def list_events(limit: int = 100) -> list[AuditEntry]:
    return await audit_log.list_events(limit=limit)


@app.get("/v1/audit/verify")
async def verify_chain() -> dict[str, Any]:
    valid, info = await audit_log.verify_chain()
    return {"valid": valid, "checked_entries": info if valid else None, "bad_seq": None if valid else info}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
