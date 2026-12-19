"""Local revocation cache kept in sync via Redis Pub/Sub and signed snapshot pulls."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from redis.asyncio import Redis

from shared.crypto import load_public_key, verify_json_payload
from shared.models import RevocationEvent


class LocalRevocationCache:
    """In-memory O(1) revocation cache with staleness tracking."""

    def __init__(
        self,
        max_staleness_seconds: float = 10.0,
        revocation_pub_key_b64: str | None = None,
    ) -> None:
        self.max_staleness_seconds = max_staleness_seconds
        self.revocation_pub_key_b64 = revocation_pub_key_b64
        self._jtis: dict[str, float] = {}
        self._devices: dict[str, float] = {}
        self._families: dict[str, float] = {}
        self.last_sync_at: float = time.time()
        self.version: int = 0
        self._listener_task: asyncio.Task[None] | None = None

    def mark_synced(self, now: float | None = None) -> None:
        self.last_sync_at = now if now is not None else time.time()

    def is_stale(self, now: float | None = None) -> bool:
        current = now if now is not None else time.time()
        return (current - self.last_sync_at) > self.max_staleness_seconds

    def apply_event(self, event: RevocationEvent, now: float | None = None) -> None:
        if event.jti:
            self._jtis[event.jti] = max(self._jtis.get(event.jti, 0.0), event.expires_at)
        if event.device_id:
            self._devices[event.device_id] = max(
                self._devices.get(event.device_id, 0.0), event.expires_at
            )
        if event.family_id:
            self._families[event.family_id] = max(
                self._families.get(event.family_id, 0.0), event.expires_at
            )
        self.version = max(self.version, event.version)
        self.mark_synced(now)

    def clear_device(self, device_id: str) -> None:
        self._devices.pop(device_id, None)

    def apply_snapshot(self, snapshot: dict[str, Any], now: float | None = None) -> bool:
        payload = snapshot.get("payload", {})
        sig_b64 = snapshot.get("signature_b64", "")
        pub_b64 = self.revocation_pub_key_b64 or snapshot.get("public_key_b64")
        if pub_b64 and sig_b64:
            pub_key = load_public_key(pub_b64)
            if not verify_json_payload(pub_key, payload, sig_b64):
                raise ValueError("Invalid revocation snapshot signature")

        self._jtis = {k: float(v) for k, v in payload.get("jtis", {}).items()}
        self._devices = {k: float(v) for k, v in payload.get("device_ids", {}).items()}
        self._families = {k: float(v) for k, v in payload.get("family_ids", {}).items()}
        self.version = int(payload.get("version", self.version))
        self.mark_synced(now)
        return True

    def is_revoked(
        self,
        jti: str | None = None,
        device_id: str | None = None,
        family_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        current = now if now is not None else time.time()
        if jti and self._jtis.get(jti, 0.0) > current:
            return True
        if device_id and self._devices.get(device_id, 0.0) > current:
            return True
        if family_id and self._families.get(family_id, 0.0) > current:
            return True
        return False

    async def start_redis_listener(self, redis: Redis, channel: str = "revocations:events") -> None:
        pubsub = redis.pubsub()
        await pubsub.subscribe(channel)

        async def _listen() -> None:
            try:
                async for msg in pubsub.listen():
                    if msg.get("type") == "message":
                        event = RevocationEvent.model_validate_json(msg["data"])
                        self.apply_event(event)
            except asyncio.CancelledError:
                await pubsub.unsubscribe(channel)
                await pubsub.aclose()
                raise

        self._listener_task = asyncio.create_task(_listen())

    async def stop_redis_listener(self) -> None:
        if self._listener_task is not None:
            self._listener_task.cancel()
            try:
                await self._listener_task
            except asyncio.CancelledError:
                pass
            self._listener_task = None
