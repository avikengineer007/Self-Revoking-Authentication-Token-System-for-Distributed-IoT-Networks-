"""Core Revocation Service logic: TTL-bounded revocation lists, Pub/Sub, signed snapshots."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Callable, Awaitable

from redis.asyncio import Redis

from services.revocation.bloom import BloomFilter
from shared.crypto import (
    b64url_encode,
    generate_ed25519_keypair,
    load_private_key,
    sign_json_payload,
)
from shared.models import RevocationEvent, RevocationReason, RevocationRequest
from cryptography.hazmat.primitives import serialization


class RevocationService:
    """Maintains revocations by jti, device_id, and family_id with automatic expiry."""

    def __init__(
        self,
        redis: Redis | None = None,
        channel: str = "revocations:events",
        signing_seed_b64: str | None = None,
    ) -> None:
        self.redis = redis
        self.channel = channel
        if signing_seed_b64:
            self._priv = load_private_key(signing_seed_b64)
        else:
            seed, _ = generate_ed25519_keypair()
            self._priv = load_private_key(seed)
        pub_raw = self._priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key_b64 = b64url_encode(pub_raw)

        # In-memory index (also used when redis is None, or as fast mirror)
        self._jtis: dict[str, float] = {}
        self._devices: dict[str, float] = {}
        self._families: dict[str, float] = {}
        self._version: int = 0
        self._subscribers: list[Callable[[RevocationEvent], Awaitable[None]]] = []

    def subscribe_local(self, cb: Callable[[RevocationEvent], Awaitable[None]]) -> None:
        self._subscribers.append(cb)

    def _prune_expired(self, now: float) -> None:
        self._jtis = {k: v for k, v in self._jtis.items() if v > now}
        self._devices = {k: v for k, v in self._devices.items() if v > now}
        self._families = {k: v for k, v in self._families.items() if v > now}

    async def revoke(self, req: RevocationRequest) -> RevocationEvent:
        if not (req.jti or req.device_id or req.family_id):
            raise ValueError("At least one of jti, device_id, or family_id must be specified")

        now = time.time()
        expires_at = now + req.ttl_seconds
        self._prune_expired(now)
        self._version += 1

        if req.jti:
            self._jtis[req.jti] = max(self._jtis.get(req.jti, 0.0), expires_at)
        if req.device_id:
            self._devices[req.device_id] = max(self._devices.get(req.device_id, 0.0), expires_at)
        if req.family_id:
            self._families[req.family_id] = max(self._families.get(req.family_id, 0.0), expires_at)

        event = RevocationEvent(
            event_id=uuid.uuid4().hex,
            version=self._version,
            jti=req.jti,
            device_id=req.device_id,
            family_id=req.family_id,
            reason=req.reason,
            revoked_at=now,
            expires_at=expires_at,
            details=req.details,
        )

        if self.redis is not None:
            pipe = self.redis.pipeline()
            if req.jti:
                pipe.setex(f"rev:jti:{req.jti}", req.ttl_seconds, req.reason.value)
            if req.device_id:
                pipe.setex(f"rev:dev:{req.device_id}", req.ttl_seconds, req.reason.value)
            if req.family_id:
                pipe.setex(f"rev:fam:{req.family_id}", req.ttl_seconds, req.reason.value)
            pipe.set("rev:version", str(self._version))
            pipe.publish(self.channel, event.model_dump_json())
            await pipe.execute()

        for cb in list(self._subscribers):
            await cb(event)

        return event

    async def clear_device(self, device_id: str) -> None:
        """Used upon device reinstatement/re-attestation."""
        self._devices.pop(device_id, None)
        if self.redis is not None:
            await self.redis.delete(f"rev:dev:{device_id}")

    async def is_revoked(
        self,
        jti: str | None = None,
        device_id: str | None = None,
        family_id: str | None = None,
    ) -> bool:
        now = time.time()
        self._prune_expired(now)
        if jti and jti in self._jtis:
            return True
        if device_id and device_id in self._devices:
            return True
        if family_id and family_id in self._families:
            return True

        if self.redis is not None:
            keys = []
            if jti:
                keys.append(f"rev:jti:{jti}")
            if device_id:
                keys.append(f"rev:dev:{device_id}")
            if family_id:
                keys.append(f"rev:fam:{family_id}")
            if keys:
                vals = await self.redis.mget(keys)
                if any(v is not None for v in vals):
                    return True
        return False

    def get_snapshot(self, include_bloom: bool = True) -> dict[str, Any]:
        now = time.time()
        self._prune_expired(now)
        payload: dict[str, Any] = {
            "version": self._version,
            "generated_at": now,
            "jtis": dict(self._jtis),
            "device_ids": dict(self._devices),
            "family_ids": dict(self._families),
        }
        if include_bloom:
            total = len(self._jtis) + len(self._devices) + len(self._families)
            bf = BloomFilter.create(expected_items=max(100, total * 2), fp_rate=0.005)
            for k in self._jtis:
                bf.add(f"jti:{k}")
            for k in self._devices:
                bf.add(f"dev:{k}")
            for k in self._families:
                bf.add(f"fam:{k}")
            payload["bloom_filter"] = bf.to_dict()

        sig = sign_json_payload(self._priv, payload)
        return {"payload": payload, "signature_b64": sig, "public_key_b64": self.public_key_b64}
