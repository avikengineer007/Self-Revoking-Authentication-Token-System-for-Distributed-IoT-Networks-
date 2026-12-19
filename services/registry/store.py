"""Async SQLite-backed Device Registry and one-time enrollment secret store."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path

import aiosqlite

from shared.crypto import constant_time_equals, load_public_key, verify_bytes
from shared.models import (
    BehaviorProfile,
    DeviceEnrollRequest,
    DeviceRecord,
    DeviceStatus,
    ReinstateRequest,
)


def _hash_secret(raw_secret: str) -> str:
    return hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()


def _sqlite_path_from_url(db_url: str) -> str:
    if db_url.startswith("sqlite+aiosqlite:///"):
        return db_url.replace("sqlite+aiosqlite:///", "", 1)
    if db_url.startswith("sqlite:///"):
        return db_url.replace("sqlite:///", "", 1)
    return db_url


class RegistryStore:
    """Manages device records and single-use enrollment secrets."""

    def __init__(self, db_url: str = "sqlite+aiosqlite:///./data/registry.db") -> None:
        self.db_path = _sqlite_path_from_url(db_url)
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                public_key_b64 TEXT NOT NULL,
                device_type TEXT NOT NULL,
                device_group TEXT NOT NULL,
                firmware_version TEXT NOT NULL,
                firmware_hash TEXT NOT NULL,
                behavior_profile_json TEXT NOT NULL,
                status TEXT NOT NULL,
                enrolled_at REAL NOT NULL
            )
            """
        )
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS enrollment_secrets (
                secret_hash TEXT PRIMARY KEY,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("RegistryStore not initialized; call await init()")
        return self._conn

    async def create_enrollment_secret(self, ttl_seconds: int = 600) -> str:
        raw_secret = secrets.token_urlsafe(24)
        secret_hash = _hash_secret(raw_secret)
        expires_at = time.time() + ttl_seconds
        await self.conn.execute(
            "INSERT INTO enrollment_secrets (secret_hash, expires_at, used) VALUES (?, ?, 0)",
            (secret_hash, expires_at),
        )
        await self.conn.commit()
        return raw_secret

    async def register_known_secret(self, raw_secret: str, ttl_seconds: int = 600) -> None:
        """Register a pre-generated secret (useful for provisioning scripts/tests)."""
        secret_hash = _hash_secret(raw_secret)
        expires_at = time.time() + ttl_seconds
        await self.conn.execute(
            "INSERT OR REPLACE INTO enrollment_secrets (secret_hash, expires_at, used) VALUES (?, ?, 0)",
            (secret_hash, expires_at),
        )
        await self.conn.commit()

    async def consume_enrollment_secret(self, raw_secret: str) -> bool:
        target_hash = _hash_secret(raw_secret)
        now = time.time()
        async with self.conn.execute(
            "SELECT secret_hash, expires_at, used FROM enrollment_secrets WHERE used = 0"
        ) as cursor:
            rows = await cursor.fetchall()

        matched_hash: str | None = None
        for row_hash, expires_at, used in rows:
            if constant_time_equals(row_hash, target_hash) and used == 0 and expires_at >= now:
                matched_hash = row_hash
                break

        if matched_hash is None:
            return False

        cur = await self.conn.execute(
            "UPDATE enrollment_secrets SET used = 1 WHERE secret_hash = ? AND used = 0",
            (matched_hash,),
        )
        await self.conn.commit()
        return cur.rowcount == 1

    async def enroll_device(self, req: DeviceEnrollRequest) -> DeviceRecord:
        # Validate public key is valid Ed25519
        load_public_key(req.public_key_b64)

        if not await self.consume_enrollment_secret(req.enrollment_secret):
            raise PermissionError("Invalid, expired, or already-used enrollment secret")

        now = time.time()
        record = DeviceRecord(
            device_id=req.device_id,
            public_key_b64=req.public_key_b64,
            device_type=req.device_type,
            device_group=req.device_group,
            firmware_version=req.firmware_version,
            firmware_hash=req.firmware_hash,
            behavior_profile=req.behavior_profile,
            status=DeviceStatus.ACTIVE,
            enrolled_at=now,
        )
        await self.conn.execute(
            """
            INSERT OR REPLACE INTO devices (
                device_id, public_key_b64, device_type, device_group,
                firmware_version, firmware_hash, behavior_profile_json,
                status, enrolled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.device_id,
                record.public_key_b64,
                record.device_type,
                record.device_group,
                record.firmware_version,
                record.firmware_hash,
                record.behavior_profile.model_dump_json(),
                record.status.value,
                record.enrolled_at,
            ),
        )
        await self.conn.commit()
        return record

    async def get_device(self, device_id: str) -> DeviceRecord | None:
        async with self.conn.execute(
            """
            SELECT device_id, public_key_b64, device_type, device_group,
                   firmware_version, firmware_hash, behavior_profile_json,
                   status, enrolled_at
            FROM devices WHERE device_id = ?
            """,
            (device_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return DeviceRecord(
            device_id=row[0],
            public_key_b64=row[1],
            device_type=row[2],
            device_group=row[3],
            firmware_version=row[4],
            firmware_hash=row[5],
            behavior_profile=BehaviorProfile.model_validate_json(row[6]),
            status=DeviceStatus(row[7]),
            enrolled_at=row[8],
        )

    async def list_devices(self) -> list[DeviceRecord]:
        async with self.conn.execute(
            """
            SELECT device_id, public_key_b64, device_type, device_group,
                   firmware_version, firmware_hash, behavior_profile_json,
                   status, enrolled_at
            FROM devices ORDER BY enrolled_at DESC
            """
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            DeviceRecord(
                device_id=r[0],
                public_key_b64=r[1],
                device_type=r[2],
                device_group=r[3],
                firmware_version=r[4],
                firmware_hash=r[5],
                behavior_profile=BehaviorProfile.model_validate_json(r[6]),
                status=DeviceStatus(r[7]),
                enrolled_at=r[8],
            )
            for r in rows
        ]

    async def set_device_status(self, device_id: str, status: DeviceStatus) -> bool:
        cur = await self.conn.execute(
            "UPDATE devices SET status = ? WHERE device_id = ?",
            (status.value, device_id),
        )
        await self.conn.commit()
        return cur.rowcount == 1

    async def reinstate_device(self, device_id: str, req: ReinstateRequest) -> DeviceRecord:
        existing = await self.get_device(device_id)
        if existing is None:
            raise KeyError(f"Unknown device: {device_id}")

        verify_key_b64 = req.new_public_key_b64 or existing.public_key_b64
        pub_key = load_public_key(verify_key_b64)
        attestation_msg = f"reinstate:{device_id}:{req.attestation_nonce}:{req.firmware_hash}".encode(
            "utf-8"
        )
        if not verify_bytes(pub_key, attestation_msg, req.attestation_signature_b64):
            raise PermissionError("Re-attestation signature verification failed")

        new_fw_version = req.firmware_version or existing.firmware_version
        await self.conn.execute(
            """
            UPDATE devices
            SET public_key_b64 = ?, firmware_version = ?, firmware_hash = ?, status = ?
            WHERE device_id = ?
            """,
            (
                verify_key_b64,
                new_fw_version,
                req.firmware_hash,
                DeviceStatus.ACTIVE.value,
                device_id,
            ),
        )
        await self.conn.commit()
        updated = await self.get_device(device_id)
        assert updated is not None
        return updated
