"""Tamper-evident SHA-256 hash-chained audit log backed by SQLite."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

from shared.models import AuditEntry

GENESIS_HASH = "0" * 64


def _sqlite_path(db_url: str) -> str:
    if db_url.startswith("sqlite+aiosqlite:///"):
        return db_url.replace("sqlite+aiosqlite:///", "", 1)
    if db_url.startswith("sqlite:///"):
        return db_url.replace("sqlite:///", "", 1)
    return db_url


def compute_entry_hash(
    seq: int,
    timestamp: float,
    event_type: str,
    actor: str,
    device_id: str | None,
    reason: str,
    signals_json: str,
    metadata_json: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [
            str(seq),
            f"{timestamp:.6f}",
            event_type,
            actor,
            device_id or "",
            reason,
            signals_json,
            metadata_json,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only hash-chained audit log."""

    def __init__(self, db_url: str = "sqlite+aiosqlite:///./data/audit.db") -> None:
        self.db_path = _sqlite_path(db_url)
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                device_id TEXT,
                reason TEXT NOT NULL,
                signals_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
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
            raise RuntimeError("AuditLog not initialized")
        return self._conn

    async def append(
        self,
        event_type: str,
        actor: str,
        device_id: str | None,
        reason: str,
        signals: list[dict[str, Any]] | None = None,
        metadata: dict[str, Any] | None = None,
        timestamp: float | None = None,
    ) -> AuditEntry:
        ts = timestamp if timestamp is not None else time.time()
        signals_json = json.dumps(signals or [], sort_keys=True, separators=(",", ":"))
        metadata_json = json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"))

        async with self.conn.execute(
            "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ) as cur:
            row = await cur.fetchone()

        next_seq = (row[0] + 1) if row else 1
        prev_hash = row[1] if row else GENESIS_HASH
        entry_hash = compute_entry_hash(
            seq=next_seq,
            timestamp=ts,
            event_type=event_type,
            actor=actor,
            device_id=device_id,
            reason=reason,
            signals_json=signals_json,
            metadata_json=metadata_json,
            prev_hash=prev_hash,
        )
        await self.conn.execute(
            """
            INSERT INTO audit_events (
                seq, timestamp, event_type, actor, device_id, reason,
                signals_json, metadata_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                ts,
                event_type,
                actor,
                device_id,
                reason,
                signals_json,
                metadata_json,
                prev_hash,
                entry_hash,
            ),
        )
        await self.conn.commit()
        return AuditEntry(
            seq=next_seq,
            timestamp=ts,
            event_type=event_type,
            actor=actor,
            device_id=device_id,
            reason=reason,
            signals=signals or [],
            metadata=metadata or {},
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    async def list_events(self, limit: int = 100) -> list[AuditEntry]:
        async with self.conn.execute(
            """
            SELECT seq, timestamp, event_type, actor, device_id, reason,
                   signals_json, metadata_json, prev_hash, entry_hash
            FROM audit_events ORDER BY seq DESC LIMIT ?
            """,
            (limit,),
        ) as cur:
            rows = await cur.fetchall()
        return [
            AuditEntry(
                seq=r[0],
                timestamp=r[1],
                event_type=r[2],
                actor=r[3],
                device_id=r[4],
                reason=r[5],
                signals=json.loads(r[6]),
                metadata=json.loads(r[7]),
                prev_hash=r[8],
                entry_hash=r[9],
            )
            for r in rows
        ]

    async def verify_chain(self) -> tuple[bool, int]:
        """Verify hash-chain integrity across all rows. Returns (valid, count_or_bad_seq)."""
        async with self.conn.execute(
            """
            SELECT seq, timestamp, event_type, actor, device_id, reason,
                   signals_json, metadata_json, prev_hash, entry_hash
            FROM audit_events ORDER BY seq ASC
            """
        ) as cur:
            rows = list(await cur.fetchall())

        expected_prev = GENESIS_HASH
        for r in rows:
            seq, ts, event_type, actor, device_id, reason, sig_j, meta_j, prev_h, entry_h = r
            if prev_h != expected_prev:
                return False, int(seq)
            recomputed = compute_entry_hash(
                seq=seq,
                timestamp=ts,
                event_type=event_type,
                actor=actor,
                device_id=device_id,
                reason=reason,
                signals_json=sig_j,
                metadata_json=meta_j,
                prev_hash=prev_h,
            )
            if recomputed != entry_h:
                return False, int(seq)
            expected_prev = entry_h
        return True, len(rows)
