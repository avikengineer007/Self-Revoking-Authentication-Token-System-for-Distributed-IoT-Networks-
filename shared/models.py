"""Pydantic data models shared across all services, agent, and simulator."""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, field_validator


class TrustState(str, Enum):
    NORMAL = "NORMAL"
    WATCH = "WATCH"
    RESTRICTED = "RESTRICTED"
    REVOKED = "REVOKED"


class DeviceStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    QUARANTINED = "QUARANTINED"


class BehaviorProfile(BaseModel):
    expected_msg_per_min: float = Field(default=12.0, gt=0)
    max_msg_per_min: float = Field(default=60.0, gt=0)
    expected_payload_bytes: int = Field(default=256, gt=0)
    max_payload_bytes: int = Field(default=4096, gt=0)
    allowed_topics: list[str] = Field(default_factory=lambda: ["telemetry/default"])
    allowed_scopes: list[str] = Field(
        default_factory=lambda: ["telemetry:write", "config:read", "commands:read"]
    )


class DeviceEnrollRequest(BaseModel):
    device_id: str = Field(min_length=3, max_length=128, pattern=r"^[a-zA-Z0-9._-]+$")
    public_key_b64: str = Field(min_length=32, max_length=128)
    enrollment_secret: str = Field(min_length=8, max_length=256)
    device_type: str = Field(default="sensor", min_length=1, max_length=64)
    device_group: str = Field(default="default", min_length=1, max_length=64)
    firmware_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    firmware_hash: str = Field(min_length=16, max_length=128)
    behavior_profile: BehaviorProfile = Field(default_factory=BehaviorProfile)


class DeviceRecord(BaseModel):
    device_id: str
    public_key_b64: str
    device_type: str
    device_group: str
    firmware_version: str
    firmware_hash: str
    behavior_profile: BehaviorProfile
    status: DeviceStatus = DeviceStatus.ACTIVE
    enrolled_at: float


class ReinstateRequest(BaseModel):
    new_public_key_b64: str | None = None
    firmware_version: str | None = None
    firmware_hash: str
    attestation_signature_b64: str
    attestation_nonce: str


class ChallengeRequest(BaseModel):
    device_id: str = Field(min_length=3, max_length=128)


class ChallengeResponse(BaseModel):
    nonce: str
    expires_at: int


class TokenIssueRequest(BaseModel):
    device_id: str = Field(min_length=3, max_length=128)
    nonce: str = Field(min_length=8, max_length=128)
    signature_b64: str = Field(min_length=32, max_length=256)
    requested_scopes: list[str] = Field(default_factory=lambda: ["telemetry:write"])
    firmware_hash: str | None = None
    source_ip: str | None = None


class TokenRefreshRequest(BaseModel):
    device_id: str = Field(min_length=3, max_length=128)
    refresh_token: str = Field(min_length=16, max_length=512)
    source_ip: str | None = None


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int
    state: TrustState
    scopes: list[str]


class TokenClaims(BaseModel):
    iss: str
    sub: str
    jti: str
    fid: str
    iat: int
    nbf: int
    exp: int
    nonce: str
    scope: list[str]
    state: TrustState = TrustState.NORMAL

    @field_validator("scope")
    @classmethod
    def validate_scopes(cls, v: list[str]) -> list[str]:
        if any(not s or len(s) > 64 for s in v):
            raise ValueError("Invalid scope entry")
        return v


class RevocationReason(str, Enum):
    TRUST_THRESHOLD = "TRUST_THRESHOLD"
    REFRESH_TOKEN_REUSE = "REFRESH_TOKEN_REUSE"
    FIRMWARE_MISMATCH = "FIRMWARE_MISMATCH"
    ATTESTATION_FAILURE = "ATTESTATION_FAILURE"
    TOKEN_REPLAY_DUAL_IP = "TOKEN_REPLAY_DUAL_IP"
    DEVICE_SELF_REVOKED = "DEVICE_SELF_REVOKED"
    MANUAL_ADMIN = "MANUAL_ADMIN"


class RevocationRequest(BaseModel):
    jti: str | None = None
    device_id: str | None = None
    family_id: str | None = None
    reason: RevocationReason
    ttl_seconds: int = Field(default=300, ge=1, le=86400)
    device_group: str = "default"
    details: dict[str, Any] = Field(default_factory=dict)


class RevocationEvent(BaseModel):
    event_id: str
    version: int
    jti: str | None = None
    device_id: str | None = None
    family_id: str | None = None
    reason: RevocationReason
    revoked_at: float
    expires_at: float
    details: dict[str, Any] = Field(default_factory=dict)


class TelemetryEvent(BaseModel):
    device_id: str
    timestamp: float
    msg_rate_per_min: float = Field(ge=0)
    payload_bytes: int = Field(ge=0)
    topic: str = "telemetry/default"
    requested_scope: str = "telemetry:write"
    source_ip: str = "127.0.0.1"
    geo_lat: float | None = None
    geo_lon: float | None = None
    failed_auth_count: int = Field(default=0, ge=0)
    protocol_violation: bool = False
    firmware_hash: str | None = None
    attestation_ok: bool = True
    token_jti: str | None = None
    device_clock: float | None = None


class AnomalySignal(BaseModel):
    signal_type: str
    detector: str
    severity: float = Field(ge=0.0, le=1.0)
    is_hard_trigger: bool = False
    description: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class TrustStatusResponse(BaseModel):
    device_id: str
    score: float
    state: TrustState
    recent_signals: list[AnomalySignal] = Field(default_factory=list)
    updated_at: float
    last_downgrade_at: float | None = None


class AuditEntry(BaseModel):
    seq: int
    timestamp: float
    event_type: str
    actor: str
    device_id: str | None = None
    reason: str
    signals: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str
