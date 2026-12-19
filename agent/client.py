"""Reference IoT Device Agent with challenge-response auth, refresh rotation, and local self-revocation."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from shared.crypto import generate_ed25519_keypair, load_private_key, sign_bytes
from shared.models import (
    BehaviorProfile,
    ChallengeResponse,
    DeviceEnrollRequest,
    DeviceRecord,
    TelemetryEvent,
    TokenIssueRequest,
    TokenPairResponse,
    TokenRefreshRequest,
)


class AgentTransport(Protocol):
    async def enroll(self, req: DeviceEnrollRequest) -> DeviceRecord: ...
    async def request_challenge(self, device_id: str) -> ChallengeResponse: ...
    async def issue_token(self, req: TokenIssueRequest) -> TokenPairResponse: ...
    async def refresh_token(self, req: TokenRefreshRequest) -> TokenPairResponse: ...
    async def send_telemetry(
        self, access_token: str, event: TelemetryEvent
    ) -> tuple[int, dict[str, Any]]: ...


@dataclass
class DeviceAgent:
    """IoT device client with fail-safe local self-revocation."""

    device_id: str
    firmware_version: str = "1.0.0"
    firmware_hash: str = field(default_factory=lambda: hashlib.sha256(b"fw-v1.0.0").hexdigest())
    device_type: str = "sensor"
    device_group: str = "default"
    source_ip: str = "10.0.0.10"
    grace_period_seconds: float = 30.0
    max_auth_rejections: int = 3

    private_seed_b64: str = field(default="", repr=False)
    public_key_b64: str = ""
    access_token: str | None = field(default=None, repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    token_expires_at: float = 0.0

    # Local self-revocation state
    revoked_locally: bool = False
    self_revocation_reason: str | None = None
    consecutive_auth_rejections: int = 0
    last_control_plane_contact: float = field(default_factory=time.time)
    tamper_detected: bool = False
    expected_local_firmware_hash: str = ""

    def __post_init__(self) -> None:
        if not self.private_seed_b64 or not self.public_key_b64:
            self.private_seed_b64, self.public_key_b64 = generate_ed25519_keypair()
        if not self.expected_local_firmware_hash:
            self.expected_local_firmware_hash = self.firmware_hash

    def wipe_credentials(self, reason: str) -> None:
        """Immediately wipe all bearer/refresh tokens and lock the agent."""
        self.access_token = None
        self.refresh_token = None
        self.token_expires_at = 0.0
        self.revoked_locally = True
        self.self_revocation_reason = reason

    def check_local_health(self, now: float | None = None) -> bool:
        """Evaluate local compromise signals; self-revoke if any fail-safe triggers."""
        current = now if now is not None else time.time()
        if self.revoked_locally:
            return False
        if self.tamper_detected:
            self.wipe_credentials("local_tamper_flag")
            return False
        if self.firmware_hash != self.expected_local_firmware_hash:
            self.wipe_credentials("local_integrity_check_failed")
            return False
        if self.consecutive_auth_rejections >= self.max_auth_rejections:
            self.wipe_credentials("repeated_auth_rejections")
            return False
        if (current - self.last_control_plane_contact) > self.grace_period_seconds:
            self.wipe_credentials("control_plane_unreachable_grace_exceeded")
            return False
        return True

    async def enroll(
        self,
        transport: AgentTransport,
        enrollment_secret: str,
        profile: BehaviorProfile | None = None,
    ) -> DeviceRecord:
        req = DeviceEnrollRequest(
            device_id=self.device_id,
            public_key_b64=self.public_key_b64,
            enrollment_secret=enrollment_secret,
            device_type=self.device_type,
            device_group=self.device_group,
            firmware_version=self.firmware_version,
            firmware_hash=self.firmware_hash,
            behavior_profile=profile or BehaviorProfile(),
        )
        rec = await transport.enroll(req)
        self.last_control_plane_contact = time.time()
        return rec

    async def authenticate(self, transport: AgentTransport, now: float | None = None) -> TokenPairResponse:
        if not self.check_local_health(now):
            raise PermissionError(f"Agent self-revoked: {self.self_revocation_reason}")

        try:
            chal = await transport.request_challenge(self.device_id)
            priv = load_private_key(self.private_seed_b64)
            sig = sign_bytes(priv, f"auth:{self.device_id}:{chal.nonce}".encode("utf-8"))
            pair = await transport.issue_token(
                TokenIssueRequest(
                    device_id=self.device_id,
                    nonce=chal.nonce,
                    signature_b64=sig,
                    requested_scopes=["telemetry:write", "config:read"],
                    firmware_hash=self.firmware_hash,
                    source_ip=self.source_ip,
                )
            )
        except Exception:
            self.consecutive_auth_rejections += 1
            self.check_local_health(now)
            raise

        self.consecutive_auth_rejections = 0
        self.last_control_plane_contact = now if now is not None else time.time()
        self.access_token = pair.access_token
        self.refresh_token = pair.refresh_token
        self.token_expires_at = self.last_control_plane_contact + pair.expires_in
        return pair

    async def refresh(self, transport: AgentTransport, now: float | None = None) -> TokenPairResponse:
        if not self.check_local_health(now):
            raise PermissionError(f"Agent self-revoked: {self.self_revocation_reason}")
        if not self.refresh_token:
            raise PermissionError("No refresh token available")

        pair = await transport.refresh_token(
            TokenRefreshRequest(
                device_id=self.device_id,
                refresh_token=self.refresh_token,
                source_ip=self.source_ip,
            )
        )
        self.last_control_plane_contact = now if now is not None else time.time()
        self.access_token = pair.access_token
        self.refresh_token = pair.refresh_token
        self.token_expires_at = self.last_control_plane_contact + pair.expires_in
        return pair

    async def send_telemetry(
        self,
        transport: AgentTransport,
        event: TelemetryEvent,
        now: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not self.check_local_health(now):
            raise PermissionError(f"Agent self-revoked: {self.self_revocation_reason}")
        if not self.access_token:
            raise PermissionError("No access token available")

        try:
            status_code, body = await transport.send_telemetry(self.access_token, event)
        except ConnectionError:
            # Control plane unreachable: do NOT update last_control_plane_contact
            self.check_local_health(now)
            raise

        if status_code in (401, 403):
            self.consecutive_auth_rejections += 1
            self.check_local_health(now)
        elif status_code == 200:
            self.consecutive_auth_rejections = 0
            self.last_control_plane_contact = now if now is not None else time.time()
        return status_code, body
