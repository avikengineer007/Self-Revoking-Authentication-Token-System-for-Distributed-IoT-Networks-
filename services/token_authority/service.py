"""Core Token Authority logic with challenge-response, refresh rotation, and reuse detection."""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Awaitable, Callable

from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from shared.crypto import (
    KeyRing,
    constant_time_equals,
    issue_token,
    load_public_key,
    verify_bytes,
)
from shared.models import (
    ChallengeResponse,
    DeviceStatus,
    RevocationReason,
    RevocationRequest,
    TokenIssueRequest,
    TokenPairResponse,
    TokenRefreshRequest,
    TrustState,
)


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class _ChallengeRecord:
    device_id: str
    nonce: str
    expires_at: int
    used: bool = False


@dataclass
class _RefreshRecord:
    token_hash: str
    family_id: str
    device_id: str
    expires_at: float
    used: bool = False
    last_ip: str | None = None


class TokenAuthorityError(Exception):
    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


class TokenAuthorityService:
    """Issues short-lived Ed25519 access tokens and single-use rotating refresh tokens."""

    def __init__(
        self,
        registry: RegistryStore,
        revocation: RevocationService,
        keyring: KeyRing | None = None,
        issuer: str = "iot-token-authority",
        access_ttl_seconds: int = 300,
        restricted_ttl_seconds: int = 60,
        refresh_ttl_seconds: int = 3600,
        challenge_ttl_seconds: int = 60,
        trust_state_provider: Callable[[str], Awaitable[TrustState]] | None = None,
    ) -> None:
        self.registry = registry
        self.revocation = revocation
        self.keyring = keyring or KeyRing.from_env()
        self.issuer = issuer
        self.access_ttl_seconds = access_ttl_seconds
        self.restricted_ttl_seconds = restricted_ttl_seconds
        self.refresh_ttl_seconds = refresh_ttl_seconds
        self.challenge_ttl_seconds = challenge_ttl_seconds
        self.trust_state_provider = trust_state_provider

        self._challenges: dict[str, _ChallengeRecord] = {}
        self._refresh_tokens: dict[str, _RefreshRecord] = {}

    async def create_challenge(self, device_id: str) -> ChallengeResponse:
        device = await self.registry.get_device(device_id)
        if device is None:
            raise TokenAuthorityError("Unknown device", status_code=404)
        if device.status != DeviceStatus.ACTIVE:
            raise TokenAuthorityError("Device is revoked or quarantined", status_code=403)
        if await self.revocation.is_revoked(device_id=device_id):
            raise TokenAuthorityError("Device is revoked", status_code=403)

        nonce = secrets.token_urlsafe(24)
        expires_at = int(time.time()) + self.challenge_ttl_seconds
        self._challenges[nonce] = _ChallengeRecord(
            device_id=device_id, nonce=nonce, expires_at=expires_at
        )
        return ChallengeResponse(nonce=nonce, expires_at=expires_at)

    def _effective_scopes_and_ttl(
        self, requested: list[str], allowed: list[str], state: TrustState
    ) -> tuple[list[str], int]:
        if state == TrustState.REVOKED:
            return [], 0
        if state == TrustState.RESTRICTED:
            # Restrict to minimal telemetry write scope and shorter TTL
            scoped = [s for s in requested if s in allowed and s == "telemetry:write"]
            if not scoped and "telemetry:write" in allowed:
                scoped = ["telemetry:write"]
            return scoped, self.restricted_ttl_seconds
        if state == TrustState.WATCH:
            scoped = [s for s in requested if s in allowed and s != "commands:admin"]
            return scoped or ["telemetry:write"], min(self.access_ttl_seconds, 180)
        scoped = [s for s in requested if s in allowed]
        return scoped or ["telemetry:write"], self.access_ttl_seconds

    async def _get_trust_state(self, device_id: str) -> TrustState:
        if self.trust_state_provider is not None:
            return await self.trust_state_provider(device_id)
        return TrustState.NORMAL

    async def issue_tokens(self, req: TokenIssueRequest) -> TokenPairResponse:
        device = await self.registry.get_device(req.device_id)
        if device is None:
            raise TokenAuthorityError("Unknown device", status_code=404)
        if device.status != DeviceStatus.ACTIVE or await self.revocation.is_revoked(
            device_id=req.device_id
        ):
            raise TokenAuthorityError("Device is revoked or quarantined", status_code=403)

        # Firmware integrity check if reported during auth
        if req.firmware_hash and not constant_time_equals(req.firmware_hash, device.firmware_hash):
            await self.registry.set_device_status(req.device_id, DeviceStatus.REVOKED)
            await self.revocation.revoke(
                RevocationRequest(
                    device_id=req.device_id,
                    reason=RevocationReason.FIRMWARE_MISMATCH,
                    ttl_seconds=self.access_ttl_seconds,
                    device_group=device.device_group,
                    details={"expected": device.firmware_hash, "observed": req.firmware_hash},
                )
            )
            raise TokenAuthorityError("Firmware hash mismatch; device revoked", status_code=403)

        challenge = self._challenges.get(req.nonce)
        now = int(time.time())
        if (
            challenge is None
            or challenge.used
            or not constant_time_equals(challenge.device_id, req.device_id)
            or now > challenge.expires_at
        ):
            raise TokenAuthorityError("Invalid, expired, or replayed challenge nonce", status_code=401)

        pub_key = load_public_key(device.public_key_b64)
        signed_msg = f"auth:{req.device_id}:{req.nonce}".encode("utf-8")
        if not verify_bytes(pub_key, signed_msg, req.signature_b64):
            raise TokenAuthorityError("Challenge signature verification failed", status_code=401)

        challenge.used = True

        trust_state = await self._get_trust_state(req.device_id)
        if trust_state == TrustState.REVOKED:
            raise TokenAuthorityError("Device trust state is REVOKED", status_code=403)

        scopes, ttl = self._effective_scopes_and_ttl(
            req.requested_scopes, device.behavior_profile.allowed_scopes, trust_state
        )

        family_id = uuid.uuid4().hex
        access_token, _ = issue_token(
            keyring=self.keyring,
            subject=req.device_id,
            scopes=scopes,
            ttl_seconds=ttl,
            nonce=req.nonce,
            family_id=family_id,
            state=trust_state,
            issuer=self.issuer,
            now=now,
        )

        raw_refresh = secrets.token_urlsafe(32)
        refresh_hash = _hash_token(raw_refresh)
        self._refresh_tokens[refresh_hash] = _RefreshRecord(
            token_hash=refresh_hash,
            family_id=family_id,
            device_id=req.device_id,
            expires_at=time.time() + self.refresh_ttl_seconds,
            used=False,
            last_ip=req.source_ip,
        )

        return TokenPairResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=ttl,
            state=trust_state,
            scopes=scopes,
        )

    async def refresh_tokens(self, req: TokenRefreshRequest) -> TokenPairResponse:
        token_hash = _hash_token(req.refresh_token)
        record = self._refresh_tokens.get(token_hash)
        if record is None or not constant_time_equals(record.device_id, req.device_id):
            raise TokenAuthorityError("Invalid refresh token", status_code=401)

        device = await self.registry.get_device(req.device_id)
        device_group = device.device_group if device else "default"

        # CRITICAL SECURITY CONTROL: Refresh token reuse detection
        if record.used:
            if device is not None:
                await self.registry.set_device_status(req.device_id, DeviceStatus.REVOKED)
            await self.revocation.revoke(
                RevocationRequest(
                    device_id=req.device_id,
                    family_id=record.family_id,
                    reason=RevocationReason.REFRESH_TOKEN_REUSE,
                    ttl_seconds=self.access_ttl_seconds,
                    device_group=device_group,
                    details={"family_id": record.family_id, "source_ip": req.source_ip},
                )
            )
            raise TokenAuthorityError(
                "Refresh token reuse detected; token family and device revoked", status_code=403
            )

        if time.time() > record.expires_at:
            raise TokenAuthorityError("Refresh token expired", status_code=401)

        if (
            device is None
            or device.status != DeviceStatus.ACTIVE
            or await self.revocation.is_revoked(device_id=req.device_id, family_id=record.family_id)
        ):
            raise TokenAuthorityError("Device or token family is revoked", status_code=403)

        # Rotate: mark current refresh token as single-use consumed
        record.used = True

        trust_state = await self._get_trust_state(req.device_id)
        if trust_state == TrustState.REVOKED:
            raise TokenAuthorityError("Device trust state is REVOKED", status_code=403)

        scopes, ttl = self._effective_scopes_and_ttl(
            device.behavior_profile.allowed_scopes,
            device.behavior_profile.allowed_scopes,
            trust_state,
        )

        new_nonce = secrets.token_urlsafe(16)
        access_token, _ = issue_token(
            keyring=self.keyring,
            subject=req.device_id,
            scopes=scopes,
            ttl_seconds=ttl,
            nonce=new_nonce,
            family_id=record.family_id,
            state=trust_state,
            issuer=self.issuer,
        )

        new_raw_refresh = secrets.token_urlsafe(32)
        new_hash = _hash_token(new_raw_refresh)
        self._refresh_tokens[new_hash] = _RefreshRecord(
            token_hash=new_hash,
            family_id=record.family_id,
            device_id=req.device_id,
            expires_at=time.time() + self.refresh_ttl_seconds,
            used=False,
            last_ip=req.source_ip,
        )

        return TokenPairResponse(
            access_token=access_token,
            refresh_token=new_raw_refresh,
            expires_in=ttl,
            state=trust_state,
            scopes=scopes,
        )
