"""Gateway token and revocation verifier."""

from __future__ import annotations

from services.gateway.cache import LocalRevocationCache
from shared.crypto import KeyRing, TokenError, verify_token
from shared.models import TokenClaims


class GatewayVerificationError(Exception):
    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


class GatewayStaleError(GatewayVerificationError):
    def __init__(self, message: str = "Revocation cache is stale; failing closed") -> None:
        super().__init__(message, status_code=503)


class TokenRevokedError(GatewayVerificationError):
    def __init__(self, message: str = "Token or device has been revoked") -> None:
        super().__init__(message, status_code=403)


class InsufficientScopeError(GatewayVerificationError):
    def __init__(self, message: str = "Insufficient token scope") -> None:
        super().__init__(message, status_code=403)


class GatewayVerifier:
    """Verifies Ed25519 signature, expiry, scope, and local revocation cache."""

    def __init__(
        self,
        keyring: KeyRing,
        cache: LocalRevocationCache,
        issuer: str = "iot-token-authority",
        clock_skew_seconds: int = 15,
        stale_mode: str = "fail_closed",
    ) -> None:
        self.keyring = keyring
        self.cache = cache
        self.issuer = issuer
        self.clock_skew_seconds = clock_skew_seconds
        self.stale_mode = stale_mode

    def verify_request(
        self,
        token: str,
        required_scope: str | None = None,
        now: float | None = None,
    ) -> TokenClaims:
        if self.cache.is_stale(now):
            if self.stale_mode == "fail_closed":
                raise GatewayStaleError()
            if self.stale_mode == "restricted" and required_scope not in (None, "telemetry:write"):
                raise GatewayStaleError("Cache stale: degraded mode allows telemetry:write only")

        try:
            claims = verify_token(
                token=token,
                keyring=self.keyring,
                expected_issuer=self.issuer,
                clock_skew_seconds=self.clock_skew_seconds,
                now=int(now) if now is not None else None,
            )
        except TokenError as exc:
            raise GatewayVerificationError(str(exc), status_code=401) from exc

        if self.cache.is_revoked(
            jti=claims.jti, device_id=claims.sub, family_id=claims.fid, now=now
        ):
            raise TokenRevokedError()

        if required_scope and required_scope not in claims.scope:
            raise InsufficientScopeError(f"Missing required scope: {required_scope}")

        return claims
