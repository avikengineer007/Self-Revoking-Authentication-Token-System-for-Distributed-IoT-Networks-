"""Ed25519 token signing, verification, key rotation, and constant-time utilities."""

from __future__ import annotations

import base64
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from shared.models import TokenClaims, TrustState

TOKEN_VERSION = "v1"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time comparison to prevent timing side-channels."""
    a_bytes = a.encode("utf-8") if isinstance(a, str) else a
    b_bytes = b.encode("utf-8") if isinstance(b, str) else b
    return hmac.compare_digest(a_bytes, b_bytes)


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a new Ed25519 keypair, returning (private_seed_b64, public_key_b64)."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64url_encode(priv_raw), b64url_encode(pub_raw)


def load_private_key(seed_b64: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(b64url_decode(seed_b64))


def load_public_key(pub_b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b64url_decode(pub_b64))


def sign_bytes(private_key: Ed25519PrivateKey, message: bytes) -> str:
    return b64url_encode(private_key.sign(message))


def verify_bytes(public_key: Ed25519PublicKey, message: bytes, sig_b64: str) -> bool:
    try:
        public_key.verify(b64url_decode(sig_b64), message)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


class TokenError(Exception):
    """Base error for token parsing, signature, or claim validation failures."""


class TokenExpiredError(TokenError):
    pass


class TokenNotYetValidError(TokenError):
    pass


class TokenSignatureError(TokenError):
    pass


@dataclass
class KeyEntry:
    kid: str
    private_key: Ed25519PrivateKey | None
    public_key: Ed25519PublicKey
    public_b64: str

    def __repr__(self) -> str:
        # Security: never expose private key material in repr/logs
        return f"KeyEntry(kid={self.kid!r}, has_private={self.private_key is not None})"


class KeyRing:
    """Manages Ed25519 signing & verification keys with kid-based rotation."""

    def __init__(self) -> None:
        self._keys: dict[str, KeyEntry] = {}
        self.active_kid: str | None = None

    def add_private_key(self, kid: str, seed_b64: str, make_active: bool = False) -> None:
        priv = load_private_key(seed_b64)
        pub = priv.public_key()
        pub_raw = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._keys[kid] = KeyEntry(
            kid=kid,
            private_key=priv,
            public_key=pub,
            public_b64=b64url_encode(pub_raw),
        )
        if make_active or self.active_kid is None:
            self.active_kid = kid

    def add_public_key(self, kid: str, pub_b64: str) -> None:
        pub = load_public_key(pub_b64)
        self._keys[kid] = KeyEntry(
            kid=kid,
            private_key=None,
            public_key=pub,
            public_b64=pub_b64,
        )

    def rotate_key(self, new_kid: str, seed_b64: str | None = None) -> str:
        """Add a new signing key and promote it to active_kid while keeping old public keys."""
        if seed_b64 is None:
            seed_b64, _ = generate_ed25519_keypair()
        self.add_private_key(new_kid, seed_b64, make_active=True)
        return new_kid

    def retire_key(self, kid: str) -> None:
        if kid == self.active_kid:
            raise ValueError("Cannot retire the currently active signing key")
        self._keys.pop(kid, None)

    def get_signing_key(self, kid: str | None = None) -> tuple[str, Ed25519PrivateKey]:
        target_kid = kid or self.active_kid
        if not target_kid or target_kid not in self._keys:
            raise TokenError("No active signing key available")
        entry = self._keys[target_kid]
        if entry.private_key is None:
            raise TokenError(f"Key {target_kid} does not have private signing material")
        return target_kid, entry.private_key

    def get_public_key(self, kid: str) -> Ed25519PublicKey | None:
        entry = self._keys.get(kid)
        return entry.public_key if entry else None

    def export_jwks(self) -> dict[str, Any]:
        return {
            "active_kid": self.active_kid,
            "keys": [
                {"kid": k.kid, "alg": "EdDSA", "kty": "OKP", "crv": "Ed25519", "x": k.public_b64}
                for k in self._keys.values()
            ],
        }

    @classmethod
    def from_env(cls, keys_json: str | None = None, active_kid: str | None = None) -> KeyRing:
        ring = cls()
        raw = keys_json or os.getenv("TA_SIGNING_KEYS_JSON", "")
        target_active = active_kid or os.getenv("TA_ACTIVE_KID", "ta-key-1")
        if raw.strip():
            parsed = json.loads(raw)
            for kid, seed_b64 in parsed.items():
                ring.add_private_key(kid, seed_b64, make_active=(kid == target_active))
        else:
            # Ephemeral dev key if none configured
            seed_b64, _ = generate_ed25519_keypair()
            ring.add_private_key(target_active, seed_b64, make_active=True)
        return ring


def issue_token(
    keyring: KeyRing,
    subject: str,
    scopes: list[str],
    ttl_seconds: int,
    nonce: str,
    family_id: str,
    state: TrustState = TrustState.NORMAL,
    issuer: str = "iot-token-authority",
    jti: str | None = None,
    now: int | None = None,
) -> tuple[str, TokenClaims]:
    """Create and Ed25519-sign a compact v1 access token."""
    kid, priv_key = keyring.get_signing_key()
    issued_at = now if now is not None else int(time.time())
    claims = TokenClaims(
        iss=issuer,
        sub=subject,
        jti=jti or uuid.uuid4().hex,
        fid=family_id,
        iat=issued_at,
        nbf=issued_at,
        exp=issued_at + ttl_seconds,
        nonce=nonce,
        scope=scopes,
        state=state,
    )
    header = {"alg": "EdDSA", "typ": "IOT-AT", "kid": kid}
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    payload_b64 = b64url_encode(claims.model_dump_json().encode())
    signing_input = f"{TOKEN_VERSION}.{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = sign_bytes(priv_key, signing_input)
    return f"{TOKEN_VERSION}.{header_b64}.{payload_b64}.{sig_b64}", claims


def verify_token(
    token: str,
    keyring: KeyRing,
    expected_issuer: str = "iot-token-authority",
    clock_skew_seconds: int = 15,
    now: int | None = None,
) -> TokenClaims:
    """Verify token structure, Ed25519 signature, issuer, and temporal bounds."""
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != TOKEN_VERSION:
        raise TokenError("Malformed token format")

    version, header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
    except Exception as exc:
        raise TokenError("Invalid token header") from exc

    if header.get("alg") != "EdDSA" or header.get("typ") != "IOT-AT":
        raise TokenError("Unsupported token alg or typ")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise TokenError("Missing kid in token header")

    pub_key = keyring.get_public_key(kid)
    if pub_key is None:
        raise TokenSignatureError(f"Unknown key id: {kid}")

    signing_input = f"{version}.{header_b64}.{payload_b64}".encode("ascii")
    if not verify_bytes(pub_key, signing_input, sig_b64):
        raise TokenSignatureError("Invalid token signature")

    try:
        claims = TokenClaims.model_validate_json(b64url_decode(payload_b64))
    except Exception as exc:
        raise TokenError("Invalid token claims") from exc

    if not constant_time_equals(claims.iss, expected_issuer):
        raise TokenError("Invalid token issuer")

    current_time = now if now is not None else int(time.time())
    if current_time > claims.exp + clock_skew_seconds:
        raise TokenExpiredError("Token has expired")
    if current_time < claims.nbf - clock_skew_seconds:
        raise TokenNotYetValidError("Token not yet valid")

    return claims


def sign_json_payload(private_key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return sign_bytes(private_key, canonical)


def verify_json_payload(
    public_key: Ed25519PublicKey, payload: dict[str, Any], sig_b64: str
) -> bool:
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return verify_bytes(public_key, canonical, sig_b64)
