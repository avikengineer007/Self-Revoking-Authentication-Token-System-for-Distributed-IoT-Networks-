"""Unit tests for M2: Registry enrollment, challenge-response issuance, refresh rotation, reinstatement."""

import hashlib
import time

import pytest

from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.token_authority.service import TokenAuthorityError, TokenAuthorityService
from shared.crypto import generate_ed25519_keypair, load_private_key, sign_bytes, verify_token
from shared.models import (
    DeviceEnrollRequest,
    DeviceStatus,
    ReinstateRequest,
    TokenIssueRequest,
    TokenRefreshRequest,
)


@pytest.mark.asyncio
async def test_enrollment_and_one_time_secret():
    store = RegistryStore(":memory:")
    await store.init()
    secret = await store.create_enrollment_secret()
    _, pub = generate_ed25519_keypair()
    fw_hash = hashlib.sha256(b"fw1").hexdigest()

    rec = await store.enroll_device(
        DeviceEnrollRequest(
            device_id="dev-100",
            public_key_b64=pub,
            enrollment_secret=secret,
            firmware_hash=fw_hash,
        )
    )
    assert rec.device_id == "dev-100"
    assert rec.status == DeviceStatus.ACTIVE

    # Reusing the same one-time secret must fail
    with pytest.raises(PermissionError):
        await store.enroll_device(
            DeviceEnrollRequest(
                device_id="dev-101",
                public_key_b64=pub,
                enrollment_secret=secret,
                firmware_hash=fw_hash,
            )
        )
    await store.close()


@pytest.mark.asyncio
async def test_challenge_response_and_refresh_reuse_revokes_family():
    store = RegistryStore(":memory:")
    await store.init()
    rev = RevocationService()
    ta = TokenAuthorityService(registry=store, revocation=rev)

    seed, pub = generate_ed25519_keypair()
    priv = load_private_key(seed)
    fw_hash = hashlib.sha256(b"fw1").hexdigest()
    secret = await store.create_enrollment_secret()
    await store.enroll_device(
        DeviceEnrollRequest(
            device_id="dev-200",
            public_key_b64=pub,
            enrollment_secret=secret,
            firmware_hash=fw_hash,
        )
    )

    chal = await ta.create_challenge("dev-200")
    sig = sign_bytes(priv, f"auth:dev-200:{chal.nonce}".encode("utf-8"))
    pair1 = await ta.issue_tokens(
        TokenIssueRequest(
            device_id="dev-200", nonce=chal.nonce, signature_b64=sig, firmware_hash=fw_hash
        )
    )
    claims1 = verify_token(pair1.access_token, ta.keyring)
    assert claims1.sub == "dev-200"

    # Replaying the same challenge nonce must fail
    with pytest.raises(TokenAuthorityError):
        await ta.issue_tokens(
            TokenIssueRequest(
                device_id="dev-200", nonce=chal.nonce, signature_b64=sig, firmware_hash=fw_hash
            )
        )

    # Legitimate refresh rotation
    pair2 = await ta.refresh_tokens(
        TokenRefreshRequest(device_id="dev-200", refresh_token=pair1.refresh_token)
    )
    assert pair2.refresh_token != pair1.refresh_token

    # Reuse of old refresh_token triggers immediate family & device revocation
    with pytest.raises(TokenAuthorityError):
        await ta.refresh_tokens(
            TokenRefreshRequest(device_id="dev-200", refresh_token=pair1.refresh_token)
        )

    assert await rev.is_revoked(device_id="dev-200", family_id=claims1.fid)
    dev = await store.get_device("dev-200")
    assert dev is not None and dev.status == DeviceStatus.REVOKED

    # Reinstatement with re-attestation
    new_fw = hashlib.sha256(b"fw2").hexdigest()
    attest_sig = sign_bytes(priv, f"reinstate:dev-200:nonce-r1:{new_fw}".encode("utf-8"))
    reinstated = await store.reinstate_device(
        "dev-200",
        ReinstateRequest(
            firmware_version="2.0.0",
            firmware_hash=new_fw,
            attestation_nonce="nonce-r1",
            attestation_signature_b64=attest_sig,
        ),
    )
    assert reinstated.status == DeviceStatus.ACTIVE
    assert reinstated.firmware_hash == new_fw
    await store.close()
