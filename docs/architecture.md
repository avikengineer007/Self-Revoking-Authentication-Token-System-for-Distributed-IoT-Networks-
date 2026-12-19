# System Architecture

## Overview
The system separates **fast-path data-plane verification** (at Gateways, < 2 ms) from **continuous control-plane scoring** (Behavior Monitor + Trust Engine) and **low-latency revocation fan-out** (Redis Pub/Sub + signed CRL/Bloom snapshots).

## Trust State Machine
- `NORMAL` (80–100): Full allowed scopes, 300s access token TTL.
- `WATCH` (55–79.99): Reduced scopes, 180s TTL.
- `RESTRICTED` (25–54.99): `telemetry:write` only, 60s TTL.
- `REVOKED` (0–24.99 or hard trigger): All tokens/families/device revoked; requires re-attestation to reinstate.

## Token Format (`v1`)
```
v1.<base64url(header)>.<base64url(claims)>.<base64url(ed25519_sig)>
```
- Header: `{"alg":"EdDSA","typ":"IOT-AT","kid":"ta-key-1"}`
- Claims: `iss`, `sub`, `jti`, `fid` (token family), `iat`, `nbf`, `exp`, `nonce`, `scope`, `state`

## Constrained MCU Porting Notes
For resource-constrained MCUs (e.g., ESP32, STM32, nRF52):
- **Device Agent (`agent/client.py`)**: Port Ed25519 signing (e.g., `libsodium` / `TweetNaCl` / `ed25519-dalek` in Rust), challenge-response JSON framing, and the local fail-safe watchdog (monotonic timer for `grace_period_seconds`, flash/SRAM zeroization on tamper/integrity failure).
- **Revocation Sync**: Edge gateways or constrained verifiers can pull the compact **Bloom filter** from `GET /v1/revocations/snapshot?include_bloom=true` instead of full CRL lists.
