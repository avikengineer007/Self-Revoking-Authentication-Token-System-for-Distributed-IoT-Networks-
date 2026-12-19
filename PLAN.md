# Architecture & Implementation Plan

## 1. Components & Services
1. **Shared Core (`shared/`)**: Config loaders, Pydantic models, Ed25519 token crypto & keyring, structured JSON logging, Prometheus helpers, hash-chained audit client, Redis/memory backend abstractions.
2. **Device Registry & Enrollment (`services/registry/`)**: SQLite/PostgreSQL-backed device registry, one-time enrollment secrets (constant-time hash comparison), device metadata (type, firmware_version, firmware_hash, expected behavior profile), re-attestation/reinstatement endpoint.
3. **Token Authority (`services/token_authority/`)**: Challenge-response issuance (server nonce signed by device Ed25519 private key), short-lived access tokens (default 300s), single-use rotating refresh tokens with family tracking & reuse detection -> immediate family + device revocation.
4. **Revocation Service (`services/revocation/`)**: Stores revocations by `jti`, `device_id`, and `family_id` with TTL matching token expiry; publishes events on Redis Pub/Sub (`revocations:events`); serves signed, versioned CRL-style snapshots + Bloom filter for constrained devices.
5. **Gateway / Resource Server (`services/gateway/`)**: FastAPI middleware verifying Ed25519 signature, `kid`, expiry + clock-skew bounds, scope, and local revocation cache synced via Pub/Sub + periodic pull; fails closed when cache staleness exceeds `max_staleness_seconds`.
6. **Behavior Monitor & Anomaly Detectors (`services/trust_engine/detectors/`)**: Pluggable detectors:
   - Rule-based (rate limits, forbidden topics, scope violations, firmware hash mismatch, auth failure bursts)
   - Statistical (per-device EWMA + rolling z-score on message rate & payload size)
   - ML-based (optional `IsolationForest` / lightweight distance baseline)
7. **Trust Engine / Risk Scorer (`services/trust_engine/`)**: Maintains per-device trust score `[0, 100]` with time decay/recovery, weighted detector signals from `config/trust-policy.yaml`, hysteresis & cooldown, state machine (`NORMAL -> WATCH -> RESTRICTED -> REVOKED`), revocation-as-DoS rate-limiting & mass-revocation alert.
8. **Audit & Observability (`services/audit/`)**: Hash-chained tamper-evident audit log (SHA-256 chain), Prometheus metrics (`/metrics`), and lightweight FastAPI + HTMX live dashboard (`dashboard/`).
9. **Device Agent (`agent/`) & Fleet Simulator (`simulator/`)**: Asyncio device client with enrollment, challenge-response auth, refresh rotation, telemetry publishing, and **local self-revocation** (tamper, integrity failure, auth rejection burst, control-plane unreachable beyond grace period). Simulator supports 1,000+ devices and 7+ attack/edge scenarios.

## 2. Token Format (Compact Ed25519 JWS-like / PASETO-inspired)
Format: `v1.<base64url(header_json)>.<base64url(payload_json)>.<base64url(ed25519_sig)>`
- **Header**: `{"alg": "EdDSA", "typ": "IOT-AT", "kid": "<key_id>"}`
- **Payload**:
  - `iss`: `"iot-token-authority"`
  - `sub`: `<device_id>`
  - `jti`: `<uuid4>`
  - `fid`: `<token_family_id>`
  - `iat`, `nbf`, `exp`: Unix timestamps (int)
  - `nonce`: `<server_challenge_nonce>`
  - `scope`: `["telemetry:write", ...]`
  - `state`: `"NORMAL" | "WATCH" | "RESTRICTED"`
- **Signature**: Ed25519 over `v1.<header_b64>.<payload_b64>` using `kid` private key.

## 3. Trust State Machine
```
[NORMAL (80-100)] --(score < 80)--> [WATCH (55-79)] --(score < 55)--> [RESTRICTED (25-54)] --(score < 25 or hard trigger)--> [REVOKED (0-24)]
```
- **Hysteresis**: Recovery requires `score >= threshold + hysteresis_margin` AND `cooldown_seconds` elapsed since last downgrade.
- **Hard triggers** (e.g. refresh-token reuse, attestation failure, firmware mismatch) bypass scoring, set score to 0, transition to `REVOKED`, and emit immediate revocation.
- **Reinstatement**: `REVOKED` devices cannot obtain tokens until re-attested/re-enrolled.

## 4. Core API Contracts
- `POST /v1/devices/enroll` -> `{device_id, status}`
- `GET /v1/devices/{device_id}` -> device metadata & status
- `POST /v1/devices/{device_id}/reinstate` -> re-attestation & reinstatement
- `POST /v1/auth/challenge` -> `{nonce, expires_at}`
- `POST /v1/auth/token` -> `{access_token, refresh_token, token_type, expires_in, state}`
- `POST /v1/auth/refresh` -> rotates refresh token; detects reuse
- `GET /v1/auth/jwks` -> active Ed25519 public keys by `kid`
- `POST /v1/revocations` -> revoke by `jti` / `device_id` / `family_id`
- `GET /v1/revocations/snapshot` -> signed versioned CRL + optional Bloom filter
- `POST /v1/telemetry/ingest` -> ingests device events into Behavior Monitor -> Trust Engine
- `GET /v1/trust/{device_id}` -> `{score, state, signals, updated_at}`
- `GET /v1/resource/telemetry` (Gateway-protected) -> verifies token & cache freshness
- `GET /v1/audit/events` & `GET /v1/audit/verify` -> audit trail & hash-chain verification
