# API Reference

## Device Registry (`:8001`)
- `POST /v1/devices/secrets` (Header: `X-Admin-Key`) -> `{enrollment_secret, ttl_seconds}`
- `POST /v1/devices/enroll` -> `DeviceRecord` (201)
- `GET /v1/devices` -> `list[DeviceRecord]`
- `GET /v1/devices/{device_id}` -> `DeviceRecord`
- `POST /v1/devices/{device_id}/reinstate` -> `DeviceRecord` (re-attestation required)

## Token Authority (`:8002`)
- `POST /v1/auth/challenge` -> `{nonce, expires_at}`
- `POST /v1/auth/token` -> `{access_token, refresh_token, token_type, expires_in, state, scopes}`
- `POST /v1/auth/refresh` -> rotates refresh token; reuse revokes family & device
- `GET /v1/auth/jwks` -> active & retained Ed25519 public keys by `kid`
- `POST /v1/auth/rotate-key` (Header: `X-Admin-Key`) -> `{active_kid}`

## Revocation Service (`:8003`)
- `POST /v1/revocations` -> `RevocationEvent`
- `GET /v1/revocations/snapshot?include_bloom=true` -> signed CRL + Bloom filter
- `GET /v1/revocations/check?jti=...&device_id=...&family_id=...` -> `{revoked: bool}`

## Trust Engine (`:8004`)
- `POST /v1/telemetry/ingest` -> `TrustStatusResponse`
- `GET /v1/trust/{device_id}` -> `TrustStatusResponse`
- `GET /v1/trust/alerts/dos` -> mass-revocation / circuit-breaker alerts

## Verification Gateway (`:8005`)
- `POST /v1/resource/telemetry` (Header: `Authorization: Bearer <token>`)
- `GET /v1/resource/config` (Header: `Authorization: Bearer <token>`)

## Audit & Metrics (`:8006`)
- `GET /v1/audit/events?limit=100` -> `list[AuditEntry]`
- `GET /v1/audit/verify` -> `{valid: bool, checked_entries, bad_seq}`
- `GET /metrics` -> Prometheus exposition format
