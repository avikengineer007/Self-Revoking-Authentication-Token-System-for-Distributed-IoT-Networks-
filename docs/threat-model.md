# STRIDE Threat Model

## 1. System Scope & Trust Boundaries
- **Untrusted / Compromisable Edge**: IoT Devices (`agent/`), MQTT/HTTP network links.
- **Enforcement Boundary**: Verification Gateways (`services/gateway/`).
- **Control Plane**: Device Registry, Token Authority, Trust Engine, Revocation Service, Audit Service.

## 2. STRIDE Analysis

| Threat | Category | Attack Vector | Mitigation in System |
| :--- | :--- | :--- | :--- |
| **Stolen Access Token** | Spoofing / Elevation | Attacker extracts bearer token from compromised device or network and replays it from another IP. | Short TTL (5m default, 60s when `RESTRICTED`); `RuleBasedDetector` detects dual-IP `jti` usage (`token_replay_dual_ip` hard trigger) and revokes `jti` + `device_id` immediately; Pub/Sub fan-out invalidates gateway caches in < 2s. |
| **Stolen Device Private Key** | Spoofing | Attacker clones device Ed25519 private key and authenticates as the device. | Challenge-response issuance prevents replay; `TrustEngine` detects impossible travel, IP jumps, behavioral drift (statistical + IsolationForest), and firmware mismatch; **# PROTOTYPE-LIMITATION**: keys are software-held in prototype; production should use TPM/ATECC608/DICE. |
| **Rogue / Unenrolled Device** | Spoofing / Tampering | Attacker attempts to enroll or connect without authorization. | Enrollment requires a single-use, time-bounded secret verified with constant-time comparison (`hmac.compare_digest`); rate limiting on `/v1/devices/enroll` and `/v1/auth/*`. |
| **Compromised Gateway** | Tampering / Information Disclosure | Attacker compromises a gateway node to forge tokens or accept revoked tokens. | Gateways hold **only Ed25519 public keys** (from `/v1/auth/jwks`), never the Token Authority private key. Gateways cannot mint tokens. Revocation snapshots are Ed25519-signed. |
| **Control Plane DoS** | Denial of Service | Attacker floods enrollment/token endpoints or partitions Redis/Trust Engine. | Sliding-window rate limiting on enrollment and token endpoints; Gateways verify tokens locally (< 2 ms) without calling TA/Trust Engine per request; if Redis/sync is partitioned beyond `GATEWAY_MAX_STALENESS_SECONDS`, gateways **fail closed** (HTTP 503); devices self-revoke after `grace_period_seconds`. |
| **Attacker-Induced False Revocation (Revocation-as-DoS)** | Denial of Service | Attacker spoofs anomalous traffic or replays failed auths to trick Trust Engine into revoking legitimate devices. | 1) Score-based revocations require sustained/weighted anomalies; transient jitter does not revoke. 2) `dos_protection.max_auto_revocations_per_group_per_min` circuit breaker halts mass score-based revocations and alerts operators. 3) Reinstatement requires cryptographic re-attestation (`/v1/devices/{id}/reinstate`). |
| **Race Condition: Revocation vs. In-Flight Requests** | Elevation of Privilege | Request arrives at Gateway milliseconds before revocation event is processed. | Redis Pub/Sub pushes revocation events in milliseconds (p95 < 2s, typically < 50ms); `jti` + `device_id` + `family_id` are all indexed; short token TTL bounds worst-case exposure even under network partition (`GATEWAY_MAX_STALENESS_SECONDS`). |
| **Audit Log Tampering** | Repudiation | Attacker or rogue insider alters historical revocation/issuance logs. | SHA-256 hash-chained `AuditLog` (`prev_hash -> entry_hash`); `/v1/audit/verify` detects any modification or deletion. |
