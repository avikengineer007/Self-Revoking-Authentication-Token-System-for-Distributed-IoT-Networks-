# Trust Policy Reference (`config/trust-policy.yaml`)

## `scoring`
- `initial_score` (float, default `100.0`): Starting trust score for newly enrolled devices.
- `min_score` / `max_score`: Score bounds `[0.0, 100.0]`.
- `recovery_rate_per_minute` (float, default `2.0`): Linear score recovery rate per minute of clean telemetry.
- `upgrade_cooldown_seconds` (int, default `30`): Minimum seconds after a downgrade before any state upgrade is permitted.
- `hysteresis_margin` (float, default `5.0`): Extra points above a threshold required to upgrade state (prevents flapping).

## `thresholds`
- `normal_min`: `80.0`
- `watch_min`: `55.0`
- `restricted_min`: `25.0` (below this -> `REVOKED`)

## `signal_weights`
Penalty subtracted from trust score (`weight * signal.severity`):
- `rate_limit_exceeded`: `18.0`
- `forbidden_topic`: `28.0`
- `scope_violation`: `25.0`
- `statistical_rate_anomaly`: `15.0`
- `statistical_payload_anomaly`: `12.0`
- `ml_anomaly`: `20.0`
- `auth_failure_burst`: `30.0`
- `geo_ip_jump`: `35.0`
- `impossible_travel`: `45.0`
- `clock_tampering`: `35.0`
- `token_replay_dual_ip`: `80.0`

## `hard_triggers`
Signals in `hard_triggers` bypass scoring, set `score = 0.0`, and immediately revoke:
- `refresh_token_reuse`
- `firmware_hash_mismatch`
- `attestation_failure`
- `token_replay_dual_ip`

## `dos_protection`
- `max_auto_revocations_per_group_per_min`: Circuit breaker limit per `device_group`.
- `mass_revocation_alert_threshold_per_min`: Fleet-wide alert threshold.
- `require_reattestation_for_reinstate`: Enforces signed re-attestation on `/v1/devices/{id}/reinstate`.
