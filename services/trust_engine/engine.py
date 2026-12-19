"""Trust Engine / Risk Scorer with time decay, hysteresis, cooldown, and DoS protection."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.trust_engine.detectors.base import BaseDetector
from services.trust_engine.detectors.ml_based import MLDetector
from services.trust_engine.detectors.rule_based import RuleBasedDetector
from services.trust_engine.detectors.statistical import StatisticalDetector
from shared.config import load_yaml_config
from shared.models import (
    AnomalySignal,
    BehaviorProfile,
    DeviceStatus,
    RevocationReason,
    RevocationRequest,
    TelemetryEvent,
    TrustState,
    TrustStatusResponse,
)

STATE_ORDER = {
    TrustState.REVOKED: 0,
    TrustState.RESTRICTED: 1,
    TrustState.WATCH: 2,
    TrustState.NORMAL: 3,
}


@dataclass
class DeviceTrustState:
    device_id: str
    score: float = 100.0
    state: TrustState = TrustState.NORMAL
    updated_at: float = field(default_factory=time.time)
    last_downgrade_at: float | None = None
    recent_signals: list[AnomalySignal] = field(default_factory=list)


class TrustEngine:
    """Continuously scores device behavior and drives graduated responses & auto-revocation."""

    def __init__(
        self,
        registry: RegistryStore,
        revocation: RevocationService,
        policy: dict[str, Any] | None = None,
        detectors: list[BaseDetector] | None = None,
        audit_callback: Callable[[str, str, str, list[dict[str, Any]]], Awaitable[None]] | None = None,
    ) -> None:
        self.registry = registry
        self.revocation = revocation
        self.policy = policy or load_yaml_config("config/trust-policy.yaml")
        self.detectors: list[BaseDetector] = (
            detectors
            if detectors is not None
            else [RuleBasedDetector(), StatisticalDetector(), MLDetector()]
        )
        self.audit_callback = audit_callback

        self._devices: dict[str, DeviceTrustState] = {}
        self._group_revocations: dict[str, deque[float]] = defaultdict(deque)
        self._fleet_revocations: deque[float] = deque()
        self.mass_revocation_alerts: list[dict[str, Any]] = []

    def get_status(self, device_id: str) -> TrustStatusResponse:
        rec = self._devices.get(device_id)
        if rec is None:
            return TrustStatusResponse(
                device_id=device_id,
                score=float(self.policy["scoring"]["initial_score"]),
                state=TrustState.NORMAL,
                recent_signals=[],
                updated_at=time.time(),
            )
        return TrustStatusResponse(
            device_id=rec.device_id,
            score=rec.score,
            state=rec.state,
            recent_signals=list(rec.recent_signals),
            updated_at=rec.updated_at,
            last_downgrade_at=rec.last_downgrade_at,
        )

    def reset_device(self, device_id: str) -> None:
        """Called upon explicit re-attestation & reinstatement."""
        self._devices[device_id] = DeviceTrustState(
            device_id=device_id,
            score=float(self.policy["scoring"]["initial_score"]),
            state=TrustState.NORMAL,
            updated_at=time.time(),
        )

    def _raw_state_for_score(self, score: float) -> TrustState:
        th = self.policy["thresholds"]
        if score >= float(th["normal_min"]):
            return TrustState.NORMAL
        if score >= float(th["watch_min"]):
            return TrustState.WATCH
        if score >= float(th["restricted_min"]):
            return TrustState.RESTRICTED
        return TrustState.REVOKED

    def _apply_hysteresis(
        self, rec: DeviceTrustState, candidate: TrustState, now: float
    ) -> TrustState:
        # REVOKED never auto-recovers
        if rec.state == TrustState.REVOKED:
            return TrustState.REVOKED

        # Downgrades happen immediately
        if STATE_ORDER[candidate] <= STATE_ORDER[rec.state]:
            if STATE_ORDER[candidate] < STATE_ORDER[rec.state]:
                rec.last_downgrade_at = now
            return candidate

        # Upgrades require cooldown + hysteresis margin
        scoring = self.policy["scoring"]
        th = self.policy["thresholds"]
        cooldown = float(scoring["upgrade_cooldown_seconds"])
        margin = float(scoring["hysteresis_margin"])

        if rec.last_downgrade_at is not None and (now - rec.last_downgrade_at) < cooldown:
            return rec.state

        if rec.state == TrustState.RESTRICTED and rec.score >= float(th["watch_min"]) + margin:
            return TrustState.WATCH
        if rec.state == TrustState.WATCH and rec.score >= float(th["normal_min"]) + margin:
            return TrustState.NORMAL
        return rec.state

    def _check_dos_circuit_breaker(self, device_group: str, now: float) -> bool:
        """Returns True if auto-revocation is allowed, False if rate-limited by DoS guard."""
        dos = self.policy.get("dos_protection", {})
        max_group = int(dos.get("max_auto_revocations_per_group_per_min", 20))
        max_fleet = int(dos.get("mass_revocation_alert_threshold_per_min", 50))
        cutoff = now - 60.0

        gq = self._group_revocations[device_group]
        while gq and gq[0] <= cutoff:
            gq.popleft()
        while self._fleet_revocations and self._fleet_revocations[0] <= cutoff:
            self._fleet_revocations.popleft()

        if len(self._fleet_revocations) >= max_fleet:
            self.mass_revocation_alerts.append(
                {"ts": now, "scope": "fleet", "count_1m": len(self._fleet_revocations)}
            )

        if len(gq) >= max_group:
            self.mass_revocation_alerts.append(
                {
                    "ts": now,
                    "scope": f"group:{device_group}",
                    "count_1m": len(gq),
                }
            )
            return False

        gq.append(now)
        self._fleet_revocations.append(now)
        return True

    async def process_event(
        self, event: TelemetryEvent, now: float | None = None
    ) -> TrustStatusResponse:
        current = now if now is not None else event.timestamp
        device = await self.registry.get_device(event.device_id)
        profile = device.behavior_profile if device else BehaviorProfile()
        device_group = device.device_group if device else "default"

        rec = self._devices.setdefault(
            event.device_id,
            DeviceTrustState(
                device_id=event.device_id,
                score=float(self.policy["scoring"]["initial_score"]),
                state=TrustState.NORMAL,
                updated_at=current,
            ),
        )

        # Time-decay recovery if not revoked
        if rec.state != TrustState.REVOKED and current > rec.updated_at:
            dt_min = (current - rec.updated_at) / 60.0
            rec.score = min(
                float(self.policy["scoring"]["max_score"]),
                rec.score + float(self.policy["scoring"]["recovery_rate_per_minute"]) * dt_min,
            )

        # Run all pluggable detectors
        signals: list[AnomalySignal] = []
        for det in self.detectors:
            signals.extend(det.evaluate(event, profile, device))

        hard_triggers = set(self.policy.get("hard_triggers", []))
        weights = self.policy.get("signal_weights", {})
        is_hard = any(s.is_hard_trigger or s.signal_type in hard_triggers for s in signals)

        prev_state = rec.state
        if is_hard:
            rec.score = 0.0
            rec.state = TrustState.REVOKED
            rec.last_downgrade_at = current
        else:
            penalty = sum(float(weights.get(s.signal_type, 10.0)) * s.severity for s in signals)
            rec.score = max(
                float(self.policy["scoring"]["min_score"]),
                min(float(self.policy["scoring"]["max_score"]), rec.score - penalty),
            )
            candidate = self._raw_state_for_score(rec.score)
            rec.state = self._apply_hysteresis(rec, candidate, current)

        rec.updated_at = current
        if signals:
            rec.recent_signals = (rec.recent_signals + signals)[-20:]

        # Execute revocation if transitioned to REVOKED
        if rec.state == TrustState.REVOKED and prev_state != TrustState.REVOKED:
            allow_revoke = is_hard or self._check_dos_circuit_breaker(device_group, current)
            if allow_revoke:
                reason = RevocationReason.TRUST_THRESHOLD
                if any(s.signal_type == "firmware_hash_mismatch" for s in signals):
                    reason = RevocationReason.FIRMWARE_MISMATCH
                elif any(s.signal_type == "attestation_failure" for s in signals):
                    reason = RevocationReason.ATTESTATION_FAILURE
                elif any(s.signal_type == "token_replay_dual_ip" for s in signals):
                    reason = RevocationReason.TOKEN_REPLAY_DUAL_IP

                if device is not None:
                    await self.registry.set_device_status(event.device_id, DeviceStatus.REVOKED)
                await self.revocation.revoke(
                    RevocationRequest(
                        device_id=event.device_id,
                        reason=reason,
                        ttl_seconds=300,
                        device_group=device_group,
                        details={"score": rec.score, "signals": [s.signal_type for s in signals]},
                    )
                )
            else:
                # Circuit breaker engaged: hold in RESTRICTED instead of mass-revoking
                rec.state = TrustState.RESTRICTED

        if self.audit_callback is not None and (signals or rec.state != prev_state):
            await self.audit_callback(
                "trust_evaluation",
                event.device_id,
                f"state={rec.state.value} score={rec.score:.1f}",
                [s.model_dump() for s in signals],
            )

        return self.get_status(event.device_id)
