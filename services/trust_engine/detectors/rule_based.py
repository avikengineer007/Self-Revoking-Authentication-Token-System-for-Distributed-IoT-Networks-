"""Rule-based detector for rate limits, topics, scopes, firmware, clock, geo/IP, and replay."""

from __future__ import annotations

import math
from dataclasses import dataclass

from services.trust_engine.detectors.base import BaseDetector
from shared.crypto import constant_time_equals
from shared.models import AnomalySignal, BehaviorProfile, DeviceRecord, TelemetryEvent


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


@dataclass
class _LastSeenLocation:
    ip: str
    lat: float | None
    lon: float | None
    timestamp: float


class RuleBasedDetector(BaseDetector):
    name = "rule_based"

    def __init__(
        self,
        auth_failure_burst_threshold: int = 5,
        max_clock_skew_seconds: float = 30.0,
        impossible_travel_kmh: float = 900.0,
    ) -> None:
        self.auth_failure_burst_threshold = auth_failure_burst_threshold
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.impossible_travel_kmh = impossible_travel_kmh
        self._jti_ips: dict[str, str] = {}
        self._last_loc: dict[str, _LastSeenLocation] = {}

    def evaluate(
        self,
        event: TelemetryEvent,
        profile: BehaviorProfile,
        device: DeviceRecord | None = None,
    ) -> list[AnomalySignal]:
        signals: list[AnomalySignal] = []

        # 1. Hard triggers: attestation, firmware hash, dual-IP token replay
        if not event.attestation_ok:
            signals.append(
                AnomalySignal(
                    signal_type="attestation_failure",
                    detector=self.name,
                    severity=1.0,
                    is_hard_trigger=True,
                    description="Device failed hardware/software attestation",
                )
            )

        if (
            event.firmware_hash
            and device is not None
            and not constant_time_equals(event.firmware_hash, device.firmware_hash)
        ):
            signals.append(
                AnomalySignal(
                    signal_type="firmware_hash_mismatch",
                    detector=self.name,
                    severity=1.0,
                    is_hard_trigger=True,
                    description="Observed firmware hash does not match enrolled baseline",
                    metadata={"expected": device.firmware_hash, "observed": event.firmware_hash},
                )
            )

        if event.token_jti:
            prev_ip = self._jti_ips.get(event.token_jti)
            if prev_ip is None:
                self._jti_ips[event.token_jti] = event.source_ip
            elif prev_ip != event.source_ip:
                signals.append(
                    AnomalySignal(
                        signal_type="token_replay_dual_ip",
                        detector=self.name,
                        severity=1.0,
                        is_hard_trigger=True,
                        description="Same token jti used from two distinct IP addresses",
                        metadata={"jti": event.token_jti, "ip1": prev_ip, "ip2": event.source_ip},
                    )
                )

        # 2. Rate / payload / topic / scope rules
        if event.msg_rate_per_min > profile.max_msg_per_min:
            ratio = min(1.0, event.msg_rate_per_min / max(profile.max_msg_per_min * 2, 1.0))
            signals.append(
                AnomalySignal(
                    signal_type="rate_limit_exceeded",
                    detector=self.name,
                    severity=max(0.5, ratio),
                    description=f"Message rate {event.msg_rate_per_min:.1f}/min > max {profile.max_msg_per_min:.1f}/min",
                )
            )

        if event.payload_bytes > profile.max_payload_bytes:
            signals.append(
                AnomalySignal(
                    signal_type="rate_limit_exceeded",
                    detector=self.name,
                    severity=0.7,
                    description=f"Payload {event.payload_bytes}B > max {profile.max_payload_bytes}B",
                )
            )

        if event.topic not in profile.allowed_topics:
            signals.append(
                AnomalySignal(
                    signal_type="forbidden_topic",
                    detector=self.name,
                    severity=0.85,
                    description=f"Access to forbidden topic: {event.topic}",
                )
            )

        if event.requested_scope not in profile.allowed_scopes:
            signals.append(
                AnomalySignal(
                    signal_type="scope_violation",
                    detector=self.name,
                    severity=0.8,
                    description=f"Requested unauthorized scope: {event.requested_scope}",
                )
            )

        if event.failed_auth_count >= self.auth_failure_burst_threshold:
            signals.append(
                AnomalySignal(
                    signal_type="auth_failure_burst",
                    detector=self.name,
                    severity=0.9,
                    description=f"Burst of {event.failed_auth_count} failed auth attempts",
                )
            )

        if (
            event.device_clock is not None
            and abs(event.device_clock - event.timestamp) > self.max_clock_skew_seconds
        ):
            signals.append(
                AnomalySignal(
                    signal_type="clock_tampering",
                    detector=self.name,
                    severity=0.8,
                    description="Device clock skew exceeds maximum allowed threshold",
                )
            )

        # 3. Geo/IP jump & impossible travel
        prev_loc = self._last_loc.get(event.device_id)
        if prev_loc is not None:
            dt_hours = max((event.timestamp - prev_loc.timestamp) / 3600.0, 1e-6)
            if (
                event.geo_lat is not None
                and event.geo_lon is not None
                and prev_loc.lat is not None
                and prev_loc.lon is not None
            ):
                dist_km = _haversine_km(prev_loc.lat, prev_loc.lon, event.geo_lat, event.geo_lon)
                speed_kmh = dist_km / dt_hours
                if dist_km > 50.0 and speed_kmh > self.impossible_travel_kmh:
                    signals.append(
                        AnomalySignal(
                            signal_type="impossible_travel",
                            detector=self.name,
                            severity=0.95,
                            description=f"Impossible travel: {dist_km:.0f} km in {dt_hours*3600:.1f}s",
                        )
                    )
            elif prev_loc.ip != event.source_ip and (event.timestamp - prev_loc.timestamp) < 10.0:
                signals.append(
                    AnomalySignal(
                        signal_type="geo_ip_jump",
                        detector=self.name,
                        severity=0.7,
                        description=f"Rapid IP change from {prev_loc.ip} to {event.source_ip}",
                    )
                )

        self._last_loc[event.device_id] = _LastSeenLocation(
            ip=event.source_ip,
            lat=event.geo_lat,
            lon=event.geo_lon,
            timestamp=event.timestamp,
        )
        return signals
