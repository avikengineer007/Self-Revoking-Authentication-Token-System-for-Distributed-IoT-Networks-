"""Statistical detector using per-device EWMA and Welford rolling z-score."""

from __future__ import annotations

import math
from dataclasses import dataclass

from services.trust_engine.detectors.base import BaseDetector
from shared.models import AnomalySignal, BehaviorProfile, DeviceRecord, TelemetryEvent


@dataclass
class _RunningStats:
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    ewma: float = 0.0

    def update(self, value: float, alpha: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2
        self.ewma = value if self.count == 1 else (alpha * value + (1.0 - alpha) * self.ewma)

    def std(self) -> float:
        if self.count < 2:
            return 0.0
        return math.sqrt(self.m2 / (self.count - 1))

    def z_score(self, value: float) -> float:
        s = max(self.std(), 1e-3)
        return abs(value - self.ewma) / s


class StatisticalDetector(BaseDetector):
    name = "statistical"

    def __init__(
        self,
        ewma_alpha: float = 0.2,
        min_samples: int = 10,
        z_score_threshold: float = 3.5,
    ) -> None:
        self.ewma_alpha = ewma_alpha
        self.min_samples = min_samples
        self.z_score_threshold = z_score_threshold
        self._rate_stats: dict[str, _RunningStats] = {}
        self._payload_stats: dict[str, _RunningStats] = {}

    def evaluate(
        self,
        event: TelemetryEvent,
        profile: BehaviorProfile,
        device: DeviceRecord | None = None,
    ) -> list[AnomalySignal]:
        signals: list[AnomalySignal] = []
        r_stat = self._rate_stats.setdefault(event.device_id, _RunningStats())
        p_stat = self._payload_stats.setdefault(event.device_id, _RunningStats())

        rate_anomalous = False
        payload_anomalous = False

        if r_stat.count >= self.min_samples:
            z_r = r_stat.z_score(event.msg_rate_per_min)
            if z_r > self.z_score_threshold:
                rate_anomalous = True
                signals.append(
                    AnomalySignal(
                        signal_type="statistical_rate_anomaly",
                        detector=self.name,
                        severity=min(1.0, z_r / (self.z_score_threshold * 2)),
                        description=f"Rate z-score {z_r:.2f} > {self.z_score_threshold}",
                        metadata={"z_score": z_r, "ewma": r_stat.ewma},
                    )
                )

        if p_stat.count >= self.min_samples:
            z_p = p_stat.z_score(float(event.payload_bytes))
            if z_p > self.z_score_threshold:
                payload_anomalous = True
                signals.append(
                    AnomalySignal(
                        signal_type="statistical_payload_anomaly",
                        detector=self.name,
                        severity=min(1.0, z_p / (self.z_score_threshold * 2)),
                        description=f"Payload z-score {z_p:.2f} > {self.z_score_threshold}",
                        metadata={"z_score": z_p, "ewma": p_stat.ewma},
                    )
                )

        # Only update baseline with non-anomalous samples to prevent baseline poisoning
        if not rate_anomalous:
            r_stat.update(event.msg_rate_per_min, self.ewma_alpha)
        if not payload_anomalous:
            p_stat.update(float(event.payload_bytes), self.ewma_alpha)

        return signals
