"""Abstract base class for pluggable anomaly detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from shared.models import AnomalySignal, BehaviorProfile, DeviceRecord, TelemetryEvent


class BaseDetector(ABC):
    name: str = "base"

    @abstractmethod
    def evaluate(
        self,
        event: TelemetryEvent,
        profile: BehaviorProfile,
        device: DeviceRecord | None = None,
    ) -> list[AnomalySignal]:
        """Evaluate a telemetry event and return zero or more anomaly signals."""
