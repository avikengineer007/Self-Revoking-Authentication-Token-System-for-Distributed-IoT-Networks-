"""Optional ML-based anomaly detector using scikit-learn IsolationForest."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from services.trust_engine.detectors.base import BaseDetector
from shared.models import AnomalySignal, BehaviorProfile, DeviceRecord, TelemetryEvent


class MLDetector(BaseDetector):
    name = "ml_based"

    def __init__(
        self,
        contamination: float = 0.02,
        min_training_samples: int = 50,
        anomaly_score_threshold: float = -0.15,
    ) -> None:
        self.contamination = contamination
        self.min_training_samples = min_training_samples
        self.anomaly_score_threshold = anomaly_score_threshold
        self._buffer: list[list[float]] = []
        self._model: IsolationForest | None = None

    @staticmethod
    def _featurize(event: TelemetryEvent) -> list[float]:
        hour = datetime.fromtimestamp(event.timestamp, tz=timezone.utc).hour
        return [
            float(event.msg_rate_per_min),
            float(event.payload_bytes),
            float(hour),
            float(event.failed_auth_count),
        ]

    def fit_baseline(self, events: list[TelemetryEvent]) -> None:
        if len(events) < self.min_training_samples:
            return
        x = np.array([self._featurize(e) for e in events], dtype=float)
        model = IsolationForest(contamination=self.contamination, random_state=42)
        model.fit(x)
        self._model = model

    def evaluate(
        self,
        event: TelemetryEvent,
        profile: BehaviorProfile,
        device: DeviceRecord | None = None,
    ) -> list[AnomalySignal]:
        feat = self._featurize(event)
        if self._model is None:
            self._buffer.append(feat)
            if len(self._buffer) >= self.min_training_samples:
                x = np.array(self._buffer, dtype=float)
                model = IsolationForest(contamination=self.contamination, random_state=42)
                model.fit(x)
                self._model = model
            return []

        x_in = np.array([feat], dtype=float)
        score = float(self._model.decision_function(x_in)[0])
        if score < self.anomaly_score_threshold:
            return [
                AnomalySignal(
                    signal_type="ml_anomaly",
                    detector=self.name,
                    severity=min(1.0, max(0.3, abs(score))),
                    description=f"IsolationForest anomaly score {score:.3f} < {self.anomaly_score_threshold}",
                    metadata={"iforest_score": score},
                )
            ]
        return []
