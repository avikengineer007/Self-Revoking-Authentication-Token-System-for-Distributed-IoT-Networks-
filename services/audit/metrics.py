"""Prometheus metrics definitions."""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

TIME_TO_REVOKE = Histogram(
    "iot_time_to_revoke_seconds",
    "Time from compromise signal to revocation propagation",
    buckets=(0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
)
REVOCATIONS_TOTAL = Counter(
    "iot_revocations_total",
    "Total revocations issued",
    ["reason"],
)
FALSE_POSITIVES_TOTAL = Counter(
    "iot_false_positives_total",
    "False-positive revocations detected/reinstated",
)
ACTIVE_TOKENS_GAUGE = Gauge(
    "iot_active_tokens",
    "Currently active issued tokens",
)
GATEWAY_VERIFY_LATENCY = Histogram(
    "iot_gateway_verify_seconds",
    "Gateway local token verification latency",
    buckets=(0.0001, 0.0005, 0.001, 0.002, 0.005, 0.01),
)
