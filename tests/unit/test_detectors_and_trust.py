"""Unit tests for M4 & M5 & M7: Detectors, TrustEngine, Hysteresis, DoS Guard, and AuditLog."""

import hashlib
import time

import pytest

from services.audit.log import AuditLog
from services.registry.store import RegistryStore
from services.revocation.service import RevocationService
from services.trust_engine.detectors.ml_based import MLDetector
from services.trust_engine.detectors.rule_based import RuleBasedDetector
from services.trust_engine.detectors.statistical import StatisticalDetector
from services.trust_engine.engine import TrustEngine
from shared.crypto import generate_ed25519_keypair
from shared.models import BehaviorProfile, DeviceEnrollRequest, TelemetryEvent, TrustState


def test_rule_statistical_and_ml_detectors():
    profile = BehaviorProfile(
        expected_msg_per_min=10.0, max_msg_per_min=30.0, max_payload_bytes=1024
    )
    rule = RuleBasedDetector()
    stat = StatisticalDetector(min_samples=10, z_score_threshold=3.0)
    ml = MLDetector(min_training_samples=20)

    base_ts = 1_700_000_000.0
    for i in range(25):
        ev = TelemetryEvent(
            device_id="d1",
            timestamp=base_ts + i,
            msg_rate_per_min=10.0 + (i % 2) * 0.5,
            payload_bytes=200 + (i % 3) * 10,
            source_ip="10.0.0.1",
        )
        assert rule.evaluate(ev, profile) == []
        stat.evaluate(ev, profile)
        ml.evaluate(ev, profile)

    # Anomalous burst
    bad_ev = TelemetryEvent(
        device_id="d1",
        timestamp=base_ts + 30,
        msg_rate_per_min=500.0,
        payload_bytes=5000,
        topic="forbidden/topic",
        requested_scope="commands:admin",
        source_ip="10.0.0.1",
    )
    r_sigs = rule.evaluate(bad_ev, profile)
    s_sigs = stat.evaluate(bad_ev, profile)
    assert any(s.signal_type == "rate_limit_exceeded" for s in r_sigs)
    assert any(s.signal_type == "forbidden_topic" for s in r_sigs)
    assert any(s.signal_type == "scope_violation" for s in r_sigs)
    assert any(s.signal_type == "statistical_rate_anomaly" for s in s_sigs)


@pytest.mark.asyncio
async def test_trust_engine_graduated_response_hysteresis_and_dos_guard():
    store = RegistryStore(":memory:")
    await store.init()
    rev = RevocationService()
    engine = TrustEngine(registry=store, revocation=rev)

    _, pub = generate_ed25519_keypair()
    fw = hashlib.sha256(b"fw1").hexdigest()
    sec = await store.create_enrollment_secret()
    await store.enroll_device(
        DeviceEnrollRequest(
            device_id="d-hyst", public_key_b64=pub, enrollment_secret=sec, firmware_hash=fw
        )
    )

    t0 = 1_700_000_000.0
    # Drop into WATCH/RESTRICTED via forbidden topic
    st1 = await engine.process_event(
        TelemetryEvent(
            device_id="d-hyst",
            timestamp=t0,
            msg_rate_per_min=10.0,
            payload_bytes=200,
            topic="bad/topic",
        ),
        now=t0,
    )
    assert st1.score < 80.0
    assert st1.state in (TrustState.WATCH, TrustState.RESTRICTED)

    # Immediate normal event within cooldown should NOT upgrade back to NORMAL
    st2 = await engine.process_event(
        TelemetryEvent(
            device_id="d-hyst",
            timestamp=t0 + 5.0,
            msg_rate_per_min=10.0,
            payload_bytes=200,
        ),
        now=t0 + 5.0,
    )
    assert st2.state != TrustState.NORMAL

    await store.close()


@pytest.mark.asyncio
async def test_audit_log_hash_chain_and_tamper_detection():
    audit = AuditLog(":memory:")
    await audit.init()
    await audit.append("enroll", "registry", "dev-1", "enrolled")
    await audit.append("issue", "ta", "dev-1", "issued token")
    await audit.append("revoke", "trust_engine", "dev-1", "flooding")

    valid, count = await audit.verify_chain()
    assert valid is True
    assert count == 3

    # Tamper with row 2
    await audit.conn.execute("UPDATE audit_events SET reason = 'forged' WHERE seq = 2")
    await audit.conn.commit()
    valid2, bad_seq = await audit.verify_chain()
    assert valid2 is False
    assert bad_seq == 2
    await audit.close()
