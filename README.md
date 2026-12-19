# Self-Revoking Authentication Token System for Distributed IoT Networks

A complete, working prototype of an autonomous IoT authentication and continuous-trust system. Devices authenticate with short-lived, Ed25519-signed tokens; a central Trust Engine continuously scores device behavior and automatically revokes compromised credentials with sub-second Redis Pub/Sub propagation to all gateways—plus fail-safe local self-revocation on devices when the control plane is unreachable.

## Architecture

```mermaid
flowchart LR
    Device["IoT Device Agent\n(Ed25519 Key + Self-Revocation)"]
    Gateway["Verification Gateway\n(<2ms Local Cache + Fail-Closed)"]
    Registry["Device Registry\n(SQLite + 1-Time Secrets)"]
    TA["Token Authority\n(Challenge-Response + Rotation)"]
    Monitor["Behavior Monitor\n(Rule + EWMA Z-Score + IsolationForest)"]
    Trust["Trust Engine\n(0-100 Score + Hysteresis + DoS Guard)"]
    Rev["Revocation Service\n(Redis Pub/Sub + Signed CRL/Bloom)"]
    Audit["Audit & Metrics\n(Hash-Chained Log + Prometheus)"]

    Device -->|"1. Enroll / Auth / Refresh"| Registry
    Device -->|"2. Challenge-Response"| TA
    Device -->|"3. Bearer Token + Telemetry"| Gateway
    Gateway -->|"4. Async Events"| Monitor --> Trust
    Trust -->|"5. Auto-Revoke"| Rev
    TA -->|"Reuse Detected"| Rev
    Rev -->|"6. Pub/Sub <2s"| Gateway
    Trust --> Audit
```

## Quickstart

### 1. Local Python Setup (Tests, Demo, Benchmarks)
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

pytest -v
python -m scripts.demo
python -m scripts.benchmark
```

### 2. Full Stack via Docker Compose
```bash
cp .env.example .env
python -m scripts.keygen   # paste generated keys into .env
docker compose up -d --build
```
Services:
- Dashboard: http://localhost:8000
- Registry: http://localhost:8001
- Token Authority: http://localhost:8002
- Revocation Service: http://localhost:8003
- Trust Engine: http://localhost:8004
- Verification Gateway: http://localhost:8005
- Audit & Prometheus `/metrics`: http://localhost:8006

### 3. Optional Dev mTLS Certificates
```bash
python -m scripts.dev_certs
```

## Documentation
- [Threat Model (STRIDE)](docs/threat-model.md)
- [Architecture & MCU Porting Notes](docs/architecture.md)
- [Trust Policy Reference](docs/policy-reference.md)
- [API Reference](docs/api.md)

## Known Limitations (`# PROTOTYPE-LIMITATION`)
1. **Software-held device keys**: Device Ed25519 private keys are held in process memory in the reference agent; production deployments should store keys in a TPM 2.0, Secure Element (ATECC608), or DICE hardware root of trust.
2. **In-process challenge/refresh map in TA**: `TokenAuthorityService` stores active challenges and refresh token hashes in-memory for prototype simplicity; production should back these with Redis `SETEX` for multi-replica TA high availability.
3. **Simulated MQTT/HTTP transport in fleet benchmarks**: `scripts/demo.py` and `scripts/benchmark.py` use `fakeredis` and `InProcessTransport` when Docker is not running; `docker-compose.yml` wires real Redis + Mosquitto containers.
4. **mTLS**: Dev cert generation (`scripts/dev_certs.py`) and config flags (`MTLS_ENABLED`) are provided, while Uvicorn in `docker-compose.yml` defaults to plain HTTP for local ease-of-use.
