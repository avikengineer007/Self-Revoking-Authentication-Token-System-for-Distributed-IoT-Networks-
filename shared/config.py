"""Centralized configuration and YAML policy loaders."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    env: str = "development"
    log_level: str = "INFO"

    redis_url: str = "redis://localhost:6379/0"
    mqtt_host: str = "localhost"
    mqtt_port: int = 1883

    registry_db_url: str = "sqlite+aiosqlite:///./data/registry.db"
    audit_db_url: str = "sqlite+aiosqlite:///./data/audit.db"

    token_issuer: str = "iot-token-authority"
    access_token_ttl_seconds: int = 300
    restricted_token_ttl_seconds: int = 60
    refresh_token_ttl_seconds: int = 3600
    clock_skew_seconds: int = 15
    challenge_ttl_seconds: int = 60
    ta_signing_keys_json: str = ""
    ta_active_kid: str = "ta-key-1"

    enrollment_admin_key: str = "dev-enrollment-admin-key-change-me"

    revocation_channel: str = "revocations:events"
    revocation_signing_seed_b64: str = ""
    gateway_max_staleness_seconds: float = 10.0
    gateway_stale_mode: str = "fail_closed"

    trust_policy_path: str = "config/trust-policy.yaml"
    detectors_config_path: str = "config/detectors.yaml"

    enroll_rate_limit_per_min: int = 30
    token_rate_limit_per_min: int = 60

    mtls_enabled: bool = False
    mtls_ca_cert: str = "certs/ca.crt"
    mtls_cert: str = "certs/service.crt"
    mtls_key: str = "certs/service.key"


def load_yaml_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    with p.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data or {}
