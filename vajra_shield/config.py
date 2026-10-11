"""Configuration and Secrets Management for VAJRA-SHIELD-NEXT.

Provides secure environment variable loading, default fallback controls,
strict type conversion, and secret masking to prevent credential leakage.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict


def mask_secret(value: str | None, visible_prefix: int = 4, visible_suffix: int = 2) -> str:
    """Masks a sensitive string so only limited characters are visible."""
    if not value:
        return "<EMPTY>"
    if len(value) <= (visible_prefix + visible_suffix):
        return "***"
    return f"{value[:visible_prefix]}...{value[-visible_suffix:]}"


def load_env_file(filepath: Path | str) -> Dict[str, str]:
    """Parses key=value lines from a .env file without external dependencies."""
    env_vars: Dict[str, str] = {}
    path = Path(filepath)
    if not path.is_file():
        return env_vars

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("\"'")
                env_vars[key] = val
    return env_vars


@dataclass(frozen=True)
class VajraConfig:
    env: str
    host: str
    port: int
    debug: bool
    secret_key: str
    session_expiry_seconds: int
    storage_key: str
    storage_dir: Path
    storage_max_file_bytes: int
    database_path: Path
    database_timeout_seconds: int
    rate_limit_enabled: bool
    rate_limit_rpm: int
    rate_limit_burst: int
    auto_quarantine_enabled: bool
    quarantine_threshold: int
    quarantine_duration_seconds: int
    sliding_window_seconds: int

    @classmethod
    def from_env(cls, env_file: Path | str | None = None) -> VajraConfig:
        file_vars: Dict[str, str] = {}
        if env_file:
            file_vars = load_env_file(env_file)
        elif Path(".env").is_file():
            file_vars = load_env_file(".env")

        def get_val(key: str, default: str) -> str:
            return os.environ.get(key, file_vars.get(key, default))

        def get_bool(key: str, default: bool) -> bool:
            v = get_val(key, str(default)).lower()
            return v in ("1", "true", "yes", "on")

        def get_int(key: str, default: int) -> int:
            try:
                return int(get_val(key, str(default)))
            except ValueError:
                return default

        # Secret key check: Provide secure deterministic dev secret if not set
        raw_secret = get_val("VAJRA_SECRET_KEY", "default-dev-vajra-secret-key-32-chars-min!!")
        raw_storage_key = get_val("VAJRA_STORAGE_KEY", "default-dev-vajra-storage-key-32-chars!")

        return cls(
            env=get_val("VAJRA_ENV", "development"),
            host=get_val("VAJRA_HOST", "127.0.0.1"),
            port=get_int("VAJRA_PORT", 8443),
            debug=get_bool("VAJRA_DEBUG", False),
            secret_key=raw_secret,
            session_expiry_seconds=get_int("VAJRA_SESSION_EXPIRY_SECONDS", 3600),
            storage_key=raw_storage_key,
            storage_dir=Path(get_val("VAJRA_STORAGE_DIR", "./data/storage")),
            storage_max_file_bytes=get_int("VAJRA_STORAGE_MAX_FILE_BYTES", 10 * 1024 * 1024),
            database_path=Path(get_val("VAJRA_DATABASE_PATH", "./data/vajra_shield.db")),
            database_timeout_seconds=get_int("VAJRA_DATABASE_TIMEOUT_SECONDS", 15),
            rate_limit_enabled=get_bool("VAJRA_RATE_LIMIT_ENABLED", True),
            rate_limit_rpm=get_int("VAJRA_RATE_LIMIT_RPM", 120),
            rate_limit_burst=get_int("VAJRA_RATE_LIMIT_BURST", 30),
            auto_quarantine_enabled=get_bool("VAJRA_AUTO_QUARANTINE_ENABLED", True),
            quarantine_threshold=get_int("VAJRA_QUARANTINE_THRESHOLD", 3),
            quarantine_duration_seconds=get_int("VAJRA_QUARANTINE_DURATION_SECONDS", 1800),
            sliding_window_seconds=get_int("VAJRA_SLIDING_WINDOW_SECONDS", 60),
        )

    def sanitized_dict(self) -> Dict[str, Any]:
        """Returns safe configuration dictionary with masked secrets for telemetry."""
        return {
            "env": self.env,
            "host": self.host,
            "port": self.port,
            "debug": self.debug,
            "secret_key": mask_secret(self.secret_key),
            "session_expiry_seconds": self.session_expiry_seconds,
            "storage_key": mask_secret(self.storage_key),
            "storage_dir": str(self.storage_dir),
            "storage_max_file_bytes": self.storage_max_file_bytes,
            "database_path": str(self.database_path),
            "database_timeout_seconds": self.database_timeout_seconds,
            "rate_limit_enabled": self.rate_limit_enabled,
            "rate_limit_rpm": self.rate_limit_rpm,
            "rate_limit_burst": self.rate_limit_burst,
            "auto_quarantine_enabled": self.auto_quarantine_enabled,
            "quarantine_threshold": self.quarantine_threshold,
            "quarantine_duration_seconds": self.quarantine_duration_seconds,
            "sliding_window_seconds": self.sliding_window_seconds,
        }
