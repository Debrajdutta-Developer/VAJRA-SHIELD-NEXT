"""Service Container and API Business Logic Handlers for VAJRA-SHIELD-NEXT."""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

from vajra_shield.auth.password import hash_password, verify_password
from vajra_shield.auth.rbac import Permission, Role, check_permission
from vajra_shield.auth.sessions import SessionManager
from vajra_shield.config import VajraConfig
from vajra_shield.core.correlation_engine import CorrelationEngine
from vajra_shield.core.crypto_audit import CryptoAuditTrail
from vajra_shield.core.event_ingestion import EventIngestionPipeline, IngestionError
from vajra_shield.core.models import Alert, AlertStatus, Incident, SecurityEvent, Severity
from vajra_shield.core.response_engine import ResponseEngine
from vajra_shield.core.rule_engine import RuleEngine
from vajra_shield.database.connection import DatabaseManager
from vajra_shield.security.input_validator import (
    ValidationError,
    validate_identifier,
    validate_ip,
)
from vajra_shield.security.rate_limiter import SlidingWindowRateLimiter
from vajra_shield.security.threat_defense import ThreatDefenseGuard
from vajra_shield.storage.local_storage import LocalStorageProvider
from vajra_shield.storage.provider import StorageProvider

logger = logging.getLogger("vajra.handlers")


class VajraApp:
    """Core application coordinator combining all defense, storage, and database components."""

    def __init__(self, config: VajraConfig, storage_provider: Optional[StorageProvider] = None) -> None:
        self.config = config
        self.db = DatabaseManager(config.database_path, timeout=config.database_timeout_seconds)
        self.session_manager = SessionManager(config.secret_key, default_ttl_seconds=config.session_expiry_seconds)

        self.rule_engine = RuleEngine()
        self.correlation_engine = CorrelationEngine(self.rule_engine, alert_cooldown_seconds=60.0)
        self.response_engine = ResponseEngine(default_quarantine_ttl_seconds=config.quarantine_duration_seconds)

        self.audit_trail = CryptoAuditTrail()
        # Connect response engine actions to cryptographic audit trail
        self.response_engine.set_audit_callback(self.log_audit)

        self.storage: StorageProvider = storage_provider or LocalStorageProvider(
            base_dir=config.storage_dir,
            signing_key=config.storage_key,
            max_file_bytes=config.storage_max_file_bytes,
        )

        self.rate_limiter = SlidingWindowRateLimiter(
            requests_per_minute=config.rate_limit_rpm,
            burst_limit=config.rate_limit_burst,
        )
        self.threat_guard = ThreatDefenseGuard(self.response_engine, self.rate_limiter)

        self.alerts: List[Alert] = []
        self.events: List[SecurityEvent] = []

    def log_audit(self, actor: str, action: str, resource: str, details: Dict[str, Any]) -> None:
        """Appends a tamper-evident audit record and persists to database if available."""
        record = self.audit_trail.append(actor=actor, action=action, resource=resource, details=details)
        try:
            self.db.execute(
                """
                INSERT INTO audit_log (sequence_num, timestamp, actor, action, resource, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.sequence_num,
                    record.timestamp,
                    record.actor,
                    record.action,
                    record.resource,
                    record.details_json,
                    record.prev_hash,
                    record.entry_hash,
                ),
            )
        except Exception:
            # Fallback if DB table not yet migrated during bootstrap
            pass

    def create_user(self, username: str, password: str, role: str) -> Dict[str, Any]:
        """Creates a new user with PBKDF2 hashed password."""
        valid_user = validate_identifier(username, "username")
        if role not in (Role.ADMIN.value, Role.ANALYST.value, Role.AUDITOR.value, Role.OPERATOR.value):
            raise ValidationError(f"Invalid role: {role}")

        pw_hash, salt = hash_password(password)
        from datetime import datetime, timezone
        import uuid

        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()

        self.db.execute(
            """
            INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, 1);
            """,
            (user_id, valid_user, pw_hash, salt, role, now),
        )

        self.log_audit("SYSTEM", "CREATE_USER", f"user:{valid_user}", {"role": role, "user_id": user_id})
        return {"id": user_id, "username": valid_user, "role": role}

    def authenticate_user(self, username: str, password: str) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """Validates credentials and issues an HMAC signed session token."""
        row = self.db.fetch_one(
            "SELECT id, username, password_hash, salt, role, is_active FROM users WHERE username = ?;",
            (username,),
        )
        if not row or row["is_active"] != 1:
            return False, None, None

        if not verify_password(password, row["password_hash"], row["salt"]):
            self.log_audit("AUTH", "LOGIN_FAILED", f"user:{username}", {"reason": "bad_password"})
            return False, None, None

        token = self.session_manager.create_token(
            user_id=row["id"],
            username=row["username"],
            role=row["role"],
        )
        self.log_audit("AUTH", "LOGIN_SUCCESS", f"user:{username}", {"role": row["role"]})
        return True, token, {"id": row["id"], "username": row["username"], "role": row["role"]}

    def ingest_event(self, raw_data: str, fmt: Optional[str] = None) -> Tuple[SecurityEvent, List[Alert]]:
        """Ingests raw event, evaluates detection rules and correlations, triggers mitigations."""
        event = EventIngestionPipeline.ingest(raw_data, fmt=fmt)
        self.events.append(event)

        # 1. Stateless rule detection
        stateless_alerts = self.rule_engine.evaluate_stateless(event)

        # 2. Stateful correlation detection
        correlated_alerts = self.correlation_engine.process_event(event)

        all_alerts = stateless_alerts + correlated_alerts
        for alert in all_alerts:
            self.alerts.append(alert)
            self.response_engine.handle_alert(alert)

            # Persist alert to database
            try:
                self.db.execute(
                    """
                    INSERT INTO alerts (id, rule_id, title, severity, source_ip, target_user, mitre_technique, status, event_count, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        alert.id,
                        alert.rule_id,
                        alert.title,
                        alert.severity.value,
                        alert.source_ip,
                        alert.target_user,
                        alert.mitre_technique,
                        alert.status.value,
                        alert.event_count,
                        alert.created_at,
                        alert.updated_at,
                    ),
                )
            except Exception:
                pass

        # Persist event to database
        try:
            self.db.execute(
                """
                INSERT INTO security_events (id, timestamp, event_type, source_ip, dest_ip, user_identity, action, protocol, severity, raw_data, normalized_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.event_type,
                    event.source_ip,
                    event.dest_ip,
                    event.user_identity,
                    event.action,
                    event.protocol,
                    event.severity.value,
                    event.raw_data,
                    event.to_json(),
                    event.timestamp,
                ),
            )
        except Exception:
            pass

        return event, all_alerts
