"""Automated Incident Mitigation and Active Defense Engine for VAJRA-SHIELD-NEXT.

Executes defensive actions:
- Dynamic IP Quarantine with expiration TTL and CIDR matching
- Automated Incident generation for High/Critical correlated alerts
- Synthetic/Mockable webhook notification dispatch
"""

from __future__ import annotations

import ipaddress
import logging
import time
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from vajra_shield.core.models import Alert, Incident, QuarantineRecord, Severity

logger = logging.getLogger("vajra.response_engine")


class ResponseEngine:
    """Manages active mitigation, quarantine registries, and automated defense hooks."""

    def __init__(self, default_quarantine_ttl_seconds: int = 1800) -> None:
        self.default_ttl = default_quarantine_ttl_seconds
        # In-memory fast-lookup quarantine map: ip -> QuarantineRecord
        self.quarantine_registry: Dict[str, QuarantineRecord] = {}
        self.incidents: List[Incident] = []
        self.dispatched_webhooks: List[Dict[str, Any]] = []
        self.audit_callback: Optional[Callable[[str, str, str, Dict[str, Any]], None]] = None

    def set_audit_callback(self, cb: Callable[[str, str, str, Dict[str, Any]], None]) -> None:
        self.audit_callback = cb

    def quarantine_ip(
        self,
        ip: str,
        reason: str,
        duration_seconds: Optional[int] = None,
        actor: str = "VAJRA_AUTOMATION",
    ) -> QuarantineRecord:
        """Quarantines an IP address for a specified duration."""
        # Validate IP syntax (IPv4 or IPv6 or CIDR)
        try:
            ipaddress.ip_network(ip, strict=False)
        except ValueError as err:
            raise ValueError(f"Invalid IP address format: {ip}") from err

        ttl = duration_seconds if duration_seconds is not None else self.default_ttl
        now = time.time()
        quarantined_at = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        expires_at = datetime.fromtimestamp(now + ttl, tz=timezone.utc).isoformat()

        record = QuarantineRecord(
            ip_address=ip,
            reason=reason,
            quarantined_at=quarantined_at,
            expires_at=expires_at,
            quarantined_by=actor,
        )
        self.quarantine_registry[ip] = record

        if self.audit_callback:
            self.audit_callback(
                actor,
                "QUARANTINE_IP",
                f"ip:{ip}",
                {"reason": reason, "duration_seconds": ttl, "expires_at": expires_at},
            )

        logger.warning("IP %s quarantined for %ds. Reason: %s", ip, ttl, reason)
        return record

    def release_ip(self, ip: str, actor: str = "ADMIN") -> bool:
        """Removes an IP from the quarantine registry."""
        if ip in self.quarantine_registry:
            del self.quarantine_registry[ip]
            if self.audit_callback:
                self.audit_callback(actor, "RELEASE_IP", f"ip:{ip}", {"manual": True})
            return True
        return False

    def is_quarantined(self, ip: str) -> bool:
        """Checks if an IP address is actively quarantined, pruning expired entries."""
        self.prune_expired()
        try:
            target_ip = ipaddress.ip_address(ip)
        except ValueError:
            return False

        for q_entry, record in list(self.quarantine_registry.items()):
            try:
                network = ipaddress.ip_network(q_entry, strict=False)
                if target_ip in network:
                    return True
            except ValueError:
                if q_entry == ip:
                    return True
        return False

    def prune_expired(self) -> int:
        """Removes expired quarantine records."""
        now_iso = datetime.now(timezone.utc).isoformat()
        expired = [ip for ip, rec in self.quarantine_registry.items() if rec.expires_at <= now_iso]
        for ip in expired:
            del self.quarantine_registry[ip]
        return len(expired)

    def handle_alert(self, alert: Alert) -> Optional[Incident]:
        """Automatically triggers incident escalation or quarantine based on alert severity."""
        # Auto-quarantine if alert has source IP and is High/Critical
        if alert.source_ip and alert.severity in (Severity.HIGH, Severity.CRITICAL):
            if not self.is_quarantined(alert.source_ip):
                self.quarantine_ip(
                    ip=alert.source_ip,
                    reason=f"Automated response to {alert.severity.value} alert: {alert.title}",
                )

        # Auto-create incident if CRITICAL
        incident: Optional[Incident] = None
        if alert.severity == Severity.CRITICAL:
            incident = Incident(
                title=f"Incident: {alert.title}",
                severity=alert.severity,
                summary=f"Automated incident generated for alert {alert.id} ({alert.rule_id}). Target: {alert.target_user or 'N/A'}",
            )
            self.incidents.append(incident)
            if self.audit_callback:
                self.audit_callback(
                    "VAJRA_AUTOMATION",
                    "CREATE_INCIDENT",
                    f"incident:{incident.id}",
                    {"alert_id": alert.id, "severity": alert.severity.value},
                )

        # Dispatch synthetic webhook notification
        self.dispatched_webhooks.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert.id,
            "title": alert.title,
            "severity": alert.severity.value,
            "source_ip": alert.source_ip,
        })
        return incident
