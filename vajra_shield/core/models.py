"""Core Data Models and Enums for VAJRA-SHIELD-NEXT."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def from_str(cls, val: str) -> Severity:
        try:
            return cls[val.upper()]
        except (KeyError, AttributeError):
            return cls.MEDIUM


class AlertStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class IncidentStatus(str, Enum):
    NEW = "NEW"
    TRIAGED = "TRIAGED"
    CONTAINED = "CONTAINED"
    CLOSED = "CLOSED"


@dataclass
class SecurityEvent:
    event_type: str
    raw_data: str
    severity: Severity = Severity.INFO
    event_id: str = field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:12]}")
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    user_identity: Optional[str] = None
    action: Optional[str] = None
    protocol: Optional[str] = None
    payload: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


@dataclass
class DetectionRule:
    id: str
    name: str
    description: str
    severity: Severity
    mitre_technique: str
    mitre_tactic: str
    event_type: str
    conditions: Dict[str, Any]
    action: str = "alert"
    enabled: bool = True

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> DetectionRule:
        return cls(
            id=d["id"],
            name=d["name"],
            description=d.get("description", ""),
            severity=Severity.from_str(d.get("severity", "MEDIUM")),
            mitre_technique=d.get("mitre_technique", "T0000"),
            mitre_tactic=d.get("mitre_tactic", "General"),
            event_type=d["event_type"],
            conditions=d.get("conditions", {}),
            action=d.get("action", "alert"),
            enabled=d.get("enabled", True),
        )


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: Severity
    id: str = field(default_factory=lambda: f"alt_{uuid.uuid4().hex[:12]}")
    source_ip: Optional[str] = None
    target_user: Optional[str] = None
    mitre_technique: Optional[str] = None
    status: AlertStatus = AlertStatus.OPEN
    event_count: int = 1
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


@dataclass
class Incident:
    title: str
    severity: Severity
    id: str = field(default_factory=lambda: f"inc_{uuid.uuid4().hex[:12]}")
    status: IncidentStatus = IncidentStatus.NEW
    lead_analyst: Optional[str] = None
    summary: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


@dataclass
class QuarantineRecord:
    ip_address: str
    reason: str
    quarantined_at: str
    expires_at: str
    quarantined_by: str = "VAJRA_AUTOMATION"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditRecord:
    sequence_num: int
    timestamp: str
    actor: str
    action: str
    resource: str
    details_json: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
