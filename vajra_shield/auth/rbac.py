"""Role-Based Access Control (RBAC) Matrices for VAJRA-SHIELD-NEXT.

Enforces least-privilege principles across administrative, analysis,
audit, and operational operations.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, Set


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"
    OPERATOR = "operator"


class Permission(str, Enum):
    EVENTS_INGEST = "events:ingest"
    EVENTS_READ = "events:read"
    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"
    INCIDENTS_READ = "incidents:read"
    INCIDENTS_WRITE = "incidents:write"
    QUARANTINE_READ = "quarantine:read"
    QUARANTINE_MANAGE = "quarantine:manage"
    AUDIT_READ = "audit:read"
    AUDIT_VERIFY = "audit:verify"
    RULES_MANAGE = "rules:manage"
    STORAGE_UPLOAD = "storage:upload"
    STORAGE_READ = "storage:read"
    STORAGE_DELETE = "storage:delete"
    CONFIG_READ = "config:read"


# Mapping from role to its granted set of permissions
ROLE_PERMISSIONS: Dict[str, Set[Permission]] = {
    Role.ADMIN.value: {
        Permission.EVENTS_INGEST,
        Permission.EVENTS_READ,
        Permission.ALERTS_READ,
        Permission.ALERTS_WRITE,
        Permission.INCIDENTS_READ,
        Permission.INCIDENTS_WRITE,
        Permission.QUARANTINE_READ,
        Permission.QUARANTINE_MANAGE,
        Permission.AUDIT_READ,
        Permission.AUDIT_VERIFY,
        Permission.RULES_MANAGE,
        Permission.STORAGE_UPLOAD,
        Permission.STORAGE_READ,
        Permission.STORAGE_DELETE,
        Permission.CONFIG_READ,
    },
    Role.ANALYST.value: {
        Permission.EVENTS_INGEST,
        Permission.EVENTS_READ,
        Permission.ALERTS_READ,
        Permission.ALERTS_WRITE,
        Permission.INCIDENTS_READ,
        Permission.INCIDENTS_WRITE,
        Permission.QUARANTINE_READ,
        Permission.STORAGE_UPLOAD,
        Permission.STORAGE_READ,
    },
    Role.AUDITOR.value: {
        Permission.EVENTS_READ,
        Permission.ALERTS_READ,
        Permission.INCIDENTS_READ,
        Permission.QUARANTINE_READ,
        Permission.AUDIT_READ,
        Permission.AUDIT_VERIFY,
        Permission.STORAGE_READ,
    },
    Role.OPERATOR.value: {
        Permission.EVENTS_INGEST,
        Permission.EVENTS_READ,
        Permission.QUARANTINE_READ,
    },
}


def check_permission(role: str, permission: Permission) -> bool:
    """Checks whether the given role holds the specified permission."""
    perms = ROLE_PERMISSIONS.get(role, set())
    return permission in perms
