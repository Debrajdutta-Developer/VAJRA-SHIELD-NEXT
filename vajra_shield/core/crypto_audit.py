"""Cryptographically Chained Append-Only Audit Trail for VAJRA-SHIELD-NEXT.

Provides tamper-evident audit logging using SHA-256 hash chaining (Merkle-style chain).
Any alteration, insertion, or truncation of historical log records is mathematically detectable.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from vajra_shield.core.models import AuditRecord

GENESIS_HASH = "0" * 64


def compute_audit_hash(
    sequence_num: int,
    timestamp: str,
    actor: str,
    action: str,
    resource: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Computes deterministic SHA-256 hash for an audit record."""
    canonical = (
        f"{sequence_num}|{timestamp}|{actor}|{action}|{resource}|{details_json}|{prev_hash}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CryptoAuditTrail:
    """Manages append-only chained audit log records."""

    def __init__(self) -> None:
        self.records: List[AuditRecord] = []

    @property
    def tip_hash(self) -> str:
        """Returns the hash of the latest record in the chain, or genesis hash if empty."""
        return self.records[-1].entry_hash if self.records else GENESIS_HASH

    @property
    def next_sequence(self) -> int:
        return len(self.records) + 1

    def append(
        self,
        actor: str,
        action: str,
        resource: str,
        details: Dict[str, Any],
        timestamp: Optional[str] = None,
    ) -> AuditRecord:
        """Appends a new immutable, hash-linked audit record."""
        seq = self.next_sequence
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        details_str = json.dumps(details, sort_keys=True)
        prev = self.tip_hash

        entry_h = compute_audit_hash(
            sequence_num=seq,
            timestamp=ts,
            actor=actor,
            action=action,
            resource=resource,
            details_json=details_str,
            prev_hash=prev,
        )

        record = AuditRecord(
            sequence_num=seq,
            timestamp=ts,
            actor=actor,
            action=action,
            resource=resource,
            details_json=details_str,
            prev_hash=prev,
            entry_hash=entry_h,
        )
        self.records.append(record)
        return record

    @classmethod
    def verify_chain(cls, records: List[AuditRecord]) -> Tuple[bool, str, Optional[int]]:
        """Verifies the cryptographic integrity of a list of audit records.

        Returns:
            (is_valid: bool, message: str, invalid_sequence_num: Optional[int])
        """
        if not records:
            return True, "Audit chain is empty and valid.", None

        expected_prev = GENESIS_HASH

        for i, rec in enumerate(records):
            expected_seq = i + 1
            if rec.sequence_num != expected_seq:
                return (
                    False,
                    f"Sequence discrepancy: expected {expected_seq}, found {rec.sequence_num}",
                    rec.sequence_num,
                )

            if rec.prev_hash != expected_prev:
                return (
                    False,
                    f"Hash link broken at sequence {rec.sequence_num}: prev_hash does not match predecessor.",
                    rec.sequence_num,
                )

            recalculated = compute_audit_hash(
                sequence_num=rec.sequence_num,
                timestamp=rec.timestamp,
                actor=rec.actor,
                action=rec.action,
                resource=rec.resource,
                details_json=rec.details_json,
                prev_hash=rec.prev_hash,
            )

            if recalculated != rec.entry_hash:
                return (
                    False,
                    f"Tampered record detected at sequence {rec.sequence_num}: hash mismatch.",
                    rec.sequence_num,
                )

            expected_prev = rec.entry_hash

        return True, f"Verified {len(records)} audit records successfully. Zero tampering detected.", None
