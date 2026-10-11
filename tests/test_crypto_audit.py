"""Unit Tests for Cryptographic Chained Audit Trail and Tamper Detection."""

from __future__ import annotations

import unittest

from vajra_shield.core.crypto_audit import CryptoAuditTrail, GENESIS_HASH


class TestCryptoAudit(unittest.TestCase):
    def setUp(self):
        self.audit = CryptoAuditTrail()

    def test_empty_chain_is_valid(self):
        valid, msg, bad_seq = self.audit.verify_chain(self.audit.records)
        self.assertTrue(valid)
        self.assertIsNone(bad_seq)

    def test_sequential_records_hash_chain(self):
        r1 = self.audit.append("admin", "LOGIN", "system", {"ip": "127.0.0.1"})
        self.assertEqual(r1.sequence_num, 1)
        self.assertEqual(r1.prev_hash, GENESIS_HASH)

        r2 = self.audit.append("admin", "CREATE_RULE", "rule:RULE-001", {"name": "Test"})
        self.assertEqual(r2.sequence_num, 2)
        self.assertEqual(r2.prev_hash, r1.entry_hash)

        r3 = self.audit.append("analyst", "TRIAGE_ALERT", "alert:ALT-1", {"status": "RESOLVED"})
        self.assertEqual(r3.sequence_num, 3)
        self.assertEqual(r3.prev_hash, r2.entry_hash)

        valid, msg, bad_seq = self.audit.verify_chain(self.audit.records)
        self.assertTrue(valid, f"Chain failed validation: {msg}")
        self.assertIsNone(bad_seq)

    def test_tamper_detection_in_record_details(self):
        # Create 5 records
        for i in range(1, 6):
            self.audit.append(f"user{i}", "ACTION", f"res:{i}", {"val": i})

        # Tamper record 3 details
        original = self.audit.records[2]
        self.audit.records[2] = original.__class__(
            sequence_num=original.sequence_num,
            timestamp=original.timestamp,
            actor="attacker_modifying_record",
            action=original.action,
            resource=original.resource,
            details_json=original.details_json,
            prev_hash=original.prev_hash,
            entry_hash=original.entry_hash,
        )

        valid, msg, bad_seq = self.audit.verify_chain(self.audit.records)
        self.assertFalse(valid)
        self.assertEqual(bad_seq, 3)
        self.assertIn("Tampered record detected at sequence 3", msg)

    def test_sequence_truncation_or_insertion_detection(self):
        # Create 3 records
        for i in range(1, 4):
            self.audit.append("user", "ACTION", f"res:{i}", {"val": i})

        # Remove record 2
        del self.audit.records[1]

        valid, msg, bad_seq = self.audit.verify_chain(self.audit.records)
        self.assertFalse(valid)
        self.assertEqual(bad_seq, 3)  # sequence mismatch (expected 2, got 3)


if __name__ == "__main__":
    unittest.main()
