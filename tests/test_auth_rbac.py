"""Unit Tests for Authentication and RBAC."""

from __future__ import annotations

import time
import unittest

from vajra_shield.auth.password import hash_password, verify_password
from vajra_shield.auth.rbac import Permission, Role, check_permission
from vajra_shield.auth.sessions import SessionManager


class TestPasswordAuth(unittest.TestCase):
    def test_hash_and_verify_success(self):
        sample_secret = "test-vector-auth-string-123"
        pw_hash, salt = hash_password(sample_secret)
        self.assertIsNotNone(pw_hash)
        self.assertIsNotNone(salt)
        self.assertEqual(len(salt), 64)  # 32 bytes hex
        self.assertTrue(verify_password(sample_secret, pw_hash, salt))

    def test_verify_wrong_password_fails(self):
        pw_hash, salt = hash_password("test-vector-valid")
        self.assertFalse(verify_password("test-vector-invalid", pw_hash, salt))

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            hash_password("")
        self.assertFalse(verify_password("", "hash", "salt"))

    def test_unique_salts_produce_different_hashes(self):
        sample_val = "test-vector-same"
        h1, s1 = hash_password(sample_val)
        h2, s2 = hash_password(sample_val)
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(h1, h2)


class TestSessionManager(unittest.TestCase):
    def setUp(self):
        self.secret = "test-secret-key-for-sessions-32-chars-long!"
        self.sm = SessionManager(self.secret, default_ttl_seconds=10)

    def test_create_and_verify_token(self):
        token = self.sm.create_token(user_id="u123", username="alice", role="analyst")
        self.assertIn(".", token)
        payload = self.sm.verify_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "u123")
        self.assertEqual(payload["username"], "alice")
        self.assertEqual(payload["role"], "analyst")

    def test_tampered_token_rejected(self):
        token = self.sm.create_token(user_id="u123", username="alice", role="analyst")
        parts = token.split(".")
        # Tamper payload
        tampered = parts[0][:-2] + "AA." + parts[1]
        self.assertIsNone(self.sm.verify_token(tampered))

    def test_expired_token_rejected(self):
        token = self.sm.create_token(user_id="u123", username="alice", role="analyst", ttl_seconds=-5)
        self.assertIsNone(self.sm.verify_token(token))

    def test_revoked_token_rejected(self):
        token = self.sm.create_token(user_id="u123", username="alice", role="analyst")
        self.assertIsNotNone(self.sm.verify_token(token))
        revoked = self.sm.revoke_token(token)
        self.assertTrue(revoked)
        self.assertIsNone(self.sm.verify_token(token))


class TestRBACPermissions(unittest.TestCase):
    def test_admin_has_all_permissions(self):
        for perm in Permission:
            self.assertTrue(check_permission(Role.ADMIN.value, perm), f"Admin missing {perm}")

    def test_analyst_permissions_matrix(self):
        self.assertTrue(check_permission(Role.ANALYST.value, Permission.ALERTS_READ))
        self.assertTrue(check_permission(Role.ANALYST.value, Permission.ALERTS_WRITE))
        self.assertTrue(check_permission(Role.ANALYST.value, Permission.EVENTS_INGEST))
        # Negative tests: Analyst must NOT have admin capabilities
        self.assertFalse(check_permission(Role.ANALYST.value, Permission.QUARANTINE_MANAGE))
        self.assertFalse(check_permission(Role.ANALYST.value, Permission.RULES_MANAGE))
        self.assertFalse(check_permission(Role.ANALYST.value, Permission.CONFIG_READ))

    def test_auditor_permissions_matrix(self):
        self.assertTrue(check_permission(Role.AUDITOR.value, Permission.AUDIT_READ))
        self.assertTrue(check_permission(Role.AUDITOR.value, Permission.AUDIT_VERIFY))
        # Auditor is read-only
        self.assertFalse(check_permission(Role.AUDITOR.value, Permission.ALERTS_WRITE))
        self.assertFalse(check_permission(Role.AUDITOR.value, Permission.STORAGE_UPLOAD))

    def test_operator_permissions_matrix(self):
        self.assertTrue(check_permission(Role.OPERATOR.value, Permission.EVENTS_INGEST))
        self.assertFalse(check_permission(Role.OPERATOR.value, Permission.AUDIT_VERIFY))
        self.assertFalse(check_permission(Role.OPERATOR.value, Permission.RULES_MANAGE))


if __name__ == "__main__":
    unittest.main()
