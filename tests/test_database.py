"""Unit and Integration Tests for Database, Migrations, and Backup/Restore."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from vajra_shield.database.backup import create_backup, verify_backup_restore
from vajra_shield.database.connection import DatabaseManager
from vajra_shield.database.migrations import MigrationRunner


class TestDatabaseAndMigrations(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_vajra.db"
        self.db = DatabaseManager(self.db_path)
        self.migrations_dir = Path(__file__).resolve().parent.parent / "migrations"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_integrity_check(self):
        self.assertTrue(self.db.check_integrity())

    def test_apply_migrations(self):
        runner = MigrationRunner(self.db, self.migrations_dir)
        applied = runner.apply_pending_migrations()
        self.assertEqual(len(applied), 3)
        self.assertIn("001_initial_schema", applied)
        self.assertIn("002_alerts_and_incidents", applied)
        self.assertIn("003_storage_and_quarantine", applied)

        # Applying again should yield no new migrations
        second_run = runner.apply_pending_migrations()
        self.assertEqual(len(second_run), 0)

        # Verify tables created
        tables = [
            r["name"]
            for r in self.db.fetch_all(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
            )
        ]
        self.assertIn("_schema_migrations", tables)
        self.assertIn("users", tables)
        self.assertIn("security_events", tables)
        self.assertIn("audit_log", tables)
        self.assertIn("alerts", tables)
        self.assertIn("incidents", tables)
        self.assertIn("quarantined_ips", tables)
        self.assertIn("storage_objects", tables)

    def test_transaction_rollback_on_error(self):
        runner = MigrationRunner(self.db, self.migrations_dir)
        runner.apply_pending_migrations()

        # Insert initial user
        self.db.execute(
            "INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, ?, ?);",
            ("u1", "alice", "hash", "salt", "analyst", "2026-10-11T00:00:00Z", 1),
        )

        # Attempt atomic batch with failing statement
        with self.assertRaises(Exception):
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, ?, ?);",
                    ("u2", "bob", "hash", "salt", "analyst", "2026-10-11T00:00:00Z", 1),
                )
                # Violate foreign key or check constraint
                conn.execute(
                    "INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, ?, ?);",
                    ("u3", "mallory", "hash", "salt", "INVALID_ROLE", "2026-10-11T00:00:00Z", 1),
                )

        # Verify bob was rolled back and not persisted
        bob = self.db.fetch_one("SELECT id FROM users WHERE username = 'bob';")
        self.assertIsNone(bob)

    def test_parameterized_query_prevents_sqli(self):
        runner = MigrationRunner(self.db, self.migrations_dir)
        runner.apply_pending_migrations()

        # Insert user
        self.db.execute(
            "INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, ?, ?);",
            ("u1", "realuser", "hash", "salt", "analyst", "2026-10-11T00:00:00Z", 1),
        )

        malicious_input = "realuser' OR '1'='1"
        row = self.db.fetch_one("SELECT id FROM users WHERE username = ?;", (malicious_input,))
        self.assertIsNone(row, "SQL injection payload should not match legitimate rows")

    def test_backup_and_restore_verification(self):
        runner = MigrationRunner(self.db, self.migrations_dir)
        runner.apply_pending_migrations()

        # Add records
        self.db.execute(
            "INSERT INTO users (id, username, password_hash, salt, role, created_at, is_active) VALUES (?, ?, ?, ?, ?, ?, ?);",
            ("u1", "testadmin", "hash", "salt", "admin", "2026-10-11T00:00:00Z", 1),
        )

        # Create backup
        backup_dir = Path(self.temp_dir.name) / "backups"
        backup_file = create_backup(self.db, backup_dir)
        self.assertTrue(backup_file.is_file())

        # Verify restore
        ok, msg, table_count = verify_backup_restore(backup_file)
        self.assertTrue(ok, f"Backup restore verification failed: {msg}")
        self.assertGreaterEqual(table_count, 8)


if __name__ == "__main__":
    unittest.main()
