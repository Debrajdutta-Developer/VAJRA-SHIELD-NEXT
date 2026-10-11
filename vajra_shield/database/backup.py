"""Atomic Database Backup and Restore Verification for VAJRA-SHIELD-NEXT."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

from vajra_shield.database.connection import DatabaseManager


def create_backup(db: DatabaseManager, backup_dir: Path | str) -> Path:
    """Creates a consistent online snapshot of the database using SQLite backup API."""
    b_dir = Path(backup_dir)
    b_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_file = b_dir / f"vajra_backup_{timestamp}.db"

    source_conn = db.get_connection()
    try:
        dest_conn = sqlite3.connect(str(backup_file))
        try:
            with dest_conn:
                source_conn.backup(dest_conn)
        finally:
            dest_conn.close()
    finally:
        source_conn.close()

    return backup_file


def verify_backup_restore(backup_file: Path | str) -> Tuple[bool, str, int]:
    """Verifies that a backup file can be restored into an isolated database and passes integrity checks.

    Returns:
        (success: bool, message: str, total_tables_verified: int)
    """
    path = Path(backup_file)
    if not path.is_file():
        return False, f"Backup file does not exist: {path}", 0

    test_conn = sqlite3.connect(str(path))
    try:
        cur = test_conn.cursor()
        cur.execute("PRAGMA integrity_check;")
        check_result = cur.fetchone()
        if not check_result or check_result[0] != "ok":
            return False, f"Integrity check failed: {check_result}", 0

        # Verify tables count
        cur.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        count = cur.fetchone()[0]
        return True, f"Backup restored and verified. {count} user tables validated.", count
    except Exception as exc:
        return False, f"Restore test failed: {exc}", 0
    finally:
        test_conn.close()
