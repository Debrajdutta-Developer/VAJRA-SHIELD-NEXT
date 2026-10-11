"""Schema Migration Runner for VAJRA-SHIELD-NEXT.

Applies, tracks, and verifies versioned SQL schema migrations.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

from vajra_shield.database.connection import DatabaseManager

logger = logging.getLogger("vajra.migrations")


class MigrationRunner:
    """Manages versioned schema migration execution."""

    def __init__(self, db: DatabaseManager, migrations_dir: Path | str) -> None:
        self.db = db
        self.migrations_dir = Path(migrations_dir)

    def init_migration_table(self) -> None:
        """Ensures the _schema_migrations tracking table exists."""
        with self.db.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS _schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL,
                    description TEXT NOT NULL
                );
                """
            )

    def get_applied_versions(self) -> List[str]:
        """Returns ordered list of applied migration versions."""
        self.init_migration_table()
        rows = self.db.fetch_all("SELECT version FROM _schema_migrations ORDER BY version ASC;")
        return [r["version"] for r in rows]

    def get_available_migrations(self) -> List[Tuple[str, Path]]:
        """Returns sorted list of available (version, filepath) tuples."""
        if not self.migrations_dir.is_dir():
            return []
        files = sorted(self.migrations_dir.glob("*.sql"))
        return [(f.stem, f) for f in files]

    def apply_pending_migrations(self) -> List[str]:
        """Executes all pending migrations within individual transactions."""
        self.init_migration_table()
        applied = set(self.get_applied_versions())
        available = self.get_available_migrations()
        newly_applied: List[str] = []

        for version, path in available:
            if version in applied:
                continue

            sql_content = path.read_text(encoding="utf-8")
            logger.info("Applying migration %s...", version)

            with self.db.transaction() as conn:
                # Execute migration script
                conn.executescript(sql_content)
                # Record migration version
                conn.execute(
                    """
                    INSERT INTO _schema_migrations (version, applied_at, description)
                    VALUES (?, ?, ?);
                    """,
                    (
                        version,
                        datetime.now(timezone.utc).isoformat(),
                        f"Migration file: {path.name}",
                    ),
                )
            newly_applied.append(version)
            logger.info("Migration %s applied successfully.", version)

        return newly_applied
