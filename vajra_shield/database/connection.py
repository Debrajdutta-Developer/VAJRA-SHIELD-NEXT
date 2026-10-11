"""Database Connection Manager and Parameterized Execution for VAJRA-SHIELD-NEXT.

Provides SQLite connection pooling, WAL mode, foreign key enforcement,
busy timeout handling, and strict parameterized query execution.
"""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path
from typing import Any, Generator, Iterable, List, Optional, Tuple


class DatabaseManager:
    """Manages SQLite database connections with security PRAGMAs and transactions."""

    def __init__(self, db_path: Path | str, timeout: float = 15.0) -> None:
        self.db_path = Path(db_path)
        self.timeout = timeout
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def get_connection(self) -> sqlite3.Connection:
        """Returns a configured SQLite connection with foreign keys and WAL mode."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self.timeout,
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if str(self.db_path) != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @contextlib.contextmanager
    def transaction(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager providing an atomic database transaction with automatic rollback on error."""
        conn = self.get_connection()
        try:
            conn.execute("BEGIN;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def execute(self, query: str, params: Iterable[Any] = ()) -> int:
        """Executes a parameterized write query and returns affected rows."""
        with self.transaction() as conn:
            cursor = conn.execute(query, tuple(params))
            return cursor.rowcount

    def fetch_all(self, query: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
        """Executes a parameterized read query and returns all matching rows."""
        conn = self.get_connection()
        try:
            cursor = conn.execute(query, tuple(params))
            return cursor.fetchall()
        finally:
            conn.close()

    def fetch_one(self, query: str, params: Iterable[Any] = ()) -> Optional[sqlite3.Row]:
        """Executes a parameterized read query and returns the first row or None."""
        conn = self.get_connection()
        try:
            cursor = conn.execute(query, tuple(params))
            return cursor.fetchone()
        finally:
            conn.close()

    def check_integrity(self) -> bool:
        """Runs SQLite integrity_check."""
        row = self.fetch_one("PRAGMA integrity_check;")
        return row is not None and row[0] == "ok"
