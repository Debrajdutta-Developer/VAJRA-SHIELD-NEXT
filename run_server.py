#!/usr/bin/env python3
"""VAJRA-SHIELD-NEXT — Server Entry Point and CLI Orchestrator."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from http.server import HTTPServer
from pathlib import Path

from vajra_shield.api.handlers import VajraApp
from vajra_shield.api.server import VajraHTTPRequestHandler
from vajra_shield.config import VajraConfig
from vajra_shield.database.migrations import MigrationRunner

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("vajra.cli")


def main() -> int:
    parser = argparse.ArgumentParser(description="VAJRA-SHIELD-NEXT Cybersecurity Platform")
    parser.add_argument("--host", default=None, help="Host address to bind")
    parser.add_argument("--port", type=int, default=None, help="Port to listen on")
    parser.add_argument("--env-file", default=None, help="Path to .env configuration file")
    parser.add_argument("--init-db", action="store_true", help="Apply pending database migrations and exit")
    parser.add_argument("--create-admin", action="store_true", help="Bootstrap admin account")
    parser.add_argument("--username", default="secadmin", help="Admin username")
    parser.add_argument("--password", default=None, help="Admin password (generated securely if omitted)")

    args = parser.parse_args()
    config = VajraConfig.from_env(env_file=args.env_file)

    # 1. Database Migrations
    migrations_dir = Path(__file__).parent / "migrations"
    app = VajraApp(config)
    migrator = MigrationRunner(app.db, migrations_dir)
    applied = migrator.apply_pending_migrations()
    if applied:
        logger.info("Applied migrations: %s", applied)

    # 2. Load Detection Rules
    rules_dir = Path(__file__).parent / "rules"
    rules_loaded = app.rule_engine.load_rules_directory(rules_dir)
    logger.info("Loaded %d detection rules from %s", rules_loaded, rules_dir)

    # 3. Create initial admin if requested
    if args.create_admin:
        import secrets
        admin_pass = args.password or secrets.token_urlsafe(16)
        try:
            app.create_user(args.username, admin_pass, "admin")
            logger.info("Created admin user '%s' with password: %s", args.username, admin_pass)
        except Exception as e:
            logger.warning("User creation note: %s", e)
        if args.init_db:
            return 0

    if args.init_db:
        logger.info("Database initialized successfully.")
        return 0

    # 4. Launch HTTP Server
    host = args.host or config.host
    port = args.port or config.port

    server = HTTPServer((host, port), VajraHTTPRequestHandler)
    server.app = app  # type: ignore

    def handle_sig(sig, frame):
        logger.info("Shutting down VAJRA-SHIELD server...")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    logger.info("=======================================================")
    logger.info("VAJRA-SHIELD-NEXT SOC Engine started on http://%s:%d", host, port)
    logger.info("Environment: %s", config.env)
    logger.info("=======================================================")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
