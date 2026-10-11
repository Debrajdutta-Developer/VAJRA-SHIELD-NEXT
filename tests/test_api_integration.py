"""Full API and Integration Tests for VAJRA-SHIELD-NEXT HTTP Server."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path

from vajra_shield.api.handlers import VajraApp
from vajra_shield.api.server import VajraHTTPRequestHandler
from vajra_shield.config import VajraConfig
from vajra_shield.database.migrations import MigrationRunner
from vajra_shield.storage.provider import MockStorageProvider


class TestAPIIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.temp_dir.name) / "test_api.db"
        cls.config = VajraConfig(
            env="test",
            host="127.0.0.1",
            port=0,
            debug=True,
            secret_key="api-test-secret-key-32-chars-long!!",
            session_expiry_seconds=3600,
            storage_key="api-storage-key-secret-32-chars!!",
            storage_dir=Path(cls.temp_dir.name) / "storage",
            storage_max_file_bytes=1024 * 1024,
            database_path=cls.db_path,
            database_timeout_seconds=5,
            rate_limit_enabled=True,
            rate_limit_rpm=100,
            rate_limit_burst=20,
            auto_quarantine_enabled=True,
            quarantine_threshold=3,
            quarantine_duration_seconds=300,
            sliding_window_seconds=60,
        )

        cls.app = VajraApp(cls.config, storage_provider=MockStorageProvider())

        # Run migrations
        migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
        migrator = MigrationRunner(cls.app.db, migrations_dir)
        migrator.apply_pending_migrations()

        # Load rules
        rules_dir = Path(__file__).resolve().parent.parent / "rules"
        cls.app.rule_engine.load_rules_directory(rules_dir)

        # Create test users
        cls.test_pwd = "test-vector-mock-credential"
        cls.admin_user = cls.app.create_user("admin_user", cls.test_pwd, "admin")
        cls.analyst_user = cls.app.create_user("analyst_user", cls.test_pwd, "analyst")
        cls.operator_user = cls.app.create_user("operator_user", cls.test_pwd, "operator")

        # Start HTTP server on port 0 (OS picks ephemeral port)
        cls.server = HTTPServer(("127.0.0.1", 0), VajraHTTPRequestHandler)
        cls.server.app = cls.app  # type: ignore
        cls.port = cls.server.server_port
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp_dir.cleanup()

    def _request(self, method: str, path: str, data: dict | None = None, token: str | None = None) -> tuple[int, dict, dict]:
        url = f"{self.base_url}{path}"
        body_bytes = json.dumps(data).encode("utf-8") if data is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        try:
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                return resp.status, resp_data, dict(resp.headers)
        except urllib.error.HTTPError as err:
            try:
                err_data = json.loads(err.read().decode("utf-8"))
            except Exception:
                err_data = {"error": str(err)}
            return err.code, err_data, dict(err.headers)

    def test_health_check_and_security_headers(self):
        status, body, headers = self._request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "HEALTHY")
        # Verify defensive security headers
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", headers)

    def test_auth_login_and_logout(self):
        # 1. Login with bad password -> 401
        status, body, _ = self._request("POST", "/api/v1/auth/login", {"username": "admin_user", "password": "WrongPassword"})
        self.assertEqual(status, 401)

        # 2. Login with correct password -> 200, returns token
        status, body, _ = self._request("POST", "/api/v1/auth/login", {"username": "admin_user", "password": self.test_pwd})
        self.assertEqual(status, 200)
        token = body.get("token")
        self.assertIsNotNone(token)

        # 3. Logout -> 200
        status, body, _ = self._request("POST", "/api/v1/auth/logout", token=token)
        self.assertEqual(status, 200)

        # 4. Use revoked token -> 403
        status, body, _ = self._request("GET", "/api/v1/alerts", token=token)
        self.assertEqual(status, 403)

    def test_event_ingest_and_alert_generation(self):
        # Login as analyst
        _, login_body, _ = self._request("POST", "/api/v1/auth/login", {"username": "analyst_user", "password": self.test_pwd})
        token = login_body["token"]

        # Ingest SQL injection attack payload
        payload = {
            "event_type": "web_request",
            "source_ip": "198.51.100.77",
            "raw_data": "GET /api/v1/records?id=1' UNION SELECT credit_card FROM payments--",
            "action": "GET /api/v1/records",
            "severity": "CRITICAL",
        }
        status, body, _ = self._request("POST", "/api/v1/events/ingest", payload, token=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["ingested"], 1)
        self.assertGreaterEqual(body["alerts_triggered"], 1)

        # Query alerts
        status, alerts, _ = self._request("GET", "/api/v1/alerts", token=token)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(alerts), 1)

        # Triage alert
        alert_id = alerts[-1]["id"]
        status, triage_res, _ = self._request("POST", f"/api/v1/alerts/{alert_id}/triage", {"status": "RESOLVED"}, token=token)
        self.assertEqual(status, 200)

    def test_quarantine_management_rbac(self):
        # 1. Analyst cannot quarantine manually (Admin only)
        _, a_body, _ = self._request("POST", "/api/v1/auth/login", {"username": "analyst_user", "password": self.test_pwd})
        a_token = a_body["token"]
        status, _, _ = self._request("POST", "/api/v1/quarantine", {"ip": "198.51.100.99", "reason": "test"}, token=a_token)
        self.assertEqual(status, 403)

        # 2. Admin can quarantine
        _, adm_body, _ = self._request("POST", "/api/v1/auth/login", {"username": "admin_user", "password": self.test_pwd})
        adm_token = adm_body["token"]
        status, q_res, _ = self._request("POST", "/api/v1/quarantine", {"ip": "198.51.100.99", "reason": "Admin isolation"}, token=adm_token)
        self.assertEqual(status, 201)

        # 3. Query quarantine list
        status, q_list, _ = self._request("GET", "/api/v1/quarantine", token=adm_token)
        self.assertEqual(status, 200)
        self.assertTrue(any(item["ip_address"] == "198.51.100.99" for item in q_list))

        # 4. Release IP
        status, rel_res, _ = self._request("DELETE", "/api/v1/quarantine/198.51.100.99", token=adm_token)
        self.assertEqual(status, 200)

    def test_audit_verification_endpoint(self):
        _, adm_body, _ = self._request("POST", "/api/v1/auth/login", {"username": "admin_user", "password": self.test_pwd})
        adm_token = adm_body["token"]

        status, body, _ = self._request("GET", "/api/v1/audit/verify", token=adm_token)
        self.assertEqual(status, 200)
        self.assertTrue(body["chain_valid"])
        self.assertGreaterEqual(body["total_records"], 1)


if __name__ == "__main__":
    unittest.main()
