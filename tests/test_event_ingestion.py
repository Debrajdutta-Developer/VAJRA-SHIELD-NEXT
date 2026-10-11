"""Unit Tests for Multi-Format Security Event Ingestion."""

from __future__ import annotations

import unittest

from vajra_shield.core.event_ingestion import EventIngestionPipeline, IngestionError
from vajra_shield.core.models import Severity


class TestEventIngestion(unittest.TestCase):
    def test_ingest_json_valid(self):
        raw_json = '{"event_type": "auth_login", "source_ip": "192.0.2.1", "user": "admin", "action": "login_failed", "severity": "HIGH"}'
        event = EventIngestionPipeline.ingest(raw_json)
        self.assertEqual(event.event_type, "auth_login")
        self.assertEqual(event.source_ip, "192.0.2.1")
        self.assertEqual(event.user_identity, "admin")
        self.assertEqual(event.action, "login_failed")
        self.assertEqual(event.severity, Severity.HIGH)

    def test_ingest_json_malformed_raises_error(self):
        with self.assertRaises(IngestionError):
            EventIngestionPipeline.parse_json('{"invalid_json": ')

    def test_ingest_syslog_rfc5424(self):
        raw_syslog = "<34>1 2026-10-11T12:00:00Z auth-gw sshd 1234 ID47 - Failed password for invalid user root"
        event = EventIngestionPipeline.ingest(raw_syslog)
        self.assertEqual(event.source_ip, "auth-gw")
        self.assertEqual(event.event_type, "syslog_sshd")
        self.assertIn("rfc5424", event.tags)

    def test_ingest_syslog_rfc3164(self):
        raw_syslog = "<13>Oct 11 12:00:00 firebox kernel: DROP IN=eth0 OUT= MAC=00:01:02 SRC=198.51.100.5 DST=203.0.113.1"
        event = EventIngestionPipeline.ingest(raw_syslog)
        self.assertEqual(event.source_ip, "firebox")
        self.assertIn("syslog", event.tags)

    def test_ingest_cef(self):
        raw_cef = "CEF:0|CyberArmor|NextGenWAF|1.0|1001|SQL Injection Blocked|8|src=198.51.100.23 dst=203.0.113.10 suser=attacker"
        event = EventIngestionPipeline.ingest(raw_cef)
        self.assertEqual(event.event_type, "cef_event")
        self.assertEqual(event.severity, Severity.CRITICAL)
        self.assertEqual(event.source_ip, "198.51.100.23")
        self.assertEqual(event.dest_ip, "203.0.113.10")
        self.assertEqual(event.user_identity, "attacker")

    def test_ingest_combined_web_log(self):
        raw_log = '198.51.100.99 - alice [11/Oct/2026:12:00:00 +0000] "GET /admin/dashboard HTTP/1.1" 200 4521 "https://example.com" "Mozilla/5.0"'
        event = EventIngestionPipeline.ingest(raw_log)
        self.assertEqual(event.event_type, "web_request")
        self.assertEqual(event.source_ip, "198.51.100.99")
        self.assertEqual(event.user_identity, "alice")
        self.assertEqual(event.payload["method"], "GET")
        self.assertEqual(event.payload["status"], 200)

    def test_empty_payload_rejected(self):
        with self.assertRaises(IngestionError):
            EventIngestionPipeline.ingest("   ")


if __name__ == "__main__":
    unittest.main()
