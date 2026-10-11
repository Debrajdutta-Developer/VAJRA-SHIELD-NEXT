"""Unit Tests for Automated Incident Mitigation and Quarantine Engine."""

from __future__ import annotations

import unittest

from vajra_shield.core.models import Alert, Severity
from vajra_shield.core.response_engine import ResponseEngine


class TestResponseQuarantine(unittest.TestCase):
    def setUp(self):
        self.response = ResponseEngine(default_quarantine_ttl_seconds=300)

    def test_quarantine_individual_ip(self):
        ip = "198.51.100.55"
        rec = self.response.quarantine_ip(ip, reason="Brute force activity detected", duration_seconds=600)
        self.assertEqual(rec.ip_address, ip)
        self.assertTrue(self.response.is_quarantined(ip))
        self.assertFalse(self.response.is_quarantined("198.51.100.56"))

    def test_quarantine_cidr_subnet(self):
        subnet = "192.0.2.0/24"
        self.response.quarantine_ip(subnet, reason="Subnet scan activity")
        self.assertTrue(self.response.is_quarantined("192.0.2.1"))
        self.assertTrue(self.response.is_quarantined("192.0.2.254"))
        self.assertFalse(self.response.is_quarantined("192.0.3.1"))

    def test_manual_release(self):
        ip = "203.0.113.88"
        self.response.quarantine_ip(ip, reason="Test block")
        self.assertTrue(self.response.is_quarantined(ip))
        released = self.response.release_ip(ip)
        self.assertTrue(released)
        self.assertFalse(self.response.is_quarantined(ip))

    def test_critical_alert_triggers_incident_and_quarantine(self):
        alert = Alert(
            rule_id="RULE-002",
            title="Critical SQL Injection Attempt",
            severity=Severity.CRITICAL,
            source_ip="203.0.113.99",
        )
        incident = self.response.handle_alert(alert)
        self.assertIsNotNone(incident)
        self.assertEqual(incident.severity, Severity.CRITICAL)
        self.assertTrue(self.response.is_quarantined("203.0.113.99"))
        self.assertGreater(len(self.response.dispatched_webhooks), 0)


if __name__ == "__main__":
    unittest.main()
