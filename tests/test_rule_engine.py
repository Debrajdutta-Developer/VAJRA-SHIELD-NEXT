"""Unit Tests for Detection Rule Engine."""

from __future__ import annotations

import unittest
from pathlib import Path

from vajra_shield.core.models import SecurityEvent, Severity
from vajra_shield.core.rule_engine import RuleEngine


class TestRuleEngine(unittest.TestCase):
    def setUp(self):
        self.engine = RuleEngine()
        rules_dir = Path(__file__).resolve().parent.parent / "rules"
        loaded = self.engine.load_rules_directory(rules_dir)
        self.assertGreater(loaded, 0, "No detection rules found to load.")

    def test_sql_injection_detection(self):
        event = SecurityEvent(
            event_type="web_request",
            raw_data="GET /items?category=1' UNION SELECT username,password FROM users--",
            action="GET /items",
            source_ip="198.51.100.11",
        )
        alerts = self.engine.evaluate_stateless(event)
        self.assertTrue(any(a.rule_id == "RULE-002" for a in alerts))
        sqli_alert = next(a for a in alerts if a.rule_id == "RULE-002")
        self.assertEqual(sqli_alert.severity, Severity.CRITICAL)
        self.assertEqual(sqli_alert.mitre_technique, "T1190")

    def test_xss_detection(self):
        event = SecurityEvent(
            event_type="web_request",
            raw_data='POST /comment body=<script>alert("XSS")</script>',
            action="POST /comment",
            source_ip="198.51.100.12",
        )
        alerts = self.engine.evaluate_stateless(event)
        self.assertTrue(any(a.rule_id == "RULE-003" for a in alerts))

    def test_path_traversal_detection(self):
        event = SecurityEvent(
            event_type="web_request",
            raw_data="GET /view?file=../../../../etc/passwd",
            action="GET /view",
            source_ip="198.51.100.13",
        )
        alerts = self.engine.evaluate_stateless(event)
        self.assertTrue(any(a.rule_id == "RULE-004" for a in alerts))
        pt_alert = next(a for a in alerts if a.rule_id == "RULE-004")
        self.assertEqual(pt_alert.mitre_technique, "T1083")

    def test_privilege_escalation_detection(self):
        event = SecurityEvent(
            event_type="rbac_access",
            raw_data="Denied access to admin/quarantine",
            action="permission_denied",
            user_identity="mallory",
            payload={"required_role": "admin"},
        )
        alerts = self.engine.evaluate_stateless(event)
        self.assertTrue(any(a.rule_id == "RULE-006" for a in alerts))
        esc_alert = next(a for a in alerts if a.rule_id == "RULE-006")
        self.assertEqual(esc_alert.severity, Severity.CRITICAL)

    def test_benign_event_does_not_trigger_alert(self):
        event = SecurityEvent(
            event_type="web_request",
            raw_data="GET /static/css/dashboard.css HTTP/1.1",
            action="GET /static/css/dashboard.css",
            source_ip="198.51.100.1",
        )
        alerts = self.engine.evaluate_stateless(event)
        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
