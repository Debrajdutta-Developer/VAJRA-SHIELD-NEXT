"""Unit Tests for Stateful Event Correlation Engine."""

from __future__ import annotations

import unittest
from pathlib import Path

from vajra_shield.core.correlation_engine import CorrelationEngine
from vajra_shield.core.models import SecurityEvent, Severity
from vajra_shield.core.rule_engine import RuleEngine


class TestCorrelationEngine(unittest.TestCase):
    def setUp(self):
        self.rule_engine = RuleEngine()
        rules_dir = Path(__file__).resolve().parent.parent / "rules"
        self.rule_engine.load_rules_directory(rules_dir)
        self.correlator = CorrelationEngine(self.rule_engine, alert_cooldown_seconds=60.0)

    def test_auth_brute_force_correlation(self):
        attacker_ip = "198.51.100.88"
        base_time = 1000.0

        # Feed 4 failed attempts (threshold is 5 in RULE-001)
        for i in range(4):
            evt = SecurityEvent(
                event_type="auth_login",
                raw_data=f"Failed login attempt {i+1} for user admin",
                action="login_failed",
                source_ip=attacker_ip,
                user_identity="admin",
            )
            alerts = self.correlator.process_event(evt, now=base_time + (i * 2))
            self.assertEqual(len(alerts), 0, f"Premature alert at attempt {i+1}")

        # 5th attempt triggers correlated brute-force alert
        fifth_evt = SecurityEvent(
            event_type="auth_login",
            raw_data="Failed login attempt 5 for user admin",
            action="login_failed",
            source_ip=attacker_ip,
            user_identity="admin",
        )
        alerts = self.correlator.process_event(fifth_evt, now=base_time + 10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE-001")
        self.assertEqual(alerts[0].severity, Severity.HIGH)
        self.assertEqual(alerts[0].event_count, 5)

    def test_expired_window_does_not_trigger(self):
        attacker_ip = "198.51.100.89"
        # Spread 5 events over 500 seconds (window is 60s)
        for i in range(5):
            evt = SecurityEvent(
                event_type="auth_login",
                raw_data="Slow failed login attempt",
                action="login_failed",
                source_ip=attacker_ip,
            )
            alerts = self.correlator.process_event(evt, now=1000.0 + (i * 120))  # 2 mins apart
            self.assertEqual(len(alerts), 0, "Alert should not trigger for slow attempts outside window.")

    def test_cooldown_deduplication(self):
        attacker_ip = "198.51.100.90"
        base_time = 2000.0

        # Trigger threshold with 5 events
        for i in range(5):
            evt = SecurityEvent(
                event_type="auth_login",
                raw_data="Failed login",
                action="login_failed",
                source_ip=attacker_ip,
            )
            alerts = self.correlator.process_event(evt, now=base_time + i)

        # 6th immediate event within cooldown window should NOT spam a new alert
        sixth_evt = SecurityEvent(
            event_type="auth_login",
            raw_data="Failed login immediately after",
            action="login_failed",
            source_ip=attacker_ip,
        )
        alerts_cooldown = self.correlator.process_event(sixth_evt, now=base_time + 10)
        self.assertEqual(len(alerts_cooldown), 0, "Cooldown should suppress duplicate alert flood.")


if __name__ == "__main__":
    unittest.main()
