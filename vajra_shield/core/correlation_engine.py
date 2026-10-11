"""Stateful Correlation Engine for VAJRA-SHIELD-NEXT.

Maintains sliding time-windows, aggregates multi-event sequences,
detects brute-force bursts and port scanning, and deduplicates alerts.
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from vajra_shield.core.models import Alert, DetectionRule, SecurityEvent
from vajra_shield.core.rule_engine import RuleEngine


class CorrelationEngine:
    """Tracks stateful event windows and correlates events across entities."""

    def __init__(self, rule_engine: RuleEngine, alert_cooldown_seconds: float = 60.0) -> None:
        self.rule_engine = rule_engine
        self.cooldown_seconds = alert_cooldown_seconds
        # Mapping: (rule_id, entity_key) -> list of timestamp floats
        self._windows: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        # Mapping: (rule_id, entity_key) -> last_alert_time float
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

    def process_event(self, event: SecurityEvent, now: Optional[float] = None) -> List[Alert]:
        """Correlates an event against stateful rules and returns any triggered alerts."""
        current_time = time.time() if now is None else now
        triggered_alerts: List[Alert] = []

        for rule in self.rule_engine.rules.values():
            if not rule.enabled:
                continue

            cond = rule.conditions
            threshold = cond.get("threshold", 1)
            # Only process stateful rules here (threshold > 1)
            if threshold <= 1:
                continue

            if rule.event_type and rule.event_type != event.event_type:
                continue

            if "action" in cond and cond["action"] != event.action:
                continue

            window_seconds = float(cond.get("window_seconds", 60))

            # Determine grouping entity (source_ip, user_identity, or global)
            entity = event.source_ip or event.user_identity or "global"
            window_key = (rule.id, entity)

            # Record event timestamp
            timestamps = self._windows[window_key]
            timestamps.append(current_time)

            # Prune events older than window
            cutoff = current_time - window_seconds
            timestamps = [t for t in timestamps if t >= cutoff]
            self._windows[window_key] = timestamps

            # Check threshold
            if len(timestamps) >= threshold:
                # Check cooldown to prevent alert flood
                last_alert = self._last_alert_time.get(window_key, 0.0)
                if current_time - last_alert >= self.cooldown_seconds:
                    self._last_alert_time[window_key] = current_time
                    alert = Alert(
                        rule_id=rule.id,
                        title=f"{rule.name} (Correlated: {len(timestamps)} events in {int(window_seconds)}s)",
                        severity=rule.severity,
                        source_ip=event.source_ip,
                        target_user=event.user_identity,
                        mitre_technique=rule.mitre_technique,
                        event_count=len(timestamps),
                    )
                    triggered_alerts.append(alert)

        return triggered_alerts

    def clear_state(self) -> None:
        """Clears all in-memory correlation windows."""
        self._windows.clear()
        self._last_alert_time.clear()
