"""Detection Rule Engine for VAJRA-SHIELD-NEXT.

Loads declarative detection rules (JSON/YAML), matches security events
against signatures, attack patterns, and MITRE ATT&CK techniques, and generates Alerts.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from vajra_shield.core.models import Alert, DetectionRule, SecurityEvent

logger = logging.getLogger("vajra.rule_engine")


class RuleEngine:
    """Evaluates SecurityEvents against loaded detection rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, DetectionRule] = {}
        self._compiled_regexes: Dict[str, re.Pattern] = {}

    def load_rule_file(self, filepath: Path | str) -> DetectionRule:
        path = Path(filepath)
        content = path.read_text(encoding="utf-8")
        data: Dict[str, Any]
        if path.suffix in (".yaml", ".yml"):
            try:
                import yaml
                data = yaml.safe_load(content)
            except Exception as e:
                raise ValueError(f"YAML parsing error in {path}: {e}") from e
        else:
            data = json.loads(content)

        rule = DetectionRule.from_dict(data)
        self.add_rule(rule)
        return rule

    def load_rules_directory(self, dir_path: Path | str) -> int:
        p = Path(dir_path)
        if not p.is_dir():
            return 0
        count = 0
        for f in p.glob("*.*"):
            if f.suffix in (".json", ".yaml", ".yml"):
                try:
                    self.load_rule_file(f)
                    count += 1
                except Exception as exc:
                    logger.warning("Failed to load rule %s: %s", f, exc)
        return count

    def add_rule(self, rule: DetectionRule) -> None:
        self.rules[rule.id] = rule
        # Precompile regex if specified in rule conditions
        regex_str = rule.conditions.get("payload_regex")
        if regex_str:
            try:
                self._compiled_regexes[rule.id] = re.compile(regex_str)
            except re.error as err:
                logger.error("Invalid regex in rule %s: %s", rule.id, err)

    def evaluate_stateless(self, event: SecurityEvent) -> List[Alert]:
        """Evaluates single-event stateless signatures (e.g. SQLi, XSS, Path Traversal, RBAC denial)."""
        alerts: List[Alert] = []

        for rule in self.rules.values():
            if not rule.enabled:
                continue

            # Must match event_type if specified
            if rule.event_type and rule.event_type != event.event_type:
                continue

            cond = rule.conditions

            # If rule has a threshold > 1, it is a stateful correlation rule, skip in stateless pass
            if cond.get("threshold", 1) > 1:
                continue

            # Check action match
            if "action" in cond and cond["action"] != event.action:
                continue

            # Check required role match (for RBAC access events)
            if "required_role" in cond:
                event_req_role = event.payload.get("required_role")
                if event_req_role != cond["required_role"]:
                    continue

            # Check regex against raw_data and payload
            if rule.id in self._compiled_regexes:
                pattern = self._compiled_regexes[rule.id]
                match_text = event.raw_data
                if event.action:
                    match_text += " " + event.action
                if "uri" in event.payload:
                    match_text += " " + str(event.payload["uri"])

                if not pattern.search(match_text):
                    continue

            # All stateless conditions passed: Trigger Alert
            alerts.append(
                Alert(
                    rule_id=rule.id,
                    title=rule.name,
                    severity=rule.severity,
                    source_ip=event.source_ip,
                    target_user=event.user_identity,
                    mitre_technique=rule.mitre_technique,
                    event_count=1,
                )
            )

        return alerts
