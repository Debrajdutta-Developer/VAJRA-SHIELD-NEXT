"""Threat Defense Filter and Quarantine Guard for VAJRA-SHIELD-NEXT."""

from __future__ import annotations

from typing import Tuple

from vajra_shield.core.response_engine import ResponseEngine
from vajra_shield.security.rate_limiter import SlidingWindowRateLimiter


class ThreatDefenseGuard:
    """Pre-request security filter checking active quarantines and rate limits."""

    def __init__(
        self,
        response_engine: ResponseEngine,
        rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        self.response_engine = response_engine
        self.rate_limiter = rate_limiter

    def evaluate_client(self, client_ip: str, endpoint: str) -> Tuple[bool, int, str]:
        """Evaluates whether an incoming client connection is permitted.

        Returns:
            (allowed: bool, http_status_code: int, reason_message: str)
        """
        # 1. Active Quarantine Check
        if self.response_engine.is_quarantined(client_ip):
            rec = self.response_engine.quarantine_registry.get(client_ip)
            reason = rec.reason if rec else "Security policy quarantine"
            return False, 403, f"Access Forbidden: Host is quarantined. Reason: {reason}"

        # 2. Rate Limiting Check
        rate_key = f"{client_ip}:{endpoint}"
        allowed, retry_after = self.rate_limiter.is_allowed(rate_key)
        if not allowed:
            return (
                False,
                429,
                f"Rate Limit Exceeded. Retry after {retry_after} seconds.",
            )

        return True, 200, "OK"
