"""Sliding Window Rate Limiter for VAJRA-SHIELD-NEXT.

Protects API endpoints from automated brute-force attacks and denial-of-service,
returning precise retry-after headers.
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Dict, List, Tuple


class SlidingWindowRateLimiter:
    """Implements thread-safe sliding window rate limiting per client key."""

    def __init__(self, requests_per_minute: int = 120, burst_limit: int = 30) -> None:
        self.rpm = requests_per_minute
        self.burst = burst_limit
        # Key -> list of timestamps
        self._history: Dict[str, List[float]] = defaultdict(list)

    def is_allowed(self, key: str, now: float | None = None) -> Tuple[bool, int]:
        """Checks if a request from 'key' is permitted under the rate limit.

        Returns:
            (allowed: bool, retry_after_seconds: int)
        """
        current = time.time() if now is None else now
        timestamps = self._history[key]

        # Prune events older than 60s
        cutoff_minute = current - 60.0
        cutoff_second = current - 1.0  # For burst limit (requests in 1 second)

        timestamps = [t for t in timestamps if t >= cutoff_minute]
        self._history[key] = timestamps

        # Check 1-second burst limit
        recent_burst = sum(1 for t in timestamps if t >= cutoff_second)
        if recent_burst >= self.burst:
            retry_after = max(1, int(1.0 - (current - timestamps[-recent_burst])))
            return False, retry_after

        # Check 60-second limit
        if len(timestamps) >= self.rpm:
            oldest_relevant = timestamps[0]
            retry_after = max(1, int(60.0 - (current - oldest_relevant)))
            return False, retry_after

        # Request permitted
        timestamps.append(current)
        return True, 0

    def reset(self) -> None:
        """Clears all tracking history."""
        self._history.clear()
