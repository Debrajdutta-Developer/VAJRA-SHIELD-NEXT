"""Unit Tests for Sliding Window Rate Limiter."""

from __future__ import annotations

import unittest

from vajra_shield.security.rate_limiter import SlidingWindowRateLimiter


class TestRateLimiter(unittest.TestCase):
    def test_normal_rate_allowed(self):
        limiter = SlidingWindowRateLimiter(requests_per_minute=10, burst_limit=5)
        for i in range(5):
            allowed, retry_after = limiter.is_allowed("client-1", now=100.0 + (i * 0.5))
            self.assertTrue(allowed)
            self.assertEqual(retry_after, 0)

    def test_burst_limit_exceeded(self):
        limiter = SlidingWindowRateLimiter(requests_per_minute=60, burst_limit=3)
        # 3 requests in same second
        now = 100.0
        self.assertTrue(limiter.is_allowed("client-2", now=now)[0])
        self.assertTrue(limiter.is_allowed("client-2", now=now + 0.1)[0])
        self.assertTrue(limiter.is_allowed("client-2", now=now + 0.2)[0])
        # 4th request in same second should trigger burst block
        allowed, retry_after = limiter.is_allowed("client-2", now=now + 0.3)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_minute_rate_limit_exceeded(self):
        limiter = SlidingWindowRateLimiter(requests_per_minute=4, burst_limit=10)
        now = 200.0
        for i in range(4):
            self.assertTrue(limiter.is_allowed("client-3", now=now + (i * 2))[0])

        # 5th request within 60s
        allowed, retry_after = limiter.is_allowed("client-3", now=now + 10)
        self.assertFalse(allowed)
        self.assertGreater(retry_after, 0)


if __name__ == "__main__":
    unittest.main()
