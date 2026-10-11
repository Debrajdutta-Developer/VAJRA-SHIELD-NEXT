#!/usr/bin/env python3
"""VAJRA-SHIELD-NEXT — Unified Test Runner and Audit Execution Harness."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


def run_all_tests() -> bool:
    print("=" * 70)
    print("VAJRA-SHIELD-NEXT — Automated Test Suite Execution")
    print("=" * 70)

    loader = unittest.TestLoader()
    start_dir = Path(__file__).resolve().parent / "tests"
    suite = loader.discover(str(start_dir), pattern="test_*.py")

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\n" + "=" * 70)
    print(f"Tests Run: {result.testsRun}")
    print(f"Errors:    {len(result.errors)}")
    print(f"Failures:  {len(result.failures)}")
    print(f"Skipped:   {len(result.skipped)}")
    print(f"Status:    {'PASS' if result.wasSuccessful() else 'FAIL'}")
    print("=" * 70)

    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
