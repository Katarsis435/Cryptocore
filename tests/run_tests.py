"""Run all CryptoCore tests with a single command.

Usage:
    python tests/run_tests.py             # unit + integration
    python tests/run_tests.py --perf      # also run heavy perf tests
    python tests/run_tests.py --unit      # only unit
    python tests/run_tests.py --integration  # only integration
"""

import argparse
import os
import sys
import unittest


def build_suite(include_perf: bool, only: str | None) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    if only in (None, "unit"):
        suite.addTests(loader.discover("tests/unit", pattern="test_*.py",
                                       top_level_dir="."))
    if only in (None, "integration"):
        suite.addTests(loader.discover("tests/integration", pattern="test_*.py",
                                       top_level_dir="."))

    if include_perf:
        os.environ["RUN_PERF"] = "1"

    return suite


def main():
    parser = argparse.ArgumentParser(description="Run CryptoCore tests.")
    parser.add_argument("--perf", action="store_true",
                        help="Include heavy performance tests (RUN_PERF=1).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--unit", action="store_true")
    group.add_argument("--integration", action="store_true")
    args = parser.parse_args()

    only = "unit" if args.unit else ("integration" if args.integration else None)
    suite = build_suite(args.perf, only)

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())