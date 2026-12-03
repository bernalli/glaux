"""Unit tests of glaux_gas_margin.py: line forms, counts, limit boundary, expected reds, exit codes.

Run: python3 -I test/tools/glaux_gas_margin_test.py
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(__file__).resolve().parent
# No __pycache__ next to the tracked sources.
sys.dont_write_bytecode = True


def _load() -> ModuleType:
    """Load the gate from its file (the -I flag keeps this directory off sys.path)."""
    spec = importlib.util.spec_from_file_location("glaux_gas_margin", HERE / "glaux_gas_margin.py")
    if spec is None or spec.loader is None:
        raise ImportError("cannot load glaux_gas_margin.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["glaux_gas_margin"] = module
    spec.loader.exec_module(module)
    return module


gm = _load()

LIMIT_95 = 95 * 2**30 // 100  # 1020054732: the largest gas within 95 % of 2^30.

SUITE_A = """Ran 3 tests for test/a/A.t.sol:ATest
[PASS] test_one() (gas: 1000)
[PASS] testFuzz_two(uint256,bytes32) (runs: 256, μ: 2000, ~: 1900)
[PASS] invariant_three() (runs: 16, calls: 512, reverts: 0)

╭----------+----------╮
| Contract | Selector |
+=====================+
| Handler  | go       |
╰----------+----------╯

Suite result: ok. 3 passed; 0 failed; 0 skipped; finished in 1.00ms (0.90ms CPU time)
"""

SUITE_B = """Ran 2 tests for test/b/B.t.sol:BTest
[FAIL: EvmError: MemoryOOG; counterexample: calldata=0x01 args=[1 [1e0]]] testFuzz_bad(uint256) (runs: 3, μ: 10, ~: 9)
[FAIL: assertion failed: a] b] [c]] test_red() (gas: 5000)
Suite result: FAILED. 0 passed; 2 failed; 0 skipped; finished in 2.00s (1.50µs CPU time)
"""

SUMMARY_B = """
Failing tests:
Encountered 2 failing tests in test/b/B.t.sol:BTest
[FAIL: EvmError: MemoryOOG; counterexample: calldata=0x01 args=[1 [1e0]]] testFuzz_bad(uint256) (runs: 3, μ: 10, ~: 9)
[FAIL: assertion failed: a] b] [c]] test_red() (gas: 5000)

Encountered a total of 2 failing tests, 3 tests succeeded

Tip: Run `forge test --rerun` to retry only the 2 failed tests

Fuzz seed: 0xabc123 (use `--fuzz-seed` to reproduce)
"""


def report(*suites: str, totals: str, tail: str = "") -> str:
    """A whole report from suite blocks, a totals line and the trailer."""
    return "No files changed, compilation skipped\n\n" + "\n".join(suites) + "\n" + totals + "\n" + tail


def one_test(gas: int, status: str = "PASS", name: str = "test_x") -> str:
    """A report with one unit test of `gas`."""
    reason = "" if status == "PASS" else ": boom"
    verdict, passed, failed = ("ok", 1, 0) if status == "PASS" else ("FAILED", 0, 1)
    suite = (
        f"Ran 1 test for test/x/X.t.sol:XTest\n[{status}{reason}] {name}() (gas: {gas})\n"
        f"Suite result: {verdict}. {passed} passed; {failed} failed; 0 skipped; finished in 1ms (1ms CPU time)\n"
    )
    totals = (
        f"Ran 1 test suite in 1.00s (1.00s CPU time): {passed} tests passed, {failed} failed, 0 skipped (1 total tests)"
    )
    tail = ""
    if status == "FAIL":
        tail = (
            "\nFailing tests:\nEncountered 1 failing test in test/x/X.t.sol:XTest\n"
            f"[FAIL: boom] {name}() (gas: {gas})\n\nEncountered a total of 1 failing tests, 0 tests succeeded\n"
        )
    return report(suite, totals=totals, tail=tail)


GOOD = report(
    SUITE_A,
    SUITE_B,
    totals="Ran 2 test suites in 3.00s (2.40s CPU time): 3 tests passed, 2 failed, 0 skipped (5 total tests)",
    tail=SUMMARY_B,
)


class ParseTest(unittest.TestCase):
    """The closed grammar of the report."""

    def test_every_line_form(self) -> None:
        r = gm.parse(GOOD)
        self.assertEqual(len(r.tests), 5)
        by = {t.name: t for t in r.tests}
        self.assertEqual((by["test_one"].kind, by["test_one"].gas), ("unit", 1000))
        self.assertEqual((by["testFuzz_two"].kind, by["testFuzz_two"].gas), ("fuzz", 2000))
        self.assertEqual((by["invariant_three"].kind, by["invariant_three"].gas), ("invariant", None))
        self.assertEqual((by["testFuzz_bad"].status, by["testFuzz_bad"].gas), ("FAIL", 10))
        self.assertEqual((by["test_red"].status, by["test_red"].gas), ("FAIL", 5000))
        self.assertEqual(r.failing(), {"test/b/B.t.sol:BTest::testFuzz_bad", "test/b/B.t.sol:BTest::test_red"})

    def test_fuzz_takes_the_larger_of_mean_and_median(self) -> None:
        text = GOOD.replace("μ: 2000, ~: 1900", "μ: 1900, ~: 2100")
        self.assertEqual({t.name: t.gas for t in gm.parse(text).tests}["testFuzz_two"], 2100)

    def test_unknown_line_in_suite_is_malformed(self) -> None:
        text = GOOD.replace("[PASS] test_one() (gas: 1000)", "[PASS] test_one() (gas: 1000)\nsomething else")
        with self.assertRaises(gm.MalformedReport):
            gm.parse(text)

    def test_unknown_metrics_are_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("(gas: 1000)", "(gas: 1000, extra: 1)", 1))

    def test_unknown_line_in_preamble_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse("Compiler run successful with warnings:\n" + GOOD)

    def test_unknown_line_after_totals_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD + "Error: something\n")

    def test_table_without_invariant_is_malformed(self) -> None:
        text = GOOD.replace("[PASS] test_one() (gas: 1000)", "[PASS] test_one() (gas: 1000)\n| stray | table |")
        with self.assertRaises(gm.MalformedReport):
            gm.parse(text)

    def test_header_count_differs_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("Ran 3 tests for test/a", "Ran 4 tests for test/a"))

    def test_suite_result_count_differs_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("ok. 3 passed; 0 failed", "ok. 2 passed; 0 failed"))

    def test_total_count_differs_from_tests_read_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("(5 total tests)", "(6 total tests)"))

    def test_status_counts_differ_from_totals_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("3 tests passed, 2 failed", "4 tests passed, 1 failed"))

    def test_suite_count_differs_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("Ran 2 test suites", "Ran 3 test suites"))

    def test_missing_totals_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse("No files changed, compilation skipped\n\n" + SUITE_A)

    def test_failing_summary_differs_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("Encountered 2 failing tests in", "Encountered 1 failing test in"))
        missing = SUMMARY_B.replace("[FAIL: assertion failed: a] b] [c]] test_red() (gas: 5000)\n", "", 1)
        missing = missing.replace("Encountered 2 failing tests in", "Encountered 1 failing test in")
        text = report(
            SUITE_A,
            SUITE_B,
            totals="Ran 2 test suites in 3.00s (2.40s CPU time): 3 tests passed, 2 failed, 0 skipped (5 total tests)",
            tail=missing,
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(text)

    def test_failures_without_summary_are_malformed(self) -> None:
        text = report(
            SUITE_A,
            SUITE_B,
            totals="Ran 2 test suites in 3.00s (2.40s CPU time): 3 tests passed, 2 failed, 0 skipped (5 total tests)",
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(text)

    def test_failing_summary_duplicates_and_bad_transitions_are_malformed(self) -> None:
        fail_one = one_test(1000, status="FAIL")
        dup_line = "[FAIL: boom] test_x() (gas: 1000)"
        dup = fail_one.replace(
            f"Encountered 1 failing test in test/x/X.t.sol:XTest\n{dup_line}",
            f"Encountered 2 failing tests in test/x/X.t.sol:XTest\n{dup_line}\n{dup_line}",
            1,
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(dup)
        dup_total = GOOD.replace(
            "Encountered a total of 2 failing tests, 3 tests succeeded",
            "Encountered a total of 2 failing tests, 3 tests succeeded\n"
            "Encountered a total of 2 failing tests, 3 tests succeeded",
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(dup_total)
        after_total = (
            fail_one
            + "\nEncountered 1 failing test in test/x/X.t.sol:XTest\n"
            + "[FAIL: boom] test_x() (gas: 1000)\n"
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(after_total)
        bad_tip = GOOD.replace("retry only the 2 failed tests", "retry only the 9 failed tests")
        with self.assertRaises(gm.MalformedReport):
            gm.parse(bad_tip)
        tip_on_zero = one_test(1000) + "\nTip: Run `forge test --rerun` to retry only the 0 failed tests\n"
        with self.assertRaises(gm.MalformedReport):
            gm.parse(tip_on_zero)

    def test_passing_line_with_reason_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(GOOD.replace("[PASS] test_one()", "[PASS: odd] test_one()"))

    def test_empty_report_is_malformed(self) -> None:
        empty = report(
            totals="Ran 0 test suites in 0.00s (0.00s CPU time): 0 tests passed, 0 failed, 0 skipped (0 total tests)"
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(empty)

    def test_duplicate_test_in_report_is_malformed(self) -> None:
        suite = (
            "Ran 2 tests for test/x/X.t.sol:XTest\n"
            "[PASS] test_x() (gas: 1000)\n[PASS] test_x() (gas: 1000)\n"
            "Suite result: ok. 2 passed; 0 failed; 0 skipped; finished in 1ms (1ms CPU time)\n"
        )
        totals = "Ran 1 test suite in 1.00s (1.00s CPU time): 2 tests passed, 0 failed, 0 skipped (2 total tests)"
        with self.assertRaises(gm.MalformedReport):
            gm.parse(report(suite, totals=totals))

    def test_verdict_disagrees_with_failures_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(one_test(1000).replace("Suite result: ok.", "Suite result: FAILED."))
        with self.assertRaises(gm.MalformedReport):
            gm.parse(one_test(1000, status="FAIL").replace("Suite result: FAILED.", "Suite result: ok."))

    def test_failing_header_with_zero_failures_is_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse(one_test(1000) + "\nFailing tests:\n")

    def test_non_failing_test_and_wrong_total_in_failing_summary_are_malformed(self) -> None:
        fail_one = one_test(1000, status="FAIL")
        pass_in_summary = fail_one.replace(
            "Encountered 1 failing test in test/x/X.t.sol:XTest\n[FAIL: boom]",
            "Encountered 1 failing test in test/x/X.t.sol:XTest\n[PASS]",
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(pass_in_summary)
        with self.assertRaises(gm.MalformedReport):
            gm.parse(fail_one.replace("0 tests succeeded", "1 tests succeeded"))

    def test_truncated_reports_are_malformed(self) -> None:
        with self.assertRaises(gm.MalformedReport):
            gm.parse("")
        with self.assertRaises(gm.MalformedReport):
            gm.parse("Ran 1 test for test/x/X.t.sol:XTest\n[PASS] test_x() (gas: 1000)\n")
        trunc_tail = one_test(1000, status="FAIL").replace(
            "\nEncountered a total of 1 failing tests, 0 tests succeeded\n", "\n"
        )
        with self.assertRaises(gm.MalformedReport):
            gm.parse(trunc_tail)


class LimitTest(unittest.TestCase):
    """The boundary of the rule and the excused reds."""

    def test_largest_gas_within_95_percent_passes(self) -> None:
        self.assertFalse(gm.over_limit(LIMIT_95, 95))
        code, _ = gm.check(gm.parse(one_test(LIMIT_95)), 95, None)
        self.assertEqual(code, gm.EXIT_OK)

    def test_one_gas_above_95_percent_fails(self) -> None:
        self.assertTrue(gm.over_limit(LIMIT_95 + 1, 95))
        code, lines = gm.check(gm.parse(one_test(LIMIT_95 + 1)), 95, None)
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertTrue(any(line.startswith("OVER: test/x/X.t.sol:XTest::test_x") for line in lines))

    def test_exactly_at_an_integral_limit_passes_and_one_above_fails(self) -> None:
        # 50 % of 2^30 is an integer: the value equal to the limit is within it.
        self.assertFalse(gm.over_limit(2**29, 50))
        self.assertTrue(gm.over_limit(2**29 + 1, 50))

    def test_failing_test_over_limit_fails_without_a_list(self) -> None:
        parsed = gm.parse(one_test(2**30 - 1, status="FAIL"))
        self.assertEqual(gm.check(parsed, 95, None)[0], gm.EXIT_OVER)

    def test_red_marked_over_the_limit_is_excused(self) -> None:
        parsed = gm.parse(one_test(2**30 - 1, status="FAIL"))
        code, lines = gm.check(parsed, 95, expect([X_KEY], over=[X_KEY]))
        self.assertEqual(code, gm.EXIT_OK)
        self.assertIn("red set = the 1 listed reds; 1 marked over the limit", lines)
        self.assertIn(f"listed red over the limit: {X_KEY} gas {2**30 - 1} = 100.00 %", lines)

    def test_red_not_marked_over_the_limit_that_goes_over_fails(self) -> None:
        # A listed red within the limit in the reference regresses into an out-of-gas or a loop: it stays red and
        # must not be excused.
        parsed = gm.parse(one_test(LIMIT_95 + 1, status="FAIL"))
        code, lines = gm.check(parsed, 95, expect([X_KEY]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn(
            f"OVER: {X_KEY} [FAIL] (unit) gas {LIMIT_95 + 1} = 95.00 % of 2^30 (listed red not marked over the limit)",
            lines,
        )
        self.assertFalse(any(line.startswith("listed red over the limit:") for line in lines))

    def test_red_not_marked_within_the_limit_passes(self) -> None:
        code, _ = gm.check(gm.parse(one_test(LIMIT_95, status="FAIL")), 95, expect([X_KEY]))
        self.assertEqual(code, gm.EXIT_OK)

    def test_red_marked_over_the_limit_that_falls_within_it_fails(self) -> None:
        code, lines = gm.check(gm.parse(one_test(LIMIT_95, status="FAIL")), 95, expect([X_KEY], over=[X_KEY]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn(f"MARKED OVER THE LIMIT BUT WITHIN IT: {X_KEY}", lines)

    def test_listed_test_that_passes_excuses_nothing(self) -> None:
        parsed = gm.parse(one_test(2**30 - 1))
        code, lines = gm.check(parsed, 95, expect([X_KEY], over=[X_KEY]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn(f"LISTED RED PASSES: {X_KEY}", lines)

    def test_unlisted_failing_test_over_limit_is_not_excused(self) -> None:
        # The red set check fails first: the unlisted red is named and the limit is not applied.
        parsed = gm.parse(one_test(2**30 - 1, status="FAIL"))
        code, lines = gm.check(parsed, 95, expect([]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn(f"RED NOT LISTED: {X_KEY}", lines)

    def test_excuse_needs_both_marked_and_failing(self) -> None:
        listed = frozenset({X_KEY})
        red = gm.TestResult("test/x/X.t.sol:XTest", "test_x", "FAIL", 2**30, "unit", 1)
        self.assertTrue(gm.is_excused(red, listed))
        self.assertFalse(
            gm.is_excused(gm.TestResult("test/x/X.t.sol:XTest", "test_x", "PASS", 2**30, "unit", 1), listed)
        )
        self.assertFalse(
            gm.is_excused(gm.TestResult("test/x/X.t.sol:XTest", "test_y", "FAIL", 2**30, "unit", 1), listed)
        )
        self.assertFalse(gm.is_excused(red, frozenset()))

    def test_fuzz_over_limit_fails(self) -> None:
        text = GOOD.replace("μ: 2000, ~: 1900", f"μ: 5, ~: {LIMIT_95 + 1}")
        self.assertEqual(gm.check(gm.parse(text), 95, expect(GOOD_REDS))[0], gm.EXIT_OVER)


X_KEY = "test/x/X.t.sol:XTest::test_x"
GOOD_REDS = ["test/b/B.t.sol:BTest::testFuzz_bad", "test/b/B.t.sol:BTest::test_red"]
SEPARATOR = "# over the limit"


def expect(reds: list[str], over: list[str] | None = None) -> Any:
    """The parsed form of a list: `reds`, and `over` among them marked over the limit."""
    return gm.ExpectedReds(frozenset(reds), frozenset(over or []))


def make_list(keys: list[str], count: int | None = None, over: list[str] | None = None) -> tuple[bytes, int, str]:
    """A list file of `keys` then `over`, in the given order, with a header that declares `count` (default: the
    number of keys)."""
    body = "".join(k + "\n" for k in keys) + SEPARATOR + "\n" + "".join(k + "\n" for k in over or [])
    sha = hashlib.sha256(body.encode()).hexdigest()
    n = len(keys) if count is None else count
    return f"# glaux expected reds: count={n} sha256={sha}\n{body}".encode(), n, sha


class RedSetTest(unittest.TestCase):
    """The failing tests of the report must be exactly the listed tests, before the limit."""

    def test_equal_sets_pass(self) -> None:
        code, lines = gm.check(gm.parse(GOOD), 95, expect(GOOD_REDS))
        self.assertEqual(code, gm.EXIT_OK)
        self.assertIn("red set = the 2 listed reds; 0 marked over the limit", lines)

    def test_new_red_fails_and_is_named(self) -> None:
        code, lines = gm.check(gm.parse(GOOD), 95, expect(["test/b/B.t.sol:BTest::test_red"]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn("RED NOT LISTED: test/b/B.t.sol:BTest::testFuzz_bad", lines)

    def test_listed_red_that_passes_fails_and_is_named(self) -> None:
        code, lines = gm.check(gm.parse(GOOD), 95, expect([*GOOD_REDS, "test/a/A.t.sol:ATest::test_one"]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn("LISTED RED PASSES: test/a/A.t.sol:ATest::test_one", lines)

    def test_listed_red_that_is_skipped_fails_as_skipped(self) -> None:
        skipped = (
            "Ran 1 test for test/x/X.t.sol:XTest\n[SKIP: env] test_x() (gas: 0)\n"
            "Suite result: ok. 0 passed; 0 failed; 1 skipped; finished in 1ms (1ms CPU time)\n"
        )
        totals = "Ran 1 test suite in 1.00s (1.00s CPU time): 0 tests passed, 0 failed, 1 skipped (1 total tests)"
        code, lines = gm.check(gm.parse(report(skipped, totals=totals)), 95, expect([X_KEY]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn(f"LISTED RED SKIPPED: {X_KEY}", lines)

    def test_listed_red_missing_from_report_fails_and_is_named(self) -> None:
        code, lines = gm.check(gm.parse(GOOD), 95, expect([*GOOD_REDS, "test/z/Z.t.sol:ZTest::test_gone"]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertIn("LISTED RED MISSING FROM THE REPORT: test/z/Z.t.sol:ZTest::test_gone", lines)

    def test_set_mismatch_stops_before_the_limit(self) -> None:
        text = GOOD.replace("(gas: 1000)", f"(gas: {LIMIT_95 + 1})", 1)
        code, lines = gm.check(gm.parse(text), 95, expect(["test/b/B.t.sol:BTest::test_red"]))
        self.assertEqual(code, gm.EXIT_OVER)
        self.assertFalse(any(line.startswith("OVER:") for line in lines))
        self.assertIn("red set differs from the 1 listed reds; the limit is not applied", lines)

    def test_red_set_checked_when_every_test_is_within_the_limit(self) -> None:
        self.assertEqual(gm.check(gm.parse(GOOD), 95, expect([]))[0], gm.EXIT_OVER)


class ListTest(unittest.TestCase):
    """The closed format of the expected-reds list."""

    KEYS = ["test/a/A.t.sol:ATest::test_one", "test/b/B.t.sol:BTest::test_red"]

    def _bad(self, data: bytes, count: int, sha: str) -> None:
        with self.assertRaises(gm.MalformedList):
            gm.load_expected_reds(data, count, sha)

    def test_good_list(self) -> None:
        self.assertEqual(gm.load_expected_reds(*make_list(self.KEYS)), expect(self.KEYS))
        got = gm.load_expected_reds(*make_list(self.KEYS, over=[self.KEYS[1]]))
        self.assertEqual(got, expect(self.KEYS, over=[self.KEYS[1]]))
        self.assertEqual(gm.load_expected_reds(*make_list(self.KEYS, over=self.KEYS)), expect(self.KEYS, self.KEYS))

    def test_empty_list(self) -> None:
        self.assertEqual(gm.load_expected_reds(*make_list([])), expect([]))

    def test_mark_on_a_key_not_listed_as_a_red(self) -> None:
        self._bad(*make_list([self.KEYS[0]], over=[self.KEYS[1]]))
        self._bad(*make_list([], over=[self.KEYS[0]]))

    def test_missing_or_repeated_separator(self) -> None:
        cases = [("", 0), ("".join(k + "\n" for k in self.KEYS), 2), (f"{self.KEYS[0]}\n{SEPARATOR}\n{SEPARATOR}\n", 1)]
        for body, n in cases:
            sha = hashlib.sha256(body.encode()).hexdigest()
            self._bad(f"# glaux expected reds: count={n} sha256={sha}\n{body}".encode(), n, sha)
        self._bad(*make_list(self.KEYS, over=[SEPARATOR]))
        self._bad(*make_list(self.KEYS, over=["# over the limit "]))

    def test_over_section_is_closed(self) -> None:
        self._bad(*make_list(self.KEYS, over=[self.KEYS[0], self.KEYS[0]]))
        self._bad(*make_list(self.KEYS, over=list(reversed(self.KEYS))))
        self._bad(*make_list(self.KEYS, over=[self.KEYS[0], ""]))
        self._bad(*make_list(self.KEYS, over=["test/a/A.t.sol:ATest:test_one"]))

    def test_malformed_key(self) -> None:
        self._bad(*make_list(["test/a/A.t.sol:ATest:test_one"]))
        self._bad(*make_list(["test/a/A.t.sol:ATest::test_one "]))
        self._bad(*make_list(["src/A.sol:A::test_one"]))

    def test_duplicate(self) -> None:
        self._bad(*make_list([self.KEYS[0], self.KEYS[0]]))

    def test_out_of_order(self) -> None:
        self._bad(*make_list(list(reversed(self.KEYS))))

    def test_blank_line(self) -> None:
        self._bad(*make_list([self.KEYS[0], "", self.KEYS[1]]))

    def test_header_count_differs_from_lines(self) -> None:
        self._bad(*make_list(self.KEYS, count=3))

    def test_argument_count_differs_from_header(self) -> None:
        data, _, sha = make_list(self.KEYS)
        self._bad(data, 3, sha)

    def test_argument_sha_differs_from_header(self) -> None:
        data, n, _ = make_list(self.KEYS)
        self._bad(data, n, "0" * 64)

    def test_header_differs_from_correct_arguments(self) -> None:
        data, n, sha = make_list(self.KEYS)
        head, body = data.split(b"\n", 1)
        self._bad(head.replace(b"count=2", b"count=3") + b"\n" + body, n, sha)
        self._bad(head.replace(sha.encode(), b"f" * 64) + b"\n" + body, n, sha)

    def test_unterminated_last_key_is_not_dropped(self) -> None:
        body = f"{self.KEYS[0]}\n{SEPARATOR}\n{self.KEYS[0]}"
        sha = hashlib.sha256(body.encode()).hexdigest()
        self._bad(f"# glaux expected reds: count=1 sha256={sha}\n{body}".encode(), 1, sha)

    def test_body_differs_from_header_sha(self) -> None:
        data, n, sha = make_list(self.KEYS)
        self._bad(data.replace(b"test_red", b"test_rex"), n, sha)

    def test_missing_header(self) -> None:
        data, n, sha = make_list(self.KEYS)
        self._bad(data.split(b"\n", 1)[1], n, sha)
        self._bad(data.replace(b"# glaux expected reds:", b"# glaux expected red:"), n, sha)

    def test_no_final_newline(self) -> None:
        body = "\n".join([*self.KEYS, SEPARATOR])
        sha = hashlib.sha256(body.encode()).hexdigest()
        self._bad(f"# glaux expected reds: count=2 sha256={sha}\n{body}".encode(), 2, sha)

    def test_bad_sha_argument_and_negative_count(self) -> None:
        data, n, sha = make_list(self.KEYS)
        self._bad(data, n, sha.upper())
        self._bad(data, -1, sha)

    def test_not_ascii(self) -> None:
        self._bad(*make_list(["test/a/A.t.sol:ATest::test_onè"]))

    def test_repository_list_is_well_formed(self) -> None:
        data = (HERE / "glaux_expected_reds.txt").read_bytes()
        header = data.split(b"\n", 1)[0].decode()
        m = re.fullmatch(r"# glaux expected reds: count=(\d+) sha256=([0-9a-f]{64})", header)
        self.assertIsNotNone(m)
        assert m is not None
        keys = gm.load_expected_reds(data, int(m.group(1)), m.group(2))
        self.assertEqual(len(keys.reds), int(m.group(1)))
        self.assertLessEqual(keys.over, keys.reds)

    def test_empty_bytes_crlf_leading_zero_and_nonadjacent_duplicate(self) -> None:
        self._bad(b"", 0, hashlib.sha256(b"").hexdigest())
        data, n, sha = make_list(self.KEYS)
        body = data.split(b"\n", 1)[1]
        crlf_body = body.replace(b"\n", b"\r\n")
        crlf_sha = hashlib.sha256(crlf_body).hexdigest()
        self._bad(f"# glaux expected reds: count={n} sha256={crlf_sha}\n".encode() + crlf_body, n, crlf_sha)
        self._bad(f"# glaux expected reds: count=02 sha256={sha}\n".encode() + body, 2, sha)
        self._bad(*make_list([self.KEYS[0], self.KEYS[1], self.KEYS[0]]))


class MainTest(unittest.TestCase):
    """Exit codes of the command line."""

    def _run(self, text: str, *extra: str, reds: bytes | None = None) -> int:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "report.log"
            path.write_text(text, encoding="utf-8")
            args = [str(path), *extra]
            if reds is not None:
                (Path(d) / "reds.txt").write_bytes(reds)
                args = [a.replace("REDS", str(Path(d) / "reds.txt")) for a in args]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return gm.main(args)

    def test_exit_codes(self) -> None:
        self.assertEqual(self._run(one_test(1000)), 0)
        self.assertEqual(self._run(one_test(LIMIT_95 + 1)), 1)
        self.assertEqual(self._run(one_test(1000) + "garbage\n"), 2)
        self.assertEqual(self._run(one_test(1000), "--percent", "0"), 2)

    def test_exit_codes_with_a_list(self) -> None:
        data, n, sha = make_list(sorted(GOOD_REDS))
        flags = ("--expected-reds", "REDS", "--expected-count", str(n), "--expected-sha256", sha)
        self.assertEqual(self._run(GOOD, *flags, reds=data), 0)
        other, m, osha = make_list(["test/b/B.t.sol:BTest::test_red"])
        self.assertEqual(
            self._run(
                GOOD, "--expected-reds", "REDS", "--expected-count", str(m), "--expected-sha256", osha, reds=other
            ),
            1,
        )
        self.assertEqual(self._run(GOOD, "--expected-reds", "REDS", "--expected-count", str(n), reds=data), 2)
        self.assertEqual(self._run(GOOD, "--expected-count", str(n), "--expected-sha256", sha), 2)
        self.assertEqual(self._run(GOOD, *flags, reds=data + b"x\n"), 2)

    def _run_list(self, text: str, data: bytes, n: int, sha: str) -> int:
        """Run the gate on `text` with the list `data` and the arguments `n` and `sha`."""
        flags = ("--expected-reds", "REDS", "--expected-count", str(n), "--expected-sha256", sha)
        return self._run(text, *flags, reds=data)

    def test_listed_red_below_the_limit_that_goes_over_fails(self) -> None:
        # Regression: a listed red within the limit in the reference regresses over it and stays red.
        over = one_test(LIMIT_95 + 1, status="FAIL")
        self.assertEqual(self._run_list(one_test(1000, status="FAIL"), *make_list([X_KEY])), 0)
        self.assertEqual(self._run_list(over, *make_list([X_KEY])), 1)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "report.log").write_text(over, encoding="utf-8")
            data, n, sha = make_list([X_KEY])
            (Path(d) / "reds.txt").write_bytes(data)
            args = [str(Path(d) / "report.log"), "--expected-reds", str(Path(d) / "reds.txt")]
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                gm.main([*args, "--expected-count", str(n), "--expected-sha256", sha])
        self.assertIn(f"OVER: {X_KEY} [FAIL]", out.getvalue())

    def test_listed_red_marked_over_the_limit_passes(self) -> None:
        self.assertEqual(self._run_list(one_test(2**30 - 1, status="FAIL"), *make_list([X_KEY], over=[X_KEY])), 0)

    def test_mark_on_an_absent_name_is_malformed(self) -> None:
        data, n, sha = make_list([X_KEY], over=["test/x/X.t.sol:XTest::test_absent"])
        self.assertEqual(self._run_list(one_test(2**30 - 1, status="FAIL"), data, n, sha), 2)

    def test_wrong_header_is_malformed(self) -> None:
        data, n, sha = make_list([X_KEY], over=[X_KEY])
        head, body = data.split(b"\n", 1)
        report_text = one_test(2**30 - 1, status="FAIL")
        self.assertEqual(self._run_list(report_text, head.replace(b"count=1", b"count=2") + b"\n" + body, n, sha), 2)
        self.assertEqual(self._run_list(report_text, head.replace(sha.encode(), b"0" * 64) + b"\n" + body, n, sha), 2)
        self.assertEqual(self._run_list(report_text, data, n + 1, sha), 2)
        self.assertEqual(self._run_list(report_text, data, n, "0" * 64), 2)

    def test_missing_file_is_malformed(self) -> None:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(gm.main(["/nonexistent/glaux/report.log"]), 2)

    def test_cli_out_of_range_and_wrong_types_are_malformed(self) -> None:
        self.assertEqual(self._run(one_test(1000), "--percent", "101"), 2)
        self.assertEqual(self._run(one_test(1000), "--percent", "-1"), 2)
        self.assertEqual(self._run(one_test(1000), "--percent", "abc"), 2)
        data, _, sha = make_list(sorted(GOOD_REDS))
        self.assertEqual(
            self._run(GOOD, "--expected-reds", "REDS", "--expected-count", "abc", "--expected-sha256", sha, reds=data),
            2,
        )
        self.assertEqual(self._run(GOOD, "--expected-reds", "REDS", reds=data), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
