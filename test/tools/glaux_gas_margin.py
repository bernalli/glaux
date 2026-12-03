"""Global gas margin gate over a forge 1.7.1 test report.

Reads the plain-text report of ``forge test`` (no ``-v`` flag), finds the gas figure of every test and fails when a
test uses more than a share of the test gas limit (default: 95 % of 2^30). The parser is closed: every line of the
report must match one of the known forms, the tests of each suite must match the count its header and its result line
declare, and the tests read must match the totals line. Anything else is a malformed report.

Gas figure of a test line:

* ``(gas: N)``: N.
* ``(runs: R, μ: M, ~: D)`` (fuzz): max(M, D). forge prints no maximum over the runs.
* ``(runs: R, calls: C, reverts: V)`` (invariant): none. The test is counted and listed as unchecked.

Expected reds (``--expected-reds``): a closed list in two sections under the header
``# glaux expected reds: count=N sha256=H``, where H is the SHA-256 of the bytes after the header line. The first
section holds the N expected failing tests, one ``path:Contract::test`` key per line in ascending order. The line
``# over the limit`` follows, always present, then the second section: the listed reds that are expected over the
limit, one key per line in ascending order, each one also in the first section. The caller passes the same count and
hash (``--expected-count``, ``--expected-sha256``). A malformed line, a duplicate, a wrong order, a missing or repeated
separator, a key of the second section that the first does not list, a count or a hash that differs from the header or
from the arguments is a malformed list.

Before the limit is applied, the failing tests of the report must be exactly the listed reds: a new red, a listed red
that passes and a listed red missing from the report each fail the gate. Then a test over the limit is excused only
when its exact key is in the second section and it fails in this report: a listed red that is not marked over the limit
and goes over it fails the gate. A key of the second section whose test stays within the limit also fails the gate, so
a red that crosses the limit in either direction changes the list. The marks describe the limit in use (default 95 %).
Without a list, no test is excused.

Exit codes: 0 every test within the limit or excused and the reds as listed; 1 a test over the limit, a stale mark or
reds other than the list; 2 malformed report, malformed list or bad usage.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

GAS_LIMIT = 2**30
DEFAULT_PERCENT = 95

EXIT_OK = 0
EXIT_OVER = 1
EXIT_MALFORMED = 2

_LIST_HEADER = re.compile(r"# glaux expected reds: count=(?P<count>0|[1-9]\d*) sha256=(?P<sha>[0-9a-f]{64})")
_LIST_KEY = re.compile(r"test/[A-Za-z0-9_./-]+\.sol:[A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LIST_SEPARATOR = "# over the limit"

_PREAMBLE = (
    re.compile(r"No files changed, compilation skipped"),
    re.compile(r"Compiling \d+ files? with \S+ \S+"),
    re.compile(r"Solc \S+ finished in \S+"),
    re.compile(r"Compiler run successful!"),
)
_SUITE_HEADER = re.compile(r"Ran (?P<n>\d+) tests? for (?P<suite>\S+)")
_TEST_LINE = re.compile(
    r"\[(?P<status>PASS|FAIL|SKIP)(?P<reason>: .*)?\] (?P<name>[A-Za-z_][A-Za-z0-9_]*)\((?P<args>[A-Za-z0-9_,\[\] ]*)\)"
    r" \((?P<metrics>[^()]*)\)"
)
_GAS = re.compile(r"gas: (?P<gas>\d+)")
_FUZZ = re.compile(r"runs: \d+, μ: (?P<mean>\d+), ~: (?P<median>\d+)")
_INVARIANT = re.compile(r"runs: \d+, calls: \d+, reverts: \d+")
_TABLE = re.compile(r"[╭╰|+].*[╮╯|+]")
_SUITE_RESULT = re.compile(
    r"Suite result: (?P<verdict>ok|FAILED)\. (?P<passed>\d+) passed; (?P<failed>\d+) failed; (?P<skipped>\d+) skipped;"
    r" finished in \S+ \(\S+ CPU time\)"
)
_TOTALS = re.compile(
    r"Ran (?P<suites>\d+) test suites? in \S+ \(\S+ CPU time\): (?P<passed>\d+) tests passed, (?P<failed>\d+) failed,"
    r" (?P<skipped>\d+) skipped \((?P<total>\d+) total tests\)"
)
_FAILING_HEADER = re.compile(r"Failing tests:")
_FAILING_GROUP = re.compile(r"Encountered (?P<n>\d+) failing tests? in (?P<suite>\S+)")
_FAILING_TOTAL = re.compile(r"Encountered a total of (?P<failed>\d+) failing tests?, (?P<passed>\d+) tests? succeeded")
_TIP = re.compile(r"Tip: Run `forge test --rerun` to retry only the (?P<n>\d+) failed tests?")
_FUZZ_SEED = re.compile(r"Fuzz seed: 0x[0-9a-f]+ \(use `--fuzz-seed` to reproduce\)")


class MalformedReport(Exception):
    """The report has a line or a count the parser does not accept."""

    def __init__(self, lineno: int, message: str) -> None:
        super().__init__(f"line {lineno}: {message}")
        self.lineno = lineno


@dataclass(frozen=True)
class TestResult:
    """One test line of the report."""

    suite: str
    name: str
    status: str
    gas: int | None
    kind: str
    lineno: int

    @property
    def key(self) -> str:
        """Identity of the test: ``path:Contract::name``."""
        return f"{self.suite}::{self.name}"


@dataclass
class Report:
    """The parsed report: every test, the declared totals and the failing summary."""

    tests: list[TestResult] = field(default_factory=list)
    suites: int = 0
    declared_suites: int = -1
    declared_total: int = -1
    declared_passed: int = -1
    declared_failed: int = -1
    declared_skipped: int = -1
    summary_failing: set[str] = field(default_factory=set)

    def failing(self) -> set[str]:
        """Keys of the tests that failed, read from the suite sections."""
        return {t.key for t in self.tests if t.status == "FAIL"}


def _test_line(line: str, suite: str, lineno: int) -> TestResult:
    """Parse one test line, or raise MalformedReport."""
    m = _TEST_LINE.fullmatch(line)
    if m is None:
        raise MalformedReport(lineno, f"unknown line in suite {suite}: {line!r}")
    status = m.group("status")
    if status == "PASS" and m.group("reason") is not None:
        raise MalformedReport(lineno, f"passing test with a reason: {line!r}")
    metrics = m.group("metrics")
    gas: int | None
    if (g := _GAS.fullmatch(metrics)) is not None:
        gas, kind = int(g.group("gas")), "unit"
    elif (f := _FUZZ.fullmatch(metrics)) is not None:
        gas, kind = max(int(f.group("mean")), int(f.group("median"))), "fuzz"
    elif _INVARIANT.fullmatch(metrics) is not None:
        gas, kind = None, "invariant"
    else:
        raise MalformedReport(lineno, f"unknown metrics {metrics!r}")
    return TestResult(suite, m.group("name"), status, gas, kind, lineno)


def parse(text: str) -> Report:
    """Parse a whole report. Raise MalformedReport on any unknown line or count mismatch."""
    report = Report()
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    n = len(lines)

    def at(k: int) -> str:
        return lines[k].rstrip("\r")

    # Preamble: only the compile status lines, before the first suite.
    while i < n and _SUITE_HEADER.fullmatch(at(i)) is None and _TOTALS.fullmatch(at(i)) is None:
        line = at(i)
        if line != "" and not any(p.fullmatch(line) for p in _PREAMBLE):
            raise MalformedReport(i + 1, f"unknown line before the first suite: {line!r}")
        i += 1

    # Suites.
    while i < n and (h := _SUITE_HEADER.fullmatch(at(i))) is not None:
        header_line = i + 1
        suite = h.group("suite")
        declared = int(h.group("n"))
        i += 1
        found: list[TestResult] = []
        in_table = False
        while True:
            if i >= n:
                raise MalformedReport(header_line, f"suite {suite} has no result line")
            line = at(i)
            if (r := _SUITE_RESULT.fullmatch(line)) is not None:
                break
            if line == "":
                in_table = False
            elif _TABLE.fullmatch(line) is not None:
                if not found or found[-1].kind != "invariant":
                    raise MalformedReport(i + 1, f"table line not after an invariant test: {line!r}")
                in_table = True
            elif in_table:
                raise MalformedReport(i + 1, f"unknown line inside an invariant table: {line!r}")
            else:
                found.append(_test_line(line, suite, i + 1))
            i += 1
        counts = {s: sum(1 for t in found if t.status == s) for s in ("PASS", "FAIL", "SKIP")}
        if len(found) != declared:
            raise MalformedReport(i + 1, f"suite {suite}: {len(found)} test lines, header declares {declared}")
        if (counts["PASS"], counts["FAIL"], counts["SKIP"]) != (
            int(r.group("passed")),
            int(r.group("failed")),
            int(r.group("skipped")),
        ):
            raise MalformedReport(i + 1, f"suite {suite}: result line disagrees with the test lines {counts}")
        if (r.group("verdict") == "ok") != (counts["FAIL"] == 0):
            raise MalformedReport(i + 1, f"suite {suite}: verdict {r.group('verdict')} with {counts['FAIL']} failures")
        report.tests.extend(found)
        report.suites += 1
        i += 1
        while i < n and at(i) == "":
            i += 1

    # Totals line.
    if i >= n or (t := _TOTALS.fullmatch(at(i))) is None:
        line = at(i) if i < n else "<end of report>"
        raise MalformedReport(i + 1, f"expected a suite header or the totals line, found {line!r}")
    report.declared_suites = int(t.group("suites"))
    report.declared_total = int(t.group("total"))
    report.declared_passed = int(t.group("passed"))
    report.declared_failed = int(t.group("failed"))
    report.declared_skipped = int(t.group("skipped"))
    totals_line = i + 1
    i += 1

    # Failing summary and trailer.
    seen_failing_header = False
    seen_failing_total = False
    while i < n:
        line = at(i)
        if line == "" or _FUZZ_SEED.fullmatch(line) is not None:
            i += 1
            continue
        if (tip := _TIP.fullmatch(line)) is not None:
            if not seen_failing_total or int(tip.group("n")) != report.declared_failed:
                raise MalformedReport(i + 1, f"rerun tip disagrees with the failing summary: {line!r}")
            i += 1
            continue
        if _FAILING_HEADER.fullmatch(line) is not None and not seen_failing_header:
            seen_failing_header = True
            i += 1
            continue
        if (g := _FAILING_GROUP.fullmatch(line)) is not None and seen_failing_header and not seen_failing_total:
            group_line = i + 1
            want = int(g.group("n"))
            i += 1
            got = 0
            while i < n and at(i) != "":
                result = _test_line(at(i), g.group("suite"), i + 1)
                if result.status != "FAIL":
                    raise MalformedReport(i + 1, f"non-failing test in the failing summary: {at(i)!r}")
                if result.key in report.summary_failing:
                    raise MalformedReport(i + 1, f"duplicate failing test in the failing summary: {result.key}")
                report.summary_failing.add(result.key)
                got += 1
                i += 1
            if want == 0 or got != want:
                raise MalformedReport(group_line, f"failing group of {g.group('suite')}: {got} lines, declares {want}")
            continue
        if (ft := _FAILING_TOTAL.fullmatch(line)) is not None and seen_failing_header and not seen_failing_total:
            if (int(ft.group("failed")), int(ft.group("passed"))) != (report.declared_failed, report.declared_passed):
                raise MalformedReport(i + 1, "failing total disagrees with the totals line")
            seen_failing_total = True
            i += 1
            continue
        raise MalformedReport(i + 1, f"unknown line after the totals: {line!r}")

    counts = {s: sum(1 for x in report.tests if x.status == s) for s in ("PASS", "FAIL", "SKIP")}
    if report.suites != report.declared_suites:
        raise MalformedReport(
            totals_line, f"{report.suites} suites read, totals line declares {report.declared_suites}"
        )
    if len(report.tests) != report.declared_total:
        raise MalformedReport(
            totals_line, f"{len(report.tests)} tests read, totals line declares {report.declared_total}"
        )
    if report.declared_total == 0:
        raise MalformedReport(totals_line, "report contains no tests")
    if (counts["PASS"], counts["FAIL"], counts["SKIP"]) != (
        report.declared_passed,
        report.declared_failed,
        report.declared_skipped,
    ):
        raise MalformedReport(totals_line, f"status counts {counts} disagree with the totals line")
    if report.declared_failed > 0 and not (seen_failing_header and seen_failing_total):
        raise MalformedReport(totals_line, "failures declared but no complete failing summary")
    if report.declared_failed == 0 and seen_failing_header:
        raise MalformedReport(totals_line, "failing summary with zero failures")
    if report.summary_failing != report.failing():
        raise MalformedReport(totals_line, "the failing summary differs from the failing tests of the suites")
    keys = [x.key for x in report.tests]
    if len(set(keys)) != len(keys):
        raise MalformedReport(totals_line, "a test appears twice")
    return report


def over_limit(gas: int, percent: int) -> bool:
    """True when `gas` is strictly above `percent` % of 2^30 (integer arithmetic, no rounding)."""
    return gas * 100 > percent * GAS_LIMIT


def share(gas: int) -> float:
    """`gas` as a percentage of 2^30."""
    return 100.0 * gas / GAS_LIMIT


class MalformedList(Exception):
    """The expected-reds list does not follow its closed format."""


@dataclass(frozen=True)
class ExpectedReds:
    """The expected failing tests and, among them, the ones expected over the limit."""

    reds: frozenset[str]
    over: frozenset[str]


def _section(keys: list[str], first_line: int) -> None:
    """Check one section of keys: the key form, no duplicate, ascending order. Raise MalformedList."""
    for k, key in enumerate(keys):
        n = first_line + k
        if not _LIST_KEY.fullmatch(key):
            raise MalformedList(f"line {n}: not a test key: {key!r}")
        if k > 0 and key == keys[k - 1]:
            raise MalformedList(f"line {n}: duplicate key {key}")
        if k > 0 and key < keys[k - 1]:
            raise MalformedList(f"line {n}: keys out of ascending order at {key}")


def load_expected_reds(data: bytes, count: int, sha256: str) -> ExpectedReds:
    """Parse the expected-reds list `data` and check it against its header and against `count` and `sha256`."""
    if not _SHA256.fullmatch(sha256):
        raise MalformedList(f"expected sha256 is not 64 lowercase hex digits: {sha256!r}")
    if count < 0:
        raise MalformedList(f"expected count is negative: {count}")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise MalformedList(f"not ASCII: {exc}") from exc
    head, sep, body = text.partition("\n")
    h = _LIST_HEADER.fullmatch(head)
    if not sep or h is None:
        raise MalformedList(f"line 1: not a list header: {head!r}")
    if int(h.group("count")) != count or h.group("sha") != sha256:
        raise MalformedList("the header differs from the expected count or sha256")
    if hashlib.sha256(body.encode("ascii")).hexdigest() != sha256:
        raise MalformedList("the sha256 of the list body differs from the header")
    if body and not body.endswith("\n"):
        raise MalformedList("the last line has no newline")
    lines = body.split("\n")[:-1] if body else []
    marks = [n for n, line in enumerate(lines) if line == _LIST_SEPARATOR]
    if len(marks) != 1:
        raise MalformedList(f"{len(marks)} lines {_LIST_SEPARATOR!r}, the list needs exactly one")
    reds, over = lines[: marks[0]], lines[marks[0] + 1 :]
    _section(reds, 2)
    _section(over, marks[0] + 3)
    if len(reds) != count:
        raise MalformedList(f"{len(reds)} keys, header declares {count}")
    stray = sorted(set(over) - set(reds))
    if stray:
        raise MalformedList(f"marked over the limit but not listed as a red: {', '.join(stray)}")
    return ExpectedReds(frozenset(reds), frozenset(over))


def is_excused(t: TestResult, over: frozenset[str]) -> bool:
    """A test over the limit is excused only when its exact key is marked over the limit and it fails in this report."""
    return t.status == "FAIL" and t.key in over


def red_set_diff(report: Report, expected: frozenset[str]) -> list[str]:
    """Lines naming every difference between the failing tests of `report` and `expected`; empty when equal."""
    failing = report.failing()
    status_by_key = {t.key: t.status for t in report.tests}
    out = [f"RED NOT LISTED: {k}" for k in sorted(failing - expected)]
    for k in sorted(expected - failing):
        status = status_by_key.get(k)
        if status == "PASS":
            out.append(f"LISTED RED PASSES: {k}")
        elif status == "SKIP":
            out.append(f"LISTED RED SKIPPED: {k}")
        else:
            out.append(f"LISTED RED MISSING FROM THE REPORT: {k}")
    return out


def check(report: Report, percent: int, expected: ExpectedReds | None) -> tuple[int, list[str]]:
    """Apply the red-set rule, then the margin rule. Return the exit code and the lines to print."""
    out: list[str] = [
        f"tests read {len(report.tests)} = declared {report.declared_total}; suites {report.suites}; "
        f"pass {report.declared_passed} fail {report.declared_failed} skip {report.declared_skipped}"
    ]
    if expected is None:
        out.append("expected reds: none given, no test is excused")
    else:
        diff = red_set_diff(report, expected.reds)
        if diff:
            out.append(f"red set differs from the {len(expected.reds)} listed reds; the limit is not applied")
            return EXIT_OVER, out + diff
        out.append(f"red set = the {len(expected.reds)} listed reds; {len(expected.over)} marked over the limit")
    marked = expected.over if expected is not None else frozenset()
    over: list[TestResult] = []
    excused: list[TestResult] = []
    unchecked = [t for t in report.tests if t.gas is None]
    for t in report.tests:
        if t.gas is None or not over_limit(t.gas, percent):
            continue
        if is_excused(t, marked):
            excused.append(t)
        else:
            over.append(t)
    # The red set matched, so every marked key is a failing test of this report: a marked key not excused is within
    # the limit (or has no gas figure) and its mark is stale.
    stale = sorted(marked - {t.key for t in excused})
    out.append(f"limit: {percent} % of 2^30 = gas above {percent * GAS_LIMIT / 100:.1f}")
    passing = sorted((t for t in report.tests if t.gas is not None and t.status == "PASS"), key=lambda t: -(t.gas or 0))
    for t in passing[:5]:
        out.append(f"top passing: {t.key} ({t.kind}) gas {t.gas} = {share(t.gas or 0):.2f} % of 2^30")
    out.append(f"invariant tests without a gas figure: {len(unchecked)}")
    for t in unchecked:
        out.append(f"unchecked: {t.key}")
    for t in excused:
        out.append(f"listed red over the limit: {t.key} gas {t.gas} = {share(t.gas or 0):.2f} %")
    for t in over:
        note = " (listed red not marked over the limit)" if expected is not None and t.key in expected.reds else ""
        out.append(f"OVER: {t.key} [{t.status}] ({t.kind}) gas {t.gas} = {share(t.gas or 0):.2f} % of 2^30{note}")
    for key in stale:
        out.append(f"MARKED OVER THE LIMIT BUT WITHIN IT: {key}")
    return (EXIT_OVER if over or stale else EXIT_OK), out


def main(argv: list[str] | None = None) -> int:
    """Command line entry. Return the exit code."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("report", type=Path, help="plain-text output of forge test (no -v)")
    ap.add_argument("--percent", type=int, default=DEFAULT_PERCENT, help="share of 2^30 a test may use (1-100)")
    ap.add_argument("--expected-reds", type=Path, help="closed list of the expected failing tests")
    ap.add_argument("--expected-count", type=int, help="number of expected reds in the list (required with the list)")
    ap.add_argument("--expected-sha256", help="SHA-256 of the list body (required with the list)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_MALFORMED if exc.code else EXIT_OK
    if not 1 <= args.percent <= 100:
        print("gas-margin: --percent outside 1-100", file=sys.stderr)
        return EXIT_MALFORMED
    given = (args.expected_reds is not None, args.expected_count is not None, args.expected_sha256 is not None)
    if any(given) and not all(given):
        print("gas-margin: --expected-reds, --expected-count and --expected-sha256 go together", file=sys.stderr)
        return EXIT_MALFORMED
    expected: ExpectedReds | None = None
    try:
        report = parse(args.report.read_text(encoding="utf-8"))
        if args.expected_reds is not None:
            expected = load_expected_reds(args.expected_reds.read_bytes(), args.expected_count, args.expected_sha256)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"gas-margin: cannot read an input: {exc}", file=sys.stderr)
        return EXIT_MALFORMED
    except MalformedReport as exc:
        print(f"gas-margin: malformed report: {exc}", file=sys.stderr)
        return EXIT_MALFORMED
    except MalformedList as exc:
        print(f"gas-margin: malformed expected-reds list: {exc}", file=sys.stderr)
        return EXIT_MALFORMED
    code, lines = check(report, args.percent, expected)
    for line in lines:
        print(line)
    print(f"gas-margin: {'FAIL' if code else 'ok'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
