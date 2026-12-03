"""Scan the tracked files of the repository for forbidden text.

The repository is published: it must not carry machine paths, internal
identifiers, the names of the tools used to develop it, skipped or
foreign-function tests, or internal cost rules. The patterns below are
assembled from fragments so that this file does not match itself.

Usage::

    tree_scan.py [--root DIR] [--paths-file FILE] [--allowlist FILE]

Paths come from `git ls-files -z` run in the root, or from `--paths-file` (one
root-relative POSIX path per line). Vendored trees (`lib/<name>/...`) are not
scanned; `lib/VENDORED.md` is. Files that contain a NUL byte are binary and
skipped. The allowlist exempts listed paths from the ORIGIN_NAME rule only;
an allowlist entry that is not a scanned path is a finding.
"""

import argparse
import os
import re
import stat
import subprocess
import sys
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import cli  # noqa: E402

TOOL = "tree_scan"
DEFAULT_ALLOWLIST = cli.REPO_ROOT / "scripts" / "tools" / "tree_scan_allowlist.txt"
VENDORED_DIR = "lib"
VENDORED_MIN_PARTS = 3
ALLOWLISTED_RULE = "ORIGIN_NAME"
ATTRIBUTION_RULE = "TOOL_NAME"
ATTRIBUTION_FILES = frozenset({"AUTHORS", "NOTICE", "README.md"})

_TOOL_WORDS = (
    "clau" + "de",
    "co" + "dex",
    "anthro" + "pic",
    "open" + "ai",
    "fa" + "ble",
    "op" + "us",
    "son" + "net",
    "hai" + "ku",
    "as" + "tra",
)
_COST_PHRASES = ("1," + "5\N{MULTIPLICATION SIGN}", "1." + "5x", "<=" + " Safe", "\N{LESS-THAN OR EQUAL TO}" + " Safe")

#: Rules in normative order: (ID, pattern). The IDs are part of the interface.
RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ORIGIN_NAME", re.compile("(?i)" + "miner" + "va")),
    ("INTERNAL_VERSION", re.compile("(?i)" + "gla" + r"ux[\s_-]*v[1-4]\b")),
    ("DECISION_ID", re.compile(r"\bD" + r"-\d{2,4}\b")),
    ("HOME_PATH", re.compile(re.escape("/Us" + "ers/"))),
    ("HOST_DIR", re.compile(re.escape("Crau" + "do"))),
    ("TOOL_NAME", re.compile(r"(?i)\b(" + "|".join(_TOOL_WORDS) + r")\b")),
    ("VM_SKIP", re.compile(re.escape("vm." + "skip"))),
    ("VM_FFI", re.compile(re.escape("vm." + "ffi"))),
    ("FFI_FLAG", re.compile(re.escape("--" + "ffi"))),
    ("COST_RULE", re.compile("|".join(re.escape(phrase) for phrase in _COST_PHRASES))),
)


@dataclass(frozen=True, slots=True)
class Finding:
    """One finding of a scanned file, sortable within that file."""

    line: int
    rule_index: int
    text: str


def _parser() -> cli.StrictArgumentParser:
    """Build the command-line parser."""
    parser = cli.StrictArgumentParser(TOOL)
    parser.add_argument("--root", default=str(cli.REPO_ROOT))
    parser.add_argument("--paths-file")
    parser.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    return parser


def _read_allowlist(argument: str) -> set[str]:
    """Return the allowlist entries: stripped lines that are neither blank nor comments."""
    path = Path(argument)
    if not path.is_file():
        raise cli.ToolError("ALLOWLIST_MISSING", argument)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise cli.ToolError("ALLOWLIST_UNREADABLE", argument) from exc
    entries = (line.strip() for line in text.split("\n"))
    return {entry for entry in entries if entry and not entry.startswith("#")}


def _listed_paths(root: Path, paths_file: str | None) -> list[str]:
    """Return the listed paths, from the paths file or from `git ls-files -z`."""
    if paths_file is not None:
        try:
            text = Path(paths_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise cli.ToolError("PATHS_FILE_UNREADABLE", paths_file) from exc
        return [line for line in text.split("\n") if line.strip()]
    environment = dict(os.environ, PWD=os.path.abspath(root))
    try:
        result = subprocess.run(["git", "ls-files", "-z"], cwd=root, env=environment, capture_output=True, check=False)
    except OSError as exc:
        raise cli.ToolError("GIT", "ls-files failed") from exc
    if result.returncode != 0:
        raise cli.ToolError("GIT", "ls-files failed")
    return [os.fsdecode(entry) for entry in result.stdout.split(b"\0") if entry]


def _is_canonical(path: str) -> bool:
    """True for a plain root-relative POSIX path, as `git ls-files` prints it."""
    return "\0" not in path and all(part not in ("", ".", "..") for part in path.split("/"))


def _is_vendored(path: str) -> bool:
    """True for canonical paths inside a vendored tree: `lib/<name>/...`.

    A non-canonical path (such as `lib/x/../../src/a`) is never excluded, so it
    cannot hide a file from the scan; it is rejected as UNREADABLE instead.
    """
    parts = path.split("/")
    return _is_canonical(path) and len(parts) >= VENDORED_MIN_PARTS and parts[0] == VENDORED_DIR


def _read_listed(root: Path, path: str) -> bytes:
    """Read one listed path, which must be a regular file inside the root."""
    unreadable = cli.ToolError("UNREADABLE", path)
    if not _is_canonical(path):
        raise unreadable
    candidate = root / PurePosixPath(path)
    try:
        if not stat.S_ISREG(os.lstat(candidate).st_mode):
            raise unreadable
        if not candidate.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
            raise unreadable
        return candidate.read_bytes()
    except OSError as exc:
        raise unreadable from exc


def _newline_offsets(text: str) -> list[int]:
    """Return the offsets of the line feeds of `text`, in increasing order."""
    return [index for index, char in enumerate(text) if char == "\n"]


def _rule_lines(pattern: re.Pattern[str], text: str, newlines: list[int]) -> list[int]:
    """Return every line (1-based) on which a match of `pattern` starts.

    The search runs on the whole text, so a match may span lines; it is counted
    on the line of its first character. After a match the search resumes at the
    next line, since one finding per line is enough.
    """
    lines: list[int] = []
    position = 0
    while (match := pattern.search(text, position)) is not None:
        line_index = bisect_right(newlines, match.start())
        lines.append(line_index + 1)
        if line_index >= len(newlines):
            break
        position = newlines[line_index] + 1
    return lines


def _scan_text(path: str, text: str, allowlisted: bool) -> list[Finding]:
    """Return the pattern findings of one decoded file."""
    newlines = _newline_offsets(text)
    findings: list[Finding] = []
    for index, (rule, pattern) in enumerate(RULES):
        if allowlisted and rule == ALLOWLISTED_RULE:
            continue
        if rule == ATTRIBUTION_RULE and path in ATTRIBUTION_FILES:
            continue
        findings += [Finding(line, index, f"{rule}: {path}:{line}") for line in _rule_lines(pattern, text, newlines)]
    return sorted(findings, key=lambda finding: (finding.line, finding.rule_index))


def _run(args: argparse.Namespace) -> tuple[list[str], str]:
    """Scan every listed, non-vendored path."""
    allowlist = _read_allowlist(args.allowlist)
    root = Path(args.root)
    scanned = sorted({path for path in _listed_paths(root, args.paths_file) if not _is_vendored(path)})
    # Read everything first: an unreadable path ends the run before any finding.
    contents = {path: _read_listed(root, path) for path in scanned}

    findings = [f"ALLOWLIST_STALE: {entry}" for entry in sorted(allowlist - set(scanned))]
    count = 0
    for path in scanned:
        raw = contents[path]
        if b"\0" in raw:
            continue
        count += 1
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"ENCODING: {path}")
            continue
        findings += [finding.text for finding in _scan_text(path, text, path in allowlist)]
    return findings, f"OK {count} files scanned"


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    return cli.run(TOOL, argv, _parser(), _run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
