"""Exercise repository scanning with temporary, explicitly listed files."""

import shlex
from pathlib import Path

import pytest

from scripts.tools.test_codehash_lock import Main, assert_cli, assert_result

ORIGIN = "miner" + "va"
VERSION = "glaux" + " v" + "3"
DECISION = "D" + "-123"
HOME = "/Us" + "ers/"
HOST = "Crau" + "do"
TOOL_WORDS = [
    "clau" + "de",
    "co" + "dex",
    "anthro" + "pic",
    "open" + "ai",
    "fa" + "ble",
    "op" + "us",
    "son" + "net",
    "hai" + "ku",
    "as" + "tra",
]
SKIP = "vm." + "skip"
FOREIGN = "vm." + "ffi"
FLAG = "--" + "ffi"
COSTS = ["1," + "5×", "1." + "5x", "<=" + " Safe", "≤" + " Safe"]
PATTERNS = [
    ("ORIGIN_NAME", ORIGIN),
    ("INTERNAL_VERSION", VERSION),
    ("DECISION_ID", DECISION),
    ("HOME_PATH", HOME),
    ("HOST_DIR", HOST),
    ("TOOL_NAME", TOOL_WORDS[0]),
    ("VM_SKIP", SKIP),
    ("VM_FFI", FOREIGN),
    ("FFI_FLAG", FLAG),
    ("COST_RULE", COSTS[0]),
]


@pytest.fixture
def scan_main() -> Main:
    """Keep import failures at execution time while the tool is absent."""
    from scripts.tools import tree_scan

    return tree_scan.main


def scan_args(
    tmp_path: Path,
    files: dict[str, str | bytes],
    allow: str = "",
    paths: list[str] | None = None,
) -> list[str]:
    """Build a temporary tree and explicit path list outside that tree."""
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    allowlist, listing = tmp_path / "allowlist.txt", tmp_path / "paths.txt"
    allowlist.write_text(allow, encoding="utf-8")
    listing.write_text("\n".join(list(files) if paths is None else paths) + "\n", encoding="utf-8")
    return [
        "--root",
        str(root),
        "--paths-file",
        str(listing),
        "--allowlist",
        str(allowlist),
    ]


def single_pattern(main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], code: str, text: str) -> None:
    """Require exactly one finding at the first character's line."""
    argv = scan_args(tmp_path, {"sample.txt": "safe\n" + text + "\n"})
    assert_result(main, argv, capsys, "tree_scan", 1, [f"{code}: sample.txt:2"])


@pytest.mark.parametrize("text", [ORIGIN, ORIGIN.upper(), ORIGIN.title()])
def test_origin_name_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str) -> None:
    """The origin pattern is case insensitive."""
    single_pattern(scan_main, tmp_path, capsys, "ORIGIN_NAME", text)


@pytest.mark.parametrize(
    "text",
    ["glaux" + separator + "v" + digit for separator in ("", " ", "_", "-", " _-- ") for digit in ("1", "2", "3", "4")]
    + [VERSION.upper(), VERSION.title()],
)
def test_internal_version_exact_line(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    """Each permitted separator and version digit is detected."""
    single_pattern(scan_main, tmp_path, capsys, "INTERNAL_VERSION", text)


def test_internal_version_whitespace_crosses_newline(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Whole-text matching reports the start line rather than the last line."""
    single_pattern(scan_main, tmp_path, capsys, "INTERNAL_VERSION", "glaux" + "\n\t v" + "3")


@pytest.mark.parametrize("digits", ["12", "123", "1234"])
def test_decision_id_exact_line(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], digits: str
) -> None:
    """All supported digit widths match at identifier boundaries."""
    single_pattern(scan_main, tmp_path, capsys, "DECISION_ID", "D" + "-" + digits)


def test_home_path_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A path prefix alone is sufficient to trigger the path rule."""
    single_pattern(scan_main, tmp_path, capsys, "HOME_PATH", HOME)


def test_host_dir_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The host directory spelling is a literal match."""
    single_pattern(scan_main, tmp_path, capsys, "HOST_DIR", HOST)


@pytest.mark.parametrize("word", TOOL_WORDS)
@pytest.mark.parametrize("case", ["lower", "upper", "title"])
def test_tool_name_exact_line(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    word: str,
    case: str,
) -> None:
    """Every tool-name alternative is matched without regard to case."""
    single_pattern(scan_main, tmp_path, capsys, "TOOL_NAME", getattr(word, case)())


def test_vm_skip_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The skip member expression is detected literally."""
    single_pattern(scan_main, tmp_path, capsys, "VM_SKIP", SKIP)


def test_vm_ffi_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The foreign-call member expression is detected literally."""
    single_pattern(scan_main, tmp_path, capsys, "VM_FFI", FOREIGN)


def test_ffi_flag_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The forbidden CLI flag is detected independently of member expressions."""
    single_pattern(scan_main, tmp_path, capsys, "FFI_FLAG", FLAG)


@pytest.mark.parametrize("text", COSTS)
def test_cost_rule_exact_line(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str) -> None:
    """Each literal cost-policy phrase maps to the same pattern identifier."""
    single_pattern(scan_main, tmp_path, capsys, "COST_RULE", text)


@pytest.mark.parametrize(
    "text",
    [
        DECISION.lower(),
        HOME.lower(),
        HOST.lower(),
        SKIP.upper(),
        FOREIGN.upper(),
        FLAG.upper(),
        COSTS[1].upper(),
        COSTS[2].lower(),
        COSTS[3].lower(),
    ],
)
def test_case_sensitive_patterns_do_not_match_other_case(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    """Literal case-sensitive rules must not become case-insensitive."""
    argv = scan_args(tmp_path, {"sample.txt": text})
    assert_result(scan_main, argv, capsys, "tree_scan", 0, ["OK 1 files scanned"])


@pytest.mark.parametrize(
    "text",
    [
        "glaux" + " v5",
        "glaux" + " v33",
        "glaux" + " v3x",
        "D" + "-1",
        "D" + "-12345",
        "x" + DECISION,
        DECISION + "x",
        "x" + TOOL_WORDS[0],
        TOOL_WORDS[0] + "x",
        "vmXskip",
        "vmXffi",
    ],
)
def test_pattern_boundaries_do_not_overmatch(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    """Word boundaries, literal dots and digit ranges constrain findings."""
    argv = scan_args(tmp_path, {"sample.txt": text})
    assert_result(scan_main, argv, capsys, "tree_scan", 0, ["OK 1 files scanned"])


def test_empty_and_clean_trees(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Blank listing lines are ignored and ordinary files count once."""
    argv = scan_args(tmp_path, {}, paths=["", ""])
    assert_result(scan_main, argv, capsys, "tree_scan", 0, ["OK 0 files scanned"])
    argv = scan_args(tmp_path, {"a.txt": "safe\n", "b.txt": ""}, paths=["b.txt", "", "a.txt"])
    assert_result(scan_main, argv, capsys, "tree_scan", 0, ["OK 2 files scanned"])


def test_all_pattern_findings_line_then_pattern_order_deduplicated(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Text occurrence order never overrides the normative pattern order."""
    hostile = " ".join(value + " " + value for _, value in reversed(PATTERNS))
    argv = scan_args(
        tmp_path,
        {"z.txt": ORIGIN + "\n" + FLAG, "a.txt": hostile + "\n" + ORIGIN},
        paths=["z.txt", "a.txt"],
    )
    assert_result(
        scan_main,
        argv,
        capsys,
        "tree_scan",
        1,
        [
            *[f"{code}: a.txt:1" for code, _ in PATTERNS],
            "ORIGIN_NAME: a.txt:2",
            "ORIGIN_NAME: z.txt:1",
            "FFI_FLAG: z.txt:2",
        ],
    )


def test_allowlist_exempts_origin_name_only(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Whitespace and comments in the allowlist do not exempt other rules."""
    argv = scan_args(
        tmp_path,
        {"a.txt": " ".join(value for _, value in PATTERNS)},
        allow="\n# explanatory comment\n  a.txt  \n",
    )
    assert_result(
        scan_main,
        argv,
        capsys,
        "tree_scan",
        1,
        [f"{code}: a.txt:1" for code, _ in PATTERNS[1:]],
    )


def test_allowlist_stale_before_encoding_and_sorted_findings(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Stale entries precede path-sorted content and encoding diagnostics."""
    argv = scan_args(
        tmp_path,
        {"z.txt": FLAG, "a.txt": b"\xff", "b.txt": ORIGIN},
        allow="z-missing\na-missing\n",
    )
    assert_result(
        scan_main,
        argv,
        capsys,
        "tree_scan",
        1,
        [
            "ALLOWLIST_STALE: a-missing",
            "ALLOWLIST_STALE: z-missing",
            "ENCODING: a.txt",
            "ORIGIN_NAME: b.txt:1",
            "FFI_FLAG: z.txt:1",
        ],
    )


def test_vendored_trees_excluded_but_manifest_scanned(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only paths starting with the library directory and having depth three are excluded."""
    argv = scan_args(
        tmp_path,
        {
            "lib/pkg/a.txt": ORIGIN,
            "lib/VENDORED.md": ORIGIN,
            "other/lib/pkg.txt": ORIGIN,
        },
        paths=[
            "lib/pkg/not-present.txt",
            "lib/pkg/a.txt",
            "other/lib/pkg.txt",
            "lib/VENDORED.md",
        ],
    )
    assert_result(
        scan_main,
        argv,
        capsys,
        "tree_scan",
        1,
        ["ORIGIN_NAME: lib/VENDORED.md:1", "ORIGIN_NAME: other/lib/pkg.txt:1"],
    )


def test_allowlist_stale_for_excluded_or_unlisted_path(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An existing file is stale when excluded or absent from the listing."""
    argv = scan_args(
        tmp_path,
        {"lib/pkg/a.txt": ORIGIN, "unlisted.txt": "safe"},
        allow="unlisted.txt\nlib/pkg/a.txt\n",
        paths=["lib/pkg/a.txt"],
    )
    assert_result(
        scan_main,
        argv,
        capsys,
        "tree_scan",
        1,
        ["ALLOWLIST_STALE: lib/pkg/a.txt", "ALLOWLIST_STALE: unlisted.txt"],
    )


def test_binary_skipped_and_not_counted(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A NUL makes the entire file binary even if other bytes are forbidden or invalid."""
    argv = scan_args(tmp_path, {"binary.dat": ORIGIN.encode() + b"\x00\xff", "a.txt": "safe"})
    assert_result(scan_main, argv, capsys, "tree_scan", 0, ["OK 1 files scanned"])


@pytest.mark.parametrize("raw", [b"\xff", b"\xc3", b"\xc0\xaf", b"ok\n\xed\xa0\x80"])
def test_encoding_invalid_utf8(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], raw: bytes) -> None:
    """Invalid byte sequences yield one encoding finding for the whole file."""
    argv = scan_args(tmp_path, {"a.txt": raw})
    assert_result(scan_main, argv, capsys, "tree_scan", 1, ["ENCODING: a.txt"])


def test_allowlist_missing_precedes_unreadable_path(
    scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The allowlist is mandatory even before listed paths can be checked."""
    argv = scan_args(tmp_path, {}, paths=["not-present.txt"])
    allowlist = tmp_path / "allowlist.txt"
    allowlist.unlink()
    assert_result(scan_main, argv, capsys, "tree_scan", 2, [f"ALLOWLIST_MISSING: {allowlist}"])


@pytest.mark.parametrize("kind", ["missing", "directory", "outside"])
def test_unreadable_listed_path(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    """Reject missing, nonregular and escaping listed paths."""
    name = "../outside.txt" if kind == "outside" else "bad.txt"
    argv = scan_args(tmp_path, {}, paths=[name])
    root = tmp_path / "root"
    if kind == "directory":
        (root / name).mkdir()
    elif kind == "outside":
        (tmp_path / "outside.txt").write_bytes(b"safe")
    assert_result(scan_main, argv, capsys, "tree_scan", 2, [f"UNREADABLE: {name}"])


def fake_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    """Provide a local process fixture instead of creating a repository."""
    directory = tmp_path / "bin"
    directory.mkdir()
    command = directory / "git"
    command.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    command.chmod(0o755)
    monkeypatch.setenv("PATH", str(directory))


def test_git_failure_returns_2(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Failure to enumerate tracked paths is not a clean empty scan."""
    argv = scan_args(tmp_path, {})
    fake_git(tmp_path, monkeypatch, "exit 17\n")
    assert_result(scan_main, argv[:2] + argv[4:], capsys, "tree_scan", 2, ["GIT: ls-files failed"])


def test_git_default_null_delimited_listing_and_root_cwd(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default enumerator uses a NUL-delimited list and the requested root."""
    argv = scan_args(tmp_path, {"with space.txt": "safe", "a.txt": "safe"})
    body = (
        'test "$1" = ls-files && test "$2" = -z && test "$#" = 2 || exit 19\n'
        + 'test "$PWD" = '
        + shlex.quote(str(tmp_path / "root"))
        + " || exit 20\n"
        + "printf 'with space.txt\\000a.txt\\000'\n"
    )
    fake_git(tmp_path, monkeypatch, body)
    assert_result(scan_main, argv[:2] + argv[4:], capsys, "tree_scan", 0, ["OK 2 files scanned"])


@pytest.mark.parametrize("argv", [["--unknown"], ["--root"], ["--paths-file"], ["--allowlist"]])
def test_usage_invalid_arguments_return_2(scan_main: Main, capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    """Usage errors obey the same exact single-line error protocol."""
    assert_result(scan_main, argv, capsys, "tree_scan", 2, ["USAGE: invalid arguments"])


def test_cli_standalone_empty(scan_main: Main, tmp_path: Path) -> None:
    """The direct script reads explicit paths without requiring a repository."""
    argv = scan_args(tmp_path, {})
    assert_cli("tree_scan", argv, tmp_path, 0, ["tree_scan: OK 0 files scanned"], [])


def test_cli_standalone_findings_and_errors_propagate_return_code(scan_main: Main, tmp_path: Path) -> None:
    """The direct script exits 1 on findings and 2 on environment errors."""
    argv = scan_args(tmp_path, {"a.txt": HOST})
    assert_cli("tree_scan", argv, tmp_path, 1, [], ["tree_scan: HOST_DIR: a.txt:1", "tree_scan: FAIL 1 findings"])
    allowlist = tmp_path / "allowlist.txt"
    allowlist.unlink()
    assert_cli("tree_scan", argv, tmp_path, 2, [], [f"tree_scan: ALLOWLIST_MISSING: {allowlist}"])


@pytest.mark.parametrize("name", ["bad\0path", "lib/pkg/bad\0path"])
def test_unreadable_nul_path(scan_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str) -> None:
    """Malformed paths must return a protocol error, including under the vendor prefix."""
    argv = scan_args(tmp_path, {}, paths=[name])
    escaped = name.replace("\0", "\\x00")
    assert_result(scan_main, argv, capsys, "tree_scan", 2, [f"UNREADABLE: {escaped}"])


@pytest.mark.parametrize("path", ["AUTHORS", "NOTICE", "README.md"])
def test_attribution_files_allow_tool_names_only(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
) -> None:
    """Root attribution surfaces allow tool attribution but still reject non-attribution findings."""
    argv_ok = scan_args(tmp_path, {path: f"Built with {TOOL_WORDS[1]} and {TOOL_WORDS[0]}.\n"})
    assert_result(scan_main, argv_ok, capsys, "tree_scan", 0, ["OK 1 files scanned"])

    argv_bad = scan_args(tmp_path, {path: f"{PATTERNS[0][1]} and {TOOL_WORDS[1]}\n"})
    assert_result(scan_main, argv_bad, capsys, "tree_scan", 1, [f"{PATTERNS[0][0]}: {path}:1"])


@pytest.mark.parametrize("path", ["docs/README.md", "sample.txt"])
def test_non_attribution_paths_reject_tool_names(
    scan_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
) -> None:
    """Nested README files and ordinary paths still reject tool names."""
    argv = scan_args(tmp_path, {path: f"{TOOL_WORDS[1]}\n"})
    assert_result(scan_main, argv, capsys, "tree_scan", 1, [f"TOOL_NAME: {path}:1"])
