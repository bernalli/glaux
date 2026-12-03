"""Exercise independent malformed-input and filesystem failure properties."""

import json
import stat
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from scripts.tools import check_licences as lic
from scripts.tools import codehash_lock as lock
from scripts.tools import forge_artifacts as artifacts
from scripts.tools import profile_bytecode_identity as profile
from scripts.tools import tree_scan as tree
from scripts.tools.test_codehash_lock import artifact, assert_result, entry, write_json
from scripts.tools.test_tree_scan import scan_args

HEADER = "// SPDX-License-Identifier: MIT\n"


def invoke(
    tool: ModuleType,
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
    rc: int,
    lines: list[str],
) -> None:
    """Compare the complete public result protocol."""
    assert_result(tool.main, argv, capsys, tool.TOOL, rc, lines)


@pytest.fixture
def lock_case(tmp_path: Path) -> tuple[Path, Path, list[str]]:
    """Create an empty valid lock and output tree."""
    out, target = tmp_path / "out", tmp_path / "lock"
    out.mkdir()
    write_json(target, {"version": 1, "contracts": []})
    return out, target, ["--check", "--out", str(out), "--lock", str(target)]


@pytest.mark.parametrize("option", ["--chec", "-h", "--help"])
def test_usage_rejects_abbreviation_and_help(
    option: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The shared parser must not accept abbreviations or print help."""
    invoke(lock, [option], capsys, 2, ["USAGE: invalid arguments"])


def test_output_escapes_control_characters(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A decoded key containing a newline remains one diagnostic line."""
    _, target, argv = lock_case
    target.write_text('{"x\\ny":0,"x\\ny":1}', encoding="utf-8")
    invoke(lock, argv, capsys, 1, ["LOCK_PARSE: duplicate key 'x\\ny'"])


@pytest.mark.parametrize("kind", ["utf8", "integer", "depth"])
def test_lock_rejects_decode_limits(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    """Encoding, integer limits and nesting limits are distinct parse failures."""
    _, target, argv = lock_case
    if kind == "utf8":
        raw = b'"\xff"'
        detail = "invalid JSON at line 1 column 2"
    elif kind == "integer":
        limit = sys.get_int_max_str_digits()
        assert limit > 0
        raw = b"1" * (limit + 1)
        detail = "unsupported JSON value"
    else:
        depth = 10000
        raw = b"[" * depth + b"0" + b"]" * depth
        detail = "unsupported JSON value"
    target.write_bytes(raw)
    invoke(lock, argv, capsys, 1, [f"LOCK_PARSE: {detail}"])
    assert target.read_bytes() == raw


@pytest.mark.parametrize("kind", ["directory", "dangling"])
def test_lock_unreadable_is_not_missing_or_parse(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    """Existing unreadable paths retain the dedicated environment error."""
    _, target, argv = lock_case
    target.unlink()
    if kind == "directory":
        target.mkdir()
    else:
        target.symlink_to(target.parent / "absent")
    invoke(lock, argv, capsys, 2, [f"LOCK_UNREADABLE: {target}"])


@pytest.mark.parametrize("kind", ["utf8", "target-list", "target-string", "init", "runtime"])
def test_artifact_rejects_unmasked_schema_and_encoding(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    """Schema checks apply to nonselected objects and singleton non-object targets."""
    out, _, argv = lock_case
    data = artifact(source="test/A.sol")
    code = "ARTIFACT_SCHEMA"
    if kind == "utf8":
        raw = json.dumps(data)[:-1].encode() + b', "extra":"\xff"}'
        (out / "A.json").write_bytes(raw)
        code = "ARTIFACT_PARSE"
    else:
        if kind.startswith("target"):
            data["metadata"]["settings"]["compilationTarget"] = ["x"] if kind == "target-list" else "x"
        else:
            field = "bytecode" if kind == "init" else "deployedBytecode"
            data[field]["object"] = 7
        write_json(out / "A.json", data)
    invoke(lock, argv, capsys, 2, [f"{code}: A.json"])


def test_unlistable_output_is_not_empty(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed directory traversal must not produce an empty accepted build."""
    out, _, argv = lock_case

    def denied_walk(*args: Any, **kwargs: Any) -> list[Any]:
        callback = kwargs.get("onerror")
        if callback is not None:
            callback(PermissionError(13, "denied", str(out / "blocked")))
        return []

    monkeypatch.setattr(artifacts.os, "walk", denied_walk)
    invoke(lock, argv, capsys, 2, ["OUT_UNREADABLE: blocked"])


@pytest.mark.parametrize("mixed_links", [False, True])
def test_duplicate_names_suppress_mismatch_and_collect_any_link(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    mixed_links: bool,
) -> None:
    """Duplicate detection and any-member link detection are independent."""
    out, target, argv = lock_case
    write_json(out / "A.json", artifact())
    second = artifact()
    if mixed_links:
        second["bytecode"]["linkReferences"] = {"src/L.sol": {"L": []}}
    write_json(out / "B.json", second)
    write_json(target, {"version": 1, "contracts": [entry(runtime="0x00")]})
    lines = ["DUPLICATE_ARTIFACT: Alpha"]
    if mixed_links:
        lines.append("UNLINKED: Alpha")
    invoke(lock, argv, capsys, 1, lines)


@pytest.mark.parametrize("kind", ["duplicate", "unlinked"])
def test_profile_unusable_name_suppresses_different_bytes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    """Unusable groups report their cause without additional byte differences."""
    a, b = tmp_path / "a", tmp_path / "b"
    write_json(a / "A.json", artifact())
    write_json(b / "A.json", artifact(init="0x00", runtime="0x00"))
    if kind == "duplicate":
        write_json(a / "B.json", artifact())
        lines = ["DUPLICATE_ARTIFACT: Alpha: a"]
    else:
        data = artifact()
        data["bytecode"]["linkReferences"] = {"src/L.sol": {"L": []}}
        write_json(a / "A.json", data)
        lines = ["UNLINKED: Alpha"]
    invoke(profile, ["--a", str(a), "--b", str(b)], capsys, 1, lines)


def test_update_rejects_invalid_generated_name(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An artifact must not cause update to write an unreadable future lock."""
    out, target, argv = lock_case
    before = target.read_bytes()
    write_json(out / "A.json", artifact(name="$X"))
    invoke(
        lock,
        ["--update", *argv[1:]],
        capsys,
        1,
        ["LOCK_SCHEMA: contracts[0].name: invalid value"],
    )
    assert target.read_bytes() == before


def test_update_preserves_existing_mode(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Replacing a lock preserves its existing permissions."""
    _, target, argv = lock_case
    target.chmod(0o640)
    invoke(lock, ["--update", *argv[1:]], capsys, 0, ["UPDATED 0 contracts"])
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


@pytest.mark.parametrize("phase", ["create", "replace"])
def test_update_io_failure_preserves_lock_and_removes_temporary(
    lock_case: tuple[Path, Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    """Failed staging or replacement leaves the previous lock and no debris."""
    _, target, argv = lock_case
    before = target.read_bytes()
    names = sorted(path.name for path in target.parent.iterdir())

    def denied(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("denied")

    if phase == "create":
        monkeypatch.setattr(lock.tempfile, "mkstemp", denied)
    else:
        monkeypatch.setattr(lock.os, "replace", denied)
    invoke(lock, ["--update", *argv[1:]], capsys, 2, [f"LOCK_WRITE: {target}"])
    assert target.read_bytes() == before
    assert sorted(path.name for path in target.parent.iterdir()) == names


@pytest.mark.parametrize("path", ["./a.txt", "d//a.txt", "lib/x/../../a.txt"])
def test_scan_rejects_noncanonical_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
) -> None:
    """Normalization must not silently admit malformed or vendor-prefixed paths."""
    argv = scan_args(
        tmp_path,
        {"a.txt": "safe", "d/a.txt": "safe"},
        paths=[path],
    )
    invoke(tree, argv, capsys, 2, [f"UNREADABLE: {path}"])


@pytest.mark.parametrize("parent_link", [False, True])
def test_scan_rejects_file_links_and_escaping_parent_links(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    parent_link: bool,
) -> None:
    """A regular resolved file does not authorize a linked file or an outside parent."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.txt").write_text("safe", encoding="utf-8")
    name = "linked/a.txt" if parent_link else "linked.txt"
    argv = scan_args(tmp_path, {}, paths=[name])
    root = tmp_path / "root"
    if parent_link:
        (root / "linked").symlink_to(outside, target_is_directory=True)
    else:
        (root / "target.txt").write_text("safe", encoding="utf-8")
        (root / name).symlink_to(root / "target.txt")
    invoke(tree, argv, capsys, 2, [f"UNREADABLE: {name}"])


@pytest.mark.parametrize("kind", ["allow", "paths", "missing-paths", "git"])
def test_scan_rejects_unreadable_inputs_and_process_start(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    """Input decoding and process creation failures cannot become empty scans."""
    argv = scan_args(tmp_path, {})
    if kind == "git":

        def denied(*args: Any, **kwargs: Any) -> Any:
            raise FileNotFoundError("unavailable")

        monkeypatch.setattr(tree.subprocess, "run", denied)
        argv = argv[:2] + argv[4:]
        detail = "GIT: ls-files failed"
    else:
        target = tmp_path / ("allowlist.txt" if kind == "allow" else "paths.txt")
        if kind == "missing-paths":
            target.unlink()
        else:
            target.write_bytes(b"\xff")
        code = "ALLOWLIST_UNREADABLE" if kind == "allow" else "PATHS_FILE_UNREADABLE"
        detail = f"{code}: {target}"
    invoke(tree, argv, capsys, 2, [detail])


def test_scan_listing_blank_lines_dedup_and_literal_boundaries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Whitespace-only lines, duplicate paths and near-matches stay distinct."""
    text = "/Us" + "ers\n-" + "ffi"
    argv = scan_args(tmp_path, {"a.txt": text}, paths=["a.txt", " \t ", "a.txt"])
    invoke(tree, argv, capsys, 0, ["OK 1 files scanned"])


def test_source_root_symlink_is_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The source root itself may not redirect traversal."""
    target = tmp_path / "other"
    target.mkdir()
    (tmp_path / "src").symlink_to(target, target_is_directory=True)
    invoke(lic, ["--root", str(tmp_path)], capsys, 1, ["SYMLINK: src"])


@pytest.mark.parametrize("phase", ["scan", "read"])
def test_source_io_failure_is_not_clean(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    """Unreadable directories and source files are environment failures."""
    source = tmp_path / "src"
    source.mkdir()
    target = source / "A.sol"
    target.write_text(HEADER, encoding="utf-8")

    def denied(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("denied")

    if phase == "scan":
        monkeypatch.setattr(lic.os, "scandir", denied)
        detail = "src"
    else:
        original = Path.read_bytes

        def read_bytes(path: Path) -> bytes:
            if path == target:
                raise PermissionError("denied")
            return original(path)

        monkeypatch.setattr(Path, "read_bytes", read_bytes)
        detail = "src/A.sol"
    invoke(lic, ["--root", str(tmp_path)], capsys, 2, [f"UNREADABLE: {detail}"])


@pytest.mark.parametrize(
    "statement",
    [
        'import x as X from "src/B.sol";',
        'import * to X from "src/B.sol";',
        'import * as X to "src/B.sol";',
        'import {A} to "src/B.sol";',
        'import {A as , B} from "src/B.sol";',
        'import {A as as} from "src/B.sol";',
        'import "src/B.sol" as as;',
    ],
)
def test_import_rejects_independent_grammar_substitutions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    statement: str,
) -> None:
    """Each grammar guard fails without depending on another missing token."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text(HEADER + statement, encoding="utf-8")
    invoke(lic, ["--root", str(tmp_path)], capsys, 1, ["IMPORT_PARSE: src/A.sol:2"])


@pytest.mark.parametrize("quote", ["'", '"'])
def test_lex_rejects_newline_even_with_closing_quote(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    quote: str,
) -> None:
    """An eventual closing quote must not mask an earlier illegal newline."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text(HEADER + quote + "a\nb" + quote, encoding="utf-8")
    invoke(lic, ["--root", str(tmp_path)], capsys, 1, ["LEX: src/A.sol:2"])


def test_number_token_does_not_open_import(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A keyword suffix inside a number token is not an import statement."""
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text(HEADER + '1import "lib/x.sol";', encoding="utf-8")
    invoke(lic, ["--root", str(tmp_path)], capsys, 0, ["OK 1 files"])
