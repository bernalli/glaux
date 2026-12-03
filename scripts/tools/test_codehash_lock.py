"""Black-box lock protocol tests using synthetic compiler output only."""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

Main = Callable[[list[str]], int]
SOLC = "0.8.28+commit.7893614a"
FIELDS = ("name", "runtime_keccak", "initcode_keccak", "solc", "via_ir", "canonical")


def assert_cli(tool: str, argv: list[str], cwd: Path, rc: int, stdout: list[str], stderr: list[str]) -> None:
    """Verify a standalone invocation with exact process status and output lines."""
    script = Path(__file__).resolve().parent / (tool + ".py")
    result = subprocess.run(
        [sys.executable, str(script), *argv],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == rc
    assert result.stdout.splitlines() == stdout
    assert result.stderr.splitlines() == stderr


def assert_result(
    main: Main,
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
    tool: str,
    rc: int,
    lines: list[str],
) -> None:
    """Require exact status and both complete output streams, including summary."""
    actual = main(argv)
    captured = capsys.readouterr()
    assert actual == rc
    assert type(actual) is int
    if rc == 0:
        assert captured.out.splitlines() == [f"{tool}: {line}" for line in lines]
        assert captured.err.splitlines() == []
    else:
        expected = [f"{tool}: {line}" for line in lines]
        if rc == 1:
            expected.append(f"{tool}: FAIL {len(lines)} findings")
        assert captured.out.splitlines() == []
        assert captured.err.splitlines() == expected


def artifact(
    name: str = "Alpha",
    source: str = "src/Alpha.sol",
    init: str = "0x60016000",
    runtime: str = "0x6001",
    via_ir: bool | None = None,
) -> dict[str, Any]:
    """Construct the documented artifact fields without invoking a compiler."""
    settings: dict[str, Any] = {"compilationTarget": {source: name}}
    if via_ir is not None:
        settings["viaIR"] = via_ir
    return {
        "metadata": {"compiler": {"version": SOLC}, "settings": settings},
        "bytecode": {"object": init, "linkReferences": {}},
        "deployedBytecode": {"object": runtime, "linkReferences": {}},
    }


def write_json(path: Path, data: Any) -> None:
    """Write one synthetic document under the caller's temporary directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def entry(
    name: str = "Alpha",
    init: str = "0x60016000",
    runtime: str = "0x6001",
    via_ir: bool = False,
    canonical: bool = False,
) -> dict[str, Any]:
    """Compute expected hashes independently from the public hash primitive."""
    from eth_utils import keccak

    return {
        "name": name,
        "runtime_keccak": "0x" + keccak(bytes.fromhex(runtime[2:])).hex(),
        "initcode_keccak": "0x" + keccak(bytes.fromhex(init[2:])).hex(),
        "solc": SOLC,
        "via_ir": via_ir,
        "canonical": canonical,
    }


def plain_entry() -> dict[str, Any]:
    """Return a schema-valid entry without requiring hash calculation."""
    return dict(
        zip(
            FIELDS,
            ["Alpha", "0x" + "a" * 64, "0x" + "b" * 64, SOLC, False, False],
            strict=True,
        )
    )


def duplicate_json(document: Any, path: tuple[str | int, ...], key: str) -> str:
    """Encode a duplicate at a chosen nesting level, keeping other fields intact."""
    if not path:
        pairs = [f"{json.dumps(k)}:{json.dumps(v)}" for k, v in document.items()]
        pairs.append(f"{json.dumps(key)}:{json.dumps(document[key])}")
        return "{" + ",".join(pairs) + "}"
    head, *tail = path
    if isinstance(document, list):
        return (
            "["
            + ",".join(
                duplicate_json(value, tuple(tail), key) if i == head else json.dumps(value)
                for i, value in enumerate(document)
            )
            + "]"
        )
    return (
        "{"
        + ",".join(
            json.dumps(k) + ":" + (duplicate_json(v, tuple(tail), key) if k == head else json.dumps(v))
            for k, v in document.items()
        )
        + "}"
    )


ARTIFACT_DUPLICATES = [
    ((), "metadata"),
    (("metadata",), "settings"),
    (("metadata", "compiler"), "version"),
    (("metadata", "settings"), "viaIR"),
    (("metadata", "settings", "compilationTarget"), "src/Alpha.sol"),
    (("bytecode",), "object"),
    (("deployedBytecode",), "object"),
    (("bytecode", "linkReferences"), "src/Linked.sol"),
    (("bytecode", "linkReferences", "src/Linked.sol"), "Linked"),
    (("bytecode", "linkReferences", "src/Linked.sol", "Linked", 0), "start"),
    (("deployedBytecode", "linkReferences"), "src/Linked.sol"),
    (("deployedBytecode", "linkReferences", "src/Linked.sol"), "Linked"),
    (("deployedBytecode", "linkReferences", "src/Linked.sol", "Linked", 0), "length"),
]


def duplicate_artifact(path: tuple[str | int, ...], key: str) -> str:
    """Provide nested link references to exercise strict JSON parsing throughout."""
    data = artifact(via_ir=False)
    for field in ("bytecode", "deployedBytecode"):
        data[field]["linkReferences"] = {"src/Linked.sol": {"Linked": [{"start": 0, "length": 20}]}}
    return duplicate_json(data, path, key)


ARTIFACT_BAD_FIELDS = [
    (("metadata",), None),
    (("metadata",), "{}"),
    (("metadata", "compiler"), None),
    (("metadata", "compiler", "version"), ""),
    (("metadata", "compiler", "version"), 28),
    (("metadata", "settings"), []),
    (("metadata", "settings", "compilationTarget"), {}),
    (("metadata", "settings", "compilationTarget"), []),
    (
        ("metadata", "settings", "compilationTarget"),
        {"src/A.sol": "A", "src/B.sol": "B"},
    ),
    (("metadata", "settings", "compilationTarget"), {"src/A.sol": 7}),
    *[(("metadata", "settings", "viaIR"), value) for value in ("false", 0, 1, None, [])],
    *[((field,), value) for field in ("bytecode", "deployedBytecode") for value in (None, [])],
    *[
        ((field, "object"), value)
        for field in ("bytecode", "deployedBytecode")
        for value in (None, 1, True, [], "6000", "0x0", "0xzz", "0X00")
    ],
    *[
        ((field, "linkReferences"), value)
        for field in ("bytecode", "deployedBytecode")
        for value in (None, [], "{}", 0)
    ],
    (("deployedBytecode", "object"), ""),
]
ARTIFACT_MISSING_FIELDS = [
    ("metadata",),
    ("metadata", "compiler"),
    ("metadata", "compiler", "version"),
    ("metadata", "settings"),
    ("metadata", "settings", "compilationTarget"),
    ("bytecode",),
    ("bytecode", "object"),
    ("deployedBytecode",),
    ("deployedBytecode", "object"),
]


def replace_field(data: dict[str, Any], path: tuple[str, ...], value: Any, *, delete: bool = False) -> None:
    """Mutate a single fixture field, keeping the rejection cause isolated."""
    parent = data
    for key in path[:-1]:
        parent = parent[key]
    if delete:
        del parent[path[-1]]
    else:
        parent[path[-1]] = value


@pytest.fixture
def lock_main() -> Main:
    """Delay the production import so all blind cases can be collected."""
    from scripts.tools import codehash_lock

    return codehash_lock.main


@pytest.fixture
def lock_paths(tmp_path: Path) -> tuple[Path, Path]:
    """Create an empty lock and output directory."""
    out, lock = tmp_path / "out", tmp_path / "codehash.lock"
    out.mkdir()
    write_json(lock, {"version": 1, "contracts": []})
    return out, lock


def run_lock(
    main: Main,
    paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    rc: int,
    lines: list[str],
    mode: str = "--check",
    extra: list[str] | None = None,
) -> None:
    """Invoke only the specified public interface."""
    out, lock = paths
    assert_result(
        main,
        [mode, "--out", str(out), "--lock", str(lock), *(extra or [])],
        capsys,
        "codehash_lock",
        rc,
        lines,
    )


def test_check_empty_ignores_build_info_and_nonselected_artifacts(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Ignore build metadata, interfaces, abstracts and non-source targets."""
    out, _ = lock_paths
    write_json(out / "Interface.json", artifact(init="0x"))
    write_json(out / "Abstract.json", artifact(init=""))
    write_json(out / "Test.json", artifact(source="test/Test.sol"))
    write_json(out / "Similar.json", artifact(source="src2/Test.sol"))
    (out / "build-info").mkdir()
    (out / "build-info" / "bad.json").write_text("{", encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 0 contracts"])


def test_check_multicontract_hashes_compiler_and_default_via_ir(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Select by compilation target rather than artifact filename."""
    out, lock = lock_paths
    write_json(out / "Z.sol" / "Different.json", artifact(runtime="0x", init="0xABcd"))
    write_json(out / "A.sol" / "Other.json", artifact("Beta", "src/Beta.sol", via_ir=True))
    first = entry(init="0xabcd", runtime="0x", canonical=True)
    assert first["runtime_keccak"] == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    write_json(lock, {"version": 1, "contracts": [first, entry("Beta", via_ir=True)]})
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 2 contracts"])


@pytest.mark.parametrize("mode", ["--check", "--update"])
@pytest.mark.parametrize(
    "raw,detail",
    [
        ('{"version":1,"version":1,"contracts":[]}', "duplicate key 'version'"),
        *[
            (f'{{"version":{token},"contracts":[]}}', f"invalid constant '{token}'")
            for token in ("NaN", "Infinity", "-Infinity")
        ],
    ],
)
def test_lock_parse_duplicate_or_constant_keeps_original_bytes(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    mode: str,
    raw: str,
    detail: str,
) -> None:
    """Parsing findings stop both modes before rewriting the lock."""
    _, lock = lock_paths
    lock.write_text(raw, encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 1, [f"LOCK_PARSE: {detail}"], mode)
    assert lock.read_bytes() == raw.encode()


@pytest.mark.parametrize("field", FIELDS)
def test_lock_parse_duplicate_entry_field(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
) -> None:
    """Reject duplicate keys at the contract-entry nesting level."""
    _, lock = lock_paths
    lock.write_text(
        duplicate_json({"version": 1, "contracts": [plain_entry()]}, ("contracts", 0), field),
        encoding="utf-8",
    )
    run_lock(lock_main, lock_paths, capsys, 1, [f"LOCK_PARSE: duplicate key '{field}'"])


@pytest.mark.parametrize("offset", range(len('{\n  "version": 1,\n  "contracts": []\n}')))
def test_lock_parse_truncated_json_exact_position(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    offset: int,
) -> None:
    """Every prefix of a minimal lock reports the standard JSON error location."""
    _, lock = lock_paths
    raw = '{\n  "version": 1,\n  "contracts": []\n}'[:offset]
    lock.write_text(raw, encoding="utf-8")
    with pytest.raises(json.JSONDecodeError) as caught:
        json.loads(raw)
    exc = caught.value
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [f"LOCK_PARSE: invalid JSON at line {exc.lineno} column {exc.colno}"],
    )


@pytest.mark.parametrize(
    "data,details",
    [
        *[(v, ["top level must be an object"]) for v in ([], None, "lock", 1, True)],
        (
            {"z": 0, "a": 0},
            [
                "missing key 'version'",
                "missing key 'contracts'",
                "unexpected key 'a'",
                "unexpected key 'z'",
            ],
        ),
        *[({"version": v, "contracts": []}, ["version must be 1"]) for v in (True, False, 0, 2, 1.0, "1", None)],
        *[({"version": 1, "contracts": v}, ["contracts must be an array"]) for v in ({}, None, "[]", 1)],
        (
            {"version": 1, "contracts": [None, [], 1]},
            [f"contracts[{i}] must be an object" for i in range(3)],
        ),
        (
            {"version": 1, "contracts": [{"z": 0, "a": 0}]},
            [
                *[f"contracts[0]: missing field '{f}'" for f in FIELDS],
                "contracts[0]: unexpected field 'a'",
                "contracts[0]: unexpected field 'z'",
            ],
        ),
    ],
)
def test_lock_schema_top_level_and_field_order(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    data: Any,
    details: list[str],
) -> None:
    """Collect schema errors in normative rather than input key order."""
    write_json(lock_paths[1], data)
    run_lock(lock_main, lock_paths, capsys, 1, [f"LOCK_SCHEMA: {d}" for d in details])


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("mode", ["--check", "--update"])
def test_lock_schema_missing_field_preserves_lock(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    mode: str,
) -> None:
    """Every required contract field is independently mandatory."""
    data = plain_entry()
    del data[field]
    write_json(lock_paths[1], {"version": 1, "contracts": [data]})
    before = lock_paths[1].read_bytes()
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [f"LOCK_SCHEMA: contracts[0]: missing field '{field}'"],
        mode,
    )
    assert lock_paths[1].read_bytes() == before


@pytest.mark.parametrize(
    "field,value",
    [
        *[("name", v) for v in (7, True, "", "1Alpha", "A-B", "A B", "é", None, "Alpha\n")],
        *[
            (f, v)
            for f in ("runtime_keccak", "initcode_keccak")
            for v in (
                "0x" + "a" * 63,
                "0x" + "a" * 65,
                "0x" + "A" * 64,
                "a" * 64,
                "0X" + "a" * 64,
                "0x" + "g" * 64,
                "0x" + "a" * 64 + "\n",
                None,
                0,
            )
        ],
        *[("solc", v) for v in ("", None, 28, True)],
        *[(f, v) for f in ("via_ir", "canonical") for v in ("false", 0, 1, None, [])],
    ],
)
def test_lock_schema_invalid_value(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: Any,
) -> None:
    """Type and format guards are exercised one cause at a time."""
    data = plain_entry()
    data[field] = value
    write_json(lock_paths[1], {"version": 1, "contracts": [data]})
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [f"LOCK_SCHEMA: contracts[0].{field}: invalid value"],
    )


def test_lock_schema_combined_phase_order(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing, extra and invalid fields accumulate before any artifact inspection."""
    write_json(
        lock_paths[1],
        {
            "contracts": [{"canonical": 0, "name": 9, "z": 1, "a": 2}],
            "version": True,
            "z": 0,
            "a": 0,
        },
    )
    (lock_paths[0] / "bad.json").write_text("{", encoding="utf-8")
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [
            "LOCK_SCHEMA: unexpected key 'a'",
            "LOCK_SCHEMA: unexpected key 'z'",
            "LOCK_SCHEMA: version must be 1",
            *[f"LOCK_SCHEMA: contracts[0]: missing field '{f}'" for f in FIELDS[1:5]],
            "LOCK_SCHEMA: contracts[0]: unexpected field 'a'",
            "LOCK_SCHEMA: contracts[0]: unexpected field 'z'",
            "LOCK_SCHEMA: contracts[0].name: invalid value",
            "LOCK_SCHEMA: contracts[0].canonical: invalid value",
        ],
    )


@pytest.mark.parametrize(
    "names,details",
    [
        (["Zulu", "Alpha"], ["contracts not sorted by name"]),
        (
            ["Zulu", "Alpha", "Zulu", "Alpha", "Zulu"],
            ["duplicate contract name 'Alpha'", "duplicate contract name 'Zulu'"],
        ),
    ],
)
def test_lock_schema_duplicate_and_unsorted_names(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    names: list[str],
    details: list[str],
) -> None:
    """Duplicate diagnostics supersede the sorted-order diagnostic."""
    write_json(
        lock_paths[1],
        {"version": 1, "contracts": [dict(plain_entry(), name=n) for n in names]},
    )
    run_lock(lock_main, lock_paths, capsys, 1, [f"LOCK_SCHEMA: {d}" for d in details])


@pytest.mark.parametrize("path,key", ARTIFACT_DUPLICATES)
def test_artifact_parse_duplicate_at_every_level(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    path: tuple[str | int, ...],
    key: str,
) -> None:
    """Duplicate keys anywhere in an artifact are an environment error."""
    (lock_paths[0] / "A.json").write_text(duplicate_artifact(path, key), encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_PARSE: A.json"])


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_artifact_parse_nonfinite_constants(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    token: str,
) -> None:
    """Reject non-standard JSON even in otherwise ignored artifact fields."""
    raw = json.dumps(artifact())[:-1] + ', "extra": ' + token + "}"
    (lock_paths[0] / "A.json").write_text(raw, encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_PARSE: A.json"])


@pytest.mark.parametrize("offset", range(len(json.dumps(artifact()).encode("utf-8"))))
def test_artifact_parse_truncations(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    offset: int,
) -> None:
    """A truncated artifact stops discovery at the first sorted path."""
    (lock_paths[0] / "Z.json").write_text("{", encoding="utf-8")
    (lock_paths[0] / "A.json").write_text(json.dumps(artifact())[:offset], encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_PARSE: A.json"])


@pytest.mark.parametrize("path,value", ARTIFACT_BAD_FIELDS)
def test_artifact_schema_wrong_type_or_format(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    path: tuple[str, ...],
    value: Any,
) -> None:
    """Check all documented artifact field constraints."""
    data = artifact()
    replace_field(data, path, value)
    write_json(lock_paths[0] / "A.json", data)
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_SCHEMA: A.json"])


@pytest.mark.parametrize("path", ARTIFACT_MISSING_FIELDS)
def test_artifact_schema_missing_fields(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    path: tuple[str, ...],
) -> None:
    """Missing required nesting is an artifact schema error."""
    data = artifact()
    replace_field(data, path, None, delete=True)
    write_json(lock_paths[0] / "A.json", data)
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_SCHEMA: A.json"])


@pytest.mark.parametrize("data", [[], None, True, 1, "artifact"])
def test_artifact_schema_nonobject(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    data: Any,
) -> None:
    """Top-level JSON scalar and array artifacts are not usable compiler output."""
    write_json(lock_paths[0] / "A.json", data)
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_SCHEMA: A.json"])


@pytest.mark.parametrize("source,init", [("test/A.sol", "0x60"), ("src/I.sol", "0x"), ("src/I.sol", "")])
def test_artifact_schema_checked_before_selection(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    source: str,
    init: str,
) -> None:
    """Nonselected artifacts still require the basic metadata schema."""
    data = artifact(source=source, init=init)
    data["metadata"]["compiler"]["version"] = 7
    write_json(lock_paths[0] / "A.json", data)
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_SCHEMA: A.json"])


@pytest.mark.parametrize("which", ["lock", "out", "out-file"])
def test_lock_missing_or_out_missing_precedence(
    lock_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], which: str
) -> None:
    """Missing lock wins over a missing output directory in check mode."""
    out, lock = tmp_path / "out", tmp_path / "lock"
    if which != "lock":
        write_json(lock, {"version": 1, "contracts": []})
    if which == "out-file":
        out.write_bytes(b"")
    code, path = ("LOCK_MISSING", lock) if which == "lock" else ("OUT_MISSING", out)
    run_lock(lock_main, (out, lock), capsys, 2, [f"{code}: {path}"])


def test_mismatch_exact_json_values_and_field_order(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """All four independent differences produce exact JSON-rendered values."""
    out, lock = lock_paths
    write_json(out / "A.json", artifact(via_ir=True))
    before = entry(init="0x00", runtime="0x01")
    before["solc"] = "0.8.27"
    after = entry(via_ir=True)
    write_json(lock, {"version": 1, "contracts": [before]})
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [f"MISMATCH: Alpha.{f}: lock {json.dumps(before[f])} build {json.dumps(after[f])}" for f in FIELDS[1:5]],
    )


def test_duplicate_artifact_unlinked_missing_entry_stale_entry_sorted(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Group diagnostics by contract name, deduplicate and suppress mismatches."""
    out, lock = lock_paths
    data = artifact()
    data["deployedBytecode"]["linkReferences"] = {"src/L.sol": {"L": []}}
    for filename in ("Z.json", "A.json", "M.json"):
        write_json(out / filename, data)
    write_json(out / "B.json", artifact("Beta"))
    write_json(lock, {"version": 1, "contracts": [entry(runtime="0x00"), entry("Zulu")]})
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [
            "DUPLICATE_ARTIFACT: Alpha",
            "UNLINKED: Alpha",
            "MISSING_ENTRY: Beta",
            "STALE_ENTRY: Zulu",
        ],
    )


@pytest.mark.parametrize("field", ["bytecode", "deployedBytecode"])
@pytest.mark.parametrize("mode", ["--check", "--update"])
def test_unlinked_blocks_check_and_update(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    mode: str,
) -> None:
    """Either link-reference object independently blocks acceptance."""
    out, lock = lock_paths
    data = artifact()
    data[field]["linkReferences"] = {"src/L.sol": {"L": [{"start": 0, "length": 20}]}}
    write_json(out / "A.json", data)
    write_json(lock, {"version": 1, "contracts": [entry(runtime="0x00")]})
    before = lock.read_bytes()
    run_lock(lock_main, lock_paths, capsys, 1, ["UNLINKED: Alpha"], mode)
    assert lock.read_bytes() == before


def test_duplicate_artifact_blocks_update(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """An ambiguous build cannot replace a valid existing lock."""
    out, lock = lock_paths
    for filename in ("A.json", "B.json", "C.json"):
        write_json(out / filename, artifact())
    before = lock.read_bytes()
    run_lock(lock_main, lock_paths, capsys, 1, ["DUPLICATE_ARTIFACT: Alpha"], "--update")
    assert lock.read_bytes() == before


@pytest.mark.parametrize("existing", [False, True])
def test_update_sorted_exact_bytes_and_canonical_carryover(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    existing: bool,
) -> None:
    """Serialize exact field order, indentation and final newline for every entry."""
    out, lock = lock_paths
    if existing:
        write_json(lock, {"version": 1, "contracts": [entry("Beta", canonical=True)]})
    else:
        lock.unlink()
    write_json(out / "A.json", artifact("Beta"))
    write_json(out / "Z.json", artifact())
    expected = {"version": 1, "contracts": [entry(), entry("Beta", canonical=existing)]}
    run_lock(lock_main, lock_paths, capsys, 0, ["UPDATED 2 contracts"], "--update")
    assert lock.read_bytes() == (json.dumps(expected, indent=2, ensure_ascii=True) + "\n").encode()
    assert sorted(p.name for p in lock.parent.iterdir()) == ["codehash.lock", "out"]


@pytest.mark.parametrize("change", ["runtime_keccak", "initcode_keccak", "solc", "via_ir", "remove"])
@pytest.mark.parametrize("allow", [False, True])
def test_canonical_change_each_field_and_removal(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    change: str,
    allow: bool,
) -> None:
    """Canonical changes require the explicit update-only override."""
    out, lock = lock_paths
    original = entry(canonical=True)
    if change != "remove":
        data = artifact()
        if change == "runtime_keccak":
            data["deployedBytecode"]["object"] = "0x00"
        elif change == "initcode_keccak":
            data["bytecode"]["object"] = "0x00"
        elif change == "solc":
            data["metadata"]["compiler"]["version"] = "0.8.29"
        else:
            data["metadata"]["settings"]["viaIR"] = True
        write_json(out / "A.json", data)
    write_json(lock, {"version": 1, "contracts": [original]})
    before = lock.read_bytes()
    if not allow:
        run_lock(lock_main, lock_paths, capsys, 1, ["CANONICAL_CHANGE: Alpha"], "--update")
        assert lock.read_bytes() == before
    else:
        updated = entry(
            canonical=True,
            init="0x00" if change == "initcode_keccak" else "0x60016000",
            runtime="0x00" if change == "runtime_keccak" else "0x6001",
            via_ir=change == "via_ir",
        )
        if change == "solc":
            updated["solc"] = "0.8.29"
        entries = [] if change == "remove" else [updated]
        run_lock(
            lock_main,
            lock_paths,
            capsys,
            0,
            [f"UPDATED {len(entries)} contracts"],
            "--update",
            ["--allow-canonical-change"],
        )
        assert lock.read_bytes() == (json.dumps({"version": 1, "contracts": entries}, indent=2) + "\n").encode()


def test_canonical_change_multiple_names_sorted(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """All protected removals are reported and no partial update is performed."""
    write_json(
        lock_paths[1],
        {
            "version": 1,
            "contracts": [
                entry("Alpha", canonical=True),
                entry("Zulu", canonical=True),
            ],
        },
    )
    before = lock_paths[1].read_bytes()
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        ["CANONICAL_CHANGE: Alpha", "CANONICAL_CHANGE: Zulu"],
        "--update",
    )
    assert lock_paths[1].read_bytes() == before


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--check", "--update"],
        ["--check", "--allow-canonical-change"],
        ["--check", "--unknown"],
        ["--update", "--out"],
    ],
)
def test_usage_invalid_arguments_return_2(lock_main: Main, capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    """Usage failures follow the single-line error protocol without SystemExit."""
    assert_result(lock_main, argv, capsys, "codehash_lock", 2, ["USAGE: invalid arguments"])


def test_update_noncanonical_changes_and_stale_removal(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Unprotected entries may change or disappear without the canonical override."""
    out, lock = lock_paths
    write_json(lock, {"version": 1, "contracts": [entry(runtime="0x00"), entry("Zulu")]})
    write_json(out / "A.json", artifact())
    run_lock(lock_main, lock_paths, capsys, 0, ["UPDATED 1 contracts"], "--update")
    assert lock.read_bytes() == (json.dumps({"version": 1, "contracts": [entry()]}, indent=2) + "\n").encode()


def test_optional_link_references_absent_and_extra_artifact_fields_allowed(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only lock schemas are closed; compiler artifacts can carry unrelated metadata."""
    out, lock = lock_paths
    data = artifact()
    data["abi"] = []
    data["metadata"]["extra"] = {"optimizer": True}
    for field in ("bytecode", "deployedBytecode"):
        del data[field]["linkReferences"]
    write_json(out / "A.json", data)
    write_json(lock, {"version": 1, "contracts": [entry()]})
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 1 contracts"])


def test_nonselected_artifacts_need_strings_but_not_hex(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """The strict bytecode format rule applies only to selected source contracts."""
    write_json(
        lock_paths[0] / "Test.json",
        artifact(source="test/A.sol", init="placeholder", runtime="also-text"),
    )
    write_json(lock_paths[0] / "Interface.json", artifact(init="0x", runtime="placeholder"))
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 0 contracts"])


@pytest.mark.parametrize("mode", ["--check", "--update"])
def test_cli_standalone_empty(lock_main: Main, lock_paths: tuple[Path, Path], tmp_path: Path, mode: str) -> None:
    """The script works directly outside the repository working directory."""
    out, lock = lock_paths
    word = "OK" if mode == "--check" else "UPDATED"
    assert_cli(
        "codehash_lock",
        [mode, "--out", str(out), "--lock", str(lock)],
        tmp_path,
        0,
        [f"codehash_lock: {word} 0 contracts"],
        [],
    )


def test_update_atomic_same_directory_replacement(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Observe the filesystem rename without assuming how the tool imports replace."""
    out, lock = lock_paths
    write_json(out / "A.json", artifact())
    before = lock.read_bytes()
    expected = (json.dumps({"version": 1, "contracts": [entry()]}, indent=2) + "\n").encode()
    replacements: list[tuple[Path, Path, bytes, bytes]] = []
    active = True

    def observe(event: str, args: tuple[Any, ...]) -> None:
        """Record the old destination and complete staged bytes just before rename."""
        if not active or event != "os.rename":
            return
        source, destination = (Path(os.fsdecode(value)).absolute() for value in args[:2])
        if destination == lock.absolute():
            replacements.append((source, destination, lock.read_bytes(), source.read_bytes()))

    sys.addaudithook(observe)
    try:
        run_lock(lock_main, lock_paths, capsys, 0, ["UPDATED 1 contracts"], "--update")
    finally:
        active = False
    assert len(replacements) == 1
    source, destination, old_bytes, staged_bytes = replacements[0]
    assert source != destination
    assert source.parent == lock.parent
    assert destination == lock
    assert old_bytes == before
    assert staged_bytes == expected
    assert lock.read_bytes() == expected
    assert source.exists() is False


@pytest.mark.parametrize("problem", ["duplicate", "unlinked"])
def test_duplicate_artifact_or_unlinked_does_not_hide_missing_entry(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    problem: str,
) -> None:
    """Only mismatches are suppressed for unusable artifacts, not missing lock entries."""
    out, _ = lock_paths
    data = artifact()
    if problem == "duplicate":
        write_json(out / "B.json", data)
        code = "DUPLICATE_ARTIFACT"
    else:
        data["bytecode"]["linkReferences"] = {"src/L.sol": {"L": []}}
        code = "UNLINKED"
    write_json(out / "A.json", data)
    run_lock(lock_main, lock_paths, capsys, 1, [f"{code}: Alpha", "MISSING_ENTRY: Alpha"])


def test_lock_parse_nested_constant_precedes_schema(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Nonfinite data nested inside a contract is caught before schema validation."""
    raw = json.dumps({"version": 1, "contracts": [plain_entry()]})
    raw = raw.replace('"canonical": false', '"canonical": NaN')
    lock_paths[1].write_text(raw, encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 1, ["LOCK_PARSE: invalid constant 'NaN'"])


def test_cli_standalone_findings_and_errors_propagate_return_code(
    lock_main: Main, lock_paths: tuple[Path, Path], tmp_path: Path
) -> None:
    """The direct script exits with the protocol code, not only on success."""
    out, lock = lock_paths
    lock.write_text('{"version":1,"version":1,"contracts":[]}', encoding="utf-8")
    assert_cli(
        "codehash_lock",
        ["--check", "--out", str(out), "--lock", str(lock)],
        tmp_path,
        1,
        [],
        ["codehash_lock: LOCK_PARSE: duplicate key 'version'", "codehash_lock: FAIL 1 findings"],
    )
    lock.unlink()
    assert_cli(
        "codehash_lock",
        ["--check", "--out", str(out), "--lock", str(lock)],
        tmp_path,
        2,
        [],
        [f"codehash_lock: LOCK_MISSING: {lock}"],
    )
    assert_cli("codehash_lock", ["--unknown"], tmp_path, 2, [], ["codehash_lock: USAGE: invalid arguments"])


def test_lock_schema_contracts_not_sorted_uses_python_string_order(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Uppercase names sort before lowercase ones; case-folded order is rejected."""
    write_json(
        lock_paths[1],
        {"version": 1, "contracts": [dict(plain_entry(), name=n) for n in ("alpha", "Zulu")]},
    )
    run_lock(lock_main, lock_paths, capsys, 1, ["LOCK_SCHEMA: contracts not sorted by name"])


def test_update_sorts_by_python_string_order(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """The rewritten lock orders names by code point, not case-folded."""
    out, lock = lock_paths
    write_json(out / "A.json", artifact("alpha", "src/A.sol"))
    write_json(out / "Z.json", artifact("Zulu", "src/Z.sol"))
    expected = {"version": 1, "contracts": [entry("Zulu"), entry("alpha")]}
    run_lock(lock_main, lock_paths, capsys, 0, ["UPDATED 2 contracts"], "--update")
    assert lock.read_bytes() == (json.dumps(expected, indent=2, ensure_ascii=True) + "\n").encode()


def test_lock_schema_duplicate_name_not_reported_when_an_entry_is_invalid(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Name diagnostics run only after every entry is valid."""
    bad = dict(plain_entry(), solc="")
    write_json(
        lock_paths[1],
        {"version": 1, "contracts": [plain_entry(), bad, dict(plain_entry(), name="Aaa")]},
    )
    run_lock(lock_main, lock_paths, capsys, 1, ["LOCK_SCHEMA: contracts[1].solc: invalid value"])


def test_update_out_missing_with_missing_lock(
    lock_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Update mode treats a missing lock as empty but still requires the output directory."""
    out, lock = tmp_path / "out", tmp_path / "lock"
    run_lock(lock_main, (out, lock), capsys, 2, [f"OUT_MISSING: {out}"], "--update")
    assert not lock.exists()


def test_update_artifact_parse_error_preserves_lock(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """An environment error during discovery never rewrites the lock."""
    out, lock = lock_paths
    write_json(lock, {"version": 1, "contracts": [entry()]})
    before = lock.read_bytes()
    (out / "A.json").write_text("{", encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_PARSE: A.json"], "--update")
    assert lock.read_bytes() == before


def test_discovery_only_json_and_only_top_level_build_info_excluded(
    lock_main: Main, lock_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Non-JSON files are ignored; a nested build-info directory is still discovered."""
    out, _ = lock_paths
    (out / "notes.txt").write_text("{", encoding="utf-8")
    (out / "X.sol" / "build-info").mkdir(parents=True)
    (out / "X.sol" / "build-info" / "A.json").write_text("{", encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 2, ["ARTIFACT_PARSE: X.sol/build-info/A.json"])


def test_lock_schema_order_not_reported_when_an_entry_is_invalid(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Name ordering is checked only after every entry is valid."""
    write_json(
        lock_paths[1],
        {
            "version": 1,
            "contracts": [
                dict(plain_entry(), name="Zulu", solc=""),
                dict(plain_entry(), name="Alpha"),
            ],
        },
    )
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        ["LOCK_SCHEMA: contracts[0].solc: invalid value"],
    )


def test_discovery_ignores_non_json_file_without_masking_error(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Malformed content in a non-JSON file must not enter discovery."""
    out, lock = lock_paths
    write_json(lock, {"version": 1, "contracts": []})
    (out / "notes.txt").write_text("{", encoding="utf-8")
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 0 contracts"])


VENDORED_P256_SOURCE = "lib/p256-verifier/src/P256Verifier.sol"
VENDORED_P256_SOLC = "0.8.21+commit.d9974bed"
VENDORED_P256_RUNTIME = "0x" + "6000" * 1735


def vendored_p256_artifact(
    name: str = "P256Verifier",
    source: str = VENDORED_P256_SOURCE,
    init: str = "0x60016000",
    runtime: str = VENDORED_P256_RUNTIME,
) -> dict[str, Any]:
    """Model the verifier's metadata and runtime size with synthetic bytes."""
    data = artifact(name, source, init, runtime, via_ir=True)
    data["metadata"]["compiler"]["version"] = VENDORED_P256_SOLC
    data["metadata"]["settings"]["evmVersion"] = "shanghai"
    data["methodIdentifiers"] = {}
    return data


def vendored_p256_entry(init: str = "0x60016000", runtime: str = VENDORED_P256_RUNTIME) -> dict[str, Any]:
    """Derive the expected lock entry independently from the artifact reader."""
    data = entry("P256Verifier", init=init, runtime=runtime, via_ir=True)
    data["solc"] = VENDORED_P256_SOLC
    return data


@pytest.mark.parametrize("with_source_contracts", [False, True])
def test_select_vendored_p256_update_exact_bytes_and_check(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    with_source_contracts: bool,
) -> None:
    """Include the exact vendored target alone or sorted between source entries."""
    out, lock = lock_paths
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", vendored_p256_artifact())
    entries = [vendored_p256_entry()]
    if with_source_contracts:
        write_json(out / "A.json", artifact("Zulu", "src/Zulu.sol"))
        write_json(out / "Z.json", artifact())
        write_json(lock, {"version": 1, "contracts": [entry(canonical=True)]})
        entries = [entry(canonical=True), *entries, entry("Zulu")]
    expected = {"version": 1, "contracts": entries}
    run_lock(lock_main, lock_paths, capsys, 0, [f"UPDATED {len(entries)} contracts"], "--update")
    assert lock.read_bytes() == (json.dumps(expected, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    run_lock(lock_main, lock_paths, capsys, 0, [f"OK {len(entries)} contracts"])


@pytest.mark.parametrize("relpath", ["P256Verifier.sol/P256Verifier.json", "vendor/V.json"])
def test_select_vendored_p256_check_existing_entry(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    relpath: str,
) -> None:
    """Check accepts an independently authored entry for the vendored verifier."""
    out, lock = lock_paths
    write_json(out / relpath, vendored_p256_artifact())
    write_json(lock, {"version": 1, "contracts": [vendored_p256_entry()]})
    before = lock.read_bytes()
    run_lock(lock_main, lock_paths, capsys, 0, ["OK 1 contracts"])
    assert lock.read_bytes() == before


@pytest.mark.parametrize(
    "field,hash_field",
    [("deployedBytecode", "runtime_keccak"), ("bytecode", "initcode_keccak")],
)
def test_select_vendored_p256_check_changed_hash(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    hash_field: str,
) -> None:
    """Changing either verifier byte stream produces its exact mismatch finding."""
    out, lock = lock_paths
    data = vendored_p256_artifact()
    data[field]["object"] = "0x6002"
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", data)
    original = vendored_p256_entry()
    changed = vendored_p256_entry(init=data["bytecode"]["object"], runtime=data["deployedBytecode"]["object"])
    write_json(lock, {"version": 1, "contracts": [original]})
    before = lock.read_bytes()
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        1,
        [
            f"MISMATCH: P256Verifier.{hash_field}: "
            f"lock {json.dumps(original[hash_field])} build {json.dumps(changed[hash_field])}"
        ],
    )
    assert lock.read_bytes() == before


def assert_vendored_p256_not_selected(
    main: Main,
    paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    data: dict[str, Any],
) -> None:
    """Require exclusion from exact update bytes and from an independent check."""
    out, lock = paths
    write_json(out / "Alpha.json", artifact())
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", data)
    expected = (json.dumps({"version": 1, "contracts": [entry()]}, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    lock.write_bytes(expected)
    run_lock(main, paths, capsys, 0, ["OK 1 contracts"])
    assert lock.read_bytes() == expected
    run_lock(main, paths, capsys, 0, ["UPDATED 1 contracts"], "--update")
    assert lock.read_bytes() == expected
    run_lock(main, paths, capsys, 0, ["OK 1 contracts"])


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("Other", id="other-contract"),
        pytest.param("P256Verifier ", id="value-trailing-space"),
        pytest.param("p256verifier", id="value-case"),
        pytest.param("P256Verifier\n", id="value-trailing-newline"),
    ],
)
def test_select_vendored_p256_other_contract_same_file_not_selected(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    """The allowlisted source admits only the exact contract name, byte for byte."""
    assert_vendored_p256_not_selected(lock_main, lock_paths, capsys, vendored_p256_artifact(name=name))


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("lib/p256-verifier/src/P256.sol", id="different-filename"),
        pytest.param("lib/p256-verifier/src/utils/x.sol", id="nested-utility"),
        pytest.param("lib/p256-verifier/test/P256Verifier.sol", id="test-directory"),
        pytest.param("lib/other/src/P256Verifier.sol", id="other-library"),
        pytest.param("./lib/p256-verifier/src/P256Verifier.sol", id="dot-prefix"),
        pytest.param("lib/p256-verifier/src/P256Verifier.sol ", id="trailing-space"),
        pytest.param("lib/p256-verifier/src/P256Verifier.sol\n", id="trailing-newline"),
        pytest.param("LIB/p256-verifier/src/P256Verifier.sol", id="case-change"),
    ],
)
def test_select_vendored_p256_same_name_other_key_not_selected(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    """The target key must match byte for byte without normalization or prefixes."""
    assert_vendored_p256_not_selected(lock_main, lock_paths, capsys, vendored_p256_artifact(source=source))


def test_select_vendored_p256_remapped_key_not_selected(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An import remapping spelling is not the allowlisted compilation target."""
    assert_vendored_p256_not_selected(
        lock_main,
        lock_paths,
        capsys,
        vendored_p256_artifact(source="p256-verifier/P256Verifier.sol"),
    )


@pytest.mark.parametrize("init", [pytest.param("", id="empty"), pytest.param("0x", id="prefix")])
def test_select_vendored_p256_empty_creation_not_selected(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    init: str,
) -> None:
    """The exact allowed target still needs nonempty creation bytecode."""
    assert_vendored_p256_not_selected(lock_main, lock_paths, capsys, vendored_p256_artifact(init=init))


@pytest.mark.parametrize("mode", ["--check", "--update"])
def test_select_vendored_p256_duplicate_artifacts(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    mode: str,
) -> None:
    """Ordinary and compiler-suffixed artifacts collide even with identical bytes."""
    out, lock = lock_paths
    for filename in ("P256Verifier.json", "P256Verifier.0.8.21.json"):
        write_json(out / "P256Verifier.sol" / filename, vendored_p256_artifact())
    write_json(lock, {"version": 1, "contracts": [vendored_p256_entry()]})
    before = lock.read_bytes()
    run_lock(lock_main, lock_paths, capsys, 1, ["DUPLICATE_ARTIFACT: P256Verifier"], mode)
    assert lock.read_bytes() == before


@pytest.mark.parametrize("mode", ["--check", "--update"])
def test_select_vendored_p256_source_name_collision(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    mode: str,
) -> None:
    """The source and vendor selections share one contract-name namespace."""
    out, lock = lock_paths
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", vendored_p256_artifact())
    write_json(out / "Source.json", artifact("P256Verifier", "src/P256Verifier.sol"))
    write_json(lock, {"version": 1, "contracts": [vendored_p256_entry()]})
    before = lock.read_bytes()
    run_lock(lock_main, lock_paths, capsys, 1, ["DUPLICATE_ARTIFACT: P256Verifier"], mode)
    assert lock.read_bytes() == before


@pytest.mark.parametrize("field", ["bytecode", "deployedBytecode"])
@pytest.mark.parametrize("bad", ["0x600", "0x6g", "6000"])
def test_select_vendored_p256_hex_form_enforced(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    bad: str,
) -> None:
    """The selected vendored target obeys the 0x-hex rule of selected files."""
    out, lock = lock_paths
    data = vendored_p256_artifact()
    data[field]["object"] = bad
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", data)
    before = lock.read_bytes()
    run_lock(
        lock_main,
        lock_paths,
        capsys,
        2,
        ["ARTIFACT_SCHEMA: P256Verifier.sol/P256Verifier.json"],
    )
    assert lock.read_bytes() == before


@pytest.mark.parametrize("field", ["bytecode", "deployedBytecode"])
def test_select_vendored_p256_unlinked(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
) -> None:
    """Unresolved link references on the vendored target are reported."""
    out, lock = lock_paths
    data = vendored_p256_artifact()
    data[field]["linkReferences"] = {"src/L.sol": {"L": [{"start": 0, "length": 20}]}}
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", data)
    write_json(lock, {"version": 1, "contracts": [vendored_p256_entry()]})
    run_lock(lock_main, lock_paths, capsys, 1, ["UNLINKED: P256Verifier"])


def test_select_vendored_p256_via_ir_absent_defaults_false(
    lock_main: Main,
    lock_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The vendored entry reads viaIR from metadata, defaulting to false."""
    out, lock = lock_paths
    data = vendored_p256_artifact()
    del data["metadata"]["settings"]["viaIR"]
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", data)
    expected = vendored_p256_entry()
    expected["via_ir"] = False
    run_lock(lock_main, lock_paths, capsys, 0, ["UPDATED 1 contracts"], "--update")
    assert lock.read_bytes() == (
        json.dumps({"version": 1, "contracts": [expected]}, indent=2, ensure_ascii=True) + "\n"
    ).encode("utf-8")
