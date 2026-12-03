"""Compare synthetic profile artifacts through the public command interface."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.tools.test_codehash_lock import (
    ARTIFACT_BAD_FIELDS,
    ARTIFACT_DUPLICATES,
    ARTIFACT_MISSING_FIELDS,
    Main,
    artifact,
    assert_cli,
    assert_result,
    duplicate_artifact,
    replace_field,
    write_json,
)


@pytest.fixture
def profile_main() -> Main:
    """Import the tool only when a test executes."""
    from scripts.tools import profile_bytecode_identity

    return profile_bytecode_identity.main


@pytest.fixture
def profile_paths(tmp_path: Path) -> tuple[Path, Path]:
    """Create independent output trees without a compiler or network."""
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    return a, b


def run_profile(
    main: Main,
    paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    rc: int,
    lines: list[str],
) -> None:
    """Compare the full protocol for the two explicit directories."""
    assert_result(
        main,
        ["--a", str(paths[0]), "--b", str(paths[1])],
        capsys,
        "profile_bytecode_identity",
        rc,
        lines,
    )


def test_empty_and_ignored_artifacts(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Both trees may have no concrete source contracts."""
    for out in profile_paths:
        write_json(out / "Interface.json", artifact(init="0x"))
        write_json(out / "Abstract.json", artifact(init=""))
        write_json(out / "Test.json", artifact(source="test/Helper.sol"))
        (out / "build-info").mkdir()
        (out / "build-info" / "broken.json").write_text("{", encoding="utf-8")
    run_profile(profile_main, profile_paths, capsys, 0, ["OK 0 contracts"])


def test_multicontract_case_insensitive_bytes_metadata_independent(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Compare bytecode by target name and ignore compiler metadata differences."""
    a, b = profile_paths
    write_json(a / "Z.sol" / "X.json", artifact(init="0xABCD", runtime="0xEF00"))
    data = artifact(init="0xabcd", runtime="0xef00", via_ir=True)
    data["metadata"]["compiler"]["version"] = "0.8.29+commit.example"
    write_json(b / "A.sol" / "Y.json", data)
    for out in (a, b):
        write_json(out / "Beta.json", artifact("Beta", "src/Beta.sol", runtime="0x"))
    run_profile(profile_main, profile_paths, capsys, 0, ["OK 2 contracts"])


@pytest.mark.parametrize("missing", ["a", "b", "both", "file-a", "file-b"])
def test_out_missing_a_before_b(
    profile_main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    """Directories are required and the left side is checked first."""
    a, b = tmp_path / "a", tmp_path / "b"
    if missing in ("b", "file-b"):
        a.mkdir()
    if missing in ("a", "file-a"):
        b.mkdir()
    if missing == "file-a":
        a.write_bytes(b"")
    if missing == "file-b":
        b.write_bytes(b"")
    bad = b if missing in ("b", "file-b") else a
    run_profile(profile_main, (a, b), capsys, 2, [f"OUT_MISSING: {bad}"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("path,key", ARTIFACT_DUPLICATES)
def test_artifact_parse_duplicates_every_level_with_side(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    path: tuple[str | int, ...],
    key: str,
) -> None:
    """All duplicate nesting levels are rejected with side-qualified paths."""
    out = profile_paths[0 if side == "a" else 1]
    (out / "A.json").write_text(duplicate_artifact(path, key), encoding="utf-8")
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_PARSE: {side}/A.json"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_artifact_parse_nonfinite_constants(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    token: str,
) -> None:
    """Nonfinite constants in extra fields still invalidate JSON."""
    raw = json.dumps(artifact())[:-1] + ', "extra": ' + token + "}"
    (profile_paths[0 if side == "a" else 1] / "A.json").write_text(raw, encoding="utf-8")
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_PARSE: {side}/A.json"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("offset", range(len(json.dumps(artifact()).encode("utf-8"))))
def test_artifact_parse_truncations(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    offset: int,
) -> None:
    """Malformed JSON is never treated as an empty build."""
    (profile_paths[0 if side == "a" else 1] / "A.json").write_text(json.dumps(artifact())[:offset], encoding="utf-8")
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_PARSE: {side}/A.json"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("path,value", ARTIFACT_BAD_FIELDS)
def test_artifact_schema_wrong_type_or_format(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    path: tuple[str, ...],
    value: Any,
) -> None:
    """Independently exercise the shared schema on both input sides."""
    data = artifact()
    replace_field(data, path, value)
    write_json(profile_paths[0 if side == "a" else 1] / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_SCHEMA: {side}/A.json"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("path", ARTIFACT_MISSING_FIELDS)
def test_artifact_schema_missing_fields(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    path: tuple[str, ...],
) -> None:
    """Required containers and leaves cannot be absent in either profile."""
    data = artifact()
    replace_field(data, path, None, delete=True)
    write_json(profile_paths[0 if side == "a" else 1] / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_SCHEMA: {side}/A.json"])


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("source,init", [("test/A.sol", "0x60"), ("src/I.sol", "0x"), ("src/I.sol", "")])
def test_artifact_schema_validated_before_selection(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    source: str,
    init: str,
) -> None:
    """Nonselected entries still undergo metadata validation."""
    data = artifact(source=source, init=init)
    data["metadata"]["compiler"]["version"] = 0
    write_json(profile_paths[0 if side == "a" else 1] / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_SCHEMA: {side}/A.json"])


def test_artifact_parse_first_error_side_then_path(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The left tree and its sorted first malformed path determine the sole error."""
    a, b = profile_paths
    for out, name in ((b, "A.json"), (a, "Z.json"), (a, "B.json")):
        (out / name).write_text("{", encoding="utf-8")
    run_profile(profile_main, profile_paths, capsys, 2, ["ARTIFACT_PARSE: a/B.json"])


@pytest.mark.parametrize("field,detail", [("bytecode", "bytecode"), ("deployedBytecode", "deployedBytecode")])
def test_diff_each_object_independently(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    field: str,
    detail: str,
) -> None:
    """Either bytecode stream alone can make the profiles differ."""
    a, b = profile_paths
    write_json(a / "A.json", artifact())
    data = artifact()
    data[field]["object"] = "0x6002"
    write_json(b / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 1, [f"DIFF: Alpha.{detail}"])


def test_duplicate_artifact_only_in_diff_exact_order(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Group by name, then duplicate sides, then runtime before creation code."""
    a, b = profile_paths
    for out in (a, b):
        for filename in ("Z.json", "A.json", "M.json"):
            write_json(out / filename, artifact())
    write_json(a / "C.json", artifact("Beta"))
    write_json(b / "B.json", artifact("Gamma"))
    write_json(a / "Last.json", artifact("Zulu"))
    write_json(b / "Last.json", artifact("Zulu", init="0x00", runtime="0x00"))
    run_profile(
        profile_main,
        profile_paths,
        capsys,
        1,
        [
            "DUPLICATE_ARTIFACT: Alpha: a",
            "DUPLICATE_ARTIFACT: Alpha: b",
            "ONLY_IN: Beta: a",
            "ONLY_IN: Gamma: b",
            "DIFF: Zulu.deployedBytecode",
            "DIFF: Zulu.bytecode",
        ],
    )


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("field", ["bytecode", "deployedBytecode"])
def test_unlinked_shared_artifact_code(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    field: str,
) -> None:
    """Shared artifact rules reject unresolved references even with equal bytes."""
    for out in profile_paths:
        write_json(out / "A.json", artifact())
    data = artifact()
    data[field]["linkReferences"] = {"src/L.sol": {"L": [{"start": 0, "length": 20}]}}
    write_json(profile_paths[0 if side == "a" else 1] / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 1, ["UNLINKED: Alpha"])


@pytest.mark.parametrize("argv", [["--unknown"], ["--a"], ["--b"]])
def test_usage_invalid_arguments_return_2(
    profile_main: Main, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """Invalid CLI syntax returns an error instead of raising SystemExit."""
    assert_result(
        profile_main,
        argv,
        capsys,
        "profile_bytecode_identity",
        2,
        ["USAGE: invalid arguments"],
    )


@pytest.mark.parametrize("side", ["a", "b"])
@pytest.mark.parametrize("data", [[], None, True, 1, "artifact"])
def test_artifact_schema_nonobject(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    side: str,
    data: Any,
) -> None:
    """An artifact must be an object before any of its nested fields can be trusted."""
    write_json(profile_paths[0 if side == "a" else 1] / "A.json", data)
    run_profile(profile_main, profile_paths, capsys, 2, [f"ARTIFACT_SCHEMA: {side}/A.json"])


def test_cli_standalone_empty(profile_main: Main, profile_paths: tuple[Path, Path], tmp_path: Path) -> None:
    """The standalone script needs no repository working directory."""
    a, b = profile_paths
    assert_cli(
        "profile_bytecode_identity",
        ["--a", str(a), "--b", str(b)],
        tmp_path,
        0,
        ["profile_bytecode_identity: OK 0 contracts"],
        [],
    )


def test_cli_standalone_only_in_and_out_missing_propagate_return_code(
    profile_main: Main, profile_paths: tuple[Path, Path], tmp_path: Path
) -> None:
    """The direct script exits 1 on findings and 2 on a missing directory."""
    a, b = profile_paths
    write_json(a / "A.json", artifact())
    assert_cli(
        "profile_bytecode_identity",
        ["--a", str(a), "--b", str(b)],
        tmp_path,
        1,
        [],
        ["profile_bytecode_identity: ONLY_IN: Alpha: a", "profile_bytecode_identity: FAIL 1 findings"],
    )
    missing = tmp_path / "absent"
    assert_cli(
        "profile_bytecode_identity",
        ["--a", str(missing), "--b", str(b)],
        tmp_path,
        2,
        [],
        [f"profile_bytecode_identity: OUT_MISSING: {missing}"],
    )


def test_unlinked_precedes_only_in_for_same_name(
    profile_main: Main, profile_paths: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """UNLINKED carries no side and is ordered before ONLY_IN of the same name."""
    a, _ = profile_paths
    data = artifact()
    data["bytecode"]["linkReferences"] = {"src/L.sol": {"L": [{"start": 0, "length": 20}]}}
    write_json(a / "A.json", data)
    write_json(a / "B.json", artifact("Beta"))
    run_profile(
        profile_main,
        profile_paths,
        capsys,
        1,
        ["UNLINKED: Alpha", "ONLY_IN: Alpha: a", "ONLY_IN: Beta: a"],
    )


@pytest.mark.parametrize(
    "raw,code",
    [("{", "ARTIFACT_PARSE"), ("{}", "ARTIFACT_SCHEMA")],
)
def test_side_a_error_precedes_missing_side_b(
    profile_main: Main,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    raw: str,
    code: str,
) -> None:
    """Complete discovery of side a before checking whether side b exists."""
    a, b = tmp_path / "a", tmp_path / "missing-b"
    a.mkdir()
    (a / "A.json").write_text(raw, encoding="utf-8")
    run_profile(profile_main, (a, b), capsys, 2, [f"{code}: a/A.json"])


@pytest.fixture
def vendored_profile_artifact() -> dict[str, Any]:
    """Use the same realistic synthetic verifier fixture for both public tools."""
    from scripts.tools.test_codehash_lock import vendored_p256_artifact

    return vendored_p256_artifact()


def test_select_vendored_p256_profile_identical_artifacts(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    vendored_profile_artifact: dict[str, Any],
) -> None:
    """Equal verifier artifacts contribute one contract to the success count."""
    for out in profile_paths:
        write_json(out / "P256Verifier.sol" / "P256Verifier.json", vendored_profile_artifact)
    run_profile(profile_main, profile_paths, capsys, 0, ["OK 1 contracts"])


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param(("deployedBytecode",), id="runtime"),
        pytest.param(("bytecode",), id="creation"),
        pytest.param(("deployedBytecode", "bytecode"), id="both"),
    ],
)
def test_select_vendored_p256_profile_changed_bytecode(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    vendored_profile_artifact: dict[str, Any],
    fields: tuple[str, ...],
) -> None:
    """Report verifier byte differences with runtime before creation bytecode."""
    a, b = profile_paths
    write_json(a / "P256Verifier.sol" / "P256Verifier.json", vendored_profile_artifact)
    for field in fields:
        vendored_profile_artifact[field]["object"] = "0x6002"
    write_json(b / "P256Verifier.sol" / "P256Verifier.json", vendored_profile_artifact)
    run_profile(
        profile_main,
        profile_paths,
        capsys,
        1,
        [f"DIFF: P256Verifier.{field}" for field in fields],
    )


@pytest.mark.parametrize("side", ["a", "b"])
def test_select_vendored_p256_profile_only_in_one_side(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    vendored_profile_artifact: dict[str, Any],
    side: str,
) -> None:
    """A verifier missing from either profile is an explicit presence finding."""
    out = profile_paths[0 if side == "a" else 1]
    write_json(out / "P256Verifier.sol" / "P256Verifier.json", vendored_profile_artifact)
    run_profile(profile_main, profile_paths, capsys, 1, [f"ONLY_IN: P256Verifier: {side}"])


@pytest.mark.parametrize("side", ["a", "b", "both"])
@pytest.mark.parametrize("collision", ["vendored", "source"])
def test_select_vendored_p256_profile_duplicate_artifacts(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    vendored_profile_artifact: dict[str, Any],
    side: str,
    collision: str,
) -> None:
    """Both collision forms retain exact side-qualified duplicate diagnostics."""
    for out in profile_paths:
        write_json(out / "P256Verifier.sol" / "P256Verifier.json", vendored_profile_artifact)
    sides = ("a", "b") if side == "both" else (side,)
    for selected_side in sides:
        out = profile_paths[0 if selected_side == "a" else 1]
        if collision == "vendored":
            write_json(
                out / "P256Verifier.sol" / "P256Verifier.0.8.21.json",
                vendored_profile_artifact,
            )
        else:
            source = copy.deepcopy(vendored_profile_artifact)
            source["metadata"]["settings"]["compilationTarget"] = {"src/P256Verifier.sol": "P256Verifier"}
            write_json(out / "Source.json", source)
    run_profile(
        profile_main,
        profile_paths,
        capsys,
        1,
        [f"DUPLICATE_ARTIFACT: P256Verifier: {selected_side}" for selected_side in sides],
    )


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"name": "Other"}, id="other-contract"),
        pytest.param({"source": "lib/p256-verifier/src/P256.sol"}, id="different-filename"),
        pytest.param({"source": "lib/p256-verifier/src/utils/x.sol"}, id="nested-utility"),
        pytest.param({"source": "lib/p256-verifier/test/P256Verifier.sol"}, id="test-directory"),
        pytest.param({"source": "lib/other/src/P256Verifier.sol"}, id="other-library"),
        pytest.param({"source": "./lib/p256-verifier/src/P256Verifier.sol"}, id="dot-prefix"),
        pytest.param({"source": "lib/p256-verifier/src/P256Verifier.sol "}, id="trailing-space"),
        pytest.param({"source": "LIB/p256-verifier/src/P256Verifier.sol"}, id="case-change"),
        pytest.param({"source": "p256-verifier/P256Verifier.sol"}, id="remapped"),
        pytest.param({"init": ""}, id="empty-creation"),
        pytest.param({"init": "0x"}, id="prefix-creation"),
    ],
)
def test_select_vendored_p256_profile_variants_not_selected(
    profile_main: Main,
    profile_paths: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
    overrides: dict[str, str],
) -> None:
    """Only the exact vendored target is compared; a one-sided variant is ignored."""
    from scripts.tools.test_codehash_lock import vendored_p256_artifact

    write_json(
        profile_paths[0] / "P256Verifier.sol" / "P256Verifier.json",
        vendored_p256_artifact(**overrides),
    )
    run_profile(profile_main, profile_paths, capsys, 0, ["OK 0 contracts"])
