"""Pin both compiler profiles and qualify the comparison against document drift."""

import tomllib
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SHARED: dict[str, Any] = {
    "src": "src",
    "out": "out",
    "libs": ["lib"],
    "evm_version": "prague",
    "optimizer": True,
    "optimizer_runs": 10000,
    "bytecode_hash": "none",
    "fs_permissions": [
        {"access": "read", "path": "./out"},
        {"access": "read", "path": "./out-osaka"},
        {"access": "read", "path": "./test/vectors"},
        {"access": "read", "path": "./test/gas/cells"},
        {"access": "read", "path": "./test/sequences"},
        {"access": "read", "path": "./test/replay/fixtures"},
        {"access": "read-write", "path": "./test/vectors/solidity_out"},
        {"access": "read-write", "path": "./test/gas/out"},
    ],
    "additional_compiler_profiles": [{"name": "via-ir", "via_ir": True}],
    "compilation_restrictions": [
        {"paths": "{src,script}/**", "version": "=0.8.28"},
        {"paths": "lib/p256-verifier/src/**", "via_ir": True},
    ],
}
OSAKA: dict[str, Any] = {"hardfork": "osaka", "code_size_limit": 24576, "isolate": True}


def assert_document(actual: Any, expected: Any) -> None:
    """Compare exact structure, values and scalar types, including boolean identity."""
    assert type(actual) is type(expected)
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys()
        for key in expected:
            assert_document(actual[key], expected[key])
    elif isinstance(expected, list):
        assert len(actual) == len(expected)
        for item, wanted in zip(actual, expected, strict=True):
            assert_document(item, wanted)
    else:
        assert actual == expected


def assert_profiles(default: dict[str, Any], osaka: dict[str, Any]) -> None:
    """Require the complete default schema and exactly three execution-only additions."""
    assert_document(default, {"profile": {"default": SHARED}})
    assert_document(osaka, {"profile": {"default": SHARED | OSAKA}})


def profiles() -> tuple[dict[str, Any], dict[str, Any]]:
    """Return independent in-memory documents conforming to the pinned schema."""
    return deepcopy({"profile": {"default": SHARED}}), deepcopy({"profile": {"default": SHARED | OSAKA}})


def test_default_profile_real_file() -> None:
    """The repository default file contains only the prescribed compilation settings."""
    with (REPO_ROOT / "foundry.toml").open("rb") as stream:
        actual = tomllib.load(stream)
    assert_document(actual, {"profile": {"default": SHARED}})


def test_osaka_profile_real_file() -> None:
    """The execution profile preserves compilation settings byte for byte in meaning."""
    with (REPO_ROOT / "foundry.osaka.toml").open("rb") as stream:
        actual = tomllib.load(stream)
    assert_document(actual, {"profile": {"default": SHARED | OSAKA}})


def test_python_version_real_file() -> None:
    """The runtime version marker is exact, including its final newline."""
    assert (REPO_ROOT / ".python-version").read_bytes() == b"3.12\n"


def test_comparison_accepts_exact_profiles() -> None:
    """A conforming in-memory pair is accepted by the same comparison used for drift."""
    assert_profiles(*profiles())


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize("key", list(SHARED))
def test_profile_drift_missing_shared_key(side: int, key: str) -> None:
    """Every shared setting is required in each document."""
    docs = profiles()
    del docs[side]["profile"]["default"][key]
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize("key", list(SHARED))
def test_profile_drift_changed_shared_value(side: int, key: str) -> None:
    """A shared value cannot drift in either direction."""
    docs = profiles()
    docs[side]["profile"]["default"][key] = None
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("key", list(SHARED))
def test_profile_drift_same_wrong_shared_value_in_both(key: str) -> None:
    """Matching each other is insufficient when both profiles diverge from the specification."""
    docs = profiles()
    for doc in docs:
        doc["profile"]["default"][key] = None
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize(
    "key,value",
    [("hardfork", "prague"), ("code_size_limit", 24577), ("isolate", False)],
)
def test_profile_drift_changed_execution_value(key: str, value: Any) -> None:
    """Each execution-only value is pinned independently."""
    docs = profiles()
    docs[1]["profile"]["default"][key] = value
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("key", list(OSAKA))
def test_profile_drift_missing_execution_key(key: str) -> None:
    """All three execution-only keys are mandatory."""
    docs = profiles()
    del docs[1]["profile"]["default"][key]
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("key,value", [("via_ir", True), ("ffi", True), ("extra", 1), *OSAKA.items()])
def test_profile_drift_forbidden_default_extra_key(key: str, value: Any) -> None:
    """The default profile has no implicit, executable or execution-only additions."""
    docs = profiles()
    docs[0]["profile"]["default"][key] = value
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


def test_profile_drift_fourth_execution_extra_key() -> None:
    """The execution profile cannot add a fourth key."""
    docs = profiles()
    docs[1]["profile"]["default"]["extra"] = True
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize("level", ["root-extra", "profile-extra", "missing-profile", "missing-default"])
def test_profile_drift_table_structure(side: int, level: str) -> None:
    """Unrecognised tables and missing container tables fail strict comparison."""
    docs = profiles()
    if level == "root-extra":
        docs[side]["extra"] = {}
    elif level == "profile-extra":
        docs[side]["profile"]["extra"] = {}
    elif level == "missing-profile":
        del docs[side]["profile"]
    else:
        del docs[side]["profile"]["default"]
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize("key", ["fs_permissions", "compilation_restrictions"])
@pytest.mark.parametrize("side", [0, 1])
def test_profile_drift_ordered_arrays(side: int, key: str) -> None:
    """Permission and compiler-restriction ordering is normative."""
    docs = profiles()
    docs[side]["profile"]["default"][key].reverse()
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


@pytest.mark.parametrize(
    "side,key,value",
    [
        (0, "optimizer", 1),
        (1, "isolate", 1),
        (0, "optimizer_runs", 10000.0),
        (1, "code_size_limit", 24576.0),
    ],
)
def test_profile_drift_bool_integer_and_float_types(side: int, key: str, value: Any) -> None:
    """Python equality must not hide boolean/integer or integer/float substitutions."""
    docs = profiles()
    docs[side]["profile"]["default"][key] = value
    with pytest.raises(AssertionError):
        assert_profiles(*docs)


REMAPPINGS = [
    "forge-std/=lib/forge-std/src/",
    "account-abstraction/=lib/account-abstraction/contracts/",
    "p256-verifier/=lib/p256-verifier/src/",
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
]


def assert_remappings(raw: Any) -> None:
    """Require exactly the four pinned remapping lines, each newline-terminated, in order."""
    assert type(raw) is bytes
    assert raw == "".join(line + "\n" for line in REMAPPINGS).encode("utf-8")


def test_remappings_real_file() -> None:
    """The repository remappings cannot redirect any import prefix beyond the pinned four."""
    assert_remappings((REPO_ROOT / "remappings.txt").read_bytes())


def test_remappings_comparison_accepts_exact_content() -> None:
    """The pinned in-memory content is accepted by the same comparison used for drift."""
    assert_remappings("".join(line + "\n" for line in REMAPPINGS).encode("utf-8"))


@pytest.mark.parametrize("position", [0, 2, 4])
def test_remappings_drift_source_prefix_rejected(position: int) -> None:
    """A remapping of the source prefix, anywhere in the file, is rejected."""
    lines = list(REMAPPINGS)
    lines.insert(position, "src/=lib/account-abstraction/contracts/")
    with pytest.raises(AssertionError):
        assert_remappings("".join(line + "\n" for line in lines).encode("utf-8"))
