"""Unit tests for .github/tools/run_branch_coverage.py."""

from __future__ import annotations

from pathlib import Path

import pytest
import run_branch_coverage as rbc


def test_replace_hash_constant_updates_exact_literal(tmp_path: Path) -> None:
    sol = tmp_path / "GlauxCold.sol"
    old_hash = "0x" + "11" * 32
    new_hash = "0x" + "ab" * 32
    sol.write_text(
        f"// header\nbytes32 constant CHECKS_HASH = {old_hash};\ncontract GlauxCold {{}}\n",
        encoding="utf-8",
    )

    rbc.replace_hash_constant(sol, "CHECKS_HASH", new_hash)
    updated = sol.read_text(encoding="utf-8")
    assert f"bytes32 constant CHECKS_HASH = {new_hash};" in updated
    assert old_hash not in updated

    pins = tmp_path / "PqaVectorPins.sol"
    pins.write_text(
        "library PqaVectorPins {\n"
        "    bytes32 internal constant SLH_VERIFIER_RUNTIME_KECCAK =\n"
        f"        {old_hash};\n"
        "}\n",
        encoding="utf-8",
    )
    rbc.replace_hash_constant(pins, "SLH_VERIFIER_RUNTIME_KECCAK", new_hash)
    assert new_hash in pins.read_text(encoding="utf-8")
    assert old_hash not in pins.read_text(encoding="utf-8")


def test_replace_hash_constant_rejects_missing_or_duplicate(tmp_path: Path) -> None:
    sol = tmp_path / "GlauxAccount.sol"
    sol.write_text("contract GlauxAccount {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expected exactly 1 definition"):
        rbc.replace_hash_constant(sol, "COLD_HASH", "0x" + "22" * 32)

    dup = tmp_path / "Dup.sol"
    h = "0x" + "33" * 32
    dup.write_text(
        f"bytes32 constant COLD_HASH = {h};\nbytes32 constant COLD_HASH = {h};\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="expected exactly 1 definition"):
        rbc.replace_hash_constant(dup, "COLD_HASH", "0x" + "44" * 32)


def test_replace_hash_constant_rejects_bad_hex(tmp_path: Path) -> None:
    sol = tmp_path / "GlauxCold.sol"
    sol.write_text("bytes32 constant CHECKS_HASH = 0x" + "00" * 32 + ";\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid 32-byte hex hash"):
        rbc.replace_hash_constant(sol, "CHECKS_HASH", "0x1234")


def test_copy_workspace_copies_expected_tree_and_skips_outputs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src/A.sol").write_text("// a\n", encoding="utf-8")
    (repo / "test/vectors/solidity_out").mkdir(parents=True)
    (repo / "test/vectors/v.json").write_text("{}\n", encoding="utf-8")
    (repo / "test/vectors/solidity_out/stale.json").write_text("{}\n", encoding="utf-8")
    (repo / "test/gas/out").mkdir(parents=True)
    (repo / "test/gas/out/stale.json").write_text("{}\n", encoding="utf-8")
    (repo / "lib/dep").mkdir(parents=True)
    (repo / "lib/dep/D.sol").write_text("// d\n", encoding="utf-8")
    (repo / ".github/tools").mkdir(parents=True)
    (repo / ".github/tools/checks_hash_config.json").write_text("{}\n", encoding="utf-8")
    (repo / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")

    dst = tmp_path / "temp_copy"
    dst.mkdir()
    rbc.copy_workspace(repo, dst)

    assert (dst / "src/A.sol").is_file()
    assert (dst / "test/vectors/v.json").is_file()
    assert not (dst / "test/vectors/solidity_out").exists()
    assert not (dst / "test/gas/out").exists()
    assert (dst / "lib/dep/D.sol").is_file()
    assert (dst / ".github/tools/checks_hash_config.json").is_file()
    assert (dst / "foundry.toml").is_file()


def test_expected_branch_files_filters_interfaces_and_constants(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src/lib").mkdir(parents=True)
    (repo / "src/interfaces").mkdir(parents=True)
    (repo / "src/GlauxAccount.sol").write_text("contract A { fallback() external payable {} }\n", encoding="utf-8")
    (repo / "src/lib/GlauxCommit.sol").write_text("library L { function f() internal pure {} }\n", encoding="utf-8")
    (repo / "src/lib/GlauxConstants.sol").write_text("uint256 constant X = 1;\nerror E();\n", encoding="utf-8")
    (repo / "src/interfaces/Types.sol").write_text("struct S { uint256 a; }\n", encoding="utf-8")

    assert rbc.expected_branch_files(repo) == {
        "src/GlauxAccount.sol",
        "src/lib/GlauxCommit.sol",
    }
