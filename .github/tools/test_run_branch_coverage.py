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


def test_patch_unoptimized_pins_writes_every_pin(tmp_path: Path) -> None:
    old = {"p256": "0x" + "a1" * 32, "slh": "0x" + "a2" * 32, "checks": "0x" + "a3" * 32, "cold": "0x" + "a4" * 32}
    pins = {
        "SLH_VERIFIER_RUNTIME_KECCAK": "0x" + "b2" * 32,
        "CHECKS_HASH": "0x" + "b3" * 32,
        "COLD_HASH": "0x" + "b4" * 32,
    }
    (tmp_path / "src/lib").mkdir(parents=True)
    (tmp_path / "test/pqa").mkdir(parents=True)
    constants = tmp_path / "src/lib/GlauxConstants.sol"
    constants.write_text(
        f"bytes32 constant P256_SOFT_HASH = {old['p256']};\nbytes32 constant SLH_VERIFIER_HASH = {old['slh']};\n",
        encoding="utf-8",
    )
    cold = tmp_path / "src/GlauxCold.sol"
    cold.write_text(f"bytes32 constant CHECKS_HASH = {old['checks']};\n", encoding="utf-8")
    account = tmp_path / "src/GlauxAccount.sol"
    account.write_text(f"bytes32 constant COLD_HASH = {old['cold']};\n", encoding="utf-8")
    vector_pins = tmp_path / "test/pqa/PqaVectorPins.sol"
    vector_pins.write_text(
        "library PqaVectorPins {\n"
        f"    bytes32 internal constant SLH_VERIFIER_RUNTIME_KECCAK = {old['slh']};\n"
        "}\n",
        encoding="utf-8",
    )

    rbc.patch_unoptimized_pins(tmp_path, pins)

    text = constants.read_text(encoding="utf-8")
    assert f"bytes32 constant SLH_VERIFIER_HASH = {pins['SLH_VERIFIER_RUNTIME_KECCAK']};" in text
    assert f"bytes32 constant P256_SOFT_HASH = {old['p256']};" in text
    assert pins["CHECKS_HASH"] in cold.read_text(encoding="utf-8")
    assert pins["COLD_HASH"] in account.read_text(encoding="utf-8")
    assert pins["SLH_VERIFIER_RUNTIME_KECCAK"] in vector_pins.read_text(encoding="utf-8")
    assert old["slh"] not in vector_pins.read_text(encoding="utf-8")


def test_patch_unoptimized_pins_requires_slh_verifier_hash(tmp_path: Path) -> None:
    (tmp_path / "src/lib").mkdir(parents=True)
    (tmp_path / "src/lib/GlauxConstants.sol").write_text(
        "bytes32 constant P256_SOFT_HASH = 0x" + "a1" * 32 + ";\n", encoding="utf-8"
    )
    pins = {name: "0x" + "b1" * 32 for name in ("SLH_VERIFIER_RUNTIME_KECCAK", "CHECKS_HASH", "COLD_HASH")}
    with pytest.raises(ValueError, match="expected exactly 1 definition of SLH_VERIFIER_HASH"):
        rbc.patch_unoptimized_pins(tmp_path, pins)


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
    (repo / "src/lib/GlauxConstants.sol").write_text(
        "uint256 constant X = 1;\nerror E();\nfunction helper() pure returns (bool) { return true; }\n",
        encoding="utf-8",
    )
    (repo / "src/interfaces/Types.sol").write_text("struct S { uint256 a; }\n", encoding="utf-8")
    (repo / "src/interfaces/IFoo.sol").write_text("interface IFoo { function f() external; }\n", encoding="utf-8")

    assert rbc.expected_branch_files(repo) == {
        "src/GlauxAccount.sol",
        "src/lib/GlauxCommit.sol",
    }


@pytest.mark.parametrize("neighbor", ["", "interface I { function g() external; }", "contract C {}", "library L {}"])
def test_expected_branch_files_rejects_branching_free_functions(tmp_path: Path, neighbor: str) -> None:
    repo = tmp_path / "repo"
    (repo / "src/lib").mkdir(parents=True)
    (repo / "src/lib/FreeBranch.sol").write_text(
        neighbor + "\nfunction f(uint256 x) pure returns (uint256) { return x > 0 ? 1 : 0; }\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="branching free functions"):
        rbc.expected_branch_files(repo)


def test_expected_branch_files_scopes_branch_tokens(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Mixed.sol").write_text(
        'function label() pure returns (string memory) { return "} // if ?"; }\n'
        'contract C { function f(bool x) external pure { if (x) revert(); } }\n',
        encoding="utf-8",
    )
    assert rbc.expected_branch_files(tmp_path) == {"src/Mixed.sol"}
