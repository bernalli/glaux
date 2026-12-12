#!/usr/bin/env python3
"""Run Foundry branch coverage in an isolated temp copy and enforce 100% src/ branch coverage.

Foundry's `forge coverage` compiles with the optimizer disabled so LCOV source maps stay
exact. Because Glaux constructors pin the optimized runtime code hashes (`SLH_VERIFIER_HASH`,
`CHECKS_HASH` and `COLD_HASH`), running `forge coverage` directly against production sources
fails in fixture `setUp()` when deploying `GlauxChecks`, `GlauxCold` and `GlauxAccount`.

This CI helper copies the repository into a temporary directory (never modifying the working
tree or `foundry.toml`), computes the unoptimized runtime code hashes for `GlauxChecks`,
`GlauxCold`, and `GlauxSlhVerifier` with the pre-canonical test-world immutables via
`check_checks_hash`, and patches the pin constants in the temporary copy:

* `SLH_VERIFIER_HASH` in `src/lib/GlauxConstants.sol` and, when present,
  `SLH_VERIFIER_RUNTIME_KECCAK` in `test/pqa/PqaVectorPins.sol`, both with the unoptimized
  `GlauxSlhVerifier` runtime hash;
* `CHECKS_HASH` in `src/GlauxCold.sol` with the unoptimized materialized `GlauxChecks` runtime
  hash;
* `COLD_HASH` in `src/GlauxAccount.sol` with the unoptimized materialized `GlauxCold` runtime
  hash.

It then runs `forge coverage --report lcov` and gates 100% branch coverage across `src/` via
`check_branch_coverage`.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import check_branch_coverage as cbc  # noqa: E402
import check_checks_hash as cch  # noqa: E402

NO_MATCH_PATH = "test/pqb-{migra,modlock,pqspend}/*"
NO_MATCH_CONTRACT = (
    "^(ParityWrite|PqbPropsTest|PqbKitParityTest|PqbReaderTest"
    "|CorpusReplayTest|GlauxSizeTest|GlauxCoreGatesTest|NickDagTest)$"
)
NO_MATCH_TEST = (
    "^(test_presentVectorPreservesDirectReadBytes"
    "|test_returnGuard_(precedesCopyInCore|traceWitnessOnModel)"
    "|test_gate_rejectsWrongListForSelectedBase"
    "|test_list_(parsesTheClosedList|rejectsUnknownCorpus)"
    "|testFuzz_step7_anySignatureBit_badAuth"
    "|test_S23_step7_oneFalseProofAmongFour_badAuth"
    "|test_V17_V19_step7_(wrongDomainOnSecondProof|wrongDomainSignatures)_badAuth"
    "|test_V19_step7_curveFamilyDigests_badAuth"
    "|test_step7_signatureBitFlip_everyRegion_badAuth"
    "|test_T9_secondNetwork_bornFromPublicDataOfTheFirst_m[34]"
    "|testRuntimeIdentity)\\("
)

COPY_DIRS = ("src", "test", "lib", "script")
COPY_FILES = ("foundry.toml", "remappings.txt")
EXECUTABLE = {"function", "constructor", "fallback", "receive"}
BRANCHES = {"if", "for", "while", "do", "require", "assert", "revert", "try", "?", "switch"}


def expected_branch_files(repo_root: Path) -> set[str]:
    """Return every production Solidity contract/library source under src/ with executable definitions."""
    src_dir = repo_root / "src"
    expected: set[str] = set()
    if not src_dir.is_dir():
        return expected
    for sol in sorted(src_dir.rglob("*.sol")):
        rel = sol.relative_to(repo_root).as_posix()
        depth = 0
        declaration = ""
        for token in cch.tokenize(sol.read_text(encoding="utf-8")):
            if token == "{":
                depth += 1
            elif token == "}":
                depth -= 1
                if depth == 0:
                    declaration = ""
            elif depth == 0 and token in {"function", "contract", "library", "interface"}:
                declaration = token
            elif depth == 0 and token == ";":
                declaration = ""
            elif depth == 1 and declaration in {"contract", "library"} and token in EXECUTABLE:
                expected.add(rel)
            elif depth and declaration == "function" and token in BRANCHES:
                raise ValueError(f"{rel}: branching free functions are not instrumented by forge coverage")
    return expected


def _ignore_test_outputs(directory: str, entries: list[str]) -> set[str]:
    norm = directory.replace("\\", "/")
    ignored: set[str] = set()
    if norm.endswith("/test/vectors") and "solidity_out" in entries:
        ignored.add("solidity_out")
    if norm.endswith("/test/gas") and "out" in entries:
        ignored.add("out")
    if ".git" in entries:
        ignored.add(".git")
    return ignored


def copy_workspace(repo_root: Path, temp_root: Path) -> None:
    """Copy the minimal Solidity workspace into `temp_root` without mutating `repo_root`."""
    for name in COPY_FILES:
        src_file = repo_root / name
        if src_file.is_file():
            shutil.copy2(src_file, temp_root / name)
    for name in COPY_DIRS:
        src_dir = repo_root / name
        if src_dir.is_dir():
            shutil.copytree(src_dir, temp_root / name, ignore=_ignore_test_outputs)
    cfg_rel = Path(".github/tools/checks_hash_config.json")
    cfg_src = repo_root / cfg_rel
    if cfg_src.is_file():
        cfg_dst = temp_root / cfg_rel
        cfg_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cfg_src, cfg_dst)


def replace_hash_constant(path: Path, name: str, value_hex: str) -> None:
    """Replace a single `bytes32 [visibility] constant <name> = 0x...;` literal in `path`."""
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", value_hex):
        raise ValueError(f"invalid 32-byte hex hash for {name}: {value_hex!r}")
    pattern = re.compile(
        rf"(bytes32(?:\s+(?:internal|private|public))?\s+constant\s+{re.escape(name)}\s*=\s*)0x[0-9a-fA-F]{{64}}(\s*;)"
    )
    text = path.read_text(encoding="utf-8")
    updated, count = pattern.subn(rf"\g<1>{value_hex}\g<2>", text)
    if count != 1:
        raise ValueError(f"{path}: expected exactly 1 definition of {name}, found {count}")
    path.write_text(updated, encoding="utf-8")


def compute_unoptimized_pins(temp_root: Path, out_rel: str = "out") -> dict[str, str]:
    """Compute unoptimized pre-canonical CHECKS_HASH, COLD_HASH, and SLH_VERIFIER_RUNTIME_KECCAK.

    `SLH_VERIFIER_RUNTIME_KECCAK` is the keccak256 of the `GlauxSlhVerifier` runtime, which has
    no immutable; it is the unoptimized value of both `SLH_VERIFIER_HASH` and the PQA vector pin.
    """
    cfg_path = temp_root / ".github/tools/checks_hash_config.json"
    config = cch.parse_config(cch.read_json(cfg_path, cfg_path.as_posix()), cfg_path.as_posix())
    addresses = config.addresses["pre_canonical"]
    build = cch.Build(temp_root, out_rel)
    pins: dict[str, str] = {}
    for contract_name, pin_name in (("GlauxChecks", "CHECKS_HASH"), ("GlauxCold", "COLD_HASH")):
        art = build.artifact(contract_name)
        binding = cch.resolve_immutables(build, art, config.immutables[contract_name])
        runtime = cch.materialize(art, binding, addresses)
        pins[pin_name] = cch.hex0x(cch.keccak256(runtime))
    slh_path = temp_root / out_rel / "GlauxSlhVerifier.sol/GlauxSlhVerifier.json"
    slh_doc = cch.read_json(slh_path, slh_path.as_posix())
    slh_runtime = cch._code(slh_doc, "deployedBytecode", slh_path.as_posix())
    slh_slots = cch._immutable_slots(
        slh_doc["deployedBytecode"].get("immutableReferences", {}), slh_runtime, "GlauxSlhVerifier"
    )
    cch.require(not slh_slots, "GlauxSlhVerifier: unexpected immutable references")
    pins["SLH_VERIFIER_RUNTIME_KECCAK"] = cch.hex0x(cch.keccak256(slh_runtime))
    return pins


def patch_unoptimized_pins(temp_root: Path, pins: dict[str, str]) -> None:
    """Write the unoptimized pins of `compute_unoptimized_pins` into the temporary copy."""
    slh = pins["SLH_VERIFIER_RUNTIME_KECCAK"]
    replace_hash_constant(temp_root / "src/lib/GlauxConstants.sol", "SLH_VERIFIER_HASH", slh)
    replace_hash_constant(temp_root / "src/GlauxCold.sol", "CHECKS_HASH", pins["CHECKS_HASH"])
    replace_hash_constant(temp_root / "src/GlauxAccount.sol", "COLD_HASH", pins["COLD_HASH"])
    pqa_pins = temp_root / "test/pqa/PqaVectorPins.sol"
    if pqa_pins.is_file():
        replace_hash_constant(pqa_pins, "SLH_VERIFIER_RUNTIME_KECCAK", slh)


def run_cmd(cmd: list[str], *, cwd: Path, extra_env: dict[str, str] | None = None) -> None:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(cmd, cwd=cwd, env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed (rc={proc.returncode}): {' '.join(cmd)}")


def run_coverage(
    repo_root: Path,
    *,
    forge_bin: str = "forge",
    keep_lcov: Path | None = None,
) -> tuple[int, int, list[str]]:
    """Run unoptimized coverage in a temp workspace and return (file_count, total_branches, uncovered)."""
    with tempfile.TemporaryDirectory(prefix="glaux-cov-") as tmp:
        temp_root = Path(tmp)
        copy_workspace(repo_root, temp_root)

        run_cmd(
            [
                forge_bin,
                "build",
                "src",
                "--offline",
                "--force",
                "--optimize",
                "false",
                "--optimizer-runs",
                "200",
                "--ast",
                "--out",
                "out",
                "--cache-path",
                "cache/unopt",
            ],
            cwd=temp_root,
            extra_env={"FOUNDRY_TEST": "src"},
        )

        pins = compute_unoptimized_pins(temp_root, out_rel="out")
        patch_unoptimized_pins(temp_root, pins)

        run_cmd(
            [
                forge_bin,
                "build",
                "src",
                "--offline",
                "--optimize",
                "false",
                "--optimizer-runs",
                "200",
                "--ast",
                "--out",
                "out",
                "--cache-path",
                "cache/unopt",
            ],
            cwd=temp_root,
            extra_env={"FOUNDRY_TEST": "src"},
        )
        run_cmd(
            [
                forge_bin,
                "build",
                "test/base/P256Anchor.sol",
                "--offline",
                "--out",
                "out",
                "--cache-path",
                "cache/p256",
            ],
            cwd=temp_root,
        )

        lcov_path = temp_root / "lcov.info"
        run_cmd(
            [
                forge_bin,
                "coverage",
                "--offline",
                "--skip",
                "UpgradedOracleSelf",
                "--code-size-limit",
                "300000",
                "--gas-limit",
                "4294967295",
                "--report",
                "lcov",
                "--report-file",
                str(lcov_path),
                "--no-match-path",
                NO_MATCH_PATH,
                "--no-match-contract",
                NO_MATCH_CONTRACT,
                "--no-match-test",
                NO_MATCH_TEST,
            ],
            cwd=temp_root,
        )

        if keep_lcov is not None:
            keep_lcov.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(lcov_path, keep_lcov)

        return cbc.check_lcov_file(
            lcov_path,
            include_prefix="src/",
            required_files=expected_branch_files(repo_root),
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated Forge branch coverage and enforce 100% src/ coverage.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Repository root (default: .)")
    parser.add_argument("--forge", default="forge", help="Path to forge binary (default: forge)")
    parser.add_argument("--save-lcov", type=Path, default=None, help="Optional path to copy the generated lcov.info")
    args = parser.parse_args(argv)

    try:
        file_count, total_branches, uncovered = run_coverage(
            args.root.resolve(),
            forge_bin=args.forge,
            keep_lcov=args.save_lcov,
        )
    except (ValueError, OSError, RuntimeError) as error:
        print(f"run_branch_coverage: {error}", file=sys.stderr)
        return 1

    if uncovered:
        print(
            f"check_branch_coverage: FAIL {len(uncovered)}/{total_branches} uncovered branches "
            f"across {file_count} files under src/:",
            file=sys.stderr,
        )
        for item in uncovered:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"check_branch_coverage: OK {total_branches}/{total_branches} branches covered "
        f"across {file_count} files under src/"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
