"""Unit tests for .github/tools/check_branch_coverage.py."""

from __future__ import annotations

from pathlib import Path

import check_branch_coverage as gate


def test_passes_when_all_src_branches_covered(tmp_path: Path, capsys) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text(
        "\n".join(
            [
                "TN:",
                "SF:src/GlauxAccount.sol",
                "BRDA:55,0,0,12",
                "BRDA:55,0,1,4",
                "end_of_record",
                "SF:test/unit/IgnoredTest.t.sol",
                "BRDA:10,0,0,0",
                "end_of_record",
                "SF:lib/forge-std/src/Test.sol",
                "BRDA:99,0,0,0",
                "end_of_record",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rc = gate.main([str(lcov)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "OK 2/2 branches covered across 1 files under src/" in captured.out


def test_fails_when_src_branch_has_zero_or_dash(tmp_path: Path, capsys) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text(
        "\n".join(
            [
                "TN:",
                "SF:src/lib/GlauxCommit.sol",
                "BRDA:51,0,0,10",
                "BRDA:51,0,1,0",
                "BRDA:56,1,0,-",
                "end_of_record",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rc = gate.main([str(lcov)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "FAIL 2/3 uncovered branches" in captured.err
    assert "src/lib/GlauxCommit.sol:51 (block 0, branch 1, taken=0)" in captured.err
    assert "src/lib/GlauxCommit.sol:56 (block 1, branch 0, taken=-)" in captured.err


def test_fails_when_no_src_branch_records_exist(tmp_path: Path, capsys) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text("SF:test/OnlyTests.t.sol\nBRDA:1,0,0,1\nend_of_record\n", encoding="utf-8")
    rc = gate.main([str(lcov)])
    assert rc == 1
    assert "no BRDA branch records found" in capsys.readouterr().err


def test_handles_absolute_src_paths_without_matching_lib_src(tmp_path: Path) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text(
        "\n".join(
            [
                "SF:/workspace/repo/src/GlauxCold.sol",
                "BRDA:100,0,0,5",
                "end_of_record",
                "SF:/workspace/repo/src/lib/GlauxCommit.sol",
                "BRDA:51,0,0,7",
                "end_of_record",
                "SF:/workspace/repo/lib/p256-verifier/src/P256.sol",
                "BRDA:20,0,0,0",
                "end_of_record",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    file_count, total_branches, uncovered = gate.check_lcov_file(lcov)
    assert file_count == 2
    assert total_branches == 2
    assert uncovered == []


def test_fails_when_required_src_file_is_missing_from_lcov(tmp_path: Path) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text("SF:src/GlauxAccount.sol\nBRDA:55,0,0,1\nend_of_record\n", encoding="utf-8")
    try:
        gate.check_lcov_file(lcov, required_files={"src/GlauxAccount.sol", "src/GlauxCold.sol"})
    except ValueError as error:
        assert "src/GlauxCold.sol" in str(error)
    else:
        raise AssertionError("expected ValueError for missing required src/ file")


def test_allows_branchless_required_src_file_present_in_lcov(tmp_path: Path) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text(
        "\n".join(
            [
                "SF:src/GlauxAccount.sol",
                "BRDA:55,0,0,1",
                "end_of_record",
                "SF:src/lib/GlauxDigest.sol",
                "DA:10,4",
                "end_of_record",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    file_count, total_branches, uncovered = gate.check_lcov_file(
        lcov,
        required_files={"src/GlauxAccount.sol", "src/lib/GlauxDigest.sol"},
    )
    assert file_count == 2
    assert total_branches == 1
    assert uncovered == []


def test_fails_on_malformed_brda(tmp_path: Path, capsys) -> None:
    lcov = tmp_path / "lcov.info"
    lcov.write_text("SF:src/GlauxAccount.sol\nBRDA:10,0,bad\nend_of_record\n", encoding="utf-8")
    rc = gate.main([str(lcov)])
    assert rc == 1
    assert "malformed BRDA record" in capsys.readouterr().err
