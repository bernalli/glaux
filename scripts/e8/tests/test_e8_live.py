"""Unit and live two-chain Anvil comparative tests for E8 (Issue #14)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import eth_abi
import pytest
from eth_utils import keccak

from scripts.e8 import anvil_world, run_e8
from scripts.e8.adapters import SCENARIO_FOUR_KEY, SCENARIO_THREE_KEY
from scripts.e8.adapters.coinbase import (
    ERR_FAILED_OP,
    _encode_handle_ops,
    decode_failed_op,
    extract_user_ops_from_handle_ops,
    normalize_user_op,
)
from scripts.e8.adapters.glaux import GLAUX_PINNED_ARTIFACTS, GLAUX_SUPPORT_ARTIFACTS, load_glaux_bytecode
from scripts.e8.adapters.sequence import (
    ERR_INVALID_SIGNATURE,
    SeqCall,
    SeqConfig,
    compute_image_hash,
    encode_chained_signature,
    pack_calls,
)
from scripts.e8.anvil_world import (
    KEY_ADDRESSES,
    SPEND_CHAIN_B_WEI,
    decode_revert_reason,
    require_assertions_enabled,
    two_chain_world,
)
from scripts.e8.manifest import ArtifactVerificationError
from scripts.e8.run_e8 import render_markdown_report, run_all_fixtures


def _live_env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    if value is None:
        return None
    if not value.strip():
        pytest.fail(f"{name} is set but empty; unset it to skip or point it at a real directory")
    return Path(value)


def test_decode_revert_reason_handles_error_string_custom_and_empty() -> None:
    gs026 = keccak(text="Error(string)")[:4] + eth_abi.encode(["string"], ["GS026"])
    assert decode_revert_reason(gs026) == "GS026"
    assert decode_revert_reason(bytes.fromhex("12345678aabb")) == "0x12345678"
    assert decode_revert_reason(b"") == "empty revert"
    assert decode_revert_reason(None) is None


def test_sequence_image_hash_and_packed_calls_encoding() -> None:
    cfg_a = SeqConfig(signers=(("A", 1), ("B", 1), ("C", 1)), threshold=2, checkpoint=0)
    cfg_b = SeqConfig(signers=(("D", 1), ("B", 1), ("C", 1)), threshold=2, checkpoint=1)
    assert len(compute_image_hash(cfg_a)) == 32
    assert compute_image_hash(cfg_a) != compute_image_hash(cfg_b)

    single = pack_calls([SeqCall(to=KEY_ADDRESSES["A"], value=100)], nonce=0)
    assert single[0] == 0x11  # space=0 (0x01) | nonceSize=0 | singleCall (0x10)

    chained = encode_chained_signature([b"\xaa\xbb", b"\xcc"])
    assert chained == b"\x01\x00\x00\x02\xaa\xbb\x00\x00\x01\xcc"

    # The refactored module constant must hash the exact Calls.InvalidSignature(Payload.Decoded,bytes) signature.
    decoded = (
        "(uint8,bool,(address,uint256,bytes,uint256,bool,bool,uint256)[],"
        "uint256,uint256,bytes,bytes32,bytes32,address[])"
    )
    assert ERR_INVALID_SIGNATURE == keccak(text="InvalidSignature(" + decoded + ",bytes)")[:4]


def _fake_report() -> dict[str, Any]:
    return {
        "schema": "glaux.e8-report.v1",
        "chain_a_id": 31337,
        "chain_b_id": 31338,
        "pins": {},
        "results": [
            {
                "stack": "safe",
                "stack_name": "Safe Smart Account (v1.5.0)",
                "scenario": SCENARIO_THREE_KEY,
                "authority_model": "2-of-3",
                "chain_b_recovered": False,
                "chain_b_recovery_mode": "locked_below_threshold",
                "chain_b_deploy_and_recovery_txs": 1,
                "chain_b_deploy_and_recovery_gas": 250000,
                "chain_b_deploy_and_recovery_calldata_bytes": 400,
                "mandatory_offchain_archive_bytes": 0,
                "portable_artifact_bytes": 0,
                "chain_a_replay_revert_reason": "GS026",
            }
        ],
    }


def test_render_markdown_report_contains_all_columns() -> None:
    md = render_markdown_report(_fake_report())
    assert "Safe Smart Account (v1.5.0)" in md
    assert "no (locked)" in md
    assert "`GS026`" in md


def test_decode_revert_reason_malformed_error_string_does_not_raise() -> None:
    # Regression: eth_abi.DecodingError (InsufficientDataBytes) is not a ValueError and used to escape.
    truncated = keccak(text="Error(string)")[:4] + b"\x01"
    assert decode_revert_reason(truncated) == "0x" + truncated.hex()
    bad_pointer = keccak(text="Error(string)")[:4] + (2**64).to_bytes(32, "big")
    assert decode_revert_reason(bad_pointer) == "0x" + bad_pointer.hex()


def test_two_chain_world_refuses_when_asserts_are_stripped(monkeypatch: pytest.MonkeyPatch) -> None:
    # Regression: under `python -O` every adapter assert vanishes while result booleans stay hard-coded True.
    require_assertions_enabled()  # normal pytest run: asserts are active, so the guard is silent
    monkeypatch.setattr(anvil_world, "sys", SimpleNamespace(flags=SimpleNamespace(optimize=1)))
    with pytest.raises(RuntimeError, match="python -O"):
        require_assertions_enabled()
    with pytest.raises(RuntimeError, match="python -O"):
        with two_chain_world(anvil_bin="/nonexistent/anvil"):
            pytest.fail("two_chain_world must refuse before launching anvil")


def _write_glaux_artifact(path: Path, creation: bytes, deployed: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "abi": [],
        "bytecode": {"object": "0x" + creation.hex()},
        "deployedBytecode": {"object": "0x" + deployed.hex()},
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_load_glaux_bytecode_fails_closed_and_prefers_verified_bytes(tmp_path: Path) -> None:
    # Regression: support artifacts were read with raw json/KeyError and never hashed or reported.
    all_artifacts = {**GLAUX_PINNED_ARTIFACTS, **GLAUX_SUPPORT_ARTIFACTS}
    for idx, rel in enumerate(all_artifacts.values()):
        _write_glaux_artifact(tmp_path / rel, bytes([0x60, idx]), bytes([0x61, idx]))

    missing = tmp_path / GLAUX_SUPPORT_ARTIFACTS["checks"]
    saved = missing.read_text(encoding="utf-8")
    missing.unlink()
    with pytest.raises(ArtifactVerificationError, match="Missing compiled Glaux artifact"):
        load_glaux_bytecode(tmp_path)

    missing.write_text(json.dumps({"abi": [], "bytecode": {"object": "0x6000"}}), encoding="utf-8")
    with pytest.raises(ArtifactVerificationError, match="missing bytecode/deployedBytecode"):
        load_glaux_bytecode(tmp_path)
    missing.write_text(saved, encoding="utf-8")

    verified = {"cold": {"creation_bytecode": b"\xaa\xbb", "deployed_bytecode": b"\xcc"}}
    loaded = load_glaux_bytecode(tmp_path, verified)
    assert set(loaded) == set(all_artifacts)
    assert loaded["cold"]["creation_bytecode"] == b"\xaa\xbb"
    assert loaded["cold"]["manifest_verified"] is True
    assert loaded["account"]["manifest_verified"] is False  # pinned name but not supplied in `verified`
    for name in GLAUX_SUPPORT_ARTIFACTS:
        assert loaded[name]["manifest_verified"] is False
        assert loaded[name]["deployed_sha256"] == hashlib.sha256(loaded[name]["deployed_bytecode"]).hexdigest()

    with pytest.raises(ArtifactVerificationError, match="Missing Glaux out directory"):
        load_glaux_bytecode(tmp_path / "absent")


def test_coinbase_failed_op_decoder_and_handle_ops_extraction() -> None:
    # Regression: the retired-key check accepted ANY revert (e.g. AA25 bad nonce) as proof of rejection.
    aa24 = ERR_FAILED_OP + eth_abi.encode(["uint256", "string"], [0, "AA24 signature error"])
    assert decode_failed_op(aa24) == (0, "AA24 signature error")
    aa25 = ERR_FAILED_OP + eth_abi.encode(["uint256", "string"], [0, "AA25 invalid account nonce"])
    assert decode_failed_op(aa25) == (0, "AA25 invalid account nonce")
    assert decode_failed_op(keccak(text="Error(string)")[:4] + eth_abi.encode(["string"], ["x"])) is None
    assert decode_failed_op(ERR_FAILED_OP + b"\x00") is None
    assert decode_failed_op(None) is None
    assert decode_failed_op(b"") is None

    # Regression: chain_a_log_reconstructible=True was asserted without reconstructing anything.
    def op(sender: str, nonce: int, sig: bytes) -> tuple[Any, ...]:
        return (sender, nonce, b"", b"\x12\x34", 1, 2, 0, 0, 0, b"", sig)

    wallet = KEY_ADDRESSES["A"]
    key_nonce = (8453 << 64) | 1
    ops = [op(wallet, 0, b"\x01"), op(wallet, key_nonce, b"\x02"), op(KEY_ADDRESSES["B"], key_nonce, b"\x03")]
    calldata = _encode_handle_ops(ops, KEY_ADDRESSES["C"])
    extracted = extract_user_ops_from_handle_ops(calldata, wallet=wallet.lower(), nonces={key_nonce})
    assert extracted == [normalize_user_op(ops[1])]
    with pytest.raises(ValueError, match="not EntryPoint v0.6 handleOps"):
        extract_user_ops_from_handle_ops(b"\xde\xad\xbe\xef" + calldata[4:], wallet=wallet, nonces={key_nonce})


def test_main_creates_report_parent_dirs_and_reports_write_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Regression: --json-out/--md-out into a missing directory crashed with a traceback after the full run.
    monkeypatch.setattr(run_e8, "run_all_fixtures", lambda **_: _fake_report())
    json_out = tmp_path / "nested" / "deeper" / "report.json"
    md_out = tmp_path / "md" / "summary.md"
    base = ["--cache-dir", str(tmp_path), "--glaux-out", str(tmp_path)]
    assert run_e8.main([*base, "--json-out", str(json_out), "--md-out", str(md_out)]) == 0
    assert json.loads(json_out.read_text(encoding="utf-8"))["chain_b_id"] == 31338
    assert "no (locked)" in md_out.read_text(encoding="utf-8")
    capsys.readouterr()

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    assert run_e8.main([*base, "--json-out", str(blocker / "report.json")]) == 1
    captured = capsys.readouterr()
    assert "cannot write report output" in captured.err
    assert "Safe Smart Account (v1.5.0)" in captured.out


def test_main_rejects_empty_and_unknown_selections(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = ["--cache-dir", str(tmp_path / "cache"), "--glaux-out", str(tmp_path / "out")]
    for flag, value, needle in (
        ("--scenarios", "", "Invalid scenarios: empty"),
        ("--scenarios", " , ", "Invalid scenarios: empty"),
        ("--scenarios", "bogus", "Invalid scenarios: ['bogus']"),
        ("--stacks", "", "Invalid stacks: empty"),
        ("--stacks", "glaux,bogus", "Invalid stacks: ['bogus']"),
    ):
        assert run_e8.main([*base, flag, value]) == 1, (flag, value)
        assert needle in capsys.readouterr().err, (flag, value)


def test_e8_live_two_chain_comparative_fixtures() -> None:
    """Run all 4 real compiled stacks live across both scenarios on two isolated Anvil chains."""
    upstream_dir = _live_env_path("E8_UPSTREAM_DIR")
    glaux_out_dir = _live_env_path("GLAUX_OUT_DIR")
    if upstream_dir is None and glaux_out_dir is None:
        pytest.skip("Set E8_UPSTREAM_DIR and GLAUX_OUT_DIR to run live E8 two-chain comparative fixtures")
    if upstream_dir is None or glaux_out_dir is None:
        pytest.fail("Both E8_UPSTREAM_DIR and GLAUX_OUT_DIR must be set together for live E8 fixtures")

    anvil_bin = shutil.which("anvil")
    if anvil_bin is None:
        pytest.fail("Live E8 fixtures requested via E8_UPSTREAM_DIR/GLAUX_OUT_DIR, but anvil is not on PATH")

    report = run_all_fixtures(
        cache_dir=upstream_dir,
        glaux_out_dir=glaux_out_dir,
        anvil_bin=anvil_bin,
    )
    by_key = {(r["scenario"], r["stack"]): r for r in report["results"]}
    assert len(by_key) == 8
    assert set(report["pins"]["glaux_unpinned_support"]) == {"slh_verifier", "p256_verifier", "checks"}
    for row in report["results"]:
        # Every stack proves the shared pre-sync window with a live eth_call (not only Safe).
        assert any("verified via eth_call" in note for note in row["notes"]), row["stack"]

    # Scenario 1: 3-key sequential retirement (A -> D, B -> E; retire A, B).
    g1 = by_key[(SCENARIO_THREE_KEY, "glaux")]
    assert g1["same_address_both_chains"] is True
    assert g1["chain_b_recovered"] is True
    assert g1["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert g1["retired_keys_rejected_on_b"] is True
    assert g1["chain_b_deploy_and_recovery_txs"] == 1

    seq1 = by_key[(SCENARIO_THREE_KEY, "sequence")]
    assert seq1["same_address_both_chains"] is True
    assert seq1["chain_b_recovered"] is True
    assert seq1["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert seq1["retired_keys_rejected_on_b"] is True
    assert seq1["mandatory_offchain_archive_bytes"] > 0
    assert seq1["chain_a_log_reconstructible"] is False

    safe1 = by_key[(SCENARIO_THREE_KEY, "safe")]
    assert safe1["same_address_both_chains"] is True
    assert safe1["chain_b_recovered"] is False
    assert safe1["chain_b_recipient_balance_wei"] == 0
    assert safe1["chain_a_replay_revert_reason"] == "GS026"
    assert safe1["retired_keys_rejected_on_b"] is False

    cb1 = by_key[(SCENARIO_THREE_KEY, "coinbase")]
    assert cb1["same_address_both_chains"] is True
    assert cb1["chain_b_recovered"] is True
    assert cb1["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert cb1["retired_keys_rejected_on_b"] is True
    assert "1-of-3" in cb1["authority_model"]
    assert cb1["chain_a_log_reconstructible"] is True
    assert any("AA24 signature error" in note for note in cb1["notes"])

    # Scenario 2: 4-key simultaneous A+B loss (C+D replace A -> E, B -> F).
    g2 = by_key[(SCENARIO_FOUR_KEY, "glaux")]
    assert g2["chain_b_recovered"] is True
    assert g2["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert g2["retired_keys_rejected_on_b"] is True

    seq2 = by_key[(SCENARIO_FOUR_KEY, "sequence")]
    assert seq2["chain_b_recovered"] is True
    assert seq2["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert seq2["retired_keys_rejected_on_b"] is True

    safe2 = by_key[(SCENARIO_FOUR_KEY, "safe")]
    assert safe2["chain_b_recovered"] is True
    assert safe2["chain_b_recovery_mode"] == "manual_resign_by_surviving_cd_only"
    assert safe2["chain_a_replay_revert_reason"] == "GS026"
    assert safe2["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert safe2["retired_keys_rejected_on_b"] is True

    cb2 = by_key[(SCENARIO_FOUR_KEY, "coinbase")]
    assert cb2["chain_b_recovered"] is True
    assert cb2["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert cb2["retired_keys_rejected_on_b"] is True
    assert "1-of-4" in cb2["authority_model"]
    assert any("AA24 signature error" in note for note in cb2["notes"])
