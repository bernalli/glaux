"""Unit and live two-chain Anvil comparative tests for E8 (Issue #14)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import eth_abi
import pytest
from eth_utils import keccak

from scripts.e8.adapters import SCENARIO_FOUR_KEY, SCENARIO_THREE_KEY
from scripts.e8.adapters.sequence import (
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
)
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


def test_render_markdown_report_contains_all_columns() -> None:
    fake_report = {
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
    md = render_markdown_report(fake_report)
    assert "Safe Smart Account (v1.5.0)" in md
    assert "no (locked)" in md
    assert "`GS026`" in md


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
