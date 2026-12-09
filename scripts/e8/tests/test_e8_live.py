"""Unit and live two-chain Anvil comparative tests for E8 (Issue #14)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import eth_abi
import pytest
from eth_utils import keccak

from scripts.e8 import anvil_world, run_e8
from scripts.e8.adapters import SCENARIO_FOUR_KEY, SCENARIO_THREE_KEY, glaux
from scripts.e8.adapters.coinbase import (
    ERR_FAILED_OP,
    WEBAUTHN_AUTH_TYPE,
    _encode_handle_ops,
    decode_failed_op,
    encode_webauthn_auth,
    extract_user_ops_from_handle_ops,
    normalize_user_op,
)
from scripts.e8.adapters.glaux import (
    CALL_OVERHEAD,
    CALL_OVERHEAD_NEW_ACCOUNT,
    CHAIN_CODE_SOURCE,
    EMPTY_RECIPIENT_SHIFT_MAX,
    EMPTY_RECIPIENT_SHIFT_MIN,
    ENTRYPOINT_V07_RUNTIME_KECCAK,
    ERR_BAD_AUTH,
    ERR_BAD_CONFIG,
    ERR_BAD_STATE,
    NEW_ACCOUNT_OVERHEAD_DELTA,
    NICK_RUNTIME,
    NICK_RUNTIME_KECCAK,
    SENDER_CREATOR_V07_RUNTIME_KECCAK,
    USEROP_TYPEHASH,
    glaux_userop_digest,
    intrinsic_gas,
    load_entrypoint_v07,
)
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
    P256_BACKEND_PRECOMPILE,
    P256_BACKEND_SOFTWARE,
    SPEND_CHAIN_B_WEI,
    SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT,
    SUB_SCENARIO_WEBAUTHN,
    SUPPORTED_HARDFORKS,
    SubScenarioResult,
    anvil_command,
    decode_revert_reason,
    p256_backend_for,
    require_assertions_enabled,
    single_chain_world,
    two_chain_world,
    webauthn_signer,
)
from scripts.e8.manifest import (
    NICK_ADDRESS,
    REPO_ROOT,
    ArtifactVerificationError,
    extract_solidity_hex_constant,
    load_manifest,
)
from scripts.e8.run_e8 import REPORT_SCHEMA, WEBAUTHN_SIGNER_COUNTS, render_markdown_report, run_all_fixtures
from scripts.recovery import crypto, signatures

GLAUX_ACCOUNT_SOURCE = REPO_ROOT / "src" / "GlauxAccount.sol"
GLAUX_CONSTANTS_SOURCE = REPO_ROOT / "src" / "lib" / "GlauxConstants.sol"
# (stack, quorum) of the WebAuthn sub-scenario: Glaux needs two votes, Coinbase MultiOwnable accepts one.
WEBAUTHN_STACK_QUORUMS = (("glaux", 2), ("coinbase", 1))


def _live_env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    if value is None:
        return None
    if not value.strip():
        pytest.fail(f"{name} is set but empty; unset it to skip or point it at a real directory")
    return Path(value)


def _solidity_uint_constant(source: str, name: str) -> int:
    match = re.search(rf"\b{re.escape(name)}\s*=\s*([0-9_]+)\s*;", source)
    assert match is not None, f"{name} not found"
    return int(match.group(1).replace("_", ""))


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
        "schema": REPORT_SCHEMA,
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
        "sub_scenarios": [
            {
                "stack": "glaux",
                "stack_name": "Glaux (v0.4.0)",
                "sub_scenario": SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT,
                "hardfork": "prague",
                "p256_backend": P256_BACKEND_SOFTWARE,
                "authority_model": "2-of-3 (secp256k1 raw) via EntryPoint v0.7",
                "steps": [
                    {"label": "userop_funded_recipient", "gas_used": 120000, "succeeded": True},
                    {"label": "userop_empty_recipient_funded_limit", "gas_used": 110000, "succeeded": False},
                ],
                "metrics": {"call_overhead_new_account": CALL_OVERHEAD_NEW_ACCOUNT},
                "notes": [],
            }
        ],
    }


def test_render_markdown_report_contains_all_columns() -> None:
    md = render_markdown_report(_fake_report())
    assert "Safe Smart Account (v1.5.0)" in md
    assert "no (locked)" in md
    assert "`GS026`" in md
    assert f"## Sub-scenario: `{SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT}`" in md
    assert "| Glaux (v0.4.0) | 2-of-3 (secp256k1 raw) via EntryPoint v0.7 | `prague` |" in md
    assert "`userop_empty_recipient_funded_limit` 110,000 (op failed)" in md
    assert "`call_overhead_new_account` 250,000" in md


def test_decode_revert_reason_malformed_error_string_does_not_raise() -> None:
    # Regression: eth_abi.DecodingError (InsufficientDataBytes) is not a ValueError and used to escape.
    truncated = keccak(text="Error(string)")[:4] + b"\x01"
    assert decode_revert_reason(truncated) == "0x" + truncated.hex()
    bad_pointer = keccak(text="Error(string)")[:4] + (2**64).to_bytes(32, "big")
    assert decode_revert_reason(bad_pointer) == "0x" + bad_pointer.hex()


def test_live_worlds_refuse_when_asserts_are_stripped(monkeypatch: pytest.MonkeyPatch) -> None:
    # Regression: under `python -O` every adapter assert vanishes while result booleans stay hard-coded True.
    require_assertions_enabled()  # normal pytest run: asserts are active, so the guard is silent
    monkeypatch.setattr(anvil_world, "sys", SimpleNamespace(flags=SimpleNamespace(optimize=1)))
    with pytest.raises(RuntimeError, match="python -O"):
        require_assertions_enabled()
    with pytest.raises(RuntimeError, match="python -O"):
        with two_chain_world(anvil_bin="/nonexistent/anvil"):
            pytest.fail("two_chain_world must refuse before launching anvil")
    with pytest.raises(RuntimeError, match="python -O"):
        with single_chain_world(anvil_bin="/nonexistent/anvil", hardfork="osaka"):
            pytest.fail("single_chain_world must refuse before launching anvil")


def test_anvil_command_pins_timestamp_and_hardfork() -> None:
    assert SUPPORTED_HARDFORKS == ("prague", "osaka")
    plain = anvil_command("anvil", port=8545, chain_id=31337)
    assert "--hardfork" not in plain
    assert plain[plain.index("--timestamp") + 1] == "1700000000"
    assert plain[plain.index("--chain-id") + 1] == "31337"
    for hardfork in SUPPORTED_HARDFORKS:
        assert anvil_command("anvil", port=8545, chain_id=31337, hardfork=hardfork)[-2:] == ["--hardfork", hardfork]
    with pytest.raises(ValueError, match="Unsupported hardfork"):
        anvil_command("anvil", port=8545, chain_id=31337, hardfork="cancun")


def _fake_p256_chain(answer: bytes) -> Any:
    return SimpleNamespace(web3=SimpleNamespace(eth=SimpleNamespace(call=lambda _tx: answer)))


def test_p256_backend_for_requires_the_expected_backend_per_hardfork() -> None:
    one = (1).to_bytes(32, "big")
    assert p256_backend_for("osaka", _fake_p256_chain(one)) == P256_BACKEND_PRECOMPILE
    assert p256_backend_for("prague", _fake_p256_chain(b"")) == P256_BACKEND_SOFTWARE
    with pytest.raises(RuntimeError, match="did not activate the P-256 precompile"):
        p256_backend_for("osaka", _fake_p256_chain(b""))
    with pytest.raises(RuntimeError, match="unexpectedly answers"):
        p256_backend_for("prague", _fake_p256_chain(one))


def test_chain_code_runtimes_match_their_pinned_keccaks() -> None:
    # Nick's factory, EntryPoint v0.7 and its SenderCreator are the only code placed with anvil_setCode.
    assert len(NICK_RUNTIME) == 69
    assert keccak(NICK_RUNTIME) == NICK_RUNTIME_KECCAK
    assert extract_solidity_hex_constant(CHAIN_CODE_SOURCE, "NICK_RUNTIME") == NICK_RUNTIME
    entry_point, sender_creator = load_entrypoint_v07()
    assert keccak(entry_point) == ENTRYPOINT_V07_RUNTIME_KECCAK
    assert keccak(sender_creator) == SENDER_CREATOR_V07_RUNTIME_KECCAK


def test_load_entrypoint_v07_fails_closed_on_drifted_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "ChainCode.sol"
    fake.write_text(
        'library ChainCode {\n    bytes internal constant ENTRYPOINT_V07_RUNTIME = hex"6001";\n'
        '    bytes internal constant SENDER_CREATOR_V07_RUNTIME = hex"6002";\n}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(glaux, "CHAIN_CODE_SOURCE", fake)
    with pytest.raises(ArtifactVerificationError, match="EntryPoint v0.7 runtime"):
        load_entrypoint_v07()
    monkeypatch.setattr(glaux, "CHAIN_CODE_SOURCE", tmp_path / "missing.sol")
    with pytest.raises(ArtifactVerificationError, match="Cannot read Solidity source"):
        load_entrypoint_v07()


def test_glaux_adapter_constants_match_the_solidity_source() -> None:
    account_src = GLAUX_ACCOUNT_SOURCE.read_text(encoding="utf-8")
    assert _solidity_uint_constant(account_src, "CALL_OVERHEAD") == CALL_OVERHEAD == 39_456
    assert _solidity_uint_constant(account_src, "CALL_OVERHEAD_NEW_ACCOUNT") == CALL_OVERHEAD_NEW_ACCOUNT == 250_000
    # A value call guarded with the new-account base costs 210,544 more, plus its share through one 63/64 hop.
    assert NEW_ACCOUNT_OVERHEAD_DELTA == 210_544
    assert EMPTY_RECIPIENT_SHIFT_MIN == 210_544 + 210_544 // 63 == 213_885
    assert EMPTY_RECIPIENT_SHIFT_MAX - EMPTY_RECIPIENT_SHIFT_MIN == 32

    constants_src = GLAUX_CONSTANTS_SOURCE.read_text(encoding="utf-8")
    assert 'keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)")' in constants_src
    assert USEROP_TYPEHASH == keccak(text="GlauxUserOp(bytes32 userOpHash,uint40 validUntil)")
    for name, selector in (("BadState", ERR_BAD_STATE), ("BadConfig", ERR_BAD_CONFIG), ("BadAuth", ERR_BAD_AUTH)):
        assert f"error {name}();" in constants_src
        assert selector == keccak(text=f"{name}()")[:4]


def test_glaux_userop_digest_and_intrinsic_gas() -> None:
    account = bytes.fromhex(KEY_ADDRESSES["A"][2:])
    op_hash = keccak(text="e8-userop")
    digest = glaux_userop_digest(account, op_hash, 1_700_003_600)
    assert len(digest) == 32
    assert digest != glaux_userop_digest(account, op_hash, 1_700_003_601)
    with pytest.raises(ValueError):
        glaux_userop_digest(account, op_hash[:31], 1_700_003_600)
    with pytest.raises(ValueError):
        glaux_userop_digest(account, op_hash, 2**40)

    assert intrinsic_gas(b"") == 21_000
    assert intrinsic_gas(b"\x00\x01\x02") == 21_000 + 4 + 2 * 16


def test_webauthn_signer_and_coinbase_auth_share_one_assertion() -> None:
    # Both stacks of the WebAuthn sub-scenario sign with the same deterministic passkey bytes.
    passkey = webauthn_signer("A")
    assert passkey.kind == crypto.KIND_P256_WEBAUTHN
    assert len(passkey.public_key) == 64
    assert passkey.public_key == webauthn_signer("A").public_key
    assert len({webauthn_signer(label).public_key for label in ("A", "B", "C", "D")}) == 4

    challenge = keccak(text="e8-challenge")
    sig = passkey.sign_digest(bytes.fromhex(KEY_ADDRESSES["A"][2:]), challenge)
    (auth,) = eth_abi.decode([WEBAUTHN_AUTH_TYPE], encode_webauthn_auth(challenge, sig))
    authenticator_data, client_data_json, challenge_index, type_index, r, s = auth
    cdj = client_data_json.encode("utf-8")
    encoded = base64.urlsafe_b64encode(challenge).rstrip(b"=")
    assert authenticator_data == sig.authenticator_data
    assert cdj[challenge_index:].startswith(b'"challenge":"' + encoded + b'"')
    assert cdj[type_index:].startswith(b'"type":"webauthn.get"')
    # webauthn-sol verifies sha256(authenticatorData || sha256(clientDataJSON)): the message the passkey signed.
    message = hashlib.sha256(authenticator_data + hashlib.sha256(cdj).digest()).digest()
    assert message == signatures.webauthn_message_hash(challenge, sig.authenticator_data, sig.client_data_fields)
    assert (r.to_bytes(32, "big"), s.to_bytes(32, "big")) == (sig.word0, sig.word1)
    with pytest.raises(ValueError, match="32 bytes"):
        encode_webauthn_auth(challenge[:31], sig)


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
    written = json.loads(json_out.read_text(encoding="utf-8"))
    assert written["chain_b_id"] == 31338
    assert written["schema"] == REPORT_SCHEMA
    assert "no (locked)" in md_out.read_text(encoding="utf-8")
    capsys.readouterr()

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    assert run_e8.main([*base, "--json-out", str(blocker / "report.json")]) == 1
    captured = capsys.readouterr()
    assert "cannot write report output" in captured.err
    assert "Safe Smart Account (v1.5.0)" in captured.out


def test_main_rejects_empty_and_unknown_selections(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # A blank value is refused; only the explicit keyword 'none' selects nothing.
    base = ["--cache-dir", str(tmp_path / "cache"), "--glaux-out", str(tmp_path / "out")]
    for extra, needle in (
        (["--scenarios", ""], "Invalid scenarios: empty"),
        (["--scenarios", " , "], "Invalid scenarios: empty"),
        (["--scenarios", "bogus"], "Invalid scenarios: ['bogus']"),
        (["--stacks", ""], "Invalid stacks: empty"),
        (["--stacks", "none"], "Invalid stacks: empty"),
        (["--stacks", "glaux,bogus"], "Invalid stacks: ['bogus']"),
        (["--sub-scenarios", ""], "Invalid sub-scenarios: empty"),
        (["--sub-scenarios", "bogus"], "Invalid sub-scenarios: ['bogus']"),
        (["--scenarios", "none", "--sub-scenarios", "none"], "Nothing to run"),
    ):
        assert run_e8.main([*base, *extra]) == 1, extra
        assert needle in capsys.readouterr().err, extra


def _fake_sub(stack: str, sub_scenario: str, hardfork: str, authority: str) -> SubScenarioResult:
    return SubScenarioResult(
        stack=stack,
        stack_name=stack,
        sub_scenario=sub_scenario,
        hardfork=hardfork,
        p256_backend="n/a",
        authority_model=authority,
    )


def test_run_all_fixtures_dispatches_sub_scenarios_and_reports_dag_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = load_manifest()
    calls: list[tuple[Any, ...]] = []

    def fake_verify_glaux(out_dir: Path, pin: Any) -> dict[str, dict[str, Any]]:
        calls.append(("verify_glaux",))
        return {n.key: {"initcode_keccak": n.initcode_keccak, "runtime_keccak": n.runtime_keccak} for n in pin.dag}

    def fake_verify_upstream(cache_dir: Path, upstream: Any, *, verify_git: bool) -> dict[str, Any]:
        assert verify_git is True
        return {
            "name": upstream.name,
            "ref": upstream.ref,
            "commit": upstream.commit,
            "solc": upstream.solc,
            "artifacts": {},
            "extra_blobs": {},
        }

    def fake_glaux_webauthn(n: int, **kwargs: Any) -> SubScenarioResult:
        assert kwargs["glaux_plan"] == "plan"
        calls.append(("glaux", n, kwargs["hardfork"]))
        return _fake_sub("glaux", SUB_SCENARIO_WEBAUTHN, kwargs["hardfork"], f"2-of-{n}")

    def fake_coinbase_webauthn(n: int, **kwargs: Any) -> SubScenarioResult:
        calls.append(("coinbase", n, kwargs["hardfork"]))
        return _fake_sub("coinbase", SUB_SCENARIO_WEBAUTHN, kwargs["hardfork"], f"1-of-{n}")

    def fake_empty_recipient(**kwargs: Any) -> SubScenarioResult:
        assert kwargs["glaux_plan"] == "plan"
        calls.append(("glaux", "erc4337"))
        return _fake_sub("glaux", SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT, "prague", "2-of-3")

    monkeypatch.setattr(run_e8, "verify_glaux_artifacts", fake_verify_glaux)
    monkeypatch.setattr(run_e8, "plan_glaux_dag", lambda pin, verified: "plan")
    monkeypatch.setattr(run_e8, "verify_upstream_artifacts", fake_verify_upstream)
    monkeypatch.setattr(run_e8, "run_glaux_webauthn", fake_glaux_webauthn)
    monkeypatch.setattr(run_e8, "run_coinbase_webauthn", fake_coinbase_webauthn)
    monkeypatch.setattr(run_e8, "run_glaux_erc4337_empty_recipient", fake_empty_recipient)

    common: dict[str, Any] = {"cache_dir": tmp_path / "cache", "glaux_out_dir": tmp_path / "out", "scenarios": []}
    report = run_all_fixtures(**common, stacks=["glaux", "coinbase"])
    assert report["schema"] == REPORT_SCHEMA
    assert report["results"] == []
    expected_webauthn = [
        (stack, n, hardfork)
        for hardfork in SUPPORTED_HARDFORKS
        for n in WEBAUTHN_SIGNER_COUNTS
        for stack in ("glaux", "coinbase")
    ]
    assert calls == [("verify_glaux",), *expected_webauthn, ("glaux", "erc4337")]
    assert len(report["sub_scenarios"]) == len(expected_webauthn) + 1

    # The Glaux pins are the Nick CREATE2 DAG of the manifest; no Glaux contract is reported as unpinned.
    assert set(report["pins"]) == {"glaux", "coinbase"}
    glaux_pins = report["pins"]["glaux"]
    assert set(glaux_pins) == {"release", "canonical", "deployer", "dag"}
    assert glaux_pins["release"] == manifest.glaux.release == "v0.4.0"
    assert glaux_pins["canonical"] is False
    assert glaux_pins["deployer"] == NICK_ADDRESS
    assert list(glaux_pins["dag"]) == [node.key for node in manifest.glaux.dag]
    for node in manifest.glaux.dag:
        assert glaux_pins["dag"][node.key]["role"] == node.role
        assert glaux_pins["dag"][node.key]["address"] == node.address
        assert glaux_pins["dag"][node.key]["deployed_runtime_codehash"] == node.deployed_runtime_codehash

    # The empty-recipient sub-scenario is Glaux-only, and Glaux artifacts are not touched when Glaux is not selected.
    calls.clear()
    report = run_all_fixtures(**common, stacks=["coinbase"], sub_scenarios=[SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT])
    assert calls == []
    assert report["sub_scenarios"] == []
    assert set(report["pins"]) == {"coinbase"}


def test_e8_live_two_chain_comparative_fixtures() -> None:
    """Run all 4 real compiled stacks live across both scenarios, then the single-chain sub-scenarios."""
    upstream_dir = _live_env_path("E8_UPSTREAM_DIR")
    glaux_out_dir = _live_env_path("GLAUX_OUT_DIR")
    if upstream_dir is None and glaux_out_dir is None:
        pytest.skip("Set E8_UPSTREAM_DIR and GLAUX_OUT_DIR to run live E8 two-chain comparative fixtures")
    if upstream_dir is None or glaux_out_dir is None:
        pytest.fail("Both E8_UPSTREAM_DIR and GLAUX_OUT_DIR must be set together for live E8 fixtures")

    anvil_bin = shutil.which("anvil")
    if anvil_bin is None:
        pytest.fail("Live E8 fixtures requested via E8_UPSTREAM_DIR/GLAUX_OUT_DIR, but anvil is not on PATH")

    manifest = load_manifest()
    report = run_all_fixtures(
        cache_dir=upstream_dir,
        glaux_out_dir=glaux_out_dir,
        anvil_bin=anvil_bin,
    )
    assert report["schema"] == REPORT_SCHEMA
    by_key = {(r["scenario"], r["stack"]): r for r in report["results"]}
    assert len(by_key) == 8

    # Glaux runs from its Nick CREATE2 DAG at the manifest addresses; every contract is pinned (none unpinned).
    assert set(report["pins"]) == {"glaux", "sequence", "safe", "coinbase"}
    glaux_pins = report["pins"]["glaux"]
    assert glaux_pins["release"] == manifest.glaux.release == "v0.4.0"
    assert glaux_pins["canonical"] is False
    assert glaux_pins["deployer"] == NICK_ADDRESS
    assert list(glaux_pins["dag"]) == [node.key for node in manifest.glaux.dag]
    for node in manifest.glaux.dag:
        pinned = glaux_pins["dag"][node.key]
        assert pinned["address"] == node.address
        assert pinned["initcode_keccak"] == node.initcode_keccak
        assert pinned["runtime_keccak"] == node.runtime_keccak
        assert pinned["deployed_runtime_codehash"] == node.deployed_runtime_codehash

    for row in report["results"]:
        # Every stack proves the shared pre-sync window with a live eth_call (not only Safe).
        assert any("verified via eth_call" in note for note in row["notes"]), row["stack"]

    for scenario in (SCENARIO_THREE_KEY, SCENARIO_FOUR_KEY):
        g = by_key[(scenario, "glaux")]
        assert g["stack_name"] == f"Glaux ({manifest.glaux.release})"
        assert any("Nick CREATE2" in note and "F -> V -> C -> R -> I -> E" in note for note in g["notes"])
        assert g["chain_b_deploy_and_recovery_txs"] == 1
        assert g["mandatory_offchain_archive_bytes"] == 0
        assert g["chain_a_log_reconstructible"] is True

    # Scenario 1: 3-key sequential retirement (A -> D, B -> E; retire A, B).
    g1 = by_key[(SCENARIO_THREE_KEY, "glaux")]
    assert g1["same_address_both_chains"] is True
    assert g1["chain_b_recovered"] is True
    assert g1["chain_b_recipient_balance_wei"] == SPEND_CHAIN_B_WEI
    assert g1["retired_keys_rejected_on_b"] is True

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

    # Sub-scenario: WebAuthn P-256 on Prague (software verifier) and Osaka (EIP-7951 precompile at 0x100).
    webauthn_rows = [r for r in report["sub_scenarios"] if r["sub_scenario"] == SUB_SCENARIO_WEBAUTHN]
    webauthn = {(r["stack"], r["hardfork"], r["authority_model"].split(" ")[0]): r for r in webauthn_rows}
    expected = {
        (stack, hardfork, f"{quorum}-of-{n}")
        for stack, quorum in WEBAUTHN_STACK_QUORUMS
        for hardfork in SUPPORTED_HARDFORKS
        for n in WEBAUTHN_SIGNER_COUNTS
    }
    assert len(webauthn_rows) == len(expected)
    assert set(webauthn) == expected
    for (stack, hardfork, _), row in webauthn.items():
        assert row["p256_backend"] == (P256_BACKEND_PRECOMPILE if hardfork == "osaka" else P256_BACKEND_SOFTWARE)
        assert all(step["succeeded"] for step in row["steps"]), (stack, hardfork)
        if stack == "glaux":
            assert set(row["metrics"]) == {"birth_and_spend_gas", "spend_gas", "replace_gas"}
        else:
            assert set(row["metrics"]) == {"deploy_gas", "first_spend_gas", "spend_gas"}
        assert all(gas > 0 for gas in row["metrics"].values())
    for stack, quorum in WEBAUTHN_STACK_QUORUMS:
        for n in WEBAUTHN_SIGNER_COUNTS:
            authority = f"{quorum}-of-{n}"
            osaka_spend = webauthn[(stack, "osaka", authority)]["metrics"]["spend_gas"]
            prague_spend = webauthn[(stack, "prague", authority)]["metrics"]["spend_gas"]
            assert osaka_spend < prague_spend, (stack, authority)

    # Sub-scenario: ERC-4337 value transfer to an empty recipient (balance == 0 && code.length == 0).
    empty_rows = [r for r in report["sub_scenarios"] if r["sub_scenario"] == SUB_SCENARIO_ERC4337_EMPTY_RECIPIENT]
    assert len(empty_rows) == 1
    empty = empty_rows[0]
    metrics = empty["metrics"]
    assert (empty["stack"], empty["hardfork"]) == ("glaux", "prague")
    assert metrics["call_overhead"] == CALL_OVERHEAD
    assert metrics["call_overhead_new_account"] == CALL_OVERHEAD_NEW_ACCOUNT == 250_000
    shift = metrics["empty_recipient_shift"]
    assert shift == metrics["empty_recipient_least_tx_gas"] - metrics["funded_recipient_least_tx_gas"]
    assert EMPTY_RECIPIENT_SHIFT_MIN <= shift <= EMPTY_RECIPIENT_SHIFT_MAX
    assert metrics["empty_call_gas_limit"] - metrics["funded_call_gas_limit"] == shift
    assert [(step["label"], step["succeeded"]) for step in empty["steps"]] == [
        ("birth", True),
        ("userop_funded_recipient", True),
        ("userop_empty_recipient_funded_limit", False),
        ("userop_empty_recipient", True),
    ]
    # The new account costs more to create, and the larger callGasLimit leaves more unused gas to penalize.
    assert metrics["empty_userop_actual_gas_used"] > metrics["funded_userop_actual_gas_used"]
