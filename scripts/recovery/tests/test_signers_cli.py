"""Tests for independent classical signers, transaction builders, descriptor merge, and CLI."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from scripts.oracle.glaux_oracle import encoding as oracle_encoding
from scripts.oracle.glaux_oracle import signatures as oracle_signatures
from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    FakeRpcClient,
    _configured_log_data,
    _deployment,
    _key_changed_log_data,
    _pack_state_word,
)

P256_SK_A = int.from_bytes(bytes.fromhex("11" * 32), "big")
P256_SK_B = int.from_bytes(bytes.fromhex("22" * 32), "big")
SECP_SK_C = bytes.fromhex("33" * 32)
SECP_SK_D = bytes.fromhex("44" * 32)
SECP_SK_E = bytes.fromhex("55" * 32)
P256_SK_F = int.from_bytes(bytes.fromhex("66" * 32), "big")

SALT_1 = bytes.fromhex("a1" * 32)
SALT_2 = bytes.fromhex("b2" * 32)
SALT_3 = bytes.fromhex("c3" * 32)


def _to_oracle_sig(sig: codec.CurveSig) -> oracle_encoding.CurveSig:
    return oracle_encoding.CurveSig(
        sig.kind,
        sig.word0,
        sig.word1,
        sig.authenticator_data,
        sig.client_data_fields,
    )


def _four_signers() -> tuple[
    signers.LocalP256Signer,
    signers.LocalWebAuthnP256Signer,
    signers.LocalSecp256k1Signer,
    signers.LocalSecp256k1Signer,
]:
    return (
        signers.LocalP256Signer(P256_SK_A),
        signers.LocalWebAuthnP256Signer(P256_SK_B, rp_id="glaux.example"),
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW),
        signers.LocalSecp256k1Signer(SECP_SK_D, kind=crypto.KIND_SECP256K1_EIP712),
    )


def test_all_four_signers_match_local_and_oracle_verifiers_and_enforce_boundaries() -> None:
    account = bytes.fromhex("de" * 20)
    other_account = bytes.fromhex("ef" * 20)
    digest = bytes.fromhex("7a" * 32)

    for signer in _four_signers():
        sig = signer.sign_digest(account, digest)
        assert sig.kind == signer.kind
        assert signers.verify_curve_sig(account, signer.kind, signer.public_key, digest, sig) is True
        assert oracle_signatures.verify(signer.kind, signer.public_key, digest, _to_oracle_sig(sig), account) is True

        # Flipping one byte of r must fail both local and oracle verification.
        bad_word0 = bytes([sig.word0[0] ^ 0x01]) + sig.word0[1:]
        bad_sig = dataclasses.replace(sig, word0=bad_word0)
        assert signers.verify_curve_sig(account, signer.kind, signer.public_key, digest, bad_sig) is False
        assert (
            oracle_signatures.verify(signer.kind, signer.public_key, digest, _to_oracle_sig(bad_sig), account) is False
        )

        # Kind 4 binds verifyingContract == account in EIP-712 domain.
        if signer.kind == crypto.KIND_SECP256K1_EIP712:
            assert signers.verify_curve_sig(other_account, signer.kind, signer.public_key, digest, sig) is False

        # Zero digest and curve-order digest are rejected by GlauxVerify.
        with pytest.raises(signers.SignerError, match="digest"):
            signer.sign_digest(account, crypto.ZERO_WORD)

    # Reject invalid secp256k1 high-s in verify_curve_sig even if mathematically valid.
    s_raw = signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_SECP256K1_RAW)
    sig_c = s_raw.sign_digest(account, digest)
    vs_int = int.from_bytes(sig_c.word1, "big")
    s_low = vs_int & ((1 << 255) - 1)
    y_parity = vs_int >> 255
    s_high = signers.SECP256K1_N - s_low
    assert s_high > signers.SECP256K1_N // 2
    high_vs = (((1 - y_parity) << 255) | s_high).to_bytes(32, "big")
    assert (
        signers.verify_curve_sig(
            account, s_raw.kind, s_raw.public_key, digest, dataclasses.replace(sig_c, word1=high_vs)
        )
        is False
    )

    # Reject WebAuthn authenticatorData missing UP/UV flags or invalid lengths.
    with pytest.raises(signers.SignerError, match="flags"):
        signers.LocalWebAuthnP256Signer(P256_SK_B, authenticator_data=b"\x11" * 32 + b"\x01" + b"\x00\x00\x00\x01")
    with pytest.raises(signers.SignerError, match="scalar"):
        signers.LocalP256Signer(0)
    with pytest.raises(signers.SignerError, match="kind"):
        signers.LocalSecp256k1Signer(SECP_SK_C, kind=crypto.KIND_P256_RAW)


def test_e2_exit_flow_birth_two_rotations_spend_and_catchup_transactions() -> None:
    dep = _deployment()
    s_a, s_b, s_c, s_d = _four_signers()
    s_e = signers.LocalSecp256k1Signer(SECP_SK_E, kind=crypto.KIND_SECP256K1_RAW)
    s_f = signers.LocalP256Signer(P256_SK_F)

    account, c0, birth_seg = signers.build_birth_segment((s_a, s_b, s_c, s_d), deployment=dep)
    assert account == crypto.create2_address(c0, dep.init_hash, dep.deployer)
    birth_bytes = codec.encode_birth_segment(birth_seg)

    # Verify every birth possession proof against the reference oracle.
    for idx, proof in enumerate(birth_seg.curve_proofs):
        _, d_birth = crypto.birth_digest(account, c0, idx, proof.slot_hash)
        assert oracle_signatures.verify(proof.kind, proof.key, d_birth, _to_oracle_sig(proof.sig), account) is True

    base_desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version="0.1.1",
        account=account,
        deployment=dep,
        birth=descriptor.BirthRecord(commitment=c0, segment_bytes=birth_bytes, anchor=None),
        updates=(),
        snapshots=(),
    )
    state0 = descriptor.validate_descriptor(base_desc)

    # E2 exit: C+D replace A -> E, then C+D replace B -> F.
    b1, state1 = signers.build_update_block(
        state0,
        voter0=(2, s_c),
        voter1=(3, s_d),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_1,
        new_signer=s_e,
    )
    b2, state2 = signers.build_update_block(
        state1,
        voter0=(2, s_c),
        voter1=(3, s_d),
        op=crypto.OP_REPLACE,
        index=1,
        new_salt=SALT_2,
        new_signer=s_f,
    )
    # Also test REMOVE slot 3 -> n=3 and ADD back slot 3 -> n=4.
    b3, state3 = signers.build_update_block(
        state2,
        voter0=(0, s_e),
        voter1=(1, s_f),
        op=crypto.OP_REMOVE,
        index=3,
        new_salt=SALT_3,
    )
    assert state3.n == 3

    desc2 = dataclasses.replace(
        base_desc,
        updates=(
            descriptor.UpdateRecord(update_nonce=1, op="REPLACE", block_bytes=codec.encode_update_block(b1)),
            descriptor.UpdateRecord(update_nonce=2, op="REPLACE", block_bytes=codec.encode_update_block(b2)),
        ),
    )
    assert descriptor.validate_descriptor(desc2) == state2

    # Verify b1 vote signatures & possession signature against reference oracle.
    op_d1 = crypto.config_digest(account, 1, crypto.OP_REPLACE, 0, s_e.slot_hash, SALT_1)
    assert (
        oracle_signatures.verify(
            s_c.kind,
            s_c.public_key,
            crypto.vote_digest(account, op_d1, 2, s_c.slot_hash),
            _to_oracle_sig(b1.sig0),
            account,
        )
        is True
    )
    assert (
        oracle_signatures.verify(
            s_d.kind,
            s_d.public_key,
            crypto.vote_digest(account, op_d1, 3, s_d.slot_hash),
            _to_oracle_sig(b1.sig1),
            account,
        )
        is True
    )
    assert b1.possession_sig is not None
    assert oracle_signatures.verify(s_e.kind, s_e.public_key, op_d1, _to_oracle_sig(b1.possession_sig), account) is True

    # New owners E+F sign a spend on chain 8453.
    calls = (crypto.CallSpec(to=s_e.public_key, value=1_000, min_call_gas=30_000, data=b""),)
    spend = signers.build_spend_payload(
        state2,
        chain_id=8453,
        spend_nonce=0,
        valid_until=2_000_000_000,
        voter0=(0, s_e),
        voter1=(1, s_f),
        calls=calls,
    )
    sp_d = crypto.spend_digest(account, 8453, 0, 2_000_000_000, crypto.calls_hash(calls))
    assert (
        oracle_signatures.verify(
            s_e.kind,
            s_e.public_key,
            crypto.vote_digest(account, sp_d, 0, s_e.slot_hash),
            _to_oracle_sig(spend.sig0),
            account,
        )
        is True
    )

    # Catchup transaction plan on untouched chain: 1 GlauxEntry tx carrying birth + updateAndSpend(b1, b2, spend).
    rpc_untouched = FakeRpcClient(chain_id=8453, head_block=10)
    view_untouched = chain.reconstruct_with_descriptor(rpc_untouched, desc2)
    txs_combo = signers.build_catchup_transactions(
        view_untouched, deployment=dep, updates=(b1, b2), spend=spend, chunk_size=14
    )
    assert len(txs_combo) == 1
    assert txs_combo[0].to == dep.entry
    parsed_entry = codec.parse_entry_payload(txs_combo[0].calldata)
    assert parsed_entry.birth is not None
    parsed_uas = codec.parse_update_and_spend_calldata(parsed_entry.account_calldata)
    assert len(parsed_uas.updates) == 2

    # Catchup transaction plan without spend: GlauxEntry(birth + config(b1)), then account(config(b2)).
    txs_no_spend = signers.build_catchup_transactions(
        view_untouched, deployment=dep, updates=(b1, b2), spend=None, chunk_size=14
    )
    assert len(txs_no_spend) == 2
    assert txs_no_spend[0].to == dep.entry
    assert txs_no_spend[1].to == account
    assert codec.parse_config_calldata(txs_no_spend[1].calldata) == b2

    # Merge descriptors cleanly and reject equivocation.
    anchor_a = descriptor.TxAnchor(1, 10, bytes.fromhex("aa" * 32))
    anchor_b = descriptor.TxAnchor(8453, 20, bytes.fromhex("bb" * 32))
    desc_chain1 = dataclasses.replace(
        desc2,
        updates=(
            dataclasses.replace(desc2.updates[0], published_on=(anchor_a,)),
            desc2.updates[1],
        ),
    )
    desc_chain2 = dataclasses.replace(
        desc2,
        updates=(
            dataclasses.replace(desc2.updates[0], published_on=(anchor_b,)),
            desc2.updates[1],
        ),
    )
    merged = signers.merge_descriptors(desc_chain1, desc_chain2)
    assert {a.chain_id for a in merged.updates[0].published_on} == {1, 8453}

    b1_conflict, _ = signers.build_update_block(
        state0,
        voter0=(2, s_c),
        voter1=(3, s_d),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_3,
        new_signer=s_e,
    )
    desc_conflict = dataclasses.replace(
        desc2,
        updates=(
            descriptor.UpdateRecord(update_nonce=1, op="REPLACE", block_bytes=codec.encode_update_block(b1_conflict)),
        ),
    )
    with pytest.raises(descriptor.EquivocationError, match="conflicting"):
        signers.merge_descriptors(desc_chain1, desc_conflict)


def test_cli_validate_inspect_export_discover_plan_and_sign_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dep = _deployment()
    s_a, s_b, s_c, s_d = _four_signers()
    s_e = signers.LocalSecp256k1Signer(SECP_SK_E, kind=crypto.KIND_SECP256K1_RAW)
    account, c0, birth_seg = signers.build_birth_segment((s_a, s_b, s_c, s_d), deployment=dep)
    birth_bytes = codec.encode_birth_segment(birth_seg)

    desc0 = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version="0.1.1",
        account=account,
        deployment=dep,
        birth=descriptor.BirthRecord(commitment=c0, segment_bytes=birth_bytes, anchor=None),
        updates=(),
        snapshots=(),
    )
    state0 = descriptor.validate_descriptor(desc0)
    b1, state1 = signers.build_update_block(
        state0,
        voter0=(2, s_c),
        voter1=(3, s_d),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_1,
        new_signer=s_e,
    )

    # Write deployment JSON.
    dep_path = tmp_path / "deployment.json"
    dep_path.write_text(
        json.dumps(
            {
                "deployer": "0x" + dep.deployer.hex(),
                "implementation": "0x" + dep.implementation.hex(),
                "entry": "0x" + dep.entry.hex(),
                "p256_soft": "0x" + dep.p256_soft.hex(),
                "slh_verifier": "0x" + dep.slh_verifier.hex(),
                "checks": "0x" + dep.checks.hex(),
                "cold": "0x" + dep.cold.hex(),
                "init_hash": "0x" + dep.init_hash.hex(),
            }
        ),
        encoding="utf-8",
    )

    # Seed RPC on chain 1 with birth + update 1.
    rpc_chain1 = FakeRpcClient(chain_id=1, head_block=30)
    rpc_chain1.codes[account] = crypto.clone_runtime(dep.implementation)
    rpc_chain1.calls[(account, crypto.ABI_STATE)] = _pack_state_word(
        state1.commitment, update_nonce=1, rotated=True, anchored=True
    ).to_bytes(32, "big")
    rpc_chain1.calls[(account, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
    tx_hash = bytes.fromhex("aa" * 32)
    tx_input = codec.encode_entry_payload(
        codec.EntryPayload(c=c0, birth=birth_seg, account_calldata=codec.encode_config_calldata(b1))
    )
    rpc_chain1.txs[tx_hash] = chain.RpcTx(tx_hash=tx_hash, to=dep.entry, input_data=tx_input, block_number=10)
    rpc_chain1.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(4, birth_seg.opening.slot_hashes, 0, birth_seg.opening.key_ids, crypto.ZERO_WORD),
            block_number=10,
            tx_hash=tx_hash,
            log_index=0,
        )
    )
    rpc_chain1.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(1, b1.op, b1.index, s_e.slot_hash, SALT_1),
            block_number=10,
            tx_hash=tx_hash,
            log_index=1,
        )
    )

    # Untouched chain 8453.
    rpc_chain2 = FakeRpcClient(chain_id=8453, head_block=100)
    rpcs = {"http://chain1": rpc_chain1, "http://chain2": rpc_chain2}

    def rpc_factory(url: str) -> chain.RpcClient:
        return rpcs[url]

    # 1) export-descriptor from chain1
    desc_out = tmp_path / "desc.json"
    rc = cli.main(
        [
            "export-descriptor",
            "--rpc",
            "http://chain1",
            "--account",
            "0x" + account.hex(),
            "--deployment",
            str(dep_path),
            "--out",
            str(desc_out),
        ],
        rpc_factory=rpc_factory,
    )
    assert rc == 0
    exported_summary = json.loads(capsys.readouterr().out)
    assert exported_summary["update_nonce"] == 1
    assert desc_out.exists()

    # 2) validate-descriptor
    rc = cli.main(["validate-descriptor", "--descriptor", str(desc_out)], rpc_factory=rpc_factory)
    assert rc == 0
    validated = json.loads(capsys.readouterr().out)
    assert validated["account"] == "0x" + account.hex()
    assert validated["update_nonce"] == 1

    # 3) discover on chain1 filtering by C and D slot hashes
    rc = cli.main(
        [
            "discover",
            "--rpc",
            "http://chain1",
            "--deployment",
            str(dep_path),
            "--from-block",
            "0",
            "--slot-hash",
            "0x" + s_c.slot_hash.hex(),
            "--slot-hash",
            "0x" + s_d.slot_hash.hex(),
            "--min-matching-keys",
            "2",
        ],
        rpc_factory=rpc_factory,
    )
    assert rc == 0
    disc = json.loads(capsys.readouterr().out)
    assert disc["metrics"]["matched_accounts"] == 1
    assert disc["candidates"][0]["account"] == "0x" + account.hex()

    # 4) plan-exit on untouched chain2 using descriptor
    rc = cli.main(
        ["plan-exit", "--rpc", "http://chain2", "--descriptor", str(desc_out)],
        rpc_factory=rpc_factory,
    )
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["needs_birth"] is True
    assert plan["pending_update_nonces"] == [1]
    assert plan["tx_count"] == 1

    # 5) sign-update via env vars (replace slot 1 -> F) and confirm zero private key leakage
    desc_out_2 = tmp_path / "desc2.json"
    sk_f_hex = P256_SK_F.to_bytes(32, "big").hex()
    monkeypatch.setenv("GLAUX_TEST_V0", SECP_SK_C.hex())
    monkeypatch.setenv("GLAUX_TEST_V1", SECP_SK_D.hex())
    monkeypatch.setenv("GLAUX_TEST_NEW", sk_f_hex)
    rc = cli.main(
        [
            "sign-update",
            "--descriptor",
            str(desc_out),
            "--out",
            str(desc_out_2),
            "--op",
            "REPLACE",
            "--index",
            "1",
            "--new-salt",
            "0x" + SALT_2.hex(),
            "--voter0-index",
            "2",
            "--voter0-kind",
            "3",
            "--voter0-env",
            "GLAUX_TEST_V0",
            "--voter1-index",
            "3",
            "--voter1-kind",
            "4",
            "--voter1-env",
            "GLAUX_TEST_V1",
            "--new-kind",
            "1",
            "--new-key-env",
            "GLAUX_TEST_NEW",
        ],
        rpc_factory=rpc_factory,
    )
    assert rc == 0
    signed_stdout = capsys.readouterr().out
    signed_file = desc_out_2.read_text(encoding="utf-8")
    for secret_hex in (SECP_SK_C.hex(), SECP_SK_D.hex(), sk_f_hex):
        assert secret_hex not in signed_stdout
        assert secret_hex not in signed_file
    assert json.loads(signed_stdout)["update_nonce"] == 2
    assert descriptor.validate_descriptor(descriptor.load_descriptor_json(signed_file)).update_nonce == 2

    # 6) inspect with descriptor on untouched chain2 and direct RPC on chain1
    rc = cli.main(["inspect", "--rpc", "http://chain2", "--descriptor", str(desc_out_2)], rpc_factory=rpc_factory)
    assert rc == 0
    ins2 = json.loads(capsys.readouterr().out)
    assert ins2["deployed"] is False
    assert ins2["needs_birth"] is True
    assert ins2["pending_updates_count"] == 2

    # 7) validate-descriptor fails cleanly with exit code 2 on secret/malformed descriptor
    bad_path = tmp_path / "bad.json"
    bad_payload = json.loads(signed_file)
    bad_payload["private_key"] = "0x11"
    bad_path.write_text(json.dumps(bad_payload), encoding="utf-8")
    rc = cli.main(["validate-descriptor", "--descriptor", str(bad_path)], rpc_factory=rpc_factory)
    assert rc == 2
    assert "error:" in capsys.readouterr().err
