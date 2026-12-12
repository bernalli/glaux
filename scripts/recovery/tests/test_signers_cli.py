"""Tests for independent classical signers, transaction builders, descriptor merge, and CLI."""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from typing import Any

import eth_abi
import pytest

from scripts.oracle.glaux_oracle import encoding as oracle_encoding
from scripts.oracle.glaux_oracle import signatures as oracle_signatures
from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    BLOCK_HASH_HEAD,
    HASH_A,
    HASH_C,
    HASH_E,
    FakeRpcClient,
    _build_three_step_account,
    _configured_log_data,
    _deployment,
    _discover_log,
    _fake_block_hash,
    _key_changed_log_data,
    _pack_state_word,
    _seed_bare_clone,
    _seed_certified_rpc,
    _seeded_three_step_rpc,
    _signed_certified_history,
)

P256_SK_A = int.from_bytes(bytes.fromhex("11" * 32), "big")
P256_SK_B = int.from_bytes(bytes.fromhex("22" * 32), "big")
SECP_SK_C = bytes.fromhex("33" * 32)
SECP_SK_D = bytes.fromhex("44" * 32)
SECP_SK_E = bytes.fromhex("55" * 32)
P256_SK_F = int.from_bytes(bytes.fromhex("66" * 32), "big")
SECP_SK_G = bytes.fromhex("77" * 32)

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


def _signed_word(kind: int, wrapped_digest: bytes, struct_hash: bytes) -> bytes:
    """Return what a key of `kind` signs: the EIP-712 struct hash for kind 4, the EIP-191 digest for kinds 1–3."""
    return struct_hash if kind == crypto.KIND_SECP256K1_EIP712 else wrapped_digest


def _assert_signed(
    account: bytes,
    signer: signers.CurveSigner,
    wrapped_digest: bytes,
    struct_hash: bytes,
    sig: codec.CurveSig,
) -> None:
    """Check `sig` with the local verifier and the reference oracle over exactly what `signer.kind` signs."""
    key = signer.public_key
    signed = _signed_word(signer.kind, wrapped_digest, struct_hash)
    assert signers.verify_curve_sig(account, signer.kind, key, signed, sig) is True
    assert oracle_signatures.verify(signer.kind, key, signed, _to_oracle_sig(sig), account) is True
    if signer.kind != crypto.KIND_SECP256K1_EIP712:
        return
    # A kind 4 signature is a secp256k1 signature over the typed digest of the readable struct ...
    raw_kind = crypto.KIND_SECP256K1_RAW
    as_raw = dataclasses.replace(sig, kind=raw_kind)
    typed = crypto.eip712_typed_digest(account, struct_hash)
    assert signers.verify_curve_sig(account, raw_kind, key, typed, as_raw) is True
    # ... and never one over the EIP-191 digest, whether taken bare or as a struct hash.
    assert signers.verify_curve_sig(account, raw_kind, key, wrapped_digest, as_raw) is False
    assert signers.verify_curve_sig(account, signer.kind, key, wrapped_digest, sig) is False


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

        # Kind 4 takes an EIP-712 struct hash and signs its typed digest, whose domain binds
        # verifyingContract == account.
        if signer.kind == crypto.KIND_SECP256K1_EIP712:
            raw_kind = crypto.KIND_SECP256K1_RAW
            as_raw = dataclasses.replace(sig, kind=raw_kind)
            typed = crypto.eip712_typed_digest(account, digest)
            assert signers.verify_curve_sig(account, raw_kind, signer.public_key, typed, as_raw) is True
            assert signers.verify_curve_sig(account, raw_kind, signer.public_key, digest, as_raw) is False
            assert signers.verify_curve_sig(other_account, signer.kind, signer.public_key, digest, sig) is False

        # GlauxVerify rejects a zero or curve-order ECDSA message digest. For the raw kinds that message is the
        # supplied digest itself; for the rehashed kinds it is the WebAuthn message hash (kind 2) or the EIP-712 typed
        # digest (kind 4), so a zero or curve-order word before the rehash is an ordinary signable input.
        p256_order = signers.P256_N.to_bytes(32, "big")
        secp256k1_order = signers.SECP256K1_N.to_bytes(32, "big")
        if signer.kind in (crypto.KIND_P256_RAW, crypto.KIND_SECP256K1_RAW):
            own_order = p256_order if signer.kind == crypto.KIND_P256_RAW else secp256k1_order
            for word in (crypto.ZERO_WORD, own_order):
                with pytest.raises(signers.SignerError, match="digest"):
                    signer.sign_digest(account, word)
        else:
            assert signer.kind in (crypto.KIND_P256_WEBAUTHN, crypto.KIND_SECP256K1_EIP712)
            for word in (crypto.ZERO_WORD, p256_order, secp256k1_order):
                word_sig = signer.sign_digest(account, word)
                assert word_sig.kind == signer.kind
                assert signers.verify_curve_sig(account, signer.kind, signer.public_key, word, word_sig) is True
                assert (
                    oracle_signatures.verify(signer.kind, signer.public_key, word, _to_oracle_sig(word_sig), account)
                    is True
                )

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

    # Verify every birth possession proof against the reference oracle (kind 4 signs the readable struct hash).
    for idx, proof in enumerate(birth_seg.curve_proofs):
        birth_struct, d_birth = crypto.birth_digest(account, c0, idx, proof.slot_hash)
        d_signed = _signed_word(proof.kind, d_birth, birth_struct)
        assert oracle_signatures.verify(proof.kind, proof.key, d_signed, _to_oracle_sig(proof.sig), account) is True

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
    # Voter C (kind 3) signs the EIP-191 vote digest; voter D (kind 4) signs the readable `GlauxConfigVote` struct.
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
            crypto.config_vote_struct_hash(1, crypto.OP_REPLACE, 0, s_e.slot_hash, SALT_1, 3, s_d.slot_hash),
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


def test_kind4_signs_readable_typed_structs_for_birth_config_and_spend() -> None:
    dep = _deployment()
    s_a, s_b, s_c, s_d = _four_signers()
    s_g = signers.LocalSecp256k1Signer(SECP_SK_G, kind=crypto.KIND_SECP256K1_EIP712)
    birth_signers: tuple[signers.CurveSigner, ...] = (s_a, s_b, s_c, s_d)

    # Birth seats: kinds 1–3 sign the EIP-191 digest, the kind 4 seat signs the `GlauxBirth` struct as typed data.
    account, c0, birth_seg = signers.build_birth_segment(birth_signers, deployment=dep)
    for idx, (signer, proof) in enumerate(zip(birth_signers, birth_seg.curve_proofs, strict=True)):
        birth_struct, d_birth = crypto.birth_digest(account, c0, idx, signer.slot_hash)
        assert birth_struct == crypto.birth_struct_hash(c0, idx, signer.slot_hash)
        _assert_signed(account, signer, d_birth, birth_struct, proof.sig)

    state0 = descriptor.validate_descriptor(
        descriptor.RecoveryDescriptor(
            schema=descriptor.DESCRIPTOR_SCHEMA,
            protocol_version="0.1.1",
            account=account,
            deployment=dep,
            birth=descriptor.BirthRecord(
                commitment=c0, segment_bytes=codec.encode_birth_segment(birth_seg), anchor=None
            ),
            updates=(),
            snapshots=(),
        )
    )

    def check_config_block(
        block: codec.UpdateBlock,
        nonce: int,
        subject: bytes,
        voters: tuple[tuple[int, signers.CurveSigner], tuple[int, signers.CurveSigner]],
        candidate: signers.CurveSigner | None,
    ) -> None:
        op, index, salt = block.op, block.index, block.new_salt
        op_digest = crypto.config_digest(account, nonce, op, index, subject, salt)
        for (voter_index, voter), sig in zip(voters, (block.sig0, block.sig1), strict=True):
            voter_slot = voter.slot_hash
            _assert_signed(
                account,
                voter,
                crypto.vote_digest(account, op_digest, voter_index, voter_slot),
                crypto.config_vote_struct_hash(nonce, op, index, subject, salt, voter_index, voter_slot),
                sig,
            )
        if candidate is None:
            assert block.possession_sig is None
            return
        assert block.possession_sig is not None
        config_struct = crypto.config_struct_hash(nonce, op, index, subject, salt)
        _assert_signed(account, candidate, op_digest, config_struct, block.possession_sig)
        # A candidate possession proof is never a vote of the seat it enters.
        as_vote = _signed_word(
            candidate.kind,
            crypto.vote_digest(account, op_digest, index, candidate.slot_hash),
            crypto.config_vote_struct_hash(nonce, op, index, subject, salt, index, candidate.slot_hash),
        )
        assert (
            signers.verify_curve_sig(account, candidate.kind, candidate.public_key, as_vote, block.possession_sig)
            is False
        )

    # REPLACE slot 0 -> G: kind 3 voter C, kind 4 voter D, kind 4 candidate G.
    b1, state1 = signers.build_update_block(
        state0,
        voter0=(2, s_c),
        voter1=(3, s_d),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_1,
        new_signer=s_g,
    )
    check_config_block(b1, 1, s_g.slot_hash, ((2, s_c), (3, s_d)), s_g)

    # REMOVE slot 3: kind 4 voter G, WebAuthn voter B, zero subject and no candidate.
    b2, state2 = signers.build_update_block(
        state1,
        voter0=(0, s_g),
        voter1=(1, s_b),
        op=crypto.OP_REMOVE,
        index=3,
        new_salt=SALT_2,
    )
    check_config_block(b2, 2, crypto.ZERO_WORD, ((0, s_g), (1, s_b)), None)

    # ADD slot 3 -> D: kind 4 voter G, kind 3 voter C, kind 4 candidate D.
    b3, state3 = signers.build_update_block(
        state2,
        voter0=(0, s_g),
        voter1=(2, s_c),
        op=crypto.OP_ADD,
        index=3,
        new_salt=SALT_3,
        new_signer=s_d,
    )
    check_config_block(b3, 3, s_d.slot_hash, ((0, s_g), (2, s_c)), s_d)
    assert (state3.n, state3.update_nonce) == (4, 3)

    # A config vote is bound to the update nonce, the operation and the voter seat.
    g_key = s_g.public_key
    for other_struct in (
        crypto.config_vote_struct_hash(4, crypto.OP_ADD, 3, s_d.slot_hash, SALT_3, 0, s_g.slot_hash),
        crypto.config_vote_struct_hash(3, crypto.OP_REPLACE, 3, s_d.slot_hash, SALT_3, 0, s_g.slot_hash),
        crypto.config_vote_struct_hash(3, crypto.OP_ADD, 3, s_d.slot_hash, SALT_3, 1, s_g.slot_hash),
        crypto.config_struct_hash(3, crypto.OP_ADD, 3, s_d.slot_hash, SALT_3),
    ):
        assert signers.verify_curve_sig(account, s_g.kind, g_key, other_struct, b3.sig0) is False

    # Spend voted by two kind 4 keys: each signs the readable `GlauxSpendVote` struct of its own seat.
    calls = (crypto.CallSpec(to=s_c.public_key, value=1_000, min_call_gas=30_000, data=b"\x01\x02"),)
    valid_until = 2_000_000_000
    spend = signers.build_spend_payload(
        state3,
        chain_id=8453,
        spend_nonce=0,
        valid_until=valid_until,
        voter0=(0, s_g),
        voter1=(3, s_d),
        calls=calls,
    )
    calls_digest = crypto.calls_hash(calls)
    sp_d = crypto.spend_digest(account, 8453, 0, valid_until, calls_digest)
    for (voter_index, voter), sig in zip(((0, s_g), (3, s_d)), (spend.sig0, spend.sig1), strict=True):
        _assert_signed(
            account,
            voter,
            crypto.vote_digest(account, sp_d, voter_index, voter.slot_hash),
            crypto.spend_vote_struct_hash(8453, 0, valid_until, calls_digest, voter_index, voter.slot_hash),
            sig,
        )
    for other_struct in (
        crypto.spend_vote_struct_hash(1, 0, valid_until, calls_digest, 0, s_g.slot_hash),
        crypto.spend_vote_struct_hash(8453, 1, valid_until, calls_digest, 0, s_g.slot_hash),
        crypto.spend_vote_struct_hash(8453, 0, valid_until + 1, calls_digest, 0, s_g.slot_hash),
        crypto.spend_vote_struct_hash(8453, 0, valid_until, crypto.calls_hash(()), 0, s_g.slot_hash),
        crypto.spend_vote_struct_hash(8453, 0, valid_until, calls_digest, 3, s_d.slot_hash),
    ):
        assert signers.verify_curve_sig(account, s_g.kind, g_key, other_struct, spend.sig0) is False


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
    # One Discover log per birth seat, then one for the key installed by the REPLACE.
    for log_index, seat in enumerate((*birth_seg.opening.slot_hashes, s_e.slot_hash), start=2):
        rpc_chain1.logs.append(_discover_log(account, 10, log_index, (crypto.TOPIC_DISCOVER, seat), tx_hash=tx_hash))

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
    # Without --protocol-version the descriptor carries the current protocol version.
    assert descriptor.load_descriptor_json(desc_out.read_text(encoding="utf-8")).protocol_version == "0.6.0"

    # 2) validate-descriptor
    rc = cli.main(["validate-descriptor", "--descriptor", str(desc_out)], rpc_factory=rpc_factory)
    assert rc == 0
    validated = json.loads(capsys.readouterr().out)
    assert validated["account"] == "0x" + account.hex()
    assert validated["update_nonce"] == 1

    # 3) discover on chain1 by the C and D slot hashes: authenticated Discover lookups, one per slot hash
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
    assert disc["metrics"]["to_block"] == 30
    assert [cand["account"] for cand in disc["candidates"]] == ["0x" + account.hex()]
    assert disc["candidates"][0]["matching_slot_hashes"] == ["0x" + s_c.slot_hash.hex(), "0x" + s_d.slot_hash.hex()]
    assert [query["metrics"]["matched_accounts"] for query in disc["queries"]] == [1, 1]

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

    # The kind 3 voter signed the EIP-191 vote digest; the kind 4 voter signed the readable `GlauxConfigVote` struct.
    signed_record = descriptor.load_descriptor_json(signed_file).updates[-1]
    assert signed_record.update_nonce == 2
    signed_block, _ = codec.parse_update_block(signed_record.block_bytes, 0)
    f_slot = signers.LocalP256Signer(P256_SK_F).slot_hash
    op_d2 = crypto.config_digest(account, 2, crypto.OP_REPLACE, 1, f_slot, SALT_2)
    vote_c = crypto.vote_digest(account, op_d2, 2, s_c.slot_hash)
    vote_d = crypto.config_vote_struct_hash(2, crypto.OP_REPLACE, 1, f_slot, SALT_2, 3, s_d.slot_hash)
    assert signers.verify_curve_sig(account, s_c.kind, s_c.public_key, vote_c, signed_block.sig0) is True
    assert signers.verify_curve_sig(account, s_d.kind, s_d.public_key, vote_d, signed_block.sig1) is True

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


CERT_KEY_IDS = (
    crypto.key_id(bytes.fromhex("aa" * 32)),
    crypto.key_id(bytes.fromhex("bb" * 32)),
    crypto.ZERO_WORD,
    crypto.ZERO_WORD,
)
CERT_ROOT = crypto.pq_root(1, CERT_KEY_IDS)


def _pq_changed_log(account: bytes, block_number: int) -> chain.RpcLog:
    return chain.RpcLog(
        address=account,
        topics=(crypto.TOPIC_PQ_CHANGED,),
        data=eth_abi.encode(["uint32", "bytes32[4]"], [1, list(CERT_KEY_IDS)]),
        block_number=block_number,
        tx_hash=bytes.fromhex("ef" * 32),
        log_index=0,
    )


def _three_step_descriptor(fx: dict[str, object]) -> descriptor.RecoveryDescriptor:
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]
    opening0: codec.HashOpening = fx["opening0"]  # type: ignore[assignment]
    return descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version="0.1.1",
        account=fx["account"],  # type: ignore[arg-type]
        deployment=fx["deployment"],  # type: ignore[arg-type]
        birth=descriptor.BirthRecord(commitment=opening0.c, segment_bytes=fx["birth_bytes"]),  # type: ignore[arg-type]
        updates=tuple(
            descriptor.UpdateRecord(
                update_nonce=idx,
                op=crypto.OP_NAMES[block.op],
                block_bytes=codec.encode_update_block(block),
            )
            for idx, block in enumerate(blocks, start=1)
        ),
        snapshots=(),
    )


def _state_bytes(commitment: bytes, *, update_nonce: int, mode_pq: bool = False) -> bytes:
    word = _pack_state_word(commitment, spend_nonce=1, update_nonce=update_nonce, mode_pq=mode_pq, rotated=True)
    return word.to_bytes(32, "big")


def test_export_descriptor_after_certificate_snapshots_the_live_pq_epoch() -> None:
    # The certified account, born with a reserve of two keys, ran one standalone certificate signed by both.
    account, _, change, _, (_, certified, _) = _signed_certified_history()
    dep = _deployment()

    # MODE_PQ clear: a standalone certificate moves root and epoch and re-commits the same slots and salt.
    rpc = FakeRpcClient(head_block=45)
    _seed_certified_rpc(rpc, with_replace=False)
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.pq_epoch == 2

    exported = signers.export_descriptor_from_view(view, deployment=dep)
    # The default protocol version is the current one; an explicit version is kept as given.
    assert exported.protocol_version == "0.6.0"
    explicit = signers.export_descriptor_from_view(view, deployment=dep, protocol_version="0.3.0")
    assert descriptor.load_descriptor_json(descriptor.dump_descriptor_json(explicit)).protocol_version == "0.3.0"
    (snap,) = exported.snapshots
    assert (snap.update_nonce, snap.pq_epoch, snap.pq_root, snap.mode_pq) == (0, 2, certified.pq_root, False)
    assert snap.commitment == certified.commitment
    assert (snap.block_number, snap.block_hash) == (45, BLOCK_HASH_HEAD)
    reloaded = descriptor.load_descriptor_json(descriptor.dump_descriptor_json(exported))
    assert descriptor.validate_descriptor(reloaded) == certified

    # A view pinned below the head exports a snapshot of that block, never of the head.
    pinned_view = chain.reconstruct_chain_state(rpc, account, dep, to_block=42)
    (pinned_snap,) = signers.export_descriptor_from_view(pinned_view, deployment=dep).snapshots
    assert (pinned_snap.block_number, pinned_snap.block_hash) == (42, _fake_block_hash(42))
    assert (pinned_snap.update_nonce, pinned_snap.pq_epoch) == (0, 2)

    # The view lists the PqChanged as a reserve change with its signed certificate: the export carries it and the
    # replay, signatures verified, reaches the live root.
    (cert_change,) = view.pq_changes
    assert cert_change == change
    assert cert_change.certificate
    assert exported.pq_changes == reloaded.pq_changes == (cert_change,)

    # A moved root that neither a recorded change nor a verified live epoch explains must fail closed instead of
    # writing a contradictory snapshot.
    with pytest.raises(signers.SignerError, match="pq_epoch"):
        signers.export_descriptor_from_view(dataclasses.replace(view, pq_epoch=None, pq_changes=()), deployment=dep)
    with pytest.raises(signers.SignerError, match="uninitialized"):
        signers.export_descriptor_from_view(dataclasses.replace(view, needs_birth=True), deployment=dep)

    # MODE_PQ set: the curve commitment is no longer maintained. The export is refused by default, since module
    # code governs the account; on request the snapshot still carries the live epoch.
    rpc_pq = FakeRpcClient(head_block=45)
    _seed_certified_rpc(rpc_pq, with_replace=False, mode_pq=True)
    view_pq = chain.reconstruct_chain_state(rpc_pq, account, dep)
    with pytest.raises(signers.SignerError, match="MODE_PQ"):
        signers.export_descriptor_from_view(view_pq, deployment=dep)
    exported_pq = signers.export_descriptor_from_view(view_pq, deployment=dep, allow_mode_pq=True)
    assert (exported_pq.snapshots[0].pq_epoch, exported_pq.snapshots[0].mode_pq) == (2, True)


def test_catchup_plan_fails_closed_when_first_operation_cannot_open_target_state() -> None:
    fx = _build_three_step_account()
    account: bytes = fx["account"]  # type: ignore[assignment]
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    _, hashes1, _, salt1, c1 = fx["states"][1]  # type: ignore[index]
    desc = _three_step_descriptor(fx)

    def lagging_rpc(state: bytes, pq_root: bytes) -> FakeRpcClient:
        rpc = FakeRpcClient(chain_id=42161, head_block=80)
        rpc.codes[account] = crypto.clone_runtime(dep.implementation)
        rpc.calls[(account, crypto.ABI_STATE)] = state
        rpc.calls[(account, crypto.ABI_PQ_ROOT)] = pq_root
        return rpc

    # Lagging copy at update_nonce=1: blocks 2 and 3 open its live state in order.
    view = chain.reconstruct_with_descriptor(lagging_rpc(_state_bytes(c1, update_nonce=1), crypto.ZERO_WORD), desc)
    pending = tuple(codec.parse_update_block(u.block_bytes, 0)[0] for u in view.pending_updates)
    txs = signers.build_catchup_transactions(view, deployment=dep, updates=pending)
    assert [tx.to for tx in txs] == [account, account]

    # Skipping block 2 cannot open the live commitment.
    with pytest.raises(signers.SignerError, match="live commitment"):
        signers.build_catchup_transactions(view, deployment=dep, updates=pending[1:])

    # A certificate on this copy moved the root: the stored openings are stale and would revert on delivery.
    recommitted = crypto.config_commitment(4, hashes1, crypto.x_hash(CERT_ROOT, salt1))
    rpc_cert = lagging_rpc(_state_bytes(recommitted, update_nonce=1), CERT_ROOT)
    rpc_cert.logs.append(_pq_changed_log(account, 70))
    view_cert = chain.reconstruct_with_descriptor(rpc_cert, desc)
    assert view_cert.pq_epoch == 1
    with pytest.raises(signers.SignerError, match="stale pqRoot"):
        signers.build_catchup_transactions(view_cert, deployment=dep, updates=pending)

    # MODE_PQ forbids every classical update and spend on this copy.
    view_pq = chain.reconstruct_with_descriptor(
        lagging_rpc(_state_bytes(c1, update_nonce=1, mode_pq=True), crypto.ZERO_WORD),
        desc,
    )
    with pytest.raises(signers.SignerError, match="forbids"):
        signers.build_catchup_transactions(view_pq, deployment=dep, updates=pending)

    # Untouched copy: the first delivered block must open the birth configuration.
    view_new = chain.reconstruct_with_descriptor(FakeRpcClient(chain_id=8453, head_block=10), desc)
    all_blocks = tuple(codec.parse_update_block(u.block_bytes, 0)[0] for u in view_new.pending_updates)
    assert len(signers.build_catchup_transactions(view_new, deployment=dep, updates=all_blocks)) == 3
    with pytest.raises(signers.SignerError, match="birth configuration"):
        signers.build_catchup_transactions(view_new, deployment=dep, updates=all_blocks[1:])


def test_merge_rejects_conflicting_birth_anchor_and_snapshot_regression() -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)

    def with_anchor(anchor: descriptor.TxAnchor) -> descriptor.RecoveryDescriptor:
        return dataclasses.replace(desc, birth=dataclasses.replace(desc.birth, anchor=anchor))

    on_chain1 = with_anchor(descriptor.TxAnchor(1, 10, bytes.fromhex("aa" * 32)))
    with pytest.raises(descriptor.DescriptorError, match="birth anchors"):
        signers.merge_descriptors(on_chain1, with_anchor(descriptor.TxAnchor(1, 11, bytes.fromhex("ab" * 32))))
    other_chain = with_anchor(descriptor.TxAnchor(8453, 5, bytes.fromhex("ac" * 32)))
    assert signers.merge_descriptors(on_chain1, other_chain).birth.anchor == on_chain1.birth.anchor
    assert signers.merge_descriptors(desc, other_chain).birth.anchor == other_chain.birth.anchor

    snap3 = descriptor.NetworkSnapshot(
        chain_id=1,
        block_number=45,
        block_hash=bytes.fromhex("99" * 32),
        update_nonce=3,
        pq_epoch=0,
        commitment=fx["states"][3][4],  # type: ignore[index]
        pq_root=crypto.ZERO_WORD,
        mode_pq=False,
    )
    snap2 = dataclasses.replace(snap3, update_nonce=2, commitment=fx["states"][2][4])  # type: ignore[index]

    # A later block cannot show a lower update_nonce on the same copy.
    later_snap2 = dataclasses.replace(snap2, block_number=60)
    with pytest.raises(descriptor.DescriptorError, match="regression"):
        signers.merge_descriptors(
            dataclasses.replace(desc, snapshots=(snap3,)),
            dataclasses.replace(desc, snapshots=(later_snap2,)),
        )

    # Forward progression preserves both pinned blocks regardless of argument order.
    earlier_snap2 = dataclasses.replace(snap2, block_number=30)
    for base_snap, incoming_snap in ((snap3, earlier_snap2), (earlier_snap2, snap3)):
        merged = signers.merge_descriptors(
            dataclasses.replace(desc, snapshots=(base_snap,)),
            dataclasses.replace(desc, snapshots=(incoming_snap,)),
        )
        assert merged.snapshots == (earlier_snap2, snap3)


def _deployment_json(dep: descriptor.DeploymentRef, *extra: tuple[str, object]) -> str:
    items: list[tuple[str, object]] = [(name, "0x" + getattr(dep, name).hex()) for name in cli._DEPLOYMENT_FIELDS]
    items.extend(extra)
    return "{" + ", ".join(f"{json.dumps(key)}: {json.dumps(value)}" for key, value in items) + "}"


@pytest.mark.parametrize("replace_fails", [False, True])
def test_cli_export_descriptor_replaces_atomically_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], replace_fails: bool
) -> None:
    account, *_ = _signed_certified_history()
    rpc = FakeRpcClient(head_block=45)
    _seed_certified_rpc(rpc, with_replace=False)
    dep_path = tmp_path / "deployment.json"
    dep_path.write_text(_deployment_json(_deployment()), encoding="utf-8")
    out = tmp_path / "descriptor.json"
    out.write_text("previous descriptor", encoding="utf-8")
    replaced: list[Path] = []
    real_replace = os.replace

    def check_replace(src: Path, dst: Path) -> None:
        assert src.parent == dst.parent == tmp_path
        assert src.suffix == ".tmp"
        assert dst.read_text(encoding="utf-8") == "previous descriptor"
        assert descriptor.load_descriptor_json(src.read_text(encoding="utf-8")).account == account
        replaced.append(src)
        if replace_fails:
            raise OSError("replacement failed")
        real_replace(src, dst)

    monkeypatch.setattr(cli.os, "replace", check_replace)
    rc = cli.main(
        [
            "export-descriptor", "--rpc", "http://chain", "--account", "0x" + account.hex(),
            "--deployment", str(dep_path), "--out", str(out),
        ],
        rpc_factory=lambda _: rpc,
    )

    assert len(replaced) == 1
    assert not list(tmp_path.glob("*.tmp"))
    if replace_fails:
        assert rc == 2
        assert "failed writing descriptor" in capsys.readouterr().err
        assert out.read_text(encoding="utf-8") == "previous descriptor"
    else:
        assert rc == 0
        assert descriptor.load_descriptor_json(out.read_text(encoding="utf-8")).account == account


def test_cli_rejects_ambiguous_deployment_files_and_conflicting_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]

    def rpc_factory(url: str) -> chain.RpcClient:
        return FakeRpcClient(head_block=5)

    def discover_with(text: str) -> tuple[int, str]:
        path = tmp_path / "deployment.json"
        path.write_text(text, encoding="utf-8")
        rc = cli.main(["discover", "--rpc", "http://x", "--deployment", str(path)], rpc_factory=rpc_factory)
        return rc, capsys.readouterr().err

    assert discover_with(_deployment_json(dep))[0] == 0
    capsys.readouterr()

    # A duplicated key would silently keep the last `entry`, the address catch-up transactions are sent to.
    rc, err = discover_with(_deployment_json(dep, ("entry", "0x" + "ab" * 20)))
    assert rc == 2 and "duplicate JSON key 'entry'" in err
    rc, err = discover_with(_deployment_json(dep, ("comment", "x")))
    assert rc == 2 and "unknown fields" in err
    as_int = json.loads(_deployment_json(dep))
    as_int["cold"] = int.from_bytes(dep.cold, "big")
    rc, err = discover_with(json.dumps(as_int))
    assert rc == 2 and "deployment.cold" in err

    desc = _three_step_descriptor(fx)
    desc_path = tmp_path / "desc.json"
    desc_path.write_text(descriptor.dump_descriptor_json(desc), encoding="utf-8")
    rc = cli.main(
        ["inspect", "--rpc", "http://x", "--descriptor", str(desc_path), "--account", "0x" + "12" * 20],
        rpc_factory=rpc_factory,
    )
    assert rc == 2 and "not both" in capsys.readouterr().err

    four_slot_path = tmp_path / "desc4.json"
    four_slot_path.write_text(
        descriptor.dump_descriptor_json(dataclasses.replace(desc, updates=desc.updates[:2])),
        encoding="utf-8",
    )
    rc = cli.main(
        [
            "sign-update",
            "--descriptor",
            str(four_slot_path),
            "--out",
            str(tmp_path / "out.json"),
            "--op",
            "REMOVE",
            "--index",
            "3",
            "--new-salt",
            "0x" + SALT_3.hex(),
            "--voter0-index",
            "0",
            "--voter0-kind",
            "3",
            "--voter0-env",
            "GLAUX_TEST_UNSET_V0",
            "--voter1-index",
            "1",
            "--voter1-kind",
            "4",
            "--voter1-env",
            "GLAUX_TEST_UNSET_V1",
            "--new-kind",
            "1",
        ],
        rpc_factory=rpc_factory,
    )
    assert rc == 2 and "REMOVE takes no candidate key" in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()


def test_cli_discover_by_slot_hash_authenticates_emitters_and_rejects_unverified_clones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx, head_block=49)
    dep_path = tmp_path / "deployment.json"
    dep_path.write_text(_deployment_json(dep), encoding="utf-8")
    hex_a, hex_c, hex_e = ("0x" + slot_hash.hex() for slot_hash in (HASH_A, HASH_C, HASH_E))
    tx1_hex = "0x" + txs["tx1"].hex()

    # A contract with foreign code emits Discover(E); a clone that was never born emits Discover(E) and Discover(C).
    spoofer = bytes.fromhex("98" * 20)
    rpc.codes[spoofer] = bytes.fromhex("6080604052")
    rpc.logs.append(_discover_log(spoofer, 28, 0, (crypto.TOPIC_DISCOVER, HASH_E)))
    bare = bytes.fromhex("91" * 20)
    _seed_bare_clone(rpc, bare, dep)
    rpc.logs.append(_discover_log(bare, 25, 0, (crypto.TOPIC_DISCOVER, HASH_E)))
    rpc.logs.append(_discover_log(bare, 26, 0, (crypto.TOPIC_DISCOVER, HASH_C)))

    def rpc_factory(url: str) -> chain.RpcClient:
        return rpc

    def run(*extra: str) -> int:
        argv = ["discover", "--rpc", "http://x", "--deployment", str(dep_path), *extra]
        return cli.main(argv, rpc_factory=rpc_factory)

    def discover(*extra: str) -> dict[str, Any]:
        assert run(*extra) == 0
        return json.loads(capsys.readouterr().out)

    lookups: list[tuple[bytes, dict[str, int]]] = []
    real_lookup = chain.discover_accounts_by_slot_hash

    def recording_lookup(
        client: chain.RpcClient, deployment: descriptor.DeploymentRef, slot_hash: bytes, **bounds: int
    ) -> chain.SlotHashDiscoveryResult:
        lookups.append((slot_hash, bounds))
        return real_lookup(client, deployment, slot_hash, **bounds)

    def forbidden_scan(*args: object, **kwargs: object) -> chain.DiscoveryResult:
        raise AssertionError("discover --slot-hash must not fall back to the Configured topic0 scan")

    with monkeypatch.context() as patch:
        patch.setattr(chain, "discover_accounts_by_slot_hash", recording_lookup)
        patch.setattr(chain, "discover_accounts_by_topic0", forbidden_scan)

        # E and C are current seats, A was replaced; the repeated E is looked up once.
        out = discover(
            "--chunk-size",
            "25",
            "--slot-hash",
            hex_e,
            "--slot-hash",
            hex_c,
            "--slot-hash",
            hex_a,
            "--slot-hash",
            hex_e,
            "--min-matching-keys",
            "2",
        )
        # Every lookup runs against the same fixed block: the head resolved once by the command.
        bounds = {"from_block": 0, "to_block": 49, "chunk_size": 25}
        assert lookups == [(HASH_E, bounds), (HASH_C, bounds), (HASH_A, bounds)]
        assert out["candidates"] == [
            {
                "account": "0x" + account.hex(),
                "matching_slot_hashes": [hex_e, hex_c],
                "discover_logs": [
                    {"slot_hash": hex_c, "block_number": 10, "tx_hash": tx1_hex, "log_index": 4},
                    {"slot_hash": hex_e, "block_number": 10, "tx_hash": tx1_hex, "log_index": 6},
                ],
            }
        ]
        assert out["metrics"] == {
            "from_block": 0,
            "to_block": 49,
            "blocks_scanned": 50,
            "rpc_chunks": 6,
            "total_discover_logs": 6,
            "rejected_malformed_logs": 0,
            "matched_accounts": 1,
        }
        assert [query["slot_hash"] for query in out["queries"]] == [hex_e, hex_c, hex_a]
        counts = [
            (
                query["metrics"]["total_discover_logs"],
                query["metrics"]["unique_emitters"],
                query["metrics"]["valid_clones"],
                query["metrics"]["rejected_non_clones"],
                query["metrics"]["rejected_unverified_clones"],
                query["metrics"]["matched_accounts"],
            )
            for query in out["queries"]
        ]
        # E: the account, the bare clone and the foreign contract. C: the account and the bare clone. A: the
        # account alone, which no longer holds it.
        assert counts == [(3, 3, 2, 1, 1, 1), (2, 2, 2, 0, 1, 1), (1, 1, 1, 0, 1, 0)]
        assert set(rpc.recorded_code_blocks) == {49}
        assert set(rpc.recorded_call_blocks) == {49}

        # The account holds two of the three requested keys: a threshold of three matches nothing.
        out = discover("--slot-hash", hex_e, "--slot-hash", hex_c, "--slot-hash", hex_a, "--min-matching-keys", "3")
        assert out["candidates"] == []
        assert out["metrics"]["matched_accounts"] == 0

        # An explicit upper bound pins the lookup and every code and state read to that block.
        lookups.clear()
        rpc.recorded_code_blocks.clear()
        rpc.recorded_call_blocks.clear()
        out = discover("--to-block", "40", "--slot-hash", hex_e)
        assert lookups == [(HASH_E, {"from_block": 0, "to_block": 40, "chunk_size": 2000})]
        assert [cand["account"] for cand in out["candidates"]] == ["0x" + account.hex()]
        assert out["metrics"]["blocks_scanned"] == 41
        assert set(rpc.recorded_code_blocks) == {40}
        assert set(rpc.recorded_call_blocks) == {40}

        # Under MODE_PQ the curve seats authorize nothing: the genuine Discover log yields no candidate.
        pq_word = _pack_state_word(
            bytes.fromhex("77" * 32), spend_nonce=1, update_nonce=3, mode_pq=True, rotated=True, anchored=True
        )
        rpc.calls[(account, crypto.ABI_STATE)] = pq_word.to_bytes(32, "big")
        out = discover("--slot-hash", hex_e)
        assert out["candidates"] == []
        assert out["queries"][0]["metrics"]["rejected_non_clones"] == 1
        assert out["queries"][0]["metrics"]["rejected_unverified_clones"] == 2
        assert out["queries"][0]["metrics"]["matched_accounts"] == 0

        assert run("--slot-hash", "0x" + "00" * 32) == 2
        assert "non-zero" in capsys.readouterr().err
        assert run("--slot-hash", hex_e, "--min-matching-keys", "0") == 2
        assert "min_matching_keys" in capsys.readouterr().err

    # Without --slot-hash the command keeps the Configured topic0 scan and its output shape. The scan authenticates
    # its emitters too: the account is still under MODE_PQ, so its two genuine Configured logs yield no candidate.
    out = discover()
    assert "queries" not in out
    assert out["candidates"] == []
    assert out["metrics"]["total_configured_logs"] == 2
    assert out["metrics"]["valid_clones"] == 1
    assert out["metrics"]["rejected_unverified_clones"] == 1
    assert out["metrics"]["matched_accounts"] == 0

    # With MODE_PQ clear the account passes authentication and both logs are reported over its three current seats.
    curve_word = _pack_state_word(
        fx["states"][3][4],  # type: ignore[index]
        spend_nonce=1,
        update_nonce=3,
        rotated=True,
        anchored=True,
    )
    rpc.calls[(account, crypto.ABI_STATE)] = curve_word.to_bytes(32, "big")
    out = discover()
    assert [cand["account"] for cand in out["candidates"]] == ["0x" + account.hex()] * 2
    assert [cand["is_birth_event"] for cand in out["candidates"]] == [True, False]
    assert [cand["matching_slot_indices"] for cand in out["candidates"]] == [[0, 1, 2]] * 2
    assert out["metrics"]["rejected_unverified_clones"] == 0
    assert out["metrics"]["matched_accounts"] == 1
