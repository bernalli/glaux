# SPDX-License-Identifier: MIT
"""Regression tests for certificates, Multicall3 bounds, snapshot anchoring, merge, release pins and RPC retries."""

from __future__ import annotations

import dataclasses
import json
import math
from pathlib import Path

import eth_abi
import pytest
import requests
from eth_utils import keccak, to_checksum_address

from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_chain import (
    CERT_TX,
    SIGNER_C,
    SIGNER_D,
    FakeRpcClient,
    _build_three_step_account,
    _certified_copy_rpc,
    _certified_descriptor,
    _certified_pq_cert_calldata,
    _configured_log_data,
    _deployment,
    _fake_block_hash,
    _pack_state_word,
    _seed_certified_rpc,
    _seeded_three_step_rpc,
    _signed_certified_history,
    _three_step_descriptor,
)

# A contract the reader does not parse, relaying calls to the account.
RELAY = bytes.fromhex("9e" * 20)

# Placeholder SLH-DSA material for the codec tests: the codec checks structure, never signatures.
PK_0 = bytes([0x10]) * crypto.SLH_PK_LEN
PK_1 = bytes([0x11]) * crypto.SLH_PK_LEN
PK_2 = bytes([0x12]) * crypto.SLH_PK_LEN
OLD_IDS = (crypto.key_id(PK_0), crypto.key_id(PK_1), crypto.ZERO_WORD, crypto.ZERO_WORD)
# The certificate swaps the two old keys and adds PK_2 at position 2: one possession proof, at index 2.
NEW_IDS = (crypto.key_id(PK_1), crypto.key_id(PK_0), crypto.key_id(PK_2), crypto.ZERO_WORD)
SLOT_WORDS = tuple(bytes([0x20 + idx]) * 32 for idx in range(3))
SALT = bytes([0x5A]) * 32


def _dummy_sig(index: int, pk: bytes) -> codec.PqSig:
    return codec.PqSig(index=index, pk=pk, sig=bytes([0x40 + index]) * crypto.SLH_SIG_LEN)


def _pq_opening(pq_epoch: int, key_ids: tuple[bytes, ...]) -> codec.PqOpening:
    return codec.PqOpening(pq_epoch=pq_epoch, key_ids=key_ids, pq_root=crypto.pq_root(pq_epoch, key_ids))


def _hash_opening() -> codec.HashOpening:
    root = crypto.pq_root(1, OLD_IDS)
    x = crypto.x_hash(root, SALT)
    return codec.HashOpening(
        n=3,
        slot_hashes=SLOT_WORDS,
        pq_epoch=1,
        key_ids=OLD_IDS,
        salt=SALT,
        pq_root=root,
        x=x,
        c=crypto.config_commitment(3, SLOT_WORDS, x),
    )


def _dummy_certificate(opening: codec.HashOpening | codec.PqOpening) -> codec.PqCertificate:
    return codec.PqCertificate(
        opening=opening,
        new_key_ids=NEW_IDS,
        pair=codec.PqPair(a=_dummy_sig(0, PK_0), b=_dummy_sig(1, PK_1)),
        proofs=(_dummy_sig(2, PK_2),),
    )


def _multicall3_forms(target: bytes, data: bytes) -> tuple[tuple[str, bytes, bool], ...]:
    """Return every Multicall3 batch form carrying the one subcall `(target, data)` as `(name, calldata, atomic)`."""
    addr = to_checksum_address(target)
    plain = [f"{crypto.MULTICALL3_CALL_ABI}[]"]
    try_plain = ["bool", f"{crypto.MULTICALL3_CALL_ABI}[]"]
    call3 = [f"{crypto.MULTICALL3_CALL3_ABI}[]"]
    call3_value = [f"{crypto.MULTICALL3_CALL3_VALUE_ABI}[]"]
    aggregate_body = eth_abi.encode(plain, [[(addr, data)]])

    def try_body(require_success: bool) -> bytes:
        return eth_abi.encode(try_plain, [require_success, [(addr, data)]])

    def call3_body(allow_failure: bool) -> bytes:
        return eth_abi.encode(call3, [[(addr, allow_failure, data)]])

    def call3_value_body(allow_failure: bool) -> bytes:
        return eth_abi.encode(call3_value, [[(addr, allow_failure, 0, data)]])

    try_aggregate = crypto.SEL_MULTICALL3_TRY_AGGREGATE
    try_block = crypto.SEL_MULTICALL3_TRY_BLOCK_AND_AGGREGATE
    aggregate3 = crypto.SEL_MULTICALL3_AGGREGATE3
    aggregate3_value = crypto.SEL_MULTICALL3_AGGREGATE3_VALUE
    return (
        ("aggregate", crypto.SEL_MULTICALL3_AGGREGATE + aggregate_body, True),
        ("blockAndAggregate", crypto.SEL_MULTICALL3_BLOCK_AND_AGGREGATE + aggregate_body, True),
        ("tryAggregate(true)", try_aggregate + try_body(True), True),
        ("tryAggregate(false)", try_aggregate + try_body(False), False),
        ("tryBlockAndAggregate(true)", try_block + try_body(True), True),
        ("tryBlockAndAggregate(false)", try_block + try_body(False), False),
        ("aggregate3(strict)", aggregate3 + call3_body(False), True),
        ("aggregate3(allowFailure)", aggregate3 + call3_body(True), False),
        ("aggregate3Value(strict)", aggregate3_value + call3_value_body(False), True),
        ("aggregate3Value(allowFailure)", aggregate3_value + call3_value_body(True), False),
    )


def _multicall3_form(target: bytes, data: bytes, name: str) -> bytes:
    """Return the Multicall3 batch form `name` of `_multicall3_forms` carrying the one subcall `(target, data)`."""
    return next(calldata for form, calldata, _ in _multicall3_forms(target, data) if form == name)


def _multicall3_tx(calldata: bytes, *, tx_hash: bytes = CERT_TX, block_number: int = 20) -> chain.RpcTx:
    return chain.RpcTx(tx_hash=tx_hash, to=crypto.MULTICALL3, input_data=calldata, block_number=block_number)


def test_pq_cert_and_migra_codecs_round_trip_and_reject_malformed_calldata() -> None:
    hash_cert = _dummy_certificate(_hash_opening())
    pq_cert = _dummy_certificate(_pq_opening(1, OLD_IDS))
    assert crypto.new_key_mask(OLD_IDS, NEW_IDS) == 1 << 2

    for cert, mode_pq in ((hash_cert, False), (pq_cert, True)):
        payload = codec.PqCertPayload(certificates=(cert,))
        calldata = codec.encode_pq_cert_calldata(payload)
        assert calldata[: crypto.SELECTOR_LEN] == crypto.SEL_PQ_CERT
        # The state names the opening; without it the calldata alone decides, and here only one reading holds.
        assert codec.parse_pq_cert_calldata(calldata, mode_pq=mode_pq) == payload
        assert codec.parse_pq_cert_calldata(calldata) == payload
        with pytest.raises(codec.CodecError):
            codec.parse_pq_cert_calldata(calldata, mode_pq=not mode_pq)
        with pytest.raises(codec.CodecError, match="trailing"):
            codec.parse_pq_cert_calldata(calldata + b"\x00", mode_pq=mode_pq)
        with pytest.raises(codec.CodecError, match="truncated"):
            codec.parse_pq_cert_calldata(calldata[:-1], mode_pq=mode_pq)
        # The chain-neutral form keeps the reserve and drops the transport fields of a `HashOpening`.
        assert codec.certificate_pq_form(cert) == pq_cert

    # A rebuilt transport opening must open the same reserve.
    assert codec.rebuild_certificate_opening(pq_cert, _hash_opening()) == hash_cert
    with pytest.raises(codec.CodecError, match="same reserve"):
        codec.rebuild_certificate_opening(pq_cert, _pq_opening(2, NEW_IDS))

    # Batch bounds, selector and opening-type rules.
    for count in (0, crypto.MAX_CERTIFICATES + 1):
        with pytest.raises(codec.CodecError, match="certificate count"):
            codec.parse_pq_cert_calldata(crypto.SEL_PQ_CERT + bytes([count]), mode_pq=True)
    pq_calldata = codec.encode_pq_cert_calldata(codec.PqCertPayload(certificates=(pq_cert,)))
    with pytest.raises(codec.CodecError, match="unexpected selector"):
        codec.parse_pq_cert_calldata(crypto.SEL_MIGRA + pq_calldata[crypto.SELECTOR_LEN :], mode_pq=True)
    with pytest.raises(ValueError, match="same opening type"):
        codec.encode_pq_cert_calldata(codec.PqCertPayload(certificates=(hash_cert, pq_cert)))
    with pytest.raises(ValueError, match="1 to 4 certificates"):
        codec.encode_pq_cert_calldata(codec.PqCertPayload(certificates=(pq_cert,) * 5))
    with pytest.raises(ValueError, match="proofs disagree"):
        codec.encode_pq_certificate(dataclasses.replace(pq_cert, proofs=()))

    # `glaux.migra`: zero to four certificates under a `PqOpening`, then the tail opening, module and pair.
    migra = codec.MigraPayload(
        certificates=(pq_cert,),
        opening=_pq_opening(2, NEW_IDS),
        module=bytes([0x77]) * crypto.ADDRESS_LEN,
        module_code_hash=bytes([0x88]) * crypto.WORD_LEN,
        pair=codec.PqPair(a=_dummy_sig(0, PK_1), b=_dummy_sig(1, PK_0)),
    )
    for payload in (migra, dataclasses.replace(migra, certificates=())):
        migra_calldata = codec.encode_migra_calldata(payload)
        assert migra_calldata[: crypto.SELECTOR_LEN] == crypto.SEL_MIGRA
        assert codec.parse_migra_calldata(migra_calldata) == payload
        with pytest.raises(codec.CodecError, match="trailing"):
            codec.parse_migra_calldata(migra_calldata + b"\x00")
    with pytest.raises(codec.CodecError, match="certificate count"):
        codec.parse_migra_calldata(crypto.SEL_MIGRA + bytes([crypto.MAX_CERTIFICATES + 1]))
    with pytest.raises(ValueError, match="PqOpening"):
        codec.encode_migra_calldata(dataclasses.replace(migra, certificates=(hash_cert,)))
    with pytest.raises(ValueError, match="module"):
        codec.encode_migra_calldata(dataclasses.replace(migra, module=b"\x01"))


@pytest.mark.parametrize("legacy", [False, True])
def test_certificates_are_extracted_from_direct_entry_multicall3_and_migra_calls(legacy: bool) -> None:
    account, birth_seg, change, _, _ = _signed_certified_history()
    dep = _deployment()
    calldata = _certified_pq_cert_calldata()
    (cert,) = codec.parse_pq_cert_calldata(calldata).certificates
    assert type(cert.opening) is codec.HashOpening
    assert codec.encode_pq_certificate(codec.certificate_pq_form(cert)) == change.certificate

    # A direct call, then the same call forwarded by GlauxEntry.
    direct = chain.RpcTx(tx_hash=CERT_TX, to=account, input_data=calldata, block_number=20)
    (call,) = chain.extract_tx_pq_calls(direct, account, dep)
    assert (call.selector, call.certificates, call.migra) == (crypto.SEL_PQ_CERT, (cert,), None)
    entry_input = codec.encode_entry_payload(
        codec.EntryPayload(c=birth_seg.opening.c, birth=None, account_calldata=calldata)
    )
    entry_tx = dataclasses.replace(direct, to=dep.entry, input_data=entry_input)
    assert chain.extract_tx_pq_calls(entry_tx, account, dep) == (call,)
    # A contract the reader does not parse yields nothing; neither does a call to another account.
    assert chain.extract_tx_pq_calls(dataclasses.replace(direct, to=RELAY), account, dep) == ()
    assert chain.extract_tx_pq_calls(direct, RELAY, dep) == ()

    # Multicall3: an atomic subcall is read, one that may fail without reverting the batch is skipped.
    for name, batch, atomic in _multicall3_forms(account, calldata):
        extracted = chain.extract_tx_pq_calls(_multicall3_tx(batch), account, dep)
        assert extracted == ((call,) if atomic else ()), name

    # `glaux.migra` carries its certificates in front of its tail: they are extracted with the whole payload.
    pq_form = codec.certificate_pq_form(cert)
    migra = codec.MigraPayload(
        certificates=(pq_form,),
        opening=_pq_opening(2, change.key_ids),
        module=bytes([0x77]) * crypto.ADDRESS_LEN,
        module_code_hash=bytes([0x88]) * crypto.WORD_LEN,
        pair=cert.pair,
    )
    if legacy:
        migra = dataclasses.replace(migra, init_policy_hash=None)
    migra_tx = dataclasses.replace(direct, input_data=codec.encode_migra_calldata(migra))
    (migra_call,) = chain.extract_tx_pq_calls(migra_tx, account, dep)
    assert (migra_call.selector, migra_call.certificates, migra_call.migra) == (crypto.SEL_MIGRA, (pq_form,), migra)

    # The reader binds the PqChanged of a migra to its certificate as well. MODE_PQ is set after migra.
    rpc = FakeRpcClient(head_block=49)
    _seed_certified_rpc(rpc, with_replace=False, mode_pq=True)
    rpc.txs[CERT_TX] = migra_tx
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert (view.pq_epoch, view.pq_changes) == (2, (change,))

    # Calldata under one of these selectors that does not parse is a verdict on the account.
    with pytest.raises(chain.MalformedCalldataError, match="account calldata"):
        chain.extract_tx_pq_calls(dataclasses.replace(direct, input_data=crypto.SEL_PQ_CERT + b"\x01"), account, dep)


def test_reader_binds_every_pq_changed_to_its_certificate_or_fails_closed() -> None:
    account, _, change, _, (_, _, state1) = _signed_certified_history()
    dep = _deployment()
    desc = _certified_descriptor()

    def seeded() -> FakeRpcClient:
        rpc = FakeRpcClient(head_block=49)
        _seed_certified_rpc(rpc)
        return rpc

    calldata = _certified_pq_cert_calldata()

    # Through an atomic Multicall3 subcall the certificate is read and the history replays.
    rpc = seeded()
    rpc.txs[CERT_TX] = _multicall3_tx(_multicall3_form(account, calldata, "aggregate3(strict)"))
    assert chain.reconstruct_chain_state(rpc, account, dep).pq_changes == (change,)

    # Through a subcall that may fail without reverting, or a relay contract, the PqChanged has no certificate:
    # the reader fails closed, and the signed certificate of a descriptor overrides.
    loose = _multicall3_form(account, calldata, "aggregate3(allowFailure)")
    for delivery, message in (
        (_multicall3_tx(loose), "may fail without reverting"),
        (chain.RpcTx(tx_hash=CERT_TX, to=RELAY, input_data=calldata, block_number=20), "contract"),
    ):
        rpc = seeded()
        rpc.txs[CERT_TX] = delivery
        with pytest.raises(chain.IndirectDeliveryError, match=message) as excinfo:
            chain.reconstruct_chain_state(rpc, account, dep)
        assert "PqChanged pq_epoch=2" in str(excinfo.value)
        reconciled = chain.reconstruct_with_descriptor(rpc, desc)
        assert reconciled.state is not None
        assert (reconciled.pq_epoch, reconciled.pq_changes) == (2, (change,))
        assert reconciled.state.pq_root == state1.pq_root

    # A log that names other fingerprints than its certificate is a contradiction, not an indirect delivery.
    rpc = seeded()
    (pq_log,) = [log for log in rpc.logs if log.topics[0] == crypto.TOPIC_PQ_CHANGED]
    forged = eth_abi.encode(["uint32", "bytes32[4]"], [2, list(reversed(change.key_ids))])
    rpc.logs[rpc.logs.index(pq_log)] = dataclasses.replace(pq_log, data=forged)
    with pytest.raises(chain.StateMismatchError, match="disagrees with PqChanged pq_epoch=2"):
        chain.reconstruct_chain_state(rpc, account, dep)

    # A transaction the node no longer serves is missing history.
    rpc = seeded()
    del rpc.txs[CERT_TX]
    with pytest.raises(chain.PrunedHistoryError, match="for PqChanged log"):
        chain.reconstruct_chain_state(rpc, account, dep)


def test_offline_verification_rejects_tampered_and_missing_certificates() -> None:
    desc = _certified_descriptor()
    (change,) = desc.pq_changes
    cert = descriptor.parse_change_certificate(change)
    certified = descriptor.validate_descriptor(desc)
    assert certified.pq_epoch == 2

    def with_change(new_change: descriptor.PqChangeRecord, *, updates: bool = True) -> descriptor.RecoveryDescriptor:
        return dataclasses.replace(desc, pq_changes=(new_change,), updates=desc.updates if updates else ())

    def with_cert(new_cert: codec.PqCertificate, **fields: object) -> descriptor.PqChangeRecord:
        return dataclasses.replace(change, certificate=codec.encode_pq_certificate(new_cert), **fields)

    # One flipped bit in a leg of the pair: the SLH-DSA check fails; the structure alone still replays.
    flipped = bytearray(cert.pair.b.sig)
    flipped[100] ^= 0x01
    bad_leg = dataclasses.replace(cert.pair.b, sig=bytes(flipped))
    tampered = with_change(with_cert(dataclasses.replace(cert, pair=dataclasses.replace(cert.pair, b=bad_leg))))
    with pytest.raises(descriptor.DescriptorError, match="certificate signature of PQ key 1 is not a valid SLH-DSA"):
        descriptor.validate_descriptor(tampered)
    assert descriptor.validate_descriptor(tampered, verify_signatures=False).pq_epoch == 2

    # A record without its certificate replays only when signatures are not verified.
    bare = with_change(dataclasses.replace(change, certificate=b""))
    with pytest.raises(descriptor.DescriptorError, match="carries no signed certificate"):
        descriptor.validate_descriptor(bare)
    assert descriptor.validate_descriptor(bare, verify_signatures=False).pq_epoch == 2

    # Bytes that are not exactly one certificate, legs out of order or from outside the reserve, and a certificate
    # that installs other fingerprints than its record fail in both modes: they bind nothing.
    stranger = dataclasses.replace(cert.pair.a, pk=PK_2)
    structural = (
        (dataclasses.replace(change, certificate=b"\x01\x02"), "invalid certificate"),
        (dataclasses.replace(change, certificate=change.certificate + b"\x00"), "trailing bytes"),
        (with_cert(dataclasses.replace(cert, pair=codec.PqPair(a=cert.pair.b, b=cert.pair.a))), "increasing position"),
        (with_cert(dataclasses.replace(cert, pair=dataclasses.replace(cert.pair, a=stranger))), "not a key of the"),
        (dataclasses.replace(change, key_ids=cert.opening.key_ids), "installs other key_ids"),
    )
    for broken, message in structural:
        for verify in (True, False):
            with pytest.raises(descriptor.DescriptorError, match=message):
                descriptor.validate_descriptor(with_change(broken), verify_signatures=verify)

    # A key the certificate adds proves possession over `GlauxPqCertKey`: a zero signature is rejected, and a proof
    # by a key other than the fingerprint it adds is rejected before any signature is checked.
    added_ids = (change.key_ids[0], change.key_ids[1], crypto.key_id(PK_2), crypto.ZERO_WORD)
    zero_proof = codec.PqSig(index=2, pk=PK_2, sig=bytes(crypto.SLH_SIG_LEN))
    adding = dataclasses.replace(cert, new_key_ids=added_ids, proofs=(zero_proof,))
    adding_desc = with_change(with_cert(adding, key_ids=added_ids), updates=False)
    with pytest.raises(descriptor.DescriptorError, match="possession proof of PQ key 2 is not a valid SLH-DSA"):
        descriptor.validate_descriptor(adding_desc)
    assert descriptor.validate_descriptor(adding_desc, verify_signatures=False).key_ids == added_ids
    wrong_pk = dataclasses.replace(adding, proofs=(dataclasses.replace(zero_proof, pk=PK_1),))
    with pytest.raises(descriptor.DescriptorError, match="possession proof 2 key_id mismatch"):
        descriptor.validate_descriptor(with_change(with_cert(wrong_pk, key_ids=added_ids), updates=False))

    # The strict loader reads the certificate back; an empty one is refused there.
    raw_json = descriptor.dump_descriptor_json(desc)
    assert descriptor.load_descriptor_json(raw_json) == desc
    payload = json.loads(raw_json)
    payload["pq_changes"][0]["certificate"] = "0x"
    with pytest.raises(descriptor.DescriptorError, match=r"pq_changes\[0\]\.certificate"):
        descriptor.load_descriptor_json(json.dumps(payload))


def test_apply_pq_change_rejects_an_empty_reserve_moving_to_epoch_one() -> None:
    fx = _build_three_step_account()
    state3: descriptor.DerivedAccountState = fx["derived"][3]  # type: ignore[index]
    assert state3.pq_epoch == 0
    ids = (crypto.key_id(PK_0), crypto.key_id(PK_1), crypto.ZERO_WORD, crypto.ZERO_WORD)
    change = descriptor.PqChangeRecord(after_update_nonce=3, pq_epoch=1, key_ids=ids)
    for verify in (False, True):
        with pytest.raises(descriptor.DescriptorError, match="needs a reserve of at least two keys"):
            descriptor.apply_pq_change(state3, change, verify_signatures=verify)
    with pytest.raises(TypeError, match="PqChangeRecord"):
        descriptor.apply_pq_change(state3, object())  # type: ignore[arg-type]


def test_catchup_interleaves_pending_certificates_and_never_plans_a_bad_config() -> None:
    account, birth_seg, change, block, (state0, certified, state1) = _signed_certified_history()
    dep = _deployment()
    desc = _certified_descriptor()

    # A copy still at its birth: the certificate goes out first under the `HashOpening` of the birth, then the
    # REPLACE, which opens the root the certificate writes.
    view = chain.reconstruct_with_descriptor(_certified_copy_rpc(state0, chain_id=10), desc)
    pending = signers.pending_pq_changes(view, desc)
    assert pending == (change,)
    txs = signers.build_catchup_transactions(view, deployment=dep, updates=(block,), pq_changes=pending)
    assert [(tx.to, tx.description) for tx in txs] == [(account, "pqCert[pq_epoch=2]"), (account, "config[0]")]
    (sent,) = codec.parse_pq_cert_calldata(txs[0].calldata, mode_pq=False).certificates
    assert sent.opening == birth_seg.opening
    assert codec.certificate_pq_form(sent) == descriptor.parse_change_certificate(change)
    assert codec.parse_config_calldata(txs[1].calldata) == block

    # With a spend, the updates after the last certificate travel in one updateAndSpend.
    spend = signers.build_spend_payload(
        state1,
        chain_id=10,
        spend_nonce=0,
        valid_until=2_000_000_000,
        voter0=(2, SIGNER_C),
        voter1=(3, SIGNER_D),
        calls=(crypto.CallSpec(to=SIGNER_C.public_key, value=1, min_call_gas=25_000, data=b""),),
    )
    with_spend = signers.build_catchup_transactions(
        view, deployment=dep, updates=(block,), pq_changes=pending, spend=spend
    )
    assert [tx.description for tx in with_spend] == ["pqCert[pq_epoch=2]", "updateAndSpend(1)"]

    # An untouched copy: GlauxEntry runs the birth and forwards the certificate.
    view_new = chain.reconstruct_with_descriptor(FakeRpcClient(chain_id=8453, head_block=10), desc)
    txs_new = signers.build_catchup_transactions(
        view_new, deployment=dep, updates=(block,), pq_changes=signers.pending_pq_changes(view_new, desc)
    )
    assert [(tx.to, tx.description) for tx in txs_new] == [
        (dep.entry, "entry(birth)+pqCert[pq_epoch=2]"),
        (account, "config[0]"),
    ]
    forwarded = codec.parse_entry_payload(txs_new[0].calldata).account_calldata
    assert forwarded[: crypto.SELECTOR_LEN] == crypto.SEL_PQ_CERT

    # A copy that ran the certificate already: nothing of it is pending, and sending it again is refused.
    ahead = chain.reconstruct_with_descriptor(_certified_copy_rpc(certified, chain_id=8453), desc)
    assert signers.pending_pq_changes(ahead, desc) == ()
    assert [tx.description for tx in signers.build_catchup_transactions(ahead, deployment=dep, updates=(block,))] == [
        "config[0]"
    ]
    with pytest.raises(signers.SignerError, match="cannot run on the state it meets"):
        signers.build_catchup_transactions(ahead, deployment=dep, updates=(block,), pq_changes=(change,))

    # Every plan that would revert with BadConfig() is refused before any transaction is built.
    refusals = (
        # The REPLACE without the certificate before it opens a root the copy never reached.
        ({"updates": (block,)}, "first operation opening does not open the live commitment"),
        # A certificate without its signed bytes cannot be sent.
        (
            {"updates": (block,), "pq_changes": (dataclasses.replace(change, certificate=b""),)},
            "carries no signed certificate",
        ),
        # A certificate recorded at a place this plan never reaches.
        ({"updates": (block,), "pq_changes": (dataclasses.replace(change, after_update_nonce=5),)}, "update_nonce=5"),
    )
    for kwargs, message in refusals:
        with pytest.raises(signers.SignerError, match=message):
            signers.build_catchup_transactions(view, deployment=dep, **kwargs)  # type: ignore[arg-type]
    foreign = dataclasses.replace(ahead, pq_changes=(dataclasses.replace(change, pq_epoch=3),))
    with pytest.raises(signers.SignerError, match="not a prefix"):
        signers.pending_pq_changes(foreign, desc)

    # Under MODE_PQ a pending certificate still goes out, under a `PqOpening`; classical operations do not.
    word = _pack_state_word(bytes.fromhex("77" * 32), mode_pq=True, rotated=True, anchored=True)
    rpc_pq = _certified_copy_rpc(state0, chain_id=137)
    rpc_pq.calls[(account, crypto.ABI_STATE)] = word.to_bytes(32, "big")
    view_pq = chain.reconstruct_with_descriptor(rpc_pq, desc)
    (pq_tx,) = signers.build_catchup_transactions(view_pq, deployment=dep, pq_changes=(change,))
    (pq_sent,) = codec.parse_pq_cert_calldata(pq_tx.calldata, mode_pq=True).certificates
    assert pq_sent == descriptor.parse_change_certificate(change)
    with pytest.raises(signers.SignerError, match="forbids"):
        signers.build_catchup_transactions(view_pq, deployment=dep, updates=(block,), pq_changes=(change,))


def test_catchup_checks_every_step_against_the_state_the_previous_one_leaves() -> None:
    fx = _build_three_step_account()
    account: bytes = fx["account"]  # type: ignore[assignment]
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]
    c1 = fx["states"][1][4]  # type: ignore[index]
    rpc = FakeRpcClient(chain_id=42161, head_block=80)
    rpc.codes[account] = crypto.clone_runtime(dep.implementation)
    word = _pack_state_word(c1, spend_nonce=1, update_nonce=1, rotated=True, anchored=True)
    rpc.calls[(account, crypto.ABI_STATE)] = word.to_bytes(32, "big")
    rpc.calls[(account, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
    view = chain.reconstruct_with_descriptor(rpc, _three_step_descriptor(fx))

    assert len(signers.build_catchup_transactions(view, deployment=dep, updates=(blocks[1], blocks[2]))) == 2
    # The second step opens the state the first one started from, not the one it leaves.
    with pytest.raises(signers.SignerError, match=r"config\[1\] does not open the state left by config\[0\]"):
        signers.build_catchup_transactions(view, deployment=dep, updates=(blocks[1], blocks[1]))
    # A spend must open the state the last update leaves.
    stale_spend = codec.SpendPayload(
        valid_until=2_000_000_000,
        opening=blocks[1].opening,
        sig0=blocks[1].sig0,
        sig1=blocks[1].sig1,
        calls=(crypto.CallSpec(to=account, value=1, min_call_gas=25_000, data=b""),),
    )
    with pytest.raises(signers.SignerError, match=r"spend does not open the state left by config\[0\]"):
        signers.build_catchup_transactions(view, deployment=dep, updates=(blocks[1],), spend=stale_spend)


def test_plan_exit_lists_and_delivers_pending_certificates(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, _, _, _, (state0, _, _) = _signed_certified_history()
    desc_path = tmp_path / "certified.json"
    desc_path.write_text(descriptor.dump_descriptor_json(_certified_descriptor()), encoding="utf-8")

    rc = cli.main(
        ["plan-exit", "--rpc", "http://copy", "--descriptor", str(desc_path)],
        rpc_factory=lambda _url: _certified_copy_rpc(state0, chain_id=10),
    )
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert (plan["pending_update_nonces"], plan["pending_pq_epochs"], plan["tx_count"]) == ([1], [2], 2)
    assert [tx["description"] for tx in plan["transactions"]] == ["pqCert[pq_epoch=2]", "config[0]"]


def test_multicall3_reads_six_forms_atomic_subcalls_only_and_caps_the_batch() -> None:
    fx = _build_three_step_account()
    account: bytes = fx["account"]  # type: ignore[assignment]
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]
    config = codec.encode_config_calldata(blocks[0])

    forms = _multicall3_forms(account, config)
    assert len({calldata[: crypto.SELECTOR_LEN] for _, calldata, _ in forms}) == 6
    for name, calldata, atomic in forms:
        _, updates, _ = chain.extract_tx_artifacts(_multicall3_tx(calldata), account, dep)
        assert [block for _, block in updates] == ([blocks[0]] if atomic else []), name

    # At most 1024 subcalls are decoded; a larger batch is read as unparsed, before its array is decoded.
    addr = to_checksum_address(account)
    plain = [f"{crypto.MULTICALL3_CALL_ABI}[]"]
    for count, published in ((1024, True), (1025, False)):
        batch = crypto.SEL_MULTICALL3_AGGREGATE + eth_abi.encode(plain, [[(addr, crypto.SEL_PUBLISH)] * count])
        assert chain.extract_tx_artifacts(_multicall3_tx(batch), account, dep)[2] is published

    # A body whose declared length exceeds the cap is refused even when it is truncated.
    oversized = crypto.SEL_MULTICALL3_AGGREGATE3 + (32).to_bytes(32, "big") + (1025).to_bytes(32, "big")
    assert chain.extract_tx_artifacts(_multicall3_tx(oversized), account, dep) == (None, (), False)


def test_indirect_publications_unauthenticated_logs_and_indirect_updates() -> None:
    fx = _build_three_step_account()
    account: bytes = fx["account"]  # type: ignore[assignment]
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]

    # A publishConfig the calldata does not show is authenticated by its content and counted as indirect.
    rpc, txs = _seeded_three_step_rpc(fx)
    assert chain.reconstruct_chain_state(rpc, account, dep).indirect_publications == 0
    rpc.txs[txs["tx2"]] = dataclasses.replace(rpc.txs[txs["tx2"]], to=RELAY)
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.indirect_publications == 1
    assert [evt.tx_hash for evt in view.published_configs] == [txs["tx2"]]

    # An update delivered through a relay, or a non-atomic Multicall3 subcall, has no block in calldata.
    rpc, txs = _seeded_three_step_rpc(fx)
    original = rpc.txs[txs["tx3"]]
    rpc.txs[txs["tx3"]] = dataclasses.replace(original, to=RELAY)
    with pytest.raises(chain.IndirectDeliveryError, match="KeyChanged update_nonce=2"):
        chain.reconstruct_chain_state(rpc, account, dep)
    forms = {name: calldata for name, calldata, _ in _multicall3_forms(account, original.input_data)}
    rpc.txs[txs["tx3"]] = dataclasses.replace(
        original, to=crypto.MULTICALL3, input_data=forms["aggregate3(allowFailure)"]
    )
    with pytest.raises(chain.IndirectDeliveryError, match="may fail without reverting"):
        chain.reconstruct_chain_state(rpc, account, dep)
    rpc.txs[txs["tx3"]] = dataclasses.replace(original, to=crypto.MULTICALL3, input_data=forms["aggregate3(strict)"])
    assert len(chain.reconstruct_chain_state(rpc, account, dep).updates) == 3

    # Under MODE_PQ a Configured log that matches no state of the history is counted and left out; with MODE_PQ
    # clear the same log is a contradiction.
    cert_account, _, _, _, (_, _, state1) = _signed_certified_history()
    forged_tx = bytes.fromhex("d1" * 32)
    for mode_pq in (True, False):
        rpc = FakeRpcClient(head_block=49)
        _seed_certified_rpc(rpc, mode_pq=mode_pq)
        rpc.txs[forged_tx] = chain.RpcTx(tx_hash=forged_tx, to=RELAY, input_data=b"", block_number=40)
        rpc.logs.append(
            chain.RpcLog(
                address=cert_account,
                topics=(crypto.TOPIC_CONFIGURED,),
                data=_configured_log_data(
                    state1.n, state1.slot_hashes, state1.pq_epoch, state1.key_ids, bytes.fromhex("99" * 32)
                ),
                block_number=40,
                tx_hash=forged_tx,
                log_index=0,
            )
        )
        if mode_pq:
            view = chain.reconstruct_chain_state(rpc, cert_account, _deployment())
            assert (view.unauthenticated_configured_logs, view.published_configs) == (1, ())
            assert any("match no state" in warning for warning in view.warnings)
        else:
            with pytest.raises(chain.StateMismatchError, match="matches no state"):
                chain.reconstruct_chain_state(rpc, cert_account, _deployment())


# Component field of `DeploymentRef` -> role of its node in a release manifest.
RELEASE_ROLES = {"implementation": "I", "entry": "E", "p256_soft": "F", "slh_verifier": "V", "checks": "C", "cold": "R"}


def _release_codes() -> dict[str, bytes]:
    """Return one distinct runtime code per release component."""
    return {field: bytes([0x60, idx, 0x00]) for idx, field in enumerate(RELEASE_ROLES)}


def _release_manifest(dep: descriptor.DeploymentRef, codes: dict[str, bytes]) -> dict[str, object]:
    roles = RELEASE_ROLES
    # The address table names `GlauxEntry` `Entry`, as the published manifests do; its node is `E`.
    table = {("Entry" if role == "E" else role): "0x" + getattr(dep, field).hex() for field, role in roles.items()}
    return {
        "schema": descriptor.RELEASE_MANIFEST_SCHEMA,
        "canonical": False,
        "nick_dag": {
            "deployer": "0x" + dep.deployer.hex(),
            "nodes": [
                {
                    "role": role,
                    "address": "0x" + getattr(dep, field).hex(),
                    "runtime_codehash": "0x" + keccak(codes[field]).hex(),
                }
                for field, role in roles.items()
            ],
        },
        "addresses": table,
        "chains": {"sepolia": {"init_hash": "0x" + dep.init_hash.hex(), "nick": "0x" + dep.deployer.hex()}},
    }


def test_release_manifest_pins_addresses_and_runtime_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dep = _deployment()
    codes = _release_codes()
    manifest = _release_manifest(dep, codes)
    release = descriptor.load_release_manifest(manifest)
    assert (release.deployment, release.canonical) == (dep, False)
    assert dict(release.runtime_codehashes) == {field: keccak(code) for field, code in codes.items()}

    rpc = FakeRpcClient(head_block=20)
    for field, code in codes.items():
        rpc.codes[getattr(dep, field)] = code
    chain.verify_release_code(rpc, release)
    chain.verify_release_code(rpc, release, block_number=12)
    assert rpc.recorded_code_blocks[-len(codes) :] == [12] * len(codes)
    rpc.codes[dep.checks] = b"\x60\x01"
    with pytest.raises(chain.ReleaseCodeError, match="checks"):
        chain.verify_release_code(rpc, release)
    del rpc.codes[dep.checks]
    with pytest.raises(chain.ReleaseCodeError, match="has no code"):
        chain.verify_release_code(rpc, release)

    def mutated(**changes: object) -> dict[str, object]:
        out = json.loads(json.dumps(manifest))
        out.update(changes)
        return out

    nodes = manifest["nick_dag"]["nodes"]  # type: ignore[index]
    table = dict(manifest["addresses"])  # type: ignore[call-overload]
    broken = (
        (mutated(schema="other"), "schema"),
        (mutated(canonical="yes"), "canonical"),
        (mutated(nick_dag={"deployer": "0x" + dep.deployer.hex(), "nodes": nodes[:-1]}), "lacks components"),
        (mutated(addresses={**table, "C": "0x" + dep.cold.hex()}), "disagrees"),
        (mutated(chains={"sepolia": {"init_hash": "0x" + "00" * 32}}), "init_hash"),
    )
    for bad, message in broken:
        with pytest.raises(descriptor.DescriptorError, match=message):
            descriptor.load_release_manifest(bad)

    # The CLI pins the descriptor deployment to the manifest; an empty manifest path fails closed.
    desc_path = tmp_path / "three_step.json"
    desc_path.write_text(descriptor.dump_descriptor_json(_three_step_descriptor(_build_three_step_account())))
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    base_args = ["validate-descriptor", "--descriptor", str(desc_path), "--release-manifest"]
    assert cli.main([*base_args, str(manifest_path)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["deployment_pinned"] is True
    assert "not canonical" in captured.err
    for empty in ("", "   "):
        assert cli.main([*base_args, empty]) == 2
        assert "empty path" in capsys.readouterr().err


def test_snapshot_anchor_accepts_a_reorganization_that_removed_the_account() -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)
    state3: descriptor.DerivedAccountState = fx["derived"][3]  # type: ignore[index]
    snap = descriptor.NetworkSnapshot(
        chain_id=11155111,
        block_number=40,
        block_hash=_fake_block_hash(40),
        update_nonce=3,
        pq_epoch=0,
        commitment=state3.commitment,
        pq_root=crypto.ZERO_WORD,
        mode_pq=False,
    )
    pinned = dataclasses.replace(desc, snapshots=(snap,))
    rpc, _ = _seeded_three_step_rpc(fx, head_block=49)
    assert chain.reconstruct_with_descriptor(rpc, pinned).warnings == ()

    # The block of the snapshot now has another hash: refused, or a warning on request.
    reorged = dataclasses.replace(desc, snapshots=(dataclasses.replace(snap, block_hash=bytes.fromhex("ab" * 32)),))
    with pytest.raises(chain.StateMismatchError, match="reorganized"):
        chain.reconstruct_with_descriptor(rpc, reorged)
    accepted = chain.reconstruct_with_descriptor(rpc, reorged, accept_reorg=True)
    assert accepted.updates == desc.updates
    assert any("accepted on request" in warning for warning in accepted.warnings)

    # The reorganization took the account with it: the accepted read is that of an untouched copy.
    empty = FakeRpcClient(head_block=49)
    with pytest.raises(chain.StateMismatchError, match="reorganized"):
        chain.reconstruct_with_descriptor(empty, reorged)
    gone = chain.reconstruct_with_descriptor(empty, reorged, accept_reorg=True)
    assert (gone.deployed, gone.needs_birth, gone.pending_updates) == (False, True, desc.updates)
    assert any("accepted on request" in warning for warning in gone.warnings)

    # The same block hash without the account: the chain went back, and nothing excuses it.
    with pytest.raises(chain.StateMismatchError, match="pins an anchored account"):
        chain.reconstruct_with_descriptor(empty, pinned, accept_reorg=True)


def test_update_identity_op_labels_and_snapshots_ahead_of_history() -> None:
    fx = _build_three_step_account()
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]
    state0: descriptor.DerivedAccountState = fx["derived"][0]  # type: ignore[index]
    raw = codec.encode_update_block(blocks[0])
    record = descriptor.UpdateRecord(update_nonce=1, op="REPLACE", block_bytes=raw)

    # The same block under another op label conflicts: one of the two records misnames it.
    with pytest.raises(descriptor.EquivocationError, match="candidate op=ADD"):
        descriptor.check_no_equivocation([record], dataclasses.replace(record, op="ADD"))

    # The same signed update under another transport opening (another root) is the same update.
    other_root = bytes.fromhex("42" * 32)
    x = crypto.x_hash(other_root, state0.salt)
    opening = dataclasses.replace(
        blocks[0].opening, x=x, c=crypto.config_commitment(state0.n, state0.slot_hashes, x)
    )
    moved = codec.rebuild_update_block_opening(
        blocks[0], new_opening=opening, new_pq_root=other_root, new_old_salt=state0.salt
    )
    moved_raw = codec.encode_update_block(moved)
    assert moved_raw != raw
    assert descriptor.update_identity(moved_raw) == descriptor.update_identity(raw)
    descriptor.check_no_equivocation([record], dataclasses.replace(record, block_bytes=moved_raw))
    with pytest.raises(descriptor.DescriptorError, match="trailing"):
        descriptor.update_identity(raw + b"\x00")

    # A snapshot whose pq_epoch no state of the history reaches is ahead of it.
    state3: descriptor.DerivedAccountState = fx["derived"][3]  # type: ignore[index]
    ahead = descriptor.NetworkSnapshot(
        chain_id=1,
        block_number=45,
        block_hash=bytes.fromhex("99" * 32),
        update_nonce=3,
        pq_epoch=1,
        commitment=state3.commitment,
        pq_root=bytes.fromhex("12" * 32),
        mode_pq=False,
    )
    with pytest.raises(descriptor.DescriptorError, match="snapshot pq_epoch ahead of descriptor history"):
        descriptor.validate_descriptor(dataclasses.replace(_three_step_descriptor(fx), snapshots=(ahead,)))
    certified_desc = _certified_descriptor()
    cert_ahead = dataclasses.replace(ahead, update_nonce=1, pq_epoch=3)
    with pytest.raises(descriptor.DescriptorError, match="snapshot pq_epoch ahead of descriptor history"):
        descriptor.validate_descriptor(dataclasses.replace(certified_desc, snapshots=(cert_ahead,)))

    # The export refuses a view whose verified live epoch is ahead of the certificates it lists.
    account, _, _, _, _ = _signed_certified_history()
    rpc = FakeRpcClient(head_block=45)
    _seed_certified_rpc(rpc, with_replace=False)
    view = chain.reconstruct_chain_state(rpc, account, _deployment())
    with pytest.raises(signers.SignerError, match="ahead of the certificates"):
        signers.export_descriptor_from_view(dataclasses.replace(view, pq_changes=()), deployment=_deployment())


class _CountingEth:
    """`eth` double whose `get_transaction` raises the queued errors in order, then answers a mined transaction."""

    def __init__(self, errors: list[Exception]) -> None:
        self._errors = errors
        self.calls = 0

    def get_transaction(self, tx_hash: str) -> dict[str, object]:
        self.calls += 1
        if self._errors:
            raise self._errors.pop(0)
        return {"to": "0x" + "11" * 20, "blockNumber": 7, "input": "0x"}


class _CountingWeb3:
    def __init__(self, errors: list[Exception]) -> None:
        self.eth = _CountingEth(errors)


def _http_error(status: int) -> requests.exceptions.HTTPError:
    response = requests.Response()
    response.status_code = status
    return requests.exceptions.HTTPError(f"HTTP {status}", response=response)


def test_web3_client_validates_backoff_and_retries_transient_http_statuses_only() -> None:
    for bad in (-1, -0.5, math.nan, math.inf, -math.inf, "1", True, None):
        with pytest.raises(ValueError, match="backoff_seconds"):
            chain.Web3RpcClient(_CountingWeb3([]), backoff_seconds=bad)  # type: ignore[arg-type]
    for bad_attempts in (0, -1, True, 1.0):
        with pytest.raises(ValueError, match="max_attempts"):
            chain.Web3RpcClient(_CountingWeb3([]), max_attempts=bad_attempts)  # type: ignore[arg-type]
    for good in (0, 0.0, 0.25, 2):
        chain.Web3RpcClient(_CountingWeb3([]), backoff_seconds=good)  # type: ignore[arg-type]

    tx_hash = bytes.fromhex("ab" * 32)
    # 429 and 5xx are transient: retried with a doubling wait, until an answer or the attempts run out.
    for statuses in ((429,), (503, 500)):
        waits: list[float] = []
        web3 = _CountingWeb3([_http_error(status) for status in statuses])
        client = chain.Web3RpcClient(web3, sleep=waits.append, backoff_seconds=0.25)  # type: ignore[arg-type]
        tx = client.get_tx(tx_hash)
        assert tx is not None and tx.block_number == 7
        assert waits == [0.25, 0.5][: len(statuses)]
        assert web3.eth.calls == len(statuses) + 1
    waits = []
    web3 = _CountingWeb3([_http_error(502)] * 3)
    client = chain.Web3RpcClient(web3, sleep=waits.append, backoff_seconds=0.25)  # type: ignore[arg-type]
    with pytest.raises(chain.ChainError, match="HTTP 502"):
        client.get_tx(tx_hash)
    assert (web3.eth.calls, waits) == (3, [0.25, 0.5])

    # Any other 4xx is the answer of the node: never retried.
    for status in (400, 401, 404):
        waits = []
        web3 = _CountingWeb3([_http_error(status)])
        client = chain.Web3RpcClient(web3, sleep=waits.append)  # type: ignore[arg-type]
        with pytest.raises(chain.ChainError, match=f"HTTP {status}"):
            client.get_tx(tx_hash)
        assert (web3.eth.calls, waits) == (1, [])


def test_merge_is_commutative_across_transport_openings_around_a_certificate() -> None:
    account, _, change, block, (state0, _, state1) = _signed_certified_history()
    desc = _certified_descriptor()

    # Copy A ran the REPLACE before any certificate: the same signed block travels under the birth root R1.
    birth_x = crypto.x_hash(state0.pq_root, state0.salt)
    birth_opening = dataclasses.replace(block.opening, x=birth_x, c=state0.commitment)
    block_a = codec.rebuild_update_block_opening(
        block, new_opening=birth_opening, new_pq_root=state0.pq_root, new_old_salt=state0.salt
    )
    anchor_a = descriptor.TxAnchor(chain_id=10, block_number=30, tx_hash=bytes.fromhex("a1" * 32))
    record_a = descriptor.UpdateRecord(
        update_nonce=1, op="REPLACE", block_bytes=codec.encode_update_block(block_a), published_on=(anchor_a,)
    )
    desc_a = dataclasses.replace(desc, updates=(record_a,), pq_changes=())
    assert descriptor.validate_descriptor(desc_a).pq_root == state0.pq_root
    # Copy B ran the certificate alone; copy C ran the REPLACE, then the certificate.
    desc_b = dataclasses.replace(desc, updates=())
    desc_c = dataclasses.replace(desc_a, pq_changes=(dataclasses.replace(change, after_update_nonce=1),))
    assert descriptor.validate_descriptor(desc_c).pq_epoch == 2

    expected_update = dataclasses.replace(desc.updates[0], published_on=(anchor_a,))
    for left, right in ((desc_a, desc_b), (desc_a, desc), (desc_c, desc), (desc_c, desc_b)):
        merged = signers.merge_descriptors(left, right)
        assert merged == signers.merge_descriptors(right, left)
        # The certificate keeps its earliest place, and the REPLACE is delivered under the root it writes.
        assert merged.pq_changes == (change,)
        assert merged.updates == (expected_update,)
        assert descriptor.validate_descriptor(merged) == state1
    assert merged.account == account
