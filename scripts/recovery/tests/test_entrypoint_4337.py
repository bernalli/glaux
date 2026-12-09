"""ERC-4337 EntryPoint v0.7 delivery path of the chain reader: `handleOps` and `handleAggregatedOps` bundles."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

import eth_abi
import pytest

from scripts.recovery import chain, codec, crypto, descriptor
from scripts.recovery.tests.test_chain import (
    FakeRpcClient,
    _build_three_step_account,
    _configured_log,
    _key_changed_log_data,
    _pack_state_word,
    _seed_bare_clone,
    _sig,
)

BENEFICIARY = "0x" + "be" * 20
AGGREGATOR = "0x" + "a9" * 20
FOREIGN_SENDER = bytes.fromhex("0f" * 20)
TX_HASH = bytes.fromhex("e7" * 32)
BLOCK = 10
VALID_UNTIL = 2_000_000_000


def _user_op(
    sender: bytes, *, init_code: bytes = b"", call_data: bytes = b"", signature: bytes = b""
) -> tuple[object, ...]:
    """Return a v0.7 `PackedUserOperation`; its nonce, gas words and paymaster carry no artifact."""
    return ("0x" + sender.hex(), 7, init_code, call_data, b"\x11" * 32, 21_000, b"\x22" * 32, b"", signature)


def _handle_ops(*ops: tuple[object, ...]) -> bytes:
    return crypto.SEL_HANDLE_OPS + eth_abi.encode(crypto.HANDLE_OPS_ABI, [list(ops), BENEFICIARY])


def _init_code(fx: dict[str, Any]) -> bytes:
    """Return the `initCode` that creates the account through `GlauxEntry` and forwards no account call."""
    payload = codec.EntryPayload(c=fx["opening0"].c, birth=fx["birth_seg"], account_calldata=b"")
    return fx["deployment"].entry + codec.encode_entry_payload(payload)


def _userop_signature(opening: codec.CurveOpening, birth: codec.BirthSegment | None = None) -> bytes:
    """Encode `validUntil(5) || CurveOpening || CurveSig || CurveSig || BirthSegment?` with placeholder votes."""
    sig0, sig1 = _sig(opening.kind0, 0x61), _sig(opening.kind1, 0x63)
    payload = codec.UserOpSignature(valid_until=VALID_UNTIL, opening=opening, sig0=sig0, sig1=sig1, birth=birth)
    return codec.encode_userop_signature(payload)


def _execute4337(expected: descriptor.DerivedAccountState, *self_calls: bytes) -> bytes:
    """Encode `execute4337WithCallGas` over `expected`, sending every item of `self_calls` to that account."""
    account = expected.account
    calls = tuple(crypto.CallSpec(to=account, value=0, min_call_gas=100_000, data=data) for data in self_calls)
    payload = codec.Execute4337Payload(
        expected_config=expected.commitment, expected_update_nonce=expected.update_nonce, calls=calls
    )
    return codec.encode_execute4337_calldata(payload)


def _user_op_event_log(
    sender: bytes,
    *,
    success: bool = True,
    nonce: int = 7,
    block_number: int = BLOCK,
    tx_hash: bytes = TX_HASH,
    log_index: int = 99,
    user_op_hash: bytes = b"\xaa" * 32,
    paymaster: bytes = crypto.ZERO_ADDRESS,
) -> chain.RpcLog:
    """Return the EntryPoint v0.7 `UserOperationEvent` of one user operation of `sender`, without gas figures."""
    topics = (crypto.TOPIC_USER_OP_EVENT, user_op_hash, b"\x00" * 12 + sender, b"\x00" * 12 + paymaster)
    data = eth_abi.encode(["uint256", "bool", "uint256", "uint256"], [nonce, success, 0, 0])
    return chain.RpcLog(
        address=crypto.ENTRYPOINT,
        topics=topics,
        data=data,
        block_number=block_number,
        tx_hash=tx_hash,
        log_index=log_index,
    )


def _seeded_rpc(
    fx: dict[str, Any],
    input_data: bytes,
    updates: Sequence[codec.UpdateBlock] = (),
    published: codec.HashOpening | None = None,
    *,
    op_success: Sequence[bool] = (True,),
    published_first: Sequence[codec.HashOpening] = (),
) -> FakeRpcClient:
    """Return an RPC double whose only transaction is an EntryPoint call that emitted the logs of the account.

    The logs of the account are the birth `Configured`, the `Configured` of each item of `published_first`, one
    `KeyChanged` per REPLACE block of `updates`, then the `Configured` of `published`. The EntryPoint adds one
    `UserOperationEvent` of the account per flag of `op_success`, in bundle order. The live state is the one the
    three-step history reaches after `len(updates)` updates.
    """
    account = fx["account"]
    rpc = FakeRpcClient(head_block=30)
    final = fx["derived"][len(updates)]
    state_word = _pack_state_word(final.commitment, update_nonce=len(updates), rotated=True, anchored=True)
    _seed_bare_clone(rpc, account, fx["deployment"], state_word)
    rpc.txs[TX_HASH] = chain.RpcTx(tx_hash=TX_HASH, to=crypto.ENTRYPOINT, input_data=input_data, block_number=BLOCK)
    log_index = 0
    for opening in (fx["opening0"], *published_first):
        rpc.logs.append(_configured_log(account, opening, block_number=BLOCK, tx_hash=TX_HASH, log_index=log_index))
        log_index += 1
    for nonce, block in enumerate(updates, start=1):
        subject = crypto.slot_hash(block.new_kind, block.new_key)
        data = _key_changed_log_data(nonce, block.op, block.index, subject, block.new_salt)
        topics = (crypto.TOPIC_KEY_CHANGED,)
        rpc.logs.append(chain.RpcLog(account, topics, data, block_number=BLOCK, tx_hash=TX_HASH, log_index=log_index))
        log_index += 1
    if published is not None:
        rpc.logs.append(_configured_log(account, published, block_number=BLOCK, tx_hash=TX_HASH, log_index=log_index))
        log_index += 1
    for flag in op_success:
        rpc.logs.append(_user_op_event_log(account, success=flag, log_index=log_index))
        log_index += 1
    return rpc


def test_reconstruct_entrypoint_v07_handle_ops_initcode_and_execute4337_self_calls() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0, _, state2, _ = fx["derived"]
    b1, b2, b3 = fx["blocks"]

    # After b1 and b2 the account holds state 2, the configuration that b3 opens: its opening serves the spend.
    spend = codec.SpendPayload(
        valid_until=VALID_UNTIL,
        opening=b3.opening,
        sig0=_sig(b3.opening.kind0, 0x51),
        sig1=_sig(b3.opening.kind1, 0x53),
        calls=(crypto.CallSpec(to=FOREIGN_SENDER, value=1, min_call_gas=25_000, data=b""),),
    )
    update_and_spend = codec.encode_update_and_spend_calldata(
        codec.UpdateAndSpendPayload(updates=(b1, b2), spend=spend)
    )
    opening2 = dataclasses.replace(
        fx["opening0"],
        slot_hashes=state2.slot_hashes,
        salt=state2.salt,
        x=crypto.x_hash(state2.pq_root, state2.salt),
        c=state2.commitment,
    )
    publish = crypto.SEL_PUBLISH + codec.encode_hash_opening(opening2)
    op = _user_op(
        account,
        init_code=_init_code(fx),
        call_data=_execute4337(state0, update_and_spend, publish),
        signature=_userop_signature(b1.opening),
    )
    rpc = _seeded_rpc(fx, _handle_ops(op), (b1, b2), opening2)

    view = chain.reconstruct_chain_state(rpc, account, dep, verify_signatures=True)
    anchor = descriptor.TxAnchor(chain_id=rpc.chain_id(), block_number=BLOCK, tx_hash=TX_HASH)
    assert view.needs_birth is False
    assert view.state is not None and view.state.update_nonce == 2
    assert view.birth == descriptor.BirthRecord(state0.commitment, fx["birth_bytes"], anchor)
    assert [(u.update_nonce, u.op, u.published_on) for u in view.updates] == [
        (1, "REPLACE", (anchor,)),
        (2, "REPLACE", (anchor,)),
    ]
    assert [u.block_bytes for u in view.updates] == [codec.encode_update_block(b) for b in (b1, b2)]
    assert [(evt.tx_hash, evt.log_index, evt.salt) for evt in view.published_configs] == [(TX_HASH, 3, state2.salt)]


def test_reconstruct_entrypoint_v07_signature_trailing_birth_segment() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0 = fx["derived"][0]

    # No initCode: `validateUserOp` initializes the untouched account from the segment appended to the signature.
    signature = _userop_signature(fx["blocks"][0].opening, birth=fx["birth_seg"])
    parsed_birth = codec.parse_userop_signature(signature).birth
    assert parsed_birth is not None
    assert codec.encode_birth_segment(parsed_birth) == fx["birth_bytes"]
    assert signature.endswith(fx["birth_bytes"])
    op = _user_op(account, call_data=_execute4337(state0), signature=signature)
    rpc = _seeded_rpc(fx, _handle_ops(op))

    view = chain.reconstruct_chain_state(rpc, account, dep)
    anchor = descriptor.TxAnchor(chain_id=rpc.chain_id(), block_number=BLOCK, tx_hash=TX_HASH)
    assert view.needs_birth is False
    assert view.birth == descriptor.BirthRecord(state0.commitment, fx["birth_bytes"], anchor)
    assert view.updates == ()
    assert view.published_configs == ()


def test_reconstruct_entrypoint_v07_handle_aggregated_ops_ignores_other_senders() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0, state1, _, _ = fx["derived"]
    b1, b2, b3 = fx["blocks"]

    # The foreign operation sends `config(b3)` to the account. It is no operation of the account and it emitted no
    # log: read as an artifact, b3 would take the position of b1 and the reconstruction would fail.
    foreign = _user_op(FOREIGN_SENDER, call_data=_execute4337(state0, codec.encode_config_calldata(b3)))
    own_birth = _user_op(
        account, init_code=_init_code(fx), call_data=_execute4337(state0, codec.encode_config_calldata(b1))
    )
    own_next = _user_op(account, call_data=_execute4337(state1, codec.encode_config_calldata(b2)))
    groups = [([foreign, own_birth], AGGREGATOR, b"\xa9" * 96), ([own_next], "0x" + crypto.ZERO_ADDRESS.hex(), b"")]
    input_data = crypto.SEL_HANDLE_AGGREGATED_OPS + eth_abi.encode(
        crypto.HANDLE_AGGREGATED_OPS_ABI, [groups, BENEFICIARY]
    )
    # The account has two operations in the bundle, so the EntryPoint emitted two events for it. The event of the
    # foreign operation names another sender: it is not counted among them.
    rpc = _seeded_rpc(fx, input_data, (b1, b2), op_success=(True, True))
    rpc.logs.append(_user_op_event_log(FOREIGN_SENDER, log_index=50, user_op_hash=b"\x0f" * 32))

    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.birth is not None
    assert view.birth.segment_bytes == fx["birth_bytes"]
    assert [u.update_nonce for u in view.updates] == [1, 2]
    assert [u.block_bytes for u in view.updates] == [codec.encode_update_block(b) for b in (b1, b2)]
    assert view.published_configs == ()


def test_reconstruct_entrypoint_v07_rejects_malformed_calldata_and_tampered_signature() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0 = fx["derived"][0]
    b1 = fx["blocks"][0]

    # A bundle selector over an undecodable body fails closed instead of reading as a transaction without artifacts.
    rpc_malformed = _seeded_rpc(fx, crypto.SEL_HANDLE_OPS + b"\x01\x02")
    with pytest.raises(chain.ChainError, match="malformed EntryPoint calldata"):
        chain.reconstruct_chain_state(rpc_malformed, account, dep)

    def bundle_rpc(block: codec.UpdateBlock) -> FakeRpcClient:
        call_data = _execute4337(state0, codec.encode_config_calldata(block))
        return _seeded_rpc(fx, _handle_ops(_user_op(account, init_code=_init_code(fx), call_data=call_data)), (b1,))

    # One flipped bit in the vote of slot 2: the block still matches its KeyChanged log field by field.
    flipped_r = b1.sig0.word0[:-1] + bytes([b1.sig0.word0[-1] ^ 0x01])
    tampered = dataclasses.replace(b1, sig0=dataclasses.replace(b1.sig0, word0=flipped_r))
    intact = chain.reconstruct_chain_state(bundle_rpc(b1), account, dep)
    assert [u.block_bytes for u in intact.updates] == [codec.encode_update_block(b1)]
    with pytest.raises(descriptor.DescriptorError, match="update_nonce=1 vote of slot 2 is not a valid"):
        chain.reconstruct_chain_state(bundle_rpc(tampered), account, dep)
    unverified = chain.reconstruct_chain_state(bundle_rpc(tampered), account, dep, verify_signatures=False)
    assert [u.block_bytes for u in unverified.updates] == [codec.encode_update_block(tampered)]


def test_reconstruct_entrypoint_v07_multiple_publish_config_in_single_batch() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0, state1, _, _ = fx["derived"]
    b1 = fx["blocks"][0]
    opening0 = fx["opening0"]
    opening1 = dataclasses.replace(
        opening0,
        slot_hashes=state1.slot_hashes,
        salt=state1.salt,
        x=crypto.x_hash(state1.pq_root, state1.salt),
        c=state1.commitment,
    )

    # One batch publishes state 0, applies b1, then publishes state 1. With the birth of the `initCode` the
    # transaction emits three Configured logs: a reader that notes only whether a transaction publishes, without
    # counting its publications, cannot account for them.
    batch = _execute4337(
        state0,
        crypto.SEL_PUBLISH + codec.encode_hash_opening(opening0),
        codec.encode_config_calldata(b1),
        crypto.SEL_PUBLISH + codec.encode_hash_opening(opening1),
    )
    op = _user_op(account, init_code=_init_code(fx), call_data=batch, signature=_userop_signature(b1.opening))
    rpc = _seeded_rpc(fx, _handle_ops(op), (b1,), opening1, published_first=(opening0,))
    # Log order of the transaction: birth, publication of state 0, KeyChanged of b1, publication of state 1.
    configured = [log for log in rpc.logs if log.topics[0] == crypto.TOPIC_CONFIGURED]
    assert [log.log_index for log in configured] == [0, 1, 3]

    view = chain.reconstruct_chain_state(rpc, account, dep)
    anchor = descriptor.TxAnchor(chain_id=rpc.chain_id(), block_number=BLOCK, tx_hash=TX_HASH)
    assert view.needs_birth is False
    assert view.state is not None and view.state.update_nonce == 1
    # The first Configured log is the birth. It is no publication, although the second log repeats its content.
    assert view.birth == descriptor.BirthRecord(state0.commitment, fx["birth_bytes"], anchor)
    assert len(view.updates) == 1
    assert [(u.update_nonce, u.block_bytes) for u in view.updates] == [(1, codec.encode_update_block(b1))]
    assert len(view.published_configs) == 2
    assert state0.salt != state1.salt
    assert [(evt.log_index, evt.salt) for evt in view.published_configs] == [(1, state0.salt), (3, state1.salt)]


def test_reconstruct_entrypoint_v07_reverted_publish_preserves_birth() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0 = fx["derived"][0]

    # The `initCode` creates and initializes the account during validation, which stays committed. The batch would
    # publish the birth configuration, but it reverted: the only Configured log of the transaction is the birth.
    publish = crypto.SEL_PUBLISH + codec.encode_hash_opening(fx["opening0"])
    op = _user_op(account, init_code=_init_code(fx), call_data=_execute4337(state0, publish))
    input_data = _handle_ops(op)

    # The calldata alone names a birth and a publication: it does not tell that the publication never ran.
    tx = chain.RpcTx(tx_hash=TX_HASH, to=crypto.ENTRYPOINT, input_data=input_data, block_number=BLOCK)
    birth_art, updates_art, publishes = chain.extract_tx_artifacts(tx, account, dep)
    assert birth_art is not None
    assert updates_art == ()
    assert publishes is True

    view = chain.reconstruct_chain_state(_seeded_rpc(fx, input_data, op_success=(False,)), account, dep)
    anchor = descriptor.TxAnchor(chain_id=11155111, block_number=BLOCK, tx_hash=TX_HASH)
    assert view.needs_birth is False
    assert view.state is not None and view.state.update_nonce == 0
    assert view.birth == descriptor.BirthRecord(state0.commitment, fx["birth_bytes"], anchor)
    assert view.updates == ()
    assert view.published_configs == ()

    # Read as executed, the calldata ran one publication more than the transaction has Configured logs: the first
    # log is still the birth, and the publication that left no log fails the read.
    with pytest.raises(chain.StateMismatchError, match="carries 1 Configured logs, inconsistent with its calldata"):
        chain.reconstruct_chain_state(_seeded_rpc(fx, input_data), account, dep)


def test_reconstruct_entrypoint_v07_reverted_second_op_update_ignored() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0, state1, _, _ = fx["derived"]
    b1, b2, _ = fx["blocks"]

    # Two operations of the account in one bundle. The first creates the account and applies b1; the batch of the
    # second carries b2 and reverted, so b2 left no KeyChanged log and the account stays at updateNonce 1.
    op1 = _user_op(account, init_code=_init_code(fx), call_data=_execute4337(state0, codec.encode_config_calldata(b1)))
    op2 = _user_op(account, call_data=_execute4337(state1, codec.encode_config_calldata(b2)))
    input_data = _handle_ops(op1, op2)

    # The calldata alone carries both blocks: it does not tell that b2 never ran.
    tx = chain.RpcTx(tx_hash=TX_HASH, to=crypto.ENTRYPOINT, input_data=input_data, block_number=BLOCK)
    blind_updates = chain.extract_tx_artifacts(tx, account, dep)[1]
    assert [item[0] for item in blind_updates] == [codec.encode_update_block(b) for b in (b1, b2)]

    view = chain.reconstruct_chain_state(_seeded_rpc(fx, input_data, (b1,), op_success=(True, False)), account, dep)
    assert view.state is not None and view.state.update_nonce == 1
    assert view.birth is not None
    assert view.birth.segment_bytes == fx["birth_bytes"]
    assert len(view.updates) == 1
    assert [(u.update_nonce, u.block_bytes) for u in view.updates] == [(1, codec.encode_update_block(b1))]
    assert view.published_configs == ()

    # The flags bind to the operations in bundle order. Swapped, b2 is read in place of b1 and meets its log.
    swapped = _seeded_rpc(fx, input_data, (b1,), op_success=(False, True))
    with pytest.raises(chain.StateMismatchError, match="disagrees with KeyChanged"):
        chain.reconstruct_chain_state(swapped, account, dep)


def test_reconstruct_entrypoint_v07_mismatched_user_op_event_count_fails_closed() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0 = fx["derived"][0]
    b1 = fx["blocks"][0]

    call_data = _execute4337(state0, codec.encode_config_calldata(b1))
    input_data = _handle_ops(_user_op(account, init_code=_init_code(fx), call_data=call_data))

    # Control: one operation of the account, one event.
    intact = chain.reconstruct_chain_state(_seeded_rpc(fx, input_data, (b1,)), account, dep)
    assert [u.update_nonce for u in intact.updates] == [1]

    # A node that withholds the event, or serves one too many, leaves the outcome of the operation unknown: the
    # reader does not guess which `callData` ran.
    for flags in ((), (True, True)):
        rpc = _seeded_rpc(fx, input_data, (b1,), op_success=flags)
        message = f"carries 1 user operations of the account, {len(flags)} UserOperationEvent logs"
        with pytest.raises(chain.StateMismatchError, match=message):
            chain.reconstruct_chain_state(rpc, account, dep)


def test_reconstruct_entrypoint_v07_ignores_sel_init_inside_execute4337() -> None:
    fx = _build_three_step_account()
    account, dep = fx["account"], fx["deployment"]
    state0 = fx["derived"][0]
    init_calldata = crypto.SEL_INIT + fx["birth_bytes"]

    # Sent to the account in a transaction of its own, this calldata is a birth.
    direct = chain.RpcTx(tx_hash=TX_HASH, to=account, input_data=init_calldata, block_number=BLOCK)
    direct_birth = chain.extract_tx_artifacts(direct, account, dep)[0]
    assert direct_birth is not None
    assert direct_birth[0] == fx["birth_bytes"]

    # The batch runs only on an anchored account and `glaux.initialize` only on an untouched one: the same calldata
    # as a self-call of the batch always reverts, so it is never a birth, whatever the EntryPoint reports.
    op = _user_op(account, call_data=_execute4337(state0, init_calldata))
    input_data = _handle_ops(op)
    bundle = chain.RpcTx(tx_hash=TX_HASH, to=crypto.ENTRYPOINT, input_data=input_data, block_number=BLOCK)
    assert chain.extract_tx_artifacts(bundle, account, dep) == (None, (), False)

    # A Configured log in that transaction has no birth to bind to: the reconstruction fails closed. The node
    # served the transaction, so the error names an unparsed delivery and does not blame pruned history.
    with pytest.raises(chain.PrunedHistoryError, match="lacks birth calldata") as excinfo:
        chain.reconstruct_chain_state(_seeded_rpc(fx, input_data), account, dep)
    assert type(excinfo.value) is chain.IndirectDeliveryError
    assert "pruned" not in str(excinfo.value)
