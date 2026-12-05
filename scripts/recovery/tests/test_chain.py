"""Tests for independent RPC chain inspection, history reconstruction, and topic0 discovery."""

from __future__ import annotations

from collections.abc import Sequence

import eth_abi
import pytest

from scripts.recovery import chain, codec, crypto, descriptor

DEPLOYER = crypto.NICK
IMPL = bytes.fromhex("f1" * 20)
ENTRY = bytes.fromhex("e2" * 20)
P256_SOFT = bytes.fromhex("a3" * 20)
SLH_VERIFIER = bytes.fromhex("a4" * 20)
CHECKS = bytes.fromhex("a5" * 20)
COLD = bytes.fromhex("a6" * 20)

KEY_A = bytes.fromhex("01" * 64)
KEY_B = bytes.fromhex("02" * 64)
KEY_C = bytes.fromhex("11" * 20)
KEY_D = bytes.fromhex("22" * 20)
KEY_E = bytes.fromhex("33" * 20)
KEY_F = bytes.fromhex("44" * 20)

SALT_0 = crypto.ZERO_WORD
SALT_1 = bytes.fromhex("10" * 32)
SALT_2 = bytes.fromhex("20" * 32)
SALT_3 = bytes.fromhex("30" * 32)

BLOCK_HASH_HEAD = bytes.fromhex("99" * 32)


def _sig(kind: int, marker: int) -> codec.CurveSig:
    if kind == crypto.KIND_P256_WEBAUTHN:
        return codec.CurveSig(
            kind=kind,
            word0=bytes([marker]) * 32,
            word1=bytes([marker + 1]) * 32,
            authenticator_data=bytes([0x41]) * 37,
            client_data_fields=b'"origin":"https://example.invalid"',
        )
    return codec.CurveSig(kind=kind, word0=bytes([marker]) * 32, word1=bytes([marker + 1]) * 32)


def _deployment() -> descriptor.DeploymentRef:
    return descriptor.DeploymentRef(
        deployer=DEPLOYER,
        implementation=IMPL,
        entry=ENTRY,
        p256_soft=P256_SOFT,
        slh_verifier=SLH_VERIFIER,
        checks=CHECKS,
        cold=COLD,
        init_hash=crypto.init_hash(IMPL),
    )


def _configured_log_data(
    n: int,
    slot_hashes: Sequence[bytes],
    pq_epoch: int,
    key_ids: Sequence[bytes],
    salt: bytes,
) -> bytes:
    padded = list(slot_hashes) + [crypto.ZERO_WORD] * (4 - len(slot_hashes))
    return eth_abi.encode(
        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
        [n, padded, pq_epoch, list(key_ids), salt],
    )


def _key_changed_log_data(
    update_nonce: int,
    op: int,
    index: int,
    subject: bytes,
    new_salt: bytes,
) -> bytes:
    return eth_abi.encode(
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
        [update_nonce, op, index, subject, new_salt],
    )


def _pack_state_word(
    commitment: bytes,
    *,
    spend_nonce: int = 0,
    update_nonce: int = 0,
    mode_pq: bool = False,
    lock: bool = False,
    rotated: bool = False,
    upgraded: bool = False,
    anchored: bool = True,
) -> int:
    c_int = int.from_bytes(commitment, "big")
    high192 = c_int & ~crypto.LOW64_MASK
    flags = 0
    if mode_pq:
        flags |= crypto.MODE_PQ
    if lock:
        flags |= crypto.LOCK
    if rotated:
        flags |= crypto.ROTATED
    if upgraded:
        flags |= crypto.UPGRADED
    if anchored:
        flags |= crypto.ANCHORED
    return high192 | flags | (update_nonce << crypto.UPDATE_NONCE_SHIFT) | spend_nonce


class FakeRpcClient:
    """In-memory deterministic `RpcClient` test double."""

    def __init__(
        self,
        *,
        chain_id: int = 11155111,
        head_block: int = 50,
        head_hash: bytes = BLOCK_HASH_HEAD,
    ) -> None:
        self._chain_id = chain_id
        self._head_block = head_block
        self._head_hash = head_hash
        self.codes: dict[bytes, bytes] = {}
        self.calls: dict[tuple[bytes, bytes], bytes] = {}
        self.logs: list[chain.RpcLog] = []
        self.txs: dict[bytes, chain.RpcTx] = {}
        self.get_logs_error: Exception | None = None
        self.recorded_log_ranges: list[tuple[int, int]] = []

    def chain_id(self) -> int:
        return self._chain_id

    def latest_block(self) -> tuple[int, bytes]:
        return self._head_block, self._head_hash

    def get_code(self, address: bytes) -> bytes:
        return self.codes.get(address, b"")

    def eth_call(self, to: bytes, data: bytes) -> bytes:
        if (to, data) not in self.calls:
            raise chain.ChainError(f"missing eth_call stub for {to.hex()}:{data.hex()}")
        return self.calls[(to, data)]

    def get_logs(
        self,
        *,
        address: bytes | None,
        topics: Sequence[bytes | None],
        from_block: int,
        to_block: int,
    ) -> list[chain.RpcLog]:
        self.recorded_log_ranges.append((from_block, to_block))
        if self.get_logs_error is not None:
            raise self.get_logs_error
        out: list[chain.RpcLog] = []
        for log in self.logs:
            if not (from_block <= log.block_number <= to_block):
                continue
            if address is not None and log.address != address:
                continue
            if topics:
                matched = True
                for idx, want in enumerate(topics):
                    if want is None:
                        continue
                    if idx >= len(log.topics) or log.topics[idx] != want:
                        matched = False
                        break
                if not matched:
                    continue
            out.append(log)
        return sorted(out, key=lambda item: (item.block_number, item.log_index))

    def get_tx(self, tx_hash: bytes) -> chain.RpcTx | None:
        return self.txs.get(tx_hash)


def _build_three_step_account():
    dep = _deployment()
    keys = [
        (crypto.KIND_P256_RAW, KEY_A),
        (crypto.KIND_P256_WEBAUTHN, KEY_B),
        (crypto.KIND_SECP256K1_RAW, KEY_C),
        (crypto.KIND_SECP256K1_EIP712, KEY_D),
    ]
    hashes0 = tuple(crypto.slot_hash(k, m) for k, m in keys)
    key_ids0 = (crypto.ZERO_WORD,) * 4
    pq_root0 = crypto.ZERO_WORD
    x0 = crypto.x_hash(pq_root0, SALT_0)
    c0 = crypto.config_commitment(4, hashes0, x0)
    opening0 = codec.HashOpening(4, hashes0, 0, key_ids0, SALT_0, pq_root0, x0, c0)
    birth_proofs = tuple(
        codec.BirthCurveProof(kind=k, key=m, slot_hash=crypto.slot_hash(k, m), sig=_sig(k, 0x10 + idx))
        for idx, (k, m) in enumerate(keys)
    )
    birth_seg = codec.BirthSegment(opening0, birth_proofs, ())
    birth_bytes = codec.encode_birth_segment(birth_seg)
    account = crypto.create2_address(c0, dep.init_hash, dep.deployer)

    # Update 1: REPLACE slot 0 (KEY_A -> KEY_E), salt SALT_1
    co1 = codec.CurveOpening(4, 2, 3, keys[2][0], keys[2][1], keys[3][0], keys[3][1], hashes0, x0, c0)
    b1 = codec.UpdateBlock(
        opening=co1,
        sig0=_sig(co1.kind0, 0x21),
        sig1=_sig(co1.kind1, 0x22),
        op=crypto.OP_REPLACE,
        index=0,
        pq_root=pq_root0,
        old_salt=SALT_0,
        new_salt=SALT_1,
        new_kind=crypto.KIND_SECP256K1_RAW,
        new_key=KEY_E,
        possession_sig=_sig(crypto.KIND_SECP256K1_RAW, 0x23),
    )
    hashes1 = (crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E), hashes0[1], hashes0[2], hashes0[3])
    x1 = crypto.x_hash(pq_root0, SALT_1)
    c1 = crypto.config_commitment(4, hashes1, x1)

    # Update 2: REPLACE slot 1 (KEY_B -> KEY_F), salt SALT_2
    co2 = codec.CurveOpening(4, 2, 3, keys[2][0], keys[2][1], keys[3][0], keys[3][1], hashes1, x1, c1)
    b2 = codec.UpdateBlock(
        opening=co2,
        sig0=_sig(co2.kind0, 0x31),
        sig1=_sig(co2.kind1, 0x32),
        op=crypto.OP_REPLACE,
        index=1,
        pq_root=pq_root0,
        old_salt=SALT_1,
        new_salt=SALT_2,
        new_kind=crypto.KIND_SECP256K1_EIP712,
        new_key=KEY_F,
        possession_sig=_sig(crypto.KIND_SECP256K1_EIP712, 0x33),
    )
    hashes2 = (hashes1[0], crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_F), hashes1[2], hashes1[3])
    x2 = crypto.x_hash(pq_root0, SALT_2)
    c2 = crypto.config_commitment(4, hashes2, x2)

    # Update 3: REMOVE slot 3, salt SALT_3
    co3 = codec.CurveOpening(
        4, 0, 1, crypto.KIND_SECP256K1_RAW, KEY_E, crypto.KIND_SECP256K1_EIP712, KEY_F, hashes2, x2, c2
    )
    b3 = codec.UpdateBlock(
        opening=co3,
        sig0=_sig(co3.kind0, 0x41),
        sig1=_sig(co3.kind1, 0x42),
        op=crypto.OP_REMOVE,
        index=3,
        pq_root=pq_root0,
        old_salt=SALT_2,
        new_salt=SALT_3,
    )
    hashes3 = hashes2[:3]
    x3 = crypto.x_hash(pq_root0, SALT_3)
    c3 = crypto.config_commitment(3, hashes3, x3)

    return {
        "deployment": dep,
        "account": account,
        "birth_seg": birth_seg,
        "birth_bytes": birth_bytes,
        "opening0": opening0,
        "states": [
            (4, hashes0, pq_root0, SALT_0, c0),
            (4, hashes1, pq_root0, SALT_1, c1),
            (4, hashes2, pq_root0, SALT_2, c2),
            (3, hashes3, pq_root0, SALT_3, c3),
        ],
        "blocks": [b1, b2, b3],
    }


def _seed_three_step_rpc(rpc: FakeRpcClient, fx: dict[str, object]) -> dict[str, bytes]:
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    birth_seg: codec.BirthSegment = fx["birth_seg"]  # type: ignore[assignment]
    opening0: codec.HashOpening = fx["opening0"]  # type: ignore[assignment]
    states = fx["states"]  # type: ignore[assignment]
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]

    rpc.codes[account] = crypto.clone_runtime(dep.implementation)
    c3 = states[3][4]
    state_word = _pack_state_word(c3, spend_nonce=1, update_nonce=3, rotated=True, anchored=True)
    rpc.calls[(account, crypto.ABI_STATE)] = state_word.to_bytes(32, "big")
    rpc.calls[(account, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD

    # Tx1: GlauxEntry carrying birth + SEL_CONFIG(b1)
    tx1_hash = bytes.fromhex("aa" * 32)
    tx1_input = codec.encode_entry_payload(
        codec.EntryPayload(c=opening0.c, birth=birth_seg, account_calldata=codec.encode_config_calldata(blocks[0]))
    )
    rpc.txs[tx1_hash] = chain.RpcTx(tx_hash=tx1_hash, to=dep.entry, input_data=tx1_input, block_number=10)
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(4, opening0.slot_hashes, 0, opening0.key_ids, opening0.salt),
            block_number=10,
            tx_hash=tx1_hash,
            log_index=0,
        )
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(1, blocks[0].op, blocks[0].index, states[1][1][0], blocks[0].new_salt),
            block_number=10,
            tx_hash=tx1_hash,
            log_index=1,
        )
    )

    # Tx2: publishConfig on state 1 (must NOT be misclassified as birth!)
    tx2_hash = bytes.fromhex("bb" * 32)
    opening1 = codec.HashOpening(
        n=4,
        slot_hashes=states[1][1],
        pq_epoch=0,
        key_ids=opening0.key_ids,
        salt=SALT_1,
        pq_root=crypto.ZERO_WORD,
        x=crypto.x_hash(crypto.ZERO_WORD, SALT_1),
        c=states[1][4],
    )
    rpc.txs[tx2_hash] = chain.RpcTx(
        tx_hash=tx2_hash,
        to=account,
        input_data=crypto.SEL_PUBLISH + codec.encode_hash_opening(opening1),
        block_number=20,
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(4, states[1][1], 0, opening0.key_ids, SALT_1),
            block_number=20,
            tx_hash=tx2_hash,
            log_index=0,
        )
    )

    # Tx3: SEL_UPDATE_SPEND applying [b2, b3] plus a final spend
    tx3_hash = bytes.fromhex("cc" * 32)
    opening2 = codec.CurveOpening(
        n=4,
        i0=0,
        i1=1,
        kind0=crypto.KIND_SECP256K1_RAW,
        key0=KEY_E,
        kind1=crypto.KIND_SECP256K1_EIP712,
        key1=KEY_F,
        slot_hashes=states[2][1],
        x=crypto.x_hash(crypto.ZERO_WORD, SALT_2),
        c=states[2][4],
    )
    spend_tail = codec.SpendPayload(
        valid_until=2_000_000_000,
        opening=opening2,
        sig0=_sig(crypto.KIND_SECP256K1_RAW, 0x51),
        sig1=_sig(crypto.KIND_SECP256K1_EIP712, 0x52),
        calls=(crypto.CallSpec(to=KEY_C, value=1, min_call_gas=25_000, data=b""),),
    )
    rpc.txs[tx3_hash] = chain.RpcTx(
        tx_hash=tx3_hash,
        to=account,
        input_data=codec.encode_update_and_spend_calldata(
            codec.UpdateAndSpendPayload(updates=(blocks[1], blocks[2]), spend=spend_tail)
        ),
        block_number=35,
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(2, blocks[1].op, blocks[1].index, states[2][1][1], blocks[1].new_salt),
            block_number=35,
            tx_hash=tx3_hash,
            log_index=0,
        )
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(3, blocks[2].op, blocks[2].index, crypto.ZERO_WORD, blocks[2].new_salt),
            block_number=35,
            tx_hash=tx3_hash,
            log_index=1,
        )
    )
    return {"tx1": tx1_hash, "tx2": tx2_hash, "tx3": tx3_hash}


def test_decode_state_word_and_read_live_state_checks_clone_and_lengths() -> None:
    c_word = bytes.fromhex("aa" * 24 + "11" * 8)
    raw = _pack_state_word(c_word, spend_nonce=42, update_nonce=7, mode_pq=True, rotated=True, anchored=True)
    decoded = chain.decode_state_word(raw, bytes.fromhex("bb" * 32))
    assert decoded.nonce == 42
    assert decoded.update_nonce == 7
    assert decoded.mode_pq is True
    assert decoded.rotated is True
    assert decoded.anchored is True
    assert decoded.lock is False
    assert decoded.upgraded is False
    assert decoded.commitment_high_192 == c_word[:24]

    fx = _build_three_step_account()
    rpc = FakeRpcClient()
    deployed, live = chain.read_live_state(rpc, fx["account"], fx["deployment"])
    assert deployed is False
    assert live is None

    rpc.codes[fx["account"]] = b"\x60\x00"
    with pytest.raises(chain.InvalidCloneError, match="clone"):
        chain.read_live_state(rpc, fx["account"], fx["deployment"])

    rpc.codes[fx["account"]] = crypto.clone_runtime(fx["deployment"].implementation)
    rpc.calls[(fx["account"], crypto.ABI_STATE)] = b"\x00" * 31
    rpc.calls[(fx["account"], crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
    with pytest.raises(chain.ChainError, match="32 bytes"):
        chain.read_live_state(rpc, fx["account"], fx["deployment"])


def test_reconstruct_chain_state_undeployed_untouched_network() -> None:
    fx = _build_three_step_account()
    rpc = FakeRpcClient(head_block=12)
    view = chain.reconstruct_chain_state(rpc, fx["account"], fx["deployment"])
    assert view.deployed is False
    assert view.needs_birth is True
    assert view.state is None
    assert view.birth is None
    assert view.updates == ()
    assert view.pending_updates == ()
    assert view.reconstructed_from_descriptor is False


def test_reconstruct_chain_state_with_entry_birth_publish_config_and_multi_tx_updates() -> None:
    fx = _build_three_step_account()
    rpc = FakeRpcClient(head_block=45)
    txs = _seed_three_step_rpc(rpc, fx)

    view = chain.reconstruct_chain_state(rpc, fx["account"], fx["deployment"], chunk_size=20)
    assert view.deployed is True
    assert view.needs_birth is False
    assert view.reconstructed_from_descriptor is False
    assert view.state is not None
    assert view.state.update_nonce == 3
    assert view.state.nonce == 1
    assert view.birth is not None
    assert view.birth.segment_bytes == fx["birth_bytes"]
    assert view.birth.anchor is not None
    assert view.birth.anchor.tx_hash == txs["tx1"]
    assert len(view.updates) == 3
    assert [u.update_nonce for u in view.updates] == [1, 2, 3]
    assert [u.op for u in view.updates] == ["REPLACE", "REPLACE", "REMOVE"]
    assert view.updates[0].published_on[0].tx_hash == txs["tx1"]
    assert view.updates[1].published_on[0].tx_hash == txs["tx3"]
    assert view.updates[2].published_on[0].tx_hash == txs["tx3"]
    assert len(view.published_configs) == 1
    assert view.published_configs[0].salt == SALT_1
    assert rpc.recorded_log_ranges == [(0, 19), (20, 39), (40, 45), (0, 19), (20, 39), (40, 45)]


def test_reconstruct_chain_state_rejects_pruned_history_equivocation_and_mismatch() -> None:
    fx = _build_three_step_account()

    # Case 1a: missing birth transaction (pruned tx)
    rpc_missing_tx = FakeRpcClient(head_block=45)
    txs = _seed_three_step_rpc(rpc_missing_tx, fx)
    del rpc_missing_tx.txs[txs["tx1"]]
    with pytest.raises(chain.PrunedHistoryError, match="missing transaction"):
        chain.reconstruct_chain_state(rpc_missing_tx, fx["account"], fx["deployment"])

    # Case 1b: missing Configured log (pruned early logs)
    rpc_missing_log = FakeRpcClient(head_block=45)
    _seed_three_step_rpc(rpc_missing_log, fx)
    rpc_missing_log.logs = [log for log in rpc_missing_log.logs if log.block_number > 10]
    with pytest.raises(chain.PrunedHistoryError, match="birth Configured event missing"):
        chain.reconstruct_chain_state(rpc_missing_log, fx["account"], fx["deployment"])

    # Case 2: pruned RPC logs error
    rpc_pruned_err = FakeRpcClient(head_block=45)
    _seed_three_step_rpc(rpc_pruned_err, fx)
    rpc_pruned_err.get_logs_error = chain.PrunedHistoryError("history has been pruned")
    with pytest.raises(chain.PrunedHistoryError, match="pruned"):
        chain.reconstruct_chain_state(rpc_pruned_err, fx["account"], fx["deployment"])

    # Case 3: equivocating KeyChanged at update_nonce=2 with different block payload
    rpc_equiv = FakeRpcClient(head_block=45)
    _seed_three_step_rpc(rpc_equiv, fx)
    alt_salt = bytes.fromhex("ee" * 32)
    b2 = fx["blocks"][1]
    b2_alt = codec.UpdateBlock(
        opening=b2.opening,
        sig0=b2.sig0,
        sig1=b2.sig1,
        op=crypto.OP_REPLACE,
        index=1,
        pq_root=b2.pq_root,
        old_salt=b2.old_salt,
        new_salt=alt_salt,
        new_kind=b2.new_kind,
        new_key=b2.new_key,
        possession_sig=b2.possession_sig,
    )
    tx_alt = bytes.fromhex("dd" * 32)
    rpc_equiv.txs[tx_alt] = chain.RpcTx(
        tx_hash=tx_alt,
        to=fx["account"],
        input_data=codec.encode_config_calldata(b2_alt),
        block_number=36,
    )
    rpc_equiv.logs.append(
        chain.RpcLog(
            address=fx["account"],
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(2, b2_alt.op, b2_alt.index, fx["states"][2][1][1], alt_salt),
            block_number=36,
            tx_hash=tx_alt,
            log_index=0,
        )
    )
    with pytest.raises(descriptor.EquivocationError, match="conflicting"):
        chain.reconstruct_chain_state(rpc_equiv, fx["account"], fx["deployment"])

    # Case 4: live state commitment mismatch
    rpc_mismatch = FakeRpcClient(head_block=45)
    _seed_three_step_rpc(rpc_mismatch, fx)
    bad_word = _pack_state_word(bytes.fromhex("00" * 32), update_nonce=3, rotated=True, anchored=True)
    rpc_mismatch.calls[(fx["account"], crypto.ABI_STATE)] = bad_word.to_bytes(32, "big")
    with pytest.raises(chain.StateMismatchError, match="commitment"):
        chain.reconstruct_chain_state(rpc_mismatch, fx["account"], fx["deployment"])


def test_reconstruct_with_descriptor_untouched_lagging_pruned_and_mismatch() -> None:
    fx = _build_three_step_account()
    rpc = FakeRpcClient(head_block=50)
    txs = _seed_three_step_rpc(rpc, fx)

    desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version="0.1.1",
        account=fx["account"],
        deployment=fx["deployment"],
        birth=descriptor.BirthRecord(
            commitment=fx["opening0"].c,
            segment_bytes=fx["birth_bytes"],
            anchor=descriptor.TxAnchor(1, 10, txs["tx1"]),
        ),
        updates=tuple(
            descriptor.UpdateRecord(
                update_nonce=idx,
                op=crypto.OP_NAMES[block.op],
                block_bytes=codec.encode_update_block(block),
                published_on=(descriptor.TxAnchor(1, 10, txs["tx1"]),),
            )
            for idx, block in enumerate(fx["blocks"], start=1)
        ),
        snapshots=(
            descriptor.NetworkSnapshot(
                chain_id=1,
                block_number=45,
                block_hash=BLOCK_HASH_HEAD,
                update_nonce=3,
                pq_epoch=0,
                commitment=fx["states"][3][4],
                pq_root=crypto.ZERO_WORD,
                mode_pq=False,
            ),
        ),
    )

    # Case 1: Untouched network -> needs_birth=True and all 3 updates pending
    rpc_untouched = FakeRpcClient(chain_id=8453, head_block=100)
    view_untouched = chain.reconstruct_with_descriptor(rpc_untouched, desc)
    assert view_untouched.deployed is False
    assert view_untouched.needs_birth is True
    assert view_untouched.reconstructed_from_descriptor is True
    assert len(view_untouched.pending_updates) == 3

    # Case 2: Lagging copy at update_nonce=1 EVEN WITH PRUNED RPC LOGS -> 2 pending updates
    rpc_lagging = FakeRpcClient(chain_id=42161, head_block=80)
    rpc_lagging.codes[fx["account"]] = crypto.clone_runtime(fx["deployment"].implementation)
    rpc_lagging.calls[(fx["account"], crypto.ABI_STATE)] = _pack_state_word(
        fx["states"][1][4], update_nonce=1, rotated=True, anchored=True
    ).to_bytes(32, "big")
    rpc_lagging.calls[(fx["account"], crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
    rpc_lagging.get_logs_error = chain.PrunedHistoryError("eth_getLogs pruned")

    view_lagging = chain.reconstruct_with_descriptor(rpc_lagging, desc)
    assert view_lagging.deployed is True
    assert view_lagging.needs_birth is False
    assert view_lagging.reconstructed_from_descriptor is True
    assert [u.update_nonce for u in view_lagging.updates] == [1]
    assert [u.update_nonce for u in view_lagging.pending_updates] == [2, 3]

    # Case 3: Chain update_nonce ahead of descriptor -> StateMismatchError
    rpc_ahead = FakeRpcClient(chain_id=10, head_block=90)
    rpc_ahead.codes[fx["account"]] = crypto.clone_runtime(fx["deployment"].implementation)
    rpc_ahead.calls[(fx["account"], crypto.ABI_STATE)] = _pack_state_word(
        fx["states"][3][4], update_nonce=4, rotated=True, anchored=True
    ).to_bytes(32, "big")
    rpc_ahead.calls[(fx["account"], crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
    with pytest.raises(chain.StateMismatchError, match="ahead"):
        chain.reconstruct_with_descriptor(rpc_ahead, desc)


def test_discover_accounts_by_topic0_chunked_rejects_spoofers_and_malformed_logs() -> None:
    fx = _build_three_step_account()
    rpc = FakeRpcClient(head_block=49)
    _seed_three_step_rpc(rpc, fx)
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]

    # Unrelated valid clone (will be excluded by candidate_slot_hashes filter)
    other_keys = [
        crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E),
        crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_F),
        crypto.slot_hash(crypto.KIND_P256_RAW, bytes.fromhex("77" * 64)),
    ]
    other_c = crypto.config_commitment(3, other_keys, crypto.x_hash(crypto.ZERO_WORD, SALT_0))
    other_acc = crypto.create2_address(other_c, dep.init_hash, dep.deployer)
    rpc.codes[other_acc] = crypto.clone_runtime(dep.implementation)
    rpc.logs.append(
        chain.RpcLog(
            address=other_acc,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(3, other_keys, 0, (crypto.ZERO_WORD,) * 4, SALT_0),
            block_number=25,
            tx_hash=bytes.fromhex("12" * 32),
            log_index=0,
        )
    )

    # Spoofed non-clone contract emitting TOPIC_CONFIGURED with target hashes!
    spoofer = bytes.fromhex("98" * 20)
    rpc.codes[spoofer] = bytes.fromhex("6080604052")
    rpc.logs.append(
        chain.RpcLog(
            address=spoofer,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(4, fx["opening0"].slot_hashes, 0, (crypto.ZERO_WORD,) * 4, SALT_0),
            block_number=28,
            tx_hash=bytes.fromhex("34" * 32),
            log_index=0,
        )
    )

    # Valid clone with malformed log payload (bad ABI length)
    bad_clone = bytes.fromhex("97" * 20)
    rpc.codes[bad_clone] = crypto.clone_runtime(dep.implementation)
    rpc.logs.append(
        chain.RpcLog(
            address=bad_clone,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=b"\x01\x02\x03",
            block_number=42,
            tx_hash=bytes.fromhex("56" * 32),
            log_index=0,
        )
    )

    result = chain.discover_accounts_by_topic0(
        rpc,
        dep,
        from_block=0,
        to_block=49,
        chunk_size=20,
        candidate_slot_hashes=[fx["opening0"].slot_hashes[2], fx["opening0"].slot_hashes[3]],
        min_matching_keys=2,
    )
    assert rpc.recorded_log_ranges == [(0, 19), (20, 39), (40, 49)]
    assert len(result.candidates) == 2
    assert result.candidates[0].account == fx["account"]
    assert result.candidates[0].is_birth_event is True
    assert result.candidates[1].account == fx["account"]
    assert result.candidates[1].is_birth_event is False
    assert result.metrics == chain.DiscoveryMetrics(
        from_block=0,
        to_block=49,
        blocks_scanned=50,
        rpc_chunks=3,
        total_configured_logs=5,
        unique_emitters=4,
        valid_clones=3,
        rejected_non_clones=1,
        rejected_malformed_logs=1,
        matched_accounts=1,
    )


def test_verify_live_mode_pq_and_pq_changed_events() -> None:
    fx = _build_three_step_account()
    rpc = FakeRpcClient(head_block=45)
    _seed_three_step_rpc(rpc, fx)

    new_ids = (
        crypto.key_id(bytes.fromhex("aa" * 32)),
        crypto.key_id(bytes.fromhex("bb" * 32)),
        crypto.ZERO_WORD,
        crypto.ZERO_WORD,
    )
    pq_root_1 = crypto.pq_root(1, new_ids)
    # MODE_PQ=True allows classical commitment word to stop tracking later updates while tracking pqRoot
    pq_state_word = _pack_state_word(
        bytes.fromhex("77" * 32), update_nonce=3, mode_pq=True, rotated=True, anchored=True
    )
    rpc.calls[(fx["account"], crypto.ABI_STATE)] = pq_state_word.to_bytes(32, "big")
    rpc.calls[(fx["account"], crypto.ABI_PQ_ROOT)] = pq_root_1
    rpc.logs.append(
        chain.RpcLog(
            address=fx["account"],
            topics=(crypto.TOPIC_PQ_CHANGED,),
            data=eth_abi.encode(["uint32", "bytes32[4]"], [1, list(new_ids)]),
            block_number=40,
            tx_hash=bytes.fromhex("ee" * 32),
            log_index=0,
        )
    )

    view = chain.reconstruct_chain_state(rpc, fx["account"], fx["deployment"])
    assert view.state is not None
    assert view.state.mode_pq is True
    assert view.state.pq_root == pq_root_1

    # Tampered pqRoot without matching PqChanged must still fail closed even in MODE_PQ!
    rpc.calls[(fx["account"], crypto.ABI_PQ_ROOT)] = bytes.fromhex("12" * 32)
    with pytest.raises(chain.StateMismatchError, match="pqRoot"):
        chain.reconstruct_chain_state(rpc, fx["account"], fx["deployment"])
