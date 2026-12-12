"""Tests for independent RPC chain inspection, history reconstruction, and discovery by topic0 or slot hash."""

from __future__ import annotations

import dataclasses
import functools
import json
from collections.abc import Sequence
from pathlib import Path

import eth_abi
import pytest
from web3.exceptions import TransactionNotFound

from scripts.oracle.glaux_oracle import slh as oracle_slh
from scripts.recovery import chain, cli, codec, crypto, descriptor, signers
from scripts.recovery.tests.test_descriptor import _slh_keypairs

DEPLOYER = crypto.NICK
IMPL = bytes.fromhex("f1" * 20)
ENTRY = bytes.fromhex("e2" * 20)
P256_SOFT = bytes.fromhex("a3" * 20)
SLH_VERIFIER = bytes.fromhex("a4" * 20)
CHECKS = bytes.fromhex("a5" * 20)
COLD = bytes.fromhex("a6" * 20)

# Signers of fixed public test scalars, one per key kind in the birth configuration. The chain readers verify
# every birth and update signature offline, so the fixtures below are signed for real.
SIGNER_A = signers.LocalP256Signer(int.from_bytes(bytes.fromhex("a1" * 32), "big"))
SIGNER_B = signers.LocalWebAuthnP256Signer(int.from_bytes(bytes.fromhex("b2" * 32), "big"))
SIGNER_C = signers.LocalSecp256k1Signer(bytes.fromhex("c3" * 32), kind=crypto.KIND_SECP256K1_RAW)
SIGNER_D = signers.LocalSecp256k1Signer(bytes.fromhex("d4" * 32), kind=crypto.KIND_SECP256K1_EIP712)
SIGNER_E = signers.LocalSecp256k1Signer(bytes.fromhex("e5" * 32), kind=crypto.KIND_SECP256K1_RAW)
SIGNER_F = signers.LocalSecp256k1Signer(bytes.fromhex("f6" * 32), kind=crypto.KIND_SECP256K1_EIP712)
SIGNER_G = signers.LocalP256Signer(int.from_bytes(bytes.fromhex("67" * 32), "big"))

KEY_A = SIGNER_A.public_key
KEY_B = SIGNER_B.public_key
KEY_C = SIGNER_C.public_key
KEY_D = SIGNER_D.public_key
KEY_E = SIGNER_E.public_key
KEY_F = SIGNER_F.public_key

SALT_0 = crypto.ZERO_WORD
SALT_1 = bytes.fromhex("10" * 32)
SALT_2 = bytes.fromhex("20" * 32)
SALT_3 = bytes.fromhex("30" * 32)

BLOCK_HASH_HEAD = bytes.fromhex("99" * 32)


def _sig(kind: int, marker: int) -> codec.CurveSig:
    """Return a placeholder signature for spends and user operations, whose votes no reader here verifies."""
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


def _fake_block_hash(block_number: int) -> bytes:
    """Return the hash `FakeRpcClient` serves for a block below its head."""
    return b"\xb1" + block_number.to_bytes(31, "big")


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
        self.storage: dict[tuple[bytes, int, int], bytes] = {}
        self.logs: list[chain.RpcLog] = []
        self.txs: dict[bytes, chain.RpcTx] = {}
        self.get_logs_error: Exception | None = None
        self.recorded_log_ranges: list[tuple[int, int]] = []
        self.recorded_log_addresses: list[bytes | None] = []
        self.recorded_log_topics: list[tuple[bytes | None, ...]] = []
        self.recorded_code_blocks: list[int | None] = []
        self.recorded_call_blocks: list[int | None] = []
        self.recorded_block_reads: list[int] = []

    def chain_id(self) -> int:
        return self._chain_id

    def latest_block(self) -> tuple[int, bytes]:
        return self._head_block, self._head_hash

    def get_block(self, block_number: int) -> tuple[int, bytes]:
        self.recorded_block_reads.append(block_number)
        if not 0 <= block_number <= self._head_block:
            raise chain.ChainError(f"block {block_number} not found")
        if block_number == self._head_block:
            return self._head_block, self._head_hash
        return block_number, _fake_block_hash(block_number)

    def get_code(self, address: bytes, *, block_number: int | None = None) -> bytes:
        self.recorded_code_blocks.append(block_number)
        return self.codes.get(address, b"")

    def storage_word(self, address: bytes, slot: int, block_number: int) -> bytes:
        return self.storage.get((address, slot, block_number), bytes(32))

    def eth_call(self, to: bytes, data: bytes, *, block_number: int | None = None) -> bytes:
        self.recorded_call_blocks.append(block_number)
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
        self.recorded_log_addresses.append(address)
        self.recorded_log_topics.append(tuple(topics))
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


def _birth_state(account: bytes, birth_seg: codec.BirthSegment) -> descriptor.DerivedAccountState:
    """Return the state a freshly born account holds: the birth opening at `update_nonce` 0."""
    opening = birth_seg.opening
    return descriptor.DerivedAccountState(
        account=account,
        n=opening.n,
        slot_hashes=opening.slot_hashes,
        pq_epoch=opening.pq_epoch,
        key_ids=opening.key_ids,
        pq_root=opening.pq_root,
        salt=opening.salt,
        commitment=opening.c,
        update_nonce=0,
    )


@functools.cache
def _signed_three_step_history() -> tuple[
    bytes,
    codec.BirthSegment,
    tuple[descriptor.DerivedAccountState, ...],
    tuple[codec.UpdateBlock, ...],
]:
    """Sign the three-step history once per run: P-256 signing is randomized and secp256k1 signing is slow."""
    birth_signers = (SIGNER_A, SIGNER_B, SIGNER_C, SIGNER_D)
    account, _, birth_seg = signers.build_birth_segment(birth_signers, deployment=_deployment())
    state0 = _birth_state(account, birth_seg)

    # Update 1: C and D REPLACE slot 0 (A -> E), salt SALT_1
    b1, state1 = signers.build_update_block(
        state0,
        voter0=(2, SIGNER_C),
        voter1=(3, SIGNER_D),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_1,
        new_signer=SIGNER_E,
    )
    # Update 2: C and D REPLACE slot 1 (B -> F), salt SALT_2
    b2, state2 = signers.build_update_block(
        state1,
        voter0=(2, SIGNER_C),
        voter1=(3, SIGNER_D),
        op=crypto.OP_REPLACE,
        index=1,
        new_salt=SALT_2,
        new_signer=SIGNER_F,
    )
    # Update 3: E and F REMOVE slot 3, salt SALT_3
    b3, state3 = signers.build_update_block(
        state2,
        voter0=(0, SIGNER_E),
        voter1=(1, SIGNER_F),
        op=crypto.OP_REMOVE,
        index=3,
        new_salt=SALT_3,
    )
    return account, birth_seg, (state0, state1, state2, state3), (b1, b2, b3)


def _build_three_step_account():
    account, birth_seg, derived, blocks = _signed_three_step_history()
    return {
        "deployment": _deployment(),
        "account": account,
        "birth_seg": birth_seg,
        "birth_bytes": codec.encode_birth_segment(birth_seg),
        "opening0": birth_seg.opening,
        # (n, slot hashes, pqRoot, salt, commitment) after the birth and after each of the three updates.
        "states": [(state.n, state.slot_hashes, state.pq_root, state.salt, state.commitment) for state in derived],
        "derived": list(derived),
        "blocks": list(blocks),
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


# Slot hashes of the three-step account. Its final configuration holds E, F and C: A and B were replaced, D removed.
HASH_A = crypto.slot_hash(crypto.KIND_P256_RAW, KEY_A)
HASH_B = crypto.slot_hash(crypto.KIND_P256_WEBAUTHN, KEY_B)
HASH_C = crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_C)
HASH_D = crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_D)
HASH_E = crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E)
HASH_F = crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_F)


def _discover_log(
    address: bytes,
    block_number: int,
    log_index: int,
    topics: tuple[bytes, ...],
    data: bytes = b"",
    *,
    tx_hash: bytes | None = None,
) -> chain.RpcLog:
    return chain.RpcLog(
        address=address,
        topics=topics,
        data=data,
        block_number=block_number,
        tx_hash=bytes([block_number]) * 32 if tx_hash is None else tx_hash,
        log_index=log_index,
    )


def _seed_three_step_discover_logs(rpc: FakeRpcClient, fx: dict[str, object], txs: dict[str, bytes]) -> None:
    """Add the `Discover` logs of the three-step history: one per birth seat, then one per REPLACE."""
    account: bytes = fx["account"]  # type: ignore[assignment]
    for idx, seat in enumerate((HASH_A, HASH_B, HASH_C, HASH_D)):
        rpc.logs.append(_discover_log(account, 10, 2 + idx, (crypto.TOPIC_DISCOVER, seat), tx_hash=txs["tx1"]))
    rpc.logs.append(_discover_log(account, 10, 6, (crypto.TOPIC_DISCOVER, HASH_E), tx_hash=txs["tx1"]))
    rpc.logs.append(_discover_log(account, 35, 2, (crypto.TOPIC_DISCOVER, HASH_F), tx_hash=txs["tx3"]))


def _seed_bare_clone(rpc: FakeRpcClient, address: bytes, dep: descriptor.DeploymentRef, state_word: int = 0) -> None:
    """Deploy the exact clone runtime at `address` with a raw state word and no history."""
    rpc.codes[address] = crypto.clone_runtime(dep.implementation)
    rpc.calls[(address, crypto.ABI_STATE)] = state_word.to_bytes(32, "big")
    rpc.calls[(address, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD


def _seed_born_account(
    rpc: FakeRpcClient,
    dep: descriptor.DeploymentRef,
    keys: Sequence[tuple[int, bytes]],
    *,
    block_number: int,
    tx_hash: bytes,
) -> tuple[bytes, codec.HashOpening]:
    """Deploy an account born through `initialize` and never updated; return its address and its birth opening."""
    hashes = tuple(crypto.slot_hash(kind, key) for kind, key in keys)
    x = crypto.x_hash(crypto.ZERO_WORD, SALT_0)
    c = crypto.config_commitment(len(keys), hashes, x)
    opening = codec.HashOpening(len(keys), hashes, 0, (crypto.ZERO_WORD,) * 4, SALT_0, crypto.ZERO_WORD, x, c)
    account = crypto.create2_address(c, dep.init_hash, dep.deployer)
    known_signers: tuple[signers.CurveSigner, ...] = (
        SIGNER_A,
        SIGNER_B,
        SIGNER_C,
        SIGNER_D,
        SIGNER_E,
        SIGNER_F,
        SIGNER_G,
    )
    signer_by_key = {(s.kind, s.public_key): s for s in known_signers}
    birth_proofs: list[codec.BirthCurveProof] = []
    for idx, (kind, key) in enumerate(keys):
        signer = signer_by_key.get((kind, key))
        if signer is None:
            sig = _sig(kind, 0x70 + idx)
        else:
            # Kind 4 signs the readable EIP-712 struct hash; kinds 1-3 sign the EIP-191 wrapped digest.
            struct_hash, digest = crypto.birth_digest(account, c, idx, hashes[idx])
            sig = signer.sign_digest(account, struct_hash if kind == crypto.KIND_SECP256K1_EIP712 else digest)
        birth_proofs.append(codec.BirthCurveProof(kind=kind, key=key, slot_hash=hashes[idx], sig=sig))
    proofs = tuple(birth_proofs)
    segment_bytes = codec.encode_birth_segment(codec.BirthSegment(opening, proofs, ()))
    _seed_bare_clone(rpc, account, dep, _pack_state_word(c, rotated=True, anchored=True))
    rpc.txs[tx_hash] = chain.RpcTx(
        tx_hash=tx_hash, to=account, input_data=crypto.SEL_INIT + segment_bytes, block_number=block_number
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=_configured_log_data(opening.n, opening.slot_hashes, 0, opening.key_ids, opening.salt),
            block_number=block_number,
            tx_hash=tx_hash,
            log_index=0,
        )
    )
    return account, opening


def _seeded_three_step_rpc(fx: dict[str, object], *, head_block: int = 49) -> tuple[FakeRpcClient, dict[str, bytes]]:
    """Return an RPC double holding the three-step account with its full event history, and its tx hashes."""
    rpc = FakeRpcClient(head_block=head_block)
    txs = _seed_three_step_rpc(rpc, fx)
    _seed_three_step_discover_logs(rpc, fx, txs)
    return rpc, txs


def _three_step_descriptor(fx: dict[str, object]) -> descriptor.RecoveryDescriptor:
    """Return the descriptor of the three-step account: its birth and its three updates, without snapshots."""
    blocks: list[codec.UpdateBlock] = fx["blocks"]  # type: ignore[assignment]
    opening0: codec.HashOpening = fx["opening0"]  # type: ignore[assignment]
    return descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version="0.2.0",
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


def _topic0_counts(metrics: chain.DiscoveryMetrics) -> tuple[int, int, int, int, int, int, int]:
    """Return (logs, emitters, clones, non-clones, malformed logs, unverified clones, matched accounts)."""
    return (
        metrics.total_configured_logs,
        metrics.unique_emitters,
        metrics.valid_clones,
        metrics.rejected_non_clones,
        metrics.rejected_malformed_logs,
        metrics.rejected_unverified_clones,
        metrics.matched_accounts,
    )


def _slot_hash_counts(metrics: chain.SlotHashDiscoveryMetrics) -> tuple[int, int, int, int, int, int, int]:
    """Return (logs, emitters, clones, non-clones, malformed logs, unverified clones, matched accounts)."""
    return (
        metrics.total_discover_logs,
        metrics.unique_emitters,
        metrics.valid_clones,
        metrics.rejected_non_clones,
        metrics.rejected_malformed_logs,
        metrics.rejected_unverified_clones,
        metrics.matched_accounts,
    )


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


@pytest.mark.parametrize("with_descriptor", [False, True])
def test_module_off_replay_must_agree_with_pinned_storage(with_descriptor: bool) -> None:
    fx = _build_three_step_account()
    rpc, _ = _seeded_three_step_rpc(fx)
    account = fx["account"]
    block, _ = rpc.latest_block()
    packed = (1 << 160) | int.from_bytes(b"M" * 20, "big")
    for name, value in (("module", packed.to_bytes(32, "big")), ("moduleHash", b"H" * 32)):
        slot = int.from_bytes(crypto.keccak(text="glaux.account." + name), "big") - 1
        rpc.storage[account, slot, block] = value
    with pytest.raises(chain.StateMismatchError, match="module storage"):
        if with_descriptor:
            chain.reconstruct_with_descriptor(rpc, _three_step_descriptor(fx))
        else:
            chain.reconstruct_chain_state(rpc, account, fx["deployment"])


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
    account: bytes = fx["account"]  # type: ignore[assignment]

    # Unrelated genuine account holding E and F but not C (will be excluded by the candidate_slot_hashes filter).
    other_keys = (
        (crypto.KIND_SECP256K1_RAW, KEY_E),
        (crypto.KIND_SECP256K1_EIP712, KEY_F),
        (crypto.KIND_P256_RAW, SIGNER_G.public_key),
    )
    other_acc, _ = _seed_born_account(rpc, dep, other_keys, block_number=25, tx_hash=bytes.fromhex("12" * 32))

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

    # Valid clone with malformed log payload (bad ABI length). The clone has no state stub: a malformed log must
    # never trigger a state read.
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

    # C and E are current seats of the three-step account, at indices 2 and 0 of its configuration (E, F, C).
    result = chain.discover_accounts_by_topic0(
        rpc,
        dep,
        from_block=0,
        to_block=49,
        chunk_size=20,
        candidate_slot_hashes=[HASH_C, HASH_E],
        min_matching_keys=2,
    )
    # One topic scan, then the Configured and KeyChanged scans of each of the two authenticated emitters.
    assert rpc.recorded_log_ranges == [(0, 19), (20, 39), (40, 49)] * 5
    assert rpc.recorded_log_addresses == [None] * 3 + [account] * 6 + [other_acc] * 6
    assert len(result.candidates) == 2
    assert result.candidates[0].account == account
    assert result.candidates[0].is_birth_event is True
    assert result.candidates[1].account == account
    assert result.candidates[1].is_birth_event is False
    # A candidate reports the slots of its own event; the matching indices refer to the current seats.
    assert result.candidates[0].slot_hashes == fx["opening0"].slot_hashes
    assert [cand.matching_slot_indices for cand in result.candidates] == [(0, 2), (0, 2)]
    expected_metrics = chain.DiscoveryMetrics(
        from_block=0,
        to_block=49,
        blocks_scanned=50,
        rpc_chunks=3,
        total_configured_logs=5,
        unique_emitters=4,
        valid_clones=3,
        rejected_non_clones=1,
        rejected_malformed_logs=1,
        rejected_unverified_clones=0,
        matched_accounts=1,
    )
    assert result.metrics == expected_metrics

    # Without a filter every Configured log of every authenticated account is a candidate, over all its seats.
    unfiltered = chain.discover_accounts_by_topic0(rpc, dep, from_block=0, to_block=49, chunk_size=20)
    assert [(cand.account, cand.block_number, cand.matching_slot_indices) for cand in unfiltered.candidates] == [
        (account, 10, (0, 1, 2)),
        (account, 20, (0, 1, 2)),
        (other_acc, 25, (0, 1, 2)),
    ]
    assert unfiltered.metrics == dataclasses.replace(expected_metrics, matched_accounts=2)


def test_discover_accounts_by_slot_hash_filters_on_topic_and_rejects_spoofers() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    clone_code = crypto.clone_runtime(dep.implementation)
    other = crypto.slot_hash(crypto.KIND_P256_RAW, bytes.fromhex("77" * 64))

    # The genuine account installed E through a REPLACE and still holds it: its Discover log sits at (10, 6).
    rpc, txs = _seeded_three_step_rpc(fx)

    # A clone that was never born emits the exact wanted log: clone code alone authenticates nothing.
    bare = bytes.fromhex("91" * 20)
    _seed_bare_clone(rpc, bare, dep)
    rpc.logs.append(_discover_log(bare, 25, 3, (crypto.TOPIC_DISCOVER, HASH_E)))

    # A clone with another slot hash never reaches the client: the node filters on the second topic.
    unrelated = bytes.fromhex("93" * 20)
    _seed_bare_clone(rpc, unrelated, dep)
    rpc.logs.append(_discover_log(unrelated, 12, 0, (crypto.TOPIC_DISCOVER, other)))

    # A contract with foreign code and an address without code both emit the exact wanted log.
    spoofer = bytes.fromhex("98" * 20)
    rpc.codes[spoofer] = bytes.fromhex("6080604052")
    rpc.logs.append(_discover_log(spoofer, 28, 0, (crypto.TOPIC_DISCOVER, HASH_E)))
    codeless = bytes.fromhex("99" * 20)
    rpc.logs.append(_discover_log(codeless, 30, 0, (crypto.TOPIC_DISCOVER, HASH_E)))

    # A proxy to another implementation is not a clone of this deployment.
    foreign_clone = bytes.fromhex("96" * 20)
    rpc.codes[foreign_clone] = crypto.clone_runtime(bytes.fromhex("f2" * 20))
    rpc.logs.append(_discover_log(foreign_clone, 31, 0, (crypto.TOPIC_DISCOVER, HASH_E)))

    # Logs of a clone in a shape the account never emits: a third topic, then non-empty data. The clone has no
    # state stub: a malformed log must never trigger a state read.
    bad_clone = bytes.fromhex("97" * 20)
    rpc.codes[bad_clone] = clone_code
    rpc.logs.append(_discover_log(bad_clone, 42, 0, (crypto.TOPIC_DISCOVER, HASH_E, HASH_E)))
    rpc.logs.append(_discover_log(bad_clone, 43, 0, (crypto.TOPIC_DISCOVER, HASH_E), HASH_E))

    result = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E, from_block=0, to_block=49, chunk_size=20)
    # One topic scan, then the Configured and KeyChanged scans of the only anchored emitter.
    assert rpc.recorded_log_ranges == [(0, 19), (20, 39), (40, 49)] * 3
    assert result.candidates == (
        chain.SlotHashCandidate(account=account, slot_hash=HASH_E, block_number=10, tx_hash=txs["tx1"], log_index=6),
    )
    assert result.metrics == chain.SlotHashDiscoveryMetrics(
        from_block=0,
        to_block=49,
        blocks_scanned=50,
        rpc_chunks=3,
        total_discover_logs=7,
        unique_emitters=6,
        valid_clones=3,
        rejected_non_clones=3,
        rejected_malformed_logs=2,
        rejected_unverified_clones=1,
        matched_accounts=1,
    )

    # The default upper bound is the head block. The only emitter of `other` is a bare clone: nothing is reported.
    rpc.recorded_log_ranges.clear()
    bare_only = chain.discover_accounts_by_slot_hash(rpc, dep, other)
    assert rpc.recorded_log_ranges == [(0, 49)]
    assert bare_only.candidates == ()
    assert bare_only.metrics == chain.SlotHashDiscoveryMetrics(
        from_block=0,
        to_block=49,
        blocks_scanned=50,
        rpc_chunks=1,
        total_discover_logs=1,
        unique_emitters=1,
        valid_clones=1,
        rejected_non_clones=0,
        rejected_malformed_logs=0,
        rejected_unverified_clones=1,
        matched_accounts=0,
    )


@pytest.mark.parametrize("anchored", [False, True])
def test_upgraded_curve_account_is_unauthenticated_in_both_views_and_discovery(anchored: bool) -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)
    rpc, _ = _seeded_three_step_rpc(fx)
    key = (desc.account, crypto.ABI_STATE)
    word = int.from_bytes(rpc.calls[key], "big") | crypto.UPGRADED
    if not anchored:
        word &= ~crypto.ANCHORED
    rpc.calls[key] = word.to_bytes(32, "big")

    for view in (
        chain.reconstruct_chain_state(rpc, desc.account, desc.deployment),
        chain.reconstruct_with_descriptor(rpc, desc),
    ):
        assert view.state.upgraded and not view.state.mode_pq
        assert not view.curve_view_authenticated
        assert any("UPGRADED" in message for message in view.warnings)

    rpc.recorded_log_ranges.clear()
    assert not chain.discover_accounts_by_slot_hash(rpc, desc.deployment, HASH_C).candidates
    assert rpc.recorded_log_ranges == [(0, 49)]


def test_reconciliation_checks_each_snapshot_on_the_target_chain() -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)
    rpc, _ = _seeded_three_step_rpc(fx)
    earlier = descriptor.NetworkSnapshot(
        chain_id=rpc.chain_id(), block_number=40, block_hash=_fake_block_hash(40),
        update_nonce=3, pq_epoch=0, pq_root=crypto.ZERO_WORD, commitment=fx["states"][3][4], mode_pq=False,
    )
    later = dataclasses.replace(earlier, block_number=42, block_hash=bytes.fromhex("77" * 32))
    snapshots = dataclasses.replace(desc, snapshots=(earlier, later))
    with pytest.raises(chain.StateMismatchError, match="block 42 has hash"):
        chain.reconstruct_with_descriptor(rpc, snapshots)
    accepted = chain.reconstruct_with_descriptor(rpc, snapshots, accept_reorg=True)
    assert len(accepted.warnings) == 1
    assert "block 42" in accepted.warnings[0]
    assert {40, 42} <= set(rpc.recorded_block_reads)

    # Accepting one reorg leaves all the other anchors in force.
    orphaned = dataclasses.replace(earlier, block_hash=crypto.ZERO_WORD)
    later = dataclasses.replace(later, block_hash=_fake_block_hash(42))
    lagging = FakeRpcClient(chain_id=rpc.chain_id(), head_block=49)
    _seed_birth_state(lagging, fx)
    with pytest.raises(chain.StateMismatchError, match="snapshot of block 42"):
        chain.reconstruct_with_descriptor(
            lagging, dataclasses.replace(desc, snapshots=(orphaned, later)), accept_reorg=True
        )


def test_reconciliation_checks_known_upgrade_state_in_block_order() -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)
    rpc, _ = _seeded_three_step_rpc(fx)
    base = descriptor.NetworkSnapshot(
        chain_id=rpc.chain_id(), block_number=42, block_hash=_fake_block_hash(42),
        update_nonce=3, pq_epoch=0, pq_root=crypto.ZERO_WORD, commitment=fx["states"][3][4], mode_pq=True,
    )
    upgrade = descriptor.UpgradeSnapshot(
        epoch=1, target=ENTRY, code_hash=SALT_1, scheme=crypto.ZERO_ADDRESS,
        scheme_epoch=0, scheme_code_hash=crypto.ZERO_WORD, publication_key=SALT_2,
    )
    key = (desc.account, crypto.ABI_STATE)
    word = int.from_bytes(rpc.calls[key], "big") | crypto.MODE_PQ
    for snap, live_upgraded, forbidden in (
        (dataclasses.replace(base, upgrade=upgrade), False, {42, 43}),
        (dataclasses.replace(base, upgrade=None), True, {41, 42}),
        (base, True, set()),
    ):
        rpc.calls[key] = (word | (crypto.UPGRADED if live_upgraded else 0)).to_bytes(32, "big")
        observed = dataclasses.replace(desc, snapshots=(snap,))
        for target in (41, 42, 43):
            if target in forbidden:
                with pytest.raises(chain.StateMismatchError, match="UPGRADED"):
                    chain.reconstruct_with_descriptor(rpc, observed, to_block=target)
            else:
                assert chain.reconstruct_with_descriptor(rpc, observed, to_block=target).block_number == target


def test_discover_by_slot_hash_accepts_anchored_curve_account_holding_the_slot() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx)

    # C is a birth seat that was never replaced; E and F entered through a REPLACE.
    for slot_hash, block_number, tx_hash, log_index in (
        (HASH_C, 10, txs["tx1"], 4),
        (HASH_E, 10, txs["tx1"], 6),
        (HASH_F, 35, txs["tx3"], 2),
    ):
        result = chain.discover_accounts_by_slot_hash(rpc, dep, slot_hash)
        assert result.candidates == (
            chain.SlotHashCandidate(
                account=account, slot_hash=slot_hash, block_number=block_number, tx_hash=tx_hash, log_index=log_index
            ),
        )
        assert _slot_hash_counts(result.metrics) == (1, 1, 1, 0, 0, 0, 1)


def test_discover_by_slot_hash_rejects_bare_unanchored_clones() -> None:
    dep = _deployment()
    rpc = FakeRpcClient(head_block=49)

    # Clone code without a birth: a zero state word, then a non-zero word that lacks ANCHORED.
    never_born = bytes.fromhex("91" * 20)
    unanchored = bytes.fromhex("92" * 20)
    _seed_bare_clone(rpc, never_born, dep)
    _seed_bare_clone(
        rpc, unanchored, dep, _pack_state_word(bytes.fromhex("5a" * 32), spend_nonce=7, rotated=True, anchored=False)
    )
    rpc.logs.append(_discover_log(never_born, 10, 1, (crypto.TOPIC_DISCOVER, HASH_E)))
    rpc.logs.append(_discover_log(unanchored, 25, 3, (crypto.TOPIC_DISCOVER, HASH_E)))
    rpc.logs.append(_discover_log(never_born, 35, 0, (crypto.TOPIC_DISCOVER, HASH_E)))

    result = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert result.candidates == ()
    assert _slot_hash_counts(result.metrics) == (3, 2, 2, 0, 0, 2, 0)
    # Each emitter is authenticated once, and an unanchored word ends it before any history scan.
    assert rpc.recorded_log_ranges == [(0, 49)]
    assert len(rpc.recorded_code_blocks) == 4
    assert len(rpc.recorded_call_blocks) == 4


def test_discover_by_slot_hash_rejects_mode_pq_account_with_forged_discover() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx)
    victim = crypto.slot_hash(crypto.KIND_P256_RAW, bytes.fromhex("77" * 64))

    # After MIGRA the module runs at the account address: it emits Discover for a key the account never held and
    # rewrites the commitment bits of the state word.
    curve_word = _pack_state_word(fx["states"][3][4], spend_nonce=1, update_nonce=3, rotated=True, anchored=True)
    pq_word = _pack_state_word(
        bytes.fromhex("77" * 32), spend_nonce=1, update_nonce=3, mode_pq=True, rotated=True, anchored=True
    )
    rpc.calls[(account, crypto.ABI_STATE)] = pq_word.to_bytes(32, "big")
    rpc.logs.append(_discover_log(account, 44, 0, (crypto.TOPIC_DISCOVER, victim)))

    # The genuine clone still reconstructs: only the MODE_PQ rule stands between the forged log and a candidate.
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.state is not None
    assert view.state.mode_pq is True

    forged = chain.discover_accounts_by_slot_hash(rpc, dep, victim)
    assert forged.candidates == ()
    assert _slot_hash_counts(forged.metrics) == (1, 1, 1, 0, 0, 1, 0)

    # The seats of the pre-MIGRA curve configuration authorize nothing either, although their logs are genuine.
    for seat in (HASH_C, HASH_E, HASH_F):
        stale = chain.discover_accounts_by_slot_hash(rpc, dep, seat)
        assert stale.candidates == ()
        assert _slot_hash_counts(stale.metrics) == (1, 1, 1, 0, 0, 1, 0)

    # Control with MODE_PQ clear: the account is found by a current seat, never by the forged key.
    rpc.calls[(account, crypto.ABI_STATE)] = curve_word.to_bytes(32, "big")
    held = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert held.candidates == (
        chain.SlotHashCandidate(account=account, slot_hash=HASH_E, block_number=10, tx_hash=txs["tx1"], log_index=6),
    )
    never_held = chain.discover_accounts_by_slot_hash(rpc, dep, victim)
    assert never_held.candidates == ()
    assert _slot_hash_counts(never_held.metrics) == (1, 1, 1, 0, 0, 1, 0)


def test_discover_by_slot_hash_rejects_replaced_and_removed_keys() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    rpc, _ = _seeded_three_step_rpc(fx)

    # A and B were replaced and D was removed after birth: their birth Discover logs remain in history.
    for retired in (HASH_A, HASH_B, HASH_D):
        result = chain.discover_accounts_by_slot_hash(rpc, dep, retired)
        assert result.candidates == ()
        assert _slot_hash_counts(result.metrics) == (1, 1, 1, 0, 0, 1, 0)


def test_discover_by_slot_hash_isolates_emitters_that_fail_verification() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, _ = _seeded_three_step_rpc(fx)

    # An anchored clone whose birth history the node cannot serve emits the wanted log before the genuine account.
    orphan = bytes.fromhex("94" * 20)
    _seed_bare_clone(rpc, orphan, dep, _pack_state_word(bytes.fromhex("5a" * 32), rotated=True, anchored=True))
    rpc.logs.append(_discover_log(orphan, 5, 0, (crypto.TOPIC_DISCOVER, HASH_E)))
    with pytest.raises(chain.PrunedHistoryError, match="birth Configured event missing"):
        chain.reconstruct_chain_state(rpc, orphan, dep)

    result = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert [(c.account, c.block_number) for c in result.candidates] == [(account, 10)]
    assert _slot_hash_counts(result.metrics) == (2, 2, 2, 0, 0, 1, 1)

    # A clone whose live commitment disagrees with its own history is dropped the same way.
    bad_word = _pack_state_word(crypto.ZERO_WORD, spend_nonce=1, update_nonce=3, rotated=True, anchored=True)
    rpc.calls[(account, crypto.ABI_STATE)] = bad_word.to_bytes(32, "big")
    with pytest.raises(chain.StateMismatchError, match="commitment"):
        chain.reconstruct_chain_state(rpc, account, dep)
    mismatched = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert mismatched.candidates == ()
    assert _slot_hash_counts(mismatched.metrics) == (2, 2, 2, 0, 0, 2, 0)

    # A failed RPC read is not a verdict on the emitter: it still aborts the scan instead of hiding an account.
    del rpc.calls[(account, crypto.ABI_PQ_ROOT)]
    with pytest.raises(chain.ChainError, match="missing eth_call stub"):
        chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)


def test_code_and_state_reads_are_pinned_to_the_scan_upper_bound() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, _ = _seeded_three_step_rpc(fx, head_block=49)
    desc = _three_step_descriptor(fx)

    def take_reads() -> tuple[list[int | None], list[int | None]]:
        reads = (list(rpc.recorded_code_blocks), list(rpc.recorded_call_blocks))
        rpc.recorded_code_blocks.clear()
        rpc.recorded_call_blocks.clear()
        return reads

    # A direct state read stays at the latest block unless a block is given; block 0 is a block, not "latest".
    chain.read_live_state(rpc, account, dep)
    assert take_reads() == ([None], [None, None])
    chain.read_live_state(rpc, account, dep, block_number=0)
    assert take_reads() == ([0], [0, 0])

    # Every reader takes code, state() and pqRoot() at the upper bound of its log scan: `to_block`, else the head.
    for to_block, pinned in ((40, 40), (None, 49)):
        view = chain.reconstruct_chain_state(rpc, account, dep, to_block=to_block)
        assert view.needs_birth is False
        assert take_reads() == ([pinned], [pinned, pinned])

        reconciled = chain.reconstruct_with_descriptor(rpc, desc, to_block=to_block)
        assert reconciled.pending_updates == ()
        assert take_reads() == ([pinned], [pinned, pinned])

        # Both discoveries authenticate their emitter at that block: the emitter code check, the state read that
        # precedes any history scan, and the reads of the reconstruction all use it.
        scanned = chain.discover_accounts_by_topic0(rpc, dep, to_block=to_block)
        assert scanned.metrics.matched_accounts == 1
        assert take_reads() == ([pinned] * 3, [pinned] * 4)

        found = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E, to_block=to_block)
        assert found.metrics.matched_accounts == 1
        assert take_reads() == ([pinned] * 3, [pinned] * 4)


def test_discover_accounts_by_slot_hash_rejects_bad_inputs_before_rpc_reads() -> None:
    dep = _deployment()
    rpc = FakeRpcClient()
    wanted = crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E)

    with pytest.raises(ValueError, match="non-zero"):
        chain.discover_accounts_by_slot_hash(rpc, dep, crypto.ZERO_WORD)
    with pytest.raises(ValueError, match="32 bytes"):
        chain.discover_accounts_by_slot_hash(rpc, dep, wanted[:31])
    with pytest.raises(TypeError, match="slot_hash"):
        chain.discover_accounts_by_slot_hash(rpc, dep, "0x" + wanted.hex())  # type: ignore[arg-type]
    with pytest.raises(descriptor.DescriptorError, match="init_hash"):
        chain.discover_accounts_by_slot_hash(rpc, dataclasses.replace(dep, init_hash=bytes.fromhex("34" * 32)), wanted)
    assert rpc.recorded_log_ranges == []


def test_discover_by_topic0_rejects_mode_pq_and_unanchored_clones_with_forged_configured() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, _ = _seeded_three_step_rpc(fx)
    victim = crypto.slot_hash(crypto.KIND_P256_RAW, bytes.fromhex("77" * 64))
    forged_data = _configured_log_data(3, (victim, HASH_A, HASH_B), 0, (crypto.ZERO_WORD,) * 4, SALT_0)

    def forged_log(address: bytes, block_number: int) -> chain.RpcLog:
        return chain.RpcLog(
            address=address,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=forged_data,
            block_number=block_number,
            tx_hash=bytes([block_number]) * 32,
            log_index=0,
        )

    # A clone that was never born emits a well-formed Configured: clone code alone authenticates nothing.
    bare = bytes.fromhex("91" * 20)
    _seed_bare_clone(rpc, bare, dep)
    rpc.logs.append(forged_log(bare, 30))

    # Control with MODE_PQ clear: the genuine account is reported through its two Configured logs, the bare clone
    # never, whatever key is asked for.
    control = chain.discover_accounts_by_topic0(rpc, dep)
    assert [(cand.account, cand.block_number) for cand in control.candidates] == [(account, 10), (account, 20)]
    assert _topic0_counts(control.metrics) == (3, 2, 2, 0, 0, 1, 1)
    by_victim = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=[victim])
    assert by_victim.candidates == ()
    assert _topic0_counts(by_victim.metrics) == (3, 2, 2, 0, 0, 1, 0)

    # After MIGRA the module runs at the account address: it emits Configured for a key the account never held and
    # rewrites the commitment bits of the state word.
    pq_word = _pack_state_word(
        bytes.fromhex("77" * 32), spend_nonce=1, update_nonce=3, mode_pq=True, rotated=True, anchored=True
    )
    rpc.calls[(account, crypto.ABI_STATE)] = pq_word.to_bytes(32, "big")
    rpc.logs.append(forged_log(account, 44))

    rpc.recorded_log_ranges.clear()
    rpc.recorded_log_addresses.clear()
    wanted_sets: tuple[list[bytes] | None, ...] = (None, [victim], [HASH_E], [HASH_C, HASH_E, HASH_F])
    for wanted in wanted_sets:
        forged = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=wanted)
        assert forged.candidates == ()
        assert _topic0_counts(forged.metrics) == (4, 2, 2, 0, 0, 2, 0)
    # The state word ends each authentication: only the topic scans ran, never a scan of an emitter's own logs.
    assert rpc.recorded_log_ranges == [(0, 49)] * len(wanted_sets)
    assert rpc.recorded_log_addresses == [None] * len(wanted_sets)


def test_discover_by_topic0_matches_current_seats_and_rejects_replaced_and_removed_keys() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    opening0: codec.HashOpening = fx["opening0"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx)

    # A and B were replaced and D was removed after birth: the birth Configured log still names all three.
    assert {HASH_A, HASH_B, HASH_D} <= set(opening0.slot_hashes)
    for retired in ([HASH_A], [HASH_B], [HASH_D], [HASH_A, HASH_B, HASH_D]):
        result = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=retired)
        assert result.candidates == ()
        # The account passes authentication; it holds none of the requested keys in a current seat.
        assert _topic0_counts(result.metrics) == (2, 1, 1, 0, 0, 0, 0)

    # The current seats are E, F and C, in that order. Both Configured logs of the account match through them,
    # the birth log included, although it names neither E nor F.
    for wanted, indices in (([HASH_E], (0,)), ([HASH_F], (1,)), ([HASH_C], (2,)), ([HASH_F, HASH_E], (0, 1))):
        result = chain.discover_accounts_by_topic0(
            rpc, dep, candidate_slot_hashes=wanted, min_matching_keys=len(wanted)
        )
        assert [
            (cand.account, cand.tx_hash, cand.is_birth_event, cand.matching_slot_indices) for cand in result.candidates
        ] == [(account, txs["tx1"], True, indices), (account, txs["tx2"], False, indices)]
        assert result.candidates[0].slot_hashes == opening0.slot_hashes
        assert _topic0_counts(result.metrics) == (2, 1, 1, 0, 0, 0, 1)

    # A retired key adds nothing to a threshold: C holds a seat, D does not.
    one_held = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=[HASH_C, HASH_D])
    assert [cand.matching_slot_indices for cand in one_held.candidates] == [(2,), (2,)]
    below = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=[HASH_C, HASH_D], min_matching_keys=2)
    assert below.candidates == ()

    with pytest.raises(ValueError, match="min_matching_keys"):
        chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=[HASH_C], min_matching_keys=0)


def test_discovery_isolates_hostile_clones_emitting_malformed_logs() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx)
    genuine = chain.SlotHashCandidate(
        account=account, slot_hash=HASH_E, block_number=10, tx_hash=txs["tx1"], log_index=6
    )

    # A post-MIGRA clone: its module emits a Configured log that cannot be decoded and Discover for the wanted key,
    # both ahead of the logs of the genuine account.
    hostile = bytes.fromhex("94" * 20)
    hostile_tx = bytes.fromhex("f5" * 32)
    pq_word = _pack_state_word(bytes.fromhex("5a" * 32), mode_pq=True, rotated=True, anchored=True)
    _seed_bare_clone(rpc, hostile, dep, pq_word)
    rpc.logs.append(
        chain.RpcLog(
            address=hostile,
            topics=(crypto.TOPIC_CONFIGURED,),
            data=b"\x01\x02\x03",
            block_number=5,
            tx_hash=hostile_tx,
            log_index=0,
        )
    )
    rpc.logs.append(_discover_log(hostile, 5, 1, (crypto.TOPIC_DISCOVER, HASH_E), tx_hash=hostile_tx))

    # The hostile clone is rejected on its state word and the genuine sibling account is still returned.
    result = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert result.candidates == (genuine,)
    assert _slot_hash_counts(result.metrics) == (2, 2, 2, 0, 0, 1, 1)
    # One topic scan, then the Configured and KeyChanged scans of the genuine account: the hostile logs are never
    # fetched, so they are never decoded.
    assert rpc.recorded_log_addresses == [None, account, account]

    # The Configured scan counts the undecodable log and reports the genuine account alike.
    scanned = chain.discover_accounts_by_topic0(rpc, dep)
    assert [(cand.account, cand.block_number) for cand in scanned.candidates] == [(account, 10), (account, 20)]
    assert _topic0_counts(scanned.metrics) == (3, 2, 2, 0, 1, 0, 1)
    assert hostile not in rpc.recorded_log_addresses

    # With MODE_PQ clear the state word no longer ends the authentication: the history of the clone is read and its
    # undecodable log raises the dedicated error, which rejects that emitter alone.
    curve_word = _pack_state_word(bytes.fromhex("5a" * 32), rotated=True, anchored=True)
    rpc.calls[(hostile, crypto.ABI_STATE)] = curve_word.to_bytes(32, "big")
    with pytest.raises(chain.MalformedLogError, match="malformed Configured"):
        chain.reconstruct_chain_state(rpc, hostile, dep)
    isolated = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert isolated.candidates == (genuine,)
    assert _slot_hash_counts(isolated.metrics) == (2, 2, 2, 0, 0, 1, 1)
    assert hostile in rpc.recorded_log_addresses

    # A failed RPC read is not a malformed log: it still aborts both scans instead of hiding an account.
    del rpc.calls[(account, crypto.ABI_PQ_ROOT)]
    with pytest.raises(chain.ChainError, match="missing eth_call stub") as slot_excinfo:
        chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert not isinstance(slot_excinfo.value, chain.MalformedLogError)
    with pytest.raises(chain.ChainError, match="missing eth_call stub") as scan_excinfo:
        chain.discover_accounts_by_topic0(rpc, dep)
    assert not isinstance(scan_excinfo.value, chain.MalformedLogError)


def test_discover_ignores_attacker_clone_with_malformed_inner_calldata() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, txs = _seeded_three_step_rpc(fx)
    genuine = chain.SlotHashCandidate(
        account=account, slot_hash=HASH_E, block_number=10, tx_hash=txs["tx1"], log_index=6
    )

    # Two anchored curve clones emit a well-formed Configured log and Discover for the wanted key, both ahead of the
    # logs of the genuine account. MODE_PQ is clear, so the state word ends neither authentication: the transaction
    # of each log is read, and it carries `glaux.config` calldata that cannot be parsed.
    malformed_config = crypto.SEL_CONFIG + b"\xff"
    forged_commitment = bytes.fromhex("5a" * 32)
    curve_word = _pack_state_word(forged_commitment, rotated=True, anchored=True)
    forged_seats = _configured_log_data(3, (HASH_E, HASH_F, HASH_C), 0, (crypto.ZERO_WORD,) * 4, SALT_0)

    def seed_attacker(attacker: bytes, tx: chain.RpcTx) -> None:
        _seed_bare_clone(rpc, attacker, dep, curve_word)
        rpc.txs[tx.tx_hash] = tx
        rpc.logs.append(
            chain.RpcLog(
                address=attacker,
                topics=(crypto.TOPIC_CONFIGURED,),
                data=forged_seats,
                block_number=tx.block_number,
                tx_hash=tx.tx_hash,
                log_index=0,
            )
        )
        rpc.logs.append(
            _discover_log(attacker, tx.block_number, 1, (crypto.TOPIC_DISCOVER, HASH_E), tx_hash=tx.tx_hash)
        )

    # The first attacker is called directly: `tx.to` is the clone and the calldata is the malformed `glaux.config`.
    direct = bytes.fromhex("94" * 20)
    direct_tx = chain.RpcTx(tx_hash=bytes.fromhex("f5" * 32), to=direct, input_data=malformed_config, block_number=5)
    seed_attacker(direct, direct_tx)

    # The second attacker is reached through an EntryPoint bundle: its user operation runs an
    # `execute4337WithCallGas` batch that parses, and the batch sends the malformed `glaux.config` to the clone.
    bundled = bytes.fromhex("95" * 20)
    self_call = crypto.CallSpec(to=bundled, value=0, min_call_gas=100_000, data=malformed_config)
    batch = codec.encode_execute4337_calldata(
        codec.Execute4337Payload(expected_config=forged_commitment, expected_update_nonce=0, calls=(self_call,))
    )
    # A v0.7 `PackedUserOperation`: sender, nonce, initCode, callData, accountGasLimits, preVerificationGas,
    # gasFees, paymasterAndData, signature.
    user_op = ("0x" + bundled.hex(), 7, b"", batch, b"\x11" * 32, 21_000, b"\x22" * 32, b"", b"")
    bundle = crypto.SEL_HANDLE_OPS + eth_abi.encode(crypto.HANDLE_OPS_ABI, [[user_op], "0x" + "be" * 20])
    bundled_tx = chain.RpcTx(tx_hash=bytes.fromhex("f6" * 32), to=crypto.ENTRYPOINT, input_data=bundle, block_number=6)
    seed_attacker(bundled, bundled_tx)
    # The EntryPoint reports the operation as executed, so its `callData` is read and not skipped as reverted.
    rpc.logs.append(
        chain.RpcLog(
            address=crypto.ENTRYPOINT,
            topics=(crypto.TOPIC_USER_OP_EVENT, b"\xaa" * 32, b"\x00" * 12 + bundled, crypto.ZERO_WORD),
            data=eth_abi.encode(["uint256", "bool", "uint256", "uint256"], [7, True, 0, 0]),
            block_number=bundled_tx.block_number,
            tx_hash=bundled_tx.tx_hash,
            log_index=2,
        )
    )

    # Read alone, each attacker fails on the calldata of its own transaction with the dedicated error: neither is
    # rejected earlier on its code, its state word or its logs.
    for attacker in (direct, bundled):
        with pytest.raises(chain.MalformedCalldataError, match="failed parsing account calldata"):
            chain.reconstruct_chain_state(rpc, attacker, dep)
    rpc.recorded_log_addresses.clear()

    # That error is a verdict on the emitter alone: the Discover scan drops both attackers without raising and
    # still returns the genuine account, although its log comes last.
    by_slot = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert by_slot.candidates == (genuine,)
    assert _slot_hash_counts(by_slot.metrics) == (3, 3, 3, 0, 0, 2, 1)

    # The Configured scan does the same, with and without a filter on the key both attackers claim to hold.
    wanted_sets: tuple[list[bytes] | None, ...] = (None, [HASH_E])
    for wanted in wanted_sets:
        by_topic = chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=wanted)
        assert [(cand.account, cand.block_number) for cand in by_topic.candidates] == [(account, 10), (account, 20)]
        assert _topic0_counts(by_topic.metrics) == (4, 3, 3, 0, 0, 2, 1)
    # Each of the three scans fetched the Configured and KeyChanged logs of each attacker: the rejection came from
    # the calldata behind those logs, never from an earlier step that leaves the history unread.
    for attacker in (direct, bundled):
        assert rpc.recorded_log_addresses.count(attacker) == 3 * 2


def test_log_decoders_raise_malformed_log_error_for_undecodable_topics_and_data() -> None:
    four_slots = (HASH_A, HASH_B, HASH_C, HASH_D)
    no_ids = (crypto.ZERO_WORD,) * 4

    def log(topics: tuple[bytes, ...], data: bytes) -> chain.RpcLog:
        return chain.RpcLog(
            address=bytes.fromhex("94" * 20),
            topics=topics,
            data=data,
            block_number=1,
            tx_hash=bytes.fromhex("f5" * 32),
            log_index=0,
        )

    configured = _configured_log_data(4, four_slots, 0, no_ids, SALT_0)
    key_changed = _key_changed_log_data(1, crypto.OP_REPLACE, 0, HASH_E, SALT_1)
    pq_changed = eth_abi.encode(["uint32", "bytes32[4]"], [1, list(no_ids)])
    five_seats = _configured_log_data(5, four_slots, 0, no_ids, SALT_0)
    stray_fourth_slot = _configured_log_data(3, four_slots, 0, no_ids, SALT_0)
    unknown_op = _key_changed_log_data(1, 9, 0, HASH_E, SALT_1)

    # The well-formed logs decode.
    assert chain.decode_configured_log(log((crypto.TOPIC_CONFIGURED,), configured)).slot_hashes == four_slots
    assert chain.decode_key_changed_log(log((crypto.TOPIC_KEY_CHANGED,), key_changed)).subject == HASH_E
    assert chain.decode_pq_changed_log(log((crypto.TOPIC_PQ_CHANGED,), pq_changed)).pq_epoch == 1

    malformed = (
        # Missing or foreign topic0.
        (chain.decode_configured_log, log((), configured)),
        (chain.decode_configured_log, log((crypto.TOPIC_KEY_CHANGED,), configured)),
        (chain.decode_key_changed_log, log((), key_changed)),
        (chain.decode_key_changed_log, log((crypto.TOPIC_CONFIGURED,), key_changed)),
        (chain.decode_pq_changed_log, log((), pq_changed)),
        (chain.decode_pq_changed_log, log((crypto.TOPIC_CONFIGURED,), pq_changed)),
        # Data that is not the ABI encoding of the event.
        (chain.decode_configured_log, log((crypto.TOPIC_CONFIGURED,), b"\x01\x02\x03")),
        (chain.decode_key_changed_log, log((crypto.TOPIC_KEY_CHANGED,), b"\x01\x02\x03")),
        (chain.decode_pq_changed_log, log((crypto.TOPIC_PQ_CHANGED,), b"\x01\x02\x03")),
        # Decodable data with values the account never emits.
        (chain.decode_configured_log, log((crypto.TOPIC_CONFIGURED,), five_seats)),
        (chain.decode_configured_log, log((crypto.TOPIC_CONFIGURED,), stray_fourth_slot)),
        (chain.decode_key_changed_log, log((crypto.TOPIC_KEY_CHANGED,), unknown_op)),
    )
    for decode, bad_log in malformed:
        with pytest.raises(chain.MalformedLogError):
            decode(bad_log)

    # The dedicated error is a `ChainError`; no transport or history error is a malformed log.
    assert issubclass(chain.MalformedLogError, chain.ChainError)
    for other in (chain.PrunedHistoryError, chain.StateMismatchError, chain.InvalidCloneError):
        assert not issubclass(other, chain.MalformedLogError)
        assert not issubclass(chain.MalformedLogError, other)


def test_views_carry_the_number_and_hash_of_the_pinned_block() -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    rpc, _ = _seeded_three_step_rpc(fx, head_block=49)
    desc = _three_step_descriptor(fx)
    assert _fake_block_hash(40) != BLOCK_HASH_HEAD

    # A bound below the head: the view carries that block and its hash, never those of the head.
    view = chain.reconstruct_chain_state(rpc, account, dep, to_block=40)
    assert view.needs_birth is False
    assert (view.block_number, view.block_hash) == (40, _fake_block_hash(40))
    reconciled = chain.reconstruct_with_descriptor(rpc, desc, to_block=40)
    assert reconciled.needs_birth is False
    assert (reconciled.block_number, reconciled.block_hash) == (40, _fake_block_hash(40))
    # Each view reads block 40 twice: once to pin it, once after every other read to check it was not reorganized.
    assert rpc.recorded_block_reads == [40, 40, 40, 40]

    # No bound, or the head itself: the head block and its hash, pinned from the head read itself; the only block
    # read is the final reorganization check of the pinned head.
    rpc.recorded_block_reads.clear()
    for to_block in (None, 49):
        view = chain.reconstruct_chain_state(rpc, account, dep, to_block=to_block)
        assert (view.block_number, view.block_hash) == (49, BLOCK_HASH_HEAD)
        reconciled = chain.reconstruct_with_descriptor(rpc, desc, to_block=to_block)
        assert (reconciled.block_number, reconciled.block_hash) == (49, BLOCK_HASH_HEAD)
    assert rpc.recorded_block_reads == [49, 49, 49, 49]

    # The early return paths carry the pinned block too: an address without code, then a clone that was never born.
    absent = chain.reconstruct_chain_state(rpc, bytes.fromhex("95" * 20), dep, to_block=12)
    assert (absent.deployed, absent.needs_birth) == (False, True)
    assert (absent.block_number, absent.block_hash) == (12, _fake_block_hash(12))
    bare = bytes.fromhex("91" * 20)
    _seed_bare_clone(rpc, bare, dep)
    unanchored = chain.reconstruct_chain_state(rpc, bare, dep, to_block=12)
    assert (unanchored.deployed, unanchored.needs_birth) == (True, True)
    assert (unanchored.block_number, unanchored.block_hash) == (12, _fake_block_hash(12))
    untouched = chain.reconstruct_with_descriptor(FakeRpcClient(chain_id=8453, head_block=100), desc, to_block=60)
    assert (untouched.deployed, untouched.needs_birth) == (False, True)
    assert (untouched.block_number, untouched.block_hash) == (60, _fake_block_hash(60))

    # A bound beyond the head, or a negative one, is rejected before any block, code, state or log read.
    rpc.recorded_block_reads.clear()
    rpc.recorded_code_blocks.clear()
    rpc.recorded_call_blocks.clear()
    rpc.recorded_log_ranges.clear()
    for bad in (50, -1):
        with pytest.raises(ValueError, match="to_block"):
            chain.reconstruct_chain_state(rpc, account, dep, to_block=bad)
        with pytest.raises(ValueError, match="to_block"):
            chain.reconstruct_with_descriptor(rpc, desc, to_block=bad)
        with pytest.raises(ValueError, match="to_block"):
            chain.discover_accounts_by_topic0(rpc, dep, to_block=bad)
        with pytest.raises(ValueError, match="to_block"):
            chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E, to_block=bad)
    assert rpc.recorded_block_reads == []
    assert rpc.recorded_code_blocks == []
    assert rpc.recorded_call_blocks == []
    assert rpc.recorded_log_ranges == []


REORGED_HASH = bytes.fromhex("ee" * 32)


class _ReorgMidReadRpc(FakeRpcClient):
    """`FakeRpcClient` whose blocks all take another hash once the first read of `trigger` has been answered.

    The pin of a read happens before any state or log read, so the reorganization lands between the pin and the
    final check, while the view is being assembled.
    """

    def __init__(self, *, trigger: str, head_block: int = 49) -> None:
        super().__init__(head_block=head_block)
        self.trigger = trigger
        self.reorged = False

    def get_block(self, block_number: int) -> tuple[int, bytes]:
        number, block_hash = super().get_block(block_number)
        return (number, REORGED_HASH) if self.reorged else (number, block_hash)

    def latest_block(self) -> tuple[int, bytes]:
        number, block_hash = super().latest_block()
        return (number, REORGED_HASH) if self.reorged else (number, block_hash)

    def eth_call(self, to: bytes, data: bytes, *, block_number: int | None = None) -> bytes:
        out = super().eth_call(to, data, block_number=block_number)
        self.reorged = self.reorged or self.trigger == "eth_call"
        return out

    def get_logs(
        self,
        *,
        address: bytes | None,
        topics: Sequence[bytes | None],
        from_block: int,
        to_block: int,
    ) -> list[chain.RpcLog]:
        out = super().get_logs(address=address, topics=topics, from_block=from_block, to_block=to_block)
        self.reorged = self.reorged or self.trigger == "get_logs"
        return out


def _reorg_rpc(fx: dict[str, object], trigger: str) -> _ReorgMidReadRpc:
    rpc = _ReorgMidReadRpc(trigger=trigger)
    txs = _seed_three_step_rpc(rpc, fx)
    _seed_three_step_discover_logs(rpc, fx, txs)
    return rpc


@pytest.mark.parametrize("to_block", [40, None])
@pytest.mark.parametrize("trigger", ["eth_call", "get_logs"])
def test_reconstruct_chain_state_raises_when_pinned_block_reorgs_mid_read(to_block: int | None, trigger: str) -> None:
    fx = _build_three_step_account()
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]

    # Control: the same double without a reorganization returns the view, pinned and checked at one hash.
    steady = _reorg_rpc(fx, trigger="never")
    view = chain.reconstruct_chain_state(steady, account, dep, to_block=to_block)
    assert view.needs_birth is False and view.state is not None and view.state.update_nonce == 3
    pinned = 40 if to_block == 40 else 49
    assert view.block_number == pinned
    assert steady.recorded_block_reads[-1] == pinned

    rpc = _reorg_rpc(fx, trigger=trigger)
    with pytest.raises(chain.ReorgError, match=f"block {pinned} was pinned at hash") as excinfo:
        chain.reconstruct_chain_state(rpc, account, dep, to_block=to_block)
    assert rpc.reorged is True
    assert "0x" + REORGED_HASH.hex() in str(excinfo.value)
    assert isinstance(excinfo.value, chain.ChainError)
    # The check is the last read: every log of the view was read before it.
    assert rpc.recorded_block_reads[-1] == pinned
    assert rpc.recorded_log_ranges


@pytest.mark.parametrize("to_block", [40, None])
def test_reconstruct_with_descriptor_raises_when_pinned_block_reorgs_mid_read(to_block: int | None) -> None:
    fx = _build_three_step_account()
    desc = _three_step_descriptor(fx)

    steady = _reorg_rpc(fx, trigger="never")
    view = chain.reconstruct_with_descriptor(steady, desc, to_block=to_block)
    assert view.needs_birth is False and view.pending_updates == ()

    rpc = _reorg_rpc(fx, trigger="eth_call")
    with pytest.raises(chain.ReorgError, match="reorganized while the view was read"):
        chain.reconstruct_with_descriptor(rpc, desc, to_block=to_block)
    # `accept_reorg` concerns the snapshot block only: it does not lift the check of the pinned block.
    rpc = _reorg_rpc(fx, trigger="eth_call")
    with pytest.raises(chain.ReorgError):
        chain.reconstruct_with_descriptor(rpc, desc, to_block=to_block, accept_reorg=True)


def test_cli_inspect_reports_mid_read_reorg_as_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fx = _build_three_step_account()
    account: bytes = fx["account"]  # type: ignore[assignment]
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    rpc = _reorg_rpc(fx, trigger="get_logs")
    dep_path = tmp_path / "deployment.json"
    dep_path.write_text(
        json.dumps({name: "0x" + getattr(dep, name).hex() for name in cli._DEPLOYMENT_FIELDS}), encoding="utf-8"
    )
    rc = cli.main(
        ["inspect", "--rpc", "http://x", "--account", "0x" + account.hex(), "--deployment", str(dep_path)],
        rpc_factory=lambda _url: rpc,
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "reorganized while the view was read" in captured.err
    assert captured.out == ""


def test_verify_live_mode_pq_and_pq_changed_events() -> None:
    # An account born with a reserve of two keys: its certificate is signed by both, so the PqChanged it emits is
    # a real reserve change, bound to the calldata that carries the signed certificate.
    account, _, change, _, (_, _, state1) = _signed_certified_history()
    rpc = FakeRpcClient(head_block=45)
    # MODE_PQ set: the state word no longer tracks the curve commitment, while the root is still verified.
    _seed_certified_rpc(rpc, mode_pq=True)

    view = chain.reconstruct_chain_state(rpc, account, _deployment())
    assert view.state is not None
    assert view.state.mode_pq is True
    assert view.state.pq_root == state1.pq_root
    assert (view.pq_epoch, view.pq_changes) == (2, (change,))
    assert view.curve_view_authenticated is False

    # Tampered pqRoot without matching PqChanged must still fail closed even in MODE_PQ!
    rpc.calls[(account, crypto.ABI_PQ_ROOT)] = bytes.fromhex("12" * 32)
    with pytest.raises(chain.StateMismatchError, match="pqRoot"):
        chain.reconstruct_chain_state(rpc, account, _deployment())


def _configured_log(
    account: bytes,
    opening: codec.HashOpening,
    *,
    block_number: int,
    tx_hash: bytes,
    log_index: int,
) -> chain.RpcLog:
    return chain.RpcLog(
        address=account,
        topics=(crypto.TOPIC_CONFIGURED,),
        data=_configured_log_data(opening.n, opening.slot_hashes, opening.pq_epoch, opening.key_ids, opening.salt),
        block_number=block_number,
        tx_hash=tx_hash,
        log_index=log_index,
    )


def _seed_birth_state(rpc: FakeRpcClient, fx: dict[str, object]) -> None:
    dep: descriptor.DeploymentRef = fx["deployment"]  # type: ignore[assignment]
    account: bytes = fx["account"]  # type: ignore[assignment]
    opening0: codec.HashOpening = fx["opening0"]  # type: ignore[assignment]
    rpc.codes[account] = crypto.clone_runtime(dep.implementation)
    state_word = _pack_state_word(opening0.c, rotated=True, anchored=True)
    rpc.calls[(account, crypto.ABI_STATE)] = state_word.to_bytes(32, "big")
    rpc.calls[(account, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD


def test_entry_birth_with_publish_config_in_same_tx_yields_birth_and_publication() -> None:
    fx = _build_three_step_account()
    dep = fx["deployment"]
    account = fx["account"]
    opening0 = fx["opening0"]
    rpc = FakeRpcClient(head_block=30)
    _seed_birth_state(rpc, fx)

    # GlauxEntry runs initialize, then forwards publishConfig of the birth state: two identical Configured logs.
    tx_hash = bytes.fromhex("a1" * 32)
    publish = crypto.SEL_PUBLISH + codec.encode_hash_opening(opening0)
    payload = codec.EntryPayload(c=opening0.c, birth=fx["birth_seg"], account_calldata=publish)
    rpc.txs[tx_hash] = chain.RpcTx(
        tx_hash=tx_hash, to=dep.entry, input_data=codec.encode_entry_payload(payload), block_number=12
    )
    rpc.logs.append(_configured_log(account, opening0, block_number=12, tx_hash=tx_hash, log_index=0))
    rpc.logs.append(_configured_log(account, opening0, block_number=12, tx_hash=tx_hash, log_index=1))

    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.birth is not None
    assert view.birth.segment_bytes == fx["birth_bytes"]
    assert view.birth.anchor == descriptor.TxAnchor(chain_id=11155111, block_number=12, tx_hash=tx_hash)
    assert view.updates == ()
    assert [(evt.tx_hash, evt.log_index) for evt in view.published_configs] == [(tx_hash, 1)]


def test_entry_birth_skipped_on_anchored_account_counts_as_publication_only() -> None:
    fx = _build_three_step_account()
    dep = fx["deployment"]
    account = fx["account"]
    opening0 = fx["opening0"]
    rpc = FakeRpcClient(head_block=30)
    _seed_birth_state(rpc, fx)

    init_tx = bytes.fromhex("a2" * 32)
    rpc.txs[init_tx] = chain.RpcTx(
        tx_hash=init_tx, to=account, input_data=crypto.SEL_INIT + fx["birth_bytes"], block_number=5
    )
    rpc.logs.append(_configured_log(account, opening0, block_number=5, tx_hash=init_tx, log_index=0))

    # The account is already anchored: GlauxEntry skips initialize and only publishConfig emits Configured.
    publish_tx = bytes.fromhex("a3" * 32)
    publish = crypto.SEL_PUBLISH + codec.encode_hash_opening(opening0)
    payload = codec.EntryPayload(c=opening0.c, birth=fx["birth_seg"], account_calldata=publish)
    rpc.txs[publish_tx] = chain.RpcTx(
        tx_hash=publish_tx, to=dep.entry, input_data=codec.encode_entry_payload(payload), block_number=8
    )
    rpc.logs.append(_configured_log(account, opening0, block_number=8, tx_hash=publish_tx, log_index=0))

    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.birth is not None
    assert view.birth.anchor is not None
    assert view.birth.anchor.tx_hash == init_tx
    assert [evt.tx_hash for evt in view.published_configs] == [publish_tx]


def test_reconstruct_binds_identical_looking_blocks_of_one_tx_by_position() -> None:
    fx = _build_three_step_account()
    dep = fx["deployment"]
    account = fx["account"]
    opening0 = fx["opening0"]
    hashes0 = opening0.slot_hashes
    hash_e = crypto.slot_hash(crypto.KIND_SECP256K1_RAW, KEY_E)
    hash_f = crypto.slot_hash(crypto.KIND_SECP256K1_EIP712, KEY_F)

    def replace_slot0(
        hashes: tuple[bytes, ...], old_salt: bytes, new_salt: bytes, new_kind: int, new_key: bytes, marker: int
    ) -> codec.UpdateBlock:
        x = crypto.x_hash(crypto.ZERO_WORD, old_salt)
        c = crypto.config_commitment(4, hashes, x)
        # The reader verifies every update signature offline, so C and D vote and the incoming signer proves
        # possession for real. `marker` is the update nonce the block is signed at: the operation digest binds it.
        new_signer = {KEY_E: SIGNER_E, KEY_F: SIGNER_F}[new_key]
        assert new_signer.kind == new_kind
        state = dataclasses.replace(
            fx["derived"][0], slot_hashes=tuple(hashes), salt=old_salt, commitment=c, update_nonce=marker
        )
        block, _ = signers.build_update_block(
            state,
            voter0=(2, SIGNER_C),
            voter1=(3, SIGNER_D),
            op=crypto.OP_REPLACE,
            index=0,
            new_salt=new_salt,
            new_signer=new_signer,
        )
        return block

    # Blocks 1 and 3 carry the same op, index, subject and newSalt; only their openings and signatures differ.
    hashes1 = (hash_e, *hashes0[1:])
    hashes2 = (hash_f, *hashes0[1:])
    b1 = replace_slot0(hashes0, SALT_0, SALT_1, crypto.KIND_SECP256K1_RAW, KEY_E, 0)
    b2 = replace_slot0(hashes1, SALT_1, SALT_2, crypto.KIND_SECP256K1_EIP712, KEY_F, 1)
    b3 = replace_slot0(hashes2, SALT_2, SALT_1, crypto.KIND_SECP256K1_RAW, KEY_E, 2)
    final_x = crypto.x_hash(crypto.ZERO_WORD, SALT_1)
    final_c = crypto.config_commitment(4, hashes1, final_x)
    spend = codec.SpendPayload(
        valid_until=2_000_000_000,
        opening=codec.CurveOpening(
            4, 2, 3, crypto.KIND_SECP256K1_RAW, KEY_C, crypto.KIND_SECP256K1_EIP712, KEY_D, hashes1, final_x, final_c
        ),
        sig0=_sig(crypto.KIND_SECP256K1_RAW, 0x71),
        sig1=_sig(crypto.KIND_SECP256K1_EIP712, 0x72),
        calls=(crypto.CallSpec(to=KEY_C, value=1, min_call_gas=25_000, data=b""),),
    )

    def seeded_rpc(subjects: Sequence[bytes]) -> FakeRpcClient:
        rpc = FakeRpcClient(head_block=30)
        rpc.codes[account] = crypto.clone_runtime(dep.implementation)
        state_word = _pack_state_word(final_c, spend_nonce=1, update_nonce=3, rotated=True, anchored=True)
        rpc.calls[(account, crypto.ABI_STATE)] = state_word.to_bytes(32, "big")
        rpc.calls[(account, crypto.ABI_PQ_ROOT)] = crypto.ZERO_WORD
        init_tx = bytes.fromhex("b1" * 32)
        rpc.txs[init_tx] = chain.RpcTx(
            tx_hash=init_tx, to=account, input_data=crypto.SEL_INIT + fx["birth_bytes"], block_number=5
        )
        rpc.logs.append(_configured_log(account, opening0, block_number=5, tx_hash=init_tx, log_index=0))
        update_tx = bytes.fromhex("b2" * 32)
        payload = codec.UpdateAndSpendPayload(updates=(b1, b2, b3), spend=spend)
        calldata = codec.encode_update_and_spend_calldata(payload)
        rpc.txs[update_tx] = chain.RpcTx(tx_hash=update_tx, to=account, input_data=calldata, block_number=20)
        for idx, (block, subject) in enumerate(zip((b1, b2, b3), subjects, strict=True)):
            rpc.logs.append(
                chain.RpcLog(
                    address=account,
                    topics=(crypto.TOPIC_KEY_CHANGED,),
                    data=_key_changed_log_data(idx + 1, block.op, block.index, subject, block.new_salt),
                    block_number=20,
                    tx_hash=update_tx,
                    log_index=idx,
                )
            )
        return rpc

    view = chain.reconstruct_chain_state(seeded_rpc((hash_e, hash_f, hash_e)), account, dep)
    assert [u.update_nonce for u in view.updates] == [1, 2, 3]
    assert [u.block_bytes for u in view.updates] == [codec.encode_update_block(b) for b in (b1, b2, b3)]

    # A KeyChanged log that disagrees with the block at its own position fails closed.
    with pytest.raises(chain.StateMismatchError, match="disagrees with KeyChanged"):
        chain.reconstruct_chain_state(seeded_rpc((hash_e, hash_e, hash_e)), account, dep)


def test_verify_live_classical_certificate_recommits_curve_configuration() -> None:
    # The certified account stops after its certificate: a standalone `glaux.pqCert` from the reserve of two keys
    # it was born with.
    account, _, change, _, (state0, certified, _) = _signed_certified_history()
    rpc = FakeRpcClient(head_block=45)
    _seed_certified_rpc(rpc, with_replace=False)

    # With MODE_PQ clear a standalone certificate rewrites the commitment over the same slots and salt.
    recommitted_x = crypto.x_hash(certified.pq_root, state0.salt)
    assert crypto.config_commitment(state0.n, state0.slot_hashes, recommitted_x) == certified.commitment
    view = chain.reconstruct_chain_state(rpc, account, _deployment())
    assert view.state is not None
    assert view.state.mode_pq is False
    assert view.state.pq_root == certified.pq_root
    assert (view.updates, view.pq_epoch, view.pq_changes) == ((), 2, (change,))

    # The pre-certificate commitment no longer opens once the root moved.
    stale = _pack_state_word(state0.commitment, rotated=True, anchored=True)
    rpc.calls[(account, crypto.ABI_STATE)] = stale.to_bytes(32, "big")
    with pytest.raises(chain.StateMismatchError, match="commitment"):
        chain.reconstruct_chain_state(rpc, account, _deployment())


def test_reconstruct_and_discovery_reject_invalid_deployment_before_rpc_reads() -> None:
    fx = _build_three_step_account()
    dep = fx["deployment"]
    rpc = FakeRpcClient()
    bad_deployer = dataclasses.replace(dep, deployer=bytes.fromhex("12" * 20))
    bad_init_hash = dataclasses.replace(dep, init_hash=bytes.fromhex("34" * 32))

    with pytest.raises(descriptor.DescriptorError, match="NICK"):
        chain.reconstruct_chain_state(rpc, fx["account"], bad_deployer)
    with pytest.raises(descriptor.DescriptorError, match="init_hash"):
        chain.discover_accounts_by_topic0(rpc, bad_init_hash)
    assert rpc.recorded_log_ranges == []


class _StubEth:
    def __init__(self, error: Exception) -> None:
        self._error = error

    def get_transaction(self, tx_hash: str) -> object:
        raise self._error


class _StubWeb3:
    def __init__(self, error: Exception) -> None:
        self.eth = _StubEth(error)


def test_web3_get_tx_separates_missing_transaction_from_transport_failure() -> None:
    tx_hash = bytes.fromhex("ab" * 32)

    missing = chain.Web3RpcClient(_StubWeb3(TransactionNotFound("not found")))  # type: ignore[arg-type]
    assert missing.get_tx(tx_hash) is None

    # A transport failure is retried before it is reported: the test passes its own wait function.
    waits: list[float] = []
    reset_web3 = _StubWeb3(OSError("connection reset by peer"))
    transport = chain.Web3RpcClient(reset_web3, sleep=waits.append)  # type: ignore[arg-type]
    with pytest.raises(chain.ChainError, match="connection reset") as excinfo:
        transport.get_tx(tx_hash)
    assert not isinstance(excinfo.value, chain.PrunedHistoryError)
    assert waits == [0.5, 1.0]

    pruned = chain.Web3RpcClient(_StubWeb3(ValueError("missing trie node")))  # type: ignore[arg-type]
    with pytest.raises(chain.PrunedHistoryError, match="missing trie node"):
        pruned.get_tx(tx_hash)


class _RecordingEth:
    def __init__(self) -> None:
        self.code_reads: list[tuple[str, object]] = []
        self.call_reads: list[tuple[dict[str, str], object]] = []

    def get_code(self, address: str, block_identifier: object = None) -> bytes:
        self.code_reads.append((address, block_identifier))
        return b"\x60\x00"

    def call(self, transaction: dict[str, str], block_identifier: object = None) -> bytes:
        self.call_reads.append((transaction, block_identifier))
        return b"\x11" * 32


class _RecordingWeb3:
    def __init__(self) -> None:
        self.eth = _RecordingEth()


def test_web3_client_forwards_the_pinned_block_to_code_and_call_reads() -> None:
    web3 = _RecordingWeb3()
    client = chain.Web3RpcClient(web3)  # type: ignore[arg-type]
    address = bytes.fromhex("ab" * 20)

    # No block means "latest"; block 0 is a real block and must not fall back to it.
    assert client.get_code(address) == b"\x60\x00"
    assert client.get_code(address, block_number=0) == b"\x60\x00"
    assert client.get_code(address, block_number=1234) == b"\x60\x00"
    assert [block for _, block in web3.eth.code_reads] == ["latest", 0, 1234]

    assert client.eth_call(address, crypto.ABI_STATE) == b"\x11" * 32
    assert client.eth_call(address, crypto.ABI_STATE, block_number=0) == b"\x11" * 32
    assert client.eth_call(address, crypto.ABI_STATE, block_number=1234) == b"\x11" * 32
    assert [block for _, block in web3.eth.call_reads] == ["latest", 0, 1234]
    assert all(tx["data"] == "0x" + crypto.ABI_STATE.hex() for tx, _ in web3.eth.call_reads)


class _BlockEth:
    def __init__(self, blocks: dict[object, dict[str, object]], error: Exception | None = None) -> None:
        self._blocks = blocks
        self._error = error
        self.block_reads: list[object] = []

    def get_block(self, block_identifier: object) -> dict[str, object]:
        self.block_reads.append(block_identifier)
        if self._error is not None:
            raise self._error
        return self._blocks[block_identifier]


class _BlockWeb3:
    def __init__(self, eth: _BlockEth) -> None:
        self.eth = eth


def test_web3_get_block_returns_the_requested_block_and_rejects_bad_requests_and_answers() -> None:
    hash_7 = bytes.fromhex("07" * 32)
    hash_9 = bytes.fromhex("09" * 32)
    eth = _BlockEth(
        {
            7: {"number": 7, "hash": hash_7},
            # A node that answers a request for block 8 with another block.
            8: {"number": 9, "hash": hash_9},
            "latest": {"number": 9, "hash": hash_9},
        }
    )
    client = chain.Web3RpcClient(_BlockWeb3(eth))  # type: ignore[arg-type]

    assert client.get_block(7) == (7, hash_7)
    assert client.latest_block() == (9, hash_9)
    assert eth.block_reads == [7, "latest"]

    # A negative number is rejected before any request: it must never reach the node as a block tag.
    with pytest.raises(ValueError, match=">= 0"):
        client.get_block(-1)
    assert eth.block_reads == [7, "latest"]

    with pytest.raises(chain.ChainError, match="returned block 9 for requested block 8"):
        client.get_block(8)

    failing_eth = _BlockEth({}, OSError("connection reset by peer"))
    transport = chain.Web3RpcClient(_BlockWeb3(failing_eth), sleep=lambda seconds: None)  # type: ignore[arg-type]
    with pytest.raises(chain.ChainError, match="connection reset") as excinfo:
        transport.get_block(3)
    assert not isinstance(excinfo.value, chain.PrunedHistoryError)
    # The transport failure was tried three times before it was reported.
    assert failing_eth.block_reads == [3, 3, 3]

    pruned_web3 = _BlockWeb3(_BlockEth({}, ValueError("header not found")))
    pruned = chain.Web3RpcClient(pruned_web3)  # type: ignore[arg-type]
    with pytest.raises(chain.PrunedHistoryError, match="header not found"):
        pruned.get_block(3)


# Transactions of the certified account: its birth, its certificate, then the REPLACE that opens the new root.
CERT_BIRTH_TX = bytes.fromhex("c1" * 32)
CERT_TX = bytes.fromhex("c2" * 32)
CERT_REPLACE_TX = bytes.fromhex("c3" * 32)


@functools.cache
def _signed_certified_history() -> tuple[
    bytes,
    codec.BirthSegment,
    descriptor.PqChangeRecord,
    codec.UpdateBlock,
    tuple[descriptor.DerivedAccountState, ...],
]:
    """Sign once the history of an account born with a reserve of two keys: birth, certificate, then one REPLACE.

    The birth opens `pq_epoch` 1 and root R1. The certificate moves the reserve to `pq_epoch` 2 and root R2 by
    swapping its two fingerprints, and leaves `update_nonce` at 0: both reserve keys sign `GlauxPqCert(R1, R2)`, and
    it adds no key, so it carries no possession proof. The record holds it in its chain-neutral `PqOpening` form.
    The REPLACE of slot 0 (A -> E) is signed on top of it: its block carries R2 and opens the commitment the
    certificate wrote. The states returned are the birth, the one after the certificate and the one after the
    REPLACE. SLH-DSA signing is slow in pure Python.
    """
    dep = _deployment()
    seats = (SIGNER_A, SIGNER_B, SIGNER_C, SIGNER_D)
    reserve = _slh_keypairs()
    ids1 = (crypto.key_id(reserve[0][1]), crypto.key_id(reserve[1][1]), crypto.ZERO_WORD, crypto.ZERO_WORD)
    slot_hashes = tuple(seat.slot_hash for seat in seats)
    c0 = crypto.config_commitment(len(seats), slot_hashes, crypto.x_hash(crypto.pq_root(1, ids1), SALT_0))
    account = crypto.create2_address(c0, dep.init_hash, dep.deployer)
    pq_proofs = tuple(
        codec.PqSig(index=idx, pk=pk, sig=oracle_slh.sign(sk, crypto.birth_pq_digest(account, c0, idx, ids1[idx])))
        for idx, (sk, pk) in enumerate(reserve)
    )
    born_account, born_c, birth_seg = signers.build_birth_segment(
        seats, deployment=dep, key_ids=ids1, pq_proofs=pq_proofs
    )
    assert (born_account, born_c) == (account, c0)
    state0 = _birth_state(account, birth_seg)

    ids2 = (ids1[1], ids1[0], crypto.ZERO_WORD, crypto.ZERO_WORD)
    root1 = crypto.pq_root(1, ids1)
    root2 = crypto.pq_root(2, ids2)
    cert_digest = crypto.pq_cert_digest(account, root1, root2)
    legs = tuple(
        codec.PqSig(index=idx, pk=pk, sig=oracle_slh.sign(sk, cert_digest)) for idx, (sk, pk) in enumerate(reserve)
    )
    certificate = codec.PqCertificate(
        opening=codec.PqOpening(pq_epoch=1, key_ids=ids1, pq_root=root1),
        new_key_ids=ids2,
        pair=codec.PqPair(a=legs[0], b=legs[1]),
        proofs=(),
    )
    change = descriptor.PqChangeRecord(
        after_update_nonce=0, pq_epoch=2, key_ids=ids2, certificate=codec.encode_pq_certificate(certificate)
    )
    certified = dataclasses.replace(
        state0,
        pq_epoch=2,
        key_ids=ids2,
        pq_root=root2,
        commitment=crypto.config_commitment(state0.n, state0.slot_hashes, crypto.x_hash(root2, state0.salt)),
    )
    block, state1 = signers.build_update_block(
        certified,
        voter0=(2, SIGNER_C),
        voter1=(3, SIGNER_D),
        op=crypto.OP_REPLACE,
        index=0,
        new_salt=SALT_1,
        new_signer=SIGNER_E,
    )
    return account, birth_seg, change, block, (state0, certified, state1)


def _certified_descriptor() -> descriptor.RecoveryDescriptor:
    """Return the descriptor of the certified account: its birth, its certificate and its REPLACE, no snapshot."""
    account, birth_seg, change, block, _ = _signed_certified_history()
    return descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=account,
        deployment=_deployment(),
        birth=descriptor.BirthRecord(
            commitment=birth_seg.opening.c, segment_bytes=codec.encode_birth_segment(birth_seg)
        ),
        updates=(
            descriptor.UpdateRecord(
                update_nonce=1, op=crypto.OP_NAMES[block.op], block_bytes=codec.encode_update_block(block)
            ),
        ),
        snapshots=(),
        pq_changes=(change,),
    )


def _certified_pq_cert_calldata() -> bytes:
    """Return the `glaux.pqCert` calldata of the certificate as the account reads it at birth.

    MODE_PQ is clear, so the certificate travels under the `HashOpening` of the birth configuration.
    """
    _, birth_seg, change, _, _ = _signed_certified_history()
    cert = codec.rebuild_certificate_opening(descriptor.parse_change_certificate(change), birth_seg.opening)
    return codec.encode_pq_cert_calldata(codec.PqCertPayload(certificates=(cert,)))


def _seed_certified_rpc(rpc: FakeRpcClient, *, with_replace: bool = True, mode_pq: bool = False) -> None:
    """Seed the certified account as its chain shows it: birth at block 10, certificate at 20, REPLACE at 30.

    Without `with_replace` the account stops after the certificate: update nonce 0 at root R2, with the commitment
    the certificate wrote over the birth slots and salt. `mode_pq` sets MODE_PQ in the live state word, whose
    commitment bits then hold garbage: the curve commitment is no longer maintained there.
    """
    dep = _deployment()
    account, birth_seg, change, block, (_, certified, state1) = _signed_certified_history()
    opening = birth_seg.opening
    final = state1 if with_replace else certified
    commitment = bytes.fromhex("77" * 32) if mode_pq else final.commitment
    state_word = _pack_state_word(
        commitment, update_nonce=final.update_nonce, mode_pq=mode_pq, rotated=True, anchored=True
    )
    _seed_bare_clone(rpc, account, dep, state_word)
    rpc.calls[(account, crypto.ABI_PQ_ROOT)] = final.pq_root

    # Birth: `glaux.initialize` emits Configured at pq_epoch 1, then one Discover per seat.
    rpc.txs[CERT_BIRTH_TX] = chain.RpcTx(
        tx_hash=CERT_BIRTH_TX,
        to=account,
        input_data=crypto.SEL_INIT + codec.encode_birth_segment(birth_seg),
        block_number=10,
    )
    rpc.logs.append(_configured_log(account, opening, block_number=10, tx_hash=CERT_BIRTH_TX, log_index=0))
    for log_index, seat in enumerate(opening.slot_hashes, start=1):
        rpc.logs.append(_discover_log(account, 10, log_index, (crypto.TOPIC_DISCOVER, seat), tx_hash=CERT_BIRTH_TX))

    # Certificate: `glaux.pqCert` emits PqChanged alone. The reader binds the log to the signed certificate of the
    # calldata, and the replay verifies both legs of its pair.
    rpc.txs[CERT_TX] = chain.RpcTx(
        tx_hash=CERT_TX, to=account, input_data=_certified_pq_cert_calldata(), block_number=20
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_PQ_CHANGED,),
            data=eth_abi.encode(["uint32", "bytes32[4]"], [change.pq_epoch, list(change.key_ids)]),
            block_number=20,
            tx_hash=CERT_TX,
            log_index=0,
        )
    )

    if not with_replace:
        return
    # REPLACE at updateNonce 1: KeyChanged, then Discover of the incoming key.
    rpc.txs[CERT_REPLACE_TX] = chain.RpcTx(
        tx_hash=CERT_REPLACE_TX, to=account, input_data=codec.encode_config_calldata(block), block_number=30
    )
    rpc.logs.append(
        chain.RpcLog(
            address=account,
            topics=(crypto.TOPIC_KEY_CHANGED,),
            data=_key_changed_log_data(1, block.op, block.index, HASH_E, block.new_salt),
            block_number=30,
            tx_hash=CERT_REPLACE_TX,
            log_index=0,
        )
    )
    rpc.logs.append(_discover_log(account, 30, 1, (crypto.TOPIC_DISCOVER, HASH_E), tx_hash=CERT_REPLACE_TX))


def _certified_copy_rpc(state: descriptor.DerivedAccountState, *, chain_id: int) -> FakeRpcClient:
    """Return a network copy of the certified account that holds `state` and serves no log."""
    rpc = FakeRpcClient(chain_id=chain_id, head_block=49)
    word = _pack_state_word(state.commitment, update_nonce=state.update_nonce, rotated=True, anchored=True)
    _seed_bare_clone(rpc, state.account, _deployment(), word)
    rpc.calls[(state.account, crypto.ABI_PQ_ROOT)] = state.pq_root
    return rpc


def test_descriptor_replays_certificate_between_birth_and_replace_and_round_trips_json() -> None:
    _, _, change, block, (state0, certified, state1) = _signed_certified_history()
    desc = _certified_descriptor()

    # The REPLACE opens the root the certificate wrote, not the birth root.
    assert (state0.pq_epoch, certified.pq_epoch, change.pq_epoch) == (1, 2, 2)
    assert certified.pq_root == crypto.pq_root(2, change.key_ids)
    assert certified.pq_root != state0.pq_root
    assert block.pq_root == certified.pq_root
    assert block.opening.c == certified.commitment

    # The replay applies the certificate before update 1, every signature verified.
    derived = descriptor.validate_descriptor(desc)
    assert derived == state1
    assert (derived.update_nonce, derived.pq_epoch, derived.pq_root) == (1, 2, certified.pq_root)

    # JSON carries `pq_changes` with the signed certificate when the descriptor holds one, and round-trips it.
    raw_json = descriptor.dump_descriptor_json(desc)
    assert json.loads(raw_json)["pq_changes"] == [
        {
            "after_update_nonce": 0,
            "pq_epoch": 2,
            "key_ids": ["0x" + word.hex() for word in change.key_ids],
            "certificate": "0x" + change.certificate.hex(),
        }
    ]
    assert descriptor.load_descriptor_json(raw_json) == desc

    # Without a certificate the key is omitted, and the document round-trips to an empty tuple.
    bare = dataclasses.replace(desc, pq_changes=())
    bare_json = descriptor.dump_descriptor_json(bare)
    assert "pq_changes" not in json.loads(bare_json)
    assert descriptor.load_descriptor_json(bare_json) == bare

    # Without the certificate, or with it placed after the update, the REPLACE opens a commitment never reached.
    late = dataclasses.replace(desc, pq_changes=(dataclasses.replace(change, after_update_nonce=1),))
    for broken in (bare, late):
        with pytest.raises(descriptor.DescriptorError, match="update_nonce=1 CurveOpening commitment mismatch"):
            descriptor.validate_descriptor(broken, verify_signatures=False)

    # The epoch moves by exactly one, inside [1, 2^32 - 1].
    bad_epochs = (
        (0, r"pq_epoch must be an integer in \[1, "),
        (1, "non-contiguous pq_epoch: expected 2, got 1"),
        (3, "non-contiguous pq_epoch: expected 2, got 3"),
    )
    for bad_epoch, message in bad_epochs:
        jumped = dataclasses.replace(desc, pq_changes=(dataclasses.replace(change, pq_epoch=bad_epoch),))
        with pytest.raises(descriptor.DescriptorError, match=message):
            descriptor.validate_descriptor(jumped, verify_signatures=False)

    # The new reserve keeps at least two fingerprints, pairwise distinct.
    bad_reserves = (
        ((change.key_ids[0], crypto.ZERO_WORD, crypto.ZERO_WORD, crypto.ZERO_WORD), "at least two PQ fingerprints"),
        ((change.key_ids[0], change.key_ids[0], crypto.ZERO_WORD, crypto.ZERO_WORD), "must be distinct"),
    )
    for bad_ids, message in bad_reserves:
        thinned = dataclasses.replace(desc, pq_changes=(dataclasses.replace(change, key_ids=bad_ids),))
        with pytest.raises(descriptor.DescriptorError, match=message):
            descriptor.validate_descriptor(thinned, verify_signatures=False)

    # The strict loader rejects epoch 0 before any replay.
    payload = json.loads(raw_json)
    payload["pq_changes"][0]["pq_epoch"] = 0
    with pytest.raises(descriptor.DescriptorError, match=r"pq_changes\[0\]\.pq_epoch out of range"):
        descriptor.load_descriptor_json(json.dumps(payload))


def test_descriptor_pq_change_requires_a_reserve_of_two_keys() -> None:
    fx = _build_three_step_account()
    base = _three_step_descriptor(fx)
    ids = (
        crypto.key_id(bytes.fromhex("aa" * 32)),
        crypto.key_id(bytes.fromhex("bb" * 32)),
        crypto.ZERO_WORD,
        crypto.ZERO_WORD,
    )

    # An account born without a reserve sits at epoch 0 with no key to sign a certificate: no PqChanged can take it
    # to epoch 1 as a certificate, in either mode. Only INIT_RESERVE, an update its curve voters sign, adds keys.
    first = descriptor.PqChangeRecord(after_update_nonce=3, pq_epoch=1, key_ids=ids)
    with_first = dataclasses.replace(base, pq_changes=(first,))
    for verify in (False, True):
        with pytest.raises(descriptor.DescriptorError, match="needs a reserve of at least two keys"):
            descriptor.validate_descriptor(with_first, verify_signatures=verify)
    assert descriptor.validate_descriptor(base).pq_epoch == 0

    # Epoch 0 and a jump over epoch 1 are rejected before the reserve is even looked at.
    bad_epochs = (
        (0, r"pq_epoch must be an integer in \[1, "),
        (2, "non-contiguous pq_epoch: expected 1, got 2"),
    )
    for bad_epoch, message in bad_epochs:
        jumped = dataclasses.replace(base, pq_changes=(dataclasses.replace(first, pq_epoch=bad_epoch),))
        with pytest.raises(descriptor.DescriptorError, match=message):
            descriptor.validate_descriptor(jumped, verify_signatures=False)

    # From a reserve of two keys (the certified account, born with two) a certificate reaches the next epoch; the
    # same epoch twice is rejected.
    certified_desc = _certified_descriptor()
    (cert_change,) = certified_desc.pq_changes
    assert descriptor.validate_descriptor(certified_desc).pq_epoch == 2
    repeated = dataclasses.replace(certified_desc, pq_changes=(cert_change, cert_change))
    with pytest.raises(descriptor.DescriptorError, match="non-contiguous pq_epoch: expected 3, got 2"):
        descriptor.validate_descriptor(repeated, verify_signatures=False)

    # A reserve of exactly one key cannot sign a certificate. The birth proof of that key is a placeholder, so the
    # history is replayed without signature verification.
    lone_pk = bytes.fromhex("aa" * 32)
    lone_ids = (crypto.key_id(lone_pk), crypto.ZERO_WORD, crypto.ZERO_WORD, crypto.ZERO_WORD)
    lone_proof = codec.PqSig(index=0, pk=lone_pk, sig=bytes(crypto.SLH_SIG_LEN))
    lone_account, lone_c, lone_seg = signers.build_birth_segment(
        (SIGNER_A, SIGNER_B, SIGNER_C), deployment=_deployment(), key_ids=lone_ids, pq_proofs=(lone_proof,)
    )
    lone = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=lone_account,
        deployment=_deployment(),
        birth=descriptor.BirthRecord(commitment=lone_c, segment_bytes=codec.encode_birth_segment(lone_seg)),
        updates=(),
        snapshots=(),
        pq_changes=(descriptor.PqChangeRecord(after_update_nonce=0, pq_epoch=2, key_ids=ids),),
    )
    assert (
        descriptor.validate_descriptor(dataclasses.replace(lone, pq_changes=()), verify_signatures=False).pq_epoch == 1
    )
    with pytest.raises(descriptor.DescriptorError, match="needs a reserve of at least two keys"):
        descriptor.validate_descriptor(lone, verify_signatures=False)


def test_chain_readers_replay_certificate_before_replace_and_discovery_keeps_the_account() -> None:
    dep = _deployment()
    account, birth_seg, change, block, (state0, certified, state1) = _signed_certified_history()
    desc = _certified_descriptor()
    rpc = FakeRpcClient(head_block=49)
    _seed_certified_rpc(rpc)

    # Reconstruction from logs alone: the certificate is placed after the birth and before update 1, so the
    # REPLACE is verified against the root it opens and the replay ends at the live root and commitment.
    view = chain.reconstruct_chain_state(rpc, account, dep)
    assert view.state is not None
    assert (view.state.update_nonce, view.state.pq_root, view.state.mode_pq) == (1, state1.pq_root, False)
    assert (view.pq_epoch, view.pq_changes) == (2, (change,))
    assert view.birth is not None
    assert view.birth.segment_bytes == codec.encode_birth_segment(birth_seg)
    assert [(u.update_nonce, u.block_bytes) for u in view.updates] == [(1, codec.encode_update_block(block))]
    # The live root left the birth root: the PqChanged scan follows the Configured and KeyChanged scans.
    assert rpc.recorded_log_topics == [
        (crypto.TOPIC_CONFIGURED,),
        (crypto.TOPIC_KEY_CHANGED,),
        (crypto.TOPIC_PQ_CHANGED,),
    ]

    # An account whose live root is still its birth root never emitted PqChanged: that scan is not issued.
    plain_fx = _build_three_step_account()
    plain_account: bytes = plain_fx["account"]  # type: ignore[assignment]
    plain_rpc, _ = _seeded_three_step_rpc(plain_fx)
    assert chain.reconstruct_chain_state(plain_rpc, plain_account, dep).pq_changes == ()
    assert plain_rpc.recorded_log_topics == [(crypto.TOPIC_CONFIGURED,), (crypto.TOPIC_KEY_CHANGED,)]

    # Reconciliation with the descriptor: the certificate is settled by the applied update that opens its root.
    reconciled = chain.reconstruct_with_descriptor(rpc, desc)
    assert (reconciled.updates, reconciled.pending_updates) == (desc.updates, ())
    assert (reconciled.pq_epoch, reconciled.pq_changes) == (2, (change,))

    # A copy that ran the certificate and not yet the REPLACE lists the certificate; a copy still at its birth
    # lists none and is read at its own root. The REPLACE is pending on both.
    ahead = chain.reconstruct_with_descriptor(_certified_copy_rpc(certified, chain_id=8453), desc)
    assert (ahead.updates, ahead.pending_updates) == ((), desc.updates)
    assert (ahead.pq_epoch, ahead.pq_changes) == (2, (change,))
    born = chain.reconstruct_with_descriptor(_certified_copy_rpc(state0, chain_id=10), desc)
    assert (born.updates, born.pending_updates) == ((), desc.updates)
    assert (born.pq_epoch, born.pq_changes) == (1, ())

    # Export: the descriptor carries the certificate at its place and a snapshot of the live epoch and root.
    exported = signers.export_descriptor_from_view(view, deployment=dep)
    assert exported.protocol_version == descriptor.DEFAULT_PROTOCOL_VERSION
    assert exported.pq_changes == (change,)
    (snap,) = exported.snapshots
    assert (snap.update_nonce, snap.pq_epoch, snap.pq_root, snap.mode_pq) == (1, 2, state1.pq_root, False)
    assert snap.commitment == state1.commitment
    reloaded = descriptor.load_descriptor_json(descriptor.dump_descriptor_json(exported))
    assert reloaded == exported
    assert descriptor.validate_descriptor(reloaded, verify_signatures=False) == state1

    # Discovery by slot hash authenticates the account through the same replay: it is not dropped, and the key the
    # REPLACE installed is found in a current seat.
    found = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_E)
    assert found.candidates == (
        chain.SlotHashCandidate(
            account=account, slot_hash=HASH_E, block_number=30, tx_hash=CERT_REPLACE_TX, log_index=1
        ),
    )
    assert _slot_hash_counts(found.metrics) == (1, 1, 1, 0, 0, 0, 1)
    # A was replaced: its birth Discover log stays in history and it holds no seat.
    retired = chain.discover_accounts_by_slot_hash(rpc, dep, HASH_A)
    assert retired.candidates == ()
    assert _slot_hash_counts(retired.metrics) == (1, 1, 1, 0, 0, 1, 0)

    # The current seats are those after the REPLACE: E, B, C and D, in that order.
    scanned = chain.discover_accounts_by_topic0(
        rpc, dep, candidate_slot_hashes=[HASH_E, HASH_B, HASH_C, HASH_D], min_matching_keys=4
    )
    assert [(cand.account, cand.is_birth_event, cand.matching_slot_indices) for cand in scanned.candidates] == [
        (account, True, (0, 1, 2, 3))
    ]
    assert _topic0_counts(scanned.metrics) == (1, 1, 1, 0, 0, 0, 1)
    assert chain.discover_accounts_by_topic0(rpc, dep, candidate_slot_hashes=[HASH_A]).candidates == ()
