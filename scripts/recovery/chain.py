"""Independent RPC client, live account reconstruction, and discovery by topic0 or by indexed slot hash."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Protocol, runtime_checkable

import eth_abi
from eth_abi.exceptions import DecodingError
from eth_utils import to_checksum_address
from web3 import Web3
from web3.exceptions import TransactionNotFound, Web3Exception

from . import codec, crypto, descriptor

_PRUNED_MARKERS = (
    "pruned",
    "missing trie node",
    "header not found",
    "history",
    "state not available",
    "ancient",
    "distance to target block exceeds",
)


class ChainError(RuntimeError):
    """Raised when RPC inspection or on-chain artifact extraction fails."""


class PrunedHistoryError(ChainError):
    """Raised when required birth or update history is missing or pruned from the RPC."""


class StateMismatchError(ChainError):
    """Raised when reconstructed history disagrees with live account state."""


class InvalidCloneError(ChainError):
    """Raised when a deployed address does not match the deterministic glaux clone."""


class MalformedLogError(ChainError):
    """Raised when the topics or the payload of an on-chain log cannot be decoded as the expected event.

    The log content is chosen by its emitter, so this error is a verdict on that emitter alone. Transport and node
    failures stay plain `ChainError`s.
    """


class MalformedCalldataError(ChainError):
    """Raised when the calldata of a transaction cannot be parsed as the account operation its selector names.

    The calldata is chosen by the sender of the transaction, so this error is a verdict on the account whose logs
    that transaction carries, never on the RPC. Transport and node failures stay plain `ChainError`s.
    """


@dataclass(frozen=True, slots=True)
class OnChainState:
    """Live decoded account state combining `state()` and `pqRoot()`."""

    nonce: int
    update_nonce: int
    mode_pq: bool
    lock: bool
    rotated: bool
    upgraded: bool
    anchored: bool
    reserved: int
    commitment_high_192: bytes
    raw_word: int
    pq_root: bytes


@dataclass(frozen=True, slots=True)
class RpcLog:
    """Minimal normalized EVM event log record."""

    address: bytes
    topics: tuple[bytes, ...]
    data: bytes
    block_number: int
    tx_hash: bytes
    log_index: int


@dataclass(frozen=True, slots=True)
class RpcTx:
    """Minimal normalized EVM transaction record."""

    tx_hash: bytes
    to: bytes | None
    input_data: bytes
    block_number: int


@dataclass(frozen=True, slots=True)
class ConfiguredEvent:
    """Decoded `Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)` event."""

    n: int
    slot_hashes: tuple[bytes, ...]
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    salt: bytes
    block_number: int
    tx_hash: bytes
    log_index: int


@dataclass(frozen=True, slots=True)
class KeyChangedEvent:
    """Decoded `KeyChanged(uint16,uint8,uint8,bytes32,bytes32)` event."""

    update_nonce: int
    op: int
    index: int
    subject: bytes
    new_salt: bytes
    block_number: int
    tx_hash: bytes
    log_index: int


@dataclass(frozen=True, slots=True)
class PqChangedEvent:
    """Decoded `PqChanged(uint32,bytes32[4])` event."""

    pq_epoch: int
    key_ids: tuple[bytes, ...]
    block_number: int
    tx_hash: bytes
    log_index: int


@dataclass(frozen=True, slots=True)
class ChainAccountView:
    """Reconstructed on-chain view of a glaux account on one network."""

    chain_id: int
    account: bytes
    block_number: int
    block_hash: bytes
    deployed: bool
    state: OnChainState | None
    birth: descriptor.BirthRecord | None
    updates: tuple[descriptor.UpdateRecord, ...]
    pending_updates: tuple[descriptor.UpdateRecord, ...]
    needs_birth: bool
    reconstructed_from_descriptor: bool
    published_configs: tuple[ConfiguredEvent, ...]
    # Live `pqEpoch` verified against `pqRoot()` through `PqChanged` (Specification §7.9); `None` when not anchored.
    pq_epoch: int | None = None
    # Certificates this copy applied, each placed after the update that precedes it (Specification §7.7). A view
    # reconciled with a descriptor lists those of the descriptor; a later one, known from logs only, moves `pq_epoch`.
    pq_changes: tuple[descriptor.PqChangeRecord, ...] = ()


@dataclass(frozen=True, slots=True)
class DiscoveryCandidate:
    """Candidate glaux account found through `Configured` `topic0` log scanning."""

    account: bytes
    n: int
    slot_hashes: tuple[bytes, ...]
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    salt: bytes
    is_birth_event: bool
    # Indices into the current seats of the account at the fixed block of the scan, not into `slot_hashes`: the
    # event may describe a configuration that later updates replaced.
    matching_slot_indices: tuple[int, ...]
    block_number: int
    tx_hash: bytes


@dataclass(frozen=True, slots=True)
class DiscoveryMetrics:
    """Empirical log scan and validation metrics for unknown-address discovery."""

    from_block: int
    to_block: int
    blocks_scanned: int
    rpc_chunks: int
    total_configured_logs: int
    unique_emitters: int
    valid_clones: int
    rejected_non_clones: int
    rejected_malformed_logs: int
    # Clones that emitted a well-formed log but are unanchored, under MODE_PQ, or fail verification of their history.
    rejected_unverified_clones: int
    matched_accounts: int


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    """Candidates and metrics returned by `discover_accounts_by_topic0`."""

    candidates: tuple[DiscoveryCandidate, ...]
    metrics: DiscoveryMetrics


@dataclass(frozen=True, slots=True)
class SlotHashCandidate:
    """One `Discover(slotHash)` log of an authenticated account that holds the slot hash in a current seat."""

    account: bytes
    slot_hash: bytes
    block_number: int
    tx_hash: bytes
    log_index: int


@dataclass(frozen=True, slots=True)
class SlotHashDiscoveryMetrics:
    """Log scan and validation metrics for discovery by indexed slot hash."""

    from_block: int
    to_block: int
    blocks_scanned: int
    rpc_chunks: int
    total_discover_logs: int
    unique_emitters: int
    valid_clones: int
    rejected_non_clones: int
    rejected_malformed_logs: int
    # Clones that emitted a well-formed log but are unanchored, under MODE_PQ, unverifiable, or no longer hold the key.
    rejected_unverified_clones: int
    matched_accounts: int


@dataclass(frozen=True, slots=True)
class SlotHashDiscoveryResult:
    """Candidates and metrics returned by `discover_accounts_by_slot_hash`."""

    candidates: tuple[SlotHashCandidate, ...]
    metrics: SlotHashDiscoveryMetrics


@runtime_checkable
class RpcClient(Protocol):
    """Minimal read-only RPC abstraction used by recovery state reconstruction.

    `get_code` and `eth_call` read at block `block_number`, or at the latest block when it is `None`.
    `latest_block` and `get_block` return the number and the hash of a block.
    """

    def chain_id(self) -> int: ...

    def latest_block(self) -> tuple[int, bytes]: ...

    def get_block(self, block_number: int) -> tuple[int, bytes]: ...

    def get_code(self, address: bytes, *, block_number: int | None = None) -> bytes: ...

    def eth_call(self, to: bytes, data: bytes, *, block_number: int | None = None) -> bytes: ...

    def get_logs(
        self,
        *,
        address: bytes | None,
        topics: Sequence[bytes | None],
        from_block: int,
        to_block: int,
    ) -> list[RpcLog]: ...

    def get_tx(self, tx_hash: bytes) -> RpcTx | None: ...


def _to_bytes(value: object, name: str, expected_len: int | None = None) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        text = value[2:] if value.startswith(("0x", "0X")) else value
        if len(text) % 2:
            raise ChainError(f"{name} hex string has odd length")
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise ChainError(f"{name} contains invalid hex: {exc}") from exc
    else:
        raise ChainError(f"{name} must be bytes or hex str, not {type(value).__name__}")
    if expected_len is not None and len(raw) != expected_len:
        raise ChainError(f"{name} expected {expected_len} bytes, got {len(raw)}")
    return raw


def _translate_rpc_error(exc: Exception, action: str) -> ChainError:
    msg = str(exc)
    lowered = msg.lower()
    if any(marker in lowered for marker in _PRUNED_MARKERS):
        return PrunedHistoryError(f"{action} failed due to pruned/missing history: {msg}")
    return ChainError(f"{action} failed: {msg}")


class Web3RpcClient:
    """`RpcClient` implementation backed by `web3.Web3`."""

    def __init__(self, web3: Web3) -> None:
        self._w3 = web3

    @classmethod
    def from_rpc_url(cls, rpc_url: str, *, timeout: float = 30.0) -> Web3RpcClient:
        """Create a `Web3RpcClient` targeting an HTTP JSON-RPC endpoint."""
        provider = Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": timeout})
        return cls(Web3(provider))

    def chain_id(self) -> int:
        try:
            return int(self._w3.eth.chain_id)
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_chainId") from exc

    def latest_block(self) -> tuple[int, bytes]:
        try:
            block = self._w3.eth.get_block("latest")
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_getBlockByNumber") from exc
        return int(block["number"]), _to_bytes(block["hash"], "block.hash", crypto.WORD_LEN)

    def get_block(self, block_number: int) -> tuple[int, bytes]:
        if block_number < 0:
            raise ValueError(f"block_number must be >= 0, got {block_number}")
        try:
            block = self._w3.eth.get_block(block_number)
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_getBlockByNumber") from exc
        number = int(block["number"])
        if number != block_number:
            raise ChainError(f"eth_getBlockByNumber returned block {number} for requested block {block_number}")
        return number, _to_bytes(block["hash"], "block.hash", crypto.WORD_LEN)

    def get_code(self, address: bytes, *, block_number: int | None = None) -> bytes:
        crypto.require_bytes("address", address, crypto.ADDRESS_LEN)
        try:
            code = self._w3.eth.get_code(
                to_checksum_address(address),
                block_identifier=("latest" if block_number is None else block_number),
            )
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_getCode") from exc
        return bytes(code)

    def eth_call(self, to: bytes, data: bytes, *, block_number: int | None = None) -> bytes:
        crypto.require_bytes("to", to, crypto.ADDRESS_LEN)
        crypto.require_bytes("data", data)
        try:
            out = self._w3.eth.call(
                {"to": to_checksum_address(to), "data": "0x" + data.hex()},
                block_identifier=("latest" if block_number is None else block_number),
            )
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_call") from exc
        return bytes(out)

    def get_logs(
        self,
        *,
        address: bytes | None,
        topics: Sequence[bytes | None],
        from_block: int,
        to_block: int,
    ) -> list[RpcLog]:
        if from_block < 0 or to_block < from_block:
            raise ValueError(f"invalid log block range [{from_block}, {to_block}]")
        filter_params: dict[str, object] = {
            "fromBlock": from_block,
            "toBlock": to_block,
            "topics": [None if t is None else "0x" + t.hex() for t in topics],
        }
        if address is not None:
            crypto.require_bytes("address", address, crypto.ADDRESS_LEN)
            filter_params["address"] = to_checksum_address(address)
        try:
            raw_logs = self._w3.eth.get_logs(filter_params)  # type: ignore[arg-type]
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            raise _translate_rpc_error(exc, "eth_getLogs") from exc
        logs = [
            RpcLog(
                address=_to_bytes(entry["address"], "log.address", crypto.ADDRESS_LEN),
                topics=tuple(_to_bytes(t, "log.topic", crypto.WORD_LEN) for t in entry["topics"]),
                data=_to_bytes(entry["data"], "log.data"),
                block_number=int(entry["blockNumber"]),
                tx_hash=_to_bytes(entry["transactionHash"], "log.tx_hash", crypto.WORD_LEN),
                log_index=int(entry["logIndex"]),
            )
            for entry in raw_logs
        ]
        logs.sort(key=lambda item: (item.block_number, item.log_index))
        return logs

    def get_tx(self, tx_hash: bytes) -> RpcTx | None:
        crypto.require_bytes("tx_hash", tx_hash, crypto.WORD_LEN)
        try:
            tx = self._w3.eth.get_transaction("0x" + tx_hash.hex())
        except TransactionNotFound:
            # The node answered `null`: unknown or unindexed transaction. Callers report it as missing history.
            return None
        except (Web3Exception, OSError, ValueError, TypeError) as exc:
            # Transport and node failures are not a missing transaction: never collapse them into `None`.
            raise _translate_rpc_error(exc, "eth_getTransactionByHash") from exc
        if tx is None:
            return None
        raw_to = tx.get("to")
        to_bytes = None if raw_to is None else _to_bytes(raw_to, "tx.to", crypto.ADDRESS_LEN)
        block_num = tx.get("blockNumber")
        if block_num is None:
            raise ChainError(f"transaction 0x{tx_hash.hex()} is not mined")
        return RpcTx(
            tx_hash=tx_hash,
            to=to_bytes,
            input_data=_to_bytes(tx["input"], "tx.input"),
            block_number=int(block_num),
        )


def decode_state_word(raw_word: int, pq_root: bytes = crypto.ZERO_WORD) -> OnChainState:
    """Decode `STATE_SLOT` raw uint256 and `pqRoot()` word into `OnChainState`."""
    snap = crypto.decode_state_word(raw_word)
    crypto.require_bytes("pq_root", pq_root, crypto.WORD_LEN)
    return OnChainState(
        nonce=snap.spend_nonce,
        update_nonce=snap.update_nonce,
        mode_pq=snap.mode_pq,
        lock=snap.lock,
        rotated=snap.rotated,
        upgraded=snap.upgraded,
        anchored=snap.anchored,
        reserved=snap.reserved_bits,
        commitment_high_192=snap.commit_prefix_192,
        raw_word=snap.raw,
        pq_root=pq_root,
    )


def clone_runtime_bytecode(implementation: bytes) -> bytes:
    """Return the exact 52-byte glaux clone runtime delegating to `implementation`."""
    return crypto.clone_runtime(implementation)


def _resolve_target_block(rpc: RpcClient, to_block: int | None) -> tuple[int, bytes]:
    """Return the number and the hash of the fixed block of a read: `to_block`, or the head block when it is `None`.

    A `to_block` beyond the head is rejected: no state exists there to pin the read to.
    """
    head_num, head_hash = rpc.latest_block()
    if to_block is None:
        return head_num, head_hash
    if to_block < 0 or to_block > head_num:
        raise ValueError(f"to_block ({to_block}) must be within [0, {head_num}], the head block")
    if to_block == head_num:
        return head_num, head_hash
    return rpc.get_block(to_block)


def _iter_block_chunks(from_block: int, to_block: int, chunk_size: int) -> list[tuple[int, int]]:
    if from_block < 0:
        raise ValueError(f"from_block must be >= 0, got {from_block}")
    if chunk_size <= 0:
        raise ValueError(f"chunk_size must be > 0, got {chunk_size}")
    if to_block < from_block:
        raise ValueError(f"to_block ({to_block}) < from_block ({from_block})")
    ranges: list[tuple[int, int]] = []
    cursor = from_block
    while cursor <= to_block:
        end = min(to_block, cursor + chunk_size - 1)
        ranges.append((cursor, end))
        cursor = end + 1
    return ranges


def _query_logs_chunked(
    rpc: RpcClient,
    *,
    address: bytes | None,
    topics: Sequence[bytes | None],
    from_block: int,
    to_block: int,
    chunk_size: int,
) -> tuple[list[RpcLog], int]:
    chunks = _iter_block_chunks(from_block, to_block, chunk_size)
    all_logs: list[RpcLog] = []
    for start, end in chunks:
        all_logs.extend(rpc.get_logs(address=address, topics=topics, from_block=start, to_block=end))
    all_logs.sort(key=lambda item: (item.block_number, item.log_index))
    return all_logs, len(chunks)


def decode_configured_log(log: RpcLog) -> ConfiguredEvent:
    """Decode a `Configured` event log payload strictly."""
    if not log.topics or log.topics[0] != crypto.TOPIC_CONFIGURED:
        raise MalformedLogError("log topic0 is not Configured")
    try:
        n_raw, raw_slots, pq_epoch, raw_key_ids, salt = eth_abi.decode(
            ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
            log.data,
        )
    except DecodingError as exc:
        raise MalformedLogError(f"malformed Configured log data: {exc}") from exc
    n = int(n_raw)
    if n not in (3, 4):
        raise MalformedLogError(f"Configured log n={n} outside {{3, 4}}")
    slots_all = tuple(bytes(item) for item in raw_slots)
    if n == 3 and slots_all[3] != crypto.ZERO_WORD:
        raise MalformedLogError("Configured log with n=3 carries non-zero fourth slotHash")
    return ConfiguredEvent(
        n=n,
        slot_hashes=slots_all[:n],
        pq_epoch=int(pq_epoch),
        key_ids=tuple(bytes(item) for item in raw_key_ids),
        salt=bytes(salt),
        block_number=log.block_number,
        tx_hash=log.tx_hash,
        log_index=log.log_index,
    )


def decode_key_changed_log(log: RpcLog) -> KeyChangedEvent:
    """Decode a `KeyChanged` event log payload strictly."""
    if not log.topics or log.topics[0] != crypto.TOPIC_KEY_CHANGED:
        raise MalformedLogError("log topic0 is not KeyChanged")
    try:
        update_nonce, op, index, subject, new_salt = eth_abi.decode(
            ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
            log.data,
        )
    except DecodingError as exc:
        raise MalformedLogError(f"malformed KeyChanged log data: {exc}") from exc
    if int(op) not in crypto.VALID_OPS:
        raise MalformedLogError(f"KeyChanged log carries invalid op {op}")
    return KeyChangedEvent(
        update_nonce=int(update_nonce),
        op=int(op),
        index=int(index),
        subject=bytes(subject),
        new_salt=bytes(new_salt),
        block_number=log.block_number,
        tx_hash=log.tx_hash,
        log_index=log.log_index,
    )


def decode_pq_changed_log(log: RpcLog) -> PqChangedEvent:
    """Decode a `PqChanged` event log payload strictly."""
    if not log.topics or log.topics[0] != crypto.TOPIC_PQ_CHANGED:
        raise MalformedLogError("log topic0 is not PqChanged")
    try:
        pq_epoch, raw_key_ids = eth_abi.decode(["uint32", "bytes32[4]"], log.data)
    except DecodingError as exc:
        raise MalformedLogError(f"malformed PqChanged log data: {exc}") from exc
    return PqChangedEvent(
        pq_epoch=int(pq_epoch),
        key_ids=tuple(bytes(item) for item in raw_key_ids),
        block_number=log.block_number,
        tx_hash=log.tx_hash,
        log_index=log.log_index,
    )


def decode_user_op_event_success(log: RpcLog, expected_sender: bytes) -> bool:
    """Decode strictly the `success` flag of an EntryPoint v0.7 `UserOperationEvent` log of `expected_sender`.

    The log must come from the EntryPoint, carry the event topic and its three indexed arguments with
    `expected_sender` as the second, and hold exactly the four static words `nonce`, `success`, `actualGasCost`
    and `actualGasUsed`. `success` is false when the `callData` of the operation reverted.
    """
    crypto.require_bytes("expected_sender", expected_sender, crypto.ADDRESS_LEN)
    if log.address != crypto.ENTRYPOINT:
        raise MalformedLogError("UserOperationEvent log is not emitted by the EntryPoint")
    if len(log.topics) != 4 or log.topics[0] != crypto.TOPIC_USER_OP_EVENT:
        raise MalformedLogError("log is not a UserOperationEvent with three indexed arguments")
    if log.topics[2] != b"\x00" * 12 + expected_sender:
        raise MalformedLogError(f"UserOperationEvent log sender is not 0x{expected_sender.hex()}")
    if len(log.data) != 4 * crypto.WORD_LEN:
        raise MalformedLogError(f"UserOperationEvent log data is {len(log.data)} bytes, expected 4 words")
    success = int.from_bytes(log.data[crypto.WORD_LEN : 2 * crypto.WORD_LEN], "big")
    if success not in (0, 1):
        raise MalformedLogError("UserOperationEvent log success word is not a bool")
    return success == 1


# Birth segment (encoded, decoded), update blocks (encoded, decoded) in execution order, publishConfig call count.
_TxArtifacts = tuple[
    tuple[bytes, codec.BirthSegment] | None,
    tuple[tuple[bytes, codec.UpdateBlock], ...],
    int,
]
_NO_ARTIFACTS: Final[_TxArtifacts] = (None, (), 0)


@dataclass(frozen=True, slots=True)
class _UserOp:
    """The fields of an ERC-4337 v0.7 `PackedUserOperation` that can carry artifacts of an account."""

    sender: bytes
    init_code: bytes
    call_data: bytes
    signature: bytes


def _expected_subject(block: codec.UpdateBlock) -> bytes:
    if block.op in (crypto.OP_REPLACE, crypto.OP_ADD):
        return crypto.slot_hash(block.new_kind, block.new_key)
    if block.op == crypto.OP_REMOVE:
        return crypto.ZERO_WORD
    if block.old_pq_opening is None:
        raise ChainError("INIT_RESERVE UpdateBlock missing old_pq_opening")
    return crypto.pq_root(block.old_pq_opening.pq_epoch + 1, block.new_key_ids)


def _parse_account_calldata(
    data: bytes,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    allow_init: bool,
) -> _TxArtifacts:
    if len(data) < crypto.SELECTOR_LEN:
        return _NO_ARTIFACTS
    sel = data[: crypto.SELECTOR_LEN]
    try:
        if allow_init and sel == crypto.SEL_INIT:
            seg, consumed = codec.parse_birth_segment(data, crypto.SELECTOR_LEN)
            if consumed != len(data):
                raise MalformedCalldataError("SEL_INIT calldata has trailing bytes")
            if crypto.create2_address(seg.opening.c, deployment.init_hash, deployment.deployer) != account:
                return _NO_ARTIFACTS
            return (codec.encode_birth_segment(seg), seg), (), 0
        if sel == crypto.SEL_CONFIG:
            block = codec.parse_config_calldata(data)
            return None, ((codec.encode_update_block(block), block),), 0
        if sel == crypto.SEL_UPDATE_SPEND:
            uas = codec.parse_update_and_spend_calldata(data)
            return None, tuple((codec.encode_update_block(blk), blk) for blk in uas.updates), 0
        if sel == crypto.SEL_PUBLISH:
            return None, (), 1
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise MalformedCalldataError(f"failed parsing account calldata: {exc}") from exc
    return _NO_ARTIFACTS


def _merge_artifacts(parts: Sequence[_TxArtifacts]) -> _TxArtifacts:
    """Join artifacts listed in execution order: the first birth, every update block, the count of publications."""
    birth = next((part[0] for part in parts if part[0] is not None), None)
    updates = tuple(update for part in parts for update in part[1])
    return birth, updates, sum(part[2] for part in parts)


def _entry_payload_artifacts(
    payload: bytes,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    tx: RpcTx,
) -> _TxArtifacts:
    """Extract the birth and the forwarded account call of a `GlauxEntry` payload, when it targets `account`."""
    try:
        entry_payload = codec.parse_entry_payload(payload)
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise MalformedCalldataError(
            f"failed parsing GlauxEntry calldata in tx 0x{tx.tx_hash.hex()}: {exc}"
        ) from exc
    if crypto.create2_address(entry_payload.c, deployment.init_hash, deployment.deployer) != account:
        return _NO_ARTIFACTS
    birth_out: tuple[bytes, codec.BirthSegment] | None = None
    birth = entry_payload.birth
    if birth is not None:
        if crypto.create2_address(birth.opening.c, deployment.init_hash, deployment.deployer) != account:
            return _NO_ARTIFACTS
        birth_out = (codec.encode_birth_segment(birth), birth)
    _, updates, publish_count = _parse_account_calldata(
        entry_payload.account_calldata, account, deployment, allow_init=False
    )
    return birth_out, updates, publish_count


def _decode_entrypoint_user_ops(tx: RpcTx) -> tuple[_UserOp, ...] | None:
    """Decode the user operations of an EntryPoint v0.7 bundle in execution order; `None` for any other call.

    `handleAggregatedOps` runs its aggregator groups in order and the operations of each group in order, so the
    groups are flattened. Calldata that carries a bundle selector and does not decode raises
    `MalformedCalldataError`.
    """
    selector = tx.input_data[: crypto.SELECTOR_LEN]
    body = tx.input_data[crypto.SELECTOR_LEN :]
    try:
        if selector == crypto.SEL_HANDLE_OPS:
            raw_ops, _ = eth_abi.decode(crypto.HANDLE_OPS_ABI, body)
        elif selector == crypto.SEL_HANDLE_AGGREGATED_OPS:
            groups, _ = eth_abi.decode(crypto.HANDLE_AGGREGATED_OPS_ABI, body)
            raw_ops = tuple(op for group in groups for op in group[0])
        else:
            return None
    except (DecodingError, ValueError, TypeError, OverflowError) as exc:
        raise MalformedCalldataError(f"malformed EntryPoint calldata in tx 0x{tx.tx_hash.hex()}: {exc}") from exc
    # PackedUserOperation: sender, nonce, initCode, callData, accountGasLimits, preVerificationGas, gasFees,
    # paymasterAndData, signature.
    return tuple(
        _UserOp(
            sender=_to_bytes(op[0], "userOp.sender", crypto.ADDRESS_LEN),
            init_code=bytes(op[2]),
            call_data=bytes(op[3]),
            signature=bytes(op[8]),
        )
        for op in raw_ops
    )


def _userop_signature_birth(
    signature: bytes,
    account: bytes,
    deployment: descriptor.DeploymentRef,
) -> tuple[bytes, codec.BirthSegment] | None:
    """Return the `BirthSegment` appended to a `userOp.signature`, when it creates `account`.

    `validateUserOp` passes that segment to `glaux.initialize` on an untouched account. A signature outside this
    grammar, or a segment of another address, never reaches `glaux.initialize`: the account rejects it, and after
    MIGRA its module reads the signature under rules of its own. Such a signature carries no birth and is skipped.
    """
    try:
        parsed = codec.parse_userop_signature(signature)
    except (codec.CodecError, ValueError, TypeError):
        return None
    birth = parsed.birth
    if birth is None:
        return None
    if crypto.create2_address(birth.opening.c, deployment.init_hash, deployment.deployer) != account:
        return None
    return codec.encode_birth_segment(birth), birth


def _execute4337_artifacts(
    call_data: bytes,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    tx: RpcTx,
) -> _TxArtifacts:
    """Extract the artifacts of the calls that a `glaux.execute4337WithCallGas` batch sends to `account` itself.

    The batch runs only on an anchored account and `glaux.initialize` only on an untouched one, so an
    initialization inside a batch always reverts: it is never read as a birth.
    """
    if call_data[: crypto.SELECTOR_LEN] != crypto.SEL_EXEC4337:
        return _NO_ARTIFACTS
    try:
        payload = codec.parse_execute4337_calldata(call_data)
    except (codec.CodecError, ValueError, TypeError) as exc:
        raise MalformedCalldataError(
            f"failed parsing execute4337WithCallGas calldata in tx 0x{tx.tx_hash.hex()}: {exc}"
        ) from exc
    return _merge_artifacts(
        [
            _parse_account_calldata(call.data, account, deployment, allow_init=False)
            for call in payload.calls
            if call.to == account and len(call.data) >= crypto.SELECTOR_LEN
        ]
    )


def _entrypoint_artifacts(
    tx: RpcTx,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    op_success: Sequence[bool] | None = None,
) -> _TxArtifacts:
    """Extract the artifacts of `account` from an ERC-4337 EntryPoint v0.7 bundle.

    The EntryPoint validates every user operation in order, then executes every one in the same order. Validation
    runs `initCode` (a `GlauxEntry` payload creates and initializes the account, then forwards its account call)
    and `validateUserOp`, which initializes an untouched account from the `BirthSegment` appended to the
    signature. Execution runs `callData`. The artifacts are returned in that order, the order of the logs the
    account emitted. User operations of other senders are ignored.

    A bundle succeeds even when the `callData` of an operation reverts: the validation of that operation stays
    committed and its execution leaves no log. `op_success` carries the `success` flag of the `UserOperationEvent`
    of each operation of `account`, in bundle order: the `callData` of an operation that reverted is not read.
    A count of flags other than the count of those operations raises `StateMismatchError`. Without `op_success`
    the outcome is unknown and every `callData` is read.
    """
    user_ops = _decode_entrypoint_user_ops(tx)
    if user_ops is None:
        return _NO_ARTIFACTS
    own_ops = [op for op in user_ops if op.sender == account]
    if op_success is not None and len(op_success) != len(own_ops):
        raise StateMismatchError(
            f"tx 0x{tx.tx_hash.hex()} carries {len(own_ops)} user operations of the account, "
            f"{len(op_success)} UserOperationEvent logs"
        )
    parts: list[_TxArtifacts] = []
    for op in own_ops:
        if op.init_code[: crypto.ADDRESS_LEN] == deployment.entry:
            parts.append(_entry_payload_artifacts(op.init_code[crypto.ADDRESS_LEN :], account, deployment, tx))
        parts.append((_userop_signature_birth(op.signature, account, deployment), (), 0))
    for position, op in enumerate(own_ops):
        if op_success is None or op_success[position] is True:
            parts.append(_execute4337_artifacts(op.call_data, account, deployment, tx))
    return _merge_artifacts(parts)


def _extract_tx_artifacts(
    tx: RpcTx,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    op_success: Sequence[bool] | None = None,
) -> _TxArtifacts:
    """Extract the birth segment, the update blocks and the exact count of publishConfig calls of `account`."""
    crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
    if tx.to is None:
        return _NO_ARTIFACTS
    if tx.to == deployment.entry:
        return _entry_payload_artifacts(tx.input_data, account, deployment, tx)
    if tx.to == account:
        return _parse_account_calldata(tx.input_data, account, deployment, allow_init=True)
    if tx.to == crypto.ENTRYPOINT:
        return _entrypoint_artifacts(tx, account, deployment, op_success=op_success)
    return _NO_ARTIFACTS


def extract_tx_artifacts(
    tx: RpcTx,
    account: bytes,
    deployment: descriptor.DeploymentRef,
) -> tuple[tuple[bytes, codec.BirthSegment] | None, tuple[tuple[bytes, codec.UpdateBlock], ...], bool]:
    """Extract birth segment, update blocks, and publishConfig flag for `account` from `tx`.

    Three delivery paths are read: a call to `GlauxEntry`, a direct call to the account, and an ERC-4337
    EntryPoint v0.7 bundle (`handleOps` or `handleAggregatedOps`) holding user operations of the account. A
    transaction that reaches the account through any other contract yields no artifact.

    The transaction alone does not tell whether the `callData` of a user operation reverted inside a bundle that
    succeeded, so every `callData` is read here. `reconstruct_chain_state` reads the outcome of each operation
    from the logs of the EntryPoint and skips the ones that reverted.
    """
    birth, updates, publish_count = _extract_tx_artifacts(tx, account, deployment)
    return birth, updates, publish_count > 0


def read_live_state(
    rpc: RpcClient,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    block_number: int | None = None,
) -> tuple[bool, OnChainState | None]:
    """Verify deterministic clone bytecode (when deployed) and read live `state()` + `pqRoot()`.

    The code and both words are read at block `block_number`, or at the latest block when it is `None`.
    """
    crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
    code = rpc.get_code(account, block_number=block_number)
    if not code:
        return False, None
    expected_code = clone_runtime_bytecode(deployment.implementation)
    if code != expected_code:
        raise InvalidCloneError(
            f"address 0x{account.hex()} runtime code disagrees with clone of 0x{deployment.implementation.hex()}"
        )
    raw_state_bytes = rpc.eth_call(account, crypto.ABI_STATE, block_number=block_number)
    if len(raw_state_bytes) != crypto.WORD_LEN:
        raise ChainError(f"state() returned {len(raw_state_bytes)} bytes, expected 32 bytes")
    raw_pq_root = rpc.eth_call(account, crypto.ABI_PQ_ROOT, block_number=block_number)
    if len(raw_pq_root) != crypto.WORD_LEN:
        raise ChainError(f"pqRoot() returned {len(raw_pq_root)} bytes, expected 32 bytes")
    return True, decode_state_word(int.from_bytes(raw_state_bytes, "big"), raw_pq_root)


def _match_pq_changes(
    live: OnChainState,
    derived: descriptor.DerivedAccountState,
    pq_logs: Sequence[RpcLog],
) -> int:
    """Verify the live root against the `PqChanged` chain and return the live `pqEpoch` it proves."""
    events = [decode_pq_changed_log(log) for log in pq_logs]
    if not events:
        if live.pq_root != derived.pq_root:
            raise StateMismatchError(
                f"live pqRoot 0x{live.pq_root.hex()} disagrees with derived pqRoot 0x{derived.pq_root.hex()}"
            )
        return derived.pq_epoch

    cur_epoch = derived.pq_epoch
    cur_root = derived.pq_root
    for event in events:
        if event.pq_epoch <= derived.pq_epoch:
            if event.pq_epoch == derived.pq_epoch and (
                crypto.pq_root(event.pq_epoch, event.key_ids) != derived.pq_root
            ):
                raise StateMismatchError("PqChanged log at derived pq_epoch disagrees with derived pqRoot")
            continue
        if event.pq_epoch != cur_epoch + 1:
            raise StateMismatchError(f"non-contiguous PqChanged epoch: expected {cur_epoch + 1}, got {event.pq_epoch}")
        cur_epoch = event.pq_epoch
        cur_root = crypto.pq_root(event.pq_epoch, event.key_ids)

    if cur_root != live.pq_root:
        raise StateMismatchError(
            f"live pqRoot 0x{live.pq_root.hex()} disagrees with PqChanged-derived pqRoot 0x{cur_root.hex()}"
        )
    return cur_epoch


def _verify_live_against_derived(
    rpc: RpcClient,
    account: bytes,
    live: OnChainState,
    derived: descriptor.DerivedAccountState,
    deployment: descriptor.DeploymentRef,
    *,
    from_block: int,
    to_block: int,
    chunk_size: int,
) -> int:
    """Check live state against `derived` and return the verified live `pqEpoch`."""
    if derived.update_nonce != live.update_nonce:
        raise StateMismatchError(
            f"live updateNonce={live.update_nonce} disagrees with derived updateNonce={derived.update_nonce}"
        )
    live_pq_epoch = derived.pq_epoch
    if live.pq_root != derived.pq_root:
        try:
            pq_logs, _ = _query_logs_chunked(
                rpc,
                address=account,
                topics=(crypto.TOPIC_PQ_CHANGED,),
                from_block=from_block,
                to_block=to_block,
                chunk_size=chunk_size,
            )
        except PrunedHistoryError as exc:
            raise StateMismatchError(
                "live pqRoot differs from classical history and RPC history is too pruned to verify PqChanged"
            ) from exc
        live_pq_epoch = _match_pq_changes(live, derived, pq_logs)
    if live.mode_pq:
        # The curve commitment is not maintained under MODE_PQ (Specification §5.4).
        return live_pq_epoch
    expected_commitment = derived.commitment
    if live.pq_root != derived.pq_root:
        # The root moved through the verified PqChanged chain. Certificates never change slots or salt: with
        # MODE_PQ clear a certificate re-commits the current curve configuration under the new root (§7.7).
        expected_commitment = crypto.config_commitment(
            derived.n, derived.slot_hashes, crypto.x_hash(live.pq_root, derived.salt)
        )
    if not crypto.check_commitment(live.raw_word, expected_commitment, account, deployment.init_hash):
        raise StateMismatchError("live commitment prefix disagrees with derived commitment")
    return live_pq_epoch


def _configured_matches_birth(evt: ConfiguredEvent, opening: codec.HashOpening) -> bool:
    return (
        evt.n == opening.n
        and evt.slot_hashes == opening.slot_hashes
        and evt.pq_epoch == opening.pq_epoch
        and evt.key_ids == opening.key_ids
        and evt.salt == opening.salt
    )


def _read_user_op_success(rpc: RpcClient, tx: RpcTx, account: bytes) -> tuple[bool, ...]:
    """Return the `success` flag of each user operation of `account` in EntryPoint bundle `tx`, in bundle order.

    The EntryPoint emits one `UserOperationEvent` per operation, right after the execution phase of that
    operation, so the log order is the bundle order. The node filter is not trusted: every log is decoded strictly.
    """
    logs = rpc.get_logs(
        address=crypto.ENTRYPOINT,
        topics=(crypto.TOPIC_USER_OP_EVENT, None, b"\x00" * 12 + account),
        from_block=tx.block_number,
        to_block=tx.block_number,
    )
    own_logs = sorted((log for log in logs if log.tx_hash == tx.tx_hash), key=lambda item: item.log_index)
    return tuple(decode_user_op_event_success(log, account) for log in own_logs)


def _extract_log_tx_artifacts(
    rpc: RpcClient,
    op_success_cache: dict[bytes, tuple[bool, ...]],
    tx: RpcTx,
    account: bytes,
    deployment: descriptor.DeploymentRef,
) -> _TxArtifacts:
    """Extract the artifacts of `account` from `tx`, a transaction that carries a log of the account.

    For an EntryPoint bundle the outcome of each user operation of the account is read once from the
    `UserOperationEvent` logs of the transaction, so the `callData` of an operation that reverted is not read.
    """
    op_success: tuple[bool, ...] | None = None
    if tx.to == crypto.ENTRYPOINT:
        if tx.tx_hash not in op_success_cache:
            op_success_cache[tx.tx_hash] = _read_user_op_success(rpc, tx, account)
        op_success = op_success_cache[tx.tx_hash]
    return _extract_tx_artifacts(tx, account, deployment, op_success=op_success)


def _extract_birth_and_published(
    rpc: RpcClient,
    tx_cache: dict[bytes, RpcTx],
    op_success_cache: dict[bytes, tuple[bool, ...]],
    configured_logs: Sequence[RpcLog],
    chain_id: int,
    account: bytes,
    deployment: descriptor.DeploymentRef,
) -> tuple[descriptor.BirthRecord, tuple[ConfiguredEvent, ...]]:
    birth_record: descriptor.BirthRecord | None = None
    published: list[ConfiguredEvent] = []
    logs_per_tx: dict[bytes, int] = {}
    for log in configured_logs:
        logs_per_tx[log.tx_hash] = logs_per_tx.get(log.tx_hash, 0) + 1
    seen_per_tx: dict[bytes, int] = {}

    for log in configured_logs:
        evt = decode_configured_log(log)
        tx = tx_cache.get(log.tx_hash)
        if tx is None:
            fetched = rpc.get_tx(log.tx_hash)
            if fetched is None:
                raise PrunedHistoryError(f"missing transaction 0x{log.tx_hash.hex()} for Configured log")
            tx = fetched
            tx_cache[log.tx_hash] = tx
        birth_art, _, publish_count = _extract_log_tx_artifacts(rpc, op_success_cache, tx, account, deployment)
        if birth_art is None and publish_count == 0:
            raise PrunedHistoryError(
                f"Configured log in tx 0x{log.tx_hash.hex()} lacks birth calldata (indirect call or pruned)"
            )
        position = seen_per_tx.get(log.tx_hash, 0)
        seen_per_tx[log.tx_hash] = position + 1
        # GlauxEntry runs `initialize` only on an unanchored account, before the forwarded call, so a birth
        # segment in calldata emitted Configured only when the transaction carries one more Configured log than
        # its publications alone; that birth log comes first (Specification §5.8, §7.9). A batch or a bundle can
        # publish more than once, so every publishConfig call is counted.
        log_count = logs_per_tx[log.tx_hash]
        emits_birth = birth_art is not None and log_count == 1 + publish_count
        if log_count != int(emits_birth) + publish_count:
            raise StateMismatchError(
                f"tx 0x{log.tx_hash.hex()} carries {log_count} Configured logs, inconsistent with its calldata"
            )
        if emits_birth and position == 0 and birth_art is not None:
            seg_bytes, seg = birth_art
            if not _configured_matches_birth(evt, seg.opening):
                raise StateMismatchError(f"birth Configured log in tx 0x{log.tx_hash.hex()} disagrees with calldata")
            if birth_record is not None:
                raise StateMismatchError("multiple birth Configured events found for account")
            birth_record = descriptor.BirthRecord(
                commitment=seg.opening.c,
                segment_bytes=seg_bytes,
                anchor=descriptor.TxAnchor(chain_id=chain_id, block_number=log.block_number, tx_hash=log.tx_hash),
            )
        else:
            published.append(evt)

    if birth_record is None:
        raise PrunedHistoryError(
            f"birth Configured event missing for anchored account 0x{account.hex()} (history pruned)"
        )
    return birth_record, tuple(published)


def _extract_ordered_updates(
    rpc: RpcClient,
    tx_cache: dict[bytes, RpcTx],
    op_success_cache: dict[bytes, tuple[bool, ...]],
    key_logs: Sequence[RpcLog],
    chain_id: int,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    live_update_nonce: int,
) -> tuple[descriptor.UpdateRecord, ...]:
    records_by_nonce: dict[int, descriptor.UpdateRecord] = {}
    parsed_cache: dict[bytes, tuple[tuple[bytes, codec.UpdateBlock], ...]] = {}
    consumed_per_tx: dict[bytes, int] = {}

    for log in key_logs:
        evt = decode_key_changed_log(log)
        if log.tx_hash not in parsed_cache:
            tx = tx_cache.get(log.tx_hash)
            if tx is None:
                fetched = rpc.get_tx(log.tx_hash)
                if fetched is None:
                    raise PrunedHistoryError(f"missing transaction 0x{log.tx_hash.hex()} for KeyChanged log")
                tx = fetched
                tx_cache[log.tx_hash] = tx
            _, updates_in_tx, _ = _extract_log_tx_artifacts(rpc, op_success_cache, tx, account, deployment)
            parsed_cache[log.tx_hash] = updates_in_tx

        tx_updates = parsed_cache[log.tx_hash]
        # Every applied block emits exactly one KeyChanged, in calldata order: the k-th log of a transaction
        # belongs to its k-th block. Field matching alone would bind two identical-looking blocks to one log.
        position = consumed_per_tx.get(log.tx_hash, 0)
        if position >= len(tx_updates):
            raise PrunedHistoryError(
                f"no matching UpdateBlock found in tx 0x{log.tx_hash.hex()} for update_nonce={evt.update_nonce}"
            )
        consumed_per_tx[log.tx_hash] = position + 1
        block_bytes, block = tx_updates[position]
        if (
            block.op != evt.op
            or block.index != evt.index
            or block.new_salt != evt.new_salt
            or _expected_subject(block) != evt.subject
        ):
            raise StateMismatchError(
                f"UpdateBlock {position} in tx 0x{log.tx_hash.hex()} disagrees with KeyChanged "
                f"update_nonce={evt.update_nonce}"
            )

        candidate = descriptor.UpdateRecord(
            update_nonce=evt.update_nonce,
            op=crypto.OP_NAMES[evt.op],
            block_bytes=block_bytes,
            published_on=(descriptor.TxAnchor(chain_id=chain_id, block_number=log.block_number, tx_hash=log.tx_hash),),
        )
        descriptor.check_no_equivocation(list(records_by_nonce.values()), candidate)
        if evt.update_nonce not in records_by_nonce:
            records_by_nonce[evt.update_nonce] = candidate

    for tx_hash, consumed in consumed_per_tx.items():
        total = len(parsed_cache[tx_hash])
        if consumed != total:
            raise StateMismatchError(f"tx 0x{tx_hash.hex()} carries {total} UpdateBlocks, {consumed} KeyChanged logs")

    ordered: list[descriptor.UpdateRecord] = []
    for nonce in range(1, live_update_nonce + 1):
        if nonce not in records_by_nonce:
            raise PrunedHistoryError(
                f"missing KeyChanged update_nonce={nonce} for anchored account at updateNonce={live_update_nonce}"
            )
        ordered.append(records_by_nonce[nonce])
    if len(records_by_nonce) != live_update_nonce:
        extra = sorted(set(records_by_nonce) - set(range(1, live_update_nonce + 1)))
        raise StateMismatchError(f"unexpected KeyChanged events beyond live updateNonce={live_update_nonce}: {extra}")
    return tuple(ordered)


def _extract_pq_changes(
    pq_logs: Sequence[RpcLog],
    key_logs: Sequence[RpcLog],
    birth_pq_epoch: int,
) -> tuple[descriptor.PqChangeRecord, ...]:
    """Place every certificate of the account between its updates, from the `PqChanged` and `KeyChanged` logs.

    A certificate (`glaux.pqCert`, or the ones in front of `glaux.migra`) emits `PqChanged` and leaves `updateNonce`
    alone, so its place in the history is the position of its log: it follows the update of the last `KeyChanged`
    log before it, or the birth when there is none. `INIT_RESERVE` emits `PqChanged` too, right before its own
    `KeyChanged`: that epoch moves with the update record, so that log is not a certificate. A log at or below the
    birth epoch is no certificate either: the birth emits no `PqChanged`.
    """
    key_events = sorted(
        (decode_key_changed_log(log) for log in key_logs), key=lambda item: (item.block_number, item.log_index)
    )
    pq_events = sorted(
        (decode_pq_changed_log(log) for log in pq_logs), key=lambda item: (item.block_number, item.log_index)
    )
    # The `PqChanged` of an INIT_RESERVE is the last one of its transaction before its `KeyChanged`.
    reserve_positions: set[tuple[int, int]] = set()
    for key_evt in key_events:
        if key_evt.op != crypto.OP_INIT_RESERVE:
            continue
        own = [
            (evt.block_number, evt.log_index)
            for evt in pq_events
            if evt.block_number == key_evt.block_number
            and evt.tx_hash == key_evt.tx_hash
            and evt.log_index < key_evt.log_index
            and (evt.block_number, evt.log_index) not in reserve_positions
        ]
        if own:
            reserve_positions.add(own[-1])

    changes: list[descriptor.PqChangeRecord] = []
    for evt in pq_events:
        position = (evt.block_number, evt.log_index)
        if evt.pq_epoch <= birth_pq_epoch or position in reserve_positions:
            continue
        preceding = [item.update_nonce for item in key_events if (item.block_number, item.log_index) < position]
        changes.append(
            descriptor.PqChangeRecord(
                after_update_nonce=max(preceding, default=0), pq_epoch=evt.pq_epoch, key_ids=evt.key_ids
            )
        )
    return tuple(changes)


def reconstruct_chain_state(
    rpc: RpcClient,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    from_block: int = 0,
    to_block: int | None = None,
    chunk_size: int = 2000,
    verify_signatures: bool = True,
) -> ChainAccountView:
    """Reconstruct account state solely from RPC logs and transaction calldata.

    Code, `state()` and `pqRoot()` are read at the same fixed block as the upper bound of the log scan: `to_block`,
    or the head block when it is `None` (Specification §7.9). The view carries the number and the hash of that
    block. A `to_block` beyond the head raises `ValueError`.

    The signatures of the reconstructed birth and update blocks are verified offline unless `verify_signatures`
    is False: calldata bound to a log by its position is not trusted to be the calldata the account accepted.

    The certificates of the account are read from its `PqChanged` logs and replayed between its updates, so an
    update that opens a root a certificate wrote is verified against that root. The view lists them in `pq_changes`.
    """
    crypto.require_bytes("account", account, crypto.ADDRESS_LEN)
    descriptor.validate_deployment(deployment)
    chain_id = rpc.chain_id()
    target_to, target_hash = _resolve_target_block(rpc, to_block)

    deployed, live = read_live_state(rpc, account, deployment, block_number=target_to)
    if not deployed or live is None:
        return ChainAccountView(
            chain_id=chain_id,
            account=account,
            block_number=target_to,
            block_hash=target_hash,
            deployed=False,
            state=None,
            birth=None,
            updates=(),
            pending_updates=(),
            needs_birth=True,
            reconstructed_from_descriptor=False,
            published_configs=(),
        )
    if not live.anchored:
        return ChainAccountView(
            chain_id=chain_id,
            account=account,
            block_number=target_to,
            block_hash=target_hash,
            deployed=True,
            state=live,
            birth=None,
            updates=(),
            pending_updates=(),
            needs_birth=True,
            reconstructed_from_descriptor=False,
            published_configs=(),
        )

    configured_logs, _ = _query_logs_chunked(
        rpc,
        address=account,
        topics=(crypto.TOPIC_CONFIGURED,),
        from_block=from_block,
        to_block=target_to,
        chunk_size=chunk_size,
    )
    key_logs, _ = _query_logs_chunked(
        rpc,
        address=account,
        topics=(crypto.TOPIC_KEY_CHANGED,),
        from_block=from_block,
        to_block=target_to,
        chunk_size=chunk_size,
    )

    tx_cache: dict[bytes, RpcTx] = {}
    # `success` flags of the user operations of the account, per EntryPoint bundle, read once per transaction.
    op_success_cache: dict[bytes, tuple[bool, ...]] = {}
    birth_record, published_configs = _extract_birth_and_published(
        rpc, tx_cache, op_success_cache, configured_logs, chain_id, account, deployment
    )
    updates = _extract_ordered_updates(
        rpc, tx_cache, op_success_cache, key_logs, chain_id, account, deployment, live.update_nonce
    )
    try:
        birth_seg, _ = codec.parse_birth_segment(birth_record.segment_bytes, 0)
    except codec.CodecError as exc:
        raise MalformedCalldataError(f"invalid BirthSegment of account 0x{account.hex()}: {exc}") from exc
    birth_opening = birth_seg.opening
    # Every `PqChanged` raises `pqEpoch` and the root binds the epoch, so an account whose live root is still its
    # birth root never emitted one: its `PqChanged` logs are not queried.
    pq_changes: tuple[descriptor.PqChangeRecord, ...] = ()
    if live.pq_root != birth_opening.pq_root:
        pq_logs, _ = _query_logs_chunked(
            rpc,
            address=account,
            topics=(crypto.TOPIC_PQ_CHANGED,),
            from_block=from_block,
            to_block=target_to,
            chunk_size=chunk_size,
        )
        pq_changes = _extract_pq_changes(pq_logs, key_logs, birth_opening.pq_epoch)

    temp_desc = descriptor.RecoveryDescriptor(
        schema=descriptor.DESCRIPTOR_SCHEMA,
        protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
        account=account,
        deployment=deployment,
        birth=birth_record,
        updates=updates,
        snapshots=(),
        pq_changes=pq_changes,
    )
    derived = descriptor.validate_descriptor(temp_desc, verify_signatures=verify_signatures)
    live_pq_epoch = _verify_live_against_derived(
        rpc, account, live, derived, deployment, from_block=from_block, to_block=target_to, chunk_size=chunk_size
    )

    return ChainAccountView(
        chain_id=chain_id,
        account=account,
        block_number=target_to,
        block_hash=target_hash,
        deployed=True,
        state=live,
        birth=birth_record,
        updates=updates,
        pending_updates=(),
        needs_birth=False,
        reconstructed_from_descriptor=False,
        published_configs=published_configs,
        pq_epoch=live_pq_epoch,
        pq_changes=pq_changes,
    )


def reconstruct_with_descriptor(
    rpc: RpcClient,
    desc: descriptor.RecoveryDescriptor,
    *,
    from_block: int = 0,
    to_block: int | None = None,
    chunk_size: int = 2000,
    verify_signatures: bool = True,
) -> ChainAccountView:
    """Reconcile a validated `RecoveryDescriptor` against live RPC state, computing pending updates.

    Code, `state()` and `pqRoot()` are read at the same fixed block as the upper bound of the log scan: `to_block`,
    or the head block when it is `None` (Specification §7.9). The view carries the number and the hash of that
    block. A `to_block` beyond the head raises `ValueError`.

    Every signature of the descriptor is verified offline unless `verify_signatures` is False: the pending
    updates it returns were never checked by this network.

    The view lists in `pq_changes` the certificates of the descriptor this copy applied. A certificate recorded
    right after the live update nonce and not yet run on this copy is left out: the copy is read at its own root.
    """
    descriptor.validate_descriptor(desc, verify_signatures=verify_signatures)
    chain_id = rpc.chain_id()
    target_to, target_hash = _resolve_target_block(rpc, to_block)

    deployed, live = read_live_state(rpc, desc.account, desc.deployment, block_number=target_to)
    if not deployed or live is None or not live.anchored:
        return ChainAccountView(
            chain_id=chain_id,
            account=desc.account,
            block_number=target_to,
            block_hash=target_hash,
            deployed=deployed,
            state=live,
            birth=desc.birth,
            updates=(),
            pending_updates=desc.updates,
            needs_birth=True,
            reconstructed_from_descriptor=True,
            published_configs=(),
        )

    if live.update_nonce > len(desc.updates):
        raise StateMismatchError(
            f"chain updateNonce={live.update_nonce} is ahead of descriptor history ({len(desc.updates)})"
        )
    applied = desc.updates[: live.update_nonce]
    pending = desc.updates[live.update_nonce :]

    def derive_prefix(changes: tuple[descriptor.PqChangeRecord, ...]) -> descriptor.DerivedAccountState:
        prefix_desc = descriptor.RecoveryDescriptor(
            schema=desc.schema,
            protocol_version=desc.protocol_version,
            account=desc.account,
            deployment=desc.deployment,
            birth=desc.birth,
            updates=applied,
            snapshots=(),
            pq_changes=changes,
        )
        # The applied prefix is part of the descriptor validated above: its signatures are not verified twice.
        return descriptor.validate_descriptor(prefix_desc, verify_signatures=False)

    # A certificate recorded before the live update nonce is opened by an applied update: this copy applied it.
    settled = tuple(c for c in desc.pq_changes if c.after_update_nonce < live.update_nonce)
    # The ones recorded right after the live update nonce may still be pending on this copy.
    trailing = tuple(c for c in desc.pq_changes if c.after_update_nonce == live.update_nonce)
    applied_changes = settled + trailing
    derived = derive_prefix(applied_changes)
    if derived.pq_root != live.pq_root:
        # The copy applied the leading ones that end at its live root. When no such prefix exists, all of them are
        # kept and the `PqChanged` logs of the copy decide below.
        for count in range(len(trailing) - 1, -1, -1):
            shorter = derive_prefix(settled + trailing[:count])
            if shorter.pq_root == live.pq_root:
                applied_changes, derived = settled + trailing[:count], shorter
                break
    live_pq_epoch = _verify_live_against_derived(
        rpc,
        desc.account,
        live,
        derived,
        desc.deployment,
        from_block=from_block,
        to_block=target_to,
        chunk_size=chunk_size,
    )

    return ChainAccountView(
        chain_id=chain_id,
        account=desc.account,
        block_number=target_to,
        block_hash=target_hash,
        deployed=True,
        state=live,
        birth=desc.birth,
        updates=applied,
        pending_updates=pending,
        needs_birth=False,
        reconstructed_from_descriptor=True,
        published_configs=(),
        pq_epoch=live_pq_epoch,
        pq_changes=applied_changes,
    )


def _authenticated_curve_seats(
    rpc: RpcClient,
    account: bytes,
    deployment: descriptor.DeploymentRef,
    *,
    from_block: int,
    to_block: int,
    chunk_size: int,
) -> tuple[bytes, ...] | None:
    """Authenticate one clone emitter at fixed block `to_block` and return its current curve seats, else `None`.

    The account qualifies only when its code is the clone, its state word has `ANCHORED` set and `MODE_PQ` clear,
    and its configuration rebuilt from its own events passes the commitment and root checks against the state read
    at `to_block` (Specification §7.9). The state word is read before any of the account's logs: an unanchored or
    `MODE_PQ` emitter is rejected without fetching or decoding its history.

    An emitter whose code, state, logs or history fail verification, whose transactions carry calldata that
    cannot be parsed, or whose history the node no longer serves, is rejected here, so it cannot abort the
    discovery of the other accounts. Any other RPC failure still propagates: it is not a verdict on the emitter.
    """
    try:
        deployed, live = read_live_state(rpc, account, deployment, block_number=to_block)
        if not deployed or live is None or not live.anchored or live.mode_pq:
            # Curve seats authorize nothing under MODE_PQ (Specification §6.4). The curve commitment is no longer
            # maintained there, and module code can emit any log from the account address and rewrite the word:
            # the logs of such an emitter are hostile input and are never read.
            return None
        view = reconstruct_chain_state(
            rpc, account, deployment, from_block=from_block, to_block=to_block, chunk_size=chunk_size
        )
        # The reconstruction reads the state again at the same block: it must agree with the first read.
        if view.state is None or not view.state.anchored or view.state.mode_pq or view.birth is None:
            return None
        # The reconstruction above verified the signatures of this history: here it is replayed for its seats.
        derived = descriptor.validate_descriptor(
            descriptor.RecoveryDescriptor(
                schema=descriptor.DESCRIPTOR_SCHEMA,
                protocol_version=descriptor.DEFAULT_PROTOCOL_VERSION,
                account=account,
                deployment=deployment,
                birth=view.birth,
                updates=view.updates,
                snapshots=(),
                pq_changes=view.pq_changes,
            ),
            verify_signatures=False,
        )
    except (
        InvalidCloneError,
        StateMismatchError,
        PrunedHistoryError,
        MalformedLogError,
        MalformedCalldataError,
        descriptor.DescriptorError,
    ):
        return None
    return derived.slot_hashes[: derived.n]


def discover_accounts_by_topic0(
    rpc: RpcClient,
    deployment: descriptor.DeploymentRef,
    *,
    from_block: int = 0,
    to_block: int | None = None,
    chunk_size: int = 2000,
    candidate_slot_hashes: Sequence[bytes] | None = None,
    min_matching_keys: int = 1,
) -> DiscoveryResult:
    """Scan chunked `Configured` logs and return those of the authenticated accounts, filtered by current seats.

    The query is `eth_getLogs` on `topic0` alone, so any contract can answer it, and module code can emit the log
    from an account address. Every emitter is an untrusted candidate, authenticated at one fixed block `B`
    (`to_block`, or the head block when it is `None`) by the three steps of Specification §7.9:

    1. Its runtime code at `B` is exactly the clone of `deployment.implementation`.
    2. Its state word at `B` has `ANCHORED` set and `MODE_PQ` clear.
    3. Its configuration, rebuilt from its own events up to `B`, passes the commitment and root checks against the
       state read at `B`.

    Every emitter that fails a step is counted in the metrics and dropped; candidates are the well-formed
    `Configured` logs of the accounts that pass all three. With `candidate_slot_hashes`, an account is kept only
    when at least `min_matching_keys` of them occupy its current seats at `B`: a key that was replaced or removed
    matches nothing, although a `Configured` log of the account still names it. The same block range bounds the
    authentication: `from_block` must not be later than the birth of an account, or that account is rejected as
    unverified.
    """
    descriptor.validate_deployment(deployment)
    wanted_set: set[bytes] | None = None
    if candidate_slot_hashes is not None:
        if min_matching_keys <= 0:
            raise ValueError(f"min_matching_keys must be >= 1, got {min_matching_keys}")
        wanted_set = {crypto.require_bytes("candidate_slot_hash", h, crypto.WORD_LEN) for h in candidate_slot_hashes}
    target_to, _ = _resolve_target_block(rpc, to_block)

    logs, rpc_chunks = _query_logs_chunked(
        rpc,
        address=None,
        topics=(crypto.TOPIC_CONFIGURED,),
        from_block=from_block,
        to_block=target_to,
        chunk_size=chunk_size,
    )

    expected_code = clone_runtime_bytecode(deployment.implementation)
    emitter_valid: dict[bytes, bool] = {}
    # Current seats of each authenticated clone; `None` for a clone that failed authentication.
    emitter_seats: dict[bytes, tuple[bytes, ...] | None] = {}
    rejected_malformed = 0
    candidates: list[DiscoveryCandidate] = []

    for log in logs:
        if log.address not in emitter_valid:
            emitter_valid[log.address] = rpc.get_code(log.address, block_number=target_to) == expected_code
        if not emitter_valid[log.address]:
            continue
        try:
            evt = decode_configured_log(log)
        except MalformedLogError:
            rejected_malformed += 1
            continue
        # Each clone with a well-formed log is authenticated once, at the same fixed block as the code read.
        if log.address not in emitter_seats:
            emitter_seats[log.address] = _authenticated_curve_seats(
                rpc,
                log.address,
                deployment,
                from_block=from_block,
                to_block=target_to,
                chunk_size=chunk_size,
            )
        active_seats = emitter_seats[log.address]
        if active_seats is None:
            continue

        pq_r = crypto.pq_root(evt.pq_epoch, evt.key_ids)
        c = crypto.config_commitment(evt.n, evt.slot_hashes, crypto.x_hash(pq_r, evt.salt))
        is_birth = (
            evt.salt == crypto.ZERO_WORD
            and crypto.create2_address(c, deployment.init_hash, deployment.deployer) == log.address
        )
        # The filter runs on the current seats, never on the slots of the event: a retired key holds no seat.
        matching = (
            tuple(idx for idx, h in enumerate(active_seats) if h in wanted_set)
            if wanted_set is not None
            else tuple(range(len(active_seats)))
        )
        if wanted_set is not None and len(matching) < min_matching_keys:
            continue

        candidates.append(
            DiscoveryCandidate(
                account=log.address,
                n=evt.n,
                slot_hashes=evt.slot_hashes,
                pq_epoch=evt.pq_epoch,
                key_ids=evt.key_ids,
                salt=evt.salt,
                is_birth_event=is_birth,
                matching_slot_indices=matching,
                block_number=log.block_number,
                tx_hash=log.tx_hash,
            )
        )

    valid_clones = sum(1 for ok in emitter_valid.values() if ok)
    rejected_non_clones = len(emitter_valid) - valid_clones
    metrics = DiscoveryMetrics(
        from_block=from_block,
        to_block=target_to,
        blocks_scanned=target_to - from_block + 1,
        rpc_chunks=rpc_chunks,
        total_configured_logs=len(logs),
        unique_emitters=len(emitter_valid),
        valid_clones=valid_clones,
        rejected_non_clones=rejected_non_clones,
        rejected_malformed_logs=rejected_malformed,
        rejected_unverified_clones=sum(1 for seats in emitter_seats.values() if seats is None),
        matched_accounts=len({c.account for c in candidates}),
    )
    return DiscoveryResult(candidates=tuple(candidates), metrics=metrics)


def discover_accounts_by_slot_hash(
    rpc: RpcClient,
    deployment: descriptor.DeploymentRef,
    slot_hash: bytes,
    *,
    from_block: int = 0,
    to_block: int | None = None,
    chunk_size: int = 2000,
) -> SlotHashDiscoveryResult:
    """Find the accounts that hold `slot_hash` in a current seat, starting from their `Discover(slot_hash)` logs.

    The query is `eth_getLogs` with `topics=[TOPIC_DISCOVER, slot_hash]` and no address filter, so any contract
    can answer it, and module code can emit the log from an account address. Every emitter is an untrusted
    candidate, authenticated at one fixed block `B` (`to_block`, or the head block when it is `None`) by the three
    steps of Specification §7.9:

    1. Its runtime code at `B` is exactly the clone of `deployment.implementation`.
    2. Its state word at `B` has `ANCHORED` set. An account under `MODE_PQ` is rejected at this step, before any
       of its logs is read: its curve seats authorize nothing.
    3. Its configuration, rebuilt from its own events up to `B`, passes the commitment and root checks against the
       state read at `B`, and `slot_hash` occupies a current seat.

    A log of a clone is considered only in the exact shape the account emits: two topics and empty data. Every
    emitter that fails a step is counted in the metrics and dropped; candidates are the logs of the accounts that
    pass all three. The same block range bounds the authentication: `from_block` must not be later than the birth
    of an account, or that account is rejected as unverified. A `to_block` beyond the head raises `ValueError`.
    """
    descriptor.validate_deployment(deployment)
    crypto.require_bytes("slot_hash", slot_hash, crypto.WORD_LEN)
    if slot_hash == crypto.ZERO_WORD:
        raise ValueError("slot_hash must be non-zero: the account never emits Discover for an empty slot")
    target_to, _ = _resolve_target_block(rpc, to_block)

    logs, rpc_chunks = _query_logs_chunked(
        rpc,
        address=None,
        topics=(crypto.TOPIC_DISCOVER, slot_hash),
        from_block=from_block,
        to_block=target_to,
        chunk_size=chunk_size,
    )

    expected_code = clone_runtime_bytecode(deployment.implementation)
    emitter_valid: dict[bytes, bool] = {}
    emitter_authenticated: dict[bytes, bool] = {}
    rejected_malformed = 0
    candidates: list[SlotHashCandidate] = []

    for log in logs:
        if log.address not in emitter_valid:
            emitter_valid[log.address] = rpc.get_code(log.address, block_number=target_to) == expected_code
        if not emitter_valid[log.address]:
            continue
        # The node filter is not trusted: the topics and the empty data are checked again here.
        if log.topics != (crypto.TOPIC_DISCOVER, slot_hash) or log.data:
            rejected_malformed += 1
            continue
        # Each clone with a well-formed log is authenticated once, at the same fixed block as the code read.
        if log.address not in emitter_authenticated:
            active_seats = _authenticated_curve_seats(
                rpc,
                log.address,
                deployment,
                from_block=from_block,
                to_block=target_to,
                chunk_size=chunk_size,
            )
            # A key that was replaced or removed keeps its Discover log in history but holds no seat.
            emitter_authenticated[log.address] = active_seats is not None and slot_hash in active_seats
        if not emitter_authenticated[log.address]:
            continue
        candidates.append(
            SlotHashCandidate(
                account=log.address,
                slot_hash=slot_hash,
                block_number=log.block_number,
                tx_hash=log.tx_hash,
                log_index=log.log_index,
            )
        )

    valid_clones = sum(1 for ok in emitter_valid.values() if ok)
    metrics = SlotHashDiscoveryMetrics(
        from_block=from_block,
        to_block=target_to,
        blocks_scanned=target_to - from_block + 1,
        rpc_chunks=rpc_chunks,
        total_discover_logs=len(logs),
        unique_emitters=len(emitter_valid),
        valid_clones=valid_clones,
        rejected_non_clones=len(emitter_valid) - valid_clones,
        rejected_malformed_logs=rejected_malformed,
        rejected_unverified_clones=sum(1 for ok in emitter_authenticated.values() if not ok),
        matched_accounts=sum(1 for ok in emitter_authenticated.values() if ok),
    )
    return SlotHashDiscoveryResult(candidates=tuple(candidates), metrics=metrics)
