"""Cryptographic primitives, protocol constants, and commitment helpers for glaux."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from eth_utils import keccak

ADDRESS_LEN: Final = 20
WORD_LEN: Final = 32
SELECTOR_LEN: Final = 4

KIND_P256_RAW: Final = 1
KIND_P256_WEBAUTHN: Final = 2
KIND_SECP256K1_RAW: Final = 3
KIND_SECP256K1_EIP712: Final = 4
VALID_KINDS: Final = frozenset((KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712))

OP_REPLACE: Final = 1
OP_ADD: Final = 2
OP_REMOVE: Final = 3
OP_INIT_RESERVE: Final = 4
OP_SET_MODULE: Final = 5
VALID_OPS: Final = frozenset((OP_REPLACE, OP_ADD, OP_REMOVE, OP_INIT_RESERVE, OP_SET_MODULE))
OP_NAMES: Final[dict[int, str]] = {
    OP_SET_MODULE: "SET_MODULE",
    OP_REPLACE: "REPLACE",
    OP_ADD: "ADD",
    OP_REMOVE: "REMOVE",
    OP_INIT_RESERVE: "INIT_RESERVE",
}
NAME_TO_OP: Final[dict[str, int]] = {name: code for code, name in OP_NAMES.items()}

TAG_COMMIT: Final = 0x10
TAG_SALT: Final = 0x11
TAG_PQ: Final = 0x12

PQ_SLOTS: Final = 4
SLH_PK_LEN: Final = 32
SLH_SIG_LEN: Final = 7856
# Compact sizes of the post-quantum elements (`PqOpening`, `PqSig`, `PqPair`) and the bound on the certificates of
# one `SEL_PQ_CERT` or `SEL_MIGRA` call (Specification §5.6).
PQ_OPENING_LEN: Final = 4 + PQ_SLOTS * 32
PQ_SIG_LEN: Final = 1 + SLH_PK_LEN + SLH_SIG_LEN
PQ_PAIR_LEN: Final = 2 * PQ_SIG_LEN
MAX_CERTIFICATES: Final = 4
MIN_AD_LEN: Final = 37
MAX_AD_LEN: Final = 255
MAX_CF_LEN: Final = 1966

NONCE_BITS: Final = 40
UPDATE_NONCE_SHIFT: Final = 40
UPDATE_NONCE_BITS: Final = 16
MODE_PQ: Final = 1 << 56
LOCK: Final = 1 << 57
ROTATED: Final = 1 << 58
UPGRADED: Final = 1 << 59
ANCHORED: Final = 1 << 60
LOW64_MASK: Final = (1 << 64) - 1
COMMIT_SHIFT: Final = 64

MAX_NONCE: Final = (1 << NONCE_BITS) - 1
MAX_UPDATE_NONCE: Final = (1 << UPDATE_NONCE_BITS) - 1
MAX_PQ_EPOCH: Final = (1 << 32) - 1

ZERO_WORD: Final = b"\x00" * WORD_LEN
ZERO_ADDRESS: Final = b"\x00" * ADDRESS_LEN

NICK: Final = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
ENTRYPOINT: Final = bytes.fromhex("0000000071727de22e5e9d8baf0edac6f37da032")


def _sel(text: str) -> bytes:
    """Compute a 4-byte selector from its ASCII signature."""
    return keccak(text=text)[:SELECTOR_LEN]


SEL_SPEND: Final = _sel("glaux.spend")
SEL_UPDATE_SPEND: Final = _sel("glaux.updateAndSpend")
SEL_CONFIG: Final = _sel("glaux.config")
SEL_PQ_CERT: Final = _sel("glaux.pqCert")
SEL_MIGRA: Final = _sel("glaux.migra")
SEL_PQ_SPEND: Final = _sel("glaux.pqSpend")
SEL_PQ_MODULE: Final = _sel("glaux.pqSetModule")
SEL_PUBLISH: Final = _sel("glaux.publishConfig")
SEL_INIT: Final = _sel("glaux.initialize")
SEL_EXEC4337: Final = _sel("glaux.execute4337WithCallGas")

# ERC-4337 EntryPoint v0.7 bundle entry points. The selectors are derived from the signatures, never copied.
PACKED_USER_OP_ABI: Final = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
HANDLE_OPS_ABI: Final = (f"{PACKED_USER_OP_ABI}[]", "address")
HANDLE_AGGREGATED_OPS_ABI: Final = (f"({PACKED_USER_OP_ABI}[],address,bytes)[]", "address")
SEL_HANDLE_OPS: Final = _sel(f"handleOps({','.join(HANDLE_OPS_ABI)})")
SEL_HANDLE_AGGREGATED_OPS: Final = _sel(f"handleAggregatedOps({','.join(HANDLE_AGGREGATED_OPS_ABI)})")
# `event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster,
# uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)`: the EntryPoint emits one per user
# operation, after its execution phase. `success` is false when the `callData` of the operation reverted.
TOPIC_USER_OP_EVENT: Final = keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")

# Multicall3, at the same address on every network that carries it. Its six batch entry points are read one level
# deep. The selectors are derived from the signatures, never copied.
MULTICALL3: Final = bytes.fromhex("ca11bde05977b3631167028862be2a173976ca11")
MULTICALL3_CALL_ABI: Final = "(address,bytes)"
MULTICALL3_CALL3_ABI: Final = "(address,bool,bytes)"
MULTICALL3_CALL3_VALUE_ABI: Final = "(address,bool,uint256,bytes)"
SEL_MULTICALL3_AGGREGATE: Final = _sel(f"aggregate({MULTICALL3_CALL_ABI}[])")
SEL_MULTICALL3_AGGREGATE3: Final = _sel(f"aggregate3({MULTICALL3_CALL3_ABI}[])")
SEL_MULTICALL3_AGGREGATE3_VALUE: Final = _sel(f"aggregate3Value({MULTICALL3_CALL3_VALUE_ABI}[])")
SEL_MULTICALL3_TRY_AGGREGATE: Final = _sel(f"tryAggregate(bool,{MULTICALL3_CALL_ABI}[])")
SEL_MULTICALL3_BLOCK_AND_AGGREGATE: Final = _sel(f"blockAndAggregate({MULTICALL3_CALL_ABI}[])")
SEL_MULTICALL3_TRY_BLOCK_AND_AGGREGATE: Final = _sel(f"tryBlockAndAggregate(bool,{MULTICALL3_CALL_ABI}[])")

ABI_STATE: Final = _sel("state()")
ABI_MODULE: Final = _sel("module()")
ABI_INIT_HASH: Final = _sel("initHash()")
ABI_PQ_ROOT: Final = _sel("pqRoot()")

VOTE_TYPEHASH: Final = keccak(text="GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)")
SPEND_TYPEHASH: Final = keccak(text="GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
CALL_TYPEHASH: Final = keccak(text="GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
CONFIG_TYPEHASH: Final = keccak(
    text="GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)"
)
BIRTH_TYPEHASH: Final = keccak(text="GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
BIRTHPQ_TYPEHASH: Final = keccak(text="GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
PQRESERVEKEY_TYPEHASH: Final = keccak(
    text="GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
)
PQCERT_TYPEHASH: Final = keccak(text="GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)")
PQCERTKEY_TYPEHASH: Final = keccak(
    text="GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)"
)
_LEGACY_MIGRA_TYPEHASH: Final = keccak(text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)")
MIGRA_TYPEHASH: Final = keccak(
    text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
)
MODULE_CONFIG_VOTE_TYPEHASH: Final = keccak(
    text="GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,"
    "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
)
# `keccak256("")`: a module code hash that names no code (Specification §5.6).
EMPTY_CODE_HASH: Final = keccak(b"")
CONFIG_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
RESERVE_CONFIG_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
        "bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
SPEND_VOTE_TYPEHASH: Final = keccak(
    text=(
        "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
        "uint8 voterIndex,bytes32 voterSlotHash)"
    )
)
USEROP_VOTE_TYPEHASH: Final = keccak(
    text="GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
)
MESSAGE_VOTE_TYPEHASH: Final = keccak(
    text="GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
)
DOMAIN_TYPEHASH: Final = keccak(text="EIP712Domain(string name,string version,address verifyingContract)")
DOMAIN_NAME_HASH: Final = keccak(text="Glaux")
DOMAIN_VERSION_HASH: Final = keccak(text="1")

TOPIC_KEY_CHANGED: Final = keccak(text="KeyChanged(uint16,uint8,uint8,bytes32,bytes32)")
TOPIC_PQ_CHANGED: Final = keccak(text="PqChanged(uint32,bytes32[4])")
TOPIC_MIGRATED: Final = keccak(text="Migrated(address,bytes32,bytes32)")
TOPIC_MODULE_CHANGED: Final = keccak(text="ModuleChanged(uint32,address,bytes32,bytes32)")
TOPIC_CONFIGURED: Final = keccak(text="Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)")
TOPIC_DISCOVER: Final = keccak(text="Discover(bytes32)")

_CLONE_CREATION: Final = bytes.fromhex("3d603480600a3d3981f3")
_CLONE_RUNTIME_HEAD: Final = bytes.fromhex("3615603257363d3d373d3d3d363d73")
_CLONE_RUNTIME_TAIL: Final = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")


@dataclass(frozen=True, slots=True)
class StateSnapshot:
    """Decoded fields of the 256-bit `STATE_SLOT` word."""

    raw: int
    spend_nonce: int
    update_nonce: int
    mode_pq: bool
    lock: bool
    rotated: bool
    upgraded: bool
    anchored: bool
    reserved_bits: int
    commit_prefix_192: bytes


@dataclass(frozen=True, slots=True)
class CallSpec:
    """One outbound call inside a classical or post-quantum spend."""

    to: bytes
    value: int
    min_call_gas: int
    data: bytes

    def __post_init__(self) -> None:
        require_bytes("to", self.to, ADDRESS_LEN)
        require_uint("value", self.value, 256)
        require_uint("min_call_gas", self.min_call_gas, 32)
        if self.min_call_gas == 0:
            raise ValueError("min_call_gas must be positive")
        require_bytes("data", self.data)


def require_uint(name: str, value: object, bits: int) -> int:
    """Validate that `value` is an exact integer in `[0, 2**bits)` (rejecting `bool`)."""
    if type(value) is not int:
        raise TypeError(f"{name} must be int, not {type(value).__name__}")
    if value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} out of range for uint{bits}: {value}")
    return value


def require_bytes(name: str, value: object, length: int | None = None) -> bytes:
    """Validate that `value` is exact `bytes` and optionally matches `length`."""
    if type(value) is not bytes:
        raise TypeError(f"{name} must be bytes, not {type(value).__name__}")
    if length is not None and len(value) != length:
        raise ValueError(f"{name} must be {length} bytes, got {len(value)}")
    return value


def key_length(kind: int) -> int:
    """Return the byte length of the public key material for `kind`."""
    require_uint("kind", kind, 8)
    if kind in (KIND_P256_RAW, KIND_P256_WEBAUTHN):
        return 64
    if kind in (KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712):
        return ADDRESS_LEN
    raise ValueError(f"unsupported key kind {kind}")


def sibling_kind(kind: int) -> int:
    """Return the sibling key kind on the same elliptic curve."""
    require_uint("kind", kind, 8)
    mapping = {
        KIND_P256_RAW: KIND_P256_WEBAUTHN,
        KIND_P256_WEBAUTHN: KIND_P256_RAW,
        KIND_SECP256K1_RAW: KIND_SECP256K1_EIP712,
        KIND_SECP256K1_EIP712: KIND_SECP256K1_RAW,
    }
    if kind not in mapping:
        raise ValueError(f"unsupported key kind {kind}")
    return mapping[kind]


def same_key_material(kind_a: int, key_a: bytes, kind_b: int, key_b: bytes) -> bool:
    """Return True if both slots refer to the same underlying curve key material."""
    len_a = key_length(kind_a)
    len_b = key_length(kind_b)
    require_bytes("key_a", key_a, len_a)
    require_bytes("key_b", key_b, len_b)
    if len_a != len_b:
        return False
    return key_a == key_b


def slot_hash(kind: int, key: bytes) -> bytes:
    """Compute `keccak256(uint8(kind) || key)`."""
    expected_len = key_length(kind)
    require_bytes("key", key, expected_len)
    return keccak(bytes([kind]) + key)


def key_id(pk: bytes) -> bytes:
    """Compute `keccak256(pk)` for a 32-byte SLH-DSA public key."""
    require_bytes("pk", pk, SLH_PK_LEN)
    return keccak(pk)


def pq_root(pq_epoch: int, key_ids: Sequence[bytes]) -> bytes:
    """Compute the post-quantum reserve root (`0` when all four fingerprints are zero)."""
    require_uint("pq_epoch", pq_epoch, 32)
    if len(key_ids) != PQ_SLOTS:
        raise ValueError(f"key_ids must have {PQ_SLOTS} entries, got {len(key_ids)}")
    for idx, word in enumerate(key_ids):
        require_bytes(f"key_ids[{idx}]", word, WORD_LEN)
    if all(word == ZERO_WORD for word in key_ids):
        return ZERO_WORD
    return keccak(bytes([TAG_PQ]) + pq_epoch.to_bytes(4, "big") + b"".join(key_ids))


def new_key_mask(old_key_ids: Sequence[bytes], new_key_ids: Sequence[bytes]) -> int:
    """Return the mask of the fingerprints a certificate adds (`GlauxCodec.newKeyMask`).

    Bit `j` is set when `new_key_ids[j]` is non-zero and equals none of the four old fingerprints, whatever its
    position among them. Each set bit calls for one possession proof.
    """
    if len(old_key_ids) != PQ_SLOTS or len(new_key_ids) != PQ_SLOTS:
        raise ValueError(f"key id vectors must have {PQ_SLOTS} entries")
    for idx, word in enumerate((*old_key_ids, *new_key_ids)):
        require_bytes(f"key_ids[{idx}]", word, WORD_LEN)
    old = set(old_key_ids)
    return sum(1 << pos for pos, word in enumerate(new_key_ids) if word != ZERO_WORD and word not in old)


def valid_module_pair(module: bytes, module_code_hash: bytes) -> bool:
    """Tell whether `(module, module_code_hash)` is admissible (`GlauxState.validModulePair`).

    No module carries the zero code hash; a module carries a code hash that is neither zero nor `keccak256("")`.
    """
    require_bytes("module", module, ADDRESS_LEN)
    require_bytes("module_code_hash", module_code_hash, WORD_LEN)
    if module == ZERO_ADDRESS:
        return module_code_hash == ZERO_WORD
    return module_code_hash not in (ZERO_WORD, EMPTY_CODE_HASH)


@dataclass(frozen=True, slots=True)
class ModuleConfig:
    """The module identity and bootstrap policy committed by the account."""

    module: bytes = ZERO_ADDRESS
    module_code_hash: bytes = ZERO_WORD
    init_policy_hash: bytes = ZERO_WORD

    def __post_init__(self) -> None:
        require_bytes("init_policy_hash", self.init_policy_hash, WORD_LEN)
        if not valid_module_pair(self.module, self.module_code_hash) or (
            self.module == ZERO_ADDRESS and self.init_policy_hash != ZERO_WORD
        ):
            raise ValueError("invalid module, code hash and initial policy hash")

    @property
    def packed(self) -> bytes:
        return self.module + self.module_code_hash + self.init_policy_hash


def pq_birth_commitment(config: ModuleConfig, x: bytes) -> bytes:
    return keccak(bytes([TAG_COMMIT, 0]) + config.packed + _word("x", x))


def x_hash(pq_root_word: bytes, salt: bytes) -> bytes:
    """Compute `X = keccak256(0x11 || pqRoot || salt)`."""
    require_bytes("pq_root_word", pq_root_word, WORD_LEN)
    require_bytes("salt", salt, WORD_LEN)
    return keccak(bytes([TAG_SALT]) + pq_root_word + salt)


def config_commitment(n: int, slot_hashes: Sequence[bytes], x: bytes) -> bytes:
    """Compute `c = keccak256(0x10 || uint8(n) || slotHash[0..n-1] || X)`."""
    require_uint("n", n, 8)
    if n not in (3, 4):
        raise ValueError(f"n must be 3 or 4, got {n}")
    if len(slot_hashes) != n:
        raise ValueError(f"slot_hashes must have {n} entries, got {len(slot_hashes)}")
    for idx, word in enumerate(slot_hashes):
        require_bytes(f"slot_hashes[{idx}]", word, WORD_LEN)
    require_bytes("x", x, WORD_LEN)
    return keccak(bytes([TAG_COMMIT, n]) + b"".join(slot_hashes) + x)


def clone_runtime(implementation: bytes) -> bytes:
    """Build the 52-byte deterministic clone runtime delegating to `implementation`."""
    require_bytes("implementation", implementation, ADDRESS_LEN)
    return _CLONE_RUNTIME_HEAD + implementation + _CLONE_RUNTIME_TAIL


def clone_init_code(implementation: bytes) -> bytes:
    """Build the 62-byte clone creation bytecode."""
    return _CLONE_CREATION + clone_runtime(implementation)


def init_hash(implementation: bytes) -> bytes:
    """Compute `keccak256(cloneInitCode(implementation))`."""
    return keccak(clone_init_code(implementation))


def create2_address(commitment: bytes, init_code_hash: bytes, deployer: bytes = NICK) -> bytes:
    """Compute the deterministic CREATE2 clone address."""
    require_bytes("commitment", commitment, WORD_LEN)
    require_bytes("init_code_hash", init_code_hash, WORD_LEN)
    require_bytes("deployer", deployer, ADDRESS_LEN)
    return keccak(b"\xff" + deployer + commitment + init_code_hash)[WORD_LEN - ADDRESS_LEN :]


def check_commitment(state_word: int, commitment: bytes, account: bytes, init_code_hash: bytes) -> bool:
    """Verify that `state_word` has ROTATED set and stores the high 192 bits of `commitment` (Specification §5.4).

    A state word without ROTATED opens no commitment and the check fails closed: the birth itself writes ROTATED
    with the high bits of its commitment, and only `glaux.initialize` binds an opening to the CREATE2 address.
    `account` and `init_code_hash` are validated as arguments and take no part in the verdict.
    """
    require_uint("state_word", state_word, 256)
    require_bytes("commitment", commitment, WORD_LEN)
    require_bytes("account", account, ADDRESS_LEN)
    require_bytes("init_code_hash", init_code_hash, WORD_LEN)
    if not (state_word & ROTATED):
        return False
    return ((int.from_bytes(commitment, "big") ^ state_word) >> COMMIT_SHIFT) == 0


def decode_state_word(state_word: int) -> StateSnapshot:
    """Decode `STATE_SLOT` into counters, flags, and the top 192-bit commitment prefix."""
    require_uint("state_word", state_word, 256)
    spend_nonce = state_word & ((1 << NONCE_BITS) - 1)
    update_nonce = (state_word >> UPDATE_NONCE_SHIFT) & ((1 << UPDATE_NONCE_BITS) - 1)
    prefix_int = (state_word >> COMMIT_SHIFT) << COMMIT_SHIFT
    return StateSnapshot(
        raw=state_word,
        spend_nonce=spend_nonce,
        update_nonce=update_nonce,
        mode_pq=bool(state_word & MODE_PQ),
        lock=bool(state_word & LOCK),
        rotated=bool(state_word & ROTATED),
        upgraded=bool(state_word & UPGRADED),
        anchored=bool(state_word & ANCHORED),
        reserved_bits=(state_word >> 61) & 0x7,
        commit_prefix_192=prefix_int.to_bytes(WORD_LEN, "big")[:24],
    )


def _uint_word(name: str, value: int, bits: int) -> bytes:
    require_uint(name, value, bits)
    return value.to_bytes(WORD_LEN, "big")


def _addr_word(name: str, value: bytes) -> bytes:
    require_bytes(name, value, ADDRESS_LEN)
    return b"\x00" * (WORD_LEN - ADDRESS_LEN) + value


def _word(name: str, value: bytes) -> bytes:
    return require_bytes(name, value, WORD_LEN)


def wrap_eip191(account: bytes, struct_hash: bytes) -> bytes:
    """Wrap `struct_hash` in EIP-191 version 0 bound to `account`."""
    require_bytes("account", account, ADDRESS_LEN)
    _word("struct_hash", struct_hash)
    return keccak(b"\x19\x00" + account + struct_hash)


def vote_digest(account: bytes, op_digest: bytes, voter_index: int, voter_slot_hash: bytes) -> bytes:
    """Compute the per-slot vote digest signed by a classical voter."""
    struct_hash = keccak(
        VOTE_TYPEHASH
        + _word("op_digest", op_digest)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )
    return wrap_eip191(account, struct_hash)


def birth_struct_hash(commitment: bytes, index: int, slot_hash_word: bytes) -> bytes:
    """Compute `keccak256(abi.encode(BIRTH_TYPEHASH, config, index, subject))`."""
    return keccak(
        BIRTH_TYPEHASH
        + _word("commitment", commitment)
        + _uint_word("index", index, 8)
        + _word("slot_hash_word", slot_hash_word)
    )


def birth_digest(account: bytes, commitment: bytes, index: int, slot_hash_word: bytes) -> tuple[bytes, bytes]:
    """Return `(struct_hash, wrapped_digest)` for a classical `BIRTH` proof."""
    struct_hash = birth_struct_hash(commitment, index, slot_hash_word)
    return struct_hash, wrap_eip191(account, struct_hash)


def birth_pq_digest(account: bytes, commitment: bytes, index: int, key_id_word: bytes) -> bytes:
    """Compute the `GlauxBirthPq` digest an SLH-DSA reserve key signs to prove possession at birth."""
    struct_hash = keccak(
        BIRTHPQ_TYPEHASH
        + _word("commitment", commitment)
        + _uint_word("index", index, 8)
        + _word("key_id_word", key_id_word)
    )
    return wrap_eip191(account, struct_hash)


def pq_reserve_key_digest(
    account: bytes,
    config_digest_word: bytes,
    old_pq_root: bytes,
    new_pq_root: bytes,
    index: int,
    key_id_word: bytes,
) -> bytes:
    """Compute the `GlauxPqReserveKey` digest an SLH-DSA key signs to prove possession in `INIT_RESERVE`.

    `config_digest_word` is the complete `GlauxConfig` digest of the block, the one its two curve voters sign.
    """
    struct_hash = keccak(
        PQRESERVEKEY_TYPEHASH
        + _word("config_digest_word", config_digest_word)
        + _word("old_pq_root", old_pq_root)
        + _word("new_pq_root", new_pq_root)
        + _uint_word("index", index, 8)
        + _word("key_id_word", key_id_word)
    )
    return wrap_eip191(account, struct_hash)


def pq_cert_digest(account: bytes, old_pq_root: bytes, new_pq_root: bytes) -> bytes:
    """Compute the `GlauxPqCert` digest both keys of a certificate pair sign (`GlauxChecks._authorizeCertificate`).

    It binds the account and the two roots only: neither the chain nor the opening the certificate travels with.
    """
    struct_hash = keccak(PQCERT_TYPEHASH + _word("old_pq_root", old_pq_root) + _word("new_pq_root", new_pq_root))
    return wrap_eip191(account, struct_hash)


def pq_cert_key_digest(
    account: bytes, old_pq_root: bytes, new_pq_root: bytes, index: int, key_id_word: bytes
) -> bytes:
    """Compute the `GlauxPqCertKey` digest a key a certificate adds signs to prove possession."""
    struct_hash = keccak(
        PQCERTKEY_TYPEHASH
        + _word("old_pq_root", old_pq_root)
        + _word("new_pq_root", new_pq_root)
        + _uint_word("index", index, 8)
        + _word("key_id_word", key_id_word)
    )
    return wrap_eip191(account, struct_hash)


def migra_digest(
    account: bytes, pq_root_word: bytes, module: bytes, module_code_hash: bytes,
    init_policy_hash: bytes | None = ZERO_WORD,
) -> bytes:
    """Compute the `GlauxMigra` digest the pair of a `SEL_MIGRA` tail signs (`GlauxChecks._migraTail`)."""
    struct_hash = keccak(
        (_LEGACY_MIGRA_TYPEHASH if init_policy_hash is None else MIGRA_TYPEHASH)
        + _word("pq_root_word", pq_root_word)
        + _addr_word("module", module)
        + _word("module_code_hash", module_code_hash)
        + (b"" if init_policy_hash is None else _word("init_policy_hash", init_policy_hash))
    )
    return wrap_eip191(account, struct_hash)


def module_config_vote_struct_hash(
    update_nonce: int, config: ModuleConfig, new_salt: bytes, voter_index: int, voter_slot_hash: bytes
) -> bytes:
    return keccak(
        MODULE_CONFIG_VOTE_TYPEHASH
        + _uint_word("update_nonce", update_nonce, 16)
        + _addr_word("module", config.module)
        + config.module_code_hash + config.init_policy_hash
        + _word("new_salt", new_salt)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )


def config_struct_hash(update_nonce: int, op: int, index: int, subject: bytes, new_salt: bytes) -> bytes:
    """Compute `keccak256(abi.encode(CONFIG_TYPEHASH, updateNonce, op, index, subject, newSalt))`."""
    return keccak(
        CONFIG_TYPEHASH
        + _uint_word("update_nonce", update_nonce, 16)
        + _uint_word("op", op, 8)
        + _uint_word("index", index, 8)
        + _word("subject", subject)
        + _word("new_salt", new_salt)
    )


def config_digest(
    account: bytes,
    update_nonce: int,
    op: int,
    index: int,
    subject: bytes,
    new_salt: bytes,
) -> bytes:
    """Compute the `GlauxConfig` operation digest."""
    return wrap_eip191(account, config_struct_hash(update_nonce, op, index, subject, new_salt))


def call_hash(call: CallSpec) -> bytes:
    """Compute `keccak256(abi.encode(CALL_TYPEHASH, to, value, minCallGas, keccak256(data)))`."""
    if type(call) is not CallSpec:
        raise TypeError(f"call must be CallSpec, not {type(call).__name__}")
    return keccak(
        CALL_TYPEHASH
        + _addr_word("to", call.to)
        + _uint_word("value", call.value, 256)
        + _uint_word("min_call_gas", call.min_call_gas, 32)
        + keccak(call.data)
    )


def calls_hash(calls: Sequence[CallSpec]) -> bytes:
    """Compute `keccak256(callHash_0 || ... || callHash_{n-1})`."""
    return keccak(b"".join(call_hash(item) for item in calls))


def spend_digest(account: bytes, chain_id: int, nonce: int, valid_until: int, calls_digest: bytes) -> bytes:
    """Compute the `GlauxSpend` operation digest."""
    struct_hash = keccak(
        SPEND_TYPEHASH
        + _uint_word("chain_id", chain_id, 256)
        + _uint_word("nonce", nonce, 64)
        + _uint_word("valid_until", valid_until, 40)
        + _word("calls_digest", calls_digest)
    )
    return wrap_eip191(account, struct_hash)


def domain_separator(account: bytes) -> bytes:
    """Compute the EIP-712 domain separator (`"Glaux"`, `"1"`, `verifyingContract = account`, no `chainId`)."""
    return keccak(DOMAIN_TYPEHASH + DOMAIN_NAME_HASH + DOMAIN_VERSION_HASH + _addr_word("account", account))


def eip712_typed_digest(account: bytes, struct_hash: bytes) -> bytes:
    """Compute `keccak256(0x19 || 0x01 || domainSeparator(account) || structHash)`, the hash a kind 4 key signs."""
    return keccak(b"\x19\x01" + domain_separator(account) + _word("struct_hash", struct_hash))


def config_vote_struct_hash(
    update_nonce: int,
    op: int,
    index: int,
    subject: bytes,
    new_salt: bytes,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Compute the `GlauxConfigVote` struct hash signed by a kind 4 voter of `REPLACE`, `ADD`, or `REMOVE`."""
    return keccak(
        CONFIG_VOTE_TYPEHASH
        + _uint_word("update_nonce", update_nonce, 16)
        + _uint_word("op", op, 8)
        + _uint_word("index", index, 8)
        + _word("subject", subject)
        + _word("new_salt", new_salt)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )


def reserve_config_vote_struct_hash(
    update_nonce: int,
    old_pq_root: bytes,
    new_pq_epoch: int,
    new_key_ids: Sequence[bytes],
    new_salt: bytes,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Compute the `GlauxReserveConfigVote` struct hash signed by a kind 4 voter of `INIT_RESERVE`.

    The `bytes32[4] newKeyIds` member is encoded as `keccak256` of its four concatenated words (EIP-712 array rule).
    """
    if len(new_key_ids) != PQ_SLOTS:
        raise ValueError(f"new_key_ids must have {PQ_SLOTS} entries, got {len(new_key_ids)}")
    for idx, word in enumerate(new_key_ids):
        require_bytes(f"new_key_ids[{idx}]", word, WORD_LEN)
    return keccak(
        RESERVE_CONFIG_VOTE_TYPEHASH
        + _uint_word("update_nonce", update_nonce, 16)
        + _word("old_pq_root", old_pq_root)
        + _uint_word("new_pq_epoch", new_pq_epoch, 32)
        + keccak(b"".join(new_key_ids))
        + _word("new_salt", new_salt)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )


def spend_vote_struct_hash(
    chain_id: int,
    nonce: int,
    valid_until: int,
    calls_digest: bytes,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Compute the `GlauxSpendVote` struct hash signed by a kind 4 voter of a native spend."""
    return keccak(
        SPEND_VOTE_TYPEHASH
        + _uint_word("chain_id", chain_id, 256)
        + _uint_word("nonce", nonce, 64)
        + _uint_word("valid_until", valid_until, 40)
        + _word("calls_digest", calls_digest)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )


def userop_vote_struct_hash(
    user_op_hash: bytes,
    valid_until: int,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Compute the `GlauxUserOpVote` struct hash signed by a kind 4 voter of an ERC-4337 user operation."""
    return keccak(
        USEROP_VOTE_TYPEHASH
        + _word("user_op_hash", user_op_hash)
        + _uint_word("valid_until", valid_until, 40)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )


def message_vote_struct_hash(
    chain_id: int,
    hash_value: bytes,
    valid_until: int,
    voter_index: int,
    voter_slot_hash: bytes,
) -> bytes:
    """Compute the `GlauxMessageVote` struct hash signed by a kind 4 voter of an ERC-1271 message."""
    return keccak(
        MESSAGE_VOTE_TYPEHASH
        + _uint_word("chain_id", chain_id, 256)
        + _word("hash_value", hash_value)
        + _uint_word("valid_until", valid_until, 40)
        + _uint_word("voter_index", voter_index, 8)
        + _word("voter_slot_hash", voter_slot_hash)
    )
