"""Configuration commitment, CREATE2 address and the commitment check of the state word.

Formulas (spec §5.3 and §5.4):

    slotHash(kind, key) = keccak256(uint8 kind ‖ key)
    keyId               = keccak256(slhPublicKey)
    pqRoot              = 0 if all four keyIds are 0, else keccak256(0x12 ‖ uint32 pqEpoch ‖ keyId[0..3])
    X                   = keccak256(0x11 ‖ pqRoot ‖ salt)
    c                   = keccak256(0x10 ‖ uint8 n ‖ slotHash[0] ‖ … ‖ slotHash[n-1] ‖ X)

    checkCommitment(st, c): ROTATED and ((uint256(c) ^ st) >> 64) == 0
    withCommitment(st, c) = (st & LOW64) | ROTATED | ((uint256(c) >> 64) << 64)

A state without ROTATED opens no commitment: the birth itself writes ROTATED with the
high bits of its commitment, and INIT alone binds an opening to the CREATE2 address.

`pq_root` applies only the zero rule; the rule tying a zero vector to a zero
epoch is grammar, checked by the parsers in `encoding`.
"""

from collections.abc import Sequence

from eth_utils import keccak

from . import consts
from .errors import ErrorCode, GlauxError, require_bytes, require_int

_CREATE2_PREFIX = b"\xff"
_N_VALUES = (3, 4)


def slot_hash(kind: int, key: bytes) -> bytes:
    """`keccak256(uint8 kind ‖ key)`: the slot hash of a key (21 or 65 bytes of preimage for kinds 1-4)."""
    require_int("kind", kind, 8)
    require_bytes("key", key)
    return keccak(bytes([kind]) + key)


def key_id(pk: bytes) -> bytes:
    """`keccak256(pk)`: the fingerprint of a 32-byte SLH-DSA public key."""
    require_bytes("pk", pk, consts.SLH_PK_LEN)
    return keccak(pk)


def _require_words(name: str, values: object, count: int | None = None) -> tuple[bytes, ...]:
    """Return `values` as a tuple of 32-byte words, checking the Python types and the count."""
    if not isinstance(values, (tuple, list)):
        raise TypeError(f"{name} must be a tuple of bytes, not {type(values).__name__}")
    words = tuple(values)
    for index, word in enumerate(words):
        require_bytes(f"{name}[{index}]", word, consts.WORD_LENGTH)
    if count is not None and len(words) != count:
        raise ValueError(f"{name} must have {count} entries, got {len(words)}")
    return words


def pq_root(pq_epoch: int, key_ids: Sequence[bytes]) -> bytes:
    """The PQ root: the zero word when the four key ids are zero (whatever the epoch), else the tagged hash."""
    require_int("pq_epoch", pq_epoch, 32)
    ids = _require_words("key_ids", key_ids, consts.PQ_SLOTS)
    if all(value == consts.ZERO_WORD for value in ids):
        return consts.ZERO_WORD
    return keccak(bytes([consts.TAG_PQ]) + pq_epoch.to_bytes(4, "big") + b"".join(ids))


def x_value(pq_root_value: bytes, salt: bytes) -> bytes:
    """`X = keccak256(0x11 ‖ pqRoot ‖ salt)`."""
    require_bytes("pq_root", pq_root_value, consts.WORD_LENGTH)
    require_bytes("salt", salt, consts.WORD_LENGTH)
    return keccak(bytes([consts.TAG_SALT]) + pq_root_value + salt)


def commitment(n: int, slot_hashes: Sequence[bytes], x: bytes) -> bytes:
    """`c = keccak256(0x10 ‖ uint8 n ‖ slotHash[0..n-1] ‖ X)` for `n` in {3, 4}."""
    require_int("n", n)
    if n not in _N_VALUES:
        raise ValueError(f"n must be 3 or 4, got {n}")
    hashes = _require_words("slot_hashes", slot_hashes, n)
    require_bytes("x", x, consts.WORD_LENGTH)
    return keccak(bytes([consts.TAG_COMMIT, n]) + b"".join(hashes) + x)


def pq_birth_commitment(x: bytes, module: bytes, code_hash: bytes, init_policy_hash: bytes) -> bytes:
    """Commit a native birth to its reserve, module, code and bootstrap policy."""
    require_bytes("x", x, consts.WORD_LENGTH)
    require_bytes("module", module, consts.ADDRESS_LENGTH)
    require_bytes("code_hash", code_hash, consts.WORD_LENGTH)
    require_bytes("init_policy_hash", init_policy_hash, consts.WORD_LENGTH)
    return keccak(bytes([consts.TAG_COMMIT, 0]) + module + code_hash + init_policy_hash + x)


def create2_address(salt: bytes, init_hash_value: bytes, deployer: bytes = consts.NICK) -> bytes:
    """`keccak256(0xff ‖ deployer ‖ salt ‖ initHash)[12:]`; the deployer is Nick unless given."""
    require_bytes("salt", salt, consts.WORD_LENGTH)
    require_bytes("init_hash", init_hash_value, consts.WORD_LENGTH)
    require_bytes("deployer", deployer, consts.ADDRESS_LENGTH)
    digest = keccak(_CREATE2_PREFIX + deployer + salt + init_hash_value)
    return digest[consts.WORD_LENGTH - consts.ADDRESS_LENGTH :]


def _require_state(st: int) -> int:
    """Check that `st` is a uint256 state word."""
    return require_int("st", st, consts.UINT256_BITS)


def check_commitment(st: int, c: bytes, account: bytes, init_hash_value: bytes) -> bool:
    """`checkCommitment(st, c)` of §5.4: ROTATED and the high 192 bits of `c`; it fails closed without ROTATED.

    `account` and `init_hash_value` are checked as arguments and take no part in the verdict.
    """
    _require_state(st)
    require_bytes("c", c, consts.WORD_LENGTH)
    require_bytes("account", account, consts.ADDRESS_LENGTH)
    require_bytes("init_hash", init_hash_value, consts.WORD_LENGTH)
    return bool(st & consts.ROTATED) and ((int.from_bytes(c, "big") ^ st) >> consts.COMMIT_SHIFT) == 0


def require_commitment(st: int, c: bytes, account: bytes, init_hash_value: bytes) -> None:
    """Raise `GlauxError(BAD_CONFIG)` unless `check_commitment` holds."""
    if not check_commitment(st, c, account, init_hash_value):
        raise GlauxError(ErrorCode.BAD_CONFIG, "the opening does not match the commitment")


def with_commitment(st: int, c: bytes) -> int:
    """`withCommitment(st, c) = (st & LOW64) | ROTATED | ((uint256(c) >> 64) << 64)`."""
    _require_state(st)
    require_bytes("c", c, consts.WORD_LENGTH)
    high = (int.from_bytes(c, "big") >> consts.COMMIT_SHIFT) << consts.COMMIT_SHIFT
    return (st & consts.LOW64) | consts.ROTATED | high
