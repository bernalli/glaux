"""Fields of the state word and of the module word (spec §5.4).

State word: nonce in bits [0, 40), updateNonce in [40, 56), the flags MODE_PQ,
LOCK, ROTATED, UPGRADED and ANCHORED in bits 56-60, three reserved bits in
[61, 64) and the high 192 bits of the commitment in [64, 256).

Module word: the module address in bits [0, 160) and the module epoch in
[160, 192); the bits above are not part of the word's meaning.
"""

from . import consts
from .errors import require_bytes, require_int

_ADDRESS_MASK = (1 << 160) - 1
_EPOCH_MASK = consts.EPOCH_MAX


def _st(st: int) -> int:
    """Check that `st` is a uint256 word."""
    return require_int("st", st, consts.UINT256_BITS)


def nonce(st: int) -> int:
    """The spend nonce, bits [0, 40)."""
    return _st(st) & consts.MAX_NONCE


def update_nonce(st: int) -> int:
    """The configuration nonce, bits [40, 56)."""
    return (_st(st) >> consts.UPDATE_NONCE_SHIFT) & consts.MAX_UPDATE_NONCE


def mode_pq(st: int) -> bool:
    """True when MIGRA has been applied (bit 56)."""
    return bool(_st(st) & consts.MODE_PQ)


def locked(st: int) -> bool:
    """True while a spend runs its calls (bit 57)."""
    return bool(_st(st) & consts.LOCK)


def rotated(st: int) -> bool:
    """True once the commitment lives in the high bits of the state word (bit 58)."""
    return bool(_st(st) & consts.ROTATED)


def upgraded(st: int) -> bool:
    """True after a qualified code upgrade (bit 59)."""
    return bool(_st(st) & consts.UPGRADED)


def anchored(st: int) -> bool:
    """True once the public initialization has been completed (bit 60)."""
    return bool(_st(st) & consts.ANCHORED)


def reserved(st: int) -> int:
    """The three reserved bits [61, 64) as an integer in [0, 7]."""
    return (_st(st) & consts.RESERVED_MASK) >> consts.RESERVED_SHIFT


def commitment_high(st: int) -> int:
    """The high 192 bits [64, 256) as an integer."""
    return _st(st) >> consts.COMMIT_SHIFT


def pack_module(module: bytes, epoch: int) -> int:
    """The module word: `address module | uint32 moduleEpoch << 160`."""
    require_bytes("module", module, consts.ADDRESS_LENGTH)
    require_int("epoch", epoch, 32)
    return int.from_bytes(module, "big") | epoch << consts.MODULE_EPOCH_SHIFT


def unpack_module(word: int) -> tuple[bytes, int]:
    """`(module, moduleEpoch)` from a module word; the bits above 192 are ignored."""
    require_int("word", word, consts.UINT256_BITS)
    module = (word & _ADDRESS_MASK).to_bytes(consts.ADDRESS_LENGTH, "big")
    return module, (word >> consts.MODULE_EPOCH_SHIFT) & _EPOCH_MASK
