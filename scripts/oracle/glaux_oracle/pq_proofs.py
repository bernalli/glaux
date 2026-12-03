"""Account-bound digests of the three SLH possession proofs."""

from eth_utils import keccak

from . import consts
from .digest import wrap
from .errors import require_bytes, require_int


def _uint8(name: str, value: int) -> bytes:
    """ABI word of a uint8."""
    require_int(name, value, 8)
    return value.to_bytes(consts.WORD_LENGTH, "big")


def _word(name: str, value: bytes) -> bytes:
    """ABI word of a bytes32."""
    return require_bytes(name, value, consts.WORD_LENGTH)


def birthpq_digest(account: bytes, c: bytes, index: int, key_id: bytes) -> bytes:
    """Birth PQ proof of position `index`: `wrap(account, keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, index, keyId)))`."""
    struct_hash = keccak(consts.BIRTHPQ_TYPEHASH + _word("c", c) + _uint8("index", index) + _word("key_id", key_id))
    return wrap(account, struct_hash)


def pqcertkey_digest(account: bytes, old_root: bytes, new_root: bytes, index: int, key_id: bytes) -> bytes:
    """New-key proof of a certificate: `PQCERTKEY_TYPEHASH, oldPqRoot, newPqRoot, uint8 index, newKeyId`."""
    struct_hash = keccak(
        consts.PQCERTKEY_TYPEHASH
        + _word("old_root", old_root)
        + _word("new_root", new_root)
        + _uint8("index", index)
        + _word("key_id", key_id)
    )
    return wrap(account, struct_hash)


def pqreservekey_digest(
    account: bytes, config_digest: bytes, old_root: bytes, new_root: bytes, index: int, key_id: bytes
) -> bytes:
    """Reserve-addition proof: `PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot, newPqRoot, uint8 index, W[index]`.

    `config_digest` is the complete CONFIG digest (already wrapped) that the two curve keys sign.
    """
    struct_hash = keccak(
        consts.PQRESERVEKEY_TYPEHASH
        + _word("config_digest", config_digest)
        + _word("old_root", old_root)
        + _word("new_root", new_root)
        + _uint8("index", index)
        + _word("key_id", key_id)
    )
    return wrap(account, struct_hash)
