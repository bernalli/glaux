"""SLH-DSA-SHA2-128s signature verification (FIPS 205, August 2024) in pure Python.

Verification only: the recovery client checks the possession proofs of reserve keys offline and never signs with
one. The code follows the verification half of the standard for security category 1 with the SHA2 instantiation
of §11.2.1: `H_msg`, the tweakable hash over the 22-byte compressed address `ADRSc`, then Algorithms 8
(`wots_pkFromSig`), 11 (`xmss_pkFromSig`), 13 (`ht_verify`), 17 (`fors_pkFromSig`), 20 (`slh_verify_internal`)
and 24 (`slh_verify`). It depends on `hashlib` alone.
"""

from __future__ import annotations

import hashlib
from typing import Final

# FIPS 205 Table 2, row SLH-DSA-SHA2-128s: n, h, d, h', a, k, lg_w, m.
N: Final = 16
FULL_HEIGHT: Final = 63
LAYERS: Final = 7
TREE_HEIGHT: Final = 9
FORS_HEIGHT: Final = 12
FORS_TREES: Final = 14
LG_W: Final = 4
DIGEST_LEN: Final = 30

PK_LEN: Final = 2 * N
SIG_LEN: Final = 7856
MAX_CONTEXT_LEN: Final = 255

WOTS_W: Final = 1 << LG_W
WOTS_LEN1: Final = 32
WOTS_LEN2: Final = 3
WOTS_LEN: Final = WOTS_LEN1 + WOTS_LEN2

_WOTS_SIG_LEN: Final = WOTS_LEN * N
_XMSS_SIG_LEN: Final = _WOTS_SIG_LEN + TREE_HEIGHT * N
_FORS_TREE_LEN: Final = (FORS_HEIGHT + 1) * N
_FORS_SIG_LEN: Final = FORS_TREES * _FORS_TREE_LEN
_MD_LEN: Final = (FORS_TREES * FORS_HEIGHT + 7) // 8
_TREE_INDEX_BITS: Final = FULL_HEIGHT - TREE_HEIGHT
_TREE_INDEX_LEN: Final = (_TREE_INDEX_BITS + 7) // 8
_LEAF_INDEX_LEN: Final = (TREE_HEIGHT + 7) // 8

if (
    FULL_HEIGHT != LAYERS * TREE_HEIGHT
    or WOTS_LEN1 * LG_W != 8 * N
    or SIG_LEN != N + _FORS_SIG_LEN + LAYERS * _XMSS_SIG_LEN
    or DIGEST_LEN != _MD_LEN + _TREE_INDEX_LEN + _LEAF_INDEX_LEN
):
    raise RuntimeError("SLH-DSA-SHA2-128s sizes disagree with FIPS 205 Table 2")

# Address types of FIPS 205 §4.2 that verification uses.
_WOTS_HASH: Final = 0
_WOTS_PK: Final = 1
_TREE: Final = 2
_FORS_TREE: Final = 3
_FORS_ROOTS: Final = 4


def _address(layer: int, tree: int, kind: int, word1: int = 0, word2: int = 0, word3: int = 0) -> bytes:
    """Build `ADRSc` (§11.2): `layer(1) || tree(8) || type(1)`, then the three 4-byte words of the type."""
    return (
        bytes((layer,))
        + tree.to_bytes(8, "big")
        + bytes((kind,))
        + word1.to_bytes(4, "big")
        + word2.to_bytes(4, "big")
        + word3.to_bytes(4, "big")
    )


class _TweakableHash:
    """`F`, `H` and `T_l` for one `PK.seed`: `Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M))`."""

    __slots__ = ("_seeded",)

    def __init__(self, pk_seed: bytes) -> None:
        # `PK.seed` and its zero padding fill exactly one SHA-256 block: absorbed once, copied for every call.
        self._seeded = hashlib.sha256(pk_seed + bytes(64 - N))

    def __call__(self, address: bytes, message: bytes) -> bytes:
        state = self._seeded.copy()
        state.update(address + message)
        return state.digest()[:N]


def _base_2b(data: bytes, bits: int, count: int) -> list[int]:
    """Algorithm 4 `base_2b`: the first `count` digits of `bits` bits each, read big-endian from `data`."""
    used = (bits * count + 7) // 8
    value = int.from_bytes(data[:used], "big") >> (8 * used - bits * count)
    mask = (1 << bits) - 1
    return [(value >> (bits * (count - 1 - position))) & mask for position in range(count)]


def _message_digest(randomizer: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
    """`H_msg` (§11.2.1): `MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)`."""
    seed = randomizer + pk_seed + hashlib.sha256(randomizer + pk_seed + pk_root + message).digest()
    blocks = (DIGEST_LEN + 31) // 32
    stream = b"".join(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest() for counter in range(blocks))
    return stream[:DIGEST_LEN]


def _wots_public_key(
    tweak: _TweakableHash, wots_sig: bytes, message: bytes, layer: int, tree: int, leaf: int
) -> bytes:
    """Algorithm 8 `wots_pkFromSig`: complete every chain from its signed position, then compress the chain ends."""
    digits = _base_2b(message, LG_W, WOTS_LEN1)
    checksum = sum(WOTS_W - 1 - digit for digit in digits)
    checksum <<= (8 - (WOTS_LEN2 * LG_W) % 8) % 8
    digits += _base_2b(checksum.to_bytes((WOTS_LEN2 * LG_W + 7) // 8, "big"), LG_W, WOTS_LEN2)
    ends: list[bytes] = []
    for chain, start in enumerate(digits):
        node = wots_sig[chain * N : (chain + 1) * N]
        for step in range(start, WOTS_W - 1):
            node = tweak(_address(layer, tree, _WOTS_HASH, leaf, chain, step), node)
        ends.append(node)
    return tweak(_address(layer, tree, _WOTS_PK, leaf), b"".join(ends))


def _xmss_root(tweak: _TweakableHash, xmss_sig: bytes, message: bytes, layer: int, tree: int, leaf: int) -> bytes:
    """Algorithm 11 `xmss_pkFromSig`: the WOTS+ public key of `leaf`, then its authentication path to the root."""
    node = _wots_public_key(tweak, xmss_sig[:_WOTS_SIG_LEN], message, layer, tree, leaf)
    index = leaf
    for height in range(TREE_HEIGHT):
        sibling = xmss_sig[_WOTS_SIG_LEN + height * N : _WOTS_SIG_LEN + (height + 1) * N]
        pair = node + sibling if index & 1 == 0 else sibling + node
        index >>= 1
        node = tweak(_address(layer, tree, _TREE, 0, height + 1, index), pair)
    return node


def _fors_public_key(tweak: _TweakableHash, fors_sig: bytes, md: bytes, tree: int, leaf: int) -> bytes:
    """Algorithm 17 `fors_pkFromSig`: the root of each of the `k` trees, compressed into the FORS public key."""
    roots: list[bytes] = []
    for position, choice in enumerate(_base_2b(md, FORS_HEIGHT, FORS_TREES)):
        part = fors_sig[position * _FORS_TREE_LEN : (position + 1) * _FORS_TREE_LEN]
        index = (position << FORS_HEIGHT) + choice
        node = tweak(_address(0, tree, _FORS_TREE, leaf, 0, index), part[:N])
        for height in range(FORS_HEIGHT):
            sibling = part[(height + 1) * N : (height + 2) * N]
            pair = node + sibling if index & 1 == 0 else sibling + node
            index >>= 1
            node = tweak(_address(0, tree, _FORS_TREE, leaf, height + 1, index), pair)
        roots.append(node)
    return tweak(_address(0, tree, _FORS_ROOTS, leaf), b"".join(roots))


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """Verify a pure SLH-DSA-SHA2-128s signature (Algorithm 24 `slh_verify`).

    A public key or a signature of the wrong length, or a context above 255 bytes, answers False. A wrong Python
    type raises `TypeError`.
    """
    for name, value in (("public_key", public_key), ("message", message), ("signature", signature)):
        if type(value) is not bytes:
            raise TypeError(f"{name} must be bytes, not {type(value).__name__}")
    if type(context) is not bytes:
        raise TypeError(f"context must be bytes, not {type(context).__name__}")
    if len(public_key) != PK_LEN or len(signature) != SIG_LEN or len(context) > MAX_CONTEXT_LEN:
        return False

    pk_seed, pk_root = public_key[:N], public_key[N:]
    randomizer = signature[:N]
    fors_sig = signature[N : N + _FORS_SIG_LEN]
    hypertree_sig = signature[N + _FORS_SIG_LEN :]

    # Algorithm 24: M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M. Algorithm 20 then splits H_msg(M').
    framed = b"\x00" + bytes((len(context),)) + context + message
    digest = _message_digest(randomizer, pk_seed, pk_root, framed)
    md = digest[:_MD_LEN]
    tree = int.from_bytes(digest[_MD_LEN : _MD_LEN + _TREE_INDEX_LEN], "big") % (1 << _TREE_INDEX_BITS)
    leaf = int.from_bytes(digest[_MD_LEN + _TREE_INDEX_LEN :], "big") % (1 << TREE_HEIGHT)

    tweak = _TweakableHash(pk_seed)
    node = _fors_public_key(tweak, fors_sig, md, tree, leaf)
    # Algorithm 13 `ht_verify`: each layer signs the root of the layer below it.
    for layer in range(LAYERS):
        xmss_sig = hypertree_sig[layer * _XMSS_SIG_LEN : (layer + 1) * _XMSS_SIG_LEN]
        node = _xmss_root(tweak, xmss_sig, node, layer, tree, leaf)
        leaf = tree % (1 << TREE_HEIGHT)
        tree >>= TREE_HEIGHT
    return node == pk_root
