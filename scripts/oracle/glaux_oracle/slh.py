"""SLH-DSA-SHA2-128s (FIPS 205, August 2024) in pure Python, and the PQ authority predicate.

Test material only: written from the FIPS 205 pseudocode (Algorithms 1-25 for the
parameter set SLH-DSA-SHA2-128s, with the SHA2 instantiation of §11.2.1 for security
category 1), ported from an earlier reference of the same standard. Addresses are
kept in the 22-byte compressed form ADRS^c of §11.2, the only form the SHA2 hash
functions absorb.

Public interface:

- `keypair(seed48)`: `seed48 = skSeed ‖ skPrf ‖ pkSeed` (16 bytes each) → `(sk, pk)`,
  with `sk = skSeed ‖ skPrf ‖ pkSeed ‖ pkRoot` (64 bytes) and `pk = pkSeed ‖ pkRoot`;
- `sign` / `verify`: the pure interface (Algorithms 22 and 24) with a context string;
  `sign` is the deterministic variant (opt_rand = PK.seed);
- `hash_sign` / `hash_verify`: the pre-hash interface (Algorithms 23 and 25), with
  the ACVP names of the hash functions (for example `"SHA2-256"`);
- `pq_pair_verify(d, key_ids, pair)`: PD-04, the authority of two reserve keys over a
  32-byte digest (pure mode, empty context, no pre-hash; spec §6.1).

`verify`, `hash_verify` and `pq_pair_verify` answer False on malformed lengths and
never raise for them.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Sequence
from typing import Final, NamedTuple

from eth_utils import keccak

from . import consts
from .encoding import PqPair
from .errors import require_bytes

# ---------------------------------------------------------------------------
# Parameter set: FIPS 205 Table 2, row SLH-DSA-SHA2-128s.
# ---------------------------------------------------------------------------

#: n, h, d, h', a, k, lg_w, m in the column order of Table 2.
N, H, D, HP, A, K, LG_W, M = 16, 63, 7, 9, 12, 14, 4, 30
PK_BYTES: Final = 2 * N
SK_BYTES: Final = 4 * N
SIG_BYTES: Final = 7856
SEED_BYTES: Final = 3 * N
MAX_CONTEXT_BYTES: Final = 255

W: Final = 1 << LG_W
LEN1: Final = (8 * N + LG_W - 1) // LG_W


def _gen_len2(n: int, lg_w: int) -> int:
    """Algorithm 1 gen_len2, in integer arithmetic."""
    w = 1 << lg_w
    max_checksum = ((8 * n + lg_w - 1) // lg_w) * (w - 1)
    length, capacity = 1, w
    while capacity <= max_checksum:
        length += 1
        capacity *= w
    return length


LEN2: Final = _gen_len2(N, LG_W)
LEN: Final = LEN1 + LEN2
_WOTS_SIG_BYTES: Final = LEN * N
_XMSS_SIG_BYTES: Final = (LEN + HP) * N
_FORS_TREE_BYTES: Final = (A + 1) * N
_SIG_FORS_BYTES: Final = K * _FORS_TREE_BYTES
_SIG_HT_BYTES: Final = D * _XMSS_SIG_BYTES
_MD_BYTES: Final = (K * A + 7) // 8
_TREE_INDEX_BYTES: Final = (H - H // D + 7) // 8
_LEAF_INDEX_BYTES: Final = (H + 8 * D - 1) // (8 * D)

if (
    H != D * HP
    or SIG_BYTES != N + _SIG_FORS_BYTES + _SIG_HT_BYTES
    or M != _MD_BYTES + _TREE_INDEX_BYTES + _LEAF_INDEX_BYTES
    or SIG_BYTES != consts.SLH_SIG_LEN
    or PK_BYTES != consts.SLH_PK_LEN
):
    raise RuntimeError("SLH-DSA-SHA2-128s sizes disagree with FIPS 205 Table 2")

# ---------------------------------------------------------------------------
# Byte strings (§4.4) and compressed addresses (§11.2, Table 3).
# ---------------------------------------------------------------------------

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
_ADDRESS_BYTES: Final = 22


def _to_byte(value: int, length: int) -> bytes:
    """Algorithm 3 toByte(x, n)."""
    return value.to_bytes(length, "big")


def _base_2b(data: bytes, b: int, out_len: int) -> list[int]:
    """Algorithm 4 base_2b(X, b, out_len): the first out_len b-bit digits of X, big-endian."""
    in_index, bits, total = 0, 0, 0
    digits: list[int] = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + data[in_index]
            in_index += 1
            bits += 8
        bits -= b
        digits.append((total >> bits) & ((1 << b) - 1))
    return digits


class _Address:
    """ADRS^c: layer(1) ‖ tree(8) ‖ type(1) ‖ three 4-byte words, with the member functions of Table 3."""

    __slots__ = ("data",)

    def __init__(self, data: bytes | bytearray = bytes(_ADDRESS_BYTES)) -> None:
        """Start from toByte(0, 22) unless a copy is requested."""
        self.data = bytearray(data)

    def copy(self) -> _Address:
        """An independent copy."""
        return _Address(self.data)

    def set_layer(self, layer: int) -> None:
        """setLayerAddress."""
        self.data[0:1] = _to_byte(layer, 1)

    def set_tree(self, tree: int) -> None:
        """setTreeAddress."""
        self.data[1:9] = _to_byte(tree, 8)

    def set_type_and_clear(self, address_type: int) -> None:
        """setTypeAndClear: type byte, then twelve zero bytes."""
        self.data[9:22] = _to_byte(address_type, 1) + bytes(12)

    def set_key_pair(self, index: int) -> None:
        """setKeyPairAddress."""
        self.data[10:14] = _to_byte(index, 4)

    def get_key_pair(self) -> int:
        """getKeyPairAddress."""
        return int.from_bytes(self.data[10:14], "big")

    def set_chain(self, index: int) -> None:
        """setChainAddress (the same word as setTreeHeight)."""
        self.data[14:18] = _to_byte(index, 4)

    set_tree_height = set_chain

    def set_hash(self, index: int) -> None:
        """setHashAddress (the same word as setTreeIndex)."""
        self.data[18:22] = _to_byte(index, 4)

    set_tree_index = set_hash

    def get_tree_index(self) -> int:
        """getTreeIndex."""
        return int.from_bytes(self.data[18:22], "big")

    def compressed(self) -> bytes:
        """The 22 bytes the SHA2 functions absorb."""
        return bytes(self.data)


# ---------------------------------------------------------------------------
# Hash functions of §11.2.1 (SHA2, category 1).
# ---------------------------------------------------------------------------


class _Hashes:
    """F, H, T_l and PRF for one PK.seed: Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRS^c ‖ X))."""

    __slots__ = ("seeded",)

    def __init__(self, pk_seed: bytes) -> None:
        """Absorb PK.seed ‖ toByte(0, 64 - n): exactly one SHA-256 block, copied for every call."""
        self.seeded = hashlib.sha256(pk_seed + bytes(64 - N))

    def tweak(self, adrs: _Address, data: bytes) -> bytes:
        """The shared shape of F, H, T_l (data = the message) and PRF (data = SK.seed)."""
        state = self.seeded.copy()
        state.update(adrs.compressed() + data)
        return state.digest()[:N]


def _prf_msg(sk_prf: bytes, opt_rand: bytes, message: bytes) -> bytes:
    """PRF_msg = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand ‖ M))."""
    return hmac.new(sk_prf, opt_rand + message, hashlib.sha256).digest()[:N]


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
    """H_msg = MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), m)."""
    seed = r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + message).digest()
    blocks = (M + 31) // 32
    return b"".join(hashlib.sha256(seed + _to_byte(counter, 4)).digest() for counter in range(blocks))[:M]


# ---------------------------------------------------------------------------
# WOTS+ (§5).
# ---------------------------------------------------------------------------

_HASH_WORDS: Final = tuple(_to_byte(j, 4) for j in range(W))


def _chain(hashes: _Hashes, x: bytes, start: int, steps: int, adrs: _Address) -> bytes:
    """Algorithm 5 chain: F iterated `steps` times from index `start` (the hot loop, written out)."""
    tmp = x
    head = adrs.compressed()[:18]
    seeded = hashes.seeded
    for j in range(start, start + steps):
        state = seeded.copy()
        state.update(head + _HASH_WORDS[j] + tmp)
        tmp = state.digest()[:N]
    if steps:
        adrs.set_hash(start + steps - 1)
    return tmp


def _wots_digits(message: bytes) -> list[int]:
    """Algorithms 7-8 lines 1-7: len1 base-w digits of M, then len2 checksum digits."""
    digits = _base_2b(message, LG_W, LEN1)
    checksum = sum(W - 1 - digit for digit in digits)
    checksum <<= (8 - (LEN2 * LG_W) % 8) % 8
    return digits + _base_2b(_to_byte(checksum, (LEN2 * LG_W + 7) // 8), LG_W, LEN2)


def _wots_secret(hashes: _Hashes, sk_seed: bytes, adrs: _Address) -> _Address:
    """The WOTS_PRF address of the key pair of `adrs`."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_key_pair(adrs.get_key_pair())
    return sk_adrs


def _wots_compress(hashes: _Hashes, adrs: _Address, chains: list[bytes]) -> bytes:
    """T_len over the chain ends, at the WOTS_PK address."""
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_key_pair(adrs.get_key_pair())
    return hashes.tweak(pk_adrs, b"".join(chains))


def _wots_pk_gen(hashes: _Hashes, sk_seed: bytes, adrs: _Address) -> bytes:
    """Algorithm 6 wots_pkGen."""
    sk_adrs = _wots_secret(hashes, sk_seed, adrs)
    chains = []
    for i in range(LEN):
        sk_adrs.set_chain(i)
        secret = hashes.tweak(sk_adrs, sk_seed)
        adrs.set_chain(i)
        chains.append(_chain(hashes, secret, 0, W - 1, adrs))
    return _wots_compress(hashes, adrs, chains)


def _wots_sign(hashes: _Hashes, message: bytes, sk_seed: bytes, adrs: _Address) -> bytes:
    """Algorithm 7 wots_sign."""
    digits = _wots_digits(message)
    sk_adrs = _wots_secret(hashes, sk_seed, adrs)
    parts = []
    for i in range(LEN):
        sk_adrs.set_chain(i)
        secret = hashes.tweak(sk_adrs, sk_seed)
        adrs.set_chain(i)
        parts.append(_chain(hashes, secret, 0, digits[i], adrs))
    return b"".join(parts)


def _wots_pk_from_sig(hashes: _Hashes, sig: bytes, message: bytes, adrs: _Address) -> bytes:
    """Algorithm 8 wots_pkFromSig."""
    digits = _wots_digits(message)
    chains = []
    for i in range(LEN):
        adrs.set_chain(i)
        chains.append(_chain(hashes, sig[i * N : (i + 1) * N], digits[i], W - 1 - digits[i], adrs))
    return _wots_compress(hashes, adrs, chains)


# ---------------------------------------------------------------------------
# XMSS (§6) and hypertree (§7).
# ---------------------------------------------------------------------------


def _xmss_node(hashes: _Hashes, sk_seed: bytes, i: int, z: int, adrs: _Address) -> bytes:
    """Algorithm 9 xmss_node: root of the subtree of height z at index i."""
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_key_pair(i)
        return _wots_pk_gen(hashes, sk_seed, adrs)
    left = _xmss_node(hashes, sk_seed, 2 * i, z - 1, adrs)
    right = _xmss_node(hashes, sk_seed, 2 * i + 1, z - 1, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return hashes.tweak(adrs, left + right)


def _xmss_sign(hashes: _Hashes, message: bytes, sk_seed: bytes, idx: int, adrs: _Address) -> bytes:
    """Algorithm 10 xmss_sign: WOTS+ signature ‖ authentication path."""
    auth = [_xmss_node(hashes, sk_seed, (idx >> j) ^ 1, j, adrs) for j in range(HP)]
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair(idx)
    return _wots_sign(hashes, message, sk_seed, adrs) + b"".join(auth)


def _xmss_pk_from_sig(hashes: _Hashes, idx: int, sig_xmss: bytes, message: bytes, adrs: _Address) -> bytes:
    """Algorithm 11 xmss_pkFromSig: the candidate XMSS root."""
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_key_pair(idx)
    node = _wots_pk_from_sig(hashes, sig_xmss[:_WOTS_SIG_BYTES], message, adrs)
    auth = sig_xmss[_WOTS_SIG_BYTES:_XMSS_SIG_BYTES]
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(HP):
        adrs.set_tree_height(k + 1)
        sibling = auth[k * N : (k + 1) * N]
        if (idx >> k) & 1 == 0:
            adrs.set_tree_index(adrs.get_tree_index() // 2)
            node = hashes.tweak(adrs, node + sibling)
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
            node = hashes.tweak(adrs, sibling + node)
    return node


def _ht_sign(hashes: _Hashes, message: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    """Algorithm 12 ht_sign: d XMSS signatures, layer 0 first."""
    adrs = _Address()
    adrs.set_tree(idx_tree)
    signature = _xmss_sign(hashes, message, sk_seed, idx_leaf, adrs)
    parts = [signature]
    root = _xmss_pk_from_sig(hashes, idx_leaf, signature, message, adrs)
    for layer in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(layer)
        adrs.set_tree(idx_tree)
        signature = _xmss_sign(hashes, root, sk_seed, idx_leaf, adrs)
        parts.append(signature)
        if layer < D - 1:
            root = _xmss_pk_from_sig(hashes, idx_leaf, signature, root, adrs)
    return b"".join(parts)


def _ht_verify(hashes: _Hashes, message: bytes, sig_ht: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    """Algorithm 13 ht_verify."""
    adrs = _Address()
    adrs.set_tree(idx_tree)
    node = _xmss_pk_from_sig(hashes, idx_leaf, sig_ht[:_XMSS_SIG_BYTES], message, adrs)
    for layer in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(layer)
        adrs.set_tree(idx_tree)
        part = sig_ht[layer * _XMSS_SIG_BYTES : (layer + 1) * _XMSS_SIG_BYTES]
        node = _xmss_pk_from_sig(hashes, idx_leaf, part, node, adrs)
    return node == pk_root


# ---------------------------------------------------------------------------
# FORS (§8).
# ---------------------------------------------------------------------------


def _fors_sk_gen(hashes: _Hashes, sk_seed: bytes, adrs: _Address, idx: int) -> bytes:
    """Algorithm 14 fors_skGen."""
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_key_pair(adrs.get_key_pair())
    sk_adrs.set_tree_index(idx)
    return hashes.tweak(sk_adrs, sk_seed)


def _fors_node(hashes: _Hashes, sk_seed: bytes, i: int, z: int, adrs: _Address) -> bytes:
    """Algorithm 15 fors_node."""
    if z == 0:
        secret = _fors_sk_gen(hashes, sk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return hashes.tweak(adrs, secret)
    left = _fors_node(hashes, sk_seed, 2 * i, z - 1, adrs)
    right = _fors_node(hashes, sk_seed, 2 * i + 1, z - 1, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return hashes.tweak(adrs, left + right)


def _fors_sign(hashes: _Hashes, md: bytes, sk_seed: bytes, adrs: _Address) -> bytes:
    """Algorithm 16 fors_sign."""
    indices = _base_2b(md, A, K)
    parts = []
    for i in range(K):
        parts.append(_fors_sk_gen(hashes, sk_seed, adrs, i * (1 << A) + indices[i]))
        for j in range(A):
            sibling = (indices[i] >> j) ^ 1
            parts.append(_fors_node(hashes, sk_seed, i * (1 << (A - j)) + sibling, j, adrs))
    return b"".join(parts)


def _fors_pk_from_sig(hashes: _Hashes, sig_fors: bytes, md: bytes, adrs: _Address) -> bytes:
    """Algorithm 17 fors_pkFromSig."""
    indices = _base_2b(md, A, K)
    roots = []
    for i in range(K):
        segment = sig_fors[i * _FORS_TREE_BYTES : (i + 1) * _FORS_TREE_BYTES]
        adrs.set_tree_height(0)
        adrs.set_tree_index(i * (1 << A) + indices[i])
        node = hashes.tweak(adrs, segment[:N])
        auth = segment[N:]
        for j in range(A):
            adrs.set_tree_height(j + 1)
            sibling = auth[j * N : (j + 1) * N]
            if (indices[i] >> j) & 1 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = hashes.tweak(adrs, node + sibling)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = hashes.tweak(adrs, sibling + node)
        roots.append(node)
    roots_adrs = adrs.copy()
    roots_adrs.set_type_and_clear(FORS_ROOTS)
    roots_adrs.set_key_pair(adrs.get_key_pair())
    return hashes.tweak(roots_adrs, b"".join(roots))


# ---------------------------------------------------------------------------
# Internal functions (§9).
# ---------------------------------------------------------------------------


def _split_digest(digest: bytes) -> tuple[bytes, int, int]:
    """Algorithm 19 lines 6-10: md, idx_tree and idx_leaf."""
    md = digest[:_MD_BYTES]
    tree_bytes = digest[_MD_BYTES : _MD_BYTES + _TREE_INDEX_BYTES]
    leaf_bytes = digest[_MD_BYTES + _TREE_INDEX_BYTES : _MD_BYTES + _TREE_INDEX_BYTES + _LEAF_INDEX_BYTES]
    idx_tree = int.from_bytes(tree_bytes, "big") % (1 << (H - H // D))
    idx_leaf = int.from_bytes(leaf_bytes, "big") % (1 << (H // D))
    return md, idx_tree, idx_leaf


def _keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """Algorithm 18 slh_keygen_internal."""
    adrs = _Address()
    adrs.set_layer(D - 1)
    pk_root = _xmss_node(_Hashes(pk_seed), sk_seed, 0, HP, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def _sign_internal(message: bytes, sk: bytes) -> bytes:
    """Algorithm 19 slh_sign_internal, deterministic variant (opt_rand = PK.seed)."""
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N : 2 * N], sk[2 * N : 3 * N], sk[3 * N :]
    hashes = _Hashes(pk_seed)
    r = _prf_msg(sk_prf, pk_seed, message)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, message))
    adrs = _Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    sig_fors = _fors_sign(hashes, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(hashes, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(hashes, pk_fors, sk_seed, idx_tree, idx_leaf)


def _verify_internal(message: bytes, signature: bytes, pk: bytes) -> bool:
    """Algorithm 20 slh_verify_internal; wrong lengths give False."""
    if len(signature) != SIG_BYTES or len(pk) != PK_BYTES:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    hashes = _Hashes(pk_seed)
    r = signature[:N]
    sig_fors = signature[N : N + _SIG_FORS_BYTES]
    sig_ht = signature[N + _SIG_FORS_BYTES :]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, message))
    adrs = _Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    pk_fors = _fors_pk_from_sig(hashes, sig_fors, md, adrs)
    return _ht_verify(hashes, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


# ---------------------------------------------------------------------------
# External functions (§10).
# ---------------------------------------------------------------------------

_PURE_DOMAIN: Final = b"\x00"
_PREHASH_DOMAIN: Final = b"\x01"


class _Prehash(NamedTuple):
    """A pre-hash function: the DER-encoded OID and the hash PH."""

    oid: bytes
    digest: Callable[[bytes], bytes]


def _fixed(name: str) -> Callable[[bytes], bytes]:
    """PH of a fixed-output hashlib function."""
    return lambda message: hashlib.new(name, message).digest()


def _xof(name: str, bits: int) -> Callable[[bytes], bytes]:
    """PH of a hashlib XOF with the output length fixed by HashSLH-DSA."""
    return lambda message: hashlib.new(name, message).digest(bits // 8)  # type: ignore[call-arg]


#: ACVP hashAlg names → (OID under 2.16.840.1.101.3.4.2, PH); Algorithm 23 lines 9-21.
_PREHASHES: Final[dict[str, _Prehash]] = {
    "SHA2-224": _Prehash(bytes.fromhex("0609608648016503040204"), _fixed("sha224")),
    "SHA2-256": _Prehash(bytes.fromhex("0609608648016503040201"), _fixed("sha256")),
    "SHA2-384": _Prehash(bytes.fromhex("0609608648016503040202"), _fixed("sha384")),
    "SHA2-512": _Prehash(bytes.fromhex("0609608648016503040203"), _fixed("sha512")),
    "SHA2-512/224": _Prehash(bytes.fromhex("0609608648016503040205"), _fixed("sha512_224")),
    "SHA2-512/256": _Prehash(bytes.fromhex("0609608648016503040206"), _fixed("sha512_256")),
    "SHA3-224": _Prehash(bytes.fromhex("0609608648016503040207"), _fixed("sha3_224")),
    "SHA3-256": _Prehash(bytes.fromhex("0609608648016503040208"), _fixed("sha3_256")),
    "SHA3-384": _Prehash(bytes.fromhex("0609608648016503040209"), _fixed("sha3_384")),
    "SHA3-512": _Prehash(bytes.fromhex("060960864801650304020a"), _fixed("sha3_512")),
    "SHAKE-128": _Prehash(bytes.fromhex("060960864801650304020b"), _xof("shake_128", 256)),
    "SHAKE-256": _Prehash(bytes.fromhex("060960864801650304020c"), _xof("shake_256", 512)),
}


def _prehash(hash_alg: object) -> _Prehash:
    """The table row of an ACVP hash name; ValueError for an unknown name."""
    if not isinstance(hash_alg, str):
        raise TypeError(f"hash_alg must be str, not {type(hash_alg).__name__}")
    if hash_alg not in _PREHASHES:
        raise ValueError(f"unsupported pre-hash {hash_alg!r}")
    return _PREHASHES[hash_alg]


def _pure_message(context: bytes, message: bytes) -> bytes:
    """M' = 0x00 ‖ u8(|ctx|) ‖ ctx ‖ M (Algorithms 22 and 24)."""
    return _PURE_DOMAIN + bytes([len(context)]) + context + message


def _prehash_message(context: bytes, row: _Prehash, message: bytes) -> bytes:
    """M' = 0x01 ‖ u8(|ctx|) ‖ ctx ‖ OID ‖ PH(M) (Algorithms 23 and 25)."""
    return _PREHASH_DOMAIN + bytes([len(context)]) + context + row.oid + row.digest(message)


def _require_secret(sk: bytes) -> None:
    """A 64-byte secret key."""
    require_bytes("sk", sk, SK_BYTES)


def _require_sign_context(context: bytes) -> None:
    """A context of at most 255 bytes (longer is a usage error when signing)."""
    require_bytes("context", context)
    if len(context) > MAX_CONTEXT_BYTES:
        raise ValueError("the context must be at most 255 bytes")


def keypair(seed: bytes) -> tuple[bytes, bytes]:
    """`(sk, pk)` from the 48-byte seed `skSeed ‖ skPrf ‖ pkSeed` (Algorithm 18)."""
    require_bytes("seed", seed, SEED_BYTES)
    return _keygen_internal(seed[:N], seed[N : 2 * N], seed[2 * N :])


def sign(sk: bytes, message: bytes, context: bytes = b"") -> bytes:
    """Deterministic pure signature (Algorithm 22 with opt_rand = PK.seed)."""
    _require_secret(sk)
    require_bytes("message", message)
    _require_sign_context(context)
    return _sign_internal(_pure_message(context, message), sk)


def verify(pk: bytes, message: bytes, sig: bytes, context: bytes = b"") -> bool:
    """Pure verification (Algorithm 24); False for malformed lengths or a context above 255 bytes."""
    for name, value in (("pk", pk), ("message", message), ("sig", sig), ("context", context)):
        require_bytes(name, value)
    if len(context) > MAX_CONTEXT_BYTES:
        return False
    return _verify_internal(_pure_message(context, message), sig, pk)


def hash_sign(sk: bytes, message: bytes, context: bytes = b"", hash_alg: str = "SHA2-256") -> bytes:
    """Deterministic pre-hash signature (Algorithm 23); `hash_alg` is an ACVP name such as `"SHA2-256"`."""
    _require_secret(sk)
    require_bytes("message", message)
    _require_sign_context(context)
    return _sign_internal(_prehash_message(context, _prehash(hash_alg), message), sk)


def hash_verify(pk: bytes, message: bytes, sig: bytes, context: bytes = b"", hash_alg: str = "SHA2-256") -> bool:
    """Pre-hash verification (Algorithm 25); an unknown hash name raises ValueError."""
    for name, value in (("pk", pk), ("message", message), ("sig", sig), ("context", context)):
        require_bytes(name, value)
    row = _prehash(hash_alg)
    if len(context) > MAX_CONTEXT_BYTES:
        return False
    return _verify_internal(_prehash_message(context, row, message), sig, pk)


# ---------------------------------------------------------------------------
# PQ authority (PD-04, spec §5.6 PqPair and §6.1).
# ---------------------------------------------------------------------------


def pq_pair_verify(
    d: bytes,
    key_ids: Sequence[bytes],
    pair: PqPair,
    *,
    verify_signature: Callable[[bytes, bytes, bytes], bool] | None = None,
) -> bool:
    """Authority of a PqPair over the digest `d` with the PQ vector `key_ids`.

    True exactly when: `d` has 32 bytes; `0 <= a < b <= 3`; `key_ids[a]` and `key_ids[b]`
    are non-zero and different; `keccak256(pk) == key_ids[index]` for both legs; and
    both SLH-DSA signatures verify in pure mode, with an empty context, on the 32 bytes
    of `d`. Every malformed leg answers False.
    """
    require_bytes("d", d)
    if type(pair) is not PqPair:
        raise TypeError(f"pair must be a PqPair, not {type(pair).__name__}")
    if not isinstance(key_ids, (tuple, list)):
        raise TypeError(f"key_ids must be a tuple or list, not {type(key_ids).__name__}")
    if len(key_ids) != consts.PQ_SLOTS:
        raise ValueError("key_ids must be a sequence of four words")
    for index, word in enumerate(key_ids):
        require_bytes(f"key_ids[{index}]", word, consts.WORD_LENGTH)
    if len(d) != consts.WORD_LENGTH:
        return False
    a, b = pair.a.index, pair.b.index
    if not 0 <= a < b < consts.PQ_SLOTS:
        return False
    if consts.ZERO_WORD in (key_ids[a], key_ids[b]) or key_ids[a] == key_ids[b]:
        return False
    for leg in (pair.a, pair.b):
        if len(leg.pk) != consts.SLH_PK_LEN or len(leg.sig) != consts.SLH_SIG_LEN:
            return False
        if keccak(leg.pk) != key_ids[leg.index]:
            return False
    backend = verify if verify_signature is None else verify_signature
    return backend(pair.a.pk, d, pair.a.sig) and backend(pair.b.pk, d, pair.b.sig)
