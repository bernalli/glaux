#!/usr/bin/env python3
"""Verify a Glaux birth and its CREATE2 address offline using only the Python standard library."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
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


def _wots_public_key(tweak: _TweakableHash, wots_sig: bytes, message: bytes, layer: int, tree: int, leaf: int) -> bytes:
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


def slh_verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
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


# Keccak-f[1600]. Lane index is x + 5*y, with little-endian lanes in the sponge.
_ROUND_CONSTANTS = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_ROTATIONS = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)
_LANE_MASK = (1 << 64) - 1


def rotate(lane, n):
    return ((lane << n) | (lane >> (64 - n))) & _LANE_MASK


def keccak256(message: bytes) -> bytes:
    rate = 136
    data = bytearray(message)
    data.append(1)
    data.extend(bytes(-len(data) % rate))
    data[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(data), rate):
        for i in range(rate // 8):
            pos = start + 8 * i
            lanes[i] ^= int.from_bytes(data[pos : pos + 8], "little")
        for constant in _ROUND_CONSTANTS:
            parity = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
            moved = [0] * 25
            for x in range(5):
                delta = parity[(x - 1) % 5] ^ rotate(parity[(x + 1) % 5], 1)
                for y in range(5):
                    i = x + 5 * y
                    moved[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(lanes[i] ^ delta, _ROTATIONS[i])
            for i in range(0, 25, 5):
                row = moved[i : i + 5]
                for x in range(5):
                    lanes[i + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
            lanes[0] ^= constant
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


NICK = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
ZERO = bytes(32)
EMPTY_HASH = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
BIRTH = keccak256(b"GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
BIRTHPQ = keccak256(b"GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
DOMAIN = keccak256(b"EIP712Domain(string name,string version,address verifyingContract)")
DOMAIN_PREFIX = DOMAIN + keccak256(b"Glaux") + keccak256(b"1")
# Clone init hashes of every published test deployment (SDK `KNOWN_TEST_INIT_HASHES`). Never canonical, and a
# superseded candidate stays on this list when a newer one replaces it.
KNOWN_TEST_INIT_HASHES = frozenset(
    bytes.fromhex(value)
    for value in (
        "bd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6",  # testnet candidate (v0.6.0)
        "1d5c6df05a9a8e4d1cc106e752f92a7f1b0a1289804033a861ee312b9c440da3",  # superseded v0.6.0 draft (a31ce15)
        "e7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a",  # v0.5.0 candidate
        "e69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952",  # v0.4.0 Sepolia candidate
        "8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9",  # pre-v0.4.0 Sepolia candidate
    )
)
# Addresses and runtime code hashes of every known test deployment (SDK `TEST_CANDIDATE_IDENTIFIERS`): `I`, `Entry`,
# and the runtime hashes of `C`, `R` and `I`. A canonical full manifest carrying any of them is refused.
KNOWN_TEST_IDENTIFIERS = frozenset(
    bytes.fromhex(value)
    for value in (
        # testnet candidate (v0.6.0)
        "91cc8b13a3860f6b35ddb2e6860825e833b0dc06",
        "1338667649bbfb818ee6d9f938cf34c3f722b79f",
        "b08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351",
        "52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba",
        "7364195c6178a99525a138d906bbf7b0b4d26da643dd40de376b0a082d5193ad",
        # v0.5.0 candidate
        "00f477c6169b84121a27a1e79c17ba127f370576",
        "f383e8d0c2ecef63454f75f27b69086c3fc8de0b",
        "67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2",
        "091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00",
        "918778de6ab82edf837a4e235732dafafc28bccc9f47358ac8458014ceee1bef",
        # v0.4.0 Sepolia candidate
        "196fea1ab1653a28e51f38ce4cc0d2eabc3b9689",
        "54ff4e4c6ab4556a9dc7525948299c2e2bad40f6",
        "429d0a301bce2e1fb56a79a0f4e7f4f43694ba066136867cae52eaba40bf806b",
        "e0ebef9d923004d78916b34db712c86f331fd6ba08d011dd73beb104024ba36d",
        "534d293fc04b256a692faf920e6fb879c579bb7722c71e0a130f573a9178e0f0",
        # superseded v0.6.0 draft (a31ce15): `I`, `Entry`, runtime hash of `I`
        "30c249e6bff8bde41599f3510227ce45d6182345",
        "57cb5161a4b22cb8cecb3766b185e12aa990370f",
        "b6eadb92bcecc61d66f7b5eaa05a9b1d6b9f89cfcabefc7088625caf1afe6738",
        # pre-v0.4.0 Sepolia candidate: `I`, `Entry`
        "1a999ba7d65eb904f8ff6769dbab16c02bcb27b7",
        "8075ec877039ba54ae3931c98c6f2014e0e18ede",
    )
)


# The deployment graph of `create2-dag-manifest/1` in creation order: (node role, contract, argument node roles).
DAG: Final = (
    ("F", "P256Verifier", ()),
    ("V", "GlauxSlhVerifier", ()),
    ("C", "GlauxChecks", ("F", "V")),
    ("R", "GlauxCold", ("F", "C")),
    ("I", "GlauxAccount", ("F", "R", "C")),
    ("E", "GlauxEntry", ("I",)),
)
# The entry contract is node `E` of the graph and `Entry` in the address map of a manifest.
ADDRESS_ROLE: Final = {"F": "F", "V": "V", "C": "C", "R": "R", "I": "I", "E": "Entry"}
# Ancillary contracts of a descriptor deployment, by the address-map role of the manifest.
DESCRIPTOR_ROLES: Final = {"entry": "Entry", "cold": "R", "checks": "C", "p256_soft": "F", "slh_verifier": "V"}
ADDRESS_NODE_INDEX: Final = {role: index for index, (role, _, _) in enumerate(DAG)}


def clone_hash(implementation: bytes) -> bytes:
    head = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
    tail = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    return keccak256(head + implementation + tail)


@dataclass(frozen=True)
class Curve:
    p: int
    a: int
    b: int
    order: int
    generator: tuple[int, int]

    def add(self, left, right):
        """Affine addition of public points. None represents the point at infinity."""
        if left is None:
            return right
        if right is None:
            return left
        x, y = left
        u, v = right
        if x == u:
            if (y + v) % self.p == 0:
                return None
            slope = (3 * x * x + self.a) * pow(2 * y, -1, self.p)
        else:
            slope = (v - y) * pow(u - x, -1, self.p)
        new_x = (slope * slope - x - u) % self.p
        return new_x, (slope * (x - new_x) - y) % self.p

    def multiply(self, point, scalar):
        result = None
        scalar %= self.order
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            scalar >>= 1
        return result

    def combine(self, point, u, v):
        return self.add(self.multiply(self.generator, u), self.multiply(point, v))


P256 = Curve(
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    -3,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    (
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
)
K1 = Curve(
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    0,
    7,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
)


def number(value):
    return int.from_bytes(value, "big")


def word(value):
    return value.to_bytes(32, "big")


def p256_point(key):
    x, y = number(key[:32]), number(key[32:])
    if max(x, y) >= P256.p or (y * y - x * x * x - P256.a * x - P256.b) % P256.p:
        return None
    return x, y


def verify_p256(key, digest, r, s):
    point = p256_point(key)
    z = number(digest) % P256.order
    if point is None or not z or not (0 < r < P256.order and 0 < s < P256.order):
        return False
    inv_s = pow(s, -1, P256.order)
    check = P256.combine(point, z * inv_s, r * inv_s)
    return check is not None and check[0] % P256.order == r


def verify_k1(key, digest, r, vs):
    parity, s = vs >> 255, vs & ((1 << 255) - 1)
    z = number(digest) % K1.order
    if not z or not (0 < r < K1.order and 0 < s <= K1.order // 2):
        return False
    y_squared = (r**3 + K1.b) % K1.p
    y = pow(y_squared, (K1.p + 1) // 4, K1.p)
    if y * y % K1.p != y_squared:
        return False
    if y & 1 != parity:
        y = K1.p - y
    inv_r = pow(r, -1, K1.order)
    signer = K1.combine((r, y), -z * inv_r, s * inv_r)
    return signer is not None and keccak256(word(signer[0]) + word(signer[1]))[12:] == key


class Finding(ValueError):
    """The supplied birth or an associated claim failed a protocol check."""


def require(condition, code):
    if not condition:
        raise Finding(code)


class Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, n):
        end = self.offset + n
        require(end <= len(self.data), "BAD_ENCODING: truncated birth segment")
        value = self.data[self.offset : end]
        self.offset = end
        return value

    def uint(self, n):
        return number(self.take(n))


@dataclass(frozen=True)
class CurveProof:
    kind: int
    key: bytes
    authenticator: bytes
    fields: bytes
    r: int
    s: int

    @classmethod
    def read(cls, reader):
        kind = reader.uint(1)
        require(1 <= kind <= 4, "BAD_ENCODING: unknown curve kind")
        key = reader.take(64 if kind <= 2 else 20)
        authenticator = fields = b""
        if kind == 2:
            ad_len = reader.uint(1)
            require(ad_len >= 37, "BAD_ENCODING: authenticator data length")
            authenticator = reader.take(ad_len)
            cf_len = reader.uint(2)
            require(cf_len <= 1966, "BAD_ENCODING: client data fields length")
            fields = reader.take(cf_len)
        return cls(kind, key, authenticator, fields, reader.uint(32), reader.uint(32))

    def verify(self, account, struct_hash):
        if self.kind == 4:
            domain = keccak256(DOMAIN_PREFIX + bytes(12) + account)
            digest = keccak256(b"\x19\x01" + domain + struct_hash)
        else:
            digest = keccak256(b"\x19\x00" + account + struct_hash)
        if self.kind == 2:
            if self.authenticator[32] & 5 != 5:
                return False
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=")
            client = b'{"type":"webauthn.get","challenge":"' + challenge + b'",' + self.fields + b"}"
            digest = hashlib.sha256(self.authenticator + hashlib.sha256(client).digest()).digest()
        check = verify_p256 if self.kind <= 2 else verify_k1
        return check(self.key, digest, self.r, self.s)


def hx(data):
    return "0x" + data.hex()


def verify_birth(segment, init_hash, mode):
    reader = Reader(segment)
    n = reader.uint(1)
    require(n in (0, 3, 4), "BAD_ENCODING: invalid curve seat count")
    slots = [reader.take(32) for _ in range(n)]
    epoch = reader.take(4)
    ids = [reader.take(32) for _ in range(4)]
    occupied = [i for i in range(4) if ids[i] != ZERO]
    m = len(occupied)
    require(number(epoch) == int(bool(m)), "PQ_EPOCH_RULE")
    require(len({ids[i] for i in occupied}) == m, "DUPLICATE_KEY_ID")
    require(reader.take(32) == ZERO, "SALT_NONZERO")
    root = keccak256(b"\x12" + epoch + b"".join(ids)) if m else ZERO
    x = keccak256(b"\x11" + root + ZERO)
    module, code, policy = bytes(20), ZERO, ZERO
    seats = b"".join(slots)
    if n == 0:
        require(m >= 2, "PQ_QUORUM_BELOW_TWO")
        module, code, policy = reader.take(20), reader.take(32), reader.take(32)
        if module == bytes(20):
            require(code == ZERO, "MODULE_PAIR_INVALID")
            require(policy == ZERO, "INIT_POLICY_WITHOUT_MODULE")
        else:
            require(code not in (ZERO, EMPTY_HASH), "MODULE_PAIR_INVALID")
        seats = module + code + policy
    commitment = keccak256(bytes((0x10, n)) + seats + x)
    account = keccak256(b"\xff" + NICK + commitment + init_hash)[12:]
    curves = []
    pq_keys = [None] * 4
    for i, slot in enumerate(slots):
        proof = CurveProof.read(reader)
        require(keccak256(bytes([proof.kind]) + proof.key) == slot, f"SLOT_HASH_MISMATCH[{i}]")
        require(all(proof.key != key for _, key in curves), "DUPLICATE_KEY")
        valid_key = p256_point(proof.key) is not None if proof.kind <= 2 else proof.key != bytes(20)
        require(valid_key, f"INVALID_KEY[{i}]")
        if mode == "all":
            struct_hash = keccak256(BIRTH + commitment + word(i) + slot)
            require(proof.verify(account, struct_hash), f"BIRTH_PROOF_INVALID[{i}]")
        curves.append((proof.kind, proof.key))
    for i in occupied:
        require(reader.uint(1) == i, "PQ_PROOF_ORDER")
        pk, signature = reader.take(PK_LEN), reader.take(SIG_LEN)
        require(keccak256(pk) == ids[i], f"KEY_ID_MISMATCH[{i}]")
        pq_keys[i] = hx(pk)
        if mode != "none":
            struct_hash = keccak256(BIRTHPQ + commitment + word(i) + ids[i])
            digest = keccak256(b"\x19\x00" + account + struct_hash)
            require(slh_verify(pk, digest, signature), f"BIRTHPQ_PROOF_INVALID[{i}]")
    require(reader.offset == len(segment), "BAD_ENCODING: trailing birth segment bytes")
    return {
        "n": n,
        "m": m,
        "address": hx(account),
        "commitment": hx(commitment),
        "pqRoot": hx(root),
        "X": hx(x),
        "initialModule": hx(module),
        "initialModuleCodeHash": hx(code),
        "initPolicyHash": hx(policy),
        "curveKeys": [{"kind": kind, "key": hx(key)} for kind, key in curves],
        "slotHashes": [hx(s) for s in slots],
        "keyIds": [hx(key_id) for key_id in ids],
        "pqPublicKeys": pq_keys,
        "segment_bytes_length": len(segment),
        "proofs": mode,
        "proofs_checked": (n if mode == "all" else 0) + (m if mode != "none" else 0),
    }


def hex_bytes(value, size=None):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0x)?(?:[0-9A-Fa-f]{2})+", value):
        raise ValueError("expected an even-length hexadecimal string")
    raw = bytes.fromhex(value.removeprefix("0x"))
    if size is not None and len(raw) != size:
        raise ValueError(f"expected a {size}-byte hexadecimal value")
    return raw


def checksum_address(raw: bytes) -> str:
    digits = raw.hex()
    digest = keccak256(digits.encode("ascii")).hex()
    return "0x" + "".join(char.upper() if int(digest[i], 16) >= 8 else char for i, char in enumerate(digits))


def manifest_address(value, label="address") -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        raise ValueError(f"{label} must be a 0x-prefixed 20-byte hexadecimal address")
    raw = bytes.fromhex(value[2:])
    if value != value.lower() and value != checksum_address(raw):
        raise ValueError(f"{label} has an invalid EIP-55 checksum")
    return raw


def manifest_hash(value, label="hash") -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{64}", value):
        raise ValueError(f"{label} must be 0x followed by 64 lowercase hex digits")
    return bytes.fromhex(value[2:])


def manifest_calldata(value, label="calldata") -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"0[xX](?:[0-9a-fA-F]{2})+", value):
        raise ValueError(f"{label} must be a prefixed, even-length hexadecimal string")
    return bytes.fromhex(value[2:])


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def obj(value, label, allowed=None):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    if allowed is not None and value.keys() - set(allowed):
        raise ValueError(f"unknown member in {label}")
    return value


def array(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    return value


def document(raw):
    return obj(json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant), "document")


def read_file(path):
    if path == "-":
        return sys.stdin.buffer.read()
    return Path(path).read_bytes()


class Bindings:
    """Collect every assertion before verification. An input source cannot replace an earlier binding."""

    sizes = {
        "account": 20,
        "commitment": 32,
        "deployer": 20,
        "implementation": 20,
        "init_hash": 32,
        "initialModule": 20,
        "initialModuleCodeHash": 32,
        "initPolicyHash": 32,
        **dict.fromkeys(DESCRIPTOR_ROLES.values(), 20),
    }

    def __init__(self):
        self.values = {"deployer": NICK}
        self.curve_keys = []
        self.pq_keys = []
        # Expectations given on the command line. A claim or descriptor is the material under test: its own
        # `expect` block may bind (a conflict fails) but can never make a verdict VERIFIED.
        self.independent = set()
        self.independent_curve_keys = []
        self.independent_pq_keys = []

    def bind(self, field, value):
        self.bind_bytes(field, hex_bytes(value, self.sizes[field]))

    def pin(self, field, value):
        self.bind(field, value)
        self.independent.add(field)

    def bind_bytes(self, field, raw):
        if field in self.values:
            require(self.values[field] == raw, f"{field.upper()}_MISMATCH")
        self.values[field] = raw

    def project(self, data, mapping):
        for name, field in mapping.items():
            if name in data:
                self.bind(field, data[name])

    def deployment(self, data):
        self.project(
            data,
            {
                "deployer": "deployer",
                "nick": "deployer",
                "accountImpl": "implementation",
                "implementation": "implementation",
                "initHash": "init_hash",
                "init_hash": "init_hash",
            },
        )

    def curve_key(self, kind, key, independent=False):
        if type(kind) is not int or kind not in (1, 2, 3, 4):
            raise ValueError("invalid expected curve kind")
        entry = {"kind": kind, "key": hx(hex_bytes(key, 64 if kind <= 2 else 20))}
        self.curve_keys.append(entry)
        if independent:
            self.independent_curve_keys.append(entry)

    def pq_key(self, key, independent=False):
        entry = hx(hex_bytes(key, 32))
        self.pq_keys.append(entry)
        if independent:
            self.independent_pq_keys.append(entry)

    def check_result(self, cert):
        self.bind("account", cert["address"])
        for name in ("commitment", "initialModule", "initialModuleCodeHash", "initPolicyHash"):
            self.bind(name, cert[name])
        for curve in self.curve_keys:
            require(curve in cert["curveKeys"], "EXPECTED_CURVE_KEY_ABSENT")
        for key in self.pq_keys:
            require(key in cert["pqPublicKeys"], "EXPECTED_PQ_KEY_ABSENT")

    def coverage_gaps(self, cert):
        """SDK parity: every revealed key, and a nonzero module triple, must be pinned independently."""
        gaps = []
        keys_bound = all(curve in self.independent_curve_keys for curve in cert["curveKeys"]) and all(
            key in self.independent_pq_keys for key in cert["pqPublicKeys"] if key is not None
        )
        if not keys_bound:
            gaps.append("independent key expectations")
        triple = {"initialModule", "initialModuleCodeHash", "initPolicyHash"}
        if cert["initialModule"] != hx(bytes(20)) and not triple <= self.independent:
            gaps.append("independent module expectations")
        return gaps


def read_claim(raw, bindings):
    # A supported binary segment starts with 0x00, 0x03, or 0x04; its trailing bytes are significant.
    if raw[:1] in (b"\x00", b"\x03", b"\x04"):
        return raw
    stripped = raw.strip()
    if not stripped.startswith(b"{"):
        if re.fullmatch(rb"(?:0x)?[0-9a-fA-F]+", stripped):
            return hex_bytes(stripped.decode("ascii"))
        return raw
    data = document(stripped)
    if data.get("schema") == "glaux.recovery-descriptor.v1":
        # A birth certificate only projects these fields. Later history and snapshots have a different scope.
        birth = obj(data["birth"], "birth")
        deployment = obj(data["deployment"], "deployment")
        bindings.bind("account", data["account"])
        bindings.bind("commitment", birth["commitment"])
        bindings.bind("implementation", deployment["implementation"])
        bindings.bind("init_hash", deployment["init_hash"])
        bindings.deployment(deployment)
        # The other contracts of the deployment are checked against a full manifest, when one is supplied.
        bindings.project(deployment, DESCRIPTOR_ROLES)
        return hex_bytes(birth["segment_bytes"])
    if data.get("schema") != "glaux.address-claim.v1":
        raise ValueError("unsupported claim schema")
    obj(data, "claim", ("schema", "address", "birthSegment", "commitment", "deployment", "expect"))
    bindings.bind("account", data["address"])
    bindings.project(data, {"commitment": "commitment"})
    bindings.deployment(obj(data.get("deployment", {}), "deployment", ("deployer", "accountImpl", "initHash")))
    fields = ("initialModule", "initialModuleCodeHash", "initPolicyHash")
    expect = obj(data.get("expect", {}), "expect", (*fields, "curveKeys", "pqPublicKeys"))
    bindings.project(expect, {field: field for field in fields})
    for curve in array(expect.get("curveKeys", []), "expect.curveKeys"):
        obj(curve, "curve key", ("kind", "key"))
        bindings.curve_key(curve["kind"], curve["key"])
    for key in array(expect.get("pqPublicKeys", []), "expect.pqPublicKeys"):
        bindings.pq_key(key)
    return hex_bytes(data["birthSegment"])


def read_dag(dag, deployer):
    """Check the six nodes of `nick_dag` like the SDK loader.

    Return the addresses by node role and the metadata of each node in creation order.
    """
    nodes = array(dag.get("nodes"), "nick_dag.nodes")
    if len(nodes) != len(DAG):
        raise ValueError(f"nick_dag.nodes must have {len(DAG)} entries")
    resolved = {}
    metadata = []
    for index, (role, contract, dependencies) in enumerate(DAG):
        label = f"nick_dag.nodes[{index}]"
        node = obj(nodes[index], label)
        if node.get("role") != role or node.get("contract") != contract:
            raise ValueError(f"{label} must be node {role} of {contract}")
        salt = manifest_hash(node.get("salt"), f"{label}.salt")
        initcode_keccak = manifest_hash(node.get("initcode_keccak"), f"{label}.initcode_keccak")
        runtime_codehash = manifest_hash(node.get("runtime_codehash"), f"{label}.runtime_codehash")
        address = manifest_address(node.get("address"), f"{label}.address")
        require(
            address == keccak256(b"\xff" + deployer + salt + initcode_keccak)[12:],
            f"MANIFEST_CREATE2_MISMATCH[{role}]",
        )
        arguments = array(node.get("args"), f"{label}.args")
        require(
            len(arguments) == len(dependencies)
            and all(
                manifest_address(arguments[i], f"{label}.args[{i}]") == resolved[name]
                for i, name in enumerate(dependencies)
            ),
            f"MANIFEST_ARGS_MISMATCH[{role}]",
        )
        resolved[role] = address
        metadata.append(
            {
                "role": role,
                "contract": contract,
                "address": address,
                "salt": salt,
                "initcode_keccak": initcode_keccak,
                "runtime_codehash": runtime_codehash,
            }
        )
    return resolved, metadata


# The runtime code hash that each pinned node of the graph is compared with in a constructor.
PIN_OF_NODE: Final = {"F": "P256_SOFT_HASH", "V": "SLH_VERIFIER_HASH", "C": "CHECKS_HASH", "R": "COLD_HASH"}
PIN_NAMES: Final = frozenset(PIN_OF_NODE.values())
CHAIN_NAME: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CONTRACT_NAME: Final = re.compile(r"[A-Za-z][A-Za-z0-9]*")
DATE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
MAX_SAFE_INTEGER: Final = (1 << 53) - 1


def read_pins(manifest, nodes):
    """SDK `readPins`: four pins, each equal to the runtime code hash of its node. Return the values by pin name."""
    section = obj(manifest.get("pins"), "pins")
    if section.keys() != PIN_NAMES:
        raise ValueError("pins must name exactly CHECKS_HASH, COLD_HASH, P256_SOFT_HASH and SLH_VERIFIER_HASH")
    values = {}
    for node in nodes:
        name = PIN_OF_NODE.get(node["role"])
        if name is None:
            continue
        pin = obj(section[name], f"pins.{name}")
        value = manifest_hash(pin.get("value"), f"pins.{name}.value")
        require(value == node["runtime_codehash"], f"MANIFEST_PIN_MISMATCH[{name}]")
        embedded = obj(pin.get("embedded_in"), f"pins.{name}.embedded_in")
        for contract, flag in embedded.items():
            if not CONTRACT_NAME.fullmatch(contract) or type(flag) is not bool:
                raise ValueError(f"pins.{name}.embedded_in must map contract names to booleans")
        values[name] = value
    return values


def check_mode(manifest, canonical, resolved, pin_values):
    """SDK `checkMode`: the build section states a mode that agrees with `canonical` and repeats the manifest."""
    if "checks_hash" not in manifest:
        return
    section = obj(manifest["checks_hash"], "checks_hash")
    mode = section.get("mode")
    if mode not in ("canonical", "pre-canonical"):
        raise ValueError('checks_hash.mode must be "canonical" or "pre-canonical"')
    if (mode == "canonical") != canonical:
        raise ValueError("manifest canonical disagrees with checks_hash.mode")
    if "addresses" in section:
        listed = obj(section["addresses"], "checks_hash.addresses")
        if listed.keys() - set(ADDRESS_ROLE.values()):
            raise ValueError("checks_hash.addresses names a role outside the deployment")
        for node_role, role in ADDRESS_ROLE.items():
            if role not in listed and node_role not in PIN_OF_NODE:
                continue
            # The four pinned roles are required. Every role that is present repeats the manifest.
            address = manifest_address(listed.get(role), f"checks_hash.addresses.{role}")
            require(address == resolved[node_role], f"CHECKS_HASH_ADDRESS_MISMATCH[{role}]")
    if "pins" in section:
        listed = obj(section["pins"], "checks_hash.pins")
        if listed.keys() != PIN_NAMES:
            raise ValueError("checks_hash.pins must name exactly the four pins of the deployment")
        for name in sorted(PIN_NAMES):
            value = manifest_hash(listed[name], f"checks_hash.pins.{name}")
            require(value == pin_values[name], f"CHECKS_HASH_PIN_MISMATCH[{name}]")


def check_steps(manifest, nodes, deployer):
    """SDK `checkSteps`: each creation transaction goes to the deployer and creates the node it names."""
    if "steps" not in manifest:
        return
    steps = array(manifest["steps"], "steps")
    if len(steps) != len(nodes):
        raise ValueError(f"steps must have {len(nodes)} entries")
    for index, node in enumerate(nodes):
        label = f"steps[{index}]"
        step = obj(steps[index], label)
        code = f"[{index}]"
        require(manifest_address(step.get("to"), f"{label}.to") == deployer, f"MANIFEST_STEP_MISMATCH{code}.to")
        require(step.get("role") == ADDRESS_ROLE[node["role"]], f"MANIFEST_STEP_MISMATCH{code}.role")
        require(step.get("contract") == node["contract"], f"MANIFEST_STEP_MISMATCH{code}.contract")
        for field in ("address", "salt", "initcode_keccak", "runtime_codehash"):
            parse = manifest_address if field == "address" else manifest_hash
            require(parse(step.get(field), f"{label}.{field}") == node[field], f"MANIFEST_STEP_MISMATCH{code}.{field}")
        if "calldata" in step:
            calldata = manifest_calldata(step["calldata"], f"{label}.calldata")
            if len(calldata) <= 32:
                raise ValueError(f"steps[{index}].calldata must be a salt followed by creation code")
            require(calldata[:32] == node["salt"], f"MANIFEST_STEP_MISMATCH{code}.calldata.salt")
            creation_code = calldata[32:]
            require(keccak256(creation_code) == node["initcode_keccak"], f"MANIFEST_STEP_MISMATCH{code}.calldata.code")


def check_chains(manifest, nodes, deployer, init_hash, pins):
    """SDK `readChains`: every network repeats the clone creation hash and the deployer, and its steps the nodes."""
    seen = set()
    for name, value in obj(manifest.get("chains", {}), "chains").items():
        if not CHAIN_NAME.fullmatch(name):
            raise ValueError("chains has a malformed network name")
        chain = obj(value, f"chains.{name}")
        chain_id = chain.get("chain_id")
        if type(chain_id) is not int or not 0 < chain_id <= MAX_SAFE_INTEGER:
            raise ValueError(f"chains.{name}.chain_id must be a positive integer")
        if chain_id in seen:
            raise ValueError(f"chains.{name}.chain_id repeats the chain id of another network")
        seen.add(chain_id)
        date = chain.get("date")
        if not isinstance(date, str) or not DATE.fullmatch(date):
            raise ValueError(f"chains.{name}.date must be YYYY-MM-DD")
        chain_hash = manifest_hash(chain.get("init_hash"), f"chains.{name}.init_hash")
        nick = manifest_address(chain.get("nick"), f"chains.{name}.nick")
        require(chain_hash == init_hash, f"CHAIN_INIT_HASH_MISMATCH[{name}]")
        require(nick == deployer, f"CHAIN_NICK_MISMATCH[{name}]")
        if "steps" in chain:
            steps = array(chain["steps"], f"chains.{name}.steps")
            if len(steps) != len(nodes):
                raise ValueError(f"chains.{name}.steps must have {len(nodes)} entries")
            for index, node in enumerate(nodes):
                label = f"chains.{name}.steps[{index}]"
                step = obj(steps[index], label)
                code = f"[{name}][{index}]"
                require(step.get("role") == ADDRESS_ROLE[node["role"]], f"CHAIN_STEP_MISMATCH{code}.role")
                for field in ("address", "runtime_codehash"):
                    parse = manifest_address if field == "address" else manifest_hash
                    value = parse(step.get(field), f"{label}.{field}")
                    require(value == node[field], f"CHAIN_STEP_MISMATCH{code}.{field}")
        pins.deployment(chain)


def read_manifest(raw, bindings, allow_noncanonical):
    manifest = document(raw)
    canonical = manifest.get("canonical")
    if type(canonical) is not bool:
        raise ValueError("manifest canonical must be a boolean")
    if not canonical and not allow_noncanonical:
        raise ValueError("NONCANONICAL_MANIFEST: pass --allow-non-canonical to inspect a candidate")
    # Resolve manifest identity independently. Pins present only in the claim can never acquire manifest authority.
    pins = Bindings()
    if "schema" in manifest or "nick_dag" in manifest:
        if manifest.get("schema") != "create2-dag-manifest/1":
            raise ValueError("unknown deployment manifest schema")
        if manifest.get("deployable") is not True:
            raise ValueError("manifest deployable must be true")
        # The manifest and its graph both name the deterministic deployment proxy, and nothing else.
        deployer = manifest_address(manifest.get("deployer"), "manifest.deployer")
        if deployer != NICK:
            raise ValueError("manifest deployer is not the deterministic deployment proxy")
        dag = obj(manifest["nick_dag"], "nick_dag")
        if manifest_address(dag.get("deployer"), "nick_dag.deployer") != deployer:
            raise ValueError("nick_dag deployer is not the deployer of the manifest")
        if "salt_scheme" in dag and not isinstance(dag["salt_scheme"], str):
            raise ValueError("nick_dag.salt_scheme must be a string")
        resolved, nodes = read_dag(dag, deployer)
        addresses = obj(manifest.get("addresses"), "addresses")
        if addresses.keys() != set(ADDRESS_ROLE.values()):
            raise ValueError("addresses must name exactly the roles F, V, C, R, I and Entry")
        for node_role, role in ADDRESS_ROLE.items():
            address = manifest_address(addresses[role], f"addresses.{role}")
            require(address == resolved[node_role], f"MANIFEST_ADDRESS_MISMATCH[{role}]")
            if role != "I":
                pins.bind_bytes(role, resolved[node_role])
        pin_values = read_pins(manifest, nodes)
        # Every superseded test deployment stays refused as canonical, whatever candidate is current.
        identifiers = (
            resolved["I"],
            resolved["E"],
            pin_values["CHECKS_HASH"],
            pin_values["COLD_HASH"],
            nodes[ADDRESS_NODE_INDEX["I"]]["runtime_codehash"],
        )
        if canonical and any(value in KNOWN_TEST_IDENTIFIERS for value in identifiers):
            raise ValueError("KNOWN_TEST_DEPLOYMENT: a test deployment cannot be loaded as canonical")
        check_mode(manifest, canonical, resolved, pin_values)
        check_steps(manifest, nodes, deployer)
        init_hash = clone_hash(resolved["I"])
        pins.bind_bytes("deployer", deployer)
        pins.bind_bytes("implementation", resolved["I"])
        pins.bind_bytes("init_hash", init_hash)
        pins.deployment(manifest)
        check_chains(manifest, nodes, deployer, init_hash, pins)
        # A descriptor that names the other contracts of its deployment must name the ones of the manifest.
        for role in DESCRIPTOR_ROLES.values():
            if role in bindings.values:
                require(bindings.values[role] == pins.values[role], f"MANIFEST_ADDRESS_MISMATCH[{role}]")
    else:
        obj(manifest, "deployment manifest", ("canonical", "deployer", "implementation", "init_hash"))
        pins.deployment(manifest)
        if "implementation" in pins.values:
            pins.bind_bytes("init_hash", clone_hash(pins.values["implementation"]))
    if "init_hash" not in pins.values:
        raise ValueError("manifest lacks an implementation or init hash")
    if canonical and pins.values["init_hash"] in KNOWN_TEST_INIT_HASHES:
        raise ValueError("KNOWN_TEST_DEPLOYMENT: a test deployment cannot be loaded as canonical")
    for field, raw_value in pins.values.items():
        bindings.bind_bytes(field, raw_value)
    return canonical


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        previous = getattr(namespace, self.dest, None)
        if previous is not None and previous != values:
            parser.error(f"conflicting values for {option_string}")
        setattr(namespace, self.dest, values)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("input", nargs="?", help="birth segment (binary or hex), address claim, or recovery descriptor")
    parser.add_argument("--claim", "--birth-segment", action=Once, metavar="FILE", help="input file, or - for stdin")
    parser.add_argument("--manifest", action=Once, metavar="FILE", help="independently trusted deployment manifest")
    parser.add_argument("--allow-non-canonical", action="store_true", help="permit inspecting a candidate manifest")
    parser.add_argument("--account-impl", action=Once, metavar="ADDR", help="pin the implementation of the clone")
    parser.add_argument("--deployer", action=Once, metavar="ADDR", help="expected NICK deployment address")
    parser.add_argument("--init-hash", action=Once, metavar="HEX32", help="independently pinned clone init code hash")
    parser.add_argument("--expected-account", "--address", action=Once, metavar="ADDR")
    parser.add_argument("--expected-module", "--expect-module", action=Once, metavar="ADDR[:CODEHASH]")
    parser.add_argument("--expected-policy-hash", "--expect-init-policy", action=Once, metavar="HEX32")
    parser.add_argument("--expect-curve-key", action="append", default=[], metavar="KIND:HEX")
    parser.add_argument("--expect-pq-pk", action="append", default=[], metavar="HEX32")
    parser.add_argument("--proofs", action=Once, choices=("all", "pq", "none"), help="birth proofs to verify (all)")
    parser.add_argument("--json", action="store_true", help="write a machine-readable verdict")
    args = parser.parse_args()
    if bool(args.input) == bool(args.claim):
        parser.error("supply exactly one birth segment or claim")
    args.proofs = args.proofs or "all"
    return args


def run(args):
    bindings = Bindings()
    segment = read_claim(read_file(args.input or args.claim), bindings)
    for field, value in (
        ("account", args.expected_account),
        ("deployer", args.deployer),
        ("init_hash", args.init_hash),
        ("implementation", args.account_impl),
        ("initPolicyHash", args.expected_policy_hash),
    ):
        if value is not None:
            bindings.pin(field, value)
    if args.expected_module is not None:
        module, delimiter, code = args.expected_module.partition(":")
        bindings.pin("initialModule", module)
        if delimiter:
            bindings.pin("initialModuleCodeHash", code)
    for expected in args.expect_curve_key:
        kind, key = expected.split(":", 1)
        bindings.curve_key(int(kind), key, independent=True)
    for key in args.expect_pq_pk:
        bindings.pq_key(key, independent=True)
    trusted = bool(args.init_hash or args.account_impl)
    if args.manifest is not None:
        canonical = read_manifest(read_file(args.manifest), bindings, args.allow_non_canonical)
        trusted = trusted or canonical
    if "implementation" in bindings.values:
        bindings.bind_bytes("init_hash", clone_hash(bindings.values["implementation"]))
    if "init_hash" not in bindings.values:
        raise ValueError("supply --init-hash, --account-impl, or a trusted --manifest")
    cert = verify_birth(segment, bindings.values["init_hash"], args.proofs)
    bindings.check_result(cert)
    skipped = []
    if args.proofs != "all":
        skipped.append("classical birth signatures")
    if args.proofs == "none":
        skipped.append("PQ birth signatures")
    if not trusted:
        skipped.append("independent deployment pin")
    skipped.extend(bindings.coverage_gaps(cert))
    cert.update(
        scope="birth",
        deployer=hx(NICK),
        init_hash=hx(bindings.values["init_hash"]),
        status="PARTIAL_VERIFIED" if skipped else "VERIFIED",
        unverified=skipped,
        limitations=["network contract code", "manifest authenticity", "key custody", "post-birth history"],
    )
    return cert


def main():
    args = arguments()
    start = time.perf_counter()
    try:
        if keccak256(b"") != EMPTY_HASH:
            raise ValueError("SELFTEST: Ethereum Keccak-256 empty vector")
        result = run(args)
        code = 0
    except Finding as exc:
        result, code = {"status": "FAILED", "error": str(exc)}, 1
    except (ValueError, KeyError, OSError, RecursionError) as exc:
        result, code = {"status": "ERROR", "error": str(exc)}, 2
    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    if args.json:
        print(json.dumps({**result, "elapsed_ms": elapsed_ms}, sort_keys=True))
    elif code:
        print(f"verify_address: {result['status']} {result['error']}", file=sys.stderr)
    else:
        for i, curve in enumerate(result["curveKeys"]):
            print(f"curve[{i}] kind {curve['kind']} key {curve['key']} slot {result['slotHashes'][i]}")
        for i, key in enumerate(result["pqPublicKeys"]):
            print(f"reserve[{i}] {key or 'empty'} keyId {result['keyIds'][i]}")
        for field in ("pqRoot", "X", "commitment", "initialModule", "initialModuleCodeHash", "initPolicyHash"):
            print(f"{field} {result[field]}")
        print("not proven:", ", ".join(result["unverified"] + result["limitations"]))
        total = result["n"] + result["m"]
        print(
            f"verify_address: {result['status']} birth n={result['n']} m={result['m']} address {result['address']} "
            f"proofs {result['proofs_checked']}/{total}, {elapsed_ms:.3f} ms"
        )
    return code


if __name__ == "__main__":
    sys.exit(main())
