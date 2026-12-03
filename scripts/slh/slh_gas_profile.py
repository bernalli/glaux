"""Work done by one SLH-DSA-SHA2-128s Pure verification (FIPS 205 Algorithms 20 and 24), from the oracle.

The verifier's gas depends on the input only through two counts, both computed here on the FIPS 205
oracle of `scripts/oracle` (read only) and never from the Solidity code:

- X, the WOTS+ chain steps. A hypertree layer whose WOTS+ message has the base-16 digits d_0..d_31 and
  the checksum digits c_0..c_2 runs sum(15 - d_i) + sum(15 - c_j) steps (Algorithm 8, chain from d to
  w - 1). The checksum ties the two sums: a layer runs at least 45 and at most 510 steps (message 0^16),
  so X is in [315, 3570] over the 7 layers.
- Y, the authentication-path steps whose current node is a right child (bit j of the node index is 1,
  so the sibling comes first in the hash input): 12 per FORS tree over the 14 FORS indices and 9 per
  XMSS layer over the 7 leaf indices, so Y is in [0, 231].

`profile` also gives the SHA-256 calls of each component when every hash is one call of the SHA-256
precompile (the Solidity verifier's model): H_msg 2 (the inner hash and one MGF1 block, m = 30 bytes),
FORS leaves 14, FORS paths 168, FORS roots 1, WOTS+ chains X, WOTS+ public keys 7, XMSS paths 63; in
total 255 + X.

`count_by_execution` counts the same quantities a second way: it runs the oracle's own `verify` with
counting wrappers around its chain and tweakable-hash functions and observes SHA finalizations, hash addresses and child
indices before each parent transition. The two must agree on every input.

Malformed inputs (wrong types, a key that is not 32 bytes, a signature that is not 7,856 bytes, a
context above 255 bytes) raise `ProfileInputError`: the verifier rejects them before any hash, so they
have no X. `early_rejection` names the reason without raising.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Final
from unittest.mock import patch

from scripts.oracle.glaux_oracle import slh

N: Final = slh.N
A: Final = slh.A
K: Final = slh.K
D: Final = slh.D
HP: Final = slh.HP
W: Final = slh.W
LEN: Final = slh.LEN
PK_BYTES: Final = slh.PK_BYTES
SIG_BYTES: Final = slh.SIG_BYTES
MAX_CONTEXT_BYTES: Final = slh.MAX_CONTEXT_BYTES

_SIG_FORS_BYTES: Final = K * (A + 1) * N
_XMSS_BYTES: Final = (LEN + HP) * N

#: Largest and smallest number of chain steps of one layer, and of a whole verification.
MAX_LAYER_STEPS: Final = 510
MIN_LAYER_STEPS: Final = 45
MAX_STEPS: Final = D * MAX_LAYER_STEPS
MIN_STEPS: Final = D * MIN_LAYER_STEPS
#: Authentication-path steps of one verification (14 FORS trees of height 12, 7 XMSS trees of height 9).
PATH_STEPS: Final = K * A + D * HP

#: SHA-256 calls that do not depend on the input: H_msg, FORS, WOTS+ public keys and XMSS paths.
FIXED_SHA_CALLS: Final = 2 + K + K * A + 1 + D + D * HP

COMPONENTS: Final = ("hmsg", "forsLeaves", "forsPaths", "forsRoots", "wotsChains", "wotsPk", "xmssPaths")


class ProfileInputError(ValueError):
    """A malformed input; `reason` is PK_LENGTH, SIG_LENGTH, CONTEXT_LENGTH, MESSAGE_LENGTH or TYPE."""

    def __init__(self, reason: str, detail: str) -> None:
        """Keep the machine-readable reason next to the message."""
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class VerifyProfile:
    """The counts that determine the verifier's gas for one input, and the oracle's verdict."""

    x_layers: tuple[int, ...]
    y_fors: int
    y_xmss: int
    valid: bool

    @property
    def x(self) -> int:
        """Total WOTS+ chain steps."""
        return sum(self.x_layers)

    @property
    def y(self) -> int:
        """Total right-child authentication-path steps."""
        return self.y_fors + self.y_xmss

    @property
    def sha_calls(self) -> dict[str, int]:
        """SHA-256 calls per component, in the order of COMPONENTS."""
        return {
            "hmsg": 2,
            "forsLeaves": K,
            "forsPaths": K * A,
            "forsRoots": 1,
            "wotsChains": self.x,
            "wotsPk": D,
            "xmssPaths": D * HP,
        }

    @property
    def total_sha_calls(self) -> int:
        """All SHA-256 calls: 255 + X."""
        return FIXED_SHA_CALLS + self.x


def _require_bytes(name: str, value: object) -> bytes:
    """`value` itself when it is exactly `bytes`."""
    if type(value) is not bytes:
        raise ProfileInputError("TYPE", f"{name} must be bytes, not {type(value).__name__}")
    return value


def early_rejection(pk: bytes, sig: bytes, context: bytes = b"") -> str | None:
    """The reason the verifier answers false before any hash, or None when the lengths are well formed."""
    for name, value in (("pk", pk), ("sig", sig), ("context", context)):
        _require_bytes(name, value)
    if len(pk) != PK_BYTES:
        return "PK_LENGTH"
    if len(sig) != SIG_BYTES:
        return "SIG_LENGTH"
    if len(context) > MAX_CONTEXT_BYTES:
        return "CONTEXT_LENGTH"
    return None


def _check(pk: bytes, message: bytes, sig: bytes, context: bytes) -> None:
    """Raise ProfileInputError unless the input reaches the hashing part of the verifier."""
    _require_bytes("message", message)
    reason = early_rejection(pk, sig, context)
    if reason is not None:
        raise ProfileInputError(reason, "the verifier rejects this input before hashing")


def layer_steps(message: bytes) -> int:
    """WOTS+ chain steps of one layer whose WOTS+ message is `message` (16 bytes), Algorithm 8."""
    _require_bytes("message", message)
    if len(message) != N:
        raise ProfileInputError("MESSAGE_LENGTH", f"a WOTS+ message has {N} bytes, not {len(message)}")
    return sum(W - 1 - digit for digit in slh._wots_digits(message))


def _popcount(value: int) -> int:
    """Number of one bits."""
    return bin(value).count("1")


def profile(pk: bytes, message: bytes, sig: bytes, context: bytes = b"") -> VerifyProfile:
    """X per layer, Y and the verdict of the Pure verification of `sig` on `message` under `pk`, `context`."""
    _check(pk, message, sig, context)
    pk_seed, pk_root = pk[:N], pk[N:]
    hashes = slh._Hashes(pk_seed)
    sig_fors = sig[N : N + _SIG_FORS_BYTES]
    sig_ht = sig[N + _SIG_FORS_BYTES :]
    m_prime = slh._pure_message(context, message)
    md, idx_tree, idx_leaf = slh._split_digest(slh._h_msg(sig[:N], pk_seed, pk_root, m_prime))

    adrs = slh._Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(slh.FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    node = slh._fors_pk_from_sig(hashes, sig_fors, md, adrs)

    x_layers: list[int] = []
    leaves: list[int] = []
    tree, leaf = idx_tree, idx_leaf
    for layer in range(D):
        x_layers.append(layer_steps(node))
        leaves.append(leaf)
        adrs = slh._Address()
        adrs.set_layer(layer)
        adrs.set_tree(tree)
        part = sig_ht[layer * _XMSS_BYTES : (layer + 1) * _XMSS_BYTES]
        node = slh._xmss_pk_from_sig(hashes, leaf, part, node, adrs)
        leaf = tree % (1 << HP)
        tree >>= HP
    return VerifyProfile(
        x_layers=tuple(x_layers),
        y_fors=sum(_popcount(index) for index in slh._base_2b(md, A, K)),
        y_xmss=sum(_popcount(index) for index in leaves),
        valid=node == pk_root,
    )


@dataclass(frozen=True, slots=True)
class ExecutionCount:
    """Counts read from one run of the oracle's `verify`."""

    x_layers: tuple[int, ...]
    sha_calls: dict[str, int]
    y_fors: int
    y_xmss: int
    valid: bool


class _Recorder:
    """Accumulates what the wrapped oracle functions saw during one verification."""

    def __init__(self) -> None:
        """Start with zero observed hashes and right-child transitions."""
        self.chain_steps: Counter[int] = Counter()
        self.tweaks: Counter[str] = Counter()
        self.y_fors = 0
        self.y_xmss = 0
        self.sha256_constructions = 0
        self.seeded_states = 0

_ADRS_TYPE_BYTE: Final = 9
_ADRS_LAYER_BYTE: Final = 0
_TWEAK_NAMES: Final = {
    slh.FORS_ROOTS: "forsRoots",
    slh.WOTS_PK: "wotsPk",
    slh.TREE: "xmssPaths",
}


@contextmanager
def _instrumented(recorder: _Recorder) -> Iterator[None]:
    """Wrap the oracle's chain, tweak and SHA-256 entry points for one call, and always restore them."""
    original_chain = slh._chain
    original_tweak = slh._Hashes.tweak
    original_height = slh._Address.set_tree_height
    original_init = slh._Hashes.__init__
    original_hashlib = slh.hashlib

    def chain(hashes: Any, x: bytes, start: int, steps: int, adrs: Any) -> bytes:
        layer = adrs.data[_ADRS_LAYER_BYTE]
        seeded = hashes.seeded

        class CountedState:
            def __init__(self, state: Any) -> None:
                self.state = state

            def copy(self) -> CountedState:
                return CountedState(self.state.copy())

            def update(self, data: bytes) -> None:
                self.state.update(data)

            def digest(self) -> bytes:
                recorder.chain_steps[layer] += 1
                return self.state.digest()

        hashes.seeded = CountedState(seeded)
        try:
            return original_chain(hashes, x, start, steps, adrs)
        finally:
            hashes.seeded = seeded

    def set_tree_height(adrs: Any, height: int) -> None:
        # Both oracle walks set the new height while the address still holds the child index.
        if height:
            kind = adrs.data[_ADRS_TYPE_BYTE]
            if kind == slh.FORS_TREE:
                recorder.y_fors += adrs.get_tree_index() & 1
            elif kind == slh.TREE:
                recorder.y_xmss += adrs.get_tree_index() & 1
        original_height(adrs, height)

    def tweak(self: Any, adrs: Any, data: bytes) -> bytes:
        kind = adrs.data[_ADRS_TYPE_BYTE]
        name = _TWEAK_NAMES.get(kind, f"type{kind}")
        if kind == slh.FORS_TREE and len(data) == N:
            name = "forsLeaves"
        elif kind == slh.FORS_TREE:
            name = "forsPaths"
        recorder.tweaks[name] += 1
        return original_tweak(self, adrs, data)

    def init(self: Any, pk_seed: bytes) -> None:
        recorder.seeded_states += 1
        original_init(self, pk_seed)

    class _CountingHashlib:
        """hashlib with sha256 constructions counted; everything else passes through."""

        def __getattr__(self, name: str) -> Any:
            return getattr(original_hashlib, name)

        @staticmethod
        def sha256(*args: Any, **kwargs: Any) -> Any:
            recorder.sha256_constructions += 1
            return original_hashlib.sha256(*args, **kwargs)

    slh._Address.set_tree_height = set_tree_height  # type: ignore[method-assign]
    slh._chain = chain  # type: ignore[assignment]
    slh._Hashes.tweak = tweak  # type: ignore[method-assign]
    slh._Hashes.__init__ = init  # type: ignore[method-assign]
    slh.hashlib = _CountingHashlib()  # type: ignore[assignment]
    try:
        yield
    finally:
        slh._Address.set_tree_height = original_height  # type: ignore[method-assign]
        slh._chain = original_chain  # type: ignore[assignment]
        slh._Hashes.tweak = original_tweak  # type: ignore[method-assign]
        slh._Hashes.__init__ = original_init  # type: ignore[method-assign]
        slh.hashlib = original_hashlib


def count_by_execution(pk: bytes, message: bytes, sig: bytes, context: bytes = b"") -> ExecutionCount:
    """The counts of `profile`, read from a run of the oracle's own `slh.verify`."""
    _check(pk, message, sig, context)
    recorder = _Recorder()
    with _instrumented(recorder):
        valid = slh.verify(pk, message, sig, context)
    # Every SHA-256 construction outside the seeded tweak states belongs to H_msg.
    hmsg = recorder.sha256_constructions - recorder.seeded_states
    return ExecutionCount(
        x_layers=tuple(recorder.chain_steps[layer] for layer in range(D)),
        sha_calls={
            "hmsg": hmsg,
            "forsLeaves": recorder.tweaks["forsLeaves"],
            "forsPaths": recorder.tweaks["forsPaths"],
            "forsRoots": recorder.tweaks["forsRoots"],
            "wotsChains": sum(recorder.chain_steps.values()),
            "wotsPk": recorder.tweaks["wotsPk"],
            "xmssPaths": recorder.tweaks["xmssPaths"],
        },
        y_fors=recorder.y_fors,
        y_xmss=recorder.y_xmss,
        valid=valid,
    )


def oracle_sequence_hash(pk: bytes, message: bytes, sig: bytes) -> str:
    """Digest the ordered SHA input shapes of an account frame in the oracle's verify.

    Each entry is an ABI uint256 ending in input length (2 bytes), layer and type
    (1 byte each). The two unaddressed H_msg inputs have zero layer/type.
    """
    _check(pk, message, sig, b"")
    if len(message) != 32:
        raise ProfileInputError("MESSAGE_LENGTH", "the gas sample uses 32-byte messages")
    sequence = hashlib.sha256()

    class TracedHash:
        def __init__(self, data: bytes) -> None:
            self.data = data

        def copy(self) -> TracedHash:
            return TracedHash(self.data)

        def update(self, data: bytes) -> None:
            self.data += data

        def digest(self) -> bytes:
            size = len(self.data)
            address = b"\x00\x00" if size in (82, 68) else bytes((self.data[64], self.data[73]))
            sequence.update(bytes(28) + size.to_bytes(2, "big") + address)
            return hashlib.sha256(self.data).digest()

    with patch.object(slh, "hashlib", SimpleNamespace(sha256=TracedHash)):
        slh.verify(pk, message, sig)
    return "0x" + sequence.hexdigest()


def sha256_hex(data: bytes) -> str:
    """0x-prefixed SHA-256 of `data` (used to pin input files)."""
    return "0x" + hashlib.sha256(data).hexdigest()
