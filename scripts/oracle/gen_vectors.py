"""Generate the parity vectors under test/vectors/ and the sequences under test/sequences/, deterministically.

Usage::

    gen_vectors.py [--out DIR]   write the vector files and MANIFEST.json (default: test/vectors) and the
                                 sequence files in the sibling directory `sequences` of DIR
    gen_vectors.py --check       regenerate in memory and compare byte by byte with test/vectors and
                                 test/sequences

The pure-layer op ids are built here; the state-transition vectors (`machine.tx`) and the
`glaux.sequence/1` files come from `gen_machine`, generated under `CORPUS_PROFILE`
(`machine.Profile.SPEC`: new vectors replay against the current runtime, and the reader
recomputes it under the same profile). Machine and sequence vector contexts carry `"profile": "spec"`.

Every file records the seed of its op: the first 8 bytes of
`sha256("glaux.vectors/1 seed " + op id)`. Nothing else enters the output (no clock,
no ambient randomness, no iteration over unordered data), so two runs give the same
bytes. Expected results come from the oracle; every document is read back by the
strict reader before it is written, and every base vector that is meant to be
grammatical is checked to parse.

Vector ids are lowercase: `<file stem>/<case>` for a base vector and
`<base id>/mut/<field path>` for a vector that differs from its base in one input
field. For calldata the field path is `calldata/<grammar field>/<variant>`, the
grammar field being the path `encoding.layout` gives it (for example
`calldata/opening/hdr/bit5`); the variant replaces that field's bytes, `cut`
truncates the input inside the field and `end/extra` appends one byte. For pure
vectors it is `pre/<field>` (`pre/<field>/<inner field>` inside an object,
`pre/<field>/<index>` inside an array). The `machine.tx` vectors follow interface §5.2
(v2.10) instead: `<base id>/mut/<field path>[/<case>]` with a dot-separated JSON path
(see `gen_machine`).

Files hold at most 2,000,000 bytes: an op whose vectors do not fit is split into
`<stem>-1.json`, `<stem>-2.json`, ..., and a base always shares its file with its
mutations.

A vector whose input carries bytes of a PQ proof list (ReserveProofs, NewKeyProofs,
BirthPqProofs) has the segment `/pqproof/` in its id. The generation stops unless the
corpus holds every class of the required coverage of vector schema v3 (`require_coverage`,
the public checker: it recognises each class from the vector inputs and the accepted
values, never from ids) and stays within SIZE_BUDGET_KIB as `du -sk` counts it
(`require_budget`); a write reports the size of each group.

Return codes: 0 success (or no difference under --check), 1 differences found by
--check, 2 usage or generation error.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import itertools
import json
import random
import re
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eth_keys import keys as eth_keys

if __package__:
    from . import gen_machine
    from .fixed_sig_inputs import FIXED_SIG_INPUTS
    from .glaux_oracle import commitment, consts, digest, encoding, external, k1, machine, p256, vectors, webauthn
    from .glaux_oracle.encoding import (
        BirthCurveProof,
        BirthSegment,
        Call,
        Calls,
        CurveSig,
        PqCertificate,
        PqPair,
        PqSig,
        ReserveTail,
        UserOpSignature,
    )
    from .glaux_oracle.errors import GlauxError, OracleModelError, VectorFormatError, error_from_returndata
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gen_machine  # noqa: E402
    from fixed_sig_inputs import FIXED_SIG_INPUTS  # noqa: E402
    from glaux_oracle import (  # noqa: E402
        commitment,
        consts,
        digest,
        encoding,
        external,
        k1,
        machine,
        p256,
        vectors,
        webauthn,
    )
    from glaux_oracle.encoding import (  # noqa: E402
        BirthCurveProof,
        BirthSegment,
        Call,
        Calls,
        CurveSig,
        PqCertificate,
        PqPair,
        PqSig,
        ReserveTail,
        UserOpSignature,
    )
    from glaux_oracle.errors import (  # noqa: E402
        GlauxError,
        OracleModelError,
        VectorFormatError,
        error_from_returndata,
    )

TOOL = "gen_vectors"
DEFAULT_OUT = Path(__file__).resolve().parents[2] / "test" / "vectors"
#: The directories this generator owns; nothing else under the vector root is touched.
OWN_GROUPS = ("codec", "commit", "state", "digest", "sig", "machine")
#: The directory of the sequence files, next to the vector root.
SEQUENCE_DIR = "sequences"
#: The exact number of `codec.operation` vectors.
F19_CASES = 10_000
#: Packing budget of one file part; every written part is also checked against the hard limit.
PART_BUDGET = 1_900_000
SEED_DOMAIN = b"glaux.vectors/1 seed "
EXIT_OK, EXIT_DIFF, EXIT_ERROR = 0, 1, 2
#: The account semantics of the committed `machine.tx` vectors and sequences, passed explicitly to `gen_machine`.
CORPUS_PROFILE = machine.Profile.SPEC

Json = dict[str, Any]
#: A base vector followed by its one-field mutations; a group is never split across files.
Group = list[Json]

W = consts.WORD_LENGTH
MAX_UINT256 = (1 << 256) - 1
#: Width of the chain ids the vectors use. The spec types chainId as uint256, but the Foundry cheatcode
#: that sets the chain id reverts from 2^64 up, so a larger value cannot be replayed by the Solidity
#: parity tests; the vectors stay below 2^64, and their chain-id mutations wrap within that width.
CHAIN_ID_BITS = 64
MAX_CHAIN_ID = (1 << CHAIN_ID_BITS) - 1
CALL_VALUE_CASES = (
    ("zero", 0),
    ("one", 1),
    ("byte-max", 255),
    ("two-bytes", 256),
    ("top-bit", 1 << 255),
    ("max", MAX_UINT256),
)
CALL_VALUES = tuple(value for _, value in CALL_VALUE_CASES)
ORIGIN_FIELDS = b'"origin":"https://example.invalid"'
#: The id segment of every vector whose input carries bytes of a PQ proof list (schema v3 §2).
PQPROOF = "pqproof"
#: The size budget of the vector root in KiB as `du -sk` counts it: the measured v0.5.0 corpus (57,440 KiB),
#: plus a 124 KiB margin.
SIZE_BUDGET_KIB = 57_564
#: The allocation unit `du` counts a file in.
DU_BLOCK = 4096
PROOF_LEN = consts.PQ_PROOF_LEN
ZERO = consts.ZERO_WORD
#: The length of the shortest birth segment: n = 3, no PQ key, three secp256k1 slots.
MIN_BIRTH_SEGMENT = consts.HASH_OPENING_LEN_3 + 3 * (1 + consts.ADDRESS_LENGTH + 2 * consts.WORD_LENGTH)
#: The signature forms of `codec.operation` (no selector, `modePq` false).
SIGNATURE_FORMS = ("wrapperSignature", "userOpSignature")

hx = vectors.hex_uint
hb = vectors.hex_bytes


# ---------------------------------------------------------------------------
# Seeds, ids and small helpers.
# ---------------------------------------------------------------------------


def seed_of(op: str) -> int:
    """The recorded seed of an op id."""
    return int.from_bytes(hashlib.sha256(SEED_DOMAIN + op.encode()).digest()[:8], "big")


def stem_of(op: str) -> str:
    """The file stem of an op id (`codec.validUntil` → `codec-validUntil`)."""
    return op.replace(".", "-")


def id_prefix(op: str) -> str:
    """The lowercase id prefix of an op id (`codec.validUntil` → `codec-validuntil`)."""
    return stem_of(op).lower()


def snake(name: str) -> str:
    """camelCase → snake_case, for id field paths."""
    return "".join("_" + char.lower() if char.isupper() else char for char in name)


def vector(vid: str, op: str, calldata: bytes, pre: Json, ctx: Json, expected: Json) -> Json:
    """One vector in schema field order."""
    return {"id": vid, "op": op, "calldata": hb(calldata), "pre": pre, "ctx": ctx, "expected": expected}


def flip(raw: bytes, index: int = 0, bit: int = 0) -> bytes:
    """`raw` with one bit of one byte inverted."""
    return raw[:index] + bytes([raw[index] ^ (1 << bit)]) + raw[index + 1 :]


def word(value: int) -> bytes:
    """A 32-byte big-endian word."""
    return value.to_bytes(W, "big")


def joined(value: object) -> bytes:
    """The encoding of an element or operation, without the encoder's round-trip check."""
    return b"".join(raw for _, raw in encoding.layout(value))


# ---------------------------------------------------------------------------
# Random grammatical material.
# ---------------------------------------------------------------------------


class Material:
    """Random grammatical values drawn from one seeded generator."""

    def __init__(self, rng: random.Random) -> None:
        """Wrap the seeded generator."""
        self.rng = rng

    def word(self) -> bytes:
        """A random 32-byte word."""
        return self.rng.randbytes(W)

    def address(self) -> bytes:
        """A random address."""
        return self.rng.randbytes(consts.ADDRESS_LENGTH)

    def key(self, kind: int) -> bytes:
        """Random key material of a kind (the grammar does not look inside it)."""
        return self.rng.randbytes(consts.key_length(kind))

    def curve_sig(self, kind: int, ad_len: int | None = None, cf_len: int | None = None) -> CurveSig:
        """A grammatical curve signature; kind 2 carries WebAuthn fields."""
        if kind != consts.KIND_P256_WEBAUTHN:
            return CurveSig(kind, self.word(), self.word(), b"", b"")
        ad = self.rng.choice((37, 37, 37, 38, 69, 255)) if ad_len is None else ad_len
        cf = self.rng.choice((0, 1, 24, 34, 60)) if cf_len is None else cf_len
        fields = bytes(self.rng.choice(b'abcdefghijklmnopqrstuvwxyz":,') for _ in range(cf))
        return CurveSig(kind, self.word(), self.word(), self.rng.randbytes(ad), fields)

    def opening(self, n: int, i0: int, i1: int, kind0: int, kind1: int) -> encoding.CurveOpening:
        """A curve opening with random keys, opaque slot hashes and X."""
        opaque = [self.word() for _ in range(n - 2)]
        key0, key1 = self.key(kind0), self.key(kind1)
        return encoding.build_curve_opening(n, i0, i1, kind0, key0, kind1, key1, opaque, self.word())

    def calls(self, count: int, value: int | None = None, max_data: int = 40) -> Calls:
        """`count` calls with boundary values and short data."""
        rows = []
        for _ in range(count):
            amount = self.rng.choice(CALL_VALUES) if value is None else value
            rows.append(Call(self.address(), amount, 1_000_000, self.rng.randbytes(self.rng.randrange(max_data + 1))))
        return Calls(tuple(rows))

    def update_block(
        self,
        opening: encoding.CurveOpening,
        op: int,
        new_kind: int = 1,
        *,
        additions: int = 0,
        tail: ReserveTail | None = None,
    ) -> encoding.UpdateBlock:
        """A grammatical update block of `op` (INIT_RESERVE uses index 0).

        An INIT_RESERVE block carries `tail`, or a random reserve tail with at most `additions` proofs.
        """
        sig0, sig1 = self.curve_sig(opening.kind0), self.curve_sig(opening.kind1)
        index = 0 if op in (consts.OP_INIT_RESERVE, consts.OP_SET_MODULE) else self.rng.randrange(opening.n + 1)
        tail_kind, key, possession = 0, b"", None
        new_ids: tuple[bytes, ...] = ()
        old: encoding.PqOpening | None = None
        proofs: tuple[PqSig, ...] = ()
        if op in (consts.OP_REPLACE, consts.OP_ADD):
            tail_kind, key, possession = new_kind, self.key(new_kind), self.curve_sig(new_kind)
        elif op == consts.OP_INIT_RESERVE:
            reserve = self.small_reserve_tail(additions) if tail is None else tail
            new_ids, old, proofs = reserve.new_key_ids, reserve.old_opening, reserve.proofs
        return encoding.UpdateBlock(
            opening,
            sig0,
            sig1,
            op,
            index,
            self.word(),
            self.word(),
            self.word(),
            tail_kind,
            key,
            possession,
            new_ids,
            old,
            proofs,
            module=self.address() if op == consts.OP_SET_MODULE else consts.ZERO_ADDRESS,
            module_code_hash=self.word() if op == consts.OP_SET_MODULE else ZERO,
            init_policy_hash=self.word() if op == consts.OP_SET_MODULE else ZERO,
        )

    def key_ids(self, count: int, duplicate: bool = False) -> tuple[bytes, ...]:
        """A PQ vector with `count` non-zero fingerprints at random positions (the second equal to the first)."""
        positions = sorted(self.rng.sample(range(consts.PQ_SLOTS), count))
        ids = [consts.ZERO_WORD] * consts.PQ_SLOTS
        first = self.word()
        for order, position in enumerate(positions):
            ids[position] = first if order == 0 or (duplicate and order == 1) else self.word()
        return tuple(ids)

    def epoch(self, ids: Sequence[bytes]) -> int:
        """An epoch that obeys the epoch rule: 0 for the zero vector, else 1, 2, the maximum or random."""
        if all(value == consts.ZERO_WORD for value in ids):
            return 0
        return self.rng.choice((1, 1, 2, consts.MAX_PQ_EPOCH, self.rng.randrange(1, 1 << 32)))

    def hash_opening(self, n: int, count: int, duplicate: bool = False) -> encoding.HashOpening:
        """A grammatical hash opening with `count` fingerprints."""
        ids = self.key_ids(count, duplicate)
        slots = [self.word() for _ in range(n)]
        return encoding.build_hash_opening(n, slots, self.epoch(ids), ids, self.word())

    def pq_opening(self, count: int) -> encoding.PqOpening:
        """A grammatical PQ opening with `count` fingerprints."""
        ids = self.key_ids(count)
        return encoding.build_pq_opening(self.epoch(ids), ids)

    def pq_pair(self, a: int = 0, b: int = 1) -> PqPair:
        """A grammatical PQ pair with opaque random keys and signatures."""
        return PqPair(
            PqSig(a, self.word(), self.rng.randbytes(consts.SLH_SIG_LEN)),
            PqSig(b, self.word(), self.rng.randbytes(consts.SLH_SIG_LEN)),
        )

    def certificate(
        self, mode_pq: bool, n: int = 3, new_mask: int | None = None, count: int | None = None
    ) -> PqCertificate:
        """A grammatical certificate: HashOpening, or PqOpening when `mode_pq`, and one proof per new key.

        The new vector has fresh fingerprints exactly at `new_mask` (random, at most one, when None);
        its other entries are zero, kept in place or moved from another position of the opening.
        """
        count = self.rng.choice((2, 3, 4)) if count is None else count
        opening: encoding.HashOpening | encoding.PqOpening = (
            self.pq_opening(count) if mode_pq else self.hash_opening(n, count)
        )
        mask = self.rng.choice((0, 0, 1, 2, 4, 8)) if new_mask is None else new_mask
        return self.certificate_to(opening, self.new_vector(opening.key_ids, mask))

    def certificate_to(
        self, opening: encoding.HashOpening | encoding.PqOpening, new_ids: Sequence[bytes]
    ) -> PqCertificate:
        """The certificate from `opening` to `new_ids`, with a random pair and one proof per new key."""
        a, b = sorted(self.rng.sample(range(consts.PQ_SLOTS), 2))
        mask = encoding.new_key_mask(opening.key_ids, new_ids)
        return PqCertificate(opening, tuple(new_ids), self.pq_pair(a, b), mask, self.proofs(mask))

    def new_vector(self, old_ids: Sequence[bytes], mask: int) -> tuple[bytes, ...]:
        """Fresh words at `mask`; elsewhere zero, the old entry in place, or an old entry moved there."""
        kept = [value for value in old_ids if value != ZERO]
        ids = []
        for position in range(consts.PQ_SLOTS):
            if mask >> position & 1:
                ids.append(self.word())
                continue
            options = [ZERO, *kept]
            if old_ids[position] != ZERO:
                options.append(old_ids[position])
            ids.append(self.rng.choice(options))
        return tuple(ids)

    def proof(self, position: int) -> PqSig:
        """A grammatical proof at `position`, with opaque random pk and signature bytes."""
        return PqSig(position, self.word(), self.rng.randbytes(consts.SLH_SIG_LEN))

    def proofs(self, mask: int) -> tuple[PqSig, ...]:
        """One proof per set bit of `mask`, in increasing position order."""
        return tuple(self.proof(position) for position in encoding.mask_positions(mask))

    def vector_with(self, mask: int) -> tuple[bytes, ...]:
        """A PQ vector that is non-zero exactly at the positions of `mask`."""
        return tuple(self.word() if mask >> position & 1 else ZERO for position in range(consts.PQ_SLOTS))

    def tail_of(self, old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> ReserveTail:
        """The reserve tail from V = `old_ids` to W = `new_ids`, its epoch obeying the epoch rule."""
        old = encoding.build_pq_opening(self.epoch(old_ids), old_ids)
        mask = encoding.reserve_mask(old_ids, new_ids)
        return ReserveTail(old, tuple(new_ids), mask, self.proofs(mask))

    def reserve_tail(self, v_mask: int, w_mask: int) -> ReserveTail:
        """A reserve tail with V non-zero at `v_mask` and W non-zero at `w_mask` (W keeps V where both are)."""
        old_ids, fresh = self.vector_with(v_mask), self.vector_with(w_mask)
        new_ids = tuple(old_ids[j] if (v_mask & w_mask) >> j & 1 else fresh[j] for j in range(consts.PQ_SLOTS))
        return self.tail_of(old_ids, new_ids)

    def small_reserve_tail(self, additions: int) -> ReserveTail:
        """A random reserve tail with at most `additions` (0 or 1) new positions."""
        v_mask = self.rng.randrange(1 << consts.PQ_SLOTS)
        free = [j for j in range(consts.PQ_SLOTS) if not v_mask >> j & 1]
        extra = 1 << self.rng.choice(free) if additions and free and self.rng.random() < 0.5 else 0
        return self.reserve_tail(v_mask, (v_mask & self.rng.randrange(1 << consts.PQ_SLOTS)) | extra)

    def birth_curve_proof(self, kind: int, ad_len: int | None = None, cf_len: int | None = None) -> BirthCurveProof:
        """One birth curve proof of `kind` with random key bytes (the grammar does not look inside a key)."""
        key = self.key(kind)
        return BirthCurveProof(kind, key, commitment.slot_hash(kind, key), self.curve_sig(kind, ad_len, cf_len))

    def kinds(self, n: int) -> tuple[int, ...]:
        """`n` random kinds."""
        return tuple(self.rng.choice(consts.KINDS) for _ in range(n))

    def birth_segment(
        self,
        kinds: Sequence[int],
        pq_mask: int = 0,
        *,
        key_ids: Sequence[bytes] | None = None,
        epoch: int | None = None,
        salt: bytes = ZERO,
    ) -> BirthSegment:
        """A grammatical birth segment: one curve proof per kind, the PQ vector of `pq_mask` and its proofs.

        WebAuthn proofs use the shortest authenticator data and short client data fields.
        """
        curve = tuple(self.birth_curve_proof(kind, consts.MIN_AD_LEN, 24) for kind in kinds)
        ids = self.vector_with(pq_mask) if key_ids is None else tuple(key_ids)
        pq_epoch = self.epoch(ids) if epoch is None else epoch
        opening = encoding.build_hash_opening(len(kinds), [proof.slot_hash for proof in curve], pq_epoch, ids, salt)
        mask = encoding.nonzero_mask(ids)
        return BirthSegment(opening, curve, mask, self.proofs(mask))


def valid_pairs() -> list[tuple[int, int, int]]:
    """Every (n, i0, i1) with i0 < i1 < n."""
    return [(n, i0, i1) for n in (3, 4) for i0 in range(n) for i1 in range(i0 + 1, n)]


def kind_pairs() -> list[tuple[int, int]]:
    """Every ordered pair of kinds."""
    return [(a, b) for a in consts.KINDS for b in consts.KINDS]


# ---------------------------------------------------------------------------
# One-field mutations of an encoding.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Mutation:
    """One mutation of an input: replace `data[start:end]` with `replacement`, or cut at `start` (None)."""

    path: str
    start: int
    end: int
    replacement: bytes | None

    def apply(self, data: bytes) -> bytes:
        """The mutated input."""
        if self.replacement is None:
            return data[: self.start]
        return data[: self.start] + self.replacement + data[self.end :]


_SELECTOR_ORDER = tuple(consts.SELECTORS_BY_NAME)
#: The index field of a proof of a PQ proof list (`proof<position>/index`).
_PROOF_INDEX = re.compile(r"(?:^|/)proof[0-3]/index$")
#: The index values a proof index is mutated to: every position, the first value above 3 and the maximum.
INDEX_FAULTS = (*range(consts.PQ_SLOTS), consts.PQ_SLOTS, 255)


def _variants(leaf: str, path: str, raw: bytes, op: int | None) -> Iterator[tuple[str, bytes]]:
    """Replacement bytes for one field, chosen to hit its grammar rule (or to show that it is opaque)."""
    value = int.from_bytes(raw, "big") if raw else 0
    if leaf == "selector":
        for name in _SELECTOR_ORDER:
            yield "to_" + name.lower(), consts.SELECTORS_BY_NAME[name]
    elif leaf == "hdr":
        for bit in (5, 6, 7):
            yield f"bit{bit}", bytes([value | 1 << bit])
        i0, i1 = value & 3, (value >> 2) & 3
        yield "equal", bytes([(value & ~0x0C) | i0 << 2])
        yield "reversed", bytes([(value & ~0x0F) | i1 | i0 << 2])
        yield "toggle_n", bytes([value ^ 0x10])
    elif leaf in ("kind", "new_kind"):
        for name, new in (("zero", 0), ("five", 5), ("high_nibble", value | 0x10), ("max", 255)):
            yield name, bytes([new])
        yield "other_kind", bytes([value % 4 + 1])
    elif leaf == "ad_len":
        yield from (("below_min", b"\x24"), ("zero", b"\x00"), ("plus1", bytes([min(value + 1, 255)])))
    elif leaf == "cf_len":
        yield "above_max", (consts.MAX_CF_LEN + 1).to_bytes(2, "big")
        yield "max", b"\xff\xff"
        yield "plus1", (value + 1).to_bytes(2, "big")
    elif leaf in ("count", "k"):
        yield "zero", b"\x00"
        yield "plus1", bytes([min(value + 1, 255)])
        if value:
            yield "minus1", bytes([value - 1])
        yield "five", b"\x05"
        yield "max", b"\xff"
    elif leaf == "vlen":
        yield from (("above_max", b"\x21"), ("max", b"\xff"), ("plus1", bytes([value + 1])))
        if value:
            yield "zero", b"\x00"
    elif leaf == "value" and raw:
        yield "leading_zero", b"\x00" + raw[1:]
    elif leaf == "min_call_gas":
        yield "zero", bytes(4)
    elif leaf == "dlen":
        yield from (("plus1", (value + 1).to_bytes(3, "big")), ("max", b"\xff\xff\xff"))
    elif leaf == "op":
        for new in (0, 6, 255, *consts.OPS):
            yield f"op{new}", bytes([new])
    elif leaf == "index" and _PROOF_INDEX.search(path) is not None:
        for new in INDEX_FAULTS:
            yield f"index{new}", bytes([new])
    elif leaf == "index":
        if path.endswith(("a/index", "b/index")):
            yield from (("four", b"\x04"), ("max", b"\xff"), ("other_slot", bytes([(value + 1) % 4])))
        elif op == consts.OP_INIT_RESERVE:
            yield "nonzero", b"\x01"
        else:
            yield "max", b"\xff"
    elif leaf == "n":
        for name, new in (("zero", 0), ("two", 2), ("five", 5), ("max", 255), ("swap", 7 - value)):
            yield name, bytes([new])
    elif leaf == "pq_epoch":
        yield from (("zero", bytes(4)), ("one", (1).to_bytes(4, "big")), ("max", b"\xff" * 4))
    elif leaf == "birth_len":
        for delta in (-1, 1, -32, 32, -64, 64):
            if 0 <= value + delta <= 0xFFFF:
                yield ("minus" if delta < 0 else "plus") + str(abs(delta)), (value + delta).to_bytes(2, "big")
        for new in (0, consts.HASH_OPENING_LEN_3, consts.HASH_OPENING_LEN_4, 0xFFFF):
            yield f"len{new}", new.to_bytes(2, "big")
    elif leaf.startswith(("key_id", "new_key_id")):
        yield "zero", bytes(len(raw))
        yield "flip", flip(raw)
    elif raw:
        yield "flip", flip(raw)


def mutation_sites(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
    """Every one-field mutation of an encoding that starts at `offset` in an input of `total` bytes.

    Replacements equal to the original bytes are skipped; `end/extra` appends one
    byte to the whole input.
    """
    found: list[Mutation] = []
    position = offset
    op: int | None = None
    for path, raw in segments:
        leaf = path.rsplit("/", 1)[-1]
        if leaf == "op":
            op = raw[0]
        for variant, replacement in _variants(leaf, path, raw, op):
            if replacement != raw:
                found.append(Mutation(f"{path}/{variant}", position, position + len(raw), replacement))
        if raw:
            found.append(Mutation(f"{path}/cut", position + len(raw) // 2, position + len(raw) // 2, None))
        position += len(raw)
    found.append(Mutation("end/extra", total, total, b"\x00"))
    return found


def pick(rng: random.Random, items: list[Mutation], count: int | None) -> list[Mutation]:
    """A deterministic subset of `count` mutations in layout order (all of them when `count` is None)."""
    if count is None or len(items) <= count:
        return items
    return [items[index] for index in sorted(rng.sample(range(len(items)), count))]


# ---------------------------------------------------------------------------
# codec element vectors.
# ---------------------------------------------------------------------------


def layout_of(value: object) -> tuple[tuple[str, bytes], ...]:
    """The named fields of an element value; a proof list and a list of birth curve proofs are tuples."""
    if type(value) is tuple:
        if all(type(item) is PqSig for item in value):
            return encoding.layout_pq_proofs(value)
        return encoding.layout_birth_curve_proofs(value)
    return encoding.layout(value)


def encoded(value: object) -> bytes:
    """The bytes of an element value, without the encoder's round-trip check."""
    return b"".join(raw for _, raw in layout_of(value))


def proof_count(value: object) -> int:
    """How many proofs of a PQ proof list (ReserveProofs, NewKeyProofs, BirthPqProofs) a value encodes."""
    if type(value) is tuple:
        if value and all(type(item) is PqSig for item in value):
            return len(value)
        return sum(proof_count(item) for item in value)
    if type(value) is encoding.UpdateBlock:
        return len(value.reserve_proofs)
    if type(value) is ReserveTail:
        return len(value.proofs)
    if type(value) is BirthSegment:
        return len(value.pq_proofs)
    if type(value) is PqCertificate:
        return len(value.proofs)
    if type(value) in (encoding.EntryPrefix, UserOpSignature):
        return 0 if value.birth is None else proof_count(value.birth)  # type: ignore[union-attr]
    if type(value) is encoding.Initialize:
        return proof_count(value.segment)
    if type(value) is encoding.Config:
        return proof_count(value.block)
    if type(value) is encoding.UpdateAndSpend:
        return proof_count(value.blocks)
    if type(value) in (encoding.PqCert, encoding.Migra):
        return proof_count(value.certificates)  # type: ignore[union-attr]
    return 0


def with_pqproof(case: str, value: object) -> str:
    """The case label of a vector, under the `pqproof/` segment when its input carries proof bytes."""
    return f"{PQPROOF}/{case}" if proof_count(value) else case


def field_starts(segments: Sequence[tuple[str, bytes]]) -> list[int]:
    """The offset where each field of an encoding starts, then its length."""
    starts, position = [], 0
    for _, raw in segments:
        starts.append(position)
        position += len(raw)
    return [*starts, position]


def around(points: Iterable[int], deltas: Sequence[int] = (-1, 1)) -> set[int]:
    """Every point moved by each delta."""
    return {point + delta for point in points for delta in deltas}


def boundary_cuts(segments: Sequence[tuple[str, bytes]], offset: int, lengths: Iterable[int]) -> list[Mutation]:
    """Truncations of an encoding to each of `lengths` strictly inside it, named after the field cut."""
    total = sum(len(raw) for _, raw in segments)
    cuts = []
    for length in sorted(set(lengths)):
        if not 0 <= length < total:
            continue
        start = 0
        for path, raw in segments:
            if start <= length < start + len(raw):
                cuts.append(Mutation(f"{path}/cut{length - start}", offset + length, offset + length, None))
                break
            start += len(raw)
    return cuts


Sites = Callable[[Sequence[tuple[str, bytes]], int, int], list[Mutation]]


def matching(*fragments: str) -> Sites:
    """The mutation sites whose path contains one of `fragments`."""

    def choose(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
        return [site for site in mutation_sites(segments, offset, total) if any(f in site.path for f in fragments)]

    return choose


def every_length(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
    """A truncation at every length of the encoding."""
    return boundary_cuts(segments, offset, range(total))


def codec_expected(op: str, data: bytes, offset: int, kind: int | bool | None) -> Json:
    """The parser's verdict on an element input (`kind` is the op's extra parameter, when it has one)."""
    parser = getattr(encoding, "parse_" + vectors.CODEC_ELEMENTS[op])
    extra = () if kind is None else (kind,)
    try:
        value, end = parser(data, offset, *extra)
    except GlauxError:
        return {"status": "error", "error": "BadEncoding", "end": None, "value": None}
    return {"status": "ok", "error": None, "end": hx(end), "value": vectors.element_json(value)}


class CodecBuilder:
    """The vector groups of one element op."""

    def __init__(self, op: str) -> None:
        """Start empty, with the op's seeded generator."""
        self.op = op
        self.rng = random.Random(seed_of(op))
        self.material = Material(self.rng)
        self.groups: list[Group] = []
        self.prefix = id_prefix(op)

    def pre(self, offset: int, kind: int | bool | None) -> Json:
        """The `pre` object: the offset and the op's extra parameter (kind, mask, n or modePq)."""
        name = vectors.CODEC_PARAMETERS.get(self.op)
        if name is None or kind is None:
            return {"offset": hx(offset)}
        return {"offset": hx(offset), name: kind if isinstance(kind, bool) else hx(kind)}

    def one(self, vid: str, data: bytes, offset: int, kind: int | bool | None) -> Json:
        """One vector on raw input bytes."""
        return vector(vid, self.op, data, self.pre(offset, kind), {}, codec_expected(self.op, data, offset, kind))

    def raw(self, case: str, data: bytes, offset: int = 0, kind: int | bool | None = None) -> Group:
        """Add a group of one vector on raw input bytes."""
        group = [self.one(f"{self.prefix}/{case}", data, offset, kind)]
        self.groups.append(group)
        return group

    def value(
        self,
        case: str,
        value: object,
        *,
        kind: int | bool | None = None,
        offset: int = 0,
        suffix: bytes = b"",
        mutate: int | None = 0,
    ) -> Group:
        """Add the encoding of a grammatical `value` at `offset`, then `mutate` mutations of it (None: all).

        `kind` is the op's extra `pre` parameter; a value that carries proof bytes gets the `pqproof/` segment.
        """
        segments = layout_of(value)
        prefix = self.rng.randbytes(offset)
        data = prefix + b"".join(raw for _, raw in segments) + suffix
        group = self.raw(with_pqproof(case, value), data, offset, kind)
        if group[0]["expected"]["status"] != "ok":
            raise RuntimeError(f"{group[0]['id']}: a base meant to be grammatical does not parse")
        base = group[0]["id"]
        for site in pick(self.rng, mutation_sites(segments, offset, len(data)), mutate):
            group.append(self.one(f"{base}/mut/calldata/{site.path}", site.apply(data), offset, kind))
        return group

    def value_with(
        self,
        case: str,
        value: object,
        sites: Sites,
        *,
        kind: int | bool | None = None,
        offset: int = 0,
        suffix: bytes = b"",
    ) -> Group:
        """Add the encoding of `value` and the mutations `sites` picks from its layout."""
        group = self.value(case, value, kind=kind, offset=offset, suffix=suffix)
        data = bytes.fromhex(group[0]["calldata"][2:])
        base = group[0]["id"]
        for site in sites(layout_of(value), offset, len(data)):
            group.append(self.one(f"{base}/mut/calldata/{site.path}", site.apply(data), offset, kind))
        return group

    def changed(self, group: Group, path: str, data: bytes, kind: int | bool | None, offset: int = 0) -> None:
        """Append to `group` a vector of its base with the input `data`, named `<base>/mut/<path>`."""
        group.append(self.one(f"{group[0]['id']}/mut/{path}", data, offset, kind))


def gen_valid_until() -> list[Group]:
    """codec.validUntil: boundaries, offsets and every mutation."""
    builder = CodecBuilder("codec.validUntil")
    for case, value in (("zero", 0), ("one", 1), ("max", (1 << 40) - 1), ("two-pow-32", 1 << 32)):
        builder.value(case, encoding.ValidUntil(value), mutate=None)
    for index in range(4):
        value = encoding.ValidUntil(builder.rng.randrange(1 << 40))
        builder.value(f"random-{index}", value, offset=index * 3 + 1, suffix=b"\x01" * index)
    builder.raw("empty", b"")
    builder.raw("four-bytes", b"\x00" * 4)
    builder.raw("past-end", b"\x00" * 5, offset=1)
    return builder.groups


def gen_hdr() -> list[Group]:
    """codec.hdr: every byte value, then every valid header at an offset."""
    builder = CodecBuilder("codec.hdr")
    for value in range(256):
        builder.raw(f"byte-{value:02x}", bytes([value]))
    for n, i0, i1 in valid_pairs():
        builder.value(f"n{n}-{i0}-{i1}/offset", encoding.Hdr(n, i0, i1), offset=2, suffix=b"\xff")
    builder.raw("empty", b"")
    return builder.groups


def gen_curve_opening() -> list[Group]:
    """codec.curveOpening: every pair and kind pair, equal keys, an offset, mutations."""
    builder = CodecBuilder("codec.curveOpening")
    material = builder.material
    for n, i0, i1 in valid_pairs():
        for kind0, kind1 in kind_pairs():
            builder.value(f"n{n}-{i0}-{i1}/k{kind0}{kind1}", material.opening(n, i0, i1, kind0, kind1), mutate=2)
    for kind0, kind1 in ((1, 1), (1, 2), (3, 3), (3, 4)):
        key = material.key(kind0)
        opening = encoding.build_curve_opening(3, 0, 2, kind0, key, kind1, key, [material.word()], material.word())
        builder.value(f"equal-keys/k{kind0}{kind1}", opening)
    builder.value("offset", material.opening(4, 1, 3, 2, 3), offset=7, suffix=b"\x00\x01", mutate=None)
    builder.raw("empty", b"")
    return builder.groups


def gen_curve_sig() -> list[Group]:
    """codec.curveSig: every kind, WebAuthn length boundaries, `pre.kind` mutations."""
    builder = CodecBuilder("codec.curveSig")
    material = builder.material
    for kind in consts.KINDS:
        builder.value(f"kind{kind}", material.curve_sig(kind), kind=kind, mutate=None)
    for ad_len in (37, 38, 254, 255):
        builder.value(f"webauthn/ad{ad_len}", material.curve_sig(2, ad_len=ad_len), kind=2, mutate=3)
    for cf_len in (0, 1, consts.MAX_CF_LEN - 1, consts.MAX_CF_LEN):
        builder.value(f"webauthn/cf{cf_len}", material.curve_sig(2, cf_len=cf_len), kind=2, mutate=2)
    data = joined(material.curve_sig(1))
    group = builder.raw("kind1/read-as-other-kinds", data, kind=1)
    for kind in (2, 3, 4):
        group.append(builder.one(f"{group[0]['id']}/mut/pre/kind/kind{kind}", data, 0, kind))
    builder.value("kind2/offset", material.curve_sig(2), kind=2, offset=5, suffix=b"\x07")
    builder.raw("kind3/short", bytes(63), kind=3)
    past_end = bytes([37]) + bytes(37) + consts.MAX_CF_LEN.to_bytes(2, "big") + bytes(consts.MAX_CF_LEN - 1 + 64)
    builder.raw("webauthn/cf-past-end", past_end, kind=2)
    return builder.groups


def gen_calls() -> list[Group]:
    """codec.calls: counts 0, 1, 2, 255; value and data boundaries; mutations."""
    builder = CodecBuilder("codec.calls")
    material = builder.material
    builder.value("zero", Calls(()), mutate=None)
    for label, value in CALL_VALUE_CASES:
        builder.value(f"one/value-{label}", material.calls(1, value), mutate=None)
    for budget in (1, 63, 64, 65536, 2**32 - 1):
        builder.value(f"one/gas-{budget}", Calls((Call(material.address(), 0, budget, b""),)), mutate=None)
    builder.value("two", material.calls(2), mutate=6)
    builder.value("max-count", material.calls(consts.MAX_CALLS, max_data=2), mutate=6)
    builder.value(
        "one/data-1000", Calls((Call(material.address(), 1, 1_000_000, material.rng.randbytes(1000)),)), mutate=4
    )
    builder.value("offset", material.calls(3), offset=9, suffix=b"\x00", mutate=4)
    builder.raw("empty", b"")
    return builder.groups


def gen_update_block() -> list[Group]:
    """codec.updateBlock: every op and candidate kind on varied openings, the op 4 tail, mutations."""
    builder = CodecBuilder("codec.updateBlock")
    material = builder.material
    pairs, kinds = valid_pairs(), kind_pairs()
    case = 0
    for op in consts.OPS:
        tail_kinds = consts.KINDS if op in (consts.OP_REPLACE, consts.OP_ADD) else (0,)
        for new_kind in tail_kinds:
            for repeat in range(3):
                n, i0, i1 = pairs[case % len(pairs)]
                kind0, kind1 = kinds[(case * 5) % len(kinds)]
                opening = material.opening(n, i0, i1, kind0, kind1)
                block = material.update_block(opening, op, new_kind or 1, additions=repeat % 2)
                builder.value(f"op{op}/new-kind{new_kind}/{repeat}", block, mutate=5)
                case += 1
    block = material.update_block(material.opening(4, 0, 3, 2, 2), consts.OP_ADD, 2)
    builder.value("op2/every-mutation", block, mutate=None)
    # Every mutation of an op 4 block whose W keeps V (no proof), then every proof field of a block
    # whose W adds position 1 to V (one reserve proof).
    tail = material.reserve_tail(0b0101, 0b0101)
    block = material.update_block(material.opening(3, 0, 1, 3, 4), consts.OP_INIT_RESERVE, tail=tail)
    builder.value("op4/every-mutation", block, offset=3, suffix=b"\x00", mutate=None)
    tail = material.reserve_tail(0b0101, 0b0111)
    block = material.update_block(material.opening(3, 0, 2, 4, 1), consts.OP_INIT_RESERVE, tail=tail)
    builder.value_with("op4/proof-fields", block, matching("reserve_proofs/"))
    for v_mask, w_mask in ((0, 0), (0, 0b1111), (0b1111, 0b1111), (0b0011, 0b1100)):
        tail = material.reserve_tail(v_mask, w_mask)
        block = material.update_block(material.opening(3, 1, 2, 1, 3), consts.OP_INIT_RESERVE, tail=tail)
        builder.value(f"op4/v{v_mask:x}-w{w_mask:x}", block, mutate=2)
    return builder.groups


def gen_hash_opening() -> list[Group]:
    """codec.hashOpening: n 3 and 4, 0-4 fingerprints, duplicates, epoch boundaries, mutations."""
    builder = CodecBuilder("codec.hashOpening")
    material = builder.material
    for n in (3, 4):
        for count in range(5):
            for repeat in range(2):
                builder.value(f"n{n}/fingerprints{count}/{repeat}", material.hash_opening(n, count), mutate=4)
        builder.value(f"n{n}/duplicate", material.hash_opening(n, 3, duplicate=True), mutate=2)
        slots = [material.word() for _ in range(n)]
        opening = encoding.build_hash_opening(n, slots, consts.MAX_PQ_EPOCH, material.key_ids(2), material.word())
        builder.value(f"n{n}/epoch-max", opening)
    builder.value("n3/one-fingerprint/every-mutation", material.hash_opening(3, 1), mutate=None)
    builder.value("n4/offset", material.hash_opening(4, 4), offset=4, suffix=b"\x00")
    return builder.groups


def gen_pq_opening() -> list[Group]:
    """codec.pqOpening: every fingerprint shape, epoch boundaries, mutations."""
    builder = CodecBuilder("codec.pqOpening")
    material = builder.material
    for mask in range(16):
        ids = tuple(material.word() if mask >> j & 1 else consts.ZERO_WORD for j in range(4))
        builder.value(f"mask{mask:x}", encoding.build_pq_opening(material.epoch(ids), ids), mutate=3)
    builder.value("epoch-max", encoding.build_pq_opening(consts.MAX_PQ_EPOCH, material.key_ids(3)))
    builder.value("one-fingerprint/every-mutation", material.pq_opening(1), mutate=None)
    builder.value("offset", material.pq_opening(2), offset=6, suffix=b"\x00")
    builder.raw("short", bytes(consts.PQ_OPENING_LEN - 1))
    return builder.groups


def gen_pq_sig() -> list[Group]:
    """codec.pqSig: every index, index and length mutations."""
    builder = CodecBuilder("codec.pqSig")
    material = builder.material
    for index in range(4):
        leg = PqSig(index, material.word(), material.rng.randbytes(consts.SLH_SIG_LEN))
        builder.value(f"index{index}", leg, mutate=2)
    leg = PqSig(0, material.word(), material.rng.randbytes(consts.SLH_SIG_LEN))
    builder.value("every-mutation", leg, mutate=None)
    data = joined(leg)
    builder.raw("one-byte-more", data + b"\x00")
    builder.raw("one-byte-less", data[:-1])
    builder.value("offset", leg, offset=3, suffix=b"\x00")
    return builder.groups


def gen_pq_pair() -> list[Group]:
    """codec.pqPair: ordered, equal and reversed indices (authority is not grammar), mutations."""
    builder = CodecBuilder("codec.pqPair")
    material = builder.material
    for a, b in ((0, 1), (2, 3), (1, 1), (3, 0)):
        builder.value(f"indices{a}{b}", material.pq_pair(a, b), mutate=2)
    builder.value("every-mutation", material.pq_pair(0, 2), mutate=None)
    return builder.groups


# ---------------------------------------------------------------------------
# codec element vectors of schema v3: proof lists, births, the Entry prefix, certificates, the split.
# ---------------------------------------------------------------------------


def gen_reserve_tail() -> list[Group]:
    """codec.reserveTail: the 16 x 16 zero patterns of V and W, equality cases, the epoch rule, truncations."""
    builder = CodecBuilder("codec.reserveTail")
    m = builder.material
    for v_mask in range(1 << consts.PQ_SLOTS):
        for w_mask in range(1 << consts.PQ_SLOTS):
            builder.value(f"v{v_mask:x}-w{w_mask:x}", m.reserve_tail(v_mask, w_mask))
    a, b, c = m.word(), m.word(), m.word()
    for case, old_ids, new_ids in (
        ("w-keeps-v", (a, b, ZERO, ZERO), (a, b, c, ZERO)),
        ("w-moves-v", (a, ZERO, ZERO, ZERO), (ZERO, a, ZERO, ZERO)),
        ("w-duplicate", (a, ZERO, ZERO, ZERO), (a, c, c, ZERO)),
        ("v-duplicate", (a, a, ZERO, ZERO), (a, a, ZERO, ZERO)),
    ):
        builder.value(case, m.tail_of(old_ids, new_ids))
    builder.value_with("epoch-rule/nonzero-v", m.reserve_tail(0b0101, 0b0101), matching("old_opening/pq_epoch/"))
    builder.value_with("epoch-rule/zero-v", m.reserve_tail(0, 0), matching("old_opening/pq_epoch/"))
    builder.value_with("head/every-length", m.reserve_tail(0b1001, 0b1001), every_length)
    builder.value_with("proof-index", m.reserve_tail(0b0001, 0b0101), matching("/index/index"))
    builder.value("sampled", m.reserve_tail(0b0110, 0b0110), mutate=8)
    builder.value("offset", m.reserve_tail(0b0011, 0b0111), offset=5, suffix=b"\x00", mutate=2)
    builder.raw("empty", b"")
    return builder.groups


def gen_pq_proofs() -> list[Group]:
    """codec.pqProofs: every mask with every index change, truncations at the field boundaries, offsets."""
    builder = CodecBuilder("codec.pqProofs")
    m = builder.material
    for mask in range(1 << consts.PQ_SLOTS):
        builder.value_with(f"mask{mask:x}", m.proofs(mask), matching("/index/index"), kind=mask)

    def boundaries(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
        lengths = {0} | around(field_starts(segments), (-1, 0, 1))
        return [*boundary_cuts(segments, offset, lengths), Mutation("end/extra", total, total, b"\x00")]

    builder.value_with("mask3/boundaries", m.proofs(0b0011), boundaries, kind=0b0011)
    for offset, mask in ((1, 0), (1, 1), (37, 0), (37, 0b0100)):
        builder.value(f"mask{mask:x}/offset{offset}", m.proofs(mask), kind=mask, offset=offset, suffix=b"\x00")
    for mask in (1 << consts.PQ_SLOTS, 255):
        builder.raw(f"mask{mask:x}/above-range", b"", kind=mask)
    return builder.groups


def gen_birth_curve_proofs() -> list[Group]:
    """codec.birthCurveProofs: every kind combination for n 3 and 4, WebAuthn extremes, bad bytes, truncations."""
    builder = CodecBuilder("codec.birthCurveProofs")
    m = builder.material
    for n in (3, 4):
        for kinds in itertools.product(consts.KINDS, repeat=n):
            label = "".join(str(kind) for kind in kinds)
            proofs = tuple(m.birth_curve_proof(kind, consts.MIN_AD_LEN, 24) for kind in kinds)
            builder.value(f"n{n}/k{label}", proofs, kind=n)
    for ad_len, cf_len in ((consts.MIN_AD_LEN, 0), (consts.MAX_AD_LEN, 1), (consts.MIN_AD_LEN, consts.MAX_CF_LEN)):
        proofs = (m.birth_curve_proof(2, ad_len, cf_len), m.birth_curve_proof(3), m.birth_curve_proof(1))
        builder.value(f"n3/webauthn-ad{ad_len}-cf{cf_len}", proofs, kind=3)
    proofs = (m.birth_curve_proof(1), m.birth_curve_proof(3), m.birth_curve_proof(4))
    builder.value("n3/k134/every-mutation", proofs, kind=3, mutate=None)
    proofs = (m.birth_curve_proof(2, 40, 30), m.birth_curve_proof(3), m.birth_curve_proof(3))
    builder.value("n3/k233/every-mutation", proofs, kind=3, mutate=None)
    minimum = (m.birth_curve_proof(3), m.birth_curve_proof(3), m.birth_curve_proof(3))
    builder.value_with("n3/k333/every-length", minimum, every_length, kind=3)
    for n in (0, 2, 5):
        builder.raw(f"n{n}/bad-count", encoded(minimum), kind=n)
    proofs = (m.birth_curve_proof(4), m.birth_curve_proof(3), m.birth_curve_proof(2), m.birth_curve_proof(1))
    builder.value("n4/offset", proofs, kind=4, offset=9, suffix=b"\x01", mutate=4)
    return builder.groups


def gen_birth_segment() -> list[Group]:
    """codec.birthSegment: n 3 and 4, every pqMask, the epoch rule, bad n, accepted variants, truncations."""
    builder = CodecBuilder("codec.birthSegment")
    m = builder.material
    combos = list(itertools.product(consts.KINDS, repeat=4))
    for mask in range(1 << consts.PQ_SLOTS):
        builder.value(f"n3/mask{mask:x}", m.birth_segment(combos[mask * 17 % len(combos)][:3], mask))
    for mask in (0, 0b0001, 0b1010, 0b1111):
        builder.value(f"n4/mask{mask:x}", m.birth_segment(combos[mask * 29 % len(combos)], mask))
    builder.value_with("epoch-rule/nonzero", m.birth_segment((1, 3, 4), 0b0001), matching("opening/pq_epoch/"))
    builder.value_with("epoch-rule/zero", m.birth_segment((3, 4, 1), 0), matching("opening/pq_epoch/"))
    minimum = m.birth_segment((3, 4, 3), 0)
    if len(encoded(minimum)) != MIN_BIRTH_SEGMENT:
        raise RuntimeError("codec.birthSegment: the minimum segment is not 516 bytes")

    def minimum_sites(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
        bad_n = [Mutation(f"opening/n/n{n}", offset, offset + 1, bytes([n])) for n in (0, 1, 2, 5, 255)]
        return [*bad_n, *every_length(segments, offset, total)]

    builder.value_with("n3/minimum", minimum, minimum_sites)
    builder.value("epoch-two", m.birth_segment((1, 2, 3), 0b0100, epoch=2))
    builder.value("epoch-max", m.birth_segment((4, 3, 2, 1), 0b1000, epoch=consts.MAX_PQ_EPOCH))
    builder.value("salt-nonzero", m.birth_segment((3, 3, 4), 0, salt=m.word()))
    same = m.word()
    builder.value("duplicate-key-ids", m.birth_segment((1, 1, 3), key_ids=(same, ZERO, same, ZERO)))

    def boundaries(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
        return boundary_cuts(segments, offset, around(field_starts(segments)))

    builder.value_with("n3/mask-f/boundaries", m.birth_segment((2, 1, 3), 0b1111), boundaries)
    builder.value("n4/offset", m.birth_segment((3, 1, 4, 2), 0b0010), offset=6, suffix=b"\x00\x01", mutate=3)
    for mask in (0b1001, 0b1101, 0b1111):
        proofs = m.proofs(mask)
        by_pos = {p.index: p for p in proofs}
        ids = tuple(commitment.key_id(by_pos[j].pk) if j in by_pos else ZERO for j in range(consts.PQ_SLOTS))
        root = commitment.pq_root(1, ids)
        x = commitment.x_value(root, ZERO)
        module, code, policy = consts.ZERO_ADDRESS, ZERO, ZERO
        if mask != 0b1101:
            module, code, policy = m.address(), m.word(), m.word()
        c = commitment.pq_birth_commitment(x, module, code, policy)
        opening = encoding.HashOpening(0, (), 1, ids, ZERO, root, x, c)
        builder.value(
            f"n0/mask{mask:x}",
            BirthSegment(
                opening=opening,
                curve_proofs=(),
                pq_mask=mask,
                pq_proofs=proofs,
                initial_module=module,
                initial_module_code_hash=code,
                init_policy_hash=policy,
            ),
        )
    builder.value("n4/sampled", m.birth_segment((1, 2, 3, 4), 0), mutate=12)
    return builder.groups


def entry_value(c: bytes, segment: BirthSegment | None) -> encoding.EntryPrefix:
    """An Entry prefix carrying `segment` with its exact length (length zero and no segment for None)."""
    return encoding.EntryPrefix(c, 0 if segment is None else len(encoded(segment)), segment, 0)


def gen_entry_prefix() -> list[Group]:
    """codec.entryPrefix: no segment, exact segments, wrong lengths, head truncations, offsets 0, 1 and 37."""
    builder = CodecBuilder("codec.entryPrefix")
    m = builder.material
    account_data = consts.SEL_SPEND + m.rng.randbytes(66)
    accepted = (
        ("empty", None, b""),
        ("empty/account-data", None, account_data),
        ("n3/mask0", m.birth_segment((1, 3, 4), 0), b""),
        ("n3/mask1", m.birth_segment((2, 4, 3), 0b0001), account_data),
        ("n4/mask0", m.birth_segment((4, 3, 2, 1), 0), account_data),
        ("n4/mask1", m.birth_segment((3, 3, 3, 3), 0b0001), b""),
    )
    for case, segment, trailing in accepted:
        value = entry_value(m.word(), segment)
        for offset in (0, 1, 37):
            label = case if offset == 0 else f"{case}/offset{offset}"
            builder.value(label, value, offset=offset, suffix=trailing)
    base = entry_value(m.word(), m.birth_segment((3, 4, 1), 0))
    builder.value_with("n3/birth-length", base, matching("birth_len/"), suffix=account_data)
    base = entry_value(m.word(), m.birth_segment((1, 2, 3, 4), 0))
    builder.value_with("n4/birth-length", base, matching("birth_len/"), suffix=account_data)
    builder.value_with("empty/head", entry_value(m.word(), None), every_length)
    builder.value("n3/mask1/sampled", entry_value(m.word(), m.birth_segment((1, 2, 3), 0b0001)), mutate=4)
    return builder.groups


def gen_certificate() -> list[Group]:
    """codec.certificate: both openings, every newMask with kept and moved keys, proof faults, head truncations."""
    builder = CodecBuilder("codec.certificate")
    m = builder.material
    for mode_pq, masks in ((False, range(1 << consts.PQ_SLOTS)), (True, (0, 0b0011, 0b0100, 0b1111))):
        for mask in masks:
            certificate = m.certificate(mode_pq, 3 + mask % 2, new_mask=mask)
            builder.value(f"{'pq' if mode_pq else 'hash'}/mask{mask:x}", certificate, kind=mode_pq)
    opening = m.hash_opening(3, 3)
    old = opening.key_ids
    builder.value("hash/kept", m.certificate_to(opening, old), kind=False)
    builder.value("hash/moved", m.certificate_to(opening, (*old[1:], old[0])), kind=False)
    base = m.certificate(False, 3, new_mask=0b0011)
    data = encoded(base)
    start = len(data) - 2 * PROOF_LEN
    first, second = data[start : start + PROOF_LEN], data[start + PROOF_LEN :]
    group = builder.value("hash/proof-faults", base, kind=False)
    for name, changed in (
        ("missing-last", data[: start + PROOF_LEN]),
        ("missing-all", data[:start]),
        ("out-of-order", data[:start] + second + first),
        ("wrong-index", data[:start] + bytes([2]) + first[1:] + second),
        ("extra", data + first),
    ):
        builder.changed(group, f"calldata/proofs/{name}", changed, False)

    def head(segments: Sequence[tuple[str, bytes]], offset: int, total: int) -> list[Mutation]:
        starts = field_starts(segments)
        names = ("new_key_id0", "pair/a/index", "pair/b/index")
        points = [starts[index] for index, (path, _) in enumerate(segments) if path in names]
        return boundary_cuts(segments, offset, around([*points, total - offset], (-1, 0, 1)))

    for mode_pq in (False, True):
        group = builder.value_with(
            f"{'pq' if mode_pq else 'hash'}/head", m.certificate(mode_pq, 4, 0), head, kind=mode_pq
        )
        builder.changed(group, "pre/mode_pq", bytes.fromhex(group[0]["calldata"][2:]), not mode_pq)
    builder.value("hash/offset", m.certificate(False, 3, new_mask=0b1000), kind=False, offset=3, suffix=b"\x00")
    builder.value("pq/sampled", m.certificate(True, new_mask=0), kind=True, mutate=6)
    builder.value("hash/sampled", m.certificate(False, 4, new_mask=0), kind=False, mutate=6)
    return builder.groups


def split_expected(data: bytes) -> Json:
    """The split verdict on an ERC-4337 signature: `end` is the prefix length."""
    try:
        prefix, suffix = encoding.split_user_op_signature(data)
    except GlauxError:
        return {"status": "error", "error": "BadEncoding", "end": None, "value": None}
    value = {"prefixLength": hx(prefix), "suffixLength": hx(suffix)}
    return {"status": "ok", "error": None, "end": hx(prefix), "value": value}


def gen_user_op_split() -> list[Group]:
    """codec.userOpSplit: n 3 and 4 with every kind pair, the three suffix shapes, prefix truncations."""
    op = vectors.USER_OP_SPLIT
    rng = random.Random(seed_of(op))
    m = Material(rng)
    prefix = id_prefix(op)
    groups: list[Group] = []

    def one(vid: str, data: bytes) -> Json:
        return vector(vid, op, data, {}, {}, split_expected(data))

    def wrapper(n: int, i0: int, i1: int, kind0: int, kind1: int) -> encoding.WrapperSignature:
        opening = m.opening(n, i0, i1, kind0, kind1)
        return encoding.WrapperSignature(rng.randrange(1 << 40), opening, m.curve_sig(kind0), m.curve_sig(kind1))

    suffixes = (("no-suffix", b""), ("one-byte", b"\x00"), ("birth", encoded(m.birth_segment((3, 1, 4), 0))))
    index = 0
    for n in (3, 4):
        pairs = [(i0, i1) for i0 in range(n) for i1 in range(i0 + 1, n)]
        for kind0, kind1 in kind_pairs():
            i0, i1 = pairs[index % len(pairs)]
            name, suffix = suffixes[index % len(suffixes)]
            groups.append(
                [one(f"{prefix}/n{n}/k{kind0}{kind1}/{name}", encoded(wrapper(n, i0, i1, kind0, kind1)) + suffix)]
            )
            index += 1
    groups.append([one(f"{prefix}/n3/other-suffix", encoded(wrapper(3, 0, 1, 1, 3)) + rng.randbytes(40))])
    value = wrapper(4, 1, 3, 2, 3)
    segments = encoding.layout(value)
    data = encoded(value) + suffixes[2][1]
    group = [one(f"{prefix}/n4/truncations", data)]
    for site in boundary_cuts(segments, 0, field_starts(segments)):
        group.append(one(f"{group[0]['id']}/mut/calldata/{site.path}", site.apply(data)))
    for site in pick(rng, mutation_sites(segments, 0, len(data)), 10):
        group.append(one(f"{group[0]['id']}/mut/calldata/{site.path}", site.apply(data)))
    groups.append(group)
    for group in groups:
        if group[0]["expected"]["status"] != "ok":
            raise RuntimeError(f"{group[0]['id']}: a base meant to be grammatical does not split")
    return groups


# ---------------------------------------------------------------------------
# codec.operation corpus.
# ---------------------------------------------------------------------------

OPERATION = "codec.operation"


#: The `form` of a signature value of `codec.operation`; every other value is `calldata`.
FORMS_OF: dict[type, str] = {encoding.WrapperSignature: "wrapperSignature", UserOpSignature: "userOpSignature"}


def operation_expected(data: bytes, form: str, mode_pq: bool) -> Json:
    """The grammar verdict and the selector name (null for a signature form)."""
    selector = None if form in SIGNATURE_FORMS else consts.SELECTOR_NAMES[data[: consts.SELECTOR_LENGTH]]
    try:
        if form == "wrapperSignature":
            encoding.parse_wrapper_signature(data)
        elif form == "userOpSignature":
            encoding.parse_user_op_signature(data)
        else:
            encoding.parse_operation(data, mode_pq=mode_pq)
    except GlauxError:
        return {"status": "error", "error": "BadEncoding", "selector": selector}
    return {"status": "ok", "error": None, "selector": selector}


class OperationCorpus:
    """Exactly F19_CASES vectors: grammatical bases, each with its one-field mutations."""

    def __init__(self) -> None:
        """Start empty, with the op's seeded generator."""
        self.rng = random.Random(seed_of(OPERATION))
        self.material = Material(self.rng)
        self.groups: list[Group] = []
        self.total = 0

    def one(self, vid: str, data: bytes, form: str, mode_pq: bool) -> Json:
        """One vector."""
        pre = {"form": form, "modePq": mode_pq}
        return vector(vid, OPERATION, data, pre, {}, operation_expected(data, form, mode_pq))

    def add(self, label: str, value: object, mutate: int) -> None:
        """Add a base and `mutate` mutations; a certificate operation also gets the other `modePq`."""
        room = F19_CASES - self.total
        if room <= 0:
            return
        form = FORMS_OF.get(type(value), "calldata")
        mode_pq = form == "calldata" and encoding.operation_mode_pq(value)  # type: ignore[arg-type]
        segments = encoding.layout(value)
        data = b"".join(raw for _, raw in segments)
        base = f"{id_prefix(OPERATION)}/{with_pqproof(label, value)}/{len(self.groups):05d}"
        group = [self.one(base, data, form, mode_pq)]
        if group[0]["expected"]["status"] != "ok":
            raise RuntimeError(f"{base}: a base operation does not parse")
        if type(value) is encoding.PqCert:
            group.append(self.one(f"{base}/mut/pre/mode_pq", data, form, not mode_pq))
        sites = [site for site in mutation_sites(segments, 0, len(data)) if site.path != "selector/cut"]
        for site in pick(self.rng, sites, mutate):
            changed = site.apply(data)
            changed_mode = mode_pq and changed[: consts.SELECTOR_LENGTH] == consts.SEL_PQ_CERT
            group.append(self.one(f"{base}/mut/calldata/{site.path}", changed, form, changed_mode))
        group = group[:room]
        self.groups.append(group)
        self.total += len(group)

    def spend(self, n: int, i0: int, i1: int, kind0: int, kind1: int, calls: int) -> encoding.Spend:
        """A grammatical spend."""
        material = self.material
        opening = material.opening(n, i0, i1, kind0, kind1)
        sig0, sig1 = material.curve_sig(kind0), material.curve_sig(kind1)
        return encoding.Spend(self.rng.randrange(1 << 40), opening, sig0, sig1, material.calls(calls))

    def wrapper(self, n: int, i0: int, i1: int, kind0: int, kind1: int) -> encoding.WrapperSignature:
        """A grammatical wrapper signature."""
        material = self.material
        opening = material.opening(n, i0, i1, kind0, kind1)
        sig0, sig1 = material.curve_sig(kind0), material.curve_sig(kind1)
        return encoding.WrapperSignature(self.rng.randrange(1 << 40), opening, sig0, sig1)

    def block(self, *, bundled: bool = True) -> encoding.UpdateBlock:
        """A random grammatical update block."""
        n, i0, i1 = self.rng.choice(valid_pairs())
        kind0, kind1 = self.rng.choice(kind_pairs())
        allowed = tuple(op for op in consts.OPS if not bundled or op != consts.OP_SET_MODULE)
        op, new_kind = self.rng.choice(allowed), self.rng.choice(consts.KINDS)
        return self.material.update_block(self.material.opening(n, i0, i1, kind0, kind1), op, new_kind)

    def user_op(self, n: int, i0: int, i1: int, kind0: int, kind1: int, pq_mask: int | None) -> UserOpSignature:
        """An ERC-4337 signature: a wrapper prefix and, unless `pq_mask` is None, a birth segment."""
        birth = None if pq_mask is None else self.material.birth_segment(self.material.kinds(n), pq_mask)
        return UserOpSignature(self.wrapper(n, i0, i1, kind0, kind1), birth)

    def user_op_bases(self) -> None:
        """ERC-4337 signatures for every pair: the prefix alone, with a birth segment, with a PQ proof."""
        kinds = kind_pairs()
        for index, (n, i0, i1) in enumerate(valid_pairs()):
            kind0, kind1 = kinds[index * 3 % len(kinds)]
            pq_mask = (None, 0, 0b0001 if index == 2 else 0)[index % 3]
            self.add("user-op", self.user_op(n, i0, i1, kind0, kind1, pq_mask), 3 if pq_mask else 6)

    def pq_bases(self) -> None:
        """Every post-quantum selector, every certificate count, both certificate openings."""
        material = self.material
        for k, mutate in ((1, 4), (2, 3), (4, 2)):
            certificates = tuple(material.certificate(False, 3 + index % 2) for index in range(k))
            self.add("pq-cert/hash", encoding.PqCert(certificates), mutate)
        for k, mutate in ((1, 4), (4, 2)):
            self.add("pq-cert/pq", encoding.PqCert(tuple(material.certificate(True) for _ in range(k))), mutate)
        for k, mutate in ((0, 4), (1, 3), (4, 2)):
            certificates = tuple(material.certificate(True) for _ in range(k))
            migra = encoding.Migra(
                certificates, material.pq_opening(3), material.address(), material.word(), material.pq_pair()
            )
            self.add("migra", migra, mutate)
        for count in (0, 1, 3):
            pair = material.pq_pair(1, 3)
            spend = encoding.PqSpend(self.rng.randrange(1 << 40), material.pq_opening(2), pair, material.calls(count))
            self.add("pq-spend", spend, 4)
        pair = material.pq_pair(0, 3)
        self.add(
            "pq-module", encoding.PqSetModule(material.pq_opening(4), material.address(), material.word(), pair), 4
        )
        pair = material.pq_pair(3, 0)
        zero = encoding.PqSetModule(material.pq_opening(0), consts.ZERO_ADDRESS, material.word(), pair)
        self.add("pq-module/zero-root", zero, 3)
        for n, mutate in ((1, 5), (3, 4)):
            upgrade = encoding.Upgrade(
                n,
                self.rng.randrange(1, 1 << 40),
                material.address(),
                material.word(),
                material.pq_opening(2),
                material.pq_pair(0, 3),
            )
            self.add(f"upgrade/n{n}", upgrade, mutate)
        self.add("upgrade/scheme", encoding.SchemeCall(b"\x99\xaa\xbb\xcc"), 2)

    def boundary_bases(self) -> None:
        """Count and value boundaries of the other selectors."""
        material = self.material
        opening = material.opening(4, 2, 3, 1, 2)
        calls = material.calls(consts.MAX_CALLS, max_data=1)
        spend = encoding.Spend(0, opening, material.curve_sig(1), material.curve_sig(2), calls)
        self.add("spend/max-calls", spend, 3)
        for count, value in ((0, None), (1, MAX_UINT256), (consts.MAX_CALLS, 0)):
            calls = material.calls(count, value, max_data=4)
            for nonce in (0, consts.MAX_UPDATE_NONCE):
                self.add("exec4337", encoding.Execute4337(material.word(), nonce, calls), 6)
        blocks = tuple(self.block() for _ in range(consts.MAX_UPDATE_BLOCKS))
        self.add("update-spend/max-blocks", encoding.UpdateAndSpend(blocks, self.spend(3, 0, 1, 3, 3, 1)), 1)
        for n in (3, 4):
            for count in range(5):
                self.add(f"publish/n{n}", encoding.PublishConfig(material.hash_opening(n, count)), 6)
            duplicate = material.hash_opening(n, 3, duplicate=True)
            self.add(f"publish/n{n}/duplicate", encoding.PublishConfig(duplicate), 4)
        for n in (3, 4):
            for count in range(5):
                segment = material.birth_segment(material.kinds(n), (1 << count) - 1)
                self.add(f"init/n{n}", encoding.Initialize(segment), 6 if count <= 1 else 1)
            same = material.word()
            segment = material.birth_segment(material.kinds(n), key_ids=(same, same, material.word(), ZERO))
            self.add(f"init/n{n}/duplicate", encoding.Initialize(segment), 1)

    def coverage_bases(self) -> None:
        """Every pair and kind pair for spend, wrapper, config and update-and-spend."""
        material = self.material
        combos = [(pair, kinds) for pair in valid_pairs() for kinds in kind_pairs()]
        for index, ((n, i0, i1), (kind0, kind1)) in enumerate(combos):
            self.add("spend", self.spend(n, i0, i1, kind0, kind1, index % 3), 4)
            self.add("wrapper", self.wrapper(n, i0, i1, kind0, kind1), 4)
            op, new_kind = consts.OPS[index % 4], consts.KINDS[index // 4 % 4]
            opening = material.opening(n, i0, i1, kind0, kind1)
            block = material.update_block(opening, op, new_kind, additions=index // 4 % 2)
            self.add("config", encoding.Config(block), 4)
            update = encoding.UpdateAndSpend((self.block(),), self.spend(n, i0, i1, kind0, kind1, 1))
            self.add("update-spend", update, 3)

    def fill(self) -> None:
        """Random small operations up to the exact count."""
        material = self.material
        forms = (
            "spend",
            "spend",
            "wrapper",
            "wrapper",
            "config",
            "exec4337",
            "publish",
            "init",
            "update-spend",
            "user-op",
        )
        while self.total < F19_CASES:
            n, i0, i1 = self.rng.choice(valid_pairs())
            kind0, kind1 = self.rng.choice(kind_pairs())
            form = self.rng.choice(forms)
            value: object
            if form == "spend":
                value = self.spend(n, i0, i1, kind0, kind1, self.rng.choice((0, 1, 1, 2)))
            elif form == "wrapper":
                value = self.wrapper(n, i0, i1, kind0, kind1)
            elif form == "config":
                value = encoding.Config(self.block(bundled=False))
            elif form == "exec4337":
                calls = material.calls(self.rng.choice((0, 1, 2)))
                value = encoding.Execute4337(material.word(), self.rng.randrange(1 << 16), calls)
            elif form == "update-spend":
                blocks = tuple(self.block() for _ in range(self.rng.choice((1, 2, 3))))
                value = encoding.UpdateAndSpend(blocks, self.spend(n, i0, i1, kind0, kind1, 1))
            elif form == "user-op":
                value = self.user_op(n, i0, i1, kind0, kind1, self.rng.choice((None, 0)))
            elif form == "init":
                value = encoding.Initialize(material.birth_segment(material.kinds(n)))
            else:
                value = encoding.PublishConfig(material.hash_opening(n, self.rng.randrange(5)))
            self.add(f"fill/{form}", value, 6)

    def build(self) -> list[Group]:
        """The whole corpus."""
        self.pq_bases()
        self.boundary_bases()
        self.user_op_bases()
        self.coverage_bases()
        self.fill()
        if self.total != F19_CASES:
            raise RuntimeError(f"codec.operation holds {self.total} vectors, not {F19_CASES}")
        return self.groups


# ---------------------------------------------------------------------------
# Pure op ids: `pre` objects, with `expected` from the oracle (through the reader's own table).
# ---------------------------------------------------------------------------

#: Width of the integer `pre` fields, by name; a mutation adds one, modulo the width.
UINT_WIDTHS = {
    "chainId": CHAIN_ID_BITS,
    "nonce": 64,
    "validUntil": 40,
    "pqEpoch": 32,
    "moduleEpoch": 32,
    "updateNonce": 16,
    "index": 8,
    "st": 256,
    "word": 256,
    "value": 256,
    "preVerificationGas": 256,
}
#: Enumerated `pre` fields: the value a mutation moves to (kinds keep their key length).
ENUM_NEXT = {"kind": {1: 2, 2: 1, 3: 4, 4: 3}, "op": {1: 2, 2: 3, 3: 4, 4: 1, 5: 1}}
#: Fields tied to another field's length: never mutated alone.
TIED = frozenset({"n"})


def mutated_leaf(rng: random.Random, name: str, value: Any) -> Any:
    """Another valid value of a scalar `pre` field, or None when the field is not mutated alone."""
    if isinstance(value, bool):
        return not value
    if name in TIED:
        return None
    if name in ENUM_NEXT:
        return hx(ENUM_NEXT[name][int(value, 16)])
    if name == "minCallGas":
        return hx(int(value, 16) % (2**32 - 1) + 1)
    if name in UINT_WIDTHS:
        return hx((int(value, 16) + 1) % (1 << UINT_WIDTHS[name]))
    raw = bytes.fromhex(value[2:])
    if not raw:
        return hb(b"\x00")
    return hb(flip(raw, rng.randrange(len(raw)), rng.randrange(8)))


def pre_mutations(rng: random.Random, pre: Json, skip: Sequence[str]) -> list[tuple[str, Json]]:
    """One mutation per scalar field, per inner field of an object and per array (one element)."""
    found: list[tuple[str, Json]] = []
    for name, value in pre.items():
        if name in skip:
            continue
        if isinstance(value, dict):
            for inner, inner_value in value.items():
                if inner == "kind" or (name == "sig" and inner_value == "0x"):
                    continue
                changed = copy.deepcopy(pre)
                changed[name][inner] = mutated_leaf(rng, inner, inner_value)
                found.append((f"{snake(name)}/{snake(inner)}", changed))
        elif isinstance(value, list):
            if not value:
                continue
            index = rng.randrange(len(value))
            changed = copy.deepcopy(pre)
            if isinstance(value[index], dict):
                changed[name][index]["value"] = mutated_leaf(rng, "value", value[index]["value"])
                found.append((f"{snake(name)}/{index}/value", changed))
            else:
                changed[name][index] = mutated_leaf(rng, "item", value[index])
                found.append((f"{snake(name)}/{index}", changed))
        else:
            new = mutated_leaf(rng, name, value)
            if new is None:
                continue
            changed = copy.deepcopy(pre)
            changed[name] = new
            found.append((snake(name), changed))
    return found


class PureBuilder:
    """The vector groups of one pure op."""

    def __init__(self, op: str) -> None:
        """Start empty, with the op's seeded generator."""
        self.op = op
        self.rng = random.Random(seed_of(op))
        self.material = Material(self.rng)
        self.groups: list[Group] = []
        self.prefix = id_prefix(op)

    def one(self, vid: str, pre: Json) -> Json:
        """One vector, its `expected` computed by the oracle."""
        return vector(vid, self.op, b"", pre, {}, vectors.pure_expected(self.op, pre))

    def family(self, case: str, pre: Json, *, mutate: bool = True, skip: Sequence[str] = ()) -> None:
        """Add a base and, when `mutate`, one mutation per field."""
        base = f"{self.prefix}/{case}"
        group = [self.one(base, pre)]
        if mutate:
            for path, changed in pre_mutations(self.rng, pre, skip):
                group.append(self.one(f"{base}/mut/pre/{path}", changed))
        self.groups.append(group)


def words(values: Sequence[bytes]) -> list[str]:
    """A JSON array of words."""
    return [hb(value) for value in values]


def call_json(call: Call) -> Json:
    """`{"to", "value", "minCallGas", "data"}`."""
    return {"to": hb(call.to), "value": hx(call.value), "minCallGas": hx(call.min_call_gas), "data": hb(call.data)}


def gen_commit_slot_hash() -> list[Group]:
    """commit.slotHash: every kind with extreme, random and real keys."""
    builder = PureBuilder("commit.slotHash")
    material = builder.material
    p256_key = p256.keypair(b"commit.slotHash")[1]
    k1_key = k1.keypair(b"commit.slotHash")[1]
    for kind in consts.KINDS:
        length = consts.key_length(kind)
        real = p256_key if length == len(p256_key) else k1_key
        keys = [("zero", bytes(length)), ("ones", b"\xff" * length), ("real", real)]
        keys += [("random-0", material.key(kind)), ("random-1", material.key(kind))]
        for label, key in keys:
            builder.family(f"kind{kind}/{label}", {"kind": hx(kind), "key": hb(key)})
    return builder.groups


def gen_commit_key_id() -> list[Group]:
    """commit.keyId."""
    builder = PureBuilder("commit.keyId")
    for label, pk in (("zero", bytes(W)), ("ones", b"\xff" * W), ("one", word(1))):
        builder.family(label, {"pk": hb(pk)})
    for index in range(4):
        builder.family(f"random-{index}", {"pk": hb(builder.material.word())})
    return builder.groups


def gen_commit_pq_root() -> list[Group]:
    """commit.pqRoot: every fingerprint mask, the zero rule, epoch boundaries, duplicates."""
    builder = PureBuilder("commit.pqRoot")
    material = builder.material
    zero = [consts.ZERO_WORD] * consts.PQ_SLOTS

    def add(case: str, epoch: int, ids: Sequence[bytes]) -> None:
        builder.family(case, {"pqEpoch": hx(epoch), "keyIds": words(ids)})

    for mask in range(16):
        ids = [material.word() if mask >> j & 1 else consts.ZERO_WORD for j in range(4)]
        add(f"mask{mask:x}", material.epoch(ids), ids)
    add("zero-ids/epoch-1", 1, zero)
    add("zero-ids/epoch-max", consts.MAX_PQ_EPOCH, zero)
    add("ids/epoch-0", 0, material.key_ids(3))
    add("ids/epoch-max", consts.MAX_PQ_EPOCH, material.key_ids(4))
    first = material.word()
    add("duplicates", 7, [first, first, material.word(), consts.ZERO_WORD])
    return builder.groups


def gen_commit_x() -> list[Group]:
    """commit.x."""
    builder = PureBuilder("commit.x")
    material = builder.material
    cases = [
        ("zero-zero", consts.ZERO_WORD, consts.ZERO_WORD),
        ("zero-root", consts.ZERO_WORD, material.word()),
        ("zero-salt", material.word(), consts.ZERO_WORD),
        ("real-root", commitment.pq_root(3, material.key_ids(2)), material.word()),
    ]
    cases += [(f"random-{index}", material.word(), material.word()) for index in range(3)]
    for label, root, salt in cases:
        builder.family(label, {"pqRoot": hb(root), "salt": hb(salt)})
    return builder.groups


def gen_commit_c() -> list[Group]:
    """commit.c: n 3 and 4 with zero, random and real slot hashes."""
    builder = PureBuilder("commit.c")
    material = builder.material
    for n in (3, 4):
        zero = {"n": hx(n), "slotHashes": words([consts.ZERO_WORD] * n), "x": hb(consts.ZERO_WORD)}
        builder.family(f"n{n}/zero", zero)
        for index in range(3):
            slots = [material.word() for _ in range(n)]
            builder.family(f"n{n}/random-{index}", {"n": hx(n), "slotHashes": words(slots), "x": hb(material.word())})
        slots = [commitment.slot_hash(kind, material.key(kind)) for kind in consts.KINDS[:n]]
        builder.family(f"n{n}/real", {"n": hx(n), "slotHashes": words(slots), "x": hb(material.word())})
    return builder.groups


def gen_commit_create2() -> list[Group]:
    """commit.create2Address."""
    builder = PureBuilder("commit.create2Address")
    material = builder.material
    cases = [("zero", consts.ZERO_WORD, consts.ZERO_WORD)]
    cases += [("zero-impl", material.word(), consts.init_hash(consts.ZERO_ADDRESS))]
    cases += [(f"clone-{index}", material.word(), consts.init_hash(material.address())) for index in range(3)]
    cases += [(f"random-{index}", material.word(), material.word()) for index in range(2)]
    for label, salt, init in cases:
        builder.family(label, {"salt": hb(salt), "initHash": hb(init)})
    return builder.groups


def gen_commit_init_hash() -> list[Group]:
    """commit.initHash."""
    builder = PureBuilder("commit.initHash")
    impls = [("zero", consts.ZERO_ADDRESS), ("ones", b"\xff" * consts.ADDRESS_LENGTH)]
    impls += [("entrypoint", consts.ENTRYPOINT)]
    impls += [(f"random-{index}", builder.material.address()) for index in range(3)]
    for label, impl in impls:
        builder.family(label, {"impl": hb(impl)})
    return builder.groups


def gen_commit_check() -> list[Group]:
    """commit.checkCommitment: ROTATED and the high 192 bits; no state without ROTATED opens a commitment.

    The unrotated families all give false: the CREATE2 address of the opening, another account, random high bits
    and the high bits of the commitment itself with only ROTATED missing.
    """
    builder = PureBuilder("commit.checkCommitment")
    material, rng = builder.material, builder.rng
    for index in range(3):
        init = consts.init_hash(material.address())
        c = material.word()
        account = commitment.create2_address(c, init)
        st = rng.getrandbits(56)
        pre = {"st": hx(st), "c": hb(c), "account": hb(account), "initHash": hb(init)}
        builder.family(f"unrotated/create2-account-{index}", pre)
        builder.family(f"unrotated/other-account-{index}", {**pre, "account": hb(material.address())}, mutate=False)
        high = {**pre, "st": hx(st | (rng.getrandbits(192) << consts.COMMIT_SHIFT))}
        builder.family(f"unrotated/high-bits-{index}", high, mutate=False)
        rotated = commitment.with_commitment(st, c)
        cleared = {**pre, "st": hx(rotated & ~consts.ROTATED)}
        builder.family(f"unrotated/commitment-high-bits-{index}", cleared, mutate=False)
        pre_rotated = {"st": hx(rotated), "c": hb(c), "account": hb(material.address()), "initHash": hb(init)}
        builder.family(f"rotated/match-{index}", pre_rotated)
        other_low = word(int.from_bytes(c, "big") ^ consts.LOW64)
        builder.family(f"rotated/other-low-bits-{index}", {**pre_rotated, "c": hb(other_low)}, mutate=False)
        builder.family(f"rotated/other-c-{index}", {**pre_rotated, "c": hb(material.word())}, mutate=False)
        bit64 = word(int.from_bytes(c, "big") ^ (1 << consts.COMMIT_SHIFT))
        builder.family(f"rotated/bit64-{index}", {**pre_rotated, "c": hb(bit64)}, mutate=False)
    return builder.groups


def gen_commit_with() -> list[Group]:
    """commit.withCommitment."""
    builder = PureBuilder("commit.withCommitment")
    material = builder.material
    states = [("zero", 0), ("max", MAX_UINT256), ("rotated", consts.ROTATED), ("low64", consts.LOW64)]
    states += [(f"random-{index}", builder.rng.getrandbits(256)) for index in range(3)]
    for label, st in states:
        for c_label, c in (("zero", consts.ZERO_WORD), ("random", material.word())):
            builder.family(f"{label}/c-{c_label}", {"st": hx(st), "c": hb(c)})
    builder.family("zero/c-ones", {"st": hx(0), "c": hb(b"\xff" * W)})
    return builder.groups


def gen_state_decode() -> list[Group]:
    """state.decode: every field boundary and each flag alone."""
    builder = PureBuilder("state.decode")
    values = [("zero", 0), ("max", MAX_UINT256), ("nonce-max", (1 << consts.NONCE_BITS) - 1)]
    values += [("update-nonce-max", consts.MAX_UPDATE_NONCE << consts.UPDATE_NONCE_SHIFT)]
    values += [(f"bit{bit}", 1 << bit) for bit in (0, 39, 40, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 255)]
    values += [(f"random-{index}", builder.rng.getrandbits(256)) for index in range(4)]
    for label, st in values:
        builder.family(label, {"st": hx(st)})
    return builder.groups


def gen_state_pack() -> list[Group]:
    """state.packModule."""
    builder = PureBuilder("state.packModule")
    material = builder.material
    ones = b"\xff" * consts.ADDRESS_LENGTH
    epoch_max = (1 << 32) - 1
    cases = [("zero", consts.ZERO_ADDRESS, 0), ("zero/epoch-max", consts.ZERO_ADDRESS, epoch_max)]
    cases += [("ones", ones, 0), ("ones/epoch-max", ones, epoch_max)]
    cases += [(f"random-{index}", material.address(), builder.rng.getrandbits(32)) for index in range(3)]
    for label, module, epoch in cases:
        builder.family(label, {"module": hb(module), "moduleEpoch": hx(epoch)})
    return builder.groups


def gen_state_unpack() -> list[Group]:
    """state.unpackModule: bits at and above 192 are ignored."""
    builder = PureBuilder("state.unpackModule")
    rng = builder.rng
    values = [("zero", 0), ("max", MAX_UINT256), ("bit160", 1 << 160), ("bit191", 1 << 191), ("bit192", 1 << 192)]
    values += [("bit255", 1 << 255), ("address-max", (1 << 160) - 1)]
    values += [(f"random-{index}", rng.getrandbits(256)) for index in range(3)]
    values += [(f"random-low-{index}", rng.getrandbits(192)) for index in range(2)]
    for label, value in values:
        builder.family(label, {"word": hx(value)})
    return builder.groups


def gen_digest_call() -> list[Group]:
    """digest.call: value and data boundaries."""
    builder = PureBuilder("digest.call")
    material = builder.material
    for label, value in CALL_VALUE_CASES:
        call = Call(material.address(), value, 1_000_000, material.rng.randbytes(4))
        builder.family(f"value-{label}", call_json(call))
    for length in (0, 1, 31, 32, 33, 1000):
        call = Call(material.address(), 1, 1_000_000, material.rng.randbytes(length))
        builder.family(f"data-{length}", call_json(call))
    return builder.groups


def gen_digest_calls() -> list[Group]:
    """digest.calls: 0, 1, 2, 5 and 16 calls."""
    builder = PureBuilder("digest.calls")
    for count in (0, 1, 2, 5, 16):
        calls = builder.material.calls(count, max_data=48)
        builder.family(f"count-{count}", {"calls": [call_json(call) for call in calls.calls]})
    return builder.groups


def gen_digest_spend() -> list[Group]:
    """digest.spend: chain id, nonce and validUntil boundaries."""
    builder = PureBuilder("digest.spend")
    m, rng = builder.material, builder.rng
    cases = [(1, 0, 0), (10, (1 << 64) - 1, (1 << 40) - 1), (8453, 1, 1), (0, 0, 0), (MAX_CHAIN_ID, 7, 9)]
    cases += [(42161, rng.getrandbits(40), rng.getrandbits(40))]
    for index, (chain, nonce, until) in enumerate(cases):
        pre = {
            "account": hb(m.address()),
            "chainId": hx(chain),
            "nonce": hx(nonce),
            "validUntil": hx(until),
            "callsHash": hb(digest.calls_hash(m.calls(index % 3))),
        }
        builder.family(f"case-{index}", pre)
    return builder.groups


def gen_digest_user_op() -> list[Group]:
    """digest.userOp."""
    builder = PureBuilder("digest.userOp")
    m, rng = builder.material, builder.rng
    for index, until in enumerate((0, 1, (1 << 40) - 1, rng.getrandbits(40), rng.getrandbits(40))):
        pre = {"account": hb(m.address()), "userOpHash": hb(m.word()), "validUntil": hx(until)}
        builder.family(f"case-{index}", pre)
    return builder.groups


def gen_digest_message() -> list[Group]:
    """digest.message."""
    builder = PureBuilder("digest.message")
    m, rng = builder.material, builder.rng
    cases = ((1, 0), (8453, (1 << 40) - 1), (MAX_CHAIN_ID, 1), (0, rng.getrandbits(40)), (10, 5))
    for index, (chain, until) in enumerate(cases):
        pre = {"account": hb(m.address()), "chainId": hx(chain), "hash": hb(m.word()), "validUntil": hx(until)}
        builder.family(f"case-{index}", pre)
    return builder.groups


def gen_digest_config() -> list[Group]:
    """digest.config: every op with index boundaries."""
    builder = PureBuilder("digest.config")
    m, rng = builder.material, builder.rng
    for op in consts.OPS:
        for index in (0, 3, 255):
            nonce = rng.choice((0, 1, consts.MAX_UPDATE_NONCE, rng.getrandbits(16)))
            pre = {
                "account": hb(m.address()),
                "updateNonce": hx(nonce),
                "op": hx(op),
                "index": hx(index),
                "subject": hb(m.word()),
                "newSalt": hb(m.word()),
            }
            builder.family(f"op{op}/index{index}", pre)
    return builder.groups


def gen_digest_pq_cert() -> list[Group]:
    """digest.pqCert."""
    builder = PureBuilder("digest.pqCert")
    m = builder.material
    roots = [("zero-zero", consts.ZERO_WORD, consts.ZERO_WORD), ("zero-new", consts.ZERO_WORD, m.word())]
    roots += [(f"random-{index}", m.word(), m.word()) for index in range(3)]
    for label, old, new in roots:
        builder.family(label, {"account": hb(m.address()), "oldPqRoot": hb(old), "newPqRoot": hb(new)})
    return builder.groups


def gen_digest_migra() -> list[Group]:
    """digest.migra."""
    builder = PureBuilder("digest.migra")
    m = builder.material
    modules = [("zero-module", consts.ZERO_ADDRESS, consts.EMPTY_CODE_HASH)]
    modules += [("empty-code", m.address(), consts.EMPTY_CODE_HASH)]
    modules += [(f"random-{index}", m.address(), m.word()) for index in range(3)]
    for label, module, code_hash in modules:
        pre = {
            "account": hb(m.address()),
            "pqRoot": hb(m.word()),
            "module": hb(module),
            "moduleCodeHash": hb(code_hash),
            "initPolicyHash": hb(m.word()),
        }
        builder.family(label, pre)
    return builder.groups


def gen_digest_pq_spend() -> list[Group]:
    """digest.pqSpend."""
    builder = PureBuilder("digest.pqSpend")
    m, rng = builder.material, builder.rng
    cases = [(1, 0, 0), (8453, (1 << 64) - 1, (1 << 40) - 1), (MAX_CHAIN_ID, 1, 1)]
    cases += [(10, rng.getrandbits(40), rng.getrandbits(40))]
    for index, (chain, nonce, until) in enumerate(cases):
        pre = {
            "account": hb(m.address()),
            "pqRoot": hb(m.word()),
            "chainId": hx(chain),
            "nonce": hx(nonce),
            "validUntil": hx(until),
            "callsHash": hb(digest.calls_hash(m.calls(index % 3))),
        }
        builder.family(f"case-{index}", pre)
    return builder.groups


def gen_digest_pq_module() -> list[Group]:
    """digest.pqModule."""
    builder = PureBuilder("digest.pqModule")
    m, rng = builder.material, builder.rng
    for index, epoch in enumerate((0, 1, (1 << 32) - 1, rng.getrandbits(32))):
        pre = {
            "account": hb(m.address()),
            "pqRoot": hb(m.word()),
            "moduleEpoch": hx(epoch),
            "module": hb(m.address()),
            "moduleCodeHash": hb(m.word()),
            "initPolicyHash": hb(m.word()),
        }
        builder.family(f"case-{index}", pre)
    return builder.groups


def gen_digest_authorize() -> list[Group]:
    """digest.authorize: the kind-4 EIP-712 envelope of an account around the hash of a readable struct.

    `digest` is that struct hash; the expected value is `keccak256(0x1901 ‖ domainSeparator ‖ digest)`.
    """
    builder = PureBuilder("digest.authorize")
    m = builder.material
    cases = [("zero", consts.ZERO_ADDRESS, consts.ZERO_WORD), ("ones", b"\xff" * consts.ADDRESS_LENGTH, b"\xff" * W)]
    cases += [(f"random-{index}", m.address(), m.word()) for index in range(4)]
    for label, account, d in cases:
        builder.family(label, {"account": hb(account), "digest": hb(d)})
    return builder.groups


def gen_digest_client_data() -> list[Group]:
    """digest.clientDataJson: field lengths up to the 2,048-byte bound."""
    builder = PureBuilder("digest.clientDataJson")
    m = builder.material
    origin = ORIGIN_FIELDS + b',"crossOrigin":false'
    cases = [("empty", b""), ("one", b"x"), ("origin", origin)]
    cases += [("max-minus-1", b"a" * (consts.MAX_CF_LEN - 1)), ("max", b"b" * consts.MAX_CF_LEN)]
    for label, fields in cases:
        builder.family(label, {"digest": hb(m.word()), "fields": hb(fields)})
    builder.family("zero-digest", {"digest": hb(consts.ZERO_WORD), "fields": hb(origin)})
    builder.family("ones-digest", {"digest": hb(b"\xff" * W), "fields": hb(origin)})
    return builder.groups


def gen_digest_webauthn_message() -> list[Group]:
    """digest.webauthnMessage."""
    builder = PureBuilder("digest.webauthnMessage")
    m = builder.material
    cdj = webauthn.client_data_json(m.word(), ORIGIN_FIELDS)
    cases = [("synthetic", webauthn.authenticator_data(), cdj), ("ad255", m.rng.randbytes(255), cdj)]
    cases += [("empty", b"", b""), ("random", m.rng.randbytes(37), m.rng.randbytes(2048))]
    for label, ad, client in cases:
        builder.family(label, {"authenticatorData": hb(ad), "clientDataJson": hb(client)})
    return builder.groups


def gen_digest_user_op_hash() -> list[Group]:
    """digest.userOpHash: the v0.7 hash over varied field lengths."""
    builder = PureBuilder("digest.userOpHash")
    m, rng = builder.material, builder.rng
    shapes = ((0, 0, 0, 0, 1), (20, 4, 0, 65, 8453), (100, 300, 52, 200, MAX_CHAIN_ID), (0, 68, 20, 0, 10))
    for index, (init_len, data_len, paymaster_len, sig_len, chain) in enumerate(shapes):
        user_op = {
            "sender": hb(m.address()),
            "nonce": hx(rng.getrandbits(256) if index else 0),
            "initCode": hb(rng.randbytes(init_len)),
            "callData": hb(rng.randbytes(data_len)),
            "accountGasLimits": hb(m.word()),
            "preVerificationGas": hx(rng.getrandbits(64)),
            "gasFees": hb(m.word()),
            "paymasterAndData": hb(rng.randbytes(paymaster_len)),
            "signature": hb(rng.randbytes(sig_len)),
        }
        builder.family(f"case-{index}", {"userOp": user_op, "chainId": hx(chain)})
    return builder.groups


# ---------------------------------------------------------------------------
# sig.verify: valid signatures of every kind and the range rules.
# ---------------------------------------------------------------------------


def sig_pre(kind: int, key: bytes, d: bytes, sig: CurveSig, account: bytes) -> Json:
    """The `pre` object of sig.verify."""
    return {
        "kind": hx(kind),
        "key": hb(key),
        "digest": hb(d),
        "sig": vectors.curve_sig_json(sig),
        "account": hb(account),
    }


def raw_sig(kind: int, r: int | bytes, s: int | bytes) -> CurveSig:
    """A non-WebAuthn curve signature from two scalars or words."""
    first = r if isinstance(r, bytes) else word(r)
    second = s if isinstance(s, bytes) else word(s)
    return CurveSig(kind, first, second, b"", b"")


class SigBuilder(PureBuilder):
    """sig.verify groups; `kind` is never mutated alone (the signature repeats it)."""

    def add(
        self, case: str, kind: int, key: bytes, d: bytes, sig: CurveSig, account: bytes, mutate: bool = False
    ) -> None:
        """Add one signature case."""
        self.family(case, sig_pre(kind, key, d, sig, account), mutate=mutate, skip=("kind",))


Point = tuple[int, int]


def p256_add(a: Point | None, b: Point | None) -> Point | None:
    """Affine addition on P-256, None being the point at infinity (vector construction only)."""
    if a is None or b is None:
        return b if a is None else a
    if a[0] == b[0] and (a[1] + b[1]) % p256.P == 0:
        return None
    if a == b:
        slope = (3 * a[0] * a[0] + p256.A) * pow(2 * a[1], -1, p256.P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, p256.P)
    x = (slope * slope - a[0] - b[0]) % p256.P
    return x, (slope * (a[0] - x) - a[1]) % p256.P


def p256_mul(scalar: int, point: Point) -> Point | None:
    """`scalar * point` on P-256 by double-and-add (vector construction only)."""
    result: Point | None = None
    addend: Point | None = point
    scalar %= p256.N
    while scalar:
        if scalar & 1:
            result = p256_add(result, addend)
        addend = p256_add(addend, addend)
        scalar >>= 1
    return result


def p256_small_x_point() -> Point:
    """The curve point with the smallest positive x: `x + p` and `x + n` still fit in one word."""
    x = 1
    while True:
        square = (x * x * x + p256.A * x + p256.B) % p256.P
        y = pow(square, (p256.P + 1) // 4, p256.P)
        if y * y % p256.P == square:
            return x, y
        x += 1


def p256_key_for(nonce_point: Point, s: int, d: bytes) -> tuple[bytes, int]:
    """The key `Q = (s R - z G) / r` under which `(r = x(R) mod n, s)` is a genuine signature of `d`."""
    r = nonce_point[0] % p256.N
    numerator = p256_add(p256_mul(s, nonce_point), p256_mul(-int.from_bytes(d, "big"), (p256.GX, p256.GY)))
    point = None if numerator is None else p256_mul(pow(r, -1, p256.N), numerator)
    if point is None:
        raise RuntimeError("the boundary key is the point at infinity")
    key = word(point[0]) + word(point[1])
    if not p256.verify(key, d, word(r), word(s)):
        raise RuntimeError("the library rejects a constructed boundary signature")
    return key, r


def p256_signature_for(point: Point) -> tuple[bytes, bytes, int, int]:
    """A genuine `(key, digest, r, s)` for a chosen public point: `R = 5 G + 3 Q`, `s = r / 3`, `z = 5 s`."""
    nonce_point = p256_add(p256_mul(5, (p256.GX, p256.GY)), p256_mul(3, point))
    if nonce_point is None:
        raise RuntimeError("the nonce point is the point at infinity")
    r = nonce_point[0] % p256.N
    s = r * pow(3, -1, p256.N) % p256.N
    key, d = word(point[0]) + word(point[1]), word(5 * s % p256.N)
    if not p256.verify(key, d, word(r), word(s)):
        raise RuntimeError("the library rejects a constructed signature")
    return key, d, r, s


def k1_signer_of(message: bytes, r: int, s: int, parity: int) -> bytes:
    """The address `(r, s, parity)` recovers on `message`, the same for the oracle and for the library."""
    signer = k1.recover(message, r, s, parity)
    library = eth_keys.Signature(vrs=(parity, r, s)).recover_public_key_from_msg_hash(message).to_canonical_address()
    if signer is None or signer != library:
        raise RuntimeError("the oracle and the library recover different signers")
    return signer


def gen_sig_p256(builder: SigBuilder) -> None:
    """Kind 1: P-256 on the digest; both s and n - s are accepted."""
    m = builder.material
    for index in range(3):
        sk, pk = p256.keypair(f"sig.verify/p256/{index}".encode())
        d, account = m.word(), m.address()
        r, s = p256.sign(sk, d)
        builder.add(f"kind1/valid-{index}", 1, pk, d, raw_sig(1, r, s), account, mutate=True)
        builder.add(f"kind1/high-s-{index}", 1, pk, d, raw_sig(1, r, p256.N - int.from_bytes(s, "big")), account)
    sk, pk = p256.keypair(b"sig.verify/p256/bounds")
    d, account = m.word(), m.address()
    r_raw, s_raw = p256.sign(sk, d)
    r, s = int.from_bytes(r_raw, "big"), int.from_bytes(s_raw, "big")
    scalars = (
        ("r-zero", 0, s),
        ("s-zero", r, 0),
        ("r-n", p256.N, s),
        ("s-n", r, p256.N),
        ("r-max", MAX_UINT256, s),
        ("s-max", r, MAX_UINT256),
        ("r-s-swapped", s, r),
    )
    for label, first, second in scalars:
        builder.add(f"kind1/{label}", 1, pk, d, raw_sig(1, first, second), account)
    x, y = int.from_bytes(pk[:W], "big"), int.from_bytes(pk[W:], "big")
    x_high = x + p256.P if x + p256.P <= MAX_UINT256 else p256.P
    y_high = y + p256.P if y + p256.P <= MAX_UINT256 else p256.P
    keys = (
        ("key-zero", bytes(2 * W)),
        ("key-off-curve", word(x) + word((y + 1) % p256.P)),
        ("key-x-not-reduced", word(x_high) + word(y)),
        ("key-y-not-reduced", word(x) + word(y_high)),
        ("key-negated", word(x) + word(p256.P - y)),
    )
    for label, key in keys:
        builder.add(f"kind1/{label}", 1, key, d, raw_sig(1, r, s), account)
    for label, scalar in (("generator", 1), ("minus-generator", p256.N - 1)):
        secret = word(scalar)
        r_g, s_g = p256.sign(secret, d)
        builder.add(f"kind1/key-{label}", 1, p256.public_key(secret), d, raw_sig(1, r_g, s_g), account)
    # Genuine signatures at the scalar boundaries (V-16): the key is solved from (R, s, d), so the positives
    # are valid, and each negative differs from a valid signature only by the unreduced encoding of one value.
    small = p256_small_x_point()
    for label, s_value in (("s-one", 1), ("s-n-minus-1", p256.N - 1), ("r-small", 5)):
        key, r_value = p256_key_for(small, s_value, d)
        builder.add(f"kind1/{label}-valid", 1, key, d, raw_sig(1, r_value, s_value), account)
    key, r_value = p256_key_for(small, 5, d)
    builder.add("kind1/r-plus-n", 1, key, d, raw_sig(1, r_value + p256.N, 5), account)
    builder.add("kind1/s-plus-n", 1, key, d, raw_sig(1, r_value, 5 + p256.N), account)
    key, d_small, r_small, s_small = p256_signature_for(small)
    builder.add("kind1/key-small-x-valid", 1, key, d_small, raw_sig(1, r_small, s_small), account)
    unreduced = word(small[0] + p256.P) + word(small[1])
    builder.add("kind1/key-x-plus-p", 1, unreduced, d_small, raw_sig(1, r_small, s_small), account)


def gen_sig_webauthn(builder: SigBuilder) -> None:
    """Kind 2: WebAuthn over P-256 with the authenticatorData, clientDataJSON and flags rules."""
    m = builder.material
    sk, pk = p256.keypair(b"sig.verify/webauthn/0")
    cases: tuple[tuple[str, bytes, dict[str, int]], ...] = (
        ("valid", ORIGIN_FIELDS, {}),
        ("ad38", ORIGIN_FIELDS, {"ad_len": 38}),
        ("ad255", ORIGIN_FIELDS, {"ad_len": 255}),
        ("flags-ff", ORIGIN_FIELDS, {"flags": 0xFF}),
        ("cf-empty", b"", {}),
        ("cf-max", b"c" * consts.MAX_CF_LEN, {}),
        ("ad36", ORIGIN_FIELDS, {"ad_len": 36}),
        ("ad256", ORIGIN_FIELDS, {"ad_len": 256}),
        ("flags-up-only", ORIGIN_FIELDS, {"flags": 0x01}),
        ("flags-uv-only", ORIGIN_FIELDS, {"flags": 0x04}),
        ("flags-zero", ORIGIN_FIELDS, {"flags": 0x00}),
    )
    for label, fields, options in cases:
        d, account = m.word(), m.address()
        sig = webauthn.sign(sk, d, fields, **options)
        builder.add(f"kind2/{label}", 2, pk, d, sig, account, mutate=label == "valid")
    d, account = m.word(), m.address()
    signed = webauthn.sign(sk, d, ORIGIN_FIELDS)
    ad = signed.authenticator_data
    high = word(p256.N - int.from_bytes(signed.word1, "big"))
    builder.add("kind2/high-s", 2, pk, d, CurveSig(2, signed.word0, high, ad, ORIGIN_FIELDS), account)
    other = CurveSig(2, signed.word0, signed.word1, ad, ORIGIN_FIELDS + b" ")
    builder.add("kind2/other-fields", 2, pk, d, other, account)
    too_long = CurveSig(2, signed.word0, signed.word1, ad, b"c" * (consts.MAX_CF_LEN + 1))
    builder.add("kind2/cf-above-max", 2, pk, d, too_long, account)
    r_raw, s_raw = p256.sign(sk, d)
    raw = CurveSig(2, r_raw, s_raw, webauthn.authenticator_data(), ORIGIN_FIELDS)
    builder.add("kind2/raw-p256-signature", 2, pk, d, raw, account)


def gen_sig_secp256k1(builder: SigBuilder) -> None:
    """Kinds 3 and 4: EIP-2098 recovery on the digest, or on the EIP-712 typed digest of a readable struct hash.

    For kind 4 the `digest` member of a vector is the struct hash: the dispatcher signs it under the EIP-712
    domain of `account`. A raw signature of that word, and a signature over the former blind envelope
    `GlauxAuthorize(bytes32 digest)` around it, are both invalid.

    The high-s twin `(r, n - s, flipped parity)` of a low-s signature recovers the same
    address. It fits EIP-2098 only when `n - s < 2**255`, a negligible range of s that
    holds `floor(n/2)`, whose twin is `floor(n/2) + 1`. The positives at s = 1 and
    s = floor(n/2) and that twin are built by recovery, so only the s rule decides them;
    `s-half`, `s-half-plus-1` and `s-max` keep the key of another signature and are
    invalid under any s rule.
    """
    m = builder.material
    top = 1 << 255
    for index in range(3):
        sk, address = k1.keypair(f"sig.verify/k1/{index}".encode())
        d, account = m.word(), m.address()
        r_raw, vs_raw = k1.sign(sk, d)
        builder.add(f"kind3/valid-{index}", 3, address, d, raw_sig(3, r_raw, vs_raw), account, mutate=True)
        vs = int.from_bytes(vs_raw, "big")
        builder.add(f"kind3/parity-flipped-{index}", 3, address, d, raw_sig(3, r_raw, vs ^ top), account)
    sk, address = k1.keypair(b"sig.verify/k1/bounds")
    d, account = m.word(), m.address()
    r_raw, vs_raw = k1.sign(sk, d)
    r, vs = int.from_bytes(r_raw, "big"), int.from_bytes(vs_raw, "big")
    parity_bit, half = vs & top, k1.N // 2
    scalars = (
        ("r-zero", 0, vs),
        ("r-n", k1.N, vs),
        ("r-max", MAX_UINT256, vs),
        ("s-zero", r, parity_bit),
        ("s-half", r, parity_bit | half),
        ("s-half-plus-1", r, parity_bit | (half + 1)),
        ("s-max", r, parity_bit | (top - 1)),
    )
    for label, first, second in scalars:
        builder.add(f"kind3/{label}", 3, address, d, raw_sig(3, first, second), account)
    builder.add("kind3/zero-address", 3, consts.ZERO_ADDRESS, d, raw_sig(3, r, vs), account)
    for kind in (3, 4):
        message = d if kind == 3 else digest.eip712_typed_digest(account, d)
        for label, s_value in (("s-one", 1), ("s-half", half)):
            for bit in (0, 1):
                signer = k1_signer_of(message, r, s_value, bit)
                low = (bit << 255) | s_value
                builder.add(f"kind{kind}/{label}-valid-p{bit}", kind, signer, d, raw_sig(kind, r, low), account)
        signer = k1_signer_of(message, r, half, 0)
        if k1_signer_of(message, r, k1.N - half, 1) != signer:
            raise RuntimeError("the high-s twin must recover the signer of the low-s signature")
        builder.add(f"kind{kind}/s-half-high-twin", kind, signer, d, raw_sig(kind, r, top | (k1.N - half)), account)
    for index in range(2):
        sk, address = k1.keypair(f"sig.verify/eip712/{index}".encode())
        d, account = m.word(), m.address()
        r_typed, vs_typed = k1.sign(sk, digest.eip712_typed_digest(account, d))
        builder.add(f"kind4/valid-{index}", 4, address, d, raw_sig(4, r_typed, vs_typed), account, mutate=True)
        r_plain, vs_plain = k1.sign(sk, d)
        builder.add(f"kind4/raw-digest-signature-{index}", 4, address, d, raw_sig(4, r_plain, vs_plain), account)
        builder.add(f"kind3/typed-digest-signature-{index}", 3, address, d, raw_sig(3, r_typed, vs_typed), account)


def gen_digest_birth() -> list[Group]:
    """digest.birth: the four slot indices and the largest index, each field mutated."""
    builder = PureBuilder("digest.birth")
    m = builder.material
    for index in (0, 1, 2, 3, 255):
        pre = {"account": hb(m.address()), "c": hb(m.word()), "index": hx(index), "subject": hb(m.word())}
        builder.family(f"index{index}", pre)
    return builder.groups


def gen_sig_verify() -> list[Group]:
    """sig.verify: valid signatures of every kind, the accepted high-s of P-256, and every range rule."""
    builder = SigBuilder("sig.verify")
    gen_sig_p256(builder)
    gen_sig_webauthn(builder)
    gen_sig_secp256k1(builder)
    for vector_id, pre in FIXED_SIG_INPUTS.items():
        builder.groups.append([builder.one(vector_id, copy.deepcopy(pre))])
    return builder.groups


# ---------------------------------------------------------------------------
# Files.
# ---------------------------------------------------------------------------


def all_groups() -> dict[str, list[Group]]:
    """The vector groups of every op this generator writes, in op id order."""
    produced: dict[str, list[Group]] = {
        "codec.validUntil": gen_valid_until(),
        "codec.hdr": gen_hdr(),
        "codec.curveOpening": gen_curve_opening(),
        "codec.curveSig": gen_curve_sig(),
        "codec.calls": gen_calls(),
        "codec.updateBlock": gen_update_block(),
        "codec.hashOpening": gen_hash_opening(),
        "codec.pqOpening": gen_pq_opening(),
        "codec.pqSig": gen_pq_sig(),
        "codec.pqPair": gen_pq_pair(),
        "codec.reserveTail": gen_reserve_tail(),
        "codec.pqProofs": gen_pq_proofs(),
        "codec.birthCurveProofs": gen_birth_curve_proofs(),
        "codec.birthSegment": gen_birth_segment(),
        "codec.entryPrefix": gen_entry_prefix(),
        "codec.certificate": gen_certificate(),
        vectors.USER_OP_SPLIT: gen_user_op_split(),
        OPERATION: OperationCorpus().build(),
        "commit.slotHash": gen_commit_slot_hash(),
        "commit.keyId": gen_commit_key_id(),
        "commit.pqRoot": gen_commit_pq_root(),
        "commit.x": gen_commit_x(),
        "commit.c": gen_commit_c(),
        "commit.create2Address": gen_commit_create2(),
        "commit.initHash": gen_commit_init_hash(),
        "commit.checkCommitment": gen_commit_check(),
        "commit.withCommitment": gen_commit_with(),
        "state.decode": gen_state_decode(),
        "state.packModule": gen_state_pack(),
        "state.unpackModule": gen_state_unpack(),
        "digest.call": gen_digest_call(),
        "digest.calls": gen_digest_calls(),
        "digest.spend": gen_digest_spend(),
        "digest.userOp": gen_digest_user_op(),
        "digest.message": gen_digest_message(),
        "digest.config": gen_digest_config(),
        "digest.pqCert": gen_digest_pq_cert(),
        "digest.migra": gen_digest_migra(),
        "digest.pqSpend": gen_digest_pq_spend(),
        "digest.pqModule": gen_digest_pq_module(),
        "digest.authorize": gen_digest_authorize(),
        "digest.clientDataJson": gen_digest_client_data(),
        "digest.webauthnMessage": gen_digest_webauthn_message(),
        "digest.userOpHash": gen_digest_user_op_hash(),
        "digest.birth": gen_digest_birth(),
        "sig.verify": gen_sig_verify(),
        "machine.tx": gen_machine.machine_groups(profile=CORPUS_PROFILE),
    }
    if list(produced) != list(vectors.OP_IDS):
        raise RuntimeError("the generator must cover every op id, in op id order")
    return produced


def item_size(item: Json) -> int:
    """Bytes a vector takes inside a file (indented two levels, plus the separator)."""
    text = json.dumps(item, indent=2, ensure_ascii=True)
    return len(text) + 4 * (text.count("\n") + 1) + 2


def render_op(op: str, groups: list[Group]) -> list[tuple[str, bytes, int]]:
    """The file parts of one op: `(relative path, bytes, vector count)`."""
    parts: list[list[Json]] = [[]]
    size = 0
    for group in groups:
        group_size = sum(item_size(item) for item in group)
        if parts[-1] and size + group_size > PART_BUDGET:
            parts.append([])
            size = 0
        parts[-1].extend(group)
        size += group_size
    rendered = []
    directory = op.split(".", 1)[0]
    for number, items in enumerate(parts, 1):
        document = {"format": vectors.FORMAT_VECTORS, "op": op, "seed": hx(seed_of(op)), "vectors": items}
        text = json.dumps(document, indent=2, ensure_ascii=True) + "\n"
        vectors.load_document(text)
        raw = text.encode("ascii")
        if len(raw) > vectors.MAX_FILE_BYTES:
            raise RuntimeError(f"{op} part {number} holds {len(raw)} bytes")
        suffix = "" if len(parts) == 1 else f"-{number}"
        rendered.append((f"{directory}/{stem_of(op)}{suffix}.json", raw, len(items)))
    return rendered


def generate_tree() -> dict[str, bytes]:
    """Every file of the corpus by relative path, MANIFEST.json included."""
    tree: dict[str, bytes] = {}
    entries = []
    for op, groups in all_groups().items():
        for path, raw, count in render_op(op, groups):
            tree[path] = raw
            digest_hex = hb(hashlib.sha256(raw).digest())
            entries.append({"path": path, "sha256": digest_hex, "seed": hx(seed_of(op)), "op": op, "count": hx(count)})
    entries.sort(key=lambda entry: entry["path"])
    manifest = json.dumps({"format": vectors.FORMAT_MANIFEST, "files": entries}, indent=2, ensure_ascii=True) + "\n"
    vectors.load_document(manifest)
    tree[vectors.MANIFEST_NAME] = manifest.encode("ascii")
    tree = dict(sorted(tree.items()))
    require_coverage(tree)
    require_budget(tree)
    return tree


def size_kib(tree: Mapping[str, bytes]) -> dict[str, int]:
    """KiB per top directory of the corpus (MANIFEST.json under "."), counted in whole blocks as `du -sk` does."""
    sizes: dict[str, int] = {}
    for path, raw in tree.items():
        group = path.split("/", 1)[0] if "/" in path else "."
        sizes[group] = sizes.get(group, 0) + -(-len(raw) // DU_BLOCK) * (DU_BLOCK // 1024)
    return dict(sorted(sizes.items()))


def require_budget(tree: Mapping[str, bytes]) -> None:
    """RuntimeError when the corpus exceeds SIZE_BUDGET_KIB."""
    total = sum(size_kib(tree).values())
    if total > SIZE_BUDGET_KIB:
        raise RuntimeError(f"the corpus takes {total} KiB, above the budget of {SIZE_BUDGET_KIB} KiB")


# ---------------------------------------------------------------------------
# Required coverage (schema v3 §4.1, "Required coverage"): every class is looked for in the vector inputs.
# ---------------------------------------------------------------------------

_ZERO_JSON = hb(ZERO)


def _data(row: Json) -> bytes:
    return bytes.fromhex(row["calldata"][2:])


def _offset(row: Json) -> int:
    return int(row["pre"].get("offset", "0x0"), 16)


def _body(row: Json) -> bytes:
    """The input after the framing offset."""
    return _data(row)[_offset(row) :]


def _element(row: Json) -> bytes:
    """The bytes an accepted element vector consumed."""
    return _data(row)[_offset(row) : int(row["expected"]["end"], 16)]


def _uint(text: str) -> int:
    return int(text, 16)


def _nonzero(words: Sequence[str]) -> int:
    """The zero/non-zero pattern of a JSON vector of words."""
    return sum(1 << position for position, word in enumerate(words) if word != _ZERO_JSON)


def _duplicates(words: Sequence[str]) -> bool:
    """Two equal non-zero words."""
    present = [word for word in words if word != _ZERO_JSON]
    return len(set(present)) != len(present)


def _cut_lengths(bodies: Iterable[bytes], element: bytes) -> set[int]:
    """The lengths L < len(element) whose prefix element[:L] is one of `bodies`."""
    return {len(body) for body in bodies if len(body) < len(element) and element.startswith(body)}


def _truncated(elements: Iterable[bytes], bodies: Sequence[bytes], wanted: Callable[[bytes], set[int]]) -> bool:
    """Some accepted element has every truncation `wanted` names among the rejected inputs."""
    return any(wanted(element) <= _cut_lengths(bodies, element) for element in elements)


def _first_index_fault(tail: bytes, mask: int) -> tuple[int, int] | None:
    """(position, index read) of the first proof of a list whose index is not the expected one."""
    for position, expected in enumerate(encoding.mask_positions(mask)):
        at = position * PROOF_LEN
        if len(tail) <= at:
            return None
        if tail[at] != expected:
            return position, tail[at]
    return None


def _epoch_rule_broken(raw: bytes) -> bool:
    """A complete `pqEpoch ‖ keyId × 4` whose epoch disagrees with its zero pattern."""
    if len(raw) < consts.PQ_OPENING_LEN:
        return False
    return (raw[4 : consts.PQ_OPENING_LEN] == bytes(consts.PQ_SLOTS * W)) != (raw[:4] == bytes(4))


def _curve_fault(body: bytes, n: int) -> tuple[str, int] | None:
    """The first grammar fault of `n` birth curve proofs: (field, value read), or None."""
    position = 0
    for _ in range(n):
        if position >= len(body):
            return "short", position
        kind = body[position]
        if kind not in consts.KINDS:
            return "kind", kind
        position += 1 + consts.key_length(kind)
        if kind == consts.KIND_P256_WEBAUTHN:
            if position >= len(body):
                return "short", position
            ad_len = body[position]
            if not consts.MIN_AD_LEN <= ad_len <= consts.MAX_AD_LEN:
                return "adLen", ad_len
            position += 1 + ad_len
            if position + 2 > len(body):
                return "short", position
            cf_len = int.from_bytes(body[position : position + 2], "big")
            if cf_len > consts.MAX_CF_LEN:
                return "cfLen", cf_len
            position += 2 + cf_len
        position += 2 * W
    return ("short", position) if position > len(body) else None


#: The entry points of the machine that parse a PQ proof list, by the names of the callvalue matrix.
TRAILING_ENTRIES = (
    "SEL_INIT",
    "SEL_CONFIG",
    "SEL_UPDATE_SPEND",
    "SEL_PQ_CERT",
    "SEL_MIGRA",
    "ABI_VALIDATE_USER_OP",
    "ABI_DECODE_VALIDATION",
    "GLAUX_ENTRY",
)
_TRAILING_COMPACT = ("SEL_INIT", "SEL_CONFIG", "SEL_UPDATE_SPEND", "SEL_PQ_CERT", "SEL_MIGRA")
_VALIDATE_TYPES = (consts.PACKED_USER_OPERATION, "bytes32", "uint256")
_DECODE_TYPES = ("uint8", "bytes", "bytes", "bytes32")
_VALIDATION_FAILED_JSON = hb((1).to_bytes(W, "big"))


def _is_error(returndata: str, name: str) -> bool:
    """`returndata` (JSON bytes) is exactly the custom error `name`."""
    code = error_from_returndata(bytes.fromhex(returndata[2:]))
    return code is not None and code.solidity_name == name


def _appended(before: bytes, after: bytes) -> bool:
    """`after` is `before` with exactly one byte appended."""
    return len(after) == len(before) + 1 and after.startswith(before)


def _operation_carries_proofs(data: bytes) -> bool:
    """A compact calldata that parses (with either certificate opening) and encodes at least one proof."""
    for mode_pq in (False, True):
        try:
            return proof_count(encoding.parse_operation(data, mode_pq=mode_pq)) > 0
        except GlauxError:
            continue
    return False


def _signature_carries_proofs(signature: bytes) -> bool:
    """An ERC-4337 signature whose birth suffix encodes at least one proof."""
    try:
        return proof_count(encoding.parse_user_op_signature(signature)) > 0
    except GlauxError:
        return False


def _entry_segment_extended(before: bytes, after: bytes) -> bool:
    """`after` is the Entry input `before` with one byte appended to its proof-carrying segment and birthLen + 1."""
    head = consts.ENTRY_HEAD_LEN
    try:
        prefix, end = encoding.parse_entry_prefix(before, 0)
    except GlauxError:
        return False
    if prefix.birth is None or not proof_count(prefix.birth):
        return False
    return (
        len(after) == len(before) + 1
        and after[: head - 2] == before[: head - 2]
        and int.from_bytes(after[head - 2 : head], "big") == prefix.birth_len + 1
        and after[head:end] == before[head:end]
        and after[end + 1 :] == before[end:]
    )


def _trailing_entry(base: Json, row: Json) -> str | None:
    """The entry point at which `row` is the accepted `base` input with one byte appended to its proofs, rejected.

    Compact selectors, decodeValidation and the Entry revert with BadEncoding; validateUserOp returns 1 with a
    BadEncoding frame below it (the birth CALL or the decodeValidation STATICCALL).
    """
    before, after, expected = _data(base), _data(row), row["expected"]
    rejected = expected["status"] == "revert" and _is_error(expected["returndata"], "BadEncoding")
    if base["ctx"]["action"]["to"] == base["pre"]["world"]["components"]["entry"]:
        return "GLAUX_ENTRY" if rejected and _entry_segment_extended(before, after) else None
    selector = before[: consts.SELECTOR_LENGTH]
    name = consts.SELECTOR_NAMES.get(selector) or consts.ABI_SELECTOR_NAMES.get(selector)
    if name in _TRAILING_COMPACT:
        return name if rejected and _appended(before, after) and _operation_carries_proofs(before) else None
    try:
        if name == "ABI_VALIDATE_USER_OP":
            op_b, *rest_b = external.abi_args(before, _VALIDATE_TYPES)
            op_a, *rest_a = external.abi_args(after, _VALIDATE_TYPES)
            frames = [frame["output"] for frame in expected["frames"]]
            failed = expected["status"] == "success" and expected["returndata"] == _VALIDATION_FAILED_JSON
            same = tuple(op_a[:8]) == tuple(op_b[:8]) and rest_a == rest_b
            if failed and same and _appended(op_b[8], op_a[8]) and _signature_carries_proofs(op_b[8]):
                return name if any(_is_error(output, "BadEncoding") for output in frames) else None
        elif name == "ABI_DECODE_VALIDATION":
            mode, call_b, sig_b, hash_b = external.abi_args(before, _DECODE_TYPES)
            mode_a, call_a, sig_a, hash_a = external.abi_args(after, _DECODE_TYPES)
            same = mode == mode_a == 1 and call_a == call_b and hash_a == hash_b
            if rejected and same and _appended(sig_b, sig_a) and _signature_carries_proofs(sig_b):
                return name
    except OracleModelError:
        return None
    return None


class Coverage:
    """The vectors of a corpus by op id and the required classes not found in them."""

    def __init__(self, tree: Mapping[str, bytes]) -> None:
        """Read every vector file of `tree`."""
        self.rows: dict[str, list[Json]] = {}
        for path, raw in tree.items():
            if path != vectors.MANIFEST_NAME:
                document = json.loads(raw)
                self.rows.setdefault(document["op"], []).extend(document["vectors"])
        self.missing: list[str] = []

    def need(self, condition: bool, name: str) -> None:
        """Record `name` as missing unless `condition`."""
        if not condition:
            self.missing.append(name)

    def ok(self, op: str) -> list[Json]:
        """The accepted vectors of `op`."""
        return [row for row in self.rows.get(op, []) if row["expected"]["status"] == "ok"]

    def errors(self, op: str) -> list[Json]:
        """The rejected vectors of `op`."""
        return [row for row in self.rows.get(op, []) if row["expected"]["status"] == "error"]

    def pq_proofs(self) -> None:
        """codec.pqProofs."""
        op = "codec.pqProofs"
        ok, errors = self.ok(op), self.errors(op)
        self.need({_uint(row["pre"]["mask"]) for row in ok} >= set(range(16)), f"{op}: every mask 0..15 accepted")
        found = set()
        for row in errors:
            mask = _uint(row["pre"]["mask"])
            fault = _first_index_fault(_body(row), mask) if mask < 16 else None
            if fault is not None:
                found.add((mask, *fault))
        wanted = {
            (mask, position, value)
            for mask in range(1, 16)
            for position, bit in enumerate(encoding.mask_positions(mask))
            for value in INDEX_FAULTS
            if value != bit
        }
        absent = sorted(wanted - found)
        self.need(not absent, f"{op}: {len(absent)} index changes (mask, position, index) absent, first {absent[:3]}")
        by_mask: dict[int, list[bytes]] = {}
        for row in errors:
            by_mask.setdefault(_uint(row["pre"]["mask"]), []).append(_body(row))

        def wanted_cuts(mask: int, element: bytes) -> set[int]:
            starts = [proof * PROOF_LEN + delta for proof in range(len(element) // PROOF_LEN) for delta in (0, 1, 33)]
            return {0} | {length for length in around([*starts, len(element)]) if 0 <= length < len(element)}

        self.need(
            any(
                mask and wanted_cuts(mask, _element(row)) <= _cut_lengths(by_mask.get(mask, []), _element(row))
                for row in ok
                for mask in [_uint(row["pre"]["mask"])]
            ),
            f"{op}: truncation at 0 and at each proof field boundary ±1",
        )
        self.need(
            any(_uint(row["pre"]["mask"]) and len(_body(row)) == len(_element(row)) + 1 for row in ok),
            f"{op}: one extra byte after a non-empty list",
        )
        self.need({0, 1, 37} <= {_offset(row) for row in ok}, f"{op}: offsets 0, 1 and 37")

    def reserve_tail(self) -> None:
        """codec.reserveTail."""
        op = "codec.reserveTail"
        ok, errors = self.ok(op), self.errors(op)
        values = [row["expected"]["value"] for row in ok]
        pairs = [(value["oldPqOpening"]["keyIds"], value["newKeyIds"]) for value in values]
        patterns = {(_nonzero(old), _nonzero(new)) for old, new in pairs}
        self.need(patterns >= set(itertools.product(range(16), repeat=2)), f"{op}: every (V, W) zero pattern pair")
        slots = range(consts.PQ_SLOTS)
        self.need(
            any(new[i] == old[i] != _ZERO_JSON for old, new in pairs for i in slots), f"{op}: W[i] == V[i] accepted"
        )
        self.need(
            any(new[i] == old[k] != _ZERO_JSON for old, new in pairs for i in slots for k in slots if i != k),
            f"{op}: W[i] == V[k] with k != i accepted",
        )
        self.need(any(_duplicates(new) for _, new in pairs), f"{op}: duplicates in W accepted")
        self.need(any(_duplicates(old) for old, _ in pairs), f"{op}: duplicates in V accepted")
        bodies = [_body(row) for row in errors]
        self.need(any(_epoch_rule_broken(body) for body in bodies), f"{op}: epoch rule violation of oldPqOpening")
        heads = [_element(row) for row in ok if row["expected"]["value"]["mask"] == "0x0"]
        self.need(_truncated(heads, bodies, lambda e: set(range(len(e)))), f"{op}: every truncation of the head")
        head = consts.PQ_OPENING_LEN + consts.PQ_SLOTS * W
        faults = 0
        for body in bodies:
            if len(body) > head and not _epoch_rule_broken(body):
                old_ids = [body[4 + j * W : 4 + (j + 1) * W] for j in slots]
                new_ids = [body[consts.PQ_OPENING_LEN + j * W : consts.PQ_OPENING_LEN + (j + 1) * W] for j in slots]
                faults += _first_index_fault(body[head:], encoding.reserve_mask(old_ids, new_ids)) is not None
        self.need(faults > 0, f"{op}: proof index mutations")

    def birth_curve_proofs(self) -> None:
        """codec.birthCurveProofs."""
        op = "codec.birthCurveProofs"
        ok, errors = self.ok(op), self.errors(op)
        seen = {tuple(_uint(proof["kind"]) for proof in row["expected"]["value"]["proofs"]) for row in ok}
        wanted = {kinds for n in (3, 4) for kinds in itertools.product(consts.KINDS, repeat=n)}
        self.need(wanted <= seen, f"{op}: every kind combination for n 3 and 4")
        sigs = [
            proof["sig"]
            for row in ok
            for proof in row["expected"]["value"]["proofs"]
            if _uint(proof["kind"]) == consts.KIND_P256_WEBAUTHN
        ]
        ad = {len(sig["authenticatorData"]) // 2 - 1 for sig in sigs}
        cf = {len(sig["clientDataFields"]) // 2 - 1 for sig in sigs}
        self.need({consts.MIN_AD_LEN, consts.MAX_AD_LEN} <= ad, f"{op}: adLen 37 and 255 accepted")
        self.need({0, consts.MAX_CF_LEN} <= cf, f"{op}: cfLen 0 and the maximum accepted")
        faults = {_curve_fault(_body(row), _uint(row["pre"]["n"])) for row in errors}
        for fault in (
            ("kind", 0),
            ("kind", 5),
            ("kind", 255),
            ("kind", 0x11),
            ("adLen", consts.MIN_AD_LEN - 1),
            ("cfLen", consts.MAX_CF_LEN + 1),
        ):
            self.need(fault in faults, f"{op}: {fault[0]} {fault[1]} rejected")
        minimum = [
            _element(row)
            for row in ok
            if _uint(row["pre"]["n"]) == 3
            and all(proof["kind"] == "0x3" for proof in row["expected"]["value"]["proofs"])
        ]
        bodies = [_body(row) for row in errors if _uint(row["pre"]["n"]) == 3]
        self.need(_truncated(minimum, bodies, lambda e: set(range(len(e)))), f"{op}: every truncation of (3, 3, 3)")

    def birth_segment(self) -> None:
        """codec.birthSegment."""
        op = "codec.birthSegment"
        ok, errors = self.ok(op), self.errors(op)
        values = [row["expected"]["value"] for row in ok]
        self.need({_uint(v["opening"]["n"]) for v in values} >= {0, 3, 4}, f"{op}: native and hybrid births accepted")
        self.need({_uint(v["pqMask"]) for v in values} >= set(range(16)), f"{op}: every pqMask 0..15 accepted")
        epochs = {_uint(v["opening"]["pqEpoch"]) for v in values if v["pqMask"] != "0x0"}
        self.need({2, consts.MAX_PQ_EPOCH} <= epochs, f"{op}: epochs 2 and 2^32-1 with a non-zero vector accepted")
        self.need(any(v["opening"]["salt"] != _ZERO_JSON for v in values), f"{op}: a non-zero salt accepted")
        self.need(any(_duplicates(v["opening"]["keyIds"]) for v in values), f"{op}: duplicate keyIds accepted")
        bodies = [_body(row) for row in errors]
        self.need({body[0] for body in bodies if body} >= {0, 1, 2, 5, 255}, f"{op}: n 0, 1, 2, 5 and 255 rejected")
        self.need(
            any(body and body[0] in (3, 4) and _epoch_rule_broken(body[1 + body[0] * W :]) for body in bodies),
            f"{op}: epoch rule violations rejected",
        )
        elements = [_element(row) for row in ok]
        minimum = [element for element in elements if len(element) == MIN_BIRTH_SEGMENT]
        self.need(_truncated(minimum, bodies, lambda e: set(range(len(e)))), f"{op}: every truncation of 516 bytes")

        def boundaries(element: bytes) -> set[int]:
            points = field_starts(encoding.layout(encoding.parse_birth_segment(element, 0)[0]))
            return {length for length in around(points) if 0 <= length < len(element)}

        full = [_element(row) for row in ok if row["expected"]["value"]["pqMask"] == "0xf"]
        self.need(_truncated(full, bodies, boundaries), f"{op}: field boundaries ±1 of a segment with pqMask 15")

    def entry_prefix(self) -> None:
        """codec.entryPrefix."""
        op = "codec.entryPrefix"
        ok, errors = self.ok(op), self.errors(op)
        head = consts.ENTRY_HEAD_LEN
        for row in ok:
            value, end = row["expected"]["value"], _uint(row["expected"]["end"])
            if not end == _uint(value["accountDataOffset"]) == _offset(row) + head + _uint(value["birthLen"]):
                self.missing.append(f"{op}: {row['id']}: end and accountDataOffset are not offset + 34 + birthLen")
        empty = [len(_body(row)) for row in ok if row["expected"]["value"]["birthLen"] == "0x0"]
        self.need(head in empty, f"{op}: birthLen 0 without trailing bytes")
        self.need(any(length > head for length in empty), f"{op}: birthLen 0 with trailing bytes")
        shapes = {
            (_uint(birth["opening"]["n"]), _uint(birth["pqMask"]))
            for row in ok
            for birth in [row["expected"]["value"]["birth"]]
            if birth is not None
        }
        self.need(shapes >= {(3, 0), (3, 1), (4, 0), (4, 1)}, f"{op}: exact birthLen for n 3 and 4, pqMask 0 and 1")
        bodies = [_body(row) for row in errors]
        faults = set()
        for body in bodies:
            if len(body) < head:
                continue
            declared = int.from_bytes(body[head - 2 : head], "big")
            faults.add(("len", declared))
            try:
                actual = encoding.parse_birth_segment(body, head)[1] - head
            except GlauxError:
                continue
            faults.add(("delta", declared - actual))
        for fault in (
            *(("delta", delta) for delta in (-1, 1, -32, 32, -64, 64)),
            ("len", consts.HASH_OPENING_LEN_3),
            ("len", consts.HASH_OPENING_LEN_4),
            ("len", 0xFFFF),
        ):
            self.need(fault in faults, f"{op}: birthLen {fault[0]} {fault[1]} rejected")
        self.need({len(body) for body in bodies if len(body) < head} == set(range(head)), f"{op}: every head cut")
        self.need({0, 1, 37} <= {_offset(row) for row in ok}, f"{op}: offsets 0, 1 and 37 accepted")

    def certificate(self) -> None:
        """codec.certificate."""
        op = "codec.certificate"
        ok, errors = self.ok(op), self.errors(op)
        self.need({row["pre"]["modePq"] for row in ok} == {False, True}, f"{op}: modePq false and true")
        values = [row["expected"]["value"] for row in ok]
        self.need({_uint(v["newMask"]) for v in values} >= set(range(16)), f"{op}: every newMask 0..15 accepted")
        pairs = [((v["pqOpening"] or v["hashOpening"])["keyIds"], v["newKeyIds"]) for v in values]
        slots = range(consts.PQ_SLOTS)
        self.need(any(new[j] == old[j] != _ZERO_JSON for old, new in pairs for j in slots), f"{op}: a kept key")
        self.need(
            any(new[j] != _ZERO_JSON and new[j] in old and new[j] != old[j] for old, new in pairs for j in slots),
            f"{op}: a moved key",
        )
        faults = set()
        for row in errors:
            body, mode_pq = _body(row), row["pre"]["modePq"]
            try:
                opening, at = (encoding.parse_pq_opening if mode_pq else encoding.parse_hash_opening)(body, 0)
                ids = [body[at + j * W : at + (j + 1) * W] for j in slots]
                _, start = encoding.parse_pq_pair(body, at + consts.PQ_SLOTS * W)
            except GlauxError:
                continue
            positions = encoding.mask_positions(encoding.new_key_mask(opening.key_ids, ids))
            tail = body[start:]
            if not positions:
                continue
            if len(tail) < len(positions) * PROOF_LEN:
                faults.add("missing" if len(tail) % PROOF_LEN == 0 else "short")
                continue
            read = [tail[k * PROOF_LEN] for k in range(len(positions))]
            faults.add("out-of-order" if sorted(read) == list(positions) and read != list(positions) else "index")
        for fault in ("missing", "out-of-order", "index"):
            self.need(fault in faults, f"{op}: proof {fault} rejected")

        def head_cuts(row: Json) -> bool:
            element = _element(row)
            value = encoding.parse_certificate(element, 0, row["pre"]["modePq"])[0]
            segments = encoding.layout(value)
            starts = field_starts(segments)
            names = ("new_key_id0", "pair/a/index", "pair/b/index")
            points = [starts[index] for index, (path, _) in enumerate(segments) if path in names]
            points.append(len(element) - len(value.proofs) * PROOF_LEN)
            wanted = {length for length in around(points, (-1, 0)) if 0 <= length < len(element)}
            bodies = [_body(e) for e in errors if e["pre"]["modePq"] == row["pre"]["modePq"]]
            return wanted <= _cut_lengths(bodies, element)

        self.need(any(head_cuts(row) for row in ok), f"{op}: truncation at the certificate head boundaries")

    def user_op_split(self) -> None:
        """codec.userOpSplit."""
        op = vectors.USER_OP_SPLIT
        ok, errors = self.ok(op), self.errors(op)
        shapes, suffixes, prefixes = set(), set(), []
        for row in ok:
            data, length = _data(row), _uint(row["expected"]["value"]["prefixLength"])
            wrapper = encoding.parse_wrapper_signature(data[:length])
            shapes.add((wrapper.opening.n, wrapper.opening.kind0, wrapper.opening.kind1))
            suffixes.add(len(data) - length)
            try:
                if encoding.parse_birth_segment(data, length)[1] == len(data):
                    suffixes.add("birth")
            except GlauxError:
                pass
            prefixes.append((data[:length], field_starts(encoding.layout(wrapper))[:-1]))
        wanted = {(n, a, b) for n in (3, 4) for a in consts.KINDS for b in consts.KINDS}
        self.need(shapes >= wanted, f"{op}: n 3 and 4 with every kind pair")
        self.need({0, 1, "birth"} <= suffixes, f"{op}: no suffix, a 1-byte suffix and a birth segment suffix")
        bodies = [_data(row) for row in errors]
        self.need(
            any(set(starts) <= _cut_lengths(bodies, prefix) for prefix, starts in prefixes),
            f"{op}: prefix truncation at each field boundary",
        )

    def update_block_tails(self) -> None:
        """codec.updateBlock: an accepted op 4 vector carries oldPqOpening and one proof per reserveMask(V, W) bit."""
        op = "codec.updateBlock"
        for row in self.ok(op):
            value = row["expected"]["value"]
            if value.get("op") != hx(consts.OP_INIT_RESERVE):
                continue
            old, proofs, new = value.get("oldPqOpening"), value.get("reserveProofs"), value.get("newKeyIds")
            if not isinstance(old, dict) or not isinstance(proofs, list) or not isinstance(new, list):
                self.missing.append(f"{op}: {row['id']}: an op 4 vector without oldPqOpening and reserveProofs")
                continue
            old_ids = [bytes.fromhex(word[2:]) for word in old.get("keyIds", [])]
            new_ids = [bytes.fromhex(word[2:]) for word in new]
            if len(old_ids) != consts.PQ_SLOTS or len(new_ids) != consts.PQ_SLOTS:
                self.missing.append(f"{op}: {row['id']}: an op 4 vector without the two PQ vectors")
                continue
            positions = list(encoding.mask_positions(encoding.reserve_mask(old_ids, new_ids)))
            if [_uint(proof["index"]) for proof in proofs] != positions:
                self.missing.append(f"{op}: {row['id']}: reserveProofs disagree with reserveMask(V, W)")

    def machine_trailing(self) -> None:
        """machine.tx: per entry point that parses a PQ proof list, an accepted input plus one byte is BadEncoding."""
        op = vectors.MACHINE_OP
        rows = self.rows.get(op, [])
        by_id = {row["id"]: row for row in rows}
        found = set()
        for row in rows:
            mutation = vectors.parse_machine_mutation(row["id"])
            if mutation is None or mutation.field_path != ("calldata",):
                continue
            base = by_id.get(mutation.base)
            if base is not None and base["expected"]["status"] == "success":
                entry = _trailing_entry(base, row)
                if entry is not None:
                    found.add(entry)
        for entry in TRAILING_ENTRIES:
            self.need(entry in found, f"{op}: {entry}: one byte after an accepted input carrying proofs is BadEncoding")

    def pqproof_ids(self) -> None:
        """Every accepted vector whose input carries proof bytes has the `/pqproof/` segment in its id."""
        mark = f"/{PQPROOF}/"
        lists = {
            "codec.pqProofs": lambda v: v["proofs"],
            "codec.reserveTail": lambda v: v["proofs"],
            "codec.birthSegment": lambda v: v["pqProofs"],
            "codec.entryPrefix": lambda v: v["birth"]["pqProofs"] if v["birth"] else [],
            "codec.certificate": lambda v: v["proofs"],
            "codec.updateBlock": lambda v: v.get("reserveProofs") or [],
        }
        for op, proofs in lists.items():
            for row in self.ok(op):
                if proofs(row["expected"]["value"]) and mark not in row["id"]:
                    self.missing.append(f"{op}: {row['id']} carries proofs without {mark}")
        for row in self.ok(OPERATION):
            form, data = row["pre"]["form"], _data(row)
            if form == "wrapperSignature":
                continue
            if form == "userOpSignature":
                value: object = encoding.parse_user_op_signature(data)
            else:
                value = encoding.parse_operation(data, mode_pq=row["pre"]["modePq"])
            if proof_count(value) and mark not in row["id"]:
                self.missing.append(f"{OPERATION}: {row['id']} carries proofs without {mark}")


def require_coverage(tree: Mapping[str, bytes]) -> None:
    """The required coverage of vector schema v3 (§4.1) on a generated corpus; RuntimeError naming each empty class.

    The classes are recognised from the vector inputs and the accepted values, never from vector ids;
    the `/pqproof/` id rule of §2 is checked on every accepted vector that carries proof bytes. Two more
    classes: every accepted op 4 block of `codec.updateBlock` carries its old PQ opening and the proofs of
    its reserve mask; and `machine.tx` holds, for every entry point of TRAILING_ENTRIES, an accepted input
    carrying proofs whose one-byte extension is BadEncoding (an element parser accepts trailing bytes,
    the machine never does).
    """
    coverage = Coverage(tree)
    for op in vectors.V3_OPS:
        if not coverage.rows.get(op):
            coverage.missing.append(f"{op}: no vector")
    coverage.pq_proofs()
    coverage.reserve_tail()
    coverage.birth_curve_proofs()
    coverage.birth_segment()
    coverage.entry_prefix()
    coverage.certificate()
    coverage.user_op_split()
    coverage.update_block_tails()
    coverage.machine_trailing()
    coverage.pqproof_ids()
    if coverage.missing:
        raise RuntimeError("the required coverage is incomplete: " + "; ".join(coverage.missing))


def owned_files(root: Path) -> set[str]:
    """Relative paths of the files under `root` that this generator owns."""
    found = set()
    for group in OWN_GROUPS:
        directory = root / group
        if directory.is_dir():
            found.update(path.relative_to(root).as_posix() for path in directory.rglob("*") if path.is_file())
    if (root / vectors.MANIFEST_NAME).is_file():
        found.add(vectors.MANIFEST_NAME)
    return found


def write_tree(root: Path, tree: dict[str, bytes]) -> None:
    """Write the corpus under `root`, removing stale files of the owned directories only."""
    for stale in sorted(owned_files(root) - set(tree)):
        (root / stale).unlink()
    for path, raw in tree.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


def differences(root: Path, tree: dict[str, bytes]) -> list[str]:
    """Relative paths whose bytes differ between `root` and the regenerated corpus (missing or extra included)."""
    changed = []
    for path in sorted(owned_files(root) | set(tree)):
        target = root / path
        if path not in tree or not target.is_file() or target.read_bytes() != tree[path]:
            changed.append(path)
    return changed


def sequence_differences(root: Path, tree: dict[str, bytes]) -> list[str]:
    """Sequence files whose bytes differ between `root` and the regenerated set (missing or extra included)."""
    present = {path.name for path in root.glob("*.json")} if root.is_dir() else set()
    changed = []
    for name in sorted(present | set(tree)):
        target = root / name
        if name not in tree or not target.is_file() or target.read_bytes() != tree[name]:
            changed.append(f"{SEQUENCE_DIR}/{name}")
    return changed


def write_sequences(root: Path, tree: dict[str, bytes]) -> None:
    """Write the sequence files under `root`, removing stale `.json` files there."""
    root.mkdir(parents=True, exist_ok=True)
    for stale in sorted({path.name for path in root.glob("*.json")} - set(tree)):
        (root / stale).unlink()
    for name, raw in tree.items():
        (root / name).write_bytes(raw)


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Generate the parity vectors of the pure layer.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--out", type=Path, help="output directory (default: test/vectors)")
    mode.add_argument("--check", action="store_true", help="compare test/vectors with a fresh generation")
    args = parser.parse_args(argv)
    try:
        tree = generate_tree()
        sequences = gen_machine.sequence_tree(profile=CORPUS_PROFILE)
    except (GlauxError, VectorFormatError, RuntimeError, ValueError) as exc:
        print(f"{TOOL}: generation failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    count = len(tree) - 1
    if args.check:
        changed = differences(DEFAULT_OUT, tree) + sequence_differences(DEFAULT_OUT.parent / SEQUENCE_DIR, sequences)
        for path in changed:
            print(f"{TOOL}: differs: {path}", file=sys.stderr)
        if changed:
            return EXIT_DIFF
        print(f"{TOOL}: {count} vector files, the manifest and {len(sequences)} sequences match")
        return EXIT_OK
    out = args.out or DEFAULT_OUT
    try:
        write_tree(out, tree)
        write_sequences(out.parent / SEQUENCE_DIR, sequences)
    except OSError as exc:
        print(f"{TOOL}: cannot write the corpus: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"{TOOL}: wrote {count} vector files, the manifest and {len(sequences)} sequences")
    sizes = size_kib(tree)
    for group, kib in sizes.items():
        print(f"{TOOL}: {group}: {kib} KiB")
    print(f"{TOOL}: total {sum(sizes.values())} KiB of {SIZE_BUDGET_KIB} KiB")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
