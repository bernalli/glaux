"""Compact calldata grammar of the account (spec §5.6): element values, parsers and encoders.

Every element has a frozen dataclass, a parser `parse_<element>(data, offset, ...)`
returning `(value, end)` and an encoder `encode_<element>(value)`. The dataclasses
check only the Python types of their fields, so that malformed values can be built
on purpose (the signature validators must answer False on them, never raise).

Parsers follow two strict decoding rules before reading a field: they
check that it lies inside the data, and they validate each field while reading it.
The first violation in byte order raises `GlauxError(BAD_ENCODING)`; a parser
raises no other contract error and checks nothing the element table does not list
(expiry, distinct keys, PQ authority, index rules of ADD and REMOVE and the zero
candidate address belong to the machine).

`parse_operation` and `parse_wrapper_signature` apply the element parsers in body
order and require the whole input to be consumed. They give a grammar verdict
only: the machine interleaves state and commitment checks with the same readers.

Encoders refuse values that the parser would not give back exactly (ValueError),
and `layout` splits an encoding into named fields, which the vector generator
uses to mutate one field at a time.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, fields
from typing import ClassVar

from . import commitment, consts
from .errors import ErrorCode, GlauxError, require_bytes, require_int


def _check_tuple(name: str, value: object, item_type: type) -> None:
    """Require a tuple whose items all have exactly `item_type`."""
    if type(value) is not tuple:
        raise TypeError(f"{name} must be a tuple, not {type(value).__name__}")
    for index, item in enumerate(value):
        if type(item) is not item_type:
            raise TypeError(f"{name}[{index}] must be {item_type.__name__}, not {type(item).__name__}")


@dataclass(frozen=True, slots=True)
class _TupleOf:
    """Field spec: a tuple whose items all have exactly `item_type`."""

    item_type: type


@dataclass(frozen=True, slots=True)
class _OneOf:
    """Field spec: a value whose type is exactly one of `types` (None stands for the None value)."""

    types: tuple[type | None, ...]


_FieldSpec = type | _TupleOf | _OneOf


def _check_fields(value: object, specs: dict[str, _FieldSpec]) -> None:
    """Check the Python type of every dataclass field of `value` against its spec."""
    for item in fields(value):  # type: ignore[arg-type]
        spec = specs[item.name]
        current = getattr(value, item.name)
        if spec is int:
            require_int(item.name, current)
        elif spec is bytes:
            require_bytes(item.name, current)
        elif isinstance(spec, _TupleOf):
            _check_tuple(item.name, current, spec.item_type)
        elif isinstance(spec, _OneOf):
            if not any(current is None if kind is None else type(current) is kind for kind in spec.types):
                names = " or ".join("None" if kind is None else kind.__name__ for kind in spec.types)
                raise TypeError(f"{item.name} must be {names}, not {type(current).__name__}")
        elif type(current) is not spec:
            raise TypeError(f"{item.name} must be {spec.__name__}, not {type(current).__name__}")


@dataclass(frozen=True, slots=True)
class ValidUntil:
    """The 5-byte expiry of a spend or a wrapper signature (zero is grammatical; the machine rejects it)."""

    valid_until: int

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"valid_until": int})


@dataclass(frozen=True, slots=True)
class Hdr:
    """The opening header: `n` slots (3 or 4) and the two revealed positions `i0 < i1`."""

    n: int
    i0: int
    i1: int

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"n": int, "i0": int, "i1": int})


@dataclass(frozen=True, slots=True)
class CurveOpening:
    """Curve opening: header, two revealed keys, opaque slot hashes, X and the derived commitment `c`.

    `slot_hashes` has `n` entries; the revealed positions hold `slot_hash(kind, key)`.
    """

    n: int
    i0: int
    i1: int
    kind0: int
    key0: bytes
    kind1: int
    key1: bytes
    slot_hashes: tuple[bytes, ...]
    x: bytes
    c: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "n": int,
                "i0": int,
                "i1": int,
                "kind0": int,
                "key0": bytes,
                "kind1": int,
                "key1": bytes,
                "slot_hashes": _TupleOf(bytes),
                "x": bytes,
                "c": bytes,
            },
        )


@dataclass(frozen=True, slots=True)
class CurveSig:
    """A curve signature: the final words (`r`, `s` or `r`, `vs`) and, for kind 2 only, the WebAuthn fields."""

    kind: int
    word0: bytes
    word1: bytes
    authenticator_data: bytes
    client_data_fields: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {"kind": int, "word0": bytes, "word1": bytes, "authenticator_data": bytes, "client_data_fields": bytes},
        )


@dataclass(frozen=True, slots=True)
class Call:
    """One signed call: target, value in wei, positive gas budget and calldata."""

    to: bytes
    value: int
    min_call_gas: int
    data: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"to": bytes, "value": int, "min_call_gas": int, "data": bytes})
        if not 1 <= self.min_call_gas < 1 << 32:
            raise ValueError("minCallGas must be a positive uint32")


@dataclass(frozen=True, slots=True)
class Calls:
    """The ordered calls of a spend (0 to 255)."""

    calls: tuple[Call, ...]

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"calls": _TupleOf(Call)})


@dataclass(frozen=True, slots=True)
class HashOpening:
    """Hash opening: `n` slot hashes, the PQ vector and its epoch, the salt, and the derived pqRoot, X and c."""

    n: int
    slot_hashes: tuple[bytes, ...]
    pq_epoch: int
    key_ids: tuple[bytes, ...]
    salt: bytes
    pq_root: bytes
    x: bytes
    c: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "n": int,
                "slot_hashes": _TupleOf(bytes),
                "pq_epoch": int,
                "key_ids": _TupleOf(bytes),
                "salt": bytes,
                "pq_root": bytes,
                "x": bytes,
                "c": bytes,
            },
        )


@dataclass(frozen=True, slots=True)
class PqOpening:
    """PQ opening (132 bytes): the PQ vector, its epoch and the derived pqRoot; compared with the anchor only."""

    pq_epoch: int
    key_ids: tuple[bytes, ...]
    pq_root: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"pq_epoch": int, "key_ids": _TupleOf(bytes), "pq_root": bytes})


@dataclass(frozen=True, slots=True)
class PqSig:
    """One leg of a PQ pair: the reserve position, the SLH-DSA public key and the signature."""

    index: int
    pk: bytes
    sig: bytes

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"index": int, "pk": bytes, "sig": bytes})


@dataclass(frozen=True, slots=True)
class PqPair:
    """Two PQ signatures; their authority (PD-04) is checked by `slh.pq_pair_verify`, not by the grammar."""

    a: PqSig
    b: PqSig

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"a": PqSig, "b": PqSig})


@dataclass(frozen=True, slots=True)
class UpdateBlock:
    """A configuration block.

    Absent tails: `new_kind` 0, `new_key` b"", `possession_sig` None, `new_key_ids` (),
    `old_pq_opening` None and `reserve_proofs` (). INIT_RESERVE carries the old PQ opening
    (V), the new vector (W) as `new_key_ids` and one proof per position of `reserve_mask(V, W)`.
    """

    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig
    op: int
    index: int
    pq_root: bytes
    old_salt: bytes
    new_salt: bytes
    new_kind: int
    new_key: bytes
    possession_sig: CurveSig | None
    new_key_ids: tuple[bytes, ...]
    old_pq_opening: PqOpening | None
    reserve_proofs: tuple[PqSig, ...]
    module: bytes = consts.ZERO_ADDRESS
    module_code_hash: bytes = consts.ZERO_WORD
    init_policy_hash: bytes = consts.ZERO_WORD

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "opening": CurveOpening,
                "sig0": CurveSig,
                "sig1": CurveSig,
                "op": int,
                "index": int,
                "pq_root": bytes,
                "old_salt": bytes,
                "new_salt": bytes,
                "new_kind": int,
                "new_key": bytes,
                "possession_sig": _OneOf((CurveSig, None)),
                "new_key_ids": _TupleOf(bytes),
                "old_pq_opening": _OneOf((PqOpening, None)),
                "reserve_proofs": _TupleOf(PqSig),
                "module": bytes,
                "module_code_hash": bytes,
                "init_policy_hash": bytes,
            },
        )


@dataclass(frozen=True, slots=True)
class ReserveTail:
    """The INIT_RESERVE tail: old PQ opening (V), new vector (W), `reserve_mask(V, W)` and its proofs."""

    old_opening: PqOpening
    new_key_ids: tuple[bytes, ...]
    mask: int
    proofs: tuple[PqSig, ...]

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self, {"old_opening": PqOpening, "new_key_ids": _TupleOf(bytes), "mask": int, "proofs": _TupleOf(PqSig)}
        )


@dataclass(frozen=True, slots=True)
class BirthCurveProof:
    """One ordinary slot of a birth: its kind, key, the derived slot hash and its signature."""

    kind: int
    key: bytes
    slot_hash: bytes
    sig: CurveSig

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"kind": int, "key": bytes, "slot_hash": bytes, "sig": CurveSig})


@dataclass(frozen=True, slots=True)
class BirthSegment:
    """`HashOpening ‖ BirthCurveProofs(n) ‖ BirthPqProofs`; `pq_mask = nonzero_mask(opening.key_ids)`."""

    opening: HashOpening
    curve_proofs: tuple[BirthCurveProof, ...]
    pq_mask: int
    pq_proofs: tuple[PqSig, ...]
    initial_module: bytes = consts.ZERO_ADDRESS
    initial_module_code_hash: bytes = consts.ZERO_WORD
    init_policy_hash: bytes = consts.ZERO_WORD

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "opening": HashOpening,
                "curve_proofs": _TupleOf(BirthCurveProof),
                "pq_mask": int,
                "pq_proofs": _TupleOf(PqSig),
                "initial_module": bytes,
                "initial_module_code_hash": bytes,
                "init_policy_hash": bytes,
            },
        )


@dataclass(frozen=True, slots=True)
class EntryPrefix:
    """The Entry prefix `c ‖ birthLen ‖ BirthSegment(birthLen)`.

    `account_data_offset` is where the account calldata starts in the parsed input
    (`offset + 34 + birthLen`). It depends on where the prefix was read, not on its
    bytes, so it takes no part in the equality of two values.
    """

    c: bytes
    birth_len: int
    birth: BirthSegment | None
    account_data_offset: int = field(compare=False)

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {"c": bytes, "birth_len": int, "birth": _OneOf((BirthSegment, None)), "account_data_offset": int},
        )


# ---------------------------------------------------------------------------
# Operation values. Each class carries the name of its compact selector.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Spend:
    """`SEL_SPEND` body: `validUntil ‖ CurveOpening ‖ CurveSig ‖ CurveSig ‖ Calls` (also the tail of updateAndSpend)."""

    SELECTOR_NAME: ClassVar[str] = "SEL_SPEND"

    valid_until: int
    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig
    calls: Calls

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self, {"valid_until": int, "opening": CurveOpening, "sig0": CurveSig, "sig1": CurveSig, "calls": Calls}
        )


@dataclass(frozen=True, slots=True)
class UpdateAndSpend:
    """`SEL_UPDATE_SPEND` body: `k ‖ UpdateBlock × k ‖ <SEL_SPEND body>` with `k` in [1, 255]."""

    SELECTOR_NAME: ClassVar[str] = "SEL_UPDATE_SPEND"

    blocks: tuple[UpdateBlock, ...]
    spend: Spend

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"blocks": _TupleOf(UpdateBlock), "spend": Spend})


@dataclass(frozen=True, slots=True)
class Config:
    """`SEL_CONFIG` body: one `UpdateBlock`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_CONFIG"

    block: UpdateBlock

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"block": UpdateBlock})


@dataclass(frozen=True, slots=True)
class PqCertificate:
    """One certificate: `CertOpening ‖ newKeyId × 4 ‖ PqPair ‖ NewKeyProofs`.

    The opening is a HashOpening or a PqOpening; `new_mask = new_key_mask(opening.key_ids,
    new_key_ids)` and `proofs` holds one proof per set bit, in increasing position order.
    """

    opening: HashOpening | PqOpening
    new_key_ids: tuple[bytes, ...]
    pair: PqPair
    new_mask: int
    proofs: tuple[PqSig, ...]

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "opening": _OneOf((HashOpening, PqOpening)),
                "new_key_ids": _TupleOf(bytes),
                "pair": PqPair,
                "new_mask": int,
                "proofs": _TupleOf(PqSig),
            },
        )


@dataclass(frozen=True, slots=True)
class PqCert:
    """`SEL_PQ_CERT` body: `k ‖ certificate × k`, `k` in [1, 4]; MODE_PQ selects the opening of every certificate."""

    SELECTOR_NAME: ClassVar[str] = "SEL_PQ_CERT"

    certificates: tuple[PqCertificate, ...]

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"certificates": _TupleOf(PqCertificate)})


@dataclass(frozen=True, slots=True)
class Migra:
    """Migration certificates followed by a reserve opening, module record and signature pair."""

    SELECTOR_NAME: ClassVar[str] = "SEL_MIGRA"

    certificates: tuple[PqCertificate, ...]
    opening: PqOpening
    module: bytes
    module_code_hash: bytes
    pair: PqPair
    init_policy_hash: bytes = consts.ZERO_WORD

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(
            self,
            {
                "certificates": _TupleOf(PqCertificate),
                "opening": PqOpening,
                "module": bytes,
                "module_code_hash": bytes,
                "init_policy_hash": bytes,
                "pair": PqPair,
            },
        )


@dataclass(frozen=True, slots=True)
class PqSpend:
    """`SEL_PQ_SPEND` body: `validUntil ‖ PqOpening ‖ PqPair ‖ Calls`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_PQ_SPEND"

    valid_until: int
    opening: PqOpening
    pair: PqPair
    calls: Calls

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"valid_until": int, "opening": PqOpening, "pair": PqPair, "calls": Calls})


@dataclass(frozen=True, slots=True)
class PqSetModule:
    """`SEL_PQ_MODULE` body: `PqOpening ‖ module ‖ moduleCodeHash ‖ initPolicyHash ‖ PqPair`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_PQ_MODULE"

    opening: PqOpening
    module: bytes
    module_code_hash: bytes
    pair: PqPair
    init_policy_hash: bytes = consts.ZERO_WORD

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {
            "opening": PqOpening, "module": bytes, "module_code_hash": bytes, "init_policy_hash": bytes, "pair": PqPair,
        })


@dataclass(frozen=True, slots=True)
class PublishConfig:
    """`SEL_PUBLISH` body: one `HashOpening`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_PUBLISH"

    opening: HashOpening

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"opening": HashOpening})


@dataclass(frozen=True, slots=True)
class Initialize:
    """`SEL_INIT` body: one complete `BirthSegment`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_INIT"

    segment: BirthSegment

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"segment": BirthSegment})


@dataclass(frozen=True, slots=True)
class Execute4337:
    """`SEL_EXEC4337` body: `expectedConfig(32) ‖ expectedUpdateNonce(2) ‖ Calls`."""

    SELECTOR_NAME: ClassVar[str] = "SEL_EXEC4337"

    expected_config: bytes
    expected_update_nonce: int
    calls: Calls

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"expected_config": bytes, "expected_update_nonce": int, "calls": Calls})


@dataclass(frozen=True, slots=True)
class WrapperSignature:
    """ERC-4337 and ERC-1271 signature: `validUntil ‖ CurveOpening ‖ CurveSig ‖ CurveSig` (no selector)."""

    valid_until: int
    opening: CurveOpening
    sig0: CurveSig
    sig1: CurveSig

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"valid_until": int, "opening": CurveOpening, "sig0": CurveSig, "sig1": CurveSig})


@dataclass(frozen=True, slots=True)
class UserOpSignature:
    """ERC-4337 signature: the ordinary prefix and an optional BirthSegment that ends exactly at the end."""

    prefix: WrapperSignature
    birth: BirthSegment | None

    def __post_init__(self) -> None:
        """Check the field types."""
        _check_fields(self, {"prefix": WrapperSignature, "birth": _OneOf((BirthSegment, None))})


@dataclass(frozen=True, slots=True)
class Upgrade:
    """Tag 0: a PQ-authorized core replacement."""

    SELECTOR_NAME: ClassVar[str] = "SEL_UPGRADE"
    n: int
    valid_until: int
    destination: bytes
    code_hash: bytes
    opening: PqOpening
    pair: PqPair

    def __post_init__(self) -> None:
        _check_fields(self, {
            "n": int, "valid_until": int, "destination": bytes, "code_hash": bytes,
            "opening": PqOpening, "pair": PqPair,
        })


@dataclass(frozen=True, slots=True)
class SchemeCall:
    """Tag 1: the opaque calldata for the preserved scheme."""

    SELECTOR_NAME: ClassVar[str] = "SEL_UPGRADE"
    payload: bytes

    def __post_init__(self) -> None:
        _check_fields(self, {"payload": bytes})


#: A parsed compact operation.
Operation = (
    Spend | UpdateAndSpend | Config | PqCert | Migra | PqSpend | PqSetModule | PublishConfig | Initialize | Execute4337
    | Upgrade | SchemeCall
)
_OPERATION_TYPES: tuple[type, ...] = (
    Spend,
    UpdateAndSpend,
    Config,
    PqCert,
    Migra,
    PqSpend,
    PqSetModule,
    PublishConfig,
    Initialize,
    Execute4337,
    Upgrade,
    SchemeCall,
)


def selector_name(operation: Operation) -> str:
    """The selector name (for example `SEL_SPEND`) of a parsed operation."""
    if type(operation) not in _OPERATION_TYPES:
        raise TypeError(f"not an operation: {type(operation).__name__}")
    return operation.SELECTOR_NAME


# ---------------------------------------------------------------------------
# Reader: bounds before every read (R1).
# ---------------------------------------------------------------------------

_N_HDR_BIT = 0x10
_HDR_RESERVED = 0xE0
_HDR_INDEX_MASK = 0x03
_N_VALUES = (3, 4)
_PQ_INDEX_LIMIT = 4
_UPDATE_TAIL_OPS = (consts.OP_REPLACE, consts.OP_ADD)
_MAX_CERTIFICATES = 4
_MIN_UPDATE_BLOCKS = 1
_MIN_PQ_CERT = 1
_MIN_MIGRA_CERT = 0
_EXPECTED_UPDATE_NONCE_LENGTH = 2
_COUNT_LENGTH = 1
_DLEN_LENGTH = 3
_CF_LEN_LENGTH = 2
_PQ_EPOCH_LENGTH = 4


def _bad(detail: str) -> GlauxError:
    """A BadEncoding rejection with a diagnostic detail."""
    return GlauxError(ErrorCode.BAD_ENCODING, detail)


class _Reader:
    """Sequential reader over calldata: every read first checks `pos + length <= len(data)` (R1)."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes, offset: int) -> None:
        """Start reading `data` at `offset`."""
        self.data = data
        self.pos = offset

    def take(self, length: int, field: str) -> bytes:
        """Read `length` bytes or raise BadEncoding when the field does not fit."""
        end = self.pos + length
        if end > len(self.data):
            raise _bad(f"{field}: truncated at offset {self.pos}")
        value = self.data[self.pos : end]
        self.pos = end
        return value

    def uint(self, length: int, field: str) -> int:
        """Read a big-endian unsigned integer of `length` bytes."""
        return int.from_bytes(self.take(length, field), "big")


def _require_offset(data: object, offset: object) -> None:
    """Usage checks of every public parser."""
    require_bytes("data", data)
    require_int("offset", offset)
    if offset < 0:  # type: ignore[operator]
        raise ValueError("offset must not be negative")


# ---------------------------------------------------------------------------
# Position masks of the PQ vector (pure, never a contract error). Bit i stands for
# position i; masks count positions, never distinct values, so duplicate values are
# not grammar errors.
# ---------------------------------------------------------------------------

#: Masks have one bit per PQ position: 0..15.
PQ_MASK_LIMIT = 1 << consts.PQ_SLOTS


def _vector(name: str, ids: object) -> tuple[bytes, ...]:
    """Usage check of a PQ vector: exactly four 32-byte words."""
    if not isinstance(ids, (tuple, list)):
        raise TypeError(f"{name} must be a tuple of bytes, not {type(ids).__name__}")
    words = tuple(ids)
    for index, word in enumerate(words):
        require_bytes(f"{name}[{index}]", word, consts.WORD_LENGTH)
    if len(words) != consts.PQ_SLOTS:
        raise ValueError(f"{name} must have {consts.PQ_SLOTS} entries, got {len(words)}")
    return words


def reserve_mask(old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> int:
    """Bit i set iff `old_ids[i]` is zero and `new_ids[i]` is not (the additions A of INIT_RESERVE)."""
    old, new = _vector("old_ids", old_ids), _vector("new_ids", new_ids)
    return sum(1 << i for i in range(consts.PQ_SLOTS) if old[i] == consts.ZERO_WORD and new[i] != consts.ZERO_WORD)


def new_key_mask(old_ids: Sequence[bytes], new_ids: Sequence[bytes]) -> int:
    """Bit j set iff `new_ids[j]` is non-zero and differs from every entry of `old_ids` (a new fingerprint)."""
    old, new = _vector("old_ids", old_ids), _vector("new_ids", new_ids)
    return sum(1 << j for j in range(consts.PQ_SLOTS) if new[j] != consts.ZERO_WORD and new[j] not in old)


def nonzero_mask(ids: Sequence[bytes]) -> int:
    """Bit j set iff `ids[j]` is non-zero."""
    words = _vector("ids", ids)
    return sum(1 << j for j in range(consts.PQ_SLOTS) if words[j] != consts.ZERO_WORD)


def mask_positions(mask: int) -> tuple[int, ...]:
    """The positions of the set bits of a mask, in increasing order."""
    require_int("mask", mask)
    return tuple(position for position in range(consts.PQ_SLOTS) if mask >> position & 1)


# ---------------------------------------------------------------------------
# Element readers (R2: validate while reading).
# ---------------------------------------------------------------------------


def _read_valid_until(reader: _Reader) -> ValidUntil:
    """`validUntil(5)`: any value is grammatical."""
    return ValidUntil(reader.uint(consts.VALID_UNTIL_LENGTH, "validUntil"))


def _read_hdr(reader: _Reader) -> Hdr:
    """`hdr(1)`: bits 5-7 zero, `i0 < i1 < n`."""
    raw = reader.uint(1, "hdr")
    if raw & _HDR_RESERVED:
        raise _bad("hdr: reserved bits 5-7 set")
    i0 = raw & _HDR_INDEX_MASK
    i1 = (raw >> 2) & _HDR_INDEX_MASK
    n = 4 if raw & _N_HDR_BIT else 3
    if not i0 < i1 < n:
        raise _bad(f"hdr: requires i0 < i1 < n, got i0={i0} i1={i1} n={n}")
    return Hdr(n, i0, i1)


def _read_kind(reader: _Reader, field: str) -> int:
    """A key kind byte in {1, 2, 3, 4}."""
    kind = reader.uint(1, field)
    if kind not in consts.KINDS:
        raise _bad(f"{field}: kind {kind} is not one of {consts.KINDS}")
    return kind


def _read_curve_opening(reader: _Reader) -> CurveOpening:
    """`hdr ‖ (kind ‖ key | slotHash) × n ‖ X`."""
    hdr = _read_hdr(reader)
    revealed: list[tuple[int, bytes]] = []
    slots: list[bytes] = []
    for position in range(hdr.n):
        if position in (hdr.i0, hdr.i1):
            kind = _read_kind(reader, f"slot{position}.kind")
            key = reader.take(consts.key_length(kind), f"slot{position}.key")
            revealed.append((kind, key))
            slots.append(commitment.slot_hash(kind, key))
        else:
            slots.append(reader.take(consts.WORD_LENGTH, f"slot{position}.hash"))
    x = reader.take(consts.WORD_LENGTH, "X")
    (kind0, key0), (kind1, key1) = revealed
    c = commitment.commitment(hdr.n, slots, x)
    return CurveOpening(hdr.n, hdr.i0, hdr.i1, kind0, key0, kind1, key1, tuple(slots), x, c)


def _read_curve_sig(reader: _Reader, kind: int) -> CurveSig:
    """64 bytes for kinds 1, 3, 4; for kind 2 `adLen ‖ authenticatorData ‖ cfLen ‖ fields ‖ r ‖ s`."""
    if kind not in consts.KINDS:
        raise _bad(f"signature kind {kind} is not one of {consts.KINDS}")
    authenticator_data = b""
    client_data_fields = b""
    if kind == consts.KIND_P256_WEBAUTHN:
        ad_len = reader.uint(1, "adLen")
        if not consts.MIN_AD_LEN <= ad_len <= consts.MAX_AD_LEN:
            raise _bad(f"adLen {ad_len} outside [{consts.MIN_AD_LEN}, {consts.MAX_AD_LEN}]")
        authenticator_data = reader.take(ad_len, "authenticatorData")
        cf_len = reader.uint(_CF_LEN_LENGTH, "cfLen")
        if cf_len > consts.MAX_CF_LEN:
            raise _bad(f"cfLen {cf_len} above {consts.MAX_CF_LEN}")
        client_data_fields = reader.take(cf_len, "clientDataFields")
    word0 = reader.take(consts.WORD_LENGTH, "word0")
    word1 = reader.take(consts.WORD_LENGTH, "word1")
    return CurveSig(kind, word0, word1, authenticator_data, client_data_fields)


def _read_calls(reader: _Reader) -> Calls:
    """`count ‖ (to ‖ vlen ‖ value ‖ minCallGas ‖ dlen ‖ data) × count` with canonical minimal values."""
    count = reader.uint(_COUNT_LENGTH, "count")
    calls = []
    for index in range(count):
        to = reader.take(consts.ADDRESS_LENGTH, f"call{index}.to")
        vlen = reader.uint(1, f"call{index}.vlen")
        if vlen > consts.MAX_VLEN:
            raise _bad(f"call{index}.vlen {vlen} above {consts.MAX_VLEN}")
        raw_value = reader.take(vlen, f"call{index}.value")
        if vlen and raw_value[0] == 0:
            raise _bad(f"call{index}.value is not minimal")
        budget = reader.uint(4, f"call{index}.minCallGas")
        if budget == 0:
            raise _bad(f"call{index}.minCallGas is zero")
        dlen = reader.uint(_DLEN_LENGTH, f"call{index}.dlen")
        data = reader.take(dlen, f"call{index}.data")
        calls.append(Call(to, int.from_bytes(raw_value, "big"), budget, data))
    return Calls(tuple(calls))


def _read_words(reader: _Reader, count: int, field: str) -> tuple[bytes, ...]:
    """`count` consecutive 32-byte words."""
    return tuple(reader.take(consts.WORD_LENGTH, f"{field}{index}") for index in range(count))


def _read_update_block(reader: _Reader, *, allow_module: bool = True) -> UpdateBlock:
    """`CurveOpening ‖ CurveSig ‖ CurveSig ‖ op ‖ index ‖ pqRoot ‖ oldSalt ‖ newSalt ‖ tail`."""
    opening = _read_curve_opening(reader)
    sig0 = _read_curve_sig(reader, opening.kind0)
    sig1 = _read_curve_sig(reader, opening.kind1)
    op = reader.uint(1, "op")
    if op == consts.OP_SET_MODULE and not allow_module:
        raise _bad("SET_MODULE requires standalone CONFIG")
    if op not in consts.OPS:
        raise _bad(f"op {op} is not one of {consts.OPS}")
    index = reader.uint(1, "index")
    if op in (consts.OP_INIT_RESERVE, consts.OP_SET_MODULE) and index != 0:
        raise _bad(f"op {op} requires index 0, got {index}")
    pq_root = reader.take(consts.WORD_LENGTH, "pqRoot")
    old_salt = reader.take(consts.WORD_LENGTH, "oldSalt")
    new_salt = reader.take(consts.WORD_LENGTH, "newSalt")
    new_kind, new_key, possession = 0, b"", None
    new_key_ids: tuple[bytes, ...] = ()
    old_pq_opening: PqOpening | None = None
    reserve_proofs: tuple[PqSig, ...] = ()
    module, code_hash, policy = consts.ZERO_ADDRESS, consts.ZERO_WORD, consts.ZERO_WORD
    if op == consts.OP_SET_MODULE:
        module, code_hash, policy = _read_module_triple(reader)
    elif op in _UPDATE_TAIL_OPS:
        new_kind = _read_kind(reader, "newKind")
        new_key = reader.take(consts.key_length(new_kind), "newKey")
        possession = _read_curve_sig(reader, new_kind)
    elif op == consts.OP_INIT_RESERVE:
        tail = _read_reserve_tail(reader)
        old_pq_opening, new_key_ids, reserve_proofs = tail.old_opening, tail.new_key_ids, tail.proofs
    return UpdateBlock(
        opening,
        sig0,
        sig1,
        op,
        index,
        pq_root,
        old_salt,
        new_salt,
        new_kind,
        new_key,
        possession,
        new_key_ids,
        old_pq_opening,
        reserve_proofs,
        module,
        code_hash,
        policy,
    )


def _read_pq_vector(reader: _Reader) -> tuple[int, tuple[bytes, ...]]:
    """`pqEpoch(4) ‖ keyId × 4` with the epoch rule: all key ids zero iff the epoch is zero."""
    pq_epoch = reader.uint(_PQ_EPOCH_LENGTH, "pqEpoch")
    key_ids = _read_words(reader, consts.PQ_SLOTS, "keyId")
    empty = all(value == consts.ZERO_WORD for value in key_ids)
    if empty != (pq_epoch == 0):
        raise _bad(f"pqEpoch {pq_epoch} disagrees with a {'zero' if empty else 'non-zero'} PQ vector")
    return pq_epoch, key_ids


def _read_hash_opening(reader: _Reader) -> HashOpening:
    """`n ‖ slotHash × n ‖ pqEpoch ‖ keyId × 4 ‖ salt` with `n` in {3, 4} and the epoch rule."""
    n = reader.uint(1, "n")
    if n not in _N_VALUES:
        raise _bad(f"n {n} is not 3 or 4")
    slot_hashes = _read_words(reader, n, "slotHash")
    pq_epoch, key_ids = _read_pq_vector(reader)
    salt = reader.take(consts.WORD_LENGTH, "salt")
    root = commitment.pq_root(pq_epoch, key_ids)
    x = commitment.x_value(root, salt)
    return HashOpening(n, slot_hashes, pq_epoch, key_ids, salt, root, x, commitment.commitment(n, slot_hashes, x))


def _read_pq_opening(reader: _Reader) -> PqOpening:
    """`pqEpoch ‖ keyId × 4` (132 bytes) with the epoch rule."""
    pq_epoch, key_ids = _read_pq_vector(reader)
    return PqOpening(pq_epoch, key_ids, commitment.pq_root(pq_epoch, key_ids))


def _read_pq_sig(reader: _Reader) -> PqSig:
    """`index(1) ‖ pk(32) ‖ sig(7856)` with `index` in [0, 3]."""
    index = reader.uint(1, "pq.index")
    if index >= _PQ_INDEX_LIMIT:
        raise _bad(f"PqSig index {index} above 3")
    pk = reader.take(consts.SLH_PK_LEN, "pq.pk")
    sig = reader.take(consts.SLH_SIG_LEN, "pq.sig")
    return PqSig(index, pk, sig)


def _read_pq_pair(reader: _Reader) -> PqPair:
    """Two consecutive PqSig; their authority is not grammar."""
    return PqPair(_read_pq_sig(reader), _read_pq_sig(reader))


# Proof layout: one proof is `index(1) ‖ pk(32) ‖ sig(7856)` and a proof list
# holds one proof per set bit of its mask, in increasing position order, with no count.
# `_read_pq_proof` and `_read_pq_proof_list` are the ONLY readers of proof bytes.


def _read_pq_proof(reader: _Reader, expected: int) -> PqSig:
    """One proof: the index (at most 3 and equal to `expected`), then pk, then the signature bytes."""
    index = reader.uint(1, "proof.index")
    if index >= _PQ_INDEX_LIMIT:
        raise _bad(f"proof index {index} above 3")
    if index != expected:
        raise _bad(f"proof index {index} where position {expected} is expected")
    pk = reader.take(consts.SLH_PK_LEN, "proof.pk")
    sig = reader.take(consts.SLH_SIG_LEN, "proof.sig")
    return PqSig(index, pk, sig)


def _read_pq_proof_list(reader: _Reader, mask: int) -> tuple[PqSig, ...]:
    """One proof per set bit of `mask` (0..15), in increasing position order; mask 0 reads nothing."""
    if not 0 <= mask < PQ_MASK_LIMIT:
        raise _bad(f"proof mask {mask} above 15")
    return tuple(_read_pq_proof(reader, position) for position in mask_positions(mask))


def _read_reserve_tail(reader: _Reader) -> ReserveTail:
    """`PqOpeningOld(132) ‖ newKeyId × 4 ‖ ReserveProofs(reserve_mask(V, W))`."""
    old_opening = _read_pq_opening(reader)
    new_key_ids = _read_words(reader, consts.PQ_SLOTS, "newKeyId")
    mask = reserve_mask(old_opening.key_ids, new_key_ids)
    return ReserveTail(old_opening, new_key_ids, mask, _read_pq_proof_list(reader, mask))


def _read_birth_curve_proofs(reader: _Reader, n: int) -> tuple[BirthCurveProof, ...]:
    """`(kind ‖ key ‖ CurveSig(kind)) × n` for `n` in {3, 4}; key identity and slot agreement are not grammar."""
    if n not in _N_VALUES:
        raise _bad(f"birth proof count {n} is not 3 or 4")
    proofs = []
    for position in range(n):
        kind = _read_kind(reader, f"birth{position}.kind")
        key = reader.take(consts.key_length(kind), f"birth{position}.key")
        sig = _read_curve_sig(reader, kind)
        proofs.append(BirthCurveProof(kind, key, commitment.slot_hash(kind, key), sig))
    return tuple(proofs)


def _read_birth_segment(reader: _Reader, *, v04: bool = False) -> BirthSegment:
    if v04 or reader.data[reader.pos : reader.pos + 1] != b"\x00":
        return _read_classical_birth(reader)
    reader.uint(1, "n")
    reserve = _read_pq_opening(reader)
    salt = reader.take(32, "salt")
    module, code_hash, policy = _read_module_triple(reader)
    x = commitment.x_value(reserve.pq_root, salt)
    c = commitment.pq_birth_commitment(x, module, code_hash, policy)
    opening = HashOpening(0, (), reserve.pq_epoch, reserve.key_ids, salt, reserve.pq_root, x, c)
    mask = nonzero_mask(reserve.key_ids)
    return BirthSegment(opening, (), mask, _read_pq_proof_list(reader, mask), module, code_hash, policy)


def _read_classical_birth(reader: _Reader) -> BirthSegment:
    """`HashOpening ‖ BirthCurveProofs(H.n) ‖ BirthPqProofs(nonzero_mask(H.keyIds))`."""
    opening = _read_hash_opening(reader)
    curve_proofs = _read_birth_curve_proofs(reader, opening.n)
    mask = nonzero_mask(opening.key_ids)
    return BirthSegment(opening, curve_proofs, mask, _read_pq_proof_list(reader, mask))


def _read_entry_prefix(reader: _Reader, *, v04: bool = False) -> EntryPrefix:
    """`c(32) ‖ birthLen(2)`, then a segment that lies inside the data and is exactly one BirthSegment.

    The segment is read with its own end as the limit: bytes after it (the account
    calldata) are never read. A zero `birthLen` has no segment.
    """
    c = reader.take(consts.WORD_LENGTH, "c")
    birth_len = reader.uint(consts.ENTRY_HEAD_LEN - consts.WORD_LENGTH, "birthLen")
    segment_end = reader.pos + birth_len
    if segment_end > len(reader.data):
        raise _bad(f"birth segment of {birth_len} bytes beyond the data")
    birth = None
    if birth_len:
        inner = _Reader(reader.data[:segment_end], reader.pos)
        birth = _read_birth_segment(inner, v04=v04)
        if inner.pos != segment_end:
            raise _bad(f"{segment_end - inner.pos} unconsumed bytes inside the birth segment")
    reader.pos = segment_end
    return EntryPrefix(c, birth_len, birth, segment_end)


def _read_wrapper_prefix(reader: _Reader) -> WrapperSignature:
    """`validUntil ‖ CurveOpening ‖ CurveSig(kind0) ‖ CurveSig(kind1)`."""
    valid_until = _read_valid_until(reader).valid_until
    opening = _read_curve_opening(reader)
    sig0 = _read_curve_sig(reader, opening.kind0)
    sig1 = _read_curve_sig(reader, opening.kind1)
    return WrapperSignature(valid_until, opening, sig0, sig1)


def _parse_with(reader_function: Callable[[_Reader], object], data: bytes, offset: int) -> tuple[object, int]:
    """Run an element reader from `offset`; return its value and end offset.

    An element cannot start beyond the data. A reader that takes a byte already fails there;
    an empty proof list takes none, so the start is checked here, once for every parser.
    """
    _require_offset(data, offset)
    if offset > len(data):
        raise _bad("offset beyond the data")
    reader = _Reader(data, offset)
    value = reader_function(reader)
    return value, reader.pos


def parse_valid_until(data: bytes, offset: int) -> tuple[ValidUntil, int]:
    """Parse `validUntil` at `offset`."""
    return _parse_with(_read_valid_until, data, offset)  # type: ignore[return-value]


def parse_hdr(data: bytes, offset: int) -> tuple[Hdr, int]:
    """Parse an opening header at `offset`."""
    return _parse_with(_read_hdr, data, offset)  # type: ignore[return-value]


def parse_curve_opening(data: bytes, offset: int) -> tuple[CurveOpening, int]:
    """Parse a CurveOpening at `offset`."""
    return _parse_with(_read_curve_opening, data, offset)  # type: ignore[return-value]


def parse_curve_key(data: bytes, offset: int) -> tuple[tuple[int, bytes], int]:
    """Parse `kind(1) ‖ key` at `offset` (a revealed slot or a birth proof key); the value is `(kind, key)`."""

    def read(reader: _Reader) -> tuple[int, bytes]:
        kind = _read_kind(reader, "kind")
        return kind, reader.take(consts.key_length(kind), "key")

    return _parse_with(read, data, offset)  # type: ignore[return-value]


def same_key(key0: bytes, key1: bytes) -> bool:
    """Key identity (PD-03): the same key material whatever the kinds; a point and an address never match."""
    require_bytes("key0", key0)
    require_bytes("key1", key1)
    return key0 == key1


def parse_curve_sig(data: bytes, offset: int, kind: int) -> tuple[CurveSig, int]:
    """Parse a CurveSig of `kind` at `offset`; a kind outside {1, 2, 3, 4} is BadEncoding."""
    require_int("kind", kind)
    return _parse_with(lambda reader: _read_curve_sig(reader, kind), data, offset)  # type: ignore[return-value]


def parse_calls(data: bytes, offset: int) -> tuple[Calls, int]:
    """Parse Calls at `offset`."""
    return _parse_with(_read_calls, data, offset)  # type: ignore[return-value]


def parse_update_block(data: bytes, offset: int) -> tuple[UpdateBlock, int]:
    """Parse an UpdateBlock at `offset`."""
    return _parse_with(_read_update_block, data, offset)  # type: ignore[return-value]


def parse_hash_opening(data: bytes, offset: int) -> tuple[HashOpening, int]:
    """Parse a HashOpening at `offset`."""
    return _parse_with(_read_hash_opening, data, offset)  # type: ignore[return-value]


def parse_pq_opening(data: bytes, offset: int) -> tuple[PqOpening, int]:
    """Parse a PqOpening at `offset`."""
    return _parse_with(_read_pq_opening, data, offset)  # type: ignore[return-value]


def parse_pq_sig(data: bytes, offset: int) -> tuple[PqSig, int]:
    """Parse a PqSig at `offset` (exactly 7,889 bytes)."""
    return _parse_with(_read_pq_sig, data, offset)  # type: ignore[return-value]


def parse_pq_pair(data: bytes, offset: int) -> tuple[PqPair, int]:
    """Parse a PqPair at `offset` (exactly 15,778 bytes)."""
    return _parse_with(_read_pq_pair, data, offset)  # type: ignore[return-value]


def parse_pq_proof(data: bytes, offset: int, expected: int) -> tuple[PqSig, int]:
    """Parse one proof whose index must be `expected`; any mismatch is BadEncoding."""
    require_int("expected", expected)
    return _parse_with(lambda reader: _read_pq_proof(reader, expected), data, offset)  # type: ignore[return-value]


def parse_pq_proofs(data: bytes, offset: int, mask: int) -> tuple[tuple[PqSig, ...], int]:
    """Parse a proof list: one proof per set bit of `mask`; a mask above 15 is BadEncoding."""
    require_int("mask", mask)
    if mask < 0:
        raise ValueError("mask must not be negative")
    return _parse_with(lambda reader: _read_pq_proof_list(reader, mask), data, offset)  # type: ignore[return-value]


def parse_reserve_tail(data: bytes, offset: int) -> tuple[ReserveTail, int]:
    """Parse the INIT_RESERVE tail of an UpdateBlock at `offset`."""
    return _parse_with(_read_reserve_tail, data, offset)  # type: ignore[return-value]


def parse_birth_curve_proofs(data: bytes, offset: int, n: int) -> tuple[tuple[BirthCurveProof, ...], int]:
    """Parse `n` birth curve proofs; `n` outside {3, 4} is BadEncoding."""
    require_int("n", n)
    return _parse_with(lambda reader: _read_birth_curve_proofs(reader, n), data, offset)  # type: ignore[return-value]


def parse_birth_segment(data: bytes, offset: int) -> tuple[BirthSegment, int]:
    """Parse a BirthSegment at `offset` (the caller decides what must follow it)."""
    return _parse_with(_read_birth_segment, data, offset)  # type: ignore[return-value]


def parse_entry_prefix(data: bytes, offset: int) -> tuple[EntryPrefix, int]:
    """Parse the Entry prefix at `offset`; the end is `account_data_offset = offset + 34 + birthLen`."""
    return _parse_with(_read_entry_prefix, data, offset)  # type: ignore[return-value]


def parse_certificate(data: bytes, offset: int, mode_pq: bool) -> tuple[PqCertificate, int]:
    """Parse one certificate; `mode_pq` selects its opening (PqOpening when True, HashOpening otherwise)."""
    if type(mode_pq) is not bool:
        raise TypeError(f"mode_pq must be bool, not {type(mode_pq).__name__}")
    return _parse_with(lambda reader: _read_certificate(reader, mode_pq), data, offset)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Operation level.
# ---------------------------------------------------------------------------


def _read_spend_body(reader: _Reader) -> Spend:
    """`validUntil ‖ CurveOpening ‖ CurveSig(kind0) ‖ CurveSig(kind1) ‖ Calls`."""
    valid_until = _read_valid_until(reader).valid_until
    opening = _read_curve_opening(reader)
    sig0 = _read_curve_sig(reader, opening.kind0)
    sig1 = _read_curve_sig(reader, opening.kind1)
    return Spend(valid_until, opening, sig0, sig1, _read_calls(reader))


def _read_count(reader: _Reader, low: int, high: int, field: str) -> int:
    """A one-byte count in [low, high]."""
    count = reader.uint(1, field)
    if not low <= count <= high:
        raise _bad(f"{field} {count} outside [{low}, {high}]")
    return count


def _read_update_and_spend(reader: _Reader) -> UpdateAndSpend:
    """`k ‖ UpdateBlock × k ‖ spend body`."""
    k = _read_count(reader, _MIN_UPDATE_BLOCKS, consts.MAX_UPDATE_BLOCKS, "k")
    blocks = tuple(_read_update_block(reader, allow_module=False) for _ in range(k))
    return UpdateAndSpend(blocks, _read_spend_body(reader))


def _read_certificate(reader: _Reader, mode_pq: bool) -> PqCertificate:
    """`CertOpening ‖ newKeyId × 4 ‖ PqPair ‖ NewKeyProofs`; the opening is a PqOpening when `mode_pq`."""
    opening: HashOpening | PqOpening = _read_pq_opening(reader) if mode_pq else _read_hash_opening(reader)
    new_key_ids = _read_words(reader, consts.PQ_SLOTS, "newKeyId")
    pair = _read_pq_pair(reader)
    mask = new_key_mask(opening.key_ids, new_key_ids)
    return PqCertificate(opening, new_key_ids, pair, mask, _read_pq_proof_list(reader, mask))


def _read_pq_cert(reader: _Reader, mode_pq: bool) -> PqCert:
    """`k ‖ certificate × k`, `k` in [1, 4]."""
    k = _read_count(reader, _MIN_PQ_CERT, _MAX_CERTIFICATES, "k")
    return PqCert(tuple(_read_certificate(reader, mode_pq) for _ in range(k)))


def _read_module_triple(reader: _Reader, *, v04: bool = False) -> tuple[bytes, bytes, bytes]:
    """Read the fixed 84-byte module record."""
    module = reader.take(consts.ADDRESS_LENGTH, "module")
    code_hash = reader.take(consts.WORD_LENGTH, "moduleCodeHash")
    policy = consts.ZERO_WORD if v04 else reader.take(consts.WORD_LENGTH, "initPolicyHash")
    return module, code_hash, policy


def _read_migra(reader: _Reader, *, v04: bool = False) -> Migra:
    """Read zero to four certificates, the final reserve opening, module record and proof pair."""
    k = _read_count(reader, _MIN_MIGRA_CERT, _MAX_CERTIFICATES, "k")
    certificates = tuple(_read_certificate(reader, True) for _ in range(k))
    opening = _read_pq_opening(reader)
    module, code_hash, policy = _read_module_triple(reader, v04=v04)
    return Migra(certificates, opening, module, code_hash, _read_pq_pair(reader), policy)


def _read_pq_spend(reader: _Reader) -> PqSpend:
    """`validUntil ‖ PqOpening ‖ PqPair ‖ Calls`."""
    valid_until = _read_valid_until(reader).valid_until
    opening = _read_pq_opening(reader)
    pair = _read_pq_pair(reader)
    return PqSpend(valid_until, opening, pair, _read_calls(reader))


def _read_pq_set_module(reader: _Reader, *, v04: bool = False) -> PqSetModule:
    """`PqOpening ‖ module ‖ moduleCodeHash ‖ initPolicyHash ‖ PqPair`."""
    opening = _read_pq_opening(reader)
    module, code_hash, policy = _read_module_triple(reader, v04=v04)
    return PqSetModule(opening, module, code_hash, _read_pq_pair(reader), policy)


def _read_execute4337(reader: _Reader) -> Execute4337:
    """`expectedConfig(32) ‖ expectedUpdateNonce(2) ‖ Calls`."""
    expected_config = reader.take(consts.WORD_LENGTH, "expectedConfig")
    expected_update_nonce = reader.uint(_EXPECTED_UPDATE_NONCE_LENGTH, "expectedUpdateNonce")
    return Execute4337(expected_config, expected_update_nonce, _read_calls(reader))


def _read_upgrade_tag(reader: _Reader) -> int:
    tag = reader.uint(1, "upgrade tag")
    if tag > 1:
        raise _bad("unknown upgrade tag")
    return tag


def _read_upgrade_head(reader: _Reader) -> tuple[int, int, bytes, bytes]:
    n = reader.uint(4, "upgrade epoch")
    expiry = reader.uint(consts.VALID_UNTIL_LENGTH, "validUntil")
    destination = reader.take(consts.ADDRESS_LENGTH, "destination")
    code_hash = reader.take(consts.WORD_LENGTH, "codeHash")
    return n, expiry, destination, code_hash


def _read_upgrade(reader: _Reader) -> Upgrade:
    return Upgrade(*_read_upgrade_head(reader), _read_pq_opening(reader), _read_pq_pair(reader))


def _read_upgrade_envelope(reader: _Reader) -> Upgrade | SchemeCall:
    if _read_upgrade_tag(reader) == 0:
        return _read_upgrade(reader)
    remaining = len(reader.data) - reader.pos
    if remaining == 0:
        raise _bad("empty scheme payload")
    return SchemeCall(reader.take(remaining, "scheme payload"))


def parse_upgrade_envelope(calldata: bytes) -> Upgrade | SchemeCall:
    """Decode an exact tag-0 activation or the nonempty payload of tag 1."""
    require_bytes("calldata", calldata)
    if not calldata.startswith(consts.SEL_UPGRADE):
        raise ValueError("calldata does not select SEL_UPGRADE")
    reader = _Reader(calldata, consts.SELECTOR_LENGTH)
    envelope = _read_upgrade_envelope(reader)
    _require_end(reader)
    return envelope


def _read_body(name: str, reader: _Reader, mode_pq: bool, v04: bool) -> Operation:
    """Dispatch the body reader of a compact selector."""
    if name == "SEL_SPEND":
        return _read_spend_body(reader)
    if name == "SEL_UPDATE_SPEND":
        return _read_update_and_spend(reader)
    if name == "SEL_CONFIG":
        return Config(_read_update_block(reader, allow_module=not v04))
    if name == "SEL_PQ_CERT":
        return _read_pq_cert(reader, mode_pq)
    if name == "SEL_MIGRA":
        return _read_migra(reader, v04=v04)
    if name == "SEL_PQ_SPEND":
        return _read_pq_spend(reader)
    if name == "SEL_PQ_MODULE":
        return _read_pq_set_module(reader, v04=v04)
    if name == "SEL_PUBLISH":
        return PublishConfig(_read_hash_opening(reader))
    if name == "SEL_INIT":
        return Initialize(_read_birth_segment(reader, v04=v04))
    if name == "SEL_EXEC4337":
        return _read_execute4337(reader)
    if name == "SEL_UPGRADE":
        return _read_upgrade_envelope(reader)
    raise ValueError(f"unknown selector name {name!r}")


def _require_end(reader: _Reader) -> None:
    """The whole input must be consumed: a byte more or less is BadEncoding."""
    if reader.pos != len(reader.data):
        raise _bad(f"{len(reader.data) - reader.pos} unconsumed bytes after offset {reader.pos}")


def parse_operation(calldata: bytes, *, mode_pq: bool = False, v04: bool = False) -> Operation:
    """Grammar verdict on compact calldata: the parsed operation, or BadEncoding.

    `mode_pq` selects the opening of the `SEL_PQ_CERT` certificates (HashOpening when
    False, PqOpening when True) and is ignored by every other selector. Input shorter
    than 4 bytes, or whose selector is not compact, raises ValueError: it is not an
    operation (the account dispatches it elsewhere).
    """
    require_bytes("calldata", calldata)
    if type(mode_pq) is not bool:
        raise TypeError(f"mode_pq must be bool, not {type(mode_pq).__name__}")
    if len(calldata) < consts.SELECTOR_LENGTH:
        raise ValueError("calldata shorter than a selector is not a compact operation")
    name = consts.SELECTOR_NAMES.get(calldata[: consts.SELECTOR_LENGTH])
    if name is None:
        raise ValueError(f"selector 0x{calldata[: consts.SELECTOR_LENGTH].hex()} is not a compact selector")
    reader = _Reader(calldata, consts.SELECTOR_LENGTH)
    operation = _read_body(name, reader, mode_pq, v04)
    _require_end(reader)
    return operation


def parse_wrapper_signature(signature: bytes) -> WrapperSignature:
    """Grammar verdict on an ERC-1271 signature: `validUntil ‖ CurveOpening ‖ CurveSig ‖ CurveSig`, exactly."""
    require_bytes("signature", signature)
    reader = _Reader(signature, 0)
    wrapper = _read_wrapper_prefix(reader)
    _require_end(reader)
    return wrapper


def split_user_op_signature(signature: bytes) -> tuple[int, int]:
    """The ERC-4337 split: `(prefix length, suffix length)`; BadEncoding only when the prefix fails.

    The boundary comes from the kinds and the grammatical lengths of the prefix alone; the
    suffix is never read.
    """
    require_bytes("signature", signature)
    reader = _Reader(signature, 0)
    _read_wrapper_prefix(reader)
    return reader.pos, len(signature) - reader.pos


def parse_user_op_signature(signature: bytes) -> UserOpSignature:
    """Grammar verdict on an ERC-4337 signature: the prefix, then nothing or one BirthSegment ending at the end."""
    require_bytes("signature", signature)
    reader = _Reader(signature, 0)
    prefix = _read_wrapper_prefix(reader)
    birth = None
    if reader.pos != len(signature):
        birth = _read_classical_birth(reader)
        _require_end(reader)
    return UserOpSignature(prefix, birth)


# ---------------------------------------------------------------------------
# Layouts: an encoding split into named fields, in byte order.
# ---------------------------------------------------------------------------

#: One encoded field: its path (lowercase, "/"-separated) and its bytes.
Segment = tuple[str, bytes]


def _uint_bytes(name: str, value: int, length: int) -> bytes:
    """Big-endian bytes of `value` in exactly `length` bytes; ValueError when it does not fit."""
    require_int(name, value)
    if not 0 <= value < 1 << (8 * length):
        raise ValueError(f"{name} {value} does not fit in {length} bytes")
    return value.to_bytes(length, "big")


def _prefixed(prefix: str, segments: list[Segment]) -> list[Segment]:
    """Prepend `prefix/` to every path."""
    return [(f"{prefix}/{path}", raw) for path, raw in segments]


def _segments_valid_until(value: ValidUntil) -> list[Segment]:
    return [("valid_until", _uint_bytes("valid_until", value.valid_until, consts.VALID_UNTIL_LENGTH))]


def _hdr_byte(n: int, i0: int, i1: int) -> bytes:
    """The header byte of `n`, `i0`, `i1` (no grammar check: the round trip does it)."""
    if n not in _N_VALUES or not 0 <= i0 <= _HDR_INDEX_MASK or not 0 <= i1 <= _HDR_INDEX_MASK:
        raise ValueError(f"no header byte for n={n} i0={i0} i1={i1}")
    return bytes([i0 | i1 << 2 | (_N_HDR_BIT if n == 4 else 0)])


def _segments_hdr(value: Hdr) -> list[Segment]:
    return [("hdr", _hdr_byte(value.n, value.i0, value.i1))]


def _segments_curve_opening(value: CurveOpening) -> list[Segment]:
    segments = [("hdr", _hdr_byte(value.n, value.i0, value.i1))]
    if len(value.slot_hashes) != value.n:
        raise ValueError(f"slot_hashes must have n={value.n} entries")
    for position in range(value.n):
        if position == value.i0:
            segments += [
                (f"slot{position}/kind", _uint_bytes("kind0", value.kind0, 1)),
                (f"slot{position}/key", value.key0),
            ]
        elif position == value.i1:
            segments += [
                (f"slot{position}/kind", _uint_bytes("kind1", value.kind1, 1)),
                (f"slot{position}/key", value.key1),
            ]
        else:
            segments.append((f"slot{position}/hash", value.slot_hashes[position]))
    segments.append(("x", value.x))
    return segments


def _segments_curve_sig(value: CurveSig) -> list[Segment]:
    segments: list[Segment] = []
    if value.kind == consts.KIND_P256_WEBAUTHN:
        segments += [
            ("ad_len", _uint_bytes("ad_len", len(value.authenticator_data), 1)),
            ("authenticator_data", value.authenticator_data),
            ("cf_len", _uint_bytes("cf_len", len(value.client_data_fields), _CF_LEN_LENGTH)),
            ("client_data_fields", value.client_data_fields),
        ]
    elif value.authenticator_data or value.client_data_fields:
        raise ValueError("only kind 2 carries authenticator data and client data fields")
    return [*segments, ("word0", value.word0), ("word1", value.word1)]


def _segments_calls(value: Calls) -> list[Segment]:
    segments = [("count", _uint_bytes("count", len(value.calls), _COUNT_LENGTH))]
    for index, call in enumerate(value.calls):
        require_int("value", call.value)
        if not 0 <= call.value < 1 << (8 * consts.MAX_VLEN):
            raise ValueError(f"call {index} value does not fit in 32 bytes")
        vlen = (call.value.bit_length() + 7) // 8
        segments += _prefixed(
            f"call{index}",
            [
                ("to", call.to),
                ("vlen", bytes([vlen])),
                ("value", call.value.to_bytes(vlen, "big")),
                ("min_call_gas", _uint_bytes("minCallGas", call.min_call_gas, 4)),
                ("dlen", _uint_bytes("dlen", len(call.data), _DLEN_LENGTH)),
                ("data", call.data),
            ],
        )
    return segments


def _segments_update_block(value: UpdateBlock) -> list[Segment]:
    segments = _prefixed("opening", _segments_curve_opening(value.opening))
    segments += _prefixed("sig0", _segments_curve_sig(value.sig0))
    segments += _prefixed("sig1", _segments_curve_sig(value.sig1))
    segments += [
        ("op", _uint_bytes("op", value.op, 1)),
        ("index", _uint_bytes("index", value.index, 1)),
        ("pq_root", value.pq_root),
        ("old_salt", value.old_salt),
        ("new_salt", value.new_salt),
    ]
    if value.op in _UPDATE_TAIL_OPS:
        if value.possession_sig is None:
            raise ValueError("REPLACE and ADD carry a possession signature")
        segments += [("new_kind", _uint_bytes("new_kind", value.new_kind, 1)), ("new_key", value.new_key)]
        segments += _prefixed("possession_sig", _segments_curve_sig(value.possession_sig))
    elif value.op == consts.OP_SET_MODULE:
        segments += _segments_module_triple(value.module, value.module_code_hash, value.init_policy_hash)
    elif value.op == consts.OP_INIT_RESERVE:
        if value.old_pq_opening is None:
            raise ValueError("INIT_RESERVE carries the old PQ opening")
        segments += _prefixed("old_pq_opening", _segments_pq_opening(value.old_pq_opening))
        segments += [(f"new_key_id{index}", word) for index, word in enumerate(value.new_key_ids)]
        segments += _prefixed("reserve_proofs", _segments_pq_proofs(value.reserve_proofs))
    return segments


def _segments_pq_vector(pq_epoch: int, key_ids: tuple[bytes, ...]) -> list[Segment]:
    segments = [("pq_epoch", _uint_bytes("pq_epoch", pq_epoch, _PQ_EPOCH_LENGTH))]
    return segments + [(f"key_id{index}", word) for index, word in enumerate(key_ids)]


def _segments_hash_opening(value: HashOpening) -> list[Segment]:
    segments = [("n", _uint_bytes("n", value.n, 1))]
    segments += [(f"slot_hash{index}", word) for index, word in enumerate(value.slot_hashes)]
    return segments + _segments_pq_vector(value.pq_epoch, value.key_ids) + [("salt", value.salt)]


def _segments_pq_opening(value: PqOpening) -> list[Segment]:
    return _segments_pq_vector(value.pq_epoch, value.key_ids)


def _segments_pq_sig(value: PqSig) -> list[Segment]:
    return [("index", _uint_bytes("index", value.index, 1)), ("pk", value.pk), ("sig", value.sig)]


def _segments_pq_pair(value: PqPair) -> list[Segment]:
    return _prefixed("a", _segments_pq_sig(value.a)) + _prefixed("b", _segments_pq_sig(value.b))


def _segments_pq_proofs(proofs: Sequence[PqSig]) -> list[Segment]:
    """A proof list: `proof<position>/index|pk|sig` for each proof, in list order."""
    segments: list[Segment] = []
    for proof in proofs:
        segments += _prefixed(f"proof{proof.index}", _segments_pq_sig(proof))
    return segments


def _segments_reserve_tail(value: ReserveTail) -> list[Segment]:
    segments = _prefixed("old_opening", _segments_pq_opening(value.old_opening))
    segments += [(f"new_key_id{index}", word) for index, word in enumerate(value.new_key_ids)]
    return segments + _prefixed("proofs", _segments_pq_proofs(value.proofs))


def _segments_birth_curve_proofs(proofs: Sequence[BirthCurveProof]) -> list[Segment]:
    """Birth curve proofs: `slot<j>/kind|key|sig/...` for each slot, in slot order."""
    segments: list[Segment] = []
    for position, proof in enumerate(proofs):
        segments += _prefixed(
            f"slot{position}",
            [
                ("kind", _uint_bytes("kind", proof.kind, 1)),
                ("key", proof.key),
                *_prefixed("sig", _segments_curve_sig(proof.sig)),
            ],
        )
    return segments


def _segments_birth_segment(value: BirthSegment) -> list[Segment]:
    segments = _prefixed("opening", _segments_hash_opening(value.opening))
    if value.opening.n == 0:
        segments += _segments_module_triple(
            value.initial_module, value.initial_module_code_hash, value.init_policy_hash
        )
    segments += _prefixed("curve_proofs", _segments_birth_curve_proofs(value.curve_proofs))
    return segments + _prefixed("pq_proofs", _segments_pq_proofs(value.pq_proofs))


def _segments_entry_prefix(value: EntryPrefix) -> list[Segment]:
    segments = [
        ("c", value.c),
        ("birth_len", _uint_bytes("birth_len", value.birth_len, consts.ENTRY_HEAD_LEN - consts.WORD_LENGTH)),
    ]
    if value.birth is not None:
        segments += _prefixed("birth", _segments_birth_segment(value.birth))
    return segments


def _segments_spend_body(value: Spend) -> list[Segment]:
    segments = [("valid_until", _uint_bytes("valid_until", value.valid_until, consts.VALID_UNTIL_LENGTH))]
    segments += _prefixed("opening", _segments_curve_opening(value.opening))
    segments += _prefixed("sig0", _segments_curve_sig(value.sig0))
    segments += _prefixed("sig1", _segments_curve_sig(value.sig1))
    return segments + _prefixed("calls", _segments_calls(value.calls))


def _segments_certificate(value: PqCertificate) -> list[Segment]:
    if type(value.opening) is HashOpening:
        segments = _prefixed("opening", _segments_hash_opening(value.opening))
    else:
        segments = _prefixed("opening", _segments_pq_opening(value.opening))
    segments += [(f"new_key_id{index}", word) for index, word in enumerate(value.new_key_ids)]
    segments += _prefixed("pair", _segments_pq_pair(value.pair))
    return segments + _prefixed("proofs", _segments_pq_proofs(value.proofs))


def _segments_module_triple(module: bytes, code_hash: bytes, policy: bytes, *, v04: bool = False) -> list[Segment]:
    fields = [("module", module), ("module_code_hash", code_hash)]
    if v04:
        if policy != consts.ZERO_WORD:
            raise ValueError("the historical module record cannot bind a policy")
        return fields
    return fields + [("init_policy_hash", policy)]


def _segments_body(value: Operation, *, v04: bool = False) -> list[Segment]:
    """Body fields of an operation, without the selector."""
    if type(value) is Spend:
        return _segments_spend_body(value)
    if type(value) is UpdateAndSpend:
        segments = [("k", _uint_bytes("k", len(value.blocks), 1))]
        for index, block in enumerate(value.blocks):
            segments += _prefixed(f"block{index}", _segments_update_block(block))
        return segments + _prefixed("spend", _segments_spend_body(value.spend))
    if type(value) is Config:
        return _prefixed("block", _segments_update_block(value.block))
    if type(value) in (PqCert, Migra):
        segments = [("k", _uint_bytes("k", len(value.certificates), 1))]
        for index, certificate in enumerate(value.certificates):
            segments += _prefixed(f"cert{index}", _segments_certificate(certificate))
        if type(value) is Migra:
            segments += _prefixed("opening", _segments_pq_opening(value.opening))
            segments += _segments_module_triple(value.module, value.module_code_hash, value.init_policy_hash, v04=v04)
            segments += _prefixed("pair", _segments_pq_pair(value.pair))
        return segments
    if type(value) is PqSpend:
        segments = [("valid_until", _uint_bytes("valid_until", value.valid_until, consts.VALID_UNTIL_LENGTH))]
        segments += _prefixed("opening", _segments_pq_opening(value.opening))
        segments += _prefixed("pair", _segments_pq_pair(value.pair))
        return segments + _prefixed("calls", _segments_calls(value.calls))
    if type(value) is PqSetModule:
        segments = _prefixed("opening", _segments_pq_opening(value.opening))
        segments += _segments_module_triple(value.module, value.module_code_hash, value.init_policy_hash, v04=v04)
        return segments + _prefixed("pair", _segments_pq_pair(value.pair))
    if type(value) is PublishConfig:
        return _prefixed("opening", _segments_hash_opening(value.opening))
    if type(value) is Initialize:
        return _prefixed("segment", _segments_birth_segment(value.segment))
    if type(value) is Execute4337:
        segments = [
            ("expected_config", value.expected_config),
            (
                "expected_update_nonce",
                _uint_bytes("expected_update_nonce", value.expected_update_nonce, _EXPECTED_UPDATE_NONCE_LENGTH),
            ),
        ]
        return segments + _prefixed("calls", _segments_calls(value.calls))
    if type(value) is Upgrade:
        return [
            ("tag", b"\x00"),
            ("n", _uint_bytes("n", value.n, 4)),
            ("valid_until", _uint_bytes("valid_until", value.valid_until, consts.VALID_UNTIL_LENGTH)),
            ("destination", value.destination),
            ("code_hash", value.code_hash),
            *_prefixed("opening", _segments_pq_opening(value.opening)),
            *_prefixed("pair", _segments_pq_pair(value.pair)),
        ]
    if type(value) is SchemeCall:
        return [("tag", b"\x01"), ("payload", value.payload)]
    raise TypeError(f"not an operation: {type(value).__name__}")


def _segments_wrapper(value: WrapperSignature) -> list[Segment]:
    segments = [("valid_until", _uint_bytes("valid_until", value.valid_until, consts.VALID_UNTIL_LENGTH))]
    segments += _prefixed("opening", _segments_curve_opening(value.opening))
    segments += _prefixed("sig0", _segments_curve_sig(value.sig0))
    return segments + _prefixed("sig1", _segments_curve_sig(value.sig1))


def _segments_user_op_signature(value: UserOpSignature) -> list[Segment]:
    segments = _segments_wrapper(value.prefix)
    if value.birth is not None:
        segments += _prefixed("birth", _segments_birth_segment(value.birth))
    return segments


_ELEMENT_SEGMENTS: dict[type, Callable[[object], list[Segment]]] = {
    ValidUntil: _segments_valid_until,  # type: ignore[dict-item]
    Hdr: _segments_hdr,  # type: ignore[dict-item]
    CurveOpening: _segments_curve_opening,  # type: ignore[dict-item]
    CurveSig: _segments_curve_sig,  # type: ignore[dict-item]
    Calls: _segments_calls,  # type: ignore[dict-item]
    UpdateBlock: _segments_update_block,  # type: ignore[dict-item]
    HashOpening: _segments_hash_opening,  # type: ignore[dict-item]
    PqOpening: _segments_pq_opening,  # type: ignore[dict-item]
    PqSig: _segments_pq_sig,  # type: ignore[dict-item]
    PqPair: _segments_pq_pair,  # type: ignore[dict-item]
    WrapperSignature: _segments_wrapper,  # type: ignore[dict-item]
    ReserveTail: _segments_reserve_tail,  # type: ignore[dict-item]
    BirthSegment: _segments_birth_segment,  # type: ignore[dict-item]
    EntryPrefix: _segments_entry_prefix,  # type: ignore[dict-item]
    PqCertificate: _segments_certificate,  # type: ignore[dict-item]
    UserOpSignature: _segments_user_op_signature,  # type: ignore[dict-item]
}


def layout_pq_proofs(proofs: Sequence[PqSig]) -> tuple[Segment, ...]:
    """The fields of a proof list (a tuple of PqSig), in byte order."""
    _check_tuple("proofs", tuple(proofs), PqSig)
    return tuple(_segments_pq_proofs(proofs))


def layout_birth_curve_proofs(proofs: Sequence[BirthCurveProof]) -> tuple[Segment, ...]:
    """The fields of a list of birth curve proofs, in byte order."""
    _check_tuple("proofs", tuple(proofs), BirthCurveProof)
    return tuple(_segments_birth_curve_proofs(proofs))


def layout(value: object, *, v04: bool = False) -> tuple[Segment, ...]:
    """The encoding of an element, operation or wrapper signature, split into named fields in byte order.

    An operation starts with the field `selector`. The concatenation of the bytes is
    exactly the encoding; the paths name the grammar fields (for example
    `opening/slot1/kind`, `calls/call0/vlen`).
    """
    if type(value) in _OPERATION_TYPES:
        name = value.SELECTOR_NAME  # type: ignore[attr-defined]
        return (("selector", consts.SELECTORS_BY_NAME[name]), *_segments_body(value, v04=v04))  # type: ignore[arg-type]
    builder = _ELEMENT_SEGMENTS.get(type(value))
    if builder is None:
        raise TypeError(f"no layout for {type(value).__name__}")
    return tuple(builder(value))


# ---------------------------------------------------------------------------
# Encoders: the layout bytes, accepted only if the parser gives back the same value.
# ---------------------------------------------------------------------------


def _round_trip(raw: bytes, parsed: Callable[[], object], value: object) -> bytes:
    """Return `raw` when parsing it gives back exactly `value`; ValueError otherwise."""
    try:
        result = parsed()
    except GlauxError as exc:
        raise ValueError(f"the value is not grammatical: {exc}") from exc
    if result != value:
        raise ValueError("the value does not survive a round trip (a derived field is inconsistent)")
    return raw


def _encode_element(value: object, parser: Callable[..., tuple[object, int]], *extra: int) -> bytes:
    """Encode an element and check `parse(encode(v)) == (v, len)`."""
    expected_type = {
        parse_valid_until: ValidUntil,
        parse_hdr: Hdr,
        parse_curve_opening: CurveOpening,
        parse_curve_sig: CurveSig,
        parse_calls: Calls,
        parse_update_block: UpdateBlock,
        parse_hash_opening: HashOpening,
        parse_pq_opening: PqOpening,
        parse_pq_sig: PqSig,
        parse_pq_pair: PqPair,
    }[parser]
    if type(value) is not expected_type:
        raise TypeError(f"value must be {expected_type.__name__}, not {type(value).__name__}")
    raw = b"".join(segment for _, segment in layout(value))
    return _round_trip(raw, lambda: parser(raw, 0, *extra), (value, len(raw)))


def encode_valid_until(value: ValidUntil) -> bytes:
    """Encode `validUntil` (5 bytes)."""
    return _encode_element(value, parse_valid_until)


def encode_hdr(value: Hdr) -> bytes:
    """Encode an opening header (1 byte)."""
    return _encode_element(value, parse_hdr)


def encode_curve_opening(value: CurveOpening) -> bytes:
    """Encode a CurveOpening."""
    return _encode_element(value, parse_curve_opening)


def encode_curve_sig(value: CurveSig) -> bytes:
    """Encode a CurveSig of its own kind."""
    if type(value) is not CurveSig:
        raise TypeError(f"value must be a CurveSig, not {type(value).__name__}")
    return _encode_element(value, parse_curve_sig, value.kind)


def encode_calls(value: Calls) -> bytes:
    """Encode Calls."""
    return _encode_element(value, parse_calls)


def encode_update_block(value: UpdateBlock) -> bytes:
    """Encode an UpdateBlock."""
    return _encode_element(value, parse_update_block)


def encode_hash_opening(value: HashOpening) -> bytes:
    """Encode a HashOpening."""
    return _encode_element(value, parse_hash_opening)


def encode_pq_opening(value: PqOpening) -> bytes:
    """Encode a PqOpening (132 bytes)."""
    return _encode_element(value, parse_pq_opening)


def encode_pq_sig(value: PqSig) -> bytes:
    """Encode a PqSig (7,889 bytes)."""
    return _encode_element(value, parse_pq_sig)


def encode_pq_pair(value: PqPair) -> bytes:
    """Encode a PqPair (15,778 bytes)."""
    return _encode_element(value, parse_pq_pair)


def _joined(segments: Sequence[Segment]) -> bytes:
    return b"".join(raw for _, raw in segments)


def encode_pq_proof(value: PqSig) -> bytes:
    """Encode one proof (7,889 bytes) whose expected position is its own index."""
    if type(value) is not PqSig:
        raise TypeError(f"value must be a PqSig, not {type(value).__name__}")
    raw = _joined(_segments_pq_sig(value))
    return _round_trip(raw, lambda: parse_pq_proof(raw, 0, value.index), (value, len(raw)))


def proofs_mask(proofs: Sequence[PqSig]) -> int:
    """The mask whose set bits are the indices of `proofs`; ValueError unless strictly increasing in 0..3."""
    _check_tuple("proofs", tuple(proofs), PqSig)
    indices = [proof.index for proof in proofs]
    if indices != sorted(set(indices)) or any(not 0 <= index < _PQ_INDEX_LIMIT for index in indices):
        raise ValueError("proof indices must be strictly increasing positions 0..3")
    return sum(1 << index for index in indices)


def encode_pq_proofs(value: tuple[PqSig, ...]) -> bytes:
    """Encode a proof list; its mask is given by the indices of the proofs."""
    mask = proofs_mask(value)
    raw = _joined(_segments_pq_proofs(value))
    return _round_trip(raw, lambda: parse_pq_proofs(raw, 0, mask), (tuple(value), len(raw)))


def encode_reserve_tail(value: ReserveTail) -> bytes:
    """Encode the INIT_RESERVE tail."""
    if type(value) is not ReserveTail:
        raise TypeError(f"value must be a ReserveTail, not {type(value).__name__}")
    raw = _joined(_segments_reserve_tail(value))
    return _round_trip(raw, lambda: parse_reserve_tail(raw, 0), (value, len(raw)))


def encode_birth_curve_proofs(value: tuple[BirthCurveProof, ...]) -> bytes:
    """Encode birth curve proofs; `n` is their number."""
    _check_tuple("value", tuple(value), BirthCurveProof)
    raw = _joined(_segments_birth_curve_proofs(value))
    return _round_trip(raw, lambda: parse_birth_curve_proofs(raw, 0, len(value)), (tuple(value), len(raw)))


def encode_birth_segment(value: BirthSegment) -> bytes:
    """Encode a BirthSegment."""
    if type(value) is not BirthSegment:
        raise TypeError(f"value must be a BirthSegment, not {type(value).__name__}")
    raw = _joined(_segments_birth_segment(value))
    return _round_trip(raw, lambda: parse_birth_segment(raw, 0), (value, len(raw)))


def encode_entry_prefix(value: EntryPrefix) -> bytes:
    """Encode the Entry prefix `c ‖ birthLen ‖ segment` (without account calldata)."""
    if type(value) is not EntryPrefix:
        raise TypeError(f"value must be an EntryPrefix, not {type(value).__name__}")
    raw = _joined(_segments_entry_prefix(value))
    return _round_trip(raw, lambda: parse_entry_prefix(raw, 0), (value, len(raw)))


def certificate_mode_pq(value: PqCertificate) -> bool:
    """The `mode_pq` under which a certificate parses: True when its opening is a PqOpening."""
    return type(value.opening) is PqOpening


def encode_certificate(value: PqCertificate) -> bytes:
    """Encode one certificate, with the opening its own type selects."""
    if type(value) is not PqCertificate:
        raise TypeError(f"value must be a PqCertificate, not {type(value).__name__}")
    raw = _joined(_segments_certificate(value))
    mode_pq = certificate_mode_pq(value)
    return _round_trip(raw, lambda: parse_certificate(raw, 0, mode_pq), (value, len(raw)))


def encode_user_op_signature(value: UserOpSignature) -> bytes:
    """Encode an ERC-4337 signature: the prefix, then the optional BirthSegment."""
    if type(value) is not UserOpSignature:
        raise TypeError(f"value must be a UserOpSignature, not {type(value).__name__}")
    raw = _joined(_segments_user_op_signature(value))
    return _round_trip(raw, lambda: parse_user_op_signature(raw), value)


def operation_mode_pq(value: Operation) -> bool:
    """The `mode_pq` under which `value` parses: True only for a PqCert whose certificates use PqOpening."""
    return type(value) is PqCert and bool(value.certificates) and type(value.certificates[0].opening) is PqOpening


def encode_operation(value: Operation | WrapperSignature, *, v04: bool = False) -> bytes:
    """Encode an operation (selector included) or a wrapper signature; inverse of the two parsers."""
    if type(value) not in (*_OPERATION_TYPES, WrapperSignature):
        raise TypeError(f"value must be an operation or WrapperSignature, not {type(value).__name__}")
    raw = b"".join(segment for _, segment in layout(value, v04=v04))
    if type(value) is WrapperSignature:
        return _round_trip(raw, lambda: parse_wrapper_signature(raw), value)
    mode_pq = operation_mode_pq(value)  # type: ignore[arg-type]
    return _round_trip(raw, lambda: parse_operation(raw, mode_pq=mode_pq, v04=v04), value)


# ---------------------------------------------------------------------------
# Builders: values with their derived fields computed.
# ---------------------------------------------------------------------------


def build_curve_opening(
    n: int, i0: int, i1: int, kind0: int, key0: bytes, kind1: int, key1: bytes, opaque: Sequence[bytes], x: bytes
) -> CurveOpening:
    """A CurveOpening whose revealed slot hashes and `c` are computed; `opaque` lists the other n-2 slot hashes."""
    opaque_iter = iter(tuple(opaque))
    slots = []
    for position in range(n):
        if position == i0:
            slots.append(commitment.slot_hash(kind0, key0))
        elif position == i1:
            slots.append(commitment.slot_hash(kind1, key1))
        else:
            slots.append(next(opaque_iter))
    if next(opaque_iter, None) is not None:
        raise ValueError("too many opaque slot hashes")
    return CurveOpening(n, i0, i1, kind0, key0, kind1, key1, tuple(slots), x, commitment.commitment(n, slots, x))


def build_hash_opening(
    n: int, slot_hashes: Sequence[bytes], pq_epoch: int, key_ids: Sequence[bytes], salt: bytes
) -> HashOpening:
    """A HashOpening whose pqRoot, X and c are computed."""
    root = commitment.pq_root(pq_epoch, key_ids)
    x = commitment.x_value(root, salt)
    slots = tuple(slot_hashes)
    return HashOpening(n, slots, pq_epoch, tuple(key_ids), salt, root, x, commitment.commitment(n, slots, x))


def build_pq_opening(pq_epoch: int, key_ids: Sequence[bytes]) -> PqOpening:
    """A PqOpening whose pqRoot is computed."""
    return PqOpening(pq_epoch, tuple(key_ids), commitment.pq_root(pq_epoch, key_ids))
