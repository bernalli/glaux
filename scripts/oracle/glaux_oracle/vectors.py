"""Strict reader of the parity vector files and of their manifest, and the JSON form of the values.

Documents (interface §2 and §5, vector schema v3):

- vector file: `{"format": "glaux.vectors/1", "op", "seed", "vectors": [...]}`, every vector
  `{"id", "op", "calldata", "pre", "ctx", "expected"}`;
- manifest: `{"format": "glaux.manifest/1", "files": [{"path", "sha256", "seed", "op", "count"}]}`;
- sequence (interface §5.4): `{"format": "glaux.sequence/1", "id", "worlds": {"A", "B"?}, "steps": [...]}`,
  every world `{"pre", "context"}` and every step `{"world", "action", "expected"}`; a sequence is checked in
  its structure and references only, never replayed.

The reader rejects, with a `VectorFormatError(reason, pointer)`: invalid JSON (with
trailing data and truncation), duplicate keys at any level, NaN and Infinity, JSON
numbers anywhere, missing or extra fields, wrong JSON types, non-canonical hex,
integers above their width and enum values outside their set, conditional defaults
that disagree with their discriminant and derived values that disagree with their
source. A derived value is recomputed with the oracle itself: a codec record whose
status is `ok` is parsed again from its calldata and must give the declared `end`
and values (a rejection is INCONSISTENT); a codec record whose status is `error` is
checked in its structure only (interface §10); a pure vector's `expected` must be
the oracle's result on its `pre`.

Checks run in this order: JSON framing, duplicate keys and non-finite tokens (in
document order), then the schema of each object (missing fields, extra fields, then
the fields in schema order), then the cross-field and oracle checks.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from eth_utils import keccak

from . import commitment, consts, digest, encoding, signatures, state, webauthn
from .encoding import (
    BirthCurveProof,
    BirthSegment,
    Call,
    Calls,
    CurveOpening,
    CurveSig,
    EntryPrefix,
    HashOpening,
    Hdr,
    PqCertificate,
    PqOpening,
    PqPair,
    PqSig,
    ReserveTail,
    UpdateBlock,
    ValidUntil,
)
from .errors import GlauxError, VectorFormatError

FORMAT_VECTORS = "glaux.vectors/1"
FORMAT_MANIFEST = "glaux.manifest/1"
FORMAT_SEQUENCE = "glaux.sequence/1"
#: World names of a sequence; the first is required.
SEQUENCE_WORLDS = ("A", "B")
MAX_FILE_BYTES = 2_000_000
MANIFEST_NAME = "MANIFEST.json"
SOLIDITY_OUT = "solidity_out"

#: Element op ids and the snake-case name of their parser.
CODEC_ELEMENTS: dict[str, str] = {
    "codec.validUntil": "valid_until",
    "codec.hdr": "hdr",
    "codec.curveOpening": "curve_opening",
    "codec.curveSig": "curve_sig",
    "codec.calls": "calls",
    "codec.updateBlock": "update_block",
    "codec.hashOpening": "hash_opening",
    "codec.pqOpening": "pq_opening",
    "codec.pqSig": "pq_sig",
    "codec.pqPair": "pq_pair",
    "codec.reserveTail": "reserve_tail",
    "codec.pqProofs": "pq_proofs",
    "codec.birthCurveProofs": "birth_curve_proofs",
    "codec.birthSegment": "birth_segment",
    "codec.entryPrefix": "entry_prefix",
    "codec.certificate": "certificate",
}
#: The extra `pre` field of the element op ids whose parser takes one more argument.
CODEC_PARAMETERS: dict[str, str] = {
    "codec.curveSig": "kind",
    "codec.pqProofs": "mask",
    "codec.birthCurveProofs": "n",
    "codec.certificate": "modePq",
}
#: The ERC-4337 split of a signature into its ordinary prefix and its suffix (no offset, empty `pre`).
USER_OP_SPLIT = "codec.userOpSplit"
COMMIT_OPS = (
    "commit.slotHash",
    "commit.keyId",
    "commit.pqRoot",
    "commit.x",
    "commit.c",
    "commit.create2Address",
    "commit.initHash",
    "commit.checkCommitment",
    "commit.withCommitment",
)
STATE_OPS = ("state.decode", "state.packModule", "state.unpackModule")
DIGEST_OPS = (
    "digest.call",
    "digest.calls",
    "digest.spend",
    "digest.userOp",
    "digest.message",
    "digest.config",
    "digest.pqCert",
    "digest.migra",
    "digest.pqSpend",
    "digest.pqModule",
    "digest.authorize",
    "digest.clientDataJson",
    "digest.webauthnMessage",
    "digest.userOpHash",
    "digest.birth",
)
#: The op ids added by vector schema v3; their vectors carry no older counterpart.
V3_OPS: tuple[str, ...] = (
    "codec.reserveTail",
    "codec.pqProofs",
    "codec.birthCurveProofs",
    "codec.birthSegment",
    "codec.entryPrefix",
    "codec.certificate",
    USER_OP_SPLIT,
    "digest.birth",
)
#: The closed list of op ids.
OP_IDS: tuple[str, ...] = (
    *CODEC_ELEMENTS,
    USER_OP_SPLIT,
    "codec.operation",
    *COMMIT_OPS,
    *STATE_OPS,
    *DIGEST_OPS,
    "sig.verify",
    "machine.tx",
)
#: The op id of the state-transition vectors, whose mutations follow interface §5.2 (v2.10).
MACHINE_OP = "machine.tx"

_ID_PATTERN = re.compile(r"[a-z0-9./_-]+")
_UINT_PATTERN = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]*)")
_BYTES_PATTERN = re.compile(r"0x(?:[0-9a-f]{2})*")
_MUTATION_MARK = "/mut/"
_STATUS_VALUES = ("ok", "error")
_GRAMMAR_ERRORS = ("BadEncoding",)
_FORMS = ("calldata", "wrapperSignature", "userOpSignature")
#: Forms of `codec.operation` that are signatures: no selector and `modePq` false.
_SIGNATURE_FORMS = ("wrapperSignature", "userOpSignature")

_JsonPath = tuple[str | int, ...]


# ---------------------------------------------------------------------------
# JSON values of the oracle types.
# ---------------------------------------------------------------------------


def hex_uint(value: int) -> str:
    """An integer as `0x` + minimal lowercase hex (`0x0` for zero)."""
    if type(value) is not int or value < 0:
        raise ValueError("only unsigned integers have a hex form")
    return hex(value)


def hex_bytes(value: bytes) -> str:
    """A byte string as `0x` + lowercase hex (`0x` when empty)."""
    if type(value) is not bytes:
        raise TypeError(f"expected bytes, not {type(value).__name__}")
    return "0x" + value.hex()


def curve_sig_json(value: CurveSig) -> dict[str, Any]:
    """The `CurveSig` object."""
    return {
        "kind": hex_uint(value.kind),
        "word0": hex_bytes(value.word0),
        "word1": hex_bytes(value.word1),
        "authenticatorData": hex_bytes(value.authenticator_data),
        "clientDataFields": hex_bytes(value.client_data_fields),
    }


def curve_opening_json(value: CurveOpening) -> dict[str, Any]:
    """The `CurveOpening` object."""
    return {
        "n": hex_uint(value.n),
        "i0": hex_uint(value.i0),
        "i1": hex_uint(value.i1),
        "kind0": hex_uint(value.kind0),
        "key0": hex_bytes(value.key0),
        "kind1": hex_uint(value.kind1),
        "key1": hex_bytes(value.key1),
        "slotHashes": [hex_bytes(word) for word in value.slot_hashes],
        "x": hex_bytes(value.x),
        "c": hex_bytes(value.c),
    }


def call_json(value: Call) -> dict[str, Any]:
    """The `Call` object."""
    return {
        "to": hex_bytes(value.to),
        "value": hex_uint(value.value),
        "minCallGas": hex_uint(value.min_call_gas),
        "data": hex_bytes(value.data),
    }


def hash_opening_json(value: HashOpening) -> dict[str, Any]:
    """The `HashOpening` object."""
    return {
        "n": hex_uint(value.n),
        "slotHashes": [hex_bytes(word) for word in value.slot_hashes],
        "pqEpoch": hex_uint(value.pq_epoch),
        "keyIds": [hex_bytes(word) for word in value.key_ids],
        "salt": hex_bytes(value.salt),
        "pqRoot": hex_bytes(value.pq_root),
        "x": hex_bytes(value.x),
        "c": hex_bytes(value.c),
    }


def pq_opening_json(value: PqOpening) -> dict[str, Any]:
    """The `PqOpening` object."""
    return {
        "pqEpoch": hex_uint(value.pq_epoch),
        "keyIds": [hex_bytes(word) for word in value.key_ids],
        "pqRoot": hex_bytes(value.pq_root),
    }


def pq_sig_json(value: PqSig) -> dict[str, Any]:
    """The `PqSig` object: the signature bytes are committed by their keccak256."""
    return {"index": hex_uint(value.index), "pk": hex_bytes(value.pk), "sigKeccak": hex_bytes(keccak(value.sig))}


def update_block_json(value: UpdateBlock) -> dict[str, Any]:
    """The `UpdateBlock` object."""
    row = {
        "opening": curve_opening_json(value.opening),
        "sig0": curve_sig_json(value.sig0),
        "sig1": curve_sig_json(value.sig1),
        "op": hex_uint(value.op),
        "index": hex_uint(value.index),
        "pqRoot": hex_bytes(value.pq_root),
        "oldSalt": hex_bytes(value.old_salt),
        "newSalt": hex_bytes(value.new_salt),
        "newKind": hex_uint(value.new_kind),
        "newKey": hex_bytes(value.new_key),
        "possessionSig": None if value.possession_sig is None else curve_sig_json(value.possession_sig),
        "newKeyIds": [hex_bytes(word) for word in value.new_key_ids],
        "oldPqOpening": None if value.old_pq_opening is None else pq_opening_json(value.old_pq_opening),
        "reserveProofs": [pq_sig_json(proof) for proof in value.reserve_proofs],
    }

    if value.op == consts.OP_SET_MODULE:
        row.update(module=hex_bytes(value.module), moduleCodeHash=hex_bytes(value.module_code_hash),
                   initPolicyHash=hex_bytes(value.init_policy_hash))
    return row


def reserve_tail_json(value: ReserveTail) -> dict[str, Any]:
    """The value of `codec.reserveTail`."""
    return {
        "oldPqOpening": pq_opening_json(value.old_opening),
        "newKeyIds": [hex_bytes(word) for word in value.new_key_ids],
        "mask": hex_uint(value.mask),
        "proofs": [pq_sig_json(proof) for proof in value.proofs],
    }


def birth_curve_proof_json(value: BirthCurveProof) -> dict[str, Any]:
    """The `BirthCurveProof` object."""
    return {
        "kind": hex_uint(value.kind),
        "key": hex_bytes(value.key),
        "slotHash": hex_bytes(value.slot_hash),
        "sig": curve_sig_json(value.sig),
    }


def birth_segment_json(value: BirthSegment) -> dict[str, Any]:
    """The `BirthSegment` object."""
    row = {
        "opening": hash_opening_json(value.opening),
        "curveProofs": [birth_curve_proof_json(proof) for proof in value.curve_proofs],
        "pqMask": hex_uint(value.pq_mask),
        "pqProofs": [pq_sig_json(proof) for proof in value.pq_proofs],
    }

    if value.opening.n == 0:
        row.update(
            initialModule=hex_bytes(value.initial_module),
            initialModuleCodeHash=hex_bytes(value.initial_module_code_hash),
            initPolicyHash=hex_bytes(value.init_policy_hash),
        )
    return row


def entry_prefix_json(value: EntryPrefix) -> dict[str, Any]:
    """The value of `codec.entryPrefix`; `accountDataOffset` is relative to the parsed input."""
    return {
        "c": hex_bytes(value.c),
        "birthLen": hex_uint(value.birth_len),
        "birth": None if value.birth is None else birth_segment_json(value.birth),
        "accountDataOffset": hex_uint(value.account_data_offset),
    }


def certificate_json(value: PqCertificate) -> dict[str, Any]:
    """The `Certificate` object: exactly one of the two openings is non-null."""
    mode_pq = type(value.opening) is PqOpening
    return {
        "modePq": mode_pq,
        "hashOpening": None if mode_pq else hash_opening_json(value.opening),  # type: ignore[arg-type]
        "pqOpening": pq_opening_json(value.opening) if mode_pq else None,  # type: ignore[arg-type]
        "newKeyIds": [hex_bytes(word) for word in value.new_key_ids],
        "pair": {"a": pq_sig_json(value.pair.a), "b": pq_sig_json(value.pair.b)},
        "newMask": hex_uint(value.new_mask),
        "proofs": [pq_sig_json(proof) for proof in value.proofs],
    }


def element_json(value: object) -> dict[str, Any]:
    """The `expected.value` object of a codec vector for a parsed element."""
    if type(value) is ValidUntil:
        return {"validUntil": hex_uint(value.valid_until)}
    if type(value) is Hdr:
        return {"i0": hex_uint(value.i0), "i1": hex_uint(value.i1), "n": hex_uint(value.n)}
    if type(value) is CurveOpening:
        return curve_opening_json(value)
    if type(value) is CurveSig:
        return curve_sig_json(value)
    if type(value) is Calls:
        return {"calls": [call_json(call) for call in value.calls], "callsHash": hex_bytes(digest.calls_hash(value))}
    if type(value) is UpdateBlock:
        return update_block_json(value)
    if type(value) is HashOpening:
        return hash_opening_json(value)
    if type(value) is PqOpening:
        return pq_opening_json(value)
    if type(value) is PqSig:
        return pq_sig_json(value)
    if type(value) is PqPair:
        return {"a": pq_sig_json(value.a), "b": pq_sig_json(value.b)}
    if type(value) is ReserveTail:
        return reserve_tail_json(value)
    if type(value) is BirthSegment:
        return birth_segment_json(value)
    if type(value) is EntryPrefix:
        return entry_prefix_json(value)
    if type(value) is PqCertificate:
        return certificate_json(value)
    if type(value) is tuple and all(type(item) is PqSig for item in value):
        return {"proofs": [pq_sig_json(item) for item in value]}
    if type(value) is tuple and all(type(item) is BirthCurveProof for item in value):
        return {"proofs": [birth_curve_proof_json(item) for item in value]}
    raise TypeError(f"no JSON form for {type(value).__name__}")


# ---------------------------------------------------------------------------
# Strict JSON framing.
# ---------------------------------------------------------------------------


class _Number:
    """A JSON number: never a valid value in these documents (WRONG_TYPE where it appears)."""

    __slots__ = ("text",)

    def __init__(self, text: str) -> None:
        """Keep the literal for diagnostics."""
        self.text = text


class _NonFinite:
    """A NaN or Infinity token."""

    __slots__ = ("text",)

    def __init__(self, text: str) -> None:
        """Keep the literal for diagnostics."""
        self.text = text


class _Pairs(list):  # type: ignore[type-arg]
    """An object as decoded: its (key, value) pairs in document order, duplicates included."""


def _pointer(path: _JsonPath) -> str:
    """RFC 6901 pointer of a path (`~` → `~0`, `/` → `~1`)."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in path)


def _fail(reason: str, path: _JsonPath, detail: str = "") -> NoReturn:
    """Raise the format error of `reason` at `path`."""
    raise VectorFormatError(reason, _pointer(path), detail)


def _decode(text: str) -> object:
    """Decode JSON text keeping numbers, non-finite tokens and duplicate keys visible."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_Pairs,
            parse_int=_Number,
            parse_float=_Number,
            parse_constant=_NonFinite,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        _fail("INVALID_JSON", (), str(exc))


def _normalize(node: object, path: _JsonPath) -> object:
    """Turn decoded pairs into dicts in document order; report the first duplicate key or non-finite token."""
    if isinstance(node, _Pairs):
        result: dict[str, object] = {}
        for key, value in node:
            if key in result:
                _fail("DUPLICATE_KEY", (*path, key))
            result[key] = _normalize(value, (*path, key))
        return result
    if isinstance(node, list):
        return [_normalize(item, (*path, index)) for index, item in enumerate(node)]
    if isinstance(node, _NonFinite):
        _fail("NON_FINITE", path, node.text)
    return node


def strict_json(text: str) -> object:
    """Decode a document with the framing rules; numbers stay as markers that every schema rejects."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, not {type(text).__name__}")
    return _normalize(_decode(text), ())


# ---------------------------------------------------------------------------
# Field checks.
# ---------------------------------------------------------------------------


def _object(
    node: object, path: _JsonPath, names: Sequence[str], *, optional: Sequence[str] = ()
) -> dict[str, Any]:
    """A closed object with required and explicitly optional fields."""
    if type(node) is not dict:
        _fail("WRONG_TYPE", path, "expected an object")
    for name in names:
        if name not in node:
            _fail("MISSING_FIELD", (*path, name))
    for name in node:
        if name not in names and name not in optional:
            _fail("EXTRA_FIELD", (*path, name))
    return node


def _string(node: object, path: _JsonPath) -> str:
    """A JSON string."""
    if type(node) is not str:
        _fail("WRONG_TYPE", path, "expected a string")
    return node


def _uint(node: object, path: _JsonPath, bits: int) -> int:
    """A uintN: minimal lowercase hex, below 2^N."""
    text = _string(node, path)
    if _UINT_PATTERN.fullmatch(text) is None:
        _fail("BAD_HEX", path, "expected 0x + minimal lowercase hex")
    value = int(text[2:], 16)
    if value >> bits:
        _fail("OUT_OF_RANGE", path, f"above uint{bits}")
    return value


def _uint_in(node: object, path: _JsonPath, bits: int, allowed: Sequence[int]) -> int:
    """A uintN restricted to an enumerated set."""
    value = _uint(node, path, bits)
    if value not in allowed:
        _fail("OUT_OF_RANGE", path, f"{value} not in {tuple(allowed)}")
    return value


def _bytes(node: object, path: _JsonPath, length: int | None = None) -> bytes:
    """A byte string: `0x` + lowercase hex of even length, of exactly `length` bytes when given."""
    text = _string(node, path)
    if _BYTES_PATTERN.fullmatch(text) is None:
        _fail("BAD_HEX", path, "expected 0x + lowercase hex of even length")
    value = bytes.fromhex(text[2:])
    if length is not None and len(value) != length:
        _fail("BAD_HEX", path, f"expected {length} bytes, got {len(value)}")
    return value


def _word(node: object, path: _JsonPath) -> bytes:
    """A bytes32."""
    return _bytes(node, path, consts.WORD_LENGTH)


def _address(node: object, path: _JsonPath) -> bytes:
    """A bytes20."""
    return _bytes(node, path, consts.ADDRESS_LENGTH)


def _bool(node: object, path: _JsonPath) -> bool:
    """A JSON boolean."""
    if type(node) is not bool:
        _fail("WRONG_TYPE", path, "expected a boolean")
    return node


def _enum(node: object, path: _JsonPath, allowed: Sequence[str]) -> str:
    """A string enumeration."""
    text = _string(node, path)
    if text not in allowed:
        _fail("OUT_OF_RANGE", path, f"{text!r} not in {tuple(allowed)}")
    return text


def _nullable_enum(node: object, path: _JsonPath, allowed: Sequence[str]) -> str | None:
    """A string enumeration or null."""
    return None if node is None else _enum(node, path, allowed)


def _array(node: object, path: _JsonPath) -> list[Any]:
    """A JSON array."""
    if type(node) is not list:
        _fail("WRONG_TYPE", path, "expected an array")
    return node


def _words(node: object, path: _JsonPath, count: int | None = None) -> tuple[bytes, ...]:
    """An array of bytes32; its length must be `count` when given (INCONSISTENT otherwise)."""
    items = _array(node, path)
    words = tuple(_word(item, (*path, index)) for index, item in enumerate(items))
    if count is not None and len(words) != count:
        _fail("INCONSISTENT", path, f"expected {count} entries, got {len(words)}")
    return words


def _key(node: object, path: _JsonPath, kind: int) -> bytes:
    """Key material whose length follows the (already checked) kind."""
    return _bytes(node, path, consts.key_length(kind))


def _empty_object(node: object, path: _JsonPath) -> None:
    """The closed empty object `{}`."""
    _object(node, path, ())


def _compare(declared: object, actual: object, path: _JsonPath) -> None:
    """INCONSISTENT at the first location where the declared JSON differs from the oracle's."""
    if isinstance(declared, dict) and isinstance(actual, dict):
        for name, value in actual.items():
            _compare(declared.get(name), value, (*path, name))
        return
    if isinstance(declared, list) and isinstance(actual, list):
        if len(declared) != len(actual):
            _fail("INCONSISTENT", path, f"expected {len(actual)} entries")
        for index, (left, right) in enumerate(zip(declared, actual, strict=True)):
            _compare(left, right, (*path, index))
        return
    if type(declared) is not type(actual) or declared != actual:
        _fail("INCONSISTENT", path, f"the oracle gives {actual!r}")


# ---------------------------------------------------------------------------
# Shared value objects (vector schema §3).
# ---------------------------------------------------------------------------


def _check_curve_opening(node: object, path: _JsonPath) -> None:
    """`CurveOpening`: kinds before their keys, `slotHashes` of length n."""
    value = _object(node, path, ("n", "i0", "i1", "kind0", "key0", "kind1", "key1", "slotHashes", "x", "c"))
    n = _uint_in(value["n"], (*path, "n"), 8, (3, 4))
    _uint_in(value["i0"], (*path, "i0"), 8, range(4))
    _uint_in(value["i1"], (*path, "i1"), 8, range(4))
    kind0 = _uint_in(value["kind0"], (*path, "kind0"), 8, consts.KINDS)
    _key(value["key0"], (*path, "key0"), kind0)
    kind1 = _uint_in(value["kind1"], (*path, "kind1"), 8, consts.KINDS)
    _key(value["key1"], (*path, "key1"), kind1)
    _words(value["slotHashes"], (*path, "slotHashes"), n)
    _word(value["x"], (*path, "x"))
    _word(value["c"], (*path, "c"))


def _check_curve_sig(node: object, path: _JsonPath) -> int:
    """`CurveSig`; the WebAuthn fields are empty unless kind 2. Returns the kind."""
    value = _object(node, path, ("kind", "word0", "word1", "authenticatorData", "clientDataFields"))
    kind = _uint_in(value["kind"], (*path, "kind"), 8, consts.KINDS)
    _word(value["word0"], (*path, "word0"))
    _word(value["word1"], (*path, "word1"))
    for name in ("authenticatorData", "clientDataFields"):
        raw = _bytes(value[name], (*path, name))
        if kind != consts.KIND_P256_WEBAUTHN and raw:
            _fail("INCONSISTENT", (*path, name), "only kind 2 carries WebAuthn fields")
    return kind


def _check_call(node: object, path: _JsonPath) -> Call:
    """`Call`."""
    value = _object(node, path, ("to", "value", "minCallGas", "data"))
    budget = _uint(value["minCallGas"], (*path, "minCallGas"), 32)
    if budget == 0:
        _fail("OUT_OF_RANGE", (*path, "minCallGas"), "signed budget must be positive")
    return Call(
        _address(value["to"], (*path, "to")),
        _uint(value["value"], (*path, "value"), 256),
        budget,
        _bytes(value["data"], (*path, "data")),
    )


def _check_calls(node: object, path: _JsonPath) -> Calls:
    """An array of `Call`."""
    items = _array(node, path)
    return Calls(tuple(_check_call(item, (*path, index)) for index, item in enumerate(items)))


def _check_update_block(node: object, path: _JsonPath) -> None:
    """`UpdateBlock` with the conditional tail of its `op`."""
    has_module = isinstance(node, dict) and node.get("op") == hex_uint(consts.OP_SET_MODULE)
    triple = ("module", "moduleCodeHash", "initPolicyHash") if has_module else ()
    value = _object(
        node,
        path,
        (
            "opening",
            "sig0",
            "sig1",
            "op",
            "index",
            "pqRoot",
            "oldSalt",
            "newSalt",
            "newKind",
            "newKey",
            "possessionSig",
            "newKeyIds",
            "oldPqOpening",
            "reserveProofs",
            *triple,
        ),
    )
    _check_curve_opening(value["opening"], (*path, "opening"))
    _check_curve_sig(value["sig0"], (*path, "sig0"))
    _check_curve_sig(value["sig1"], (*path, "sig1"))
    op = _uint_in(value["op"], (*path, "op"), 8, consts.OPS)
    _uint(value["index"], (*path, "index"), 8)
    for name in ("pqRoot", "oldSalt", "newSalt"):
        _word(value[name], (*path, name))
    if op == consts.OP_SET_MODULE:
        _address(value["module"], (*path, "module"))
        for name in ("moduleCodeHash", "initPolicyHash"):
            _word(value[name], (*path, name))
    with_tail = op in (consts.OP_REPLACE, consts.OP_ADD)
    if with_tail:
        new_kind = _uint_in(value["newKind"], (*path, "newKind"), 8, consts.KINDS)
        _key(value["newKey"], (*path, "newKey"), new_kind)
        if value["possessionSig"] is None:
            _fail("INCONSISTENT", (*path, "possessionSig"), "REPLACE and ADD carry a possession signature")
        _check_curve_sig(value["possessionSig"], (*path, "possessionSig"))
    else:
        if _uint(value["newKind"], (*path, "newKind"), 8) != 0:
            _fail("INCONSISTENT", (*path, "newKind"), "REMOVE and INIT_RESERVE have newKind 0")
        if _bytes(value["newKey"], (*path, "newKey")):
            _fail("INCONSISTENT", (*path, "newKey"), "REMOVE and INIT_RESERVE have an empty newKey")
        if value["possessionSig"] is not None:
            if type(value["possessionSig"]) is not dict:
                _fail("WRONG_TYPE", (*path, "possessionSig"), "expected an object or null")
            _fail("INCONSISTENT", (*path, "possessionSig"), "REMOVE and INIT_RESERVE carry no possession signature")
    new_key_ids = _words(
        value["newKeyIds"], (*path, "newKeyIds"), consts.PQ_SLOTS if op == consts.OP_INIT_RESERVE else 0
    )
    old_path = (*path, "oldPqOpening")
    old_node = value["oldPqOpening"]
    if old_node is not None and type(old_node) is not dict:
        _fail("WRONG_TYPE", old_path, "expected an object or null")
    if op == consts.OP_INIT_RESERVE:
        if old_node is None:
            _fail("INCONSISTENT", old_path, "INIT_RESERVE carries the old PQ opening")
        old_ids = _check_pq_opening(old_node, old_path)
        mask = encoding.reserve_mask(old_ids, new_key_ids)
    else:
        if old_node is not None:
            _fail("INCONSISTENT", old_path, "only INIT_RESERVE carries an old PQ opening")
        mask = 0
    _check_proof_list(value["reserveProofs"], (*path, "reserveProofs"), mask)


def _check_proof_list(node: object, path: _JsonPath, mask: int | None) -> int:
    """An array of `PqSig`: one per set bit of `mask`, at that position, in increasing order (INCONSISTENT).

    `mask` None checks the objects only. Returns the number of proofs.
    """
    items = _array(node, path)
    for index, item in enumerate(items):
        _check_pq_sig(item, (*path, index))
    if mask is None:
        return len(items)
    positions = encoding.mask_positions(mask)
    if len(items) != len(positions):
        _fail("INCONSISTENT", path, f"expected {len(positions)} proofs for mask {mask}")
    for index, position in enumerate(positions):
        if int(items[index]["index"], 16) != position:
            _fail("INCONSISTENT", (*path, index, "index"), f"the proof of position {position}")
    return len(items)


def _check_hash_opening(node: object, path: _JsonPath, *, birth: bool = False) -> tuple[int, tuple[bytes, ...]]:
    """Return n and the four identifiers. Only a birth segment may omit all curve slots."""
    value = _object(node, path, ("n", "slotHashes", "pqEpoch", "keyIds", "salt", "pqRoot", "x", "c"))
    n = _uint_in(value["n"], (*path, "n"), 8, (0, 3, 4) if birth else (3, 4))
    _words(value["slotHashes"], (*path, "slotHashes"), n)
    _uint(value["pqEpoch"], (*path, "pqEpoch"), 32)
    key_ids = _words(value["keyIds"], (*path, "keyIds"), consts.PQ_SLOTS)
    for name in ("salt", "pqRoot", "x", "c"):
        _word(value[name], (*path, name))
    return n, key_ids


def _check_pq_opening(node: object, path: _JsonPath) -> tuple[bytes, ...]:
    """`PqOpening`; returns its key ids."""
    value = _object(node, path, ("pqEpoch", "keyIds", "pqRoot"))
    _uint(value["pqEpoch"], (*path, "pqEpoch"), 32)
    key_ids = _words(value["keyIds"], (*path, "keyIds"), consts.PQ_SLOTS)
    _word(value["pqRoot"], (*path, "pqRoot"))
    return key_ids


def _check_pq_sig(node: object, path: _JsonPath) -> None:
    """`PqSig`."""
    value = _object(node, path, ("index", "pk", "sigKeccak"))
    _uint_in(value["index"], (*path, "index"), 8, range(4))
    _word(value["pk"], (*path, "pk"))
    _word(value["sigKeccak"], (*path, "sigKeccak"))


def _check_pq_pair(node: object, path: _JsonPath) -> None:
    """`PqPair`."""
    value = _object(node, path, ("a", "b"))
    _check_pq_sig(value["a"], (*path, "a"))
    _check_pq_sig(value["b"], (*path, "b"))


def _check_valid_until_value(node: object, path: _JsonPath) -> None:
    value = _object(node, path, ("validUntil",))
    _uint(value["validUntil"], (*path, "validUntil"), 40)


def _check_hdr_value(node: object, path: _JsonPath) -> None:
    value = _object(node, path, ("i0", "i1", "n"))
    _uint_in(value["i0"], (*path, "i0"), 8, range(4))
    _uint_in(value["i1"], (*path, "i1"), 8, range(4))
    _uint_in(value["n"], (*path, "n"), 8, (3, 4))


def _check_calls_value(node: object, path: _JsonPath) -> None:
    value = _object(node, path, ("calls", "callsHash"))
    _check_calls(value["calls"], (*path, "calls"))
    _word(value["callsHash"], (*path, "callsHash"))


def _check_reserve_tail_value(node: object, path: _JsonPath) -> None:
    """`{"oldPqOpening", "newKeyIds", "mask", "proofs"}`: mask and proofs derived from the two vectors."""
    value = _object(node, path, ("oldPqOpening", "newKeyIds", "mask", "proofs"))
    old_ids = _check_pq_opening(value["oldPqOpening"], (*path, "oldPqOpening"))
    new_ids = _words(value["newKeyIds"], (*path, "newKeyIds"), consts.PQ_SLOTS)
    mask = _uint(value["mask"], (*path, "mask"), 8)
    expected = encoding.reserve_mask(old_ids, new_ids)
    if mask != expected:
        _fail("INCONSISTENT", (*path, "mask"), f"reserveMask is {expected}")
    _check_proof_list(value["proofs"], (*path, "proofs"), expected)


def _small_mask(mask: int) -> int | None:
    """A mask of the PQ positions, or None for a value outside 0..15 (an error record)."""
    return mask if 0 <= mask < encoding.PQ_MASK_LIMIT else None


def _check_pq_proofs_value(node: object, path: _JsonPath, mask: int) -> None:
    """`{"proofs"}`: one proof per set bit of `pre.mask`."""
    value = _object(node, path, ("proofs",))
    _check_proof_list(value["proofs"], (*path, "proofs"), _small_mask(mask))


def _check_birth_curve_proof(node: object, path: _JsonPath) -> int:
    """`BirthCurveProof`: kind before key, slotHash = slotHash(kind, key), sig.kind = kind. Returns its length."""
    value = _object(node, path, ("kind", "key", "slotHash", "sig"))
    kind = _uint_in(value["kind"], (*path, "kind"), 8, consts.KINDS)
    key = _key(value["key"], (*path, "key"), kind)
    slot = _word(value["slotHash"], (*path, "slotHash"))
    sig_kind = _check_curve_sig(value["sig"], (*path, "sig"))
    if slot != commitment.slot_hash(kind, key):
        _fail("INCONSISTENT", (*path, "slotHash"), "the slot hash of the kind and key")
    if sig_kind != kind:
        _fail("INCONSISTENT", (*path, "sig", "kind"), "the signature kind is the key kind")
    sig = value["sig"]
    webauthn_length = 0
    if kind == consts.KIND_P256_WEBAUTHN:
        webauthn_length = 3 + (len(sig["authenticatorData"]) - 2) // 2 + (len(sig["clientDataFields"]) - 2) // 2
    return 1 + len(key) + 2 * consts.WORD_LENGTH + webauthn_length


def _check_birth_curve_proof_list(node: object, path: _JsonPath, n: int | None) -> int:
    """An array of `BirthCurveProof` of length `n` (INCONSISTENT otherwise). Returns the encoded length."""
    items = _array(node, path)
    length = sum(_check_birth_curve_proof(item, (*path, index)) for index, item in enumerate(items))
    if n is not None and len(items) != n:
        _fail("INCONSISTENT", path, f"expected {n} birth curve proofs")
    return length


def _check_birth_curve_proofs_value(node: object, path: _JsonPath, n: int) -> None:
    """`{"proofs"}`: `pre.n` birth curve proofs."""
    value = _object(node, path, ("proofs",))
    _check_birth_curve_proof_list(value["proofs"], (*path, "proofs"), n if n in (3, 4) else None)


def _check_birth_segment(node: object, path: _JsonPath) -> int:
    """`BirthSegment`: n curve proofs, pqMask = nonzeroMask(keyIds), one proof per set bit. Returns its length."""
    head = node.get("opening") if isinstance(node, dict) else None
    native = isinstance(head, dict) and head.get("n") == "0x0"
    triple = ("initialModule", "initialModuleCodeHash", "initPolicyHash") if native else ()
    value = _object(node, path, ("opening", "curveProofs", "pqMask", "pqProofs", *triple))
    n, key_ids = _check_hash_opening(value["opening"], (*path, "opening"), birth=True)
    length = 165 + 32 * n
    if native:
        _address(value["initialModule"], (*path, "initialModule"))
        for name in ("initialModuleCodeHash", "initPolicyHash"):
            _word(value[name], (*path, name))
        length += 84
    length += _check_birth_curve_proof_list(value["curveProofs"], (*path, "curveProofs"), n)
    mask = _uint(value["pqMask"], (*path, "pqMask"), 8)
    expected = encoding.nonzero_mask(key_ids)
    if mask != expected:
        _fail("INCONSISTENT", (*path, "pqMask"), f"nonzeroMask is {expected}")
    return length + _check_proof_list(value["pqProofs"], (*path, "pqProofs"), expected) * consts.PQ_PROOF_LEN


def _check_birth_segment_value(node: object, path: _JsonPath) -> None:
    _check_birth_segment(node, path)


def _check_entry_prefix_value(node: object, path: _JsonPath, offset: int) -> int:
    """`{"c", "birthLen", "birth", "accountDataOffset"}`; returns accountDataOffset.

    birthLen is 0 iff birth is null, else the encoded length of birth (INCONSISTENT at
    `birth` when it is missing, at `birthLen` otherwise); accountDataOffset is
    `pre.offset + 34 + birthLen`.
    """
    value = _object(node, path, ("c", "birthLen", "birth", "accountDataOffset"))
    _word(value["c"], (*path, "c"))
    birth_len = _uint(value["birthLen"], (*path, "birthLen"), 16)
    birth_path = (*path, "birth")
    birth = value["birth"]
    if birth is not None and type(birth) is not dict:
        _fail("WRONG_TYPE", birth_path, "expected an object or null")
    length = 0 if birth is None else _check_birth_segment(birth, birth_path)
    account_data_offset = _uint(value["accountDataOffset"], (*path, "accountDataOffset"), 32)
    if birth is None and birth_len != 0:
        _fail("INCONSISTENT", birth_path, "a non-zero birthLen carries a birth segment")
    if birth_len != length:
        _fail("INCONSISTENT", (*path, "birthLen"), f"the birth segment has {length} bytes")
    if account_data_offset != offset + consts.ENTRY_HEAD_LEN + birth_len:
        _fail("INCONSISTENT", (*path, "accountDataOffset"), "pre.offset + 34 + birthLen")
    return account_data_offset


def _check_certificate_value(node: object, path: _JsonPath, mode_pq: bool) -> None:
    """`Certificate`: one opening as modePq says, newMask = newKeyMask, one proof per new position."""
    value = _object(node, path, ("modePq", "hashOpening", "pqOpening", "newKeyIds", "pair", "newMask", "proofs"))
    if _bool(value["modePq"], (*path, "modePq")) != mode_pq:
        _fail("INCONSISTENT", (*path, "modePq"), "the certificate mode is pre.modePq")
    key_ids: tuple[bytes, ...] = ()
    for name, active in (("hashOpening", not mode_pq), ("pqOpening", mode_pq)):
        node_path = (*path, name)
        opening = value[name]
        if opening is not None and type(opening) is not dict:
            _fail("WRONG_TYPE", node_path, "expected an object or null")
        if active and opening is None:
            _fail("INCONSISTENT", node_path, "the opening that modePq selects is present")
        if not active and opening is not None:
            _fail("INCONSISTENT", node_path, "the opening that modePq does not select is null")
        if active:
            key_ids = _check_pq_opening(opening, node_path) if mode_pq else _check_hash_opening(opening, node_path)[1]
    new_ids = _words(value["newKeyIds"], (*path, "newKeyIds"), consts.PQ_SLOTS)
    _check_pq_pair(value["pair"], (*path, "pair"))
    mask = _uint(value["newMask"], (*path, "newMask"), 8)
    expected = encoding.new_key_mask(key_ids, new_ids)
    if mask != expected:
        _fail("INCONSISTENT", (*path, "newMask"), f"newKeyMask is {expected}")
    _check_proof_list(value["proofs"], (*path, "proofs"), expected)


def _check_user_op_split_value(node: object, path: _JsonPath) -> int:
    """`{"prefixLength", "suffixLength"}`; returns prefixLength."""
    value = _object(node, path, ("prefixLength", "suffixLength"))
    _uint(value["suffixLength"], (*path, "suffixLength"), 32)
    return _uint(value["prefixLength"], (*path, "prefixLength"), 32)


def _plain(check: Callable[[object, _JsonPath], object]) -> Callable[[object, _JsonPath, int, Any], object]:
    """A value check that needs neither the offset nor the parameter of its op."""
    return lambda node, path, offset, parameter: check(node, path)


_ELEMENT_VALUE_CHECKS: dict[str, Callable[[object, _JsonPath, int, Any], object]] = {
    "codec.validUntil": _plain(_check_valid_until_value),
    "codec.hdr": _plain(_check_hdr_value),
    "codec.curveOpening": _plain(_check_curve_opening),
    "codec.curveSig": _plain(_check_curve_sig),
    "codec.calls": _plain(_check_calls_value),
    "codec.updateBlock": _plain(_check_update_block),
    "codec.hashOpening": _plain(_check_hash_opening),
    "codec.pqOpening": _plain(_check_pq_opening),
    "codec.pqSig": _plain(_check_pq_sig),
    "codec.pqPair": _plain(_check_pq_pair),
    "codec.reserveTail": _plain(_check_reserve_tail_value),
    "codec.pqProofs": lambda node, path, offset, mask: _check_pq_proofs_value(node, path, mask),
    "codec.birthCurveProofs": lambda node, path, offset, n: _check_birth_curve_proofs_value(node, path, n),
    "codec.birthSegment": _plain(_check_birth_segment_value),
    "codec.entryPrefix": lambda node, path, offset, parameter: _check_entry_prefix_value(node, path, offset),
    "codec.certificate": lambda node, path, offset, mode_pq: _check_certificate_value(node, path, mode_pq),
}


# ---------------------------------------------------------------------------
# Vectors of each op id. Each checker gets (calldata, pre, ctx, expected, path).
# ---------------------------------------------------------------------------

_Checker = Callable[[bytes, object, object, object, _JsonPath], None]


def _check_grammar_result(expected: dict[str, Any], path: _JsonPath, status: str, error: str | None) -> None:
    """Status, error, end and value agree with each other."""
    if status == "ok":
        if error is not None:
            _fail("INCONSISTENT", (*path, "error"), "an accepted input has no error")
        for name in ("end", "value"):
            if name in expected and expected[name] is None:
                _fail("INCONSISTENT", (*path, name), "an accepted input has a result")
    else:
        if error is None:
            _fail("INCONSISTENT", (*path, "error"), "a rejected input names its error")
        for name in ("end", "value"):
            if name in expected and expected[name] is not None:
                _fail("INCONSISTENT", (*path, name), "a rejected input has no result")


def _codec_parameter(op: str, pre: dict[str, Any], path: _JsonPath) -> Any:
    """The extra parser argument of an element op, read from `pre` (None when the op has none)."""
    name = CODEC_PARAMETERS.get(op)
    if name is None:
        return None
    field_path = (*path, name)
    if name == "kind":
        return _uint_in(pre[name], field_path, 8, consts.KINDS)
    if name == "modePq":
        return _bool(pre[name], field_path)
    return _uint(pre[name], field_path, 8)


def _codec_element_checker(op: str) -> _Checker:
    """Checker of an element codec op."""
    parser = getattr(encoding, "parse_" + CODEC_ELEMENTS[op])
    parameter_name = CODEC_PARAMETERS.get(op)

    def check(calldata: bytes, pre_node: object, ctx: object, expected_node: object, path: _JsonPath) -> None:
        names = ("offset",) if parameter_name is None else ("offset", parameter_name)
        pre = _object(pre_node, (*path, "pre"), names)
        offset = _uint(pre["offset"], (*path, "pre", "offset"), 32)
        parameter = _codec_parameter(op, pre, (*path, "pre"))
        extra = () if parameter_name is None else (parameter,)
        _empty_object(ctx, (*path, "ctx"))
        expected_path = (*path, "expected")
        expected = _object(expected_node, expected_path, ("status", "error", "end", "value"))
        status = _enum(expected["status"], (*expected_path, "status"), _STATUS_VALUES)
        error = _nullable_enum(expected["error"], (*expected_path, "error"), _GRAMMAR_ERRORS)
        end = None if expected["end"] is None else _uint(expected["end"], (*expected_path, "end"), 32)
        if expected["value"] is not None:
            checked = _ELEMENT_VALUE_CHECKS[op](expected["value"], (*expected_path, "value"), offset, parameter)
            if op == "codec.entryPrefix" and end is not None and end != checked:
                _fail("INCONSISTENT", (*expected_path, "end"), "the end of an Entry prefix is accountDataOffset")
        _check_grammar_result(expected, expected_path, status, error)
        if status != "ok":
            return
        try:
            parsed, end = parser(calldata, offset, *extra)
        except GlauxError as exc:
            _fail("INCONSISTENT", (*expected_path, "status"), f"the parser rejects: {exc}")
        _compare(expected["end"], hex_uint(end), (*expected_path, "end"))
        _compare(expected["value"], element_json(parsed), (*expected_path, "value"))

    return check


def _check_user_op_split(
    calldata: bytes, pre_node: object, ctx: object, expected_node: object, path: _JsonPath
) -> None:
    """`codec.userOpSplit`: the ERC-4337 split of a signature; `end` is the prefix length."""
    _empty_object(pre_node, (*path, "pre"))
    _empty_object(ctx, (*path, "ctx"))
    expected_path = (*path, "expected")
    expected = _object(expected_node, expected_path, ("status", "error", "end", "value"))
    status = _enum(expected["status"], (*expected_path, "status"), _STATUS_VALUES)
    error = _nullable_enum(expected["error"], (*expected_path, "error"), _GRAMMAR_ERRORS)
    end = None if expected["end"] is None else _uint(expected["end"], (*expected_path, "end"), 32)
    if expected["value"] is not None:
        prefix_length = _check_user_op_split_value(expected["value"], (*expected_path, "value"))
        if end is not None and end != prefix_length:
            _fail("INCONSISTENT", (*expected_path, "end"), "the end of the split is the prefix length")
    _check_grammar_result(expected, expected_path, status, error)
    if status != "ok":
        return
    try:
        prefix_length, suffix_length = encoding.split_user_op_signature(calldata)
    except GlauxError as exc:
        _fail("INCONSISTENT", (*expected_path, "status"), f"the parser rejects: {exc}")
    _compare(expected["end"], hex_uint(prefix_length), (*expected_path, "end"))
    actual = {"prefixLength": hex_uint(prefix_length), "suffixLength": hex_uint(suffix_length)}
    _compare(expected["value"], actual, (*expected_path, "value"))


def _check_operation(calldata: bytes, pre_node: object, ctx: object, expected_node: object, path: _JsonPath) -> None:
    """`codec.operation`: the grammar verdict on a whole calldata, a 1271 or a 4337 signature."""
    pre = _object(pre_node, (*path, "pre"), ("form", "modePq"))
    form = _enum(pre["form"], (*path, "pre", "form"), _FORMS)
    mode_pq = _bool(pre["modePq"], (*path, "pre", "modePq"))
    _empty_object(ctx, (*path, "ctx"))
    expected_path = (*path, "expected")
    expected = _object(expected_node, expected_path, ("status", "error", "selector"))
    status = _enum(expected["status"], (*expected_path, "status"), _STATUS_VALUES)
    error = _nullable_enum(expected["error"], (*expected_path, "error"), _GRAMMAR_ERRORS)
    selector = _nullable_enum(expected["selector"], (*expected_path, "selector"), consts.SELECTORS_BY_NAME)
    _check_grammar_result(expected, expected_path, status, error)
    if form in _SIGNATURE_FORMS:
        if selector is not None:
            _fail("INCONSISTENT", (*expected_path, "selector"), "a signature has no selector")
    elif selector is None or consts.SELECTOR_NAMES.get(calldata[: consts.SELECTOR_LENGTH]) != selector:
        _fail("INCONSISTENT", (*expected_path, "selector"), "the selector must name the first four calldata bytes")
    if mode_pq and selector != "SEL_PQ_CERT":
        _fail("INCONSISTENT", (*path, "pre", "modePq"), "modePq applies to SEL_PQ_CERT only")
    if status != "ok":
        return
    try:
        if form == "wrapperSignature":
            encoding.parse_wrapper_signature(calldata)
        elif form == "userOpSignature":
            encoding.parse_user_op_signature(calldata)
        else:
            encoding.parse_operation(calldata, mode_pq=mode_pq)
    except GlauxError as exc:
        _fail("INCONSISTENT", (*expected_path, "status"), f"the parser rejects: {exc}")


@dataclass(frozen=True, slots=True)
class _Result:
    """One field of a pure result: its JSON value and the schema type it is read with."""

    json: str | bool
    kind: str
    width: int | None = None


def _ru(value: int, bits: int) -> _Result:
    """A uintN result field."""
    return _Result(hex_uint(value), "uint", bits)


def _rb(value: bytes, fixed: bool = True) -> _Result:
    """A bytes result field (bytesK when `fixed`)."""
    return _Result(hex_bytes(value), "bytes", len(value) if fixed else None)


def _rbool(value: bool) -> _Result:
    """A bool result field."""
    return _Result(value, "bool")


@dataclass(frozen=True, slots=True)
class _PureChecker:
    """Checker of a pure op: `calldata` empty, `ctx` empty, `expected` equal to the oracle's result on `pre`."""

    pre_fields: Sequence[str]
    read_pre: Callable[[dict[str, Any], _JsonPath], Any]
    compute: Callable[[Any], dict[str, _Result]]

    def arguments(self, pre_node: object, path: _JsonPath) -> Any:
        """The oracle arguments of a `pre` object, validated field by field."""
        pre = _object(pre_node, path, self.pre_fields)
        return self.read_pre(pre, path)

    def expected(self, pre_node: object) -> dict[str, Any]:
        """The `expected` object of a valid `pre`, as JSON values."""
        return {name: field.json for name, field in self.compute(self.arguments(pre_node, ("pre",))).items()}

    def __call__(self, calldata: bytes, pre_node: object, ctx: object, expected_node: object, path: _JsonPath) -> None:
        """Validate one pure vector."""
        arguments = self.arguments(pre_node, (*path, "pre"))
        _empty_object(ctx, (*path, "ctx"))
        result = self.compute(arguments)
        expected_path = (*path, "expected")
        expected = _object(expected_node, expected_path, tuple(result))
        for name, field in result.items():
            if field.kind == "bool":
                _bool(expected[name], (*expected_path, name))
            elif field.kind == "uint":
                _uint(expected[name], (*expected_path, name), field.width or 256)
            else:
                _bytes(expected[name], (*expected_path, name), field.width)
        if calldata:
            _fail("INCONSISTENT", (*path, "calldata"), "pure vectors have empty calldata")
        for name, field in result.items():
            _compare(expected[name], field.json, (*expected_path, name))


def _pure_checker(
    pre_fields: Sequence[str],
    read_pre: Callable[[dict[str, Any], _JsonPath], Any],
    compute: Callable[[Any], dict[str, _Result]],
) -> _PureChecker:
    """The checker of a pure op."""
    return _PureChecker(tuple(pre_fields), read_pre, compute)


def _slot_hash_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[int, bytes]:
    kind = _uint_in(pre["kind"], (*path, "kind"), 8, consts.KINDS)
    return kind, _key(pre["key"], (*path, "key"), kind)


def _commit_c_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[int, tuple[bytes, ...], bytes]:
    n = _uint_in(pre["n"], (*path, "n"), 8, (3, 4))
    return n, _words(pre["slotHashes"], (*path, "slotHashes"), n), _word(pre["x"], (*path, "x"))


def _user_op_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[digest.PackedUserOperation, int]:
    op_path = (*path, "userOp")
    op = _object(
        pre["userOp"],
        op_path,
        (
            "sender",
            "nonce",
            "initCode",
            "callData",
            "accountGasLimits",
            "preVerificationGas",
            "gasFees",
            "paymasterAndData",
            "signature",
        ),
    )
    user_op = digest.PackedUserOperation(
        _address(op["sender"], (*op_path, "sender")),
        _uint(op["nonce"], (*op_path, "nonce"), 256),
        _bytes(op["initCode"], (*op_path, "initCode")),
        _bytes(op["callData"], (*op_path, "callData")),
        _word(op["accountGasLimits"], (*op_path, "accountGasLimits")),
        _uint(op["preVerificationGas"], (*op_path, "preVerificationGas"), 256),
        _word(op["gasFees"], (*op_path, "gasFees")),
        _bytes(op["paymasterAndData"], (*op_path, "paymasterAndData")),
        _bytes(op["signature"], (*op_path, "signature")),
    )
    return user_op, _uint(pre["chainId"], (*path, "chainId"), 256)


def _client_data_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[bytes, bytes]:
    d = _word(pre["digest"], (*path, "digest"))
    fields = _bytes(pre["fields"], (*path, "fields"))
    if len(fields) > consts.MAX_CF_LEN:
        _fail("OUT_OF_RANGE", (*path, "fields"), "clientDataJSON above 2048 bytes")
    return d, fields


def _struct(struct_hash: bytes, account: bytes) -> dict[str, Any]:
    """`{"structHash", "value"}` of a digest family."""
    return {"structHash": _rb(struct_hash), "value": _rb(digest.wrap(account, struct_hash))}


def _family(
    names: Sequence[str],
    read: Callable[[dict[str, Any], _JsonPath], tuple[Any, ...]],
    struct_hash: Callable[..., bytes],
) -> _PureChecker:
    """Checker of a digest family with `account` first in `pre`."""

    def read_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[Any, ...]:
        return (_address(pre["account"], (*path, "account")), *read(pre, path))

    return _pure_checker(("account", *names), read_pre, lambda args: _struct(struct_hash(*args[1:]), args[0]))


def _state_decode(st: int) -> dict[str, Any]:
    return {
        "nonce": _ru(state.nonce(st), 40),
        "updateNonce": _ru(state.update_nonce(st), 16),
        "modePq": _rbool(state.mode_pq(st)),
        "lock": _rbool(state.locked(st)),
        "rotated": _rbool(state.rotated(st)),
        "upgraded": _rbool(state.upgraded(st)),
        "anchored": _rbool(state.anchored(st)),
        "reserved": _ru(state.reserved(st), 8),
        "commitmentHigh": _ru(state.commitment_high(st), 192),
    }


def _sig_verify_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[int, bytes, bytes, CurveSig, bytes]:
    kind = _uint_in(pre["kind"], (*path, "kind"), 8, consts.KINDS)
    key = _key(pre["key"], (*path, "key"), kind)
    d = _word(pre["digest"], (*path, "digest"))
    sig_path = (*path, "sig")
    sig_kind = _check_curve_sig(pre["sig"], sig_path)
    if sig_kind != kind:
        _fail("INCONSISTENT", (*sig_path, "kind"), "the signature kind is the key kind")
    node = pre["sig"]
    sig = CurveSig(
        sig_kind,
        bytes.fromhex(node["word0"][2:]),
        bytes.fromhex(node["word1"][2:]),
        bytes.fromhex(node["authenticatorData"][2:]),
        bytes.fromhex(node["clientDataFields"][2:]),
    )
    return kind, key, d, sig, _address(pre["account"], (*path, "account"))


def _pq_root_pre(pre: dict[str, Any], path: _JsonPath) -> tuple[int, tuple[bytes, ...]]:
    return _uint(pre["pqEpoch"], (*path, "pqEpoch"), 32), _words(pre["keyIds"], (*path, "keyIds"), consts.PQ_SLOTS)


def _strict_compare(declared: object, actual: object, path: _JsonPath) -> None:
    """INCONSISTENT at the first location where the declared JSON differs from the oracle's; objects are closed."""
    if isinstance(declared, dict) and isinstance(actual, dict):
        for name in declared:
            if name not in actual:
                _fail("INCONSISTENT", (*path, name), "the oracle has no such entry")
        for name, value in actual.items():
            if name not in declared:
                _fail("INCONSISTENT", (*path, name), "the oracle has this entry")
            _strict_compare(declared[name], value, (*path, name))
        return
    _compare(declared, actual, path)


def _machine_checker(calldata: bytes, pre: object, ctx: object, expected: object, path: _JsonPath) -> None:
    """`machine.tx` (interface §5.3): read the world, context and action, then re-run `apply_action` and compare.

    Historical vectors without a profile replay under v0.4.0.
    """
    from . import world
    from .errors import OracleModelError
    from .machine import Profile

    pre_node = _object(pre, (*path, "pre"), ("world",))
    state = world.read_world(pre_node["world"], (*path, "pre", "world"))
    ctx_path: _JsonPath = (*path, "ctx")
    ctx_node = _object(ctx, ctx_path, ("context", "action"), optional=("profile",))
    profile = Profile(_enum(ctx_node.get("profile", "v04"), (*ctx_path, "profile"), tuple(p.value for p in Profile)))
    context = world.read_context(ctx_node["context"], (*ctx_path, "context"))
    world.check_declared(state, context.coinbase, (*ctx_path, "context", "coinbase"))
    action_path: _JsonPath = (*ctx_path, "action")
    action_node = _object(ctx_node["action"], action_path, ("sender", "to", "value", "gas"))
    sender = _address(action_node["sender"], (*action_path, "sender"))
    to = _address(action_node["to"], (*action_path, "to"))
    value = _uint(action_node["value"], (*action_path, "value"), 256)
    gas = _uint(action_node["gas"], (*action_path, "gas"), 256)
    world.check_declared(state, sender, (*action_path, "sender"))
    world.check_declared(state, to, (*action_path, "to"))
    world.read_expected(expected, (*path, "expected"))
    try:
        action = world.Action(sender, to, value, calldata, gas)
        result = world.apply_action(state, context, action, profile=profile)
    except OracleModelError as exc:
        _fail("INCONSISTENT", (*path, "expected"), f"the action is outside the model: {exc}")
    try:
        _strict_compare(expected, world.result_to_json(result), (*path, "expected"))
    except VectorFormatError as exc:
        # Interface §5.2 v2.10 (1): a recomputed `expected` that differs is reported at the record.
        _fail("INCONSISTENT", (*path, "expected"), f"the recomputed result differs at {exc.pointer}: {exc.detail}")


# ---------------------------------------------------------------------------
# Machine mutations (interface §5.2 v2.10): `<base id>/mut/<field path>[/<case>]`.
# ---------------------------------------------------------------------------

#: Top-level vector fields excluded from the structural comparison of a mutation with its base.
_MUTATION_EXCLUDED = ("id", "expected")
_PATH_SEPARATOR = "."
_CASE_SEPARATOR = "/"
_INDEX_PATTERN = re.compile(r"0|[1-9][0-9]*")


@dataclass(frozen=True, slots=True)
class MachineMutation:
    """A parsed `machine.tx` mutation id: its base id, the field path and the optional case label."""

    base: str
    field_path: tuple[str, ...]
    case: str | None


def parse_machine_mutation(identifier: str) -> MachineMutation | None:
    """The parts of a mutation id, None for a base id; ValueError when the mutation part is malformed.

    The field path names one JSON field of the vector with its dot-separated path, map keys as
    written in the JSON (an array element by its decimal index); the case is a label without `/`.
    """
    if _MUTATION_MARK not in identifier:
        return None
    base, rest = identifier.split(_MUTATION_MARK, 1)
    field, separator, case = rest.partition(_CASE_SEPARATOR)
    parts = tuple(field.split(_PATH_SEPARATOR))
    if not base or not all(parts) or (separator and (not case or _CASE_SEPARATOR in case)):
        raise ValueError(f"{identifier!r} is not <base id>/mut/<field path>[/<case>]")
    return MachineMutation(base, parts, case if separator else None)


class _Missing:
    """Marker of a field path that does not resolve."""


_MISSING = _Missing()


def _resolve(node: object, parts: Sequence[str]) -> object:
    """The JSON value at a field path, or `_MISSING`."""
    for part in parts:
        if isinstance(node, dict):
            if part not in node:
                return _MISSING
            node = node[part]
        elif isinstance(node, list):
            if _INDEX_PATTERN.fullmatch(part) is None or int(part) >= len(node):
                return _MISSING
            node = node[int(part)]
        else:
            return _MISSING
    return node


def _assign(node: object, parts: Sequence[str], value: object) -> None:
    """Set the value at a resolved field path."""
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]  # type: ignore[index]
    if isinstance(node, list):
        node[int(parts[-1])] = value
    else:
        node[parts[-1]] = value  # type: ignore[index]


def mutation_difference(base: dict[str, Any], mutation: dict[str, Any], field_path: Sequence[str]) -> str | None:
    """Why `mutation` is not `base` with exactly the one field at `field_path` changed; None when it is.

    `id` and `expected` are excluded. The named field must exist in both, be a leaf (not an object
    or an array), differ, and be the only difference.
    """
    left = {name: value for name, value in base.items() if name not in _MUTATION_EXCLUDED}
    right = {name: copy.deepcopy(value) for name, value in mutation.items() if name not in _MUTATION_EXCLUDED}
    before, after = _resolve(left, field_path), _resolve(right, field_path)
    if before is _MISSING or after is _MISSING:
        return "the named field path does not exist in the base and in the mutation"
    if isinstance(before, (dict, list)) or isinstance(after, (dict, list)):
        return "the named field path is an object or an array, not one field"
    if before == after and type(before) is type(after):
        return "the named field is unchanged"
    _assign(right, field_path, copy.deepcopy(before))
    if right != left:
        return "a field other than the named one differs"
    return None


def check_machine_mutations(items: Sequence[dict[str, Any]], path: _JsonPath = ()) -> None:
    """The mutation rule of interface §5.2 (v2.10) on the vectors of one `machine.tx` file.

    Every INCONSISTENT verdict points at the mutation's `id`; a malformed mutation id is BAD_FORMAT.
    """
    by_id = {item["id"]: item for item in items}
    seen: dict[tuple[str, tuple[str, ...]], list[tuple[int, MachineMutation]]] = {}
    for index, item in enumerate(items):
        id_path: _JsonPath = (*path, "vectors", index, "id")
        try:
            mutation = parse_machine_mutation(item["id"])
        except ValueError as exc:
            _fail("BAD_FORMAT", id_path, str(exc))
        if mutation is None:
            continue
        base = by_id.get(mutation.base)
        if base is None:
            _fail("INCONSISTENT", id_path, f"mutation base {mutation.base!r} is not in the file")
        reason = mutation_difference(base, item, mutation.field_path)
        if reason is not None:
            _fail("INCONSISTENT", id_path, reason)
        seen.setdefault((mutation.base, mutation.field_path), []).append((index, mutation))
    for mutations in seen.values():
        if len(mutations) > 1:
            for index, mutation in mutations:
                if mutation.case is None:
                    _fail(
                        "INCONSISTENT",
                        (*path, "vectors", index, "id"),
                        "several mutations of one field each carry a case label",
                    )


_CHECKERS: dict[str, _Checker] = {op: _codec_element_checker(op) for op in CODEC_ELEMENTS}
_CHECKERS.update(
    {
        USER_OP_SPLIT: _check_user_op_split,
        "codec.operation": _check_operation,
        "commit.slotHash": _pure_checker(
            ("kind", "key"), _slot_hash_pre, lambda a: {"value": _rb(commitment.slot_hash(*a))}
        ),
        "commit.keyId": _pure_checker(
            ("pk",),
            lambda pre, path: _word(pre["pk"], (*path, "pk")),
            lambda pk: {"value": _rb(commitment.key_id(pk))},
        ),
        "commit.pqRoot": _pure_checker(
            ("pqEpoch", "keyIds"), _pq_root_pre, lambda a: {"value": _rb(commitment.pq_root(*a))}
        ),
        "commit.x": _pure_checker(
            ("pqRoot", "salt"),
            lambda pre, path: (_word(pre["pqRoot"], (*path, "pqRoot")), _word(pre["salt"], (*path, "salt"))),
            lambda a: {"value": _rb(commitment.x_value(*a))},
        ),
        "commit.c": _pure_checker(
            ("n", "slotHashes", "x"), _commit_c_pre, lambda a: {"value": _rb(commitment.commitment(*a))}
        ),
        "commit.create2Address": _pure_checker(
            ("salt", "initHash"),
            lambda pre, path: (_word(pre["salt"], (*path, "salt")), _word(pre["initHash"], (*path, "initHash"))),
            lambda a: {"value": _rb(commitment.create2_address(*a))},
        ),
        "commit.initHash": _pure_checker(
            ("impl",),
            lambda pre, path: _address(pre["impl"], (*path, "impl")),
            lambda impl: {
                "value": _rb(consts.init_hash(impl)),
                "initCode": _rb(consts.clone_init_code(impl), fixed=False),
            },
        ),
        "commit.checkCommitment": _pure_checker(
            ("st", "c", "account", "initHash"),
            lambda pre, path: (
                _uint(pre["st"], (*path, "st"), 256),
                _word(pre["c"], (*path, "c")),
                _address(pre["account"], (*path, "account")),
                _word(pre["initHash"], (*path, "initHash")),
            ),
            lambda a: {"value": _rbool(commitment.check_commitment(*a))},
        ),
        "commit.withCommitment": _pure_checker(
            ("st", "c"),
            lambda pre, path: (_uint(pre["st"], (*path, "st"), 256), _word(pre["c"], (*path, "c"))),
            lambda a: {"value": _ru(commitment.with_commitment(*a), 256)},
        ),
        "state.decode": _pure_checker(("st",), lambda pre, path: _uint(pre["st"], (*path, "st"), 256), _state_decode),
        "state.packModule": _pure_checker(
            ("module", "moduleEpoch"),
            lambda pre, path: (
                _address(pre["module"], (*path, "module")),
                _uint(pre["moduleEpoch"], (*path, "moduleEpoch"), 32),
            ),
            lambda a: {"value": _ru(state.pack_module(*a), 256)},
        ),
        "state.unpackModule": _pure_checker(
            ("word",),
            lambda pre, path: _uint(pre["word"], (*path, "word"), 256),
            lambda word: dict(
                zip(
                    ("module", "moduleEpoch"),
                    (_rb(state.unpack_module(word)[0]), _ru(state.unpack_module(word)[1], 32)),
                    strict=True,
                )
            ),
        ),
        "digest.call": _pure_checker(
            ("to", "value", "minCallGas", "data"),
            lambda pre, path: _check_call(pre, path),
            lambda call: {"value": _rb(digest.call_hash(call))},
        ),
        "digest.calls": _pure_checker(
            ("calls",),
            lambda pre, path: _check_calls(pre["calls"], (*path, "calls")),
            lambda calls: {"value": _rb(digest.calls_hash(calls))},
        ),
        "digest.spend": _family(
            ("chainId", "nonce", "validUntil", "callsHash"),
            lambda pre, path: (
                _uint(pre["chainId"], (*path, "chainId"), 256),
                _uint(pre["nonce"], (*path, "nonce"), 64),
                _uint(pre["validUntil"], (*path, "validUntil"), 40),
                _word(pre["callsHash"], (*path, "callsHash")),
            ),
            digest.spend_struct_hash,
        ),
        "digest.userOp": _family(
            ("userOpHash", "validUntil"),
            lambda pre, path: (
                _word(pre["userOpHash"], (*path, "userOpHash")),
                _uint(pre["validUntil"], (*path, "validUntil"), 40),
            ),
            digest.userop_struct_hash,
        ),
        "digest.message": _family(
            ("chainId", "hash", "validUntil"),
            lambda pre, path: (
                _uint(pre["chainId"], (*path, "chainId"), 256),
                _word(pre["hash"], (*path, "hash")),
                _uint(pre["validUntil"], (*path, "validUntil"), 40),
            ),
            digest.message_struct_hash,
        ),
        "digest.config": _family(
            ("updateNonce", "op", "index", "subject", "newSalt"),
            lambda pre, path: (
                _uint(pre["updateNonce"], (*path, "updateNonce"), 16),
                _uint_in(pre["op"], (*path, "op"), 8, consts.OPS),
                _uint(pre["index"], (*path, "index"), 8),
                _word(pre["subject"], (*path, "subject")),
                _word(pre["newSalt"], (*path, "newSalt")),
            ),
            digest.config_struct_hash,
        ),
        "digest.pqCert": _family(
            ("oldPqRoot", "newPqRoot"),
            lambda pre, path: (
                _word(pre["oldPqRoot"], (*path, "oldPqRoot")),
                _word(pre["newPqRoot"], (*path, "newPqRoot")),
            ),
            digest.pqcert_struct_hash,
        ),
        "digest.migra": _family(
            ("pqRoot", "module", "moduleCodeHash", "initPolicyHash"),
            lambda pre, path: (
                _word(pre["pqRoot"], (*path, "pqRoot")),
                _address(pre["module"], (*path, "module")),
                _word(pre["moduleCodeHash"], (*path, "moduleCodeHash")),
                _word(pre["initPolicyHash"], (*path, "initPolicyHash")),
            ),
            digest.migra_struct_hash,
        ),
        "digest.pqSpend": _family(
            ("pqRoot", "chainId", "nonce", "validUntil", "callsHash"),
            lambda pre, path: (
                _word(pre["pqRoot"], (*path, "pqRoot")),
                _uint(pre["chainId"], (*path, "chainId"), 256),
                _uint(pre["nonce"], (*path, "nonce"), 64),
                _uint(pre["validUntil"], (*path, "validUntil"), 40),
                _word(pre["callsHash"], (*path, "callsHash")),
            ),
            digest.pqspend_struct_hash,
        ),
        "digest.pqModule": _family(
            ("pqRoot", "moduleEpoch", "module", "moduleCodeHash", "initPolicyHash"),
            lambda pre, path: (
                _word(pre["pqRoot"], (*path, "pqRoot")),
                _uint(pre["moduleEpoch"], (*path, "moduleEpoch"), 32),
                _address(pre["module"], (*path, "module")),
                _word(pre["moduleCodeHash"], (*path, "moduleCodeHash")),
                _word(pre["initPolicyHash"], (*path, "initPolicyHash")),
            ),
            digest.pqmodule_struct_hash,
        ),
        # The kind-4 authorization envelope: `digest` is the hash of a readable EIP-712 struct of the account and
        # `value` is `keccak256(0x1901 ‖ domainSeparator ‖ digest)`. No struct wraps `digest` a second time.
        "digest.authorize": _pure_checker(
            ("account", "digest"),
            lambda pre, path: (_address(pre["account"], (*path, "account")), _word(pre["digest"], (*path, "digest"))),
            lambda a: {
                "domainSeparator": _rb(digest.eip712_domain_separator(a[0])),
                "value": _rb(digest.eip712_typed_digest(*a)),
            },
        ),
        "digest.clientDataJson": _pure_checker(
            ("digest", "fields"), _client_data_pre, lambda a: {"value": _rb(webauthn.client_data_json(*a), fixed=False)}
        ),
        "digest.webauthnMessage": _pure_checker(
            ("authenticatorData", "clientDataJson"),
            lambda pre, path: (
                _bytes(pre["authenticatorData"], (*path, "authenticatorData")),
                _bytes(pre["clientDataJson"], (*path, "clientDataJson")),
            ),
            lambda a: {"value": _rb(webauthn.webauthn_message_hash(*a))},
        ),
        "digest.userOpHash": _pure_checker(
            ("userOp", "chainId"), _user_op_pre, lambda a: {"value": _rb(digest.user_op_hash(*a))}
        ),
        "digest.birth": _family(
            ("c", "index", "subject"),
            lambda pre, path: (
                _word(pre["c"], (*path, "c")),
                _uint(pre["index"], (*path, "index"), 8),
                _word(pre["subject"], (*path, "subject")),
            ),
            digest.birth_struct_hash,
        ),
        "sig.verify": _pure_checker(
            ("kind", "key", "digest", "sig", "account"),
            _sig_verify_pre,
            lambda a: {"valid": _rbool(signatures.verify(*a))},
        ),
        "machine.tx": _machine_checker,
    }
)
if tuple(_CHECKERS) != OP_IDS:
    raise RuntimeError("every op id needs exactly one checker")
#: The op ids whose vectors have empty calldata and an `expected` computed from `pre` alone.
PURE_OPS: tuple[str, ...] = tuple(op for op, checker in _CHECKERS.items() if isinstance(checker, _PureChecker))


def pure_expected(op: str, pre: object) -> dict[str, Any]:
    """The `expected` object of a pure vector with this `pre`; VectorFormatError when `pre` is malformed."""
    checker = _CHECKERS.get(op)
    if not isinstance(checker, _PureChecker):
        raise ValueError(f"{op!r} is not a pure op id")
    return checker.expected(pre)


# ---------------------------------------------------------------------------
# Documents.
# ---------------------------------------------------------------------------


def _check_vector_id(value: str, path: _JsonPath) -> str | None:
    """Return the mutation base of an id, or None; BAD_FORMAT for an id outside the closed alphabet."""
    if _ID_PATTERN.fullmatch(value) is None:
        _fail("BAD_FORMAT", path, "ids use [a-z0-9./_-]")
    if _MUTATION_MARK not in value:
        return None
    base, field_path = value.split(_MUTATION_MARK, 1)
    if not base or not field_path:
        _fail("BAD_FORMAT", path, "a mutated id is <base id>/mut/<field path>")
    return base


def _load_vector_file(document: dict[str, Any]) -> dict[str, Any]:
    """Validate a vector file (its format tag is already checked)."""
    _object(document, (), ("format", "op", "seed", "vectors"))
    op = _string(document["op"], ("op",))
    if op not in _CHECKERS:
        _fail("BAD_FORMAT", ("op",), f"unknown op id {op!r}")
    _uint(document["seed"], ("seed",), 64)
    items = _array(document["vectors"], ("vectors",))
    checker = _CHECKERS[op]
    seen: set[str] = set()
    bases: list[tuple[str, _JsonPath]] = []
    for index, item in enumerate(items):
        path: _JsonPath = ("vectors", index)
        vector = _object(item, path, ("id", "op", "calldata", "pre", "ctx", "expected"))
        identifier = _string(vector["id"], (*path, "id"))
        base = _check_vector_id(identifier, (*path, "id"))
        if identifier in seen:
            _fail("INCONSISTENT", (*path, "id"), "duplicate vector id")
        seen.add(identifier)
        if base is not None:
            bases.append((base, (*path, "id")))
        if _string(vector["op"], (*path, "op")) != op:
            _fail("BAD_FORMAT", (*path, "op"), "a vector repeats the op of its file")
        calldata = _bytes(vector["calldata"], (*path, "calldata"))
        checker(calldata, vector["pre"], vector["ctx"], vector["expected"], path)
    if op == MACHINE_OP:
        # Interface §5.2 v2.10 (4): machine mutations resolve their base and change one field; INCONSISTENT.
        check_machine_mutations(items)
        return document
    for base, path in bases:
        if base not in seen:
            _fail("UNDECLARED_REF", path, f"mutation base {base!r} is not in the file")
    return document


def manifest_path_matches(path: str, op: str) -> bool:
    """True when `path` is `<group>/<op with dashes>[-<part>].json` for the op id `op`."""
    group = op.split(".", 1)[0]
    stem = op.replace(".", "-")
    return re.fullmatch(re.escape(f"{group}/{stem}") + r"(?:-[0-9]+)?\.json", path) is not None


def _load_manifest(document: dict[str, Any]) -> dict[str, Any]:
    """Validate a manifest (its format tag is already checked)."""
    _object(document, (), ("format", "files"))
    entries = _array(document["files"], ("files",))
    previous: str | None = None
    for index, item in enumerate(entries):
        path: _JsonPath = ("files", index)
        entry = _object(item, path, ("path", "sha256", "seed", "op", "count"))
        file_path = _string(entry["path"], (*path, "path"))
        _word(entry["sha256"], (*path, "sha256"))
        _uint(entry["seed"], (*path, "seed"), 64)
        op = _string(entry["op"], (*path, "op"))
        if op not in _CHECKERS:
            _fail("BAD_FORMAT", (*path, "op"), f"unknown op id {op!r}")
        _uint(entry["count"], (*path, "count"), 32)
        if not manifest_path_matches(file_path, op):
            _fail("INCONSISTENT", (*path, "path"), "the path does not name the op id")
        if previous is not None and file_path <= previous:
            _fail("INCONSISTENT", (*path, "path"), "paths are unique and sorted")
        previous = file_path
    return document


def _load_sequence(document: dict[str, Any]) -> dict[str, Any]:
    """Validate a sequence (its format tag is already checked): schema, references, distinct chain ids."""
    from . import world

    _object(document, (), ("format", "id", "worlds", "steps"))
    _check_vector_id(_string(document["id"], ("id",)), ("id",))
    worlds_node = document["worlds"]
    if type(worlds_node) is not dict:
        _fail("WRONG_TYPE", ("worlds",), "expected an object")
    if SEQUENCE_WORLDS[0] not in worlds_node:
        _fail("MISSING_FIELD", ("worlds", SEQUENCE_WORLDS[0]))
    for name in worlds_node:
        if name not in SEQUENCE_WORLDS:
            _fail("EXTRA_FIELD", ("worlds", name))
    states: dict[str, Any] = {}
    chain_ids: set[int] = set()
    for name in SEQUENCE_WORLDS:
        if name not in worlds_node:
            continue
        path: _JsonPath = ("worlds", name)
        entry = _object(worlds_node[name], path, ("pre", "context"))
        pre = world.read_world(entry["pre"], (*path, "pre"))
        ctx = world.read_context(entry["context"], (*path, "context"))
        world.check_declared(pre, ctx.coinbase, (*path, "context", "coinbase"))
        if ctx.chain_id in chain_ids:
            _fail("INCONSISTENT", (*path, "context", "chainId"), "the worlds of a sequence have distinct chain ids")
        chain_ids.add(ctx.chain_id)
        states[name] = pre
    steps = _array(document["steps"], ("steps",))
    if not steps:
        _fail("INCONSISTENT", ("steps",), "a sequence has at least one step")
    for index, item in enumerate(steps):
        path = ("steps", index)
        step = _object(item, path, ("world", "action", "expected"))
        name = _string(step["world"], (*path, "world"))
        if name not in states:
            _fail("UNDECLARED_REF", (*path, "world"), "the step names a world the sequence does not declare")
        action = world.read_action(step["action"], (*path, "action"))
        world.check_declared(states[name], action.sender, (*path, "action", "sender"))
        world.check_declared(states[name], action.to, (*path, "action", "to"))
        world.read_expected(step["expected"], (*path, "expected"))
    return document


_LOADERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    FORMAT_VECTORS: _load_vector_file,
    FORMAT_MANIFEST: _load_manifest,
    FORMAT_SEQUENCE: _load_sequence,
}


def load_document(text: str) -> dict[str, Any]:
    """Validate a vector file, a manifest or a sequence given as text and return it as plain JSON values."""
    document = strict_json(text)
    if type(document) is not dict:
        _fail("WRONG_TYPE", (), "a document is an object")
    if "format" not in document:
        _fail("MISSING_FIELD", ("format",))
    tag = _string(document["format"], ("format",))
    loader = _LOADERS.get(tag)
    if loader is None:
        _fail("BAD_FORMAT", ("format",), f"unknown format {tag!r}")
    return loader(document)


def _listed_tree(root: Path) -> set[str]:
    """Relative POSIX paths of the files under `root`, except the manifest and the Solidity output."""
    found = set()
    for candidate in root.rglob("*"):
        relative = candidate.relative_to(root)
        if candidate.is_file() and relative.as_posix() != MANIFEST_NAME and SOLIDITY_OUT not in relative.parts:
            found.add(relative.as_posix())
    return found


def _check_manifest_files(document: dict[str, Any], root: Path) -> None:
    """Every listed file exists with its hash, op, seed and count; no other file is present."""
    listed = set()
    for index, entry in enumerate(document["files"]):
        path: _JsonPath = ("files", index)
        target = root / entry["path"]
        listed.add(entry["path"])
        if not target.is_file():
            _fail("INCONSISTENT", (*path, "path"), "the listed file does not exist")
        raw = target.read_bytes()
        if hex_bytes(hashlib.sha256(raw).digest()) != entry["sha256"]:
            _fail("INCONSISTENT", (*path, "sha256"), "the file hash differs")
        try:
            listed_document = strict_json(raw.decode("utf-8"))
        except (UnicodeDecodeError, VectorFormatError) as exc:
            _fail("INCONSISTENT", (*path, "path"), f"the listed file is not a strict JSON document: {exc}")
        if not isinstance(listed_document, dict):
            _fail("INCONSISTENT", (*path, "path"), "the listed file is not an object")
        for name in ("op", "seed"):
            if listed_document.get(name) != entry[name]:
                _fail("INCONSISTENT", (*path, name), f"the file declares another {name}")
        vectors = listed_document.get("vectors")
        if not isinstance(vectors, list) or hex_uint(len(vectors)) != entry["count"]:
            _fail("INCONSISTENT", (*path, "count"), "the file holds another number of vectors")
    if _listed_tree(root) != listed:
        _fail("INCONSISTENT", ("files",), "the directory holds files the manifest does not list")


def load_file(path: str | Path) -> dict[str, Any]:
    """Validate a vector file or a manifest on disk; a manifest is also checked against its directory."""
    target = Path(path)
    raw = target.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail("INVALID_JSON", (), str(exc))
    document = load_document(text)
    if document["format"] == FORMAT_MANIFEST:
        _check_manifest_files(document, target.parent)
    elif len(raw) > MAX_FILE_BYTES:
        _fail("BAD_FORMAT", (), f"a vector file holds at most {MAX_FILE_BYTES} bytes")
    return document
