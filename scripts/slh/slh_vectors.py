"""Formats, signature layout and strict readers of the SLH-DSA-SHA2-128s vector trees.

Two trees live under `test/vectors/`, each with its own `MANIFEST.json`:

- `acvp/`: every case of the parameter set SLH-DSA-SHA2-128s from the NIST ACVP sample vectors (keyGen,
  sigGen, sigVer), one file per ACVP test group, plus a generated `README.md`;
- `slh-diff/`: differential cases checked against the FIPS 205 oracle, one file per group, made of full
  `cases` and of one-field `mutations` of a positive case of the same file.

Documents:

- ACVP file: `{"format": "glaux.slh-acvp/1", "mode", "group", "count", "vectors"}`;
- ACVP manifest: `{"format": "glaux.slh-acvp-manifest/1", "source", "files"}`;
- differential file: `{"format": "glaux.slh-diff/1", "seed", "group", "caseCount", "mutationCount", "cases",
  "mutations"}`;
- differential manifest: `{"format": "glaux.slh-diff-manifest/1", "seed", "files"}`.

Every value is a JSON string or boolean: byte strings are `0x` + lowercase hex of even length, integers are
`0x` + lowercase hex without leading zeros (`0x0` for zero). JSON numbers are rejected everywhere.

The readers reject, with `SlhVectorError(code, pointer)` and an RFC 6901 pointer: invalid JSON, duplicate
keys, `NaN` and `Infinity`, files above 2,000,000 bytes, missing, extra or reordered fields, wrong JSON types,
non-canonical hex, values outside their enumeration, bytes that differ from the canonical dump (indent 2,
ASCII, one final line feed), counts that differ from the content, empty files, duplicate ids, references to
cases that do not exist, derived fields that disagree with their sources, and trees whose directory differs
from the manifest (closed set) or whose files differ from the manifest hashes. They never call the oracle:
verdicts are checked by the generator and by the tests in this directory.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

# ---------------------------------------------------------------------------
# Parameter set SLH-DSA-SHA2-128s (FIPS 205, Table 2) and signature layout.
# ---------------------------------------------------------------------------

N: Final = 16
K: Final = 14
A: Final = 12
D: Final = 7
HP: Final = 9
LEN: Final = 35
PK_BYTES: Final = 2 * N
SK_BYTES: Final = 4 * N
SIG_BYTES: Final = 7856
OPT_RAND_BYTES: Final = N
MAX_CONTEXT_BYTES: Final = 255

FORS_TREE_BYTES: Final = (A + 1) * N
SIG_FORS_BYTES: Final = K * FORS_TREE_BYTES
XMSS_BYTES: Final = (LEN + HP) * N
HT_OFFSET: Final = N + SIG_FORS_BYTES

if HT_OFFSET + D * XMSS_BYTES != SIG_BYTES:
    raise RuntimeError("the signature layout disagrees with FIPS 205 Table 2")


def fors_secret_offset(tree: int) -> int:
    """Offset of the secret value of FORS tree `tree` (0..13) inside the signature."""
    return N + tree * FORS_TREE_BYTES


def fors_auth_offset(tree: int, node: int) -> int:
    """Offset of authentication node `node` (0..11) of FORS tree `tree`."""
    return fors_secret_offset(tree) + N + node * N


def ht_layer_offset(layer: int) -> int:
    """Offset of the XMSS signature of hypertree layer `layer` (0..6)."""
    return HT_OFFSET + layer * XMSS_BYTES


def wots_chain_offset(layer: int, chain: int) -> int:
    """Offset of WOTS+ chain value `chain` (0..34) of hypertree layer `layer`."""
    return ht_layer_offset(layer) + chain * N


def xmss_auth_offset(layer: int, node: int) -> int:
    """Offset of XMSS authentication node `node` (0..8) of hypertree layer `layer`."""
    return ht_layer_offset(layer) + LEN * N + node * N


#: Signature segments of a one-bit flip: name -> (bound of segA, bound of segB, offset function).
SIG_SEGMENTS: Final = {
    "r": (1, 1, lambda a, b: 0),
    "forsSecret": (K, 1, lambda a, b: fors_secret_offset(a)),
    "forsAuth": (K, A, fors_auth_offset),
    "wotsChain": (D, LEN, wots_chain_offset),
    "xmssAuth": (D, HP, xmss_auth_offset),
}

# ---------------------------------------------------------------------------
# HashSLH-DSA pre-hash functions (FIPS 205 §10.2.2), with their ACVP names.
# ---------------------------------------------------------------------------

#: ACVP name -> (DER of the OID 2.16.840.1.101.3.4.2.x, hashlib name, output bytes).
PREHASHES: Final = {
    "SHA2-224": ("0609608648016503040204", "sha224", 28),
    "SHA2-256": ("0609608648016503040201", "sha256", 32),
    "SHA2-384": ("0609608648016503040202", "sha384", 48),
    "SHA2-512": ("0609608648016503040203", "sha512", 64),
    "SHA2-512/224": ("0609608648016503040205", "sha512_224", 28),
    "SHA2-512/256": ("0609608648016503040206", "sha512_256", 32),
    "SHA3-224": ("0609608648016503040207", "sha3_224", 28),
    "SHA3-256": ("0609608648016503040208", "sha3_256", 32),
    "SHA3-384": ("0609608648016503040209", "sha3_384", 48),
    "SHA3-512": ("060960864801650304020a", "sha3_512", 64),
    "SHAKE-128": ("060960864801650304020b", "shake_128", 32),
    "SHAKE-256": ("060960864801650304020c", "shake_256", 64),
}
HASH_ALGS: Final = ("none", *PREHASHES)


def prehash(hash_alg: str, message: bytes) -> bytes:
    """`OID ‖ PH(message)` of HashSLH-DSA for an ACVP hash name."""
    oid, name, size = PREHASHES[hash_alg]
    state = hashlib.new(name, message)
    digest = state.digest(size) if name.startswith("shake") else state.digest()  # type: ignore[call-arg]
    return bytes.fromhex(oid) + digest


def pure_message(context: bytes, message: bytes) -> bytes:
    """M' of Pure SLH-DSA: `0x00 ‖ u8(|ctx|) ‖ ctx ‖ M` (FIPS 205 Algorithms 22 and 24)."""
    return b"\x00" + bytes([len(context)]) + context + message


def prehash_message(context: bytes, hash_alg: str, message: bytes) -> bytes:
    """M' of HashSLH-DSA: `0x01 ‖ u8(|ctx|) ‖ ctx ‖ OID ‖ PH(M)` (FIPS 205 Algorithms 23 and 25)."""
    return b"\x01" + bytes([len(context)]) + context + prehash(hash_alg, message)


# ---------------------------------------------------------------------------
# Tree layout and formats.
# ---------------------------------------------------------------------------

VECTORS_REL: Final = Path("test") / "vectors"
ACVP_DIR: Final = "acvp"
DIFF_DIR: Final = "slh-diff"
MANIFEST_NAME: Final = "MANIFEST.json"
README_NAME: Final = "README.md"
MAX_FILE_BYTES: Final = 2_000_000

ACVP_FORMAT: Final = "glaux.slh-acvp/1"
ACVP_MANIFEST_FORMAT: Final = "glaux.slh-acvp-manifest/1"
DIFF_FORMAT: Final = "glaux.slh-diff/1"
DIFF_MANIFEST_FORMAT: Final = "glaux.slh-diff-manifest/1"

PARAMETER_SET: Final = "SLH-DSA-SHA2-128s"
ACVP_MODES: Final = ("keyGen", "sigGen", "sigVer")
INTERFACES: Final = ("pure", "preHash", "internal")
VALID_REASON: Final = "valid signature and message - signature should verify successfully"
SIGVER_REASONS: Final = (
    VALID_REASON,
    "modified message",
    "modified signature - R",
    "modified signature - SIGFORS",
    "modified signature - SIGHT",
    "invalid signature - too small",
    "invalid signature - too large",
)

DIFF_GROUPS: Final = (
    "boundary",
    "context",
    "internal",
    "message",
    "mode",
    "pk",
    "positive",
    "sig-fors",
    "sig-ht",
    "sig-other",
)
SIGNERS: Final = ("pure", "pure-hedged", "prehash", "internal", "internal-hedged")
APIS: Final = ("pure", "internal")
FIELDS: Final = ("pk", "ctx", "m", "sig")
OPS: Final = ("flip", "replace")
SEGMENTS: Final = ("none", "pkSeed", "pkRoot", *SIG_SEGMENTS)


@dataclass(frozen=True, slots=True)
class CaseRule:
    """What a case category requires: verdict, interface and signer."""

    expected: bool
    api: str
    signers: tuple[str, ...]


_PURE_SIGNERS: Final = ("pure", "pure-hedged")

#: Case categories of the differential tree.
CASE_CATEGORIES: Final = {
    "positive.v17": CaseRule(True, "pure", _PURE_SIGNERS),
    "positive.boundary": CaseRule(True, "pure", ("pure-hedged",)),
    "positive.context": CaseRule(True, "pure", _PURE_SIGNERS),
    "positive.message": CaseRule(True, "pure", ("pure",)),
    "positive.crafted": CaseRule(True, "pure", ("pure",)),
    "positive.internal": CaseRule(True, "internal", SIGNERS),
    "negative.context": CaseRule(False, "pure", _PURE_SIGNERS),
    "negative.contextShift": CaseRule(False, "pure", _PURE_SIGNERS),
    "negative.contextLength": CaseRule(False, "pure", ("pure",)),
    "negative.prehash": CaseRule(False, "pure", ("prehash",)),
    "negative.internalAsPure": CaseRule(False, "pure", ("internal",)),
    "negative.doubleWrap": CaseRule(False, "pure", ("pure",)),
    "negative.pureAsInternal": CaseRule(False, "internal", _PURE_SIGNERS),
    "negative.prehashAsInternal": CaseRule(False, "internal", ("prehash",)),
}


@dataclass(frozen=True, slots=True)
class MutationRule:
    """What a mutation category requires: field, operation, flip segments and the interface of the parent."""

    field: str
    op: str
    segments: tuple[str, ...]
    parent_api: tuple[str, ...]


_SIG_FLIP_SEGMENTS: Final = tuple(SIG_SEGMENTS)

#: Mutation categories of the differential tree.
MUTATION_CATEGORIES: Final = {
    "pk.seedFlip": MutationRule("pk", "flip", ("pkSeed",), APIS),
    "pk.rootFlip": MutationRule("pk", "flip", ("pkRoot",), APIS),
    "pk.halvesSwapped": MutationRule("pk", "replace", ("none",), APIS),
    "pk.otherKey": MutationRule("pk", "replace", ("none",), APIS),
    "pk.mixedHalves": MutationRule("pk", "replace", ("none",), APIS),
    "pk.constant": MutationRule("pk", "replace", ("none",), APIS),
    "pk.length": MutationRule("pk", "replace", ("none",), APIS),
    "sig.rFlip": MutationRule("sig", "flip", ("r",), APIS),
    "sig.forsSecretFlip": MutationRule("sig", "flip", ("forsSecret",), APIS),
    "sig.forsAuthFlip": MutationRule("sig", "flip", ("forsAuth",), APIS),
    "sig.wotsChainFlip": MutationRule("sig", "flip", ("wotsChain",), APIS),
    "sig.xmssAuthFlip": MutationRule("sig", "flip", ("xmssAuth",), APIS),
    "sig.segmentSwap": MutationRule("sig", "replace", ("none",), APIS),
    "sig.layerFromOther": MutationRule("sig", "replace", ("none",), APIS),
    "sig.constant": MutationRule("sig", "replace", ("none",), APIS),
    "sig.segmentConstant": MutationRule("sig", "replace", ("none",), APIS),
    "sig.length": MutationRule("sig", "replace", ("none",), APIS),
    "sig.otherMessage": MutationRule("sig", "replace", ("none",), APIS),
    "sig.hedgedSplice": MutationRule("sig", "replace", ("none",), APIS),
    "boundary.flip": MutationRule("sig", "flip", _SIG_FLIP_SEGMENTS, APIS),
    "m.flip": MutationRule("m", "flip", ("none",), ("pure",)),
    "m.length": MutationRule("m", "replace", ("none",), ("pure",)),
    "m.constant": MutationRule("m", "replace", ("none",), ("pure",)),
    "ctx.flip": MutationRule("ctx", "flip", ("none",), ("pure",)),
    "ctx.length": MutationRule("ctx", "replace", ("none",), ("pure",)),
    "ctx.value": MutationRule("ctx", "replace", ("none",), ("pure",)),
    "ctx.tooLong": MutationRule("ctx", "replace", ("none",), ("pure",)),
    "mprime.flip": MutationRule("m", "flip", ("none",), ("internal",)),
    "mprime.length": MutationRule("m", "replace", ("none",), ("internal",)),
    "mprime.domain": MutationRule("m", "replace", ("none",), ("internal",)),
}

# ---------------------------------------------------------------------------
# Errors.
# ---------------------------------------------------------------------------

#: The closed set of codes of `SlhVectorError`.
ERROR_CODES: Final = frozenset(
    {
        # reader
        "INVALID_JSON",
        "DUPLICATE_KEY",
        "NON_FINITE",
        "TOO_LARGE",
        "WRONG_TYPE",
        "MISSING_FIELD",
        "EXTRA_FIELD",
        "BAD_HEX",
        "BAD_ENUM",
        "BAD_VALUE",
        "OUT_OF_RANGE",
        "NON_CANONICAL",
        "COUNT_MISMATCH",
        "NO_CASES",
        "DUPLICATE_ID",
        "BAD_REF",
        "INCONSISTENT",
        "BAD_POSITIVE_SHAPE",
        "HASH_MISMATCH",
        "UNLISTED_FILE",
        "MISSING_FILE",
        "DUPLICATE_PATH",
        "ORDER",
        "BAD_PATH",
        # generator
        "SOURCE_MISSING",
        "SOURCE_HASH_MISMATCH",
        "ACVP_UNKNOWN_SHAPE",
        "ACVP_INCONSISTENT",
        "ACVP_SELECTION",
        "ORACLE_DISAGREES",
        "BAD_OPT_RAND",
        "WORKER_FAILED",
        "GENERATION",
    }
)


class SlhVectorError(Exception):
    """A vector document, a source or a generation step is rejected: `code` from `ERROR_CODES`."""

    def __init__(self, code: str, pointer: str = "", detail: str = "") -> None:
        """Record the code, the RFC 6901 pointer (or file path) and an optional detail."""
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code {code!r}")
        message = f"{code} at {pointer!r}"
        super().__init__(f"{message}: {detail}" if detail else message)
        self.code = code
        self.pointer = pointer
        self.detail = detail


JsonPath = tuple[str | int, ...]


def pointer(path: JsonPath) -> str:
    """RFC 6901 pointer of a JSON path (`~` and `/` escaped)."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in path)


def fail(code: str, path: JsonPath = (), detail: str = "") -> Any:
    """Raise `SlhVectorError` for a JSON path."""
    raise SlhVectorError(code, pointer(path), detail)


# ---------------------------------------------------------------------------
# Hex helpers and the canonical dump.
# ---------------------------------------------------------------------------

_HEX_BYTES: Final = re.compile(r"0x(?:[0-9a-f]{2})*")
_HEX_UINT: Final = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,63})")


def hx(value: bytes) -> str:
    """`0x` + lowercase hex of a byte string."""
    return "0x" + value.hex()


def ux(value: int) -> str:
    """`0x` + lowercase hex of a non-negative integer, without leading zeros."""
    if value < 0:
        raise ValueError("negative integer")
    return hex(value)


def unhex(text: str) -> bytes:
    """Bytes of a canonical `0x` hex string (the readers have checked the form)."""
    return bytes.fromhex(text[2:])


def uint(text: str) -> int:
    """Integer of a canonical `0x` hex integer."""
    return int(text, 16)


def dump(document: object) -> bytes:
    """Canonical bytes of a document: indent 2, ASCII only, one final line feed."""
    return (json.dumps(document, indent=2, ensure_ascii=True) + "\n").encode("ascii")


# ---------------------------------------------------------------------------
# Strict JSON with pointers (the rules of scripts/tools/strict_json.py).
# ---------------------------------------------------------------------------


class _Pairs(list):  # type: ignore[type-arg]
    """An object as decoded: its key/value pairs in document order."""


@dataclass(frozen=True, slots=True)
class _Constant:
    """A `NaN`, `Infinity` or `-Infinity` token, rejected after decoding with its pointer."""

    token: str


def _materialize(node: object, path: JsonPath) -> Any:
    """Build plain values in document order; the first repeated key or non-finite token fails."""
    if isinstance(node, _Pairs):
        result: dict[str, Any] = {}
        for key, value in node:
            if key in result:
                fail("DUPLICATE_KEY", (*path, key))
            result[key] = _materialize(value, (*path, key))
        return result
    if isinstance(node, list):
        return [_materialize(value, (*path, index)) for index, value in enumerate(node)]
    if isinstance(node, _Constant):
        fail("NON_FINITE", path, node.token)
    return node


def parse(raw: bytes) -> Any:
    """Decode one document strictly: size cap, UTF-8, JSON framing, duplicate keys, non-finite tokens."""
    if len(raw) > MAX_FILE_BYTES:
        fail("TOO_LARGE", (), f"a vector document holds at most {MAX_FILE_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SlhVectorError("INVALID_JSON", "", str(exc)) from exc
    try:
        tree = json.loads(text, object_pairs_hook=_Pairs, parse_constant=_Constant)
        return _materialize(tree, ())
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise SlhVectorError("INVALID_JSON", "", str(exc)) from exc


# ---------------------------------------------------------------------------
# Closed schemas.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Hex:
    """A canonical byte string, of `length` bytes when given."""

    length: int | None = None


@dataclass(frozen=True, slots=True)
class Uint:
    """A canonical non-negative integer of at most 256 bits."""


@dataclass(frozen=True, slots=True)
class Bool:
    """A JSON boolean."""


@dataclass(frozen=True, slots=True)
class Enum:
    """A string from a closed set."""

    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Text:
    """A string that matches a pattern in full."""

    pattern: str


@dataclass(frozen=True, slots=True)
class ListOf:
    """A JSON array of one item schema."""

    item: object


def check(node: object, spec: object, path: JsonPath = ()) -> None:
    """Check `node` against a closed schema (an object schema is a dict of field -> schema, in order)."""
    if isinstance(spec, dict):
        if type(node) is not dict:
            fail("WRONG_TYPE", path, "expected an object")
        for name in spec:
            if name not in node:
                fail("MISSING_FIELD", (*path, name))
        for name in node:
            if name not in spec:
                fail("EXTRA_FIELD", (*path, name))
        if list(node) != list(spec):
            fail("NON_CANONICAL", path, "fields out of schema order")
        for name, item in spec.items():
            check(node[name], item, (*path, name))
    elif isinstance(spec, ListOf):
        if type(node) is not list:
            fail("WRONG_TYPE", path, "expected an array")
        for index, value in enumerate(node):
            check(value, spec.item, (*path, index))
    elif isinstance(spec, Bool):
        if type(node) is not bool:
            fail("WRONG_TYPE", path, "expected a boolean")
    else:
        if type(node) is not str:
            fail("WRONG_TYPE", path, "expected a string")
        text = node
        if isinstance(spec, Hex):
            if _HEX_BYTES.fullmatch(text) is None:
                fail("BAD_HEX", path)
            if spec.length is not None and len(text) != 2 + 2 * spec.length:
                fail("OUT_OF_RANGE", path, f"expected {spec.length} bytes")
        elif isinstance(spec, Uint):
            if _HEX_UINT.fullmatch(text) is None:
                fail("BAD_HEX", path)
        elif isinstance(spec, Enum):
            if text not in spec.values:
                fail("BAD_ENUM", path)
        elif isinstance(spec, Text):
            if re.fullmatch(spec.pattern, text) is None:
                fail("BAD_VALUE", path)
        else:
            raise TypeError(f"unknown schema {spec!r}")


def _canonical(raw: bytes, document: object) -> None:
    """The raw bytes must equal the canonical dump of the decoded document."""
    if raw != dump(document):
        fail("NON_CANONICAL", (), "the bytes differ from the canonical dump")


_ID: Final = Text(r"[a-z0-9][a-z0-9./_-]*")
_REF: Final = Text(r"|[a-z0-9][a-z0-9./_-]*")
_PATH: Final = r"[a-z0-9][a-z0-9-]*\.json"

# ---------------------------------------------------------------------------
# ACVP tree.
# ---------------------------------------------------------------------------

_GROUP_SCHEMAS: Final = {
    "keyGen": {"tgId": Uint(), "testType": Enum(("AFT",)), "parameterSet": Enum((PARAMETER_SET,))},
    "sigGen": {
        "tgId": Uint(),
        "testType": Enum(("AFT",)),
        "parameterSet": Enum((PARAMETER_SET,)),
        "deterministic": Bool(),
        "signatureInterface": Enum(("external", "internal")),
        "preHash": Enum(("pure", "preHash", "none")),
    },
    "sigVer": {
        "tgId": Uint(),
        "testType": Enum(("AFT",)),
        "parameterSet": Enum((PARAMETER_SET,)),
        "signatureInterface": Enum(("external", "internal")),
        "preHash": Enum(("pure", "preHash", "none")),
    },
}

_VECTOR_SCHEMAS: Final = {
    "keyGen": {
        "id": _ID,
        "tcId": Uint(),
        "skSeed": Hex(N),
        "skPrf": Hex(N),
        "pkSeed": Hex(N),
        "sk": Hex(SK_BYTES),
        "pk": Hex(PK_BYTES),
    },
    "sigGen": {
        "id": _ID,
        "tcId": Uint(),
        "interface": Enum(INTERFACES),
        "hashAlg": Enum(HASH_ALGS),
        "sk": Hex(SK_BYTES),
        "pk": Hex(PK_BYTES),
        "context": Hex(),
        "message": Hex(),
        "additionalRandomness": Hex(),
        "signature": Hex(SIG_BYTES),
        "mPrime": Hex(),
        "expectedPure": Bool(),
        "expectedInternal": Bool(),
    },
    "sigVer": {
        "id": _ID,
        "tcId": Uint(),
        "interface": Enum(INTERFACES),
        "hashAlg": Enum(HASH_ALGS),
        "reason": Enum(SIGVER_REASONS),
        "testPassed": Bool(),
        "pk": Hex(PK_BYTES),
        "context": Hex(),
        "message": Hex(),
        "signature": Hex(),
        "mPrime": Hex(),
        "expectedPure": Bool(),
        "expectedInternal": Bool(),
        "prefixVerdict": Bool(),
    },
}

_ACVP_MANIFEST_SCHEMA: Final = {
    "format": Enum((ACVP_MANIFEST_FORMAT,)),
    "source": {
        "repository": Text(r"[A-Za-z0-9-]+/[A-Za-z0-9-]+"),
        "commit": Text(r"[0-9a-f]{40}"),
        "vsId": Uint(),
        "isSample": Bool(),
        "files": ListOf({"path": Text(r"SLH-DSA-(keyGen|sigGen|sigVer)-FIPS205/[A-Za-z]+\.json"), "sha256": Hex(32)}),
    },
    "files": ListOf(
        {"path": Text(r".+"), "sha256": Hex(32), "mode": Enum(ACVP_MODES), "tgId": Uint(), "count": Uint()}
    ),
}


def acvp_file_name(mode: str, tg_id: int) -> str:
    """File name of one ACVP test group, for example `sigver-tg19.json`."""
    return f"{mode.lower()}-tg{tg_id:02d}.json"


def acvp_case_id(mode: str, tg_id: int, tc_id: int) -> str:
    """Id of one ACVP case, for example `sigver-tg19-tc253`."""
    return f"{mode.lower()}-tg{tg_id:02d}-tc{tc_id}"


def acvp_interface(group: Mapping[str, Any]) -> str:
    """The interface of a sigGen or sigVer group: pure, preHash or internal."""
    if group["signatureInterface"] == "internal":
        return "internal"
    return "preHash" if group["preHash"] == "preHash" else "pure"


def _acvp_group_consistent(mode: str, group: Mapping[str, Any]) -> None:
    """The interface fields of a group are one of the three FIPS 205 interfaces."""
    if mode == "keyGen":
        return
    pair = (group["signatureInterface"], group["preHash"])
    if pair not in (("external", "pure"), ("external", "preHash"), ("internal", "none")):
        fail("INCONSISTENT", ("group", "preHash"), "unknown interface combination")


def _acvp_vector_rules(mode: str, interface: str, deterministic: bool, item: dict[str, Any], path: JsonPath) -> None:
    """Derived fields of one ACVP vector, recomputed from its own source fields."""
    if mode == "keyGen":
        sk, pk = unhex(item["sk"]), unhex(item["pk"])
        if sk[:N] != unhex(item["skSeed"]) or sk[N : 2 * N] != unhex(item["skPrf"]):
            fail("INCONSISTENT", (*path, "sk"), "sk does not start with skSeed and skPrf")
        if sk[2 * N :] != pk or pk[:N] != unhex(item["pkSeed"]):
            fail("INCONSISTENT", (*path, "pk"), "pk differs from the tail of sk")
        return
    if item["interface"] != interface:
        fail("INCONSISTENT", (*path, "interface"), "the vector interface differs from its group")
    if (item["hashAlg"] != "none") != (interface == "preHash"):
        fail("INCONSISTENT", (*path, "hashAlg"), "a hash name belongs to preHash only")
    context, message = unhex(item["context"]), unhex(item["message"])
    if interface == "internal" and context:
        fail("INCONSISTENT", (*path, "context"), "the internal interface has no context")
    if len(context) > MAX_CONTEXT_BYTES:
        fail("OUT_OF_RANGE", (*path, "context"), "an ACVP context has at most 255 bytes")
    if interface == "pure":
        m_prime = pure_message(context, message)
    elif interface == "preHash":
        m_prime = prehash_message(context, item["hashAlg"], message)
    else:
        m_prime = message
    if unhex(item["mPrime"]) != m_prime:
        fail("INCONSISTENT", (*path, "mPrime"), "mPrime differs from the encoding of its interface")
    if mode == "sigGen":
        if unhex(item["sk"])[2 * N :] != unhex(item["pk"]):
            fail("INCONSISTENT", (*path, "pk"), "pk differs from the tail of sk")
        randomness = unhex(item["additionalRandomness"])
        if len(randomness) != (0 if deterministic else OPT_RAND_BYTES):
            fail("INCONSISTENT", (*path, "additionalRandomness"), "16 bytes for hedged groups, empty otherwise")
        if item["expectedInternal"] is not True:
            fail("INCONSISTENT", (*path, "expectedInternal"), "every sigGen signature verifies on its M'")
        if item["expectedPure"] is not (interface == "pure"):
            fail("INCONSISTENT", (*path, "expectedPure"), "only pure signatures verify with verifyPure")
        return
    passed = item["testPassed"]
    if (item["reason"] == VALID_REASON) is not passed:
        fail("INCONSISTENT", (*path, "reason"), "the reason disagrees with testPassed")
    if item["expectedInternal"] is not passed:
        fail("INCONSISTENT", (*path, "expectedInternal"), "the verdict on M' is testPassed")
    if item["expectedPure"] is not (passed and interface == "pure"):
        fail("INCONSISTENT", (*path, "expectedPure"), "verifyPure accepts valid pure signatures only")
    if item["prefixVerdict"] and len(unhex(item["signature"])) != SIG_BYTES + 1:
        fail("INCONSISTENT", (*path, "prefixVerdict"), "set only for signatures one byte too long")


def read_acvp_file(raw: bytes) -> dict[str, Any]:
    """Validate one ACVP file and return it."""
    document = parse(raw)
    declared = document.get("mode") if type(document) is dict else None
    # The group and vector schemas depend on the mode; an invalid mode is reported on the mode field,
    # which the check reaches before the group.
    mode = declared if isinstance(declared, str) and declared in ACVP_MODES else ACVP_MODES[0]
    schema = {
        "format": Enum((ACVP_FORMAT,)),
        "mode": Enum(ACVP_MODES),
        "group": _GROUP_SCHEMAS[mode],
        "count": Uint(),
        "vectors": ListOf(_VECTOR_SCHEMAS[mode]),
    }
    check(document, schema)
    _canonical(raw, document)
    group, vectors = document["group"], document["vectors"]
    _acvp_group_consistent(mode, group)
    if not vectors:
        fail("NO_CASES", ("vectors",))
    if uint(document["count"]) != len(vectors):
        fail("COUNT_MISMATCH", ("count",), f"{len(vectors)} vectors")
    tg_id = uint(group["tgId"])
    interface = acvp_interface(group) if mode != "keyGen" else ""
    deterministic = bool(group.get("deterministic", False))
    previous = -1
    for index, item in enumerate(vectors):
        path: JsonPath = ("vectors", index)
        tc_id = uint(item["tcId"])
        if item["id"] != acvp_case_id(mode, tg_id, tc_id):
            fail("INCONSISTENT", (*path, "id"), "the id differs from mode, tgId and tcId")
        if tc_id <= previous:
            fail("DUPLICATE_ID" if tc_id == previous else "ORDER", (*path, "tcId"))
        previous = tc_id
        _acvp_vector_rules(mode, interface, deterministic, item, path)
    return document


def read_acvp_manifest(raw: bytes) -> dict[str, Any]:
    """Validate the ACVP manifest document (not yet against its directory)."""
    document = parse(raw)
    check(document, _ACVP_MANIFEST_SCHEMA)
    _canonical(raw, document)
    _check_paths(document["files"])
    sources = [row["path"] for row in document["source"]["files"]]
    if sources != sorted(set(sources)):
        fail("ORDER", ("source", "files"), "source paths must be unique and sorted")
    return document


def _check_paths(rows: list[dict[str, Any]]) -> None:
    """Manifest paths: plain names inside the tree, unique, strictly increasing."""
    if not rows:
        fail("NO_CASES", ("files",))
    seen: set[str] = set()
    previous = ""
    for index, row in enumerate(rows):
        path = row["path"]
        _check_bad_path(path, index)
        if path in seen:
            fail("DUPLICATE_PATH", ("files", index, "path"))
        if path <= previous:
            fail("ORDER", ("files", index, "path"), "paths must be sorted")
        seen.add(path)
        previous = path


def _check_bad_path(path: str, index: int) -> None:
    """A listed path is a plain file name of the tree."""
    if re.fullmatch(_PATH, path) is None:
        fail("BAD_PATH", ("files", index, "path"))


def _closed_set(files: Mapping[str, bytes], listed: list[str], extra: tuple[str, ...]) -> None:
    """The tree holds exactly the listed files, the manifest and the named extra files."""
    expected = set(listed) | {MANIFEST_NAME, *extra}
    for name in sorted(files):
        if name not in expected:
            fail("UNLISTED_FILE", (), name)
    for name in sorted(expected):
        if name not in files:
            fail("MISSING_FILE", (), name)


def _sha(raw: bytes) -> str:
    """`0x` hex of the SHA-256 of a byte string."""
    return hx(hashlib.sha256(raw).digest())


def check_acvp_tree(files: Mapping[str, bytes]) -> dict[str, dict[str, Any]]:
    """Validate a whole ACVP tree given as {relative path: bytes}; return the documents by path."""
    if MANIFEST_NAME not in files:
        fail("MISSING_FILE", (), MANIFEST_NAME)
    manifest = read_acvp_manifest(files[MANIFEST_NAME])
    rows = manifest["files"]
    _closed_set(files, [row["path"] for row in rows], (README_NAME,))
    documents: dict[str, dict[str, Any]] = {}
    ids: set[str] = set()
    groups: set[tuple[str, int]] = set()
    for index, row in enumerate(rows):
        raw = files[row["path"]]
        if _sha(raw) != row["sha256"]:
            fail("HASH_MISMATCH", ("files", index, "sha256"), row["path"])
        try:
            document = read_acvp_file(raw)
        except SlhVectorError as exc:
            raise SlhVectorError(exc.code, f"{row['path']}#{exc.pointer}", exc.detail) from exc
        mode, tg_id = document["mode"], uint(document["group"]["tgId"])
        if row["mode"] != mode or uint(row["tgId"]) != tg_id or row["path"] != acvp_file_name(mode, tg_id):
            fail("INCONSISTENT", ("files", index), "the entry differs from the file's mode and group")
        if row["count"] != document["count"]:
            fail("COUNT_MISMATCH", ("files", index, "count"), row["path"])
        if (mode, tg_id) in groups:
            fail("DUPLICATE_ID", ("files", index), "two files hold the same test group")
        groups.add((mode, tg_id))
        for item in document["vectors"]:
            if item["id"] in ids:
                fail("DUPLICATE_ID", ("files", index), item["id"])
            ids.add(item["id"])
        documents[row["path"]] = document
    return documents


# ---------------------------------------------------------------------------
# Differential tree.
# ---------------------------------------------------------------------------

_CASE_SCHEMA: Final = {
    "id": _ID,
    "category": Enum(tuple(CASE_CATEGORIES)),
    "api": Enum(APIS),
    "key": Uint(),
    "signer": Enum(SIGNERS),
    "hashAlg": Enum(HASH_ALGS),
    "signedCtx": Hex(),
    "signedMessage": Hex(),
    "optRand": Hex(),
    "pk": Hex(),
    "ctx": Hex(),
    "m": Hex(),
    "sig": Hex(),
    "expected": Bool(),
    "anchor": _REF,
}

_MUTATION_SCHEMA: Final = {
    "id": _ID,
    "parent": _ID,
    "category": Enum(tuple(MUTATION_CATEGORIES)),
    "field": Enum(FIELDS),
    "op": Enum(OPS),
    "offset": Uint(),
    "bit": Uint(),
    "value": Hex(),
    "segment": Enum(SEGMENTS),
    "segA": Uint(),
    "segB": Uint(),
    "expected": Bool(),
}

_DIFF_SCHEMA: Final = {
    "format": Enum((DIFF_FORMAT,)),
    "seed": Hex(32),
    "group": Enum(DIFF_GROUPS),
    "caseCount": Uint(),
    "mutationCount": Uint(),
    "cases": ListOf(_CASE_SCHEMA),
    "mutations": ListOf(_MUTATION_SCHEMA),
}

_DIFF_MANIFEST_SCHEMA: Final = {
    "format": Enum((DIFF_MANIFEST_FORMAT,)),
    "seed": Hex(32),
    "files": ListOf(
        {
            "path": Text(r".+"),
            "sha256": Hex(32),
            "seed": Hex(32),
            "group": Enum(DIFF_GROUPS),
            "caseCount": Uint(),
            "mutationCount": Uint(),
        }
    ),
}


def signed_m_prime(case: Mapping[str, Any]) -> bytes:
    """The M' a case's signature was made on, from its signer fields."""
    signer, context, message = case["signer"], unhex(case["signedCtx"]), unhex(case["signedMessage"])
    if signer in _PURE_SIGNERS:
        return pure_message(context, message)
    if signer == "prehash":
        return prehash_message(context, case["hashAlg"], message)
    return message


def _case_rules(item: dict[str, Any], path: JsonPath) -> None:
    """Field rules of one differential case (the anchor is checked by the caller)."""
    rule = CASE_CATEGORIES[item["category"]]
    signer = item["signer"]
    if item["expected"] is not rule.expected:
        fail("INCONSISTENT", (*path, "expected"), "the verdict differs from the category")
    if item["api"] != rule.api:
        fail("INCONSISTENT", (*path, "api"), "the interface differs from the category")
    if signer not in rule.signers:
        fail("INCONSISTENT", (*path, "signer"), "the signer differs from the category")
    if (item["hashAlg"] != "none") != (signer == "prehash"):
        fail("INCONSISTENT", (*path, "hashAlg"), "a hash name belongs to the prehash signer only")
    hedged = signer.endswith("-hedged")
    if len(unhex(item["optRand"])) != (OPT_RAND_BYTES if hedged else 0):
        fail("INCONSISTENT", (*path, "optRand"), "16 bytes for hedged signers, empty otherwise")
    if signer.startswith("internal") and item["signedCtx"] != "0x":
        fail("INCONSISTENT", (*path, "signedCtx"), "internal signers take no context")
    if item["api"] == "internal" and item["ctx"] != "0x":
        fail("INCONSISTENT", (*path, "ctx"), "the internal interface takes no context")
    if len(unhex(item["signedCtx"])) > MAX_CONTEXT_BYTES:
        fail("OUT_OF_RANGE", (*path, "signedCtx"), "a signing context has at most 255 bytes")
    if not rule.expected:
        return
    if len(unhex(item["pk"])) != PK_BYTES or len(unhex(item["sig"])) != SIG_BYTES:
        fail("BAD_POSITIVE_SHAPE", path, "a positive has a 32-byte pk and a 7856-byte signature")
    context, message = unhex(item["ctx"]), unhex(item["m"])
    category = item["category"]
    if category in ("positive.v17", "positive.boundary") and (context or len(message) != 32):
        fail("BAD_POSITIVE_SHAPE", path, "an empty context and a 32-byte message")
    if category == "positive.context" and not context:
        fail("BAD_POSITIVE_SHAPE", path, "a non-empty context")
    if category == "positive.message" and (context or len(message) == 32):
        fail("BAD_POSITIVE_SHAPE", path, "an empty context and a message that is not 32 bytes")
    if rule.api == "pure":
        if context != unhex(item["signedCtx"]) or message != unhex(item["signedMessage"]):
            fail("INCONSISTENT", path, "a pure positive verifies on its own signing inputs")
    elif message != signed_m_prime(item):
        fail("INCONSISTENT", (*path, "m"), "an internal positive verifies on the M' it was signed on")


_SIGNER_FIELDS: Final = ("key", "signer", "hashAlg", "signedCtx", "signedMessage", "optRand", "pk", "sig")


def _mutation_rules(item: dict[str, Any], parent: dict[str, Any], path: JsonPath) -> None:
    """Field rules of one mutation against its parent case."""
    rule = MUTATION_CATEGORIES[item["category"]]
    if item["expected"] is not False:
        fail("INCONSISTENT", (*path, "expected"), "every mutation is a negative")
    if item["field"] != rule.field or item["op"] != rule.op:
        fail("INCONSISTENT", (*path, "op"), "field and operation differ from the category")
    if item["segment"] not in rule.segments:
        fail("INCONSISTENT", (*path, "segment"), "the segment differs from the category")
    if parent["api"] not in rule.parent_api:
        fail("INCONSISTENT", (*path, "parent"), "the parent interface differs from the category")
    original = unhex(parent[item["field"]])
    offset, bit, value = uint(item["offset"]), uint(item["bit"]), unhex(item["value"])
    seg_a, seg_b, segment = uint(item["segA"]), uint(item["segB"]), item["segment"]
    if rule.op == "replace":
        if offset or bit or seg_a or seg_b or segment != "none":
            fail("INCONSISTENT", path, "a replacement has no offset, bit or segment")
        if value == original:
            fail("INCONSISTENT", (*path, "value"), "a replacement changes the field")
        return
    if value:
        fail("INCONSISTENT", (*path, "value"), "a flip has no value")
    if offset >= len(original):
        fail("OUT_OF_RANGE", (*path, "offset"), "the flipped byte lies outside the field")
    if bit > 7:
        fail("OUT_OF_RANGE", (*path, "bit"))
    if segment in SIG_SEGMENTS:
        bound_a, bound_b, start = SIG_SEGMENTS[segment]
        if seg_a >= bound_a or seg_b >= bound_b:
            fail("OUT_OF_RANGE", (*path, "segA"), "segment index outside the parameter set")
        begin = start(seg_a, seg_b)
        if not begin <= offset < begin + N:
            fail("INCONSISTENT", (*path, "offset"), "the flipped byte lies outside its segment")
        return
    if seg_a or seg_b:
        fail("INCONSISTENT", (*path, "segA"), "segment indexes belong to signature segments")
    if segment == "pkSeed" and offset >= N or segment == "pkRoot" and not N <= offset < PK_BYTES:
        fail("INCONSISTENT", (*path, "offset"), "the flipped byte lies outside its half of pk")


def read_diff_file(raw: bytes) -> dict[str, Any]:
    """Validate one differential file and return it."""
    document = parse(raw)
    check(document, _DIFF_SCHEMA)
    _canonical(raw, document)
    cases, mutations = document["cases"], document["mutations"]
    if not cases:
        fail("NO_CASES", ("cases",))
    if uint(document["caseCount"]) != len(cases):
        fail("COUNT_MISMATCH", ("caseCount",), f"{len(cases)} cases")
    if uint(document["mutationCount"]) != len(mutations):
        fail("COUNT_MISMATCH", ("mutationCount",), f"{len(mutations)} mutations")
    by_id: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(cases):
        if item["id"] in by_id:
            fail("DUPLICATE_ID", ("cases", index, "id"))
        by_id[item["id"]] = item
    for index, item in enumerate(cases):
        path: JsonPath = ("cases", index)
        _case_rules(item, path)
        anchor = item["anchor"]
        if item["expected"]:
            if anchor:
                fail("INCONSISTENT", (*path, "anchor"), "a positive has no anchor")
            continue
        target = by_id.get(anchor)
        if target is None or target["expected"] is not True:
            fail("BAD_REF", (*path, "anchor"), "a negative case names a positive case of its file")
        if any(item[name] != target[name] for name in _SIGNER_FIELDS):
            fail("INCONSISTENT", (*path, "anchor"), "a negative case reuses the signature of its anchor")
    seen = set(by_id)
    for index, item in enumerate(mutations):
        path = ("mutations", index)
        if item["id"] in seen:
            fail("DUPLICATE_ID", (*path, "id"))
        seen.add(item["id"])
        parent = by_id.get(item["parent"])
        if parent is None or parent["expected"] is not True:
            fail("BAD_REF", (*path, "parent"), "a mutation names a positive case of its file")
        _mutation_rules(item, parent, path)
    return document


def read_diff_manifest(raw: bytes) -> dict[str, Any]:
    """Validate the differential manifest document (not yet against its directory)."""
    document = parse(raw)
    check(document, _DIFF_MANIFEST_SCHEMA)
    _canonical(raw, document)
    _check_paths(document["files"])
    return document


def check_diff_tree(files: Mapping[str, bytes]) -> dict[str, dict[str, Any]]:
    """Validate a whole differential tree given as {relative path: bytes}; return the documents by path."""
    if MANIFEST_NAME not in files:
        fail("MISSING_FILE", (), MANIFEST_NAME)
    manifest = read_diff_manifest(files[MANIFEST_NAME])
    rows = manifest["files"]
    _closed_set(files, [row["path"] for row in rows], ())
    documents: dict[str, dict[str, Any]] = {}
    ids: set[str] = set()
    for index, row in enumerate(rows):
        raw = files[row["path"]]
        if _sha(raw) != row["sha256"]:
            fail("HASH_MISMATCH", ("files", index, "sha256"), row["path"])
        try:
            document = read_diff_file(raw)
        except SlhVectorError as exc:
            raise SlhVectorError(exc.code, f"{row['path']}#{exc.pointer}", exc.detail) from exc
        if row["group"] != document["group"] or row["path"] != document["group"] + ".json":
            fail("INCONSISTENT", ("files", index, "group"), "the entry differs from the file's group")
        if row["seed"] != document["seed"] or row["seed"] != manifest["seed"]:
            fail("INCONSISTENT", ("files", index, "seed"), "every file records the manifest seed")
        if row["caseCount"] != document["caseCount"] or row["mutationCount"] != document["mutationCount"]:
            fail("COUNT_MISMATCH", ("files", index), row["path"])
        for item in document["cases"] + document["mutations"]:
            if item["id"] in ids:
                fail("DUPLICATE_ID", ("files", index), item["id"])
            ids.add(item["id"])
        documents[row["path"]] = document
    return documents


def read_tree(root: Path) -> dict[str, bytes]:
    """Every file under `root` as {relative POSIX path: bytes}; an absent root gives an empty tree."""
    if not root.is_dir():
        return {}
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def apply_mutation(parent: Mapping[str, Any], mutation: Mapping[str, Any]) -> dict[str, bytes]:
    """The four verification inputs of a mutated case: pk, ctx, m and sig as bytes."""
    fields = {name: unhex(parent[name]) for name in FIELDS}
    name = mutation["field"]
    if mutation["op"] == "replace":
        fields[name] = unhex(mutation["value"])
    else:
        changed = bytearray(fields[name])
        changed[uint(mutation["offset"])] ^= 1 << uint(mutation["bit"])
        fields[name] = bytes(changed)
    return fields
