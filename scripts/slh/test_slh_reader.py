"""Strict readers of the SLH-DSA vector trees: every rejection starts from a valid committed document.

Each negative changes one thing and requires the exact error code (and pointer where it is defined);
the positive controls load the committed trees first.
"""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any

import pytest

from scripts.slh import slh_vectors as fmt
from scripts.slh.support import (
    JsonPath,
    acvp_files,
    add_field,
    canonical,
    diff_files,
    get,
    load,
    mutate,
    reject,
    remove,
    with_duplicate,
    with_token,
)

Reader = Callable[[bytes], Any]


@functools.cache
def _acvp_raw(name: str) -> bytes:
    return acvp_files()[name]


@functools.cache
def _diff_raw(name: str) -> bytes:
    return diff_files()[name]


def acvp(name: str) -> Any:
    """A fresh copy of a committed ACVP document."""
    return load(_acvp_raw(name))


def diff(name: str) -> Any:
    """A fresh copy of a committed differential document."""
    return load(_diff_raw(name))


SIGVER = "sigver-tg19.json"
SIGGEN = "siggen-tg19.json"
KEYGEN = "keygen-tg01.json"

#: (reader, document factory, object paths) of the four document kinds.
KINDS: dict[str, tuple[Reader, Callable[[], Any], tuple[JsonPath, ...]]] = {
    "acvp-sigVer": (fmt.read_acvp_file, lambda: acvp(SIGVER), ((), ("group",), ("vectors", 0))),
    "acvp-sigGen": (fmt.read_acvp_file, lambda: acvp(SIGGEN), ((), ("group",), ("vectors", 0))),
    "acvp-keyGen": (fmt.read_acvp_file, lambda: acvp(KEYGEN), ((), ("group",), ("vectors", 0))),
    "acvp-manifest": (
        fmt.read_acvp_manifest,
        lambda: acvp(fmt.MANIFEST_NAME),
        ((), ("source",), ("source", "files", 0), ("files", 0)),
    ),
    "diff-file": (fmt.read_diff_file, lambda: diff("context.json"), ((), ("cases", 0), ("mutations", 0))),
    "diff-manifest": (fmt.read_diff_manifest, lambda: diff(fmt.MANIFEST_NAME), ((), ("files", 0))),
}

OBJECTS = [(kind, path) for kind, (_, _, paths) in KINDS.items() for path in paths]


def _fields() -> list[tuple[str, JsonPath, str]]:
    """Every (kind, object path, field) of the documents."""
    rows = []
    for kind, path in OBJECTS:
        _, factory, _ = KINDS[kind]
        rows += [(kind, path, name) for name in get(factory(), path)]
    return rows


FIELDS = _fields()


def test_reader_committed_trees_are_valid() -> None:
    """Positive control: both committed trees and every document in them load."""
    acvp_documents = fmt.check_acvp_tree(acvp_files())
    diff_documents = fmt.check_diff_tree(diff_files())
    assert len(acvp_documents) == 10 and len(diff_documents) == 10
    for kind, (reader, factory, _) in KINDS.items():
        reader(canonical(factory()))


@pytest.mark.parametrize(("kind", "path"), OBJECTS)
@pytest.mark.parametrize("which", ["first", "last"])
def test_reader_duplicate_key_in_every_object(kind: str, path: JsonPath, which: str) -> None:
    """A repeated key is rejected with the pointer of the repetition."""
    reader, factory, _ = KINDS[kind]
    document = factory()
    keys = list(get(document, path))
    key = keys[0] if which == "first" else keys[-1]
    reject(lambda: reader(with_duplicate(document, path, key)), "DUPLICATE_KEY", fmt.pointer((*path, key)))


@pytest.mark.parametrize(("kind", "path"), OBJECTS)
def test_reader_extra_field_in_every_object(kind: str, path: JsonPath) -> None:
    """Every object is closed; the pointer escapes `~` and `/`."""
    reader, factory, _ = KINDS[kind]
    changed = add_field(factory(), path, "x~y/z", "0x")
    reject(lambda: reader(canonical(changed)), "EXTRA_FIELD", fmt.pointer(path) + "/x~0y~1z")


@pytest.mark.parametrize(("kind", "path", "name"), FIELDS)
def test_reader_missing_field_every_field(kind: str, path: JsonPath, name: str) -> None:
    """Removing any field is rejected with its pointer."""
    reader, factory, _ = KINDS[kind]
    changed = remove(factory(), (*path, name))
    reject(lambda: reader(canonical(changed)), "MISSING_FIELD", fmt.pointer((*path, name)))


def _wrong_values(value: Any) -> list[Any]:
    """JSON values of another type than `value`."""
    if isinstance(value, bool):
        return ["true", 1, None, [], {}]
    if isinstance(value, list):
        return ["x", 1, None, {}]
    if isinstance(value, dict):
        return ["x", 1, None, []]
    return [1, 1.5, True, None, [], {}]


@pytest.mark.parametrize(("kind", "path", "name"), FIELDS)
def test_reader_wrong_type_every_field(kind: str, path: JsonPath, name: str) -> None:
    """Numbers are never accepted; every other JSON type is checked against the schema."""
    reader, factory, _ = KINDS[kind]
    document = factory()
    for value in _wrong_values(get(document, (*path, name))):
        changed = mutate(document, (*path, name), value)
        reject(lambda changed=changed: reader(canonical(changed)), "WRONG_TYPE", fmt.pointer((*path, name)))


@pytest.mark.parametrize(
    ("token", "path"), [("NaN", ("count",)), ("Infinity", ("vectors", 0, "tcId")), ("-Infinity", ("group", "tgId"))]
)
def test_reader_non_finite_constant(token: str, path: JsonPath) -> None:
    """NaN and the infinities are rejected where they occur."""
    raw = with_token(acvp(SIGVER), path, token)
    reject(lambda: fmt.read_acvp_file(raw), "NON_FINITE", fmt.pointer(path))


def test_reader_bad_hex() -> None:
    """Byte strings: lowercase, even length, `0x` prefix, hex digits only."""
    document = acvp(SIGVER)
    pk = document["vectors"][0]["pk"]
    assert any(char in "abcdef" for char in pk[2:])
    for value in ("0x" + pk[2:].upper(), pk[:-1], pk[2:], "0x" + "g" * 64):
        changed = mutate(document, ("vectors", 0, "pk"), value)
        reject(lambda changed=changed: fmt.read_acvp_file(canonical(changed)), "BAD_HEX", "/vectors/0/pk")


@pytest.mark.parametrize("value", ["0x00fd", "0XFD", "253", "0x", "0x" + "1" * 65])
def test_reader_uint_must_be_canonical(value: str) -> None:
    """Integers: `0x` + lowercase hex without leading zeros, at most 256 bits."""
    changed = mutate(acvp(SIGVER), ("vectors", 0, "tcId"), value)
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "BAD_HEX", "/vectors/0/tcId")


def test_reader_fixed_length_hex_out_of_range() -> None:
    """A 31-byte public key is rejected by the fixed length of the field."""
    changed = mutate(acvp(SIGVER), ("vectors", 0, "pk"), acvp(SIGVER)["vectors"][0]["pk"][:-2])
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "OUT_OF_RANGE", "/vectors/0/pk")


@pytest.mark.parametrize(
    ("kind", "path", "value"),
    [
        ("acvp-sigVer", ("format",), "glaux.slh-acvp/2"),
        ("acvp-sigVer", ("mode",), "sigver"),
        ("acvp-sigVer", ("vectors", 0, "interface"), "Pure"),
        ("acvp-sigVer", ("vectors", 0, "hashAlg"), "SHA2-999"),
        ("acvp-sigVer", ("vectors", 0, "reason"), "modified"),
        ("acvp-sigVer", ("group", "parameterSet"), "SLH-DSA-SHA2-128f"),
        ("acvp-manifest", ("files", 0, "mode"), "keygen"),
        ("diff-file", ("group",), "other"),
        ("diff-file", ("cases", 0, "category"), "positive.unknown"),
        ("diff-file", ("cases", 0, "api"), "external"),
        ("diff-file", ("cases", 0, "signer"), "hedged"),
        ("diff-file", ("mutations", 0, "field"), "x"),
        ("diff-file", ("mutations", 0, "op"), "set"),
        ("diff-file", ("mutations", 0, "segment"), "fors"),
        ("diff-manifest", ("format",), "glaux.slh-diff-manifest/2"),
    ],
)
def test_reader_closed_enumerations(kind: str, path: JsonPath, value: str) -> None:
    """A value outside its enumeration is rejected."""
    reader, factory, _ = KINDS[kind]
    changed = mutate(factory(), path, value)
    reject(lambda: reader(canonical(changed)), "BAD_ENUM", fmt.pointer(path))


def test_reader_non_canonical_bytes() -> None:
    """The bytes must be the canonical dump: CRLF, trailing blanks, a missing final newline or another indent."""
    raw = _acvp_raw(KEYGEN)
    variants = [
        raw.replace(b"\n", b"\r\n"),
        raw[:-1] + b" \n",
        raw[:-1],
        raw + b"\n",
        (json.dumps(load(raw), indent=4) + "\n").encode(),
        (json.dumps(load(raw), indent=2, ensure_ascii=True, separators=(",", ":")) + "\n").encode(),
    ]
    for variant in variants:
        reject(lambda variant=variant: fmt.read_acvp_file(variant), "NON_CANONICAL", "")


def test_reader_fields_out_of_schema_order() -> None:
    """Reordered keys are rejected at the object that holds them."""
    document = acvp(KEYGEN)
    vector = document["vectors"][0]
    document["vectors"][0] = {name: vector[name] for name in [*list(vector)[1:], "id"]}
    reject(lambda: fmt.read_acvp_file(canonical(document)), "NON_CANONICAL", "/vectors/0")


def test_reader_invalid_json() -> None:
    """Truncations, trailing documents, a byte-order mark and invalid UTF-8 are invalid JSON."""
    raw = _acvp_raw(KEYGEN)
    variants = [raw[:stop] for stop in (0, 1, len(raw) // 2, len(raw) - 3)]
    variants += [raw + b"{}", raw + b"0", b"\xef\xbb\xbf" + raw, b"\xff" + raw]
    for variant in variants:
        reject(lambda variant=variant: fmt.read_acvp_file(variant), "INVALID_JSON", "")


@pytest.mark.parametrize(
    "reader",
    [
        fmt.read_acvp_file,
        fmt.read_acvp_manifest,
        fmt.read_diff_file,
        fmt.read_diff_manifest,
    ],
)
@pytest.mark.parametrize("depth", [1200, 10000])
def test_reader_excessive_nesting_has_a_controlled_error(reader: Reader, depth: int) -> None:
    raw = b"[" * depth + b"0" + b"]" * depth
    assert len(raw) < fmt.MAX_FILE_BYTES
    reject(lambda: reader(raw), "INVALID_JSON", "")


def test_reader_file_size_cap() -> None:
    """A document above 2,000,000 bytes is rejected before it is decoded."""
    reject(lambda: fmt.read_acvp_file(b" " * (fmt.MAX_FILE_BYTES + 1)), "TOO_LARGE", "")
    reject(lambda: fmt.read_diff_file(b" " * (fmt.MAX_FILE_BYTES + 1)), "TOO_LARGE", "")


@pytest.mark.parametrize("delta", [1, -1])
def test_reader_count_mismatch(delta: int) -> None:
    """Declared counts must equal the content (ACVP count, differential case and mutation counts)."""
    document = acvp(SIGVER)
    changed = mutate(document, ("count",), fmt.ux(len(document["vectors"]) + delta))
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "COUNT_MISMATCH", "/count")
    document = diff("context.json")
    for field, items in (("caseCount", "cases"), ("mutationCount", "mutations")):
        changed = mutate(document, (field,), fmt.ux(len(document[items]) + delta))
        reject(lambda changed=changed: fmt.read_diff_file(canonical(changed)), "COUNT_MISMATCH", "/" + field)


def test_reader_zero_cases_is_a_failure() -> None:
    """A file without cases never passes, even when its count says zero."""
    document = mutate(mutate(acvp(SIGVER), ("vectors",), []), ("count",), "0x0")
    reject(lambda: fmt.read_acvp_file(canonical(document)), "NO_CASES", "/vectors")
    empty = diff("pk.json")
    empty |= {"caseCount": "0x0", "mutationCount": "0x0", "cases": [], "mutations": []}
    reject(lambda: fmt.read_diff_file(canonical(empty)), "NO_CASES", "/cases")


@pytest.mark.parametrize("kind", ["acvp-manifest", "diff-manifest"])
def test_reader_empty_manifest_and_tree_are_rejected(kind: str) -> None:
    reader, factory, _ = KINDS[kind]
    document = factory()
    reader(canonical(document))
    document["files"] = []
    raw = canonical(document)

    reject(lambda: reader(raw), "NO_CASES", "/files")

    files = {fmt.MANIFEST_NAME: raw}
    if kind == "acvp-manifest":
        files[fmt.README_NAME] = b""
        check_tree = fmt.check_acvp_tree
    else:
        check_tree = fmt.check_diff_tree
    reject(lambda: check_tree(files), "NO_CASES", "/files")


def test_reader_acvp_duplicate_and_unordered_cases() -> None:
    """tcIds are unique and increasing."""
    document = acvp(SIGVER)
    duplicated = mutate(document, ("vectors", 1), document["vectors"][0])
    reject(lambda: fmt.read_acvp_file(canonical(duplicated)), "DUPLICATE_ID", "/vectors/1/tcId")
    swapped = mutate(mutate(document, ("vectors", 0), document["vectors"][1]), ("vectors", 1), document["vectors"][0])
    reject(lambda: fmt.read_acvp_file(canonical(swapped)), "ORDER", "/vectors/1/tcId")


def _flip_hex(value: str) -> str:
    """The same hex string with the low bit of its last byte flipped."""
    raw = bytearray(fmt.unhex(value))
    raw[-1] ^= 1
    return fmt.hx(bytes(raw))


def _flip_first_hex(value: str) -> str:
    """The same hex string with the low bit of its first byte flipped."""
    raw = bytearray(fmt.unhex(value))
    raw[0] ^= 1
    return fmt.hx(bytes(raw))


def _valid_index(document: Any) -> int:
    """Index of a case that verifies (testPassed) in a sigVer document."""
    return next(index for index, item in enumerate(document["vectors"]) if item["testPassed"])


@pytest.mark.parametrize(
    ("name", "field", "pointer"),
    [
        (SIGVER, "mPrime", "mPrime"),
        (SIGVER, "id", "id"),
        (SIGVER, "interface", "interface"),
        (SIGVER, "hashAlg", "hashAlg"),
        (SIGVER, "expectedPure", "expectedPure"),
        (SIGVER, "expectedInternal", "expectedInternal"),
        (SIGVER, "reason", "reason"),
        (SIGVER, "prefixVerdict", "prefixVerdict"),
        ("sigver-tg31.json", "context", "context"),
        (SIGGEN, "additionalRandomness", "additionalRandomness"),
        (SIGGEN, "pk", "pk"),
        (SIGGEN, "expectedInternal", "expectedInternal"),
        (KEYGEN, "sk", "sk"),
        (KEYGEN, "pk", "pk"),
    ],
)
def test_reader_acvp_derived_fields_are_recomputed(name: str, field: str, pointer: str) -> None:
    """Every derived field is recomputed from the case's own source fields."""
    document = acvp(name)
    index = _valid_index(document) if document["mode"] == "sigVer" else 0
    item = document["vectors"][index]
    replacements: dict[str, Any] = {
        "mPrime": _flip_hex(item.get("mPrime", "0x00")),
        "id": "sigver-tg19-tc999",
        "interface": "internal",
        "hashAlg": "SHA2-256",
        "expectedPure": not item.get("expectedPure", False),
        "expectedInternal": not item.get("expectedInternal", False),
        "reason": "modified message",
        "prefixVerdict": True,
        "context": "0x00",
        "additionalRandomness": "0x" + "00" * 16,
        "pk": _flip_hex(item["pk"]),
        # The first byte of sk lies in SK.seed: the sk rule fires (a change in its tail is reported at pk).
        "sk": _flip_first_hex(item.get("sk", "0x00")),
    }
    changed = mutate(document, ("vectors", index, field), replacements[field])
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "INCONSISTENT", f"/vectors/{index}/{pointer}")


def test_reader_acvp_group_interface_combination() -> None:
    """External with preHash `none` is not a FIPS 205 interface."""
    changed = mutate(acvp(SIGVER), ("group", "preHash"), "none")
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "INCONSISTENT", "/group/preHash")


def test_reader_acvp_context_above_255_bytes() -> None:
    """An ACVP context holds at most 255 bytes."""
    document = acvp(SIGVER)
    changed = mutate(document, ("vectors", 0, "context"), "0x" + "00" * 256)
    reject(lambda: fmt.read_acvp_file(canonical(changed)), "OUT_OF_RANGE", "/vectors/0/context")


# ---------------------------------------------------------------------------
# Differential documents.
# ---------------------------------------------------------------------------


def _case_index(document: Any, case_id: str) -> int:
    return next(index for index, item in enumerate(document["cases"]) if item["id"] == case_id)


def _mutation_index(document: Any, mutation_id: str) -> int:
    return next(index for index, item in enumerate(document["mutations"]) if item["id"] == mutation_id)


def test_reader_diff_references() -> None:
    """Parents and anchors name positive cases of the same file; every negative case has an anchor."""
    document = diff("context.json")
    negative = _case_index(document, "ctx/signed-ctx1/verified-empty")
    for value in ("nope", "ctx/signed-ctx32/verified-empty"):
        changed = mutate(document, ("mutations", 0, "parent"), value)
        reject(lambda changed=changed: fmt.read_diff_file(canonical(changed)), "BAD_REF", "/mutations/0/parent")
    for value in ("", "nope", "ctx/signed-ctx32/verified-empty"):
        changed = mutate(document, ("cases", negative, "anchor"), value)
        pointer = f"/cases/{negative}/anchor"
        reject(lambda changed=changed: fmt.read_diff_file(canonical(changed)), "BAD_REF", pointer)


def test_reader_diff_negative_reuses_its_anchor_signature() -> None:
    """A wrong-domain negative carries the very signature of its anchor."""
    document = diff("context.json")
    index = _case_index(document, "ctx/signed-ctx1/verified-empty")
    changed = mutate(document, ("cases", index, "sig"), _flip_hex(document["cases"][index]["sig"]))
    reject(lambda: fmt.read_diff_file(canonical(changed)), "INCONSISTENT", f"/cases/{index}/anchor")


@pytest.mark.parametrize(
    ("name", "case_id", "field", "value", "code", "suffix"),
    [
        ("pk.json", "pk/parent", "anchor", "pk/parent", "INCONSISTENT", "anchor"),
        ("pk.json", "pk/parent", "expected", False, "INCONSISTENT", "expected"),
        ("pk.json", "pk/parent", "api", "internal", "INCONSISTENT", "api"),
        ("pk.json", "pk/parent", "signer", "prehash", "INCONSISTENT", "signer"),
        ("pk.json", "pk/parent", "hashAlg", "SHA2-256", "INCONSISTENT", "hashAlg"),
        ("pk.json", "pk/parent", "optRand", "0x" + "00" * 16, "INCONSISTENT", "optRand"),
        ("pk.json", "pk/parent", "ctx", "0x00", "BAD_POSITIVE_SHAPE", ""),
        ("internal.json", "int/raw", "ctx", "0x00", "INCONSISTENT", "ctx"),
        ("internal.json", "int/raw", "signedCtx", "0x00", "INCONSISTENT", "signedCtx"),
    ],
)
def test_reader_diff_case_rules(name: str, case_id: str, field: str, value: Any, code: str, suffix: str) -> None:
    """Category, interface, signer, hash name, opt_rand and context rules of a case."""
    document = diff(name)
    index = _case_index(document, case_id)
    changed = mutate(document, ("cases", index, field), value)
    pointer = f"/cases/{index}" + (f"/{suffix}" if suffix else "")
    reject(lambda: fmt.read_diff_file(canonical(changed)), code, pointer)


def test_reader_diff_positive_shape() -> None:
    """A positive has a 32-byte pk and a 7856-byte signature; the account shape has an empty context and |d| = 32."""
    document = diff("pk.json")
    case = document["cases"][0]
    for field, value in (("pk", case["pk"][:-2]), ("sig", case["sig"][:-2]), ("m", case["m"][:-2])):
        changed = mutate(document, ("cases", 0, field), value)
        reject(lambda changed=changed: fmt.read_diff_file(canonical(changed)), "BAD_POSITIVE_SHAPE", "/cases/0")


def test_reader_diff_internal_positive_verifies_on_its_signed_m_prime() -> None:
    """An internal positive's M' is the encoding its signer used."""
    document = diff("internal.json")
    index = _case_index(document, "int/pure-as-mprime")
    changed = mutate(document, ("cases", index, "m"), _flip_hex(document["cases"][index]["m"]))
    reject(lambda: fmt.read_diff_file(canonical(changed)), "INCONSISTENT", f"/cases/{index}/m")


@pytest.mark.parametrize(
    ("mutation_id", "field", "value", "code", "suffix"),
    [
        ("pk/seed-flip/b00", "value", "0x00", "INCONSISTENT", "value"),
        ("pk/seed-flip/b00", "op", "replace", "INCONSISTENT", "op"),
        ("pk/seed-flip/b00", "expected", True, "INCONSISTENT", "expected"),
        ("pk/seed-flip/b00", "segment", "pkRoot", "INCONSISTENT", "segment"),
        ("pk/seed-flip/b00", "offset", "0x14", "INCONSISTENT", "offset"),
        ("pk/seed-flip/b00", "offset", "0x20", "OUT_OF_RANGE", "offset"),
        ("pk/seed-flip/b00", "bit", "0x8", "OUT_OF_RANGE", "bit"),
        ("pk/seed-flip/b00", "segA", "0x1", "INCONSISTENT", "segA"),
        ("pk/other-key", "offset", "0x1", "INCONSISTENT", ""),
        ("pk/other-key", "segment", "pkSeed", "INCONSISTENT", "segment"),
    ],
)
def test_reader_diff_mutation_rules(mutation_id: str, field: str, value: Any, code: str, suffix: str) -> None:
    """Field, operation, segment, offset and bit rules of a mutation."""
    document = diff("pk.json")
    index = _mutation_index(document, mutation_id)
    changed = mutate(document, ("mutations", index, field), value)
    pointer = f"/mutations/{index}" + (f"/{suffix}" if suffix else "")
    reject(lambda: fmt.read_diff_file(canonical(changed)), code, pointer)


def test_reader_diff_replacement_must_change_the_field() -> None:
    """A replacement equal to the parent's field is not a mutation."""
    document = diff("pk.json")
    index = _mutation_index(document, "pk/other-key")
    changed = mutate(document, ("mutations", index, "value"), document["cases"][0]["pk"])
    reject(lambda: fmt.read_diff_file(canonical(changed)), "INCONSISTENT", f"/mutations/{index}/value")


def test_reader_diff_signature_flip_outside_its_segment() -> None:
    """A signature flip lies inside the declared node, and the node index inside the parameter set."""
    document = diff("sig-fors.json")
    index = _mutation_index(document, "sig/fors-auth/t03/j07/first")
    moved = mutate(document, ("mutations", index, "offset"), fmt.ux(fmt.fors_auth_offset(3, 8)))
    reject(lambda: fmt.read_diff_file(canonical(moved)), "INCONSISTENT", f"/mutations/{index}/offset")
    beyond = mutate(document, ("mutations", index, "segA"), fmt.ux(fmt.K))
    reject(lambda: fmt.read_diff_file(canonical(beyond)), "OUT_OF_RANGE", f"/mutations/{index}/segA")


def test_reader_diff_duplicate_ids() -> None:
    """Ids are unique among the cases and the mutations of a file."""
    document = diff("context.json")
    duplicated = mutate(document, ("cases", 1, "id"), document["cases"][0]["id"])
    reject(lambda: fmt.read_diff_file(canonical(duplicated)), "DUPLICATE_ID", "/cases/1/id")
    clash = mutate(document, ("mutations", 0, "id"), document["cases"][0]["id"])
    reject(lambda: fmt.read_diff_file(canonical(clash)), "DUPLICATE_ID", "/mutations/0/id")


# ---------------------------------------------------------------------------
# Trees and manifests.
# ---------------------------------------------------------------------------


def _resealed(files: dict[str, bytes], name: str, document: Any) -> dict[str, bytes]:
    """`files` with `name` replaced by `document` and its manifest hash updated."""
    changed = dict(files)
    raw = canonical(document)
    changed[name] = raw
    manifest = load(files[fmt.MANIFEST_NAME])
    for row in manifest["files"]:
        if row["path"] == name:
            row["sha256"] = fmt.hx(hashlib.sha256(raw).digest())
    changed[fmt.MANIFEST_NAME] = canonical(manifest)
    return changed


def _with_manifest(files: dict[str, bytes], manifest: Any) -> dict[str, bytes]:
    return dict(files) | {fmt.MANIFEST_NAME: canonical(manifest)}


def test_tree_acvp_closed_set() -> None:
    """The ACVP directory holds the listed files, the manifest and the README, nothing else."""
    files = acvp_files()
    reject(lambda: fmt.check_acvp_tree(files | {"extra.json": b"{}\n"}), "UNLISTED_FILE")
    for name in (SIGVER, fmt.README_NAME, fmt.MANIFEST_NAME):
        reduced = {key: value for key, value in files.items() if key != name}
        reject(lambda reduced=reduced: fmt.check_acvp_tree(reduced), "MISSING_FILE")


def test_tree_diff_closed_set() -> None:
    """The differential directory holds the listed files and the manifest, nothing else."""
    files = diff_files()
    reject(lambda: fmt.check_diff_tree(files | {"README.md": b"x\n"}), "UNLISTED_FILE")
    reduced = {key: value for key, value in files.items() if key != "pk.json"}
    reject(lambda: fmt.check_diff_tree(reduced), "MISSING_FILE")


def test_tree_file_hash_mismatch() -> None:
    """A listed file whose bytes differ from the manifest hash is rejected before it is read."""
    files = acvp_files()
    manifest = load(files[fmt.MANIFEST_NAME])
    index = next(i for i, row in enumerate(manifest["files"]) if row["path"] == SIGVER)
    raw = bytearray(files[SIGVER])
    raw[len(raw) // 2] ^= 1
    reject(lambda: fmt.check_acvp_tree(files | {SIGVER: bytes(raw)}), "HASH_MISMATCH", f"/files/{index}/sha256")


def test_tree_manifest_entry_must_match_its_file() -> None:
    """Mode, group and count of an entry equal those of the file."""
    files = acvp_files()
    manifest = load(files[fmt.MANIFEST_NAME])
    for field, value, code in (("count", "0x1", "COUNT_MISMATCH"), ("mode", "sigGen", "INCONSISTENT")):
        changed = mutate(manifest, ("files", 0, field), value)
        reject(lambda changed=changed: fmt.check_acvp_tree(_with_manifest(files, changed)), code)


def test_tree_manifest_paths() -> None:
    """Paths are plain file names, unique and sorted."""
    files = acvp_files()
    manifest = load(files[fmt.MANIFEST_NAME])
    rows = manifest["files"]
    duplicated = mutate(manifest, ("files",), [*rows, rows[-1]])
    reject(lambda: fmt.read_acvp_manifest(canonical(duplicated)), "DUPLICATE_PATH", f"/files/{len(rows)}/path")
    swapped = mutate(manifest, ("files",), [rows[1], rows[0], *rows[2:]])
    reject(lambda: fmt.read_acvp_manifest(canonical(swapped)), "ORDER", "/files/1/path")
    for bad in ("../x.json", "/x.json", "a\\b.json", "sub/x.json", "X.json"):
        changed = mutate(manifest, ("files", 0, "path"), bad)
        reject(lambda changed=changed: fmt.read_acvp_manifest(canonical(changed)), "BAD_PATH", "/files/0/path")


def test_tree_diff_seed_group_and_cross_file_ids() -> None:
    """Every file records the manifest seed and its own group; ids are unique across files."""
    files = diff_files()
    manifest = load(files[fmt.MANIFEST_NAME])
    index = next(i for i, row in enumerate(manifest["files"]) if row["path"] == "message.json")
    document = diff("message.json")
    reseeded = _resealed(files, "message.json", mutate(document, ("seed",), "0x" + "11" * 32))
    reject(lambda: fmt.check_diff_tree(reseeded), "INCONSISTENT", f"/files/{index}/seed")
    stolen = _resealed(files, "message.json", mutate(document, ("mutations", 0, "id"), "pk/other-key"))
    reject(lambda: fmt.check_diff_tree(stolen), "DUPLICATE_ID")
    regrouped = mutate(manifest, ("files", index, "group"), "pk")
    reject(lambda: fmt.check_diff_tree(_with_manifest(files, regrouped)), "INCONSISTENT", f"/files/{index}/group")
