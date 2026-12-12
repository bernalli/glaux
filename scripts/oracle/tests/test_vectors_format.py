"""Closed-schema reader negatives, manifest integrity and deterministic generation.

Every negative starts with an independently valid document and changes one field.
Reader return types are deliberately not assumed: validation succeeds or raises the
normative exception with an exact reason and RFC 6901 pointer.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import encoding, vectors
from scripts.oracle.glaux_oracle.errors import VectorFormatError
from scripts.oracle.tests import birth_support, birth_vectors
from scripts.oracle.tests.support import (
    ACCOUNT,
    SELECTOR_STRINGS,
    TYPE_STRINGS,
    ZERO,
    assert_reject,
    calls,
    curve_sig,
    hash_opening,
    opening,
    operation,
    pq_opening,
    pq_operation,
    selector,
    uint,
    update,
)

ROOT = Path(__file__).resolve().parents[3]
VECTOR_ROOT = ROOT / "test" / "vectors"


def hexbytes(value: bytes) -> str:
    """Encode byte strings independently, retaining every leading zero byte."""
    return "0x" + value.hex()


def json_opening() -> dict[str, Any]:
    """Construct the schema object from independent opening calculations."""
    _, value = opening()
    return {
        "n": hex(value["n"]),
        "i0": hex(value["i0"]),
        "i1": hex(value["i1"]),
        "kind0": hex(value["kind0"]),
        "key0": hexbytes(value["key0"]),
        "kind1": hex(value["kind1"]),
        "key1": hexbytes(value["key1"]),
        "slotHashes": [hexbytes(x) for x in value["slot_hashes"]],
        "x": hexbytes(value["x"]),
        "c": hexbytes(value["c"]),
    }


def json_signature(kind: int = 1) -> dict[str, Any]:
    """Represent a structurally valid signature without using an oracle serializer."""
    return {
        "kind": hex(kind),
        "word0": hexbytes(uint(1)),
        "word1": hexbytes(uint(2)),
        "authenticatorData": hexbytes(bytes(37)) if kind == 2 else "0x",
        "clientDataFields": hexbytes(b'"origin":"https://example.invalid"') if kind == 2 else "0x",
    }


#: The codec op ids added with the birth grammar, whose independent representatives live in birth_vectors.
BIRTH_CODEC_OPS = tuple(op for op in birth_vectors.NEW_OPS if op.startswith("codec."))


def codec_pre(op: str, argument: Any = None) -> dict[str, Any]:
    """Lay out `pre` as the reader declares it, from its single parameter table.

    The signature split has no field; every element op has `offset`, followed by the
    parser parameter that `vectors.CODEC_PARAMETERS` names for it, if any.
    """
    if op == vectors.USER_OP_SPLIT:
        return {}
    parameter = vectors.CODEC_PARAMETERS.get(op)
    return {"offset": "0x0"} if parameter is None else {"offset": "0x0", parameter: argument}


def document(op: str = "codec.validUntil") -> dict[str, Any]:
    """Produce independent representative documents spanning every nested codec object.

    The op ids added with the birth grammar reuse the independent representatives of
    `birth_vectors` (calldata, parser argument and result); `pre` always comes from `codec_pre`.
    """
    if op in BIRTH_CODEC_OPS:
        result = birth_vectors.document(op)
        row = result["vectors"][0]
        parameter = vectors.CODEC_PARAMETERS.get(op)
        row["pre"] = codec_pre(op, None if parameter is None else row["pre"][parameter])
        return result
    raw, argument, value = uint(1, 5), None, {"validUntil": "0x1"}
    if op == "codec.hdr":
        raw, value = b"\x04", {"i0": "0x0", "i1": "0x1", "n": "0x3"}
    elif op == "codec.curveOpening":
        raw, value = opening()[0], json_opening()
    elif op == "codec.curveSig":
        raw, argument, value = curve_sig(1), "0x1", json_signature()
    elif op == "codec.calls":
        raw = calls(((ACCOUNT, 1, b"data"),))
        call_hash = keccak(
            encode(
                ["bytes32", "address", "uint256", "uint32", "bytes32"],
                [keccak(text=TYPE_STRINGS["CALL"]), ACCOUNT, 1, 1_000_000, keccak(b"data")],
            )
        )
        value = {
            "calls": [{"to": hexbytes(ACCOUNT), "value": "0x1", "minCallGas": "0xf4240", "data": hexbytes(b"data")}],
            "callsHash": hexbytes(keccak(call_hash)),
        }
    elif op == "codec.updateBlock":
        raw = update(1)
        value = {
            "opening": json_opening(),
            "sig0": json_signature(),
            "sig1": json_signature(3),
            "op": "0x1",
            "index": "0x3",
            "pqRoot": hexbytes(ZERO),
            "oldSalt": hexbytes(ZERO),
            "newSalt": hexbytes(ZERO),
            "newKind": "0x1",
            "newKey": hexbytes(bytes([8]) * 64),
            "possessionSig": json_signature(),
            "newKeyIds": [],
            "oldPqOpening": None,
            "reserveProofs": [],
        }
    elif op == "codec.hashOpening":
        raw, fields = hash_opening()
        value = {
            "n": "0x3",
            "slotHashes": [hexbytes(x) for x in fields["slot_hashes"]],
            "pqEpoch": "0x0",
            "keyIds": [hexbytes(ZERO)] * 4,
            "salt": hexbytes(fields["salt"]),
            "pqRoot": hexbytes(fields["pq_root"]),
            "x": hexbytes(fields["x"]),
            "c": hexbytes(fields["c"]),
        }
    elif op == "codec.pqOpening":
        raw, fields = pq_opening()
        value = {
            "pqEpoch": hex(fields["pq_epoch"]),
            "keyIds": [hexbytes(x) for x in fields["key_ids"]],
            "pqRoot": hexbytes(fields["pq_root"]),
        }
    elif op in ("codec.pqSig", "codec.pqPair"):
        raw = b"\0" + ZERO + bytes(7856)
        pq_sig = {"index": "0x0", "pk": hexbytes(ZERO), "sigKeccak": hexbytes(keccak(bytes(7856)))}
        value = pq_sig
        if op == "codec.pqPair":
            raw *= 2
            value = {"a": pq_sig, "b": copy.deepcopy(pq_sig)}
    result = {
        "format": "glaux.vectors/1",
        "op": op,
        "seed": "0xc20261105",
        "vectors": [
            {
                "id": "base/one",
                "op": op,
                "calldata": hexbytes(raw),
                "pre": codec_pre(op, argument),
                "ctx": {},
                "expected": {"status": "ok", "error": None, "end": hex(len(raw)), "value": value},
            }
        ],
    }
    if op == "codec.operation":
        row = result["vectors"][0]
        row["calldata"] = hexbytes(operation("SPEND"))
        row["pre"] = {"form": "calldata", "modePq": False}
        row["expected"] = {"status": "ok", "error": None, "selector": "SEL_SPEND"}
    return result


CODECS = (
    "validUntil",
    "hdr",
    "curveOpening",
    "curveSig",
    "calls",
    "updateBlock",
    "hashOpening",
    "pqOpening",
    "pqSig",
    "pqPair",
    "operation",
)


def pointer(parts: tuple[str | int, ...]) -> str:
    """Encode RFC 6901 path segments, including slash and tilde escaping."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def get(obj: Any, path: tuple[str | int, ...]) -> Any:
    """Resolve a test-owned document path."""
    for key in path:
        obj = obj[key]
    return obj


def nodes(obj: Any, path: tuple[str | int, ...] = ()) -> list[tuple[tuple[str | int, ...], Any]]:
    """Enumerate every nested schema location in stable order."""
    found = [(path, obj)]
    if isinstance(obj, dict):
        for key, value in obj.items():
            found.extend(nodes(value, (*path, key)))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found.extend(nodes(value, (*path, index)))
    return found


def reader_reject(raw: str, reason: str, location: str) -> None:
    """Assert exact format-failure classification and offending location."""
    with pytest.raises(VectorFormatError) as caught:
        vectors.load_document(raw)
    assert caught.value.reason == reason
    assert caught.value.pointer == location


def mutate(doc: dict[str, Any], path: tuple[str | int, ...], value: Any) -> str:
    """Change exactly one existing field in an independent copy."""
    changed = copy.deepcopy(doc)
    get(changed, path[:-1])[path[-1]] = value
    return json.dumps(changed)


def duplicate_json(obj: Any, target: tuple[str | int, ...], field: str, path: tuple[str | int, ...] = ()) -> str:
    """Serialize one duplicate object key without collapsing it through a dict."""
    if isinstance(obj, dict):
        pairs = [(key, value) for key, value in obj.items()]
        if path == target:
            pairs.append((field, obj[field]))
        return (
            "{"
            + ",".join(
                json.dumps(key) + ":" + duplicate_json(value, target, field, (*path, key)) for key, value in pairs
            )
            + "}"
        )
    if isinstance(obj, list):
        return (
            "["
            + ",".join(duplicate_json(value, target, field, (*path, index)) for index, value in enumerate(obj))
            + "]"
        )
    return json.dumps(obj)


@pytest.mark.parametrize("codec", CODECS)
def test_reader_independent_valid_document_and_field_order(codec: str) -> None:
    """Every codec fixture is admitted before it is used to derive negatives."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    vectors.load_document(json.dumps(doc, sort_keys=True))


@pytest.mark.parametrize("codec", CODECS)
def test_reader_missing_field_every_object_reason_pointer(codec: str) -> None:
    """Every required field at every level is individually removed."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            for key in value:
                changed = copy.deepcopy(doc)
                del get(changed, path)[key]
                reader_reject(json.dumps(changed), "MISSING_FIELD", pointer((*path, key)))


@pytest.mark.parametrize("codec", CODECS)
def test_reader_extra_field_every_object_reason_pointer(codec: str) -> None:
    """All objects, including empty contexts, are closed and pointers escape correctly."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            changed = copy.deepcopy(doc)
            get(changed, path)["extra~/field"] = "unexpected"
            reader_reject(json.dumps(changed), "EXTRA_FIELD", pointer((*path, "extra~/field")))


@pytest.mark.parametrize("codec", CODECS)
def test_reader_duplicate_key_every_nesting_reason_pointer(codec: str) -> None:
    """Duplicates are detected before object construction loses their locations."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            for key in value:
                reader_reject(duplicate_json(doc, path, key), "DUPLICATE_KEY", pointer((*path, key)))


@pytest.mark.parametrize("codec", CODECS)
def test_reader_wrong_type_every_location_reason_pointer(codec: str) -> None:
    """A boolean is not an integer string, and strings cannot replace containers."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if not path or value is None:
            continue
        wrong = "wrong" if isinstance(value, (dict, list, bool)) else True
        reader_reject(mutate(doc, path, wrong), "WRONG_TYPE", pointer(path))


@pytest.mark.parametrize("codec", CODECS)
def test_reader_json_numbers_every_location_reason_pointer(codec: str) -> None:
    """JSON numbers are forbidden even where a numeric schema value is expected."""
    doc = document("codec." + codec)
    for path, _ in nodes(doc):
        if path:
            reader_reject(mutate(doc, path, 1), "WRONG_TYPE", pointer(path))


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize(
    "path", [("seed",), ("vectors", 0, "pre", "offset"), ("vectors", 0, "expected", "value", "validUntil")]
)
def test_reader_non_finite_reason_pointer(token: str, path: tuple[str | int, ...]) -> None:
    """Non-finite JSON tokens are distinguished from ordinary wrong numeric types."""
    raw = mutate(document(), path, "TOKEN_MARKER")
    reader_reject(raw.replace('"TOKEN_MARKER"', token), "NON_FINITE", pointer(path))


@pytest.mark.parametrize("bad", ["0X01", "0xAB", "0xg1", "01", "0x1"])
def test_reader_noncanonical_bytes_bad_hex(bad: str) -> None:
    """Byte strings require lowercase prefix/digits and an even number of digits."""
    reader_reject(mutate(document(), ("vectors", 0, "calldata"), bad), "BAD_HEX", "/vectors/0/calldata")


@pytest.mark.parametrize("bad", ["0x00", "0x01", "0X1", "0xA", "0x", "1", "0x-1"])
def test_reader_noncanonical_uint_bad_hex(bad: str) -> None:
    """Integer hex is minimal and zero is spelled only 0x0."""
    reader_reject(mutate(document(), ("seed",), bad), "BAD_HEX", "/seed")


@pytest.mark.parametrize(
    "codec,path,width",
    [
        ("validUntil", ("seed",), 64),
        ("validUntil", ("vectors", 0, "pre", "offset"), 32),
        ("validUntil", ("vectors", 0, "expected", "end"), 32),
        ("validUntil", ("vectors", 0, "expected", "value", "validUntil"), 40),
        ("hdr", ("vectors", 0, "expected", "value", "n"), 8),
        ("calls", ("vectors", 0, "expected", "value", "calls", 0, "value"), 256),
        ("hashOpening", ("vectors", 0, "expected", "value", "pqEpoch"), 32),
    ],
)
def test_reader_integer_width_out_of_range(codec: str, path: tuple[str | int, ...], width: int) -> None:
    """A minimally encoded integer exactly above its width is OUT_OF_RANGE."""
    reader_reject(mutate(document("codec." + codec), path, hex(1 << width)), "OUT_OF_RANGE", pointer(path))


@pytest.mark.parametrize(
    "codec,path,length",
    [
        ("calls", ("vectors", 0, "expected", "value", "calls", 0, "to"), 20),
        ("curveSig", ("vectors", 0, "expected", "value", "word0"), 32),
        ("hashOpening", ("vectors", 0, "expected", "value", "keyIds", 0), 32),
    ],
)
@pytest.mark.parametrize("delta", [-1, 1])
def test_reader_fixed_byte_width_bad_hex(codec: str, path: tuple[str | int, ...], length: int, delta: int) -> None:
    """Fixed-size byte values reject otherwise canonical strings of wrong length."""
    reader_reject(mutate(document("codec." + codec), path, hexbytes(bytes(length + delta))), "BAD_HEX", pointer(path))


@pytest.mark.parametrize(
    "path,value", [(("format",), "wrong"), (("op",), "unknown.op"), (("vectors", 0, "op"), "codec.hdr")]
)
def test_reader_wrong_format_unknown_op_other_file_bad_format(path: tuple[str | int, ...], value: str) -> None:
    """A vector cannot claim a known operation different from its file's operation."""
    reader_reject(mutate(document(), path, value), "BAD_FORMAT", pointer(path))


@pytest.mark.parametrize(
    "path,value", [(("vectors", 0, "expected", "status"), "maybe"), (("vectors", 0, "expected", "error"), "BadAuth")]
)
def test_reader_enum_outside_set_out_of_range(path: tuple[str | int, ...], value: str) -> None:
    """Status/error enumeration values are closed."""
    reader_reject(mutate(document(), path, value), "OUT_OF_RANGE", pointer(path))


@pytest.mark.parametrize("field", ["pqRoot", "x", "c"])
def test_reader_derived_hash_opening_inconsistent(field: str) -> None:
    """Each derived field is checked against independent source bytes."""
    path = ("vectors", 0, "expected", "value", field)
    reader_reject(
        mutate(document("codec.hashOpening"), path, hexbytes(bytes([255]) * 32)), "INCONSISTENT", pointer(path)
    )


def test_reader_derived_end_inconsistent() -> None:
    """The declared parser end must agree with the bytes and input offset."""
    reader_reject(
        mutate(document(), ("vectors", 0, "expected", "end"), "0x4"), "INCONSISTENT", "/vectors/0/expected/end"
    )


@pytest.mark.parametrize("suffix", ["{}", "0", "[]"])
def test_reader_trailing_document_invalid_json(suffix: str) -> None:
    """Trailing complete JSON values are still invalid trailing data."""
    reader_reject(json.dumps(document()) + suffix, "INVALID_JSON", "")


def test_reader_truncation_offsets_invalid_json() -> None:
    """Truncate before/inside values and closing delimiters without another defect."""
    raw = json.dumps(document("codec.updateBlock"))
    for stop in (0, 1, 2, len(raw) // 3, len(raw) // 2, len(raw) - 2, len(raw) - 1):
        reader_reject(raw[:stop], "INVALID_JSON", "")


def test_reader_load_file_same_strict_contract(tmp_path: Path) -> None:
    """The filesystem loader cannot bypass duplicate-key validation."""
    path = tmp_path / "codec-validUntil.json"
    path.write_text(json.dumps(document()), encoding="utf-8")
    vectors.load_file(path)
    path.write_text(duplicate_json(document(), ("vectors", 0, "pre"), "offset"), encoding="utf-8")
    with pytest.raises(VectorFormatError) as caught:
        vectors.load_file(path)
    assert (caught.value.reason, caught.value.pointer) == ("DUPLICATE_KEY", "/vectors/0/pre/offset")


SEPARATELY_OWNED = frozenset({"solidity_out", "acvp", "slh-diff", "slh-gas", "birthpq", "migra", "migra-grid", "pqb"})


def corpus_files(root: Path) -> dict[str, bytes]:
    """Read generated vectors only, excluding the separately owned directories.

    `solidity_out` is the Solidity output; `acvp` and `slh-diff` are the SLH-DSA
    verifier vectors, with their own manifest, generator and strict reader;
    `slh-gas` is the SLH-DSA gas sample, with its own generator and tests;
    `birthpq` is the corpus of births with post-quantum fingerprints, with its
    own manifest, SHA256SUMS and generator, and it is not listed in MANIFEST.json;
    `migra` holds the signatures of the MIGRA conformance tests, with their own
    generator and a hash pinned in the Solidity tests;
    `migra-grid` holds the signatures of the 2^24 EIP-7825 gas-cap grid, with
    their own generator (`test/migra/gen/gen_migra_cap_grid_vectors.py`) and
    `MANIFEST.json`;
    `pqb` holds the manifest of the generated PQ account conformance vectors,
    with its own generator and Solidity pin.
    """
    assert root.is_dir(), "committed/generated vector corpus is missing"
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.relative_to(root).parts[0] not in SEPARATELY_OWNED
    }


def test_vectors_manifest_files_hashes_counts_unique_ids_and_mutation_bases() -> None:
    """Validate every manifest relation without copying the generator's results."""
    files = corpus_files(VECTOR_ROOT)
    manifest = json.loads(files["MANIFEST.json"])
    assert list(manifest) == ["format", "files"]
    assert manifest["format"] == "glaux.manifest/1"
    entries = manifest["files"]
    paths = [row["path"] for row in entries]
    assert paths == sorted(set(paths))
    assert set(paths) == set(files) - {"MANIFEST.json"}
    ids: set[str] = set()
    operation_count = 0
    for row in entries:
        assert list(row) == ["path", "sha256", "seed", "op", "count"]
        raw = files[row["path"]]
        assert len(raw) <= 2_000_000
        assert row["sha256"] == hexbytes(hashlib.sha256(raw).digest())
        doc = json.loads(raw)
        assert list(doc) == ["format", "op", "seed", "vectors"]
        group = doc["op"].split(".")[0]
        stem = doc["op"].replace(".", "-")
        assert re.fullmatch(re.escape(group + "/" + stem) + r"(?:-[0-9]+)?\.json", row["path"])
        vectors.load_file(VECTOR_ROOT / row["path"])
        assert row["op"] == doc["op"] and row["seed"] == doc["seed"]
        assert row["count"] == hex(len(doc["vectors"]))
        assert raw.endswith(b"\n") and b"\r" not in raw
        assert raw == (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode()
        local_ids = {item["id"] for item in doc["vectors"]}
        assert len(local_ids) == len(doc["vectors"])
        for item in doc["vectors"]:
            assert list(item) == ["id", "op", "calldata", "pre", "ctx", "expected"]
            if group in {"codec", "commit", "state", "digest"}:
                assert_schema_key_order(item, key_order_templates(doc["op"]))
            assert item["id"] not in ids
            ids.add(item["id"])
            assert re.fullmatch(r"[a-z0-9./_-]+", item["id"])
            assert item["op"] == doc["op"]
            if "/mut/" in item["id"]:
                assert item["id"].split("/mut/", 1)[0] in local_ids
        if doc["op"] == "codec.operation":
            operation_count += len(doc["vectors"])
    assert operation_count == 10000


def test_vectors_codec_records_agree_with_matching_parser() -> None:
    """Every committed codec record, accepted or rejected, is re-judged by its routed parser."""
    routing = {
        "validUntil": "valid_until",
        "hdr": "hdr",
        "curveOpening": "curve_opening",
        "curveSig": "curve_sig",
        "calls": "calls",
        "updateBlock": "update_block",
        "hashOpening": "hash_opening",
        "pqOpening": "pq_opening",
        "pqSig": "pq_sig",
        "pqPair": "pq_pair",
        "reserveTail": "reserve_tail",
        "pqProofs": "pq_proofs",
        "birthCurveProofs": "birth_curve_proofs",
        "birthSegment": "birth_segment",
        "entryPrefix": "entry_prefix",
        "certificate": "certificate",
    }
    selectors = {"SEL_" + name: selector(name) for name in SELECTOR_STRINGS}
    seen = 0
    for name, raw in corpus_files(VECTOR_ROOT).items():
        if name == "MANIFEST.json":
            continue
        doc = json.loads(raw)
        if not doc["op"].startswith("codec."):
            continue
        op = doc["op"].split(".")[1]
        for row in doc["vectors"]:
            data = bytes.fromhex(row["calldata"][2:])
            if op == "operation":
                if row["pre"]["form"] == "userOpSignature":
                    assert row["pre"]["modePq"] is False and row["expected"]["selector"] is None
                    parse = functools.partial(encoding.parse_user_op_signature, data)
                elif row["pre"]["form"] == "wrapperSignature":
                    assert row["pre"]["modePq"] is False and row["expected"]["selector"] is None
                    parse = functools.partial(encoding.parse_wrapper_signature, data)
                else:
                    if row["expected"]["selector"] != "SEL_PQ_CERT":
                        assert row["pre"]["modePq"] is False
                    assert data[:4] == selectors[row["expected"]["selector"]]
                    parse = functools.partial(encoding.parse_operation, data, mode_pq=row["pre"]["modePq"])
            elif op == "userOpSplit":
                parse = functools.partial(encoding.split_user_op_signature, data)
            else:
                field = {"curveSig": "kind", "pqProofs": "mask", "birthCurveProofs": "n"}.get(op)
                extra = [int(row["pre"][field], 16)] if field else []
                if op == "certificate":
                    extra = [row["pre"]["modePq"]]
                parser = getattr(encoding, "parse_" + routing[op])
                parse = functools.partial(parser, data, int(row["pre"]["offset"], 16), *extra)
            if row["expected"]["status"] == "ok":
                parsed = parse()
                if op == "operation":
                    encoder = (
                        encoding.encode_user_op_signature
                        if row["pre"]["form"] == "userOpSignature"
                        else encoding.encode_operation
                    )
                    assert encoder(parsed) == data
                elif op == "userOpSplit":
                    assert parsed == (
                        int(row["expected"]["value"]["prefixLength"], 16),
                        int(row["expected"]["value"]["suffixLength"], 16),
                    )
                    assert parsed[0] == int(row["expected"]["end"], 16)
                else:
                    assert parsed[1] == int(row["expected"]["end"], 16)
            else:
                assert row["expected"]["error"] == "BadEncoding"
                assert_reject(parse)
            seen += 1
    assert seen > 0


def run_generator(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    """Invoke only the explicitly mandated local generator with a fixed interpreter."""
    return subprocess.run(
        [sys.executable, str(cwd / "scripts" / "oracle" / "gen_vectors.py"), *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
        timeout=1800,
    )


def test_vectors_generator_two_runs_byte_identical(tmp_path: Path) -> None:
    """Two independent output directories must contain the same exact bytes."""
    first, second = tmp_path / "first", tmp_path / "second"
    for out in (first, second):
        result = run_generator("--out", str(out))
        assert result.returncode == 0, result.stderr
    assert corpus_files(first) == corpus_files(second)


@pytest.mark.parametrize(
    "op,generator", [("codec.updateBlock", "gen_update_block"), ("codec.birthSegment", "gen_birth_segment")]
)
def test_native_module_records_round_trip_in_vector_schema(op, generator):
    from scripts.oracle import gen_vectors

    groups = getattr(gen_vectors, generator)()
    rows = [group[0] for group in groups]
    if op == "codec.birthSegment":
        rows = [row for row in rows if "/n0/" in row["id"]]
        assert {len(bytes.fromhex(row["calldata"][2:])) for row in rows} == {16027, 23916, 31805}
        assert all("initialModule" in row["expected"]["value"] for row in rows)
    else:
        rows = [row for row in rows if "/op5/" in row["id"]]
        assert rows and all("initPolicyHash" in row["expected"]["value"] for row in rows)
    for row in rows:
        doc = {"format": "glaux.vectors/1", "op": op, "seed": "0x1", "vectors": [row]}
        vectors.load_document(json.dumps(doc))
        templates = key_order_templates(op)
        assert_schema_key_order(row, templates)
        reordered = copy.deepcopy(row)
        value = reordered["expected"]["value"]
        hash_field = "initialModuleCodeHash" if op == "codec.birthSegment" else "moduleCodeHash"
        value[hash_field] = value.pop(hash_field)
        with pytest.raises(AssertionError):
            assert_schema_key_order(reordered, templates)


def test_vectors_generator_check_clean_then_one_byte_copy_mismatch(tmp_path: Path) -> None:
    """Check returns zero on committed vectors, one for a modified isolated copy."""
    result = run_generator("--check")
    assert result.returncode == 0, result.stderr
    isolated = tmp_path / "isolated"
    shutil.copytree(ROOT / "scripts" / "oracle", isolated / "scripts" / "oracle")
    shutil.copytree(VECTOR_ROOT, isolated / "test" / "vectors")
    candidates = sorted(
        path
        for path in (isolated / "test" / "vectors").rglob("*.json")
        if path.name != "MANIFEST.json"
        and path.relative_to(isolated / "test" / "vectors").parts[0] not in SEPARATELY_OWNED
    )
    assert candidates
    changed = candidates[0]
    raw = changed.read_bytes()
    changed.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    result = run_generator("--check", cwd=isolated)
    assert result.returncode == 1
    relative = changed.relative_to(isolated / "test" / "vectors").as_posix()
    assert any(relative in line for line in result.stderr.splitlines())


def test_vectors_generator_check_names_a_changed_a_missing_and_an_extra_sequence(tmp_path: Path) -> None:
    """Check covers test/sequences: zero on an exact copy, one naming each sequence that differs."""
    isolated = tmp_path / "isolated"
    shutil.copytree(ROOT / "scripts" / "oracle", isolated / "scripts" / "oracle")
    shutil.copytree(VECTOR_ROOT, isolated / "test" / "vectors")
    sequences = isolated / "test" / "sequences"
    shutil.copytree(ROOT / "test" / "sequences", sequences)
    result = run_generator("--check", cwd=isolated)
    assert result.returncode == 0, result.stderr
    changed, missing = sorted(sequences.glob("*.json"))[:2]
    raw = changed.read_bytes()
    changed.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    missing.unlink()
    (sequences / "extra.json").write_bytes(b"{}")
    result = run_generator("--check", cwd=isolated)
    assert result.returncode == 1
    lines = result.stderr.splitlines()
    for name in (changed.name, missing.name, "extra.json"):
        assert f"gen_vectors: differs: sequences/{name}" in lines


def pure_documents() -> dict[str, dict[str, Any]]:
    """Build every pure schema with independently calculated expected values."""
    docs: dict[str, dict[str, Any]] = {}

    def add(op: str, pre: dict[str, Any], expected: dict[str, Any]) -> None:
        docs[op] = {
            "format": "glaux.vectors/1",
            "op": op,
            "seed": "0x1",
            "vectors": [{"id": "base/one", "op": op, "calldata": "0x", "pre": pre, "ctx": {}, "expected": expected}],
        }

    word, addr = hexbytes(ZERO), hexbytes(ACCOUNT)
    add("commit.slotHash", {"kind": "0x3", "key": addr}, {"value": hexbytes(keccak(b"\3" + ACCOUNT))})
    add("commit.keyId", {"pk": word}, {"value": hexbytes(keccak(ZERO))})
    add("commit.pqRoot", {"pqEpoch": "0x0", "keyIds": [word] * 4}, {"value": word})
    x = keccak(b"\x11" + ZERO * 2)
    c = keccak(b"\x10\3" + ZERO * 3 + x)
    add("commit.x", {"pqRoot": word, "salt": word}, {"value": hexbytes(x)})
    add("commit.c", {"n": "0x3", "slotHashes": [word] * 3, "x": hexbytes(x)}, {"value": hexbytes(c)})
    nick = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
    create2 = keccak(b"\xff" + nick + ZERO * 2)[12:]
    add("commit.create2Address", {"salt": word, "initHash": word}, {"value": hexbytes(create2)})
    clone = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
    clone += ACCOUNT + bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    add("commit.initHash", {"impl": addr}, {"value": hexbytes(keccak(clone)), "initCode": hexbytes(clone)})
    add(
        "commit.checkCommitment",
        {"st": hex(1 << 58), "c": word, "account": hexbytes(create2), "initHash": word},
        {"value": True},
    )
    add("commit.withCommitment", {"st": "0x0", "c": word}, {"value": hex(1 << 58)})
    add(
        "state.decode",
        {"st": "0x0"},
        {
            "nonce": "0x0",
            "updateNonce": "0x0",
            "modePq": False,
            "lock": False,
            "rotated": False,
            "upgraded": False,
            "anchored": False,
            "reserved": "0x0",
            "commitmentHigh": "0x0",
        },
    )
    add("state.packModule", {"module": addr, "moduleEpoch": "0x1"}, {"value": hex(int.from_bytes(ACCOUNT) | 1 << 160)})
    add("state.unpackModule", {"word": hex(int.from_bytes(ACCOUNT) | 1 << 160)}, {"module": addr, "moduleEpoch": "0x1"})
    call_hash = keccak(
        encode(
            ["bytes32", "address", "uint256", "uint32", "bytes32"],
            [keccak(text=TYPE_STRINGS["CALL"]), ACCOUNT, 0, 1_000_000, keccak(b"")],
        )
    )
    call = {"to": addr, "value": "0x0", "minCallGas": "0xf4240", "data": "0x"}
    add("digest.call", call, {"value": hexbytes(call_hash)})
    add("digest.calls", {"calls": [call]}, {"value": hexbytes(keccak(call_hash))})
    families = [
        (
            "spend",
            "SPEND",
            ["uint256", "uint64", "uint40", "bytes32"],
            [1, 0, 1, ZERO],
            {"chainId": "0x1", "nonce": "0x0", "validUntil": "0x1", "callsHash": word},
        ),
        ("userOp", "USEROP", ["bytes32", "uint40"], [ZERO, 1], {"userOpHash": word, "validUntil": "0x1"}),
        (
            "message",
            "MESSAGE",
            ["uint256", "bytes32", "uint40"],
            [1, ZERO, 1],
            {"chainId": "0x1", "hash": word, "validUntil": "0x1"},
        ),
        (
            "config",
            "CONFIG",
            ["uint16", "uint8", "uint8", "bytes32", "bytes32"],
            [0, 3, 3, ZERO, ZERO],
            {"updateNonce": "0x0", "op": "0x3", "index": "0x3", "subject": word, "newSalt": word},
        ),
        ("pqCert", "PQCERT", ["bytes32", "bytes32"], [ZERO, ZERO], {"oldPqRoot": word, "newPqRoot": word}),
        (
            "migra",
            "MIGRA",
            ["bytes32", "address", "bytes32", "bytes32"],
            [ZERO, ACCOUNT, ZERO, ZERO],
            {"pqRoot": word, "module": addr, "moduleCodeHash": word, "initPolicyHash": word},
        ),
        (
            "pqModule",
            "PQMODULE",
            ["bytes32", "uint32", "address", "bytes32", "bytes32"],
            [ZERO, 1, ACCOUNT, ZERO, ZERO],
            {"pqRoot": word, "moduleEpoch": "0x1", "module": addr, "moduleCodeHash": word, "initPolicyHash": word},
        ),
        (
            "pqSpend",
            "PQSPEND",
            ["bytes32", "uint256", "uint64", "uint40", "bytes32"],
            [ZERO, 1, 0, 1, ZERO],
            {"pqRoot": word, "chainId": "0x1", "nonce": "0x0", "validUntil": "0x1", "callsHash": word},
        ),
    ]
    for name, tag, types, values, pre in families:
        struct = keccak(encode(["bytes32", *types], [keccak(text=TYPE_STRINGS[tag]), *values]))
        add(
            "digest." + name,
            {"account": addr, **pre},
            {"structHash": hexbytes(struct), "value": hexbytes(keccak(b"\x19\0" + ACCOUNT + struct))},
        )
    domain_hash = keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "address"],
            [
                keccak(text="EIP712Domain(string name,string version,address verifyingContract)"),
                keccak(text="Glaux"),
                keccak(text="1"),
                ACCOUNT,
            ],
        )
    )
    # The `digest` member is the hash of a readable struct: it follows the domain separator unwrapped.
    auth = keccak(b"\x19\1" + domain_hash + ZERO)
    add(
        "digest.authorize",
        {"account": addr, "digest": word},
        {"domainSeparator": hexbytes(domain_hash), "value": hexbytes(auth)},
    )
    json_bytes = b'{"type":"webauthn.get","challenge":"' + b"A" * 43 + b'",}'
    add("digest.clientDataJson", {"digest": word, "fields": "0x"}, {"value": hexbytes(json_bytes)})
    add(
        "digest.webauthnMessage",
        {"authenticatorData": hexbytes(bytes(37)), "clientDataJson": hexbytes(json_bytes)},
        {"value": hexbytes(hashlib.sha256(bytes(37) + hashlib.sha256(json_bytes).digest()).digest())},
    )
    user_op = {
        "sender": addr,
        "nonce": "0x0",
        "initCode": "0x",
        "callData": "0x",
        "accountGasLimits": word,
        "preVerificationGas": "0x0",
        "gasFees": word,
        "paymasterAndData": "0x",
        "signature": "0x",
    }
    packed = keccak(
        encode(
            ["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
            [ACCOUNT, 0, keccak(b""), keccak(b""), ZERO, 0, ZERO, keccak(b"")],
        )
    )
    ep = bytes.fromhex("0000000071727de22e5e9d8baf0edac6f37da032")
    add(
        "digest.userOpHash",
        {"userOp": user_op, "chainId": "0x1"},
        {"value": hexbytes(keccak(encode(["bytes32", "address", "uint256"], [packed, ep, 1])))},
    )
    birth = birth_vectors.document("digest.birth")["vectors"][0]
    add("digest.birth", birth["pre"], birth["expected"])
    return docs


PURE_OPS = tuple(pure_documents())


@pytest.mark.parametrize("op", PURE_OPS)
def test_reader_pure_schema_positive_closed_objects_duplicate_type_number_rules(op: str) -> None:
    """All pure schemas enforce closure and types at every nesting level."""
    doc = pure_documents()[op]
    vectors.load_document(json.dumps(doc))
    vectors.load_document(json.dumps(doc, sort_keys=True))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            for key in value:
                changed = copy.deepcopy(doc)
                del get(changed, path)[key]
                reader_reject(json.dumps(changed), "MISSING_FIELD", pointer((*path, key)))
                reader_reject(duplicate_json(doc, path, key), "DUPLICATE_KEY", pointer((*path, key)))
            changed = copy.deepcopy(doc)
            get(changed, path)["extra"] = "value"
            reader_reject(json.dumps(changed), "EXTRA_FIELD", pointer((*path, "extra")))
        if path:
            wrong = "wrong" if isinstance(value, (dict, list, bool)) else True
            reader_reject(mutate(doc, path, wrong), "WRONG_TYPE", pointer(path))
            reader_reject(mutate(doc, path, 1), "WRONG_TYPE", pointer(path))


@pytest.mark.parametrize(
    "op,path,width",
    [
        ("digest.config", ("vectors", 0, "pre", "updateNonce"), 16),
        ("digest.config", ("vectors", 0, "pre", "op"), 8),
        ("state.decode", ("vectors", 0, "expected", "commitmentHigh"), 192),
        ("state.decode", ("vectors", 0, "expected", "nonce"), 40),
        ("state.decode", ("vectors", 0, "expected", "reserved"), 8),
        ("state.packModule", ("vectors", 0, "pre", "moduleEpoch"), 32),
        ("digest.spend", ("vectors", 0, "pre", "nonce"), 64),
        ("digest.spend", ("vectors", 0, "pre", "chainId"), 256),
    ],
)
def test_reader_pure_uint_width_out_of_range(op: str, path: tuple[str | int, ...], width: int) -> None:
    """Additional pure fields cover the widths absent from codec fixtures."""
    reader_reject(mutate(pure_documents()[op], path, hex(1 << width)), "OUT_OF_RANGE", pointer(path))


@pytest.mark.parametrize(
    "path", [("vectors", 0, "expected", "value", "slotHashes"), ("vectors", 0, "expected", "value", "keyIds")]
)
@pytest.mark.parametrize("delta", [-1, 1])
def test_reader_array_fixed_length_inconsistent(path: tuple[str | int, ...], delta: int) -> None:
    """Fixed array length disagrees with its n or its prescribed four entries.

    INCONSISTENT is chosen for a canonical, correctly typed array of wrong length;
    the interface does not separately assign an array-length reason.
    """
    doc = document("codec.hashOpening")
    current = get(doc, path)
    changed = current[:-1] if delta < 0 else [*current, hexbytes(ZERO)]
    reader_reject(mutate(doc, path, changed), "INCONSISTENT", pointer(path))


def key_order_templates(op: str) -> list[dict[str, Any]]:
    """Give the representative vectors that together reach every object an op can carry.

    One document cannot hold both openings of a certificate, nor the possession tail and
    the reserve tail of an update block: each of the two gets a second independent document.
    """
    if not op.startswith("codec."):
        return [pure_documents()[op]["vectors"][0]]
    rows = [document(op)["vectors"][0]]
    if op == "codec.certificate":
        row = birth_vectors.document(op, mode_pq=True)["vectors"][0]
        row["pre"] = codec_pre(op, True)
        rows.append(row)
    elif op == "codec.updateBlock":
        row = conditional_document(4)["vectors"][0]
        old, new = (ZERO,) * 4, birth_support.ids(3)
        # Replace the 260 zero bytes of the empty reserve tail with one that carries two proofs.
        raw = update(4, 0)[:-260] + birth_support.reserve_tail(old, new)
        row["calldata"] = hexbytes(raw)
        row["expected"]["end"] = hex(len(raw))
        row["expected"]["value"]["newKeyIds"] = [hexbytes(x) for x in new]
        row["expected"]["value"]["reserveProofs"] = [birth_vectors.proof_value(i) for i in (0, 1)]
        rows.append(row)
    return rows


def assert_schema_key_order(value: Any, templates: list[Any]) -> None:
    """Check declared key order recursively, without taking it from loaded output.

    Every object must be reached by a representative: an object that every template
    leaves null or in an empty list is a failure, never a silent pass.
    """
    if isinstance(value, dict):
        reached = [template for template in templates if isinstance(template, dict)]
        assert reached, "no representative reaches this object"
        # Both union variants append the module triple after their common fields.
        if "curveProofs" in reached[0] and value.get("opening", {}).get("n") == "0x0":
            reached = [t | dict(initialModule="", initialModuleCodeHash="", initPolicyHash="") for t in reached]
        elif "reserveProofs" in reached[0] and value.get("op") == "0x5":
            reached = [t | dict(module="", moduleCodeHash="", initPolicyHash="") for t in reached]
        for template in reached:
            assert list(value) == list(template)
        for key in value:
            assert_schema_key_order(value[key], [template[key] for template in reached])
    elif isinstance(value, list):
        reached = [template[0] for template in templates if isinstance(template, list) and template]
        for item in value:
            assert_schema_key_order(item, reached)


KEY_ORDER_OPS = [*("codec." + name for name in CODECS), *BIRTH_CODEC_OPS, *PURE_OPS]


@pytest.mark.parametrize("op", KEY_ORDER_OPS)
def test_key_order_check_rejects_moved_extra_and_missing_keys_in_every_object(op: str) -> None:
    """Each object of each representative fails the check once a key moves, appears or goes."""
    templates = key_order_templates(op)
    for row in templates:
        vectors.load_document(json.dumps({"format": "glaux.vectors/1", "op": op, "seed": "0x1", "vectors": [row]}))
        assert_schema_key_order(row, templates)
        for path, value in nodes(row):
            if not isinstance(value, dict):
                continue
            pairs = list(value.items())
            changes = [dict([*pairs, ("extra", None)])]
            if pairs:
                changes.append(dict(pairs[1:]))
            if len(pairs) > 1:
                changes.append(dict(reversed(pairs)))
            for change in changes:
                holder = {"row": copy.deepcopy(row)}
                target = ("row", *path)
                get(holder, target[:-1])[target[-1]] = change
                with pytest.raises(AssertionError):
                    assert_schema_key_order(holder["row"], templates)


@pytest.mark.parametrize("op", ["codec.certificate", "codec.updateBlock"])
def test_key_order_check_rejects_object_no_representative_reaches(op: str) -> None:
    """An object that the only template leaves null or in an empty list is not passed over."""
    first, second = key_order_templates(op)
    assert_schema_key_order(second, [first, second])
    with pytest.raises(AssertionError):
        assert_schema_key_order(second, [first])


@pytest.mark.parametrize("op", [*("codec." + name for name in CODECS), *PURE_OPS])
def test_reader_noncanonical_hex_every_hex_field_bad_hex(op: str) -> None:
    """Every nested integer and byte-string field enforces lowercase 0x syntax."""
    doc = document(op) if op.startswith("codec.") else pure_documents()[op]
    for path, value in nodes(doc):
        if isinstance(value, str) and value.startswith("0x"):
            reader_reject(mutate(doc, path, "0X" + value[2:]), "BAD_HEX", pointer(path))


def test_reader_duplicate_vector_id_inconsistent() -> None:
    """Duplicate ids use INCONSISTENT at the second id; the interface leaves this reason implicit."""
    doc = document()
    doc["vectors"].append(copy.deepcopy(doc["vectors"][0]))
    reader_reject(json.dumps(doc), "INCONSISTENT", "/vectors/1/id")


@pytest.mark.parametrize("bad_id", ["Upper", "space here", "nonascii-é", "", "bad:punctuation"])
def test_reader_invalid_identifier_bad_format(bad_id: str) -> None:
    """BAD_FORMAT is the chosen reading for an identifier outside the closed alphabet."""
    reader_reject(mutate(document(), ("vectors", 0, "id"), bad_id), "BAD_FORMAT", "/vectors/0/id")


def test_reader_mutation_missing_base_undeclared_ref() -> None:
    """A missing mutation base is an undeclared reference at the offending id."""
    reader_reject(mutate(document(), ("vectors", 0, "id"), "absent/mut/calldata"), "UNDECLARED_REF", "/vectors/0/id")


@pytest.mark.parametrize("bad", [True, [], {}])
def test_reader_nullable_error_wrong_type(bad: Any) -> None:
    """A nullable enum accepts null or a permitted string, not arbitrary JSON values."""
    reader_reject(
        mutate(document(), ("vectors", 0, "expected", "error"), bad), "WRONG_TYPE", "/vectors/0/expected/error"
    )


def test_reader_error_record_nullable_end_and_value_valid() -> None:
    """Negative grammar records use null results and exactly BadEncoding."""
    doc = document()
    row = doc["vectors"][0]
    row["calldata"] = "0x00"
    row["expected"] = {"status": "error", "error": "BadEncoding", "end": None, "value": None}
    vectors.load_document(json.dumps(doc))


@pytest.mark.parametrize("field", ["end", "value"])
def test_reader_error_record_nonnull_result_inconsistent(field: str) -> None:
    """A failed parse cannot carry a successful decoded value or end offset."""
    doc = document()
    expected = doc["vectors"][0]["expected"]
    original = expected[field]
    doc["vectors"][0]["calldata"] = "0x00"
    expected.update(status="error", error="BadEncoding", end=None, value=None)
    expected[field] = original
    reader_reject(json.dumps(doc), "INCONSISTENT", "/vectors/0/expected/" + field)


@pytest.mark.parametrize("field", ["end", "value"])
def test_reader_success_record_null_result_inconsistent(field: str) -> None:
    """Successful parse records must provide both end and decoded value."""
    reader_reject(
        mutate(document(), ("vectors", 0, "expected", field), None), "INCONSISTENT", "/vectors/0/expected/" + field
    )


def conditional_document(op: int, kind: int = 1) -> dict[str, Any]:
    """Create every update JSON branch alongside independently encoded calldata."""
    doc = document("codec.updateBlock")
    row = doc["vectors"][0]
    raw = update(op, 0 if op == 4 else 3, kind)
    row["calldata"] = hexbytes(raw)
    row["expected"]["end"] = hex(len(raw))
    value = row["expected"]["value"]
    value.update(op=hex(op), index="0x0" if op == 4 else "0x3")
    if op in (1, 2):
        value.update(
            newKind=hex(kind),
            newKey=hexbytes(bytes([8]) * (64 if kind <= 2 else 20)),
            possessionSig=json_signature(kind),
            newKeyIds=[],
        )
    else:
        value.update(newKind="0x0", newKey="0x", possessionSig=None, newKeyIds=[hexbytes(ZERO)] * 4 if op == 4 else [])
    if op == 4:
        value["oldPqOpening"] = {"pqEpoch": "0x0", "keyIds": [hexbytes(ZERO)] * 4, "pqRoot": hexbytes(ZERO)}
    return doc


def webauthn_document() -> dict[str, Any]:
    """Create a valid kind-two codec document from the independent grammar builder."""
    doc = document("codec.curveSig")
    row = doc["vectors"][0]
    raw = curve_sig(2)
    row["calldata"] = hexbytes(raw)
    row["pre"]["kind"] = "0x2"
    row["expected"]["end"] = hex(len(raw))
    row["expected"]["value"] = json_signature(2)
    return doc


UPDATE_FORMS = [(op, kind) for op in (1, 2) for kind in range(1, 5)] + [(3, 1), (4, 1)]


@pytest.mark.parametrize("op,kind", UPDATE_FORMS)
def test_reader_update_all_conditional_shapes_valid_and_missing_fields(op: int, kind: int) -> None:
    """Every branch requires its complete schema, including explicit absent-tail defaults."""
    doc = conditional_document(op, kind)
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            for field in value:
                changed = copy.deepcopy(doc)
                del get(changed, path)[field]
                reader_reject(json.dumps(changed), "MISSING_FIELD", pointer((*path, field)))
                reader_reject(duplicate_json(doc, path, field), "DUPLICATE_KEY", pointer((*path, field)))
            changed = copy.deepcopy(doc)
            get(changed, path)["extra"] = True
            reader_reject(json.dumps(changed), "EXTRA_FIELD", pointer((*path, "extra")))


@pytest.mark.parametrize("op", [3, 4])
@pytest.mark.parametrize("field,bad", [("newKind", "0x1"), ("newKey", "0x01"), ("possessionSig", json_signature())])
def test_reader_absent_update_tail_defaults_inconsistent(op: int, field: str, bad: Any) -> None:
    """REMOVE/INIT_RESERVE tails have prescribed zero, empty and null defaults.

    Each replacement has the right general JSON type; violating the selected
    branch's default is therefore INCONSISTENT at that field.
    """
    doc = conditional_document(op)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", field)
    reader_reject(mutate(doc, path, bad), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("op", [1, 2])
def test_reader_replacement_add_missing_possession_inconsistent(op: int) -> None:
    """Null is generally a permitted type, but not for an operation requiring possession."""
    doc = conditional_document(op)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", "possessionSig")
    reader_reject(mutate(doc, path, None), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("op,count", [(1, 1), (2, 4), (3, 1), (4, 0), (4, 3), (4, 5)])
def test_reader_update_key_id_count_inconsistent(op: int, count: int) -> None:
    """Only INIT_RESERVE has a four-entry array; every other branch requires empty."""
    doc = conditional_document(op)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", "newKeyIds")
    reader_reject(mutate(doc, path, [hexbytes(ZERO)] * count), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("op", [1, 2])
@pytest.mark.parametrize("kind", range(1, 5))
@pytest.mark.parametrize("delta", [-1, 1])
def test_reader_update_candidate_kind_key_length_bad_hex(op: int, kind: int, delta: int) -> None:
    """Candidate byte width is fixed by its kind; wrong widths are BAD_HEX.

    This applies the fixed-byte-width reason after resolving the dependent kind.
    """
    doc = conditional_document(op, kind)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", "newKey")
    length = (64 if kind <= 2 else 20) + delta
    reader_reject(mutate(doc, path, hexbytes(bytes(length))), "BAD_HEX", pointer(path))


@pytest.mark.parametrize("op", [1, 2])
@pytest.mark.parametrize("bad_kind", [0, 5, 255])
def test_reader_update_candidate_kind_out_of_range(op: int, bad_kind: int) -> None:
    """The candidate's kind domain is checked before its dependent material length."""
    doc = conditional_document(op)
    path = ("vectors", 0, "expected", "value", "newKind")
    reader_reject(mutate(doc, path, hex(bad_kind)), "OUT_OF_RANGE", pointer(path))


def test_reader_webauthn_signature_shape_valid_missing_extra_duplicate() -> None:
    """WebAuthn carries nonempty authenticator and client fields in its closed object."""
    doc = webauthn_document()
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value")
    for field in get(doc, path):
        changed = copy.deepcopy(doc)
        del get(changed, path)[field]
        reader_reject(json.dumps(changed), "MISSING_FIELD", pointer((*path, field)))
        reader_reject(duplicate_json(doc, path, field), "DUPLICATE_KEY", pointer((*path, field)))
    changed = copy.deepcopy(doc)
    get(changed, path)["extra"] = "0x"
    reader_reject(json.dumps(changed), "EXTRA_FIELD", pointer((*path, "extra")))


@pytest.mark.parametrize("kind", [1, 3, 4])
@pytest.mark.parametrize("field", ["authenticatorData", "clientDataFields"])
def test_reader_non_webauthn_extra_signature_fields_inconsistent(kind: int, field: str) -> None:
    """The two byte fields must be empty for all non-WebAuthn signature kinds."""
    doc = document("codec.curveSig")
    row = doc["vectors"][0]
    row["pre"]["kind"] = hex(kind)
    row["expected"]["value"] = json_signature(kind)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", field)
    reader_reject(mutate(doc, path, "0x01"), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("field", ["authenticatorData", "clientDataFields"])
def test_reader_webauthn_signature_bytes_disagree_inconsistent(field: str) -> None:
    """Decoded byte fields must match the transport even when lengths remain legal."""
    doc = webauthn_document()
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", field)
    raw = bytes.fromhex(get(doc, path)[2:])
    changed = bytes([raw[0] ^ 1]) + raw[1:]
    reader_reject(mutate(doc, path, hexbytes(changed)), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("index", [0, 1])
def test_reader_curve_opening_revealed_slot_hash_inconsistent(index: int) -> None:
    """Each revealed slot hash must match its own kind and key, not the other slot."""
    doc = document("codec.curveOpening")
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", "slotHashes", index)
    value = bytes.fromhex(get(doc, path)[2:])
    changed = bytes([value[0] ^ 1]) + value[1:]
    reader_reject(mutate(doc, path, hexbytes(changed)), "INCONSISTENT", pointer(path))


def test_reader_curve_opening_commitment_inconsistent() -> None:
    """The curve commitment is independently derived from all slots and X."""
    doc = document("codec.curveOpening")
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", "c")
    value = bytes.fromhex(get(doc, path)[2:])
    reader_reject(mutate(doc, path, hexbytes(bytes([value[0] ^ 1]) + value[1:])), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("codec,leg", [("pqSig", None), ("pqPair", "a"), ("pqPair", "b")])
def test_reader_pq_signature_keccak_inconsistent(codec: str, leg: str | None) -> None:
    """Signature commitments hash the matching 7856 transport bytes of each leg."""
    doc = document("codec." + codec)
    vectors.load_document(json.dumps(doc))
    path = ("vectors", 0, "expected", "value", *((leg,) if leg else ()), "sigKeccak")
    value = bytes.fromhex(get(doc, path)[2:])
    reader_reject(mutate(doc, path, hexbytes(bytes([value[0] ^ 1]) + value[1:])), "INCONSISTENT", pointer(path))


def manifest_document() -> dict[str, Any]:
    """Build a manifest from independently serialized documents in path order.

    Chosen API interpretation: load_document accepts the normative manifest tag
    as well as the vector tag. A text-only read validates structure, not files;
    committed-file hashes and counts are separately compared with actual bytes.
    """
    files = []
    for op in ("codec.hdr", "codec.validUntil"):
        doc = document(op)
        raw = (json.dumps(doc, indent=2) + "\n").encode()
        files.append(
            {
                "path": "codec/" + op.replace(".", "-") + ".json",
                "sha256": hexbytes(hashlib.sha256(raw).digest()),
                "seed": doc["seed"],
                "op": op,
                "count": hex(len(doc["vectors"])),
            }
        )
    return {"format": "glaux.manifest/1", "files": files}


def test_reader_manifest_positive_and_key_order_independent() -> None:
    """The generic document reader admits a canonical manifest and reordered object keys."""
    doc = manifest_document()
    vectors.load_document(json.dumps(doc))
    vectors.load_document(json.dumps(doc, sort_keys=True))


def test_reader_manifest_missing_extra_duplicate_every_object_reason_pointer() -> None:
    """Manifest root and file entries are closed, with exact duplicate-key locations."""
    doc = manifest_document()
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if isinstance(value, dict):
            for field in value:
                changed = copy.deepcopy(doc)
                del get(changed, path)[field]
                reader_reject(json.dumps(changed), "MISSING_FIELD", pointer((*path, field)))
                reader_reject(duplicate_json(doc, path, field), "DUPLICATE_KEY", pointer((*path, field)))
            changed = copy.deepcopy(doc)
            get(changed, path)["extra~/field"] = "value"
            reader_reject(json.dumps(changed), "EXTRA_FIELD", pointer((*path, "extra~/field")))


def test_reader_manifest_wrong_types_and_numbers_every_location() -> None:
    """Manifest values obey the same strict JSON types and no-number rule."""
    doc = manifest_document()
    vectors.load_document(json.dumps(doc))
    for path, value in nodes(doc):
        if path:
            wrong = "wrong" if isinstance(value, (dict, list, bool)) else True
            reader_reject(mutate(doc, path, wrong), "WRONG_TYPE", pointer(path))
            reader_reject(mutate(doc, path, 1), "WRONG_TYPE", pointer(path))


@pytest.mark.parametrize("field,width", [("seed", 64), ("count", 32)])
def test_reader_manifest_uint_width_out_of_range(field: str, width: int) -> None:
    """Manifest seed and count retain their declared independent widths."""
    path = ("files", 0, field)
    reader_reject(mutate(manifest_document(), path, hex(1 << width)), "OUT_OF_RANGE", pointer(path))


@pytest.mark.parametrize("field", ["seed", "count"])
@pytest.mark.parametrize("bad", ["0x00", "0x01", "0X1", "0xA", "0x", "1", "0x-1"])
def test_reader_manifest_noncanonical_uint_bad_hex(field: str, bad: str) -> None:
    """Manifest integers also require minimal lowercase hexadecimal strings."""
    path = ("files", 0, field)
    reader_reject(mutate(manifest_document(), path, bad), "BAD_HEX", pointer(path))


@pytest.mark.parametrize(
    "bad",
    ["0x", "0x00", "0x" + "00" * 31, "0x" + "00" * 33, "0x" + "a" * 63, "0x" + "A" * 64, "00" * 32, "0X" + "00" * 32],
)
def test_reader_manifest_sha256_hex_width_bad_hex(bad: str) -> None:
    """SHA-256 strings are exactly 32 bytes in canonical byte-hex notation."""
    path = ("files", 0, "sha256")
    reader_reject(mutate(manifest_document(), path, bad), "BAD_HEX", pointer(path))


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
@pytest.mark.parametrize("field", ["seed", "count", "sha256"])
def test_reader_manifest_non_finite_reason_pointer(token: str, field: str) -> None:
    """Non-finite tokens have their dedicated reason even in nominal byte fields."""
    path = ("files", 0, field)
    raw = mutate(manifest_document(), path, "TOKEN_MARKER")
    reader_reject(raw.replace('"TOKEN_MARKER"', token), "NON_FINITE", pointer(path))


def test_reader_manifest_wrong_format_bad_format() -> None:
    """An unknown manifest version is not accepted as the current format."""
    reader_reject(mutate(manifest_document(), ("format",), "glaux.manifest/0"), "BAD_FORMAT", "/format")


def test_reader_manifest_unknown_op_bad_format() -> None:
    """Manifest entries cannot name operations outside the closed operation list."""
    reader_reject(mutate(manifest_document(), ("files", 0, "op"), "unknown.operation"), "BAD_FORMAT", "/files/0/op")


def test_reader_manifest_duplicate_path_inconsistent() -> None:
    """Each file is listed once; INCONSISTENT points to the second repeated path."""
    doc = manifest_document()
    doc["files"].insert(1, copy.deepcopy(doc["files"][0]))
    reader_reject(json.dumps(doc), "INCONSISTENT", "/files/1/path")


def test_reader_manifest_unsorted_paths_inconsistent() -> None:
    """The second out-of-order path is the chosen location for ordering violations."""
    doc = manifest_document()
    doc["files"].reverse()
    reader_reject(json.dumps(doc), "INCONSISTENT", "/files/1/path")


def test_reader_manifest_truncation_and_trailing_data_invalid_json() -> None:
    """A manifest receives the same strict JSON framing checks as vector documents."""
    raw = json.dumps(manifest_document())
    for stop in (0, 1, len(raw) // 4, len(raw) // 2, len(raw) - 2, len(raw) - 1):
        reader_reject(raw[:stop], "INVALID_JSON", "")
    reader_reject(raw + "{}", "INVALID_JSON", "")


def test_reader_manifest_load_file_duplicate_key_exact_location(tmp_path: Path) -> None:
    """The file wrapper retains the same manifest duplicate-key reason and pointer."""
    doc = manifest_document()
    for entry in doc["files"]:
        path = tmp_path / entry["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document(entry["op"]), indent=2) + "\n", encoding="utf-8")
    path = tmp_path / "MANIFEST.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    vectors.load_file(path)
    path.write_text(duplicate_json(doc, ("files", 0), "sha256"), encoding="utf-8")
    with pytest.raises(VectorFormatError) as caught:
        vectors.load_file(path)
    assert (caught.value.reason, caught.value.pointer) == ("DUPLICATE_KEY", "/files/0/sha256")


OPERATION_FORMS = [
    (name, False)
    for name in (
        "SPEND",
        "UPDATE_SPEND",
        "CONFIG",
        "PUBLISH",
        "INIT",
        "EXEC4337",
        "WRAPPER",
        "PQ_CERT",
        "MIGRA",
        "PQ_SPEND",
        "PQ_MODULE",
    )
] + [("PQ_CERT", True)]


def operation_document(name: str, mode_pq: bool = False, k: int = 1) -> dict[str, Any]:
    """Produce an operation vector with the required contextual mode flag in schema order."""
    doc = document("codec.operation")
    row = doc["vectors"][0]
    is_pq = name in ("PQ_CERT", "MIGRA", "PQ_SPEND", "PQ_MODULE")
    raw = pq_operation(name, mode_pq=mode_pq, k=k) if is_pq else operation(name)
    row["calldata"] = hexbytes(raw)
    row["pre"] = {"form": "wrapperSignature" if name == "WRAPPER" else "calldata", "modePq": mode_pq}
    row["expected"]["selector"] = None if name == "WRAPPER" else "SEL_" + name
    return doc


@pytest.mark.parametrize("name,mode_pq", OPERATION_FORMS)
def test_reader_operation_all_selectors_with_required_mode_positive(name: str, mode_pq: bool) -> None:
    """All selectors and wrappers carry the new field, with both certificate modes represented."""
    doc = operation_document(name, mode_pq)
    assert list(doc["vectors"][0]["pre"]) == ["form", "modePq"]
    vectors.load_document(json.dumps(doc))
    vectors.load_document(json.dumps(doc, sort_keys=True))


@pytest.mark.parametrize("name,mode_pq", OPERATION_FORMS)
def test_reader_operation_missing_mode_pq_missing_field(name: str, mode_pq: bool) -> None:
    """No legacy operation document silently defaults its now-required mode flag."""
    doc = operation_document(name, mode_pq)
    vectors.load_document(json.dumps(doc))
    del doc["vectors"][0]["pre"]["modePq"]
    reader_reject(json.dumps(doc), "MISSING_FIELD", "/vectors/0/pre/modePq")


@pytest.mark.parametrize("name,mode_pq", OPERATION_FORMS)
@pytest.mark.parametrize("bad", [0, 1, "false", "true", "0x0", None, [], {}])
def test_reader_operation_mode_pq_wrong_type(name: str, mode_pq: bool, bad: Any) -> None:
    """Only JSON booleans satisfy modePq; numeric and string lookalikes do not."""
    doc = operation_document(name, mode_pq)
    vectors.load_document(json.dumps(doc))
    reader_reject(mutate(doc, ("vectors", 0, "pre", "modePq"), bad), "WRONG_TYPE", "/vectors/0/pre/modePq")


@pytest.mark.parametrize("name", [name for name, _ in OPERATION_FORMS if name != "PQ_CERT"])
def test_reader_operation_true_mode_outside_certificate_inconsistent(name: str) -> None:
    """The reader forbids true outside PQ_CERT, even though the raw parser ignores it."""
    doc = operation_document(name)
    vectors.load_document(json.dumps(doc))
    reader_reject(mutate(doc, ("vectors", 0, "pre", "modePq"), True), "INCONSISTENT", "/vectors/0/pre/modePq")


@pytest.mark.parametrize("name,mode_pq", OPERATION_FORMS)
def test_reader_operation_mode_pq_duplicate_key_exact_pointer(name: str, mode_pq: bool) -> None:
    """A repeated contextual mode key cannot silently select a different transport grammar."""
    doc = operation_document(name, mode_pq)
    reader_reject(duplicate_json(doc, ("vectors", 0, "pre"), "modePq"), "DUPLICATE_KEY", "/vectors/0/pre/modePq")


@pytest.mark.parametrize("mode_pq", [False, True])
def test_reader_pq_certificate_wrong_opening_declared_bad_encoding_record(mode_pq: bool) -> None:
    """An alternate opening transport is a grammatical rejection under the selected mode."""
    doc = operation_document("PQ_CERT", mode_pq)
    vectors.load_document(json.dumps(doc))
    row = doc["vectors"][0]
    row["pre"]["modePq"] = not mode_pq
    row["expected"].update(status="error", error="BadEncoding")
    vectors.load_document(json.dumps(doc))


@pytest.mark.parametrize("mask", range(16))
def test_reader_pq_opening_zero_single_duplicate_and_distinct_vectors_valid(mask: int) -> None:
    """The schema admits every grammatical fingerprint shape without machine authority checks."""
    ids = tuple(uint(7) if mask & (1 << j) else ZERO for j in range(4))
    raw, fields = pq_opening(int(mask != 0), ids)
    doc = document("codec.pqOpening")
    row = doc["vectors"][0]
    row["calldata"] = hexbytes(raw)
    row["expected"]["value"] = {
        "pqEpoch": hex(fields["pq_epoch"]),
        "keyIds": [hexbytes(x) for x in ids],
        "pqRoot": hexbytes(fields["pq_root"]),
    }
    vectors.load_document(json.dumps(doc))


@pytest.mark.parametrize("field", ["n", "salt", "slotHashes", "x", "c"])
def test_reader_pq_opening_curve_fields_extra_field(field: str) -> None:
    """PqOpening is closed and has no curve configuration or salt fields."""
    doc = document("codec.pqOpening")
    doc["vectors"][0]["expected"]["value"][field] = "0x0"
    reader_reject(json.dumps(doc), "EXTRA_FIELD", "/vectors/0/expected/value/" + field)


@pytest.mark.parametrize("count", [0, 1, 3, 5])
def test_reader_pq_opening_key_id_count_inconsistent(count: int) -> None:
    """The reserve vector has exactly four entries regardless of curve slot count."""
    doc = document("codec.pqOpening")
    path = ("vectors", 0, "expected", "value", "keyIds")
    reader_reject(mutate(doc, path, [hexbytes(uint(1))] * count), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("index", range(4))
@pytest.mark.parametrize("length", [31, 33])
def test_reader_pq_opening_key_id_width_bad_hex(index: int, length: int) -> None:
    """Every fingerprint is exactly a word, not an arbitrary byte string."""
    path = ("vectors", 0, "expected", "value", "keyIds", index)
    reader_reject(mutate(document("codec.pqOpening"), path, hexbytes(bytes(length))), "BAD_HEX", pointer(path))


def test_reader_pq_opening_epoch_width_out_of_range() -> None:
    """The four-byte wire epoch maps to uint32 in the decoded JSON value."""
    path = ("vectors", 0, "expected", "value", "pqEpoch")
    reader_reject(mutate(document("codec.pqOpening"), path, hex(1 << 32)), "OUT_OF_RANGE", pointer(path))


def test_reader_pq_opening_derived_root_inconsistent() -> None:
    """The complete root is recomputed from the decoded epoch and four key identifiers."""
    doc = document("codec.pqOpening")
    path = ("vectors", 0, "expected", "value", "pqRoot")
    root = bytes.fromhex(get(doc, path)[2:])
    reader_reject(mutate(doc, path, hexbytes(bytes([root[0] ^ 1]) + root[1:])), "INCONSISTENT", pointer(path))


@pytest.mark.parametrize("epoch,ids", [(1, (ZERO,) * 4), (0, (uint(1), ZERO, ZERO, ZERO))])
def test_reader_pq_opening_epoch_incoherence_bad_encoding_record(epoch: int, ids: tuple[bytes, ...]) -> None:
    """Epoch violations are valid negative codec records with no decoded value or end."""
    doc = document("codec.pqOpening")
    row = doc["vectors"][0]
    row["calldata"] = hexbytes(pq_opening(epoch, ids)[0])
    row["expected"].update(status="error", error="BadEncoding", end=None, value=None)
    vectors.load_document(json.dumps(doc))


@pytest.mark.parametrize("field,width", [("chainId", 256), ("nonce", 64), ("validUntil", 40)])
def test_reader_pq_spend_digest_integer_width_out_of_range(field: str, width: int) -> None:
    """PQ spend keeps the same independent transaction-field widths as its typed formula."""
    doc = pure_documents()["digest.pqSpend"]
    path = ("vectors", 0, "pre", field)
    reader_reject(mutate(doc, path, hex(1 << width)), "OUT_OF_RANGE", pointer(path))


@pytest.mark.parametrize("field", ["pqRoot", "callsHash"])
@pytest.mark.parametrize("length", [31, 33])
def test_reader_pq_spend_digest_word_width_bad_hex(field: str, length: int) -> None:
    """Root and calls hash are complete 32-byte words in every digest input."""
    path = ("vectors", 0, "pre", field)
    reader_reject(mutate(pure_documents()["digest.pqSpend"], path, hexbytes(bytes(length))), "BAD_HEX", pointer(path))


def _machine_receive_vector(
    identifier: str = "machine-tx/receive/base",
    *,
    value: int = 1,
    data: bytes = b"",
    timestamp: int = 1000,
    account_balance: int | None = None,
) -> dict[str, Any]:
    """Build a receive/unknown-with-value transition and its full expected result by hand.

    The reader recomputes `machine.tx` under the v0.4.0 runtime, whose fallback reads the state guard before any
    credit: calldata with value on a curve account reverts with `NoModule` and only the origin nonce moves.
    """
    from dataclasses import replace

    from scripts.oracle.tests import world_support as ws

    cfg = ws.Config()
    before = ws.make_world(cfg)
    if account_balance is not None:
        before.accounts[cfg.address] = replace(before.accounts[cfg.address], balance=account_balance)
    rejected = bool(data) and value != 0
    credit = 0 if rejected else value
    returndata = ws.error("NoModule") if rejected else b""
    status = "revert" if rejected else "success"
    after = copy.deepcopy(before)
    after.accounts[ws.ORIGIN] = replace(
        after.accounts[ws.ORIGIN],
        nonce=before.accounts[ws.ORIGIN].nonce + 1,
        balance=before.accounts[ws.ORIGIN].balance - credit,
    )
    after.accounts[cfg.address] = replace(
        after.accounts[cfg.address], balance=before.accounts[cfg.address].balance + credit
    )
    return {
        "id": identifier,
        "op": "machine.tx",
        "calldata": hexbytes(data),
        "pre": {"world": ws.world_json(before)},
        "ctx": {
            "context": ws.context_json(ws.context(timestamp=timestamp)),
            "action": {
                "sender": hexbytes(ws.ORIGIN),
                "to": hexbytes(cfg.address),
                "value": hex(value),
                "gas": hex(10_000_000),
            },
        },
        "expected": {
            "status": status,
            "returndata": hexbytes(returndata),
            "error": "NoModule" if rejected else None,
            "post": ws.world_json(after),
            "events": [],
            "frames": [
                {
                    "depth": "0x0",
                    "kind": "CALL",
                    "sender": hexbytes(ws.ORIGIN),
                    "to": hexbytes(cfg.address),
                    "codeAddress": hexbytes(cfg.address),
                    "value": hex(value),
                    "input": hexbytes(data),
                    "status": status,
                    "output": hexbytes(returndata),
                    "unmodelledInputWords": [],
                }
            ],
            "writes": [],
            "userOps": [],
        },
    }


def _machine_document(*rows: dict[str, Any]) -> dict[str, Any]:
    """Wrap self-built machine vectors without reading a generated corpus."""
    return {"format": "glaux.vectors/1", "op": "machine.tx", "seed": "0x28", "vectors": list(rows)}


def test_reader_machine_publish_storage_and_write_schema() -> None:
    """Keep the publication valid except for the single field under test."""
    from scripts.oracle.gen_machine import generating, row_publish
    from scripts.oracle.glaux_oracle.machine import Profile
    from scripts.oracle.tests import world_support as ws

    with generating(Profile.V04):
        (group,) = row_publish()
    base = group.items[0]
    doc = _machine_document(base)
    vectors.load_document(json.dumps(doc))
    slot = hex(ws.PUBLISHED_SLOT)
    to = base["ctx"]["action"]["to"]
    path = ("vectors", 0, "pre", "world", "accounts", to, "storage")
    assert get(doc, path)[slot] == "0x0"
    reader_reject(duplicate_json(doc, path, slot), "DUPLICATE_KEY", pointer((*path, slot)))
    for bad, reason in ((True, "WRONG_TYPE"), ("0x01", "BAD_HEX"), (hex(1 << 256), "OUT_OF_RANGE")):
        reader_reject(mutate(doc, (*path, slot), bad), reason, pointer((*path, slot)))
    for bad, reason in (("0x0" + slot[2:], "BAD_HEX"), (hex(1 << 256), "OUT_OF_RANGE")):
        storage = dict(get(doc, path))
        storage[bad] = storage.pop(slot)
        reader_reject(mutate(doc, path, storage), reason, pointer((*path, bad)))
    storage = dict(get(doc, path))
    del storage[slot]
    reader_reject(mutate(doc, path, storage), "INCONSISTENT", "/vectors/0/expected")

    write = ("vectors", 0, "expected", "writes", 0)
    assert get(doc, write)["slot"] == slot
    reader_reject(mutate(doc, write, []), "WRONG_TYPE", pointer(write))
    for field in get(doc, write):
        fields = dict(get(doc, write))
        del fields[field]
        reader_reject(mutate(doc, write, fields), "MISSING_FIELD", pointer((*write, field)))
    fields = {**get(doc, write), "extra": False}
    reader_reject(mutate(doc, write, fields), "EXTRA_FIELD", pointer((*write, "extra")))


#: Strings that are not a canonical uint256, each with the reason the strict reader reports.
_BAD_UINT256 = (
    ("0x", "BAD_HEX"),
    ("0x00", "BAD_HEX"),
    ("0x01", "BAD_HEX"),
    ("0xA", "BAD_HEX"),
    ("0X1", "BAD_HEX"),
    ("1", "BAD_HEX"),
    ("-0x1", "BAD_HEX"),
    (hex(1 << 256), "OUT_OF_RANGE"),
)


def _publish_storage_document() -> tuple[dict[str, Any], str, str]:
    """Return the admitted publication positive, its account key and the canonical PUBLISHED_SLOT key."""
    from scripts.oracle.gen_machine import generating, row_publish
    from scripts.oracle.glaux_oracle.machine import Profile
    from scripts.oracle.tests import world_support as ws

    with generating(Profile.V04):
        (group,) = row_publish()
    base = group.items[0]
    doc = _machine_document(base)
    vectors.load_document(json.dumps(doc))
    return doc, base["ctx"]["action"]["to"], hex(ws.PUBLISHED_SLOT)


def test_reader_machine_publish_world_storage_shape() -> None:
    """Both worlds and the write record are closed, typed and duplicate-free at every nesting."""
    doc, to, slot = _publish_storage_document()
    pre = ("vectors", 0, "pre", "world", "accounts", to)
    post = ("vectors", 0, "expected", "post", "accounts", to)
    write = ("vectors", 0, "expected", "writes", 0)
    assert get(doc, write)["slot"] == slot
    for account in (pre, post):
        assert slot in get(doc, (*account, "storage"))

    for scope in (pre, post, write):
        for path, value in nodes(get(doc, scope), scope):
            reader_reject(mutate(doc, path, 1), "WRONG_TYPE", pointer(path))
            if isinstance(value, dict):
                for key in value:
                    reader_reject(duplicate_json(doc, path, key), "DUPLICATE_KEY", pointer((*path, key)))

    for closed in (pre, (*pre, "fixture"), post, (*post, "fixture"), write):
        for field in get(doc, closed):
            fields = dict(get(doc, closed))
            del fields[field]
            reader_reject(mutate(doc, closed, fields), "MISSING_FIELD", pointer((*closed, field)))
        fields = {**get(doc, closed), "extra/~": False}
        reader_reject(mutate(doc, closed, fields), "EXTRA_FIELD", pointer((*closed, "extra/~")))

    for account in (pre, post):
        path = (*account, "storage")
        for bad in ([], "0x0", None, True):
            reader_reject(mutate(doc, path, bad), "WRONG_TYPE", pointer(path))
    for path, wrong in (((*write, "address"), (None, True, [])), ((*write, "reverted"), (None, "false", "0x0", []))):
        for bad in wrong:
            reader_reject(mutate(doc, path, bad), "WRONG_TYPE", pointer(path))


def test_reader_machine_publish_storage_map_is_open_and_rejudged() -> None:
    """Storage admits any canonical slot in any order; a slot changed in one world only is a stale record."""
    doc, to, slot = _publish_storage_document()
    pre = ("vectors", 0, "pre", "world", "accounts", to, "storage")
    post = ("vectors", 0, "expected", "post", "accounts", to, "storage")
    record = "/vectors/0/expected"

    both = copy.deepcopy(doc)
    for path in (pre, post):
        get(both, path)["0x42"] = "0x0"
    vectors.load_document(json.dumps(both))
    for path in (pre, post):
        vectors.load_document(mutate(doc, path, dict(reversed(get(doc, path).items()))))
    vectors.load_document(json.dumps(doc, sort_keys=True))

    for path in (pre, post):
        reader_reject(mutate(doc, path, {**get(doc, path), "0x42": "0x0"}), "INCONSISTENT", record)
    storage = dict(get(doc, post))
    del storage[slot]
    reader_reject(mutate(doc, post, storage), "INCONSISTENT", record)
    reader_reject(mutate(doc, (*post, slot), get(doc, (*pre, slot))), "INCONSISTENT", record)


def test_reader_machine_publish_uint256_encoding_across_record() -> None:
    """Every uint256 of the publication record is canonical and bounded exactly at 2^256."""
    doc, to, slot = _publish_storage_document()
    pre = ("vectors", 0, "pre", "world", "accounts", to, "storage")
    post = ("vectors", 0, "expected", "post", "accounts", to, "storage")
    write = ("vectors", 0, "expected", "writes", 0)
    record = "/vectors/0/expected"
    assert get(doc, write)["slot"] == slot
    top = hex((1 << 256) - 1)

    for path in ((*pre, slot), (*post, slot), (*write, "value"), (*write, "slot"), (*write, "frameIndex")):
        for bad in (0, True, None, [], {}):
            reader_reject(mutate(doc, path, bad), "WRONG_TYPE", pointer(path))
        for bad, reason in _BAD_UINT256:
            reader_reject(mutate(doc, path, bad), reason, pointer(path))

    # 2^256 - 1 is inside the width. In pre it differs from the key, so the same publication is still exact;
    # elsewhere the field is well formed and only the re-judged record disagrees.
    vectors.load_document(mutate(doc, (*pre, slot), top))
    for path in ((*post, slot), (*write, "value"), (*write, "slot")):
        reader_reject(mutate(doc, path, top), "INCONSISTENT", record)

    # 2^256 - 1 is also a storage key inside the width. Declared in both worlds beside the intact slot, the same
    # publication is still exact; declared in one world only, the key is well formed and only the re-judged
    # record disagrees.
    assert top != slot
    both = copy.deepcopy(doc)
    for path in (pre, post):
        get(both, path)[top] = "0x0"
    vectors.load_document(json.dumps(both))
    for path in (pre, post):
        reader_reject(mutate(doc, path, {**get(doc, path), top: "0x0"}), "INCONSISTENT", record)

    # A malformed key beside the intact slot: the rest of the case stays valid, first or last in the map.
    aliases = (("0x0" + slot[2:], "BAD_HEX"), ("0x" + slot[2:].upper(), "BAD_HEX"))
    for path in (pre, post):
        for bad, reason in (*_BAD_UINT256, *aliases):
            for storage in ({bad: "0x0", **get(doc, path)}, {**get(doc, path), bad: "0x0"}):
                reader_reject(mutate(doc, path, storage), reason, pointer((*path, bad)))


def test_reader_machine_mutation_missing_base_is_inconsistent() -> None:
    """Machine mutations must resolve their base in this file, with the revised error cause."""
    row = _machine_receive_vector("missing/base/mut/calldata/unknown", data=b"\xff")
    reader_reject(json.dumps(_machine_document(row)), "INCONSISTENT", "/vectors/0/id")


@pytest.mark.parametrize("case", ["wrong-path", "extra-field", "missing-path", "unchanged-field"])
def test_reader_machine_mutation_only_named_field_may_change(case: str) -> None:
    """A syntactically valid id cannot disguise another, an extra, or an absent input change."""
    base = _machine_receive_vector()
    identifier = base["id"] + "/mut/calldata/" + case
    if case == "wrong-path":
        mutation = _machine_receive_vector(identifier, timestamp=1001)
    elif case == "extra-field":
        mutation = _machine_receive_vector(identifier, data=b"\xff", timestamp=1001)
    elif case == "missing-path":
        mutation = _machine_receive_vector(base["id"] + "/mut/ctx.action.absent/case", data=b"\xff")
    else:
        mutation = _machine_receive_vector(identifier)
    reader_reject(json.dumps(_machine_document(base, mutation)), "INCONSISTENT", "/vectors/1/id")


@pytest.mark.parametrize(
    "field,kwargs",
    [
        ("calldata", {"data": b"\xff"}),
        ("ctx.context.timestamp", {"timestamp": 1001}),
        ("ctx.action.value", {"value": 2}),
        ("account-balance", {"account_balance": 10**6 + 5}),
    ],
)
@pytest.mark.parametrize("suffix", ["", "/case-one"])
def test_reader_machine_mutation_field_path_and_optional_case_are_accepted(
    field: str,
    kwargs: dict[str, Any],
    suffix: str,
) -> None:
    """One input leaf may change, while id and recomputed expected are excluded from the diff."""
    from scripts.oracle.glaux_oracle import world
    from scripts.oracle.glaux_oracle.machine import Profile
    from scripts.oracle.tests import world_support as ws

    base = _machine_receive_vector()
    path = field
    if field == "account-balance":
        path = "pre.world.accounts.0x" + ws.Config().address.hex() + ".balance"
    mutation = _machine_receive_vector(base["id"] + "/mut/" + path + suffix, **kwargs)
    document = _machine_document(base, mutation)
    vectors.load_document(json.dumps(document))
    # Re-judge both independently authored records through the interface readers.
    for row in document["vectors"]:
        before = world.load_world(row["pre"]["world"])
        ctx = world.load_context(row["ctx"]["context"])
        action = world.Action(
            ws.ORIGIN,
            ws.Config().address,
            int(row["ctx"]["action"]["value"], 16),
            bytes.fromhex(row["calldata"][2:]),
            10_000_000,
        )
        result = world.apply_action(before, ctx, action, profile=Profile.V04)
        assert result.status == row["expected"]["status"]
        assert hexbytes(result.returndata) == row["expected"]["returndata"]
        assert ws.world_json(result.world) == row["expected"]["post"]
        assert [ws.frame_json(frame) for frame in result.frames] == row["expected"]["frames"]
        assert not result.events and not result.writes and not result.user_ops


def _machine_unused_account_mutation() -> tuple[dict[str, Any], str]:
    """Build a valid balance mutation on an extra EOA untouched by the transaction."""
    address = hexbytes((4095).to_bytes(20, "big"))
    base = _machine_receive_vector()
    account = {
        "kind": "eoa",
        "balance": "0x0",
        "nonce": "0x0",
        "codeSize": "0x0",
        "codeHash": hexbytes(keccak(b"")),
        "storage": {},
        "fixture": {},
    }
    base["pre"]["world"]["accounts"][address] = copy.deepcopy(account)
    base["expected"]["post"]["accounts"][address] = copy.deepcopy(account)
    mutation = copy.deepcopy(base)
    mutation["id"] += "/mut/pre.world.accounts." + address + ".balance/one"
    mutation["pre"]["world"]["accounts"][address]["balance"] = "0x1"
    mutation["expected"]["post"]["accounts"][address]["balance"] = "0x1"
    return _machine_document(base, mutation), address


def test_reader_machine_mutation_path_missing_in_mutation_is_inconsistent() -> None:
    """Removing an unused declared account cannot turn path lookup into a Python error."""
    doc, address = _machine_unused_account_mutation()
    vectors.load_document(json.dumps(doc))
    mutation = doc["vectors"][1]
    del mutation["pre"]["world"]["accounts"][address]
    # The expected world follows the sole input deletion; no stale expected
    # field or reference to this otherwise unused address can mask the id defect.
    del mutation["expected"]["post"]["accounts"][address]
    reader_reject(json.dumps(doc), "INCONSISTENT", "/vectors/1/id")


def test_reader_machine_mutation_path_must_name_a_leaf() -> None:
    """An account object cannot stand in for its one changed balance leaf."""
    doc, address = _machine_unused_account_mutation()
    vectors.load_document(json.dumps(doc))
    doc["vectors"][1]["id"] = doc["vectors"][0]["id"] + "/mut/pre.world.accounts." + address + "/one"
    reader_reject(json.dumps(doc), "INCONSISTENT", "/vectors/1/id")


@pytest.mark.parametrize("unlabelled_index", [1, 2])
def test_reader_machine_same_field_mutations_all_require_case_labels(unlabelled_index: int) -> None:
    """The unlabelled mutation is diagnosed regardless of its order among siblings."""
    base = _machine_receive_vector()
    first = _machine_receive_vector(base["id"] + "/mut/calldata/one", data=b"\xff")
    second = _machine_receive_vector(base["id"] + "/mut/calldata/two", data=b"\xfe")
    doc = _machine_document(base, first, second)
    vectors.load_document(json.dumps(doc))
    doc["vectors"][unlabelled_index]["id"] = base["id"] + "/mut/calldata"
    reader_reject(json.dumps(doc), "INCONSISTENT", f"/vectors/{unlabelled_index}/id")


@pytest.mark.parametrize(
    "suffix",
    [
        "calldata/",
        "ctx..context.timestamp/one",
        "calldata/one/two",
    ],
)
def test_reader_machine_malformed_mutation_id_is_bad_format(suffix: str) -> None:
    """Empty cases, empty path components and slash-containing cases have invalid grammar."""
    base = _machine_receive_vector()
    mutation = _machine_receive_vector(base["id"] + "/mut/calldata/one", data=b"\xff")
    doc = _machine_document(base, mutation)
    vectors.load_document(json.dumps(doc))
    mutation["id"] = base["id"] + "/mut/" + suffix
    reader_reject(json.dumps(doc), "BAD_FORMAT", "/vectors/1/id")


@pytest.mark.parametrize("index", [0, 1])
def test_reader_machine_recomputed_expected_deep_mismatch_points_to_expected(index: int) -> None:
    """Both bases and mutations report a wrong result leaf at the entire expected object.

    The mutation reverts with `NoModule`, whose returndata is bound to its error by the reader; the frame output is
    a leaf the reader accepts as is, so only the recomputation can refuse it.
    """
    base = _machine_receive_vector()
    mutation = _machine_receive_vector(base["id"] + "/mut/calldata/one", data=b"\xff")
    assert mutation["expected"]["error"] == "NoModule"
    doc = _machine_document(base, mutation)
    vectors.load_document(json.dumps(doc))
    doc["vectors"][index]["expected"]["frames"][0]["output"] = "0x01"
    reader_reject(json.dumps(doc), "INCONSISTENT", f"/vectors/{index}/expected")


@pytest.mark.parametrize("include_state_zero", [False, True])
def test_generator_callvalue_matrix_rejects_empty_or_single_entry(include_state_zero: bool) -> None:
    """Every absent entry/value cell is named, even when one zero-value cell is populated."""
    from scripts.oracle.gen_machine import require_callvalue_matrix
    from scripts.oracle.tests import world_support as ws

    items = []
    if include_state_zero:
        # state() has no side effects beyond the origin nonce. Build its entire
        # expected result without running the transition or reading a corpus.
        row = _machine_receive_vector("machine-tx/state/zero", value=0, data=keccak(text="state()")[:4])
        row["expected"]["returndata"] = hexbytes(ws.word(ws.pq_state(ws.Config())))
        row["expected"]["frames"][0]["output"] = row["expected"]["returndata"]
        vectors.load_document(json.dumps(_machine_document(row)))
        items.append(row)
    with pytest.raises(RuntimeError) as caught:
        require_callvalue_matrix(items)
    entries = (
        "SEL_SPEND",
        "SEL_UPDATE_SPEND",
        "SEL_CONFIG",
        "SEL_PQ_CERT",
        "SEL_MIGRA",
        "SEL_PQ_SPEND",
        "SEL_PQ_MODULE",
        "SEL_PUBLISH",
        "SEL_INIT",
        "SEL_EXEC4337",
        "SEL_UPGRADE",
        "GLAUX_ENTRY",
        "ABI_VALIDATE_USER_OP",
        "ABI_IS_VALID_SIGNATURE",
        "ABI_SUPPORTS_INTERFACE",
        "ABI_STATE",
        "ABI_MODULE",
        "ABI_INIT_HASH",
        "ABI_PQ_ROOT",
        "ABI_IS_PQ_MODE",
        "ABI_ON_721",
        "ABI_ON_1155",
        "ABI_ON_1155_BATCH",
        "ABI_TOKENS_RECEIVED",
        "A_UNKNOWN",
        "ABI_DECODE_VALIDATION",
    )
    # Check the named cells without prescribing punctuation or surrounding prose.
    tokens = re.findall(r"[A-Za-z0-9_]+", str(caught.value))
    named_cells = set(zip(tokens, tokens[1:]))
    expected_missing = {(entry, value) for entry in entries for value in ("zero", "positive")}
    if include_state_zero:
        expected_missing.remove(("ABI_STATE", "zero"))
        assert ("ABI_STATE", "zero") not in named_cells
    assert expected_missing <= named_cells
