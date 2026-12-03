"""Schema consistency checks pin both reason and exact field pointer."""

import copy
import json
from typing import Any

import pytest

from scripts.oracle.glaux_oracle import vectors
from scripts.oracle.glaux_oracle.errors import VectorFormatError
from scripts.oracle.tests import birth_vectors as v
from scripts.oracle.tests import test_vectors_format as old


def reject(doc: dict[str, Any], path: tuple[Any, ...], replacement: Any, reason: str = "INCONSISTENT") -> None:
    """Change exactly one field of an independently specified positive document."""
    damaged = copy.deepcopy(doc)
    parent = damaged
    for key in path[:-1]:
        parent = parent[key]
    parent[path[-1]] = replacement
    with pytest.raises(VectorFormatError) as caught:
        vectors.load_document(json.dumps(damaged))
    assert caught.value.reason == reason
    assert caught.value.pointer == old.pointer(path)


@pytest.mark.parametrize("op", v.NEW_OPS)
def test_new_vector_reader_positive_and_closed_nested_objects(op: str) -> None:
    """Every new object is accepted and each of its fields remains required and closed."""
    doc = v.document(op)
    vectors.load_document(json.dumps(doc))
    vectors.load_document(json.dumps(doc, sort_keys=True))
    for path, node in old.nodes(doc):
        if not isinstance(node, dict):
            continue
        damaged = copy.deepcopy(doc)
        target = old.get(damaged, path)
        target["unexpected"] = None
        with pytest.raises(VectorFormatError) as caught:
            vectors.load_document(json.dumps(damaged))
        assert (caught.value.reason, caught.value.pointer) == ("EXTRA_FIELD", old.pointer(path + ("unexpected",)))
        for field in node:
            damaged = copy.deepcopy(doc)
            del old.get(damaged, path)[field]
            with pytest.raises(VectorFormatError) as caught:
                vectors.load_document(json.dumps(damaged))
            assert (caught.value.reason, caught.value.pointer) == ("MISSING_FIELD", old.pointer(path + (field,)))


BASE = ("vectors", 0, "expected", "value")


@pytest.mark.parametrize(
    "op,path,replacement",
    [
        ("codec.reserveTail", ("mask",), "0x1"),
        ("codec.reserveTail", ("proofs",), []),
        ("codec.reserveTail", ("proofs", 0, "index"), "0x2"),
        ("codec.birthSegment", ("pqMask",), "0x1"),
        ("codec.birthSegment", ("pqProofs",), []),
        ("codec.birthSegment", ("curveProofs",), []),
        ("codec.birthSegment", ("curveProofs", 0, "slotHash"), "0x" + "00" * 32),
        ("codec.birthSegment", ("curveProofs", 0, "sig", "kind"), "0x4"),
        ("codec.certificate", ("newMask",), "0x1"),
        ("codec.certificate", ("proofs",), []),
        ("codec.entryPrefix", ("birthLen",), "0x0"),
        ("codec.entryPrefix", ("accountDataOffset",), "0x22"),
    ],
)
def test_S6_derived_masks_counts_indices_hashes_and_offsets(op: str, path: tuple[Any, ...], replacement: Any) -> None:
    """Each derived field identifies itself as the cause, not another schema error."""
    reject(v.document(op), BASE + path, replacement)


@pytest.mark.parametrize("offset", [0, 1, 37])
def test_S6_entry_end_and_account_offset_are_absolute(offset: int) -> None:
    """The reader includes pre.offset in both end fields."""
    doc = v.document("codec.entryPrefix", offset=offset)
    vectors.load_document(json.dumps(doc))
    end = int(doc["vectors"][0]["expected"]["end"], 16)
    reject(doc, ("vectors", 0, "expected", "end"), hex(end + 1))
    reject(doc, BASE + ("accountDataOffset",), hex(end + 1))
    reject(doc, BASE + ("birth",), None)


@pytest.mark.parametrize("mode_pq", [False, True])
def test_S6_certificate_exactly_one_opening_selected_by_mode(mode_pq: bool) -> None:
    """The inactive opening is null and the active opening is required."""
    doc = v.document("codec.certificate", mode_pq=mode_pq)
    active, inactive = ("pqOpening", "hashOpening") if mode_pq else ("hashOpening", "pqOpening")
    other = v.document("codec.certificate", mode_pq=not mode_pq)["vectors"][0]["expected"]["value"][inactive]
    reject(doc, BASE + (active,), None)
    reject(doc, BASE + (inactive,), other)


@pytest.mark.parametrize(
    "op,field", [("codec.reserveTail", "proofs"), ("codec.birthSegment", "pqProofs"), ("codec.certificate", "proofs")]
)
def test_S6_zero_masks_forbid_proofs(op: str, field: str) -> None:
    """Zero-mask objects cannot carry an apparently valid extra proof."""
    reject(v.document(op, pattern=0), BASE + (field,), [v.proof_value(0)])


@pytest.mark.parametrize("op", [1, 2, 3, 4])
def test_S6_update_old_opening_and_proofs_conditional(op: int) -> None:
    """Only conservative reserve updates carry an old PQ opening and proof list."""
    doc = old.conditional_document(op)
    value = doc["vectors"][0]["expected"]["value"]
    # The independent legacy document is extended locally; its schema construction
    # is not an invocation of the reader or any tested serializer.
    value["oldPqOpening"] = v.pq_value(0, (bytes(32),) * 4) if op == 4 else None
    value["reserveProofs"] = []
    if op == 4:
        reject(doc, BASE + ("oldPqOpening",), None)
    else:
        reject(doc, BASE + ("oldPqOpening",), v.pq_value(0, (bytes(32),) * 4))
        reject(doc, BASE + ("reserveProofs",), [v.proof_value(0)])


def test_S6_user_op_form_requires_null_selector_and_curve_mode() -> None:
    """The new signature form is distinct from both calldata and exact 1271 signatures."""
    from scripts.oracle.tests import birth_support as b
    from scripts.oracle.tests import support as s

    doc = old.document("codec.operation")
    row = doc["vectors"][0]
    row["calldata"] = v.hb(s.operation("WRAPPER") + b.grammar_birth())
    row["pre"] = {"form": "userOpSignature", "modePq": False}
    row["expected"] = {"status": "ok", "error": None, "selector": None}
    vectors.load_document(json.dumps(doc))
    reject(doc, ("vectors", 0, "expected", "selector"), "SEL_INIT")
    reject(doc, ("vectors", 0, "pre", "modePq"), True)


@pytest.mark.parametrize("defect", ["missing", "extra", "index", "zero-mask"])
def test_S6_update_reserve_proof_count_and_indices(defect: str) -> None:
    """The UpdateBlock-specific list must match its old-to-new positional reserve mask."""
    from scripts.oracle.tests import birth_support as b
    from scripts.oracle.tests import support as s

    doc = old.conditional_document(4)
    row = doc["vectors"][0]
    value = row["expected"]["value"]
    if defect == "zero-mask":
        reject(doc, BASE + ("reserveProofs",), [v.proof_value(0)])
        return
    raw = s.update(4, 0)[:-260] + b.reserve_tail((s.ZERO,) * 4, b.ids(3))
    row["calldata"] = v.hb(raw)
    row["expected"]["end"] = hex(len(raw))
    value["newKeyIds"] = list(map(v.hb, b.ids(3)))
    value["reserveProofs"] = [v.proof_value(0), v.proof_value(1)]
    if defect == "missing":
        reject(doc, BASE + ("reserveProofs",), [v.proof_value(0)])
    elif defect == "extra":
        reject(doc, BASE + ("reserveProofs",), [v.proof_value(0), v.proof_value(1), v.proof_value(2)])
    else:
        reject(doc, BASE + ("reserveProofs", 0, "index"), "0x2")


@pytest.mark.parametrize("op", v.NEW_OPS)
def test_new_vector_reader_wrong_types_and_numbers(op: str) -> None:
    """New fields keep the strict JSON types: no numbers, no container or boolean swaps."""
    doc = v.document(op)
    for path, value in old.nodes(doc):
        if not path or value is None:
            continue
        wrong = "wrong" if isinstance(value, (dict, list, bool)) else True
        for bad in (wrong, 1):
            old.reader_reject(old.mutate(doc, path, bad), "WRONG_TYPE", old.pointer(path))
