"""Independent preservation and coverage gates for regenerated vectors."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.oracle import gen_vectors
from scripts.oracle.tests import birth_vectors as v

ROOT = Path(__file__).resolve().parents[3]
CHANGED = {
    "codec.updateBlock",
    "codec.operation",
    "machine.tx",
    "digest.config",
    "digest.migra",
    "digest.pqModule",
    *v.NEW_OPS,
}
LOCK = json.loads((Path(__file__).parent / "fixtures" / "preserved_vectors.json").read_text())
FROZEN = LOCK["files"]
SIG_APPEND = LOCK["signatureAppend"]


def signature_append_matches(raw: bytes) -> bool:
    """Restore the original JSON footer on the literal prefix and pin each appended row in order."""
    historical = raw[: SIG_APPEND["prefixBytes"]] + b"\n  ]\n}\n"
    rows = json.loads(raw)["vectors"][SIG_APPEND["historicalCount"] :]
    appended = [
        {"id": row["id"], "sha256": "0x" + hashlib.sha256(json.dumps(row, separators=(",", ":")).encode()).hexdigest()}
        for row in rows
    ]
    historical_hash = "0x" + hashlib.sha256(historical).hexdigest()
    return historical_hash == SIG_APPEND["historicalSha256"] and appended == SIG_APPEND["appended"]


def preservation(tree: dict[str, bytes], *, current: bool = False) -> list[str]:
    """Compare path set, exact bytes via locked hashes, and complete manifest entries separately."""
    manifest = json.loads(tree["MANIFEST.json"])["files"]
    changed = CHANGED | ({"digest.config", "digest.migra", "digest.pqModule"} if current else set())
    entries = {x["path"]: x for x in manifest if x["op"] not in changed}
    locked = {x["path"]: x for x in FROZEN if x["op"] not in changed}
    actual = {
        path for path, raw in tree.items() if path != "MANIFEST.json" and json.loads(raw).get("op") not in changed
    }
    differences = ["paths"] if actual != set(locked) or set(entries) != set(locked) else []
    for path, expected in locked.items():
        if entries.get(path) != expected:
            differences.append("manifest:" + path)
        if path not in tree or "0x" + hashlib.sha256(tree[path]).hexdigest() != expected["sha256"]:
            differences.append("bytes:" + path)
    sig_path = SIG_APPEND["path"]
    if sig_path in tree and not signature_append_matches(tree[sig_path]):
        differences.append("append:" + sig_path)
    return differences


def frozen_tree() -> dict[str, bytes]:
    """Load only corpus files, with the frozen expected entries independent of the live manifest."""
    paths = [x["path"] for x in FROZEN]
    return {
        **{path: (ROOT / "test" / "vectors" / path).read_bytes() for path in paths},
        "MANIFEST.json": json.dumps({"files": FROZEN}).encode(),
    }


def committed_tree(base: Path = ROOT / "test" / "vectors") -> dict[str, bytes]:
    """Read every declared corpus file, including the exact manifest bytes."""
    manifest = (base / "MANIFEST.json").read_bytes()
    paths = [row["path"] for row in json.loads(manifest)["files"]]
    return {"MANIFEST.json": manifest, **{path: (base / path).read_bytes() for path in paths}}


def test_committed_tree_ignores_unlisted_file(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("outside the corpus")
    manifest = b'{"files":[{"path":"row.json"}]}'
    (tmp_path / "MANIFEST.json").write_bytes(manifest)
    (tmp_path / "row.json").write_bytes(b"{}")
    assert committed_tree(tmp_path) == {"row.json": b"{}", "MANIFEST.json": manifest}


def test_committed_tree_requires_every_declared_file(tmp_path: Path) -> None:
    (tmp_path / "MANIFEST.json").write_text('{"files":[{"path":"missing.json"}]}')
    with pytest.raises(FileNotFoundError, match="missing.json"):
        committed_tree(tmp_path)


def test_preservation_frozen_parent_exact_paths_bytes_and_entries() -> None:
    """All untouched operation families retain the frozen identity in the committed corpus."""
    assert preservation(committed_tree()) == []


def test_signature_append_detects_prefix_bytes_row_order_and_verdict_changes() -> None:
    raw = (ROOT / "test" / "vectors" / SIG_APPEND["path"]).read_bytes()
    assert signature_append_matches(raw)
    assert not signature_append_matches(b" " + raw)
    doc = json.loads(raw)
    rows = doc["vectors"]
    rows[-1], rows[-2] = rows[-2], rows[-1]
    assert not signature_append_matches(json.dumps(doc, indent=2).encode())
    rows[-1], rows[-2] = rows[-2], rows[-1]
    rows[-1]["expected"]["valid"] = not rows[-1]["expected"]["valid"]
    assert not signature_append_matches(json.dumps(doc, indent=2).encode())


@pytest.mark.parametrize(
    "damage", ["historical-verdict", "historical-order", "extra-row", "dropped-row", "duplicate-id"]
)
def test_signature_append_rejects_historical_and_row_set_changes(damage: str) -> None:
    """A rewritten historical row and any change of the appended row set fail while the JSON stays well formed."""
    raw = (ROOT / "test" / "vectors" / SIG_APPEND["path"]).read_bytes()
    doc = json.loads(raw)
    rows = doc["vectors"]
    assert (json.dumps(doc, indent=2) + "\n").encode() == raw  # The rendering below changes only what it names.
    if damage == "historical-verdict":
        rows[0]["expected"]["valid"] = not rows[0]["expected"]["valid"]
    elif damage == "historical-order":
        rows[0], rows[1] = rows[1], rows[0]
    elif damage == "extra-row":
        rows.append({**rows[-1], "id": rows[-1]["id"] + "-again"})
    elif damage == "dropped-row":
        rows.pop()
    else:
        rows[-1]["id"] = rows[-2]["id"]
    assert not signature_append_matches((json.dumps(doc, indent=2) + "\n").encode())


def test_signature_append_truncated_file_is_an_error() -> None:
    """A truncated file never counts as a match: the JSON load fails first."""
    raw = (ROOT / "test" / "vectors" / SIG_APPEND["path"]).read_bytes()
    with pytest.raises(ValueError):
        signature_append_matches(raw[: SIG_APPEND["prefixBytes"]])


@pytest.mark.parametrize("damage", ["both-copies", "missing", "additional", "manifest"])
def test_preservation_fails_even_when_regeneration_matches(damage: str) -> None:
    """Mutating both generated and committed copies cannot defeat the independent preservation gate."""
    generated = frozen_tree()
    path = FROZEN[0]["path"]
    manifest = copy.deepcopy(FROZEN)
    if damage == "both-copies":
        generated[path] += b"\n"
        manifest[0]["sha256"] = "0x" + hashlib.sha256(generated[path]).hexdigest()
    elif damage == "missing":
        generated.pop(path)
        manifest.pop(0)
    elif damage == "additional":
        extra = path.removesuffix(".json") + "-additional.json"
        generated[extra] = generated[path]
        manifest.append({**manifest[0], "path": extra})
    else:
        manifest[0]["seed"] = "0x1"
    generated["MANIFEST.json"] = json.dumps({"files": manifest}).encode()
    committed = dict(generated)
    assert generated == committed  # Reproducibility is deliberately satisfied.
    found = preservation(generated)
    assert found
    assert ("paths" in found) == (damage in ("missing", "additional"))
    if damage == "both-copies":
        assert "bytes:" + path in found and "manifest:" + path in found


@pytest.fixture(scope="module")
def generated() -> dict[str, bytes]:
    """Run the public generator without replacing any of its functions."""
    return gen_vectors.generate_tree()


@pytest.mark.parametrize("op", v.NEW_OPS)
def test_generator_has_each_new_operation(generated: dict[str, bytes], op: str) -> None:
    """No newly required operation may disappear behind otherwise reproducible output."""
    docs = [json.loads(raw) for path, raw in generated.items() if path != "MANIFEST.json"]
    matches = [doc for doc in docs if doc.get("op") == op]
    assert matches, f"Missing required operation: {op}"
    assert sum(len(doc["vectors"]) for doc in matches) > 0


def test_generator_preserves_frozen_unaffected_corpus(generated: dict[str, bytes]) -> None:
    """Regeneration must preserve untouched paths, bytes and every manifest field."""
    assert preservation(generated, current=True) == []


@pytest.mark.parametrize(
    "op,field,wanted",
    [
        ("codec.pqProofs", "mask", set(range(16))),
        ("codec.birthSegment", "pqMask", set(range(16))),
        ("codec.certificate", "newMask", set(range(16))),
    ],
)
def test_generator_S5_complete_mask_classes(generated: dict[str, bytes], op: str, field: str, wanted: set[int]) -> None:
    """Coverage is inferred from input or independently constrained values, never vector ids."""
    rows = [
        row
        for path, raw in generated.items()
        if path != "MANIFEST.json"
        for doc in [json.loads(raw)]
        if doc.get("op") == op
        for row in doc["vectors"]
    ]
    seen = set()
    for row in rows:
        if row["expected"]["status"] == "ok":
            source = row["pre"] if field == "mask" else row["expected"]["value"]
            seen.add(int(source[field], 16))
    assert seen == wanted, f"Missing mask classes for {op}: {wanted - seen}"


def test_generator_S5_patterns_kinds_offsets_modes(generated: dict[str, bytes]) -> None:
    """The required positive Cartesian classes are present, including nonzero framing offsets."""
    from itertools import product

    rows: dict[str, list[dict[str, Any]]] = {op: [] for op in v.NEW_OPS}
    for path, raw in generated.items():
        if path == "MANIFEST.json":
            continue
        doc = json.loads(raw)
        if doc.get("op") in rows:
            rows[doc["op"]].extend(x for x in doc["vectors"] if x["expected"].get("status") == "ok")

    def mask(values: list[str]) -> int:
        return sum(1 << i for i, value in enumerate(values) if int(value, 16))

    patterns = {
        (mask(x["expected"]["value"]["oldPqOpening"]["keyIds"]), mask(x["expected"]["value"]["newKeyIds"]))
        for x in rows["codec.reserveTail"]
    }
    assert patterns == set(product(range(16), repeat=2))
    kinds = {
        tuple(int(p["kind"], 16) for p in x["expected"]["value"]["proofs"]) for x in rows["codec.birthCurveProofs"]
    }
    assert kinds == {ks for n in (3, 4) for ks in product(range(1, 5), repeat=n)}
    for op in ("codec.pqProofs", "codec.entryPrefix"):
        assert {0, 1, 37} <= {int(x["pre"]["offset"], 16) for x in rows[op]}
    assert {x["pre"]["modePq"] for x in rows["codec.certificate"]} == {False, True}


def test_generator_callvalue_matrix_has_twenty_six_entries() -> None:
    """The public coverage guard must report both missing cells of the new decoder view."""
    from scripts.oracle.gen_machine import require_callvalue_matrix

    with pytest.raises(RuntimeError) as caught:
        require_callvalue_matrix([])
    tokens = str(caught.value)
    assert "ABI_DECODE_VALIDATION" in tokens
    for entry in (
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
        "GLAUX_ENTRY",
        "ABI_VALIDATE_USER_OP",
        "ABI_IS_VALID_SIGNATURE",
        "ABI_SUPPORTS_INTERFACE",
        "ABI_STATE",
        "ABI_MODULE",
        "ABI_INIT_HASH",
        "ABI_PQ_ROOT",
        "ABI_ON_721",
        "ABI_ON_1155",
        "ABI_ON_1155_BATCH",
        "ABI_TOKENS_RECEIVED",
        "A_UNKNOWN",
        "ABI_DECODE_VALIDATION",
    ):
        assert entry in tokens
    assert "SEL_UPGRADE" in tokens
    assert "ABI_IS_PQ_MODE" in tokens


def _rows(generated: dict[str, bytes], op: str, status: str) -> list[dict[str, Any]]:
    """Collect the vectors of one operation with one expected status."""
    return [
        row
        for path, raw in generated.items()
        if path != "MANIFEST.json"
        for doc in [json.loads(raw)]
        if doc.get("op") == op
        for row in doc["vectors"]
        if row["expected"]["status"] == status
    ]


def _body(row: dict[str, Any]) -> bytes:
    """Strip the framing offset from a codec vector input."""
    data = bytes.fromhex(row["calldata"][2:])
    return data[int(row["pre"].get("offset", "0x0"), 16) :]


def test_generator_S5_required_negative_classes(generated: dict[str, bytes]) -> None:
    """Required rejection classes are present, inferred from inputs rather than vector ids."""
    from scripts.oracle.tests import birth_support as b

    found = set()
    for row in _rows(generated, "codec.pqProofs", "error"):
        mask, body = int(row["pre"]["mask"], 16), _body(row)
        for position, bit in enumerate(b.bits(mask)):
            at = position * b.PROOF_LEN
            if len(body) <= at:
                break
            if body[at] != bit:
                found.add((mask, position, body[at]))
                break
    wanted = {
        (m, p, x) for m in range(1, 16) for p, bit in enumerate(b.bits(m)) for x in (*range(4), 4, 255) if x != bit
    }
    assert wanted <= found, f"Missing index mutations: {sorted(wanted - found)[:8]}"
    segments = {
        _body(r)[: int(r["expected"]["end"], 16) - int(r["pre"]["offset"], 16)]
        for r in _rows(generated, "codec.birthSegment", "ok")
    }
    minimum = {x for x in segments if len(x) == 516}
    assert minimum, "Missing the 516-byte minimum birth segment"
    errors = [_body(r) for r in _rows(generated, "codec.birthSegment", "error")]
    assert set(range(516)) <= {len(x) for x in errors if any(m.startswith(x) for m in minimum)}
    heads = {len(x) for x in map(_body, _rows(generated, "codec.entryPrefix", "error")) if len(x) < 34}
    assert heads == set(range(34))
