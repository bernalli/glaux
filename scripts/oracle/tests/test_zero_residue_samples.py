"""Fixed, independently signed inputs for the raw-curve zero-residue guard."""

import json
import re
from pathlib import Path

import pytest

from scripts.oracle.glaux_oracle import consts, encoding, k1, p256, signatures
from scripts.oracle.tests.support import ACCOUNT

FIXTURE = Path(__file__).with_name("fixtures") / "zero_residue_samples.json"
SOL = Path(__file__).resolve().parents[3] / "test" / "verify"
# Each curve has eight key/nonce pairs at 0 and n, and one of those pairs at 1 and n+1.
# Both s forms appear for every P-256 input.
TABLES = {
    "p256": ("GlauxVerifyP256.t.sol", "P256Case", 36),
    "secp256k1": ("GlauxVerifySecp256k1.t.sol", "K1Sample", 18),
}
PAIRS = {("1", "1"), ("2", "n-1"), ("n-1", "C"), ("2^255", "D"), ("A", "2^255"), ("B", "C"), ("A", "D"), ("B", "1")}
WORDS = ("h", "r", "s", "x", "y")
WORD = r"0x[0-9a-f]{64}"
LABEL = r"d=(\S+) k=(\S+) h=(0|n|1|n\+1) s=(low|high)"


def read_fixture():
    return json.loads(FIXTURE.read_text())


def assert_solidity_parity(curve, data, source=None):
    """Consume the whole Solidity array, including labels, field widths and separators."""
    filename, constructor, count = TABLES[curve]
    if source is None:
        source = (SOL / filename).read_text()
    (sha,) = re.findall(r"// Offline generator SHA-256: ([0-9a-f]{64})\n", source)
    assert sha == data["generator_sha256"]
    header = rf"function _guardSamples\(\) private pure returns \({constructor}\[{count}\] memory\)\s*{{\s*return \["
    (table,) = re.findall(header + r"(.*?)\];", source, re.DOTALL)
    values = [f"(?P<{field}>{WORD})" for field in WORDS]
    if curve == "secp256k1":
        values.append(r"(?P<v>27|28)")
    row_pattern = re.compile(rf"\s*// (?P<label>{LABEL})\s+{constructor}\(\s*" + r"\s*,\s*".join(values) + r"\s*\)")
    rows = []
    for literal in re.split(r"(?<=\))\s*,(?=\s*//)", table.strip()):
        match = row_pattern.fullmatch(literal)
        assert match, literal
        row = match.groupdict()
        if "v" in row:
            row["v"] = int(row["v"])
        rows.append(row)
    assert len(rows) == count
    assert len({row["label"] for row in rows}) == count
    assert len({tuple(row[f] for f in row if f != "label") for row in rows}) == count
    assert rows == data[curve]


@pytest.mark.parametrize("curve", TABLES)
def test_solidity_and_oracle_samples_match(curve):
    data = read_fixture()
    assert set(data) == {"generator_sha256", *TABLES}
    assert_solidity_parity(curve, data)


@pytest.mark.parametrize("curve", TABLES)
def test_sample_matrix(curve):
    """Bind the h+1 controls and s twins to the original public key and nonce point."""
    order = p256.N if curve == "p256" else k1.N
    digests = {"0": 0, "n": order, "1": 1, "n+1": order + 1}
    forms = ("low", "high") if curve == "p256" else ("low",)
    expected = {(d, k, h, form) for d, k in PAIRS for h in ("0", "n") for form in forms}
    expected.update(("A", "D", h, form) for h in ("1", "n+1") for form in forms)
    samples = {}
    for row in read_fixture()[curve]:
        d, k, h, form = re.fullmatch(LABEL, row["label"]).groups()
        assert int(row["h"], 16) == digests[h]
        s = int(row["s"], 16)
        assert (s <= order // 2) == (form == "low")
        samples[d, k, h, form] = row
    assert samples.keys() == expected
    for (d, k, h, form), row in samples.items():
        original = samples[d, k, "0", "low"]
        assert (row["x"], row["y"], row["r"]) == (original["x"], original["y"], original["r"])
        if h == "n":
            assert row["s"] == samples[d, k, "0", form]["s"]
        if form == "high":
            assert int(row["s"], 16) + int(samples[d, k, h, "low"]["s"], 16) == order


@pytest.mark.parametrize(("curve", "index"), [(c, i) for c, (_, _, size) in TABLES.items() for i in range(size)])
def test_guard_against_raw_backend(curve, index):
    row = read_fixture()[curve][index]
    h, r, s, x, y = (bytes.fromhex(row[field][2:]) for field in WORDS)
    if curve == "p256":
        kind, key, backend, order = consts.KIND_P256_RAW, x + y, p256, p256.N
    else:
        kind, backend, order = consts.KIND_SECP256K1_RAW, k1, k1.N
        key = k1.address_of_point(int.from_bytes(x, "big"), int.from_bytes(y, "big"))
        vs = (row["v"] - 27) << 255 | int.from_bytes(s, "big")
        s = vs.to_bytes(32, "big")
    sig = encoding.CurveSig(kind, r, s, b"", b"")
    assert backend.verify(key, h, r, s), row["label"]
    expected = int.from_bytes(h, "big") % order != 0
    assert signatures.verify(kind, key, h, sig, ACCOUNT) is expected, row["label"]


@pytest.mark.parametrize("curve", TABLES)
@pytest.mark.parametrize(
    "damage",
    [
        "duplicate",
        "missing field",
        "extra field",
        "short word",
        "long word",
        "uppercase word",
        "word as integer",
        "missing row",
        "extra row",
        "reordered",
        "changed s",
        "changed label",
    ],
)
def test_parity_rejects_damaged_fixture(curve, damage):
    data = read_fixture()
    rows = data[curve]
    if damage == "duplicate":
        rows[1] = rows[0]
    elif damage == "missing field":
        del rows[0]["y"]
    elif damage == "extra field":
        rows[0]["k"] = rows[0]["r"]
    elif damage == "short word":
        rows[0]["r"] = rows[0]["r"][:-2]
    elif damage == "long word":
        rows[0]["r"] += "00"
    elif damage == "uppercase word":
        rows[0]["r"] = "0x" + rows[0]["r"][2:].upper()
    elif damage == "word as integer":
        rows[0]["r"] = int(rows[0]["r"], 16)
    elif damage == "missing row":
        rows.pop()
    elif damage == "extra row":
        rows.append(dict(rows[-1]))
    elif damage == "reordered":
        rows[0], rows[1] = rows[1], rows[0]
    elif damage == "changed s":
        rows[0]["s"] = f"0x{int(rows[0]['s'], 16) ^ 1:064x}"
    else:
        rows[0]["label"] = rows[0]["label"].replace("s=low", "s=high")
    assert data != read_fixture()
    with pytest.raises(AssertionError):
        assert_solidity_parity(curve, data)


def solidity_rows(curve):
    """Split one Solidity file into the text before its table, the row literals and the text after it."""
    source = (SOL / TABLES[curve][0]).read_text()
    start = source.index("return [", source.index("function _guardSamples()")) + len("return [")
    end = source.index("];", start)
    rows = re.split(r"(?<=\)),(?=\s*//)", source[start:end])
    assert source == source[:start] + ",".join(rows) + source[end:]
    return source[:start], rows, source[end:]


@pytest.mark.parametrize("curve", TABLES)
@pytest.mark.parametrize(
    "damage",
    [
        "duplicate",
        "missing row",
        "extra row",
        "reordered",
        "missing label",
        "changed label",
        "missing word",
        "short word",
        "long word",
        "uppercase word",
        "changed s",
    ],
)
def test_parity_rejects_damaged_solidity_table(curve, damage):
    """The fixture is intact: every damage below is in the Solidity source alone."""
    head, rows, tail = solidity_rows(curve)
    intact = list(rows)
    assert len(rows) == TABLES[curve][2]
    if damage == "duplicate":
        rows[1] = rows[0]
    elif damage == "missing row":
        rows.pop()
    elif damage == "extra row":
        rows.append(rows[-1])
    elif damage == "reordered":
        rows[0], rows[1] = rows[1], rows[0]
    elif damage == "missing label":
        rows[0] = re.sub(r"// [^\n]*\n", "", rows[0], count=1)
    elif damage == "changed label":
        rows[0] = rows[0].replace("s=low", "s=high", 1)
    elif damage == "missing word":
        rows[0] = re.sub(rf"{WORD},\s*", "", rows[0], count=1)
    elif damage == "short word":
        rows[0] = re.sub(r"(0x[0-9a-f]{62})[0-9a-f]{2},", r"\1,", rows[0], count=1)
    elif damage == "long word":
        rows[0] = re.sub(rf"({WORD}),", r"\g<1>00,", rows[0], count=1)
    elif damage == "uppercase word":
        rows[0] = re.sub(
            r"0x(?=[0-9]*[a-f])[0-9a-f]{64}", lambda word: "0x" + word.group()[2:].upper(), rows[0], count=1
        )
    else:
        s = re.findall(WORD, rows[-1])[2]
        rows[-1] = rows[-1].replace(s, f"0x{int(s, 16) ^ 1:064x}")
    assert rows != intact
    with pytest.raises(AssertionError):
        assert_solidity_parity(curve, read_fixture(), head + ",".join(rows) + tail)


@pytest.mark.parametrize("curve", TABLES)
@pytest.mark.parametrize("damage", ["duplicate", "missing row"])
def test_parity_rejects_the_same_damage_in_both_copies(curve, damage):
    """Equal copies are not enough: the row count and the uniqueness of rows are checked on their own."""
    head, rows, tail = solidity_rows(curve)
    data = read_fixture()
    if damage == "duplicate":
        rows[1], data[curve][1] = rows[0], dict(data[curve][0])
    else:
        rows.pop()
        data[curve].pop()
    with pytest.raises(AssertionError):
        assert_solidity_parity(curve, data, head + ",".join(rows) + tail)
