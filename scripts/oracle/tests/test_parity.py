"""Failure modes of the parity gate `scripts/tools/run_parity.py`, on synthetic trees.

Every test builds its own tree in a temporary directory: a manifest, a few vector
files of every covered group (their `expected` computed by the oracle, so that the
oracle's strict reader accepts them), a `machine` entry whose file is not JSON (the
group is skipped by name), a run opened by phase prepare, and the result files
that a correct Solidity writer produces. Unless a test says otherwise, the
generator check of phase prepare is a stub; everything else is the real gate.
"""

import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from scripts.oracle import gen_vectors
from scripts.oracle.glaux_oracle import consts, encoding, vectors
from scripts.oracle.glaux_oracle.encoding import Call, Calls
from scripts.oracle.tests.test_signatures import ACCOUNT, D, signed
from scripts.tools import run_parity

TOOL = "run_parity"
Json = dict[str, Any]
#: Byte strings longer than this are written by the Solidity side as `{"sha256", "length"}`.
INLINE_LIMIT = 256
SIG_PATH = "sig/sig-verify.json"
SKIPPED_PATH = "machine/machine-tx.json"
SKIPPED_BYTES = b"never read: the machine group is skipped by name\n"
PER_OP_EQUAL = [
    "codec.calls: 1 compared, 0 differ",
    "codec.curveSig: 1 compared, 0 differ",
    "codec.hdr: 3 compared, 0 differ",
    "codec.operation: 2 compared, 0 differ",
    "commit.keyId: 2 compared, 0 differ",
    "digest.clientDataJson: 2 compared, 0 differ",
    "sig.verify: 8 compared, 0 differ",
    "state.decode: 2 compared, 0 differ",
]
SUMMARY = "9 files, 21 vectors (codec 5, commit 1, state 1, digest 1, sig 1)"


# ---------------------------------------------------------------------------
# Synthetic vectors, manifest and result files.
# ---------------------------------------------------------------------------


def hx(value: int) -> str:
    """A uintN in the vector encoding."""
    return vectors.hex_uint(value)


def hb(value: bytes) -> str:
    """A byte string in the vector encoding."""
    return vectors.hex_bytes(value)


def codec_vector(vid: str, op: str, data: bytes, offset: int = 0, kind: int | None = None) -> Json:
    """An element vector whose `expected` is the oracle's verdict."""
    pre = {"offset": hx(offset)} if kind is None else {"offset": hx(offset), "kind": hx(kind)}
    expected = gen_vectors.codec_expected(op, data, offset, kind)
    return {"id": vid, "op": op, "calldata": hb(data), "pre": pre, "ctx": {}, "expected": expected}


def operation_vector(vid: str, data: bytes, form: str) -> Json:
    """A `codec.operation` vector whose `expected` is the oracle's verdict."""
    pre = {"form": form, "modePq": False}
    expected = gen_vectors.operation_expected(data, form, False)
    return {"id": vid, "op": "codec.operation", "calldata": hb(data), "pre": pre, "ctx": {}, "expected": expected}


def pure_vector(vid: str, op: str, pre: Json) -> Json:
    """A pure vector whose `expected` is the oracle's result."""
    return {"id": vid, "op": op, "calldata": "0x", "pre": pre, "ctx": {}, "expected": vectors.pure_expected(op, pre)}


def vector_file(op: str, items: list[Json]) -> Json:
    """A vector document."""
    return {"format": "glaux.vectors/1", "op": op, "seed": hx(gen_vectors.seed_of(op)), "vectors": items}


def signature_vectors() -> list[Json]:
    """Independent signatures of all four kinds, each with a wrong-digest twin."""
    items = []
    for kind in range(1, 5):
        key, sig = signed(kind)
        for valid in (True, False):
            digest = D if valid else bytes([D[0] ^ 1]) + D[1:]
            pre = gen_vectors.sig_pre(kind, key, digest, sig, ACCOUNT)
            item = pure_vector(f"sig-verify/kind{kind}/{'valid' if valid else 'invalid'}", "sig.verify", pre)
            assert item["expected"] == {"valid": valid}
            items.append(item)
    return items


def corpus() -> dict[str, Json]:
    """The covered vector files of a synthetic tree, by manifest path."""
    long_calls = Calls((Call(b"\x11" * 20, 5, 1_000_000, b"\xab" * 300),))
    calls_data = b"".join(raw for _, raw in encoding.layout(long_calls))
    spend = consts.SELECTORS_BY_NAME["SEL_SPEND"]
    zero_word, ones_word = hb(bytes(32)), hb(b"\xff" * 32)
    return {
        "codec/codec-calls.json": vector_file(
            "codec.calls", [codec_vector("codec-calls/long-data", "codec.calls", calls_data)]
        ),
        "codec/codec-curveSig.json": vector_file(
            "codec.curveSig", [codec_vector("codec-curvesig/k1", "codec.curveSig", bytes(range(64)), kind=1)]
        ),
        "codec/codec-hdr.json": vector_file(
            "codec.hdr",
            [
                codec_vector("codec-hdr/a", "codec.hdr", b"\x04"),
                codec_vector("codec-hdr/high-bit", "codec.hdr", b"\xe4"),
                codec_vector("codec-hdr/offset", "codec.hdr", b"\xff\x09", offset=1),
            ],
        ),
        "codec/codec-operation-1.json": vector_file(
            "codec.operation", [operation_vector("codec-operation/spend-cut", spend + b"\x00" * 3, "calldata")]
        ),
        "codec/codec-operation-2.json": vector_file(
            "codec.operation", [operation_vector("codec-operation/wrapper-cut", b"\x01\x02", "wrapperSignature")]
        ),
        "commit/commit-keyId.json": vector_file(
            "commit.keyId",
            [
                pure_vector("commit-keyid/zero", "commit.keyId", {"pk": zero_word}),
                pure_vector("commit-keyid/ones", "commit.keyId", {"pk": ones_word}),
            ],
        ),
        "digest/digest-clientDataJson.json": vector_file(
            "digest.clientDataJson",
            [
                pure_vector(
                    "digest-clientdatajson/short", "digest.clientDataJson", {"digest": zero_word, "fields": "0x"}
                ),
                pure_vector(
                    "digest-clientdatajson/long",
                    "digest.clientDataJson",
                    {"digest": ones_word, "fields": hb(b"a" * 300)},
                ),
            ],
        ),
        SIG_PATH: vector_file("sig.verify", signature_vectors()),
        "state/state-decode.json": vector_file(
            "state.decode",
            [
                pure_vector("state-decode/zero", "state.decode", {"st": "0x0"}),
                pure_vector("state-decode/mode-pq", "state.decode", {"st": hx(1 << 56)}),
            ],
        ),
    }


def sha256_hex(raw: bytes) -> str:
    """SHA-256 as `0x` + 64 hex digits."""
    return "0x" + hashlib.sha256(raw).hexdigest()


def write_json(path: Path, document: Any) -> None:
    """Write one JSON document, creating its directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def solidity_form(node: Any) -> Any:
    """What a correct Solidity writer writes for an expected value: long byte strings as SHA-256 and length."""
    if isinstance(node, dict):
        return {name: solidity_form(value) for name, value in node.items()}
    if isinstance(node, list):
        return [solidity_form(value) for value in node]
    if isinstance(node, str) and node.startswith("0x") and len(node) > 2 + 2 * INLINE_LIMIT:
        raw = bytes.fromhex(node[2:])
        return {"sha256": sha256_hex(raw), "length": hx(len(raw))}
    return node


class Tree:
    """A synthetic repository tree with its vector files and result files."""

    def __init__(self, root: Path) -> None:
        """Start from the default corpus, not yet written."""
        self.root = root
        self.documents = corpus()

    @property
    def vector_dir(self) -> Path:
        """`test/vectors` of the tree."""
        return self.root / "test" / "vectors"

    def run_dir(self, nonce: str) -> Path:
        """The result directory of a run."""
        return self.vector_dir / "solidity_out" / nonce

    def manifest_entries(self) -> list[Json]:
        """Manifest entries of the files on disk, sorted by path, the skipped `machine` file included."""
        entries = []
        for path, document in self.documents.items():
            raw = (self.vector_dir / path).read_bytes()
            entries.append(
                {
                    "path": path,
                    "sha256": sha256_hex(raw),
                    "seed": document["seed"],
                    "op": document["op"],
                    "count": hx(len(document["vectors"])),
                }
            )
        entries.append(
            {
                "path": SKIPPED_PATH,
                "sha256": sha256_hex(SKIPPED_BYTES),
                "seed": "0x1",
                "op": "machine.tx",
                "count": "0x1",
            }
        )
        return sorted(entries, key=lambda entry: entry["path"])

    def write(self, edit: Callable[[list[Json]], None] | None = None) -> None:
        """Write the vector files, the skipped file and the manifest (after `edit` of its entries)."""
        for path, document in self.documents.items():
            write_json(self.vector_dir / path, document)
        (self.vector_dir / SKIPPED_PATH).parent.mkdir(parents=True, exist_ok=True)
        (self.vector_dir / SKIPPED_PATH).write_bytes(SKIPPED_BYTES)
        entries = self.manifest_entries()
        if edit is not None:
            edit(entries)
        write_json(self.vector_dir / "MANIFEST.json", {"format": "glaux.manifest/1", "files": entries})

    def write_results(
        self, nonce: str, result_of: Callable[[Json], Any] | None = None, skip: tuple[str, ...] = ()
    ) -> None:
        """Write the result file of every covered file (except `skip`), as a correct Solidity writer would."""
        for path, document in self.documents.items():
            if path in skip:
                continue
            raw = (self.vector_dir / path).read_bytes()
            results = [
                {"id": item["id"], "result": solidity_form(item["expected"]) if result_of is None else result_of(item)}
                for item in document["vectors"]
            ]
            output = {
                "format": "glaux.solidity-out/1",
                "run": nonce,
                "op": document["op"],
                "source": {"path": path, "sha256": sha256_hex(raw)},
                "results": results,
            }
            write_json(self.run_dir(nonce) / path, output)

    def edit_result(self, nonce: str, path: str, edit: Callable[[Json], None]) -> None:
        """Rewrite one result file after `edit` of its document."""
        target = self.run_dir(nonce) / path
        document = json.loads(target.read_text(encoding="utf-8"))
        edit(document)
        write_json(target, document)


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, list[str], list[str]]:
    """Run the gate in process: `(rc, stdout lines, stderr lines)`."""
    rc = run_parity.main(argv)
    captured = capsys.readouterr()
    assert type(rc) is int
    return rc, captured.out.splitlines(), captured.err.splitlines()


@pytest.fixture
def generator_calls(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Replace the generator check of phase prepare by a stub that records its root."""
    calls: list[Path] = []
    monkeypatch.setattr(run_parity, "check_generator", calls.append)
    return calls


@pytest.fixture
def tree(tmp_path: Path, generator_calls: list[Path]) -> Tree:
    """A written synthetic tree with the generator check stubbed."""
    synthetic = Tree(tmp_path / "repo")
    synthetic.write()
    return synthetic


def prepare(tree: Tree, capsys: pytest.CaptureFixture[str]) -> str:
    """Run phase prepare on `tree`; return the nonce it prints."""
    rc, out, err = run(["prepare", "--root", str(tree.root)], capsys)
    assert (rc, err) == (0, [])
    assert len(out) == 1
    return out[0].rsplit(" ", 1)[1]


def compare(tree: Tree, nonce: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, list[str], list[str]]:
    """Run phase compare on `tree`."""
    return run(["compare", "--run", nonce, "--root", str(tree.root)], capsys)


def ready(tree: Tree, capsys: pytest.CaptureFixture[str]) -> str:
    """Open a run and write correct result files; return the nonce."""
    nonce = prepare(tree, capsys)
    tree.write_results(nonce)
    return nonce


def assert_error(result: tuple[int, list[str], list[str]], code: str, detail: str) -> None:
    """Return code 2, nothing on stdout, exactly one stderr line `<tool>: <code>: <detail...>`."""
    rc, out, err = result
    assert rc == 2
    assert out == []
    assert len(err) == 1
    assert err[0].startswith(f"{TOOL}: {code}: {detail}"), err


def findings(result: tuple[int, list[str], list[str]], expected_rc: int = 1) -> list[str]:
    """Check the exit status and return diagnostics without their protocol prefix."""
    rc, _, err = result
    assert rc == expected_rc
    assert err[-1] == f"{TOOL}: FAIL {len(err) - 1} findings"
    return [line.removeprefix(f"{TOOL}: ") for line in err[:-1]]


# ---------------------------------------------------------------------------
# Phase prepare.
# ---------------------------------------------------------------------------


def test_prepare_opens_a_fresh_empty_run(
    tree: Tree, generator_calls: list[Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Prepare checks the generator, prints the summary and the nonce, creates the run and CURRENT.json."""
    rc, out, err = run(["prepare", "--root", str(tree.root)], capsys)
    assert (rc, err) == (0, [])
    nonce = out[0].rsplit(" ", 1)[1]
    assert out == [f"{TOOL}: prepare: {SUMMARY}; run {nonce}"]
    assert len(nonce) == 34 and nonce.startswith("0x") and int(nonce, 16) >= 0
    assert generator_calls == [tree.root]
    assert tree.run_dir(nonce).is_dir()
    assert list(tree.run_dir(nonce).iterdir()) == []
    current = json.loads((tree.vector_dir / "solidity_out" / "CURRENT.json").read_text(encoding="utf-8"))
    assert current == {"format": "glaux.parity-run/1", "run": nonce}


def test_prepare_twice_opens_two_distinct_runs(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Each prepare draws a new nonce; CURRENT.json names the last one."""
    first, second = prepare(tree, capsys), prepare(tree, capsys)
    assert first != second
    assert tree.run_dir(first).is_dir() and tree.run_dir(second).is_dir()
    current = json.loads((tree.vector_dir / "solidity_out" / "CURRENT.json").read_text(encoding="utf-8"))
    assert current["run"] == second


def test_prepare_skips_the_machine_group_by_name(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """The `machine` file is not JSON, and then absent: neither is an error, because it is never read."""
    prepare(tree, capsys)
    (tree.vector_dir / SKIPPED_PATH).unlink()
    prepare(tree, capsys)


def fake_generator(root: Path, rc: int, stderr: str) -> None:
    """A generator that requires exactly `--check`, prints `stderr` and exits `rc`."""
    script = root / "scripts" / "oracle" / "gen_vectors.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(
        f"import sys\nif sys.argv[1:] != ['--check']:\n    sys.exit(3)\nsys.stderr.write({stderr!r})\nsys.exit({rc})\n",
        encoding="utf-8",
    )


def test_prepare_runs_the_generator_check_and_requires_rc_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real generator check: rc 0 passes; rc 1 is a freshness error naming the first differing path."""
    synthetic = Tree(tmp_path / "repo")
    synthetic.write()
    fake_generator(synthetic.root, 0, "")
    rc, out, err = run(["prepare", "--root", str(synthetic.root)], capsys)
    assert (rc, err, len(out)) == (0, [], 1)
    fake_generator(
        synthetic.root, 1, "gen_vectors: differs: codec/codec-hdr.json\ngen_vectors: differs: MANIFEST.json\n"
    )
    result = run(["prepare", "--root", str(synthetic.root)], capsys)
    assert_error(result, "STALE_VECTORS", "gen_vectors.py --check exited 1: gen_vectors: differs: codec/codec-hdr.json")
    fake_generator(synthetic.root, 2, "")
    assert_error(
        run(["prepare", "--root", str(synthetic.root)], capsys), "STALE_VECTORS", "gen_vectors.py --check exited 2"
    )


def test_prepare_without_a_generator_is_an_environment_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No generator, no run: nothing is created under solidity_out."""
    synthetic = Tree(tmp_path / "repo")
    synthetic.write()
    assert_error(
        run(["prepare", "--root", str(synthetic.root)], capsys), "ENVIRONMENT", "scripts/oracle/gen_vectors.py"
    )
    assert not (synthetic.vector_dir / "solidity_out").exists()


def drop_state(entries: list[Json]) -> None:
    """Remove the `state` entries from the manifest."""
    entries[:] = [entry for entry in entries if not entry["path"].startswith("state/")]


def set_entry(path: str, name: str, value: str) -> Callable[[list[Json]], None]:
    """A manifest edit that sets one field of one entry."""

    def edit(entries: list[Json]) -> None:
        for entry in entries:
            if entry["path"] == path:
                entry[name] = value

    return edit


def skip_state_group(tree: Tree) -> None:
    """No `state` file on disk and none in the manifest."""
    (tree.vector_dir / "state" / "state-decode.json").unlink()
    tree.documents.pop("state/state-decode.json")
    tree.write()


def wrong_count(tree: Tree) -> None:
    """The manifest count of a file is not its number of vectors."""
    tree.write(set_entry("codec/codec-hdr.json", "count", "0x4"))


def zero_count(tree: Tree) -> None:
    """A covered file with no vector, listed with count zero."""
    tree.documents["codec/codec-hdr.json"]["vectors"].clear()
    tree.write()


def other_sha256(tree: Tree) -> None:
    """The manifest hash of a file is not the hash of its bytes."""
    tree.write(set_entry("commit/commit-keyId.json", "sha256", "0x" + "00" * 32))


def other_op(tree: Tree) -> None:
    """A well-formed file of another op id under the path of `codec.hdr`."""
    other = vector_file("codec.validUntil", [codec_vector("codec-validuntil/zero", "codec.validUntil", bytes(5))])
    tree.documents["codec/codec-hdr.json"] = other
    tree.write(set_entry("codec/codec-hdr.json", "op", "codec.hdr"))


def unlisted_file(tree: Tree) -> None:
    """A file in a covered group directory that the manifest does not list."""
    (tree.vector_dir / "digest" / "digest-extra.json").write_text("{}\n", encoding="utf-8")


def missing_file(tree: Tree) -> None:
    """A listed covered file that is not on disk."""
    (tree.vector_dir / "codec" / "codec-curveSig.json").unlink()


def duplicate_id(tree: Tree) -> None:
    """Two covered files share a vector id."""
    tree.documents["state/state-decode.json"]["vectors"][0]["id"] = "commit-keyid/zero"
    tree.write()


COVERAGE_CASES: list[tuple[Callable[[Tree], None], str, str]] = [
    (skip_state_group, "COVERAGE", "group 'state': the manifest lists no file"),
    (wrong_count, "COVERAGE", "codec/codec-hdr.json: 3 vectors, the manifest count is 0x4"),
    (zero_count, "COVERAGE", "codec/codec-hdr.json: the manifest count is zero"),
    (other_sha256, "COVERAGE", "commit/commit-keyId.json: the SHA-256 differs from the manifest"),
    (other_op, "COVERAGE", "codec/codec-hdr.json: op 'codec.validUntil', the manifest says 'codec.hdr'"),
    (unlisted_file, "COVERAGE", "digest/digest-extra.json: not listed in the manifest"),
    (missing_file, "COVERAGE", "codec/codec-curveSig.json: listed in the manifest, missing"),
    (
        duplicate_id,
        "COVERAGE",
        "state/state-decode.json: vector id 'commit-keyid/zero' repeats an id of commit/commit-keyId.json",
    ),
]


@pytest.mark.parametrize(
    ("damage", "code", "detail"), COVERAGE_CASES, ids=[case[0].__name__ for case in COVERAGE_CASES]
)
def test_prepare_rejects_vector_files_that_break_the_coverage_rules(
    tree: Tree, capsys: pytest.CaptureFixture[str], damage: Callable[[Tree], None], code: str, detail: str
) -> None:
    """Every coverage rule, one defect at a time: an input error (rc 2), and no run is opened."""
    damage(tree)
    assert_error(run(["prepare", "--root", str(tree.root)], capsys), code, detail)
    assert not (tree.vector_dir / "solidity_out").exists()


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('{"format": "glaux.vectors/1", "format": "glaux.vectors/1"}\n', "DUPLICATE_KEY"),
        ('{"format": "glaux.vectors/1", "op": NaN}\n', "NON_FINITE"),
        ('{"format": "glaux.vectors/1"} {}\n', "INVALID_JSON"),
        ('{"format": "glaux.vectors/1", "op": "codec.hdr", "seed": 1, "vectors": []}\n', "WRONG_TYPE"),
    ],
)
@pytest.mark.parametrize("path", ["codec/codec-hdr.json", SIG_PATH])
def test_prepare_reads_covered_files_with_the_strict_reader(
    tree: Tree, capsys: pytest.CaptureFixture[str], text: str, reason: str, path: str
) -> None:
    """Duplicate keys, NaN, trailing data and JSON numbers in a covered file (manifest hash updated) are errors."""
    (tree.vector_dir / path).write_text(text, encoding="utf-8")
    raw = text.encode("utf-8")
    write_json(
        tree.vector_dir / "MANIFEST.json",
        {
            "format": "glaux.manifest/1",
            "files": [
                {**entry, "sha256": sha256_hex(raw)} if entry["path"] == path else entry
                for entry in json.loads((tree.vector_dir / "MANIFEST.json").read_text(encoding="utf-8"))["files"]
            ],
        },
    )
    assert_error(run(["prepare", "--root", str(tree.root)], capsys), "VECTORS", f"{path}: {reason}")


# ---------------------------------------------------------------------------
# Phase compare: equal outputs.
# ---------------------------------------------------------------------------


def test_compare_equal_outputs_is_zero(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Correct result files: rc 0, one report line per op id in manifest order, then the summary."""
    nonce = ready(tree, capsys)
    rc, out, err = compare(tree, nonce, capsys)
    assert (rc, err) == (0, [])
    assert out == [f"{TOOL}: {line}" for line in PER_OP_EQUAL] + [
        f"{TOOL}: compare: run {nonce}: {SUMMARY}, no difference"
    ]


def test_synthetic_outputs_exercise_both_byte_forms(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """The corpus holds long byte strings at the top of a value and nested in an array, and short ones."""
    nonce = ready(tree, capsys)
    cdj = json.loads((tree.run_dir(nonce) / "digest/digest-clientDataJson.json").read_text(encoding="utf-8"))
    assert type(cdj["results"][0]["result"]["value"]) is str
    assert cdj["results"][1]["result"]["value"]["length"] == hx(382)
    calls = json.loads((tree.run_dir(nonce) / "codec/codec-calls.json").read_text(encoding="utf-8"))
    assert calls["results"][0]["result"]["value"]["calls"][0]["data"]["length"] == hx(300)


def live_result(item: Json) -> Any:
    """The oracle's result for a vector, recomputed from its inputs, in the Solidity output form."""
    data, pre = bytes.fromhex(item["calldata"][2:]), item["pre"]
    if item["op"] == "codec.operation":
        result = gen_vectors.operation_expected(data, pre["form"], pre["modePq"])
    elif item["op"].startswith("codec."):
        kind = int(pre["kind"], 16) if "kind" in pre else None
        result = gen_vectors.codec_expected(item["op"], data, int(pre["offset"], 16), kind)
    else:
        result = vectors.pure_expected(item["op"], pre)
    return solidity_form(result)


def test_compare_recomputes_the_expected_result_live(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """The vector file declares an error for a grammatical input (the strict reader checks an error record by
    its structure only). The gate never reads the declared `expected`: the oracle's live verdict is `ok`."""
    declared = {"status": "error", "error": "BadEncoding", "end": None, "value": None}
    tree.documents["codec/codec-hdr.json"]["vectors"][0]["expected"] = declared
    tree.write()
    nonce = prepare(tree, capsys)
    tree.write_results(nonce, result_of=live_result)
    rc, _, err = compare(tree, nonce, capsys)
    assert (rc, err) == (0, [])
    tree.edit_result(nonce, "codec/codec-hdr.json", lambda out: out["results"][0].update(result=declared))
    assert findings(compare(tree, nonce, capsys)) == ['DIFF: codec-hdr/a: result/status: solidity "error", oracle "ok"']


# ---------------------------------------------------------------------------
# Phase compare: differing values.
# ---------------------------------------------------------------------------


def flip_hex_digit(text: str, index: int = -1) -> str:
    """`text` with one hex digit changed (one byte differs)."""
    digits = list(text)
    digits[index] = "0" if digits[index] != "0" else "1"
    return "".join(digits)


def test_compare_one_differing_byte_in_a_short_value(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A short value is compared by its hex: the finding names the vector id and the field."""
    nonce = ready(tree, capsys)
    oracle = tree.documents["commit/commit-keyId.json"]["vectors"][1]["expected"]["value"]
    changed = flip_hex_digit(oracle)
    tree.edit_result(nonce, "commit/commit-keyId.json", lambda out: out["results"][1]["result"].update(value=changed))
    result = compare(tree, nonce, capsys)
    assert findings(result) == [f'DIFF: commit-keyid/ones: result/value: solidity "{changed}", oracle "{oracle}"']
    assert f"{TOOL}: commit.keyId: 2 compared, 1 differ" in result[1]


def test_compare_one_differing_byte_in_a_long_value(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A long value is compared by SHA-256 and length: one changed byte changes the digest."""
    nonce = ready(tree, capsys)
    value = tree.documents["digest/digest-clientDataJson.json"]["vectors"][1]["expected"]["value"]
    raw = bytearray(bytes.fromhex(value[2:]))
    raw[100] ^= 0x01
    wrong = {"sha256": sha256_hex(bytes(raw)), "length": hx(len(raw))}
    tree.edit_result(
        nonce, "digest/digest-clientDataJson.json", lambda out: out["results"][1]["result"].update(value=wrong)
    )
    found = findings(compare(tree, nonce, capsys))
    assert len(found) == 1
    assert found[0].startswith("DIFF: digest-clientdatajson/long: result/value/sha256: solidity ")


def test_compare_long_value_of_another_length(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Same digest, another length: the length field differs."""
    nonce = ready(tree, capsys)
    tree.edit_result(
        nonce,
        "digest/digest-clientDataJson.json",
        lambda out: out["results"][1]["result"]["value"].update(length=hx(383)),
    )
    assert findings(compare(tree, nonce, capsys)) == [
        'DIFF: digest-clientdatajson/long: result/value/length: solidity "0x17f", oracle "0x17e"'
    ]


def test_compare_long_byte_string_nested_in_a_codec_value(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A long call data inside `value.calls` is compared by SHA-256 too."""
    nonce = ready(tree, capsys)
    tree.edit_result(
        nonce,
        "codec/codec-calls.json",
        lambda out: out["results"][0]["result"]["value"]["calls"][0]["data"].update(sha256="0x" + "11" * 32),
    )
    found = findings(compare(tree, nonce, capsys))
    assert len(found) == 1
    assert found[0].startswith("DIFF: codec-calls/long-data: result/value/calls/0/data/sha256: solidity ")


def test_compare_long_value_written_inline_differs(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Beyond 256 bytes the hex itself is the wrong form, even when it is the right value."""
    nonce = ready(tree, capsys)
    value = tree.documents["digest/digest-clientDataJson.json"]["vectors"][1]["expected"]["value"]
    tree.edit_result(
        nonce, "digest/digest-clientDataJson.json", lambda out: out["results"][1]["result"].update(value=value)
    )
    found = findings(compare(tree, nonce, capsys))
    assert len(found) == 1
    assert found[0].startswith("DIFF: digest-clientdatajson/long: result/value: solidity ")
    assert found[0].endswith(", oracle an object")


def test_compare_inline_limit_is_256_bytes(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A 256-byte value is compared by its hex, a 257-byte value by SHA-256 and length."""
    items = tree.documents["digest/digest-clientDataJson.json"]["vectors"]
    for label, size in (("at-limit", 174), ("above-limit", 175)):
        pre = {"digest": hb(bytes(32)), "fields": hb(b"b" * size)}
        items.append(pure_vector(f"digest-clientdatajson/{label}", "digest.clientDataJson", pre))
    tree.write()
    nonce = prepare(tree, capsys)
    at_limit, above_limit = (item["expected"]["value"] for item in items[2:])
    assert (len(at_limit), len(above_limit)) == (2 + 2 * INLINE_LIMIT, 4 + 2 * INLINE_LIMIT)

    def explicit(item: Json) -> Any:
        expected = item["expected"]
        if item["id"] == "digest-clientdatajson/above-limit":
            raw = bytes.fromhex(above_limit[2:])
            return {**expected, "value": {"sha256": sha256_hex(raw), "length": hx(257)}}
        return solidity_form(expected)

    tree.write_results(nonce, result_of=explicit)
    rc, out, err = compare(tree, nonce, capsys)
    assert (rc, err) == (0, [])
    assert f"{TOOL}: digest.clientDataJson: 4 compared, 0 differ" in out


def test_compare_short_value_written_as_digest_differs(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Up to 256 bytes the value is compared by its hex; the digest form is a difference."""
    nonce = ready(tree, capsys)
    value = tree.documents["digest/digest-clientDataJson.json"]["vectors"][0]["expected"]["value"]
    raw = bytes.fromhex(value[2:])
    digest_form = {"sha256": sha256_hex(raw), "length": hx(len(raw))}
    tree.edit_result(
        nonce, "digest/digest-clientDataJson.json", lambda out: out["results"][0]["result"].update(value=digest_form)
    )
    found = findings(compare(tree, nonce, capsys))
    assert len(found) == 1
    assert found[0].startswith("DIFF: digest-clientdatajson/short: result/value: solidity {")


@pytest.mark.parametrize(
    ("path", "index", "edit", "message"),
    [
        (
            "codec/codec-hdr.json",
            0,
            lambda result: result.update(end=1),
            'DIFF: codec-hdr/a: result/end: solidity 1, oracle "0x1"',
        ),
        (
            "state/state-decode.json",
            1,
            lambda result: result.update(modePq="true"),
            'DIFF: state-decode/mode-pq: result/modePq: solidity "true", oracle true',
        ),
        (
            "state/state-decode.json",
            1,
            lambda result: result.update(modePq=1),
            "DIFF: state-decode/mode-pq: result/modePq: solidity 1, oracle true",
        ),
        (
            "state/state-decode.json",
            0,
            lambda result: result.update(lock=0),
            "DIFF: state-decode/zero: result/lock: solidity 0, oracle false",
        ),
        (
            "codec/codec-hdr.json",
            1,
            lambda result: result.update(value={}),
            "DIFF: codec-hdr/high-bit: result/value: solidity {}, oracle null",
        ),
        (
            "codec/codec-hdr.json",
            0,
            lambda result: result["value"].pop("n"),
            "DIFF: codec-hdr/a: result/value/n: missing in the Solidity result",
        ),
        (
            "codec/codec-hdr.json",
            0,
            lambda result: result["value"].update(extra="0x0"),
            "DIFF: codec-hdr/a: result/value/extra: not in the oracle result",
        ),
        (
            "codec/codec-operation-2.json",
            0,
            lambda result: result.update(selector="SEL_SPEND"),
            'DIFF: codec-operation/wrapper-cut: result/selector: solidity "SEL_SPEND", oracle null',
        ),
        (
            "codec/codec-calls.json",
            0,
            lambda result: result["value"]["calls"].append(result["value"]["calls"][0]),
            "DIFF: codec-calls/long-data: result/value/calls: solidity 2 entries, oracle 1",
        ),
    ],
    ids=[
        "number-for-uint",
        "string-for-bool",
        "one-for-true",
        "zero-for-false",
        "object-for-null",
        "missing-key",
        "extra-key",
        "selector",
        "array",
    ],
)
def test_compare_types_and_closed_objects(
    tree: Tree,
    capsys: pytest.CaptureFixture[str],
    path: str,
    index: int,
    edit: Callable[[Json], None],
    message: str,
) -> None:
    """JSON types, null, closed objects and array lengths are compared exactly."""
    nonce = ready(tree, capsys)
    tree.edit_result(nonce, path, lambda out: edit(out["results"][index]["result"]))
    assert findings(compare(tree, nonce, capsys)) == [message]


def test_compare_caps_the_reported_vectors_of_one_op(
    tree: Tree, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Beyond the cap the differing vectors of an op id are counted, and the per-op line keeps the full count."""
    monkeypatch.setattr(run_parity, "MAX_REPORTED_PER_OP", 1)
    nonce = ready(tree, capsys)

    def spoil(out: Json) -> None:
        for entry in out["results"]:
            entry["result"]["status"] = "spoiled"

    tree.edit_result(nonce, "codec/codec-hdr.json", spoil)
    result = compare(tree, nonce, capsys)
    assert findings(result) == [
        'DIFF: codec-hdr/a: result/status: solidity "spoiled", oracle "ok"',
        "DIFF: codec.hdr: 2 more differing vectors",
    ]
    assert f"{TOOL}: codec.hdr: 3 compared, 3 differ" in result[1]


# ---------------------------------------------------------------------------
# Phase compare: the set and the structure of the result files.
# ---------------------------------------------------------------------------


def test_compare_missing_result_file(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A covered file without its result file is a difference; its vectors are not compared."""
    nonce = prepare(tree, capsys)
    tree.write_results(nonce, skip=("commit/commit-keyId.json",))
    result = compare(tree, nonce, capsys)
    assert findings(result, expected_rc=2) == [
        "MISSING_RESULT_FILE: commit/commit-keyId.json",
        "COUNT: 19 of 21 covered vectors compared",
    ]
    assert f"{TOOL}: commit.keyId: 0 compared, 0 differ" in result[1]


def test_compare_skipped_covered_group_in_the_results(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A whole covered group missing from the results is a difference, never a skip."""
    nonce = prepare(tree, capsys)
    tree.write_results(nonce, skip=("state/state-decode.json",))
    assert findings(compare(tree, nonce, capsys), expected_rc=2) == [
        "MISSING_RESULT_FILE: state/state-decode.json",
        "COUNT: 19 of 21 covered vectors compared",
    ]


@pytest.mark.parametrize("extra", ["codec/codec-extra.json", "machine/machine-tx.json", ".DS_Store", "CURRENT.json"])
def test_compare_extra_result_file(tree: Tree, capsys: pytest.CaptureFixture[str], extra: str) -> None:
    """Any file in the run directory beyond the covered ones is a difference, a skipped group's included."""
    nonce = ready(tree, capsys)
    target = tree.run_dir(nonce) / extra
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{}\n", encoding="utf-8")
    assert findings(compare(tree, nonce, capsys)) == [f"EXTRA_RESULT_FILE: {extra}"]


def test_compare_symbolic_link_in_the_run_directory(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A link in place of a result file is not a result file."""
    nonce = ready(tree, capsys)
    elsewhere = tree.root / "elsewhere.json"
    os.replace(tree.run_dir(nonce) / "state/state-decode.json", elsewhere)
    (tree.run_dir(nonce) / "state/state-decode.json").symlink_to(elsewhere)
    assert findings(compare(tree, nonce, capsys), expected_rc=2) == [
        "BAD_RESULT_FILE: state/state-decode.json: not a regular file",
        "MISSING_RESULT_FILE: state/state-decode.json",
        "COUNT: 19 of 21 covered vectors compared",
    ]


def test_compare_duplicate_id(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Two results with the same id: a duplicate, even with the right count."""
    nonce = ready(tree, capsys)
    tree.edit_result(nonce, "codec/codec-hdr.json", lambda out: out["results"].__setitem__(2, dict(out["results"][0])))
    assert findings(compare(tree, nonce, capsys), expected_rc=2) == [
        "DUPLICATE_ID: codec/codec-hdr.json: id 'codec-hdr/a' appears more than once",
        "COUNT: 18 of 21 covered vectors compared",
    ]


@pytest.mark.parametrize(
    ("edit", "count"),
    [
        (lambda results: results.pop(), 2),
        (lambda results: results.append({"id": "codec-hdr/more", "result": {}}), 4),
        (lambda results: results.clear(), 0),
    ],
    ids=["one-less", "one-more", "zero"],
)
def test_compare_wrong_count(
    tree: Tree, capsys: pytest.CaptureFixture[str], edit: Callable[[list[Json]], None], count: int
) -> None:
    """A result file with another number of results than the manifest count, zero included."""
    nonce = ready(tree, capsys)
    tree.edit_result(nonce, "codec/codec-hdr.json", lambda out: edit(out["results"]))
    assert findings(compare(tree, nonce, capsys), expected_rc=2) == [
        f"COUNT: codec/codec-hdr.json: {count} results, the manifest count is 3",
        "COUNT: 18 of 21 covered vectors compared",
    ]


def test_compare_results_out_of_order(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Results follow the file order of the vectors."""
    nonce = ready(tree, capsys)
    tree.edit_result(nonce, "codec/codec-hdr.json", lambda out: out["results"].reverse())
    assert findings(compare(tree, nonce, capsys), expected_rc=2) == [
        "ORDER: codec/codec-hdr.json: result 0 has id 'codec-hdr/offset', not 'codec-hdr/a'",
        "COUNT: 18 of 21 covered vectors compared",
    ]


BAD_FILES: list[tuple[str, Callable[[Json], None] | str, str]] = [
    ("not-json", "{", "invalid JSON at line 1 column 2"),
    ("trailing-data", '{"format": "glaux.solidity-out/1"} []', "invalid JSON at line 1 column 36"),
    ("duplicate-key", '{"format": "a", "format": "b"}', "duplicate key 'format'"),
    ("nan", '{"format": NaN}', "invalid constant 'NaN'"),
    ("array", "[]", "not an object"),
    ("extra-key", lambda out: out.update(extra=1), "unexpected key 'extra'"),
    ("missing-key", lambda out: out.pop("op"), "missing key 'op'"),
    ("format", lambda out: out.update(format="glaux.solidity-out/2"), 'format "glaux.solidity-out/2", expected'),
    ("run-number", lambda out: out.update(run=7), "run 7 is not a 16-byte hex string"),
    ("op", lambda out: out.update(op="codec.validUntil"), "op \"codec.validUntil\", the manifest says 'codec.hdr'"),
    ("source-path", lambda out: out["source"].update(path="test/vectors/codec/codec-hdr.json"), "source path "),
    ("source-key", lambda out: out["source"].update(size="0x1"), "source: unexpected key 'size'"),
    ("source-sha-case", lambda out: out["source"].update(sha256=out["source"]["sha256"].upper()), "source sha256 "),
    ("results-object", lambda out: out.update(results={}), "results is not an array"),
    ("result-key", lambda out: out["results"][0].update(extra=1), "results/0: unexpected key 'extra'"),
    ("result-id", lambda out: out["results"][1].update(id=1), "results/1: id is not a string"),
]


@pytest.mark.parametrize(("case", "damage", "detail"), BAD_FILES, ids=[case[0] for case in BAD_FILES])
def test_compare_malformed_result_file(
    tree: Tree, capsys: pytest.CaptureFixture[str], case: str, damage: Callable[[Json], None] | str, detail: str
) -> None:
    """A result file that is not a strict, closed `glaux.solidity-out/1` document is a difference."""
    nonce = ready(tree, capsys)
    path = "codec/codec-hdr.json"
    if isinstance(damage, str):
        (tree.run_dir(nonce) / path).write_text(damage, encoding="utf-8")
    else:
        tree.edit_result(nonce, path, damage)
    found = findings(compare(tree, nonce, capsys), expected_rc=2)
    assert found[0].startswith(f"BAD_RESULT_FILE: {path}: {detail}"), found
    assert found[-1] == "COUNT: 18 of 21 covered vectors compared"


# ---------------------------------------------------------------------------
# Phase compare: freshness.
# ---------------------------------------------------------------------------


def test_compare_stale_nonce(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A run that is no longer the current one is a freshness error, even with complete results."""
    first = ready(tree, capsys)
    second = prepare(tree, capsys)
    assert_error(compare(tree, first, capsys), "STALE_RUN", f"CURRENT.json names run {second}, not {first}")


def test_compare_unknown_nonce(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A nonce that prepare never drew."""
    nonce = ready(tree, capsys)
    other = "0x" + "ab" * 16
    assert_error(compare(tree, other, capsys), "STALE_RUN", f"CURRENT.json names run {nonce}, not {other}")


def test_compare_foreign_result_file(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A result file written for another run (for example copied from it) is a freshness error."""
    nonce = ready(tree, capsys)
    foreign = "0x" + "cd" * 16
    tree.edit_result(nonce, "state/state-decode.json", lambda out: out.update(run=foreign))
    assert_error(
        compare(tree, nonce, capsys), "FOREIGN_RUN", f"state/state-decode.json: written for run {foreign}, not {nonce}"
    )


def test_compare_result_older_than_prepare(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A result file whose modification time precedes CURRENT.json was not written by this run."""
    nonce = ready(tree, capsys)
    reference = (tree.vector_dir / "solidity_out" / "CURRENT.json").stat().st_mtime_ns
    old = reference - 1_000_000_000
    os.utime(tree.run_dir(nonce) / "commit/commit-keyId.json", ns=(old, old))
    assert_error(
        compare(tree, nonce, capsys), "STALE_RESULT", "commit/commit-keyId.json: written before the run was opened"
    )


def test_compare_source_sha256_disagrees_with_the_manifest(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A result computed from another version of the vector file is a freshness error."""
    nonce = ready(tree, capsys)
    tree.edit_result(nonce, "codec/codec-hdr.json", lambda out: out["source"].update(sha256="0x" + "00" * 32))
    assert_error(
        compare(tree, nonce, capsys),
        "STALE_SOURCE",
        "codec/codec-hdr.json: computed from a vector file whose SHA-256 is not the manifest's",
    )


def test_compare_vector_file_changed_after_prepare(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Compare checks the coverage again: a vector file that no longer matches the manifest stops it."""
    nonce = ready(tree, capsys)
    path = tree.vector_dir / "codec" / "codec-hdr.json"
    path.write_text(path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert_error(
        compare(tree, nonce, capsys), "COVERAGE", "codec/codec-hdr.json: the SHA-256 differs from the manifest"
    )


def test_compare_skipped_covered_group_in_the_manifest(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """A manifest without a covered group stops compare as it stops prepare."""
    nonce = ready(tree, capsys)
    (tree.vector_dir / "state" / "state-decode.json").unlink()
    tree.documents.pop("state/state-decode.json")
    tree.write(drop_state)
    assert_error(compare(tree, nonce, capsys), "COVERAGE", "group 'state': the manifest lists no file")


@pytest.mark.parametrize(
    ("current", "detail"),
    [
        (None, "solidity_out/CURRENT.json is missing"),
        ('{"format": "glaux.parity-run/1"}', "CURRENT.json is not a glaux.parity-run/1 document"),
        ('{"format": "glaux.parity-run/2", "run": "RUN"}', "CURRENT.json is not a glaux.parity-run/1 document"),
        ('{"format": "glaux.parity-run/1", "run": "RUN", "at": "0x0"}', "CURRENT.json is not a glaux.parity-run/1"),
        ('{"format": "glaux.parity-run/1", "run": "RUN", "run": "RUN"}', "CURRENT.json: duplicate key 'run'"),
    ],
    ids=["missing", "no-run", "format", "extra-key", "duplicate-key"],
)
def test_compare_requires_a_strict_current_file(
    tree: Tree, capsys: pytest.CaptureFixture[str], current: str | None, detail: str
) -> None:
    """CURRENT.json is exactly the run document of prepare."""
    nonce = ready(tree, capsys)
    target = tree.vector_dir / "solidity_out" / "CURRENT.json"
    if current is None:
        target.unlink()
    else:
        target.write_text(current.replace("RUN", nonce), encoding="utf-8")
    code = "NO_RUN" if current is None else "CURRENT"
    assert_error(compare(tree, nonce, capsys), code, detail)


def test_compare_without_the_run_directory(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """CURRENT.json names the nonce, but its directory is gone."""
    nonce = prepare(tree, capsys)
    tree.run_dir(nonce).rmdir()
    assert_error(compare(tree, nonce, capsys), "NO_RUN", f"the run directory {nonce} is missing")


# ---------------------------------------------------------------------------
# Phase all and the command line.
# ---------------------------------------------------------------------------


def fake_forge(directory: Path, rc: int) -> Path:
    """An executable `forge` that appends its arguments and working directory to a log, then exits `rc`."""
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "forge.log"
    script = directory / "forge"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(json.dumps([os.getcwd(), *sys.argv[1:]]) + '\\n')\n"
        f"sys.exit({rc})\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return log


def test_all_runs_prepare_forge_and_compare(
    tree: Tree, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Phase all: the forge phase (here a writer of correct results) runs between prepare and compare."""
    seen: list[Path] = []

    def forge(root: Path) -> list[str]:
        seen.append(root)
        current = json.loads((tree.vector_dir / "solidity_out" / "CURRENT.json").read_text(encoding="utf-8"))
        tree.write_results(current["run"])
        return []

    monkeypatch.setattr(run_parity, "run_forge", forge)
    rc, out, err = run(["all", "--root", str(tree.root)], capsys)
    assert (rc, err, seen) == (0, [], [tree.root])
    nonce = out[0].rsplit(" ", 1)[1]
    assert out[0] == f"{TOOL}: prepare: {SUMMARY}; run {nonce}"
    assert out[1:] == [f"{TOOL}: {line}" for line in PER_OP_EQUAL] + [
        f"{TOOL}: compare: run {nonce}: {SUMMARY}, no difference"
    ]


def test_all_runs_both_forge_suites_offline(
    tree: Tree, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real forge phase runs ParityRead then ParityWrite, offline, from the root; a red suite is a finding."""
    log = fake_forge(tmp_path / "bin", 1)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    result = run(["all", "--root", str(tree.root)], capsys)
    found = findings(result, expected_rc=2)
    assert found[:2] == [
        "FORGE: forge test --offline --match-contract ParityRead exited 1",
        "FORGE: forge test --offline --match-contract ParityWrite exited 1",
    ]
    assert "MISSING_RESULT_FILE: codec/codec-hdr.json" in found
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    root = str(tree.root.resolve())
    assert [[os.path.realpath(call[0]), *call[1:]] for call in calls] == [
        [root, "test", "--offline", "--match-contract", "ParityRead"],
        [root, "test", "--offline", "--match-contract", "ParityWrite"],
    ]


def test_all_without_forge_is_an_environment_error(
    tree: Tree, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No forge on PATH: rc 2 after the prepare line."""
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    rc, out, err = run(["all", "--root", str(tree.root)], capsys)
    assert rc == 2
    assert len(out) == 1 and out[0].startswith(f"{TOOL}: prepare: ")
    assert err == [f"{TOOL}: ENVIRONMENT: forge is not on PATH"]


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["bogus"],
        ["compare"],
        ["compare", "--run"],
        ["prepare", "--run", "0x" + "00" * 16],
        ["all", "--run", "0x" + "00" * 16],
        ["compare", "--run", "0x" + "AB" * 16],
        ["compare", "--run", "0x" + "0" * 31],
        ["compare", "--run", "ab" * 16],
        ["prepare", "--extra"],
        ["prepare", "--roo", "x"],
        ["prepare", "--help"],
        ["prepare", "compare"],
    ],
)
def test_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str], generator_calls: list[Path]) -> None:
    """Every malformed command line: one usage line, rc 2, and nothing runs."""
    assert run(argv, capsys) == (2, [], [f"{TOOL}: USAGE: invalid arguments"])
    assert generator_calls == []


def test_standalone_invocation(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    """Run as a file: the same outcomes and return codes as in process."""
    nonce = ready(tree, capsys)
    script = Path(run_parity.__file__)
    command = [sys.executable, str(script), "compare", "--run", nonce, "--root", str(tree.root)]
    completed = subprocess.run(command, cwd=tree.root, capture_output=True, text=True, check=False)
    assert (completed.returncode, completed.stderr) == (0, "")
    assert completed.stdout.splitlines()[-1] == f"{TOOL}: compare: run {nonce}: {SUMMARY}, no difference"
    tree.edit_result(nonce, "state/state-decode.json", lambda out: out["results"][0]["result"].update(lock=True))
    completed = subprocess.run(command, cwd=tree.root, capture_output=True, text=True, check=False)
    assert completed.returncode == 1
    assert completed.stderr.splitlines() == [
        f"{TOOL}: DIFF: state-decode/zero: result/lock: solidity true, oracle false",
        f"{TOOL}: FAIL 1 findings",
    ]
    usage = subprocess.run([sys.executable, str(script)], cwd=tree.root, capture_output=True, text=True, check=False)
    assert (usage.returncode, usage.stdout, usage.stderr) == (2, "", f"{TOOL}: USAGE: invalid arguments\n")


@pytest.mark.parametrize(
    "op",
    [
        "codec.reserveTail",
        "codec.pqProofs",
        "codec.birthCurveProofs",
        "codec.birthSegment",
        "codec.entryPrefix",
        "codec.certificate",
        "codec.userOpSplit",
        "digest.birth",
    ],
)
def test_compare_new_operations_recomputed_live(op: str) -> None:
    """New operations are recomputed from input even if the saved expected object lies."""
    from scripts.oracle.tests.birth_vectors import document

    row = document(op)["vectors"][0]
    expected = row["expected"]
    row["expected"] = {"corrupted": "not an authority"}
    assert run_parity.oracle_result(op, row) == expected


@pytest.mark.parametrize(
    "op",
    [
        "codec.reserveTail",
        "codec.pqProofs",
        "codec.birthCurveProofs",
        "codec.birthSegment",
        "codec.entryPrefix",
        "codec.certificate",
        "codec.userOpSplit",
        "digest.birth",
    ],
)
def test_compare_missing_new_operation_results(tree: Tree, capsys: pytest.CaptureFixture[str], op: str) -> None:
    """Each missing added operation's results is a reported difference."""
    from scripts.oracle.tests.birth_vectors import document

    path = op.split(".")[0] + "/" + op.replace(".", "-") + ".json"
    tree.documents[path] = document(op)
    tree.write()
    nonce = prepare(tree, capsys)
    tree.write_results(nonce, skip=(path,))
    rc, _, err = compare(tree, nonce, capsys)
    assert rc != 0
    assert any("MISSING_RESULT_FILE: " + path in line for line in err)


@pytest.mark.parametrize("field", ["mask", "proofs"])
def test_compare_new_reserve_mask_and_proof_count_differences(
    tree: Tree, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    """A wrong mask or proof count in the external result must be detected."""
    from scripts.oracle.tests.birth_vectors import document

    path = "codec/codec-reserveTail.json"
    tree.documents[path] = document("codec.reserveTail")
    tree.write()
    nonce = ready(tree, capsys)

    def damage(output: Json) -> None:
        output["results"][0]["result"]["value"][field] = "0x1" if field == "mask" else []

    tree.edit_result(nonce, path, damage)
    rc, _, err = compare(tree, nonce, capsys)
    assert rc == 1
    assert any("DIFF:" in line and "result/value/" + field in line for line in err)


@pytest.mark.parametrize("group", ["codec", "commit", "state", "digest", "sig"])
def test_prepare_requires_each_covered_group(tree: Tree, capsys: pytest.CaptureFixture[str], group: str) -> None:
    """Removing any complete covered group must never silently reduce coverage."""
    tree.write(
        lambda entries: entries.__setitem__(slice(None), [e for e in entries if not e["path"].startswith(group + "/")])
    )
    assert_error(
        run(["prepare", "--root", str(tree.root)], capsys), "COVERAGE", f"group '{group}': the manifest lists no file"
    )


def test_covered_groups_are_pinned() -> None:
    assert run_parity.COVERED_GROUPS == ("codec", "commit", "state", "digest", "sig")
    assert run_parity.SKIPPED_GROUPS == ("machine",)


def test_prepare_unknown_group_is_not_skipped(tree: Tree, capsys: pytest.CaptureFixture[str]) -> None:
    tree.write(
        lambda entries: entries.append(
            {
                "path": "unknown/unknown.json",
                "sha256": "0x" + "00" * 32,
                "seed": "0x1",
                "op": "sig.verify",
                "count": "0x1",
            }
        )
    )
    result = run(["prepare", "--root", str(tree.root)], capsys)
    assert_error(result, "VECTORS", "MANIFEST.json: INCONSISTENT at '/files/")
    assert "the path does not name the op id" in result[2][0]
    assert not (tree.vector_dir / "solidity_out").exists()


@pytest.mark.parametrize("missing", [False, True])
def test_sig_result_is_required_and_compared(tree: Tree, capsys: pytest.CaptureFixture[str], missing: bool) -> None:
    nonce = ready(tree, capsys)
    path = tree.run_dir(nonce) / SIG_PATH
    if missing:
        path.unlink()
        found = findings(compare(tree, nonce, capsys), expected_rc=2)
        assert f"MISSING_RESULT_FILE: {SIG_PATH}" in found
        assert "COUNT: 13 of 21 covered vectors compared" in found
    else:
        doc = json.loads(path.read_text())
        for entry in doc["results"]:
            entry["result"]["valid"] = not entry["result"]["valid"]
        write_json(path, doc)
        found = findings(compare(tree, nonce, capsys))
        assert len(found) == 8
        assert all("result/valid" in line for line in found)


SIG_FIELDS = (
    "kind",
    "key",
    "digest",
    "account",
    "sig.kind",
    "sig.word0",
    "sig.word1",
    "sig.authenticatorData",
    "sig.clientDataFields",
)


@pytest.mark.parametrize("field", SIG_FIELDS)
@pytest.mark.parametrize("damage", ["missing", "extra", "null", "bool", "number", "array", "object"])
def test_sig_input_schema_is_closed_and_typed(
    tree: Tree, capsys: pytest.CaptureFixture[str], field: str, damage: str
) -> None:
    """Every input member is required and typed, including nested signature members."""
    pre = tree.documents[SIG_PATH]["vectors"][0]["pre"]
    node, name = (pre["sig"], field[4:]) if field.startswith("sig.") else (pre, field)
    if damage == "missing":
        del node[name]
    elif damage == "extra":
        node["extra"] = False
    else:
        node[name] = {"null": None, "bool": True, "number": 1, "array": [], "object": {}}[damage]
    tree.write()
    rc, _, err = run(["prepare", "--root", str(tree.root)], capsys)
    assert rc == 2 and any(f"VECTORS: {SIG_PATH}:" in line for line in err)
    assert not (tree.vector_dir / "solidity_out").exists()


@pytest.mark.parametrize(
    "field,width", [("key", 64), ("digest", 32), ("account", 20), ("sig.word0", 32), ("sig.word1", 32)]
)
@pytest.mark.parametrize("delta", [-1, 1])
def test_sig_fixed_width_input_rejects_truncation_and_extension(
    tree: Tree, capsys: pytest.CaptureFixture[str], field: str, width: int, delta: int
) -> None:
    pre = tree.documents[SIG_PATH]["vectors"][0]["pre"]
    node, name = (pre["sig"], field[4:]) if field.startswith("sig.") else (pre, field)
    node[name] = "0x" + "00" * (width + delta)
    tree.write()
    rc, _, err = run(["prepare", "--root", str(tree.root)], capsys)
    assert rc == 2 and any(f"VECTORS: {SIG_PATH}:" in line for line in err)


@pytest.mark.parametrize("first,second", [(i, j) for i in range(8) for j in range(i + 1, 8)])
def test_sig_result_reordering_is_rejected(
    tree: Tree, capsys: pytest.CaptureFixture[str], first: int, second: int
) -> None:
    """Any transposition violates the manifest's vector order, even if both verdicts agree."""
    nonce = ready(tree, capsys)
    path = tree.run_dir(nonce) / SIG_PATH
    doc = json.loads(path.read_text())
    doc["results"][first], doc["results"][second] = doc["results"][second], doc["results"][first]
    write_json(path, doc)
    found = findings(compare(tree, nonce, capsys), expected_rc=2)
    assert any(f"ORDER: {SIG_PATH}:" in line for line in found)
    assert "COUNT: 13 of 21 covered vectors compared" in found
