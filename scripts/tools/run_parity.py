"""Two-way parity gate between the Solidity libraries and the Python oracle.

The gate covers the vector files of the groups `codec`, `commit`, `state`,
`digest` and `sig` listed in `test/vectors/MANIFEST.json`. The group `machine`
belongs to a later stage: it is skipped by name, and its files are never read.
The gate runs in three phases:

1. `prepare` checks that the committed vectors are exactly a fresh generation
   (`scripts/oracle/gen_vectors.py --check`), reads every covered file with the
   oracle's strict reader, checks the covered files against the manifest, and
   opens a run: a random 16-byte nonce, the new empty directory
   `test/vectors/solidity_out/<nonce>/` and the file
   `test/vectors/solidity_out/CURRENT.json` that names the nonce.
2. `forge` runs `forge test --offline --match-contract ParityRead` and
   `forge test --offline --match-contract ParityWrite`; both must pass. Only
   phase `all` runs it itself; otherwise it is run by hand between the other two.
   The signature vectors run with an empty backend slot and an installed backend
   under Prague; under Osaka they use the native precompile. The present-backend
   pass disables the software fallback. Run each profile with its own fresh nonce.
   The signature vectors deploy the vendored software P-256 verifier by its
   artifact name, and only a full `forge build` compiles it: run one before
   this phase on a clean tree.
3. `compare --run <nonce>` checks that the run directory holds exactly one
   result file per covered vector file, written by this run from the vector file
   of the manifest. It then recomputes the expected result of every vector with
   the oracle, from the vector's inputs only, and compares it with the Solidity
   result field by field. Byte strings longer than 256 bytes are compared by
   their SHA-256 and length.

Usage::

    run_parity.py prepare [--root DIR]
    run_parity.py compare --run NONCE [--root DIR]
    run_parity.py all [--root DIR]

`--root` is the repository tree whose `test/vectors` the gate reads and writes,
and whose generator `prepare` runs; the default is the tree that holds this
script. The oracle is the package `scripts.oracle` of the tree that holds this
script.

Return codes: 0 no difference; 1 differences after a complete comparison;
2 usage, environment, freshness or incomplete-run error. A run is incomplete
when fewer than all covered vectors could be compared, including missing
or malformed result files. Existing diagnostics are retained.
"""

import argparse
import functools
import hashlib
import importlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, NoReturn

# The tree is located without resolving symbolic links, so that the vectors and
# the oracle are those of the tree the script is invoked from, also when its
# `scripts/tools` directory is a link into another tree.
ROOT = Path(__file__).absolute().parents[2]

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(ROOT))

from scripts.tools import cli, strict_json  # noqa: E402

TOOL = "run_parity"
PHASES = ("prepare", "compare", "all")
COVERED_GROUPS = ("codec", "commit", "state", "digest", "sig")
SKIPPED_GROUPS = ("machine",)
VECTOR_DIR = Path("test", "vectors")
GENERATOR = Path("scripts", "oracle", "gen_vectors.py")
MANIFEST_NAME = "MANIFEST.json"
OUTPUT_DIR_NAME = "solidity_out"
CURRENT_NAME = "CURRENT.json"
MANIFEST_FORMAT = "glaux.manifest/1"
VECTOR_FORMAT = "glaux.vectors/1"
RUN_FORMAT = "glaux.parity-run/1"
OUTPUT_FORMAT = "glaux.solidity-out/1"
OUTPUT_KEYS = ("format", "run", "op", "source", "results")
SOURCE_KEYS = ("path", "sha256")
RESULT_KEYS = ("id", "result")
CURRENT_KEYS = ("format", "run")
FORGE_CONTRACTS = ("ParityRead", "ParityWrite")
OPERATION = "codec.operation"
#: The `pre` parameter of an element op whose parser takes one more argument and is a boolean, not an integer.
BOOLEAN_PARAMETERS = ("modePq",)
#: Byte strings up to this length are compared by their hex, longer ones by SHA-256 and length.
MAX_INLINE_BYTES = 256
#: Differing vectors reported one by one for each op id; the others are only counted.
MAX_REPORTED_PER_OP = 20
#: Longest rendering of a value in a difference line.
MAX_SHOWN = 80
RUN_PATTERN = re.compile(r"0x[0-9a-f]{32}")
WORD_PATTERN = re.compile(r"0x[0-9a-f]{64}")
BYTES_PATTERN = re.compile(r"0x(?:[0-9a-f]{2})*")


class BadJsonError(Exception):
    """A file is not one strict JSON document."""


@dataclass(frozen=True, slots=True)
class Oracle:
    """The modules of the oracle package that the gate calls."""

    gen_vectors: ModuleType
    vectors: ModuleType
    errors: ModuleType


@dataclass(frozen=True, slots=True)
class CoveredFile:
    """One covered vector file, read and checked against its manifest entry."""

    path: str
    sha256: str
    op: str
    vectors: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class Coverage:
    """The covered vector files, in manifest order."""

    files: tuple[CoveredFile, ...]

    @property
    def total(self) -> int:
        """The number of covered vectors."""
        return sum(len(covered.vectors) for covered in self.files)

    def summary(self) -> str:
        """`<files> files, <vectors> vectors (<group> <files>, ...)`."""
        groups = Counter(covered.path.split("/", 1)[0] for covered in self.files)
        per_group = ", ".join(f"{group} {groups[group]}" for group in COVERED_GROUPS)
        return f"{len(self.files)} files, {self.total} vectors ({per_group})"


@dataclass(frozen=True, slots=True)
class CurrentRun:
    """The run named by `CURRENT.json` and the time `prepare` wrote that file."""

    run: str
    written_ns: int


@dataclass(slots=True)
class OpTally:
    """The comparison count of one op id."""

    compared: int = 0
    differing: int = 0
    details: list[str] = field(default_factory=list)


@functools.cache
def load_oracle() -> Oracle:
    """Import the oracle package; a missing or broken package is an environment error."""
    try:
        return Oracle(
            importlib.import_module("scripts.oracle.gen_vectors"),
            importlib.import_module("scripts.oracle.glaux_oracle.vectors"),
            importlib.import_module("scripts.oracle.glaux_oracle.errors"),
        )
    except ImportError as exc:
        raise cli.ToolError("ENVIRONMENT", f"cannot import the oracle: {exc}") from exc


def _say(message: str) -> None:
    """Write one report line on stdout."""
    sys.stdout.write(cli.printable(f"{TOOL}: {message}") + "\n")
    sys.stdout.flush()


def _sha256_hex(raw: bytes) -> str:
    """SHA-256 of `raw` as `0x` + 64 lowercase hex digits."""
    return "0x" + hashlib.sha256(raw).hexdigest()


def _read_json(path: Path) -> Any:
    """Decode `path` as one strict JSON document (UTF-8, no duplicate keys, no NaN, no trailing data)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot read {path.name}: {exc.strerror}") from exc
    try:
        return strict_json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise BadJsonError("not UTF-8") from exc
    except strict_json.DuplicateKeyError as exc:
        raise BadJsonError(f"duplicate key {exc.key!r}") from exc
    except strict_json.InvalidConstantError as exc:
        raise BadJsonError(f"invalid constant {exc.token!r}") from exc
    except json.JSONDecodeError as exc:
        raise BadJsonError(f"invalid JSON at line {exc.lineno} column {exc.colno}") from exc
    except (ValueError, RecursionError) as exc:
        raise BadJsonError("unsupported JSON value") from exc


def _walk_error(exc: OSError) -> NoReturn:
    """Turn a directory walk error into an environment error."""
    raise cli.ToolError("IO", f"cannot list {exc.filename}: {exc.strerror}")


def _tree(directory: Path) -> tuple[set[str], list[str]]:
    """Regular files under `directory` as relative POSIX paths, and the entries that are neither files nor
    directories (symbolic links included); links to directories are never followed."""
    files: set[str] = set()
    odd: list[str] = []
    for current, dirnames, filenames in os.walk(directory, onerror=_walk_error):
        base = Path(current)
        for name in dirnames:
            if (base / name).is_symlink():
                odd.append((base / name).relative_to(directory).as_posix())
        for name in filenames:
            path = base / name
            relative = path.relative_to(directory).as_posix()
            if path.is_symlink() or not path.is_file():
                odd.append(relative)
            else:
                files.add(relative)
    return files, sorted(odd)


# ---------------------------------------------------------------------------
# Coverage: the covered vector files against the manifest.
# ---------------------------------------------------------------------------


def _strict_document(oracle: Oracle, path: Path, label: str, expected_format: str) -> dict[str, Any]:
    """Read `path` with the oracle's strict reader and require the document format `expected_format`."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot read {label}: {exc.strerror}") from exc
    try:
        document = oracle.vectors.load_document(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise cli.ToolError("VECTORS", f"{label}: not UTF-8") from exc
    except oracle.errors.VectorFormatError as exc:
        raise cli.ToolError("VECTORS", f"{label}: {exc}") from exc
    if document["format"] != expected_format:
        raise cli.ToolError("VECTORS", f"{label}: format {document['format']!r}, expected {expected_format!r}")
    return document


def load_coverage(root: Path) -> Coverage:
    """Read the manifest and every covered vector file, and check them against each other.

    Every covered file is read with the oracle's strict reader. Each one must match
    its manifest entry (SHA-256 of the bytes, op id, a non-zero count equal to the
    number of vectors), every vector repeats the file's op id, and vector ids are
    unique across the covered files. Every covered group has at least one listed
    file, and the covered group directories hold exactly the listed files. Any
    failure is a `ToolError`.
    """
    oracle = load_oracle()
    vector_dir = root / VECTOR_DIR
    manifest_path = vector_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise cli.ToolError("MANIFEST", f"{MANIFEST_NAME} is missing")
    manifest = _strict_document(oracle, manifest_path, MANIFEST_NAME, MANIFEST_FORMAT)
    entries: list[dict[str, Any]] = []
    for entry in manifest["files"]:
        group = entry["path"].split("/", 1)[0]
        if group in COVERED_GROUPS:
            entries.append(entry)
        elif group not in SKIPPED_GROUPS:
            raise cli.ToolError("MANIFEST", f"{entry['path']}: group {group!r} is neither covered nor skipped")
    for group in COVERED_GROUPS:
        if not any(entry["path"].startswith(group + "/") for entry in entries):
            raise cli.ToolError("COVERAGE", f"group {group!r}: the manifest lists no file")
    for entry in entries:
        if int(entry["count"], 16) == 0:
            raise cli.ToolError("COVERAGE", f"{entry['path']}: the manifest count is zero")
    listed = {entry["path"] for entry in entries}
    present: set[str] = set()
    for group in COVERED_GROUPS:
        group_dir = vector_dir / group
        if not group_dir.is_dir():
            continue
        files, odd = _tree(group_dir)
        if odd:
            raise cli.ToolError("COVERAGE", f"{group}/{odd[0]}: not a regular file")
        present.update(f"{group}/{path}" for path in files)
    missing = sorted(listed - present)
    if missing:
        raise cli.ToolError("COVERAGE", f"{missing[0]}: listed in the manifest, missing")
    unlisted = sorted(present - listed)
    if unlisted:
        raise cli.ToolError("COVERAGE", f"{unlisted[0]}: not listed in the manifest")
    seen: dict[str, str] = {}
    covered: list[CoveredFile] = []
    for entry in entries:
        path = entry["path"]
        target = vector_dir / path
        try:
            raw = target.read_bytes()
        except OSError as exc:
            raise cli.ToolError("IO", f"cannot read {path}: {exc.strerror}") from exc
        if _sha256_hex(raw) != entry["sha256"]:
            raise cli.ToolError("COVERAGE", f"{path}: the SHA-256 differs from the manifest")
        document = _strict_document(oracle, target, path, VECTOR_FORMAT)
        if document["op"] != entry["op"]:
            raise cli.ToolError("COVERAGE", f"{path}: op {document['op']!r}, the manifest says {entry['op']!r}")
        items = tuple(document["vectors"])
        if len(items) != int(entry["count"], 16):
            raise cli.ToolError("COVERAGE", f"{path}: {len(items)} vectors, the manifest count is {entry['count']}")
        for item in items:
            if item["op"] != entry["op"]:
                raise cli.ToolError("COVERAGE", f"{path}: vector {item['id']!r} has op {item['op']!r}")
            if item["id"] in seen:
                raise cli.ToolError("COVERAGE", f"{path}: vector id {item['id']!r} repeats an id of {seen[item['id']]}")
            seen[item["id"]] = path
        covered.append(CoveredFile(path, entry["sha256"], entry["op"], items))
    return Coverage(tuple(covered))


# ---------------------------------------------------------------------------
# Phase prepare.
# ---------------------------------------------------------------------------


def check_generator(root: Path) -> None:
    """Require `gen_vectors.py --check` to exit 0: the committed vectors are exactly a fresh generation."""
    generator = root / GENERATOR
    if not generator.is_file():
        raise cli.ToolError("ENVIRONMENT", f"{GENERATOR.as_posix()} is missing")
    try:
        completed = subprocess.run(
            [sys.executable, str(generator), "--check"], cwd=root, capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise cli.ToolError("ENVIRONMENT", f"cannot run {GENERATOR.as_posix()}: {exc.strerror}") from exc
    if completed.returncode != 0:
        lines = completed.stderr.splitlines()
        first = f": {lines[0]}" if lines else ""
        raise cli.ToolError("STALE_VECTORS", f"gen_vectors.py --check exited {completed.returncode}{first}")


def open_run(root: Path) -> str:
    """Create a fresh nonce, its empty run directory and `CURRENT.json`; return the nonce.

    `CURRENT.json` is written after the run directory is created, so its
    modification time is the reference of `compare`: a result file older than it
    was not written by this run.
    """
    output_dir = root / VECTOR_DIR / OUTPUT_DIR_NAME
    nonce = "0x" + secrets.token_hex(16)
    try:
        output_dir.mkdir(exist_ok=True)
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot create {OUTPUT_DIR_NAME}: {exc.strerror}") from exc
    try:
        (output_dir / nonce).mkdir()
    except FileExistsError as exc:
        raise cli.ToolError("RUN_EXISTS", f"the run directory {nonce} already exists") from exc
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot create the run directory {nonce}: {exc.strerror}") from exc
    text = json.dumps({"format": RUN_FORMAT, "run": nonce}, indent=2) + "\n"
    temporary = output_dir / f".{CURRENT_NAME}.tmp"
    try:
        temporary.write_text(text, encoding="ascii")
        os.replace(temporary, output_dir / CURRENT_NAME)
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot write {CURRENT_NAME}: {exc.strerror}") from exc
    return nonce


def prepare(root: Path) -> tuple[str, Coverage]:
    """Phase prepare: generator check, coverage check, new run. Return the nonce and the coverage."""
    check_generator(root)
    coverage = load_coverage(root)
    return open_run(root), coverage


# ---------------------------------------------------------------------------
# Phase forge.
# ---------------------------------------------------------------------------


def run_forge(root: Path) -> list[str]:
    """Run the two forge suites of the gate with their output on the console; return one finding per failure."""
    forge = shutil.which("forge")
    if forge is None:
        raise cli.ToolError("ENVIRONMENT", "forge is not on PATH")
    findings: list[str] = []
    for contract in FORGE_CONTRACTS:
        command = [forge, "test", "--offline", "--match-contract", contract]
        sys.stdout.flush()
        try:
            completed = subprocess.run(command, cwd=root, check=False)
        except OSError as exc:
            raise cli.ToolError("ENVIRONMENT", f"cannot run forge: {exc.strerror}") from exc
        if completed.returncode != 0:
            findings.append(f"FORGE: forge test --offline --match-contract {contract} exited {completed.returncode}")
    return findings


# ---------------------------------------------------------------------------
# Phase compare.
# ---------------------------------------------------------------------------


def output_form(node: Any) -> Any:
    """`node` with every byte string longer than MAX_INLINE_BYTES replaced by `{"sha256", "length"}`.

    Integers have at most 64 hex digits, so a hex string above 2 * MAX_INLINE_BYTES
    digits is always a byte string.
    """
    if type(node) is dict:
        return {name: output_form(value) for name, value in node.items()}
    if type(node) is list:
        return [output_form(value) for value in node]
    if type(node) is str and len(node) > 2 + 2 * MAX_INLINE_BYTES and BYTES_PATTERN.fullmatch(node):
        raw = bytes.fromhex(node[2:])
        return {"sha256": _sha256_hex(raw), "length": hex(len(raw))}
    return node


def element_parameter(op: str, pre: dict[str, Any]) -> int | bool | None:
    """The extra parser argument of an element op (kind, mask, n or modePq) read from `pre`, None without one."""
    name = load_oracle().vectors.CODEC_PARAMETERS.get(op)
    if name is None:
        return None
    if name in BOOLEAN_PARAMETERS:
        if type(pre[name]) is not bool:
            raise ValueError(f"pre.{name} is not a boolean")
        return bool(pre[name])
    return int(pre[name], 16)


def oracle_result(op: str, vector: dict[str, Any]) -> Any:
    """The oracle's result for one vector, in output form, recomputed from `calldata` and `pre` only.

    Every op id, those of vector schema v3 included, is recomputed here from the inputs: the
    `expected` object of the vector file is never read.
    """
    oracle = load_oracle()
    pre = vector["pre"]
    data = bytes.fromhex(vector["calldata"][2:])
    try:
        if op in oracle.vectors.CODEC_ELEMENTS:
            parameter = element_parameter(op, pre)
            result = oracle.gen_vectors.codec_expected(op, data, int(pre["offset"], 16), parameter)
        elif op == oracle.vectors.USER_OP_SPLIT:
            result = oracle.gen_vectors.split_expected(data)
        elif op == OPERATION:
            result = oracle.gen_vectors.operation_expected(data, pre["form"], pre["modePq"])
        elif op in oracle.vectors.PURE_OPS:
            result = oracle.vectors.pure_expected(op, pre)
        else:
            raise cli.ToolError("ORACLE", f"{vector['id']}: no oracle function for op {op!r}")
    except (oracle.errors.GlauxError, oracle.errors.VectorFormatError, ValueError, KeyError, IndexError) as exc:
        raise cli.ToolError("ORACLE", f"{vector['id']}: {type(exc).__name__}: {exc}") from exc
    return output_form(result)


def _show(value: Any) -> str:
    """A short JSON rendering of a value."""
    text = json.dumps(value, separators=(",", ":"))
    return text if len(text) <= MAX_SHOWN else text[: MAX_SHOWN - 3] + "..."


def _field(path: Sequence[str | int]) -> str:
    """The field path of a difference, rooted at `result`."""
    return "/".join(("result", *(str(part) for part in path)))


def first_difference(actual: Any, expected: Any, path: tuple[str | int, ...] = ()) -> str | None:
    """`<field path>: <detail>` at the first place where `actual` differs from `expected`, or None.

    Objects are closed (a missing or an extra key is a difference), arrays have
    the same length, and scalars have the same JSON type and value. Keys are
    visited in the order of `expected`, then the extra keys of `actual`.
    """
    if type(expected) is dict:
        if type(actual) is not dict:
            return f"{_field(path)}: solidity {_show(actual)}, oracle an object"
        for name, value in expected.items():
            if name not in actual:
                return f"{_field((*path, name))}: missing in the Solidity result"
            found = first_difference(actual[name], value, (*path, name))
            if found is not None:
                return found
        for name in actual:
            if name not in expected:
                return f"{_field((*path, name))}: not in the oracle result"
        return None
    if type(expected) is list:
        if type(actual) is not list:
            return f"{_field(path)}: solidity {_show(actual)}, oracle an array"
        if len(actual) != len(expected):
            return f"{_field(path)}: solidity {len(actual)} entries, oracle {len(expected)}"
        for index, (left, right) in enumerate(zip(actual, expected, strict=True)):
            found = first_difference(left, right, (*path, index))
            if found is not None:
                return found
        return None
    if type(actual) is not type(expected) or actual != expected:
        return f"{_field(path)}: solidity {_show(actual)}, oracle {_show(expected)}"
    return None


def read_current(root: Path) -> CurrentRun:
    """Read `CURRENT.json`: exactly `{"format": "glaux.parity-run/1", "run": <nonce>}`."""
    path = root / VECTOR_DIR / OUTPUT_DIR_NAME / CURRENT_NAME
    if not path.is_file():
        raise cli.ToolError("NO_RUN", f"{OUTPUT_DIR_NAME}/{CURRENT_NAME} is missing")
    try:
        written_ns = path.stat().st_mtime_ns
        document = _read_json(path)
    except OSError as exc:
        raise cli.ToolError("IO", f"cannot read {CURRENT_NAME}: {exc.strerror}") from exc
    except BadJsonError as exc:
        raise cli.ToolError("CURRENT", f"{CURRENT_NAME}: {exc}") from exc
    if (
        type(document) is not dict
        or tuple(sorted(document)) != tuple(sorted(CURRENT_KEYS))
        or document["format"] != RUN_FORMAT
        or type(document["run"]) is not str
        or RUN_PATTERN.fullmatch(document["run"]) is None
    ):
        raise cli.ToolError("CURRENT", f"{CURRENT_NAME} is not a {RUN_FORMAT} document")
    return CurrentRun(document["run"], written_ns)


def _check_freshness(covered: CoveredFile | None, path: str, document: Any, nonce: str) -> None:
    """A result file of another run, or computed from another vector file, is a freshness error."""
    if type(document) is not dict:
        return
    run = document.get("run")
    if type(run) is str and RUN_PATTERN.fullmatch(run) is not None and run != nonce:
        raise cli.ToolError("FOREIGN_RUN", f"{path}: written for run {run}, not {nonce}")
    source = document.get("source")
    if covered is None or type(source) is not dict:
        return
    digest = source.get("sha256")
    if type(digest) is str and WORD_PATTERN.fullmatch(digest) is not None and digest != covered.sha256:
        raise cli.ToolError("STALE_SOURCE", f"{path}: computed from a vector file whose SHA-256 is not the manifest's")


def _closed_findings(node: Any, keys: Sequence[str], where: str) -> list[str]:
    """The missing and extra keys of a closed object, or one finding when `node` is not an object."""
    if type(node) is not dict:
        return [f"{where}: not an object"]
    findings = [f"{where}: missing key {name!r}" for name in keys if name not in node]
    findings += [f"{where}: unexpected key {name!r}" for name in node if name not in keys]
    return findings


def _result_file_findings(covered: CoveredFile, document: Any) -> list[str]:
    """Every structural finding of one result file; an empty list means its results can be compared."""
    bad = f"BAD_RESULT_FILE: {covered.path}"
    findings = _closed_findings(document, OUTPUT_KEYS, bad)
    if findings:
        return findings
    if document["format"] != OUTPUT_FORMAT:
        findings.append(f"{bad}: format {_show(document['format'])}, expected {OUTPUT_FORMAT!r}")
    if type(document["run"]) is not str or RUN_PATTERN.fullmatch(document["run"]) is None:
        findings.append(f"{bad}: run {_show(document['run'])} is not a 16-byte hex string")
    if document["op"] != covered.op:
        findings.append(f"{bad}: op {_show(document['op'])}, the manifest says {covered.op!r}")
    source = document["source"]
    source_findings = _closed_findings(source, SOURCE_KEYS, f"{bad}: source")
    findings += source_findings
    if not source_findings:
        if source["path"] != covered.path:
            findings.append(f"{bad}: source path {_show(source['path'])}, expected {covered.path!r}")
        if type(source["sha256"]) is not str or WORD_PATTERN.fullmatch(source["sha256"]) is None:
            findings.append(f"{bad}: source sha256 {_show(source['sha256'])} is not a 32-byte hex string")
    results = document["results"]
    if type(results) is not list:
        return [*findings, f"{bad}: results is not an array"]
    for index, entry in enumerate(results):
        entry_findings = _closed_findings(entry, RESULT_KEYS, f"{bad}: results/{index}")
        findings += entry_findings
        if not entry_findings and type(entry["id"]) is not str:
            findings.append(f"{bad}: results/{index}: id is not a string")
    if findings:
        return findings
    ids = [entry["id"] for entry in results]
    duplicates = sorted(identifier for identifier, count in Counter(ids).items() if count > 1)
    findings += [f"DUPLICATE_ID: {covered.path}: id {identifier!r} appears more than once" for identifier in duplicates]
    if len(results) != len(covered.vectors):
        findings.append(f"COUNT: {covered.path}: {len(results)} results, the manifest count is {len(covered.vectors)}")
    elif not duplicates:
        for index, (identifier, vector) in enumerate(zip(ids, covered.vectors, strict=True)):
            if identifier != vector["id"]:
                findings.append(f"ORDER: {covered.path}: result {index} has id {identifier!r}, not {vector['id']!r}")
                break
    return findings


def compare(root: Path, nonce: str) -> tuple[list[str], list[str], str]:
    """Phase compare. Return `(findings, per-op report lines, success message)`; raise `ToolError` on rc 2."""
    coverage = load_coverage(root)
    current = read_current(root)
    if current.run != nonce:
        raise cli.ToolError("STALE_RUN", f"{CURRENT_NAME} names run {current.run}, not {nonce}")
    run_dir = root / VECTOR_DIR / OUTPUT_DIR_NAME / nonce
    if not run_dir.is_dir():
        raise cli.ToolError("NO_RUN", f"the run directory {nonce} is missing")
    present, odd = _tree(run_dir)
    by_path = {covered.path: covered for covered in coverage.files}
    documents: dict[str, Any] = {}
    unreadable: dict[str, str] = {}
    for path in sorted(present):
        target = run_dir / path
        try:
            written_ns = target.stat().st_mtime_ns
        except OSError as exc:
            raise cli.ToolError("IO", f"cannot read {path}: {exc.strerror}") from exc
        if written_ns < current.written_ns:
            raise cli.ToolError("STALE_RESULT", f"{path}: written before the run was opened")
        try:
            documents[path] = _read_json(target)
        except BadJsonError as exc:
            unreadable[path] = str(exc)
    for path, document in documents.items():
        _check_freshness(by_path.get(path), path, document, nonce)
    findings = [f"BAD_RESULT_FILE: {path}: not a regular file" for path in odd]
    findings += [f"MISSING_RESULT_FILE: {path}" for path in sorted(set(by_path) - present)]
    findings += [f"EXTRA_RESULT_FILE: {path}" for path in sorted(present - set(by_path))]
    tallies: dict[str, OpTally] = {}
    for covered in coverage.files:
        tally = tallies.setdefault(covered.op, OpTally())
        if covered.path not in present:
            continue
        if covered.path in unreadable:
            findings.append(f"BAD_RESULT_FILE: {covered.path}: {unreadable[covered.path]}")
            continue
        document = documents[covered.path]
        file_findings = _result_file_findings(covered, document)
        findings += file_findings
        if file_findings:
            continue
        for vector, entry in zip(covered.vectors, document["results"], strict=True):
            difference = first_difference(entry["result"], oracle_result(covered.op, vector))
            tally.compared += 1
            if difference is not None:
                tally.differing += 1
                if len(tally.details) < MAX_REPORTED_PER_OP:
                    tally.details.append(f"DIFF: {vector['id']}: {difference}")
    report: list[str] = []
    for op, tally in tallies.items():
        report.append(f"{op}: {tally.compared} compared, {tally.differing} differ")
        findings += tally.details
        if tally.differing > len(tally.details):
            findings.append(f"DIFF: {op}: {tally.differing - len(tally.details)} more differing vectors")
    compared = sum(tally.compared for tally in tallies.values())
    if compared != coverage.total:
        findings.append(f"COUNT: {compared} of {coverage.total} covered vectors compared")
    return findings, report, f"compare: run {nonce}: {coverage.summary()}, no difference"


# ---------------------------------------------------------------------------
# Command line.
# ---------------------------------------------------------------------------


def _parser() -> cli.StrictArgumentParser:
    """Build the command-line parser."""
    parser = cli.StrictArgumentParser(TOOL)
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("--run")
    parser.add_argument("--root", default=str(ROOT))
    return parser


def _arguments(argv: Sequence[str]) -> tuple[str, Path, str | None]:
    """Parse and check the command line: `(phase, root, nonce)`; `--run` is required by compare only."""
    args = _parser().parse_args(list(argv))
    if (args.phase == "compare") != (args.run is not None):
        raise cli.UsageError("--run goes with compare, and only with compare")
    if args.run is not None and RUN_PATTERN.fullmatch(args.run) is None:
        raise cli.UsageError("--run takes 0x and 32 lowercase hex digits")
    return args.phase, Path(args.root), args.run


def _finish(findings: list[str], report: list[str], message: str) -> int:
    """Print the per-op report, then the protocol outcome."""
    for line in report:
        _say(line)
    if findings:
        status = cli.fail(TOOL, findings)
        incomplete = any(re.fullmatch(r"COUNT: [0-9]+ of [0-9]+ covered vectors compared", item) for item in findings)
        return cli.EXIT_ERROR if incomplete else status
    return cli.succeed(TOOL, message)


def main(argv: Sequence[str]) -> int:
    """Run the gate on `argv` (without the program name) and return its exit code."""
    try:
        phase, root, nonce = _arguments(argv)
    except (cli.UsageError, argparse.ArgumentError):
        return cli.error(TOOL, "USAGE", "invalid arguments")
    try:
        if phase == "compare":
            if nonce is None:  # unreachable: `_arguments` requires --run with compare
                return cli.error(TOOL, "USAGE", "invalid arguments")
            return _finish(*compare(root, nonce))
        nonce, coverage = prepare(root)
        if phase == "prepare":
            return cli.succeed(TOOL, f"prepare: {coverage.summary()}; run {nonce}")
        _say(f"prepare: {coverage.summary()}; run {nonce}")
        forge_findings = run_forge(root)
        findings, report, message = compare(root, nonce)
        return _finish([*forge_findings, *findings], report, message)
    except cli.ToolError as exc:
        return cli.error(TOOL, exc.code, exc.detail)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
