"""Record and verify the code hashes of every deployed contract.

The deployed contracts are those compiled from `src/` plus the vendored P-256
verifier (the selection rules are in `forge_artifacts`).

`codehash.lock` holds, per contract, the keccak256 of the runtime code and of
the creation code, the compiler version and the pipeline (`via_ir`), plus a
`canonical` flag. A canonical entry is a published contract: its addresses are
derived from these hashes, so `--update` refuses to change or drop it unless
`--allow-canonical-change` is given.

Usage::

    codehash_lock.py (--check | --update) [--out DIR] [--lock FILE] [--allow-canonical-change]

`--check` compares a build against the lock; `--update` rewrites the lock from
a build, atomically. The defaults are `<repo>/out` and `<repo>/codehash.lock`.
"""

import argparse
import contextlib
import json
import os
import re
import stat
import sys
import tempfile
from collections import Counter
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path
from typing import Any

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import cli, forge_artifacts, strict_json  # noqa: E402

TOOL = "codehash_lock"
LOCK_VERSION = 1
TOP_LEVEL_KEYS = ("version", "contracts")
FIELDS = ("name", "runtime_keccak", "initcode_keccak", "solc", "via_ir", "canonical")
COMPARED_FIELDS = ("runtime_keccak", "initcode_keccak", "solc", "via_ir")
NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
HASH_PATTERN = re.compile(r"0x[0-9a-f]{64}")
NEW_FILE_MODE = 0o644

Lock = dict[str, Any]


def _is_name(value: Any) -> bool:
    """A contract name: an ASCII identifier."""
    return isinstance(value, str) and NAME_PATTERN.fullmatch(value) is not None


def _is_hash(value: Any) -> bool:
    """A keccak256 digest: `0x` and 64 lowercase hex digits."""
    return isinstance(value, str) and HASH_PATTERN.fullmatch(value) is not None


def _is_solc(value: Any) -> bool:
    """A compiler version: a non-empty string."""
    return isinstance(value, str) and value != ""


def _is_bool(value: Any) -> bool:
    """A JSON boolean; the integers 0 and 1 are not booleans."""
    return type(value) is bool


VALIDATORS: dict[str, Callable[[Any], bool]] = {
    "name": _is_name,
    "runtime_keccak": _is_hash,
    "initcode_keccak": _is_hash,
    "solc": _is_solc,
    "via_ir": _is_bool,
    "canonical": _is_bool,
}


def _parser() -> cli.StrictArgumentParser:
    """Build the command-line parser."""
    parser = cli.StrictArgumentParser(TOOL)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--update", action="store_true")
    parser.add_argument("--out", default=str(cli.REPO_ROOT / "out"))
    parser.add_argument("--lock", default=str(cli.REPO_ROOT / "codehash.lock"))
    parser.add_argument("--allow-canonical-change", action="store_true")
    return parser


def _parse_lock(raw: bytes) -> tuple[Any, str | None]:
    """Decode the lock: `(document, None)`, or `(None, LOCK_PARSE detail)`."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        # JSON text is UTF-8: report the first invalid byte like a decoder error.
        prefix = raw[: exc.start].decode("utf-8")
        return None, _position(prefix.count("\n") + 1, len(prefix) - prefix.rfind("\n"))
    try:
        return strict_json.loads(text), None
    except strict_json.DuplicateKeyError as exc:
        return None, f"duplicate key '{exc.key}'"
    except strict_json.InvalidConstantError as exc:
        return None, f"invalid constant '{exc.token}'"
    except json.JSONDecodeError as exc:
        return None, _position(exc.lineno, exc.colno)
    except (ValueError, RecursionError):
        # Integers beyond the interpreter's digit limit, or nesting too deep.
        return None, "unsupported JSON value"


def _position(line: int, column: int) -> str:
    """Format the location of invalid JSON."""
    return f"invalid JSON at line {line} column {column}"


def _schema_findings(document: Any) -> list[str]:
    """Return every `LOCK_SCHEMA` detail of `document`, in the normative order."""
    if not isinstance(document, dict):
        return ["top level must be an object"]
    findings = [f"missing key '{key}'" for key in TOP_LEVEL_KEYS if key not in document]
    findings += [f"unexpected key '{key}'" for key in sorted(set(document) - set(TOP_LEVEL_KEYS))]
    if "version" in document and not (type(document["version"]) is int and document["version"] == LOCK_VERSION):
        findings.append(f"version must be {LOCK_VERSION}")
    if "contracts" not in document:
        return findings
    contracts = document["contracts"]
    if not isinstance(contracts, list):
        findings.append("contracts must be an array")
        return findings
    entry_findings = [detail for index, entry in enumerate(contracts) for detail in _entry_findings(index, entry)]
    findings += entry_findings
    if entry_findings:
        return findings
    names = [entry["name"] for entry in contracts]
    duplicates = sorted(name for name, count in Counter(names).items() if count > 1)
    findings += [f"duplicate contract name '{name}'" for name in duplicates]
    if not duplicates and any(left >= right for left, right in pairwise(names)):
        findings.append("contracts not sorted by name")
    return findings


def _entry_findings(index: int, entry: Any) -> list[str]:
    """Return the `LOCK_SCHEMA` details of one contract entry."""
    if not isinstance(entry, dict):
        return [f"contracts[{index}] must be an object"]
    findings = [f"contracts[{index}]: missing field '{field}'" for field in FIELDS if field not in entry]
    findings += [f"contracts[{index}]: unexpected field '{field}'" for field in sorted(set(entry) - set(FIELDS))]
    findings += [
        f"contracts[{index}].{field}: invalid value"
        for field in FIELDS
        if field in entry and not VALIDATORS[field](entry[field])
    ]
    return findings


def _read_lock(lock_path: Path, lock_arg: str) -> tuple[Lock | None, list[str]]:
    """Read and validate the lock: `(lock, findings)`, with `lock` None on findings."""
    try:
        raw = lock_path.read_bytes()
    except OSError as exc:
        raise cli.ToolError("LOCK_UNREADABLE", lock_arg) from exc
    document, parse_detail = _parse_lock(raw)
    if parse_detail is not None:
        return None, [f"LOCK_PARSE: {parse_detail}"]
    schema = _schema_findings(document)
    if schema:
        return None, [f"LOCK_SCHEMA: {detail}" for detail in schema]
    return document, []


def _artifact_findings(groups: dict[str, forge_artifacts.NameGroup], name: str) -> list[str]:
    """Return the `DUPLICATE_ARTIFACT` and `UNLINKED` findings of one name."""
    group = groups.get(name)
    findings: list[str] = []
    if group is not None and group.duplicate:
        findings.append(f"DUPLICATE_ARTIFACT: {name}")
    if group is not None and group.unlinked:
        findings.append(f"UNLINKED: {name}")
    return findings


def _check(lock: Lock, groups: dict[str, forge_artifacts.NameGroup]) -> tuple[list[str], str]:
    """Compare the build with the lock, name by name."""
    entries = {entry["name"]: entry for entry in lock["contracts"]}
    findings: list[str] = []
    for name in sorted(set(groups) | set(entries)):
        findings += _artifact_findings(groups, name)
        group, entry = groups.get(name), entries.get(name)
        if group is not None and entry is None:
            findings.append(f"MISSING_ENTRY: {name}")
        if group is None and entry is not None:
            findings.append(f"STALE_ENTRY: {name}")
        if group is None or entry is None or not group.usable:
            continue
        built = group.artifacts[0].lock_fields()
        findings += [
            f"MISMATCH: {name}.{field}: lock {json.dumps(entry[field])} build {json.dumps(built[field])}"
            for field in COMPARED_FIELDS
            if entry[field] != built[field]
        ]
    return findings, f"OK {len(entries)} contracts"


def _update(
    lock: Lock, groups: dict[str, forge_artifacts.NameGroup], lock_path: Path, lock_arg: str, allow_canonical: bool
) -> tuple[list[str], str]:
    """Rewrite the lock from the build, unless a finding blocks the update."""
    findings = [finding for name in sorted(groups) for finding in _artifact_findings(groups, name)]
    if findings:
        return findings, ""
    old_entries = {entry["name"]: entry for entry in lock["contracts"]}
    new_entries: list[dict[str, Any]] = []
    for name in sorted(groups):
        old = old_entries.get(name)
        new_entries.append(
            {
                "name": name,
                **groups[name].artifacts[0].lock_fields(),
                "canonical": old["canonical"] if old is not None else False,
            }
        )
    new_by_name = {entry["name"]: entry for entry in new_entries}
    if not allow_canonical:
        findings = [
            f"CANONICAL_CHANGE: {name}"
            for name, old in sorted(old_entries.items())
            if old["canonical"] and _changed(old, new_by_name.get(name))
        ]
        if findings:
            return findings, ""
    new_lock: Lock = {"version": LOCK_VERSION, "contracts": new_entries}
    # Never write a lock that the next read would reject (for example a contract
    # name that is not an ASCII identifier).
    invalid = _schema_findings(new_lock)
    if invalid:
        return [f"LOCK_SCHEMA: {detail}" for detail in invalid], ""
    _write_atomically(lock_path, lock_arg, (json.dumps(new_lock, indent=2, ensure_ascii=True) + "\n").encode())
    return [], f"UPDATED {len(new_entries)} contracts"


def _changed(old: dict[str, Any], new: dict[str, Any] | None) -> bool:
    """True when `new` is absent or differs from `old` in a compared field."""
    return new is None or any(old[field] != new[field] for field in COMPARED_FIELDS)


def _write_atomically(path: Path, path_arg: str, data: bytes) -> None:
    """Replace `path` with `data` through a temporary file in the same directory."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else NEW_FILE_MODE
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    except OSError as exc:
        raise cli.ToolError("LOCK_WRITE", path_arg) from exc
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise cli.ToolError("LOCK_WRITE", path_arg) from exc


def _run(args: argparse.Namespace) -> tuple[list[str], str]:
    """Execute one `--check` or `--update` run."""
    if args.allow_canonical_change and not args.update:
        raise cli.UsageError("--allow-canonical-change requires --update")
    lock_path, out_path = Path(args.lock), Path(args.out)
    lock_exists = os.path.lexists(lock_path)
    if args.check and not lock_exists:
        raise cli.ToolError("LOCK_MISSING", args.lock)
    if not out_path.is_dir():
        raise cli.ToolError("OUT_MISSING", args.out)
    lock: Lock = {"version": LOCK_VERSION, "contracts": []}
    if lock_exists:
        read, findings = _read_lock(lock_path, args.lock)
        if read is None:
            return findings, ""
        lock = read
    groups = forge_artifacts.group_by_name(forge_artifacts.discover(out_path))
    if args.check:
        return _check(lock, groups)
    return _update(lock, groups, lock_path, args.lock, args.allow_canonical_change)


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    return cli.run(TOOL, argv, _parser(), _run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
