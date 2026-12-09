#!/usr/bin/env python3
"""Verify the constructor code-hash pins of the account core against a Forge build.

Four runtime hashes are compile-time literals of creation code:

* `P256_SOFT_HASH`: keccak256 of the vendored P-256 verifier runtime. Defined in
  `src/lib/GlauxConstants.sol`; embedded in the creation code of `GlauxChecks`,
  `GlauxCold` and `GlauxAccount`.
* `SLH_VERIFIER_HASH`: keccak256 of the `GlauxSlhVerifier` runtime. Defined in
  `src/lib/GlauxConstants.sol`; embedded in the creation code of `GlauxChecks` only.
* `CHECKS_HASH`: keccak256 of the `GlauxChecks` runtime with the curve backend `F`
  and the SLH verifier `V` embedded. Defined in `src/GlauxCold.sol`; embedded in the
  creation code of `GlauxCold` and `GlauxAccount`.
* `COLD_HASH`: keccak256 of the `GlauxCold` runtime with `F`, the checks contract `C`
  and its own address `R` embedded. Defined in `src/GlauxAccount.sol`; embedded in
  the creation code of `GlauxAccount`.

None of them may occupy a byte of any runtime code, template or materialized.

The gate reads `<out>/<Name>.sol/<Name>.json` for `P256Verifier`, `GlauxSlhVerifier`,
`GlauxChecks`, `GlauxCold` and `GlauxAccount` and checks, in order:

1. `codehash.lock`: `initcode_keccak` is keccak256 of the creation code and
   `runtime_keccak` is keccak256 of the runtime template, every immutable slot zero,
   exactly as `scripts/tools/codehash_lock.py` records it. Every immutable slot of
   the template must be zero, 32 bytes long and disjoint from the others. The
   fixed-code verifiers `P256Verifier` and `GlauxSlhVerifier` must have no immutable
   at all, so their runtime template is their deployed runtime.
2. The runtimes of `GlauxChecks` and `GlauxCold`, materialized from the template and
   the configured addresses. Immutable slots are bound to roles by declaration name.
   The names are resolved to compiler AST node ids through the build-info unit that
   produced the artifact or, without build-info, through the `ast` field of the
   artifacts. Numeric node ids never appear in the configuration, so adding a line to
   a source file cannot break the binding.
3. Creation-code inclusion and runtime exclusion of the four hashes.
4. The Solidity literals and the imports of the four hashes in `src/` and in the
   configured test fixtures.

Usage::

    check_checks_hash.py CONFIG [--pre-canonical | --require-canonical] [--manifest FILE | --emit] [--root DIR]

`--pre-canonical` uses the `pre_canonical` addresses and accepts lock entries that are
not canonical. Every other run uses the `canonical` addresses and requires
`canonical: true` on the five lock entries. `--emit` prints the deterministic
`checks_hash` manifest section; `--manifest` verifies a full CREATE2 DAG deployment
manifest against the build: its `checks_hash` section, its `canonical` flag and its
`steps`. A manifest without `canonical` or without `steps` is refused.
"""

import argparse
import glob
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

ROLES = ("F", "V", "C", "R")
CONTRACTS = ("P256Verifier", "GlauxSlhVerifier", "GlauxChecks", "GlauxCold", "GlauxAccount")
CORE = ("GlauxChecks", "GlauxCold", "GlauxAccount")
# Fixed-code verifiers: no immutable, so the runtime template is the deployed runtime.
FIXED = ("P256Verifier", "GlauxSlhVerifier")
SOURCES = {
    "P256Verifier": "lib/p256-verifier/src/P256Verifier.sol",
    "GlauxSlhVerifier": "src/GlauxSlhVerifier.sol",
    "GlauxChecks": "src/GlauxChecks.sol",
    "GlauxCold": "src/GlauxCold.sol",
    "GlauxAccount": "src/GlauxAccount.sol",
    "GlauxEntry": "src/GlauxEntry.sol",
}
NICK_DEPLOYER = "0x4e59b44847b379578588920cA78FbF26c0B4956C"
DAG_STEPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("F", "P256Verifier", ()),
    ("V", "GlauxSlhVerifier", ()),
    ("C", "GlauxChecks", ("F", "V")),
    ("R", "GlauxCold", ("F", "C")),
    ("I", "GlauxAccount", ("F", "R", "C")),
    ("Entry", "GlauxEntry", ("I",)),
)
# Clone creation code of `GlauxCommit.cloneInitCode(impl)`: PREFIX ++ impl ++ SUFFIX (62 bytes).
CLONE_INIT_PREFIX = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
CLONE_INIT_SUFFIX = bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
# DAG role: the pin that is the keccak256 of its runtime.
DAG_PIN_BY_ROLE = {"F": "P256_SOFT_HASH", "V": "SLH_VERIFIER_HASH", "C": "CHECKS_HASH", "R": "COLD_HASH"}
# DAG contracts whose runtime is materialized from the template: {declaration name: DAG value}.
DAG_MATERIALIZED_IMMUTABLES = {
    "GlauxAccount": {"P256_SOFT": "F", "COLD": "R", "CHECKS": "C", "INIT_HASH": "INIT_HASH"},
    "GlauxEntry": {"IMPL": "I", "INIT_HASH": "INIT_HASH"},
}
DAG_BYTES32_IMMUTABLES = frozenset({"INIT_HASH"})
MATERIALIZED ={"GlauxChecks": ("F", "V"), "GlauxCold": ("F", "C", "R")}
DEFAULT_IMMUTABLES = {
    "GlauxChecks": {"P256_SOFT": "F", "SLH_VERIFIER": "V"},
    "GlauxCold": {"P256_SOFT": "F", "CHECKS": "C", "SELF": "R"},
}
# Pin: (contract whose runtime it hashes, defining source, creation codes that embed it).
PINS = {
    "P256_SOFT_HASH": ("P256Verifier", "src/lib/GlauxConstants.sol", ("GlauxChecks", "GlauxCold", "GlauxAccount")),
    "SLH_VERIFIER_HASH": ("GlauxSlhVerifier", "src/lib/GlauxConstants.sol", ("GlauxChecks",)),
    "CHECKS_HASH": ("GlauxChecks", "src/GlauxCold.sol", ("GlauxCold", "GlauxAccount")),
    "COLD_HASH": ("GlauxCold", "src/GlauxAccount.sol", ("GlauxAccount",)),
}
# Source: {pin: import path}. Each pin is imported exactly once, by name and without alias.
IMPORTS = {
    "src/GlauxAccount.sol": {"CHECKS_HASH": "./GlauxCold.sol"},
    "test/size/GlauxChecksHash.t.sol": {
        "CHECKS_HASH": "../../src/GlauxCold.sol",
        "P256_SOFT_HASH": "../../src/lib/GlauxConstants.sol",
        "SLH_VERIFIER_HASH": "../../src/lib/GlauxConstants.sol",
    },
    "test/size/GlauxColdHash.t.sol": {
        "COLD_HASH": "../../src/GlauxAccount.sol",
        "P256_SOFT_HASH": "../../src/lib/GlauxConstants.sol",
    },
}
MODES = {False: ("pre-canonical", "pre_canonical"), True: ("canonical", "canonical")}
CONFIG_VERSION = 1
CONFIG_KEYS = frozenset({"version", "lock", "out", "addresses", "immutables", "fixture_literals"})
LOCK_VERSION = 1
MANIFEST_VERSION = 2
LOCK_FIELDS = ("initcode_keccak", "runtime_keccak")
SLOT = 32
HEX = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HASH_LITERAL = re.compile(r"0[xX][0-9a-fA-F]{64}")
IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
REF_ID = re.compile(r"[0-9]+")
DECLARATION_MODIFIERS = frozenset({"constant", "immutable", "internal", "private", "public"})
VISIBILITIES = frozenset({"internal", "private", "public"})
EXPRESSION_KEYWORDS = frozenset({"return", "if", "switch"})
TOKEN = re.compile(
    r"""//[^\r\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"0[xX][\w$]+|[A-Za-z_$][\w$]*|[=!<>]=|\S",
    re.S,
)


class CheckError(ValueError):
    """The build, the lock, the sources or the configuration break a code-hash pin."""


def require(ok: Any, message: str) -> None:
    """Raise `CheckError(message)` unless `ok` is truthy."""
    if not ok:
        raise CheckError(message)


def keccak256(data: bytes) -> bytes:
    """Return the keccak256 digest of `data` (pycryptodome)."""
    from Crypto.Hash import keccak

    return keccak.new(digest_bits=256, data=data).digest()


def hex0x(data: bytes) -> str:
    """Format bytes as `0x` followed by lowercase hex."""
    return "0x" + data.hex()


def same(left: Any, right: Any) -> bool:
    """Compare two JSON values, keeping the distinction between `true` and `1`."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def dig(value: Any, *keys: str) -> Any:
    """Return `value[k0][k1]...`, or None when a level is missing or not an object."""
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    return value


def read_json(path: Path, label: str) -> Any:
    """Decode a JSON file, rejecting duplicate keys and non-finite constants."""

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            require(key not in result, f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def constant(token: str) -> Any:
        raise CheckError(f"{label}: invalid JSON constant {token}")

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise CheckError(f"{label}: missing file") from error
    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=constant)
    except json.JSONDecodeError as error:
        raise CheckError(f"{label}: invalid JSON ({error.msg})") from error


def hex_bytes(value: Any, where: str, size: int | None = None) -> bytes:
    """Decode a `0x` hex string, optionally of an exact byte length."""
    require(isinstance(value, str) and HEX.fullmatch(value) is not None, f"{where}: invalid hex")
    data = bytes.fromhex(value[2:])
    require(size is None or len(data) == size, f"{where}: expected {size} bytes")
    return data


def relative_path(value: Any, where: str) -> str:
    """Accept a canonical relative POSIX path that stays inside the root."""
    require(isinstance(value, str) and value, f"{where}: expected a path")
    parts = value.split("/")
    require("\\" not in value and all(part not in ("", ".", "..") for part in parts), f"{where}: invalid path")
    return value


# Configuration.


@dataclass(frozen=True, slots=True)
class Config:
    """A validated gate configuration."""

    lock: str
    out: str
    addresses: dict[str, dict[str, bytes]]
    immutables: dict[str, dict[str, str]]
    fixtures: dict[str, tuple[str, ...]]


def parse_config(doc: Any, label: str) -> Config:
    """Validate the decoded configuration file."""
    require(isinstance(doc, dict), f"{label}: the configuration must be an object")
    unknown = sorted(set(doc) - CONFIG_KEYS)
    require(not unknown, f"{label}: unknown keys {unknown}")
    version = doc.get("version")
    require(type(version) is int and version == CONFIG_VERSION, f"{label}: version must be {CONFIG_VERSION}")
    lock = relative_path(doc.get("lock", "codehash.lock"), f"{label}: lock")
    out = relative_path(doc.get("out", "out"), f"{label}: out")

    sets = doc.get("addresses")
    allowed = {key for _, key in MODES.values()}
    require(
        isinstance(sets, dict) and sets and set(sets) <= allowed,
        f"{label}: addresses must hold a pre_canonical and/or a canonical set",
    )
    addresses: dict[str, dict[str, bytes]] = {}
    for key, roles in sets.items():
        where = f"{label}: addresses.{key}"
        require(
            isinstance(roles, dict) and set(roles) == set(ROLES), f"{where}: expected exactly the roles F, V, C, R"
        )
        parsed = {}
        for role in ROLES:
            value = hex_bytes(roles[role], f"{where}.{role}", 20)
            require(any(value), f"{where}.{role}: zero address")
            parsed[role] = value
        require(len(set(parsed.values())) == len(ROLES), f"{where}: duplicate address")
        addresses[key] = parsed

    immutables = doc.get("immutables", DEFAULT_IMMUTABLES)
    require(
        isinstance(immutables, dict) and set(immutables) == set(MATERIALIZED),
        f"{label}: immutables must bind {', '.join(MATERIALIZED)}",
    )
    for name, binding in immutables.items():
        where = f"{label}: immutables.{name}"
        require(
            isinstance(binding, dict) and all(IDENTIFIER.fullmatch(key) for key in binding),
            f"{where}: bind immutables by declaration name, not by AST node id",
        )
        require(
            all(isinstance(role, str) for role in binding.values())
            and sorted(binding.values()) == sorted(MATERIALIZED[name]),
            f"{where}: must bind each of {', '.join(MATERIALIZED[name])} exactly once",
        )

    raw_fixtures = doc.get("fixture_literals", {})
    require(isinstance(raw_fixtures, dict), f"{label}: fixture_literals must be an object")
    fixtures = {}
    for path, names in raw_fixtures.items():
        clean = relative_path(path, f"{label}: fixture_literals")
        require(
            clean.startswith("test/")
            and clean.endswith(".sol")
            and isinstance(names, list)
            and names
            and all(isinstance(pin, str) and pin in PINS for pin in names)
            and len(set(names)) == len(names)
            and not (set(names) & set(IMPORTS.get(clean, ()))),
            f"{label}: invalid fixture_literals entry {path}",
        )
        fixtures[clean] = tuple(names)
    return Config(lock, out, addresses, {k: dict(v) for k, v in immutables.items()}, fixtures)


# Forge artifacts.


@dataclass(frozen=True, slots=True)
class Artifact:
    """The fields of one Forge artifact that the gate reads."""

    name: str
    label: str
    source: str
    creation: bytes
    template: bytes
    slots: dict[str, tuple[int, ...]]
    raw_refs: dict[str, Any]
    ast: dict[str, Any] | None


class Build:
    """Read-only, cached view of one Forge output directory."""

    def __init__(self, root: Path, out: str) -> None:
        self.root = root
        self.out = out
        self._json: dict[Path, Any] = {}
        self._index: dict[str, tuple[dict, dict]] = {}

    def label(self, path: Path) -> str:
        """Return `path` relative to the root, for messages."""
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()

    def json(self, path: Path) -> Any:
        """Decode a JSON file once."""
        if path not in self._json:
            self._json[path] = read_json(path, self.label(path))
        return self._json[path]

    def artifact(self, name: str) -> Artifact:
        """Load and validate `<out>/<name>.sol/<name>.json`."""
        label = f"{self.out}/{name}.sol/{name}.json"
        path = self.root / label
        require(path.is_file(), f"{label}: missing artifact")
        doc = self.json(path)
        require(isinstance(doc, dict), f"{label}: the artifact must be an object")
        target = dig(doc, "metadata", "settings", "compilationTarget")
        require(isinstance(target, dict) and len(target) == 1, f"{label}: invalid compilationTarget")
        ((source, target_name),) = target.items()
        require(target_name == name, f"{label}: compilation target is {target_name!r}, not {name!r}")
        require(source == SOURCES[name], f"{label}: compilation target source is {source!r}, not {SOURCES[name]!r}")
        creation = _code(doc, "bytecode", label)
        template = _code(doc, "deployedBytecode", label)
        raw_refs = doc["deployedBytecode"].get("immutableReferences", {})
        slots = _immutable_slots(raw_refs, template, name)
        ast = doc.get("ast")
        if ast is not None:
            require(
                isinstance(ast, dict) and ast.get("absolutePath") == source, f"{label}: AST of another source unit"
            )
        return Artifact(name, label, source, creation, template, slots, raw_refs, ast)

    def ast_index(self, key: str, asts: list[dict]) -> tuple[dict, dict]:
        """Index the contract and variable declarations of ASTs sharing one node-id space."""
        if key not in self._index:
            self._index[key] = _index_asts(key, asts)
        return self._index[key]

    def build_info_spaces(self, art: Artifact) -> list[tuple[str, list[dict]]]:
        """Return the ASTs of every build-info unit that produced exactly this runtime template."""
        directory = self.root / self.out / "build-info"
        if not directory.is_dir():
            return []
        spaces = []
        for path in sorted(directory.glob("*.json")):
            label = self.label(path)
            output = dig(self.json(path), "output")
            deployed = dig(output, "contracts", art.source, art.name, "evm", "deployedBytecode")
            code = dig(deployed, "object")
            if not isinstance(code, str):
                continue
            code = code[2:] if code.startswith("0x") else code
            if code.lower() != art.template.hex() or not same(deployed.get("immutableReferences", {}), art.raw_refs):
                continue
            sources = dig(output, "sources")
            require(isinstance(sources, dict) and sources, f"{label}: missing output.sources")
            asts = [dig(entry, "ast") for entry in sources.values()]
            require(all(isinstance(ast, dict) for ast in asts), f"{label}: missing source AST")
            spaces.append((label, asts))
        return spaces

    def artifact_spaces(self, art: Artifact) -> list[tuple[str, list[dict]]]:
        """Return the artifact ASTs reachable through imports from the contract's own source unit."""
        if art.ast is None:
            return []
        asts: dict[str, dict] = {}
        pending = [art.ast]
        while pending:
            ast = pending.pop()
            path = ast.get("absolutePath")
            require(isinstance(path, str), f"{art.label}: AST without absolutePath")
            if path in asts:
                continue
            asts[path] = ast
            nodes = ast.get("nodes")
            for node in nodes if isinstance(nodes, list) else []:
                imported = dig(node, "absolutePath") if dig(node, "nodeType") == "ImportDirective" else None
                if isinstance(imported, str) and imported not in asts:
                    found = self._source_unit_ast(imported)
                    if found is not None:
                        pending.append(found)
        return [(f"{art.label} ast", [asts[path] for path in sorted(asts)])]

    def _source_unit_ast(self, source: str) -> dict | None:
        """Return the `ast` of any artifact compiled from `source`, or None."""
        filename = glob.escape(PurePosixPath(source).name)
        base = self.root / self.out
        for path in sorted(base.glob(f"{filename}/*.json")) + sorted(base.glob(f"*/{filename}/*.json")):
            ast = dig(self.json(path), "ast")
            if isinstance(ast, dict) and ast.get("absolutePath") == source:
                return ast
        return None


def _code(doc: dict, field: str, label: str) -> bytes:
    """Return the linked, non-empty bytes of one bytecode object."""
    record = doc.get(field)
    require(isinstance(record, dict), f"{label}: missing {field}")
    links = record.get("linkReferences", {})
    require(isinstance(links, dict) and not links, f"{label}: unresolved links in {field}")
    data = hex_bytes(record.get("object"), f"{label} {field}")
    require(data, f"{label}: empty {field}")
    return data


def _immutable_slots(raw: Any, template: bytes, name: str) -> dict[str, tuple[int, ...]]:
    """Validate `immutableReferences`: 32-byte, in-bounds, disjoint and zero slots."""
    require(isinstance(raw, dict), f"{name}: invalid immutableReferences")
    slots: dict[str, tuple[int, ...]] = {}
    occupied: set[int] = set()
    for ref in raw:
        require(isinstance(ref, str) and REF_ID.fullmatch(ref), f"{name}: invalid immutable reference {ref!r}")
    for ref in sorted(raw, key=int):
        spans = raw[ref]
        require(isinstance(spans, list) and spans, f"{name}: immutable {ref} has no slot")
        starts = []
        for span in spans:
            require(isinstance(span, dict) and set(span) == {"start", "length"}, f"{name}: invalid immutable span")
            start, length = span["start"], span["length"]
            require(
                type(start) is int and type(length) is int and length == SLOT and 0 <= start <= len(template) - SLOT,
                f"{name}: invalid immutable span",
            )
            cells = set(range(start, start + SLOT))
            require(not cells & occupied, f"{name}: overlapping immutable slot at {start}")
            require(not any(template[start : start + SLOT]), f"{name}: nonzero immutable slot at {start}")
            occupied |= cells
            starts.append(start)
        slots[ref] = tuple(starts)
    return slots


def _index_asts(label: str, asts: list[dict]) -> tuple[dict, dict]:
    """Map node ids to contract definitions (with their source) and to variable declarations."""
    contracts: dict[int, tuple[Any, dict]] = {}
    declarations: dict[int, dict] = {}
    seen: set[int] = set()
    for ast in asts:
        source = ast.get("absolutePath")
        stack: list[Any] = [ast]
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node)
                continue
            if not isinstance(node, dict):
                continue
            kind, node_id = node.get("nodeType"), node.get("id")
            if isinstance(kind, str) and type(node_id) is int:
                # One compilation numbers its nodes uniquely: a repeated id means mixed compilations.
                require(node_id not in seen, f"{label}: AST node id {node_id} appears twice")
                seen.add(node_id)
                if kind == "ContractDefinition":
                    contracts[node_id] = (source, node)
                elif kind == "VariableDeclaration":
                    declarations[node_id] = node
            stack.extend(value for value in node.values() if isinstance(value, (dict, list)))
    return contracts, declarations


def bind_names(
    build: Build,
    art: Artifact,
    label: str,
    asts: list[dict],
    names: dict[str, str],
    bytes32_names: frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Resolve each immutable reference of `art` to a declaration name, then to its configured role.

    Immutables named in `bytes32_names` must be `bytes32`; every other immutable must be an address.
    """
    contracts, declarations = build.ast_index(label, asts)
    targets = [node for source, node in contracts.values() if source == art.source and node.get("name") == art.name]
    require(len(targets) == 1, f"{label}: no unique definition of {art.name} in {art.source}")
    linearized = targets[0].get("linearizedBaseContracts")
    require(
        isinstance(linearized, list) and linearized and all(type(i) is int and i in contracts for i in linearized),
        f"{label}: the linearized base contracts of {art.name} are not in the same AST",
    )
    found: dict[str, str] = {}
    for ref in art.slots:
        node = declarations.get(int(ref))
        type_string = dig(node, "typeDescriptions", "typeString")
        name = node.get("name") if isinstance(node, dict) else None
        declared = (
            node is not None
            and node.get("mutability") == "immutable"
            and node.get("stateVariable") is True
            and node.get("scope") in linearized
        )
        if isinstance(name, str) and name in bytes32_names:
            require(
                declared and type_string == "bytes32",
                f"{label}: immutable reference {ref} of {art.name} is not a bytes32 immutable of the contract",
            )
        else:
            require(
                declared and isinstance(type_string, str) and type_string.startswith("address"),
                f"{label}: immutable reference {ref} of {art.name} is not an address immutable of the contract",
            )
        require(isinstance(name, str) and name not in found, f"{label}: {art.name} declares immutable {name} twice")
        found[name] = ref
    require(
        set(found) == set(names),
        f"{art.name}: immutable binding mismatch: runtime reads {sorted(found)}, configuration binds {sorted(names)}",
    )
    return {found[name]: role for name, role in sorted(names.items())}


def resolve_immutables(
    build: Build, art: Artifact, names: dict[str, str], bytes32_names: frozenset[str] = frozenset()
) -> dict[str, str]:
    """Return {immutable reference id: role} for `art`, resolved by declaration name."""
    spaces = build.build_info_spaces(art) or build.artifact_spaces(art)
    require(spaces, f"{art.name}: no compiler AST in {build.out}: build with --build-info or with ast = true")
    bindings = [bind_names(build, art, label, asts, names, bytes32_names) for label, asts in spaces]
    require(all(binding == bindings[0] for binding in bindings), f"{art.name}: build-info units disagree on immutables")
    return bindings[0]


def materialize(art: Artifact, binding: dict[str, str], addresses: dict[str, bytes]) -> bytes:
    """Write each role's value (an address or a 32-byte word), left-padded to 32 bytes, into its slots."""
    code = bytearray(art.template)
    for ref, role in binding.items():
        require(len(addresses[role]) <= SLOT, f"{art.name}: value of {role} exceeds {SLOT} bytes")
        word = addresses[role].rjust(SLOT, b"\0")
        for start in art.slots[ref]:
            code[start : start + SLOT] = word
    return bytes(code)


# Lock.


def load_lock(root: Path, label: str) -> dict[str, dict]:
    """Return the `codehash.lock` entries by contract name."""
    path = root / label
    require(path.is_file(), f"{label}: missing lock")
    doc = read_json(path, label)
    version = dig(doc, "version")
    require(type(version) is int and version == LOCK_VERSION, f"{label}: version must be {LOCK_VERSION}")
    contracts = doc.get("contracts")
    require(isinstance(contracts, list), f"{label}: contracts must be a list")
    entries: dict[str, dict] = {}
    for index, entry in enumerate(contracts):
        name = dig(entry, "name")
        require(isinstance(name, str), f"{label}: contracts[{index}] has no name")
        require(name not in entries, f"{label}: duplicate entry {name}")
        entries[name] = entry
    return entries


def check_lock(entries: dict[str, dict], label: str, name: str, record: dict[str, str], canonical: bool) -> None:
    """Compare one contract with its lock entry."""
    entry = entries.get(name)
    require(entry is not None, f"{label}: missing entry {name}")
    for field in LOCK_FIELDS:
        pinned = entry.get(field)
        require(pinned == record[field], f"{label}: {name}.{field} mismatch: lock {pinned} build {record[field]}")
    flag = entry.get("canonical")
    require(type(flag) is bool, f"{label}: {name}.canonical must be a boolean")
    require(flag or not canonical, f"{label}: {name} is not canonical")


# Embedding.


def check_embedding(arts: dict[str, Artifact], runtimes: dict[str, bytes], pins: dict[str, bytes]) -> None:
    """Each pin is in the creation code of its owners and in no runtime code, template or materialized."""
    for pin, (_, _, owners) in PINS.items():
        word = pins[pin]
        for owner in owners:
            require(word in arts[owner].creation, f"{owner}: {pin} missing from creation code")
        for name in CONTRACTS:
            require(word not in arts[name].template, f"{name}: {pin} in runtime code")
            require(word not in runtimes.get(name, b""), f"{name}: {pin} in materialized runtime code")


# Sources.


def tokenize(text: str) -> list[str]:
    """Split Solidity text into tokens, dropping comments."""
    return [token for token in TOKEN.findall(text) if not token.startswith(("//", "/*"))]


def named_imports(tokens: list[str]) -> list[tuple[str, str | None, str]]:
    """Return (symbol, alias, path) for every `import {...} from "path";` statement."""
    found = []
    for start, token in enumerate(tokens):
        if token != "import" or tokens[start + 1 : start + 2] != ["{"]:
            continue
        try:
            close = tokens.index("}", start + 2)
        except ValueError:
            continue
        tail = tokens[close + 1 : close + 4]
        if len(tail) != 3 or tail[0] != "from" or tail[2] != ";" or tail[1][:1] not in ('"', "'"):
            continue
        path = tail[1][1:-1]
        group: list[str] = []
        for item in [*tokens[start + 2 : close], ","]:
            if item != ",":
                group.append(item)
                continue
            if len(group) == 1:
                found.append((group[0], None, path))
            elif len(group) == 3 and group[1] == "as":
                found.append((group[0], group[2], path))
            elif group:
                found.append((" ".join(group), None, path))
            group = []
    return found


def definitions(tokens: list[str], path: str) -> list[tuple[str, str]]:
    """Return (pin, literal) for every declaration of a pin; any other declaration form is drift."""
    found = []
    for index, token in enumerate(tokens):
        if token not in PINS or tokens[max(0, index - 1) : index] == ["."]:
            continue
        cursor = index - 1
        modifiers = []
        while cursor >= 0 and tokens[cursor] in DECLARATION_MODIFIERS:
            modifiers.append(tokens[cursor])
            cursor -= 1
        prev = tokens[cursor] if cursor >= 0 else ""
        assigned = tokens[index + 1 : index + 2] == ["="] or tokens[index + 1 : index + 3] == [":", "="]
        typed = prev == "]" or (IDENTIFIER.fullmatch(prev) is not None and prev not in EXPRESSION_KEYWORDS)
        if not (modifiers or assigned or typed):
            continue
        literal = tokens[index + 2] if index + 2 < len(tokens) else ""
        require(
            modifiers.count("constant") == 1
            and len(set(modifiers) & VISIBILITIES) == len(modifiers) - 1
            and cursor >= 0
            and tokens[cursor] == "bytes32"
            and tokens[index + 1 : index + 2] == ["="]
            and tokens[index + 3 : index + 4] == [";"]
            and HASH_LITERAL.fullmatch(literal),
            f"{path}: literal drift for {token}",
        )
        found.append((token, literal))
    return found


def check_sources(root: Path, fixtures: dict[str, tuple[str, ...]], pins: dict[str, bytes]) -> None:
    """Check the literal and import of each pin in `src/`, the test imports and the fixture copies."""
    expected: dict[str, list[str]] = {}
    for pin, (_, path, _) in PINS.items():
        expected.setdefault(path, []).append(pin)
    for path, names in fixtures.items():
        expected.setdefault(path, []).extend(names)
    src = root / "src"
    sources = {path.relative_to(root).as_posix() for path in src.rglob("*.sol")} if src.is_dir() else set()
    for path in sorted(sources | expected.keys() | IMPORTS.keys()):
        file = root / path
        require(file.is_file(), f"{path}: missing source")
        tokens = tokenize(file.read_text(encoding="utf-8"))
        imported = named_imports(tokens)
        want_imports = IMPORTS.get(path, {})
        pin_imports = [entry for entry in imported if entry[0] in PINS or entry[1] in PINS]
        for pin, target in sorted(want_imports.items()):
            matches = [entry for entry in pin_imports if entry[0] == pin or entry[1] == pin]
            require(matches == [(pin, None, target)], f"{path}: import drift for {pin}")
        unexpected = [entry for entry in pin_imports if entry[0] not in want_imports or entry[1] is not None]
        if unexpected:
            raise CheckError(f"{path}: import drift for {unexpected[0][1] or unexpected[0][0]}")
        found = []
        for pin, literal in definitions(tokens, path):
            value = bytes.fromhex(literal[2:])
            require(any(value), f"{path}: zero placeholder for {pin}")
            require(value == pins[pin], f"{path}: literal drift for {pin}")
            found.append(pin)
        want = sorted(expected.get(path, []))
        require(sorted(found) == want, f"{path}: pin definitions {sorted(found)} differ from expected {want}")


# Gate.


def build_section(root: Path, config: Config, canonical: bool) -> dict[str, Any]:
    """Run every check and return the deterministic `checks_hash` manifest section."""
    mode, key = MODES[canonical]
    build = Build(root, config.out)
    arts = {name: build.artifact(name) for name in CONTRACTS}

    entries = load_lock(root, config.lock)
    contracts: dict[str, dict[str, str]] = {}
    for name, art in arts.items():
        record = {
            "initcode_keccak": hex0x(keccak256(art.creation)),
            "runtime_keccak": hex0x(keccak256(art.template)),
        }
        check_lock(entries, config.lock, name, record, canonical)
        contracts[name] = record
    for name in FIXED:
        require(not arts[name].slots, f"{name}: unexpected immutable references")

    require(key in config.addresses, f"configuration: no {key} addresses for {mode} mode")
    addresses = config.addresses[key]
    runtimes = {}
    for name in MATERIALIZED:
        binding = resolve_immutables(build, arts[name], config.immutables[name])
        runtimes[name] = materialize(arts[name], binding, addresses)
        contracts[name]["materialized_runtime_keccak"] = hex0x(keccak256(runtimes[name]))

    pins = {
        "P256_SOFT_HASH": keccak256(arts["P256Verifier"].template),
        "SLH_VERIFIER_HASH": keccak256(arts["GlauxSlhVerifier"].template),
        "CHECKS_HASH": keccak256(runtimes["GlauxChecks"]),
        "COLD_HASH": keccak256(runtimes["GlauxCold"]),
    }
    check_embedding(arts, runtimes, pins)
    check_sources(root, config.fixtures, pins)
    return {
        "checks_hash": {
            "version": MANIFEST_VERSION,
            "mode": mode,
            "addresses": {role: hex0x(addresses[role]) for role in ROLES},
            "contracts": contracts,
            "pins": {pin: hex0x(value) for pin, value in pins.items()},
        }
    }


def create2_address(deployer: bytes, salt: bytes, initcode_keccak: bytes) -> bytes:
    """Compute the EVM CREATE2 address for `deployer`, 32-byte `salt`, and 32-byte `initcode_keccak`."""
    return keccak256(b"\xff" + deployer + salt + initcode_keccak)[12:]


def clone_init_hash(impl_addr: bytes) -> bytes:
    """Return `GlauxCommit.initHash(impl)`: keccak256 of the clone creation code for the 20-byte `impl_addr`."""
    require(len(impl_addr) == 20, "clone_init_hash: impl must be 20 bytes")
    return keccak256(CLONE_INIT_PREFIX + impl_addr + CLONE_INIT_SUFFIX)


def check_dag_manifest(
    root: Path, config: Config, section: dict[str, Any], manifest: dict[str, Any], canonical: bool
) -> None:
    """Verify a full CREATE2 DAG deployment manifest against the compiled Forge artifacts.

    `canonical` is required: a manifest that omits it would otherwise pass for either stage.
    """
    require("canonical" in manifest, "manifest: missing canonical (must be a boolean)")
    require(manifest["canonical"] is canonical, f"manifest: canonical must be {canonical!r}")
    require(manifest.get("deployable") is True, "manifest: deployable must be true")
    deployer_str = manifest.get("deployer")
    require(
        isinstance(deployer_str, str) and deployer_str.lower() == NICK_DEPLOYER.lower(),
        "manifest: invalid deployer",
    )
    deployer_bytes = hex_bytes(deployer_str, "manifest: deployer", 20)

    build = Build(root, config.out)
    arts = {contract: build.artifact(contract) for _, contract, _ in DAG_STEPS}

    manifest_addresses = manifest.get("addresses")
    require(isinstance(manifest_addresses, dict), "manifest: addresses must be an object")
    checks_section = section["checks_hash"]
    section_addresses = checks_section["addresses"]
    section_pins = checks_section["pins"]

    manifest_pins = manifest.get("pins")
    require(isinstance(manifest_pins, dict), "manifest: pins must be an object")
    for pin_name, pin_value in section_pins.items():
        entry = manifest_pins.get(pin_name)
        value = entry.get("value") if isinstance(entry, dict) else None
        require(
            isinstance(value, str) and value.lower() == pin_value.lower(),
            f"manifest: pins.{pin_name} drift",
        )

    steps = manifest.get("steps")
    require(isinstance(steps, list) and len(steps) == len(DAG_STEPS), f"manifest: expected {len(DAG_STEPS)} steps")
    step_addrs: dict[str, bytes] = {}
    for index, ((role, contract, arg_roles), step) in enumerate(zip(DAG_STEPS, steps)):
        where = f"manifest: steps[{index}]"
        require(isinstance(step, dict), f"{where}: must be an object")
        require(step.get("role") == role, f"{where}: expected role {role!r}")
        require(step.get("contract") == contract, f"{where}: expected contract {contract!r}")
        require(type(step.get("step")) is int and step["step"] == index + 1, f"{where}: expected step {index + 1}")

        to_val = step.get("to")
        require(isinstance(to_val, str) and to_val.lower() == NICK_DEPLOYER.lower(), f"{where}: invalid to")

        salt_bytes = hex_bytes(step.get("salt"), f"{where}.salt", 32)
        encoded_args = b"".join(step_addrs[arg].rjust(SLOT, b"\0") for arg in arg_roles)
        expected_initcode = arts[contract].creation + encoded_args
        expected_calldata = hex0x(salt_bytes + expected_initcode)
        expected_init_keccak_bytes = keccak256(expected_initcode)
        expected_init_keccak = hex0x(expected_init_keccak_bytes)
        expected_addr_bytes = create2_address(deployer_bytes, salt_bytes, expected_init_keccak_bytes)
        expected_addr = hex0x(expected_addr_bytes)

        calldata_val = step.get("calldata")
        require(
            isinstance(calldata_val, str) and calldata_val.lower() == expected_calldata,
            f"{where}: calldata mismatch",
        )
        if "cast_send" in step:
            cast_send = step["cast_send"]
            parts = cast_send.split(" ") if isinstance(cast_send, str) else []
            require(
                len(parts) == 8
                and " ".join(parts) == cast_send
                and parts[0:2] == ["cast", "send"]
                and parts[2].lower() == NICK_DEPLOYER.lower()
                and parts[3].lower() == expected_calldata
                and parts[4:] == ["--rpc-url", "<rpc-url>", "--account", "<keystore>"],
                f"{where}: cast_send mismatch",
            )
        init_keccak_val = step.get("initcode_keccak")
        require(
            isinstance(init_keccak_val, str) and init_keccak_val.lower() == expected_init_keccak,
            f"{where}: initcode_keccak mismatch",
        )
        addr_val = step.get("address")
        require(
            isinstance(addr_val, str) and addr_val.lower() == expected_addr,
            f"{where}: address mismatch",
        )
        if "constructor_args" in step:
            c_args = step["constructor_args"]
            expected_c_args = [hex0x(step_addrs[arg]) for arg in arg_roles]
            require(
                isinstance(c_args, list)
                and len(c_args) == len(expected_c_args)
                and all(isinstance(item, str) and item.lower() == exp for item, exp in zip(c_args, expected_c_args)),
                f"{where}: constructor_args mismatch",
            )

        manifest_addr = manifest_addresses.get(role)
        require(
            isinstance(manifest_addr, str) and manifest_addr.lower() == expected_addr,
            f"manifest: addresses.{role} mismatch",
        )
        if role in ROLES:
            require(
                expected_addr == section_addresses[role].lower(),
                f"{where}: address differs from checks_hash.addresses.{role}",
            )
        step_addrs[role] = expected_addr_bytes

    # Runtime code hash of every DAG node, derived from the build: the pinned hashes for the
    # verifiers, the checks and the cold contract; the materialized runtimes for the account
    # implementation and the entry point, whose INIT_HASH is the clone creation hash of I.
    init_hash_bytes = clone_init_hash(step_addrs["I"])
    dag_values = {**step_addrs, "INIT_HASH": init_hash_bytes}
    expected_rt_hash: dict[str, str] = {role: section_pins[DAG_PIN_BY_ROLE[role]].lower() for role in ROLES}
    for role, contract in (("I", "GlauxAccount"), ("Entry", "GlauxEntry")):
        binding = resolve_immutables(
            build, arts[contract], DAG_MATERIALIZED_IMMUTABLES[contract], bytes32_names=DAG_BYTES32_IMMUTABLES
        )
        expected_rt_hash[role] = hex0x(keccak256(materialize(arts[contract], binding, dag_values)))

    for index, ((role, _, _), step) in enumerate(zip(DAG_STEPS, steps)):
        step_rt = hex0x(hex_bytes(step.get("runtime_codehash"), f"manifest: steps[{index}].runtime_codehash", 32))
        require(step_rt == expected_rt_hash[role], f"manifest: steps[{index}]: runtime_codehash mismatch with build")

    if "nick_dag" in manifest:
        nick_dag = manifest["nick_dag"]
        require(isinstance(nick_dag, dict), "manifest: nick_dag must be an object")
        require(
            isinstance(nick_dag.get("deployer"), str) and nick_dag["deployer"].lower() == NICK_DEPLOYER.lower(),
            "manifest: nick_dag.deployer mismatch",
        )
        nodes = nick_dag.get("nodes")
        require(
            isinstance(nodes, list) and len(nodes) == len(DAG_STEPS),
            f"manifest: nick_dag.nodes must have {len(DAG_STEPS)} entries",
        )
        for index, ((role, contract, arg_roles), step, node) in enumerate(zip(DAG_STEPS, steps, nodes)):
            where = f"manifest: nick_dag.nodes[{index}]"
            require(isinstance(node, dict), f"{where}: must be an object")
            expected_node_role = "E" if role == "Entry" else role
            require(node.get("role") == expected_node_role, f"{where}: expected role {expected_node_role!r}")
            require(node.get("contract") == contract, f"{where}: expected contract {contract!r}")
            for field in ("address", "salt", "initcode_keccak"):
                n_val = node.get(field)
                s_val = step.get(field)
                require(
                    isinstance(n_val, str) and isinstance(s_val, str) and n_val.lower() == s_val.lower(),
                    f"{where}: {field} mismatch",
                )
            if "args" in node:
                args = node["args"]
                require(
                    isinstance(args, list)
                    and len(args) == len(arg_roles)
                    and all(
                        isinstance(item, str) and item.lower() == hex0x(step_addrs[arg])
                        for item, arg in zip(args, arg_roles)
                    ),
                    f"{where}: args mismatch",
                )
            node_rt = hex0x(hex_bytes(node.get("runtime_codehash"), f"{where}.runtime_codehash", 32))
            require(node_rt == expected_rt_hash[role], f"{where}: runtime_codehash mismatch with build")

    if "chains" in manifest:
        check_dag_chains(manifest["chains"], arts, step_addrs, expected_rt_hash, init_hash_bytes)


def check_dag_chains(
    chains: Any,
    arts: dict[str, Artifact],
    step_addrs: dict[str, bytes],
    expected_rt_hash: dict[str, str],
    init_hash_bytes: bytes,
) -> None:
    """Verify every recorded per-chain deployment against the build-derived DAG, failing closed."""
    require(isinstance(chains, dict) and len(chains) > 0, "manifest: chains must be a non-empty object")
    seen_chain_ids: set[int] = set()
    for chain_name, chain_doc in chains.items():
        c_where = f"manifest: chains.{chain_name}"
        require(
            isinstance(chain_name, str) and bool(chain_name) and isinstance(chain_doc, dict),
            f"{c_where}: must be a named object",
        )
        cid = chain_doc.get("chain_id")
        require(
            type(cid) is int and cid > 0 and cid not in seen_chain_ids, f"{c_where}: invalid or duplicate chain_id"
        )
        seen_chain_ids.add(cid)
        c_date = chain_doc.get("date")
        require(isinstance(c_date, str) and ISO_DATE.fullmatch(c_date), f"{c_where}: invalid date")
        c_nick = chain_doc.get("nick")
        require(isinstance(c_nick, str) and c_nick.lower() == NICK_DEPLOYER.lower(), f"{c_where}: nick mismatch")
        c_init = hex_bytes(chain_doc.get("init_hash"), f"{c_where}.init_hash", 32)
        require(c_init == init_hash_bytes, f"{c_where}: init_hash mismatch")
        c_steps = chain_doc.get("steps")
        require(
            isinstance(c_steps, list) and len(c_steps) == len(DAG_STEPS),
            f"{c_where}: steps must have {len(DAG_STEPS)} entries",
        )
        for idx, ((role, contract, _), c_step) in enumerate(zip(DAG_STEPS, c_steps)):
            s_where = f"{c_where}.steps[{idx}]"
            require(isinstance(c_step, dict), f"{s_where}: must be an object")
            require(
                type(c_step.get("step")) is int and c_step["step"] == idx + 1, f"{s_where}: expected step {idx + 1}"
            )
            require(c_step.get("role") == role, f"{s_where}: expected role {role!r}")
            require(c_step.get("contract") == contract, f"{s_where}: expected contract {contract!r}")
            c_addr = c_step.get("address")
            require(
                isinstance(c_addr, str) and c_addr.lower() == hex0x(step_addrs[role]), f"{s_where}: address mismatch"
            )
            c_rt = hex0x(hex_bytes(c_step.get("runtime_codehash"), f"{s_where}.runtime_codehash", 32))
            require(c_rt == expected_rt_hash[role], f"{s_where}: runtime_codehash mismatch with build")
            c_rbytes = c_step.get("runtime_bytes")
            require(
                type(c_rbytes) is int and c_rbytes == len(arts[contract].template),
                f"{s_where}: runtime_bytes mismatch with build",
            )
            c_tx = hex_bytes(c_step.get("tx_hash"), f"{s_where}.tx_hash", 32)
            require(any(c_tx), f"{s_where}: zero tx_hash")
            c_blk = c_step.get("block_number")
            require(type(c_blk) is int and c_blk > 0, f"{s_where}: invalid block_number")
            c_gas = c_step.get("gas_used")
            require(type(c_gas) is int and c_gas > 0, f"{s_where}: invalid gas_used")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse the command line."""
    parser = argparse.ArgumentParser(
        description=(
            "Verify the P256_SOFT_HASH, SLH_VERIFIER_HASH, CHECKS_HASH and COLD_HASH pins against a Forge build."
        )
    )
    parser.add_argument("config", type=Path, help="gate configuration (JSON)")
    stage = parser.add_mutually_exclusive_group()
    stage.add_argument(
        "--pre-canonical", action="store_true", help="use the pre_canonical addresses; allow canonical: false"
    )
    stage.add_argument(
        "--require-canonical", action="store_true", help="use the canonical addresses; require canonical: true"
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--manifest",
        type=Path,
        help="verify a full CREATE2 DAG deployment manifest: its checks_hash section, canonical flag and steps",
    )
    output.add_argument("--emit", action="store_true", help="print the checks_hash manifest section")
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root (default: .)")
    args = parser.parse_args(argv)
    if not (args.pre_canonical or args.require_canonical or args.manifest or args.emit):
        parser.error("select --pre-canonical, --require-canonical, --manifest or --emit")
    return args


def main(argv: list[str] | None = None) -> int:
    """Run the gate and return its exit status."""
    args = parse_args(argv)
    try:
        label = args.config.as_posix()
        config = parse_config(read_json(args.config, label), label)
        section = build_section(args.root, config, canonical=not args.pre_canonical)
        if args.manifest is not None:
            manifest_label = args.manifest.as_posix()
            manifest_doc = read_json(args.manifest, manifest_label)
            saved = dig(manifest_doc, "checks_hash")
            require(saved is not None, f"{manifest_label}: missing checks_hash section")
            require(same(saved, section["checks_hash"]), "manifest: checks_hash drift")
            # Fail closed: a document without `steps` would otherwise skip the whole DAG verification.
            require(
                isinstance(manifest_doc, dict) and "steps" in manifest_doc,
                f"{manifest_label}: missing steps: --manifest takes a full CREATE2 DAG deployment manifest",
            )
            check_dag_manifest(args.root, config, section, manifest_doc, canonical=not args.pre_canonical)
        print(json.dumps(section, indent=2, sort_keys=True) if args.emit else "check_checks_hash: OK")
    except (ValueError, OSError, ImportError, RecursionError) as error:
        print(f"check_checks_hash: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
