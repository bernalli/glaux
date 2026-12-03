"""Verify the SOL-2026-7 compiler pins against Foundry build-info and bind every artifact to it."""

import argparse
import json
import os
import posixpath
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, NamedTuple, NoReturn

from check_compiler_pins import (
    EXPECTED_REMAPPINGS,
    ORACLE_LONG_VERSION,
    ORACLE_UNIT_SOURCES,
    ORACLE_VERSION,
    PINNED_SHA256,
    SOURCE_LONG_VERSION,
    SOURCE_PLAIN_VERSION,
)

PINNED = {p.as_posix(): digest for p, digest in PINNED_SHA256.items()}
VERIFIER = "lib/p256-verifier/src/P256Verifier.sol"
SRC_ROOTS = ("src/", "lib/forge-std/", "lib/openzeppelin-contracts/")
SOURCE_ROOTS = (*SRC_ROOTS, "test/", "script/", "lib/account-abstraction/", "lib/p256-verifier/src/")
BUILD_INFO_KEYS = frozenset("id source_id_to_path language _format input output solcLongVersion solcVersion".split())
INPUT_KEYS = frozenset("version language sources settings allowPaths basePath includePaths".split())
SETTINGS_KEYS = frozenset("remappings optimizer metadata outputSelection evmVersion viaIR libraries".split())
BUILD_INFO_LONG = {v: v for v in (ORACLE_VERSION, SOURCE_PLAIN_VERSION)}
EVM_VERSION_ORACLE = "shanghai"
OUTPUT_SELECTION = {
    "*": {
        "": ["ast"],
        "*": [
            "abi",
            "evm.bytecode.object",
            "evm.bytecode.sourceMap",
            "evm.bytecode.linkReferences",
            "evm.deployedBytecode.object",
            "evm.deployedBytecode.sourceMap",
            "evm.deployedBytecode.linkReferences",
            "evm.deployedBytecode.immutableReferences",
            "evm.methodIdentifiers",
            "metadata",
        ],
    }
}
EXPECTED_SETTINGS_REMAPPINGS = {
    mode: sorted((*EXPECTED_REMAPPINGS, "openzeppelin-contracts/=lib/openzeppelin-contracts/"))
    for mode in ("full", "src-only")
}
REMAP_RE = r":?([a-z0-9@][a-z0-9@._-]*(?:/[a-z0-9@._-]+)*/)=(lib/[a-z0-9._-]+(?:/[a-z0-9._-]+)*/)"
BI_HEX = r"(?:[0-9a-f]{2}|__\$[0-9a-f]{34}\$__)*"
BI_HEX_UNLINKED = r"(?:[0-9a-f]{2})*"
ARTIFACT_KEYS_REQUIRED = frozenset("abi bytecode deployedBytecode id metadata methodIdentifiers rawMetadata".split())
ARTIFACT_KEYS_OPTIONAL = frozenset({"ast"})
ARTIFACT_PATH_FORMS = (2, 3)  # Relative component counts: flat or one disambiguating directory.
CODE_KEYS = {"sourceMap", "linkReferences", "object"}


class CheckError(ValueError):
    """A compiler input or artifact violates the build contract."""


class Pair(NamedTuple):
    unit_id: str
    src_id: int
    bytecode: str
    deployed: str
    link_c: dict
    link_r: dict
    immut: dict
    metadata_str: str
    oracle: bool


@dataclass(frozen=True, slots=True)
class Unit:
    id: str
    oracle: bool
    sources: frozenset[str]
    source_ids: dict[str, int]
    pairs: dict[tuple[str, str], Pair]
    source_only: frozenset[str]


@dataclass(frozen=True, slots=True)
class Bound:
    rel: Path
    data: bytes


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise CheckError(message)


def _obj(value: object, where: str) -> dict:
    _need(isinstance(value, dict), f"{where}: expected a JSON object")
    return value


def _same(left: Any, right: Any) -> bool:
    # Preserve JSON types, including the distinction between true and 1.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def strict_json_loads(text: str) -> object:
    """Decode JSON with unique keys and finite constants."""

    def unique(items: list) -> dict:
        result = {}
        for key, value in items:
            _need(key not in result, f"invalid JSON: duplicate key {key!r}")
            result[key] = value
        return result

    def reject(token: str) -> NoReturn:
        raise CheckError(f"invalid JSON: invalid constant {token}")

    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=reject)
    except CheckError:
        raise
    except (ValueError, RecursionError) as error:
        raise CheckError(f"invalid JSON: {error}") from error


def _decode(data: bytes, where: Path) -> dict:
    try:
        return _obj(strict_json_loads(data.decode("utf-8")), str(where))
    except UnicodeError as error:
        raise CheckError(f"{where}: invalid JSON: {error}") from error


def _read(path: Path) -> bytes:
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
            return handle.read()
    except OSError as error:
        raise CheckError(f"{path}: cannot read: {error}") from error


def check_environment(out: str, config: str, env: Mapping[str, str]) -> None:
    """Check literal CLI paths and the command-scoped environment."""
    _need((out, config) in {("out", "foundry.toml"), ("out-osaka", "foundry.osaka.toml")}, "invalid OUT/config")
    for key in ("FOUNDRY_BUILD_INFO_PATH", "FOUNDRY_OUT", "DAPP_OUT", "FOUNDRY_PROFILE"):
        _need(key not in env, f"disallowed {key}")
    _need(env.get("FOUNDRY_CONFIG", config) == config, "FOUNDRY_CONFIG mismatch")
    root = Path(out)
    try:
        _need(out in os.listdir("."), "cannot read build-info directory: OUT")
        _need(stat.S_ISDIR(root.lstat().st_mode), "unexpected entry: OUT")
        _need("build-info" in os.listdir(root), "cannot read build-info directory")
        _need(stat.S_ISDIR((root / "build-info").lstat().st_mode), "unexpected entry: build-info")
        _need(root.resolve().parent == Path.cwd().resolve(), "invalid OUT")
    except OSError as error:
        raise CheckError(f"cannot read build-info directory: {error}") from error


def scan(out: Path) -> tuple[list[Path], list[Path]]:
    """Enumerate regular JSON files and reject ambiguous paths."""
    infos, artifacts = [], []
    directories = set()
    seen = set()

    def fail(error: OSError) -> NoReturn:
        raise CheckError(f"cannot read {error}") from error

    for base, dirs, files in os.walk(out, followlinks=False, onerror=fail):
        for name in dirs + files:
            path = Path(base, name)
            rel = path.relative_to(out)
            folded = rel.as_posix().casefold()
            _need(folded not in seen, f"unexpected entry: {rel}")
            seen.add(folded)
            mode = path.lstat().st_mode
            info = rel.parts[0] == "build-info"
            if name in dirs:
                valid_dir = len(rel.parts) == 1 if info else len(rel.parts) < 3
                _need(stat.S_ISDIR(mode) and valid_dir, f"unexpected entry: {rel}")
                directories.add(path)
                continue
            _need(stat.S_ISREG(mode) and path.suffix == ".json", f"unexpected entry: {rel}")
            if info:
                _need(len(rel.parts) == 2, f"unexpected entry: {rel}")
                infos.append(path)
            else:
                _need(len(rel.parts) in ARTIFACT_PATH_FORMS and rel.parent.suffix == ".sol", f"unexpected entry: {rel}")
                artifacts.append(path)
    _need(bool(infos), "no build-info JSON files")
    ancestors = {parent for path in infos + artifacts for parent in path.parents}
    _need(directories <= ancestors, "unexpected entry: empty directory")
    return sorted(infos), sorted(artifacts)


def is_oracle_path_alias(k: str) -> bool:
    """Recognize unapproved spellings before canonical-path validation."""
    raw = k.replace("\\", "/")
    return k not in PINNED and (
        any("/lib/p256-verifier/" in f"/{p}/".casefold() for p in (raw, posixpath.normpath(raw)))
        or k.casefold() in {p.casefold() for p in PINNED}
    )


def _canonical(k: str) -> bool:
    return bool(k) and not k.startswith("/") and "\\" not in k and all(p not in ("", ".", "..") for p in k.split("/"))


def check_remappings(values: list[str], mode: str) -> None:
    """Require canonical, non-shadowing remappings and the pinned inventory."""
    _need(type(values) is list, "invalid remappings")
    prefixes = []
    normalized = []
    for value in values:
        match = re.fullmatch(REMAP_RE, value) if isinstance(value, str) else None
        _need(match is not None, "invalid remapping")
        prefix, target = match.groups()
        _need(not {".", ".."}.intersection((prefix + target).split("/")), "invalid remapping component")
        _need(not prefix.startswith(("src/", "test/", "script/", "lib/")), "reserved remapping prefix")
        _need(not any(prefix.startswith(p) or p.startswith(prefix) for p in prefixes), "shadowed remapping")
        norm = value.removeprefix(":")
        _need(
            "p256-verifier" not in norm.casefold() or norm == "p256-verifier/=lib/p256-verifier/src/",
            "invalid verifier remapping",
        )
        prefixes.append(prefix)
        normalized.append(norm)
    _need(all(normalized.count(v) == 1 for v in EXPECTED_REMAPPINGS), "missing remapping")
    _need(sorted(normalized) == EXPECTED_SETTINGS_REMAPPINGS[mode], "unexpected remappings")


def _settings(data: dict, inp: dict, oracle: bool, mode: str) -> None:
    version = ORACLE_VERSION if oracle else SOURCE_PLAIN_VERSION
    _need(data["solcVersion"] == version, f"solcVersion must be {version}")
    _need(
        data["solcLongVersion"] == BUILD_INFO_LONG[version] and inp["version"] == version, "compiler version mismatch"
    )
    s = _obj(inp["settings"], "settings")
    _need(s.get("viaIR", False) is oracle, "invalid viaIR")
    _need(s.keys() - {"viaIR", "libraries"} == SETTINGS_KEYS - {"viaIR", "libraries"}, "unexpected settings")
    _need(s["evmVersion"] == (EVM_VERSION_ORACLE if oracle else "prague"), "invalid evmVersion")
    _need(_same(s["optimizer"], {"enabled": True, "runs": 10000}), "invalid optimizer")
    _need(
        _same(s["metadata"], {"useLiteralContent": False, "bytecodeHash": "none", "appendCBOR": True}),
        "invalid metadata settings",
    )
    _need(s.get("libraries", {}) == {} and s["outputSelection"] == OUTPUT_SELECTION, "invalid compiler outputs")
    check_remappings(s["remappings"], mode)


def check_unit(name: Path, data: dict, ctx: str) -> Unit:
    """Validate compiler inputs, their on-disk sources and the contract outputs."""
    uid = data.get("id")
    _need(isinstance(uid, str) and bool(uid), "missing or invalid compilation unit id")
    inp = _obj(data.get("input"), "stub or malformed build-info: input")
    sources = _obj(inp.get("sources"), "input.sources")
    _need(bool(sources), "input.sources is empty")
    for k, entry in sources.items():
        _need(isinstance(entry, dict) and isinstance(entry.get("content"), str), f"{k}: expected source text")
        _need(entry.keys() == {"content"}, f"{k}: unexpected source keys")
    _need(data.keys() == BUILD_INFO_KEYS and inp.keys() == INPUT_KEYS, "stub or malformed build-info")
    _need(
        data["_format"] == "ethers-rs-sol-build-info-1" and data["language"] == inp["language"] == "Solidity",
        "invalid compiler input",
    )
    _need(Path(name).name == f"{uid}.json", "compilation unit filename mismatch")
    root = str(Path.cwd().resolve())
    _need(
        inp["basePath"] == root and inp["includePaths"] == [root] and inp["allowPaths"] == [root, root + "/lib"],
        "invalid compiler paths",
    )
    output = _obj(data["output"], "output")
    out_sources = _obj(output.get("sources"), "output.sources")
    id_map = _obj(data["source_id_to_path"], "source_id_to_path")
    paths = set()
    for k in (*sources, *out_sources, *id_map.values()):
        _need(type(k) is str, "invalid source path")
        _need(not is_oracle_path_alias(k), f"{k}: unapproved oracle source path")
        _need(_canonical(k) and k.startswith(SOURCE_ROOTS), f"{k}: invalid source path")
        paths.add(k)
    _need(len({k.casefold() for k in paths}) == len(paths), "source path case collision")
    _need(sources.keys() == out_sources.keys(), "source map mismatch")
    ids = {}
    oracle = bool(sources.keys() & PINNED.keys())
    for k, entry in sources.items():
        content = entry["content"].encode("utf-8")
        digest = sha256(content).hexdigest()
        if k in PINNED:
            _need(digest == PINNED[k], f"{k}: SHA-256 does not match the approved oracle source")
        else:
            _need(digest not in PINNED.values(), f"{k}: unapproved oracle source path")
            _need(not oracle, f"{k}: only approved oracle sources may share an oracle unit")
        _need(ctx != "src-only" or k.startswith(SRC_ROOTS), f"{k}: not allowed in src-only build")
        path = Path(k)
        _need(
            all(stat.S_ISDIR(p.lstat().st_mode) for p in path.parents) and stat.S_ISREG(path.lstat().st_mode),
            f"{k}: invalid source entry",
        )
        _need(_read(path) == content, f"{k}: source text differs from disk")
        sid = _obj(out_sources[k], k).get("id")
        _need(type(sid) is int and sid >= 0, "invalid source id")
        ids[k] = sid
    _need(len(set(ids.values())) == len(ids) and id_map == {str(v): k for k, v in ids.items()}, "invalid source id map")
    _settings(data, inp, oracle, ctx)
    _need(not oracle or VERIFIER in sources, "missing verifier")
    errors = output.get("errors", [])
    _need(
        type(errors) is list and all(_obj(e, "diagnostic").get("severity") != "error" for e in errors),
        "compiler output errors",
    )
    contracts = _obj(output.get("contracts", {}), "output.contracts")
    _need(contracts.keys() <= sources.keys(), "unknown output source")
    pairs = {}
    only = set(sources)
    for src, entries in contracts.items():
        for contract, c in _obj(entries, src).items():
            only.discard(src)
            c = _obj(c, contract)
            evm = _obj(c.get("evm"), "evm")
            creation, runtime = (_obj(evm.get(k), k) for k in ("bytecode", "deployedBytecode"))
            protected = src.startswith("src/") or src in PINNED
            for code in (creation, runtime):
                obj = code.get("object")
                _need(
                    type(obj) is str and re.fullmatch(BI_HEX_UNLINKED if protected else BI_HEX, obj) is not None,
                    "invalid bytecode",
                )
                links = _obj(code.get("linkReferences"), "linkReferences")
                _need(not protected or not links, "unapproved linkReferences")
            immut = _obj(runtime.get("immutableReferences", {}), "immutableReferences")
            meta = c.get("metadata")
            _need(type(meta) is str, "invalid contract metadata")
            raw = _obj(strict_json_loads(meta), "metadata")
            _need(
                raw["compiler"]["version"] == (ORACLE_LONG_VERSION if oracle else SOURCE_LONG_VERSION),
                "compiler.version mismatch",
            )
            pairs[src, contract] = Pair(
                uid,
                ids[src],
                creation["object"],
                runtime["object"],
                creation["linkReferences"],
                runtime["linkReferences"],
                immut,
                meta,
                oracle,
            )
    return Unit(uid, oracle, frozenset(sources), ids, pairs, frozenset(only))


def build_index(units: Sequence[Unit]) -> dict[tuple[str, str], Pair]:
    """Assign each contract and source to exactly one unit."""
    pairs, paths = {}, set()
    for unit in units:
        _need(not (pairs.keys() & unit.pairs.keys()), "ambiguous pair")
        folded = {k.casefold() for k in unit.sources}
        _need(paths.isdisjoint(folded), "shared source")
        pairs.update(unit.pairs)
        paths.update(folded)
    return pairs


def is_source_only_artifact(artifact: dict[str, object], source_only: set[str]) -> bool:
    """Recognize Foundry's empty AST placeholder for a source without contracts."""
    if artifact.keys() != {"abi", "bytecode", "deployedBytecode", "ast", "id"} or artifact["abi"] != []:
        return False
    ast = artifact["ast"]
    if not isinstance(ast, dict) or ast.get("nodeType") != "SourceUnit":
        return False
    source = ast.get("absolutePath")
    if not isinstance(source, str) or source not in source_only:
        return False
    nodes = ast.get("nodes")
    if not isinstance(nodes, list) or not all(
        isinstance(node, dict) and node.get("nodeType") != "ContractDefinition" for node in nodes
    ):
        return False
    for key in ("bytecode", "deployedBytecode"):
        code = artifact[key]
        if not isinstance(code, dict) or code.get("object") != "0x" or code.get("linkReferences"):
            return False
    return True


def check_metadata_projection(meta: dict, raw: dict) -> None:
    """Compare every metadata field that Foundry preserves."""
    msg = "metadata does not match rawMetadata"
    _need(
        type(meta) is dict
        and type(raw) is dict
        and meta.keys() == raw.keys() == {"compiler", "language", "output", "settings", "sources", "version"},
        msg,
    )
    for key in ("compiler", "language", "sources", "version"):
        _need(_same(meta[key], raw[key]), msg)
    _need(type(meta["output"]) is dict and type(raw["output"]) is dict, msg)
    a, b = meta["settings"], raw["settings"]
    _need(type(a) is dict and type(b) is dict and a.keys() == b.keys() and "remappings" in b, msg)
    for key in b.keys() - {"remappings"}:
        _need(_same(a[key], b[key]), msg)
    remaps = b["remappings"]
    _need(type(remaps) is list and all(type(r) is str and r.startswith(":") and r.count(":") == 1 for r in remaps), msg)
    _need(a["remappings"] == [r[1:] for r in remaps], msg)


def _location(rel: Path, src: str, name: str) -> None:
    directory = rel.parts[:-1]
    _need(
        len(rel.parts) in ARTIFACT_PATH_FORMS
        and directory == Path(src).parts[-len(directory) :]
        and rel.name == name + ".json",
        f"{rel}: unexpected artifact path",
    )


def bind(
    out: Path,
    artifacts: Mapping[Path, bytes],
    units: Sequence[Unit],
    index: dict[tuple[str, str], Pair],
    abis: dict[tuple[str, str], list],
) -> tuple[list[Bound], set, set]:
    """Bind immutable input bytes by compilation target and account for placeholders."""
    source_only = {k: u for u in units for k in u.source_only}
    placeholders, targets, bound = set(), set(), []
    for path, data in artifacts.items():
        rel = path.relative_to(out)
        a = _decode(data, path)
        if is_source_only_artifact(a, source_only.keys()):
            src = a["ast"]["absolutePath"]
            _need(src not in placeholders, "duplicate placeholder")
            _need(type(a["id"]) is int and a["id"] == source_only[src].source_ids[src], "stale placeholder")
            _location(rel, src, Path(src).stem)
            placeholders.add(src)
            continue
        _need(ARTIFACT_KEYS_REQUIRED <= a.keys() <= ARTIFACT_KEYS_REQUIRED | ARTIFACT_KEYS_OPTIONAL, "orphan artifact")
        meta = _obj(a["metadata"], "metadata")
        _need(type(a["rawMetadata"]) is str, "invalid rawMetadata")
        raw = _obj(strict_json_loads(a["rawMetadata"]), "rawMetadata")
        check_metadata_projection(meta, raw)
        settings = meta["settings"]
        target = _obj(settings.get("compilationTarget"), "compilationTarget")
        _need(len(target) == 1, "invalid compilationTarget")
        src, name = next(iter(target.items()))
        _need(type(name) is str and (src, name) in index, "orphan artifact")
        key = (src, name)
        _need(key not in targets, "duplicate artifact")
        _location(rel, src, name)
        if "ast" in a:
            _need(_obj(a["ast"], "ast").get("absolutePath") == src, "stale artifact AST")
        pair = index[key]
        creation, runtime = (_obj(a[k], k) for k in ("bytecode", "deployedBytecode"))
        _need(
            creation.keys() == CODE_KEYS and CODE_KEYS <= runtime.keys() <= CODE_KEYS | {"immutableReferences"},
            "stale artifact bytecode keys",
        )
        _need(
            creation["object"] == "0x" + pair.bytecode
            and runtime["object"] == "0x" + pair.deployed
            and _same(creation["linkReferences"], pair.link_c)
            and _same(runtime["linkReferences"], pair.link_r)
            and _same(runtime.get("immutableReferences", {}), pair.immut)
            and type(a["id"]) is int
            and a["id"] == pair.src_id
            and a["rawMetadata"] == pair.metadata_str
            and meta["compiler"]["version"] == (ORACLE_LONG_VERSION if pair.oracle else SOURCE_LONG_VERSION)
            and settings.get("viaIR", False) is pair.oracle
            and settings.get("evmVersion") == (EVM_VERSION_ORACLE if pair.oracle else "prague")
            and _same(a["abi"], abis[key]),
            f"{rel}: stale artifact",
        )
        targets.add(key)
        bound.append(Bound(rel, data))
    return bound, targets, placeholders


def check_coverage(units: Sequence[Unit], index: dict, targets: set, placeholders: set, mode: str) -> None:
    """Enforce pair coverage, unit coverage and the selected build mode."""
    _need(targets == index.keys(), "missing artifact")
    for unit in units:
        _need(bool(unit.pairs.keys() & targets or unit.source_only & placeholders), "orphan build-info")
    oracle = [u for u in units if u.oracle]
    if mode == "src-only":
        _need(not oracle and any(src.startswith("src/") for src, _ in targets), "invalid src-only build")
    else:
        _need(
            len(oracle) == 1
            and oracle[0].sources == ORACLE_UNIT_SOURCES
            and oracle[0].pairs.keys() == {(VERIFIER, "P256Verifier")},
            "invalid full oracle unit",
        )


def write_codehash_view(out: Path, view: Path, bound: Sequence[Bound]) -> None:
    """Publish only bytes previously bound to contract outputs."""
    _need(not view.resolve().is_relative_to(out.resolve()), "codehash view must be outside OUT")
    _need(_canonical(view.as_posix()) and view.resolve().is_relative_to(Path.cwd().resolve()), "invalid codehash view")
    _need(not os.path.lexists(view), "codehash view already exists")

    def directories(path: Path) -> None:
        for directory in (*reversed(path.parents), path):
            if not os.path.lexists(directory):
                os.mkdir(directory)
            _need(stat.S_ISDIR(directory.lstat().st_mode), f"{directory}: invalid view directory")

    directories(view.parent)
    os.mkdir(view)
    _need(stat.S_ISDIR(view.lstat().st_mode), "invalid view directory")
    for item in bound:
        target = view / item.rel
        directories(target.parent)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(target, flags, 0o644), "wb") as handle:
            handle.write(item.data)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise CheckError(message)


def main(argv: list[str] | None = None, env: Mapping[str, str] = os.environ) -> int:
    """Qualify one build and optionally publish its verified artifacts."""
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("out")
    parser.add_argument("--config", required=True)
    parser.add_argument("--mode", required=True, choices=("full", "src-only"))
    parser.add_argument("--codehash-view")
    try:
        args = parser.parse_args(argv)
        view = args.codehash_view
        _need((view is not None) == (args.mode == "full"), "codehash view requires --mode full")
        if view is not None:
            _need(_canonical(view), "invalid codehash view")
        check_environment(args.out, args.config, env)
        out = Path(args.out)
        infos, artifacts = scan(out)
        units, seen, abis = [], set(), {}
        records = [(p, _decode(_read(p), p)) for p in infos]
        for _, record in records:
            uid = record.get("id")
            _need(type(uid) is str and bool(uid), "missing or invalid compilation unit id")
            _need(uid not in seen, "duplicate compilation unit id")
            seen.add(uid)
        for path, record in records:
            unit = check_unit(path, record, args.mode)
            units.append(unit)
            for src, name in unit.pairs:
                abi = record["output"]["contracts"][src][name]["abi"]
                _need(type(abi) is list, "invalid contract ABI")
                abis[src, name] = abi
        index = build_index(units)
        bound, targets, placeholders = bind(out, {p: _read(p) for p in artifacts}, units, index, abis)
        check_coverage(units, index, targets, placeholders, args.mode)
        if view is not None:
            write_codehash_view(out, Path(view), bound)
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        print(f"check_build_info: {error}", file=sys.stderr)
        return 1
    print(
        f"check_build_info: OK {out} {args.mode} ({len(units)} compilation units, "
        f"{len(bound)} bound artifacts, {len(placeholders)} placeholders)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
