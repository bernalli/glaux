"""Exercise the build-info gate with real source pins and synthetic Foundry records."""

import json
import os
import subprocess
import sys
from copy import deepcopy
from importlib import import_module
from itertools import combinations, permutations
from pathlib import Path

import pytest

CHECK = Path(__file__).resolve().with_name("check_build_info.py")
ROOT = CHECK.parents[2]
ORACLE = "lib/p256-verifier/src/P256Verifier.sol"
ANCHORS = ("test/base/P256Anchor.sol", "test/harness/P256Build.sol", "test/spend/P256VerifierBuild.sol")
ORACLE_UNIT = (ORACLE, *ANCHORS)
PINNED = (
    *ORACLE_UNIT,
    "lib/p256-verifier/src/P256.sol",
    "lib/p256-verifier/src/WebAuthn.sol",
    "lib/p256-verifier/src/utils/Base64URL.sol",
)
REMAPPINGS = (
    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/",
    "account-abstraction/=lib/account-abstraction/contracts/",
    "forge-std/=lib/forge-std/src/",
    "openzeppelin-contracts/=lib/openzeppelin-contracts/",
    "p256-verifier/=lib/p256-verifier/src/",
)
OUTPUTS = [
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
]
ACCOUNT = "src/Account.sol"
TYPES = "src/Types.sol"
TEST = "test/Account.t.sol"
DEPLOY = "script/Deploy.s.sol"
AA = "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol"
VIEW = Path("cache/view")


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def read_json(path):
    return json.loads(path.read_bytes())


def make_unit(uid, sources, contracts, *, oracle=False):
    """Build both representations of the source ID map and the compiler outputs."""
    version, commit, evm = ("0.8.21", "d9974bed", "shanghai") if oracle else ("0.8.28", "7893614a", "prague")
    root = Path.cwd().resolve().as_posix()
    ids = {src: i for i, src in enumerate(sources)}
    settings = {
        "remappings": [":" + remap for remap in REMAPPINGS],
        "optimizer": {"enabled": True, "runs": 10000},
        "metadata": {"useLiteralContent": False, "bytecodeHash": "none", "appendCBOR": True},
        "outputSelection": {"*": {"": ["ast"], "*": OUTPUTS.copy()}},
        "evmVersion": evm,
    }
    if oracle:
        settings["viaIR"] = True
    outputs = {}
    for src, name, bytecode in contracts:
        abi = [{"type": "fallback", "stateMutability": "nonpayable"}] if bytecode else []
        raw = {
            "compiler": {"version": f"{version}+commit.{commit}"},
            "language": "Solidity",
            "output": {"abi": abi, "devdoc": {"kind": "dev", "methods": {}, "version": 1}},
            "settings": {
                "compilationTarget": {src: name},
                "remappings": settings["remappings"].copy(),
                "evmVersion": evm,
                **({"viaIR": True} if oracle else {}),
            },
            "sources": {src: {}},
            "version": 1,
        }
        code = {"object": bytecode, "linkReferences": {}, "sourceMap": ""}
        outputs.setdefault(src, {})[name] = {
            "abi": abi,
            "metadata": json.dumps(raw),
            "evm": {"bytecode": deepcopy(code), "deployedBytecode": deepcopy(code)},
        }
    return {
        "id": uid,
        "source_id_to_path": {str(i): src for src, i in ids.items()},
        "language": "Solidity",
        "_format": "ethers-rs-sol-build-info-1",
        "solcVersion": version,
        "solcLongVersion": version,
        "input": {
            "version": version,
            "language": "Solidity",
            "sources": {src: {"content": text} for src, text in sources.items()},
            "settings": settings,
            "basePath": root,
            "includePaths": [root],
            "allowPaths": [root, root + "/lib"],
        },
        "output": {"sources": {src: {"id": i} for src, i in ids.items()}, "contracts": outputs},
    }


def make_artifact(unit, src, name):
    contract = unit["output"]["contracts"][src][name]
    raw = contract["metadata"]
    meta = json.loads(raw)
    meta["settings"]["remappings"] = [value[1:] for value in meta["settings"]["remappings"]]
    if meta["output"]["abi"]:
        meta["output"]["abi"][0]["inputs"] = []
    meta["output"]["devdoc"].pop("kind")
    meta["output"]["devdoc"].pop("version")
    code = deepcopy(contract["evm"])
    for value in code.values():
        value["object"] = "0x" + value["object"]
    return {
        **code,
        "abi": deepcopy(contract["abi"]),
        "id": unit["output"]["sources"][src]["id"],
        "metadata": meta,
        "methodIdentifiers": {},
        "rawMetadata": raw,
    }


def make_placeholder(unit, src):
    return {
        "abi": [],
        "ast": {"nodeType": "SourceUnit", "absolutePath": src, "nodes": []},
        "bytecode": {"object": "0x"},
        "deployedBytecode": {"object": "0x"},
        "id": unit["output"]["sources"][src]["id"],
    }


def write_unit(out, unit):
    for src, entry in unit["input"]["sources"].items():
        path = Path(src)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(entry["content"].encode("utf-8"))
    write_json(out / "build-info" / (unit["id"] + ".json"), unit)


def unit_path(out, uid="legacy"):
    return out / "build-info" / f"{uid}.json"


def artifact_path(out, src=ACCOUNT, name="Account", *, nested=False):
    path = Path(src)
    directory = Path(*path.parts[-2:]) if nested else Path(path.name)
    return out / directory / f"{name}.json"


def write_build(out, unit, *, nested=False):
    write_unit(out, unit)
    for src, contracts in unit["output"]["contracts"].items():
        for name in contracts:
            write_json(artifact_path(out, src, name, nested=nested), make_artifact(unit, src, name))


def sources_for(*paths):
    return {path: "pragma solidity =0.8.28;\n" for path in paths}


def pinned_sources(*paths):
    return {path: (ROOT / path).read_bytes().decode("utf-8") for path in paths}


def add_oracle(out, paths=ORACLE_UNIT, *, contracts=None):
    if contracts is None:
        contracts = [(ORACLE, "P256Verifier", "6021")]
    unit = make_unit("oracle", pinned_sources(*paths), contracts, oracle=True)
    write_build(out, unit)
    return unit


def cli_args(out, mode):
    config = "foundry.osaka.toml" if out.name == "out-osaka" else "foundry.toml"
    view = ["--codehash-view", VIEW.as_posix()] if mode == "full" else []
    return [out.as_posix(), "--config", config, "--mode", mode, *view]


def replace_value(record, fields, value):
    for field in fields[:-1]:
        record = record[field]
    record[fields[-1]] = value


@pytest.fixture
def gate(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(CHECK.parent))
    monkeypatch.chdir(tmp_path.resolve())
    return import_module("check_build_info")


@pytest.fixture
def check(gate, capsys):
    def run(out=Path("out"), *, mode="src-only", args=None, env=None, detail=None):
        rc = gate.main(cli_args(out, mode) if args is None else args, {} if env is None else env)
        stdout, stderr = capsys.readouterr()
        if detail is None:
            assert rc == 0, stderr
            assert stderr == ""
        else:
            assert rc == 1, (stdout, stderr)
            assert stderr.startswith("check_build_info:")
            assert detail in stderr
            assert not VIEW.exists()
        return stdout

    return run


@pytest.fixture
def src_only_world(gate):
    out = Path("out")
    unit = make_unit(
        "legacy", sources_for(ACCOUNT, "src/I.sol", TYPES), [(ACCOUNT, "Account", "6028"), ("src/I.sol", "I", "")]
    )
    write_build(out, unit)
    return out


@pytest.fixture(params=["out", "out-osaka"])
def world(gate, request):
    out = Path(request.param)
    unit = make_unit(
        "legacy",
        sources_for(ACCOUNT, TEST, "src/I.sol", TYPES),
        [(ACCOUNT, "Account", "6028"), (TEST, "AccountTest", "6001"), ("src/I.sol", "I", "")],
    )
    write_build(out, unit)
    add_oracle(out)
    return out


@pytest.mark.parametrize("via_ir", [None, False])
def test_checks_both_approved_compilation_units(world, check, via_ir):
    unit = read_json(unit_path(world))
    if via_ir is not None:
        unit["input"]["settings"]["viaIR"] = via_ir
    write_json(unit_path(world), unit)
    assert "2 compilation units" in check(world, mode="full")
    assert read_json(world / "I.sol/I.json")["deployedBytecode"]["object"] == "0x"


def test_cli_accepts_literal_paths_and_ignores_cache_outside_out(src_only_world):
    write_json(Path("cache/solidity-files-cache.json"), {"files": {}})
    result = subprocess.run(
        [sys.executable, "-B", str(CHECK), *cli_args(src_only_world, "src-only")],
        env={},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "OK out src-only" in result.stdout


def test_rejects_stub(src_only_world, check):
    path = unit_path(src_only_world)
    unit = read_json(path)
    write_json(path, {key: unit[key] for key in ("id", "language", "source_id_to_path")})
    check(detail="stub")


@pytest.mark.parametrize(
    ("section", "key"),
    [
        *(
            (None, key)
            for key in (
                "id",
                "source_id_to_path",
                "language",
                "_format",
                "input",
                "output",
                "solcLongVersion",
                "solcVersion",
                "extra",
            )
        ),
        *(
            ("input", key)
            for key in ("version", "language", "sources", "settings", "allowPaths", "basePath", "includePaths", "extra")
        ),
    ],
)
def test_rejects_wrong_build_info_keys(src_only_world, check, section, key):
    path = unit_path(src_only_world)
    unit = read_json(path)
    record = unit if section is None else unit[section]
    if key == "extra":
        record[key] = None
    else:
        del record[key]
    detail = {
        (None, "id"): "compilation unit id",
        ("input", "sources"): "input.sources",
    }.get((section, key), "stub")
    write_json(path, unit)
    check(detail=detail)


@pytest.mark.parametrize(
    ("fields", "value", "detail"),
    [
        (("solcLongVersion",), "0.8.28+commit.7893614a", "compiler version mismatch"),
        (("input", "version"), "0.8.21", "compiler version mismatch"),
        (("input", "settings", "evmVersion"), "shanghai", "evmVersion"),
        (("input", "settings", "optimizer", "runs"), 9999, "optimizer"),
        (("input", "settings", "optimizer", "runs"), True, "optimizer"),
        (("input", "settings", "optimizer", "enabled"), 1, "optimizer"),
        (("input", "settings", "optimizer", "details"), {}, "optimizer"),
        (("input", "settings", "metadata", "appendCBOR"), False, "metadata settings"),
        (("input", "settings", "metadata", "useLiteralContent"), True, "metadata settings"),
        (("input", "settings", "metadata", "bytecodeHash"), "ipfs", "metadata settings"),
        (("input", "settings", "libraries"), {"src/L.sol": {}}, "compiler outputs"),
        (("input", "settings", "outputSelection"), {}, "compiler outputs"),
        (("input", "settings", "debug"), {}, "unexpected settings"),
        (("output", "errors"), [{"severity": "error"}], "compiler output errors"),
    ],
)
def test_rejects_setting_or_output_drift(src_only_world, check, fields, value, detail):
    path = unit_path(src_only_world)
    unit = read_json(path)
    replace_value(unit, fields, value)
    write_json(path, unit)
    check(detail=detail)


@pytest.mark.parametrize(("version", "via_ir", "detail"), [("0.8.27", False, "0.8.28"), ("0.8.28", True, "viaIR")])
def test_rejects_unapproved_compiler_settings(world, check, version, via_ir, detail):
    path = unit_path(world)
    unit = read_json(path)
    unit["solcVersion"] = version
    unit["input"]["settings"]["viaIR"] = via_ir
    write_json(path, unit)
    check(world, mode="full", detail=detail)


@pytest.mark.parametrize(
    ("version", "via_ir", "detail"), [("0.8.21", None, "viaIR"), ("0.8.21", False, "viaIR"), ("0.8.28", True, "0.8.21")]
)
def test_requires_the_oracle_compiler_settings(world, check, version, via_ir, detail):
    path = unit_path(world, "oracle")
    unit = read_json(path)
    unit["solcVersion"] = version
    settings = unit["input"]["settings"]
    if via_ir is None:
        del settings["viaIR"]
    else:
        settings["viaIR"] = via_ir
    write_json(path, unit)
    check(world, mode="full", detail=detail)


@pytest.mark.parametrize("via_ir", [None, 0, 1, "false", "true"])
def test_rejects_non_boolean_via_ir(src_only_world, check, via_ir):
    path = unit_path(src_only_world)
    unit = read_json(path)
    unit["input"]["settings"]["viaIR"] = via_ir
    write_json(path, unit)
    check(detail="viaIR")


@pytest.mark.parametrize(
    ("src", "version", "via_ir", "detail"),
    [
        (ACCOUNT, "0.8.21", False, "solcVersion must be 0.8.28"),
        *((path, "0.8.28", True, "viaIR") for path in (ACCOUNT, TEST, DEPLOY)),
    ],
)
def test_classifies_legacy_sources(gate, check, src, version, via_ir, detail):
    unit = make_unit("legacy", sources_for(src), [])
    unit["solcVersion"] = version
    unit["input"]["settings"]["viaIR"] = via_ir
    write_unit(Path("out"), unit)
    check(mode="full", detail=detail)


@pytest.mark.parametrize("anchor", ANCHORS)
def test_rejects_anchors_in_legacy_units(gate, check, anchor):
    unit = make_unit("legacy", pinned_sources(anchor), [])
    write_unit(Path("out"), unit)
    check(mode="full", detail="solcVersion must be 0.8.21")


@pytest.mark.parametrize("src", PINNED)
@pytest.mark.parametrize("change", ["first", "middle", "last", "crlf", "bom", "newline"])
def test_rejects_oracle_content_with_the_same_path(gate, src, change):
    sources = pinned_sources(*dict.fromkeys((*ORACLE_UNIT, src)))
    data = sources[src].encode("utf-8")
    if change in {"first", "middle", "last"}:
        pos = {"first": 0, "middle": len(data) // 2, "last": len(data) - 1}[change]
        assert data[pos] < 128
        data = data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1 :]
    else:
        data = {"crlf": data.replace(b"\n", b"\r\n"), "bom": b"\xef\xbb\xbf" + data, "newline": data + b"\n"}[change]
    sources[src] = data.decode("utf-8")
    unit = make_unit("oracle", sources, [(ORACLE, "P256Verifier", "6021")], oracle=True)
    write_unit(Path("out"), unit)
    with pytest.raises(gate.CheckError, match="SHA-256 does not match"):
        gate.check_unit(unit_path(Path("out"), "oracle"), unit, "full")


@pytest.mark.parametrize(
    "src",
    [
        "test/CopiedVerifier.sol",
        f"./{ORACLE}",
        ORACLE.replace("/src/", "/src/../src/"),
        ORACLE.replace("lib/p256-verifier", "LIB/P256-Verifier"),
        "Test/Base/P256Anchor.sol",
    ],
)
def test_rejects_oracle_content_under_another_path(gate, check, src):
    unit = make_unit("legacy", {src: pinned_sources(ORACLE)[ORACLE]}, [])
    if src == "test/CopiedVerifier.sol":
        write_unit(Path("out"), unit)
    else:
        write_json(unit_path(Path("out")), unit)
    check(mode="full", detail=f"{src}: unapproved oracle source path")


def test_rejects_unapproved_source_under_oracle_directory(gate, check):
    src = "lib/p256-verifier/src/Extra.sol"
    write_json(unit_path(Path("out")), make_unit("legacy", sources_for(src), []))
    check(detail="unapproved oracle source path")


@pytest.mark.parametrize("extra", ["test/Extra.sol", "lib/openzeppelin-contracts/contracts/utils/Base64.sol"])
def test_rejects_other_sources_in_the_oracle_unit(gate, check, extra):
    sources = {**pinned_sources(*ORACLE_UNIT), **sources_for(extra)}
    write_build(Path("out"), make_unit("oracle", sources, [(ORACLE, "P256Verifier", "6021")], oracle=True))
    check(mode="full", detail=f"{extra}: only approved oracle sources")


@pytest.mark.parametrize(
    "subset", [(ORACLE, *rest) for n in range(len(PINNED)) for rest in combinations(PINNED[1:], n)]
)
def test_accepts_oracle_subsets_at_unit_boundary(gate, subset):
    out = Path("out")
    unit = add_oracle(out, subset)
    path = unit_path(out, "oracle")
    parsed = gate.check_unit(path, unit, "full")
    assert parsed == gate.check_unit(path.as_posix(), unit, "full")
    assert parsed.oracle and parsed.sources == frozenset(subset)
    assert parsed.pairs.keys() == {(ORACLE, "P256Verifier")}


@pytest.mark.parametrize(
    "paths",
    [
        ("/src/Account.sol",),
        ("src/../Account.sol",),
        ("src\\Account.sol",),
        ("src//Account.sol",),
        ("other/Account.sol",),
        (ACCOUNT, "src/account.sol"),
    ],
)
def test_rejects_noncanonical_source_paths(gate, check, paths):
    write_json(unit_path(Path("out")), make_unit("legacy", sources_for(*paths), []))
    check(detail="case collision" if len(paths) == 2 else "invalid source path")


@pytest.mark.parametrize(
    ("fields", "value", "detail"),
    [
        (("output", "sources", ACCOUNT, "id"), True, "invalid source id"),
        (("output", "sources", ACCOUNT, "id"), -1, "invalid source id"),
        (("source_id_to_path",), {"00": ACCOUNT, "1": "src/I.sol", "2": TYPES}, "invalid source id map"),
        (("source_id_to_path",), {"+0": ACCOUNT, "1": "src/I.sol", "2": TYPES}, "invalid source id map"),
        (("source_id_to_path",), {"0": ACCOUNT, "1": ACCOUNT, "2": TYPES}, "invalid source id map"),
        (("source_id_to_path", "0"), 0, "invalid source path"),
    ],
)
def test_rejects_invalid_source_ids(src_only_world, check, fields, value, detail):
    path = unit_path(src_only_world)
    unit = read_json(path)
    replace_value(unit, fields, value)
    write_json(path, unit)
    check(detail=detail)


def test_rejects_duplicate_compilation_unit_ids(src_only_world, check):
    path = unit_path(src_only_world)
    path.with_name("copy.json").write_bytes(path.read_bytes())
    check(detail="duplicate compilation unit")


def test_rejects_unit_filename_mismatch(src_only_world, check):
    path = unit_path(src_only_world)
    path.rename(path.with_name("copy.json"))
    check(detail="compilation unit filename mismatch")


@pytest.mark.parametrize(
    ("contracts", "detail"),
    [
        ([(ACCOUNT, "Account", "6028")], "ambiguous pair"),
        ([(ACCOUNT, "Account", "60ff")], "ambiguous pair"),
        ([], "shared source"),
    ],
)
def test_rejects_shared_sources_and_pairs(src_only_world, check, contracts, detail):
    write_unit(src_only_world, make_unit("second", sources_for(ACCOUNT), contracts))
    check(detail=detail)


def test_rejects_orphan_build_info(src_only_world, check):
    write_unit(src_only_world, make_unit("orphan", sources_for("src/Unused.sol"), []))
    check(detail="orphan build-info")


@pytest.mark.parametrize("order", list(permutations(("account", "interface", "oracle"))))
def test_unit_order_does_not_change_verdict(gate, check, order):
    out = Path("out")
    for number, name in enumerate(order):
        if name == "oracle":
            unit = make_unit(str(number), pinned_sources(*ORACLE_UNIT), [(ORACLE, "P256Verifier", "6021")], oracle=True)
        else:
            src, contract, code = (ACCOUNT, "Account", "6028") if name == "account" else ("src/I.sol", "I", "")
            unit = make_unit(str(number), sources_for(src), [(src, contract, code)])
        write_build(out, unit)
    assert "3 compilation units" in check(mode="full")


@pytest.mark.parametrize(
    ("contents", "detail"),
    [
        (b'{"id":', "invalid JSON"),
        (b"\xff", "invalid JSON"),
        (b"[]", "expected a JSON object"),
        (b'{"id":""}', "missing or invalid compilation unit id"),
        (b'{"id":"u","input":{"sources":{}}}', "input.sources is empty"),
        (b'{"id":"u","input":{"sources":{"src/A.sol":{}}}}', "source text"),
    ],
)
def test_rejects_malformed_build_info(gate, check, contents, detail):
    path = unit_path(Path("out"), "u")
    path.parent.mkdir(parents=True)
    path.write_bytes(contents)
    check(detail=detail)


@pytest.mark.parametrize(
    ("extra", "detail"),
    [
        ("src/:p256-verifier/=lib/x/", "invalid remapping"),
        ("x\\/=lib/x/", "invalid remapping"),
        ("/x/=lib/x/", "invalid remapping"),
        ("x/=lib/forge-std/../../x/", "invalid remapping"),
        ("forge-std/=lib/x/", "shadowed remapping"),
        ("forge-std/extra/=lib/x/", "shadowed remapping"),
        ("p256-verifier/P256Verifier.sol=lib/x/", "invalid remapping"),
        ("src/=lib/x/", "reserved remapping prefix"),
        ("P256-VERIFIER/=lib/x/", "invalid remapping"),
        ("extra/=lib/x/", "unexpected remappings"),
    ],
)
def test_rejects_unapproved_remapping(src_only_world, check, extra, detail):
    path = unit_path(src_only_world)
    unit = read_json(path)
    unit["input"]["settings"]["remappings"].append(extra)
    write_json(path, unit)
    check(detail=detail)


@pytest.mark.parametrize("missing", [remap for remap in REMAPPINGS if not remap.startswith("openzeppelin-contracts/")])
def test_requires_each_pinned_remapping(src_only_world, check, missing):
    path = unit_path(src_only_world)
    unit = read_json(path)
    unit["input"]["settings"]["remappings"].remove(":" + missing)
    write_json(path, unit)
    check(detail="missing remapping")


@pytest.mark.parametrize(
    ("text", "valid"),
    [
        ('{"outer":{"same":1,"same":2}}', False),
        ('{"value":NaN}', False),
        ('{"value":Infinity}', False),
        ('{"value":-Infinity}', False),
        ('\ufeff{"value":1}', False),
        ('{"value":[true,1,null]}', True),
    ],
)
def test_strict_json_agrees_with_shared_decoder(gate, monkeypatch, text, valid):
    monkeypatch.syspath_prepend(str(ROOT))
    reference = import_module("scripts.tools.strict_json")
    if valid:
        assert gate.strict_json_loads(text) == reference.loads(text)
    else:
        with pytest.raises(ValueError):
            reference.loads(text)
        with pytest.raises(gate.CheckError, match="invalid JSON"):
            gate.strict_json_loads(text)


@pytest.mark.parametrize("layer", ["build-info", "artifact", "rawMetadata"])
def test_rejects_duplicate_keys_at_each_json_layer(src_only_world, check, layer):
    path = unit_path(src_only_world) if layer == "build-info" else artifact_path(src_only_world)
    record = read_json(path)
    if layer == "rawMetadata":
        record[layer] = '{"version": 1,' + record[layer][1:]
        write_json(path, record)
    else:
        path.write_text('{"id":0,' + json.dumps(record)[1:], encoding="utf-8")
    check(detail="invalid JSON: duplicate key")


@pytest.mark.parametrize(
    ("fields", "value", "detail"),
    [
        (("bytecode", "object"), "0x6029", "stale artifact"),
        (("bytecode", "object"), "6028", "stale artifact"),
        (("deployedBytecode", "object"), "0x6000", "stale artifact"),
        (("deployedBytecode", "immutableReferences"), {"1": [{"start": 2, "length": 32}]}, "stale artifact"),
        (("deployedBytecode", "extra"), {}, "stale artifact bytecode keys"),
        (("bytecode", "immutableReferences"), {}, "stale artifact bytecode keys"),
        (("id",), 1, "stale artifact"),
        (("id",), False, "stale artifact"),
        (("abi",), [], "stale artifact"),
        (("ast",), {"absolutePath": "src/Other.sol"}, "stale artifact AST"),
        (("extra",), {}, "orphan artifact"),
        (("metadata", "compiler", "version"), "0.8.28+commit.00000000", "metadata does not match"),
        (("metadata", "settings", "viaIR"), True, "metadata does not match"),
        (("metadata", "settings", "extra"), True, "metadata does not match"),
        (("metadata", "settings", "remappings"), list(reversed(REMAPPINGS)), "metadata does not match"),
        (("metadata", "output"), [], "metadata does not match"),
    ],
)
def test_rejects_artifact_drift(src_only_world, check, fields, value, detail):
    path = artifact_path(src_only_world)
    artifact = read_json(path)
    replace_value(artifact, fields, value)
    write_json(path, artifact)
    check(detail=detail)


@pytest.mark.parametrize(
    "key", ["abi", "bytecode", "deployedBytecode", "id", "metadata", "methodIdentifiers", "rawMetadata"]
)
def test_requires_artifact_keys(src_only_world, check, key):
    path = artifact_path(src_only_world)
    artifact = read_json(path)
    del artifact[key]
    write_json(path, artifact)
    check(detail="orphan artifact")


@pytest.mark.parametrize("prefix", ["", "::", "src/:"])
def test_requires_empty_context_in_raw_remappings(src_only_world, check, prefix):
    path = artifact_path(src_only_world)
    artifact = read_json(path)
    raw = json.loads(artifact["rawMetadata"])
    raw["settings"]["remappings"][0] = prefix + REMAPPINGS[0]
    artifact["rawMetadata"] = json.dumps(raw)
    write_json(path, artifact)
    check(detail="metadata does not match")


def test_requires_raw_metadata_bytes(src_only_world, check):
    path = artifact_path(src_only_world)
    artifact = read_json(path)
    artifact["rawMetadata"] += " "
    write_json(path, artifact)
    check(detail="stale artifact")


def test_requires_metadata_compiler_commit(src_only_world, check):
    info = unit_path(src_only_world)
    unit = read_json(info)
    contract = unit["output"]["contracts"][ACCOUNT]["Account"]
    raw = json.loads(contract["metadata"])
    raw["compiler"]["version"] = "0.8.28+commit.00000000"
    contract["metadata"] = json.dumps(raw)
    write_json(info, unit)
    write_json(artifact_path(src_only_world), make_artifact(unit, ACCOUNT, "Account"))
    check(detail="compiler.version mismatch")


@pytest.mark.parametrize(
    "target", [{}, {ACCOUNT: "Other"}, {"src/Other.sol": "Account"}, {ACCOUNT: "Account", TYPES: "T"}]
)
def test_requires_exact_compilation_target(src_only_world, check, target):
    info = unit_path(src_only_world)
    unit = read_json(info)
    contract = unit["output"]["contracts"][ACCOUNT]["Account"]
    raw = json.loads(contract["metadata"])
    raw["settings"]["compilationTarget"] = target
    contract["metadata"] = json.dumps(raw)
    write_json(info, unit)
    write_json(artifact_path(src_only_world), make_artifact(unit, ACCOUNT, "Account"))
    check(detail="invalid compilationTarget" if len(target) != 1 else "orphan artifact")


@pytest.mark.parametrize("new_path", ["Wrong.sol/Account.json", "Account.sol/Account.0.8.28.json"])
def test_requires_artifact_path_to_match_target(src_only_world, check, new_path):
    path = artifact_path(src_only_world)
    new = src_only_world / new_path
    new.parent.mkdir(exist_ok=True)
    path.rename(new)
    if path.parent != new.parent:
        path.parent.rmdir()
    check(detail="unexpected artifact path")


@pytest.mark.parametrize(
    ("code", "detail"),
    [
        ("0x6028", "invalid bytecode"),
        ("60FF", "invalid bytecode"),
        ("602", "invalid bytecode"),
        ("__$" + "0" * 34 + "$__", "invalid bytecode"),
    ],
)
def test_rejects_invalid_protected_compiler_bytecode(src_only_world, check, code, detail):
    path = unit_path(src_only_world)
    unit = read_json(path)
    unit["output"]["contracts"][ACCOUNT]["Account"]["evm"]["bytecode"]["object"] = code
    write_json(path, unit)
    check(detail=detail)


LINKS = {"lib/Example.sol": {"Example": [{"start": 0, "length": 20}]}}


@pytest.mark.parametrize("where", ["bytecode", "deployedBytecode"])
def test_rejects_unbound_link_references(world, check, where):
    path = artifact_path(world, TEST, "AccountTest")
    record = read_json(path)
    record[where]["linkReferences"] = deepcopy(LINKS)
    write_json(path, record)
    check(world, mode="full", detail="stale artifact")


@pytest.mark.parametrize(("uid", "src", "name"), [("legacy", ACCOUNT, "Account"), ("oracle", ORACLE, "P256Verifier")])
def test_rejects_links_in_protected_compiler_outputs(world, check, uid, src, name):
    path = unit_path(world, uid)
    unit = read_json(path)
    unit["output"]["contracts"][src][name]["evm"]["deployedBytecode"]["linkReferences"] = deepcopy(LINKS)
    write_json(path, unit)
    check(world, mode="full", detail="unapproved linkReferences")


@pytest.mark.parametrize("change", ["missing", "different"])
def test_requires_compiler_immutable_references(src_only_world, check, change):
    path = unit_path(src_only_world)
    unit = read_json(path)
    code = unit["output"]["contracts"][ACCOUNT]["Account"]["evm"]["deployedBytecode"]
    code["immutableReferences"] = {"8": [{"start": 0, "length": 32}]}
    write_json(path, unit)
    artifact = make_artifact(unit, ACCOUNT, "Account")
    if change == "missing":
        del artifact["deployedBytecode"]["immutableReferences"]
    else:
        artifact["deployedBytecode"]["immutableReferences"]["8"][0]["start"] = 1
    write_json(artifact_path(src_only_world), artifact)
    check(detail="stale artifact")


def test_rejects_missing_artifact(src_only_world, check):
    path = artifact_path(src_only_world)
    path.unlink()
    path.parent.rmdir()
    check(detail="missing artifact")


def test_rejects_orphan_artifact(world, check):
    path = world / "Unknown.sol/Unknown.json"
    write_json(path, {})
    check(world, mode="full", detail="orphan artifact")


def test_rejects_duplicate_artifact(world, check):
    write_json(artifact_path(world, nested=True), read_json(artifact_path(world)))
    check(world, mode="full", detail="duplicate artifact")


def test_distinguishes_contracts_with_colliding_basenames(gate, check):
    left = "src/interfaces/PackedUserOperation.sol"
    name = "PackedUserOperation"
    out = Path("out")
    left_unit = make_unit("legacy", sources_for(left), [(left, name, "6028")])
    right_unit = make_unit("dependency", sources_for(AA), [(AA, name, "60aa")])
    write_build(out, left_unit)
    write_build(out, right_unit, nested=True)
    add_oracle(out)
    check(mode="full")
    for src, nested, code in ((left, False, "0x6028"), (AA, True, "0x60aa")):
        path = artifact_path(VIEW, src, name, nested=nested)
        assert read_json(path)["bytecode"]["object"] == code


def add_placeholder(out):
    path = artifact_path(out, TYPES, "Types")
    write_json(path, make_placeholder(read_json(unit_path(out)), TYPES))
    return path


def test_codehash_view_excludes_only_confirmed_empty_ast_artifacts(world, check):
    placeholder = add_placeholder(world)
    expected = {
        file.relative_to(world): file.read_bytes()
        for file in (
            artifact_path(world),
            artifact_path(world, TEST, "AccountTest"),
            world / "I.sol/I.json",
            artifact_path(world, ORACLE, "P256Verifier"),
        )
    }
    assert "1 placeholders" in check(world, mode="full")
    assert placeholder.is_file()
    assert {file.relative_to(VIEW): file.read_bytes() for file in VIEW.rglob("*.json")} == expected


@pytest.mark.parametrize("change", ["metadata", "bytecode", "contract-node", "contract-source"])
def test_codehash_view_rejects_non_placeholder_artifacts_even_for_source_only_paths(world, check, change):
    path = add_placeholder(world)
    artifact = read_json(path)
    if change == "metadata":
        artifact["metadata"] = {}
    elif change == "bytecode":
        artifact["bytecode"]["object"] = "0x60"
    elif change == "contract-node":
        artifact["ast"]["nodes"] = [{"nodeType": "ContractDefinition"}]
    else:
        artifact["ast"]["absolutePath"] = ACCOUNT
    write_json(path, artifact)
    check(world, mode="full", detail="orphan artifact")


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        ("duplicate", "duplicate placeholder"),
        ("rename", "unexpected artifact path"),
        ("id", "stale placeholder"),
    ],
)
def test_checks_placeholder_identity(world, check, change, detail):
    path = add_placeholder(world)
    if change == "duplicate":
        write_json(artifact_path(world, TYPES, "Types", nested=True), read_json(path))
    elif change == "rename":
        path.rename(path.with_name("Wrong.json"))
    else:
        artifact = read_json(path)
        artifact["id"] += 1
        write_json(path, artifact)
    check(world, mode="full", detail=detail)


@pytest.mark.parametrize("src", [TEST, DEPLOY, AA])
def test_src_only_rejects_out_of_scope_sources(gate, check, src):
    unit = make_unit("legacy", sources_for(ACCOUNT, src), [(ACCOUNT, "Account", "6028")])
    write_build(Path("out"), unit)
    check(detail=f"{src}: not allowed in src-only build")


def test_src_only_rejects_oracle_unit(src_only_world, check):
    add_oracle(src_only_world)
    check(detail=f"{ORACLE}: not allowed in src-only build")


@pytest.mark.parametrize("paths", [None, (ORACLE,), ORACLE_UNIT])
def test_full_requires_complete_oracle_unit(src_only_world, check, paths):
    if paths is not None:
        if paths == ORACLE_UNIT:
            add_oracle(src_only_world, paths, contracts=[(ORACLE, "Other", "6021")])
        else:
            add_oracle(src_only_world, paths)
    check(mode="full", detail="invalid full oracle unit")


def test_full_rejects_multiple_oracle_units_at_coverage_boundary(gate):
    record = add_oracle(Path("out"))
    parsed = gate.check_unit(unit_path(Path("out"), "oracle"), record, "full")
    with pytest.raises(gate.CheckError, match="invalid full oracle unit"):
        gate.check_coverage([parsed, parsed], parsed.pairs, set(parsed.pairs), set(), "full")


@pytest.mark.parametrize(
    ("args", "detail"),
    [
        (["out", "--config", "foundry.toml"], "--mode"),
        (["out", "--config", "foundry.toml", "--mod", "src-only"], "--mode"),
        (["out", "--config", "foundry.toml", "--mode", "full"], "codehash view requires"),
        (["out", "--config", "foundry.osaka.toml", "--mode", "src-only"], "invalid OUT/config"),
        (["out-osaka", "--config", "foundry.toml", "--mode", "src-only"], "invalid OUT/config"),
        (
            ["out", "--config", "foundry.toml", "--mode", "src-only", "--codehash-view", "view"],
            "codehash view requires",
        ),
    ],
)
def test_rejects_invalid_cli_combinations(src_only_world, check, args, detail):
    check(args=args, detail=detail)


@pytest.mark.parametrize(
    "override",
    [
        ["--build-info", "elsewhere"],
        ["--build-info=elsewhere"],
        ["--build-info-path", "elsewhere"],
        ["--build-info-path=elsewhere"],
    ],
)
def test_rejects_build_info_override(src_only_world, check, override):
    check(args=cli_args(src_only_world, "src-only") + override, detail="unrecognized arguments")


@pytest.mark.parametrize("out", ["OUT", "./out", "out/", "Out"])
def test_rejects_out_aliases(src_only_world, check, out):
    check(args=[out, "--config", "foundry.toml", "--mode", "src-only"], detail="invalid OUT/config")


def test_rejects_missing_build_info(gate, check):
    Path("out").mkdir()
    check(detail="cannot read build-info directory")


def test_rejects_empty_build_info(src_only_world, check):
    unit_path(src_only_world).unlink()
    check(detail="no build-info JSON files")


@pytest.mark.parametrize(
    "key", ["FOUNDRY_BUILD_INFO_PATH", "FOUNDRY_OUT", "DAPP_OUT", "FOUNDRY_PROFILE", "FOUNDRY_CONFIG"]
)
def test_rejects_environment_overrides(src_only_world, check, key):
    check(env={key: ""}, detail=key)


@pytest.mark.parametrize("entry", ["out", "build-info", "artifact", "unit", "directory"])
def test_rejects_symlink_entries(src_only_world, check, entry):
    if entry == "out":
        Path("out-osaka").symlink_to(src_only_world, target_is_directory=True)
        check(Path("out-osaka"), detail="unexpected entry: OUT")
        return
    path = {
        "build-info": src_only_world / "build-info",
        "artifact": artifact_path(src_only_world),
        "unit": unit_path(src_only_world),
        "directory": artifact_path(src_only_world).parent,
    }[entry]
    is_dir = path.is_dir()
    path.rename("original")
    path.symlink_to(Path("original").resolve(), target_is_directory=is_dir)
    check(detail="unexpected entry")


@pytest.mark.parametrize(
    "entry", ["fifo.json", "solidity-files-cache.json", "notes.txt", "build-info/nested", "Empty.sol"]
)
def test_rejects_unexpected_out_entries(src_only_world, check, entry):
    path = src_only_world / entry
    if entry == "fifo.json":
        os.mkfifo(path)
    elif entry in {"build-info/nested", "Empty.sol"}:
        path.mkdir()
    else:
        write_json(path, {})
    check(detail="unexpected entry")


def test_rejects_casefold_artifact_collision(gate, tmp_path, monkeypatch):
    out = tmp_path / "out"
    info = unit_path(out)
    write_json(info, {})
    artifact = artifact_path(out)
    write_json(artifact, {})
    alias = artifact.with_name("account.json")
    if not alias.exists():
        write_json(alias, {})

    def walk(root, *, followlinks, onerror):
        assert root == out and followlinks is False and callable(onerror)
        yield out, ["build-info", artifact.parent.name], []
        yield info.parent, [], [info.name]
        yield artifact.parent, [], [artifact.name, alias.name]

    # Supply the two directory entries even on a case-insensitive filesystem.
    monkeypatch.setattr(gate.os, "walk", walk)
    with pytest.raises(gate.CheckError, match="unexpected entry: Account.sol/account.json"):
        gate.scan(out)


@pytest.mark.parametrize(
    ("case", "detail"),
    [
        ("inside", "must be outside"),
        ("existing", "already exists"),
        ("dangling", "already exists"),
        ("ancestor", "invalid view directory"),
        ("traversal", "invalid codehash view"),
        ("absolute", "invalid codehash view"),
    ],
)
def test_codehash_view_rejects_view_inside_out_and_existing_directory(world, check, case, detail):
    destination = Path("destination")
    view = {
        "inside": world / "view",
        "existing": Path("existing"),
        "dangling": VIEW,
        "ancestor": Path("alias/deeper/view"),
        "traversal": Path("cache/../view"),
        "absolute": Path.cwd() / "view",
    }[case]
    if case == "existing":
        view.mkdir(parents=True)
    elif case == "dangling":
        view.parent.mkdir()
        view.symlink_to(destination.resolve())
    elif case == "ancestor":
        destination.mkdir()
        Path("alias").symlink_to(destination, target_is_directory=True)
    args = cli_args(world, "full")
    args[-1] = view.as_posix()
    check(world, mode="full", args=args, detail=detail)
    assert not (destination / "deeper").exists()


def test_codehash_view_uses_bound_bytes(world, check, gate, monkeypatch):
    path = artifact_path(world)
    expected = path.read_bytes()
    write_view = gate.write_codehash_view

    def change_after_binding(out, view, bound):
        path.write_bytes(b"{}\n")
        write_view(out, view, bound)

    monkeypatch.setattr(gate, "write_codehash_view", change_after_binding)
    check(world, mode="full")
    assert path.read_bytes() == b"{}\n"
    assert (VIEW / path.relative_to(world)).read_bytes() == expected


def test_rejects_source_text_that_differs_from_disk(src_only_world, check):
    Path(ACCOUNT).write_text("pragma solidity =0.8.28; // drift\n", encoding="utf-8")
    check(src_only_world, detail="source text differs from disk")


def test_rejects_unexpected_source_entry_keys(src_only_world, check):
    path = unit_path(src_only_world)
    unit = read_json(path)
    unit["input"]["sources"][ACCOUNT]["urls"] = [ACCOUNT]
    write_json(path, unit)
    check(src_only_world, detail="unexpected source keys")


@pytest.mark.parametrize("kind", ["directory", "symlink", "parent-symlink"])
def test_rejects_non_regular_source_entry(src_only_world, check, kind):
    target = Path(ACCOUNT)
    if kind == "directory":
        target.unlink()
        target.mkdir()
    elif kind == "symlink":
        real = Path("src/Real.sol")
        real.write_bytes(target.read_bytes())
        target.unlink()
        target.symlink_to(real.resolve())
    else:
        src_dir = Path("src")
        real_dir = Path("real_src")
        src_dir.rename(real_dir)
        src_dir.symlink_to(real_dir.resolve(), target_is_directory=True)
    check(src_only_world, detail="invalid source entry")


def test_read_refuses_symlinks_with_no_follow(gate, tmp_path):
    real = tmp_path / "real.txt"
    real.write_bytes(b"ok")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(gate.CheckError, match="cannot read"):
        gate._read(link)
