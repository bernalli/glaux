"""Offline tests of the CREATE2 deployment manifest and of the testnet qualification.

The manifest tests build minimal Forge artifacts in a temporary directory. The qualification tests answer every
JSON-RPC request from an in-memory node, either through the injected transport or underneath `http_rpc_call`.
The manifest-backed DAG checks run against the same node, extended with a fake deployment of the six contracts,
and the candidate manifest of the repository is checked against its own calldata. A fixture refuses any real
network access.
"""

import http.client
import io
import json
import re
import types
import urllib.error
import urllib.request
import urllib.response
from collections.abc import Callable
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
from eth_utils import keccak, to_checksum_address

from scripts.testnet import manifest as mf
from scripts.testnet import qualify_network as qn
from scripts.tools import rpc_url

SALT = bytes(range(1, 33))
SALT_HEX = "0x" + SALT.hex()
#: Contract -> (AST id, {declaration AST id: (immutable name, value written in, slot indices)}). A value is the
#: address of a role, or `INIT_HASH`, the keccak256 of the clone creation code of `I`.
LAYOUT: dict[str, tuple[int, dict[int, tuple[str, str, tuple[int, ...]]]]] = {
    "GlauxChecks": (100, {101: ("P256_SOFT", "F", (0,)), 102: ("SLH_VERIFIER", "V", (1,))}),
    "GlauxCold": (200, {201: ("P256_SOFT", "F", (0, 3)), 202: ("CHECKS", "C", (1,)), 203: ("SELF", "R", (2,))}),
    "GlauxAccount": (
        300,
        {
            301: ("P256_SOFT", "F", (0,)),
            302: ("COLD", "R", (1,)),
            303: ("CHECKS", "C", (2,)),
            304: ("INIT_HASH", "INIT_HASH", (3,)),
        },
    ),
    "GlauxEntry": (400, {401: ("IMPL", "I", (0,)), 402: ("INIT_HASH", "INIT_HASH", (1,))}),
}
#: Clone creation code around the 20-byte implementation: constructor and runtime head, then runtime tail.
CLONE_HEAD = "3d603480600a3d3981f3" + "3615603257363d3d373d3d3d363d73"
CLONE_TAIL = "5af43d82803e903d91603057fd5bf3" + "5b00"
#: Published CREATE2 examples with a zero salt and the one-byte init code `0x00`: (deployer, address).
EIP_1014_VECTORS = [
    ("0x0000000000000000000000000000000000000000", "0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38"),
    ("0xdeadbeef00000000000000000000000000000000", "0xB928f69Bb1D91Cd65274e3c79d8986362984fDA3"),
]
INVALID_SALTS = [
    pytest.param("0x", "ManifestError: the salt must be 32 bytes", id="empty"),
    pytest.param("0x" + "11" * 31, "ManifestError: the salt must be 32 bytes", id="31-bytes"),
    pytest.param("0x" + "11" * 33, "ManifestError: the salt must be 32 bytes", id="33-bytes"),
    pytest.param("0x" + "zz" * 32, "ValueError", id="non-hex"),
    pytest.param("0x" + "1" * 63, "ValueError", id="odd-digits"),
]
#: Placeholder addresses of the pre-canonical test world, written out independently of the module.
PLACEHOLDER_ADDRESSES = ["0x" + "00" * 18 + low for low in ("a003", "a004", "a005", "a006")]
#: Label hashed into the `v1` salt of each role, in deployment order.
V1_LABELS = {"F": "F", "V": "V", "C": "C", "R": "R", "I": "I", "Entry": "E"}
#: Command lines without exactly one known salt source: (arguments, fragment of the usage error).
SALT_SOURCE_ERRORS = [
    pytest.param(["--salt", SALT_HEX, "--salt-scheme", "v1"], "not allowed with argument --salt", id="both"),
    pytest.param([], "one of the arguments --salt --salt-scheme is required", id="neither"),
    pytest.param(["--salt-scheme", "v2"], "argument --salt-scheme: invalid choice: 'v2'", id="unknown-scheme"),
]
#: The one method every urllib opener sends its requests through, saved before `_offline` replaces it.
REAL_OPEN = urllib.request.OpenerDirector.open


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refuse any real network access: a test that reaches an opener or `urlopen` without replacing it fails."""

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("a test attempted a live network request")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)


def _word(address: str) -> bytes:
    """Return a `0x` address as a 32-byte ABI word."""
    return bytes(12) + bytes.fromhex(address[2:])


def _declarations(contract: str) -> dict[int, tuple[str, str, tuple[int, ...]]]:
    """Return the immutable declarations of `contract`, none for a contract without address immutables."""
    return LAYOUT[contract][1] if contract in LAYOUT else {}


def _template(contract: str) -> tuple[bytes, tuple[int, ...]]:
    """Return the runtime template of `contract` and the starts of its zeroed immutable slots, in code order."""
    code = bytearray(b"\x60\x80\x60\x40" + contract.encode())
    starts = []
    for index in range(sum(len(indices) for _, _, indices in _declarations(contract).values())):
        starts.append(len(code))
        code += bytes(32) + bytes([0x5B, 0x60, index + 1])
    return bytes(code), tuple(starts)


def _ast(contract: str) -> dict[str, Any]:
    """Return the AST of `contract`: one contract definition that declares its immutables."""
    scope, declarations = LAYOUT[contract]
    variables = [
        {"nodeType": "VariableDeclaration", "id": ref, "name": name, "mutability": "immutable", "scope": scope}
        for ref, (name, _, _) in declarations.items()
    ]
    node = {"nodeType": "ContractDefinition", "id": scope, "name": contract, "linearizedBaseContracts": [scope]}
    return {"nodeType": "SourceUnit", "id": scope + 99, "nodes": [node | {"nodes": variables}]}


def _documents(embedded: dict[str, bytes] | None = None) -> dict[str, dict[str, Any]]:
    """Return the six artifact documents; each creation code ends with the `embedded` pins it must carry."""
    pins = embedded or {}
    documents: dict[str, dict[str, Any]] = {}
    for role, contract, _ in mf.DAG:
        creation = b"\x60\x80\x60\x40\x52" + contract.encode()
        creation += b"".join(pins[name] for name, _, users in mf.PINS if role in users and name in pins)
        runtime, starts = _template(contract)
        references = {
            str(ref): [{"start": starts[index], "length": 32} for index in indices]
            for ref, (_, _, indices) in _declarations(contract).items()
        }
        deployed = {"object": "0x" + runtime.hex(), "linkReferences": {}, "immutableReferences": references}
        bytecode = {"object": "0x" + creation.hex(), "linkReferences": {}}
        documents[contract] = {"abi": [], "bytecode": bytecode, "deployedBytecode": deployed}
        if contract in LAYOUT:
            documents[contract]["ast"] = _ast(contract)
    return documents


def _variables(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the immutable declarations of an artifact document, for edits in place."""
    return document["ast"]["nodes"][0]["nodes"]


def _write(out: Path, documents: dict[str, dict[str, Any]]) -> Path:
    """Write `documents` as a Forge output directory and return it."""
    for contract, document in documents.items():
        path = out / f"{contract}.sol" / f"{contract}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document), encoding="utf-8")
    return out


def _creation(out: Path, contract: str) -> bytes:
    """Return the creation code of `contract` as written in its artifact file."""
    document = json.loads((out / f"{contract}.sol" / f"{contract}.json").read_text(encoding="utf-8"))
    return bytes.fromhex(document["bytecode"]["object"][2:])


def _compute(out: Path, salt: bytes | dict[str, bytes] = SALT) -> dict[str, Any]:
    """Return the manifest of the build in `out` with `salt` on every step, or with one salt per role."""
    salts = salt if isinstance(salt, dict) else dict.fromkeys(mf.CONTRACT, salt)
    return mf.compute_dag_manifest(mf.load_forge_artifacts(out), salts)


def _embedded(out: Path, salt: bytes | dict[str, bytes] = SALT, omit: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Write a build whose creation codes embed every materialized pin of `salt` except `omit`; return its manifest.

    A pin depends on the addresses of earlier steps, so the values are embedded in rounds until they are stable.
    """
    embedded: dict[str, bytes] = {}
    for _ in range(4):
        result = _compute(_write(out, _documents(embedded)), salt)
        kept = {name: pin for name, pin in result["pins"].items() if name not in omit}
        if all(all(pin["embedded_in"].values()) for pin in kept.values()):
            return result
        embedded = {name: bytes.fromhex(pin["value"][2:]) for name, pin in kept.items()}
    raise AssertionError("the embedded pins did not converge")


def _deployable(out: Path, salt: bytes | dict[str, bytes] = SALT) -> dict[str, Any]:
    """Write a build whose creation codes embed the materialized pins of `salt` and return its manifest."""
    return _embedded(out, salt)


def _reference_address(salt: bytes, initcode: bytes) -> str:
    """Return the CREATE2 address through the deployment proxy, written out independently of the module."""
    digest = keccak(b"\xff" + bytes.fromhex(mf.NICK[2:]) + salt + keccak(initcode))
    return to_checksum_address("0x" + digest[-20:].hex())


def _materialized(contract: str, addresses: dict[str, str]) -> str:
    """Return the keccak256 of the runtime of `contract` with its immutables written in, as `0x` hex.

    The value `INIT_HASH` is the keccak256 of the clone creation code of `I`, written out independently of the
    module; any other value is the address of a role.
    """
    runtime, starts = _template(contract)
    code = bytearray(runtime)
    for _, role, indices in LAYOUT[contract][1].values():
        if role == "INIT_HASH":
            word = keccak(bytes.fromhex(CLONE_HEAD + addresses["I"][2:] + CLONE_TAIL))
        else:
            word = _word(addresses[role])
        for index in indices:
            start = starts[index]
            code[start : start + 32] = word
    return "0x" + keccak(bytes(code)).hex()


@pytest.mark.parametrize(("deployer", "expected"), EIP_1014_VECTORS)
def test_create2_address_matches_the_published_vectors(deployer: str, expected: str) -> None:
    address = mf.create2_address(deployer, bytes(32), b"\x00")

    assert address.lower() == expected.lower()
    assert address == to_checksum_address(address)


@pytest.mark.parametrize("salt", [b"", bytes(31), bytes(33)])
def test_create2_address_rejects_a_salt_that_is_not_32_bytes(salt: bytes) -> None:
    with pytest.raises(mf.ManifestError, match="the salt must be 32 bytes"):
        mf.create2_address(mf.NICK, salt, b"\x00")


def test_create2_address_rejects_a_malformed_deployer() -> None:
    with pytest.raises(mf.ManifestError, match="invalid address '0x1234'"):
        mf.create2_address("0x1234", SALT, b"\x00")


def test_load_forge_artifacts_binds_the_immutables_to_their_ast_names(tmp_path: Path) -> None:
    documents = _documents()
    artifacts = mf.load_forge_artifacts(_write(tmp_path / "out", documents))

    assert set(artifacts) == set(mf.CONTRACT.values())
    for contract, document in documents.items():
        assert artifacts[contract].creation == bytes.fromhex(document["bytecode"]["object"][2:])
        assert artifacts[contract].runtime == _template(contract)[0]
    checks, cold = _template("GlauxChecks")[1], _template("GlauxCold")[1]
    assert artifacts["GlauxChecks"].immutables == {"P256_SOFT": (checks[0],), "SLH_VERIFIER": (checks[1],)}
    expected = {"P256_SOFT": (cold[0], cold[3]), "CHECKS": (cold[1],), "SELF": (cold[2],)}
    assert artifacts["GlauxCold"].immutables == expected
    account, entry = _template("GlauxAccount")[1], _template("GlauxEntry")[1]
    assert artifacts["GlauxAccount"].immutables == {
        "P256_SOFT": (account[0],),
        "COLD": (account[1],),
        "CHECKS": (account[2],),
        "INIT_HASH": (account[3],),
    }
    assert artifacts["GlauxEntry"].immutables == {"IMPL": (entry[0],), "INIT_HASH": (entry[1],)}
    assert artifacts["P256Verifier"].immutables == {}
    assert artifacts["GlauxSlhVerifier"].immutables == {}


def test_manifest_derives_every_address_and_calldata_from_the_salt(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = _deployable(out)

    assert result["schema"] == "create2-dag-manifest/1"
    assert result["deployer"] == "0x4e59b44847b379578588920cA78FbF26c0B4956C"
    assert result["deployable"] is True
    assert [step["step"] for step in result["steps"]] == [1, 2, 3, 4, 5, 6]
    assert [step["role"] for step in result["steps"]] == ["F", "V", "C", "R", "I", "Entry"]
    addresses: dict[str, str] = {}
    for step, (role, contract, arguments) in zip(result["steps"], mf.DAG, strict=True):
        initcode = _creation(out, contract) + b"".join(_word(addresses[argument]) for argument in arguments)
        addresses[role] = _reference_address(SALT, initcode)
        calldata = "0x" + (SALT + initcode).hex()
        assert step["contract"] == contract
        assert step["salt"] == SALT_HEX
        assert step["constructor_args"] == [addresses[argument] for argument in arguments]
        assert step["initcode_keccak"] == "0x" + keccak(initcode).hex()
        assert step["address"] == addresses[role]
        assert (step["to"], step["calldata"]) == (mf.NICK, calldata)
        assert step["cast_send"] == f"cast send {mf.NICK} {calldata} --rpc-url <rpc-url> --account <keystore>"
    assert result["addresses"] == addresses
    assert len({address.lower() for address in addresses.values()}) == 6


def test_manifest_pins_are_the_hashes_of_the_materialized_runtimes(tmp_path: Path) -> None:
    result = _deployable(tmp_path / "out")
    pins, addresses = result["pins"], result["addresses"]

    assert list(pins) == ["P256_SOFT_HASH", "SLH_VERIFIER_HASH", "CHECKS_HASH", "COLD_HASH"]
    assert pins["P256_SOFT_HASH"]["value"] == "0x" + keccak(_template("P256Verifier")[0]).hex()
    assert pins["SLH_VERIFIER_HASH"]["value"] == "0x" + keccak(_template("GlauxSlhVerifier")[0]).hex()
    assert pins["CHECKS_HASH"]["value"] == _materialized("GlauxChecks", addresses)
    assert pins["COLD_HASH"]["value"] == _materialized("GlauxCold", addresses)
    assert pins["P256_SOFT_HASH"]["embedded_in"] == {"GlauxChecks": True, "GlauxCold": True, "GlauxAccount": True}
    assert pins["SLH_VERIFIER_HASH"]["embedded_in"] == {"GlauxChecks": True}
    assert pins["CHECKS_HASH"]["embedded_in"] == {"GlauxCold": True, "GlauxAccount": True}
    assert pins["COLD_HASH"]["embedded_in"] == {"GlauxAccount": True}


def test_the_manifest_is_deployable_only_once_the_checks_embed_the_slh_verifier_pin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    complete = _deployable(tmp_path / "complete")
    missing = _embedded(tmp_path / "missing", omit=frozenset({"SLH_VERIFIER_HASH"}))
    value = "0x" + keccak(_template("GlauxSlhVerifier")[0]).hex()

    assert complete["pins"]["SLH_VERIFIER_HASH"] == {"value": value, "embedded_in": {"GlauxChecks": True}}
    assert complete["deployable"] is True
    assert bytes.fromhex(value[2:]) in _creation(tmp_path / "complete", "GlauxChecks")
    assert missing["pins"]["SLH_VERIFIER_HASH"] == {"value": value, "embedded_in": {"GlauxChecks": False}}
    others = [pin for name, pin in missing["pins"].items() if name != "SLH_VERIFIER_HASH"]
    assert len(others) == 3
    assert all(all(pin["embedded_in"].values()) for pin in others)
    assert missing["deployable"] is False
    assert mf.main(["--salt", SALT_HEX, "--out", str(tmp_path / "missing")]) == 1
    assert json.loads(capsys.readouterr().out) == missing


def test_each_step_reports_the_runtime_code_hash_that_the_manifest_materializes(tmp_path: Path) -> None:
    result = _deployable(tmp_path / "out")
    pins, addresses, steps = result["pins"], result["addresses"], result["steps"]
    expected = {
        "F": "0x" + keccak(_template("P256Verifier")[0]).hex(),
        "V": "0x" + keccak(_template("GlauxSlhVerifier")[0]).hex(),
        "C": _materialized("GlauxChecks", addresses),
        "R": _materialized("GlauxCold", addresses),
        "I": _materialized("GlauxAccount", addresses),
        "Entry": _materialized("GlauxEntry", addresses),
    }

    assert {step["role"]: step["runtime_codehash"] for step in steps} == expected
    assert all(re.fullmatch("0x[0-9a-f]{64}", codehash) is not None for codehash in expected.values())
    assert len(set(expected.values())) == 6
    pinned = ["P256_SOFT_HASH", "SLH_VERIFIER_HASH", "CHECKS_HASH", "COLD_HASH"]
    assert [expected[role] for role in ("F", "V", "C", "R")] == [pins[name]["value"] for name in pinned]
    nodes = [
        {
            "role": "E" if step["role"] == "Entry" else step["role"],
            "contract": step["contract"],
            "address": step["address"],
            "salt": step["salt"],
            "args": step["constructor_args"],
            "initcode_keccak": step["initcode_keccak"],
            "runtime_codehash": step["runtime_codehash"],
        }
        for step in steps
    ]
    assert result["nick_dag"] == {"deployer": mf.NICK, "nodes": nodes}
    assert [node["role"] for node in nodes] == ["F", "V", "C", "R", "I", "E"]


def test_generated_manifest_roundtrips_through_qualify_network_extractor(tmp_path: Path) -> None:
    result = _deployable(tmp_path / "out")
    steps, addresses = result["steps"], result["addresses"]
    # The extractor returns the nodes and the address of `I`; it reads `nick_dag.nodes` first.
    nodes, account = qn.extract_manifest_nodes(result)

    assert [step["role"] for step in steps] == ["F", "V", "C", "R", "I", "Entry"]
    assert len(nodes) == 6
    assert [node["role"] for node in nodes] == ["F", "V", "C", "R", "I", "E"]
    for node, step in zip(nodes, steps, strict=True):
        assert node["contract"] == step["contract"]
        assert node["address"] == step["address"] == addresses[step["role"]]
        assert node["runtime_codehash"] is not None
        assert node["runtime_codehash"] == step["runtime_codehash"]
        assert re.fullmatch("0x[0-9a-f]{64}", node["runtime_codehash"]) is not None
    assert account == addresses["I"]
    # The manifest as a verifier reads it from a file yields the same nodes.
    assert qn.extract_manifest_nodes(json.loads(json.dumps(result, sort_keys=True))) == (nodes, account)
    # Without `nick_dag` the extractor falls back to `steps`: the same six nodes, the entry contract as `Entry`.
    without_nick_dag = {key: value for key, value in result.items() if key != "nick_dag"}
    assert "nick_dag" in result
    assert "nick_dag" not in without_nick_dag
    steps_nodes, steps_account = qn.extract_manifest_nodes(without_nick_dag)
    assert len(steps_nodes) == 6
    assert steps_nodes == [node | {"role": step["role"]} for node, step in zip(nodes, steps, strict=True)]
    assert steps_account == account


def test_clone_init_hash_matches_known_candidate_implementation() -> None:
    digest = mf.clone_init_hash("0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7")

    assert digest.hex() == "8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9"
    assert (mf.CLONE_INIT_PREFIX.hex(), mf.CLONE_INIT_SUFFIX.hex()) == (CLONE_HEAD, CLONE_TAIL)
    assert (len(mf.CLONE_INIT_PREFIX), len(mf.CLONE_INIT_SUFFIX)) == (25, 17)
    assert (mf.CLONE_INIT_PREFIX, mf.CLONE_INIT_SUFFIX) == (qn.CLONE_INIT_PREFIX, qn.CLONE_INIT_SUFFIX)
    with pytest.raises(mf.ManifestError, match="invalid address '0x1234'"):
        mf.clone_init_hash("0x1234")


@pytest.mark.parametrize("contract", ["P256Verifier", "GlauxSlhVerifier"])
def test_a_fixed_verifier_with_immutables_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], contract: str
) -> None:
    documents = _documents()
    documents[contract]["deployedBytecode"]["immutableReferences"] = {"7": [{"start": 0, "length": 32}]}
    out = _write(tmp_path / "out", documents)

    assert mf.load_forge_artifacts(out)[contract].immutables == {"7": (0,)}
    with pytest.raises(mf.ManifestError) as caught:
        _compute(out)
    assert str(caught.value) == f"{contract}: unexpected immutables"
    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 2
    assert capsys.readouterr().err == f"manifest: ManifestError: {contract}: unexpected immutables\n"


def test_the_placeholders_are_the_four_addresses_of_the_test_world(tmp_path: Path) -> None:
    addresses = _compute(_write(tmp_path / "out", _documents()))["addresses"]

    assert mf.PLACEHOLDERS == frozenset(PLACEHOLDER_ADDRESSES)
    assert len(mf.PLACEHOLDERS) == 4
    mf.check_no_placeholder(addresses)


@pytest.mark.parametrize("placeholder", PLACEHOLDER_ADDRESSES)
@pytest.mark.parametrize("role", ["F", "V", "C", "R"])
def test_a_role_at_a_placeholder_address_of_the_test_world_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, role: str, placeholder: str
) -> None:
    artifacts = mf.load_forge_artifacts(_write(tmp_path / "out", _documents()))
    salts = dict.fromkeys(mf.CONTRACT, SALT)
    expected = f"{role} collides with the placeholder address {placeholder}"
    derive, roles = mf.create2_address, iter(mf.CONTRACT)

    def collide(deployer: str, salt: bytes, initcode: bytes) -> str:
        """Derive each address in deployment order, with the placeholder in place of the address of `role`."""
        return to_checksum_address(placeholder) if next(roles) == role else derive(deployer, salt, initcode)

    with pytest.raises(mf.ManifestError) as direct:
        mf.check_no_placeholder(mf.compute_dag_manifest(artifacts, salts)["addresses"] | {role: placeholder})
    assert str(direct.value) == expected
    monkeypatch.setattr(mf, "create2_address", collide)
    with pytest.raises(mf.ManifestError) as caught:
        mf.compute_dag_manifest(artifacts, salts)
    assert str(caught.value) == expected


def test_both_materialization_methods_agree_with_a_direct_hash(tmp_path: Path) -> None:
    cold = mf.load_forge_artifacts(_write(tmp_path / "out", _documents()))["GlauxCold"]
    addresses = {"F": "0x" + "11" * 20, "C": "0x" + "22" * 20, "R": "0x" + "33" * 20}
    words = {name: _word(addresses[role]) for name, role, _ in LAYOUT["GlauxCold"][1].values()}
    expected = bytes.fromhex(_materialized("GlauxCold", addresses)[2:])

    assert mf.hash_by_patching(cold, words) == expected
    assert mf.hash_by_slices(cold, words) == expected
    assert mf.materialized_hash(cold, words) == expected


def test_manifest_is_deterministic_and_bound_to_the_salt(tmp_path: Path) -> None:
    out = _write(tmp_path / "out", _documents())
    first, again, other = _compute(out), _compute(out), _compute(out, bytes(32))

    assert first == again
    assert json.loads(json.dumps(first, sort_keys=True)) == first
    assert set(first["addresses"].values()).isdisjoint(other["addresses"].values())
    assert first["pins"]["P256_SOFT_HASH"]["value"] == other["pins"]["P256_SOFT_HASH"]["value"]
    assert first["pins"]["CHECKS_HASH"]["value"] != other["pins"]["CHECKS_HASH"]["value"]


def test_manifest_cli_prints_a_deployable_manifest_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    expected = _deployable(out)

    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.out == json.dumps(expected, indent=2, sort_keys=True) + "\n"
    assert captured.err == ""


def test_manifest_cli_writes_the_manifest_to_json_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, target = tmp_path / "out", tmp_path / "manifest.json"
    expected = _deployable(out)

    assert mf.main(["--salt", SALT.hex(), "--out", str(out), "--json-out", str(target)]) == 0
    assert json.loads(target.read_text(encoding="utf-8")) == expected
    assert capsys.readouterr().out == ""


def test_manifest_cli_exits_one_while_a_pin_is_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = _write(tmp_path / "out", _documents())

    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["deployable"] is False
    assert not any(flag for pin in report["pins"].values() for flag in pin["embedded_in"].values())


def test_the_v1_salt_scheme_hashes_the_label_of_each_role() -> None:
    salts = mf.v1_salts()

    assert list(salts) == [role for role, _, _ in mf.DAG]
    assert salts == {role: keccak(b"glaux/deploy/v1/" + label.encode()) for role, label in V1_LABELS.items()}
    assert salts["Entry"] == keccak(b"glaux/deploy/v1/E")
    assert salts["Entry"] != keccak(b"glaux/deploy/v1/Entry")
    assert len(set(salts.values())) == 6
    assert all(len(salt) == 32 for salt in salts.values())


def test_manifest_cli_derives_one_salt_per_role_under_the_v1_scheme(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    salts = {role: keccak(b"glaux/deploy/v1/" + label.encode()) for role, label in V1_LABELS.items()}
    expected = _deployable(out, salts)

    assert mf.main(["--salt-scheme", "v1", "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert captured.out == json.dumps(expected, indent=2, sort_keys=True) + "\n"
    assert captured.err == ""
    assert [step["salt"] for step in expected["steps"]] == ["0x" + salts[role].hex() for role in mf.CONTRACT]
    assert expected["addresses"] != _compute(out)["addresses"]


@pytest.mark.parametrize(("arguments", "diagnostic"), SALT_SOURCE_ERRORS)
def test_manifest_cli_requires_exactly_one_known_salt_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], arguments: list[str], diagnostic: str
) -> None:
    out = _write(tmp_path / "out", _documents())

    with pytest.raises(SystemExit) as caught:
        mf.main([*arguments, "--out", str(out)])
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert diagnostic in captured.err


@pytest.mark.parametrize(("salt", "diagnostic"), INVALID_SALTS)
def test_manifest_cli_rejects_an_invalid_salt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], salt: str, diagnostic: str
) -> None:
    out = _write(tmp_path / "out", _documents())

    assert mf.main(["--salt", salt, "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("manifest: " + diagnostic)


def test_compute_dag_manifest_rejects_a_short_salt_on_one_step(tmp_path: Path) -> None:
    artifacts = mf.load_forge_artifacts(_write(tmp_path / "out", _documents()))

    with pytest.raises(mf.ManifestError, match="the salt must be 32 bytes"):
        mf.compute_dag_manifest(artifacts, dict.fromkeys(mf.CONTRACT, SALT) | {"R": SALT[:31]})


def test_a_missing_artifact_file_is_reported_by_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = _write(tmp_path / "out", _documents())
    (out / "GlauxCold.sol" / "GlauxCold.json").unlink()

    with pytest.raises(FileNotFoundError, match="GlauxCold.json"):
        mf.load_forge_artifacts(out)
    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("manifest: FileNotFoundError")
    assert "GlauxCold.json" in captured.err


def test_a_missing_output_directory_is_reported_by_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert mf.main(["--salt", SALT_HEX, "--out", str(tmp_path / "absent")]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("manifest: FileNotFoundError")
    assert "P256Verifier.json" in captured.err


def test_compute_dag_manifest_names_a_missing_artifact_or_salt(tmp_path: Path) -> None:
    artifacts = mf.load_forge_artifacts(_write(tmp_path / "out", _documents()))
    salts = dict.fromkeys(mf.CONTRACT, SALT)

    with pytest.raises(mf.ManifestError, match="missing artifacts or salts: .*'V'"):
        mf.compute_dag_manifest(artifacts, {role: salt for role, salt in salts.items() if role != "V"})
    del artifacts["GlauxEntry"]
    with pytest.raises(mf.ManifestError, match="missing artifacts or salts: .*'GlauxEntry'"):
        mf.compute_dag_manifest(artifacts, salts)


def test_an_artifact_built_without_the_ast_is_refused_with_the_remedy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    documents = _documents()
    del documents["GlauxChecks"]["ast"]
    out = _write(tmp_path / "out", documents)

    with pytest.raises(mf.ManifestError, match="GlauxChecks: immutable 101 has no name"):
        mf.load_forge_artifacts(out)
    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("manifest: ManifestError: GlauxChecks: immutable 101 has no name")
    assert "run a clean `forge build --ast`" in captured.err


def test_an_immutable_without_an_ast_declaration_is_refused(tmp_path: Path) -> None:
    documents = _documents()
    assert _variables(documents["GlauxCold"]).pop()["name"] == "SELF"

    with pytest.raises(mf.ManifestError, match="GlauxCold: immutable 203 has no name"):
        mf.load_forge_artifacts(_write(tmp_path / "out", documents))


def test_an_immutable_declared_outside_the_linearized_bases_is_refused(tmp_path: Path) -> None:
    documents = _documents()
    documents["GlauxChecks"]["ast"]["nodes"][0]["linearizedBaseContracts"] = [999]

    with pytest.raises(mf.ManifestError, match="GlauxChecks: immutable 101 has no name"):
        mf.load_forge_artifacts(_write(tmp_path / "out", documents))


def test_ast_names_that_differ_from_the_expected_immutables_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    documents = _documents()
    _variables(documents["GlauxChecks"])[1]["name"] = "SLH_VERIFIER_V2"
    out = _write(tmp_path / "out", documents)
    expected = "immutable mismatch: runtime ['P256_SOFT', 'SLH_VERIFIER_V2'], bound ['P256_SOFT', 'SLH_VERIFIER']"

    assert set(mf.load_forge_artifacts(out)["GlauxChecks"].immutables) == {"P256_SOFT", "SLH_VERIFIER_V2"}
    with pytest.raises(mf.ManifestError) as caught:
        _compute(out)
    assert str(caught.value) == expected
    assert mf.main(["--salt", SALT_HEX, "--out", str(out)]) == 2
    assert capsys.readouterr().err == f"manifest: ManifestError: {expected}\n"


def test_ast_ids_of_mixed_compilations_are_refused(tmp_path: Path) -> None:
    documents = _documents()
    _variables(documents["GlauxCold"])[0]["id"] = 101

    with pytest.raises(mf.ManifestError, match="GlauxCold.json: AST node ids of mixed compilations"):
        mf.load_forge_artifacts(_write(tmp_path / "out", documents))


def test_a_runtime_template_with_a_non_zero_immutable_slot_is_refused(tmp_path: Path) -> None:
    documents = _documents()
    runtime, starts = _template("GlauxChecks")
    dirty = bytearray(runtime)
    dirty[starts[1] + 31] = 1
    documents["GlauxChecks"]["deployedBytecode"]["object"] = "0x" + dirty.hex()

    with pytest.raises(mf.ManifestError, match=f"immutable slot at {starts[1]} is not zero in the runtime template"):
        _compute(_write(tmp_path / "out", documents))


def test_unresolved_library_links_are_refused(tmp_path: Path) -> None:
    documents = _documents()
    documents["GlauxAccount"]["bytecode"]["linkReferences"] = {"src/Lib.sol": {"Lib": [{"start": 1, "length": 20}]}}

    with pytest.raises(mf.ManifestError, match="GlauxAccount: unresolved library links"):
        mf.load_forge_artifacts(_write(tmp_path / "out", documents))


def test_a_pin_with_a_leading_zero_byte_is_found_as_a_push31() -> None:
    digest = b"\x00" + bytes(range(1, 32))
    creation = b"\x60\x80\x7e" + digest[1:] + b"\x14"

    assert digest not in creation
    assert mf._pin_embedded(creation, digest) is True
    assert mf._pin_embedded(b"\x60\x80" + digest[1:] + b"\x14", digest) is False
    assert mf._pin_embedded(creation, bytes(range(1, 33))) is False


def test_an_ast_id_collision_outside_src_is_ignored_and_one_inside_src_is_refused(tmp_path: Path) -> None:
    documents = _documents()
    clash = {"nodeType": "VariableDeclaration", "id": 101, "name": "OWNER", "mutability": "immutable", "scope": 7}
    documents["Mock"] = {"ast": {"nodeType": "SourceUnit", "absolutePath": "test/Mock.sol", "nodes": [clash]}}
    out = tmp_path / "out"

    artifacts = mf.load_forge_artifacts(_write(out, documents))
    assert set(artifacts["GlauxChecks"].immutables) == {"P256_SOFT", "SLH_VERIFIER"}
    documents["Mock"]["ast"]["absolutePath"] = "src/Mock.sol"
    with pytest.raises(mf.ManifestError, match="Mock.json: AST node ids of mixed compilations"):
        mf.load_forge_artifacts(_write(out, documents))


ARBITRUM = qn.NETWORKS["arbitrum-sepolia"]
BASE = qn.NETWORKS["base-sepolia"]
ETHEREUM = qn.NETWORKS["ethereum-sepolia"]
ALL_NETWORKS = "arbitrum-sepolia,base-sepolia,ethereum-sepolia"
OVERRIDE_URL = "https://user:secret@rpc.invalid/v1"
HEAD = 7_654_321
ONE_WORD = "0x" + "00" * 31 + "01"
ZERO_WORD = "0x" + "00" * 32
ORACLE_WORDS = {"arb_gas_info": 6, "op_gas_price_oracle": 1}
LOG = {"topics": [qn.DISCOVER_TOPIC0, "0x" + "11" * 32], "data": "0x"}


def _probe_reply(call_window: int, balance_window: int) -> str:
    """Return the 64-byte reply of the `CALL_OVERHEAD` probe that measured these two gas windows."""
    return "0x" + call_window.to_bytes(32, "big").hex() + balance_window.to_bytes(32, "big").hex()


#: Windows of the probe at the L1 (Prague) pricing, written out independently of the module.
#: The CALL window holds five PUSH1, one DUP6 and one PUSH20 (21), the CALL with value to a cold empty account
#: charged 2600 + 9000 + 25000 less the 2300 stipend the empty callee hands back (34300), and the closing GAS (2).
#: The BALANCE window holds one PUSH20 (3), a cold BALANCE (2600) and the closing GAS (2).
REFERENCE_WINDOWS = (21 + 34_300 + 2, 3 + 2_600 + 2)
REFERENCE_CALL_PROBE_REPLY = _probe_reply(*REFERENCE_WINDOWS)
#: Reply of the probe whose target is not empty: the single word 1.
NOT_EMPTY_REPLY = "0x" + (1).to_bytes(32, "big").hex()
#: Fixed probe targets for the tests that choose the targets drawn.
PROBE_TARGETS = [keccak(f"testnet-qualification/tests/probe-target/{index}".encode())[-20:] for index in range(4)]
PROBE_TARGET = PROBE_TARGETS[0]


def _call_probe_code(target: bytes) -> bytes:
    """Return the probe's creation code for `target`, assembled from its disassembly independently of the module."""
    cold = bytes.fromhex(qn.CALL_PROBE_COLD_ACCOUNT[2:])
    return b"".join(
        (
            bytes([0x47, 0x60, 0x01, 0x01]),  # 0x00 SELFBALANCE, PUSH1 1, ADD
            bytes([0x5A]),  # 0x04 GAS
            bytes([0x60, 0x00]) * 4,  # 0x05 PUSH1 0, four times
            bytes([0x85]),  # 0x0d DUP6
            bytes([0x73]) + target,  # 0x0e PUSH20 target
            bytes([0x60, 0x00, 0xF1, 0x5A]),  # 0x23 PUSH1 0, CALL, GAS
            bytes([0x90, 0x50, 0x90, 0x03, 0x60, 0x00, 0x52]),  # 0x27 SWAP1, POP, SWAP1, SUB, PUSH1 0, MSTORE
            bytes([0x5A, 0x73]) + cold,  # 0x2e GAS, PUSH20 cold account
            bytes([0x31, 0x5A]),  # 0x44 BALANCE, GAS
            bytes([0x90, 0x50, 0x90, 0x03, 0x60, 0x20, 0x52]),  # 0x46 SWAP1, POP, SWAP1, SUB, PUSH1 0x20, MSTORE
            bytes([0x50, 0x73]) + target,  # 0x4d POP, PUSH20 target
            bytes([0x3F, 0x15, 0x60, 0x72, 0x57]),  # 0x63 EXTCODEHASH, ISZERO, PUSH1 0x72, JUMPI
            bytes([0x60, 0x01, 0x60, 0x00, 0x52]),  # 0x68 PUSH1 1, PUSH1 0, MSTORE
            bytes([0x60, 0x20, 0x60, 0x00, 0xF3]),  # 0x6d PUSH1 0x20, PUSH1 0, RETURN
            bytes([0x5B, 0x60, 0x40, 0x60, 0x00, 0xF3]),  # 0x72 JUMPDEST, PUSH1 0x40, PUSH1 0, RETURN
        )
    )


def _probe_target(data: str) -> bytes | None:
    """Return the target of a creation call whose data is the probe's code, None for any other data."""
    code = bytes.fromhex(data[2:])
    target = code[0x0F:0x23]
    return target if len(code) == 120 and code == _call_probe_code(target) else None


CHECKS = [
    "chain_id",
    "block_number",
    "nick_factory",
    "entrypoint_v07",
    "p256_precompile",
    "safe_singleton",
    "safe_proxy_factory",
    "fee_oracle",
    "logs_window",
    "call_overhead",
]
CHAIN_CODE =Path(__file__).resolve().parents[3] / "test" / "base" / "ChainCode.sol"


def _entrypoint_runtime() -> bytes:
    """Return the EntryPoint v0.7 runtime code of the Solidity fixtures, checked against the pinned size and hash."""
    text = CHAIN_CODE.read_text(encoding="utf-8")
    found = re.search(r'ENTRYPOINT_V07_RUNTIME\s*=\s*hex"([0-9a-fA-F]+)"', text)
    if found is None:
        raise AssertionError(f"ENTRYPOINT_V07_RUNTIME not found in {CHAIN_CODE}")
    code = bytes.fromhex(found.group(1))
    assert len(code) == qn.ENTRYPOINT_V07_RUNTIME_BYTES
    assert "0x" + keccak(code).hex() == qn.ENTRYPOINT_V07_RUNTIME_KECCAK
    return code


#: Code of a healthy network; the two pinned contracts carry exactly the expected runtime code.
CODE = {
    qn.NICK: bytes.fromhex(qn.NICK_RUNTIME_HEX),
    qn.ENTRYPOINT_V07: _entrypoint_runtime(),
    qn.SAFE_V141_SINGLETON: b"\x60\x80\x60\x40\x52" * 5,
    qn.SAFE_PROXY_FACTORY: b"\x60\x80\x60\x40" * 3,
}
PINNED = [("nick_factory", qn.NICK), ("entrypoint_v07", qn.ENTRYPOINT_V07)]
#: Code of the pinned length that is not the pinned contract: (check, address, impostor code, pinned keccak256).
IMPOSTORS = [
    pytest.param("nick_factory", qn.NICK, bytes([0x7F]) * 69, qn.NICK_RUNTIME_KECCAK, id="nick_factory"),
    pytest.param(
        "entrypoint_v07",
        qn.ENTRYPOINT_V07,
        bytes([0x60]) * 16035,
        qn.ENTRYPOINT_V07_RUNTIME_KECCAK,
        id="entrypoint_v07",
    ),
]
#: Echoes of a credential-bearing URL in a message: (URL, message, scrubbed message, fragments that must be gone).
SCRUBBED = [
    pytest.param(
        "https://alice@rpc.invalid/v1",
        "401 for alice at rpc.invalid",
        "401 for <redacted> at <redacted>",
        ("alice", "rpc.invalid"),
        id="username",
    ),
    pytest.param(
        "https://alice:hunter2pw@rpc.invalid/v1",
        "401 for alice / hunter2pw at alice:hunter2pw@rpc.invalid",
        "401 for <redacted> / <redacted> at <redacted>",
        ("alice", "hunter2pw", "rpc.invalid"),
        id="username-and-password",
    ),
    pytest.param(
        "https://user%40name:pass%23word@rpc.invalid/v1",
        "denied user@name with pass#word (sent as user%40name / pass%23word)",
        "denied <redacted> with <redacted> (sent as <redacted> / <redacted>)",
        ("user@name", "pass#word", "user%40name", "pass%23word"),
        id="percent-encoded-credentials",
    ),
    pytest.param(
        "https://rpc.invalid/v2/k3y9f8e7",
        "key k3y9f8e7 on /v2/k3y9f8e7 is unknown",
        "key <redacted> on /v2/<redacted> is unknown",
        ("k3y9f8e7",),
        id="8-character-path-key",
    ),
]
#: Credentials that are substrings of the placeholder, and echoes in another case: (URL, message, scrubbed message).
SHORT_CREDENTIALS = [
    pytest.param(
        "https://red:act@rpc.invalid/v1",
        "denied red / act at rpc.invalid",
        "denied <redacted> / <redacted> at <redacted>",
        id="substrings-of-the-placeholder",
    ),
    pytest.param(
        "https://act:red@rpc.invalid/v1",
        "key <redacted> was denied for red",
        "key <redacted> was denied for <redacted>",
        id="placeholder-already-in-the-message",
    ),
    pytest.param(
        "https://d:ed@rpc.invalid/v1",
        "401 for d with ed; <redacted>",
        "401 for <redacted> with <redacted>; <redacted>",
        id="one-and-two-characters",
    ),
    pytest.param(
        "https://red:act@rpc.invalid/v1",
        "denied RED / Act at RPC.Invalid",
        "denied <redacted> / <redacted> at <redacted>",
        id="echo-in-another-case",
    ),
]
#: Redirect statuses, each answered with and without a `Location` header.
REDIRECT_STATUSES = [301, 302, 303, 307, 308]
REDIRECT_TARGET = "http://169.254.169.254/latest/meta-data"
REDIRECT_LOCATIONS = [pytest.param(REDIRECT_TARGET, id="with-location"), pytest.param(None, id="without-location")]
REDIRECTED_URLS = [
    pytest.param("https://user:secret@rpc.invalid/v1", id="https"),
    pytest.param("http://user:secret@rpc.invalid/v1", id="http"),
]
SAFE = [("safe_singleton", qn.SAFE_V141_SINGLETON), ("safe_proxy_factory", qn.SAFE_PROXY_FACTORY)]
L2_ORACLES = [pytest.param(ARBITRUM, 6, id="arbitrum-sepolia"), pytest.param(BASE, 1, id="base-sepolia")]
#: Replies of `0x100` that must not pass: (reply to the valid vector, reply to the flipped one, accepts, rejects).
P256_FAILURES = [
    pytest.param("0x", "0x", False, True, id="absent"),
    pytest.param(ZERO_WORD, ZERO_WORD, False, True, id="always-zero"),
    pytest.param(ONE_WORD, ONE_WORD, True, False, id="spoofed-always-one"),
    pytest.param(ONE_WORD, "0x" + "00" * 31 + "02", True, False, id="non-zero-on-invalid"),
    pytest.param("0x01", "0x", False, True, id="unpadded-one"),
    pytest.param(ONE_WORD + "00" * 32, "0x", False, True, id="two-words"),
]
#: Providers that refuse the recent log window: (largest accepted window in blocks, error message).
LOG_REFUSALS = [
    pytest.param(0, "Please specify an address in your request", id="address-required"),
    pytest.param(500, "eth_getLogs is limited to a 500 block range", id="range-cap"),
]


class Refused(Exception):
    """The node answers the request with a JSON-RPC error object that carries this message."""


def _answer(logs: Any) -> Callable[[int], Any]:
    """Return a log handler that answers every window with `logs`."""

    def handler(blocks: int) -> Any:
        return logs

    return handler


def _capped(limit: int, message: str) -> Callable[[int], Any]:
    """Return a log handler that refuses a window above `limit` blocks and finds no log otherwise."""

    def handler(blocks: int) -> Any:
        if blocks > limit:
            raise Refused(message)
        return []

    return handler


def _windows(recent: int, deep: int) -> Callable[[int], Any]:
    """Return a log handler that finds `recent` logs in a window of up to 1000 blocks and `deep` in a longer one."""

    def handler(blocks: int) -> Any:
        return [LOG] * (recent if blocks <= 1_000 else deep)

    return handler


class FakeNode:
    """In-memory JSON-RPC endpoint of one healthy network; a test overrides the replies it wants to break.

    A reply set to a `Refused` instance is raised instead of returned. `calls` holds the replies of further
    contracts to an `eth_call`, by `(address, calldata)`. The probe answers `call_probe` for an empty target and
    `NOT_EMPTY_REPLY` for a target in `funded`; `probe_targets` lists the targets probed, in order.
    """

    def __init__(self, network: qn.Network = ARBITRUM) -> None:
        self.calls: dict[tuple[str, str], Any] = {}
        self.oracle = network.fee_oracle
        words = ORACLE_WORDS[self.oracle[0]] if self.oracle else 0
        self.chain_id: Any = hex(network.chain_id)
        self.head: Any = hex(HEAD)
        self.code: dict[str, Any] = {address: "0x" + code.hex() for address, code in CODE.items()}
        self.p256: dict[str, Any] = {qn.PROBE_VALID: ONE_WORD, qn.PROBE_INVALID: "0x"}
        self.oracle_reply: Any = "0x" + b"".join(value.to_bytes(32, "big") for value in range(1, words + 1)).hex()
        self.call_probe: Any = REFERENCE_CALL_PROBE_REPLY
        self.funded: set[bytes] = set()
        self.probe_targets: list[bytes] = []
        self.logs: Callable[[int], Any] = _answer([])
        self.requests: list[tuple[str, list[Any]]] = []

    def handle(self, method: str, params: list[Any]) -> Any:
        """Record one request and answer it."""
        self.requests.append((method, params))
        if method == "eth_chainId":
            reply = self.chain_id
        elif method == "eth_blockNumber":
            reply = self.head
        elif method == "eth_getCode":
            reply = self.code.get(params[0], "0x")
        elif method == "eth_call":
            reply = self._call(params[0].get("to"), params[0]["data"])
        elif method == "eth_getLogs":
            reply = self.logs(int(params[0]["toBlock"], 16) - int(params[0]["fromBlock"], 16) + 1)
        else:
            raise Refused(f"the method {method} does not exist")
        if isinstance(reply, Refused):
            raise reply
        return reply

    def _call(self, to: str | None, data: str) -> Any:
        """Answer an `eth_call`: listed in `calls`, to the precompile, to the fee oracle or the probe's creation call.

        The creation call of the `CALL_OVERHEAD` probe has no `to`; any other call finds no code.
        """
        if to is None:
            target = _probe_target(data)
            if target is None:
                return "0x"
            self.probe_targets.append(target)
            return NOT_EMPTY_REPLY if target in self.funded else self.call_probe
        if (to, data) in self.calls:
            return self.calls[(to, data)]
        if to == qn.P256_PRECOMPILE:
            return self.p256.get(data, "0x")
        if self.oracle is not None and to == self.oracle[1] and data.startswith(self.oracle[2]):
            return self.oracle_reply
        return "0x"

    def sent(self, method: str) -> list[Any]:
        """Return the first parameter of every recorded `method` request, in order."""
        return [params[0] for name, params in self.requests if name == method]


def _healthy() -> dict[str, FakeNode]:
    """Return one healthy node per known network, keyed by the default RPC URL."""
    return {network.rpc: FakeNode(network) for network in qn.NETWORKS.values()}


def _transport(nodes: dict[str, FakeNode]) -> qn.RpcCall:
    """Return an injectable transport that routes each URL to its node and raises `RpcError` on a refusal."""

    def rpc_call(url: str, method: str, params: list[Any]) -> Any:
        try:
            return nodes[url].handle(method, params)
        except Refused as exc:
            raise qn.RpcError(f"{method}: {exc}") from exc

    return rpc_call


def _serve(monkeypatch: pytest.MonkeyPatch, urlopen: Callable[..., Any]) -> None:
    """Make `http_rpc_call` send its requests to `urlopen(request, timeout=...)` instead of the wire.

    The opener object is replaced, not the `open` attribute of the shared instance: undoing a patch of the instance
    would leave the refusal of `_offline` bound on it for the tests that follow. `open` is a plain attribute of the
    stand-in, so it is called as a function, without `self`.
    """
    monkeypatch.setattr(qn, "_NO_REDIRECT_OPENER", types.SimpleNamespace(open=urlopen))


def _urlopen(nodes: dict[str, FakeNode]) -> Callable[..., io.BytesIO]:
    """Return a stand-in for the opener's `open` that serves each URL from its node as JSON-RPC over HTTP."""

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        message = json.loads(request.data)
        assert message["jsonrpc"] == "2.0"
        try:
            answer = {"result": nodes[request.full_url].handle(message["method"], message["params"])}
        except Refused as exc:
            answer = {"error": {"code": -32000, "message": str(exc)}}
        return io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": message["id"]} | answer).encode())

    return urlopen


def _qualify(node: FakeNode, network: qn.Network = ARBITRUM) -> dict[str, Any]:
    """Qualify `network` against `node` through the injected transport."""
    return qn.qualify_network(network, _transport({network.rpc: node}))


def _failed(entry: dict[str, Any]) -> list[str]:
    """Return the names of the failed checks of a report entry, in report order."""
    return [check["name"] for check in entry["checks"] if not check["ok"]]


def _detail(entry: dict[str, Any], name: str) -> dict[str, Any]:
    """Return the detail of the check `name` of a report entry."""
    return next(check["detail"] for check in entry["checks"] if check["name"] == name)


@pytest.mark.parametrize("network", list(qn.NETWORKS.values()), ids=list(qn.NETWORKS))
def test_a_healthy_network_passes_all_ten_checks(network: qn.Network) -> None:
    entry = _qualify(FakeNode(network), network)

    assert len(CHECKS) == 10
    assert [check["name"] for check in entry["checks"]] == CHECKS
    assert all(check["ok"] is True for check in entry["checks"])
    assert entry["qualified"] is True
    assert entry["chain_id"] == network.chain_id
    assert entry["rpc"] == "default"


def test_the_report_details_what_each_check_observed() -> None:
    entry = _qualify(FakeNode())

    assert _detail(entry, "chain_id") == {"expected": 421614, "found": 421614}
    assert _detail(entry, "block_number") == {"head": HEAD}
    nick = _detail(entry, "nick_factory")
    assert (nick["address"], nick["code_bytes"], nick["expected_bytes"]) == (qn.NICK, 69, 69)
    assert nick["code_keccak"] == "0x" + keccak(CODE[qn.NICK]).hex()
    assert nick["code_keccak"] == nick["expected_keccak"] == qn.NICK_RUNTIME_KECCAK
    entrypoint = _detail(entry, "entrypoint_v07")
    assert (entrypoint["address"], entrypoint["code_bytes"]) == ("0x0000000071727De22E5E9d8BAf0edAc6f37da032", 16035)
    assert entrypoint["code_keccak"] == entrypoint["expected_keccak"] == qn.ENTRYPOINT_V07_RUNTIME_KECCAK
    assert "expected_keccak" not in _detail(entry, "safe_singleton")
    assert "expected_bytes" not in _detail(entry, "safe_singleton")
    assert _detail(entry, "p256_precompile") == {
        "address": "0x0000000000000000000000000000000000000100",
        "accepts_valid": True,
        "rejects_invalid": True,
        "valid_reply": ONE_WORD,
        "invalid_reply": "0x",
    }


def test_the_probe_vectors_differ_only_in_the_lowest_digest_bit() -> None:
    assert int(qn.PV_H_NEG, 16) == int(qn.PV_H, 16) ^ 1
    assert (qn.PROBE_VALID[2:66], qn.PROBE_INVALID[2:66]) == (qn.PV_H, qn.PV_H_NEG)
    assert qn.PROBE_VALID[66:] == qn.PROBE_INVALID[66:]
    assert len(bytes.fromhex(qn.PROBE_VALID[2:])) == 160


def test_the_precompile_is_probed_with_both_vectors() -> None:
    node = FakeNode()
    _qualify(node)

    probes = [call["data"] for call in node.sent("eth_call") if call.get("to") == qn.P256_PRECOMPILE]
    assert probes == [qn.PROBE_VALID, qn.PROBE_INVALID]


@pytest.mark.parametrize(("valid", "invalid", "accepts", "rejects"), P256_FAILURES)
def test_p256_precompile_must_accept_and_reject(valid: str, invalid: str, accepts: bool, rejects: bool) -> None:
    node = FakeNode()
    node.p256 = {qn.PROBE_VALID: valid, qn.PROBE_INVALID: invalid}
    entry = _qualify(node)

    assert _failed(entry) == ["p256_precompile"]
    assert entry["qualified"] is False
    detail = _detail(entry, "p256_precompile")
    assert (detail["accepts_valid"], detail["rejects_invalid"]) == (accepts, rejects)
    assert (detail["valid_reply"], detail["invalid_reply"]) == (valid, invalid)


def test_a_precompile_that_rejects_with_a_zero_word_passes() -> None:
    node = FakeNode()
    node.p256[qn.PROBE_INVALID] = ZERO_WORD

    assert _qualify(node)["qualified"] is True


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Refused("execution reverted"), "eth_call: execution reverted", id="rpc-error"),
        pytest.param(None, "malformed data result", id="null-result"),
    ],
)
def test_a_precompile_probe_that_errors_is_a_structured_failure(reply: Any, error: str) -> None:
    node = FakeNode()
    node.p256[qn.PROBE_INVALID] = reply
    entry = _qualify(node)

    assert _failed(entry) == ["p256_precompile"]
    assert _detail(entry, "p256_precompile") == {"error": error}


@pytest.mark.parametrize(("check", "address"), PINNED)
def test_a_pinned_contract_without_code_fails(check: str, address: str) -> None:
    node = FakeNode()
    del node.code[address]
    entry = _qualify(node)

    assert _failed(entry) == [check]
    assert entry["qualified"] is False
    assert _detail(entry, check)["code_bytes"] == 0
    assert _detail(entry, check)["code_keccak"] == "0x" + keccak(b"").hex()


@pytest.mark.parametrize(("check", "address"), PINNED)
@pytest.mark.parametrize("delta", [-1, 1])
def test_a_pinned_contract_of_another_length_fails(check: str, address: str, delta: int) -> None:
    node = FakeNode()
    code = CODE[address][:delta] if delta < 0 else CODE[address] + bytes(delta)
    node.code[address] = "0x" + code.hex()
    entry = _qualify(node)

    assert _failed(entry) == [check]
    detail = _detail(entry, check)
    assert detail["code_bytes"] == len(code)
    assert detail["expected_bytes"] == len(CODE[address])
    assert detail["code_keccak"] == "0x" + keccak(code).hex()


@pytest.mark.parametrize(("check", "address"), PINNED)
def test_the_report_carries_the_code_hash_of_a_pinned_contract(check: str, address: str) -> None:
    """The report carries the keccak256 of the code found, which tells same-length code apart."""
    node = FakeNode()
    other = bytes(len(CODE[address]))
    node.code[address] = "0x" + other.hex()
    detail = _detail(_qualify(node), check)

    assert detail["code_keccak"] == "0x" + keccak(other).hex()
    assert detail["code_keccak"] != "0x" + keccak(CODE[address]).hex()


@pytest.mark.parametrize(("check", "address", "impostor", "pinned"), IMPOSTORS)
def test_an_impostor_of_the_pinned_length_fails_on_its_code_hash(
    check: str, address: str, impostor: bytes, pinned: str
) -> None:
    node = FakeNode()
    node.code[address] = "0x" + impostor.hex()
    entry = _qualify(node)

    assert _failed(entry) == [check]
    assert entry["qualified"] is False
    detail = _detail(entry, check)
    assert detail["code_bytes"] == detail["expected_bytes"] == len(impostor) == len(CODE[address])
    assert "expected_keccak" in detail
    assert detail["expected_keccak"] == pinned == "0x" + keccak(CODE[address]).hex()
    assert detail["code_keccak"] == "0x" + keccak(impostor).hex()
    assert detail["code_keccak"] != detail["expected_keccak"]


@pytest.mark.parametrize(("check", "address"), PINNED)
def test_a_code_read_that_errors_is_a_structured_failure(check: str, address: str) -> None:
    node = FakeNode()
    node.code[address] = Refused("header not found")
    entry = _qualify(node)

    assert _failed(entry) == [check]
    assert _detail(entry, check) == {"error": "eth_getCode: header not found"}


@pytest.mark.parametrize(("check", "address"), SAFE)
def test_a_safe_contract_without_code_fails(check: str, address: str) -> None:
    node = FakeNode()
    del node.code[address]
    entry = _qualify(node)

    assert _failed(entry) == [check]
    assert _detail(entry, check)["code_bytes"] == 0


def test_another_chain_fails_chain_id() -> None:
    node = FakeNode()
    node.chain_id = hex(1)
    entry = _qualify(node)

    assert _failed(entry) == ["chain_id"]
    assert _detail(entry, "chain_id") == {"expected": 421614, "found": 1}


def test_a_malformed_chain_id_is_a_structured_failure() -> None:
    node = FakeNode()
    node.chain_id = "0x"
    entry = _qualify(node)

    assert _failed(entry) == ["chain_id"]
    assert _detail(entry, "chain_id") == {"error": "malformed quantity result"}


def test_a_head_at_zero_fails_block_number() -> None:
    node = FakeNode()
    node.head = "0x0"
    entry = _qualify(node)

    assert _failed(entry) == ["block_number"]
    assert _detail(entry, "block_number") == {"head": 0}


def test_an_unknown_head_fails_both_the_head_and_the_log_checks() -> None:
    node = FakeNode()
    node.head = Refused("backend unavailable")
    entry = _qualify(node)

    assert _failed(entry) == ["block_number", "logs_window"]
    assert _detail(entry, "block_number") == {"error": "eth_blockNumber: backend unavailable"}
    assert _detail(entry, "logs_window") == {"error": "head block unknown"}
    assert node.sent("eth_getLogs") == []


@pytest.mark.parametrize(("network", "words"), L2_ORACLES)
def test_an_l2_fee_oracle_read_passes_on_its_word_count(network: qn.Network, words: int) -> None:
    node = FakeNode(network)
    entry = _qualify(node, network)
    kind, address, selector = network.fee_oracle
    values = [str(value) for value in range(1, words + 1)]
    expected = {"applicable": True, "kind": kind, "address": address, "reply_bytes": 32 * words, "values": values}

    assert _detail(entry, "fee_oracle") == expected
    (call,) = [call for call in node.sent("eth_call") if call.get("to") == address]
    assert call["data"].startswith(selector)


def test_the_op_fee_oracle_is_asked_for_the_fee_of_a_sample_payload() -> None:
    node = FakeNode(BASE)
    _qualify(node, BASE)

    (call,) = [call for call in node.sent("eth_call") if call.get("to") == BASE.fee_oracle[1]]
    arguments = bytes.fromhex(call["data"][10:])
    assert call["data"][:10] == "0x49948e0e"
    assert int.from_bytes(arguments[:32], "big") == 32
    assert int.from_bytes(arguments[32:64], "big") == 160
    assert arguments[64:] == bytes.fromhex(qn.PROBE_VALID[2:])


@pytest.mark.parametrize("words", [0, 1, 5, 7])
def test_an_arbitrum_fee_oracle_reply_of_another_size_fails(words: int) -> None:
    node = FakeNode()
    node.oracle_reply = "0x" + "00" * 32 * words
    entry = _qualify(node)

    assert _failed(entry) == ["fee_oracle"]
    assert _detail(entry, "fee_oracle")["reply_bytes"] == 32 * words


def test_an_l1_has_no_fee_oracle_to_read() -> None:
    node = FakeNode(ETHEREUM)
    entry = _qualify(node, ETHEREUM)

    assert _detail(entry, "fee_oracle") == {"applicable": False}
    # Besides the two precompile probes, only the creation call of the `CALL_OVERHEAD` probe, which has no target.
    assert [call.get("to") for call in node.sent("eth_call")] == [qn.P256_PRECOMPILE, qn.P256_PRECOMPILE, None]


def test_the_log_windows_are_queried_by_topic_from_the_head() -> None:
    node = FakeNode()
    entry = _qualify(node)
    topics = ["0x" + keccak(b"Discover(bytes32)").hex()]

    assert node.sent("eth_getLogs") == [
        {"fromBlock": hex(HEAD - 999), "toBlock": hex(HEAD), "topics": topics},
        {"fromBlock": hex(HEAD - 99_999), "toBlock": hex(HEAD), "topics": topics},
    ]
    assert _detail(entry, "logs_window") == {
        "topic0": topics[0],
        "recent_blocks": 1_000,
        "recent_logs": 0,
        "deep_blocks": 100_000,
        "deep": {"accepted": True, "logs": 0},
    }


def test_the_log_windows_stop_at_the_genesis_block() -> None:
    node = FakeNode()
    node.head = hex(10)

    assert _qualify(node)["qualified"] is True
    assert [window["fromBlock"] for window in node.sent("eth_getLogs")] == ["0x0", "0x0"]


def test_a_deep_window_that_contains_the_recent_logs_passes() -> None:
    node = FakeNode()
    node.logs = _windows(2, 5)
    entry = _qualify(node)

    assert entry["qualified"] is True
    detail = _detail(entry, "logs_window")
    assert (detail["recent_logs"], detail["deep"]) == (2, {"accepted": True, "logs": 5})


def test_a_deep_window_with_fewer_logs_than_the_recent_one_fails() -> None:
    node = FakeNode()
    node.logs = _windows(3, 1)
    entry = _qualify(node)

    assert _failed(entry) == ["logs_window"]
    detail = _detail(entry, "logs_window")
    assert (detail["recent_logs"], detail["deep"]) == (3, {"accepted": True, "logs": 1})


@pytest.mark.parametrize(("limit", "message"), LOG_REFUSALS)
def test_a_refused_recent_log_window_is_a_structured_failure(limit: int, message: str) -> None:
    node = FakeNode()
    node.logs = _capped(limit, message)
    entry = _qualify(node)

    assert _failed(entry) == ["logs_window"]
    assert entry["qualified"] is False
    assert _detail(entry, "logs_window") == {"error": f"eth_getLogs: {message}"}
    assert len(node.sent("eth_getLogs")) == 1


def test_a_refused_deep_log_window_is_reported_without_disqualifying() -> None:
    node = FakeNode()
    node.logs = _capped(10_000, "query exceeds max block range 10000")
    entry = _qualify(node)

    assert entry["qualified"] is True
    detail = _detail(entry, "logs_window")
    assert detail["recent_logs"] == 0
    assert detail["deep"] == {"accepted": False, "error": "eth_getLogs: query exceeds max block range 10000"}


@pytest.mark.parametrize("reply", [None, {}, "0x"])
def test_a_malformed_log_reply_is_a_structured_failure(reply: Any) -> None:
    node = FakeNode()
    node.logs = _answer(reply)
    entry = _qualify(node)

    assert _failed(entry) == ["logs_window"]
    assert _detail(entry, "logs_window") == {"error": "malformed log result"}


def test_an_rpc_override_is_used_and_kept_out_of_the_report() -> None:
    entry = qn.qualify_network(ARBITRUM, _transport({OVERRIDE_URL: FakeNode()}), OVERRIDE_URL)

    assert entry["qualified"] is True
    assert entry["rpc"] == "override"
    assert "rpc.invalid" not in json.dumps(entry)


def test_build_report_does_not_qualify_an_empty_list() -> None:
    assert qn.build_report([])["qualified"] is False


def test_build_report_is_deterministic_and_qualifies_only_when_every_network_does() -> None:
    nodes = _healthy()
    names = list(qn.NETWORKS)
    report = qn.build_report(names, _transport(nodes))

    assert report == qn.build_report(names, _transport(_healthy()))
    assert report["schema"] == "testnet-qualification/2"
    assert report["qualified"] is True
    assert list(report["networks"]) == names

    nodes[BASE.rpc].p256 = dict.fromkeys((qn.PROBE_VALID, qn.PROBE_INVALID), ONE_WORD)
    report = qn.build_report(names, _transport(nodes))
    expected = {"arbitrum-sepolia": True, "base-sepolia": False, "ethereum-sepolia": True}
    assert report["qualified"] is False
    assert {name: entry["qualified"] for name, entry in report["networks"].items()} == expected


def test_qualification_cli_prints_the_json_report_and_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert qn.main(["--networks", ALL_NETWORKS], _transport(_healthy())) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert report == qn.build_report(list(qn.NETWORKS), _transport(_healthy()))
    assert report["qualified"] is True
    assert captured.out == json.dumps(report, indent=2, sort_keys=True) + "\n"
    assert captured.err.splitlines() == [f"{name}: QUALIFIED" for name in qn.NETWORKS]


def test_qualification_cli_exits_one_and_names_the_failed_checks(capsys: pytest.CaptureFixture[str]) -> None:
    nodes = _healthy()
    nodes[BASE.rpc].p256 = dict.fromkeys((qn.PROBE_VALID, qn.PROBE_INVALID), ONE_WORD)
    del nodes[BASE.rpc].code[qn.NICK]

    assert qn.main(["--networks", ALL_NETWORKS], _transport(nodes)) == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["qualified"] is False
    assert [name for name, entry in report["networks"].items() if not entry["qualified"]] == ["base-sepolia"]
    assert captured.err.splitlines() == [
        "arbitrum-sepolia: QUALIFIED",
        "base-sepolia: NOT QUALIFIED (nick_factory, p256_precompile)",
        "ethereum-sepolia: QUALIFIED",
    ]


def test_qualification_cli_writes_the_report_to_json_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "report.json"
    argv = ["--networks", "ethereum-sepolia", "--json-out", str(target)]

    assert qn.main(argv, _transport(_healthy())) == 0
    report = json.loads(target.read_text(encoding="utf-8"))
    assert report["networks"]["ethereum-sepolia"]["qualified"] is True
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "ethereum-sepolia: QUALIFIED\n"


def test_qualification_cli_rpc_override_stays_out_of_the_output(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["--networks", "ethereum-sepolia", "--rpc", f"ethereum-sepolia={OVERRIDE_URL}"]

    assert qn.main(argv, _transport({OVERRIDE_URL: FakeNode(ETHEREUM)})) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["networks"]["ethereum-sepolia"]["rpc"] == "override"
    assert "secret" not in captured.out + captured.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--networks", "mainnet"],
        ["--networks", ","],
        ["--networks", "base-sepolia", "--rpc", "ethereum-sepolia=https://rpc.invalid"],
        ["--networks", "base-sepolia", "--rpc", "base-sepolia=ftp://rpc.invalid"],
        ["--networks", "base-sepolia", "--rpc", "base-sepolia=http://rpc.invalid"],
        ["--networks", "base-sepolia", "--rpc", "base-sepolia=http://localhost:8545"],
        ["--networks", "base-sepolia", "--rpc", "base-sepolia=https://rpc.invalid:badport"],
        ["--networks", "base-sepolia", "--rpc", "base-sepolia"],
        ["--networks", "base-sepolia", "--allow-insecure-rpc", "--rpc", "base-sepolia=file:///etc/hosts"],
    ],
)
def test_qualification_cli_rejects_invalid_arguments_before_any_request(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    nodes = _healthy()

    with pytest.raises(SystemExit) as caught:
        qn.main(argv, _transport(nodes))
    assert caught.value.code == 2
    assert all(node.requests == [] for node in nodes.values())
    assert "usage:" in capsys.readouterr().err


def test_the_default_http_transport_qualifies_healthy_networks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _serve(monkeypatch, _urlopen(_healthy()))

    assert qn.main(["--networks", ALL_NETWORKS]) == 0
    assert json.loads(capsys.readouterr().out)["qualified"] is True


def test_a_json_rpc_error_object_on_the_log_query_is_a_structured_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    nodes = _healthy()
    nodes[ARBITRUM.rpc].logs = _capped(0, "Please specify an address in your request")
    _serve(monkeypatch, _urlopen(nodes))

    assert qn.main(["--networks", ALL_NETWORKS]) == 1
    captured = capsys.readouterr()
    error = {"error": "eth_getLogs: Please specify an address in your request"}
    checks = json.loads(captured.out)["networks"]["arbitrum-sepolia"]["checks"]
    logs = next(check for check in checks if check["name"] == "logs_window")
    assert logs == {"name": "logs_window", "ok": False, "detail": error}
    assert "arbitrum-sepolia: NOT QUALIFIED (logs_window)" in captured.err.splitlines()


def test_an_unreachable_endpoint_fails_every_check_without_leaking_the_url(monkeypatch: pytest.MonkeyPatch) -> None:
    def unreachable(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise urllib.error.URLError("connection refused")

    _serve(monkeypatch, unreachable)
    entry = qn.qualify_network(ARBITRUM, rpc_url=OVERRIDE_URL)

    assert _failed(entry) == CHECKS
    assert entry["qualified"] is False
    assert _detail(entry, "chain_id") == {"error": "eth_chainId: transport failure (URLError)"}
    assert _detail(entry, "logs_window") == {"error": "head block unknown"}
    assert "secret" not in json.dumps(entry)
    assert "rpc.invalid" not in json.dumps(entry)


def test_http_rpc_call_posts_one_json_rpc_request_and_returns_its_result(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        seen.append((request.full_url, json.loads(request.data), timeout))
        return io.BytesIO(b'{"jsonrpc": "2.0", "id": 1, "result": "0x66eee"}')

    _serve(monkeypatch, urlopen)

    assert qn.http_rpc_call("https://rpc.invalid", "eth_chainId", [], timeout=3.0) == "0x66eee"
    body = {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
    assert seen == [("https://rpc.invalid", body, 3.0)]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        pytest.param(b"<html>bad gateway</html>", "transport failure (JSONDecodeError)", id="not-json"),
        pytest.param(b"[]", "malformed reply", id="not-an-object"),
        pytest.param(b'{"id": 1}', "malformed reply", id="no-result"),
        pytest.param(b'{"error": {"code": -32005, "message": "rate limited"}}', "rate limited", id="error-object"),
        pytest.param(b'{"result": "0x1", "error": {"message": "partial"}}', "partial", id="result-and-error"),
    ],
)
def test_http_rpc_call_raises_rpc_error_on_an_unusable_reply(
    monkeypatch: pytest.MonkeyPatch, body: bytes, message: str
) -> None:
    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return io.BytesIO(body)

    _serve(monkeypatch, urlopen)

    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call("https://rpc.invalid", "eth_chainId", [])
    assert str(caught.value) == f"eth_chainId: {message}"


def test_http_rpc_call_reports_a_truncated_reply_without_the_url(monkeypatch: pytest.MonkeyPatch) -> None:
    class Truncated(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            raise http.client.IncompleteRead(b'{"jsonrpc"', 20)

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return Truncated()

    _serve(monkeypatch, urlopen)

    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call(OVERRIDE_URL, "eth_chainId", [])
    assert str(caught.value) == "eth_chainId: transport failure (IncompleteRead)"
    assert "rpc.invalid" not in str(caught.value)


def test_http_rpc_call_scrubs_the_url_echoed_in_a_json_rpc_error_message(monkeypatch: pytest.MonkeyPatch) -> None:
    segment, query_val = "alpha-path-placeholder", "beta-value"
    url = f"https://user:secret@rpc.invalid/v2/{segment}?apikey={query_val}"
    echo = f"bad request to {url}; param {query_val} on /v2/{segment} is rate limited"

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return io.BytesIO(json.dumps({"id": 1, "error": {"code": -32005, "message": echo}}).encode())

    _serve(monkeypatch, urlopen)

    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call(url, "eth_chainId", [])
    # A URL runs up to the next white space: the semicolon goes with it.
    redacted = "bad request to <redacted> param <redacted> on /v2/<redacted> is rate limited"
    assert str(caught.value) == f"eth_chainId: {redacted}"
    assert not any(part in str(caught.value) for part in (segment, query_val, "secret", "rpc.invalid"))


def test_http_rpc_call_refuses_a_reply_above_the_size_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = b'{"jsonrpc": "2.0", "id": 1, "result": "0x1"}'
    sizes: list[int | None] = []
    padding = [qn.MAX_REPLY_BYTES - len(payload)]

    class Reply(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            sizes.append(size)
            return super().read(size)

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return Reply(payload + b" " * padding[0])

    _serve(monkeypatch, urlopen)

    assert qn.http_rpc_call("https://rpc.invalid", "eth_chainId", []) == "0x1"
    padding[0] += 1
    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call("https://rpc.invalid", "eth_chainId", [])
    assert str(caught.value) == f"eth_chainId: response exceeds {qn.MAX_REPLY_BYTES} bytes"
    assert sizes == [qn.MAX_REPLY_BYTES + 1] * 2
    assert qn.MAX_REPLY_BYTES == 1_048_576


@pytest.mark.parametrize(
    ("status", "final_url"),
    [
        pytest.param(302, OVERRIDE_URL, id="redirect-status"),
        pytest.param(307, OVERRIDE_URL, id="temporary-redirect-status"),
        pytest.param(200, "https://elsewhere.invalid/rpc", id="followed-to-another-url"),
        pytest.param(302, "https://elsewhere.invalid/rpc", id="status-and-url"),
    ],
)
def test_http_rpc_call_refuses_a_redirected_reply(
    monkeypatch: pytest.MonkeyPatch, status: int, final_url: str
) -> None:
    reads: list[int | None] = []

    class Reply(io.BytesIO):
        def __init__(self, status: int, url: str) -> None:
            super().__init__(b'{"jsonrpc": "2.0", "id": 1, "result": "0x1"}')
            self.status = status
            self.url = url

        def geturl(self) -> str:
            return self.url

        def read(self, size: int | None = -1) -> bytes:
            reads.append(size)
            return super().read(size)

    replies = [Reply(200, OVERRIDE_URL), Reply(status, final_url)]

    def urlopen(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return replies.pop(0)

    _serve(monkeypatch, urlopen)

    assert qn.http_rpc_call(OVERRIDE_URL, "eth_chainId", []) == "0x1"
    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call(OVERRIDE_URL, "eth_chainId", [])
    assert str(caught.value) == "eth_chainId: redirect rejected"
    assert len(reads) == 1
    assert not any(part in str(caught.value) for part in ("secret", "rpc.invalid", "elsewhere"))


@pytest.mark.parametrize("url", REDIRECTED_URLS)
@pytest.mark.parametrize("location", REDIRECT_LOCATIONS)
@pytest.mark.parametrize("status", REDIRECT_STATUSES)
def test_a_redirect_is_rejected_by_the_real_opener_without_a_second_request(
    monkeypatch: pytest.MonkeyPatch, status: int, location: str | None, url: str
) -> None:
    opened: list[str] = []
    bodies: list[io.BytesIO] = []

    def redirecting(handler: urllib.request.BaseHandler, request: urllib.request.Request) -> Any:
        opened.append(request.full_url)
        headers = Message()
        if location is not None:
            headers["Location"] = location
        bodies.append(io.BytesIO(b""))
        reply = urllib.response.addinfourl(bodies[-1], headers, request.full_url, status)
        reply.msg = "Redirect"
        return reply

    # The real opener of the module runs, down to the handlers that would open a socket: those answer the redirect.
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", REAL_OPEN)
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {})
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", redirecting)
    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", redirecting)

    assert isinstance(qn._NO_REDIRECT_OPENER, urllib.request.OpenerDirector)
    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call(url, "eth_chainId", [])
    assert str(caught.value) == "eth_chainId: redirect rejected"
    assert isinstance(caught.value.__cause__, qn._RedirectRejected)
    assert caught.value.__cause__.args == (status,)
    assert opened == [url]
    assert [body.closed for body in bodies] == [True]
    assert not any(part in str(caught.value) for part in ("user", "secret", "rpc.invalid", "169.254", "meta-data"))


@pytest.mark.parametrize("status", REDIRECT_STATUSES)
def test_the_redirect_handler_refuses_to_build_the_follow_up_request(status: int) -> None:
    request = urllib.request.Request(OVERRIDE_URL, data=b"{}")
    body = io.BytesIO(b"")

    with pytest.raises(qn._RedirectRejected) as caught:
        qn._NoRedirectHandler().redirect_request(request, body, status, "Redirect", Message(), REDIRECT_TARGET)
    assert caught.value.args == (status,)
    assert body.closed
    with pytest.raises(qn._RedirectRejected):
        qn._NoRedirectHandler().redirect_request(request, None, status, "Redirect", Message(), REDIRECT_TARGET)


def test_the_shared_url_helpers_are_wired_in() -> None:
    assert qn.redact is rpc_url.redact
    assert qn.validate_rpc_url is rpc_url.validate_rpc_url
    assert not hasattr(qn, "_scrub_url")


@pytest.mark.parametrize(("url", "message", "scrubbed", "gone"), SCRUBBED)
def test_redact_removes_the_credentials_and_path_keys_of_the_url(
    url: str, message: str, scrubbed: str, gone: tuple[str, ...]
) -> None:
    result = qn.redact(message, url)

    assert result == scrubbed
    assert not any(part in result for part in gone)
    assert qn.redact(f"cannot reach {url}", url) == "cannot reach <redacted>"


@pytest.mark.parametrize(("url", "message", "scrubbed"), SHORT_CREDENTIALS)
def test_redact_removes_a_short_credential_without_rewriting_the_placeholder(
    url: str, message: str, scrubbed: str
) -> None:
    result = qn.redact(message, url)

    assert result == scrubbed
    assert qn.redact(result, url) == scrubbed
    assert result.replace("<redacted>", "").count("<") == result.replace("<redacted>", "").count(">") == 0
    assert qn.redact(f"cannot reach {url}", url) == "cannot reach <redacted>"
    assert qn.redact(f"cannot reach {url.upper()}", url) == "cannot reach <redacted>"


INSECURE_OVERRIDE = "http://user:secret@rpc.invalid/v1"


def test_a_plain_http_override_is_refused_before_any_request_unless_allowed() -> None:
    node = FakeNode()

    with pytest.raises(ValueError) as caught:
        qn.qualify_network(ARBITRUM, _transport({INSECURE_OVERRIDE: node}), INSECURE_OVERRIDE)
    assert "plain http:// has to be allowed explicitly" in str(caught.value)
    assert not any(part in str(caught.value) for part in ("user", "secret", "rpc.invalid"))
    assert node.requests == []

    entry = qn.qualify_network(
        ARBITRUM, _transport({INSECURE_OVERRIDE: node}), INSECURE_OVERRIDE, allow_insecure_rpc=True
    )
    assert entry["qualified"] is True
    assert not any(part in json.dumps(entry) for part in ("secret", "rpc.invalid"))


def test_build_report_validates_every_url_before_the_first_request() -> None:
    nodes = _healthy() | {INSECURE_OVERRIDE: FakeNode(BASE)}
    names = ["arbitrum-sepolia", "base-sepolia"]

    with pytest.raises(ValueError, match="plain http:// has to be allowed explicitly"):
        qn.build_report(names, _transport(nodes), {"base-sepolia": INSECURE_OVERRIDE})
    assert all(node.requests == [] for node in nodes.values())
    report = qn.build_report(names, _transport(nodes), {"base-sepolia": INSECURE_OVERRIDE}, allow_insecure_rpc=True)
    assert report["qualified"] is True
    assert report["networks"]["base-sepolia"]["rpc"] == "override"


def test_qualification_cli_accepts_a_plain_http_override_only_when_allowed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    nodes = {INSECURE_OVERRIDE: FakeNode(ETHEREUM)}
    argv = ["--networks", "ethereum-sepolia", "--rpc", f"ethereum-sepolia={INSECURE_OVERRIDE}"]

    with pytest.raises(SystemExit) as caught:
        qn.main(argv, _transport(nodes))
    assert caught.value.code == 2
    refused = capsys.readouterr().err
    assert "--rpc ethereum-sepolia: the RPC URL must start with https://" in refused
    assert not any(part in refused for part in ("secret", "rpc.invalid"))
    assert nodes[INSECURE_OVERRIDE].requests == []

    assert qn.main([*argv, "--allow-insecure-rpc"], _transport(nodes)) == 0
    captured = capsys.readouterr()
    assert not any(part in captured.out + captured.err for part in ("secret", "rpc.invalid"))


@pytest.mark.parametrize("url", ["file:///etc/hosts", "ftp://rpc.invalid/v1", "https://", "https://rpc.invalid/ x"])
def test_http_rpc_call_refuses_a_url_that_is_not_http_before_opening_anything(url: str) -> None:
    # The `_offline` fixture fails the test if the opener is reached.
    with pytest.raises(qn.RpcError) as caught:
        qn.http_rpc_call(url, "eth_chainId", [])
    assert str(caught.value).startswith("eth_chainId: the RPC URL ")
    assert not any(part in str(caught.value) for part in ("etc/hosts", "rpc.invalid"))


def test_an_error_echoing_the_url_through_an_injected_transport_is_scrubbed() -> None:
    def echoing(url: str, method: str, params: list[Any]) -> Any:
        raise qn.RpcError(f"{method}: cannot reach {url} as user with secret at rpc.invalid")

    entry = qn.qualify_network(ARBITRUM, echoing, OVERRIDE_URL, _dag_manifest())

    assert _failed(entry) == DAG_CHECKS
    scrubbed = "eth_chainId: cannot reach <redacted> as <redacted> with <redacted> at <redacted>"
    assert _detail(entry, "chain_id") == {"error": scrubbed}
    assert _detail(entry, "call_overhead")["status"] == "unavailable"
    assert not any(part in json.dumps(entry) for part in ("secret", "rpc.invalid", "https://", "user:"))


#: Candidate manifest of the repository; it is only read from disk.
CANDIDATE_MANIFEST = Path(__file__).resolve().parents[3] / "deploy" / "glaux-k1-testnet-candidate.json"
#: Selector of `initHash()`, derived independently of the module.
INIT_HASH_SELECTOR = "0x" + keccak(b"initHash()")[:4].hex()
#: Role and contract of the six DAG nodes as `nick_dag.nodes` writes them, in deployment order.
DAG_NODES = [
    ("F", "P256Verifier"),
    ("V", "GlauxSlhVerifier"),
    ("C", "GlauxChecks"),
    ("R", "GlauxCold"),
    ("I", "GlauxAccount"),
    ("E", "GlauxEntry"),
]
DAG_ROLES = [role for role, _ in DAG_NODES]
DAG_CONTRACT = dict(DAG_NODES)
#: Fake deployment of the DAG: the address and the runtime code of each node, by role.
DAG_ADDRESS = {
    role: to_checksum_address("0x" + bytes([0xA1 + index] * 20).hex()) for index, role in enumerate(DAG_ROLES)
}
DAG_CODE = {role: b"\x60\x80\x60\x40\x52" + contract.encode() for role, contract in DAG_NODES}
#: Check order of a report built with a manifest: the two DAG checks follow `p256_precompile`.
DAG_CHECKS = [*CHECKS[:5], "dag_nodes", "account_init_hash", *CHECKS[5:]]
#: Marks a node field to remove in `_broken`.
ABSENT = object()
BAD_COUNT = "the manifest must list exactly 6 DAG nodes in `nick_dag.nodes` or in `steps`"
BAD_ROLES = "the DAG nodes must cover the roles F, V, C, R, I and E (or Entry) exactly once"
BAD_ROLE = "DAG node 4: `role` must be a non-empty string"
BAD_CONTRACT = "DAG node 4 (I): `contract` must be a non-empty string"
BAD_ADDRESS = "DAG node 4 (I): `address` must be `0x` and 40 hex digits"
BAD_CODEHASH = "DAG node 4 (I): `runtime_codehash` must be `0x` and 64 hex digits"


def _codehash(code: bytes) -> str:
    """Return the keccak256 of `code` as `0x` hex."""
    return "0x" + keccak(code).hex()


def _clone_init_hash(implementation: str) -> str:
    """Return the `initHash()` of a clone of `implementation`, written out independently of the module."""
    creation = bytes.fromhex(CLONE_HEAD + implementation[2:] + CLONE_TAIL)
    assert len(creation) == 62
    return _codehash(creation)


#: The word that `initHash()` returns on the `I` of the fake deployment.
INIT_HASH = _clone_init_hash(DAG_ADDRESS["I"])


def _dag_manifest(key: str = "nick_dag", entry: str = "E") -> dict[str, Any]:
    """Return a manifest that pins the fake deployment, under `nick_dag.nodes` or under `steps`."""
    nodes = [
        {
            "role": entry if role == "E" else role,
            "contract": contract,
            "address": DAG_ADDRESS[role],
            "runtime_codehash": _codehash(DAG_CODE[role]),
        }
        for role, contract in DAG_NODES
    ]
    return {"nick_dag": {"nodes": nodes}} if key == "nick_dag" else {"steps": nodes}


def _dag_nodes() -> list[Any]:
    """Return a fresh copy of the six nodes that pin the fake deployment."""
    return _dag_manifest()["nick_dag"]["nodes"]


def _listing(nodes: Any) -> dict[str, Any]:
    """Return a manifest whose `nick_dag.nodes` is `nodes`."""
    return {"nick_dag": {"nodes": nodes}}


def _broken(field: str, value: Any, index: int = 4) -> dict[str, Any]:
    """Return the manifest with `value` in `field` of the node at `index` (`I` by default); `ABSENT` removes it."""
    manifest = _dag_manifest()
    node = manifest["nick_dag"]["nodes"][index]
    if value is ABSENT:
        del node[field]
    else:
        node[field] = value
    return manifest


def _write_manifest(tmp_path: Path, manifest: Any) -> Path:
    """Write `manifest` as a JSON file and return its path."""
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def _deployed(network: qn.Network = ARBITRUM) -> FakeNode:
    """Return a healthy node of `network` that carries the six DAG contracts and answers `initHash()` on `I`."""
    node = FakeNode(network)
    node.code.update({DAG_ADDRESS[role]: "0x" + code.hex() for role, code in DAG_CODE.items()})
    node.calls[(DAG_ADDRESS["I"], INIT_HASH_SELECTOR)] = INIT_HASH
    return node


def _deployed_everywhere() -> dict[str, FakeNode]:
    """Return one node with the DAG deployed per known network, keyed by the default RPC URL."""
    return {network.rpc: _deployed(network) for network in qn.NETWORKS.values()}


def _remove(node: FakeNode, role: str) -> None:
    """Remove the contract of `role` from `node`: its address carries no code and answers no call."""
    del node.code[DAG_ADDRESS[role]]
    for key in [key for key in node.calls if key[0] == DAG_ADDRESS[role]]:
        del node.calls[key]


def _qualify_dag(node: FakeNode, manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    """Qualify Arbitrum Sepolia against `node` with `manifest`, the manifest of the fake deployment by default."""
    chosen = _dag_manifest() if manifest is None else manifest
    return qn.qualify_network(ARBITRUM, _transport({ARBITRUM.rpc: node}), manifest=chosen)


def _node_report(role: str, status: str = "deployed", found: bytes | None = None) -> dict[str, Any]:
    """Return the `dag_nodes` entry of `role` with `status` for the code `found` there, the pinned code by default."""
    code = DAG_CODE[role] if found is None else found
    return {
        "role": role,
        "contract": DAG_CONTRACT[role],
        "address": DAG_ADDRESS[role],
        "status": status,
        "bytes": len(code),
        "expected_codehash": _codehash(DAG_CODE[role]),
        "found_codehash": _codehash(code) if code else None,
    }


def _init_hash_report(found: str) -> dict[str, str]:
    """Return the `account_init_hash` detail when `initHash()` on `I` replies `found`."""
    return {"address": DAG_ADDRESS["I"], "expected": INIT_HASH, "found": found}


def _statuses(entry: dict[str, Any]) -> list[str]:
    """Return the status of every DAG node of a report entry, in report order."""
    return [item["status"] for item in _detail(entry, "dag_nodes")["nodes"]]


#: Manifests that `extract_manifest_nodes` refuses: (manifest, fragment of the error).
INVALID_MANIFESTS = [
    pytest.param([], "the manifest is not a JSON object", id="not-an-object"),
    pytest.param({}, BAD_COUNT, id="no-nodes"),
    pytest.param(_listing({}), BAD_COUNT, id="nodes-not-a-list"),
    pytest.param(_listing([]) | _dag_manifest("steps"), BAD_COUNT, id="empty-nodes-beside-valid-steps"),
    pytest.param(_listing(_dag_nodes()[:5]), BAD_COUNT, id="five-nodes"),
    pytest.param(_listing(_dag_nodes() * 2), BAD_COUNT, id="twelve-nodes"),
    pytest.param({"steps": _dag_nodes()[1:]}, BAD_COUNT, id="five-steps"),
    pytest.param(_listing([*_dag_nodes()[:5], "E"]), "DAG node 5 is not a JSON object", id="node-not-an-object"),
    pytest.param(_broken("role", ABSENT), BAD_ROLE, id="no-role"),
    pytest.param(_broken("role", 5), BAD_ROLE, id="role-not-a-string"),
    pytest.param(_broken("role", "X"), BAD_ROLES, id="unknown-role"),
    pytest.param(_broken("role", "i"), BAD_ROLES, id="lower-case-role"),
    pytest.param(_broken("role", "F"), BAD_ROLES, id="duplicate-role"),
    pytest.param(_broken("role", "Entry", 0), BAD_ROLES, id="both-entry-roles"),
    pytest.param(_broken("contract", ABSENT), BAD_CONTRACT, id="no-contract"),
    pytest.param(_broken("contract", ""), BAD_CONTRACT, id="empty-contract"),
    pytest.param(_broken("address", ABSENT), BAD_ADDRESS, id="no-address"),
    pytest.param(_broken("address", None), BAD_ADDRESS, id="null-address"),
    pytest.param(_broken("address", 0xA5), BAD_ADDRESS, id="address-not-a-string"),
    pytest.param(_broken("address", "0x" + "a5" * 19), BAD_ADDRESS, id="19-byte-address"),
    pytest.param(_broken("address", "0x" + "a5" * 21), BAD_ADDRESS, id="21-byte-address"),
    pytest.param(_broken("address", "0x" + "zz" * 20), BAD_ADDRESS, id="non-hex-address"),
    pytest.param(_broken("address", "a5" * 21), BAD_ADDRESS, id="address-without-prefix"),
    pytest.param(_broken("address", "0X" + "a5" * 20), BAD_ADDRESS, id="address-with-upper-case-prefix"),
    pytest.param(_broken("address", "0x" + "a5" * 20 + "\n"), BAD_ADDRESS, id="address-with-newline"),
    pytest.param(_broken("runtime_codehash", ABSENT), BAD_CODEHASH, id="no-codehash"),
    pytest.param(_broken("runtime_codehash", None), BAD_CODEHASH, id="null-codehash"),
    pytest.param(_broken("runtime_codehash", 0), BAD_CODEHASH, id="codehash-not-a-string"),
    pytest.param(_broken("runtime_codehash", "0x" + "11" * 31), BAD_CODEHASH, id="31-byte-codehash"),
    pytest.param(_broken("runtime_codehash", "0x" + "11" * 33), BAD_CODEHASH, id="33-byte-codehash"),
    pytest.param(_broken("runtime_codehash", "0x" + "zz" * 32), BAD_CODEHASH, id="non-hex-codehash"),
    pytest.param(_broken("runtime_codehash", "11" * 33), BAD_CODEHASH, id="codehash-without-prefix"),
]
#: Manifest files that cannot be decoded: (content, or None for no file; name of the error reported).
UNREADABLE_MANIFESTS = [
    pytest.param(None, "FileNotFoundError", id="missing-file"),
    pytest.param(b"", "JSONDecodeError", id="empty-file"),
    pytest.param(b"{", "JSONDecodeError", id="truncated-json"),
    pytest.param(b"not json", "JSONDecodeError", id="not-json"),
    pytest.param(b"\xff\xfe{}", "UnicodeDecodeError", id="not-utf-8"),
    pytest.param(b"null", "ValueError", id="json-null"),
]
#: Code found at a node that is not the pinned code: each maps the pinned code to non-empty other code.
DRIFTS = [
    pytest.param(lambda code: code + b"\x00", id="one-byte-longer"),
    pytest.param(lambda code: code[:-1], id="one-byte-shorter"),
    pytest.param(lambda code: bytes(len(code)), id="same-length"),
    pytest.param(lambda code: b"\x00", id="single-byte"),
]
#: Replies of `initHash()` that must not pass.
INIT_HASH_FAILURES = [
    pytest.param("0x", id="empty"),
    pytest.param(ZERO_WORD, id="zero-word"),
    pytest.param(_clone_init_hash(DAG_ADDRESS["R"]), id="hash-of-another-implementation"),
    pytest.param(INIT_HASH[:-2], id="31-bytes"),
    pytest.param(INIT_HASH + "00" * 32, id="two-words"),
    pytest.param("0x" + "00" * 32 + INIT_HASH[2:], id="hash-in-the-second-word"),
]


def test_the_init_hash_constants_are_the_selector_and_the_clone_creation_code() -> None:
    assert qn.INIT_HASH_SELECTOR == INIT_HASH_SELECTOR == "0xbce633c5"
    assert (qn.CLONE_INIT_PREFIX.hex(), qn.CLONE_INIT_SUFFIX.hex()) == (CLONE_HEAD, CLONE_TAIL)
    assert len(qn.CLONE_INIT_PREFIX) + 20 + len(qn.CLONE_INIT_SUFFIX) == 62
    assert (qn.DAG_ROLES, qn.DAG_ENTRY_ROLES) == (("F", "V", "C", "R", "I"), ("E", "Entry"))


@pytest.mark.parametrize("key", ["nick_dag", "steps"])
@pytest.mark.parametrize("entry", ["E", "Entry"])
def test_the_nodes_are_read_from_nick_dag_or_from_steps_with_either_entry_role(key: str, entry: str) -> None:
    manifest = _dag_manifest(key, entry)
    listed = manifest["nick_dag"]["nodes"] if key == "nick_dag" else manifest["steps"]
    nodes, account = qn.extract_manifest_nodes(manifest)

    assert list(manifest) == [key]
    assert nodes == listed
    assert [node["role"] for node in nodes] == [*DAG_ROLES[:5], entry]
    assert account == DAG_ADDRESS["I"]
    assert _qualify_dag(_deployed(), manifest)["qualified"] is True


def test_extract_manifest_nodes_keeps_four_fields_and_lowercases_the_code_hash() -> None:
    manifest = _dag_manifest()
    for node in manifest["nick_dag"]["nodes"]:
        node["runtime_codehash"] = "0x" + node["runtime_codehash"][2:].upper()
        node |= {"salt": SALT_HEX, "args": [], "initcode_keccak": None}
    nodes, account = qn.extract_manifest_nodes(manifest)

    assert nodes == _dag_manifest()["nick_dag"]["nodes"]
    assert [node["address"] for node in nodes] == [DAG_ADDRESS[role] for role in DAG_ROLES]
    assert all(node["address"] == to_checksum_address(node["address"]) for node in nodes)
    assert account == DAG_ADDRESS["I"]
    assert _qualify_dag(_deployed(), manifest)["qualified"] is True


def test_nick_dag_nodes_take_precedence_over_steps() -> None:
    steps = [node | {"runtime_codehash": None} for node in _dag_manifest("steps")["steps"]]
    nodes, _ = qn.extract_manifest_nodes(_dag_manifest() | {"steps": steps})

    assert nodes == _dag_manifest()["nick_dag"]["nodes"]
    with pytest.raises(ValueError, match=re.escape("DAG node 0 (F): `runtime_codehash` must be")):
        qn.extract_manifest_nodes({"steps": steps})
    with pytest.raises(ValueError, match=re.escape("DAG node 0 (F): `runtime_codehash` must be")):
        qn.extract_manifest_nodes({"nick_dag": {"nodes": None}, "steps": steps})


def test_the_nodes_are_checked_in_manifest_order() -> None:
    manifest = _listing(_dag_manifest()["nick_dag"]["nodes"][::-1])
    nodes, account = qn.extract_manifest_nodes(manifest)
    node = _deployed()
    entry = _qualify_dag(node, manifest)

    assert [item["role"] for item in nodes] == DAG_ROLES[::-1]
    assert account == DAG_ADDRESS["I"]
    assert entry["qualified"] is True
    assert _detail(entry, "dag_nodes") == {"nodes": [_node_report(role) for role in DAG_ROLES[::-1]]}
    assert node.sent("eth_getCode")[2:8] == [DAG_ADDRESS[role] for role in DAG_ROLES[::-1]]


@pytest.mark.parametrize(("manifest", "message"), INVALID_MANIFESTS)
def test_extract_manifest_nodes_refuses_an_invalid_manifest(manifest: Any, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        qn.extract_manifest_nodes(manifest)


@pytest.mark.parametrize(("manifest", "message"), INVALID_MANIFESTS)
def test_an_invalid_manifest_is_refused_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], manifest: Any, message: str
) -> None:
    nodes, target = _deployed_everywhere(), tmp_path / "report.json"
    path = _write_manifest(tmp_path, manifest)
    argv = ["--networks", ALL_NETWORKS, "--json-out", str(target), "--manifest", str(path)]

    with pytest.raises(ValueError, match=re.escape(message)):
        qn.qualify_network(ARBITRUM, _transport(nodes), manifest=manifest)
    with pytest.raises(ValueError, match=re.escape(message)):
        qn.build_report(list(qn.NETWORKS), _transport(nodes), manifest=manifest)
    assert qn.main(argv, _transport(nodes)) == 2
    assert all(node.requests == [] for node in nodes.values())
    assert not target.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("qualify_network: invalid manifest: ValueError: ")
    assert message in captured.err


@pytest.mark.parametrize(("content", "error"), UNREADABLE_MANIFESTS)
def test_qualification_cli_exits_two_on_an_unreadable_manifest_before_any_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes | None, error: str
) -> None:
    path, target = tmp_path / "manifest.json", tmp_path / "report.json"
    if content is not None:
        path.write_bytes(content)
    nodes = _deployed_everywhere()
    argv = ["--networks", ALL_NETWORKS, "--manifest", str(path), "--json-out", str(target)]

    assert qn.main(argv, _transport(nodes)) == 2
    assert all(node.requests == [] for node in nodes.values())
    assert not target.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"qualify_network: invalid manifest: {error}: ")
    assert captured.err.endswith("\n")


@pytest.mark.parametrize("network", list(qn.NETWORKS.values()), ids=list(qn.NETWORKS))
def test_a_deployed_dag_passes_the_two_manifest_checks(network: qn.Network) -> None:
    entry = qn.qualify_network(network, _transport({network.rpc: _deployed(network)}), manifest=_dag_manifest())

    assert [check["name"] for check in entry["checks"]] == DAG_CHECKS
    assert all(check["ok"] is True for check in entry["checks"])
    assert entry["qualified"] is True
    assert (entry["chain_id"], entry["rpc"]) == (network.chain_id, "default")
    assert _statuses(entry) == ["deployed"] * 6
    assert _detail(entry, "dag_nodes") == {"nodes": [_node_report(role) for role in DAG_ROLES]}
    assert _detail(entry, "account_init_hash") == _init_hash_report(INIT_HASH)
    assert json.loads(json.dumps(entry, sort_keys=True)) == entry


def test_the_dag_is_read_with_one_code_request_per_node_and_one_init_hash_call() -> None:
    node = _deployed()
    _qualify_dag(node)

    assert len(node.sent("eth_getCode")) == 10
    assert node.sent("eth_getCode")[2:8] == [DAG_ADDRESS[role] for role in DAG_ROLES]
    targets = [qn.P256_PRECOMPILE, qn.P256_PRECOMPILE, DAG_ADDRESS["I"], ARBITRUM.fee_oracle[1]]
    assert [call.get("to") for call in node.sent("eth_call")] == [*targets, None]
    assert node.sent("eth_call")[2] == {"to": DAG_ADDRESS["I"], "data": "0xbce633c5"}
    assert all(params[1] == "latest" for method, params in node.requests if method in ("eth_getCode", "eth_call"))


def test_without_a_manifest_the_report_and_the_requests_are_unchanged() -> None:
    plain, node = FakeNode(), _deployed()
    entry = qn.qualify_network(ARBITRUM, _transport({ARBITRUM.rpc: node}), manifest=None)

    assert entry == _qualify(plain)
    assert [check["name"] for check in entry["checks"]] == CHECKS
    # The same requests in the same order; only the target of the closing probe is drawn afresh for each run.
    assert node.requests[:-1] == plain.requests[:-1]
    for fake in (node, plain):
        (probe,) = _probe_calls(fake)
        assert fake.requests[-1] == ("eth_call", [probe, "latest"])
        assert probe == {"data": qn.call_probe_initcode(fake.probe_targets[0]), "gas": hex(1_000_000)}
    assert not any(call.get("to") == DAG_ADDRESS["I"] for call in node.sent("eth_call"))


@pytest.mark.parametrize("role", DAG_ROLES)
def test_a_partial_deployment_reports_the_missing_node(role: str) -> None:
    node = _deployed()
    _remove(node, role)
    entry = _qualify_dag(node)
    index = DAG_ROLES.index(role)
    expected = [_node_report(other) for other in DAG_ROLES]
    expected[index] = _node_report(role, "missing", b"")

    assert _failed(entry) == (["dag_nodes", "account_init_hash"] if role == "I" else ["dag_nodes"])
    assert entry["qualified"] is False
    assert _statuses(entry) == ["missing" if other == role else "deployed" for other in DAG_ROLES]
    missing = _detail(entry, "dag_nodes")["nodes"][index]
    assert (missing["role"], missing["status"]) == (role, "missing")
    assert (missing["bytes"], missing["found_codehash"]) == (0, None)
    assert _detail(entry, "dag_nodes") == {"nodes": expected}
    assert _detail(entry, "account_init_hash") == _init_hash_report("0x" if role == "I" else INIT_HASH)


def test_a_network_without_the_dag_reports_six_missing_nodes() -> None:
    entry = _qualify_dag(FakeNode())

    assert _qualify(FakeNode())["qualified"] is True
    assert _failed(entry) == ["dag_nodes", "account_init_hash"]
    assert entry["qualified"] is False
    assert _statuses(entry) == ["missing"] * 6
    assert _detail(entry, "account_init_hash") == _init_hash_report("0x")


@pytest.mark.parametrize("drift", DRIFTS)
@pytest.mark.parametrize("role", DAG_ROLES)
def test_bytecode_drift_reports_the_mismatched_node(role: str, drift: Callable[[bytes], bytes]) -> None:
    node = _deployed()
    other = drift(DAG_CODE[role])
    node.code[DAG_ADDRESS[role]] = "0x" + other.hex()
    entry = _qualify_dag(node)
    found = _detail(entry, "dag_nodes")["nodes"][DAG_ROLES.index(role)]

    assert _failed(entry) == ["dag_nodes"]
    assert entry["qualified"] is False
    assert _statuses(entry) == ["mismatch" if item == role else "deployed" for item in DAG_ROLES]
    assert found == _node_report(role, "mismatch", other)
    assert (found["status"], found["bytes"]) == ("mismatch", len(other))
    assert found["found_codehash"] == "0x" + keccak(other).hex()
    assert found["found_codehash"] != found["expected_codehash"] == "0x" + keccak(DAG_CODE[role]).hex()


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Refused("header not found"), "eth_getCode: header not found", id="rpc-error"),
        pytest.param(None, "malformed data result", id="null-result"),
    ],
)
def test_a_dag_code_read_that_errors_is_a_structured_failure(reply: Any, error: str) -> None:
    node = _deployed()
    node.code[DAG_ADDRESS["C"]] = reply
    entry = _qualify_dag(node)

    assert _failed(entry) == ["dag_nodes"]
    assert entry["qualified"] is False
    assert _detail(entry, "dag_nodes") == {"error": error}
    assert node.sent("eth_getCode")[2:5] == [DAG_ADDRESS[role] for role in ("F", "V", "C")]


@pytest.mark.parametrize("reply", INIT_HASH_FAILURES)
def test_a_wrong_init_hash_reply_fails_account_init_hash(reply: str) -> None:
    node = _deployed()
    node.calls[(DAG_ADDRESS["I"], INIT_HASH_SELECTOR)] = reply
    entry = _qualify_dag(node)

    assert _failed(entry) == ["account_init_hash"]
    assert entry["qualified"] is False
    assert _detail(entry, "account_init_hash") == _init_hash_report(reply)
    assert _statuses(entry) == ["deployed"] * 6


def test_an_init_hash_reply_in_upper_case_hex_passes() -> None:
    node = _deployed()
    node.calls[(DAG_ADDRESS["I"], INIT_HASH_SELECTOR)] = "0x" + INIT_HASH[2:].upper()
    entry = _qualify_dag(node)

    assert entry["qualified"] is True
    assert _detail(entry, "account_init_hash") == _init_hash_report(INIT_HASH)


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        pytest.param(Refused("execution reverted"), "eth_call: execution reverted", id="rpc-error"),
        pytest.param(None, "malformed data result", id="null-result"),
    ],
)
def test_an_init_hash_call_that_errors_is_a_structured_failure(reply: Any, error: str) -> None:
    node = _deployed()
    node.calls[(DAG_ADDRESS["I"], INIT_HASH_SELECTOR)] = reply
    entry = _qualify_dag(node)

    assert _failed(entry) == ["account_init_hash"]
    assert entry["qualified"] is False
    assert _detail(entry, "account_init_hash") == {"error": error}


def test_a_manifest_report_on_an_rpc_override_keeps_the_url_out() -> None:
    entry = qn.qualify_network(ARBITRUM, _transport({OVERRIDE_URL: _deployed()}), OVERRIDE_URL, _dag_manifest())

    assert entry["qualified"] is True
    assert entry["rpc"] == "override"
    assert not any(part in json.dumps(entry) for part in ("secret", "rpc.invalid"))


def test_an_unreachable_endpoint_fails_the_manifest_checks_without_leaking_the_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unreachable(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise urllib.error.URLError("connection refused")

    _serve(monkeypatch, unreachable)
    entry = qn.qualify_network(ARBITRUM, rpc_url=OVERRIDE_URL, manifest=_dag_manifest())

    assert _failed(entry) == DAG_CHECKS
    assert _detail(entry, "dag_nodes") == {"error": "eth_getCode: transport failure (URLError)"}
    assert _detail(entry, "account_init_hash") == {"error": "eth_call: transport failure (URLError)"}
    assert not any(part in json.dumps(entry) for part in ("secret", "rpc.invalid"))


def test_build_report_verifies_the_dag_on_every_network() -> None:
    nodes, names = _deployed_everywhere(), list(qn.NETWORKS)
    report = qn.build_report(names, _transport(nodes), manifest=_dag_manifest())

    assert report == qn.build_report(names, _transport(_deployed_everywhere()), None, _dag_manifest())
    assert report["schema"] == "testnet-qualification/2"
    assert report["qualified"] is True
    assert list(report["networks"]) == names
    for entry in report["networks"].values():
        assert [check["name"] for check in entry["checks"]] == DAG_CHECKS
        assert _statuses(entry) == ["deployed"] * 6

    _remove(nodes[BASE.rpc], "V")
    nodes[ETHEREUM.rpc].calls[(DAG_ADDRESS["I"], INIT_HASH_SELECTOR)] = ZERO_WORD
    report = qn.build_report(names, _transport(nodes), manifest=_dag_manifest())
    expected = {"arbitrum-sepolia": [], "base-sepolia": ["dag_nodes"], "ethereum-sepolia": ["account_init_hash"]}
    assert report["qualified"] is False
    assert {name: _failed(entry) for name, entry in report["networks"].items()} == expected
    assert qn.build_report(names, _transport(nodes))["qualified"] is True


def test_qualification_cli_verifies_the_dag_of_a_manifest_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["--networks", ALL_NETWORKS, "--manifest", str(_write_manifest(tmp_path, _dag_manifest()))]

    assert qn.main(argv, _transport(_deployed_everywhere())) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report == qn.build_report(list(qn.NETWORKS), _transport(_deployed_everywhere()), manifest=_dag_manifest())
    assert report["qualified"] is True
    assert captured.out == json.dumps(report, indent=2, sort_keys=True) + "\n"
    for entry in report["networks"].values():
        assert [check["name"] for check in entry["checks"]] == DAG_CHECKS
        assert _statuses(entry) == ["deployed"] * 6
        assert _detail(entry, "account_init_hash") == _init_hash_report(INIT_HASH)
    assert captured.err.splitlines() == [f"{name}: QUALIFIED" for name in qn.NETWORKS]


def test_qualification_cli_exits_one_and_names_the_failed_dag_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    nodes, target = _deployed_everywhere(), tmp_path / "report.json"
    _remove(nodes[BASE.rpc], "I")
    nodes[ETHEREUM.rpc].code[DAG_ADDRESS["R"]] = "0x" + (DAG_CODE["R"] + b"\x00").hex()
    manifest = _write_manifest(tmp_path, _dag_manifest("steps", "Entry"))
    argv = ["--networks", ALL_NETWORKS, "--manifest", str(manifest), "--json-out", str(target)]

    assert qn.main(argv, _transport(nodes)) == 1
    report = json.loads(target.read_text(encoding="utf-8"))
    assert report["qualified"] is False
    assert {name: entry["qualified"] for name, entry in report["networks"].items()} == {
        "arbitrum-sepolia": True,
        "base-sepolia": False,
        "ethereum-sepolia": False,
    }
    assert _statuses(report["networks"]["base-sepolia"]) == ["deployed"] * 4 + ["missing", "deployed"]
    assert _statuses(report["networks"]["ethereum-sepolia"]) == ["deployed"] * 3 + ["mismatch"] + ["deployed"] * 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines() == [
        "arbitrum-sepolia: QUALIFIED",
        "base-sepolia: NOT QUALIFIED (dag_nodes, account_init_hash)",
        "ethereum-sepolia: NOT QUALIFIED (dag_nodes)",
    ]


def test_the_default_http_transport_verifies_the_dag_of_a_manifest_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _serve(monkeypatch, _urlopen(_deployed_everywhere()))
    argv = ["--networks", ALL_NETWORKS, "--manifest", str(_write_manifest(tmp_path, _dag_manifest()))]

    assert qn.main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["qualified"] is True
    assert all(_statuses(entry) == ["deployed"] * 6 for entry in report["networks"].values())


def test_the_candidate_manifest_of_the_repository_is_consistent_with_its_calldata() -> None:
    manifest = json.loads(CANDIDATE_MANIFEST.read_text(encoding="utf-8"))
    steps, dag = manifest["steps"], manifest["nick_dag"]["nodes"]

    assert len(steps) == 6
    assert len(dag) == 6
    assert manifest["deployer"] == mf.NICK == qn.NICK
    for step, node in zip(steps, dag, strict=True):
        assert step["calldata"].startswith("0x" + step["salt"][2:])
        salt = bytes.fromhex(step["salt"][2:])
        initcode = bytes.fromhex(step["calldata"][2:])[len(salt) :]
        assert len(salt) == 32
        assert "0x" + keccak(initcode).hex() == step["initcode_keccak"]
        assert mf.create2_address(mf.NICK, salt, initcode) == step["address"]
        assert mf.create2_address(mf.NICK, salt, initcode) == node["address"]
        assert step["to"] == mf.NICK
        assert (node["contract"], node["salt"], node["initcode_keccak"]) == (
            step["contract"],
            step["salt"],
            step["initcode_keccak"],
        )
    assert [step["role"] for step in steps] == [*DAG_ROLES[:5], "Entry"]
    assert [(node["role"], node["contract"]) for node in dag] == DAG_NODES
    assert manifest["addresses"] == {step["role"]: step["address"] for step in steps}


def test_the_candidate_manifest_of_the_repository_yields_the_six_pinned_nodes() -> None:
    manifest = json.loads(CANDIDATE_MANIFEST.read_text(encoding="utf-8"))
    nodes, account = qn.extract_manifest_nodes(manifest)
    expected = [
        {key: node[key] for key in ("role", "contract", "address", "runtime_codehash")}
        for node in manifest["nick_dag"]["nodes"]
    ]

    assert nodes == expected
    assert [node["role"] for node in nodes] == DAG_ROLES
    assert account == manifest["addresses"]["I"] == nodes[4]["address"]
    assert len({node["address"].lower() for node in nodes}) == 6
    pinned = [step["runtime_codehash"] for step in manifest["steps"]]
    # `steps` pins the same six runtime code hashes as `nick_dag.nodes`, so `steps` alone can back the DAG checks.
    assert pinned == [node["runtime_codehash"] for node in nodes]
    steps_nodes, steps_account = qn.extract_manifest_nodes({"steps": manifest["steps"]})
    assert steps_account == account
    assert len(steps_nodes) == 6
    assert [node["runtime_codehash"] for node in steps_nodes] == pinned
    # A null code hash in `steps` is still refused: the fallback fails closed.
    steps_copy = [dict(step) for step in manifest["steps"]]
    steps_copy[4]["runtime_codehash"] = None
    with pytest.raises(ValueError, match=re.escape("DAG node 4 (I): `runtime_codehash` must be")):
        qn.extract_manifest_nodes({"steps": steps_copy})


#: Source of the account implementation, only read, to cross-check the bound of the diagnostic.
GLAUX_ACCOUNT_SOURCE = Path(__file__).resolve().parents[3] / "src" / "GlauxAccount.sol"
#: Reference price of the probe's own instructions, by name without its size suffix; the account accesses `CALL`,
#: `BALANCE` and `EXTCODEHASH` are left out.
LOCAL_PRICES = {
    "PUSH": 3,
    "DUP": 3,
    "SWAP": 3,
    "GAS": 2,
    "POP": 2,
    "ADD": 3,
    "SUB": 3,
    "MSTORE": 3,
    "SELFBALANCE": 5,
    "ISZERO": 3,
    "JUMPI": 10,
    "JUMPDEST": 1,
}
#: Every other opcode of the probe, by name; `PUSH1` to `PUSH32` and `DUP1` to `DUP16` are decoded apart.
PROBE_OPCODES = {
    0x01: "ADD",
    0x03: "SUB",
    0x15: "ISZERO",
    0x31: "BALANCE",
    0x3F: "EXTCODEHASH",
    0x47: "SELFBALANCE",
    0x50: "POP",
    0x52: "MSTORE",
    0x57: "JUMPI",
    0x5A: "GAS",
    0x5B: "JUMPDEST",
    0x90: "SWAP1",
    0xF1: "CALL",
    0xF3: "RETURN",
}
#: `EXTCODEHASH` of targets that are not empty: a funded account without code, and an account with code.
NON_EMPTY_CODEHASHES = [
    pytest.param(int.from_bytes(keccak(b""), "big"), id="funded-account"),
    pytest.param(int.from_bytes(keccak(b"\x60\x00"), "big"), id="contract"),
]
#: Targets the probe refuses: not 20 bytes, among the low addresses, or the account of the BALANCE window.
UNUSABLE_TARGETS = [
    pytest.param(bytes(20), id="zero"),
    pytest.param((0x100).to_bytes(20, "big"), id="p256-precompile"),
    pytest.param((0xFFFF).to_bytes(20, "big"), id="highest-low-address"),
    pytest.param(bytes.fromhex(qn.CALL_PROBE_COLD_ACCOUNT[2:]), id="cold-account"),
    pytest.param(PROBE_TARGET[:19], id="19-bytes"),
    pytest.param(PROBE_TARGET + b"\x01", id="21-bytes"),
    pytest.param("0x" + PROBE_TARGET.hex(), id="hex-string"),
]
#: Bounds of `GlauxAccount`, written out independently of the module: `CALL_OVERHEAD` for a call to an existing
#: account, `CALL_OVERHEAD_NEW_ACCOUNT` for a value call to an account with no balance and no code.
EXISTING_ACCOUNT_BOUND = 39_456
NEW_ACCOUNT_BOUND = 250_000
#: Projections at the L1 reference: two cold accesses, a value transfer and the local instructions for an existing
#: account; the state-creation call, the cold access of the delegation and the local instructions for a new one.
EXISTING_ACCOUNT_REFERENCE = 2 * 2_600 + 9_000 + 256
NEW_ACCOUNT_REFERENCE = 36_600 + 2_600 + 256
#: Probe windows on networks that price the CALL otherwise: (CALL window delta, BALANCE window delta, exceeded bounds,
#: number of warnings). The CALL window moves the new-account projection only; the BALANCE window moves both, the
#: existing-account one twice (the target and its delegation).
CALL_OVERHEAD_CASES = [
    pytest.param(0, 0, (), 0, id="l1-reference"),
    pytest.param(-25_000, -2_500, (), 0, id="cheaper-schedule"),
    # State creation repriced: a value call to an empty account has its own bound, far above.
    pytest.param(12_500, 0, (), 1, id="repriced-account-creation"),
    pytest.param(0, 2_400, (), 1, id="repriced-cold-access"),
    pytest.param(300, -500, (), 1, id="creation-above-offset-by-cheaper-access"),
    # Existing account: 2 * (2600 + 12500) + 9256 is exactly CALL_OVERHEAD; one more gas per access is above.
    pytest.param(0, 12_500, (), 1, id="existing-account-at-its-bound"),
    pytest.param(0, 12_501, ("existing_account",), 2, id="existing-account-above-its-bound"),
    # New account: 39456 + 210544 is exactly CALL_OVERHEAD_NEW_ACCOUNT; one more gas is above.
    pytest.param(210_544, 0, (), 1, id="new-account-at-its-bound"),
    pytest.param(210_545, 0, ("new_account",), 2, id="new-account-one-gas-above-its-bound"),
    pytest.param(210_545, 12_501, ("existing_account", "new_account"), 4, id="both-bounds-exceeded"),
]


def _expected_overhead(call_delta: int, balance_delta: int) -> dict[str, Any]:
    """Return the `call_overhead` detail for the reference windows moved by these deltas, computed independently."""
    cold = 2_600 + balance_delta
    existing = 2 * cold + 9_000 + 256
    new = 36_600 + call_delta + cold + 256

    def bound(limit: int, projected: int) -> dict[str, Any]:
        status = "exceeds_call_overhead" if projected > limit else "within_call_overhead"
        return {"bound": limit, "projected_gas": projected, "headroom_gas": limit - projected, "status": status}

    existing_account = bound(EXISTING_ACCOUNT_BOUND, existing)
    new_account = bound(NEW_ACCOUNT_BOUND, new)
    exceeded = "exceeds_call_overhead" in (existing_account["status"], new_account["status"])
    return {
        "status": "exceeds_call_overhead" if exceeded else "within_call_overhead",
        "existing_account": existing_account,
        "new_account": new_account,
        "state_creation_call_gas": {"measured": 36_600 + call_delta, "reference": 36_600},
        "cold_access_gas": {"measured": cold, "reference": 2_600},
        "value_transfer_gas": {"reference": 9_000},
        "local_gas": 256,
        "windows": {"call": REFERENCE_WINDOWS[0] + call_delta, "balance": REFERENCE_WINDOWS[1] + balance_delta},
    }


def _unavailable(error: str) -> dict[str, Any]:
    """Return the failed `call_overhead` detail of a probe that yielded no measurement."""
    return {
        "status": "unavailable",
        "existing_account": {"bound": EXISTING_ACCOUNT_BOUND},
        "new_account": {"bound": NEW_ACCOUNT_BOUND},
        "error": error,
    }


def _unavailable_warning(error: str) -> str:
    return (
        f"call_overhead: probe unavailable ({error}); CALL_OVERHEAD and CALL_OVERHEAD_NEW_ACCOUNT are not qualified "
        "on this network"
    )
#: Probe replies that leave the bound unqualified: (reply, error).
CALL_PROBE_FAILURES = [
    pytest.param(Refused("execution reverted"), "eth_call: execution reverted", id="rpc-error"),
    pytest.param(None, "malformed data result", id="null-result"),
    pytest.param("0x", "malformed call probe result", id="empty"),
    pytest.param(ZERO_WORD, "malformed call probe result", id="zero-word"),
    pytest.param("0x" + "00" * 31 + "02", "malformed call probe result", id="other-word"),
    pytest.param(REFERENCE_CALL_PROBE_REPLY + "00" * 32, "malformed call probe result", id="three-words"),
    pytest.param(_probe_reply(0, REFERENCE_WINDOWS[1]), "implausible call probe result", id="empty-call-window"),
    pytest.param(_probe_reply(REFERENCE_WINDOWS[0], 4), "implausible call probe result", id="short-balance-window"),
    pytest.param(_probe_reply(2**255, REFERENCE_WINDOWS[1]), "implausible call probe result", id="huge-call-window"),
    # A node that answers "not empty" to every target, whatever it is, never yields a measurement.
    pytest.param(NOT_EMPTY_REPLY, "call probe target not empty in 3 attempts", id="always-not-empty"),
]


def _jumpdests(code: bytes) -> set[int]:
    """Return the offsets of the `JUMPDEST` instructions of `code`; a `0x5b` inside push data is none."""
    dests: set[int] = set()
    pc = 0
    while pc < len(code):
        if code[pc] == 0x5B:
            dests.add(pc)
        pc += 1 + (code[pc] - 0x5F if 0x60 <= code[pc] <= 0x7F else 0)
    return dests


def _run_probe(code: bytes, codehash: int = 0) -> dict[str, Any]:
    """Run the probe's creation code on symbolic values; return what it calls, reads, stores and returns.

    `GAS` pushes `g0`, `g1`, ..., `SELFBALANCE` pushes `"selfbalance"`, `EXTCODEHASH` pushes `codehash`, and `SUB`
    and `ADD` push `(a, "-", b)` and `(a, "+", b)` with `a` the top of the stack. `local` holds, for each `GAS` read,
    the reference gas of the probe's own instructions since the previous read, this read included; `trace` holds the
    names of the instructions run, in order, and `jumps` the `(destination, condition)` of each `JUMPI`.
    """
    stack: list[Any] = []
    run: dict[str, Any] = {
        "calls": [],
        "balances": [],
        "codehashes": [],
        "memory": {},
        "local": [],
        "trace": [],
        "jumps": [],
    }
    dests = _jumpdests(code)
    local, pc = 0, 0
    while pc < len(code):
        op, pc = code[pc], pc + 1
        if 0x60 <= op <= 0x7F:
            size = op - 0x5F
            name = f"PUSH{size}"
            stack.append(int.from_bytes(code[pc : pc + size], "big"))
            pc += size
        elif 0x80 <= op <= 0x8F:
            name = f"DUP{op - 0x7F}"
            stack.append(stack[-(op - 0x7F)])
        elif op in PROBE_OPCODES:
            name = PROBE_OPCODES[op]
        else:
            raise AssertionError(f"unexpected opcode {op:#04x}")
        run["trace"].append(name)
        local += LOCAL_PRICES.get(name.rstrip("0123456789"), 0)
        if name == "GAS":
            stack.append(f"g{len(run['local'])}")
            run["local"].append(local)
            local = 0
        elif name == "SELFBALANCE":
            stack.append("selfbalance")
        elif name in ("ADD", "SUB"):
            stack.append((stack.pop(), "+" if name == "ADD" else "-", stack.pop()))
        elif name == "SWAP1":
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif name == "POP":
            stack.pop()
        elif name == "MSTORE":
            offset = stack.pop()
            run["memory"][offset] = stack.pop()
        elif name == "CALL":
            gas, to, value, *io = (stack.pop() for _ in range(7))
            run["calls"].append({"gas": gas, "to": to, "value": value, "io": tuple(io)})
            stack.append("success")
        elif name == "BALANCE":
            run["balances"].append(stack.pop())
            stack.append("balance")
        elif name == "EXTCODEHASH":
            run["codehashes"].append(stack.pop())
            stack.append(codehash)
        elif name == "ISZERO":
            stack.append(int(stack.pop() == 0))
        elif name == "JUMPI":
            dest, condition = stack.pop(), stack.pop()
            run["jumps"].append((dest, condition))
            if condition:
                assert dest in dests, f"invalid jump destination {dest:#x}"
                pc = dest
        elif name == "RETURN":
            run["returned"] = (stack.pop(), stack.pop())
            run["stack"], run["trailing"] = stack, code[pc:]
            return run
    raise AssertionError("the probe does not return")


def _draw(monkeypatch: pytest.MonkeyPatch, *targets: bytes) -> list[bytes]:
    """Make the probe draw `targets`, in order, as its fresh targets; return the list of the targets drawn so far."""
    queue = list(targets)
    drawn: list[bytes] = []

    def draw() -> bytes:
        drawn.append(queue.pop(0))
        return drawn[-1]

    monkeypatch.setattr(qn, "_new_call_probe_target", draw)
    return drawn


def _probe_calls(node: FakeNode) -> list[dict[str, Any]]:
    """Return the creation calls of the probe that `node` received, in order."""
    return [call for call in node.sent("eth_call") if "to" not in call]


def test_the_bound_is_the_call_overhead_of_the_account_source() -> None:
    source = GLAUX_ACCOUNT_SOURCE.read_text(encoding="utf-8")
    found = re.search(r"uint256 private constant CALL_OVERHEAD = ([0-9_]+);", source)

    assert found is not None
    assert int(found.group(1).replace("_", "")) == qn.GLAUX_CALL_OVERHEAD == EXISTING_ACCOUNT_BOUND
    # Two cold accesses (the target and its delegation), a value transfer, an account creation, local instructions.
    assert 2 * 2_600 + 9_000 + 25_000 + 256 == qn.GLAUX_CALL_OVERHEAD
    assert (qn.REFERENCE_CREATION_CALL_GAS, qn.REFERENCE_COLD_ACCESS_GAS) == (36_600, 2_600)
    assert (qn.CALL_OVERHEAD_LOCAL_GAS, qn.CALL_STIPEND) == (256, 2_300)
    assert qn.REFERENCE_VALUE_TRANSFER_GAS == 9_000


def test_the_new_account_bound_is_the_one_of_the_account_source() -> None:
    source = GLAUX_ACCOUNT_SOURCE.read_text(encoding="utf-8")
    found = re.search(r"uint256 private constant CALL_OVERHEAD_NEW_ACCOUNT = ([0-9_]+);", source)

    assert found is not None
    assert int(found.group(1).replace("_", "")) == qn.GLAUX_CALL_OVERHEAD_NEW_ACCOUNT == NEW_ACCOUNT_BOUND
    assert qn.GLAUX_CALL_OVERHEAD_NEW_ACCOUNT != qn.GLAUX_CALL_OVERHEAD
    # At the reference pricing an existing account has 25000 gas of headroom, the account creation it never pays.
    assert EXISTING_ACCOUNT_BOUND - EXISTING_ACCOUNT_REFERENCE == 25_000
    assert NEW_ACCOUNT_REFERENCE == EXISTING_ACCOUNT_BOUND
    assert _expected_overhead(0, 0)["existing_account"]["projected_gas"] == EXISTING_ACCOUNT_REFERENCE
    assert _expected_overhead(0, 0)["new_account"]["projected_gas"] == NEW_ACCOUNT_REFERENCE


def test_the_call_probe_code_is_its_disassembly_byte_for_byte() -> None:
    initcode = qn.call_probe_initcode(PROBE_TARGET)
    code = bytes.fromhex(initcode[2:])

    assert initcode.startswith("0x")
    assert code == _call_probe_code(PROBE_TARGET)
    assert len(code) == 120
    # The target is pushed twice, for the CALL and for the guard; the cold account once, for the BALANCE.
    assert qn.CALL_PROBE_TARGET_OFFSETS == (0x0F, 0x4F)
    for offset in qn.CALL_PROBE_TARGET_OFFSETS:
        assert (code[offset - 1], code[offset : offset + 20]) == (0x73, PROBE_TARGET)
    assert code.count(PROBE_TARGET) == 2
    assert (code[0x2F], code[0x30:0x44]) == (0x73, bytes.fromhex(qn.CALL_PROBE_COLD_ACCOUNT[2:]))
    # The guard jumps to the only JUMPDEST, which no push data hides; both replies end in a RETURN.
    assert qn.CALL_PROBE_RETURN_DEST == 0x72
    assert code[0x65:0x68] == bytes([0x60, qn.CALL_PROBE_RETURN_DEST, 0x57])
    assert _jumpdests(code) == {0x72}
    assert (code[0x71], code[-1]) == (0xF3, 0xF3)
    # Another target changes the two pushed targets and nothing else.
    other = bytes.fromhex(qn.call_probe_initcode(PROBE_TARGETS[1])[2:])
    assert other == _call_probe_code(PROBE_TARGETS[1])
    changed = [index for index, (left, right) in enumerate(zip(code, other, strict=True)) if left != right]
    differing = [index for index in range(20) if PROBE_TARGET[index] != PROBE_TARGETS[1][index]]
    assert changed == [offset + index for offset in (0x0F, 0x4F) for index in differing]


def test_the_call_probe_measures_a_value_call_to_a_cold_empty_account_and_a_cold_access() -> None:
    run = _run_probe(bytes.fromhex(qn.call_probe_initcode(PROBE_TARGET)[2:]))
    target, cold = int.from_bytes(PROBE_TARGET, "big"), int(qn.CALL_PROBE_COLD_ACCOUNT, 16)

    # One CALL that sends one wei more than the creation holds, forwards no gas and touches no memory; one BALANCE
    # of another account; one read of the target's code hash.
    assert run["calls"] == [{"gas": 0, "to": target, "value": (1, "+", "selfbalance"), "io": (0, 0, 0, 0)}]
    assert run["balances"] == [cold]
    assert run["codehashes"] == [target]
    assert target != cold
    assert min(target, cold) > 0xFFFF
    # Each window is the gas before minus the gas after; an empty target jumps to the reply with both words.
    assert run["memory"] == {0: ("g0", "-", "g1"), 32: ("g2", "-", "g3")}
    assert run["jumps"] == [(0x72, 1)]
    assert (run["returned"], run["stack"], run["trailing"]) == ((0, 64), [], b"")
    # The probe's own instructions inside each window: after g0 up to g1, after g2 up to g3.
    assert (run["local"][1], run["local"][3]) == (23, 5)
    assert (qn.PROBE_CALL_WINDOW_LOCAL_GAS, qn.PROBE_BALANCE_WINDOW_LOCAL_GAS) == (23, 5)
    # The returned "code" cannot start with 0xEF, which a creation refuses.
    assert bytes.fromhex(REFERENCE_CALL_PROBE_REPLY[2:])[0] == 0


def test_the_value_is_computed_before_the_windows_and_the_guard_runs_after_them() -> None:
    trace = _run_probe(bytes.fromhex(qn.call_probe_initcode(PROBE_TARGET)[2:]))["trace"]
    reads = [index for index, name in enumerate(trace) if name == "GAS"]

    assert len(reads) == 4
    # Before the CALL window: SELFBALANCE + 1, and nothing else.
    assert trace[: reads[0]] == ["SELFBALANCE", "PUSH1", "ADD"]
    # The CALL window: eight instructions, the value only copied by a DUP6, priced like the PUSH1 it stands for.
    assert trace[reads[0] + 1 : reads[1]] == ["PUSH1"] * 4 + ["DUP6", "PUSH20", "PUSH1", "CALL"]
    assert LOCAL_PRICES["DUP"] == LOCAL_PRICES["PUSH"]
    assert trace[reads[1] + 1 : reads[2]] == ["SWAP1", "POP", "SWAP1", "SUB", "PUSH1", "MSTORE"]
    # The BALANCE window.
    assert trace[reads[2] + 1 : reads[3]] == ["PUSH20", "BALANCE"]
    # The EXTCODEHASH guard runs once, after the last window closed: it cannot warm the target or add to a window.
    assert trace[reads[3] + 1 :] == [
        *("SWAP1", "POP", "SWAP1", "SUB", "PUSH1", "MSTORE"),
        *("POP", "PUSH20", "EXTCODEHASH", "ISZERO", "PUSH1", "JUMPI"),
        *("JUMPDEST", "PUSH1", "PUSH1", "RETURN"),
    ]
    assert trace.count("EXTCODEHASH") == 1


@pytest.mark.parametrize("codehash", NON_EMPTY_CODEHASHES)
def test_the_call_probe_returns_the_not_empty_word_for_a_target_that_is_not_empty(codehash: int) -> None:
    run = _run_probe(bytes.fromhex(qn.call_probe_initcode(PROBE_TARGET)[2:]), codehash)

    assert codehash != 0
    assert run["codehashes"] == [int.from_bytes(PROBE_TARGET, "big")]
    assert run["jumps"] == [(0x72, 0)]
    # The word 1 overwrites the CALL window and is returned alone: 32 bytes that start with 0x00.
    assert qn.CALL_PROBE_NOT_EMPTY == 1
    assert run["memory"] == {0: 1, 32: ("g2", "-", "g3")}
    assert (run["returned"], run["stack"]) == ((0, 32), [])
    assert run["trailing"] == bytes([0x5B, 0x60, 0x40, 0x60, 0x00, 0xF3])
    assert bytes.fromhex(NOT_EMPTY_REPLY[2:]) == (1).to_bytes(32, "big")


@pytest.mark.parametrize("target", UNUSABLE_TARGETS)
def test_the_call_probe_refuses_a_target_that_is_not_a_fresh_high_address(target: Any) -> None:
    with pytest.raises(ValueError, match="the call probe target must be 20 bytes above the precompiles"):
        qn.call_probe_initcode(target)


def test_the_lowest_usable_target_is_just_above_the_low_addresses() -> None:
    lowest = (0x10000).to_bytes(20, "big")

    assert qn.CALL_PROBE_MIN_TARGET == 0x10000
    assert bytes.fromhex(qn.call_probe_initcode(lowest)[2:]) == _call_probe_code(lowest)


def test_each_call_probe_target_is_a_fresh_random_address_above_the_low_addresses() -> None:
    targets = [qn._new_call_probe_target() for _ in range(32)]

    assert len(set(targets)) == 32
    assert all(isinstance(target, bytes) and len(target) == 20 for target in targets)
    assert all(int.from_bytes(target, "big") > 0xFFFF for target in targets)
    assert all(target.hex() != qn.CALL_PROBE_COLD_ACCOUNT[2:] for target in targets)


def test_an_unusable_random_draw_is_drawn_again(monkeypatch: pytest.MonkeyPatch) -> None:
    cold = bytes.fromhex(qn.CALL_PROBE_COLD_ACCOUNT[2:])
    draws = iter([bytes(20), (0xFFFF).to_bytes(20, "big"), cold, PROBE_TARGET])
    sizes: list[int] = []

    def token_bytes(size: int) -> bytes:
        sizes.append(size)
        return next(draws)

    monkeypatch.setattr(qn.secrets, "token_bytes", token_bytes)

    assert qn._new_call_probe_target() == PROBE_TARGET
    assert sizes == [20] * 4


def test_a_source_of_unusable_draws_leaves_the_call_overhead_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(qn.secrets, "token_bytes", bytes)
    node = FakeNode()
    entry = _qualify(node)
    error = "no usable call probe target"

    # An unknown pricing is not a qualified one.
    assert entry["qualified"] is False
    assert _failed(entry) == ["call_overhead"]
    assert _detail(entry, "call_overhead") == _unavailable(error)
    assert entry["warnings"] == [_unavailable_warning(error)]
    assert (_probe_calls(node), node.probe_targets) == ([], [])


def test_the_call_probe_is_one_read_only_creation_call_after_the_checks() -> None:
    node = FakeNode()
    _qualify(node)
    method, (transaction, block) = node.requests[-1]

    assert (method, block) == ("eth_call", "latest")
    assert transaction == {"data": transaction["data"], "gas": hex(1_000_000)}
    assert len(node.probe_targets) == 1
    assert transaction["data"] == qn.call_probe_initcode(node.probe_targets[0])
    assert int.from_bytes(node.probe_targets[0], "big") > 0xFFFF
    assert _probe_calls(node) == [transaction]
    assert not any(name.startswith("eth_send") for name, _ in node.requests)


def test_each_run_draws_a_new_target_and_reports_the_same_entry() -> None:
    first, second = FakeNode(), FakeNode()

    assert _qualify(first) == _qualify(second)
    assert len(first.probe_targets) == len(second.probe_targets) == 1
    assert first.probe_targets != second.probe_targets


@pytest.mark.parametrize(("call_delta", "status"), [(0, "within_call_overhead"), (210_545, "exceeds_call_overhead")])
def test_a_non_empty_target_is_retried_with_a_fresh_one(
    monkeypatch: pytest.MonkeyPatch, call_delta: int, status: str
) -> None:
    funded, fresh = PROBE_TARGETS[0], PROBE_TARGETS[1]
    drawn = _draw(monkeypatch, funded, fresh)
    node = FakeNode()
    node.funded.add(funded)
    windows = (REFERENCE_WINDOWS[0] + call_delta, REFERENCE_WINDOWS[1])
    node.call_probe = _probe_reply(*windows)
    entry = _qualify(node)

    assert node.probe_targets == drawn == [funded, fresh]
    assert [call["data"] for call in _probe_calls(node)] == [qn.call_probe_initcode(target) for target in drawn]
    assert _detail(entry, "call_overhead")["status"] == status
    assert entry["qualified"] is (status == "within_call_overhead")
    assert (_detail(entry, "call_overhead"), entry["warnings"]) == qn.assess_call_overhead(*windows)
    assert not any(target.hex() in json.dumps(entry).lower() for target in drawn)


@pytest.mark.parametrize("call_delta", [0, -25_000, 12_500, 210_545])
def test_a_target_that_is_never_empty_leaves_the_call_overhead_unavailable(
    monkeypatch: pytest.MonkeyPatch, call_delta: int
) -> None:
    drawn = _draw(monkeypatch, *PROBE_TARGETS)
    node = FakeNode()
    node.funded.update(PROBE_TARGETS)
    node.call_probe = _probe_reply(REFERENCE_WINDOWS[0] + call_delta, REFERENCE_WINDOWS[1])
    entry = _qualify(node)
    error = "call probe target not empty in 3 attempts"

    # Three fresh targets, all non-empty: no window is assessed and the diagnostic is never "within".
    assert qn.CALL_PROBE_ATTEMPTS == 3
    assert node.probe_targets == drawn == PROBE_TARGETS[:3]
    assert entry["qualified"] is False
    assert _failed(entry) == ["call_overhead"]
    assert _detail(entry, "call_overhead") == _unavailable(error)
    assert entry["warnings"] == [_unavailable_warning(error)]
    assert not any(target.hex() in json.dumps(entry).lower() for target in PROBE_TARGETS)


def test_an_rpc_error_that_echoes_the_probe_is_scrubbed_of_its_target(monkeypatch: pytest.MonkeyPatch) -> None:
    drawn = _draw(monkeypatch, PROBE_TARGET)
    # The address echoed in upper case, the creation code in lower case: the target is scrubbed in either case.
    echo = f"execution reverted at 0x{PROBE_TARGET.hex().upper()} for {qn.call_probe_initcode(PROBE_TARGET)}"
    node = FakeNode()
    node.call_probe = Refused(echo)
    entry = _qualify(node)
    diagnostic = _detail(entry, "call_overhead")

    # A transport failure is not retried: only a reply that says "not empty" draws another target.
    assert node.probe_targets == drawn == [PROBE_TARGET]
    assert diagnostic["status"] == "unavailable"
    assert entry["qualified"] is False
    assert diagnostic["error"].startswith("eth_call: execution reverted at 0x<target> for 0x")
    assert diagnostic["error"].count("<target>") == 3
    assert PROBE_TARGET.hex() not in json.dumps(entry).lower()


def test_the_report_never_contains_a_call_probe_target(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    funded, fresh = PROBE_TARGETS[0], PROBE_TARGETS[1]
    nodes = _healthy()
    for node in nodes.values():
        node.funded.add(funded)
    draws = iter([funded, fresh] * len(nodes))
    monkeypatch.setattr(qn.secrets, "token_bytes", lambda size: next(draws))

    assert qn.main(["--networks", ALL_NETWORKS], _transport(nodes)) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert all(node.probe_targets == [funded, fresh] for node in nodes.values())
    assert all(target.hex() not in (captured.out + captured.err).lower() for target in (funded, fresh))
    for entry in report["networks"].values():
        assert set(_detail(entry, "call_overhead")) == {
            "status",
            "existing_account",
            "new_account",
            "state_creation_call_gas",
            "cold_access_gas",
            "value_transfer_gas",
            "local_gas",
            "windows",
        }
        assert _detail(entry, "call_overhead")["status"] == "within_call_overhead"
    # Other targets, drawn at random, yield the same document.
    monkeypatch.setattr(qn.secrets, "token_bytes", lambda size: PROBE_TARGETS[2])
    assert qn.build_report(list(qn.NETWORKS), _transport(_healthy())) == report


@pytest.mark.parametrize(("call_delta", "balance_delta", "exceeded", "warnings"), CALL_OVERHEAD_CASES)
def test_the_call_overhead_check_compares_each_projection_with_its_bound(
    call_delta: int, balance_delta: int, exceeded: tuple[str, ...], warnings: int
) -> None:
    node = FakeNode()
    windows = (REFERENCE_WINDOWS[0] + call_delta, REFERENCE_WINDOWS[1] + balance_delta)
    node.call_probe = _probe_reply(*windows)
    entry = _qualify(node)
    expected = _expected_overhead(call_delta, balance_delta)

    # The check is the last one and fails exactly when a bound is exceeded.
    assert [check["name"] for check in entry["checks"]] == CHECKS
    assert _detail(entry, "call_overhead") == expected
    paths = ("existing_account", "new_account")
    assert tuple(name for name in paths if expected[name]["headroom_gas"] < 0) == exceeded
    assert entry["qualified"] is (not exceeded)
    assert _failed(entry) == (["call_overhead"] if exceeded else [])
    assert expected["status"] == ("exceeds_call_overhead" if exceeded else "within_call_overhead")
    assert len(entry["warnings"]) == warnings
    assert all(warning.startswith("call_overhead: ") for warning in entry["warnings"])
    names = {"existing_account": "CALL_OVERHEAD", "new_account": "CALL_OVERHEAD_NEW_ACCOUNT"}
    for name in exceeded:
        projected, bound = expected[name]["projected_gas"], expected[name]["bound"]
        assert any(
            f"exceeds GlauxAccount.{names[name]} ({bound}) by {projected - bound} gas" in warning
            for warning in entry["warnings"]
        )
    assert qn.assess_call_overhead(*windows) == (_detail(entry, "call_overhead"), entry["warnings"])


def test_a_value_call_to_an_empty_account_is_held_to_the_new_account_bound() -> None:
    # 12500 gas above the existing-account bound, 198044 below the new-account bound: qualified.
    node = FakeNode()
    node.call_probe = _probe_reply(REFERENCE_WINDOWS[0] + 12_500, REFERENCE_WINDOWS[1])
    detail = _detail(_qualify(node), "call_overhead")

    assert detail["new_account"] == {
        "bound": 250_000,
        "projected_gas": 51_956,
        "headroom_gas": 198_044,
        "status": "within_call_overhead",
    }
    assert detail["existing_account"]["projected_gas"] == EXISTING_ACCOUNT_REFERENCE
    assert detail["status"] == "within_call_overhead"


def test_a_repriced_account_creation_is_warned_about_in_the_report_and_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    nodes = _healthy()
    nodes[ETHEREUM.rpc].call_probe = _probe_reply(REFERENCE_WINDOWS[0] + 12_500, REFERENCE_WINDOWS[1])

    assert qn.main(["--networks", ALL_NETWORKS], _transport(nodes)) == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    warnings = report["networks"]["ethereum-sepolia"]["warnings"]
    assert report["qualified"] is True
    assert warnings == [
        "call_overhead: a CALL with value to a cold empty account costs 49100 gas, 12500 above the L1 reference of "
        "36600 (34.2%): state creation or access is repriced on this network",
    ]
    assert [name for name, entry in report["networks"].items() if entry["warnings"]] == ["ethereum-sepolia"]
    assert captured.err.splitlines() == [
        "arbitrum-sepolia: QUALIFIED",
        "base-sepolia: QUALIFIED",
        "ethereum-sepolia: QUALIFIED",
        *(f"ethereum-sepolia: WARNING {warning}" for warning in warnings),
    ]


def test_an_exceeded_bound_disqualifies_the_network_and_fails_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    nodes = _healthy()
    nodes[ETHEREUM.rpc].call_probe = _probe_reply(REFERENCE_WINDOWS[0] + 210_545, REFERENCE_WINDOWS[1])

    assert qn.main(["--networks", ALL_NETWORKS], _transport(nodes)) == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    warnings = report["networks"]["ethereum-sepolia"]["warnings"]
    assert report["qualified"] is False
    assert {name: entry["qualified"] for name, entry in report["networks"].items()} == {
        "arbitrum-sepolia": True,
        "base-sepolia": True,
        "ethereum-sepolia": False,
    }
    assert warnings == [
        "call_overhead: a CALL with value to a cold empty account costs 247145 gas, 210545 above the L1 reference of "
        "36600 (575.3%): state creation or access is repriced on this network",
        "call_overhead: the projected CALL overhead of 250001 gas for a value call to an empty account exceeds "
        "GlauxAccount.CALL_OVERHEAD_NEW_ACCOUNT (250000) by 1 gas: a call's minCallGas is not guaranteed on this "
        "network",
    ]
    assert captured.err.splitlines() == [
        "arbitrum-sepolia: QUALIFIED",
        "base-sepolia: QUALIFIED",
        "ethereum-sepolia: NOT QUALIFIED (call_overhead)",
        *(f"ethereum-sepolia: WARNING {warning}" for warning in warnings),
    ]


def test_an_exceeded_existing_account_bound_is_named_in_its_warning() -> None:
    node = FakeNode()
    node.call_probe = _probe_reply(REFERENCE_WINDOWS[0], REFERENCE_WINDOWS[1] + 12_501)
    entry = _qualify(node)

    assert entry["qualified"] is False
    assert _failed(entry) == ["call_overhead"]
    assert entry["warnings"][-1] == (
        "call_overhead: the projected CALL overhead of 39458 gas for a call to an existing account exceeds "
        "GlauxAccount.CALL_OVERHEAD (39456) by 2 gas: a call's minCallGas is not guaranteed on this network"
    )


@pytest.mark.parametrize(("reply", "error"), CALL_PROBE_FAILURES)
def test_a_call_probe_that_fails_is_reported_unavailable_and_disqualifies(reply: Any, error: str) -> None:
    node = FakeNode()
    node.call_probe = reply
    entry = _qualify(node)

    assert entry["qualified"] is False
    assert _failed(entry) == ["call_overhead"]
    assert _detail(entry, "call_overhead") == _unavailable(error)
    assert entry["warnings"] == [_unavailable_warning(error)]


def test_an_unavailable_probe_fails_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    nodes = _healthy()
    nodes[BASE.rpc].call_probe = Refused("execution reverted")

    assert qn.main(["--networks", ALL_NETWORKS], _transport(nodes)) == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["qualified"] is False
    assert [name for name, entry in report["networks"].items() if not entry["qualified"]] == ["base-sepolia"]
    assert "base-sepolia: NOT QUALIFIED (call_overhead)" in captured.err.splitlines()


@pytest.mark.parametrize("windows", [(True, 2_605), (34_323, None), (34_323.0, 2_605), (34_323, 10**8)])
def test_assess_call_overhead_refuses_a_window_that_is_not_a_gas_amount(windows: tuple[Any, Any]) -> None:
    with pytest.raises(ValueError, match="implausible call probe result"):
        qn.assess_call_overhead(*windows)


def test_an_unreachable_endpoint_leaves_the_call_overhead_unqualified_without_leaking_the_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unreachable(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        raise urllib.error.URLError(f"cannot reach {OVERRIDE_URL}")

    _serve(monkeypatch, unreachable)
    entry = qn.qualify_network(ARBITRUM, rpc_url=OVERRIDE_URL)

    assert _detail(entry, "call_overhead")["error"] == "eth_call: transport failure (URLError)"
    assert entry["qualified"] is False
    assert len(entry["warnings"]) == 1
    assert not any(part in json.dumps(entry) for part in ("secret", "rpc.invalid", "https://"))
