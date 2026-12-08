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
]
CHAIN_CODE = Path(__file__).resolve().parents[3] / "test" / "base" / "ChainCode.sol"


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
    contracts to an `eth_call`, by `(address, calldata)`.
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
            reply = self._call(params[0]["to"], params[0]["data"])
        elif method == "eth_getLogs":
            reply = self.logs(int(params[0]["toBlock"], 16) - int(params[0]["fromBlock"], 16) + 1)
        else:
            raise Refused(f"the method {method} does not exist")
        if isinstance(reply, Refused):
            raise reply
        return reply

    def _call(self, to: str, data: str) -> Any:
        """Answer an `eth_call` listed in `calls`, to the precompile or to the fee oracle; any other finds no code."""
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
def test_a_healthy_network_passes_all_nine_checks(network: qn.Network) -> None:
    entry = _qualify(FakeNode(network), network)

    assert len(CHECKS) == 9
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

    probes = [call["data"] for call in node.sent("eth_call") if call["to"] == qn.P256_PRECOMPILE]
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
    (call,) = [call for call in node.sent("eth_call") if call["to"] == address]
    assert call["data"].startswith(selector)


def test_the_op_fee_oracle_is_asked_for_the_fee_of_a_sample_payload() -> None:
    node = FakeNode(BASE)
    _qualify(node, BASE)

    (call,) = [call for call in node.sent("eth_call") if call["to"] == BASE.fee_oracle[1]]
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
    assert all(call["to"] == qn.P256_PRECOMPILE for call in node.sent("eth_call"))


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


def test_build_report_is_deterministic_and_qualifies_only_when_every_network_does() -> None:
    nodes = _healthy()
    names = list(qn.NETWORKS)
    report = qn.build_report(names, _transport(nodes))

    assert report == qn.build_report(names, _transport(_healthy()))
    assert report["schema"] == "testnet-qualification/1"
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
    logs = json.loads(captured.out)["networks"]["arbitrum-sepolia"]["checks"][-1]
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
    redacted = "bad request to <redacted>; param <redacted> on /v2/<redacted> is rate limited"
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


@pytest.mark.parametrize(("url", "message", "scrubbed", "gone"), SCRUBBED)
def test_scrub_url_redacts_the_credentials_and_path_keys_of_the_url(
    url: str, message: str, scrubbed: str, gone: tuple[str, ...]
) -> None:
    result = qn._scrub_url(message, url)

    assert result == scrubbed
    assert not any(part in result for part in gone)
    assert qn._scrub_url(f"cannot reach {url}", url) == "cannot reach <redacted>"


@pytest.mark.parametrize(("url", "message", "scrubbed"), SHORT_CREDENTIALS)
def test_scrub_url_redacts_a_short_credential_without_rewriting_the_placeholder(
    url: str, message: str, scrubbed: str
) -> None:
    result = qn._scrub_url(message, url)

    assert result == scrubbed
    assert qn._scrub_url(result, url) == scrubbed
    assert result.replace("<redacted>", "").count("<") == result.replace("<redacted>", "").count(">") == 0
    assert qn._scrub_url(f"cannot reach {url}", url) == "cannot reach <redacted>"
    assert qn._scrub_url(f"cannot reach {url.upper()}", url) == "cannot reach <redacted>"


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
    assert [call["to"] for call in node.sent("eth_call")] == targets
    assert node.sent("eth_call")[2] == {"to": DAG_ADDRESS["I"], "data": "0xbce633c5"}
    assert all(params[1] == "latest" for method, params in node.requests if method in ("eth_getCode", "eth_call"))


def test_without_a_manifest_the_report_and_the_requests_are_unchanged() -> None:
    plain, node = FakeNode(), _deployed()
    entry = qn.qualify_network(ARBITRUM, _transport({ARBITRUM.rpc: node}), manifest=None)

    assert entry == _qualify(plain)
    assert [check["name"] for check in entry["checks"]] == CHECKS
    assert node.requests == plain.requests
    assert not any(call["to"] == DAG_ADDRESS["I"] for call in node.sent("eth_call"))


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
    assert report["schema"] == "testnet-qualification/1"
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
