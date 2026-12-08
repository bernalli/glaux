"""Offline tests of the CREATE2 deployment manifest and of the testnet qualification.

The manifest tests build minimal Forge artifacts in a temporary directory. The qualification tests answer every
JSON-RPC request from an in-memory node, either through the injected transport or underneath `http_rpc_call`.
A fixture refuses any real network access.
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
#: Contract -> (AST id, {declaration AST id: (immutable name, role written in, slot indices)}).
LAYOUT: dict[str, tuple[int, dict[int, tuple[str, str, tuple[int, ...]]]]] = {
    "GlauxChecks": (100, {101: ("P256_SOFT", "F", (0,)), 102: ("SLH_VERIFIER", "V", (1,))}),
    "GlauxCold": (200, {201: ("P256_SOFT", "F", (0, 3)), 202: ("CHECKS", "C", (1,)), 203: ("SELF", "R", (2,))}),
}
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
    """Return the keccak256 of the runtime of `contract` with its address immutables written in, as `0x` hex."""
    runtime, starts = _template(contract)
    code = bytearray(runtime)
    for _, role, indices in LAYOUT[contract][1].values():
        for index in indices:
            start = starts[index]
            code[start : start + 32] = _word(addresses[role])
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
    assert artifacts["P256Verifier"].immutables == {}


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
    pins = result["pins"]
    expected = {
        "F": pins["P256_SOFT_HASH"]["value"],
        "V": pins["SLH_VERIFIER_HASH"]["value"],
        "C": pins["CHECKS_HASH"]["value"],
        "R": pins["COLD_HASH"]["value"],
        "I": None,
        "Entry": None,
    }

    assert {step["role"]: step["runtime_codehash"] for step in result["steps"]} == expected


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

    A reply set to a `Refused` instance is raised instead of returned.
    """

    def __init__(self, network: qn.Network = ARBITRUM) -> None:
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
        """Answer an `eth_call` to the precompile or to the fee oracle; any other address has no code."""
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
