"""Exercise the code-hash pin gate on synthetic Forge builds written to a temporary root."""

import io
import json
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import check_checks_hash as gate
from Crypto.Hash import keccak

REPO = Path(__file__).resolve().parents[2]
REPO_CONFIG = Path(__file__).with_name("checks_hash_config.json")
PRE = {role: f"0x{0xA003 + index:040x}" for index, role in enumerate(gate.ROLES)}
CANON = {role: "0x" + (bytes([0x51 + index]) * 20).hex() for index, role in enumerate(gate.ROLES)}
SOURCES = {
    "P256Verifier": "lib/p256-verifier/src/P256Verifier.sol",
    "GlauxSlhVerifier": "src/GlauxSlhVerifier.sol",
    "GlauxChecks": "src/GlauxChecks.sol",
    "GlauxCold": "src/GlauxCold.sol",
    "GlauxAccount": "src/GlauxAccount.sol",
}
ENTRY = "src/GlauxEntry.sol"
BRIDGE = "src/lib/GlauxChecksBridge.sol"
NODE_IDS = {
    "checks_unit": 1,
    "checks": 2,
    "checks_f": 3,
    "checks_v": 4,
    "bridge_unit": 10,
    "bridge": 11,
    "bridge_c": 12,
    "cold_unit": 20,
    "cold_import": 21,
    "cold": 22,
    "cold_f": 23,
    "cold_r": 24,
    "account_x": 30,
    # Emitted only when the tree includes the full DAG (`include_entry`).
    "account_unit": 40,
    "account_import": 41,
    "account": 42,
    "account_f": 43,
    "account_r": 44,
    "account_init": 45,
    "entry_unit": 50,
    "entry": 51,
    "entry_i": 52,
    "entry_init": 53,
}


def digest(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def hex0x(data: bytes) -> str:
    return "0x" + data.hex()


def word(address: str) -> bytes:
    return bytes.fromhex(address[2:]).rjust(32, b"\0")


def source_unit(path, node_id, nodes):
    return {"nodeType": "SourceUnit", "id": node_id, "absolutePath": path, "nodes": nodes}


def contract(node_id, name, bases, members):
    return {
        "nodeType": "ContractDefinition",
        "id": node_id,
        "name": name,
        "linearizedBaseContracts": bases,
        "nodes": members,
    }


def immutable(node_id, name, scope, type_string="address"):
    return {
        "nodeType": "VariableDeclaration",
        "id": node_id,
        "name": name,
        "scope": scope,
        "stateVariable": True,
        "mutability": "immutable",
        "typeDescriptions": {"typeString": type_string},
    }


def lock_entry(doc, name):
    return next(entry for entry in doc["contracts"] if entry["name"] == name)


class Tree:
    """A synthetic build, lock, source tree and configuration under one root.

    Creation and runtime codes are short byte strings with the same structure as
    solc output: zero immutable slots in the runtime template and the pinned
    hashes as literals of the creation code. `leak` appends a pin to a runtime
    template and `omit` drops a pin from a creation code.
    """

    def __init__(self, root: Path, addresses: dict[str, str], canonical: bool = False):
        self.root = root
        self.addresses = addresses
        self.canonical = canonical
        self.shift = 0
        self.bridge_shift = 0
        self.leak: set[tuple[str, str]] = set()
        self.omit: set[tuple[str, str]] = set()
        self.account_tail = b""
        self.build_info = True
        self.artifact_ast = False
        self.include_entry = False
        self.pins: dict[str, bytes] = {}
        self.config = {
            "version": 1,
            "lock": "codehash.lock",
            "out": "out",
            "addresses": {"pre_canonical": dict(PRE)},
            "immutables": json.loads(json.dumps(gate.DEFAULT_IMMUTABLES)),
            "fixture_literals": {},
        }

    def put(self, rel: str, value) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value, indent=1), encoding="utf-8")

    def ids(self, shift: int) -> dict[str, int]:
        return {key: value + shift for key, value in NODE_IDS.items()}

    def asts(self) -> dict[str, dict]:
        n, m = self.ids(self.shift), self.ids(self.shift + self.bridge_shift)
        checks_members = [
            immutable(n["checks_f"], "P256_SOFT", n["checks"]),
            immutable(n["checks_v"], "SLH_VERIFIER", n["checks"]),
        ]
        bridge_members = [immutable(m["bridge_c"], "CHECKS", m["bridge"])]
        cold_members = [immutable(n["cold_f"], "P256_SOFT", n["cold"]), immutable(n["cold_r"], "SELF", n["cold"])]
        units = {
            SOURCES["GlauxChecks"]: source_unit(
                SOURCES["GlauxChecks"],
                n["checks_unit"],
                [contract(n["checks"], "GlauxChecks", [n["checks"]], checks_members)],
            ),
            BRIDGE: source_unit(
                BRIDGE, m["bridge_unit"], [contract(m["bridge"], "GlauxChecksBridge", [m["bridge"]], bridge_members)]
            ),
            SOURCES["GlauxCold"]: source_unit(
                SOURCES["GlauxCold"],
                n["cold_unit"],
                [
                    {"nodeType": "ImportDirective", "id": n["cold_import"], "absolutePath": BRIDGE},
                    contract(n["cold"], "GlauxCold", [n["cold"], n["bridge"]], cold_members),
                ],
            ),
        }
        if self.include_entry:
            account_members = [
                immutable(n["account_f"], "P256_SOFT", n["account"]),
                immutable(n["account_r"], "COLD", n["account"]),
                immutable(n["account_init"], "INIT_HASH", n["account"], "bytes32"),
            ]
            entry_members = [
                immutable(n["entry_i"], "IMPL", n["entry"]),
                immutable(n["entry_init"], "INIT_HASH", n["entry"], "bytes32"),
            ]
            units[SOURCES["GlauxAccount"]] = source_unit(
                SOURCES["GlauxAccount"],
                n["account_unit"],
                [
                    {"nodeType": "ImportDirective", "id": n["account_import"], "absolutePath": BRIDGE},
                    contract(n["account"], "GlauxAccount", [n["account"], m["bridge"]], account_members),
                ],
            )
            units[ENTRY] = source_unit(
                ENTRY, n["entry_unit"], [contract(n["entry"], "GlauxEntry", [n["entry"]], entry_members)]
            )
        return units

    def write(self) -> None:
        shutil.rmtree(self.root / "out", ignore_errors=True)
        n = self.ids(self.shift)
        layouts = {
            "GlauxChecks": (b"\x60\x02", [(n["checks_f"], "F"), (n["checks_v"], "V")]),
            # The curve backend is read twice: one immutable with two slots.
            "GlauxCold": (
                b"\x60\x03",
                [(n["cold_f"], "F"), (n["bridge_c"], "C"), (n["cold_r"], "R"), (n["cold_f"], "F")],
            ),
            "GlauxAccount": (b"\x60\x04", [(n["account_x"], None)]),
        }
        if self.include_entry:
            # The full DAG materializes the account runtime: P256_SOFT, COLD, CHECKS and INIT_HASH.
            layouts["GlauxAccount"] = (
                b"\x60\x04",
                [(n["account_f"], "F"), (n["account_r"], "R"), (n["bridge_c"], "C"), (n["account_init"], None)],
            )
        hashed = {name: pin for pin, (name, _, _) in gate.PINS.items()}
        # Fixed-code verifiers: no immutable, one zero word that a test can claim as a slot.
        templates = {
            "P256Verifier": b"\x60\x01\x5b\xfe" + bytes(32) + b"p256 verifier",
            "GlauxSlhVerifier": b"\x60\x05\x5b\xfe" + bytes(32) + b"slh verifier",
        }
        refs: dict[str, dict] = {}
        pins: dict[str, bytes] = {}
        for name in gate.FIXED:
            templates[name] += b"".join(pins[pin] for owner, pin in sorted(self.leak) if owner == name)
            refs[name] = {}
            pins[hashed[name]] = digest(templates[name])
        for name in gate.CORE:
            prefix, layout = layouts[name]
            tail = b"".join(pins[pin] for owner, pin in sorted(self.leak) if owner == name)
            if name == "GlauxAccount":
                tail += self.account_tail
            templates[name] = prefix + bytes(32 * len(layout)) + tail
            refs[name] = {}
            for index, (ref, _) in enumerate(layout):
                refs[name].setdefault(str(ref), []).append({"start": len(prefix) + 32 * index, "length": 32})
            if name in hashed:
                runtime = prefix + b"".join(word(self.addresses[role]) for _, role in layout) + tail
                pins[hashed[name]] = digest(runtime)
        creations = {name: b"\x60\x80" + templates[name] for name in gate.FIXED}
        for name in gate.CORE:
            embedded = [
                pins[pin]
                for pin, (_, _, owners) in gate.PINS.items()
                if name in owners and (name, pin) not in self.omit
            ]
            creations[name] = b"\x60\x80" + b"".join(embedded) + b"\xfe"
        self.pins = pins

        asts = self.asts()
        for name in gate.CONTRACTS:
            doc = {
                "abi": [],
                "bytecode": {"object": hex0x(creations[name]), "linkReferences": {}},
                "deployedBytecode": {
                    "object": hex0x(templates[name]),
                    "linkReferences": {},
                    "immutableReferences": refs[name],
                },
                "metadata": {"settings": {"compilationTarget": {SOURCES[name]: name}}},
            }
            if self.artifact_ast and SOURCES[name] in asts:
                doc["ast"] = asts[SOURCES[name]]
            self.put(f"out/{name}.sol/{name}.json", doc)
        if self.include_entry:
            # IMPL and INIT_HASH: two zeroed 32-byte slots.
            templates["GlauxEntry"] = b"\x60\x06" + bytes(64) + b"\xfe"
            refs["GlauxEntry"] = {
                str(n["entry_i"]): [{"start": 2, "length": 32}],
                str(n["entry_init"]): [{"start": 34, "length": 32}],
            }
            entry_doc = {
                "abi": [],
                "bytecode": {"object": hex0x(b"\x60\x80\x60\x06\xfe"), "linkReferences": {}},
                "deployedBytecode": {
                    "object": hex0x(templates["GlauxEntry"]),
                    "linkReferences": {},
                    "immutableReferences": refs["GlauxEntry"],
                },
                "metadata": {"settings": {"compilationTarget": {ENTRY: "GlauxEntry"}}},
            }
            if self.artifact_ast:
                entry_doc["ast"] = asts[ENTRY]
            self.put("out/GlauxEntry.sol/GlauxEntry.json", entry_doc)
        if self.artifact_ast:
            empty = {"object": "0x", "linkReferences": {}}
            self.put(
                "out/GlauxChecksBridge.sol/GlauxChecksBridge.json",
                {"abi": [], "bytecode": empty, "deployedBytecode": empty, "ast": asts[BRIDGE]},
            )
        if self.build_info:
            unit_sources = {name: SOURCES[name] for name in gate.MATERIALIZED}
            if self.include_entry:
                unit_sources.update(GlauxAccount=SOURCES["GlauxAccount"], GlauxEntry=ENTRY)
            contracts = {
                path: {
                    name: {
                        "evm": {
                            "deployedBytecode": {"object": templates[name].hex(), "immutableReferences": refs[name]}
                        }
                    }
                }
                for name, path in unit_sources.items()
            }
            sources = {path: {"id": index, "ast": ast} for index, (path, ast) in enumerate(sorted(asts.items()))}
            self.put("out/build-info/unit.json", {"output": {"sources": sources, "contracts": contracts}})

        entries = [
            {
                "name": "GlauxCodec",
                "runtime_keccak": hex0x(digest(b"codec")),
                "initcode_keccak": hex0x(digest(b"codec creation")),
                "solc": "0.8.28+commit.7893614a",
                "via_ir": False,
                "canonical": False,
            }
        ]
        for name in gate.CONTRACTS:
            entries.append(
                {
                    "name": name,
                    "runtime_keccak": hex0x(digest(templates[name])),
                    "initcode_keccak": hex0x(digest(creations[name])),
                    "solc": "0.8.21+commit.d9974bed" if name == "P256Verifier" else "0.8.28+commit.7893614a",
                    "via_ir": name == "P256Verifier",
                    "canonical": self.canonical,
                }
            )
        self.put("codehash.lock", {"version": 1, "contracts": sorted(entries, key=lambda entry: entry["name"])})

        p256, slh, checks, cold = (
            hex0x(pins[pin]) for pin in ("P256_SOFT_HASH", "SLH_VERIFIER_HASH", "CHECKS_HASH", "COLD_HASH")
        )
        self.put(
            "src/lib/GlauxConstants.sol",
            "pragma solidity =0.8.28;\n\n"
            f"bytes32 constant P256_SOFT_HASH = {p256};\n"
            f"bytes32 constant SLH_VERIFIER_HASH = {slh};\n",
        )
        self.put(BRIDGE, "abstract contract GlauxChecksBridge {}\n")
        self.put(
            "src/GlauxChecks.sol",
            'import "./lib/GlauxConstants.sol" as G;\n\ncontract GlauxChecks {\n'
            "    constructor(address f, address v) {\n"
            "        if (f.codehash != G.P256_SOFT_HASH) revert();\n"
            "        if (v.codehash != G.SLH_VERIFIER_HASH) revert();\n"
            "    }\n}\n",
        )
        self.put(
            "src/GlauxCold.sol",
            "// The runtime hash depends on the addresses embedded in GlauxChecks.\n"
            f"bytes32 constant CHECKS_HASH =\n    {checks};\n",
        )
        self.put(
            "src/GlauxAccount.sol",
            f'import {{CHECKS_HASH}} from "./GlauxCold.sol";\n\nbytes32 constant COLD_HASH = {cold};\n',
        )
        self.put(
            "test/size/GlauxChecksHash.t.sol",
            'import {Test} from "forge-std/Test.sol";\n'
            'import {CHECKS_HASH} from "../../src/GlauxCold.sol";\n'
            'import {BadState, P256_SOFT_HASH, SLH_VERIFIER_HASH} from "../../src/lib/GlauxConstants.sol";\n',
        )
        self.put(
            "test/size/GlauxColdHash.t.sol",
            'import {COLD_HASH} from "../../src/GlauxAccount.sol";\n'
            'import {BadState, P256_SOFT_HASH} from "../../src/lib/GlauxConstants.sol";\n',
        )
        self.put("checks_hash_config.json", self.config)


class GateTestCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.tree = Tree(self.root, PRE)
        self.tree.write()

    def canonical_tree(self, canonical: bool) -> None:
        self.tree = Tree(self.root, CANON, canonical=canonical)
        self.tree.config["addresses"]["canonical"] = dict(CANON)
        self.tree.write()

    def section(self, canonical: bool = False) -> dict:
        config = gate.parse_config(json.loads(json.dumps(self.tree.config)), "config")
        return gate.build_section(self.root, config, canonical)

    def assertFails(self, pattern: str, canonical: bool = False) -> None:
        with self.assertRaisesRegex(gate.CheckError, pattern):
            self.section(canonical)

    def cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = gate.main([str(self.root / "checks_hash_config.json"), *args, "--root", str(self.root)])
        return status, out.getvalue(), err.getvalue()

    def edit_json(self, rel: str, change) -> None:
        path = self.root / rel
        doc = json.loads(path.read_text(encoding="utf-8"))
        change(doc)
        path.write_text(json.dumps(doc), encoding="utf-8")

    def edit_text(self, rel: str, old: str, new: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")


class RepositoryTests(unittest.TestCase):
    """The committed configuration and lock, read as they are."""

    def test_keccak_known_answer(self):
        self.assertEqual(
            gate.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        )

    def test_configuration_is_valid(self):
        config = gate.parse_config(json.loads(REPO_CONFIG.read_text(encoding="utf-8")), "config")
        expected = {
            "F": "0xa8aa7d6525ab427d1a4a51ce2a4b2ad7d97d6ef3",
            "V": "0x8e54ce06a80620061bf0c54251f5f888b800caf9",
            "C": "0xd09dfd9daef8a1c6b89b54c759351913917d3a2d",
            "R": "0x3b7a0ba150d21f5081ad382e325d26a9536882da",
        }
        self.assertEqual({role: hex0x(value) for role, value in config.addresses["pre_canonical"].items()}, expected)
        self.assertEqual(config.immutables, gate.DEFAULT_IMMUTABLES)
        self.assertEqual((config.lock, config.out), ("codehash.lock", "out"))

    def test_fixture_addresses_match_the_solidity_tests(self):
        addresses = json.loads(REPO_CONFIG.read_text(encoding="utf-8"))["addresses"]["pre_canonical"]
        constants = {"F": "P256_SOFT_ADDR", "V": "SLH_VERIFIER_ADDR", "C": "CHECKS_ADDR", "R": "COLD_ADDR"}
        for test, roles in (("GlauxChecksHash", "FV"), ("GlauxColdHash", "FVCR")):
            text = (REPO / f"test/size/{test}.t.sol").read_text(encoding="utf-8")
            for role in roles:
                with self.subTest(test=test, role=role):
                    match = re.search(rf"\b{constants[role]}\s*=\s*(?:address\()?(0x[0-9A-Fa-f]+)\)?;", text)
                    self.assertIsNotNone(match)
                    self.assertEqual(int(match.group(1), 16), int(addresses[role], 16))

    def test_repository_lock_uses_the_contracts_list_schema(self):
        entries = gate.load_lock(REPO, "codehash.lock")
        for name in gate.CONTRACTS:
            with self.subTest(name=name):
                for field in gate.LOCK_FIELDS:
                    self.assertRegex(entries[name][field], r"^0x[0-9a-f]{64}$")
                self.assertIs(type(entries[name]["canonical"]), bool)


class ModeTests(GateTestCase):
    def test_pre_canonical_passes_on_noncanonical_lock(self):
        self.assertEqual(self.cli("--pre-canonical"), (0, "check_checks_hash: OK\n", ""))

    def test_section_pins_and_materialized_runtimes(self):
        section = self.section()["checks_hash"]
        self.assertEqual(section["pins"], {pin: hex0x(value) for pin, value in self.tree.pins.items()})
        contracts, pins = section["contracts"], section["pins"]
        self.assertEqual(set(contracts), set(gate.CONTRACTS))
        self.assertEqual(set(pins), {"P256_SOFT_HASH", "SLH_VERIFIER_HASH", "CHECKS_HASH", "COLD_HASH"})
        self.assertEqual(contracts["GlauxChecks"]["materialized_runtime_keccak"], pins["CHECKS_HASH"])
        self.assertEqual(contracts["GlauxCold"]["materialized_runtime_keccak"], pins["COLD_HASH"])
        self.assertEqual(contracts["P256Verifier"]["runtime_keccak"], pins["P256_SOFT_HASH"])
        self.assertEqual(contracts["GlauxSlhVerifier"]["runtime_keccak"], pins["SLH_VERIFIER_HASH"])
        for name in gate.FIXED:
            self.assertNotIn("materialized_runtime_keccak", contracts[name])
        self.assertEqual(section["addresses"], PRE)

    def test_require_canonical_rejects_noncanonical_lock(self):
        self.canonical_tree(canonical=False)
        status, out, err = self.cli("--require-canonical")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("is not canonical", err)

    def test_require_canonical_passes_on_canonical_lock(self):
        self.canonical_tree(canonical=True)
        self.assertEqual(self.cli("--require-canonical"), (0, "check_checks_hash: OK\n", ""))
        # The literals pin the canonical addresses: the fixture addresses no longer match them.
        status, _, err = self.cli("--pre-canonical")
        self.assertEqual(status, 1)
        self.assertIn("CHECKS_HASH missing from creation code", err)

    def test_require_canonical_without_canonical_addresses(self):
        self.tree.canonical = True
        self.tree.write()
        self.assertFails("no canonical addresses", canonical=True)

    def test_cli_usage_errors(self):
        for args in ([], ["--pre-canonical", "--require-canonical"], ["--emit", "--manifest", "manifest.json"]):
            with self.subTest(args=args):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    gate.main(["config.json", *args])
                self.assertEqual(caught.exception.code, 2)


class ManifestTests(GateTestCase):
    def test_emit_is_deterministic_and_manifest_roundtrips(self):
        status, emitted, err = self.cli("--pre-canonical", "--emit")
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(self.cli("--pre-canonical", "--emit")[1], emitted)
        section = json.loads(emitted)["checks_hash"]
        self.assertEqual(section["mode"], "pre-canonical")
        # The emitted section matches the build, but a document holding only that section is not a DAG manifest:
        # without `steps` nothing of the deployment would be verified, so it is refused.
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"release": "next", **json.loads(emitted)}), encoding="utf-8")
        status, out, err = self.cli("--pre-canonical", "--manifest", str(manifest))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("manifest.json: missing steps", err)
        self.assertNotIn("checks_hash drift", err)

    def test_manifest_requires_canonical_without_pre_canonical(self):
        manifest = self.root / "manifest.json"
        manifest.write_text(self.cli("--pre-canonical", "--emit")[1], encoding="utf-8")
        status, out, err = self.cli("--manifest", str(manifest))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("is not canonical", err)

    def test_manifest_drift(self):
        emitted = self.cli("--pre-canonical", "--emit")[1]
        manifest = self.root / "manifest.json"

        def drift_pin(doc):
            doc["checks_hash"]["pins"]["COLD_HASH"] = doc["checks_hash"]["pins"]["CHECKS_HASH"]

        def drift_slh_pin(doc):
            doc["checks_hash"]["pins"]["SLH_VERIFIER_HASH"] = doc["checks_hash"]["pins"]["P256_SOFT_HASH"]

        def drop_slh_pin(doc):
            del doc["checks_hash"]["pins"]["SLH_VERIFIER_HASH"]

        def drop_slh_contract(doc):
            del doc["checks_hash"]["contracts"]["GlauxSlhVerifier"]

        def drift_mode(doc):
            doc["checks_hash"]["mode"] = "canonical"

        def drift_address(doc):
            doc["checks_hash"]["addresses"]["R"] = CANON["R"]

        for change in (drift_pin, drift_slh_pin, drop_slh_pin, drop_slh_contract, drift_mode, drift_address):
            with self.subTest(change=change.__name__):
                doc = json.loads(emitted)
                change(doc)
                manifest.write_text(json.dumps(doc), encoding="utf-8")
                status, out, err = self.cli("--pre-canonical", "--manifest", str(manifest))
                self.assertEqual((status, out), (1, ""))
                self.assertIn("manifest: checks_hash drift", err)

    def test_manifest_detects_a_runtime_change(self):
        manifest = self.root / "manifest.json"
        manifest.write_text(self.cli("--pre-canonical", "--emit")[1], encoding="utf-8")
        self.tree.account_tail = b"\x00"
        self.tree.write()
        status, _, err = self.cli("--pre-canonical", "--manifest", str(manifest))
        self.assertEqual(status, 1)
        self.assertIn("manifest: checks_hash drift", err)

    def test_manifest_without_section(self):
        manifest = self.root / "manifest.json"
        manifest.write_text("{}", encoding="utf-8")
        status, _, err = self.cli("--pre-canonical", "--manifest", str(manifest))
        self.assertEqual(status, 1)
        self.assertIn("missing checks_hash section", err)


def _flip_last_byte(hex_str: str) -> str:
    raw = bytearray.fromhex(hex_str[2:])
    raw[-1] ^= 0x01
    return "0x" + raw.hex()


class FullDagManifestTests(GateTestCase):
    def _build_full_manifest(self) -> dict:
        deployer = bytes.fromhex(gate.NICK_DEPLOYER[2:])
        salts = {
            role: digest(f"glaux/deploy/v1/{'E' if role == 'Entry' else role}".encode())
            for role, _, _ in gate.DAG_STEPS
        }

        def build_tree(addrs: dict[str, str]) -> None:
            self.tree = Tree(self.root, addrs)
            self.tree.config["addresses"]["pre_canonical"] = dict(addrs)
            self.tree.include_entry = True
            self.tree.write()

        def creation(contract: str) -> bytes:
            doc = json.loads((self.root / f"out/{contract}.sol/{contract}.json").read_text(encoding="utf-8"))
            return bytes.fromhex(doc["bytecode"]["object"][2:])

        def runtime_bytes(contract: str) -> int:
            doc = json.loads((self.root / f"out/{contract}.sol/{contract}.json").read_text(encoding="utf-8"))
            return len(bytes.fromhex(doc["deployedBytecode"]["object"][2:]))

        def materialized_hash(contract: str, words: dict[int, bytes]) -> str:
            doc = json.loads((self.root / f"out/{contract}.sol/{contract}.json").read_text(encoding="utf-8"))
            deployed = doc["deployedBytecode"]
            code = bytearray.fromhex(deployed["object"][2:])
            self.assertEqual({int(ref) for ref in deployed["immutableReferences"]}, set(words))
            for ref, spans in deployed["immutableReferences"].items():
                for span in spans:
                    code[span["start"] : span["start"] + 32] = words[int(ref)]
            return hex0x(digest(bytes(code)))

        def runtime_hash(role: str, pins: dict[str, str], addrs: dict[str, str]) -> str:
            pin_map = {
                "F": "P256_SOFT_HASH",
                "V": "SLH_VERIFIER_HASH",
                "C": "CHECKS_HASH",
                "R": "COLD_HASH",
            }
            if role in pin_map:
                return pins[pin_map[role]]
            ids = self.tree.ids(self.tree.shift)
            init_hash = gate.clone_init_hash(bytes.fromhex(addrs["I"][2:]))
            if role == "I":
                return materialized_hash(
                    "GlauxAccount",
                    {
                        ids["account_f"]: word(addrs["F"]),
                        ids["account_r"]: word(addrs["R"]),
                        ids["bridge_c"]: word(addrs["C"]),
                        ids["account_init"]: init_hash,
                    },
                )
            return materialized_hash("GlauxEntry", {ids["entry_i"]: word(addrs["I"]), ids["entry_init"]: init_hash})

        # Pass 1: F, V, C addresses depend only on fixed verifier runtimes.
        f_init = creation("P256Verifier")
        v_init = creation("GlauxSlhVerifier")
        f_addr = hex0x(gate.create2_address(deployer, salts["F"], digest(f_init)))
        v_addr = hex0x(gate.create2_address(deployer, salts["V"], digest(v_init)))
        c_init = creation("GlauxChecks") + word(f_addr) + word(v_addr)
        c_addr = hex0x(gate.create2_address(deployer, salts["C"], digest(c_init)))

        # Pass 2: rebuild with F, V, C so GlauxCold embeds CHECKS_HASH(F, V).
        build_tree({"F": f_addr, "V": v_addr, "C": c_addr, "R": PRE["R"]})
        r_init = creation("GlauxCold") + word(f_addr) + word(c_addr)
        r_addr = hex0x(gate.create2_address(deployer, salts["R"], digest(r_init)))

        # Pass 3: rebuild with final F, V, C, R so GlauxAccount embeds COLD_HASH(F, C, R).
        build_tree({"F": f_addr, "V": v_addr, "C": c_addr, "R": r_addr})
        status, emitted_raw, err = self.cli("--pre-canonical", "--emit")
        self.assertEqual((status, err), (0, ""))
        emitted = json.loads(emitted_raw)
        pins = emitted["checks_hash"]["pins"]

        addrs: dict[str, str] = {}
        steps = []
        nodes = []
        for idx, (role, contract, arg_roles) in enumerate(gate.DAG_STEPS):
            c_args = [addrs[arg] for arg in arg_roles]
            initcode = creation(contract) + b"".join(word(arg) for arg in c_args)
            init_keccak = hex0x(digest(initcode))
            addr = hex0x(gate.create2_address(deployer, salts[role], bytes.fromhex(init_keccak[2:])))
            addrs[role] = addr
            rt_hash = runtime_hash(role, pins, addrs)
            steps.append(
                {
                    "step": idx + 1,
                    "role": role,
                    "contract": contract,
                    "to": gate.NICK_DEPLOYER,
                    "salt": hex0x(salts[role]),
                    "constructor_args": c_args,
                    "calldata": hex0x(salts[role] + initcode),
                    "cast_send": (
                        f"cast send {gate.NICK_DEPLOYER} {hex0x(salts[role] + initcode)}"
                        " --rpc-url <rpc-url> --account <keystore>"
                    ),
                    "initcode_keccak": init_keccak,
                    "address": addr,
                    "runtime_codehash": rt_hash,
                }
            )
            nodes.append(
                {
                    "role": "E" if role == "Entry" else role,
                    "contract": contract,
                    "address": addr,
                    "salt": hex0x(salts[role]),
                    "initcode_keccak": init_keccak,
                    "args": c_args,
                    "runtime_codehash": rt_hash,
                }
            )

        chain_steps = [
            {
                "step": step["step"],
                "role": step["role"],
                "contract": step["contract"],
                "address": step["address"],
                "runtime_codehash": step["runtime_codehash"],
                "runtime_bytes": runtime_bytes(step["contract"]),
                "tx_hash": hex0x(digest(f"test-sepolia/tx/{idx}".encode())),
                "block_number": 1_000 + idx,
                "gas_used": 21_000 + idx,
            }
            for idx, step in enumerate(steps)
        ]

        return {
            "schema": "create2-dag-manifest/1",
            "canonical": False,
            "deployable": True,
            "deployer": gate.NICK_DEPLOYER,
            "addresses": addrs,
            "chains": {
                "test-sepolia": {
                    "chain_id": 11155111,
                    "date": "2026-12-08",
                    "nick": gate.NICK_DEPLOYER,
                    "init_hash": hex0x(gate.clone_init_hash(bytes.fromhex(addrs["I"][2:]))),
                    "steps": chain_steps,
                },
            },
            "checks_hash": emitted["checks_hash"],
            "pins": {name: {"value": val} for name, val in pins.items()},
            "steps": steps,
            "nick_dag": {"deployer": gate.NICK_DEPLOYER, "nodes": nodes},
        }

    def test_valid_full_dag_manifest_passes(self):
        doc = self._build_full_manifest()
        manifest = self.root / "full_manifest.json"
        manifest.write_text(json.dumps(doc), encoding="utf-8")
        self.assertEqual(self.cli("--pre-canonical", "--manifest", str(manifest)), (0, "check_checks_hash: OK\n", ""))

    def test_manifest_without_canonical_fails_closed(self):
        doc = self._build_full_manifest()
        del doc["canonical"]
        status, out, err = self._run_manifest(doc)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("manifest: missing canonical", err)

    def test_manifest_with_non_boolean_canonical_fails(self):
        for value in (None, 0, "false"):
            with self.subTest(canonical=value):
                doc = self._build_full_manifest()
                doc["canonical"] = value
                status, out, err = self._run_manifest(doc)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("canonical must be False", err)

    def test_manifest_without_steps_fails_closed(self):
        doc = self._build_full_manifest()
        del doc["steps"]
        status, out, err = self._run_manifest(doc)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("full_manifest.json: missing steps", err)

    def test_manifest_root_that_is_not_an_object_fails(self):
        manifest = self.root / "full_manifest.json"
        manifest.write_text(json.dumps([self._build_full_manifest()]), encoding="utf-8")
        status, out, err = self.cli("--pre-canonical", "--manifest", str(manifest))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("missing checks_hash section", err)

    def test_manifest_with_steps_but_without_canonical_never_reaches_ok(self):
        # Both fail-closed rules at once: a bare section plus `steps` still needs `canonical`.
        doc = self._build_full_manifest()
        bare = {"checks_hash": doc["checks_hash"], "steps": doc["steps"]}
        status, out, err = self._run_manifest(bare)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("manifest: missing canonical", err)

    def test_full_dag_manifest_rejects_1byte_mutations(self):
        base = self._build_full_manifest()
        manifest = self.root / "full_manifest.json"

        cases = []
        for idx in range(len(gate.DAG_STEPS)):
            cases.append((
                f"steps[{idx}].calldata",
                "calldata mismatch",
                lambda d, i=idx: d["steps"][i].update(calldata=_flip_last_byte(d["steps"][i]["calldata"])),
            ))
            cases.append((
                f"nick_dag.nodes[{idx}].runtime_codehash",
                "runtime_codehash mismatch",
                lambda d, i=idx: d["nick_dag"]["nodes"][i].update(
                    runtime_codehash=_flip_last_byte(d["nick_dag"]["nodes"][i]["runtime_codehash"])
                ),
            ))
        cases.extend([
            (
                "addresses.Entry",
                "addresses.Entry mismatch",
                lambda d: d["addresses"].update(Entry=_flip_last_byte(d["addresses"]["Entry"])),
            ),
            (
                "pins.CHECKS_HASH",
                "pins.CHECKS_HASH drift",
                lambda d: d["pins"]["CHECKS_HASH"].update(value=_flip_last_byte(d["pins"]["CHECKS_HASH"]["value"])),
            ),
            (
                "canonical=true",
                "canonical must be False",
                lambda d: d.update(canonical=True),
            ),
            (
                "nick_dag.nodes[4].runtime_codehash=None",
                "runtime_codehash: invalid hex",
                lambda d: d["nick_dag"]["nodes"][4].update(runtime_codehash=None),
            ),
        ])

        for label, pattern, mutate in cases:
            with self.subTest(case=label):
                doc = json.loads(json.dumps(base))
                mutate(doc)
                manifest.write_text(json.dumps(doc), encoding="utf-8")
                status, out, err = self.cli("--pre-canonical", "--manifest", str(manifest))
                self.assertEqual((status, out), (1, ""))
                self.assertIn(pattern, err)

    def _run_manifest(self, doc: dict) -> tuple[int, str, str]:
        manifest = self.root / "full_manifest.json"
        manifest.write_text(json.dumps(doc), encoding="utf-8")
        return self.cli("--pre-canonical", "--manifest", str(manifest))

    def _assert_rejects(self, base: dict, cases) -> None:
        for label, pattern, mutate in cases:
            with self.subTest(case=label):
                doc = json.loads(json.dumps(base))
                mutate(doc)
                status, out, err = self._run_manifest(doc)
                self.assertEqual((status, out), (1, ""))
                self.assertIn(pattern, err)

    def test_clone_init_hash_matches_glaux_commit(self):
        impl = bytes(range(1, 21))
        # GlauxCommit.cloneInitCode(impl), segment by segment.
        segments = ("3d603480600a3d3981f3", "3615603257", "363d3d373d3d3d363d73")
        init_code = bytes.fromhex("".join(segments) + impl.hex() + "5af43d82803e903d91603057fd5bf3" + "5b00")
        self.assertEqual(len(init_code), 62)
        self.assertEqual(gate.clone_init_hash(impl), digest(init_code))
        with self.assertRaisesRegex(gate.CheckError, "clone_init_hash: impl must be 20 bytes"):
            gate.clone_init_hash(bytes(32))

    def test_runtime_codehash_is_anchored_to_the_build(self):
        # The same wrong hash in the step and in the node: consistent with each other, not with the build.
        base = self._build_full_manifest()

        def corrupt(doc, i):
            wrong = _flip_last_byte(doc["steps"][i]["runtime_codehash"])
            doc["steps"][i]["runtime_codehash"] = wrong
            doc["nick_dag"]["nodes"][i]["runtime_codehash"] = wrong

        self._assert_rejects(
            base,
            [
                (
                    f"steps+nodes[{i}]",
                    f"steps[{i}]: runtime_codehash mismatch with build",
                    lambda d, i=i: corrupt(d, i),
                )
                for i in range(len(gate.DAG_STEPS))
            ],
        )

    def test_step_runtime_codehash_is_required(self):
        base = self._build_full_manifest()
        self._assert_rejects(
            base,
            [
                (
                    f"steps[{i}].runtime_codehash=None",
                    f"steps[{i}].runtime_codehash: invalid hex",
                    lambda d, i=i: d["steps"][i].update(runtime_codehash=None),
                )
                for i in (0, 4)
            ],
        )

    def test_manifest_without_nick_dag(self):
        base = self._build_full_manifest()
        del base["nick_dag"]
        self.assertEqual(self._run_manifest(base), (0, "check_checks_hash: OK\n", ""))

        def flip(doc, i):
            doc["steps"][i]["runtime_codehash"] = _flip_last_byte(doc["steps"][i]["runtime_codehash"])

        self._assert_rejects(
            base,
            [
                (
                    f"steps[{i}].runtime_codehash",
                    f"steps[{i}]: runtime_codehash mismatch with build",
                    lambda d, i=i: flip(d, i),
                )
                for i in (0, 4)
            ],
        )

    def test_step_number_and_cast_send(self):
        base = self._build_full_manifest()

        def cast_send(change):
            def mutate(doc):
                doc["steps"][0]["cast_send"] = change(doc["steps"][0]["cast_send"])

            return mutate

        def wrong_calldata(text):
            parts = text.split(" ")
            parts[3] = _flip_last_byte(parts[3])
            return " ".join(parts)

        self._assert_rejects(
            base,
            [
                ("steps[0].step=True", "steps[0]: expected step 1", lambda d: d["steps"][0].update(step=True)),
                ("steps[0].step missing", "steps[0]: expected step 1", lambda d: d["steps"][0].pop("step")),
                ("steps[0].cast_send calldata", "steps[0]: cast_send mismatch", cast_send(wrong_calldata)),
                (
                    "steps[0].cast_send flag",
                    "steps[0]: cast_send mismatch",
                    cast_send(lambda text: text.replace("--rpc-url", "--rpc")),
                ),
                (
                    "steps[0].cast_send trailing",
                    "steps[0]: cast_send mismatch",
                    cast_send(lambda text: text + " ; true"),
                ),
                (
                    "steps[0].cast_send non-string",
                    "steps[0]: cast_send mismatch",
                    cast_send(lambda text: text.split()),
                ),
            ],
        )

    def test_nick_dag_deployer_role_contract_and_args(self):
        base = self._build_full_manifest()
        self._assert_rejects(
            base,
            [
                (
                    "nick_dag.deployer",
                    "manifest: nick_dag.deployer mismatch",
                    lambda d: d["nick_dag"].update(deployer=_flip_last_byte(d["nick_dag"]["deployer"])),
                ),
                (
                    "nick_dag.nodes[0].role=I",
                    "nick_dag.nodes[0]: expected role 'F'",
                    lambda d: d["nick_dag"]["nodes"][0].update(role="I"),
                ),
                (
                    "nick_dag.nodes[4].contract",
                    "nick_dag.nodes[4]: expected contract 'GlauxAccount'",
                    lambda d: d["nick_dag"]["nodes"][4].update(contract="GlauxEntry"),
                ),
                (
                    "nick_dag.nodes[4].args",
                    "nick_dag.nodes[4]: args mismatch",
                    lambda d: d["nick_dag"]["nodes"][4]["args"].reverse(),
                ),
            ],
        )

    def test_chains_record_matches_the_build(self):
        base = self._build_full_manifest()
        chain = base["chains"]["test-sepolia"]
        self.assertEqual(chain["chain_id"], 11155111)
        self.assertEqual(
            [step["runtime_bytes"] for step in chain["steps"]],
            [
                len(bytes.fromhex(self._artifact(contract)["deployedBytecode"]["object"][2:]))
                for _, contract, _ in gate.DAG_STEPS
            ],
        )
        self.assertEqual(self._run_manifest(base), (0, "check_checks_hash: OK\n", ""))

    def _artifact(self, contract: str) -> dict:
        return json.loads((self.root / f"out/{contract}.sol/{contract}.json").read_text(encoding="utf-8"))

    def test_chains_fail_closed(self):
        base = self._build_full_manifest()
        where = "manifest: chains.test-sepolia"

        def chain(doc):
            return doc["chains"]["test-sepolia"]

        def duplicate_chain_id(doc):
            doc["chains"]["test-sepolia-copy"] = json.loads(json.dumps(chain(doc)))

        def zero_tx_hash(doc):
            chain(doc)["steps"][2]["tx_hash"] = "0x" + "00" * 32

        self._assert_rejects(
            base,
            [
                ("chains={}", "manifest: chains must be a non-empty object", lambda d: d.update(chains={})),
                (
                    "duplicate chain_id",
                    "manifest: chains.test-sepolia-copy: invalid or duplicate chain_id",
                    duplicate_chain_id,
                ),
                (
                    "init_hash",
                    f"{where}: init_hash mismatch",
                    lambda d: chain(d).update(init_hash=_flip_last_byte(chain(d)["init_hash"])),
                ),
                (
                    "nick",
                    f"{where}: nick mismatch",
                    lambda d: chain(d).update(nick=_flip_last_byte(chain(d)["nick"])),
                ),
                (
                    "steps[4].runtime_codehash",
                    f"{where}.steps[4]: runtime_codehash mismatch with build",
                    lambda d: chain(d)["steps"][4].update(
                        runtime_codehash=_flip_last_byte(chain(d)["steps"][4]["runtime_codehash"])
                    ),
                ),
                (
                    "steps[4].runtime_bytes",
                    f"{where}.steps[4]: runtime_bytes mismatch with build",
                    lambda d: chain(d)["steps"][4].update(runtime_bytes=chain(d)["steps"][4]["runtime_bytes"] + 1),
                ),
                (
                    "steps[0].address",
                    f"{where}.steps[0]: address mismatch",
                    lambda d: chain(d)["steps"][0].update(address=_flip_last_byte(chain(d)["steps"][0]["address"])),
                ),
                ("steps[2].tx_hash=0", f"{where}.steps[2]: zero tx_hash", zero_tx_hash),
                (
                    "steps[1].block_number=True",
                    f"{where}.steps[1]: invalid block_number",
                    lambda d: chain(d)["steps"][1].update(block_number=True),
                ),
            ],
        )


class LockTests(GateTestCase):
    def test_lock_schema_and_mismatches(self):
        cases = {
            "contracts must be a list": lambda doc: doc.update(contracts={e["name"]: e for e in doc["contracts"]}),
            "codehash.lock: version must be 1": lambda doc: doc.update(version=2),
            "missing entry P256Verifier": lambda doc: doc.update(
                contracts=[e for e in doc["contracts"] if e["name"] != "P256Verifier"]
            ),
            "missing entry GlauxSlhVerifier": lambda doc: doc.update(
                contracts=[e for e in doc["contracts"] if e["name"] != "GlauxSlhVerifier"]
            ),
            r"GlauxSlhVerifier\.runtime_keccak mismatch": lambda doc: lock_entry(doc, "GlauxSlhVerifier").update(
                runtime_keccak=lock_entry(doc, "P256Verifier")["runtime_keccak"]
            ),
            "duplicate entry GlauxCold": lambda doc: doc["contracts"].append(dict(lock_entry(doc, "GlauxCold"))),
            r"GlauxCold\.runtime_keccak mismatch": lambda doc: lock_entry(doc, "GlauxCold").update(
                runtime_keccak=lock_entry(doc, "GlauxChecks")["runtime_keccak"]
            ),
            r"P256Verifier\.runtime_keccak mismatch": lambda doc: lock_entry(doc, "P256Verifier").update(
                runtime_keccak=hex0x(bytes(31) + b"\x01")
            ),
            r"GlauxAccount\.initcode_keccak mismatch": lambda doc: lock_entry(doc, "GlauxAccount").update(
                initcode_keccak=lock_entry(doc, "GlauxCold")["initcode_keccak"]
            ),
            r"GlauxAccount\.canonical must be a boolean": lambda doc: lock_entry(doc, "GlauxAccount").update(
                canonical=0
            ),
        }
        for pattern, change in cases.items():
            with self.subTest(pattern=pattern):
                self.tree.write()
                self.edit_json("codehash.lock", change)
                self.assertFails(pattern)

    def test_unrelated_entries_are_ignored(self):
        self.edit_json("codehash.lock", lambda doc: lock_entry(doc, "GlauxCodec").update(canonical=True))
        self.section()


class PinTests(GateTestCase):
    def test_p256_soft_hash_literal_drift(self):
        pins = self.tree.pins
        self.edit_text("src/lib/GlauxConstants.sol", hex0x(pins["P256_SOFT_HASH"]), hex0x(pins["COLD_HASH"]))
        self.assertFails("src/lib/GlauxConstants.sol: literal drift for P256_SOFT_HASH")

    def test_p256_soft_hash_missing_definition(self):
        self.tree.put("src/lib/GlauxConstants.sol", "pragma solidity =0.8.28;\n")
        self.assertFails(r"src/lib/GlauxConstants.sol: pin definitions \[\] differ")

    def test_p256_soft_hash_duplicate_definition_in_src(self):
        literal = hex0x(self.tree.pins["P256_SOFT_HASH"])
        self.tree.put("src/lib/Extra.sol", f"bytes32 constant P256_SOFT_HASH = {literal};\n")
        self.assertFails("src/lib/Extra.sol: pin definitions")

    def test_slh_verifier_hash_literal_drift(self):
        pins = self.tree.pins
        self.edit_text("src/lib/GlauxConstants.sol", hex0x(pins["SLH_VERIFIER_HASH"]), hex0x(pins["P256_SOFT_HASH"]))
        self.assertFails("src/lib/GlauxConstants.sol: literal drift for SLH_VERIFIER_HASH")
        status, out, err = self.cli("--pre-canonical")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("literal drift for SLH_VERIFIER_HASH", err)

    def test_slh_verifier_hash_zero_placeholder(self):
        self.edit_text("src/lib/GlauxConstants.sol", hex0x(self.tree.pins["SLH_VERIFIER_HASH"]), "0x" + "00" * 32)
        self.assertFails("src/lib/GlauxConstants.sol: zero placeholder for SLH_VERIFIER_HASH")

    def test_slh_verifier_hash_missing_definition(self):
        literal = hex0x(self.tree.pins["SLH_VERIFIER_HASH"])
        self.edit_text("src/lib/GlauxConstants.sol", f"bytes32 constant SLH_VERIFIER_HASH = {literal};\n", "")
        self.assertFails(r"src/lib/GlauxConstants.sol: pin definitions \['P256_SOFT_HASH'\] differ")

    def test_slh_verifier_hash_defined_outside_constants(self):
        literal = hex0x(self.tree.pins["SLH_VERIFIER_HASH"])
        self.tree.put("src/GlauxSlhVerifier.sol", f"bytes32 constant SLH_VERIFIER_HASH = {literal};\n")
        self.assertFails("src/GlauxSlhVerifier.sol: pin definitions")

    def test_pin_literal_drift(self):
        for pin, source, other in (
            ("SLH_VERIFIER_HASH", "src/lib/GlauxConstants.sol", "COLD_HASH"),
            ("CHECKS_HASH", "src/GlauxCold.sol", "COLD_HASH"),
            ("COLD_HASH", "src/GlauxAccount.sol", "CHECKS_HASH"),
        ):
            with self.subTest(pin=pin):
                self.tree.write()
                self.edit_text(source, hex0x(self.tree.pins[pin]), hex0x(self.tree.pins[other]))
                self.assertFails(f"{source}: literal drift for {pin}")

    def test_pin_definition_forms(self):
        literal = hex0x(self.tree.pins["CHECKS_HASH"])
        cold = hex0x(self.tree.pins["COLD_HASH"])
        cases = {
            'bytes32 constant CHECKS_HASH = keccak256("x");\n': "literal drift for CHECKS_HASH",
            f"bytes32 immutable CHECKS_HASH = {literal};\n": "literal drift for CHECKS_HASH",
            f"bytes32 internal constant CHECKS_HASH = {literal};\n": None,
            f"bytes32 constant CHECKS_HASH = 0x{'00' * 32};\n": "zero placeholder for CHECKS_HASH",
            f"function CHECKS_HASH() internal pure returns (bytes32) {{ return {literal}; }}\n": "literal drift",
            "contract C { bytes32 CHECKS_HASH; }\n": "literal drift for CHECKS_HASH",
            f"bytes32 constant CHECKS_HASH = {literal};\n// note\rbytes32 constant COLD_HASH = {cold};\n": "differ",
        }
        for text, pattern in cases.items():
            with self.subTest(text=text):
                self.tree.put("src/GlauxCold.sol", text)
                if pattern is None:
                    self.section()
                else:
                    self.assertFails(pattern)

    def test_pin_missing_from_creation_code(self):
        for owner, pin in (
            ("GlauxChecks", "P256_SOFT_HASH"),
            ("GlauxCold", "P256_SOFT_HASH"),
            ("GlauxAccount", "P256_SOFT_HASH"),
            ("GlauxChecks", "SLH_VERIFIER_HASH"),
            ("GlauxCold", "CHECKS_HASH"),
            ("GlauxAccount", "CHECKS_HASH"),
            ("GlauxAccount", "COLD_HASH"),
        ):
            with self.subTest(owner=owner, pin=pin):
                self.tree.omit = {(owner, pin)}
                self.tree.write()
                self.assertFails(f"{owner}: {pin} missing from creation code")

    def test_slh_verifier_hash_missing_from_checks_creation_code(self):
        self.tree.omit = {("GlauxChecks", "SLH_VERIFIER_HASH")}
        self.tree.write()
        status, out, err = self.cli("--pre-canonical")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("GlauxChecks: SLH_VERIFIER_HASH missing from creation code", err)

    def test_pin_leaks_into_runtime_code(self):
        for owner, pin in (
            ("GlauxChecks", "P256_SOFT_HASH"),
            ("GlauxCold", "P256_SOFT_HASH"),
            ("GlauxAccount", "P256_SOFT_HASH"),
            ("GlauxSlhVerifier", "P256_SOFT_HASH"),
            ("GlauxChecks", "SLH_VERIFIER_HASH"),
            ("GlauxCold", "SLH_VERIFIER_HASH"),
            ("GlauxAccount", "SLH_VERIFIER_HASH"),
            ("GlauxCold", "CHECKS_HASH"),
            ("GlauxAccount", "CHECKS_HASH"),
            ("GlauxAccount", "COLD_HASH"),
        ):
            with self.subTest(owner=owner, pin=pin):
                self.tree.leak = {(owner, pin)}
                self.tree.write()
                self.assertFails(f"{owner}: {pin} in runtime code")

    def test_slh_verifier_hash_leaks_into_any_runtime(self):
        for owner in gate.CORE:
            with self.subTest(owner=owner):
                self.tree.leak = {(owner, "SLH_VERIFIER_HASH")}
                self.tree.write()
                status, out, err = self.cli("--pre-canonical")
                self.assertEqual((status, out), (1, ""))
                self.assertIn(f"{owner}: SLH_VERIFIER_HASH in runtime code", err)

    def test_slh_verifier_hash_leaks_into_a_materialized_runtime(self):
        # Addresses written into immutable slots must not form the pin either.
        pins = dict(self.tree.pins)
        slh = pins["SLH_VERIFIER_HASH"]
        creation = b"".join(pins.values())
        arts = {name: gate.Artifact(name, name, "", creation, b"\x60", {}, {}, None) for name in gate.CONTRACTS}
        for name, prefix in (("GlauxChecks", b"\x60\x02"), ("GlauxCold", b"\x60\x03")):
            with self.subTest(name=name):
                pattern = f"{name}: SLH_VERIFIER_HASH in materialized runtime code"
                with self.assertRaisesRegex(gate.CheckError, pattern):
                    gate.check_embedding(arts, {name: prefix + slh}, pins)
        gate.check_embedding(arts, {"GlauxChecks": b"\x60\x02", "GlauxCold": b"\x60\x03"}, pins)

    def test_fixed_verifiers_reject_immutables(self):
        def claim(start):
            def change(doc):
                doc["deployedBytecode"]["immutableReferences"] = {"90": [{"start": start, "length": 32}]}

            return change

        for name in gate.FIXED:
            with self.subTest(name=name):
                self.tree.write()
                # The template holds a zero word at offset 4, so the slot itself is well formed.
                self.edit_json(f"out/{name}.sol/{name}.json", claim(4))
                self.assertFails(f"{name}: unexpected immutable references")
                status, out, err = self.cli("--pre-canonical")
                self.assertEqual((status, out), (1, ""))
                self.assertIn(f"{name}: unexpected immutable references", err)
        self.tree.write()
        self.edit_json("out/GlauxSlhVerifier.sol/GlauxSlhVerifier.json", claim(0))
        self.assertFails("GlauxSlhVerifier: nonzero immutable slot at 0")

    def test_import_drift(self):
        cases = [
            ("test/size/GlauxColdHash.t.sol", "import {COLD_HASH}", "// import {COLD_HASH}"),
            ("test/size/GlauxChecksHash.t.sol", "{CHECKS_HASH}", "{CHECKS_HASH as PINNED}"),
            ("test/size/GlauxChecksHash.t.sol", "P256_SOFT_HASH", "P256_SOFT_HASH as SOFT_PIN"),
            ("test/size/GlauxChecksHash.t.sol", ", SLH_VERIFIER_HASH}", "}"),
            ("test/size/GlauxChecksHash.t.sol", "SLH_VERIFIER_HASH}", "SLH_VERIFIER_HASH as SLH_PIN}"),
            ("test/size/GlauxColdHash.t.sol", "P256_SOFT_HASH}", "P256_SOFT_HASH, SLH_VERIFIER_HASH}"),
            ("src/GlauxAccount.sol", '"./GlauxCold.sol"', '"./lib/GlauxCold.sol"'),
        ]
        for path, old, new in cases:
            with self.subTest(path=path, old=old):
                self.tree.write()
                self.edit_text(path, old, new)
                self.assertFails(f"{path}: import drift")
        self.tree.write()
        self.tree.put("src/lib/Alias.sol", 'import {BadState as P256_SOFT_HASH} from "./GlauxConstants.sol";\n')
        self.assertFails("src/lib/Alias.sol: import drift for P256_SOFT_HASH")

    def test_fixture_literals(self):
        literal = hex0x(self.tree.pins["CHECKS_HASH"])
        self.tree.config["fixture_literals"] = {"test/Copy.t.sol": ["CHECKS_HASH"]}
        copy = f"contract Copy {{\n    bytes32 internal constant CHECKS_HASH = {literal};\n}}\n"
        self.tree.put("test/Copy.t.sol", copy)
        self.section()
        self.edit_text("test/Copy.t.sol", literal, hex0x(self.tree.pins["COLD_HASH"]))
        self.assertFails("test/Copy.t.sol: literal drift for CHECKS_HASH")
        self.tree.put("test/Copy.t.sol", "contract Copy {}\n")
        self.assertFails(r"test/Copy.t.sol: pin definitions \[\] differ")
        for bad in ("test/./Copy.t.sol", "test//Copy.t.sol", "test/size/GlauxChecksHash.t.sol"):
            self.tree.config["fixture_literals"] = {bad: ["CHECKS_HASH"]}
            self.assertFails("(invalid path|invalid fixture_literals)")


class ArtifactTests(GateTestCase):
    def test_missing_artifact(self):
        (self.root / "out/GlauxChecks.sol/GlauxChecks.json").unlink()
        self.assertFails("out/GlauxChecks.sol/GlauxChecks.json: missing artifact")

    def test_overlapping_immutable_slots(self):
        ref = str(NODE_IDS["bridge_c"])
        self.edit_json(
            "out/GlauxCold.sol/GlauxCold.json",
            lambda doc: doc["deployedBytecode"]["immutableReferences"][ref][0].update(start=20),
        )
        self.assertFails("GlauxCold: overlapping immutable slot")

    def test_nonzero_immutable_slot(self):
        def poke(doc):
            code = bytearray.fromhex(doc["deployedBytecode"]["object"][2:])
            code[2] = 1
            doc["deployedBytecode"]["object"] = hex0x(bytes(code))

        self.edit_json("out/GlauxChecks.sol/GlauxChecks.json", poke)
        self.assertFails("GlauxChecks: nonzero immutable slot at 2")

    def test_invalid_immutable_span(self):
        ref = str(NODE_IDS["checks_v"])
        self.edit_json(
            "out/GlauxChecks.sol/GlauxChecks.json",
            lambda doc: doc["deployedBytecode"]["immutableReferences"][ref][0].update(length=20),
        )
        self.assertFails("GlauxChecks: invalid immutable span")

    def test_unresolved_links(self):
        self.edit_json(
            "out/GlauxAccount.sol/GlauxAccount.json",
            lambda doc: doc["bytecode"].update(linkReferences={"src/lib/L.sol": {"L": []}}),
        )
        self.assertFails("unresolved links in bytecode")

    def test_unexpected_compilation_target_source(self):
        self.edit_json(
            "out/P256Verifier.sol/P256Verifier.json",
            lambda doc: doc["metadata"]["settings"].update(compilationTarget={"src/P256Verifier.sol": "P256Verifier"}),
        )
        self.assertFails("compilation target source")


class BindingTests(GateTestCase):
    def test_binding_survives_shifted_node_ids(self):
        before = self.cli("--pre-canonical", "--emit")
        self.assertEqual(before[0], 0)
        self.tree.shift = 5000
        self.tree.write()
        self.assertEqual(self.cli("--pre-canonical", "--emit"), before)

    def test_binding_follows_declaration_names(self):
        self.tree.config["immutables"]["GlauxChecks"] = {"P256_SOFT": "V", "SLH_VERIFIER": "F"}
        self.assertFails("GlauxCold: CHECKS_HASH missing from creation code")

    def test_unknown_declaration_name(self):
        self.tree.config["immutables"]["GlauxCold"] = {"P256_SOFT": "F", "CHECKS": "C", "OWN": "R"}
        self.assertFails("GlauxCold: immutable binding mismatch")

    def test_numeric_node_ids_are_rejected(self):
        self.tree.config["immutables"]["GlauxChecks"] = {"3": "F", "4": "V"}
        self.assertFails("bind immutables by declaration name")

    def test_duplicate_and_zero_addresses(self):
        cases = (("V", PRE["F"], "duplicate address"), ("R", "0x" + "00" * 20, "zero address"))
        for role, value, pattern in cases:
            with self.subTest(pattern=pattern):
                self.tree.config["addresses"]["pre_canonical"] = dict(PRE, **{role: value})
                self.assertFails(pattern)

    def test_artifact_ast_without_build_info(self):
        self.tree.build_info = False
        self.tree.artifact_ast = True
        self.tree.write()
        self.assertEqual(self.cli("--pre-canonical"), (0, "check_checks_hash: OK\n", ""))

    def test_artifact_ast_from_another_compilation(self):
        self.tree.build_info = False
        self.tree.artifact_ast = True
        self.tree.bridge_shift = 700
        self.tree.write()
        self.assertFails("linearized base contracts of GlauxCold")

    def test_no_compiler_ast(self):
        self.tree.build_info = False
        self.tree.write()
        self.assertFails("GlauxChecks: no compiler AST")

    def test_stale_build_info_is_not_used(self):
        def stale(doc):
            deployed = doc["output"]["contracts"]["src/GlauxChecks.sol"]["GlauxChecks"]["evm"]["deployedBytecode"]
            deployed["object"] = "00" + deployed["object"]

        self.edit_json("out/build-info/unit.json", stale)
        self.assertFails("GlauxChecks: no compiler AST")


if __name__ == "__main__":
    unittest.main()
