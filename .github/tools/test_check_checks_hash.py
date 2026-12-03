"""Exercise the release gate with in-memory artifacts and sources."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import check_checks_hash as gate
from Crypto.Hash import keccak


def digest(code):
    return "0x" + keccak.new(digest_bits=256, data=code).hexdigest()


class GateTests(unittest.TestCase):
    def setUp(self):
        names = ("GlauxChecks", "GlauxCold", "GlauxAccount")
        addresses = {role: bytes([i]) * 20 for i, role in enumerate("FVCR", 1)}
        self.config = {
            "addresses": {k: "0x" + v.hex() for k, v in addresses.items()},
            "immutables": {},
            "lock_records": {name: ["contracts", name] for name in names},
            "lock_fields": {"creation": ["creationHash"], "runtime": ["runtimeHash"]},
            "fixture_literals": {"test/Copy.sol": ["CHECKS_HASH"]},
        }
        self.files, self.lock = {}, {}
        hashes = {}
        for name, roles in zip(names, ("FV", "FCR", "FCR")):
            prefix = bytes([0x60 + len(hashes)])
            template = prefix + bytes(32 * len(roles))
            capture = prefix + b"".join(addresses[role].rjust(32, b"\0") for role in roles)
            creation = prefix + b"".join(bytes.fromhex(h[2:]) for h in hashes.values())
            refs = {str(i): [{"start": 1 + 32 * i, "length": 32}] for i in range(len(roles))}
            self.config["immutables"][name] = dict(zip(refs, roles))
            self.files[f"out/{name}.sol/{name}.json"] = json.dumps(
                {
                    "bytecode": {"object": "0x" + creation.hex()},
                    "deployedBytecode": {"object": "0x" + template.hex(), "immutableReferences": refs},
                }
            )
            self.files[f"out/k1/{name}.runtime.hex"] = "0x" + capture.hex()
            hashes[name] = digest(capture)
            self.lock[name] = {
                "canonical": True,
                "creationHash": digest(creation),
                "runtimeHash": hashes[name],
            }
        self.checks = hashes["GlauxChecks"]
        self.cold = hashes["GlauxCold"]
        self.src = "src/GlauxCold.sol"
        self.copy = "test/Copy.sol"
        self.files.update(
            {
                self.src: f"bytes32 constant CHECKS_HASH =\n {self.checks};",
                "src/GlauxAccount.sol": 'import {CHECKS_HASH} from "./GlauxCold.sol";\n'
                f"bytes32 constant COLD_HASH = {self.cold};",
                self.copy: f"bytes32 constant CHECKS_HASH = {self.checks};",
                "test/size/GlauxChecksHash.t.sol": 'import {CHECKS_HASH} from "../../src/GlauxCold.sol";',
                "test/size/GlauxColdHash.t.sol": 'import {COLD_HASH} from "../../src/GlauxAccount.sol";',
            }
        )

    def read(self, path):
        if str(path) == "codehash.lock":
            return json.dumps({"contracts": self.lock})
        if str(path) == "config.json":
            return json.dumps(self.config)
        try:
            return self.files[str(path)]
        except KeyError:
            raise FileNotFoundError(path) from None

    def sources(self):
        return [path for path in self.files if path.startswith("src/")]

    def section(self):
        return gate.build_section(self.read, self.sources(), self.config, digest)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(Path, "read_text", lambda p, **kw: self.read(p)),
            patch.object(Path, "rglob", lambda p, pattern: map(Path, self.sources())),
            patch.object(gate.sys, "argv", ["check_checks_hash.py", "config.json", *args]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            status = gate.main()
        return status, out.getvalue(), err.getvalue()

    def test_keccak_known_answer(self):
        self.assertEqual(digest(b"abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_valid_section(self):
        pins = self.section()["checks_hash"]["pins"]
        self.assertEqual(pins, {"CHECKS_HASH": self.checks, "COLD_HASH": self.cold})

    def test_manifest_roundtrip_and_drift(self):
        status, emitted, err = self.cli("--emit")
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(self.cli("--emit")[1], emitted)
        self.files["manifest.json"] = emitted
        self.assertEqual(self.cli("--manifest", "manifest.json"), (0, "check_checks_hash: OK\n", ""))
        self.files["manifest.json"] = emitted.replace(self.checks, self.cold, 1)
        status, out, err = self.cli("--manifest", "manifest.json")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("manifest: checks_hash drift", err)

    def test_source_drift(self):
        self.files[self.src] = self.files[self.src].replace(self.checks, self.cold)
        with self.assertRaisesRegex(ValueError, "src/GlauxCold.sol: literal drift"):
            self.section()

    def test_fixture_drift(self):
        self.files[self.copy] = self.files[self.copy].replace(self.checks, self.cold)
        with self.assertRaisesRegex(ValueError, "test/Copy.sol: literal drift"):
            self.section()

    def test_fixture_import_drift(self):
        path = "test/size/GlauxColdHash.t.sol"
        self.files[path] = "// " + self.files[path]
        with self.assertRaisesRegex(ValueError, "import drift"):
            self.section()

    def test_missing_artifact(self):
        del self.files["out/GlauxChecks.sol/GlauxChecks.json"]
        with self.assertRaisesRegex(ValueError, "missing artifact"):
            self.section()

    def test_zero_placeholder(self):
        self.files[self.src] = self.files[self.src].replace(self.checks, "0x" + "00" * 32)
        with self.assertRaisesRegex(ValueError, "zero placeholder"):
            self.section()

    def test_lock_mismatch(self):
        self.lock["GlauxCold"]["runtimeHash"] = self.checks
        with self.assertRaisesRegex(ValueError, "codehash.lock: GlauxCold runtime mismatch"):
            self.section()

    def test_noncanonical_lock(self):
        self.lock["GlauxCold"]["canonical"] = False
        with self.assertRaisesRegex(ValueError, "noncanonical lock"):
            self.section()

    def test_runtime_capture_drift(self):
        path = "out/k1/GlauxChecks.runtime.hex"
        self.files[path] = self.files[path][:-2] + "ff"
        with self.assertRaisesRegex(ValueError, "GlauxChecks: runtime mismatch"):
            self.section()


if __name__ == "__main__":
    unittest.main()
