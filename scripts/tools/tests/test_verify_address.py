"""Verify the standalone command with independent birth transcripts and deployment pins."""

import ast
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import pytest
from eth_utils import keccak

from scripts.oracle.gen_birthpq import ByteReader
from scripts.oracle.tests.support import slh_case
from scripts.oracle.tests.world_support import NICK, PqSigner, clone_init_code
from scripts.tools import verify_address

ROOT = Path(__file__).resolve().parents[3]
CLI = "scripts/tools/verify_address.py"
CORPUS = ROOT / "test/birthpq-vectors"
CANDIDATE = ROOT / "deploy/glaux-k1-testnet-candidate.json"
ZERO = bytes(32)
ZERO_ADDR = bytes(20)


def hx(data):
    return "0x" + data.hex()


def raw(value):
    return bytes.fromhex(value.removeprefix("0x"))


def flipped(data, index):
    result = bytearray(data)
    result[index] ^= 1
    return bytes(result)


def run_cli(*args):
    return subprocess.run(
        ["python3", "-I", "-S", CLI, *map(str, args)], cwd=ROOT, capture_output=True, text=True, timeout=30
    )


def rejected(result):
    assert result.returncode in (1, 2), result
    assert "Traceback" not in result.stderr
    assert not re.search(r"\bVERIFIED\b", result.stdout)


@dataclass(frozen=True)
class Birth:
    segment: bytes
    root: bytes
    x: bytes
    commitment: bytes
    account: bytes
    impl: bytes
    module: bytes = ZERO_ADDR
    code_hash: bytes = ZERO
    policy: bytes = ZERO
    curve_keys: tuple = ()
    pq_keys: tuple = ()

    @property
    def init_hash(self):
        return keccak(clone_init_code(self.impl))

    def pins(self):
        """Independent caller expectations covering every revealed key and a nonzero module triple."""
        args = []
        for kind, key in self.curve_keys:
            args += ["--expect-curve-key", f"{kind}:{hx(key)}"]
        for pk in self.pq_keys:
            args += ["--expect-pq-pk", hx(pk)]
        if self.module != ZERO_ADDR:
            args += [
                "--expected-module",
                f"{hx(self.module)}:{hx(self.code_hash)}",
                "--expected-policy-hash",
                hx(self.policy),
            ]
        return args

    def descriptor(self):
        return {
            "schema": "glaux.recovery-descriptor.v1",
            "protocol_version": "0.6.0",
            "account": hx(self.account),
            "deployment": {
                "deployer": hx(NICK),
                "implementation": hx(self.impl),
                "init_hash": hx(self.init_hash),
            },
            "birth": {"commitment": hx(self.commitment), "segment_bytes": hx(self.segment)},
            "updates": [],
            "snapshots": [],
        }

    def claim(self):
        return {
            "schema": "glaux.address-claim.v1",
            "address": hx(self.account),
            "birthSegment": hx(self.segment),
            "commitment": hx(self.commitment),
            "deployment": {"deployer": hx(NICK), "accountImpl": hx(self.impl), "initHash": hx(self.init_hash)},
            "expect": {
                "initialModule": hx(self.module),
                "initialModuleCodeHash": hx(self.code_hash),
                "initPolicyHash": hx(self.policy),
            },
        }


@lru_cache(maxsize=1)
def corpus_reader():
    entries = []
    for path in sorted(CORPUS.glob("bytes-*.json")):
        entries.extend(json.loads(path.read_bytes())["entries"])
    return ByteReader(entries)


def hybrid(name="n3-mask1000"):
    """The checked-in hybrid corpus includes signatures cross-checked with OpenSSL."""
    doc = json.loads((CORPUS / f"a-{name}.json").read_bytes())["vector"]
    row = corpus_reader().decode(doc)
    return Birth(
        raw(row["birthSegment"]),
        raw(row["pqRoot"]),
        raw(row["X"]),
        raw(row["c"]),
        raw(row["account"]),
        (0xA001).to_bytes(20, "big"),
        curve_keys=tuple((c["kind"], raw(c["key"])) for c in row["curves"]),
        pq_keys=tuple(raw(q["pk"]) for q in row["pqProofs"]),
    )


@lru_cache(maxsize=3)
def native(count=2):
    """Construct the native commitment and all signing messages directly from the wire contract."""
    signer = PqSigner()
    indices = sorted((3, 0, 2, 1)[:count])
    ids = b"".join(keccak(signer.public(i)) if i in indices else ZERO for i in range(4))
    epoch = (1).to_bytes(4, "big")
    root = keccak(b"\x12" + epoch + ids)
    x = keccak(b"\x11" + root + ZERO)
    if count == 3:
        module, code_hash, policy = ZERO_ADDR, ZERO, ZERO
    else:
        module, code_hash, policy = b"\x12" * 20, keccak(b"test module"), keccak(b"test policy")
    impl = raw(json.loads(CANDIDATE.read_bytes())["addresses"]["I"])
    triple = module + code_hash + policy
    commitment = keccak(b"\x10\x00" + triple + x)
    account = keccak(b"\xff" + NICK + commitment + keccak(clone_init_code(impl)))[12:]
    proofs = []
    for i in indices:
        pk = signer.public(i)
        struct = keccak(
            keccak(text="GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
            + commitment
            + i.to_bytes(32, "big")
            + keccak(pk)
        )
        digest = keccak(b"\x19\x00" + account + struct)
        proofs.append(bytes([i]) + pk + signer.sign(i, digest))
    segment = b"\x00" + epoch + ids + ZERO + triple + b"".join(proofs)
    pks = tuple(signer.public(i) for i in indices)
    return Birth(segment, root, x, commitment, account, impl, module, code_hash, policy, pq_keys=pks)


def write_claim(tmp_path, obj):
    path = tmp_path / "claim"
    if isinstance(obj, bytes):
        path.write_bytes(obj)
    else:
        path.write_text(json.dumps(obj))
    return path


def check_certificate(result, birth, n, m):
    assert result.returncode == 0, (result.stdout, result.stderr)
    cert = json.loads(result.stdout)
    assert cert["status"] == "VERIFIED"
    assert isinstance(cert["elapsed_ms"], (int, float))
    assert (cert["n"], cert["m"]) == (n, m)
    for name, value in (
        ("address", birth.account),
        ("commitment", birth.commitment),
        ("X", birth.x),
        ("pqRoot", birth.root),
        ("initPolicyHash", birth.policy),
        ("initialModule", birth.module),
    ):
        assert raw(cert[name]) == value


def test_standalone_imports_and_help():
    tree = ast.parse((ROOT / CLI).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] in sys.stdlib_module_names for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module.split(".")[0] in sys.stdlib_module_names
    result = run_cli("--help")
    assert result.returncode == 0 and "--proofs" in result.stdout, result


@pytest.mark.parametrize("size", [0, 1, 135, 136, 137, 271, 272])
def test_keccak_padding_matches_independent_backend(size):
    preimage = bytes(i % 256 for i in range(size))
    assert verify_address.keccak256(preimage) == keccak(preimage)


@pytest.mark.parametrize("case_id", [260, 266])
def test_slh_known_answers_from_acvp(case_id):
    case = slh_case("sigver", 19, case_id)
    prompt = case["prompt"]
    sign_inputs = [bytes.fromhex(prompt[k]) for k in ("pk", "message", "signature", "context")]
    assert verify_address.slh_verify(*sign_inputs) is case["result"]["testPassed"]


def test_repeated_claim_flags_cannot_hide_a_conflict(tmp_path):
    birth = native()
    path = write_claim(tmp_path, birth.claim())
    rejected(
        run_cli(
            "--claim",
            path,
            "--init-hash",
            hx(birth.init_hash),
            "--expected-account",
            hx(flipped(birth.account, -1)),
            "--address",
            hx(birth.account),
        )
    )


def test_json_certificate_is_repeatable(tmp_path):
    birth = hybrid("n4-mask0000")
    path = write_claim(tmp_path, birth.segment)
    args = ("--claim", path, "--init-hash", hx(birth.init_hash), "--json")
    first, second = run_cli(*args), run_cli(*args)
    assert first.returncode == second.returncode == 0
    doc1, doc2 = json.loads(first.stdout), json.loads(second.stdout)
    assert isinstance(doc1.pop("elapsed_ms"), (int, float))
    assert isinstance(doc2.pop("elapsed_ms"), (int, float))
    assert doc1 == doc2


@pytest.mark.parametrize("name", ["n3-mask1000", "n3-mask0001", "n4-mask0000", "n4-mask1111-maximum"])
def test_default_checks_full_hybrid_corpus_transcript(name, tmp_path):
    birth = hybrid(name)
    path = write_claim(tmp_path, (hx(birth.segment) + "\n").encode())
    start = time.perf_counter()
    result = run_cli(
        "--claim",
        path,
        "--init-hash",
        hx(birth.init_hash),
        "--expected-account",
        hx(birth.account),
        *birth.pins(),
        "--json",
    )
    elapsed = time.perf_counter() - start
    check_certificate(result, birth, birth.segment[0], int(name.split("mask")[1][:4], 2).bit_count())
    print(f"{name} full isolated verification: {elapsed * 1000:.1f} ms")


@pytest.mark.parametrize("count,size", [(2, 16027), (3, 23916), (4, 31805)])
def test_default_checks_full_native_transcript(count, size, tmp_path):
    birth = native(count)
    assert len(birth.segment) == size
    path = write_claim(tmp_path, birth.segment)
    start = time.perf_counter()
    result = run_cli("--claim", path, "--init-hash", hx(birth.init_hash), *birth.pins(), "--json")
    elapsed = time.perf_counter() - start
    check_certificate(result, birth, 0, count)
    print(f"n0-m{count} full isolated verification: {elapsed * 1000:.1f} ms")


@pytest.mark.parametrize("offset", [165, 185, 217, 249 + 33, -1], ids=["module", "code", "policy", "slh-0", "slh-3"])
def test_native_authentication_catches_single_bit_even_without_expected_address(offset, tmp_path):
    birth = native()
    rejected(
        run_cli("--claim", write_claim(tmp_path, flipped(birth.segment, offset)), "--init-hash", hx(birth.init_hash))
    )


def test_each_classical_signature_is_required(tmp_path):
    doc = json.loads((CORPUS / "a-n4-mask0001.json").read_bytes())["vector"]
    row = corpus_reader().decode(doc)
    birth = hybrid("n4-mask0001")
    assert sorted(k["kind"] for k in row["curves"]) == [1, 2, 3, 4]
    for key in row["curves"]:
        sig = raw(key["signature"])
        offset = birth.segment.index(sig) + len(sig) - 1
        path = write_claim(tmp_path, flipped(birth.segment, offset))
        rejected(run_cli("--claim", path, "--init-hash", hx(birth.init_hash)))


@pytest.mark.parametrize("mode", ["pq", "none"])
def test_explicit_partial_verdict_in_both_formats(mode, tmp_path):
    birth = hybrid()
    path = write_claim(tmp_path, birth.segment)
    args = ("--claim", path, "--init-hash", hx(birth.init_hash), "--proofs", mode)
    report = run_cli(*args, "--json")
    assert report.returncode == 0, report
    assert json.loads(report.stdout)["status"] == "PARTIAL_VERIFIED"
    human = run_cli(*args)
    assert human.returncode == 0, human
    assert "PARTIAL_VERIFIED" in human.stdout
    assert not re.search(r"\bVERIFIED\b", human.stdout)
    for output in (report.stdout, human.stdout):
        assert "classical" in output.lower()
        if mode == "none":
            assert "pq" in output.lower()


@pytest.mark.parametrize("mode", ["pq", "none"])
def test_partial_modes_still_bind_key_ids_order_and_length(mode, tmp_path):
    birth = native()
    for malformed in (
        flipped(birth.segment, 250),
        flipped(birth.segment, 249),
        birth.segment[:-1],
        birth.segment + b"\0",
    ):
        path = write_claim(tmp_path, malformed)
        rejected(run_cli("--claim", path, "--init-hash", hx(birth.init_hash), "--proofs", mode, "--json"))


def test_pq_mode_still_verifies_slh_signature(tmp_path):
    birth = hybrid()
    path = write_claim(tmp_path, flipped(birth.segment, -1))
    rejected(run_cli("--claim", path, "--init-hash", hx(birth.init_hash), "--proofs", "pq"))


@pytest.mark.parametrize("source", ["claim", "descriptor"])
def test_deployment_requires_independent_pin(source, tmp_path):
    birth = native()
    path = write_claim(tmp_path, getattr(birth, source)())
    result = run_cli("--claim", path, "--json")
    if result.returncode == 0:
        assert json.loads(result.stdout)["status"] == "PARTIAL_VERIFIED"
    else:
        rejected(result)
    result = run_cli("--claim", path, "--init-hash", hx(birth.init_hash), *birth.pins(), "--json")
    check_certificate(result, birth, 0, 2)


def test_verified_requires_independent_key_and_module_pins(tmp_path):
    birth = native()
    path = write_claim(tmp_path, birth.claim())
    base = ("--claim", path, "--init-hash", hx(birth.init_hash), "--json")
    pq = [arg for pk in birth.pq_keys for arg in ("--expect-pq-pk", hx(pk))]
    module = ["--expected-module", f"{hx(birth.module)}:{hx(birth.code_hash)}"]
    policy = ["--expected-policy-hash", hx(birth.policy)]

    def status(*extra):
        result = run_cli(*base, *extra)
        assert result.returncode == 0, result
        doc = json.loads(result.stdout)
        assert isinstance(doc["elapsed_ms"], (int, float))
        return doc["status"]

    assert status(*pq, *module, *policy) == "VERIFIED"
    assert status() == "PARTIAL_VERIFIED"  # the claim's own `expect` block is not independent
    assert status(*pq[2:], *module, *policy) == "PARTIAL_VERIFIED"
    assert status(*pq, "--expected-module", hx(birth.module), *policy) == "PARTIAL_VERIFIED"
    assert status(*pq, *module) == "PARTIAL_VERIFIED"
    hybrid_birth = hybrid("n4-mask0000")
    hpath = write_claim(tmp_path, hybrid_birth.segment)
    hbase = ("--claim", hpath, "--init-hash", hx(hybrid_birth.init_hash), "--json")
    pins = hybrid_birth.pins()
    assert json.loads(run_cli(*hbase, *pins).stdout)["status"] == "VERIFIED"
    assert json.loads(run_cli(*hbase, *pins[2:]).stdout)["status"] == "PARTIAL_VERIFIED"


@pytest.mark.parametrize(
    "flag,field",
    [
        ("--expected-account", "account"),
        ("--expected-policy-hash", "policy"),
        ("--expected-module", "module"),
        ("--deployer", "deployer"),
        ("--init-hash", "init_hash"),
    ],
)
def test_cli_conflicts_fail_even_in_partial_mode(flag, field, tmp_path):
    birth = native()
    wrong = flipped(NICK if field == "deployer" else getattr(birth, field), -1)
    path = write_claim(tmp_path, birth.claim())
    args = [] if flag == "--init-hash" else ["--init-hash", hx(birth.init_hash)]
    rejected(run_cli("--claim", path, "--proofs", "none", *args, flag, hx(wrong)))


@pytest.mark.parametrize(
    "field",
    [
        "account",
        "birth.segment_bytes",
        "birth.commitment",
        "deployment.implementation",
        "deployment.init_hash",
        "deployment.deployer",
    ],
)
def test_descriptor_projection_cannot_override_trusted_values(field, tmp_path):
    birth = native()
    obj = birth.descriptor()
    parts = field.split(".")
    parent = obj[parts[0]] if len(parts) == 2 else obj
    parent[parts[-1]] = hx(flipped(raw(parent[parts[-1]]), -1))
    path = write_claim(tmp_path, obj)
    rejected(run_cli("--claim", path, "--init-hash", hx(birth.init_hash), "--json"))


def test_manifest_and_pins_must_agree(tmp_path):
    birth = native()
    path = write_claim(tmp_path, birth.descriptor())
    args = ("--claim", path, "--manifest", CANDIDATE, "--allow-non-canonical")
    result = run_cli(*args, *birth.pins(), "--json")
    assert result.returncode == 0 and json.loads(result.stdout)["status"] == "PARTIAL_VERIFIED", result
    rejected(run_cli(*args, "--init-hash", hx(flipped(birth.init_hash, 0))))
    rejected(run_cli(*args, "--deployer", hx(flipped(NICK, 0))))
    manifest = json.loads(CANDIDATE.read_bytes())
    manifest["addresses"]["I"] = hx(flipped(birth.impl, 0))
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    rejected(run_cli("--claim", path, "--manifest", manifest_path, "--allow-non-canonical", "--json"))
    rejected(run_cli("--claim", path, "--manifest", CANDIDATE))


def full_descriptor(birth, manifest):
    """A descriptor that names every contract of the deployment, as the manifest does."""
    descriptor = birth.descriptor()
    addresses = manifest["addresses"]
    descriptor["deployment"].update(
        entry=addresses["Entry"],
        cold=addresses["R"],
        checks=addresses["C"],
        p256_soft=addresses["F"],
        slh_verifier=addresses["V"],
    )
    return descriptor


def test_full_manifest_accepts_the_candidate_and_a_matching_descriptor(tmp_path):
    birth = native()
    manifest = json.loads(CANDIDATE.read_bytes())
    path = write_claim(tmp_path, full_descriptor(birth, manifest))
    result = run_cli(
        "--claim", path, "--manifest", CANDIDATE, "--allow-non-canonical", "--init-hash", hx(birth.init_hash),
        *birth.pins(), "--json",
    )
    check_certificate(result, birth, 0, 2)


@pytest.mark.parametrize("role", ["entry", "cold", "checks", "p256_soft", "slh_verifier"])
def test_descriptor_contracts_must_match_the_full_manifest(role, tmp_path):
    birth = native()
    manifest = json.loads(CANDIDATE.read_bytes())
    descriptor = full_descriptor(birth, manifest)
    descriptor["deployment"][role] = hx(flipped(raw(descriptor["deployment"][role]), -1))
    path = write_claim(tmp_path, descriptor)
    expected = {"entry": "Entry", "cold": "R", "checks": "C", "p256_soft": "F", "slh_verifier": "V"}[role]
    result = run_cli("--claim", path, "--manifest", CANDIDATE, "--allow-non-canonical", *birth.pins(), "--json")
    rejected(result)
    assert f"MANIFEST_ADDRESS_MISMATCH[{expected}]" in result.stdout


def corrupt_node(manifest, index, field):
    node = manifest["nick_dag"]["nodes"][index]
    if field == "args":
        node["args"][0] = hx(flipped(raw(node["args"][0]), -1))
    elif field == "swap":
        nodes = manifest["nick_dag"]["nodes"]
        nodes[index], nodes[index + 1] = nodes[index + 1], nodes[index]
    elif field == "truncate":
        del manifest["nick_dag"]["nodes"][-1]
    elif field == "addresses":
        manifest["addresses"]["Entry"] = hx(flipped(raw(manifest["addresses"]["Entry"]), -1))
    elif field == "missing-role":
        del manifest["addresses"]["V"]
    else:
        node[field] = hx(flipped(raw(node[field]), -1))


@pytest.mark.parametrize(
    "index,field",
    [
        (0, "salt"),
        (1, "initcode_keccak"),
        (2, "address"),
        (3, "salt"),
        (4, "initcode_keccak"),
        (5, "salt"),
        (2, "args"),
        (3, "args"),
        (4, "args"),
        (5, "args"),
        (0, "swap"),
        (0, "truncate"),
        (0, "addresses"),
        (0, "missing-role"),
    ],
)
def test_full_manifest_rejects_a_corrupt_dag(index, field, tmp_path):
    birth = native()
    manifest = json.loads(CANDIDATE.read_bytes())
    corrupt_node(manifest, index, field)
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    path = write_claim(tmp_path, full_descriptor(birth, json.loads(CANDIDATE.read_bytes())))
    rejected(run_cli("--claim", path, "--manifest", manifest_path, "--allow-non-canonical", "--json"))


def test_known_test_manifest_cannot_be_relabelled_canonical(tmp_path):
    birth = native()
    path = write_claim(tmp_path, birth.descriptor())
    manifest = json.loads(CANDIDATE.read_bytes())
    manifest["canonical"] = True
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    rejected(run_cli("--claim", path, "--manifest", manifest_path, *birth.pins(), "--json"))
    manifest["checks_hash"]["mode"] = "canonical"
    manifest_path.write_text(json.dumps(manifest))
    rejected(run_cli("--claim", path, "--manifest", manifest_path, *birth.pins(), "--json"))


def test_candidate_init_hash_is_on_the_known_test_list():
    impl = raw(json.loads(CANDIDATE.read_bytes())["addresses"]["I"])
    assert verify_address.clone_hash(impl) in verify_address.KNOWN_TEST_INIT_HASHES


def test_strict_json_rejects_duplicate_and_unknown_claim_fields(tmp_path):
    birth = native()
    claim = json.dumps(birth.claim())
    for extra in ('"address": ' + json.dumps(hx(birth.account)), '"unknown": true'):
        path = write_claim(tmp_path, (claim[:-1] + ", " + extra + "}").encode())
        assert run_cli("--claim", path, "--init-hash", hx(birth.init_hash)).returncode == 2
