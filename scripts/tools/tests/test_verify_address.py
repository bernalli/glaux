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
from eth_utils import keccak, to_checksum_address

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


# Every test deployment ever published, each as (init hash, implementation `I`, `Entry`, runtime hash of `I`).
SUPERSEDED_DRAFT = (
    "1d5c6df05a9a8e4d1cc106e752f92a7f1b0a1289804033a861ee312b9c440da3",
    "30c249e6bff8bde41599f3510227ce45d6182345",
)
PRE_V040 = (
    "8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9",
    "1a999ba7d65eb904f8ff6769dbab16c02bcb27b7",
)
DRAFT_RUNTIME = "b6eadb92bcecc61d66f7b5eaa05a9b1d6b9f89cfcabefc7088625caf1afe6738"
KNOWN_INIT_HASHES = (
    "bd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6",
    SUPERSEDED_DRAFT[0],
    "e7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a",
    "e69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952",
    PRE_V040[0],
)
KNOWN_IDENTIFIERS = (
    "91cc8b13a3860f6b35ddb2e6860825e833b0dc06",
    "1338667649bbfb818ee6d9f938cf34c3f722b79f",
    "7364195c6178a99525a138d906bbf7b0b4d26da643dd40de376b0a082d5193ad",
    "b08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351",
    "52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba",
    "00f477c6169b84121a27a1e79c17ba127f370576",
    "f383e8d0c2ecef63454f75f27b69086c3fc8de0b",
    "918778de6ab82edf837a4e235732dafafc28bccc9f47358ac8458014ceee1bef",
    "67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2",
    "091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00",
    "196fea1ab1653a28e51f38ce4cc0d2eabc3b9689",
    "54ff4e4c6ab4556a9dc7525948299c2e2bad40f6",
    "534d293fc04b256a692faf920e6fb879c579bb7722c71e0a130f573a9178e0f0",
    "429d0a301bce2e1fb56a79a0f4e7f4f43694ba066136867cae52eaba40bf806b",
    "e0ebef9d923004d78916b34db712c86f331fd6ba08d011dd73beb104024ba36d",
    SUPERSEDED_DRAFT[1],
    "57cb5161a4b22cb8cecb3766b185e12aa990370f",
    DRAFT_RUNTIME,
    PRE_V040[1],
    "8075ec877039ba54ae3931c98c6f2014e0e18ede",
)


def test_every_superseded_test_candidate_stays_on_the_permanent_lists():
    assert verify_address.KNOWN_TEST_INIT_HASHES == {bytes.fromhex(value) for value in KNOWN_INIT_HASHES}
    assert verify_address.KNOWN_TEST_IDENTIFIERS == {bytes.fromhex(value) for value in KNOWN_IDENTIFIERS}
    for known, impl in (SUPERSEDED_DRAFT, PRE_V040):
        assert verify_address.clone_hash(bytes.fromhex(impl)) == bytes.fromhex(known)


@pytest.mark.parametrize(
    "known,pin",
    [
        (SUPERSEDED_DRAFT, "implementation"),
        (SUPERSEDED_DRAFT, "init_hash"),
        (PRE_V040, "implementation"),
        (PRE_V040, "init_hash"),
    ],
    ids=["draft-implementation", "draft-init-hash", "pre-v040-implementation", "pre-v040-init-hash"],
)
def test_minimal_manifest_cannot_label_a_superseded_candidate_canonical(known, pin, tmp_path):
    init_hash, impl = known
    claim = write_claim(tmp_path, native().segment)
    manifest = {"canonical": True, pin: "0x" + (impl if pin == "implementation" else init_hash)}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    for flags in ((), ("--allow-non-canonical",)):
        result = run_cli("--claim", claim, "--manifest", path, *flags, "--proofs", "none", "--json")
        rejected(result)
        assert "KNOWN_TEST_DEPLOYMENT" in result.stdout, result
    # As a candidate the same shape is readable, so the label alone is at fault.
    manifest["canonical"] = False
    path.write_text(json.dumps(manifest))
    result = run_cli("--claim", claim, "--manifest", path, "--allow-non-canonical", "--proofs", "none", "--json")
    assert result.returncode == 0, result


def synthetic_manifest(canonical, **runtime):
    """A full manifest with CREATE2-consistent addresses that match no published deployment."""
    spec = (
        ("F", "P256Verifier", ()),
        ("V", "GlauxSlhVerifier", ()),
        ("C", "GlauxChecks", ("F", "V")),
        ("R", "GlauxCold", ("F", "C")),
        ("I", "GlauxAccount", ("F", "R", "C")),
        ("E", "GlauxEntry", ("I",)),
    )
    address, nodes = {}, []
    for index, (role, contract, dependencies) in enumerate(spec):
        salt, initcode = (0x5A17 + index).to_bytes(32, "big"), (0x1C0DE + index).to_bytes(32, "big")
        address[role] = verify_address.keccak256(b"\xff" + NICK + salt + initcode)[12:]
        nodes.append(
            {
                "role": role,
                "contract": contract,
                "address": hx(address[role]),
                "args": [hx(address[name]) for name in dependencies],
                "salt": hx(salt),
                "initcode_keccak": hx(initcode),
                "runtime_codehash": runtime.get(role) or hx((0xC0DE + index).to_bytes(32, "big")),
            }
        )
    runtime_of = {node["role"]: node["runtime_codehash"] for node in nodes}
    pin = {"embedded_in": {"GlauxAccount": True}}
    return {
        "schema": "create2-dag-manifest/1",
        "canonical": canonical,
        "deployable": True,
        "deployer": hx(NICK),
        "addresses": {role: hx(address[node]) for node, role in verify_address.ADDRESS_ROLE.items()},
        "nick_dag": {"deployer": hx(NICK), "nodes": nodes},
        "pins": {
            "CHECKS_HASH": {**pin, "value": runtime_of["C"]},
            "COLD_HASH": {**pin, "value": runtime_of["R"]},
            "P256_SOFT_HASH": {**pin, "value": runtime_of["F"]},
            "SLH_VERIFIER_HASH": {**pin, "value": runtime_of["V"]},
        },
        "checks_hash": {"mode": "canonical" if canonical else "pre-canonical"},
    }


def run_synthetic(tmp_path, manifest, *flags):
    claim = write_claim(tmp_path, native().segment)
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return run_cli("--claim", claim, "--manifest", path, *flags, "--proofs", "none", "--json")


def test_full_manifest_cannot_carry_a_known_test_identifier_as_canonical(tmp_path):
    result = run_synthetic(tmp_path, synthetic_manifest(True))
    assert result.returncode == 0, result
    # The runtime hash of `I` of the superseded draft, and the pinned hashes of the current candidate.
    for role, value in (("I", DRAFT_RUNTIME), ("C", KNOWN_IDENTIFIERS[3]), ("R", KNOWN_IDENTIFIERS[4])):
        manifest = synthetic_manifest(True, **{role: "0x" + value})
        for flags in ((), ("--allow-non-canonical",)):
            result = run_synthetic(tmp_path, manifest, *flags)
            rejected(result)
            assert "KNOWN_TEST_DEPLOYMENT" in result.stdout, (role, result)
        manifest = synthetic_manifest(False, **{role: "0x" + value})
        result = run_synthetic(tmp_path, manifest, "--allow-non-canonical")
        assert result.returncode == 0, (role, result)


def flip(container, key):
    container[key] = hx(flipped(raw(container[key]), -1))


def flip_first(container, key):
    container[key] = hx(flipped(raw(container[key]), 0))


def run_candidate(tmp_path, manifest):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    descriptor = full_descriptor(native(), json.loads(CANDIDATE.read_bytes()))
    return run_cli(
        "--claim", write_claim(tmp_path, descriptor), "--manifest", manifest_path, "--allow-non-canonical", "--json"
    )


FULL_MANIFEST_MUTATIONS = {
    "checks-runtime-hash-vs-pin": (
        lambda m: flip(m["nick_dag"]["nodes"][2], "runtime_codehash"),
        "MANIFEST_PIN_MISMATCH[CHECKS_HASH]",
    ),
    "creation-calldata": (lambda m: flip(m["steps"][4], "calldata"), "MANIFEST_STEP_MISMATCH[4].calldata.code"),
    "cold-pin-value": (lambda m: flip(m["pins"]["COLD_HASH"], "value"), "MANIFEST_PIN_MISMATCH[COLD_HASH]"),
    "not-deployable": (lambda m: m.update(deployable=False), "deployable"),
    "deployable-not-a-bool": (lambda m: m.update(deployable="true"), "deployable"),
    "deployable-absent": (lambda m: m.pop("deployable"), "deployable"),
    "checks-hash-address": (lambda m: flip(m["checks_hash"]["addresses"], "C"), "CHECKS_HASH_ADDRESS_MISMATCH[C]"),
    "checks-hash-pinned-role-absent": (lambda m: m["checks_hash"]["addresses"].pop("F"), "hexadecimal"),
    "checks-hash-unknown-role": (
        lambda m: m["checks_hash"]["addresses"].update(X=m["addresses"]["F"]),
        "outside the deployment",
    ),
    "checks-hash-pin": (lambda m: flip(m["checks_hash"]["pins"], "COLD_HASH"), "CHECKS_HASH_PIN_MISMATCH[COLD_HASH]"),
    "checks-hash-pin-absent": (lambda m: m["checks_hash"]["pins"].pop("COLD_HASH"), "four pins"),
    "checks-hash-mode-unknown": (lambda m: m["checks_hash"].update(mode="other"), "checks_hash.mode"),
    "checks-hash-mode-vs-canonical": (lambda m: m["checks_hash"].update(mode="canonical"), "disagrees"),
    "extra-pin": (lambda m: m["pins"].update(EXTRA_HASH=m["pins"]["COLD_HASH"]), "pins must name exactly"),
    "missing-pin": (lambda m: m["pins"].pop("COLD_HASH"), "pins must name exactly"),
    "pins-not-an-object": (lambda m: m.update(pins=[]), "pins must be an object"),
    "embedded-contract-name": (
        lambda m: m["pins"]["COLD_HASH"]["embedded_in"].update({"bad name": True}),
        "booleans",
    ),
    "embedded-flag": (lambda m: m["pins"]["COLD_HASH"]["embedded_in"].update(GlauxAccount=1), "booleans"),
    "manifest-deployer": (lambda m: flip(m, "deployer"), "manifest deployer is not the deterministic deployment proxy"),
    "graph-deployer": (lambda m: flip(m["nick_dag"], "deployer"), "nick_dag deployer"),
    "step-count": (lambda m: m["steps"].pop(), "steps must have 6 entries"),
    "step-to": (lambda m: flip(m["steps"][1], "to"), "MANIFEST_STEP_MISMATCH[1].to"),
    "step-role": (lambda m: m["steps"][1].update(role="C"), "MANIFEST_STEP_MISMATCH[1].role"),
    "step-contract": (lambda m: m["steps"][2].update(contract="GlauxCold"), "MANIFEST_STEP_MISMATCH[2].contract"),
    "step-address": (lambda m: flip(m["steps"][3], "address"), "MANIFEST_STEP_MISMATCH[3].address"),
    "step-salt": (lambda m: flip(m["steps"][0], "salt"), "MANIFEST_STEP_MISMATCH[0].salt"),
    "step-creation-hash": (
        lambda m: flip(m["steps"][0], "initcode_keccak"),
        "MANIFEST_STEP_MISMATCH[0].initcode_keccak",
    ),
    "step-runtime-hash": (
        lambda m: flip(m["steps"][0], "runtime_codehash"),
        "MANIFEST_STEP_MISMATCH[0].runtime_codehash",
    ),
    "step-calldata-too-short": (lambda m: m["steps"][0].update(calldata="0x" + "00" * 32), "creation code"),
    "step-calldata-salt": (
        lambda m: flip_first(m["steps"][0], "calldata"),
        "MANIFEST_STEP_MISMATCH[0].calldata.salt",
    ),
}


@pytest.mark.parametrize("name", sorted(FULL_MANIFEST_MUTATIONS))
def test_full_manifest_rejects_every_missing_parity_check(name, tmp_path):
    mutate, reason = FULL_MANIFEST_MUTATIONS[name]
    manifest = json.loads(CANDIDATE.read_bytes())
    mutate(manifest)
    result = run_candidate(tmp_path, manifest)
    rejected(result)
    assert reason in result.stdout, (name, result.stdout)


def chain_record(manifest, **override):
    nodes = manifest["nick_dag"]["nodes"]
    roles = [verify_address.ADDRESS_ROLE[node["role"]] for node in nodes]
    record = {
        "chain_id": 84532,
        "date": "2026-12-10",
        "init_hash": hx(verify_address.clone_hash(raw(manifest["addresses"]["I"]))),
        "nick": hx(NICK),
        "steps": [
            {"role": role, "address": node["address"], "runtime_codehash": node["runtime_codehash"]}
            for role, node in zip(roles, nodes, strict=True)
        ],
    }
    return {**record, **override}


def chain_manifest(**chains):
    manifest = json.loads(CANDIDATE.read_bytes())
    del manifest["steps"]  # the creation transactions are exercised above: keep the chain cases quick
    manifest["chains"] = {name: chain_record(manifest, **override) for name, override in chains.items()}
    return manifest


@pytest.mark.parametrize("canonical", [True, False])
@pytest.mark.parametrize(
    "field,wrong,reason",
    [
        ("implementation", hx(ZERO_ADDR), "IMPLEMENTATION_MISMATCH"),
        ("accountImpl", hx(ZERO_ADDR), "IMPLEMENTATION_MISMATCH"),
        ("deployer", hx(ZERO_ADDR), "DEPLOYER_MISMATCH"),
        ("initHash", hx(ZERO), "INIT_HASH_MISMATCH"),
    ],
)
def test_full_manifest_binds_extra_deployment_fields(canonical, field, wrong, reason):
    manifest = synthetic_manifest(canonical)
    chain = chain_record(manifest, chain_id=421614)
    manifest["chains"] = {"base-sepolia": chain_record(manifest), "arbitrum-sepolia": chain}
    for source, key in ((chain, field), (manifest, "nick" if field == "deployer" else field)):
        source[key] = wrong
        with pytest.raises(verify_address.Finding, match=f"^{reason}$"):
            verify_address.read_manifest(json.dumps(manifest), verify_address.Bindings(), True)
        del source[key]


def test_full_manifest_address_case(tmp_path):
    manifest = synthetic_manifest(True)
    addresses = manifest["addresses"]
    checksum = to_checksum_address(addresses["C"])
    assert run_synthetic(tmp_path, manifest).returncode == 0
    addresses["C"] = checksum
    assert run_synthetic(tmp_path, manifest).returncode == 0
    addresses["C"] = re.sub("[a-f]", lambda m: m[0].upper(), checksum, count=1)
    result = run_synthetic(tmp_path, manifest)
    assert result.returncode == 2
    assert "addresses.C has an invalid EIP-55 checksum" in result.stdout


@pytest.mark.parametrize("field", ["deployer", "pins.COLD_HASH.value"])
@pytest.mark.parametrize("mutation", ["bare", "uppercase"])
def test_full_manifest_strict_hex(field, mutation, tmp_path):
    manifest = synthetic_manifest(True)
    source, key = (manifest, "deployer") if field == "deployer" else (manifest["pins"]["COLD_HASH"], "value")
    digits = source[key][2:]
    source[key] = digits if mutation == "bare" else "0x" + digits.upper()
    result = run_synthetic(tmp_path, manifest)
    assert result.returncode == 2
    assert field in json.loads(result.stdout)["error"]


@pytest.mark.parametrize("full", [True, False])
def test_manifest_requires_canonical_even_with_opt_in(full, tmp_path):
    manifest = synthetic_manifest(False) if full else {"implementation": hx(native().impl)}
    manifest.pop("canonical", None)
    result = run_synthetic(tmp_path, manifest, "--allow-non-canonical")
    assert result.returncode == 2
    assert json.loads(result.stdout)["error"] == "manifest canonical must be a boolean"


def test_full_manifest_accepts_well_formed_chain_records(tmp_path):
    other = {"chain_id": 421614}
    result = run_candidate(tmp_path, chain_manifest(**{"base-sepolia": {}, "arbitrum-sepolia": other}))
    assert result.returncode == 0, result
    manifest = chain_manifest(**{"base-sepolia": {}})
    del manifest["chains"]["base-sepolia"]["steps"]
    assert run_candidate(tmp_path, manifest).returncode == 0


@pytest.mark.parametrize(
    "name,override",
    [
        ("chain_id-zero", {"chain_id": 0}),
        ("chain_id-negative", {"chain_id": -1}),
        ("chain_id-text", {"chain_id": "84532"}),
        ("chain_id-bool", {"chain_id": True}),
        ("chain_id-float", {"chain_id": 84532.0}),
        ("chain_id-unsafe", {"chain_id": 1 << 53}),
        ("date-order", {"date": "09-12-2026"}),
        ("date-newline", {"date": "2026-12-10\n"}),
        ("init_hash", {"init_hash": hx(bytes(32))}),
        ("nick", {"nick": hx(bytes(20))}),
        ("steps-count", {"steps": []}),
    ],
)
def test_full_manifest_rejects_a_malformed_chain_record(name, override, tmp_path):
    rejected(run_candidate(tmp_path, chain_manifest(**{"base-sepolia": override})))


def test_full_manifest_rejects_chain_record_inconsistencies(tmp_path):
    rejected(run_candidate(tmp_path, chain_manifest(**{"Base Sepolia": {}})))
    rejected(run_candidate(tmp_path, chain_manifest(**{"base-sepolia": {}, "base-two": {}})))  # repeated chain id
    for edit in (
        lambda steps: steps[4].update(address=steps[5]["address"]),
        lambda steps: steps[1].update(role="C"),
        lambda steps: steps[5].update(runtime_codehash=steps[2]["runtime_codehash"]),
    ):
        manifest = chain_manifest(**{"base-sepolia": {}})
        edit(manifest["chains"]["base-sepolia"]["steps"])
        rejected(run_candidate(tmp_path, manifest))


def test_strict_json_rejects_duplicate_and_unknown_claim_fields(tmp_path):
    birth = native()
    claim = json.dumps(birth.claim())
    for extra in ('"address": ' + json.dumps(hx(birth.account)), '"unknown": true'):
        path = write_claim(tmp_path, (claim[:-1] + ", " + extra + "}").encode())
        assert run_cli("--claim", path, "--init-hash", hx(birth.init_hash)).returncode == 2
