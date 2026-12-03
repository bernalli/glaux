"""Generate the SLH-DSA-SHA2-128s vector trees test/vectors/acvp and test/vectors/slh-diff, deterministically.

Usage::

    gen_slh_vectors.py [--root DIR] [--acvp-dir DIR] [--jobs N]          write the trees under DIR
    gen_slh_vectors.py --check [--root DIR] [--acvp-dir DIR] [--jobs N]  regenerate in memory, compare bytes

The generator owns three paths under the repository root (`--root`, default: this repository):
`test/vectors/acvp/`, `test/vectors/slh-diff/` and `test/slh/SlhVectorPins.sol` (the SHA-256 of the two
manifests, pinned for the Solidity tests). Nothing else is read or written.

ACVP input. With `--acvp-dir`, the nine SLH-DSA files (keyGen, sigGen, sigVer; prompt, expectedResults,
internalProjection) of the NIST ACVP-Server commit `ACVP_COMMIT` are read from that directory, each checked
against its pinned SHA-256 before use. The three files of a mode must agree on every case. Without
`--acvp-dir`, the committed `acvp/` tree is read with the strict reader and its source fields are the input:
every derived field, the manifest and the README are then regenerated from them.

Before anything is written, the FIPS 205 oracle of `scripts/oracle` (read only, never modified) must
reproduce: every ACVP keyGen key pair; every ACVP sigVer verdict (pure through Algorithm 24, preHash through
Algorithm 25, internal through Algorithm 20) and the same verdict on the M' of each interface; every
deterministic ACVP sigGen signature, byte for byte; and every hedged ACVP sigGen signature, byte for byte,
through the hedged composition of Algorithm 19 below. A disagreement stops the run (code ORACLE_DISAGREES).

Differential input. Every key, digest, context, message and hedged `opt_rand` derives from `SEED`, which
every differential file records. Keys come from `slh.keypair(seed48)`. Deterministic signatures come from
the oracle (`slh.sign`, `slh.hash_sign`, `slh._sign_internal`); hedged ones from `sign_internal_hedged`,
which is Algorithm 19 with an explicit 16-byte `opt_rand` assembled from the oracle's own steps. With
`opt_rand` = PK.seed it must reproduce, byte for byte, every deterministic differential signature (pure,
pre-hash and internal; a difference stops the run with ORACLE_DISAGREES). The check adds signing jobs, not
output. The expected verdict of every case and mutation is the oracle's verdict on the exact bytes; the run
stops if it differs from the category's verdict.

Signing is slow in pure Python, so signatures run in `--jobs` worker processes (`--worker`, internal; the
default is at most four). Results are merged by job id, so the output does not depend on the schedule.
Nothing else enters the output: no clock, no ambient randomness, no iteration over unordered data.

Return codes: 0 success (or no difference under --check), 1 differences found by --check, 2 usage, source,
oracle or generation error (nothing is written).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol

if not __package__:
    # Run as a file (also by the workers): make the repository root importable.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.oracle.glaux_oracle import slh  # noqa: E402
from scripts.slh import slh_vectors as fmt  # noqa: E402
from scripts.slh.slh_vectors import SlhVectorError, dump, hx, unhex, ux  # noqa: E402
from scripts.tools import strict_json  # noqa: E402

TOOL: Final = "gen_slh_vectors"
REPO_ROOT: Final = Path(__file__).resolve().parents[2]
THIS_FILE: Final = Path(__file__).resolve()
EXIT_OK, EXIT_DIFF, EXIT_ERROR = 0, 1, 2
DEFAULT_JOBS: Final = max(1, min(4, os.cpu_count() or 1))

ACVP_REL: Final = fmt.VECTORS_REL / fmt.ACVP_DIR
DIFF_REL: Final = fmt.VECTORS_REL / fmt.DIFF_DIR
PINS_REL: Final = Path("test") / "slh" / "SlhVectorPins.sol"

# ---------------------------------------------------------------------------
# ACVP sources.
# ---------------------------------------------------------------------------

ACVP_REPOSITORY: Final = "usnistgov/ACVP-Server"
ACVP_COMMIT: Final = "975de31eb83d87039ec88934fdc47d8c312b892d"
ACVP_VSID: Final = 53
SOURCE_KINDS: Final = ("prompt", "expectedResults", "internalProjection")

#: SHA-256 of the nine source files, as listed in the SHA256SUMS of the vendored ACVP checkout.
_SOURCE_PINS: Final = (
    ("keyGen", "expectedResults", "f35f74b6676d6b369c87e88c36698f28c14d5929d31e507d910288c69258afee"),
    ("keyGen", "internalProjection", "d7c53a1b6450087047b57aae83a5a51a0ac89ecdb23ebe071e83fbb69ae9d920"),
    ("keyGen", "prompt", "bce170976f257ee3dfc8c54ea46722ccb553539847daa6d8048f0216cc28b51c"),
    ("sigGen", "expectedResults", "71e8e0f7e4b0cfd1747314299204d9d4d50968d200a4ae873921eaa7aabeaad1"),
    ("sigGen", "internalProjection", "62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba"),
    ("sigGen", "prompt", "afa673eacdf0aec53512a159159b7632684adfcd0d88f8640a7f6f5796aacdc8"),
    ("sigVer", "expectedResults", "259f5e2a0665de0adc0fefa45b5db3a2a6ed13c3c44d14bdaf64a80aee12c687"),
    ("sigVer", "internalProjection", "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792"),
    ("sigVer", "prompt", "4e7beb1233e47baa0acdd36417c66c45811aa40a4e32ffdb1a35d93b13b289fb"),
)
SOURCE_SHA256: Final = {f"SLH-DSA-{mode}-FIPS205/{kind}.json": digest for mode, kind, digest in _SOURCE_PINS}

#: The test groups of SLH-DSA-SHA2-128s and their case counts, per mode.
EXPECTED_GROUPS: Final = {
    "keyGen": {1: 10},
    "sigGen": {19: 7, 20: 12, 31: 7, 55: 7, 56: 12, 67: 7},
    "sigVer": {19: 14, 20: 14, 31: 14},
}

_TOP_KEYS: Final = frozenset({"vsId", "algorithm", "mode", "revision", "isSample", "testGroups"})


def _source_dir(mode: str) -> str:
    """Directory of one ACVP mode, for example `SLH-DSA-sigVer-FIPS205`."""
    return f"SLH-DSA-{mode}-FIPS205"


def _group_keys(mode: str, kind: str, interface: str) -> frozenset[str]:
    """The closed key set of a source test group."""
    if kind == "expectedResults":
        return frozenset({"tgId", "tests"})
    keys = {"tgId", "testType", "parameterSet", "tests"}
    if mode == "keyGen":
        return frozenset(keys)
    keys.add("signatureInterface")
    if mode == "sigGen":
        keys.add("deterministic")
    if kind == "internalProjection" or interface != "internal":
        keys.add("preHash")
    return frozenset(keys)


def _test_keys(mode: str, kind: str, interface: str, deterministic: bool) -> frozenset[str]:
    """The closed key set of a source test case."""
    external = interface != "internal"
    if mode == "keyGen":
        return frozenset(
            {
                "prompt": {"tcId", "skSeed", "skPrf", "pkSeed"},
                "expectedResults": {"tcId", "sk", "pk"},
                "internalProjection": {"tcId", "deferred", "skSeed", "skPrf", "pkSeed", "sk", "pk"},
            }[kind]
        )
    if mode == "sigGen":
        if kind == "expectedResults":
            return frozenset({"tcId", "signature"})
        keys = {"tcId", "sk", "message"}
        if kind == "internalProjection":
            keys |= {"deferred", "pk", "hashAlg", "signature"}
        elif interface == "preHash":
            keys.add("hashAlg")
        if external:
            keys.add("context")
        if not deterministic:
            keys.add("additionalRandomness")
        return frozenset(keys)
    if kind == "expectedResults":
        return frozenset({"tcId", "testPassed"})
    keys = {"tcId", "pk", "message", "signature"}
    if kind == "internalProjection":
        keys |= {"testPassed", "deferred", "sk", "additionalRandomness", "hashAlg", "reason"}
    elif interface == "preHash":
        keys.add("hashAlg")
    if external:
        keys.add("context")
    return frozenset(keys)


@dataclass(frozen=True, slots=True)
class AcvpGroup:
    """One ACVP test group of SLH-DSA-SHA2-128s: its output group fields and its cases (Python values)."""

    mode: str
    tg_id: int
    group: dict[str, Any]
    cases: tuple[dict[str, Any], ...]

    @property
    def interface(self) -> str:
        """pure, preHash or internal (empty for keyGen)."""
        return "" if self.mode == "keyGen" else fmt.acvp_interface(self.group)


def _shape(where: str, detail: str) -> SlhVectorError:
    """An ACVP source structure the converter does not know."""
    return SlhVectorError("ACVP_UNKNOWN_SHAPE", where, detail)


def _source_hex(value: object, where: str) -> bytes:
    """Bytes of an ACVP hex field (upper or lower case, even length)."""
    if type(value) is not str or len(value) % 2:
        raise _shape(where, "expected a hex string of even length")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise _shape(where, "expected a hex string") from exc


def read_source_documents(acvp_dir: Path) -> dict[str, dict[str, Any]]:
    """The nine source documents by relative path, each checked against its pinned SHA-256 first."""
    documents: dict[str, dict[str, Any]] = {}
    for relative, pinned in sorted(SOURCE_SHA256.items()):
        path = acvp_dir / relative
        if not path.is_file():
            raise SlhVectorError("SOURCE_MISSING", relative)
        raw = path.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != pinned:
            raise SlhVectorError("SOURCE_HASH_MISMATCH", relative, f"sha256 {actual}, pinned {pinned}")
        try:
            document = strict_json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise _shape(relative, f"not a strict JSON document: {exc}") from exc
        if type(document) is not dict:
            raise _shape(relative, "expected an object")
        documents[relative] = document
    return documents


def _index_by(rows: object, key: str, where: str) -> dict[int, dict[str, Any]]:
    """Rows of a list keyed by an integer field that must be unique."""
    if type(rows) is not list:
        raise _shape(where, "expected an array")
    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        if type(row) is not dict or type(row.get(key)) is not int:
            raise _shape(where, f"every element is an object with an integer {key}")
        if row[key] in result:
            raise SlhVectorError("ACVP_INCONSISTENT", where, f"{key} {row[key]} repeated")
        result[row[key]] = row
    return result


def extract_groups(documents: Mapping[str, Mapping[str, Any]]) -> list[AcvpGroup]:
    """The SLH-DSA-SHA2-128s groups of the three modes, with every cross-file agreement checked."""
    groups: list[AcvpGroup] = []
    for mode in fmt.ACVP_MODES:
        docs = {kind: documents[f"{_source_dir(mode)}/{kind}.json"] for kind in SOURCE_KINDS}
        for kind, doc in docs.items():
            where = f"{_source_dir(mode)}/{kind}.json"
            if set(doc) != _TOP_KEYS:
                raise _shape(where, "unknown top-level keys")
            values = (doc["vsId"], doc["algorithm"], doc["mode"], doc["revision"], doc["isSample"])
            if values != (ACVP_VSID, "SLH-DSA", mode, "FIPS205", True):
                raise SlhVectorError("ACVP_INCONSISTENT", where, f"unexpected vector-set header {values}")
        groups.extend(_extract_mode(mode, docs))
    return groups


def _extract_mode(mode: str, docs: Mapping[str, Mapping[str, Any]]) -> list[AcvpGroup]:
    """The groups of one mode."""
    by_kind = {kind: _index_by(docs[kind]["testGroups"], "tgId", f"{mode}/{kind}/testGroups") for kind in docs}
    for kind in ("prompt", "internalProjection"):
        for tg_id, group in by_kind[kind].items():
            interface = group.get("signatureInterface", "")
            interface = "internal" if interface == "internal" else str(group.get("preHash", ""))
            if set(group) != _group_keys(mode, kind, interface):
                raise _shape(f"{mode}/{kind}/tg{tg_id}", f"unknown group keys {sorted(group)}")
    for tg_id, group in by_kind["expectedResults"].items():
        if set(group) != _group_keys(mode, "expectedResults", ""):
            raise _shape(f"{mode}/expectedResults/tg{tg_id}", f"unknown group keys {sorted(group)}")
    selected = sorted(tg for tg, group in by_kind["prompt"].items() if group["parameterSet"] == fmt.PARAMETER_SET)
    projected = sorted(
        tg for tg, group in by_kind["internalProjection"].items() if group["parameterSet"] == fmt.PARAMETER_SET
    )
    if selected != projected:
        raise SlhVectorError("ACVP_INCONSISTENT", mode, "prompt and projection select different groups")
    result = []
    for tg_id in selected:
        if tg_id not in by_kind["expectedResults"]:
            raise SlhVectorError("ACVP_INCONSISTENT", f"{mode}/tg{tg_id}", "no expected results")
        result.append(
            _extract_group(
                mode,
                tg_id,
                by_kind["prompt"][tg_id],
                by_kind["expectedResults"][tg_id],
                by_kind["internalProjection"][tg_id],
            )
        )
    counts = {group.tg_id: len(group.cases) for group in result}
    if counts != EXPECTED_GROUPS[mode]:
        raise SlhVectorError("ACVP_SELECTION", mode, f"groups and counts {counts}")
    return result


def _extract_group(
    mode: str, tg_id: int, prompt: Mapping[str, Any], expected: Mapping[str, Any], projection: Mapping[str, Any]
) -> AcvpGroup:
    """One group: the projection's fields, with every prompt and expected field equal to it."""
    where = f"{mode}/tg{tg_id}"
    for name, value in prompt.items():
        if name != "tests" and projection[name] != value:
            raise SlhVectorError("ACVP_INCONSISTENT", where, f"group field {name} differs")
    if projection["testType"] != "AFT":
        raise _shape(where, "unknown testType")
    group: dict[str, Any] = {"tgId": tg_id, "testType": "AFT", "parameterSet": fmt.PARAMETER_SET}
    interface = ""
    deterministic = False
    if mode != "keyGen":
        if mode == "sigGen":
            if type(projection["deterministic"]) is not bool:
                raise _shape(where, "deterministic must be a boolean")
            deterministic = projection["deterministic"]
            group["deterministic"] = deterministic
        pair = (projection["signatureInterface"], projection["preHash"])
        if pair not in (("external", "pure"), ("external", "preHash"), ("internal", "none")):
            raise _shape(where, f"unknown interface {pair}")
        group["signatureInterface"], group["preHash"] = pair
        interface = fmt.acvp_interface(group)
    tests = {
        kind: _index_by(source["tests"], "tcId", f"{where}/{kind}")
        for kind, source in (("prompt", prompt), ("expectedResults", expected), ("internalProjection", projection))
    }
    if not set(tests["prompt"]) == set(tests["expectedResults"]) == set(tests["internalProjection"]):
        raise SlhVectorError("ACVP_INCONSISTENT", where, "the three files hold different cases")
    cases = []
    for tc_id in sorted(tests["prompt"]):
        rows = {kind: tests[kind][tc_id] for kind in tests}
        for kind, row in rows.items():
            if set(row) != _test_keys(mode, kind, interface, deterministic):
                raise _shape(f"{where}/tc{tc_id}/{kind}", f"unknown test keys {sorted(row)}")
        projected = rows["internalProjection"]
        for kind in ("prompt", "expectedResults"):
            for name, value in rows[kind].items():
                if projected[name] != value:
                    raise SlhVectorError("ACVP_INCONSISTENT", f"{where}/tc{tc_id}", f"{kind} field {name} differs")
        if projected["deferred"] is not False:
            raise _shape(f"{where}/tc{tc_id}", "deferred cases are not supported")
        cases.append(_case(mode, interface, projected, f"{where}/tc{tc_id}"))
    return AcvpGroup(mode, tg_id, group, tuple(cases))


def _case(mode: str, interface: str, row: Mapping[str, Any], where: str) -> dict[str, Any]:
    """The source fields of one case, as Python values."""
    if mode == "keyGen":
        return {
            "tcId": row["tcId"],
            **{k: _source_hex(row[k], where) for k in ("skSeed", "skPrf", "pkSeed", "sk", "pk")},
        }
    hash_alg = row["hashAlg"]
    if hash_alg not in fmt.HASH_ALGS or (hash_alg != "none") != (interface == "preHash"):
        raise _shape(where, f"unknown hashAlg {hash_alg!r}")
    case: dict[str, Any] = {
        "tcId": row["tcId"],
        "interface": interface,
        "hashAlg": hash_alg,
        "pk": _source_hex(row["pk"], where),
        "context": _source_hex(row["context"], where) if "context" in row else b"",
        "message": _source_hex(row["message"], where),
        "signature": _source_hex(row["signature"], where),
    }
    if mode == "sigGen":
        case["sk"] = _source_hex(row["sk"], where)
        case["additionalRandomness"] = (
            _source_hex(row["additionalRandomness"], where) if "additionalRandomness" in row else b""
        )
        return case
    if row["reason"] not in fmt.SIGVER_REASONS or type(row["testPassed"]) is not bool:
        raise _shape(where, f"unknown reason {row['reason']!r}")
    case["reason"], case["testPassed"] = row["reason"], row["testPassed"]
    return case


def groups_from_tree(documents: Mapping[str, Mapping[str, Any]]) -> list[AcvpGroup]:
    """The ACVP groups held by a committed tree (already validated by the strict reader)."""
    groups = []
    for document in documents.values():
        mode, source_group = document["mode"], document["group"]
        group: dict[str, Any] = {name: value for name, value in source_group.items()}
        group["tgId"] = fmt.uint(source_group["tgId"])
        cases = []
        for item in document["vectors"]:
            case: dict[str, Any] = {"tcId": fmt.uint(item["tcId"])}
            for name, value in item.items():
                if name in ("id", "tcId", "mPrime", "expectedPure", "expectedInternal", "prefixVerdict"):
                    continue
                case[name] = unhex(value) if isinstance(value, str) and value.startswith("0x") else value
            cases.append(case)
        groups.append(AcvpGroup(mode, group["tgId"], group, tuple(cases)))
    for mode in fmt.ACVP_MODES:
        counts = {group.tg_id: len(group.cases) for group in groups if group.mode == mode}
        if counts != EXPECTED_GROUPS[mode]:
            raise SlhVectorError("ACVP_SELECTION", mode, f"groups and counts {counts}")
    return sorted(groups, key=lambda group: (fmt.ACVP_MODES.index(group.mode), group.tg_id))


# ---------------------------------------------------------------------------
# Oracle: verdicts, hedged composition and signing jobs.
# ---------------------------------------------------------------------------


def oracle_m_prime(interface: str, context: bytes, hash_alg: str, message: bytes) -> bytes:
    """M' of an interface, built with the oracle's own encoders."""
    if interface == "pure":
        return slh._pure_message(context, message)
    if interface == "preHash":
        return slh._prehash_message(context, slh._prehash(hash_alg), message)
    return message


def sign_internal_hedged(m_prime: bytes, sk: bytes, opt_rand: bytes) -> bytes:
    """FIPS 205 Algorithm 19 with an explicit `opt_rand` of n = 16 bytes, from the oracle's own steps.

    It is `slh._sign_internal` with `opt_rand` in place of PK.seed in line 3 (R = PRF_msg(SK.prf,
    opt_rand, M')); every other step is the oracle's function.
    """
    if type(opt_rand) is not bytes or len(opt_rand) != slh.N:
        size = len(opt_rand) if isinstance(opt_rand, (bytes, bytearray)) else -1
        raise SlhVectorError("BAD_OPT_RAND", "", f"opt_rand must be {slh.N} bytes, got {size}")
    if type(sk) is not bytes or len(sk) != slh.SK_BYTES or type(m_prime) is not bytes:
        raise TypeError("sk must be 64 bytes and M' bytes")
    sk_seed, sk_prf, pk_seed, pk_root = sk[: slh.N], sk[slh.N : 2 * slh.N], sk[2 * slh.N : 3 * slh.N], sk[3 * slh.N :]
    hashes = slh._Hashes(pk_seed)
    r = slh._prf_msg(sk_prf, opt_rand, m_prime)
    md, idx_tree, idx_leaf = slh._split_digest(slh._h_msg(r, pk_seed, pk_root, m_prime))
    adrs = slh._Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(slh.FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    sig_fors = slh._fors_sign(hashes, md, sk_seed, adrs)
    pk_fors = slh._fors_pk_from_sig(hashes, sig_fors, md, adrs)
    return r + sig_fors + slh._ht_sign(hashes, pk_fors, sk_seed, idx_tree, idx_leaf)


def run_job(job: Mapping[str, str]) -> bytes:
    """Execute one signing or key-generation job with the oracle."""
    kind = job["kind"]
    if kind == "keypair":
        sk, pk = slh.keypair(unhex(job["seed"]))
        return sk + pk
    sk = unhex(job["sk"])
    if kind == "sign":
        return slh.sign(sk, unhex(job["message"]), unhex(job["context"]))
    if kind == "hashSign":
        return slh.hash_sign(sk, unhex(job["message"]), unhex(job["context"]), job["hashAlg"])
    if kind == "signInternal":
        return slh._sign_internal(unhex(job["mPrime"]), sk)
    if kind == "signHedged":
        return sign_internal_hedged(unhex(job["mPrime"]), sk, unhex(job["optRand"]))
    raise SlhVectorError("GENERATION", job.get("id", ""), f"unknown job kind {kind!r}")


class Signer(Protocol):
    """Runs a batch of jobs and returns their results by job id."""

    def run(self, jobs: Sequence[Mapping[str, str]]) -> dict[str, bytes]:
        """Execute every job; the result maps each job id to its bytes."""
        ...


class PoolSigner:
    """Runs jobs in `workers` processes of this file (`--worker`), or in-process for one worker."""

    def __init__(self, workers: int) -> None:
        """Remember the number of worker processes."""
        self.workers = workers

    def run(self, jobs: Sequence[Mapping[str, str]]) -> dict[str, bytes]:
        """Execute every job; results are merged by id, independent of the schedule."""
        ordered = sorted(jobs, key=lambda job: job["id"])
        ids = [job["id"] for job in ordered]
        if len(set(ids)) != len(ids):
            raise SlhVectorError("GENERATION", "", "duplicate job ids")
        if self.workers <= 1 or len(ordered) <= 1:
            return {job["id"]: run_job(job) for job in ordered}
        chunks = [chunk for chunk in (ordered[index :: self.workers] for index in range(self.workers)) if chunk]
        command = [sys.executable, "-I", str(THIS_FILE), "--worker"]
        processes = [
            subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in chunks
        ]
        for process, chunk in zip(processes, chunks, strict=True):
            assert process.stdin is not None
            process.stdin.write(json.dumps(list(chunk)).encode("ascii"))
            process.stdin.close()
        results: dict[str, bytes] = {}
        failures = []
        for process in processes:
            assert process.stdout is not None and process.stderr is not None
            output, errors = process.stdout.read(), process.stderr.read()
            if process.wait() != 0:
                failures.append(errors.decode("utf-8", "replace")[-2000:])
                continue
            results.update({key: unhex(value) for key, value in json.loads(output).items()})
        if failures:
            raise SlhVectorError("WORKER_FAILED", "", failures[0])
        if sorted(results) != ids:
            raise SlhVectorError("WORKER_FAILED", "", "the workers returned another set of jobs")
        return results


def worker_main() -> int:
    """Worker process: read a JSON array of jobs on stdin, write {id: hex result} on stdout."""
    jobs = json.loads(sys.stdin.read())
    results = {job["id"]: hx(run_job(job)) for job in jobs}
    sys.stdout.write(json.dumps(results))
    return EXIT_OK


def _disagree(where: str, detail: str) -> SlhVectorError:
    """The oracle and NIST disagree: the run stops and the oracle is not touched."""
    return SlhVectorError("ORACLE_DISAGREES", where, detail)


def _acvp_where(group: AcvpGroup, case: Mapping[str, Any]) -> str:
    """`sigVer tg19 tc258`-style location of an ACVP case."""
    return f"{group.mode} tg{group.tg_id} tc{case['tcId']}"


def acvp_verdicts(groups: Sequence[AcvpGroup]) -> dict[str, dict[str, Any]]:
    """Oracle verdicts and M' of every sigGen and sigVer case; a sigVer disagreement with NIST stops the run."""
    result: dict[str, dict[str, Any]] = {}
    for group in groups:
        if group.mode == "keyGen":
            continue
        interface = group.interface
        for case in group.cases:
            where = _acvp_where(group, case)
            pk, context, message, signature = case["pk"], case["context"], case["message"], case["signature"]
            m_prime = oracle_m_prime(interface, context, case["hashAlg"], message)
            internal = slh._verify_internal(m_prime, signature, pk)
            pure = slh.verify(pk, message, signature, context)
            prefix = len(signature) == fmt.SIG_BYTES + 1 and slh._verify_internal(m_prime, signature[:-1], pk)
            if group.mode == "sigVer":
                passed = case["testPassed"]
                if interface == "pure":
                    own = pure
                elif interface == "preHash":
                    own = slh.hash_verify(pk, message, signature, context, case["hashAlg"])
                else:
                    own = slh._verify_internal(message, signature, pk)
                if own is not passed:
                    raise _disagree(where, f"oracle {own}, ACVP testPassed {passed}")
                if internal is not passed:
                    raise _disagree(where, f"oracle on M' {internal}, ACVP testPassed {passed}")
            if interface != "pure" and pure:
                raise _disagree(where, "a non-pure signature verifies with the pure interface")
            result[where] = {"mPrime": m_prime, "pure": pure, "internal": internal, "prefix": prefix}
    return result


def acvp_jobs(groups: Sequence[AcvpGroup]) -> list[dict[str, str]]:
    """Key-generation and signing jobs that reproduce the ACVP keyGen and sigGen cases."""
    jobs = []
    for group in groups:
        for case in group.cases:
            job_id = "acvp/" + fmt.acvp_case_id(group.mode, group.tg_id, case["tcId"])
            if group.mode == "keyGen":
                jobs.append(
                    {"id": job_id, "kind": "keypair", "seed": hx(case["skSeed"] + case["skPrf"] + case["pkSeed"])}
                )
                continue
            if group.mode != "sigGen":
                continue
            interface, sk = group.interface, hx(case["sk"])
            if not group.group["deterministic"]:
                m_prime = oracle_m_prime(interface, case["context"], case["hashAlg"], case["message"])
                jobs.append(
                    {
                        "id": job_id,
                        "kind": "signHedged",
                        "sk": sk,
                        "mPrime": hx(m_prime),
                        "optRand": hx(case["additionalRandomness"]),
                    }
                )
            elif interface == "pure":
                jobs.append(
                    {
                        "id": job_id,
                        "kind": "sign",
                        "sk": sk,
                        "message": hx(case["message"]),
                        "context": hx(case["context"]),
                    }
                )
            elif interface == "preHash":
                jobs.append(
                    {
                        "id": job_id,
                        "kind": "hashSign",
                        "sk": sk,
                        "message": hx(case["message"]),
                        "context": hx(case["context"]),
                        "hashAlg": case["hashAlg"],
                    }
                )
            else:
                jobs.append({"id": job_id, "kind": "signInternal", "sk": sk, "mPrime": hx(case["message"])})
    return jobs


def check_acvp_results(groups: Sequence[AcvpGroup], results: Mapping[str, bytes]) -> None:
    """Every keyGen pair and every sigGen signature reproduced byte for byte."""
    for group in groups:
        for case in group.cases:
            job_id = "acvp/" + fmt.acvp_case_id(group.mode, group.tg_id, case["tcId"])
            where = _acvp_where(group, case)
            if group.mode == "keyGen":
                if results[job_id] != case["sk"] + case["pk"]:
                    raise _disagree(where, "the oracle key pair differs from ACVP")
            elif group.mode == "sigGen" and results[job_id] != case["signature"]:
                raise _disagree(where, "the oracle signature differs from ACVP")


# ---------------------------------------------------------------------------
# ACVP rendering.
# ---------------------------------------------------------------------------


def _acvp_vector(group: AcvpGroup, case: Mapping[str, Any], verdict: Mapping[str, Any] | None) -> dict[str, Any]:
    """The JSON vector of one case."""
    head = {"id": fmt.acvp_case_id(group.mode, group.tg_id, case["tcId"]), "tcId": ux(case["tcId"])}
    if group.mode == "keyGen":
        return head | {name: hx(case[name]) for name in ("skSeed", "skPrf", "pkSeed", "sk", "pk")}
    assert verdict is not None
    body: dict[str, Any] = {"interface": group.interface, "hashAlg": case["hashAlg"]}
    if group.mode == "sigGen":
        body |= {
            "sk": hx(case["sk"]),
            "pk": hx(case["pk"]),
            "context": hx(case["context"]),
            "message": hx(case["message"]),
            "additionalRandomness": hx(case["additionalRandomness"]),
            "signature": hx(case["signature"]),
            "mPrime": hx(verdict["mPrime"]),
            "expectedPure": verdict["pure"],
            "expectedInternal": verdict["internal"],
        }
        return head | body
    body |= {
        "reason": case["reason"],
        "testPassed": case["testPassed"],
        "pk": hx(case["pk"]),
        "context": hx(case["context"]),
        "message": hx(case["message"]),
        "signature": hx(case["signature"]),
        "mPrime": hx(verdict["mPrime"]),
        "expectedPure": verdict["pure"],
        "expectedInternal": verdict["internal"],
        "prefixVerdict": bool(verdict["prefix"]),
    }
    return head | body


def _acvp_group_json(group: AcvpGroup) -> dict[str, Any]:
    """The JSON group fields of a file."""
    out: dict[str, Any] = {
        "tgId": ux(group.tg_id),
        "testType": group.group["testType"],
        "parameterSet": fmt.PARAMETER_SET,
    }
    if group.mode == "sigGen":
        out["deterministic"] = group.group["deterministic"]
    if group.mode != "keyGen":
        out["signatureInterface"] = group.group["signatureInterface"]
        out["preHash"] = group.group["preHash"]
    return out


def render_acvp(groups: Sequence[AcvpGroup], verdicts: Mapping[str, Mapping[str, Any]]) -> dict[str, bytes]:
    """Every file of the ACVP tree, by path relative to the tree."""
    files: dict[str, bytes] = {}
    rows = []
    for group in groups:
        vectors = [
            _acvp_vector(group, case, verdicts.get(_acvp_where(group, case)))
            for case in sorted(group.cases, key=lambda case: case["tcId"])
        ]
        document = {
            "format": fmt.ACVP_FORMAT,
            "mode": group.mode,
            "group": _acvp_group_json(group),
            "count": ux(len(vectors)),
            "vectors": vectors,
        }
        raw = dump(document)
        name = fmt.acvp_file_name(group.mode, group.tg_id)
        files[name] = raw
        rows.append(
            {
                "path": name,
                "sha256": hx(hashlib.sha256(raw).digest()),
                "mode": group.mode,
                "tgId": ux(group.tg_id),
                "count": ux(len(vectors)),
            }
        )
    rows.sort(key=lambda row: row["path"])
    manifest = {
        "format": fmt.ACVP_MANIFEST_FORMAT,
        "source": {
            "repository": ACVP_REPOSITORY,
            "commit": ACVP_COMMIT,
            "vsId": ux(ACVP_VSID),
            "isSample": True,
            "files": [{"path": path, "sha256": "0x" + digest} for path, digest in sorted(SOURCE_SHA256.items())],
        },
        "files": rows,
    }
    files[fmt.MANIFEST_NAME] = dump(manifest)
    files[fmt.README_NAME] = acvp_readme(groups).encode("ascii")
    fmt.check_acvp_tree(files)
    return dict(sorted(files.items()))


def acvp_readme(groups: Sequence[AcvpGroup]) -> str:
    """The README of the ACVP tree: provenance, licence and content."""
    lines = [
        "# NIST ACVP vectors for SLH-DSA-SHA2-128s",
        "",
        "Every keyGen, sigGen and sigVer case of the parameter set SLH-DSA-SHA2-128s from the NIST ACVP sample",
        "vector set, converted to JSON for the tests in `test/slh/`. Generated by",
        "`scripts/slh/gen_slh_vectors.py`; do not edit by hand (`gen_slh_vectors.py --check` compares every byte).",
        "",
        "## Source",
        "",
        f"- Repository: `{ACVP_REPOSITORY}`, commit `{ACVP_COMMIT}`.",
        f"- Vector set id {ACVP_VSID}, `isSample` true: a NIST sample set, not a certification run.",
        "- Files and their SHA-256 (checked before every conversion):",
        "",
        "| File | SHA-256 |",
        "|---|---|",
    ]
    lines += [f"| `{path}` | `{digest}` |" for path, digest in sorted(SOURCE_SHA256.items())]
    lines += [
        "",
        "The three files of a mode must agree on every field of every case; the converter fails on any field,",
        "group or value it does not know. Hex is written as `0x` followed by lowercase digits; the bytes are",
        "unchanged.",
        "",
        "## Licence",
        "",
        "The ACVP vectors are published by NIST, an agency of the United States government. They are not",
        "subject to copyright protection in the United States (public domain).",
        "",
        "## Content",
        "",
        "| File | Mode | Group | Interface | Cases |",
        "|---|---|---|---|---|",
    ]
    for group in groups:
        kind = group.interface or "-"
        if group.mode == "sigGen":
            kind += ", deterministic" if group.group["deterministic"] else ", hedged"
        name = fmt.acvp_file_name(group.mode, group.tg_id)
        lines.append(f"| `{name}` | {group.mode} | {group.tg_id} | {kind} | {len(group.cases)} |")
    lines += [
        "",
        "Derived fields, recomputed with the FIPS 205 oracle of `scripts/oracle` at every generation:",
        "",
        "- `mPrime`: the message of Algorithm 20 for the case's interface (`0x00 || u8(|ctx|) || ctx || M` for",
        "  pure, `0x01 || u8(|ctx|) || ctx || OID || PH(M)` for preHash, the message itself for internal);",
        "- `expectedPure`: the verdict of Algorithm 24 on the case's pk, context, message and signature;",
        "- `expectedInternal`: the verdict of Algorithm 20 on `mPrime`;",
        "- `prefixVerdict` (sigVer): for a signature one byte too long, the verdict of Algorithm 20 on its first",
        "  7856 bytes; false otherwise.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Differential corpus.
# ---------------------------------------------------------------------------

#: Seed of the differential corpus; every file records it.
SEED: Final = hashlib.sha256(b"glaux SLH-DSA-SHA2-128s differential vectors, seed 1").digest()

PREHASH_ALGS: Final = ("SHA2-256", "SHA2-512", "SHA3-256", "SHAKE-128", "SHAKE-256")
#: Message lengths of the positive.message cases (empty context). The SHA-256 input of H_msg is
#: R ‖ PK.seed ‖ PK.root ‖ 0x00 ‖ 0x00 ‖ m, 50 + |m| bytes: 5/6 and 69/70 cross the padding boundaries
#: (55/56, 119/120 bytes), 14 and 78 fill whole blocks, 13-15 and 77-79 sit at 32-byte word boundaries; M' itself
#: is one or two whole words for 30 and 62.
MESSAGE_LENGTHS: Final = (0, 1, 5, 6, 13, 14, 15, 30, 31, 33, 62, 64, 65, 69, 70, 77, 78, 79)
CONTEXT_LENGTHS: Final = (1, 32, 254, 255, 256, 257, 300, 511, 1024, 65536)
GRIND_LIMIT: Final = 1 << 24


def derive(seed: bytes, label: str, length: int) -> bytes:
    """`length` bytes from `seed` and `label`: SHA-256(seed ‖ u32(|label|) ‖ label ‖ u32(i)) for i = 0, 1, ..."""
    tag = label.encode("ascii")
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + len(tag).to_bytes(4, "big") + tag + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def digest_fields(digest: bytes) -> dict[str, Any]:
    """The index fields of an H_msg digest (FIPS 205 Algorithm 20 lines 7-10; 21 + 7 + 2 bytes)."""
    tree_raw = int.from_bytes(digest[21:28], "big")
    leaf_raw = int.from_bytes(digest[28:30], "big")
    idx_tree = tree_raw & ((1 << 54) - 1)
    return {
        "treeHigh": tree_raw >> 54,
        "leafHigh": leaf_raw >> 9,
        "leaf": leaf_raw & 511,
        "layer1": idx_tree & 511,
        "layer6": idx_tree >> 45,
        "fors0": int.from_bytes(digest[0:2], "big") >> 4,
        "fors13": int.from_bytes(digest[19:21], "big") & 0xFFF,
    }


#: Boundary targets reached by grinding opt_rand; each costs about 2^12 to 2^18 cheap trials.
BOUNDARY_TARGETS: Final[dict[str, Callable[[dict[str, Any]], bool]]] = {
    "leaf0": lambda f: f["leaf"] == 0 and f["layer6"] == 511,
    "leaf511": lambda f: f["leaf"] == 511 and f["layer6"] == 0,
    "high1": lambda f: f["treeHigh"] == 3 and f["leafHigh"] == 127 and f["layer1"] == 0,
    "high0": lambda f: f["treeHigh"] == 0 and f["leafHigh"] == 0 and f["layer1"] == 511,
    "fors0": lambda f: f["fors0"] == 0,
    "fors4095": lambda f: f["fors13"] == 4095,
}


@dataclass(frozen=True, slots=True)
class Spec:
    """One signature to make: key index, signer, hash name, signing context and message, opt_rand."""

    key: int
    signer: str
    message: bytes
    context: bytes = b""
    hash_alg: str = "none"
    opt_rand: bytes = b""


@dataclass(slots=True)
class Plan:
    """Inputs of the differential corpus, all derived from the seed."""

    seed: bytes
    keys: list[tuple[bytes, bytes]] = field(default_factory=list)
    specs: dict[str, Spec] = field(default_factory=dict)

    def value(self, label: str, length: int) -> bytes:
        """Derived bytes of this plan."""
        return derive(self.seed, label, length)

    @property
    def d0(self) -> bytes:
        """The main 32-byte digest."""
        return self.value("digest/0", 32)

    @property
    def d1(self) -> bytes:
        """A second digest (the "other message")."""
        return self.value("digest/1", 32)

    def context(self, length: int) -> bytes:
        """The derived context of `length` bytes."""
        return self.value(f"context/{length}", length)

    def message(self, length: int) -> bytes:
        """The derived message of `length` bytes."""
        return self.value(f"message/{length}", length)


def key_jobs(plan: Plan) -> list[dict[str, str]]:
    """Jobs that make the two differential key pairs."""
    return [
        {"id": f"diff/key/{index}", "kind": "keypair", "seed": hx(plan.value(f"key/{index}", 48))} for index in (0, 1)
    ]


def grind(plan: Plan, label: str, m_prime: bytes) -> bytes:
    """The first derived opt_rand whose H_msg digest under key 0 meets a boundary target."""
    sk, pk = plan.keys[0]
    target = BOUNDARY_TARGETS[label]
    for attempt in range(GRIND_LIMIT):
        opt_rand = plan.value(f"grind/{label}/{attempt}", fmt.OPT_RAND_BYTES)
        r = slh._prf_msg(sk[slh.N : 2 * slh.N], opt_rand, m_prime)
        if target(digest_fields(slh._h_msg(r, pk[: slh.N], pk[slh.N :], m_prime))):
            return opt_rand
    raise SlhVectorError("GENERATION", label, "no opt_rand reached the boundary target")


def make_specs(plan: Plan) -> None:
    """Every signature of the corpus (keys must be known for the boundary grinding)."""
    d0, d1, zero, ones = plan.d0, plan.d1, bytes(32), b"\xff" * 32
    c = {length: plan.context(length) for length in CONTEXT_LENGTHS}
    specs = plan.specs
    specs["k0.d0.det"] = Spec(0, "pure", d0)
    specs["k0.d0.hedged-random"] = Spec(0, "pure-hedged", d0, opt_rand=plan.value("opt-rand/k0/d0/random", 16))
    specs["k0.d0.hedged-zero"] = Spec(0, "pure-hedged", d0, opt_rand=bytes(16))
    specs["k0.d0.hedged-ones"] = Spec(0, "pure-hedged", d0, opt_rand=b"\xff" * 16)
    specs["k1.d0.det"] = Spec(1, "pure", d0)
    specs["k1.d0.hedged"] = Spec(1, "pure-hedged", d0, opt_rand=plan.value("opt-rand/k1/d0", 16))
    specs["k0.dzero.det"] = Spec(0, "pure", zero)
    specs["k0.dzero.hedged"] = Spec(0, "pure-hedged", zero, opt_rand=plan.value("opt-rand/k0/dzero", 16))
    specs["k0.dones.det"] = Spec(0, "pure", ones)
    specs["k0.dones.hedged"] = Spec(0, "pure-hedged", ones, opt_rand=plan.value("opt-rand/k0/dones", 16))
    specs["k0.d1.det"] = Spec(0, "pure", d1)
    for length in (1, 32, 254, 255):
        specs[f"k0.ctx{length}"] = Spec(0, "pure", d0, c[length])
    specs["k0.ctxzero"] = Spec(0, "pure", d0, b"\x00")
    for alg in PREHASH_ALGS:
        specs[f"k0.prehash.{alg}"] = Spec(0, "prehash", d0, hash_alg=alg)
    specs["k0.internal.raw"] = Spec(0, "internal", d0)
    for name, prefix in (("01", b"\x01\x00"), ("02", b"\x02\x00"), ("ff", b"\xff\x00")):
        specs[f"k0.internal.prefix{name}"] = Spec(0, "internal", prefix + d0)
    specs["k0.internal.empty"] = Spec(0, "internal", b"")
    specs["k0.doublewrap"] = Spec(0, "pure", b"\x00\x00" + d0)
    specs["k0.ctx256.wrap"] = Spec(0, "pure", c[256] + d0)
    specs["k0.ctx256.clamp"] = Spec(0, "pure", d0, c[256][:255])
    specs["k0.ctx256.split"] = Spec(0, "pure", c[256][255:] + d0, c[256][:255])
    specs["k0.ctx257.wrap"] = Spec(0, "pure", c[257][1:] + d0, c[257][:1])
    specs["k0.ctx511.wrap"] = Spec(0, "pure", c[511][255:] + d0, c[511][:255])
    for length in MESSAGE_LENGTHS:
        specs[f"k0.message{length}"] = Spec(0, "pure", plan.message(length))
    m_prime = slh._pure_message(b"", d0)
    for label in BOUNDARY_TARGETS:
        specs[f"k0.boundary.{label}"] = Spec(0, "pure-hedged", d0, opt_rand=grind(plan, label, m_prime))


def spec_m_prime(spec: Spec) -> bytes:
    """The M' a spec is signed on, with the oracle's encoders."""
    if spec.signer.startswith("pure"):
        return slh._pure_message(spec.context, spec.message)
    if spec.signer == "prehash":
        return slh._prehash_message(spec.context, slh._prehash(spec.hash_alg), spec.message)
    return spec.message


#: Signers of the deterministic specs (`slh.sign`, `slh.hash_sign`, `slh._sign_internal`).
DETERMINISTIC_SIGNERS: Final = ("pure", "prehash", "internal")
HEDGED_CHECK_PREFIX: Final = "diff/check/hedged-with-pk-seed/"


def hedged_check_names(plan: Plan) -> list[str]:
    """Every deterministic spec: the hedged composition with opt_rand = PK.seed must reproduce its signature."""
    return [name for name, spec in plan.specs.items() if spec.signer in DETERMINISTIC_SIGNERS]


def sign_jobs(plan: Plan) -> list[dict[str, str]]:
    """The signing jobs of the corpus, plus one hedged job with opt_rand = PK.seed per deterministic spec."""
    jobs = []
    for name, spec in plan.specs.items():
        sk = hx(plan.keys[spec.key][0])
        job: dict[str, str] = {"id": f"diff/{name}", "sk": sk}
        if spec.signer == "pure":
            job |= {"kind": "sign", "message": hx(spec.message), "context": hx(spec.context)}
        elif spec.signer == "prehash":
            job |= {
                "kind": "hashSign",
                "message": hx(spec.message),
                "context": hx(spec.context),
                "hashAlg": spec.hash_alg,
            }
        elif spec.signer == "internal":
            job |= {"kind": "signInternal", "mPrime": hx(spec.message)}
        else:
            job |= {"kind": "signHedged", "mPrime": hx(spec_m_prime(spec)), "optRand": hx(spec.opt_rand)}
        jobs.append(job)
    for name in hedged_check_names(plan):
        spec = plan.specs[name]
        sk, pk = plan.keys[spec.key]
        jobs.append(
            {
                "id": HEDGED_CHECK_PREFIX + name,
                "kind": "signHedged",
                "sk": hx(sk),
                "mPrime": hx(spec_m_prime(spec)),
                "optRand": hx(pk[: slh.N]),
            }
        )
    return jobs


def check_hedged_with_pk_seed(names: Sequence[str], results: Mapping[str, bytes]) -> None:
    """Each checked deterministic signature equals the hedged composition with opt_rand = PK.seed, byte for byte."""
    for name in names:
        if results[HEDGED_CHECK_PREFIX + name] != results[f"diff/{name}"]:
            raise _disagree(f"diff {name}", "the hedged composition with opt_rand = PK.seed differs from the oracle")


class Corpus:
    """Builds the differential files: cases, mutations and their oracle verdicts."""

    def __init__(self, plan: Plan, signatures: Mapping[str, bytes]) -> None:
        """Bind the plan and the signatures by spec name."""
        self.plan = plan
        self.signatures = signatures
        self.files: dict[str, dict[str, list[dict[str, Any]]]] = {}

    def pk(self, index: int) -> bytes:
        """Public key of key `index`."""
        return self.plan.keys[index][1]

    def case(
        self,
        group: str,
        case_id: str,
        category: str,
        spec_name: str,
        *,
        api: str = "pure",
        ctx: bytes | None = None,
        m: bytes | None = None,
        anchor: str = "",
    ) -> dict[str, Any]:
        """Add a case signed by `spec_name`, verified on (`ctx`, `m`) (default: its signing inputs)."""
        spec = self.plan.specs[spec_name]
        item = {
            "id": case_id,
            "category": category,
            "api": api,
            "key": ux(spec.key),
            "signer": spec.signer,
            "hashAlg": spec.hash_alg,
            "signedCtx": hx(spec.context),
            "signedMessage": hx(spec.message),
            "optRand": hx(spec.opt_rand),
            "pk": hx(self.pk(spec.key)),
            "ctx": hx(spec.context if ctx is None else ctx),
            "m": hx(spec.message if m is None else m),
            "sig": hx(self.signatures[spec_name]),
            "expected": fmt.CASE_CATEGORIES[category].expected,
            "anchor": anchor,
        }
        self.files.setdefault(group, {"cases": [], "mutations": []})["cases"].append(item)
        return item

    def mutation(
        self,
        group: str,
        mutation_id: str,
        parent: str,
        category: str,
        *,
        offset: int = 0,
        bit: int = 0,
        value: bytes | None = None,
        segment: str = "none",
        seg_a: int = 0,
        seg_b: int = 0,
    ) -> None:
        """Add a one-field mutation of `parent`; a flip when `value` is None, a replacement otherwise."""
        rule = fmt.MUTATION_CATEGORIES[category]
        item = {
            "id": mutation_id,
            "parent": parent,
            "category": category,
            "field": rule.field,
            "op": "flip" if value is None else "replace",
            "offset": ux(offset),
            "bit": ux(bit),
            "value": "0x" if value is None else hx(value),
            "segment": segment,
            "segA": ux(seg_a),
            "segB": ux(seg_b),
            "expected": False,
        }
        self.files[group]["mutations"].append(item)

    def sig(self, spec_name: str) -> bytes:
        """The signature of a spec."""
        return self.signatures[spec_name]


def _alternating_bit(byte: int) -> int:
    """Bit 7 on even bytes and bit 0 on odd bytes, so both ends of the byte are exercised."""
    return 7 if byte % 2 == 0 else 0


def _swap(data: bytes, first: int, second: int, size: int) -> bytes:
    """`data` with two non-overlapping segments of `size` bytes exchanged."""
    out = bytearray(data)
    out[first : first + size], out[second : second + size] = data[second : second + size], data[first : first + size]
    return bytes(out)


def _reverse_nodes(data: bytes, start: int, count: int) -> bytes:
    """`data` with `count` consecutive n-byte nodes from `start` in reverse order."""
    nodes = [data[start + index * fmt.N : start + (index + 1) * fmt.N] for index in range(count)]
    return data[:start] + b"".join(reversed(nodes)) + data[start + count * fmt.N :]


def _fill(data: bytes, start: int, size: int, byte: int) -> bytes:
    """`data` with `size` bytes from `start` set to `byte`."""
    return data[:start] + bytes([byte]) * size + data[start + size :]


def build_positive(corpus: Corpus) -> None:
    """Positives with the account's shape, both signer profiles, other contexts and message lengths."""
    group = "positive"
    v17 = (
        ("pos/k0/d0/det", "k0.d0.det"),
        ("pos/k0/d0/hedged-random", "k0.d0.hedged-random"),
        ("pos/k0/d0/hedged-zero", "k0.d0.hedged-zero"),
        ("pos/k0/d0/hedged-ones", "k0.d0.hedged-ones"),
        ("pos/k1/d0/det", "k1.d0.det"),
        ("pos/k1/d0/hedged", "k1.d0.hedged"),
        ("pos/k0/dzero/det", "k0.dzero.det"),
        ("pos/k0/dzero/hedged", "k0.dzero.hedged"),
        ("pos/k0/dones/det", "k0.dones.det"),
        ("pos/k0/dones/hedged", "k0.dones.hedged"),
        ("pos/k0/d1/det", "k0.d1.det"),
    )
    for case_id, spec in v17:
        corpus.case(group, case_id, "positive.v17", spec)
    for length in (1, 32, 254, 255):
        corpus.case(group, f"pos/k0/ctx{length}", "positive.context", f"k0.ctx{length}")
    for length in MESSAGE_LENGTHS:
        corpus.case(group, f"pos/k0/message{length}", "positive.message", f"k0.message{length}")
    for case_id, _ in v17:
        corpus.mutation(group, f"{case_id}/flip-last", case_id, "m.flip", offset=31, bit=0)
    for length in MESSAGE_LENGTHS:
        parent = f"pos/k0/message{length}"
        if length:
            corpus.mutation(group, f"{parent}/flip-last", parent, "m.flip", offset=length - 1, bit=0)
        else:
            corpus.mutation(group, f"{parent}/append-zero", parent, "m.length", value=b"\x00")


def build_pk(corpus: Corpus) -> None:
    """Changes of the public key only."""
    group, parent = "pk", "pk/parent"
    corpus.case(group, parent, "positive.v17", "k0.d0.det")
    pk, other = corpus.pk(0), corpus.pk(1)
    for byte in range(fmt.PK_BYTES):
        half, segment = ("seed", "pkSeed") if byte < fmt.N else ("root", "pkRoot")
        category = "pk.seedFlip" if byte < fmt.N else "pk.rootFlip"
        corpus.mutation(
            group,
            f"pk/{half}-flip/b{byte:02d}",
            parent,
            category,
            offset=byte,
            bit=_alternating_bit(byte),
            segment=segment,
        )
    seed, root = pk[: fmt.N], pk[fmt.N :]
    corpus.mutation(group, "pk/halves-swapped", parent, "pk.halvesSwapped", value=root + seed)
    corpus.mutation(group, "pk/other-key", parent, "pk.otherKey", value=other)
    corpus.mutation(group, "pk/mixed/seed-other", parent, "pk.mixedHalves", value=other[: fmt.N] + root)
    corpus.mutation(group, "pk/mixed/root-other", parent, "pk.mixedHalves", value=seed + other[fmt.N :])
    corpus.mutation(group, "pk/constant/zero", parent, "pk.constant", value=bytes(32))
    corpus.mutation(group, "pk/constant/ones", parent, "pk.constant", value=b"\xff" * 32)
    lengths = (
        ("0", b""),
        ("1", pk[:1]),
        ("16", pk[:16]),
        ("31-drop-last", pk[:31]),
        ("31-drop-first", pk[1:]),
        ("33-append-zero", pk + b"\x00"),
        ("33-prepend-zero", b"\x00" + pk),
        ("64", pk + pk),
        ("65", pk + pk + b"\x00"),
        ("1024", pk + corpus.plan.value("pk/1024", 1024 - fmt.PK_BYTES)),
    )
    for label, value in lengths:
        corpus.mutation(group, f"pk/length/{label}", parent, "pk.length", value=value)


def build_sig_fors(corpus: Corpus) -> None:
    """One-bit flips of R and of every FORS node, at both ends of each node."""
    group, parent = "sig-fors", "sig-fors/parent"
    corpus.case(group, parent, "positive.v17", "k0.d0.det")
    for byte in range(fmt.N):
        corpus.mutation(
            group, f"sig/r-flip/b{byte:02d}", parent, "sig.rFlip", offset=byte, bit=_alternating_bit(byte), segment="r"
        )
    ends = (("first", 0, 7), ("last", fmt.N - 1, 0))
    for tree in range(fmt.K):
        for end, delta, bit in ends:
            corpus.mutation(
                group,
                f"sig/fors-secret/t{tree:02d}/{end}",
                parent,
                "sig.forsSecretFlip",
                offset=fmt.fors_secret_offset(tree) + delta,
                bit=bit,
                segment="forsSecret",
                seg_a=tree,
            )
    for tree in range(fmt.K):
        for node in range(fmt.A):
            for end, delta, bit in ends:
                corpus.mutation(
                    group,
                    f"sig/fors-auth/t{tree:02d}/j{node:02d}/{end}",
                    parent,
                    "sig.forsAuthFlip",
                    offset=fmt.fors_auth_offset(tree, node) + delta,
                    bit=bit,
                    segment="forsAuth",
                    seg_a=tree,
                    seg_b=node,
                )


def build_sig_ht(corpus: Corpus) -> None:
    """One-bit flips of every WOTS+ chain value and XMSS authentication node of every layer."""
    group, parent = "sig-ht", "sig-ht/parent"
    corpus.case(group, parent, "positive.v17", "k0.d0.det")
    ends = (("first", 0, 7), ("last", fmt.N - 1, 0))
    for layer in range(fmt.D):
        for chain in range(fmt.LEN):
            for end, delta, bit in ends:
                corpus.mutation(
                    group,
                    f"sig/wots/l{layer}/c{chain:02d}/{end}",
                    parent,
                    "sig.wotsChainFlip",
                    offset=fmt.wots_chain_offset(layer, chain) + delta,
                    bit=bit,
                    segment="wotsChain",
                    seg_a=layer,
                    seg_b=chain,
                )
    for layer in range(fmt.D):
        for node in range(fmt.HP):
            for end, delta, bit in ends:
                corpus.mutation(
                    group,
                    f"sig/xmss-auth/l{layer}/j{node}/{end}",
                    parent,
                    "sig.xmssAuthFlip",
                    offset=fmt.xmss_auth_offset(layer, node) + delta,
                    bit=bit,
                    segment="xmssAuth",
                    seg_a=layer,
                    seg_b=node,
                )


def build_sig_other(corpus: Corpus) -> None:
    """Structural replacements of the signature: swaps, foreign parts, constants, lengths, splices."""
    group, parent = "sig-other", "sig-other/parent"
    corpus.case(group, parent, "positive.v17", "k0.d0.det")
    corpus.case(group, "sig-other/hedged-a", "positive.v17", "k0.d0.hedged-random")
    corpus.case(group, "sig-other/hedged-b", "positive.v17", "k0.d0.hedged-zero")
    sig, other = corpus.sig("k0.d0.det"), corpus.sig("k0.d1.det")
    n, tree_bytes, layer_bytes = fmt.N, fmt.FORS_TREE_BYTES, fmt.XMSS_BYTES
    swaps: list[tuple[str, bytes]] = []
    for tree in range(fmt.K - 1):
        swaps.append(
            (
                f"fors-trees/{tree:02d}-{tree + 1:02d}",
                _swap(sig, fmt.fors_secret_offset(tree), fmt.fors_secret_offset(tree + 1), tree_bytes),
            )
        )
    for layer in range(fmt.D - 1):
        swaps.append(
            (
                f"ht-layers/{layer}-{layer + 1}",
                _swap(sig, fmt.ht_layer_offset(layer), fmt.ht_layer_offset(layer + 1), layer_bytes),
            )
        )
    for layer in (0, fmt.D - 1):
        for first, second in ((0, 1), (31, 32), (33, 34)):
            swaps.append(
                (
                    f"wots/l{layer}/c{first:02d}-c{second:02d}",
                    _swap(sig, fmt.wots_chain_offset(layer, first), fmt.wots_chain_offset(layer, second), n),
                )
            )
    swaps.append(("fors-auth/t00/j00-j01", _swap(sig, fmt.fors_auth_offset(0, 0), fmt.fors_auth_offset(0, 1), n)))
    swaps.append(("xmss-auth/l0/j0-j1", _swap(sig, fmt.xmss_auth_offset(0, 0), fmt.xmss_auth_offset(0, 1), n)))
    swaps.append(("xmss-auth/l6/j0-j1", _swap(sig, fmt.xmss_auth_offset(6, 0), fmt.xmss_auth_offset(6, 1), n)))
    swaps.append(("fors-auth-reversed/t00", _reverse_nodes(sig, fmt.fors_auth_offset(0, 0), fmt.A)))
    swaps.append(("xmss-auth-reversed/l0", _reverse_nodes(sig, fmt.xmss_auth_offset(0, 0), fmt.HP)))
    swaps.append(("xmss-auth-reversed/l6", _reverse_nodes(sig, fmt.xmss_auth_offset(6, 0), fmt.HP)))
    swaps.append(("fors-secret-auth0/t00", _swap(sig, fmt.fors_secret_offset(0), fmt.fors_auth_offset(0, 0), n)))
    for label, value in swaps:
        corpus.mutation(group, f"sig/swap/{label}", parent, "sig.segmentSwap", value=value)
    for layer in (0, fmt.D - 1):
        start = fmt.ht_layer_offset(layer)
        value = sig[:start] + other[start : start + layer_bytes] + sig[start + layer_bytes :]
        corpus.mutation(group, f"sig/layer-from-other/l{layer}", parent, "sig.layerFromOther", value=value)
    corpus.mutation(group, "sig/constant/zero", parent, "sig.constant", value=bytes(fmt.SIG_BYTES))
    corpus.mutation(group, "sig/constant/ones", parent, "sig.constant", value=b"\xff" * fmt.SIG_BYTES)
    segments = (
        ("r", 0, n),
        ("fors", n, fmt.SIG_FORS_BYTES),
        ("ht", fmt.HT_OFFSET, fmt.SIG_BYTES - fmt.HT_OFFSET),
        ("ht-layer3", fmt.ht_layer_offset(3), layer_bytes),
    )
    for label, start, size in segments:
        for name, byte in (("zero", 0x00), ("ones", 0xFF)):
            corpus.mutation(
                group,
                f"sig/segment-constant/{label}/{name}",
                parent,
                "sig.segmentConstant",
                value=_fill(sig, start, size, byte),
            )
    lengths = (
        ("0", b""),
        ("16", sig[:16]),
        ("7840", sig[:7840]),
        ("7855-drop-last", sig[:-1]),
        ("7855-drop-first", sig[1:]),
        ("7857-append-zero", sig + b"\x00"),
        ("7857-prepend-zero", b"\x00" + sig),
        ("7857-append-ones", sig + b"\xff"),
        ("7872", sig + sig[:16]),
        ("15712", sig + sig),
    )
    for label, value in lengths:
        corpus.mutation(group, f"sig/length/{label}", parent, "sig.length", value=value)
    corpus.mutation(group, "sig/other-message", parent, "sig.otherMessage", value=other)
    first, second = corpus.sig("k0.d0.hedged-random"), corpus.sig("k0.d0.hedged-zero")
    corpus.mutation(
        group, "sig/splice/r-a-rest-b", "sig-other/hedged-a", "sig.hedgedSplice", value=first[:n] + second[n:]
    )
    corpus.mutation(
        group,
        "sig/splice/r-fors-a-ht-b",
        "sig-other/hedged-a",
        "sig.hedgedSplice",
        value=first[: fmt.HT_OFFSET] + second[fmt.HT_OFFSET :],
    )


def build_message(corpus: Corpus) -> None:
    """Changes of the 32-byte digest only."""
    group, parent = "message", "message/parent"
    corpus.case(group, parent, "positive.v17", "k0.d0.det")
    d0 = corpus.plan.d0
    for byte in range(32):
        corpus.mutation(group, f"m/flip/b{byte:02d}", parent, "m.flip", offset=byte, bit=_alternating_bit(byte))
    lengths = (
        ("31-drop-last", d0[:-1]),
        ("31-drop-first", d0[1:]),
        ("33-append-zero", d0 + b"\x00"),
        ("33-prepend-zero", b"\x00" + d0),
        ("0", b""),
    )
    for label, value in lengths:
        corpus.mutation(group, f"m/length/{label}", parent, "m.length", value=value)
    corpus.mutation(group, "m/constant/zero", parent, "m.constant", value=bytes(32))
    corpus.mutation(group, "m/constant/ones", parent, "m.constant", value=b"\xff" * 32)


def build_context(corpus: Corpus) -> None:
    """Context substitutions: signatures made with a context, shifted boundaries, contexts above 255 bytes."""
    group = "context"
    d0 = corpus.plan.d0
    c = {length: corpus.plan.context(length) for length in CONTEXT_LENGTHS}
    corpus.case(group, "ctx/parent", "positive.v17", "k0.d0.det")
    # The one-byte context 0x00 is the closest to the empty one: M' differs only in the length byte and one byte.
    for label, spec in (
        ("ctx1", "k0.ctx1"),
        ("ctx32", "k0.ctx32"),
        ("ctx255", "k0.ctx255"),
        ("ctx-zero", "k0.ctxzero"),
    ):
        anchor = f"ctx/anchor/{label}"
        corpus.case(group, anchor, "positive.context", spec)
        corpus.case(
            group,
            f"ctx/signed-{label}/verified-empty",
            "negative.context",
            spec,
            ctx=b"",
            anchor=anchor,
        )
    c32 = c[32]
    corpus.case(
        group,
        "ctx/shift/ctx32-last-byte-to-m",
        "negative.contextShift",
        "k0.ctx32",
        ctx=c32[:-1],
        m=c32[-1:] + d0,
        anchor="ctx/anchor/ctx32",
    )
    corpus.case(
        group,
        "ctx/shift/ctx32-first-m-byte-to-ctx",
        "negative.contextShift",
        "k0.ctx32",
        ctx=c32 + d0[:1],
        m=d0[1:],
        anchor="ctx/anchor/ctx32",
    )
    corpus.case(
        group,
        "ctx/shift/empty-first-m-byte-to-ctx",
        "negative.contextShift",
        "k0.d0.det",
        ctx=d0[:1],
        m=d0[1:],
        anchor="ctx/parent",
    )
    crafted = (
        ("256-wrap", "k0.ctx256.wrap", c[256]),
        ("256-clamp", "k0.ctx256.clamp", c[256]),
        ("256-split", "k0.ctx256.split", c[256]),
        ("257-wrap", "k0.ctx257.wrap", c[257]),
        ("511-wrap", "k0.ctx511.wrap", c[511]),
    )
    for label, spec, long_context in crafted:
        anchor = f"ctx/anchor/{label}"
        corpus.case(group, anchor, "positive.crafted", spec)
        corpus.case(
            group, f"ctx/too-long/{label}", "negative.contextLength", spec, ctx=long_context, m=d0, anchor=anchor
        )
    corpus.mutation(group, "ctx/value/zero-byte", "ctx/parent", "ctx.value", value=b"\x00")
    corpus.mutation(group, "ctx/value/x", "ctx/parent", "ctx.value", value=b"x")
    for length in (256, 300, 1024, 65536):
        corpus.mutation(group, f"ctx/too-long/{length}", "ctx/parent", "ctx.tooLong", value=c[length])
    corpus.mutation(group, "ctx/flip/first", "ctx/anchor/ctx32", "ctx.flip", offset=0, bit=7)
    corpus.mutation(group, "ctx/flip/last", "ctx/anchor/ctx32", "ctx.flip", offset=31, bit=0)
    corpus.mutation(group, "ctx/length/append-zero", "ctx/anchor/ctx32", "ctx.length", value=c32 + b"\x00")
    corpus.mutation(group, "ctx/length/drop-last", "ctx/anchor/ctx32", "ctx.length", value=c32[:-1])


def _alg_label(alg: str) -> str:
    """Lowercase id label of a hash name, for example `sha2-512-224`."""
    return alg.lower().replace("/", "-")


def build_mode(corpus: Corpus) -> None:
    """Signatures of the wrong mode (HashSLH-DSA, internal, double wrapping) carried in the pure format."""
    group = "mode"
    d0 = corpus.plan.d0
    corpus.case(group, "mode/parent", "positive.v17", "k0.d0.det")
    for alg in PREHASH_ALGS:
        label, spec = _alg_label(alg), f"k0.prehash.{alg}"
        anchor = f"mode/anchor/prehash-{label}"
        encoded = fmt.prehash_message(b"", alg, d0)
        corpus.case(group, anchor, "positive.internal", spec, api="internal", ctx=b"", m=encoded)
        corpus.case(group, f"mode/prehash-{label}/as-pure", "negative.prehash", spec, anchor=anchor)
        corpus.case(
            group,
            f"mode/prehash-{label}/oid-ph-as-message",
            "negative.prehash",
            spec,
            m=fmt.prehash(alg, d0),
            anchor=anchor,
        )
        corpus.case(
            group, f"mode/prehash-{label}/encoding-as-message", "negative.prehash", spec, m=encoded, anchor=anchor
        )
    for name, prefix in (("raw", b""), ("prefix01", b"\x01\x00"), ("prefix02", b"\x02\x00"), ("prefixff", b"\xff\x00")):
        spec = f"k0.internal.{name}"
        anchor = f"mode/anchor/internal-{name}"
        corpus.case(group, anchor, "positive.internal", spec, api="internal")
        corpus.case(
            group,
            f"mode/internal-{name}/as-pure",
            "negative.internalAsPure",
            spec,
            api="pure",
            ctx=b"",
            m=d0,
            anchor=anchor,
        )
    corpus.case(group, "mode/anchor/double-wrap", "positive.crafted", "k0.doublewrap")
    corpus.case(
        group,
        "mode/double-wrap/as-plain",
        "negative.doubleWrap",
        "k0.doublewrap",
        m=d0,
        anchor="mode/anchor/double-wrap",
    )
    corpus.case(
        group, "mode/plain/as-double-wrap", "negative.doubleWrap", "k0.d0.det", m=b"\x00\x00" + d0, anchor="mode/parent"
    )


def build_internal(corpus: Corpus) -> None:
    """Algorithm 20 through the harness: raw and empty M', pure and HashSLH-DSA encodings, M' changes."""
    group = "internal"
    d0 = corpus.plan.d0
    pure_encoding = b"\x00\x00" + d0
    corpus.case(group, "int/raw", "positive.internal", "k0.internal.raw", api="internal")
    corpus.case(group, "int/empty", "positive.internal", "k0.internal.empty", api="internal")
    corpus.case(group, "int/pure-as-mprime", "positive.internal", "k0.d0.det", api="internal", ctx=b"", m=pure_encoding)
    corpus.case(
        group,
        "int/hedged-as-mprime",
        "positive.internal",
        "k0.d0.hedged-random",
        api="internal",
        ctx=b"",
        m=pure_encoding,
    )
    prehash_encoding = fmt.prehash_message(b"", "SHA2-256", d0)
    corpus.case(
        group,
        "int/prehash-sha2-256-as-mprime",
        "positive.internal",
        "k0.prehash.SHA2-256",
        api="internal",
        ctx=b"",
        m=prehash_encoding,
    )
    corpus.case(
        group,
        "int/pure/raw-message",
        "negative.pureAsInternal",
        "k0.d0.det",
        api="internal",
        ctx=b"",
        m=d0,
        anchor="int/pure-as-mprime",
    )
    corpus.case(
        group,
        "int/pure/prehash-encoding",
        "negative.pureAsInternal",
        "k0.d0.det",
        api="internal",
        ctx=b"",
        m=prehash_encoding,
        anchor="int/pure-as-mprime",
    )
    corpus.case(
        group,
        "int/prehash-sha2-256/raw-message",
        "negative.prehashAsInternal",
        "k0.prehash.SHA2-256",
        api="internal",
        ctx=b"",
        m=d0,
        anchor="int/prehash-sha2-256-as-mprime",
    )
    corpus.mutation(group, "int/empty/sig-r-flip", "int/empty", "sig.rFlip", offset=0, bit=7, segment="r")
    corpus.mutation(group, "int/raw/flip-first", "int/raw", "mprime.flip", offset=0, bit=7)
    corpus.mutation(group, "int/raw/flip-last", "int/raw", "mprime.flip", offset=31, bit=0)
    corpus.mutation(group, "int/raw/append-zero", "int/raw", "mprime.length", value=d0 + b"\x00")
    corpus.mutation(group, "int/raw/drop-last", "int/raw", "mprime.length", value=d0[:-1])
    parent = "int/pure-as-mprime"
    corpus.mutation(group, "int/pure-mprime/domain-01", parent, "mprime.flip", offset=0, bit=0)
    corpus.mutation(group, "int/pure-mprime/domain-02", parent, "mprime.flip", offset=0, bit=1)
    corpus.mutation(group, "int/pure-mprime/domain-ff", parent, "mprime.domain", value=b"\xff\x00" + d0)
    corpus.mutation(group, "int/pure-mprime/no-length-byte", parent, "mprime.length", value=b"\x00" + d0)
    corpus.mutation(group, "int/pure-mprime/two-length-bytes", parent, "mprime.length", value=b"\x00\x00\x00" + d0)
    corpus.mutation(group, "int/pure-mprime/empty", parent, "mprime.length", value=b"")


def build_boundary(corpus: Corpus) -> None:
    """Positives whose digest reaches an index boundary, and one-bit flips of the nodes those indexes select."""
    group = "boundary"
    flips = (
        ("r", 0, "r", 0, 0),
        ("ht-l0-auth0", fmt.xmss_auth_offset(0, 0), "xmssAuth", 0, 0),
        ("ht-l0-auth8", fmt.xmss_auth_offset(0, 8), "xmssAuth", 0, 8),
        ("ht-l6-auth8", fmt.xmss_auth_offset(6, 8), "xmssAuth", 6, 8),
        ("fors-t00-auth11", fmt.fors_auth_offset(0, 11), "forsAuth", 0, 11),
        ("fors-t13-auth00", fmt.fors_auth_offset(13, 0), "forsAuth", 13, 0),
        ("fors-t13-auth11", fmt.fors_auth_offset(13, 11), "forsAuth", 13, 11),
    )
    for label in BOUNDARY_TARGETS:
        case_id = f"bnd/{label}"
        corpus.case(group, case_id, "positive.boundary", f"k0.boundary.{label}")
        for name, offset, segment, seg_a, seg_b in flips:
            corpus.mutation(
                group,
                f"{case_id}/{name}",
                case_id,
                "boundary.flip",
                offset=offset,
                bit=7,
                segment=segment,
                seg_a=seg_a,
                seg_b=seg_b,
            )


BUILDERS: Final = (
    build_boundary,
    build_context,
    build_internal,
    build_message,
    build_mode,
    build_pk,
    build_positive,
    build_sig_fors,
    build_sig_ht,
    build_sig_other,
)


def oracle_verdict(api: str, fields: Mapping[str, bytes]) -> bool:
    """The oracle's verdict: Algorithm 24 for verifyPure, Algorithm 20 for the internal interface."""
    if api == "pure":
        return slh.verify(fields["pk"], fields["m"], fields["sig"], fields["ctx"])
    return slh._verify_internal(fields["m"], fields["sig"], fields["pk"])


def render_diff(corpus: Corpus) -> dict[str, bytes]:
    """Every file of the differential tree; each verdict is the oracle's and must match its category."""
    files: dict[str, bytes] = {}
    rows = []
    for group in sorted(corpus.files):
        content = corpus.files[group]
        by_id = {item["id"]: item for item in content["cases"]}
        for item in content["cases"]:
            fields = {name: unhex(item[name]) for name in fmt.FIELDS}
            verdict = oracle_verdict(item["api"], fields)
            if verdict is not item["expected"]:
                raise SlhVectorError("GENERATION", item["id"], f"oracle verdict {verdict} differs from the category")
            item["expected"] = verdict
        for item in content["mutations"]:
            parent = by_id[item["parent"]]
            verdict = oracle_verdict(parent["api"], fmt.apply_mutation(parent, item))
            if verdict is not False:
                raise SlhVectorError("GENERATION", item["id"], "the oracle accepts a mutation")
            item["expected"] = verdict
        document = {
            "format": fmt.DIFF_FORMAT,
            "seed": hx(corpus.plan.seed),
            "group": group,
            "caseCount": ux(len(content["cases"])),
            "mutationCount": ux(len(content["mutations"])),
            "cases": content["cases"],
            "mutations": content["mutations"],
        }
        raw = dump(document)
        name = f"{group}.json"
        files[name] = raw
        rows.append(
            {
                "path": name,
                "sha256": hx(hashlib.sha256(raw).digest()),
                "seed": hx(corpus.plan.seed),
                "group": group,
                "caseCount": document["caseCount"],
                "mutationCount": document["mutationCount"],
            }
        )
    manifest = {"format": fmt.DIFF_MANIFEST_FORMAT, "seed": hx(corpus.plan.seed), "files": rows}
    files[fmt.MANIFEST_NAME] = dump(manifest)
    fmt.check_diff_tree(files)
    return dict(sorted(files.items()))


def pins_source(acvp_manifest: bytes, diff_manifest: bytes) -> bytes:
    """The Solidity file that pins the SHA-256 of both manifests."""
    acvp = hashlib.sha256(acvp_manifest).hexdigest()
    diff = hashlib.sha256(diff_manifest).hexdigest()
    return (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity =0.8.28;\n"
        "\n"
        "/// SHA-256 of the two vector manifests, written by scripts/slh/gen_slh_vectors.py (do not edit).\n"
        "/// `gen_slh_vectors.py --check` fails when this file and the manifests disagree.\n"
        "library SlhVectorPins {\n"
        f"    bytes32 internal constant ACVP_MANIFEST = 0x{acvp};\n"
        f"    bytes32 internal constant DIFF_MANIFEST = 0x{diff};\n"
        "}\n"
    ).encode("ascii")


# ---------------------------------------------------------------------------
# Generation, comparison and writing.
# ---------------------------------------------------------------------------


def load_acvp_input(root: Path, acvp_dir: Path | None) -> list[AcvpGroup]:
    """ACVP groups from the NIST sources, or from the committed tree when no source directory is given."""
    if acvp_dir is not None:
        return extract_groups(read_source_documents(acvp_dir))
    return groups_from_tree(fmt.check_acvp_tree(fmt.read_tree(root / ACVP_REL)))


def generate(root: Path, acvp_dir: Path | None, signer: Signer, seed: bytes = SEED) -> dict[str, bytes]:
    """Every owned file, by repository-relative POSIX path. Raises SlhVectorError and writes nothing."""
    groups = load_acvp_input(root, acvp_dir)
    verdicts = acvp_verdicts(groups)
    acvp = acvp_jobs(groups)
    keygen = [job for job in acvp if job["kind"] == "keypair"]
    plan = Plan(seed)
    first = signer.run(keygen + key_jobs(plan))
    check_acvp_results([group for group in groups if group.mode == "keyGen"], first)
    for index in (0, 1):
        both = first[f"diff/key/{index}"]
        plan.keys.append((both[: fmt.SK_BYTES], both[fmt.SK_BYTES :]))
    make_specs(plan)
    second = signer.run([job for job in acvp if job["kind"] != "keypair"] + sign_jobs(plan))
    check_acvp_results([group for group in groups if group.mode == "sigGen"], second)
    check_hedged_with_pk_seed(hedged_check_names(plan), second)
    signatures = {name: second[f"diff/{name}"] for name in plan.specs}
    corpus = Corpus(plan, signatures)
    for builder in BUILDERS:
        builder(corpus)
    acvp_files = render_acvp(groups, verdicts)
    diff_files = render_diff(corpus)
    tree = {f"{ACVP_REL.as_posix()}/{name}": raw for name, raw in acvp_files.items()}
    tree |= {f"{DIFF_REL.as_posix()}/{name}": raw for name, raw in diff_files.items()}
    tree[PINS_REL.as_posix()] = pins_source(acvp_files[fmt.MANIFEST_NAME], diff_files[fmt.MANIFEST_NAME])
    return dict(sorted(tree.items()))


def owned_files(root: Path) -> set[str]:
    """Repository-relative paths of the files under `root` that this generator owns."""
    found = set()
    for relative in (ACVP_REL, DIFF_REL):
        found |= {f"{relative.as_posix()}/{name}" for name in fmt.read_tree(root / relative)}
    if (root / PINS_REL).is_file():
        found.add(PINS_REL.as_posix())
    return found


def differences(root: Path, tree: Mapping[str, bytes]) -> list[str]:
    """Owned paths whose bytes differ between `root` and `tree` (missing and stale files included)."""
    changed = []
    for path in sorted(owned_files(root) | set(tree)):
        target = root / path
        if path not in tree or not target.is_file() or target.read_bytes() != tree[path]:
            changed.append(path)
    return changed


def write_tree(root: Path, tree: Mapping[str, bytes]) -> None:
    """Write `tree` under `root`, removing stale files of the owned paths only."""
    for stale in sorted(owned_files(root) - set(tree)):
        (root / stale).unlink()
    for path, raw in tree.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


def main(argv: Iterable[str] | None = None) -> int:
    """Command-line entry point; returns the exit code."""
    parser = argparse.ArgumentParser(
        prog=TOOL, description="Generate the SLH-DSA-SHA2-128s vector trees.", allow_abbrev=False
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="regenerate in memory and compare byte by byte")
    mode.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root (default: this repository)")
    parser.add_argument("--acvp-dir", type=Path, help="directory with the NIST ACVP SLH-DSA source files")
    parser.add_argument("--jobs", type=int, default=DEFAULT_JOBS, help="signing processes")
    args = parser.parse_args(None if argv is None else list(argv))
    if args.worker:
        return worker_main()
    if args.jobs < 1:
        print(f"{TOOL}: USAGE: --jobs must be at least 1", file=sys.stderr)
        return EXIT_ERROR
    try:
        tree = generate(args.root, args.acvp_dir, PoolSigner(args.jobs))
    except SlhVectorError as exc:
        print(f"{TOOL}: {exc.code}: {exc.pointer}: {exc.detail}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"{TOOL}: cannot read the input: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.check:
        changed = differences(args.root, tree)
        for path in changed:
            print(f"{TOOL}: differs: {path}", file=sys.stderr)
        if changed:
            return EXIT_DIFF
        print(f"{TOOL}: {len(tree)} files match")
        return EXIT_OK
    try:
        write_tree(args.root, tree)
    except OSError as exc:
        print(f"{TOOL}: cannot write the trees: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"{TOOL}: wrote {len(tree)} files")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
