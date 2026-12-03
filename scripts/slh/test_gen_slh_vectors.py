"""Generator of the SLH-DSA vector trees: reproduction, determinism, `--check` and independent recomputation.

The expected values in this file do not come from the generator. M' encodings are rebuilt with hashlib and the
DER object identifiers of FIPS 205 §10.2.2 written below; PRF_msg and H_msg (FIPS 205 §11.2.1, security category
1) with the standard library; the signature layout from the parameters of FIPS 205 Table 2; the derivation of
every differential input from the recorded seed with SHA-256; and every verdict with the FIPS 205 oracle in loops
of this file. One test regenerates both trees in a separate process, with another hash seed and working
directory, and compares every byte with the committed files.
"""

from __future__ import annotations

import ast
import copy
import functools
import hashlib
import hmac
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from scripts.oracle.glaux_oracle import slh
from scripts.slh import gen_slh_vectors as gen
from scripts.slh import slh_vectors as fmt
from scripts.slh.support import ACVP_ROOT, ROOT, acvp_files, diff_files, reject

GENERATOR = ROOT / "scripts" / "slh" / "gen_slh_vectors.py"
PINS = ROOT / "test" / "slh" / "SlhVectorPins.sol"

# FIPS 205 Table 2, SLH-DSA-SHA2-128s.
N, K, A, D, HP, LEN, M_BYTES = 16, 14, 12, 7, 9, 35, 30
SIG_BYTES = 7856
FORS_TREE = (A + 1) * N
HT_START = N + K * FORS_TREE
XMSS = (LEN + HP) * N

#: SHA-256 of the nine NIST ACVP source files (SHA256SUMS of ACVP-Server commit 975de31e).
_SOURCE_ROWS = (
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
SOURCE_SHA256 = {f"SLH-DSA-{mode}-FIPS205/{kind}.json": digest for mode, kind, digest in _SOURCE_ROWS}
ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"

#: HashSLH-DSA pre-hash functions: DER of OID 2.16.840.1.101.3.4.2.x and PH (FIPS 205 §10.2.2, Algorithm 23).
PREHASH: dict[str, tuple[str, Callable[[bytes], bytes]]] = {
    "SHA2-256": ("0609608648016503040201", lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": ("0609608648016503040202", lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": ("0609608648016503040203", lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": ("0609608648016503040204", lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": ("0609608648016503040205", lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": ("0609608648016503040206", lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": ("0609608648016503040207", lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": ("0609608648016503040208", lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": ("0609608648016503040209", lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": ("060960864801650304020a", lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": ("060960864801650304020b", lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": ("060960864801650304020c", lambda m: hashlib.shake_256(m).digest(64)),
}


# ---------------------------------------------------------------------------
# Independent FIPS 205 pieces.
# ---------------------------------------------------------------------------


def unhex(text: str) -> bytes:
    """Bytes of a `0x` hex string."""
    return bytes.fromhex(text[2:])


def pure_m_prime(context: bytes, message: bytes) -> bytes:
    """FIPS 205 Algorithm 22/24: 0x00 || IntegerToBytes(|ctx|, 1) || ctx || M."""
    return b"\x00" + len(context).to_bytes(1, "big") + context + message


def prehash_m_prime(context: bytes, hash_alg: str, message: bytes) -> bytes:
    """FIPS 205 Algorithm 23/25: 0x01 || IntegerToBytes(|ctx|, 1) || ctx || OID || PH(M)."""
    oid, ph = PREHASH[hash_alg]
    return b"\x01" + len(context).to_bytes(1, "big") + context + bytes.fromhex(oid) + ph(message)


def signed_m_prime(case: dict[str, Any]) -> bytes:
    """The M' a differential case's signature was made on, from its signer fields."""
    context, message = unhex(case["signedCtx"]), unhex(case["signedMessage"])
    if case["signer"] in ("pure", "pure-hedged"):
        return pure_m_prime(context, message)
    if case["signer"] == "prehash":
        return prehash_m_prime(context, case["hashAlg"], message)
    return message


def prf_msg(sk_prf: bytes, opt_rand: bytes, m_prime: bytes) -> bytes:
    """PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))."""
    return hmac.new(sk_prf, opt_rand + m_prime, hashlib.sha256).digest()[:N]


def h_msg(r: bytes, pk: bytes, m_prime: bytes) -> bytes:
    """H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m = 30)."""
    seed = r + pk[:N] + hashlib.sha256(r + pk + m_prime).digest()
    out = b""
    counter = 0
    while len(out) < M_BYTES:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:M_BYTES]


def digest_indexes(digest: bytes) -> dict[str, int]:
    """FIPS 205 Algorithm 20 lines 7-10 (21 + 7 + 2 bytes) and the leaves of hypertree layers 1 and 6."""
    tree_raw, leaf_raw = int.from_bytes(digest[21:28], "big"), int.from_bytes(digest[28:30], "big")
    idx_tree = tree_raw % (1 << (63 - 9))
    md = int.from_bytes(digest[:21], "big")
    fors = [(md >> (21 * 8 - A * (i + 1))) & ((1 << A) - 1) for i in range(K)]
    return {
        "treeHigh": tree_raw >> 54,
        "leafHigh": leaf_raw >> 9,
        "leaf": leaf_raw % (1 << HP),
        "layer1": idx_tree % (1 << HP),
        "layer6": (idx_tree >> (5 * HP)) % (1 << HP),
        "fors0": fors[0],
        "fors13": fors[K - 1],
    }


def derive(seed: bytes, label: str, length: int) -> bytes:
    """The documented derivation: SHA-256(seed || u32(|label|) || label || u32(i)) for i = 0, 1, ..."""
    tag = label.encode("ascii")
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + len(tag).to_bytes(4, "big") + tag + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def node_start(segment: str, a: int, b: int) -> int:
    """Start of an n-byte signature node, from FIPS 205 Table 2 (R || SIG_FORS || SIG_HT)."""
    if segment == "r":
        return 0
    if segment == "forsSecret":
        return N + a * FORS_TREE
    if segment == "forsAuth":
        return N + a * FORS_TREE + N + b * N
    if segment == "wotsChain":
        return HT_START + a * XMSS + b * N
    if segment == "xmssAuth":
        return HT_START + a * XMSS + LEN * N + b * N
    raise AssertionError(segment)


def apply(parent: dict[str, Any], mutation: dict[str, Any]) -> dict[str, bytes]:
    """pk, ctx, m and sig of a mutated case, applied here and not with the generator's helper."""
    fields = {name: unhex(parent[name]) for name in ("pk", "ctx", "m", "sig")}
    if mutation["op"] == "replace":
        fields[mutation["field"]] = unhex(mutation["value"])
        return fields
    changed = bytearray(fields[mutation["field"]])
    changed[int(mutation["offset"], 16)] ^= 1 << int(mutation["bit"], 16)
    fields[mutation["field"]] = bytes(changed)
    return fields


def verdict(api: str, fields: dict[str, bytes]) -> bool:
    """The oracle's verdict: Algorithm 24 for verifyPure, Algorithm 20 for the internal interface."""
    if api == "pure":
        return slh.verify(fields["pk"], fields["m"], fields["sig"], fields["ctx"])
    return slh._verify_internal(fields["m"], fields["sig"], fields["pk"])


# ---------------------------------------------------------------------------
# Committed documents and derived keys.
# ---------------------------------------------------------------------------


@functools.cache
def acvp_documents() -> dict[str, dict[str, Any]]:
    """The committed ACVP documents, validated by the strict reader."""
    return fmt.check_acvp_tree(acvp_files())


@functools.cache
def diff_documents() -> dict[str, dict[str, Any]]:
    """The committed differential documents, validated by the strict reader."""
    return fmt.check_diff_tree(diff_files())


def acvp_vectors(mode: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(group, vector) pairs of one mode."""
    return [(doc["group"], item) for doc in acvp_documents().values() if doc["mode"] == mode for item in doc["vectors"]]


def diff_cases() -> list[dict[str, Any]]:
    """Every differential case."""
    return [case for doc in diff_documents().values() for case in doc["cases"]]


def diff_mutations() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(parent, mutation) pairs of the differential tree."""
    pairs = []
    for doc in diff_documents().values():
        by_id = {case["id"]: case for case in doc["cases"]}
        pairs += [(by_id[item["parent"]], item) for item in doc["mutations"]]
    return pairs


def recorded_seed() -> bytes:
    """The seed recorded in the differential manifest."""
    return unhex(fmt.parse(diff_files()[fmt.MANIFEST_NAME])["seed"])


@pytest.fixture(scope="module")
def diff_keys() -> list[tuple[bytes, bytes]]:
    """The two key pairs re-derived from the recorded seed: slh.keypair(derive(seed, "key/i", 48))."""
    seed = recorded_seed()
    return [slh.keypair(derive(seed, f"key/{index}", 48)) for index in (0, 1)]


# ---------------------------------------------------------------------------
# ACVP sources and their conversion.
# ---------------------------------------------------------------------------


def test_gen_acvp_source_pins_equal_sha256sums_and_are_recorded() -> None:
    """The generator refuses any source whose SHA-256 differs from SHA256SUMS; manifest and README record them."""
    assert gen.SOURCE_SHA256 == SOURCE_SHA256
    manifest = fmt.parse(acvp_files()[fmt.MANIFEST_NAME])
    source = manifest["source"]
    assert source["repository"] == "usnistgov/ACVP-Server" and source["commit"] == ACVP_COMMIT
    assert source["vsId"] == "0x35" and source["isSample"] is True
    assert source["files"] == [
        {"path": path, "sha256": "0x" + digest} for path, digest in sorted(SOURCE_SHA256.items())
    ]
    readme = acvp_files()[fmt.README_NAME].decode("ascii")
    assert ACVP_COMMIT in readme and "public domain" in readme
    assert all(digest in readme for digest in SOURCE_SHA256.values())
    assert re.search(r"/(Users|home|private|tmp)/", readme) is None


def test_gen_source_reader_rejects_missing_and_modified_sources(tmp_path: Path) -> None:
    """A missing or modified source stops the run before anything is written."""
    sources, out = tmp_path / "sources", tmp_path / "out"
    sources.mkdir()
    out.mkdir()
    reject(lambda: gen.read_source_documents(sources), "SOURCE_MISSING", "SLH-DSA-keyGen-FIPS205/expectedResults.json")
    for relative in SOURCE_SHA256:
        (sources / relative).parent.mkdir(parents=True, exist_ok=True)
        (sources / relative).write_bytes(b"{}")
    reject(
        lambda: gen.read_source_documents(sources),
        "SOURCE_HASH_MISMATCH",
        "SLH-DSA-keyGen-FIPS205/expectedResults.json",
    )
    assert gen.main(["--root", str(out), "--acvp-dir", str(sources), "--jobs", "1"]) == gen.EXIT_ERROR
    assert list(out.iterdir()) == []


_HEADER = {"vsId": 53, "algorithm": "SLH-DSA", "revision": "FIPS205", "isSample": True}


def _hex(value: str) -> str:
    """ACVP source hex (upper case, no prefix) of a committed `0x` field."""
    return value[2:].upper()


def source_documents() -> dict[str, dict[str, Any]]:
    """The nine ACVP source documents rebuilt from the committed tree, in the NIST file structure."""
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for doc in acvp_documents().values():
        mode, group = doc["mode"], doc["group"]
        tg_id = int(group["tgId"], 16)
        interface = group.get("signatureInterface", "")
        head: dict[str, Any] = {"tgId": tg_id, "testType": group["testType"], "parameterSet": group["parameterSet"]}
        if mode == "sigGen":
            head["deterministic"] = group["deterministic"]
        if mode != "keyGen":
            head["signatureInterface"] = interface
        prompt_head = dict(head)
        projection_head = dict(head)
        if mode != "keyGen":
            projection_head["preHash"] = group["preHash"]
            if interface != "internal":
                prompt_head["preHash"] = group["preHash"]
        tests: dict[str, list[dict[str, Any]]] = {"prompt": [], "expectedResults": [], "internalProjection": []}
        for v in doc["vectors"]:
            tc = int(v["tcId"], 16)
            if mode == "keyGen":
                seeds = {"skSeed": _hex(v["skSeed"]), "skPrf": _hex(v["skPrf"]), "pkSeed": _hex(v["pkSeed"])}
                keys = {"sk": _hex(v["sk"]), "pk": _hex(v["pk"])}
                tests["prompt"].append({"tcId": tc, **seeds})
                tests["expectedResults"].append({"tcId": tc, **keys})
                tests["internalProjection"].append({"tcId": tc, "deferred": False, **seeds, **keys})
                continue
            external = {"context": _hex(v["context"])} if interface == "external" else {}
            prehash = {"hashAlg": v["hashAlg"]} if v["hashAlg"] != "none" else {}
            if mode == "sigGen":
                hedged = {"additionalRandomness": _hex(v["additionalRandomness"])} if not group["deterministic"] else {}
                base = {"tcId": tc, "sk": _hex(v["sk"]), "message": _hex(v["message"]), **external, **hedged}
                tests["prompt"].append({**base, **prehash})
                tests["expectedResults"].append({"tcId": tc, "signature": _hex(v["signature"])})
                tests["internalProjection"].append(
                    {
                        **base,
                        "deferred": False,
                        "pk": _hex(v["pk"]),
                        "hashAlg": v["hashAlg"],
                        "signature": _hex(v["signature"]),
                    }
                )
                continue
            base = {"tcId": tc, "pk": _hex(v["pk"]), "message": _hex(v["message"]), **external}
            base["signature"] = _hex(v["signature"])
            tests["prompt"].append({**base, **prehash})
            tests["expectedResults"].append({"tcId": tc, "testPassed": v["testPassed"]})
            tests["internalProjection"].append(
                {
                    **base,
                    "testPassed": v["testPassed"],
                    "deferred": False,
                    "sk": "",
                    "additionalRandomness": "",
                    "hashAlg": v["hashAlg"],
                    "reason": v["reason"],
                }
            )
        groups.setdefault((mode, "prompt"), []).append({**prompt_head, "tests": tests["prompt"]})
        groups.setdefault((mode, "expectedResults"), []).append({"tgId": tg_id, "tests": tests["expectedResults"]})
        groups.setdefault((mode, "internalProjection"), []).append(
            {**projection_head, "tests": tests["internalProjection"]}
        )
    return {
        f"SLH-DSA-{mode}-FIPS205/{kind}.json": {**_HEADER, "mode": mode, "testGroups": rows}
        for (mode, kind), rows in groups.items()
    }


def _source_group(docs: dict[str, Any], mode: str, kind: str, tg_id: int) -> dict[str, Any]:
    return next(row for row in docs[f"SLH-DSA-{mode}-FIPS205/{kind}.json"]["testGroups"] if row["tgId"] == tg_id)


def test_gen_acvp_extraction_round_trip_equals_the_committed_source_fields() -> None:
    """The three files of each mode, rebuilt in the NIST structure, convert back to the committed source fields."""
    extracted = gen.extract_groups(source_documents())
    committed = gen.groups_from_tree(acvp_documents())
    assert [(g.mode, g.tg_id, len(g.cases)) for g in extracted] == [(g.mode, g.tg_id, len(g.cases)) for g in committed]
    for left, right in zip(extracted, committed, strict=True):
        assert left.group == right.group
        assert list(left.cases) == list(right.cases)
    assert sum(len(g.cases) for g in extracted) == 10 + 52 + 42


def _change(edit: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    docs = copy.deepcopy(source_documents())
    edit(docs)
    return docs


def _set_test(docs: dict[str, Any], mode: str, kinds: tuple[str, ...], tg_id: int, name: str, value: Any) -> None:
    for kind in kinds:
        _source_group(docs, mode, kind, tg_id)["tests"][0][name] = value


def _set_group(docs: dict[str, Any], mode: str, kinds: tuple[str, ...], tg_id: int, name: str, value: Any) -> None:
    for kind in kinds:
        _source_group(docs, mode, kind, tg_id)[name] = value


BOTH = ("prompt", "internalProjection")

SHAPE_EDITS: dict[str, Callable[[dict[str, Any]], None]] = {
    "extra top-level key": lambda d: d["SLH-DSA-sigVer-FIPS205/prompt.json"].update({"extra": 1}),
    "extra group key": lambda d: _set_group(d, "sigVer", ("internalProjection",), 19, "extra", 1),
    "extra test key": lambda d: _set_test(d, "sigGen", ("prompt",), 19, "extra", ""),
    "unknown hashAlg": lambda d: _set_test(d, "sigVer", BOTH, 20, "hashAlg", "SHA2-999"),
    "unknown interface": lambda d: _set_group(d, "sigVer", BOTH, 19, "preHash", "none"),
    "unknown testType": lambda d: _set_group(d, "sigVer", BOTH, 19, "testType", "GDT"),
    "deferred case": lambda d: _set_test(d, "sigVer", ("internalProjection",), 19, "deferred", True),
    "unknown reason": lambda d: _set_test(d, "sigVer", ("internalProjection",), 19, "reason", "other"),
    "non-hex field": lambda d: _set_test(d, "sigGen", BOTH, 19, "message", "XYZ1"),
}


@pytest.mark.parametrize("label", list(SHAPE_EDITS))
def test_gen_acvp_unknown_shape_fails_closed(label: str) -> None:
    """A field, group, value or interface the converter does not know stops the conversion."""
    reject(lambda: gen.extract_groups(_change(SHAPE_EDITS[label])), "ACVP_UNKNOWN_SHAPE")


def _drop_case(docs: dict[str, Any], kinds: tuple[str, ...]) -> None:
    for kind in kinds:
        _source_group(docs, "sigVer", kind, 19)["tests"].pop()


def _repeat_case(docs: dict[str, Any]) -> None:
    tests = _source_group(docs, "sigVer", "expectedResults", 19)["tests"]
    tests.append(dict(tests[0]))


INCONSISTENT_EDITS: dict[str, Callable[[dict[str, Any]], None]] = {
    "prompt message differs": lambda d: _set_test(d, "sigVer", ("prompt",), 19, "message", "00"),
    "expected verdict differs": lambda d: _set_test(d, "sigVer", ("expectedResults",), 19, "testPassed", True),
    "expected signature differs": lambda d: _set_test(d, "sigGen", ("expectedResults",), 19, "signature", "00"),
    "group field differs": lambda d: _set_group(d, "sigGen", ("prompt",), 55, "deterministic", True),
    "case missing in one file": lambda d: _drop_case(d, ("expectedResults",)),
    "repeated tcId": _repeat_case,
    "vector-set header": lambda d: d["SLH-DSA-keyGen-FIPS205/prompt.json"].update({"vsId": 54}),
}


@pytest.mark.parametrize("label", list(INCONSISTENT_EDITS))
def test_gen_acvp_files_must_agree(label: str) -> None:
    """prompt, expectedResults and internalProjection agree on every case and every field."""
    reject(lambda: gen.extract_groups(_change(INCONSISTENT_EDITS[label])), "ACVP_INCONSISTENT")


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: _drop_case(d, ("prompt", "expectedResults", "internalProjection")),
        lambda d: _set_group(d, "sigVer", BOTH, 31, "parameterSet", "SLH-DSA-SHA2-128f"),
    ],
    ids=["one case fewer", "group of another parameter set"],
)
def test_gen_acvp_selection_must_have_the_expected_groups_and_counts(edit: Callable[[dict[str, Any]], None]) -> None:
    """sigVer tg 19/20/31 x 14, sigGen 19/20/31/55/56/67 = 7/12/7/7/12/7, keyGen tg 1 x 10; anything else stops."""
    reject(lambda: gen.extract_groups(_change(edit)), "ACVP_SELECTION")


def test_gen_acvp_m_prime_recomputed_independently() -> None:
    """mPrime of every sigGen and sigVer case: pure, preHash (12 hash functions) and internal encodings."""
    counts: Counter[str] = Counter()
    hash_algs: set[str] = set()
    for mode in ("sigGen", "sigVer"):
        for _, item in acvp_vectors(mode):
            context, message = unhex(item["context"]), unhex(item["message"])
            if item["interface"] == "pure":
                expected = pure_m_prime(context, message)
            elif item["interface"] == "preHash":
                expected = prehash_m_prime(context, item["hashAlg"], message)
                hash_algs.add(item["hashAlg"])
            else:
                expected = message
            assert unhex(item["mPrime"]) == expected, item["id"]
            counts[item["interface"]] += 1
    assert counts == {"pure": 28, "preHash": 38, "internal": 28}
    assert hash_algs == set(PREHASH)


def test_gen_acvp_oracle_reproduces_every_sigver_verdict() -> None:
    """The oracle gives the NIST verdict of all 42 sigVer cases, on the case's interface and on M'."""
    passed: Counter[str] = Counter()
    too_large = 0
    for _, item in acvp_vectors("sigVer"):
        pk, context, message = unhex(item["pk"]), unhex(item["context"]), unhex(item["message"])
        signature, m_prime = unhex(item["signature"]), unhex(item["mPrime"])
        if item["interface"] == "pure":
            own = slh.verify(pk, message, signature, context)
        elif item["interface"] == "preHash":
            own = slh.hash_verify(pk, message, signature, context, item["hashAlg"])
        else:
            own = slh._verify_internal(message, signature, pk)
        assert own is item["testPassed"], item["id"]
        assert slh._verify_internal(m_prime, signature, pk) is item["testPassed"], item["id"]
        pure = slh.verify(pk, message, signature, context)
        assert pure is item["expectedPure"] is (item["testPassed"] and item["interface"] == "pure"), item["id"]
        prefix = len(signature) == SIG_BYTES + 1 and slh._verify_internal(m_prime, signature[:SIG_BYTES], pk)
        assert item["prefixVerdict"] is prefix, item["id"]
        if item["reason"] == "invalid signature - too large":
            assert len(signature) == SIG_BYTES + 1 and prefix, item["id"]
            too_large += 1
        passed[item["interface"]] += item["testPassed"]
    assert passed == {"pure": 2, "preHash": 2, "internal": 2}
    assert too_large == 6


def test_gen_acvp_siggen_signatures_verify_and_r_is_prf_msg() -> None:
    """Every sigGen signature verifies on its M'; R = PRF_msg(SK.prf, PK.seed or additionalRandomness, M')."""
    profiles: Counter[bool] = Counter()
    for group, item in acvp_vectors("sigGen"):
        sk, pk, signature = unhex(item["sk"]), unhex(item["pk"]), unhex(item["signature"])
        m_prime = unhex(item["mPrime"])
        assert sk[2 * N :] == pk
        assert slh._verify_internal(m_prime, signature, pk), item["id"]
        pure = slh.verify(pk, unhex(item["message"]), signature, unhex(item["context"]))
        assert pure is item["expectedPure"] is (item["interface"] == "pure"), item["id"]
        opt_rand = pk[:N] if group["deterministic"] else unhex(item["additionalRandomness"])
        assert len(opt_rand) == N
        assert signature[:N] == prf_msg(sk[N : 2 * N], opt_rand, m_prime), item["id"]
        profiles[group["deterministic"]] += 1
    assert profiles == {True: 26, False: 26}


@pytest.mark.parametrize("length", [0, 15, 17, 32])
def test_gen_hedged_signer_takes_only_a_16_byte_opt_rand(length: int) -> None:
    """FIPS 205 Algorithm 22 line 7: opt_rand has n = 16 bytes; anything else is refused before signing."""
    reject(lambda: gen.sign_internal_hedged(b"m", bytes(64), bytes(length)), "BAD_OPT_RAND")


def test_gen_hedged_signer_refuses_a_bytearray_opt_rand() -> None:
    """Only `bytes` is accepted."""
    reject(lambda: gen.sign_internal_hedged(b"m", bytes(64), bytearray(16)), "BAD_OPT_RAND")  # type: ignore[arg-type]


def _snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    """Bytes and modification time of every file under `root`."""
    return {
        path.relative_to(root).as_posix(): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_gen_oracle_disagreement_stops_before_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An oracle that disagrees with NIST stops the run with ORACLE_DISAGREES; the tree is left untouched."""
    shutil.copytree(ACVP_ROOT, tmp_path / fmt.VECTORS_REL / fmt.ACVP_DIR)
    before = _snapshot(tmp_path)
    monkeypatch.setattr(gen.slh, "verify", lambda *args, **kwargs: False)
    assert gen.main(["--root", str(tmp_path), "--jobs", "1"]) == gen.EXIT_ERROR
    assert "ORACLE_DISAGREES: sigVer tg19 tc258" in capsys.readouterr().err
    assert _snapshot(tmp_path) == before


def _stand_in(*parts: bytes) -> bytes:
    """A 7856-byte stand-in signature, distinct for distinct inputs."""
    seed = hashlib.sha256(b"".join(len(part).to_bytes(4, "big") + part for part in parts)).digest()
    return derive(seed, "stand-in signature", SIG_BYTES)


def _flip_last(data: bytes) -> bytes:
    """`data` with the low bit of its last byte flipped."""
    return data[:-1] + bytes([data[-1] ^ 1])


class FakeOracle:
    """Answers the oracle's key-generation and signing calls without signing, so that a full generator run
    reaches its reproduction checks in seconds.

    Key pairs come from the committed ACVP keyGen vectors and the two differential keys re-derived here; ACVP
    sigGen calls return the committed NIST signature of their (sk, M', opt_rand); any other call returns a
    stand-in that depends only on (sk, M', opt_rand), so a deterministic call (opt_rand = PK.seed, FIPS 205
    Algorithm 19 line 3) and the hedged composition with opt_rand = PK.seed agree, as they do in FIPS 205.
    The answers named in `altered` have their last bit flipped. The run goes through the generator's real
    runner (`--jobs 1`: `PoolSigner` and `run_job` in this process); only the oracle's functions are replaced.
    """

    def __init__(self, diff_keys: list[tuple[bytes, bytes]]) -> None:
        """Index the committed answers."""
        self.pairs: dict[bytes, tuple[bytes, bytes]] = {}
        for _, item in acvp_vectors("keyGen"):
            seed48 = unhex(item["skSeed"]) + unhex(item["skPrf"]) + unhex(item["pkSeed"])
            self.pairs[seed48] = (unhex(item["sk"]), unhex(item["pk"]))
        for index in (0, 1):
            self.pairs[derive(recorded_seed(), f"key/{index}", 48)] = diff_keys[index]
        self.signatures: dict[tuple[bytes, bytes, bytes], bytes] = {}
        for group, item in acvp_vectors("sigGen"):
            sk = unhex(item["sk"])
            opt_rand = sk[2 * N : 3 * N] if group["deterministic"] else unhex(item["additionalRandomness"])
            self.signatures[(sk, unhex(item["mPrime"]), opt_rand)] = unhex(item["signature"])
        self.grinds = {
            case["id"].split("/", 1)[1]: unhex(case["optRand"])
            for case in diff_cases()
            if case["category"] == "positive.boundary"
        }
        self.altered: set[tuple[bytes, ...]] = set()

    def keypair(self, seed48: bytes) -> tuple[bytes, bytes]:
        """slh.keypair."""
        sk, pk = self.pairs[seed48]
        return (sk, _flip_last(pk)) if (b"keypair", seed48) in self.altered else (sk, pk)

    def _signature(self, kind: bytes, sk: bytes, m_prime: bytes, opt_rand: bytes) -> bytes:
        signature = self.signatures.get((sk, m_prime, opt_rand)) or _stand_in(sk, m_prime, opt_rand)
        return _flip_last(signature) if (kind, sk, m_prime, opt_rand) in self.altered else signature

    def deterministic(self, sk: bytes, m_prime: bytes) -> bytes:
        """slh._sign_internal on M' (and, through the encodings of this file, slh.sign and slh.hash_sign)."""
        return self._signature(b"deterministic", sk, m_prime, sk[2 * N : 3 * N])

    def hedged(self, m_prime: bytes, sk: bytes, opt_rand: bytes) -> bytes:
        """gen.sign_internal_hedged."""
        return self._signature(b"hedged", sk, m_prime, opt_rand)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Replace the oracle's key generation and signing, the hedged composition and the boundary grinding."""
        monkeypatch.setattr(gen.slh, "keypair", self.keypair)
        monkeypatch.setattr(gen.slh, "sign", lambda sk, m, ctx: self.deterministic(sk, pure_m_prime(ctx, m)))
        monkeypatch.setattr(
            gen.slh, "hash_sign", lambda sk, m, ctx, alg: self.deterministic(sk, prehash_m_prime(ctx, alg, m))
        )
        monkeypatch.setattr(gen.slh, "_sign_internal", lambda m_prime, sk: self.deterministic(sk, m_prime))
        monkeypatch.setattr(gen, "sign_internal_hedged", self.hedged)
        monkeypatch.setattr(gen, "grind", lambda plan, label, m_prime: self.grinds[label])


def _run_with_fake_oracle(
    oracle: FakeOracle, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str]:
    """A full generator run on a copy of the committed ACVP tree; asserts the tree is left untouched."""
    shutil.copytree(ACVP_ROOT, tmp_path / fmt.VECTORS_REL / fmt.ACVP_DIR)
    before = _snapshot(tmp_path)
    oracle.install(monkeypatch)
    code = gen.main(["--root", str(tmp_path), "--jobs", "1"])
    assert _snapshot(tmp_path) == before
    return code, capsys.readouterr().err


def test_gen_fake_oracle_unaltered_passes_every_reproduction_check(
    diff_keys: list[tuple[bytes, bytes]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Control of the tests below: unaltered, the fake oracle passes every keyGen, sigGen and hedged PK.seed
    check; the run stops later, when the stand-in signatures fail their verdicts (GENERATION), never with
    ORACLE_DISAGREES."""
    code, err = _run_with_fake_oracle(FakeOracle(diff_keys), tmp_path, monkeypatch, capsys)
    assert code == gen.EXIT_ERROR
    assert "ORACLE_DISAGREES" not in err and "gen_slh_vectors: GENERATION: " in err, err


def test_gen_keygen_disagreement_stops_before_writing(
    diff_keys: list[tuple[bytes, bytes]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One ACVP keyGen pair not reproduced by the oracle: ORACLE_DISAGREES at its (tg, tc), rc 2, nothing written."""
    group, item = acvp_vectors("keyGen")[3]
    oracle = FakeOracle(diff_keys)
    oracle.altered.add((b"keypair", unhex(item["skSeed"]) + unhex(item["skPrf"]) + unhex(item["pkSeed"])))
    code, err = _run_with_fake_oracle(oracle, tmp_path, monkeypatch, capsys)
    assert code == gen.EXIT_ERROR
    pointer = f"keyGen tg{int(group['tgId'], 16)} tc{int(item['tcId'], 16)}"
    assert pointer == "keyGen tg1 tc4"
    assert f"gen_slh_vectors: ORACLE_DISAGREES: {pointer}: the oracle key pair differs from ACVP" in err, err


def _siggen_target(tg_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """The second case of an ACVP sigGen group, so that the pointer is not just the first case."""
    rows = [(group, item) for group, item in acvp_vectors("sigGen") if int(group["tgId"], 16) == tg_id]
    assert len(rows) >= 2
    return rows[1]


@pytest.mark.parametrize("tg_id", [19, 20, 31, 55, 56, 67], ids=lambda tg: f"tg{tg}")
def test_gen_siggen_disagreement_stops_before_writing(
    tg_id: int,
    diff_keys: list[tuple[bytes, bytes]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One ACVP sigGen signature not reproduced byte for byte: deterministic groups 19/20/31 (pure, preHash,
    internal through slh.sign, slh.hash_sign, slh._sign_internal) and hedged groups 55/56/67 (through the hedged
    composition with the case's additionalRandomness). ORACLE_DISAGREES at its (tg, tc), rc 2, nothing written."""
    group, item = _siggen_target(tg_id)
    sk, m_prime = unhex(item["sk"]), unhex(item["mPrime"])
    oracle = FakeOracle(diff_keys)
    if group["deterministic"]:
        oracle.altered.add((b"deterministic", sk, m_prime, sk[2 * N : 3 * N]))
    else:
        oracle.altered.add((b"hedged", sk, m_prime, unhex(item["additionalRandomness"])))
    assert group["deterministic"] is (tg_id in (19, 20, 31))
    code, err = _run_with_fake_oracle(oracle, tmp_path, monkeypatch, capsys)
    assert code == gen.EXIT_ERROR
    pointer = f"sigGen tg{tg_id} tc{int(item['tcId'], 16)}"
    assert f"gen_slh_vectors: ORACLE_DISAGREES: {pointer}: the oracle signature differs from ACVP" in err, err


def _diff_m_primes() -> dict[str, tuple[int, bytes]]:
    """(key, M') of differential deterministic specs, rebuilt here from the recorded seed."""
    seed = recorded_seed()
    d0, d1 = derive(seed, "digest/0", 32), derive(seed, "digest/1", 32)
    return {
        "k0.d0.det": (0, pure_m_prime(b"", d0)),
        "k1.d0.det": (1, pure_m_prime(b"", d0)),
        "k0.dzero.det": (0, pure_m_prime(b"", bytes(32))),
        "k0.dones.det": (0, pure_m_prime(b"", b"\xff" * 32)),
        "k0.d1.det": (0, pure_m_prime(b"", d1)),
        "k0.ctx255": (0, pure_m_prime(derive(seed, "context/255", 255), d0)),
        "k0.message13": (0, pure_m_prime(b"", derive(seed, "message/13", 13))),
        "k0.prehash.SHAKE-256": (0, prehash_m_prime(b"", "SHAKE-256", d0)),
        "k0.internal.prefix01": (0, b"\x01\x00" + d0),
        "k0.internal.empty": (0, b""),
    }


@pytest.mark.parametrize("spec", list(_diff_m_primes()))
def test_gen_hedged_pk_seed_disagreement_stops_before_writing(
    spec: str,
    diff_keys: list[tuple[bytes, bytes]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The hedged composition with opt_rand = PK.seed differs from one deterministic differential signature
    (pure on d0 with both keys, dzero, dones, d1, a context, a message length, pre-hash and internal): the run
    stops with ORACLE_DISAGREES naming the spec, rc 2, nothing written."""
    key, m_prime = _diff_m_primes()[spec]
    sk, pk = diff_keys[key]
    oracle = FakeOracle(diff_keys)
    oracle.altered.add((b"hedged", sk, m_prime, pk[:N]))
    code, err = _run_with_fake_oracle(oracle, tmp_path, monkeypatch, capsys)
    assert code == gen.EXIT_ERROR
    expected = f"gen_slh_vectors: ORACLE_DISAGREES: diff {spec}: the hedged composition with opt_rand = PK.seed"
    assert expected in err, err


def test_gen_hedged_pk_seed_check_covers_every_deterministic_differential_signature(
    diff_keys: list[tuple[bytes, bytes]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One hedged job with opt_rand = PK.seed for each deterministic signature of the corpus: its (key, M') set
    is the set of (key, signed M') of every committed case with a deterministic signer, rebuilt here."""
    oracle = FakeOracle(diff_keys)
    monkeypatch.setattr(gen, "grind", lambda plan, label, m_prime: oracle.grinds[label])
    plan = gen.Plan(recorded_seed(), keys=list(diff_keys))
    gen.make_specs(plan)
    checks = [job for job in gen.sign_jobs(plan) if job["id"].startswith("diff/check/")]
    key_of = {sk.hex(): index for index, (sk, _) in enumerate(diff_keys)}
    checked: set[tuple[int, bytes]] = set()
    for job in checks:
        assert job["kind"] == "signHedged", job["id"]
        key = key_of[job["sk"][2:]]
        assert unhex(job["optRand"]) == diff_keys[key][1][:N], job["id"]
        checked.add((key, unhex(job["mPrime"])))
    assert len(checked) == len(checks)
    committed = {
        (int(case["key"], 16), signed_m_prime(case))
        for case in diff_cases()
        if case["signer"] in ("pure", "prehash", "internal")
    }
    assert checked == committed
    assert set(_diff_m_primes().values()) <= checked
    seed = recorded_seed()
    for length in (0, 1, 5, 6, 13, 14, 15, 30, 31, 33, 62, 64, 65, 69, 70, 77, 78, 79):
        assert (0, pure_m_prime(b"", derive(seed, f"message/{length}", length))) in checked, length
    for length in (1, 32, 254, 255):
        assert (0, pure_m_prime(derive(seed, f"context/{length}", length), derive(seed, "digest/0", 32))) in checked
    assert len(checks) == 44


# ---------------------------------------------------------------------------
# Differential tree.
# ---------------------------------------------------------------------------


def test_gen_diff_seed_recorded_and_keys_rederivable(diff_keys: list[tuple[bytes, bytes]]) -> None:
    """Every file records the manifest seed; every pk is slh.keypair(derive(seed, "key/i", 48))."""
    seed = recorded_seed()
    assert gen.SEED == seed
    assert {doc["seed"] for doc in diff_documents().values()} == {"0x" + seed.hex()}
    pks = {int(case["key"], 16): case["pk"] for case in diff_cases() if case["expected"]}
    assert pks == {0: "0x" + diff_keys[0][1].hex(), 1: "0x" + diff_keys[1][1].hex()}
    for case in diff_cases():
        assert unhex(case["pk"]) == diff_keys[int(case["key"], 16)][1], case["id"]


#: Hedged positives whose opt_rand is a fixed value or a documented derivation label.
OPT_RAND_LABELS = {
    "pos/k0/d0/hedged-random": "opt-rand/k0/d0/random",
    "pos/k1/d0/hedged": "opt-rand/k1/d0",
    "pos/k0/dzero/hedged": "opt-rand/k0/dzero",
    "pos/k0/dones/hedged": "opt-rand/k0/dones",
}


def test_gen_diff_inputs_derive_from_the_recorded_seed() -> None:
    """Digests, contexts, messages and every opt_rand are re-derived from the recorded seed."""
    seed = recorded_seed()
    by_id = {case["id"]: case for case in diff_cases()}
    d0, d1 = derive(seed, "digest/0", 32), derive(seed, "digest/1", 32)
    assert unhex(by_id["pos/k0/d0/det"]["m"]) == d0
    assert unhex(by_id["pos/k0/d1/det"]["m"]) == d1
    assert unhex(by_id["pos/k0/dzero/det"]["m"]) == bytes(32) and unhex(by_id["pos/k0/dones/det"]["m"]) == b"\xff" * 32
    for length in (1, 32, 254, 255):
        assert unhex(by_id[f"pos/k0/ctx{length}"]["ctx"]) == derive(seed, f"context/{length}", length)
    for length in (0, 1, 5, 6, 13, 14, 15, 30, 31, 33, 62, 64, 65, 69, 70, 77, 78, 79):
        assert unhex(by_id[f"pos/k0/message{length}"]["m"]) == derive(seed, f"message/{length}", length)
    for case_id, label in OPT_RAND_LABELS.items():
        assert unhex(by_id[case_id]["optRand"]) == derive(seed, label, N), case_id
    assert unhex(by_id["pos/k0/d0/hedged-zero"]["optRand"]) == bytes(N)
    assert unhex(by_id["pos/k0/d0/hedged-ones"]["optRand"]) == b"\xff" * N
    for case in diff_cases():
        if case["category"] == "positive.boundary":
            label = case["id"].split("/", 1)[1]
            opt_rand = unhex(case["optRand"])
            assert any(derive(seed, f"grind/{label}/{attempt}", N) == opt_rand for attempt in range(gen.GRIND_LIMIT)), (
                label
            )


def test_gen_diff_another_seed_changes_keys_and_inputs(diff_keys: list[tuple[bytes, bytes]]) -> None:
    """The seed drives the corpus: another seed gives other keys, digests and contexts."""
    seed, other = recorded_seed(), hashlib.sha256(b"another seed").digest()
    for index in (0, 1):
        assert slh.keypair(derive(other, f"key/{index}", 48))[1] != diff_keys[index][1]
    for label, length in (("digest/0", 32), ("digest/1", 32), ("context/32", 32), ("message/33", 33)):
        assert derive(other, label, length) != derive(seed, label, length)


def test_gen_diff_every_verdict_recomputed_with_the_oracle() -> None:
    """Global differential: the recorded verdict of each of the 108 cases and 1232 mutations is the oracle's."""
    positives = 0
    for case in diff_cases():
        fields = {name: unhex(case[name]) for name in ("pk", "ctx", "m", "sig")}
        assert verdict(case["api"], fields) is case["expected"], case["id"]
        positives += case["expected"]
    mutations = diff_mutations()
    for parent, mutation in mutations:
        assert mutation["expected"] is False
        assert verdict(parent["api"], apply(parent, mutation)) is False, mutation["id"]
    assert (len(diff_cases()), positives, len(mutations)) == (108, 72, 1232)


def test_gen_diff_r_is_prf_msg_of_the_signer_profile(diff_keys: list[tuple[bytes, bytes]]) -> None:
    """R = PRF_msg(SK.prf, PK.seed, M') for deterministic signers and PRF_msg(SK.prf, opt_rand, M') for hedged ones."""
    hedged = 0
    for case in diff_cases():
        sk, pk = diff_keys[int(case["key"], 16)]
        opt_rand = unhex(case["optRand"]) if case["signer"].endswith("-hedged") else pk[:N]
        hedged += case["signer"].endswith("-hedged")
        assert unhex(case["sig"])[:N] == prf_msg(sk[N : 2 * N], opt_rand, signed_m_prime(case)), case["id"]
    assert hedged > 0


def test_gen_diff_same_digest_four_signatures_with_distinct_r() -> None:
    """Deterministic and three hedged signatures of the same key and digest have pairwise distinct R."""
    by_id = {case["id"]: case for case in diff_cases()}
    ids = ("pos/k0/d0/det", "pos/k0/d0/hedged-random", "pos/k0/d0/hedged-zero", "pos/k0/d0/hedged-ones")
    assert len({by_id[case_id]["pk"] for case_id in ids}) == 1 and len({by_id[case_id]["m"] for case_id in ids}) == 1
    assert len({by_id[case_id]["sig"][: 2 + 2 * N] for case_id in ids}) == 4


def test_gen_diff_wrong_domain_signatures_are_genuine_in_their_own_domain() -> None:
    """Context, pre-hash and internal negatives carry real signatures: valid where they were made, false as pure."""
    seen: Counter[str] = Counter()
    for case in diff_cases():
        category = case["category"]
        pk, sig = unhex(case["pk"]), unhex(case["sig"])
        context, message = unhex(case["signedCtx"]), unhex(case["signedMessage"])
        if category in ("negative.context", "negative.contextShift", "negative.contextLength", "negative.doubleWrap"):
            assert slh.verify(pk, message, sig, context), case["id"]
        elif category in ("negative.prehash", "negative.prehashAsInternal"):
            assert slh.hash_verify(pk, message, sig, context, case["hashAlg"]), case["id"]
        elif category in ("negative.internalAsPure", "negative.pureAsInternal"):
            assert slh._verify_internal(signed_m_prime(case), sig, pk), case["id"]
        else:
            continue
        seen[category] += 1
        if case["api"] == "pure":
            assert not slh.verify(pk, unhex(case["m"]), sig, unhex(case["ctx"])), case["id"]
    assert seen == {
        "negative.context": 4,
        "negative.contextShift": 3,
        "negative.contextLength": 5,
        "negative.doubleWrap": 2,
        "negative.prehash": 15,
        "negative.prehashAsInternal": 1,
        "negative.internalAsPure": 4,
        "negative.pureAsInternal": 2,
    }


def test_gen_diff_too_long_contexts_collide_with_the_naive_encodings() -> None:
    """Each ctx > 255 negative is signed on the M' a faulty verifier would build: u8 wrap, clamp to 255, or 0xff."""
    by_id = {case["id"]: case for case in diff_cases()}
    expected = {
        "256-wrap": lambda ctx, m: b"\x00" + bytes([len(ctx) % 256]) + ctx + m,
        "257-wrap": lambda ctx, m: b"\x00" + bytes([len(ctx) % 256]) + ctx + m,
        "511-wrap": lambda ctx, m: b"\x00" + bytes([len(ctx) % 256]) + ctx + m,
        "256-clamp": lambda ctx, m: b"\x00\xff" + ctx[:255] + m,
        "256-split": lambda ctx, m: b"\x00\xff" + ctx + m,
    }
    for label, encode in expected.items():
        case = by_id[f"ctx/too-long/{label}"]
        context, message = unhex(case["ctx"]), unhex(case["m"])
        assert len(context) > 255 and len(message) == 32
        assert signed_m_prime(case) == encode(context, message), label
        assert slh._verify_internal(encode(context, message), unhex(case["sig"]), unhex(case["pk"])), label


def test_gen_diff_mutations_change_only_their_field() -> None:
    """A mutation changes its declared field only; a flip changes exactly one bit of it."""
    for parent, mutation in diff_mutations():
        before = {name: unhex(parent[name]) for name in ("pk", "ctx", "m", "sig")}
        after = apply(parent, mutation)
        changed = [name for name in before if before[name] != after[name]]
        assert changed == [mutation["field"]], mutation["id"]
        if mutation["op"] == "flip":
            old, new = before[mutation["field"]], after[mutation["field"]]
            assert len(old) == len(new)
            assert sum(bin(x ^ y).count("1") for x, y in zip(old, new, strict=True)) == 1, mutation["id"]


def test_gen_diff_signature_flips_lie_in_their_fips205_node() -> None:
    """Every signature flip lies inside the node its segment names, with the layout of FIPS 205 Table 2."""
    assert HT_START == 2928 and HT_START + D * XMSS == SIG_BYTES
    flips = 0
    for _, mutation in diff_mutations():
        if mutation["field"] != "sig" or mutation["op"] != "flip":
            continue
        start = node_start(mutation["segment"], int(mutation["segA"], 16), int(mutation["segB"], 16))
        assert start <= int(mutation["offset"], 16) < start + N, mutation["id"]
        flips += 1
    assert flips == 17 + 28 + 336 + 490 + 126 + 42


def _flip_set(category: str) -> set[tuple[int, int, int]]:
    """(segA, segB, offset within the node) of the signature flips of a category."""
    out = set()
    for _, mutation in diff_mutations():
        if mutation["category"] == category and mutation["parent"] in ("sig-fors/parent", "sig-ht/parent"):
            a, b = int(mutation["segA"], 16), int(mutation["segB"], 16)
            out.add((a, b, int(mutation["offset"], 16) - node_start(mutation["segment"], a, b)))
    return out


def test_gen_diff_structural_coverage_is_complete() -> None:
    """Every node of FIPS 205 Table 2 is flipped at its first and last byte; every byte of R, pk and d is flipped."""
    ends = (0, N - 1)
    assert _flip_set("sig.forsSecretFlip") == {(t, 0, e) for t in range(K) for e in ends}
    assert _flip_set("sig.forsAuthFlip") == {(t, j, e) for t in range(K) for j in range(A) for e in ends}
    assert _flip_set("sig.wotsChainFlip") == {(lay, i, e) for lay in range(D) for i in range(LEN) for e in ends}
    assert _flip_set("sig.xmssAuthFlip") == {(lay, j, e) for lay in range(D) for j in range(HP) for e in ends}
    assert _flip_set("sig.rFlip") == {(0, 0, byte) for byte in range(N)}
    by_category: dict[str, list[dict[str, Any]]] = {}
    for _, mutation in diff_mutations():
        by_category.setdefault(mutation["category"], []).append(mutation)

    def offsets(category: str, parent: str) -> set[int]:
        return {int(m["offset"], 16) for m in by_category[category] if m["parent"] == parent}

    def lengths(category: str) -> set[int]:
        return {len(unhex(m["value"])) for m in by_category[category]}

    assert offsets("pk.seedFlip", "pk/parent") == set(range(N))
    assert offsets("pk.rootFlip", "pk/parent") == set(range(N, 2 * N))
    assert offsets("m.flip", "message/parent") == set(range(32))
    assert lengths("pk.length") == {0, 1, 16, 31, 33, 64, 65, 1024}
    assert lengths("sig.length") == {0, 16, 7840, 7855, 7857, 7872, 15712}
    assert lengths("ctx.tooLong") == {256, 300, 1024, 65536}
    assert lengths("m.length") >= {0, 31, 33}
    swaps = {m["id"].split("/")[2] for m in by_category["sig.segmentSwap"]}
    assert swaps == {
        "fors-trees",
        "ht-layers",
        "wots",
        "fors-auth",
        "xmss-auth",
        "fors-auth-reversed",
        "xmss-auth-reversed",
        "fors-secret-auth0",
    }
    prehash = {case["hashAlg"] for case in diff_cases() if case["category"] == "negative.prehash"}
    assert {"SHA2-256", "SHAKE-256"} <= prehash
    for category in ("pk.halvesSwapped", "pk.otherKey", "sig.otherMessage", "sig.hedgedSplice", "sig.layerFromOther"):
        assert by_category[category], category


def test_gen_diff_account_shape_positives() -> None:
    """positive.v17: pk 32 B, empty context, d of 32 B, signature 7856 B; each key signed both ways; d = 0x00..00
    and 0xff..ff covered."""
    profiles: set[tuple[int, str]] = set()
    digests: set[bytes] = set()
    for case in diff_cases():
        if case["category"] != "positive.v17":
            continue
        assert len(unhex(case["pk"])) == 32 and case["ctx"] == "0x" and len(unhex(case["m"])) == 32
        assert len(unhex(case["sig"])) == SIG_BYTES
        profiles.add((int(case["key"], 16), case["signer"]))
        digests.add(unhex(case["m"]))
    assert profiles == {(0, "pure"), (0, "pure-hedged"), (1, "pure"), (1, "pure-hedged")}
    assert {bytes(32), b"\xff" * 32} <= digests


#: Boundary targets: idx_leaf at both ends with layer 6 at the other; discarded high bits all 1 / all 0; FORS
#: index 0 in tree 0 and 4095 in tree 13.
BOUNDARIES: dict[str, Callable[[dict[str, int]], bool]] = {
    "leaf0": lambda f: f["leaf"] == 0 and f["layer6"] == 511,
    "leaf511": lambda f: f["leaf"] == 511 and f["layer6"] == 0,
    "high1": lambda f: f["treeHigh"] == 3 and f["leafHigh"] == 127 and f["layer1"] == 0,
    "high0": lambda f: f["treeHigh"] == 0 and f["leafHigh"] == 0 and f["layer1"] == 511,
    "fors0": lambda f: f["fors0"] == 0,
    "fors4095": lambda f: f["fors13"] == 4095,
}


def test_gen_diff_boundary_positives_reach_their_index_boundary() -> None:
    """H_msg is recomputed with the standard library from R, pk and M' = 0x00 || 0x00 || d."""
    seen = set()
    for case in diff_cases():
        if case["category"] != "positive.boundary":
            continue
        label = case["id"].split("/", 1)[1]
        digest = h_msg(unhex(case["sig"])[:N], unhex(case["pk"]), pure_m_prime(b"", unhex(case["m"])))
        assert BOUNDARIES[label](digest_indexes(digest)), label
        seen.add(label)
    assert seen == set(BOUNDARIES)


def positive_rows() -> list[tuple[bytes, bytes, bytes]]:
    """(signature, pk, M') of every positive: ACVP sigGen, valid ACVP sigVer, differential positives."""
    rows: list[tuple[bytes, bytes, bytes]] = []
    for mode in ("sigGen", "sigVer"):
        for _, item in acvp_vectors(mode):
            if mode == "sigGen" or item["testPassed"]:
                rows.append((unhex(item["signature"]), unhex(item["pk"]), unhex(item["mPrime"])))
    for case in diff_cases():
        if case["expected"]:
            fields = {name: unhex(case[name]) for name in ("pk", "ctx", "m", "sig")}
            m_prime = pure_m_prime(fields["ctx"], fields["m"]) if case["api"] == "pure" else fields["m"]
            rows.append((fields["sig"], fields["pk"], m_prime))
    assert len(rows) == 52 + 6 + 72
    return rows


def test_gen_corpus_positives_cover_the_index_masks() -> None:
    """Over every positive (ACVP and differential), the discarded high bits of idx_tree take all four values, those
    of idx_leaf are zero and non-zero, and idx_leaf and the FORS indexes reach both ends: a verifier that skips a
    modulus or a mask rejects some positive. H_msg is recomputed here from R, pk and M'."""
    seen: dict[str, set[int]] = {}
    for sig, pk, m_prime in positive_rows():
        for name, value in digest_indexes(h_msg(sig[:N], pk, m_prime)).items():
            seen.setdefault(name, set()).add(value)
    assert seen["treeHigh"] == {0, 1, 2, 3}
    assert 0 in seen["leafHigh"] and len(seen["leafHigh"]) > 1
    assert {0, 511} <= seen["leaf"] and {0, 511} <= seen["layer1"] and {0, 511} <= seen["layer6"]
    assert 0 in seen["fors0"] and 4095 in seen["fors13"]


def wots_digits_by_layer(sig: bytes, pk: bytes, m_prime: bytes) -> list[list[int]]:
    """The 35 WOTS+ digits signed in each hypertree layer of a positive (FIPS 205 Algorithms 7, 13 and 20), with
    the oracle's own steps; asserts that the walk ends at PK.root."""
    hashes = slh._Hashes(pk[:N])
    md, idx_tree, idx_leaf = slh._split_digest(slh._h_msg(sig[:N], pk[:N], pk[N:], m_prime))
    adrs = slh._Address()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(slh.FORS_TREE)
    adrs.set_key_pair(idx_leaf)
    node = slh._fors_pk_from_sig(hashes, sig[N:HT_START], md, adrs)
    adrs = slh._Address()
    adrs.set_tree(idx_tree)
    layers = []
    for layer in range(D):
        if layer:
            idx_leaf, idx_tree = idx_tree % (1 << HP), idx_tree >> HP
            adrs.set_layer(layer)
            adrs.set_tree(idx_tree)
        layers.append(slh._wots_digits(node))
        part = sig[HT_START + layer * XMSS : HT_START + (layer + 1) * XMSS]
        node = slh._xmss_pk_from_sig(hashes, idx_leaf, part, node, adrs)
    assert node == pk[N:]
    return layers


def test_gen_corpus_positives_cover_the_wots_chain_extremes() -> None:
    """Over every positive, the WOTS+ message digits take 0 and w - 1 = 15 (chains of w - 1 and of 0 steps) in every
    layer, and the checksum digits take 0: a verifier with an off-by-one chain length rejects some positive."""
    message_digits: list[set[int]] = [set() for _ in range(D)]
    checksum_digits: set[int] = set()
    for sig, pk, m_prime in positive_rows():
        for layer, digits in enumerate(wots_digits_by_layer(sig, pk, m_prime)):
            assert len(digits) == LEN
            message_digits[layer].update(digits[:32])
            checksum_digits.update(digits[32:])
    for layer in range(D):
        assert {0, 15} <= message_digits[layer], layer
    assert 0 in checksum_digits and max(checksum_digits) <= 15


# ---------------------------------------------------------------------------
# Generator source, pins, regeneration and --check.
# ---------------------------------------------------------------------------


def test_gen_source_has_no_ambient_randomness_or_clock() -> None:
    """The generator imports no source of randomness or time and reads no operating-system randomness."""
    tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"urandom", "getrandom", "SystemRandom", "time_ns", "perf_counter"}, node.attr
    assert imported.isdisjoint({"random", "secrets", "time", "datetime", "uuid"}), imported


def test_gen_pins_file_matches_the_manifests() -> None:
    """test/slh/SlhVectorPins.sol pins the SHA-256 of both committed manifests."""
    text = PINS.read_text(encoding="ascii")
    pins = dict(re.findall(r"bytes32 internal constant (\w+) = 0x([0-9a-f]{64});", text))
    assert pins == {
        "ACVP_MANIFEST": hashlib.sha256(acvp_files()[fmt.MANIFEST_NAME]).hexdigest(),
        "DIFF_MANIFEST": hashlib.sha256(diff_files()[fmt.MANIFEST_NAME]).hexdigest(),
    }


@pytest.fixture(scope="module")
def regenerated(tmp_path_factory: pytest.TempPathFactory) -> dict[str, bytes]:
    """Both trees and the pins regenerated in a separate process from the committed ACVP source fields.

    The process has another PYTHONHASHSEED and another working directory than the run that wrote the committed
    files, and it re-verifies with the oracle every keyGen pair, every sigVer verdict and every deterministic and
    hedged sigGen signature, and re-signs every deterministic differential signature with the hedged composition
    and opt_rand = PK.seed, before writing (ORACLE_DISAGREES otherwise).
    """
    root = tmp_path_factory.mktemp("regenerated")
    shutil.copytree(ACVP_ROOT, root / fmt.VECTORS_REL / fmt.ACVP_DIR)
    environment = dict(os.environ, PYTHONHASHSEED="20261113")
    result = subprocess.run(
        [sys.executable, "-I", str(GENERATOR), "--root", str(root)],
        cwd=tmp_path_factory.mktemp("cwd"),
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=3600,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "gen_slh_vectors: wrote 24 files\n"
    return {path: (root / path).read_bytes() for path in sorted(gen.owned_files(root))}


def committed_tree() -> dict[str, bytes]:
    """Every owned file of the repository, by repository-relative path."""
    return {path: (ROOT / path).read_bytes() for path in sorted(gen.owned_files(ROOT))}


def test_gen_regeneration_is_byte_identical_to_the_committed_files(regenerated: dict[str, bytes]) -> None:
    """Two independent runs give the same bytes: 12 ACVP files, 11 differential files and the pins."""
    committed = committed_tree()
    assert set(regenerated) == set(committed)
    assert len(committed) == 24
    for path in committed:
        assert regenerated[path] == committed[path], path


def _copy_owned(target: Path) -> None:
    for path, raw in committed_tree().items():
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        (target / path).write_bytes(raw)


def _check(root: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, list[str]]:
    code = gen.main(["--check", "--root", str(root), "--jobs", "1"])
    return code, capsys.readouterr().err.splitlines()


CLASSES = (
    "test/vectors/acvp/sigver-tg19.json",
    "test/vectors/acvp/MANIFEST.json",
    "test/vectors/acvp/README.md",
    "test/vectors/slh-diff/sig-ht.json",
    "test/vectors/slh-diff/MANIFEST.json",
    "test/slh/SlhVectorPins.sol",
)


def test_gen_check_reports_every_changed_missing_and_stale_file_and_writes_nothing(
    regenerated: dict[str, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--check: 0 on an exact copy; 1 naming the path for one byte changed in each file class, a deleted file and
    a stale file; nothing is written, and files the generator does not own are neither reported nor touched."""
    monkeypatch.setattr(gen, "generate", lambda *args, **kwargs: dict(regenerated))
    clean = tmp_path / "clean"
    _copy_owned(clean)
    (clean / "test/vectors/codec").mkdir(parents=True)
    (clean / "test/vectors/codec/other.json").write_bytes(b"not owned\n")
    before = _snapshot(clean)
    assert gen.main(["--check", "--root", str(clean)]) == gen.EXIT_OK
    assert capsys.readouterr().out == "gen_slh_vectors: 24 files match\n"
    assert _snapshot(clean) == before
    for index, path in enumerate(CLASSES):
        root = tmp_path / f"class{index}"
        shutil.copytree(clean, root)
        raw = (root / path).read_bytes()
        (root / path).write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        before = _snapshot(root)
        assert _check(root, capsys) == (gen.EXIT_DIFF, [f"gen_slh_vectors: differs: {path}"])
        assert _snapshot(root) == before
    missing = tmp_path / "missing"
    shutil.copytree(clean, missing)
    (missing / "test/vectors/slh-diff/pk.json").unlink()
    assert _check(missing, capsys) == (gen.EXIT_DIFF, ["gen_slh_vectors: differs: test/vectors/slh-diff/pk.json"])
    stale = tmp_path / "stale"
    shutil.copytree(clean, stale)
    (stale / "test/vectors/acvp/extra.json").write_bytes(b"{}\n")
    before = _snapshot(stale)
    assert _check(stale, capsys) == (gen.EXIT_DIFF, ["gen_slh_vectors: differs: test/vectors/acvp/extra.json"])
    assert _snapshot(stale) == before


def test_gen_write_replaces_owned_files_only(
    regenerated: dict[str, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Writing removes stale owned files, rewrites changed ones and leaves every other file alone."""
    monkeypatch.setattr(gen, "generate", lambda *args, **kwargs: dict(regenerated))
    _copy_owned(tmp_path)
    (tmp_path / "test/vectors/slh-diff/stale.json").write_bytes(b"{}\n")
    (tmp_path / "test/vectors/acvp/README.md").write_bytes(b"changed\n")
    (tmp_path / "test/vectors/codec").mkdir(parents=True)
    (tmp_path / "test/vectors/codec/other.json").write_bytes(b"not owned\n")
    assert gen.main(["--root", str(tmp_path)]) == gen.EXIT_OK
    assert {path: (tmp_path / path).read_bytes() for path in gen.owned_files(tmp_path)} == regenerated
    assert (tmp_path / "test/vectors/codec/other.json").read_bytes() == b"not owned\n"
