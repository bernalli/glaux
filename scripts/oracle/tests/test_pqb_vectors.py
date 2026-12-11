# SPDX-License-Identifier: MIT
"""Blind properties of the portable account histories and their closed reader."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import Any

import pytest
from eth_abi import decode, encode

from scripts.oracle import gen_pqb_vectors as g
from scripts.oracle.gen_birthpq import OpenSSL, raw, unique_object
from scripts.oracle.glaux_oracle import commitment, consts, encoding, machine, slh, world
from scripts.oracle.glaux_oracle.errors import GlauxError, OracleModelError, error_from_returndata
from scripts.oracle.tests import world_support as w


@pytest.fixture(scope="module")
def bank() -> Iterator[g.Signer]:
    """Use genuine deterministic public keys for all examples."""
    with OpenSSL() as backend:
        yield g.Signer("7", backend)


def _references(root: Path) -> list[str]:
    return ["--manifest", str(root / "PQB-MANIFEST.json"), "--pins", str(root / "PqbVectorPins.sol")]


@pytest.fixture(scope="module")
def sample(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Generate and verify a fresh smoke corpus before any test consumes it."""
    root = tmp_path_factory.mktemp("sample")
    path = root / "vectors"
    args = ["--seed", "7", *_references(root)]
    assert g.main(["--small", "--out", str(path), *args]) == 0
    assert g.main(["--verify", str(path), *args]) == 0
    return path


def test_reproducible_all_families_and_no_external_inputs(sample: Path) -> None:
    """Check both references without a prepared corpus, including hedged signatures."""
    refs = _references(sample.parent)
    before = {p: hashlib.sha256(p.read_bytes()).digest() for p in sorted(sample.parent.rglob("*")) if p.is_file()}
    absent = sample.parent / "absent"
    assert g.main(["--small", "--seed", "7", "--out", str(absent), "--check", *refs]) == 0
    assert not absent.exists()
    assert before == {
        p: hashlib.sha256(p.read_bytes()).digest() for p in sorted(sample.parent.rglob("*")) if p.is_file()
    }
    docs = list(g.read_vectors(sample, sample.parent / "PQB-MANIFEST.json", "7"))
    assert {d["family"] for d in docs} == {f"VS-{i}" for i in (*range(1, 11), 12, 13, 14)}
    for d in docs:
        assert not re.search(r"test/(?:sequences|vectors)|MANIFEST|\.\.\/|" + "/" + "Users/", json.dumps(d))
        assert 0 <= d["slhVerifications"] <= 64
    by_mode = {d["id"].rsplit("-", 1)[-1]: d for d in docs if d["family"] == "VS-1"}
    assert set(by_mode) == {"det", "hedged"}
    assert by_mode["det"]["steps"][-1]["expected"] == by_mode["hedged"]["steps"][-1]["expected"]
    assert by_mode["det"]["steps"][-1]["calldata"] != by_mode["hedged"]["steps"][-1]["calldata"]
    for mode, doc in by_mode.items():
        legs = []
        for step in doc["steps"]:
            op = encoding.parse_operation(raw(step["calldata"]))
            if step["kind"] == "birth":
                legs.extend(op.segment.pq_proofs)
            else:
                for cert in op.certificates:
                    legs.extend((cert.pair.a, cert.pair.b, *cert.proofs))
        with OpenSSL() as backend:
            for leg, record in zip(legs, doc["signatures"], strict=True):
                assert record["mode"] == mode
                assert record["pythonVerified"] is record["opensslVerified"] is True
                assert leg.pk == raw(record["pk"])
                assert slh.verify(leg.pk, raw(record["digest"]), leg.sig)
                assert backend.verify(leg.pk, raw(record["digest"]), leg.sig)


def _write_fixture(path: Path, v: g.Doc) -> tuple[Path, Path, g.Doc]:
    path.mkdir(exist_ok=True)
    data = json.dumps(v).encode()
    vector = path / (v["id"] + ".json")
    vector.write_bytes(data)
    row = dict(path=vector.name, sha256=hashlib.sha256(data).hexdigest(), family=v["family"], spec=v["spec"])
    manifest = path.parent / "PQB-MANIFEST.json"
    manifest.write_text(json.dumps(dict(seed="7", files=[row])))
    return vector, manifest, row


@pytest.mark.parametrize(
    "defect",
    [
        "missing",
        "extra",
        "bool-chain",
        "value-string",
        "bad-kind",
        "curve-has-data",
        "pq-has-curve",
        "extra-slot",
        "missing-event",
        "wrong-topic",
        "unverified-python",
        "unverified-openssl",
        "integer-verified",
        "wrong-pk-size",
        "negative-budget",
        "over-budget",
        "bad-component",
        "extra-curve-field",
        "wrong-voter",
        "duplicate-key",
        "duplicate-nested",
        "wrong-sha",
        "extra-file",
        "outside-path",
        "manifest-order",
        "manifest-duplicate",
        "file-family",
        "file-spec",
        "manifest-extra",
    ],
)
def test_reader_rejects_single_defect(sample: Path, tmp_path: Path, defect: str) -> None:
    """Rehash each malformed document so hash checking cannot mask a schema defect."""
    v = json.loads(sorted(sample.glob("vs-8-*-det.json"))[0].read_bytes())
    birth, curve = v["steps"][:2]
    sig = v["signatures"][0]
    if defect == "missing":
        del v["steps"]
    elif defect == "extra":
        v["comment"] = "unexpected"
    elif defect == "bool-chain":
        v["chainId"] = True
    elif defect == "value-string":
        curve["value"] = "0"
    elif defect == "bad-kind":
        birth["kind"] = "other"
    elif defect == "curve-has-data":
        curve["calldata"] = "0x"
    elif defect == "pq-has-curve":
        v["steps"].append(dict(curve, kind="pq", calldata="0x"))
    elif defect == "extra-slot":
        birth["expected"]["slots"]["six"] = "0x"
    elif defect == "missing-event":
        del birth["expected"]["events"]
    elif defect == "wrong-topic":
        birth["expected"]["events"][0]["topics"] = [False]
    elif defect.startswith("unverified"):
        sig["pythonVerified" if defect.endswith("python") else "opensslVerified"] = False
    elif defect == "integer-verified":
        sig["pythonVerified"] = 1
    elif defect == "wrong-pk-size":
        sig["pk"] = "0x12"
    elif defect in ("negative-budget", "over-budget"):
        v["slhVerifications"] = -1 if defect == "negative-budget" else 65
    elif defect == "bad-component":
        v["components"]["impl"] = v["components"]["entry"]
    elif defect == "extra-curve-field":
        curve["curve"]["calldata"] = "0x"
    elif defect == "wrong-voter":
        curve["curve"]["voters"] = [False, 1]
    directory = tmp_path / "vectors"
    vector, manifest, row = _write_fixture(directory, v)
    m = json.loads(manifest.read_bytes())
    if defect.startswith("duplicate-"):
        key = "family" if defect == "duplicate-key" else "outcome"
        data = vector.read_text().replace(f'"{key}":', f'"{key}": null, "{key}":', 1).encode()
        vector.write_bytes(data)
        m["files"][0]["sha256"] = hashlib.sha256(data).hexdigest()
    elif defect == "wrong-sha":
        m["files"][0]["sha256"] = "0" * 64
    elif defect == "extra-file":
        (directory / "unexpected.json").write_text("{}")
    elif defect == "outside-path":
        m["files"][0]["path"] = "../unowned"
    elif defect == "manifest-order":
        # The file set and hashes match. Only the lexical order is wrong.
        later = dict(v, id=v["id"] + "-z")
        other, _, other_row = _write_fixture(directory, later)
        assert other.name != vector.name
        m["files"] = sorted([row, other_row], key=lambda r: r["path"], reverse=True)
    elif defect == "manifest-duplicate":
        m["files"].append(row)
    elif defect == "file-family":
        m["files"][0]["family"] = "VS-1"
    elif defect == "file-spec":
        m["files"][0]["spec"] = "spec §0"
    elif defect == "manifest-extra":
        m["extra"] = True
    manifest.write_text(json.dumps(m))
    with pytest.raises(ValueError):
        list(g.read_vectors(directory, manifest, "7"))


@pytest.mark.parametrize("target", ["manifest", "pins"])
def test_check_rejects_changed_reference(tmp_path: Path, target: str) -> None:
    """Regeneration rejects rehashed vector changes and byte-only pin changes."""
    out = tmp_path / "data"
    args = ["--small", "--out", str(out), "--family", "VS-10", *_references(tmp_path)]
    assert g.main(args) == 0
    if target == "manifest":
        v = next(out.glob("vs-10-*.json"))
        m = tmp_path / "PQB-MANIFEST.json"
        doc = json.loads(m.read_bytes())
        v.write_bytes(v.read_bytes() + b"\n")
        doc["files"][0]["sha256"] = hashlib.sha256(v.read_bytes()).hexdigest()
        m.write_bytes(g._json(doc))
        reference = m
    else:
        reference = tmp_path / "PqbVectorPins.sol"
        reference.write_bytes(reference.read_bytes() + b"\n")
    with pytest.raises(ValueError, match=re.escape(f"regenerated bytes differ: {reference}")):
        g.main([*args, "--check"])


@pytest.mark.parametrize("defect", ["extra", "missing", "changed-byte", "wrong-seed", "unsorted", "shard-seed"])
def test_verify_cli_reports_mismatch(sample: Path, tmp_path: Path, defect: str) -> None:
    """Exercise the consumer command, including diagnostics and a failing process status."""
    out = shutil.copytree(sample, tmp_path / "vectors")
    manifest = tmp_path / "manifest.json"
    shutil.copyfile(sample.parent / "PQB-MANIFEST.json", manifest)
    doc = json.loads(manifest.read_bytes())
    row = doc["files"][0]
    vector = out / row["path"]
    seed = "7"
    if defect == "extra":
        (out / ".extra").touch()
        message = "extra=['.extra']"
    elif defect == "missing":
        vector.unlink()
        message = f"missing=['{vector.name}']"
    elif defect == "changed-byte":
        data = bytearray(vector.read_bytes())
        data[-1] ^= 1
        vector.write_bytes(data)
        message = f"{vector.name}: sha256 mismatch"
    elif defect == "wrong-seed":
        seed = "8"
        message = "manifest seed mismatch: expected '8', got '7'"
    elif defect == "unsorted":
        first, second = doc["files"][:2]
        doc["files"][:2] = [second, first]
        manifest.write_bytes(g._json(doc))
        message = f"manifest paths out of order: {second['path']} before {first['path']}"
    else:
        row = next(r for r in doc["files"] if r["family"] == "VS-10")
        vector = out / row["path"]
        shard = json.loads(vector.read_bytes())
        shard["seed"] = "8"
        vector.write_bytes(g._json(shard))
        row["sha256"] = hashlib.sha256(vector.read_bytes()).hexdigest()
        manifest.write_bytes(g._json(doc))
        message = f"{vector.name}: vector seed mismatch"
    result = subprocess.run(
        [sys.executable, "-B", g.__file__, "--verify", str(out), "--manifest", str(manifest), "--seed", seed],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert message in result.stderr


def test_pair_order_is_authentication_in_every_context(bank: g.Signer) -> None:
    """Changing only whole-leg order or equality preserves grammar, fails auth and rolls back."""
    h = g.History(bank, "det", 4, bank.ids(10))
    pairs = (1, 3)
    seen = 0
    for _, base, packet, offsets in g._contexts(h, pairs):
        control = base.fork()
        control.step(packet)
        before = base.steps[-1]["expected"]["slots"]
        for offset in offsets:
            original, end = encoding.parse_pq_pair(packet.data, offset)
            for form, indices in (("reverse", (3, 1)), ("repeat-a", (1, 1)), ("repeat-b", (3, 3))):
                bad = packet.swap(offset, form)
                parsed, after = encoding.parse_pq_pair(bad.data, offset)
                assert (parsed.a.index, parsed.b.index) == indices
                assert (parsed.b if form == "reverse" else parsed.a) in (original.a, original.b)
                assert (
                    end == after and bad.data[:offset] == packet.data[:offset] and bad.data[end:] == packet.data[end:]
                )
                branch = base.fork()
                expected = branch.step(bad, "BadAuth")["expected"]
                assert expected["slots"] == before and expected["events"] == []
                assert raw(expected["returndata"]) == g.w.error("BadAuth")
            seen += 1
    assert seen == 37


def test_alternate_domains_have_one_bad_leg_and_a_control(bank: g.Signer) -> None:
    """Every negative has a valid twin and exactly one altered leg or proof."""
    seen = set()
    for doc in g.domain_vectors(bank, "det"):
        g.validate(doc)
        bad, good = doc["steps"][-2:]
        assert bad["expected"]["outcome"] == "BadAuth" and good["expected"]["outcome"] == "success"
        if bad["kind"] == "curve":
            a, b = [[raw(q) for q in s["curve"]["reserveProofs"]] for s in (bad, good)]
            assert sum(x != y for x, y in zip(a, b, strict=True)) == 1
            assert {k: v for k, v in bad["curve"].items() if k != "reserveProofs"} == {
                k: v for k, v in good["curve"].items() if k != "reserveProofs"
            }
        else:
            a, b = raw(bad["calldata"]), raw(good["calldata"])
            assert len(a) == len(b)
            changes = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            assert changes and max(changes) - min(changes) < g.LEG
        _, _, family, defect, _ = doc["id"].split("-")
        seen.add((family, defect))
    assert seen == {(f.lower(), d) for f in g.FAMILIES for d in ("context", "prehash", "digest", "pk", "sig")}


def test_s25_branches_preserve_nonce_and_rollback(bank: g.Signer) -> None:
    """The old opening fails configuration; rebuilding it leaves a signature mismatch."""
    seen = set()
    for doc in g.spending_vectors(bank, "det"):
        g.validate(doc)
        seen.add(doc["chainId"])
        if "-retain-" in doc["id"] or "-reinsert-" in doc["id"]:
            old, rebuilt, fresh = doc["steps"][-3:]
            assert [s["expected"]["outcome"] for s in (old, rebuilt, fresh)] == ["BadConfig", "BadAuth", "success"]
            a, b = raw(old["calldata"]), raw(rebuilt["calldata"])
            assert a[:9] == b[:9] and a[141:] == b[141:] and a[9:141] != b[9:141]
            assert old["expected"]["slots"] == rebuilt["expected"]["slots"]
            assert int(fresh["expected"]["slots"]["state"], 16) & ((1 << 40) - 1) == 1
    assert seen == {31337, 31338}


def test_reserve_and_transport_histories(bank: g.Signer) -> None:
    """The two networks reuse the same proofs; stale deliveries preserve all five slots."""
    catchup = []
    for doc in chain(g._transports(bank, "det"), g._recoveries(bank, "det")):
        g.validate(doc)
        prev = doc.get("pre", {}).get("slots")
        event_root = None
        for step in doc["steps"]:
            e = step["expected"]
            if e["outcome"] != "success":
                assert e["slots"] == prev and not e["events"]
            for event in e["events"]:
                topics = list(map(raw, event["topics"]))
                if topics == [consts.TOPIC_CONFIGURED]:
                    _, _, epoch, ids, _ = decode(
                        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"], raw(event["data"])
                    )
                elif topics == [consts.TOPIC_PQ_CHANGED]:
                    epoch, ids = decode(["uint32", "bytes32[4]"], raw(event["data"]))
                else:
                    continue
                event_root = (
                    g.digest.keccak(b"\x12" + epoch.to_bytes(4, "big") + b"".join(ids))
                    if any(k != bytes(32) for k in ids)
                    else bytes(32)
                )
            if event_root is not None:
                assert raw(e["slots"]["pqRoot"]) == event_root
            prev = e["slots"]
            if step["kind"] == "curve":
                assert "calldata" not in step
        if "catch-up" in doc["id"]:
            catchup.append([s for s in doc["steps"] if s["expected"]["outcome"] == "success"])
    assert len(catchup) == 2 and catchup[0] == catchup[1]


def test_every_mask_and_lost_subset(bank: g.Signer) -> None:
    """Set difference, not position difference, determines the new possession list."""
    seen = set()
    for doc in g.certificate_vectors(bank, "det"):
        g.validate(doc)
        name = doc["id"]
        if "-moved-" in name:
            cert = encoding.parse_operation(raw(doc["steps"][-1]["calldata"]), v04=True).certificates[0]
            assert cert.proofs == () and cert.new_key_ids != cert.opening.key_ids
        if "-new-" in name:
            mask = int(name.split("-")[-2], 16)
            cert = encoding.parse_operation(raw(doc["steps"][-1]["calldata"]), v04=True).certificates[0]
            assert [p.index for p in cert.proofs] == [i for i in range(4) if mask >> i & 1]
            seen.add(mask)
        elif "-lost-" in name:
            lost = int(name.split("-")[-3], 16)
            assert doc["steps"][-1]["expected"]["outcome"] == ("success" if lost.bit_count() <= 2 else "BadAuth")
        elif "-reintroduced-" in name:
            assert [s["expected"]["outcome"] for s in doc["steps"][-2:]] == ["BadAuth", "success"]
    assert seen == set(range(1, 16))


def test_shards_match_independent_scalar_and_element_grammar(sample: Path) -> None:
    """Decode bounded offsets independently; do not compare the generator to its own parser."""
    doc = json.loads(sorted(sample.glob("vs-10-*.json"))[0].read_bytes())
    assert {c["parser"] for c in doc["cases"]} == set(g.PARSERS)
    for c in doc["cases"]:
        data = raw(c["input"])[c["offset"] :]
        p, mask = c["parser"], c["mask"]
        counts = {"pqPair": 2, "pqSig": 1, "pqProofList": mask.bit_count()}
        if p in counts:
            size = counts[p] * 7889
            valid = len(data) >= size and all(data[i] <= 3 for i in range(0, size, 7889))
            if valid and p == "pqProofList":
                valid = list(data[:size:7889]) == [i for i in range(4) if mask >> i & 1]
        elif p == "pqOpening":
            size = 132
            valid = len(data) >= size and (not any(data[:4])) == (not any(data[4:size]))
        else:
            size, valid = 1, bool(data) and int(p == "kPqCert") <= data[0] <= 4
        assert c["expected"]["outcome"] == ("success" if valid else "BadEncoding")
        if valid:
            assert c["expected"]["end"] == c["offset"] + size
            end = c["offset"] + size
            sig_type = "(uint8,bytes32,bytes,uint256)"
            if p in counts:
                legs = [
                    (data[i], data[i + 1 : i + 33], data[i + 33 : i + 7889], c["offset"] + i + 7889)
                    for i in range(0, size, 7889)
                ]
                if p == "pqPair":
                    typ, value = f"({sig_type},{sig_type},uint256)", (*legs, end)
                elif p == "pqSig":
                    typ, value = sig_type, legs[0]
                else:
                    typ, value = f"({sig_type}[],uint256)", (legs, end)
            elif p == "pqOpening":
                ids = [data[i : i + 32] for i in range(4, 132, 32)]
                root = g.digest.keccak(b"\x12" + data[:132]) if any(i != bytes(32) for i in ids) else bytes(32)
                typ, value = "(uint32,bytes32[4],bytes32,uint256)", (int.from_bytes(data[:4], "big"), ids, root, end)
            else:
                typ, value = "(uint256,uint256)", (data[0], end)
            assert raw(c["expected"]["hash"]) == g.digest.keccak(encode([typ], [value]))


def test_codec_shards_reach_every_element_rule(bank: g.Signer) -> None:
    """The full codec corpus reaches each validity rule of each element, on the first and on a later leg."""
    seen = set()
    total = 0
    for doc in g.codec_vectors(bank, False):
        g.validate(doc)
        total += len(doc["cases"])
        for c in doc["cases"]:
            data = raw(c["input"])[c["offset"] :]
            p, mask, outcome = c["parser"], c["mask"], c["expected"]["outcome"]
            if p == "pqOpening" and len(data) >= 132:
                epoch, ids = any(data[:4]), sum(any(data[i : i + 32]) for i in range(4, 132, 32))
                # Spec §5.6: the vector is null exactly when the epoch is zero.
                assert outcome == ("success" if epoch == bool(ids) else "BadEncoding")
                seen.add((p, epoch, ids, outcome))
            if p not in ("pqPair", "pqSig", "pqProofList"):
                continue
            want = [i for i in range(4) if mask >> i & 1] if p == "pqProofList" else None
            count = len(want) if want is not None else 1 + (p == "pqPair")
            if len(data) < count * 7889:
                assert outcome == "BadEncoding"
                continue
            got = [data[i * 7889] for i in range(count)]
            wrong = [i for i in range(count) if got[i] > 3 or (want is not None and got[i] != want[i])]
            assert outcome == ("BadEncoding" if wrong else "success")
            if len(wrong) == 1:
                seen.add((p, bool(wrong[0]), "outside" if got[wrong[0]] > 3 else "misplaced", outcome))
            elif not wrong and p == "pqPair":
                seen.add((p, (got[0] > got[1]) - (got[0] < got[1]), "order", outcome))
    assert total >= 10_000
    assert {
        ("pqOpening", epoch, ids, "success" if epoch == bool(ids) else "BadEncoding")
        for epoch in (False, True)
        for ids in (0, 1, 4)
    } <= seen
    assert ("pqSig", False, "outside", "BadEncoding") in seen
    assert {("pqPair", later, "outside", "BadEncoding") for later in (False, True)} <= seen
    assert {("pqPair", sign, "order", "success") for sign in (-1, 0, 1)} <= seen
    assert {
        ("pqProofList", later, kind, "BadEncoding") for later in (False, True) for kind in ("outside", "misplaced")
    } <= seen


SHARD_DEFECTS = {
    "VS-9": (
        "control-ends-with-curve",
        "control-id",
        "extra-row-field",
        "missing-row-field",
        "two-bit-mutation",
        "base-out-of-range",
        "offset-out-of-range",
        "boolean-offset",
        "wrong-signature-count",
        "wrong-shard-budget",
        "row-over-budget",
        "no-controls",
    ),
    "VS-10": (
        "unknown-parser",
        "mask-out-of-range",
        "offset-past-input",
        "end-past-input",
        "unknown-outcome",
        "short-hash",
        "nonzero-budget",
        "extra-row-field",
        "missing-row-field",
        "no-rows",
        "too-many-rows",
        "extra-shard-field",
        "seed-not-text",
    ),
}


@pytest.mark.parametrize("family,defect", [(f, d) for f, defects in SHARD_DEFECTS.items() for d in defects])
def test_reader_rejects_malformed_shards(sample: Path, tmp_path: Path, family: str, defect: str) -> None:
    """Aggregated shards are closed documents too; each rehashed defect is refused by the reader."""
    v = json.loads(sorted(sample.glob(family.lower() + "-*.json"))[0].read_bytes())
    # The intact shard passes through the same rehashed route.
    _, intact, _ = _write_fixture(tmp_path / "intact", v)
    assert [d["id"] for d in g.read_vectors(tmp_path / "intact", intact, "7")] == [v["id"]]
    row = v["cases"][0]
    if defect == "control-ends-with-curve":
        history = json.loads(sorted(sample.glob("vs-8-*-det.json"))[0].read_bytes())
        v["bases"][0]["steps"].append(next(s for s in history["steps"] if s["kind"] == "curve"))
    elif defect == "control-id":
        v["bases"][0]["id"] = "vs-9-control-other-det"
    elif defect == "extra-row-field":
        row["comment"] = "unexpected"
    elif defect == "missing-row-field":
        del row["offset"]
    elif defect == "two-bit-mutation":
        row["xor"] = 3
    elif defect == "base-out-of-range":
        row["base"] = len(v["bases"])
    elif defect == "offset-out-of-range":
        row["offset"] = len(raw(v["bases"][row["base"]]["steps"][-1]["calldata"]))
    elif defect == "boolean-offset":
        row["offset"] = True
    elif defect == "wrong-signature-count":
        v["slhCases"] += 1
    elif defect == "wrong-shard-budget":
        v["slhVerifications"] -= 1
    elif defect == "row-over-budget":
        row["slhVerifications"] = 65
    elif defect == "no-controls":
        v["bases"] = []
    elif defect == "unknown-parser":
        row["parser"] = "pqOther"
    elif defect == "mask-out-of-range":
        row["mask"] = 16
    elif defect == "offset-past-input":
        row["offset"] = len(raw(row["input"])) + 1
    elif defect == "end-past-input":
        row["expected"]["end"] = len(raw(row["input"])) + 1
    elif defect == "unknown-outcome":
        row["expected"]["outcome"] = "BadAuth"
    elif defect == "short-hash":
        row["expected"]["hash"] = "0x00"
    elif defect == "nonzero-budget":
        v["slhVerifications"] = 1
    elif defect == "no-rows":
        v["cases"] = []
    elif defect == "too-many-rows":
        v["cases"] = [min(v["cases"], key=lambda c: len(c["input"]))] * 1001
    elif defect == "extra-shard-field":
        v["comment"] = "unexpected"
    elif defect == "seed-not-text":
        v["seed"] = 7
    else:
        raise ValueError(defect)
    directory = tmp_path / "vectors"
    _, manifest, _ = _write_fixture(directory, v)
    with pytest.raises(ValueError):
        list(g.read_vectors(directory, manifest, "7"))


def test_shard_mutations_change_one_bit_with_a_bounded_replay(sample: Path) -> None:
    """Each row names an actual field in its successful control and has an explicit budget."""
    doc = json.loads(sorted(sample.glob("vs-9-*.json"))[0].read_bytes())
    seen = set()
    for c in doc["cases"]:
        base = doc["bases"][c["base"]]
        wire = bytearray(raw(base["steps"][-1]["calldata"]))
        assert base["steps"][-1]["expected"]["outcome"] == "success"
        wire[c["offset"]] ^= c["xor"]
        assert c["xor"].bit_count() == 1 and c["slhVerifications"] <= 64
        if c["expected"]["outcome"] != "success":
            assert not c["expected"]["events"]
            assert base["steps"][-2]["expected"]["slots"] == c["expected"]["slots"]
        seen.add((c["base"], c["field"]))
    assert len(seen) == len(doc["cases"])
    assert any("opening/key_id" in field for _, field in seen)


def test_unmodelled_and_deferred_classes_fail_closed(bank: g.Signer) -> None:
    """Out-of-domain results, unsupported classes and verification failures stop generation."""
    for family in ("VS-11", "G3", "lock-return", "state-return"):
        with pytest.raises(ValueError):
            next(g.documents(bank, [family], False))
    h = g.History(bank, "det", 3, bank.ids(3))
    h.migrate()
    with pytest.raises(OracleModelError):
        h.step(h.tail("spend", h.cfg, calls=((bytes.fromhex("ab" * 20), 0, b""),)))
    slot = h.state.accounts[h.account].storage
    slot[consts.STATE_SLOT] |= consts.LOCK
    with pytest.raises(ValueError, match="dispatch state"):
        h.step(g.Packet(b"\xde\xad"))
    slot[consts.STATE_SLOT] ^= consts.LOCK
    mod = h.state.accounts[g.MODULE]
    h.state.accounts[g.MODULE] = replace(mod, fixture={"behavior": "write"})
    with pytest.raises(ValueError, match="module return"):
        h.step(g.Packet(b"\xde\xad"))


@pytest.mark.parametrize("backend", ["python", "openssl"])
def test_refuses_unverified_proof(bank: g.Signer, monkeypatch: pytest.MonkeyPatch, backend: str) -> None:
    """A failed independent check must never create a cached success or vector."""
    target, attr = (bank, "verify") if backend == "python" else (bank.backend, "verify")
    monkeypatch.setattr(target, attr, lambda *args: False)
    size = len(bank.cache)
    with pytest.raises(ValueError, match="verification failed"):
        bank.proof("MIGRA", 0, bank.key(0), g.digest.keccak(backend.encode()), "det")
    assert len(bank.cache) == size


def test_full_mutation_shards_cover_every_opening_byte(bank: g.Signer) -> None:
    """Every opening byte of each control is represented once across shard boundaries."""
    offsets: dict[tuple[str, str], set[int]] = {}
    required: dict[tuple[str, str], set[int]] = {}
    counts = []
    for doc in g.mutation_vectors(bank, "det"):
        g.validate(doc)
        counts.append(len(doc["cases"]))
        for base in doc["bases"]:
            name = base["id"]
            wire = raw(base["steps"][-1]["calldata"])
            op = encoding.parse_operation(wire, mode_pq=name == "vs-9-control-pq-det", v04=True)
            pos = 0
            for field, data in encoding.layout(op):
                if "opening/" in field:
                    required[(name, field)] = set(range(pos, pos + len(data)))
                pos += len(data)
        for c in doc["cases"]:
            if "opening/" in c["field"]:
                key = (doc["bases"][c["base"]]["id"], c["field"])
                offsets.setdefault(key, set()).add(c["offset"])
    assert offsets == required
    assert counts[:-1] == [1000] * (len(counts) - 1)
    assert len(counts) >= 2 and 0 < counts[-1] <= 1000


def test_rejects_missing_evidence_and_over_budget(bank: g.Signer) -> None:
    """Successful oracle authentication requires registered dual verification and a bounded history."""
    h = g.History(bank, "det", 3, bank.ids(3))
    packet = g._batch([], h.tail("migra", h.cfg))
    with pytest.raises(ValueError, match="independent signature evidence"):
        h.step(g.Packet(packet.data))
    h.count = 64
    with pytest.raises(ValueError, match="budget"):
        h.step(packet)


def test_functional_migration_shapes_and_no_curve_votes(bank: g.Signer, monkeypatch: pytest.MonkeyPatch) -> None:
    """Migration consumes only PQ proofs and exercises both a null and an unpublished module."""

    def forbid(*args: object) -> bool:
        pytest.fail("curve vote verified during migration")

    monkeypatch.setattr(g.machine, "_curve_pair", forbid)
    cells = set()
    for doc in g.migration_vectors(bank, "det"):
        g.validate(doc)
        op = encoding.parse_operation(raw(doc["steps"][-1]["calldata"]), v04=True)
        k, q = len(op.certificates), sum(len(c.proofs) for c in op.certificates)
        assert doc["slhVerifications"] == 4 + 2 * k + q + 2
        assert doc["steps"][-1]["expected"]["outcome"] == "success"
        counts = [len(c.proofs) for c in op.certificates]
        assert counts == sorted(counts, reverse=True) and (not counts or counts[0] - counts[-1] <= 1)
        cells.add((k, q, op.module != bytes(20)))
    # Every proof count from none to four per certificate, for every batch size (spec §5.6).
    assert cells == {(k, q, installed) for k in range(5) for q in range(4 * k + 1) for installed in (False, True)}


# Declared world and curve recipes (spec §6.3), restated independently of the reader.
WORLD = frozenset("account balance timestamp sender echoModule echoRuntime".split())
CURVE_COMMON = frozenset("action opening transport voters voterScalars nonce".split())
CURVE_SHAPES: dict[str | int, frozenset[str]] = {
    "spend": frozenset(("validUntil", "calls")),
    1: frozenset(("op", "index", "newSalt", "newKind", "newKey", "newKeyScalar")),
    2: frozenset(("op", "index", "newSalt", "newKind", "newKey", "newKeyScalar")),
    3: frozenset(("op", "index", "newSalt")),
    4: frozenset(("op", "index", "newSalt", "newKeyIds", "reserveProofs")),
}
SLOT_NAMES = dict(
    state=w.STATE_SLOT,
    pqRoot=w.ROOT_SLOT,
    module=w.MODULE_SLOT,
    moduleHash=w.MODULE_HASH_SLOT,
    published=w.PUBLISHED_SLOT,
)
Change = Callable[[g.Doc, int], None]


@pytest.fixture(scope="module")
def transported(bank: g.Signer) -> list[g.Doc]:
    """Deterministic transport and recovery histories as written: every recipe shape, stale and synthetic starts."""
    return [json.loads(g._json(d)) for d in chain(g._transports(bank, "det"), g._recoveries(bank, "det"))]


@pytest.fixture(scope="module")
def curve_histories(bank: g.Signer, transported: list[g.Doc]) -> list[g.Doc]:
    """Every deterministic history with a curve step that the generator emits for the test seed."""
    reserve = (d for d in g.domain_vectors(bank, "det") if "-pqreservekey-" in d["id"])
    docs = transported + [json.loads(g._json(d)) for d in chain(reserve, g._adoptions(bank, "det"))]
    return [d for d in docs if any(s["kind"] == "curve" for s in d["steps"])]


def _corpus_histories() -> Iterator[g.Doc]:
    """With GLAUX_PQ_CORPUS set, yield every history of that directory in the order of the committed manifest."""
    directory = os.environ.get("GLAUX_PQ_CORPUS")
    if directory is None:
        return
    manifest = json.loads(g.DEFAULT_MANIFEST.read_bytes(), object_pairs_hook=unique_object)
    for row in manifest["files"]:
        data = (Path(directory) / row["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"], row["path"]
        doc = json.loads(data, object_pairs_hook=unique_object)
        yield from [doc] if "steps" in doc else doc.get("bases", [])


def _shape(c: g.Doc) -> str | int:
    """The closed shape of a recipe: the spend, or the config operation."""
    assert c.get("action") in ("config", "spend"), f"recipe without a declared action: {sorted(c)}"
    return "spend" if c["action"] == "spend" else c["op"]


def _curve_steps(docs: Iterable[g.Doc]) -> Iterator[tuple[g.Doc, int, g.Doc]]:
    for doc in docs:
        for i, step in enumerate(doc["steps"]):
            if step["kind"] == "curve":
                yield doc, i, step["curve"]


def _sample(
    docs: list[g.Doc], shape: str | int, transport: str = "current", outcome: str = "success"
) -> tuple[g.Doc, int]:
    """The first history born in the vector whose step has the wanted shape, transport and outcome."""
    for doc, i, c in _curve_steps(docs):
        if "pre" not in doc and (_shape(c), c["transport"], doc["steps"][i]["expected"]["outcome"]) == (
            shape,
            transport,
            outcome,
        ):
            return doc, i
    raise AssertionError(f"no curve step of shape {shape!r}, {transport}, {outcome}")


@lru_cache(maxsize=16)
def _checked_control(serialized: str) -> None:
    g.validate(json.loads(serialized))


def _refusal(doc: g.Doc, index: int, change: Change) -> str:
    """Validate the intact history, apply one change to a copy and return the exact cause of its refusal."""
    original = json.dumps(doc)
    _checked_control(original)
    v = json.loads(original)
    change(v, index)
    try:
        g.validate(v)
    except ValueError as exc:
        return str(exc)
    return "accepted"


def _put(field: str, value: object) -> Change:
    def change(v: g.Doc, index: int) -> None:
        v["steps"][index]["curve"][field] = value

    return change


def _drop(field: str) -> Change:
    def change(v: g.Doc, index: int) -> None:
        del v["steps"][index]["curve"][field]

    return change


def _check(cases: list[tuple[str, str, str]]) -> None:
    """Each case is (label, cause, expected cause): report every mismatch together, by exact equality."""
    assert cases
    wrong = [case for case in cases if case[1] != case[2]]
    assert not wrong, wrong


def test_curve_recipes_cover_every_shape_and_transport(curve_histories: list[g.Doc]) -> None:
    """Each step carries exactly the fields of its shape, no calldata, and the inventory holds every class."""
    seen = set()
    for doc, i, c in _curve_steps(curve_histories):
        shape = _shape(c)
        assert set(c) == CURVE_COMMON | CURVE_SHAPES[shape], doc["id"]
        assert set(doc["steps"][i]) == {"kind", "curve", "value", "expected"}
        assert type(c.get("op", 0)) is int
        seen.add((shape, c["transport"], doc["steps"][i]["expected"]["outcome"], "pre" in doc))
    assert seen == {
        ("spend", "current", "success", False),
        (1, "current", "success", False),
        (1, "stale", "BadConfig", False),
        (1, "current", "Overflow", True),
        (2, "current", "success", False),
        (2, "stale", "BadConfig", False),
        (3, "current", "success", False),
        (3, "stale", "BadConfig", False),
        (3, "current", "Overflow", True),
        (4, "current", "success", False),
        (4, "current", "BadAuth", False),
        (4, "current", "BadConfig", False),
    }


def test_equal_curve_recipes_never_differ_in_outcome(curve_histories: list[g.Doc]) -> None:
    """Across the inventory, and across GLAUX_PQ_CORPUS when given, a recipe determines its outcome."""
    seen: dict[str, tuple[str, str]] = {}
    clashes = []
    count = 0
    for doc, i, c in _curve_steps(chain(curve_histories, _corpus_histories())):
        count += 1
        outcome, here = doc["steps"][i]["expected"]["outcome"], f"{doc['id']}#{i}"
        first, where = seen.setdefault(json.dumps([c, doc["world"]], sort_keys=True), (outcome, here))
        if first != outcome:
            clashes.append((where, first, here, outcome))
    assert not clashes, clashes
    assert count >= 151 and len(seen) < count


def test_rebuilt_transport_keeps_the_authorization(transported: list[g.Doc]) -> None:
    """A stale delivery and its rebuilt twin differ only in the transported opening (spec §6.3, S-19)."""
    seen = set()
    for doc in transported:
        if "-curve-after-cert-" not in doc["id"]:
            continue
        assert [s["kind"] for s in doc["steps"]] == ["birth", "pq", "curve", "curve"]
        birth, cert, stale, rebuilt = doc["steps"]
        a, b = stale["curve"], rebuilt["curve"]
        assert (stale["expected"]["outcome"], rebuilt["expected"]["outcome"]) == ("BadConfig", "success")
        assert set(a) == set(b) and {k for k in a if a[k] != b[k]} == {"opening", "transport"}
        assert (a["transport"], b["transport"]) == ("stale", "current")
        # The saved opening is the one of the birth. The rebuilt one replaces only the reserve epoch and vector.
        old, new = raw(a["opening"]), raw(b["opening"])
        reserve = slice(1 + 32 * old[0], 133 + 32 * old[0])
        assert raw(birth["calldata"])[4 : 4 + len(old)] == old and len(old) == len(new)
        assert old[: reserve.start] == new[: reserve.start] and old[reserve.stop :] == new[reserve.stop :]
        assert old[reserve] != new[reserve]
        assert stale["expected"]["slots"] == cert["expected"]["slots"] and not stale["expected"]["events"]
        seen.add((_shape(a), doc["chainId"]))
    assert seen == {(op, network) for op in (1, 2, 3) for network in (31337, 31338)}


def _rebuild(c: g.Doc, account: bytes, chain_id: int) -> bytes:
    """Rebuild a curve transaction from the recipe, the wire grammar and the digests, without the generator."""
    data = raw(c["opening"])
    n = data[0]
    hashes = [data[1 + 32 * i : 33 + 32 * i] for i in range(n)]
    reserve, salt = data[1 + 32 * n : 133 + 32 * n], data[133 + 32 * n :]
    assert n in (3, 4) and len(salt) == 32
    root = g.digest.keccak(b"\x12" + reserve) if any(reserve[4:]) else bytes(32)
    keys = dict(zip(c["voters"], (w.Key(3, s) for s in c["voterScalars"]), strict=True))
    a, b = c["voters"]
    seats = b"".join(b"\x03" + keys[i].key if i in keys else h for i, h in enumerate(hashes))
    revealed = bytes([a | b << 2 | (n == 4) << 4]) + seats + g.digest.keccak(b"\x11" + root + salt)
    if c["action"] == "spend":
        wire = raw(c["calls"])
        calls, end = encoding.parse_calls(wire, 0)
        assert end == len(wire)
        call_type = g.digest.keccak(w.CALL_TYPE.encode())
        call_hashes = [
            g.digest.keccak(
                encode(
                    ["bytes32", "address", "uint256", "uint32", "bytes32"],
                    [call_type, call.to, call.value, call.min_call_gas, g.digest.keccak(call.data)],
                )
            )
            for call in calls.calls
        ]
        d = w.digest(
            w.SPEND_TYPE,
            account,
            ["uint256", "uint64", "uint40", "bytes32"],
            [chain_id, c["nonce"], c["validUntil"], g.digest.keccak(b"".join(call_hashes))],
        )
        votes = b"".join(k.sign(w.vote_digest(account, d, i, k.slot_hash), account) for i, k in keys.items())
        return w.sel("spend") + c["validUntil"].to_bytes(5, "big") + revealed + votes + raw(c["calls"])
    op, new_salt = c["op"], raw(c["newSalt"])
    subject, material = bytes(32), b""
    if op == 4:
        ids = b"".join(map(raw, c["newKeyIds"]))
        epoch = int.from_bytes(reserve[:4], "big") + 1
        subject = g.digest.keccak(b"\x12" + epoch.to_bytes(4, "big") + ids)
        material = reserve + ids + b"".join(map(raw, c["reserveProofs"]))
    elif op in (1, 2):
        material = bytes([c["newKind"]]) + raw(c["newKey"])
        subject = g.digest.keccak(material)
    types = ["uint16", "uint8", "uint8", "bytes32", "bytes32"]
    d = w.digest(w.CONFIG_TYPE, account, types, [c["nonce"], op, c["index"], subject, new_salt])
    if op in (1, 2):
        material += w.Key(3, c["newKeyScalar"]).sign(d, account)
    votes = b"".join(k.sign(w.vote_digest(account, d, i, k.slot_hash), account) for i, k in keys.items())
    return w.sel("config") + revealed + votes + bytes([op, c["index"]]) + root + salt + new_salt + material


def _hex(data: bytes) -> str:
    return "0x" + data.hex()


def _histories(docs: Iterable[g.Doc]) -> Iterator[g.Doc]:
    for doc in docs:
        yield from [doc] if "steps" in doc else doc.get("bases", [])


def _mutated(shard: g.Doc, case: g.Doc) -> bytes:
    wire = bytearray(raw(shard["bases"][case["base"]]["steps"][-1]["calldata"]))
    wire[case["offset"]] ^= case["xor"]
    return bytes(wire)


def _named_addresses(doc: g.Doc, wires: Iterable[bytes], snapshots: Iterable[g.Doc]) -> set[bytes]:
    """Collect module slots, requested modules and call targets, also on mutated wires."""
    named = {raw(slots["module"])[-20:] for slots in snapshots}
    for step in doc["steps"]:
        if step["kind"] == "curve" and step["curve"]["action"] == "spend":
            calls, _ = encoding.parse_calls(raw(step["curve"]["calls"]), 0)
            named.update(c.to for c in calls.calls)
    compact = (raw(step["calldata"]) for step in doc["steps"] if "calldata" in step)
    spends = (consts.SEL_PQ_SPEND, consts.SEL_SPEND, consts.SEL_UPDATE_SPEND)
    for wire in chain(compact, wires):
        if wire[:4] not in (*spends, consts.SEL_PQ_MODULE, consts.SEL_MIGRA):
            continue
        try:
            op = encoding.parse_operation(wire, v04=True)
        except (GlauxError, ValueError):
            continue
        if isinstance(op, (encoding.PqSetModule, encoding.Migra)):
            named.add(op.module)
        else:
            calls = op.spend.calls if isinstance(op, encoding.UpdateAndSpend) else op.calls
            named.update(c.to for c in calls.calls)
    return named


def _world_state(
    doc: g.Doc, wires: Iterable[bytes], case_slots: Iterable[g.Doc] = ()
) -> tuple[world.WorldState, bytes]:
    """Check the module domain before constructing the declared oracle world."""
    wd = doc["world"]
    snapshots = [s["expected"]["slots"] for s in doc["steps"]]
    if "pre" in doc:
        snapshots.append(doc["pre"]["slots"])
    snapshots.extend(case_slots)
    for slots in snapshots:
        g._module_domain(slots, wd)
    names = dict(impl="impl", entry="entry", p256_soft="p256Soft", slh_verifier="slhVerifier")
    components = {name: raw(doc["components"][key]) for name, key in names.items()}
    impl, account = components["impl"], raw(wd["account"])
    storage = {slot: int(doc["pre"]["slots"][name], 16) if "pre" in doc else 0 for name, slot in SLOT_NAMES.items()}
    kinds = {components[name]: kind for name, kind in world.COMPONENT_KINDS.items()} | world.FIXED_KINDS
    entries = {
        a: world.AccountEntry(kind, 0, 1, 1, g.digest.keccak(kind.encode()), {}, {}) for a, kind in kinds.items()
    }
    for address in sorted(_named_addresses(doc, wires, snapshots) | {raw(wd["sender"])}):
        entries.setdefault(address, world.AccountEntry("eoa", 0, 0, 0, g.digest.keccak(b""), {}, {}))
    echo = raw(wd["echoModule"])
    if any(echo):
        runtime = raw(wd["echoRuntime"])
        entries[echo] = world.AccountEntry(
            "module",
            0,
            1,
            len(runtime),
            g.digest.keccak(runtime),
            {},
            {"behavior": "echo"},
            runtime_code=runtime,
        )
    entries[account] = world.AccountEntry(
        "glaux_account", wd["balance"], 1, 52, machine.clone_code_hash(impl), storage, {"impl": impl}
    )
    return world.WorldState(components, entries), account


def _apply(state: world.WorldState, doc: g.Doc, account: bytes, value: int, data: bytes) -> tuple[Any, g.Doc]:
    wd = doc["world"]
    sender = raw(wd["sender"])
    origin = state.accounts[sender]
    if origin.balance < value:
        # The external sender supplies the declared value for each independent submission.
        state = replace(state, accounts=state.accounts | {sender: replace(origin, balance=value)})
    action = world.Action(sender, account, value, data, 100_000_000)
    result = world.apply_action(state, w.context(doc["chainId"], wd["timestamp"]), action, profile=g.CORPUS_PROFILE)
    error = error_from_returndata(result.returndata) if result.status == "revert" else None
    slots = result.world.accounts[account].storage
    got = dict(
        outcome=error.value if error else result.status,
        slots={name: _hex(slots[slot].to_bytes(32, "big")) for name, slot in SLOT_NAMES.items()},
        events=[
            dict(address=_hex(e.address), topics=list(map(_hex, e.topics)), data=_hex(e.data)) for e in result.events
        ],
        returndata=_hex(result.returndata),
    )
    return result.world, got


def _replay(doc: g.Doc, cases: Iterable[tuple[str, bytes, g.Doc]] = ()) -> Iterator[tuple[str, g.Doc, str]]:
    """Run a history, then each mutated final transaction, in the world the vector declares.

    Yield every step as the digest of its declared inputs (transaction, world, chain, slots and funds before
    it), its result and a label. Curve transactions come from the independent builder and equal the bytes of
    the generator.
    """
    cases = list(cases)
    state, account = _world_state(
        doc,
        [wire for _, wire, _ in cases],
        [e["slots"] for _, _, e in cases],
    )
    before = doc["pre"]["slots"] if "pre" in doc else dict.fromkeys(SLOT_NAMES, _hex(bytes(32)))

    def declared(wire: bytes, value: int) -> str:
        funds = state.accounts[account].balance
        data = json.dumps(
            [_hex(wire), value, doc["world"], doc["chainId"], doc["components"], before, funds], sort_keys=True
        )
        return hashlib.sha256(data.encode()).hexdigest()

    for i, step in enumerate(doc["steps"]):
        if step["kind"] == "curve":
            data = _rebuild(step["curve"], account, doc["chainId"])
            assert data == g.curve_data(step["curve"], account, doc["chainId"]), doc["id"]
        else:
            data = raw(step["calldata"])
        key = declared(data, step["value"])
        if i == len(doc["steps"]) - 1:
            for label, wire, expected in cases:
                _, got = _apply(state, doc, account, step["value"], wire)
                assert got == expected, (label, got["outcome"], expected["outcome"])
                yield declared(wire, step["value"]), expected, label
        state, got = _apply(state, doc, account, step["value"], data)
        assert got == step["expected"], (doc["id"], i, step["kind"], got["outcome"], step["expected"]["outcome"])
        yield key, step["expected"], f"{doc['id']}#{i}"
        before = step["expected"]["slots"]


def _replay_all(docs: Iterable[g.Doc]) -> Iterator[tuple[str, g.Doc, str]]:
    """Replay every history of the documents; a mutation shard replays each case after the prefix of its control."""
    for doc in docs:
        if "steps" in doc:
            yield from _replay(doc)
        for n, base in enumerate(doc.get("bases", [])):
            rows = [(i, c) for i, c in enumerate(doc["cases"]) if c["base"] == n]
            yield from _replay(base, [(f"{doc['id']}/{i}", _mutated(doc, c), c["expected"]) for i, c in rows])


def test_curve_steps_replay_from_the_vector_alone(curve_histories: list[g.Doc]) -> None:
    """An independent builder rebuilds each curve transaction from its recipe and reproduces every expected result."""
    steps = [label for _, _, label in _replay_all(curve_histories)]
    assert len(steps) >= 151


@pytest.fixture(scope="module")
def histories(bank: g.Signer, curve_histories: list[g.Doc]) -> list[g.Doc]:
    """Every deterministic document of the test seed but the pair grid and the codec shards, as written."""
    families = (
        lambda b, m: g.pair_vectors(b, m, False),
        g.certificate_vectors,
        g.migration_vectors,
        g.spending_vectors,
        g.module_vectors,
        g.domain_vectors,
        g.sequence_vectors,
        g.mutation_vectors,
    )
    return [json.loads(g._json(d)) for family in families for d in family(bank, "det")]


def _corpus_documents() -> Iterator[g.Doc]:
    """With GLAUX_PQ_CORPUS set, yield every document of that directory in the order of the committed manifest."""
    directory = os.environ.get("GLAUX_PQ_CORPUS")
    if directory is None:
        return
    manifest = json.loads(g.DEFAULT_MANIFEST.read_bytes(), object_pairs_hook=unique_object)
    for row in manifest["files"]:
        data = (Path(directory) / row["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"], row["path"]
        yield json.loads(data, object_pairs_hook=unique_object)


def test_every_history_declares_its_world_once(histories: list[g.Doc]) -> None:
    """Each history carries the closed world; no step, recipe or synthetic state repeats one of its data."""
    count = 0
    for doc in _histories(chain(histories, _corpus_documents())):
        count += 1
        assert set(doc.get("world", ())) == WORLD, doc["id"]
        wd = doc["world"]
        assert set(doc.get("pre", {"slots": 0, "opening": 0, "curveKeys": 0})) == {"slots", "opening", "curveKeys"}
        for step in doc["steps"]:
            assert set(step) == {"kind", "value", "expected", "curve" if step["kind"] == "curve" else "calldata"}
            assert not WORLD & set(step.get("curve", ())), doc["id"]
        if "pre" not in doc:
            opening, _ = encoding.parse_hash_opening(raw(doc["steps"][0]["calldata"]), 4)
            impl = raw(doc["components"]["impl"])
            assert raw(wd["account"]) == commitment.create2_address(opening.c, consts.init_hash(impl))
        emitters = {e["address"] for s in doc["steps"] for e in s["expected"]["events"]}
        assert emitters <= {wd["account"]}
    assert count >= 300


def test_every_step_replays_from_the_vector_alone(histories: list[g.Doc]) -> None:
    """Birth, compact, curve and mutated transactions give their expected results in the declared world alone."""
    counts = {"#": 0, "/": 0}
    for _, _, label in _replay_all(chain(histories, _corpus_documents())):
        counts["/" if "/" in label else "#"] += 1
    assert counts["#"] >= 1000 and counts["/"] >= 1000


def test_equal_steps_in_equal_declared_states_have_equal_results(histories: list[g.Doc]) -> None:
    """Whatever its kind, a step is determined by its declared data: transaction, world, chain, slots and funds."""
    seen: dict[str, tuple[g.Doc, str]] = {}
    clashes = []
    count = 0
    for key, expected, here in _replay_all(chain(histories, _corpus_documents())):
        count += 1
        first, where = seen.setdefault(key, (expected, here))
        if first != expected:
            clashes.append((where, first["outcome"], here, expected["outcome"]))
    assert not clashes, clashes
    assert count >= 2000 and len(seen) < count


def test_curve_recipe_is_closed_per_action_and_operation(transported: list[g.Doc]) -> None:
    """Each shape refuses every missing field and every field of another shape; key order is free."""
    donors: dict[str, object] = {"comment": "unexpected", "calldata": "0x"}
    samples = {shape: _sample(transported, shape) for shape in CURVE_SHAPES}
    for doc, i in samples.values():
        donors.update(doc["steps"][i]["curve"])
        # The world has one source: none of its data may reappear in a recipe.
        donors.update(doc["world"])
    cases = []
    for shape, (doc, i) in samples.items():
        fields = CURVE_COMMON | CURVE_SHAPES[shape]

        def reorder(v: g.Doc, index: int) -> None:
            c = v["steps"][index]["curve"]
            v["steps"][index]["curve"] = {k: c[k] for k in sorted(c, reverse=True)}

        cases.append((f"{shape} reordered", _refusal(doc, i, reorder), "accepted"))
        for field in sorted(fields):
            cause = f"curve: missing fields ['{field}'], unexpected fields []"
            if field == "action":
                cause = "curve.action: unknown action"
            elif field == "op":
                cause = "curve.op: invalid config operation"
            cases.append((f"{shape} without {field}", _refusal(doc, i, _drop(field)), cause))
        for field in sorted(set(donors) - fields):
            cause = f"curve: missing fields [], unexpected fields ['{field}']"
            cases.append((f"{shape} with {field}", _refusal(doc, i, _put(field, donors[field])), cause))
    # The field set is a function of the shape: relabelling a recipe never yields another valid shape.
    for shape, (doc, i) in samples.items():
        for other in CURVE_SHAPES:
            have, want = CURVE_COMMON | CURVE_SHAPES[shape], CURVE_COMMON | CURVE_SHAPES[other]
            if have == want:
                continue
            if "spend" in (shape, other):
                change = _put("action", "spend" if other == "spend" else "config")
                want = want if other == "spend" else None
            else:
                change = _put("op", other)
            cause = "curve.op: invalid config operation"
            if want is not None:
                cause = f"curve: missing fields {sorted(want - have)}, unexpected fields {sorted(have - want)}"
            cases.append((f"{shape} relabelled {other}", _refusal(doc, i, change), cause))
    for value in (None, True, 7, "curve", [], {}):

        def replace_recipe(v: g.Doc, index: int, value: object = value) -> None:
            v["steps"][index]["curve"] = value

        cause = "curve.action: unknown action" if value == {} else "curve: expected object"
        cases.append((f"recipe {value!r}", _refusal(*samples[1], replace_recipe), cause))
    _check(cases)
    assert len(cases) == 149


TEXT = "expected an even-length 0x byte string"
NUMBER = "invalid unsigned integer"
WRONG_TYPE = {
    "action": ("curve.action: unknown action", (None, True, 7, 1.5, [], {})),
    "op": ("curve.op: invalid config operation", (None, True, 1.0, "1", [], {})),
    "index": (f"curve.index: {NUMBER}", (None, True, 2.0, "2", [], {})),
    "nonce": (f"curve.nonce: {NUMBER}", (None, True, 1.0, "1", [], {})),
    "validUntil": (f"curve.validUntil: {NUMBER}", (None, True, 2000.0, "2000", [], {})),
    "newKeyScalar": (f"curve.newKeyScalar: {NUMBER}", (None, True, 5.0, "5", [], {})),
    "newKind": ("curve.newKind: unsupported key kind", (None, True, 3.0, "3", [], {})),
    "transport": ("curve.transport: unknown transport", (None, True, 7, [], {})),
    "opening": (f"curve.opening: {TEXT}", (None, True, 7, [], {})),
    "calls": (f"curve.calls: {TEXT}", (None, True, 0, [], {})),
    "newSalt": (f"curve.newSalt: {TEXT}", (None, True, 7, [], {})),
    "newKey": (f"curve.newKey: {TEXT}", (None, True, 7, [], {})),
    "voters": ("curve.voters: invalid array", (None, True, 1, "0x0001", {})),
    "voterScalars": ("curve.voterScalars: invalid array", (None, True, 1, "0x0102", {})),
    "newKeyIds": ("curve.newKeyIds: invalid array", (None, True, 1, "0x", {})),
    "reserveProofs": ("curve.reserveProofs: invalid array", (None, True, 1, "0x", {})),
}
WRONG_ELEMENT = {
    "voters": (f"curve.voters: {NUMBER}", (None, True, 1.0, "1", [], {})),
    "voterScalars": (f"curve.voterScalars: {NUMBER}", (None, True, 1.0, "1", [], {})),
    "newKeyIds": (f"curve.newKeyIds: {TEXT}", (None, True, 7, [], {})),
    "reserveProofs": (f"curve.reserveProofs: {TEXT}", (None, True, 7, [], {})),
}


def test_curve_recipe_rejects_wrong_types(transported: list[g.Doc]) -> None:
    """Every field of every shape refuses each JSON type but its own, for the field's own cause."""
    assert set(WRONG_TYPE) == CURVE_COMMON.union(*CURVE_SHAPES.values())
    cases = []
    for shape in CURVE_SHAPES:
        doc, i = _sample(transported, shape)
        for field in sorted(CURVE_COMMON | CURVE_SHAPES[shape]):
            cause, aliens = WRONG_TYPE[field]
            for alien in aliens:
                cases.append((f"{shape} {field}={alien!r}", _refusal(doc, i, _put(field, alien)), cause))
            if field in WRONG_ELEMENT:
                cause, aliens = WRONG_ELEMENT[field]
                for alien in aliens:

                    def change(v: g.Doc, index: int, field: str = field, alien: object = alien) -> None:
                        v["steps"][index]["curve"][field][0] = alien

                    cases.append((f"{shape} {field}[0]={alien!r}", _refusal(doc, i, change), cause))
    _check(cases)
    assert len(cases) == 353


def test_reserve_successor_epoch_must_fit_even_for_stale_transport(transported: list[g.Doc]) -> None:
    doc, i, original = next(
        (d, j, c)
        for d, j, c in _curve_steps(transported)
        if c.get("op") == 4 and any(g._opening(c["opening"]).key_ids[k] != bytes(32) for k in range(4))
    )
    before = doc["steps"][i - 1]["expected"]["slots"]
    wire = bytearray(raw(original["opening"]))
    offset = 1 + 32 * wire[0]
    recipe = dict(original, transport="stale")
    for epoch in (0xFFFFFFFE, 0xFFFFFFFF):
        wire[offset : offset + 4] = epoch.to_bytes(4, "big")
        recipe["opening"] = "0x" + wire.hex()
        if epoch == 0xFFFFFFFE:
            g._curve(recipe, before, raw(doc["world"]["account"]))
        else:
            with pytest.raises(ValueError) as refusal:
                g._curve(recipe, before, raw(doc["world"]["account"]))
            assert str(refusal.value) == "curve.opening: reserve successor epoch exceeds uint32"


def test_curve_recipe_rejects_values_out_of_range(transported: list[g.Doc]) -> None:
    """Each field refuses the values just outside its domain, with the cause of that field."""
    cases = []

    def refuse(shape: str | int, field: str, values: Iterable[object], cause: str) -> None:
        doc, i = _sample(transported, shape)
        for value in values:
            cases.append(
                (f"{shape} {field}={value!r}"[:80], _refusal(doc, i, _put(field, value)), f"curve.{field}: {cause}")
            )

    length = "incorrect byte length"
    for shape in CURVE_SHAPES:
        doc, i = _sample(transported, shape)
        c = doc["steps"][i]["curve"]
        opening = c["opening"]
        seats = int(opening[2:4], 16)
        epoch = opening[4 + 64 * seats : 12 + 64 * seats]
        refuse(shape, "action", ("birth", "pq", "curve", "", "Spend", "CONFIG"), "unknown action")
        refuse(shape, "transport", ("rebuilt", "old", "", "Current"), "unknown transport")
        grammar = (
            "0x",
            opening[:-2],
            opening + "00",
            "0x02" + opening[4:],
            "0x05" + opening[4:],
            # The reserve vector is null exactly when its epoch is zero (spec §5.6).
            opening[: 4 + 64 * seats]
            + ("00000001" if epoch == "00000000" else "00000000")
            + opening[12 + 64 * seats :],
        )
        refuse(shape, "opening", grammar, "invalid hash opening")
        refuse(shape, "opening", (opening[2:], opening[:-1]), TEXT)
        refuse(shape, "opening", ("0x" + opening[2:].upper(), opening[:-2] + "AB"), "noncanonical byte string")
        refuse(shape, "voters", ([0, seats], [-1, 1], [0, 4]), NUMBER)
        refuse(shape, "voters", ([], [0], [0, 1, 2], [1, 0], [0, 0], [1, 1]), "expected two ascending seats")
        refuse(shape, "voterScalars", ([-1, 2], [6, 2], [1, 6]), NUMBER)
        refuse(shape, "voterScalars", ([0, 2], [1, 0]), "invalid test scalar")
        refuse(shape, "voterScalars", ([], [1], [1, 2, 3]), "expected two scalars")
        if shape == "spend":
            refuse(shape, "nonce", (-1, 2**64), NUMBER)
            refuse(shape, "validUntil", (-1, 2**40), NUMBER)
            refuse(shape, "calls", ("0x", "0x01", "0x0000", "0x01" + "00" * 20), "invalid calls")
            continue
        refuse(shape, "op", (-1, 0, 5, 255), "invalid config operation")
        refuse(shape, "nonce", (-1, 65536), NUMBER)
        refuse(shape, "index", (-1, 4, 255), NUMBER)
        refuse(shape, "newSalt", ("0x", c["newSalt"][:-2], c["newSalt"] + "00"), length)
        if shape in (1, 2):
            refuse(shape, "newKind", (-1, 0, 1, 2, 4, 5), "unsupported key kind")
            refuse(shape, "newKeyScalar", (-1, 6), NUMBER)
            refuse(shape, "newKeyScalar", (0,), "invalid test scalar")
            refuse(shape, "newKey", ("0x", c["newKey"][:-2], c["newKey"] + "00"), length)
        if shape == 4:
            ids, proofs = c["newKeyIds"], c["reserveProofs"]
            refuse(shape, "newKeyIds", ([], ids[:3], ids + ids[:1]), "expected four identifiers")
            refuse(shape, "newKeyIds", ([ids[0][:-2], *ids[1:]], [*ids[:3], ids[3] + "00"]), length)
            refuse(shape, "reserveProofs", ([proofs[0][:-2]], [proofs[0] + "00"], ["0x"]), length)
    _check(cases)
    assert len(cases) == 273


def test_reserve_proofs_match_added_seats(transported: list[g.Doc]) -> None:
    doc = next(d for d in transported if "catch-up" in d["id"])
    _, i, curve = next(_curve_steps([doc]))
    first, second = curve["reserveProofs"]
    assert [raw(p)[0] for p in (first, second)] == [0, 1]
    cause = "curve.reserveProofs: expected the added seats in order"
    for proofs in (
        [],
        [first],
        [second],
        [second, first],
        [first, first],
        [first, second, second],
        [first, "0x04" + second[4:]],
    ):
        assert _refusal(doc, i, _put("reserveProofs", proofs)) == cause
    ids = curve["newKeyIds"].copy()
    ids[0], ids[2] = ids[2], ids[0]
    assert _refusal(doc, i, _put("newKeyIds", ids)) == cause
    for index in (1, 2, 3):
        assert _refusal(doc, i, _put("index", index)) == (
            "expected.outcome: declared success, oracle returned BadEncoding"
        )


def test_curve_recipe_rejects_incoherent_fields(transported: list[g.Doc]) -> None:
    """Fields valid one by one are refused when they contradict each other, the state or the outcome."""
    cases = []
    seat, stale, binding = (
        "curve.voterScalars: scalars do not open the voting seats",
        "expected.outcome: declared success, oracle returned BadConfig",
        "curve.transport: does not match the state before the step",
    )
    for shape in CURVE_SHAPES:
        doc, i = _sample(transported, shape)
        c = doc["steps"][i]["curve"]
        for scalars in ([2, 1], [1, 3], [3, 2], [1, 1], [5, 2]):
            cases.append((f"{shape} scalars {scalars}", _refusal(doc, i, _put("voterScalars", scalars)), seat))
        for voters in ([0, 2], [1, 2]):
            cases.append((f"{shape} voters {voters}", _refusal(doc, i, _put("voters", voters)), seat))
        cases.append((f"{shape} marked stale", _refusal(doc, i, _put("transport", "stale")), binding))

        def detach(v: g.Doc, index: int, name: str = "state") -> None:
            word = bytearray(raw(v["steps"][index - 1]["expected"]["slots"][name]))
            word[0] ^= 1
            v["steps"][index - 1]["expected"]["slots"][name] = "0x" + word.hex()

        def detach_root(v: g.Doc, index: int) -> None:
            detach(v, index, "pqRoot")

        def unrotate(v: g.Doc, index: int) -> None:
            slots = v["steps"][index - 1]["expected"]["slots"]
            slots["state"] = "0x" + (int(slots["state"], 16) & ~consts.ROTATED).to_bytes(32, "big").hex()

        cases.append((f"{shape} on another commitment", _refusal(doc, i, detach), binding))
        cases.append((f"{shape} on another reserve", _refusal(doc, i, detach_root), binding))
        # A state without ROTATED opens no commitment, not even the birth one through CREATE2.
        cases.append((f"{shape} on an unrotated state", _refusal(doc, i, unrotate), binding))
        if shape == "spend":
            current = "expected.outcome: declared success, oracle returned BadAuth"
            expired = "expected.outcome: declared success, oracle returned Expired"
            clock = doc["world"]["timestamp"]
            cases.append(("spend at a later nonce", _refusal(doc, i, _put("nonce", c["nonce"] + 1)), current))
            for deadline in (0, clock - 1):
                cases.append((f"spend until {deadline}", _refusal(doc, i, _put("validUntil", deadline)), expired))
            # The deadline is inclusive (spec §7.1): a spend at its last second is not expired.
            cases.append(
                (
                    "spend until now with old event",
                    _refusal(doc, i, _put("validUntil", clock)),
                    "expected.events: differs from oracle replay",
                )
            )
            continue
        following = "expected.outcome: declared success, oracle returned BadAuth"
        for nonce in (c["nonce"] - 1, c["nonce"] + 1):
            cases.append((f"{shape} nonce {nonce}", _refusal(doc, i, _put("nonce", nonce)), following))
        if shape in (1, 2):
            foreign = "0x" + w.Key(3, 4).key.hex()
            key = "curve.newKey: key does not match its scalar"
            cases.append((f"{shape} scalar of another key", _refusal(doc, i, _put("newKeyScalar", 4)), key))
            cases.append((f"{shape} key of another scalar", _refusal(doc, i, _put("newKey", foreign)), key))
    for op in (1, 2, 3):
        doc, i = _sample(transported, op, "stale", "BadConfig")
        twin = doc["steps"][i + 1]["curve"]

        def succeed(v: g.Doc, index: int) -> None:
            v["steps"][index]["expected"].update(outcome="success", returndata="0x")

        cases.append((f"{op} stale marked current", _refusal(doc, i, _put("transport", "current")), binding))
        cases.append(
            (f"{op} stale with the rebuilt opening", _refusal(doc, i, _put("opening", twin["opening"])), binding)
        )
        cases.append((f"{op} stale succeeding", _refusal(doc, i, succeed), stale))
        # The twin that follows no longer sees the state it was rebuilt for.
        saved = doc["steps"][i]["curve"]["opening"]
        cases.append((f"{op} rebuilt with the saved opening", _refusal(doc, i + 1, _put("opening", saved)), binding))
    _check(cases)
    assert len(cases) == 83


def test_curve_recipe_rejects_duplicate_keys_through_the_reader(transported: list[g.Doc], tmp_path: Path) -> None:
    """The reader refuses a repeated key of any recipe field before the schema can hide it."""
    cases = []
    for shape in CURVE_SHAPES:
        doc, i = _sample(transported, shape)
        for field in sorted(CURVE_COMMON | CURVE_SHAPES[shape]):
            directory = tmp_path / f"{shape}-{field}"
            directory.mkdir()
            vector, manifest, row = _write_fixture(directory / "vectors", doc)
            assert [d["id"] for d in g.read_vectors(vector.parent, manifest, "7")] == [doc["id"]]
            text = vector.read_text()
            key = f'"{field}":'
            assert key in text
            data = text.replace(key, f"{key} null, {key}", 1).encode()
            vector.write_bytes(data)
            row["sha256"] = hashlib.sha256(data).hexdigest()
            manifest.write_text(json.dumps(dict(seed="7", files=[row])))
            try:
                list(g.read_vectors(vector.parent, manifest, "7"))
                cause = "accepted"
            except ValueError as exc:
                cause = str(exc)
            cases.append((f"{shape} {field}", cause, f"{vector.name}: duplicate JSON key"))
    _check(cases)
    assert len(cases) == 52


# Each history declares one world that determines its outcomes.
def _history_of(v: g.Doc) -> g.Doc:
    h = v if "steps" in v else v["bases"][0]
    assert "world" in h, f"history without a declared world: {h['id']}"
    return h


def _world_put(field: str, value: object) -> Change:
    def change(v: g.Doc, index: int) -> None:
        _history_of(v)["world"][field] = value

    return change


def _fail(e: g.Doc, name: str) -> None:
    e.update(outcome=name, returndata=_hex(w.error(name)), events=[])


def _pick(docs: list[g.Doc], name: str) -> g.Doc:
    return next(d for d in docs if d["id"] == name)


def _world_samples(histories: list[g.Doc]) -> dict[str, g.Doc]:
    """A compact history, a curve history, a synthetic start and a mutation shard."""
    return dict(
        compact=_pick(histories, "vs-5-chain31337-calls2-det"),
        curve=_pick(histories, "vs-8-single-lost-after-det"),
        synthetic=next(d for d in histories if "pre" in d),
        shard=next(d for d in histories if "bases" in d),
    )


def test_world_is_closed_on_every_history(histories: list[g.Doc], sample: Path) -> None:
    """Each history refuses a missing or foreign world field, a world that is no object, and a second source."""
    cases = []
    samples = _world_samples(histories)
    for name, doc in samples.items():
        for field in sorted(WORLD):

            def drop(v: g.Doc, index: int, field: str = field) -> None:
                del _history_of(v)["world"][field]

            cases.append(
                (
                    f"{name} without {field}",
                    _refusal(doc, 0, drop),
                    f"world: missing fields ['{field}'], unexpected fields []",
                )
            )
        for field in ("comment", "chainId", "components", "slots", "gas", "number"):
            cause = f"world: missing fields [], unexpected fields ['{field}']"
            cases.append((f"{name} with {field}", _refusal(doc, 0, _world_put(field, 1)), cause))
        for value in (None, True, 7, "world", []):

            def replace_world(v: g.Doc, index: int, value: object = value) -> None:
                _history_of(v)["world"] = value

            cases.append((f"{name} world {value!r}", _refusal(doc, 0, replace_world), "world: expected object"))

        def unwind(v: g.Doc, index: int) -> None:
            del _history_of(v)["world"]

        def reorder(v: g.Doc, index: int) -> None:
            wd = _history_of(v)["world"]
            _history_of(v)["world"] = {k: wd[k] for k in sorted(wd, reverse=True)}

        fields = "id family spec chainId components world steps signatures slhVerifications"
        fields += " pre" if "pre" in _history_of(doc) else ""
        cases.append((f"{name} without world", _refusal(doc, 0, unwind), f"expected object with fields {fields}"))
        cases.append((f"{name} reordered", _refusal(doc, 0, reorder), "accepted"))
        # One source for each datum: no step and no recipe may carry a world of its own.
        for field in sorted(WORLD):

            def on_step(v: g.Doc, index: int, field: str = field) -> None:
                h = _history_of(v)
                h["steps"][-1][field] = h["world"][field]

            kind = "curve" if _history_of(doc)["steps"][-1]["kind"] == "curve" else "calldata"
            cases.append(
                (
                    f"{name} step with {field}",
                    _refusal(doc, 0, on_step),
                    f"expected object with fields kind value expected {kind}",
                )
            )

    def account_in_pre(v: g.Doc, index: int) -> None:
        v["pre"]["account"] = v["world"]["account"]

    cause = "expected object with fields opening curveKeys slots"
    cases.append(("synthetic state with account", _refusal(samples["synthetic"], 0, account_in_pre), cause))

    def world_on_shard(v: g.Doc, index: int) -> None:
        v["world"] = _history_of(v)["world"]

    cause = "expected object with fields id family spec seed cases slhVerifications bases slhCases"
    cases.append(("shard with world", _refusal(samples["shard"], 0, world_on_shard), cause))
    codec = json.loads(sorted(sample.glob("vs-10-*.json"))[0].read_bytes())

    def world_on_codec(v: g.Doc, index: int) -> None:
        v["world"] = samples["compact"]["world"]

    cause = "expected object with fields id family spec seed cases slhVerifications"
    cases.append(("codec shard with world", _refusal(codec, 0, world_on_codec), cause))
    _check(cases)
    assert len(cases) == 103


def test_world_rejects_wrong_types_and_values_out_of_range(histories: list[g.Doc]) -> None:
    """Every world field refuses each foreign JSON type and the values just outside its domain."""
    cases = []
    length, different = "incorrect byte length", "world: account, sender, echo module and components must differ"
    for name, doc in _world_samples(histories).items():
        wd = _history_of(doc)["world"]

        def refuse(field: str, values: Iterable[object], cause: str) -> None:
            for value in values:
                cases.append((f"{name} {field}={value!r}"[:80], _refusal(doc, 0, _world_put(field, value)), cause))

        for field in ("account", "sender", "echoModule"):
            refuse(field, (None, True, 7, 1.5, [], {}, wd[field][2:], wd[field][:-1]), f"world.{field}: {TEXT}")
            refuse(field, ("0x", wd[field][:-2], wd[field] + "00"), f"world.{field}: {length}")
            refuse(field, ("0x" + wd[field][2:].upper(),), f"world.{field}: noncanonical byte string")
        for field, top in (("balance", 2**256), ("timestamp", 2**64)):
            refuse(field, (None, True, 1.0, "1", [], {}, -1, top), f"world.{field}: {NUMBER}")
        aliens = (
            None,
            True,
            7,
            [],
            {},
            "0x",
            wd["echoRuntime"] + "00",
            wd["echoRuntime"][:-2],
            wd["echoRuntime"].upper(),
        )
        refuse("echoRuntime", aliens, "world.echoRuntime: unexpected echo runtime")
        coded = [*_history_of(doc)["components"].values(), _hex(w.EP), _hex(w.NICK)]
        refuse("sender", (wd["account"], wd["echoModule"], *coded), different)
        refuse("echoModule", (wd["account"], *coded), different)
        refuse("account", coded, different)
    _check(cases)
    assert len(cases) == 328


def test_world_rejects_outcomes_it_does_not_decide(histories: list[g.Doc]) -> None:
    """Clock, funds, echo module and account are bound to the results; contradictions are refused, boundaries pass."""
    cases = []
    funds = "expected.outcome: declared success, oracle returned revert"
    forwarding = "world.echoModule: forwarding does not match the outcome"

    def case(label: str, doc: g.Doc, cause: str, *changes: Change) -> None:
        def change(v: g.Doc, index: int) -> None:
            for one in changes:
                one(v, index)

        cases.append((label, _refusal(doc, 0, change), cause))

    def mark(step: int, name: str) -> Change:
        def change(v: g.Doc, index: int) -> None:
            _fail(v["steps"][step]["expected"], name)
            v["steps"][step]["expected"]["slots"] = v["steps"][step - 1]["expected"]["slots"].copy()

        return change

    def state(step: int, clear: int = 0, flag: int = 0) -> Change:
        def change(v: g.Doc, index: int) -> None:
            slots = v["steps"][step]["expected"]["slots"]
            slots["state"] = _hex(((int(slots["state"], 16) & ~clear) | flag).to_bytes(32, "big"))

        return change

    def wire(step: int, edit: Callable[[bytes], bytes]) -> Change:
        def change(v: g.Doc, index: int) -> None:
            v["steps"][step]["calldata"] = _hex(edit(raw(v["steps"][step]["calldata"])))

        return change

    def put(step: int, **fields: object) -> Change:
        return lambda v, index: v["steps"][step].update(fields)

    def result(step: int, **fields: object) -> Change:
        return lambda v, index: v["steps"][step]["expected"].update(fields)

    def repeat(v: g.Doc, index: int) -> None:
        v["steps"].append(json.loads(json.dumps(v["steps"][-1])))

    # A compact spend of 1 + 2 wei with deadline 2000, delivered at 1000 after the birth and the migration.
    spend = _pick(histories, "vs-5-chain31337-calls2-det")
    account = raw(spend["world"]["account"])
    assert [s["kind"] for s in spend["steps"]] == ["birth", "pq", "pq"] and spend["world"]["timestamp"] == 1000
    assert raw(spend["steps"][2]["calldata"])[4:9] == (2000).to_bytes(5, "big")
    expired = "expected.outcome: declared success, oracle returned Expired"
    slots = "expected.slots: differs from oracle replay"
    bad_auth = "expected.outcome: declared success, oracle returned BadAuth"
    clock, zero = _world_put("timestamp", 2001), wire(2, lambda d: d[:4] + bytes(5) + d[9:])
    case("spend at its last second", spend, "accepted", _world_put("timestamp", 2000))
    case("spend after its deadline", spend, expired, clock)
    case("expired after its deadline", spend, "accepted", clock, mark(2, "Expired"))
    case(
        "expired before its deadline",
        spend,
        "expected.outcome: declared Expired, oracle returned success",
        mark(2, "Expired"),
    )
    case("zero deadline succeeding", spend, expired, _world_put("timestamp", 0), zero)
    case("zero deadline expired", spend, "accepted", _world_put("timestamp", 0), zero, mark(2, "Expired"))
    for label, change in (
        ("before the migration", state(1, clear=consts.MODE_PQ)),
        ("unanchored", state(1, clear=consts.ANCHORED)),
        ("locked", state(1, flag=consts.LOCK)),
        ("upgraded", state(1, flag=consts.UPGRADED)),
    ):
        case(f"late spend {label} refused by its guard", spend, slots, clock, change, mark(2, "BadState"))
        case(f"late spend {label} marked expired", spend, slots, clock, change, mark(2, "Expired"))
    cut = wire(2, lambda d: d[:-1])
    case("malformed late spend", spend, "accepted", clock, cut, mark(2, "BadEncoding"))
    case(
        "malformed spend marked expired",
        spend,
        "expected.outcome: declared Expired, oracle returned BadEncoding",
        clock,
        cut,
        mark(2, "Expired"),
    )
    case("exact funds", spend, "accepted", _world_put("balance", 3))
    case("short funds", spend, funds, _world_put("balance", 2))
    case("funds with the value of the step", spend, "accepted", _world_put("balance", 2), put(2, value=1))
    case("second spend on spent funds", spend, bad_auth, _world_put("balance", 5), repeat)
    case("second spend on exact funds", spend, bad_auth, _world_put("balance", 6), repeat)
    case("second spend on kept value", spend, bad_auth, _world_put("balance", 5), repeat, put(2, value=1))
    case(
        "failed spend keeps the funds",
        spend,
        "expected.outcome: declared BadAuth, oracle returned success",
        _world_put("balance", 3),
        repeat,
        mark(2, "BadAuth"),
    )
    own = wire(2, lambda d: d.replace(w.RECIPIENT, account, 1))
    nested = "world.calls: a call into the account dispatch is outside the corpus domain"
    case("call with calldata to the account", spend, nested, _world_put("balance", 2), own)

    # The module cycle: echo installed (3), an address without code (5), no module (7), echo again (9).
    cycle = _pick(histories, "vs-6-module-cycle-det")
    outcomes = [s["expected"]["outcome"] for s in cycle["steps"]]
    assert outcomes[3::2] == ["success", "NoModule", "NoModule", "success"]
    call = cycle["steps"][3]["calldata"]
    echoed = result(5, outcome="success", returndata=call, events=[])
    impl = int(cycle["components"]["impl"], 16).to_bytes(32, "big")
    coded = result(4, slots=dict(cycle["steps"][4]["expected"]["slots"], module=_hex(impl)))
    case("echo at another address", cycle, forwarding, _world_put("echoModule", "0x" + "b0" * 20))
    case("echo returning nothing", cycle, forwarding, result(3, returndata="0x"))
    case("echo refused", cycle, forwarding, mark(3, "NoModule"))
    refusal = _hex(w.error("NoModule"))
    named = put(3, calldata=refusal), result(3, returndata=refusal)
    case("echoed error bytes", cycle, "accepted", *named)
    case("echoed error bytes read as a refusal", cycle, forwarding, *named, result(3, outcome="NoModule"))
    case("codeless module echoing", cycle, forwarding, echoed)
    case("echo before the migration", cycle, slots, state(2, clear=consts.MODE_PQ))
    case(
        "echo under another code hash",
        cycle,
        slots,
        result(2, slots=dict(cycle["steps"][2]["expected"]["slots"], moduleHash=_hex(bytes(32)))),
    )
    # Under v0.4.0 value with non-empty calldata is refused without a module; only empty calldata is received.
    case("value with calldata refused without a module", cycle, "accepted", put(5, value=1))
    case(
        "value with calldata declared received",
        cycle,
        forwarding,
        put(5, value=1),
        result(5, outcome="success", returndata="0x", events=[]),
    )
    case(
        "empty calldata is received",
        cycle,
        "accepted",
        put(5, calldata="0x"),
        result(5, outcome="success", returndata="0x", events=[]),
    )
    case("locked echo refuses forwarding", cycle, slots, state(2, flag=consts.LOCK), mark(3, "NoModule"))
    case("upgraded echo refuses forwarding", cycle, slots, state(2, flag=consts.UPGRADED), mark(3, "NoModule"))
    case("component as module before the migration", cycle, slots, coded, echoed, state(4, clear=consts.MODE_PQ))

    # The account is the clone that the birth opening names.
    case("another account", spend, "world.account: does not match the birth", _world_put("account", "0x" + "ac" * 20))
    born = wire(0, lambda d: d[:5])
    case("birth without opening", spend, "world.account: the birth carries no opening", born, mark(0, "BadEncoding"))

    # A curve spend follows the same clock and funds through its recipe.
    curve = _pick(histories, "vs-8-single-lost-after-det")
    last = len(curve["steps"]) - 1
    assert curve["steps"][last]["curve"]["action"] == "spend"
    paid = _hex(w.calls_bytes(((w.RECIPIENT, 5, b""),)))
    recipe: Callable[..., Change] = lambda **fields: lambda v, index: v["steps"][last]["curve"].update(fields)  # noqa: E731
    case("curve spend after its deadline", curve, expired, clock)
    case("curve spend expired after its deadline", curve, "accepted", clock, mark(last, "Expired"))
    case(
        "curve spend expired before its deadline",
        curve,
        "expected.outcome: declared Expired, oracle returned success",
        mark(last, "Expired"),
    )
    case(
        "late curve spend after the migration",
        curve,
        slots,
        clock,
        state(last - 1, flag=consts.MODE_PQ),
        mark(last, "BadState"),
    )
    case(
        "curve spend within its funds",
        curve,
        "expected.events: differs from oracle replay",
        _world_put("balance", 5),
        recipe(calls=paid),
    )
    case("curve spend beyond its funds", curve, funds, _world_put("balance", 4), recipe(calls=paid))

    # A mutated final transaction is judged in the world of its control.
    shards = [d for d in histories if "bases" in d]
    known = {w.sel(name) for name in ("pqCert", "migra", "pqSpend", "pqSetModule")}
    for label, wanted, name, cause in (
        ("mutated selector succeeding", lambda d, c: _mutated(d, c)[:4] not in known, "success", forwarding),
        (
            "mutated spend marked expired",
            lambda d, c: (
                "-spend-" in d["bases"][c["base"]]["id"]
                and _mutated(d, c)[:9] == raw(d["bases"][c["base"]]["steps"][-1]["calldata"])[:9]
            ),
            "Expired",
            None,
        ),
    ):
        doc, row = next((d, i) for d in shards for i, c in enumerate(d["cases"]) if wanted(d, c))

        def change(v: g.Doc, index: int, row: int = row, name: str = name) -> None:
            if name == "success":
                v["cases"][row]["expected"].update(outcome=name, returndata="0x", events=[])
            else:
                _fail(v["cases"][row]["expected"], name)

        if cause is None:
            cause = "expected.outcome: declared Expired, oracle returned " + doc["cases"][row]["expected"]["outcome"]
        cases.append((label, _refusal(doc, 0, change), cause))
    doc, row = next((d, i) for d in shards for i, c in enumerate(d["cases"]) if _mutated(d, c)[:4] not in known)

    def valued(v: g.Doc, index: int) -> None:
        selected = v["cases"][row]
        v["cases"] = [selected]
        v["slhCases"] = int(selected["mutationSlhVerifications"] > 0)
        v["slhVerifications"] = selected["slhVerifications"]
        v["bases"][selected["base"]]["steps"][-1]["value"] = 1
        selected["expected"].update(outcome="success", returndata="0x", events=[])

    cases.append(("mutated selector with the value of its control", _refusal(doc, 0, valued), forwarding))
    _check(cases)
    assert len(cases) == 49


def test_world_rejects_duplicate_keys_through_the_reader(histories: list[g.Doc], tmp_path: Path) -> None:
    """The reader refuses a repeated key of any world field."""
    doc = _pick(histories, "vs-5-chain31337-calls2-det")
    cases = []
    for field in sorted(WORLD):
        directory = tmp_path / field
        directory.mkdir()
        vector, manifest, row = _write_fixture(directory / "vectors", doc)
        assert [d["id"] for d in g.read_vectors(vector.parent, manifest, "7")] == [doc["id"]]
        text = vector.read_text()
        key = f'"{field}":'
        assert text.count(key) == 1
        data = text.replace(key, f"{key} null, {key}").encode()
        vector.write_bytes(data)
        row["sha256"] = hashlib.sha256(data).hexdigest()
        manifest.write_text(json.dumps(dict(seed="7", files=[row])))
        try:
            list(g.read_vectors(vector.parent, manifest, "7"))
            cause = "accepted"
        except ValueError as exc:
            cause = str(exc)
        cases.append((field, cause, f"{vector.name}: duplicate JSON key"))
    _check(cases)
    assert len(cases) == 6


def test_mutation_control_ending_with_a_curve_step_keeps_its_cause(sample: Path, transported: list[g.Doc]) -> None:
    """Guard of an existing refusal: a control must end with a compact operation, whatever recipe follows it."""
    v = json.loads(sorted(sample.glob("vs-9-*.json"))[0].read_bytes())
    doc, i = _sample(transported, 1)
    v["bases"][0]["steps"].append(doc["steps"][i])
    with pytest.raises(ValueError) as refusal:
        g.validate(v)
    assert str(refusal.value) == "mutation control must end with a compact operation"


@pytest.fixture(scope="module")
def native_history(bank: g.Signer) -> g.Doc:
    h = g.History(bank, "det", 3, (bytes(32),) * 4)
    h.deliver(h.spending())
    return h.document("VS-8", "spend")


@pytest.fixture(scope="module")
def paid_control(bank: g.Signer) -> g.Doc:
    h = g.History(bank, "det", 3, bank.ids(3))
    h.deliver(dict(h.spending(), calls=_hex(w.calls_bytes(((w.RECIPIENT, 3, b""),)))))
    h.migrate()
    calls = ((w.RECIPIENT, 2, b""),)
    nonce = h.state.accounts[h.account].storage[consts.STATE_SLOT] & consts.MAX_NONCE
    d = g.digest.pqspend_digest(h.account, h.cfg.pq_root, h.chain, nonce, w.DEADLINE, w.calls_hash(calls))
    legs = h.pair("PQSPEND", h.cfg.key_ids, d, (0, 1))
    wire = (
        w.sel("pqSpend") + w.DEADLINE.to_bytes(5, "big") + w.pq_opening(h.cfg) + b"".join(legs) + w.calls_bytes(calls)
    )
    h.step(g.Packet(wire, legs))
    return h.document("VS-9", "control-spend")


def test_settlement_checks_each_call(bank: g.Signer) -> None:
    for pq in (False, True):
        h = g.History(bank, "det", 3, bank.ids(3))
        if pq:
            h.migrate()
        for first, second in ((h.account, w.RECIPIENT), (w.RECIPIENT, h.account), (h.account, h.account)):
            branch = h.fork()
            calls = ((first, 3, b""), (second, 3, b""))
            if pq:
                packet = branch.tail("spend", branch.cfg, calls=calls)
                # Empty self-calls receive value without dispatch (spec §7.1).
                pre = branch.document("VS-5", "payments")
                state, account = _world_state(pre, [packet.data])
                for step in pre["steps"]:
                    state, _ = _apply(state, pre, account, 0, raw(step["calldata"]))
                _, expected = _apply(state, pre, account, 1, packet.data)
                pre["steps"].append(dict(kind="pq", calldata=_hex(packet.data), value=1, expected=expected))
            else:
                branch.deliver(dict(branch.spending(), calls=_hex(w.calls_bytes(calls))))
                pre = branch.document("VS-8", "payments")
                pre["steps"][-1]["value"] = 1
            assert pre["steps"][-1]["expected"]["outcome"] == "success"
            for available in range(2, 7):
                pre["world"]["balance"] = available - 1
                if available >= (6 if first != h.account else 3):
                    g.validate(pre)
                else:
                    with pytest.raises(ValueError, match="declared success, oracle returned revert"):
                        g.validate(pre)


@pytest.mark.parametrize("reverts", [False, True])
def test_entry_credit_fits_even_when_reverted(native_history: g.Doc, reverts: bool) -> None:
    v = json.loads(json.dumps(native_history))
    step = v["steps"][-1]
    step["value"] = 1
    if reverts:
        step["curve"]["nonce"] += 1
        _fail(step["expected"], "BadAuth")
        step["expected"]["slots"] = v["steps"][-2]["expected"]["slots"].copy()
    v["world"]["balance"] = 2**256 - 2
    g.validate(v)
    v["world"]["balance"] += 1
    with pytest.raises(ValueError, match="^world.balance: invalid unsigned integer$"):
        g.validate(v)
    if reverts:
        v["world"]["balance"] = 0
        step = json.loads(json.dumps(native_history["steps"][-1]))
        step["curve"]["calls"] = _hex(w.calls_bytes(((w.RECIPIENT, 1, b""),)))
        v["steps"].append(step)
        with pytest.raises(ValueError, match="^expected.outcome: declared success, oracle returned revert$"):
            g.validate(v)


def test_mutated_spend_uses_funds_before_control(paid_control: g.Doc) -> None:
    base = json.loads(json.dumps(paid_control))
    final = base["steps"][-1]
    assert final["expected"]["outcome"] == "success"
    wire = raw(final["calldata"])
    offset = 4 + 5 + 132 + 2 * g.LEG - 1
    damaged = bytearray(wire)
    damaged[offset] ^= 1
    final["calldata"] = _hex(damaged)
    success = final["expected"].copy()
    _fail(final["expected"], "BadAuth")
    final["expected"]["slots"] = base["steps"][-2]["expected"]["slots"]
    case = dict(
        base=0,
        field="pair/b/sig",
        offset=offset,
        xor=1,
        expected=success,
        slhVerifications=0,
        mutationSlhVerifications=0,
    )
    shard = dict(
        id="vs-9-spend",
        family="VS-9",
        spec=base["spec"],
        seed="7",
        bases=[base],
        cases=[case],
        slhCases=0,
        slhVerifications=0,
    )
    assert _mutated(shard, case) == wire
    base["world"]["balance"] = 5
    g.validate(shard)
    base["world"]["balance"] = 4
    with pytest.raises(ValueError, match="^expected.outcome: declared success, oracle returned revert$"):
        g.validate(shard)


def test_forwarding_guards_in_order(native_history: g.Doc) -> None:
    from itertools import product

    doc = json.loads(json.dumps(native_history))
    before = doc["steps"][0]["expected"]["slots"]
    data = "0x12"
    echo = raw(doc["world"]["echoModule"])
    for anchored, locked, pq, upgraded, value, hash_ok in product((False, True), repeat=6):
        flags = anchored * consts.ANCHORED | locked * consts.LOCK | pq * consts.MODE_PQ | upgraded * consts.UPGRADED
        before["state"] = _hex(w.word(flags))
        for module in (bytes(20), w.RECIPIENT, echo):
            before["module"] = _hex(w.word(int.from_bytes(module, "big")))
            before["moduleHash"] = _hex(g.ECHO_HASH if hash_ok else bytes(32))
            forwards = anchored and not locked and pq and not upgraded and module == echo and hash_ok
            want = ("success", raw(data)) if forwards else ("NoModule", w.error("NoModule"))
            assert g._forward(raw(data), int(value), before, doc["world"]) == want
    # The returned bytes can themselves encode NoModule. Status still distinguishes return from revert.
    before.update(
        state=_hex(w.word(consts.ANCHORED | consts.MODE_PQ)),
        module=_hex(w.word(int.from_bytes(echo, "big"))),
        moduleHash=_hex(g.ECHO_HASH),
    )
    assert g._forward(w.error("NoModule"), 0, before, doc["world"]) == ("success", w.error("NoModule"))
    # A zero slot never delegates, even when the declared echo address and hash match it.
    doc["world"]["echoModule"] = _hex(bytes(20))
    before.update(
        module=_hex(bytes(32)), state=_hex(w.word(consts.ANCHORED | consts.MODE_PQ)), moduleHash=_hex(g.ECHO_HASH)
    )
    assert g._forward(raw(data), 0, before, doc["world"]) == ("NoModule", w.error("NoModule"))

    # In PQ mode, code presence and hash still precede the delegate. The reserved upgrade bit selects no module:
    # it refuses before the module is examined, with or without MODE_PQ.
    migrated = consts.ANCHORED | consts.MODE_PQ
    for address, runtime_hash in (
        (doc["components"]["impl"], g.digest.keccak(b"glaux_impl")),
        (doc["world"]["account"], machine.clone_code_hash(raw(doc["components"]["impl"]))),
    ):
        before.update(state=_hex(w.word(migrated)), module=_hex(w.word(int(address, 16))), moduleHash=_hex(bytes(32)))
        assert g._forward(raw(data), 0, before, doc["world"]) == ("NoModule", w.error("NoModule"))
        before["moduleHash"] = _hex(runtime_hash)
        with pytest.raises(ValueError, match="^world.module: delegation outside the corpus domain$"):
            g._forward(raw(data), 0, before, doc["world"])
        for flags in (consts.ANCHORED | consts.UPGRADED, migrated | consts.UPGRADED):
            before["state"] = _hex(w.word(flags))
            assert g._forward(raw(data), 0, before, doc["world"]) == ("NoModule", w.error("NoModule"))


@pytest.mark.parametrize(
    "role", ["impl", "entry", "p256Soft", "slhVerifier", "entrypoint", "sender_creator", "nick", "account"]
)
def test_module_domain_covers_all_snapshots(native_history: g.Doc, role: str) -> None:
    doc = json.loads(json.dumps(native_history))
    addresses = doc["components"] | {kind: _hex(address) for address, kind in world.FIXED_KINDS.items()}
    target = addresses.get(role, doc["world"]["account"])
    # The terminal snapshot has no subsequent transaction to trigger forwarding.
    slots = doc["steps"][-1]["expected"]["slots"]
    slots["module"] = _hex(w.word((13 << 160) | int(target, 16)))
    with pytest.raises(ValueError, match="expected.slots: differs from oracle replay"):
        g.validate(doc)
    slots["state"] = _hex(w.word(int(slots["state"], 16) | consts.MODE_PQ))
    cause = "^world.module: outside the corpus domain$"
    with pytest.raises(ValueError, match=cause):
        g.validate(doc)
    with pytest.raises(ValueError, match=cause):
        _world_state(doc, [])


def test_replay_uses_one_key_for_recipe_wire_and_mutation(native_history: g.Doc) -> None:
    doc = json.loads(json.dumps(native_history))
    step = doc["steps"][-1]
    wire = _rebuild(step["curve"], raw(doc["world"]["account"]), doc["chainId"])
    case = ("same input", wire, step["expected"])
    *_, mutation, recipe = _replay(doc, [case])
    doc["steps"][-1] = dict(kind="pq", calldata=_hex(wire), value=step["value"], expected=step["expected"])
    *_, compact = _replay(doc)
    assert recipe[:2] == mutation[:2] == compact[:2]
    doc["steps"][-1]["value"] = 1
    *_, valued = _replay(doc)
    doc["steps"][-1]["value"] = 0
    doc["steps"][0]["value"] = 1
    *_, funded = _replay(doc)
    assert len({recipe[0], valued[0], funded[0]}) == 3


def test_replay_registers_curve_call_targets(native_history: g.Doc) -> None:
    doc = json.loads(json.dumps(native_history))
    targets = (bytes.fromhex("45" * 20), bytes.fromhex("67" * 20))
    step = doc["steps"][-1]
    calls = bytearray(w.calls_bytes(tuple((target, 1, b"") for target in targets)))
    calls[23:27] = (34567).to_bytes(4, "big")
    step["curve"]["calls"] = _hex(calls)
    state, account = _world_state(doc, [])
    for target in targets:
        assert target in state.accounts and state.accounts[target].code_size == 0
    wire = _rebuild(step["curve"], account, doc["chainId"])
    assert wire == g.curve_data(step["curve"], account, doc["chainId"])
    state, _ = _apply(state, doc, account, 0, raw(doc["steps"][0]["calldata"]))
    state, result = _apply(state, doc, account, 0, wire)
    assert result["outcome"] == "success"
    assert [state.accounts[a].balance for a in targets] == [1, 1]


def test_update_and_spend_settles_and_registers_its_calls(bank: g.Signer) -> None:
    h = g.History(bank, "det", 3, (bytes(32),) * 4)
    block, successor = w.update(h.cfg, update_nonce=1, account=h.account)
    paid = ((w.RECIPIENT, 3, b""),)
    wire = w.update_spend([block], w.spend(successor, h.account, 0, h.chain, calls=paid))
    assert h.step(g.Packet(wire))["expected"]["outcome"] == "success"
    h.cfg = successor
    h.deliver(dict(h.spending(), calls=_hex(w.calls_bytes(paid))))
    doc = json.loads(json.dumps(h.document("VS-8", "update-spend")))
    assert [s["kind"] for s in doc["steps"]] == ["birth", "pq", "curve"]
    funds = "^expected.outcome: declared success, oracle returned revert$"
    for balance in range(2, 8):
        doc["world"]["balance"] = balance
        if balance >= 6:
            g.validate(doc)
            assert len(list(_replay(doc))) == 3
        else:
            with pytest.raises(ValueError, match=funds):
                g.validate(doc)
    # Only the update-and-spend names its recipient now: the replay still registers it.
    del doc["steps"][-1]
    for balance in (2, 3):
        doc["world"]["balance"] = balance
        if balance == 3:
            g.validate(doc)
            state, _ = _world_state(doc, [])
            assert state.accounts[w.RECIPIENT].code_size == 0
            *_, (_, result, _) = _replay(doc)
            assert result["outcome"] == "success"
        else:
            with pytest.raises(ValueError, match=funds):
                g.validate(doc)


def test_late_compact_curve_spend_expires_before_it_is_parsed(bank: g.Signer) -> None:
    h = g.History(bank, "det", 3, (bytes(32),) * 4)
    wire = w.spend(h.cfg, h.account, 0, h.chain)
    h.step(g.Packet(wire))
    doc = json.loads(json.dumps(h.document("VS-8", "compact-spend")))
    step = doc["steps"][-1]
    g.validate(doc)
    doc["world"]["timestamp"] = w.DEADLINE + 1
    expiry = "^expected.outcome: declared success, oracle returned Expired$"
    with pytest.raises(ValueError, match=expiry):
        g.validate(doc)
    _fail(step["expected"], "Expired")
    step["expected"]["slots"] = doc["steps"][0]["expected"]["slots"].copy()
    # The deadline precedes the parsing of a curve spend (spec §7.1): a late malformed wire is still Expired.
    for late in (wire, wire[:-1], wire + b"\x00", wire[:9]):
        step["calldata"] = _hex(late)
        g.validate(doc)
        *_, (_, result, _) = _replay(doc)
        assert result["outcome"] == "Expired"


def test_module_domain_in_synthetic_pre_and_mutated_result(paid_control: g.Doc) -> None:
    base = json.loads(json.dumps(paid_control))
    slots = base["steps"][-2]["expected"]["slots"].copy()
    birth = raw(base["steps"][0]["calldata"])
    _, end = encoding.parse_hash_opening(birth, 4)
    base["pre"] = dict(
        opening=_hex(birth[4:end]),
        curveKeys=[1, 2, 3],
        slots=slots,
    )
    base["steps"] = [base["steps"][-1]]
    base["world"]["balance"] = 2
    expected = json.loads(json.dumps(base["steps"][0]["expected"]))
    _fail(expected, "BadAuth")
    expected["slots"] = slots.copy()
    case = dict(
        base=0, field="signature", offset=200, xor=1, expected=expected, slhVerifications=0, mutationSlhVerifications=0
    )
    shard = dict(
        id="vs-9-domain",
        family="VS-9",
        spec=base["spec"],
        seed="7",
        bases=[base],
        cases=[case],
        slhCases=0,
        slhVerifications=0,
    )
    g.validate(shard)
    account = base["world"]["account"]
    base["world"]["account"] = _hex(bytes(20))
    with pytest.raises(ValueError, match="declared success, oracle returned BadAuth"):
        g.validate(shard)  # Changing the account changes the signed digest.
    base["world"]["account"] = account
    for snapshot in (slots, expected["slots"]):
        saved = snapshot["module"]
        snapshot["module"] = _hex(w.word(int(base["components"]["entry"], 16)))
        with pytest.raises(ValueError, match="^world.module: outside the corpus domain$"):
            g.validate(shard)
        with pytest.raises(ValueError, match="^world.module: outside the corpus domain$"):
            list(_replay_all([shard]))
        snapshot["module"] = saved


def _required_documents(bank: g.Signer, family: str) -> list[g.Doc]:
    assert family in g.SPEC, f"missing corpus family {family}"
    docs = list(g.documents(bank, [family], False))
    assert len({d["id"] for d in docs}) == len(docs)
    return docs


def test_family_exchange_wires(bank: g.Signer) -> None:
    """Every ordered exchange towards a target other than the reserve addition has a canonical control.

    The oracle rejects the exchanged evidence. Exchanges towards the reserve addition are not in this corpus.
    """
    docs = _required_documents(bank, "VS-12")
    cases = {(d["exchange"]["origin"], d["exchange"]["target"], d["exchange"]["form"]) for d in docs}
    targets = set(g.FAMILIES) - {"PQRESERVEKEY"}
    assert cases == {(a, b, "canonical") for a in g.FAMILIES for b in targets if a != b} | {
        ("BIRTHPQ", "MIGRA", "single-leg")
    }
    assert len(docs) == 2 * len(cases)
    for d in docs:
        g.validate(d)
        _exchange_witness(d)
        steps = d["steps"]
        assert len(list(_replay(d))) == len(steps)
        bad, good = steps[-2:]
        assert good["expected"]["outcome"] == "success"
        assert bad["expected"]["outcome"] == ("BadAuth" if d["exchange"]["form"] == "canonical" else "BadEncoding")
        assert bad["expected"]["slots"] == d.get("pre", {"slots": g.UNBORN})["slots"]
        assert bad["expected"]["events"] == []
        assert any(s["family"] == d["exchange"]["origin"] for s in d["signatures"])


def test_last_counter_increment_and_rollback(bank: g.Signer) -> None:
    docs = _required_documents(bank, "VS-13")
    assert {(d["counter"], d["id"].rsplit("-", 1)[-1]) for d in docs} == {
        (counter, mode) for counter in ("nonce", "pqEpoch", "moduleEpoch") for mode in ("det", "hedged")
    }
    for d in docs:
        g.validate(d)
        assert len(list(_replay(d))) == 2
        for i, step in enumerate(d["steps"]):
            op = encoding.parse_operation(raw(step["calldata"]), mode_pq=True, v04=True)
            if isinstance(op, encoding.PqSpend):
                msg = g.digest.pqspend_digest(
                    raw(d["world"]["account"]),
                    op.opening.pq_root,
                    d["chainId"],
                    2**40 - 2 + i,
                    op.valid_until,
                    g.digest.calls_hash(op.calls),
                )
                assert all(slh.verify(p.pk, msg, p.sig) for p in (op.pair.a, op.pair.b))
                assert all(r["digest"] == _hex(msg) for r in d["signatures"][2 * i : 2 * i + 2])
        ok, bad = (s["expected"] for s in d["steps"])
        assert ok["outcome"] == "success" and ok["events"]
        assert bad == dict(outcome="Overflow", slots=ok["slots"], events=[], returndata=_hex(w.error("Overflow")))
        pre, post = d["pre"]["slots"], ok["slots"]
        if d["counter"] == "nonce":
            assert int(post["state"], 16) == int(pre["state"], 16) + 1
            assert int(post["state"], 16) & (2**40 - 1) == 2**40 - 1
        elif d["counter"] == "moduleEpoch":
            assert int(pre["module"], 16) >> 160 == 2**32 - 2
            assert int(post["module"], 16) >> 160 == 2**32 - 1
        else:
            epoch, ids = decode(["uint32", "bytes32[4]"], raw(ok["events"][0]["data"]))
            assert epoch == 2**32 - 1
            assert raw(post["pqRoot"]) == commitment.pq_root(epoch, ids)
            assert raw(pre["pqRoot"]) == commitment.pq_root(epoch - 1, ids)
        assert d["settlement"]["after"][0] == d["settlement"]["after"][1]
        delta = 7 if d["counter"] == "nonce" else 0
        assert d["settlement"]["after"][0] == {"account": d["world"]["balance"] - delta, "recipient": delta}


def test_type_catalog_independent_hashes(bank: g.Signer) -> None:
    """Use a second Keccak implementation and construct every static ABI word independently."""
    [catalog] = _required_documents(bank, "VS-14")

    def keccak(data: bytes) -> bytes:
        return subprocess.run(
            ["openssl", "dgst", "-keccak-256", "-binary"], input=data, check=True, capture_output=True, timeout=10
        ).stdout

    rows = catalog["types"] + catalog["externalTypes"]
    assert len(catalog["types"]) == 20 and len(catalog["externalTypes"]) == 5
    # Declaration order of spec §5.7, then the readable vote structs of kind 4. No blind envelope is a type.
    assert [r["name"] for r in catalog["types"]] == [
        "VOTE",
        "SPEND",
        "CALL",
        "USEROP",
        "MESSAGE",
        "CONFIG",
        "PQCERT",
        "MIGRA",
        "PQSPEND",
        "PQMODULE",
        "UPGRADE",
        "BIRTH",
        "BIRTHPQ",
        "PQCERTKEY",
        "PQRESERVEKEY",
        "CONFIG_VOTE",
        "RESERVE_CONFIG_VOTE",
        "SPEND_VOTE",
        "USEROP_VOTE",
        "MESSAGE_VOTE",
    ]
    assert all("GlauxAuthorize" not in r["text"] for r in catalog["types"])
    assert {r["name"]: r["typehash"] for r in catalog["types"] if r["name"].endswith("_VOTE")} == {
        "CONFIG_VOTE": "0x308c1621ac6540424bbe0556029e17580e7a5f79d7b14db51c7a46135b7b1124",
        "RESERVE_CONFIG_VOTE": "0x82f8d2031ba97f8480e5af73ca9ea65f12ecc3e63de16a7afd24079b1e35feec",
        "SPEND_VOTE": "0xbe80396576c65f0a937fdfdac0e06170da3e306fc77396d31d3e1d0f062d9d7d",
        "USEROP_VOTE": "0xdf352cc7244650c110b9fe21b48637320f5a54d1541285ff930496f5e246793e",
        "MESSAGE_VOTE": "0xbb91af2333443f3569fc28555ab5ca159836087bd70251b24d74dce3cd4f406e",
    }
    # Published values: a misspelt external text cannot make the distinctness check vacuous.
    assert {r["name"]: r["typehash"] for r in catalog["externalTypes"]} == {
        "DOMAIN": "0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766",
        "CHAIN_DOMAIN": "0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f",
        "PERMIT": "0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9",
        "SAFE_TX": "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8",
        "SAFE_MESSAGE": "0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca",
    }
    assert next(r["typehash"] for r in rows if r["name"] == "VOTE") == (
        "0x4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc"
    )
    assert len({r["typehash"] for r in rows}) == len(rows)
    for row in rows:
        assert raw(row["typehash"]) == keccak(row["text"].encode("ascii"))
        prefix = "V04_" if row["name"] in ("MIGRA", "PQMODULE") else ""
        known = getattr(consts, prefix + row["name"] + "_TYPEHASH", None)
        if known is not None:
            assert known == raw(row["typehash"])
    upgrade = next(raw(r["typehash"]) for r in rows if r["name"] == "UPGRADE")
    for case in catalog["upgrade"]:
        struct = keccak(
            upgrade
            + raw(case["destination"]).rjust(32, b"\x00")
            + raw(case["codeHash"])
            + case["n"].to_bytes(32, "big")
            + case["validUntil"].to_bytes(32, "big")
            + raw(case["pqRoot"])
            + raw(case["curveConfig"])
        )
        assert raw(case["structHash"]) == struct
        assert raw(case["base"]) == keccak(b"\x19\x00" + raw(case["account"]) + struct)
    assert [r["base"] for r in catalog["upgrade"]] == [
        "0x09368f0f7b10aaf6d01dda769c505eb51d0d7c71be567eef02085c34d466510a",
        "0x5a90fff7602dd0cd0bfc00ede38b673e3b9565486da258e7c2fbfcff152c0efb",
    ]


def test_small_previous_document_bytes(sample: Path) -> None:
    manifest = json.loads((sample.parent / "PQB-MANIFEST.json").read_bytes())
    previous = [row for row in manifest["files"] if int(row["family"][3:]) <= 10]
    assert len(previous) == 19
    for row in previous:
        assert hashlib.sha256((sample / row["path"]).read_bytes()).hexdigest() == row["sha256"]
    digest = hashlib.sha256(g._json(dict(files=previous, seed="7"))).hexdigest()
    assert digest == "5039b106c1c2ed7f38c7e271e5970e96c165fb0ef8fe785080b53f1a48362d86"


def _exchange_witness(doc: g.Doc) -> None:
    """Recover the two target legs from the successful control, and change only their signature evidence."""
    x = doc["exchange"]
    bad, good = (raw(s["calldata"]) for s in doc["steps"])
    op = encoding.parse_operation(good, v04=True)
    if isinstance(op, encoding.Initialize):
        legs = op.segment.pq_proofs[:2]
        ids = op.segment.opening.key_ids
    elif isinstance(op, encoding.PqCert):
        [cert] = op.certificates
        legs = cert.proofs if x["target"] == "PQCERTKEY" else (cert.pair.a, cert.pair.b)
        ids = cert.new_key_ids
    else:
        legs = op.pair.a, op.pair.b
        ids = op.opening.key_ids
    start = good.index(b"".join(bytes([p.index]) + p.pk + p.sig for p in legs))
    cfg = w.Config(key_ids=ids, pq_epoch=1, salt=bytes(32))
    account = raw(doc["world"]["account"])
    assert account == commitment.create2_address(cfg.c, consts.init_hash(raw(doc["components"]["impl"])))
    root = cfg.pq_root
    new = commitment.pq_root(2, ids)
    old = commitment.pq_root(1, (bytes(32), bytes(32), *ids[2:]))
    reserve = commitment.pq_root(1, (*ids[:2], bytes(32), bytes(32)))
    config = g.digest.config_digest(account, 1, 4, 0, reserve, w.word(101))
    size = 1 if x["form"] == "single-leg" else 2
    assert len(x["structPreimages"]) == size
    assert bad[:start] == good[:start] and bad[start + size * g.LEG :] == good[start + 2 * g.LEG :]
    for i, encoded in enumerate(x["structPreimages"]):
        p, end = encoding.parse_pq_sig(bad, start + i * g.LEG)
        assert p.index == i and end == start + (i + 1) * g.LEG
        assert p.pk == legs[i].pk and commitment.key_id(p.pk) == ids[i]
        digests = {
            "BIRTHPQ": g.pq_proofs.birthpq_digest(account, cfg.c, i, ids[i]),
            "PQCERT": g.digest.pqcert_digest(account, root, new),
            "PQCERTKEY": g.pq_proofs.pqcertkey_digest(account, old, new, i, ids[i]),
            "PQRESERVEKEY": g.pq_proofs.pqreservekey_digest(account, config, bytes(32), reserve, i, ids[i]),
            "MIGRA": g.digest.migra_digest(account, root, bytes(20), bytes(32), v04=True),
            "PQSPEND": w.pq_spend_digest(cfg, account, chain_id=doc["chainId"]),
            "PQMODULE": g.digest.pqmodule_digest(account, root, 1, bytes(20), bytes(32), v04=True),
        }
        msg = digests[x["origin"]]
        assert raw(encoded)[:32] == g.digest.keccak(text=g.TYPE_TEXT[x["origin"]])
        assert g.digest.wrap(account, g.digest.keccak(raw(encoded))) == msg
        assert msg != digests[x["target"]] and slh.verify(p.pk, msg, p.sig)
        assert not slh.verify(p.pk, digests[x["target"]], p.sig)
        assert slh.verify(legs[i].pk, digests[x["target"]], legs[i].sig)
        assert any(
            (r["pk"], r["family"], r["digest"]) == (_hex(p.pk), x["origin"], _hex(msg)) for r in doc["signatures"]
        )


def _invalid_field(doc: g.Doc, path: tuple, replacement: object) -> None:
    from copy import deepcopy

    changed = deepcopy(doc)
    node = changed
    for key in path[:-1]:
        node = node[key]
    if replacement is ...:
        del node[path[-1]]
    else:
        node[path[-1]] = replacement
    with pytest.raises(ValueError):
        g.validate(changed)


@pytest.mark.parametrize("family", ["VS-12", "VS-13", "VS-14"])
def test_new_schema_rejects_malformed_fields(bank: g.Signer, family: str) -> None:
    doc = next(g.documents(bank, [family], True))
    g.validate(doc)
    if family == "VS-14":
        fields = ("types", "externalTypes", "upgrade")
        paths = [(name, 0) for name in fields]
    elif family == "VS-13":
        fields = ("counter", "settlement")
        paths = [("settlement",), ("settlement", "after", 0)]
    else:
        fields = ("exchange",)
        paths = [("exchange",)]
    for name in fields:
        for invalid in (..., None, False, -1, {}):
            _invalid_field(doc, (name,), invalid)
    for path in paths:
        obj = doc
        for key in path:
            obj = obj[key]
        _invalid_field(doc, (*path, "extra"), 0)
        for key in obj:
            for invalid in (..., None, False, -1, []):
                _invalid_field(doc, (*path, key), invalid)
    if family == "VS-14":
        for field in fields:
            _invalid_field(doc, (field,), doc[field][1:])
            _invalid_field(doc, (field, 0), doc[field][1])
        _invalid_field(doc, ("types", 0, "typehash"), doc["types"][1]["typehash"])
        _invalid_field(doc, ("upgrade", 0, "n"), 2**32)
        _invalid_field(doc, ("upgrade", 0, "validUntil"), 2**40)
        _invalid_field(doc, ("upgrade", 0, "base"), doc["upgrade"][1]["base"])
        return
    _invalid_field(doc, ("steps", 0, "expected", "slots", "state"), _hex(bytes(32)))
    _invalid_field(doc, ("steps", 1, "expected", "events"), [{}])
    _invalid_field(doc, ("signatures", 0, "digest"), _hex(bytes(32)))
    _invalid_field(doc, ("signatures", 0, "pk"), _hex(bytes(32)))
    _invalid_field(doc, ("slhVerifications",), 64)
    _invalid_field(doc, ("id",), doc["id"].replace("-det", "-other-det"))
    _invalid_field(doc, ("steps", 0, "expected", "returndata"), _hex(w.error("BadConfig")))
    _invalid_field(doc, ("signatures", 0, "mode"), "hedged")
    _invalid_field(doc, ("signatures",), doc["signatures"][:-1])
    _invalid_field(doc, ("steps", 0, "calldata"), doc["steps"][1]["calldata"])
    if family == "VS-13":
        _invalid_field(doc, ("settlement", "recipientBefore"), False)
        _invalid_field(doc, ("settlement", "after", 1, "account"), 2**256)
        _invalid_field(doc, ("settlement", "after", 0, "recipient"), 0)
        _invalid_field(doc, ("counter",), "moduleEpoch")
    else:
        # A forged source leg still reaches the same BadAuth. Its source evidence must fail verification.
        wire = bytearray(raw(doc["steps"][0]["calldata"]))
        source = next(r for r in doc["signatures"] if r["family"] == doc["exchange"]["origin"])
        offset = wire.index(raw(source["pk"])) + 32
        wire[offset] ^= 1
        forged = dict(doc, steps=[dict(doc["steps"][0], calldata=_hex(wire)), doc["steps"][1]])
        assert len(list(_replay(forged))) == 2
        _invalid_field(doc, ("steps", 0, "calldata"), _hex(wire))
        _invalid_field(doc, ("exchange", "origin"), doc["exchange"]["target"])
        _invalid_field(doc, ("exchange", "target"), "PQRESERVEKEY")
        _invalid_field(doc, ("exchange", "form"), "single-leg")
        _invalid_field(doc, ("exchange", "structPreimages", 0), _hex(bytes(32)))


TWO_STEPS = "^expected two bounded compact transactions$"
REPLAY = "^declared fixture differs from oracle replay$"
EVIDENCE = "^missing wire signature for the declared message$"
ENCODING = "^invalid (fixture encoding|single-leg transport)$"
ORDER = f"{REPLAY}|{EVIDENCE}|{ENCODING}"
RECORDS = f"^too many signature records$|{REPLAY}"


def _two_step_defects(doc: g.Doc) -> Iterator[tuple[str, g.Doc, str]]:
    """Malformed transitions, wires and records of a two-step history, each with the cause of its refusal."""
    from copy import deepcopy

    def edit(**fields: object) -> g.Doc:
        return dict(deepcopy(doc), **deepcopy(fields))

    def wire(i: int, data: bytes) -> g.Doc:
        steps = deepcopy(doc["steps"])
        steps[i]["calldata"] = _hex(data)
        return edit(steps=steps)

    first, second = doc["steps"]
    for name, steps in (("no", []), ("one", [first]), ("three", [first, second, second])):
        yield f"{name} steps", edit(steps=steps), TWO_STEPS
    for name, steps in (
        ("reversed", [second, first]),
        ("first twice", [first, first]),
        ("second twice", [second, second]),
    ):
        yield f"steps {name}", edit(steps=steps), ORDER
    swapped = [dict(first, expected=second["expected"]), dict(second, expected=first["expected"])]
    yield "exchanged results", edit(steps=swapped), REPLAY
    records = doc["signatures"]
    yield "record removed", edit(signatures=records[:-1]), REPLAY
    yield "record repeated", edit(signatures=[*records, records[0]]), RECORDS
    other = "hedged" if doc["id"].endswith("-det") else "det"
    yield "other mode in the id", edit(id=doc["id"].rsplit("-", 1)[0] + "-" + other), REPLAY
    wires = [raw(step["calldata"]) for step in doc["steps"]]
    for i, data in enumerate(wires):
        yield f"step {i} truncated", wire(i, data[:-1]), ENCODING
        yield f"step {i} extended", wire(i, data + b"\x00"), ENCODING
        for pk in sorted({raw(record["pk"]) for record in records}):
            at = data.find(pk)
            while at >= 0:
                # A signature byte is bound even where the transaction stops before reading it.
                signature = data[at + 32 : at + g.LEG - 1]
                changed = data[: at + 32] + bytes([signature[0] ^ 1]) + data[at + 33 :]
                intact = signature in wires[1 - i]
                yield f"step {i} signature at {at}", wire(i, changed), REPLAY if intact else EVIDENCE
                at = data.find(pk, at + 1)


def _reader_branches(bank: g.Signer) -> list[g.Doc]:
    """One deterministic document for each branch of the two-step reader, as written."""
    docs = [g._counter_case(bank, "det", bank.ids(3), counter) for counter in g.COUNTERS]
    docs += [
        g._exchange_case(bank, "det", bank.ids(15), origin, target, form)
        for origin, target, form in (
            ("BIRTHPQ", "MIGRA", "single-leg"),
            ("PQCERT", "MIGRA", "canonical"),
            ("MIGRA", "BIRTHPQ", "canonical"),
            ("PQSPEND", "PQCERTKEY", "canonical"),
        )
    ]
    return [json.loads(g._json(doc)) for doc in docs]


def test_reader_binds_transitions_and_unread_bytes(bank: g.Signer) -> None:
    """Each reader branch refuses reordered, repeated, truncated and altered transactions for the stated cause."""
    seen = set()
    for doc in _reader_branches(bank):
        g.validate(doc)
        first, second = (raw(step["calldata"]) for step in doc["steps"])
        if doc.get("counter") == "moduleEpoch":
            assert first == second
        elif doc.get("counter") == "pqEpoch":
            # The refused certificate transports the pair of the accepted one after the opening of the last epoch.
            done, refused = (encoding.parse_operation(data, mode_pq=True).certificates[0] for data in (first, second))
            assert refused.pair == done.pair and refused.new_key_ids == done.new_key_ids
            assert refused.opening.pq_epoch == done.opening.pq_epoch + 1 == 2**32 - 1
        for label, changed, cause in _two_step_defects(doc):
            assert g._json(changed) != g._json(doc), label
            with pytest.raises(ValueError, match=cause):
                g.validate(changed)
            seen.add((doc["id"], label.split(" at ")[0], cause))
    assert {cause for _, _, cause in seen} == {TWO_STEPS, ORDER, REPLAY, EVIDENCE, ENCODING, RECORDS}
    assert len(seen) >= 100


def _nodes(node: object, at: tuple = ()) -> Iterator[tuple]:
    if at:
        yield at
    children = node.items() if type(node) is dict else enumerate(node) if type(node) is list else ()
    for key, child in children:
        yield from _nodes(child, (*at, key))


def test_new_documents_refuse_every_structural_change(bank: g.Signer) -> None:
    """At every node of every reader branch: a missing member, a foreign type, an extra key and a resized value."""
    from copy import deepcopy

    count = 0
    for doc in [*_reader_branches(bank), g.type_catalog()]:
        g.validate(doc)
        for at in _nodes(doc):
            parent = doc
            for key in at[:-1]:
                parent = parent[key]
            node = parent[at[-1]]
            values = [..., None, True, 0, -1, 1.5, "", "0x", [], {}, [node]]
            if type(node) is dict:
                values.append({**node, "extra": 0})
            elif type(node) is list:
                values += [node[1:], node[:-1], [*node, *node[-1:]], node[::-1]]
            elif type(node) is str and node.startswith("0x"):
                values += [node[:-2], node[:-1], node + "00", "0x" + node[2:].upper(), node[2:]]
            elif type(node) is int and type(parent) is dict:
                values += [node + 1, float(node), str(node)]
            for value in values:
                changed = deepcopy(doc)
                target = changed
                for key in at[:-1]:
                    target = target[key]
                if value is ...:
                    del target[at[-1]]
                else:
                    target[at[-1]] = deepcopy(value)
                if g._json(changed) == g._json(doc):
                    continue
                with pytest.raises(ValueError):
                    g.validate(changed)
                count += 1
    assert count >= 10_000


@pytest.fixture(scope="module")
def signed_payment(bank: g.Signer) -> g.Doc:
    return next(v for v in g.spending_vectors(bank, "det") if v["id"] == "vs-5-chain31337-calls1-det")


@pytest.mark.parametrize("outcome", [err.value for err in g.ErrorCode])
def test_normative_signed_payment(signed_payment: g.Doc, tmp_path: Path, outcome: str) -> None:
    doc = json.loads(json.dumps(signed_payment))
    expected = doc["steps"][-1]["expected"]
    expected["slots"] = doc["steps"][-2]["expected"]["slots"]
    _fail(expected, outcome)
    path, manifest, _ = _write_fixture(tmp_path / "vectors", doc)
    with pytest.raises(ValueError, match=f": expected.outcome: declared {outcome}, oracle returned success$"):
        list(g.read_vectors(path.parent, manifest, "7"))


def test_normative_restored_payment(bank: g.Signer, tmp_path: Path) -> None:
    shard = next(g.mutation_vectors(bank, "det", small=True))
    base = next(b for b in shard["bases"] if "-spend-" in b["id"])
    base["world"]["balance"] = 0
    final = base["steps"][-1]
    wire = bytearray(raw(final["calldata"]))
    offset = 4 + 5 + 132 + 2 * g.LEG - 1
    wire[offset] ^= 1
    final["calldata"] = _hex(wire)
    _fail(final["expected"], "BadAuth")
    final["expected"]["slots"] = base["steps"][-2]["expected"]["slots"]
    case = dict(
        base=0,
        field="pair/b/sig",
        offset=offset,
        xor=1,
        expected=final["expected"],
        slhVerifications=base["slhVerifications"],
        mutationSlhVerifications=2,
    )
    shard.update(bases=[base], cases=[case], slhCases=1, slhVerifications=base["slhVerifications"])
    # The damaged control genuinely fails authentication. Restoring the bit reaches the unfunded CALL.
    g.validate(dict(base, id="vs-5-control", family="VS-5", spec=g.SPEC["VS-5"]))
    path, manifest, _ = _write_fixture(tmp_path / "vectors", shard)
    with pytest.raises(ValueError, match="declared BadAuth, oracle returned revert"):
        list(g.read_vectors(path.parent, manifest, "7"))


@pytest.mark.parametrize("field,delta", [("end", -1), ("end", 1), ("hash", 0), ("outcome", 0)])
def test_normative_codec_tuple(bank: g.Signer, tmp_path: Path, field: str, delta: int) -> None:
    doc = next(g.codec_vectors(g.Signer(g.DEFAULT_SEED, bank.backend), small=True))
    case = doc["cases"][0]
    assert case["parser"] == "pqPair" and case["expected"]["end"] == 15784
    doc.update(seed="7", cases=[case])
    # A suffix keeps both neighbouring cursor positions inside the wire.
    if delta == 1 and case["expected"]["end"] == len(raw(case["input"])):
        case["input"] += "00"
    g.validate(doc)
    expected = case["expected"]
    expected[field] = {"end": expected["end"] + delta, "hash": _hex(bytes(32)), "outcome": "BadEncoding"}[field]
    path, manifest, _ = _write_fixture(tmp_path / "vectors", doc)
    with pytest.raises(ValueError, match="expected codec result differs from the decoded tuple"):
        list(g.read_vectors(path.parent, manifest, "7"))


@pytest.mark.parametrize("field", ["slots", "events", "returndata"])
def test_normative_payment_observations(signed_payment: g.Doc, field: str) -> None:
    doc = json.loads(json.dumps(signed_payment))
    expected = doc["steps"][-1]["expected"]
    expected[field] = {"slots": doc["steps"][-2]["expected"]["slots"], "events": [], "returndata": "0x00"}[field]
    with pytest.raises(ValueError, match=rf"expected\.{field}: differs from oracle replay"):
        g.validate(doc)


def test_normative_rejected_codec_fields(bank: g.Signer) -> None:
    doc = next(g.codec_vectors(bank, small=True))
    for parser in g.PARSERS:
        case = dict(parser=parser, input="0x01", offset=1, mask=1)
        expected = dict(outcome="BadEncoding", end=0, hash=_hex(bytes(32)))
        doc["cases"] = [dict(case, expected=expected)]
        g.validate(doc)
        for change in (dict(end=1), dict(hash=_hex(w.word(1))), dict(outcome="success")):
            doc["cases"] = [dict(case, expected=expected | change)]
            with pytest.raises(ValueError, match="expected codec result differs from the decoded tuple"):
                g.validate(doc)


def test_unrotated_state_opens_no_commitment(native_history: g.Doc) -> None:
    doc = json.loads(json.dumps(native_history))
    birth, step = doc["steps"]
    account = raw(doc["world"]["account"])
    before = birth["expected"]["slots"].copy()
    # The birth writes ROTATED with the high bits of its commitment: that state is a valid synthetic start.
    assert int(before["state"], 16) & consts.ROTATED
    doc.update(pre=dict(slots=before, opening=step["curve"]["opening"], curveKeys=[1, 2, 3]), steps=[step])
    g.validate(doc)
    # Without ROTATED the same high bits open nothing, although the opening is the CREATE2 birth of the account.
    opening = g._opening(step["curve"]["opening"])
    init_hash = consts.init_hash(raw(doc["components"]["impl"]))
    assert account == commitment.create2_address(opening.c, init_hash)
    before["state"] = _hex(w.word(int(before["state"], 16) & ~consts.ROTATED))
    assert not commitment.check_commitment(int(before["state"], 16), opening.c, account, init_hash)
    # The synthetic start still pins the high bits, but the recipe can no longer declare its transport current.
    assert step["curve"]["transport"] == "current"
    with pytest.raises(ValueError, match=r"^curve\.transport: does not match the state before the step$"):
        g.validate(doc)
    with pytest.raises(ValueError, match=r"^curve\.transport: does not match the state before the step$"):
        g._curve(step["curve"], before, account)
    # Declared stale, the recipe is well formed and the oracle itself refuses the unrotated state on replay.
    step["curve"]["transport"] = "stale"
    g._curve(step["curve"], before, account)
    assert step["expected"]["outcome"] == "success"
    with pytest.raises(ValueError, match=r"^expected\.outcome: declared success, oracle returned BadConfig$"):
        g.validate(doc)
    step["expected"] = dict(outcome="BadConfig", slots=before, events=[], returndata=_hex(w.error("BadConfig")))
    assert g.validate(doc) is None


INFRASTRUCTURE_CALL = "^world.calls: a call to infrastructure is outside the corpus domain$"
ACCOUNT_DISPATCH = "^world.calls: a call into the account dispatch is outside the corpus domain$"


def _settle_last(doc: g.Doc, wire: bytes | None = None) -> None:
    """Fill the result of the last step from the independent replay of the declared world."""
    last = doc["steps"][-1]
    state, account = _world_state(doc, [] if wire is None else [wire])
    for step in doc["steps"][:-1]:
        data = raw(step["calldata"]) if "calldata" in step else g.curve_data(step["curve"], account, doc["chainId"])
        state, _ = _apply(state, doc, account, step["value"], data)
    if wire is None:
        wire = g.curve_data(last["curve"], account, doc["chainId"])
    _, last["expected"] = _apply(state, doc, account, last["value"], wire)


@pytest.mark.parametrize("role", ["impl", "entry", "p256Soft", "slhVerifier", "entrypoint", "sender_creator", "nick"])
def test_calls_to_infrastructure_are_outside_the_corpus_domain(native_history: g.Doc, role: str) -> None:
    doc = json.loads(json.dumps(native_history))
    addresses = doc["components"] | {kind: _hex(address) for address, kind in world.FIXED_KINDS.items()}
    target = raw(addresses[role])
    step = doc["steps"][-1]
    rollback = doc["steps"][-2]["expected"]["slots"]
    # The control pays an ordinary address from sufficient funds.
    doc["world"]["balance"] = 10
    step["curve"]["calls"] = _hex(w.calls_bytes(((w.RECIPIENT, 1, b""), (w.RECIPIENT, 2, b"\x00"))))
    _settle_last(doc)
    assert step["expected"]["outcome"] == "success"
    g.validate(doc)
    paid = json.loads(json.dumps(step["expected"]))
    for value in (0, 1):
        for calls in (
            ((target, value, b""),),
            ((target, value, b"\x00"),),
            ((w.RECIPIENT, 1, b""), (target, value, b"")),
            ((target, value, b""), (w.RECIPIENT, 1, b"")),
        ):
            step["curve"]["calls"] = _hex(w.calls_bytes(calls))
            # Neither the funds nor the declared outcome make the call acceptable.
            for balance in (0, 10):
                doc["world"]["balance"] = balance
                for outcome in ("success", *(err.value for err in g.ErrorCode)):
                    step["expected"] = json.loads(json.dumps(paid))
                    if outcome != "success":
                        _fail(step["expected"], outcome)
                        step["expected"]["slots"] = rollback.copy()
                    with pytest.raises(ValueError, match=INFRASTRUCTURE_CALL):
                        g.validate(doc)


def test_calls_into_the_account_dispatch_are_outside_the_corpus_domain(native_history: g.Doc, bank: g.Signer) -> None:
    doc = json.loads(json.dumps(native_history))
    account = raw(doc["world"]["account"])
    step = doc["steps"][-1]
    doc["world"]["balance"] = 10
    # Value sent to the account with empty calldata is received without dispatch (spec §7.1) and stays in the domain.
    step["curve"]["calls"] = _hex(w.calls_bytes(((account, 3, b""), (w.RECIPIENT, 1, b""))))
    _settle_last(doc)
    assert step["expected"]["outcome"] == "success"
    g.validate(doc)
    for data in (b"\x00", b"\xde\xad\xbe\xef", consts.ABI_STATE, consts.SEL_SPEND, consts.SEL_PUBLISH + bytes(4)):
        for value in (0, 1):
            for calls in (((account, value, data),), ((w.RECIPIENT, 1, b""), (account, value, data))):
                step["curve"]["calls"] = _hex(w.calls_bytes(calls))
                for balance in (0, 10):
                    doc["world"]["balance"] = balance
                    with pytest.raises(ValueError, match=ACCOUNT_DISPATCH):
                        g.validate(doc)

    # With PQ mode and the echo module installed, the dispatch of an unknown selector under LOCK is the case
    # the reader must not decide (spec §5.10): directly, and through the entry component.
    h = g.History(bank, "det", 3, bank.ids(3))
    h.step(g._batch([], h.tail("migra", h.cfg, module=g.MODULE, code=g.ECHO_HASH)))
    unknown = b"\xde\xad\xbe\xef"
    for calls, cause in (
        (((h.account, 0, unknown),), ACCOUNT_DISPATCH),
        (((g.ENTRY, 0, h.cfg.c + bytes(2) + unknown),), INFRASTRUCTURE_CALL),
    ):
        packet = h.tail("spend", h.cfg, calls=calls)
        pq = json.loads(json.dumps(h.document("VS-5", "nested")))
        pq["steps"].append(dict(pq["steps"][-1], calldata=_hex(packet.data)))
        _settle_last(pq, packet.data)
        with pytest.raises(ValueError, match=cause):
            g.validate(pq)
        # The same payload sent to an ordinary address is decided and accepted: the cause is the target alone.
        control = h.tail("spend", h.cfg, calls=((w.RECIPIENT, 0, unknown),))
        pq["steps"][-1]["calldata"] = _hex(control.data)
        _settle_last(pq, control.data)
        assert pq["steps"][-1]["expected"]["outcome"] == "success"
        g.validate(pq)


def test_normative_codec_tuple_for_every_parser(bank: g.Signer) -> None:
    doc = json.loads(g._json(next(g.codec_vectors(bank, small=True))))
    g.validate(doc)
    cause = "^expected codec result differs from the decoded tuple$"
    seen = set()
    for i, case in enumerate(doc["cases"]):
        expected = case["expected"]
        seen.add((case["parser"], expected["outcome"]))
        other = "BadEncoding" if expected["outcome"] == "success" else "success"
        changes = [dict(hash=_hex(w.word(i + 1))), dict(outcome=other)]
        changes += [dict(end=expected["end"] + delta) for delta in (-1, 1) if expected["end"] + delta >= 0]
        for change in changes:
            v = json.loads(json.dumps(doc))
            if change.get("end", 0) > len(raw(case["input"])):
                # A suffix keeps the moved cursor inside the input and changes no decoded field.
                v["cases"][i]["input"] += "00"
                g.validate(v)
            v["cases"][i]["expected"].update(change)
            with pytest.raises(ValueError, match=cause):
                g.validate(v)
    assert {parser for parser, _ in seen} == set(g.PARSERS)
    assert {outcome for _, outcome in seen} == {"success", "BadEncoding"}
