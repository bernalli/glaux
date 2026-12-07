# SPDX-License-Identifier: MIT
"""Read back synthetic possession vectors; never regenerate them in pytest."""

from __future__ import annotations

import functools
import hashlib
import importlib
import json
import re
from pathlib import Path

import pytest

from scripts.oracle.glaux_oracle import digest, k1, p256, slh, webauthn
from scripts.oracle.tests.world_support import vote_digest

ROOT = Path(__file__).resolve().parents[3]
CORPUS = ROOT / "test/birthpq-vectors"
K = digest.keccak


def unhex(value: str) -> bytes:
    """Decode the corpus's explicitly prefixed byte strings."""
    assert value.startswith("0x") and len(value) % 2 == 0
    return bytes.fromhex(value[2:])


def generator():
    """Load the generator only for the parser and independent OpenSSL backend."""
    assert (ROOT / "scripts/oracle/gen_birthpq.py").is_file()
    return importlib.import_module("scripts.oracle.gen_birthpq")


@functools.lru_cache(maxsize=1)
def corpus() -> dict[str, dict]:
    """Materialize compact files once; crypto checks consume the restored bytes."""
    return generator().load_corpus(CORPUS)


def read_document(path: Path) -> dict:
    """Read one validated, materialized on-disk document."""
    return corpus()[path.name]


def births() -> list[dict]:
    """Missing output is a failure, never a skipped or empty parametrization."""
    files = sorted(CORPUS.glob("a-*.json"))
    assert len(files) >= 31, "the complete birth corpus must be committed"
    return [read_document(path)["vector"] for path in files]


def corpus_inventory(directory: Path) -> tuple[dict[str, bytes], list[str]]:
    """Every regular file of the corpus directory by name, and the names of all its other entries."""
    assert directory.is_dir(), "the committed possession corpus is missing"
    entries = sorted(directory.iterdir())
    files = {p.name: p.read_bytes() for p in entries if p.is_file() and not p.is_symlink()}
    return files, [p.name for p in entries if p.name not in files]


def check_inventory(files: dict[str, bytes], others: list[str]) -> None:
    """Fail closed: SHA256SUMS lists exactly the other files, with their hashes, and nothing else exists."""
    assert not others, "the corpus directory holds a subdirectory or a link: " + ", ".join(others)
    assert "SHA256SUMS" in files, "SHA256SUMS is missing"
    text = files["SHA256SUMS"].decode("ascii")
    assert text.endswith("\n"), "SHA256SUMS must end with a line feed"
    listed: dict[str, str] = {}
    for line in text[:-1].split("\n"):
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-z0-9-]+\.json)", line)
        assert match is not None, "SHA256SUMS syntax"
        checksum, name = match.groups()
        assert name not in listed, "duplicate SHA256SUMS member: " + name
        listed[name] = checksum
    assert list(listed) == sorted(listed), "SHA256SUMS members are not sorted"
    difference = set(files) ^ (set(listed) | {"SHA256SUMS"})
    assert not difference, "inventory mismatch: " + ", ".join(sorted(difference))
    for name, checksum in listed.items():
        assert hashlib.sha256(files[name]).hexdigest() == checksum, "checksum mismatch: " + name


RESERVE_VOTE_TYPE = (
    b"GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,"
    b"bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
)
SPEND_VOTE_TYPE = (
    b"GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,"
    b"uint8 voterIndex,bytes32 voterSlotHash)"
)


def _typed(account, struct_hash):
    """The message of a kind-4 signature: a readable struct hash under the literal account domain."""
    domain = K(
        K(b"EIP712Domain(string name,string version,address verifyingContract)")
        + K(b"Glaux")
        + K(b"1")
        + bytes(12)
        + account
    )
    return K(b"\x19\x01" + domain + struct_hash)


def _declared_vote(key, index, account, operation, slot_hash, vote_type, vote_fields):
    """Check the declared seat and return what its key signs, before the rehash of a WebAuthn key.

    Kinds 1 to 3 sign the seat-bound vote on the operation digest. Kind 4 signs the readable vote struct:
    `vote_type` over `vote_fields`, the ABI words of the operation, followed by the seat.
    """
    assert key["index"] == index
    assert unhex(key["digest"]) == operation
    assert K(bytes([key["kind"]]) + unhex(key["key"])) == slot_hash
    if key["kind"] == 4:
        assert len(vote_fields) % 32 == 0
        struct_hash = K(K(vote_type) + vote_fields + index.to_bytes(32, "big") + slot_hash)
        assert unhex(key["vote"]) == struct_hash
        return _typed(account, struct_hash)
    vote = vote_digest(account, operation, index, slot_hash)
    assert unhex(key["vote"]) == vote
    return vote


def test_birthpq_inventory_is_exact() -> None:
    """Every file of the corpus directory is listed with its hash; no subdirectory and no unlisted file."""
    files, others = corpus_inventory(CORPUS)
    check_inventory(files, others)
    assert len(files) >= 2


@pytest.mark.parametrize(
    "case",
    [
        "corrupted-byte",
        "unlisted-json",
        "unlisted-other",
        "missing-member",
        "missing-sums",
        "empty-sums",
        "duplicate-line",
        "path-in-line",
        "uppercase-hash",
        "crlf",
        "no-final-newline",
        "unsorted",
        "subdirectory",
    ],
)
def test_birthpq_inventory_rejects(case: str) -> None:
    """One corrupted byte, one unlisted file or one malformed inventory line fails the inventory."""
    files, others = corpus_inventory(CORPUS)
    check_inventory(files, others)
    sums = files["SHA256SUMS"]
    lines = sums.splitlines(keepends=True)
    member = lines[0].decode("ascii").split("  ")[1].strip()
    changed = dict(files)
    if case == "corrupted-byte":
        changed[member] = bytes([files[member][0] ^ 1]) + files[member][1:]
    elif case == "unlisted-json":
        changed["unlisted.json"] = b"{}\n"
    elif case == "unlisted-other":
        changed["notes.txt"] = b"x"
    elif case == "missing-member":
        del changed[member]
    elif case == "missing-sums":
        del changed["SHA256SUMS"]
    elif case == "empty-sums":
        changed["SHA256SUMS"] = b""
    elif case == "duplicate-line":
        changed["SHA256SUMS"] = sums + lines[0]
    elif case == "path-in-line":
        changed["SHA256SUMS"] = sums + b"0" * 64 + b"  ../x.json\n"
    elif case == "uppercase-hash":
        changed["SHA256SUMS"] = sums.upper()
    elif case == "crlf":
        changed["SHA256SUMS"] = sums.replace(b"\n", b"\r\n")
    elif case == "no-final-newline":
        changed["SHA256SUMS"] = sums[:-1]
    elif case == "unsorted":
        changed["SHA256SUMS"] = b"".join(lines[1:2] + lines[0:1] + lines[2:])
    else:
        others = ["nested"]
    with pytest.raises(AssertionError):
        check_inventory(changed, others)


def test_birthpq_inventory_reads_the_directory(tmp_path: Path) -> None:
    """The directory reader reports subdirectories and unlisted files; they fail the inventory."""
    (tmp_path / "a.json").write_bytes(b"{}\n")
    (tmp_path / "SHA256SUMS").write_text(hashlib.sha256(b"{}\n").hexdigest() + "  a.json\n")
    check_inventory(*corpus_inventory(tmp_path))
    (tmp_path / "nested").mkdir()
    with pytest.raises(AssertionError, match="subdirectory"):
        check_inventory(*corpus_inventory(tmp_path))
    (tmp_path / "nested").rmdir()
    (tmp_path / "b.json").write_bytes(b"{}\n")
    with pytest.raises(AssertionError, match="inventory mismatch"):
        check_inventory(*corpus_inventory(tmp_path))


def test_birthpq_coverage() -> None:
    """Catch lost masks, key kinds and WebAuthn length endpoints."""
    rows = births()
    masks = {(v["n"], v["pqMask"]) for v in rows}
    assert {(n, mask) for n in (3, 4) for mask in range(1, 16)} <= masks
    assert any(v["birthLength"] == 41261 for v in rows)
    for n in (3, 4):
        assert {key["kind"] for v in rows if v["n"] == n for key in v["curves"]} == {1, 2, 3, 4}
    lengths = {
        (len(unhex(key["authenticatorData"])), len(unhex(key["fields"])))
        for v in rows
        for key in v["curves"]
        if key["kind"] == 2
    }
    assert {(37, 0), (255, 1966)} <= lengths


def test_birthpq_public_reconstruction_and_signatures() -> None:
    """Rebuild every byte and binding using only public fields and stored signatures."""
    g = generator()
    with g.OpenSSL() as ossl:
        for v in births():
            ids = [unhex(x) for x in v["keyIds"]]
            hashes = [K(bytes([key["kind"]]) + unhex(key["key"])) for key in v["curves"]]
            assert len({key["key"] for key in v["curves"]}) == v["n"]
            assert len(set(ids) - {bytes(32)}) == v["pqMask"].bit_count()
            assert hashes == [unhex(x) for x in v["slotHashes"]]
            root = (
                K(b"\x12" + v["pqEpoch"].to_bytes(4, "big") + b"".join(ids))
                if any(x != bytes(32) for x in ids)
                else bytes(32)
            )
            assert v["pqEpoch"] == int(v["pqMask"] != 0)
            assert unhex(v["salt"]) == bytes(32)
            x = K(b"\x11" + root + bytes(32))
            c = K(b"\x10" + bytes([v["n"]]) + b"".join(hashes) + x)
            clone = (
                bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73")
                + (0xA001).to_bytes(20, "big")
                + bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
            )
            account = K(b"\xff" + bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c") + c + K(clone))[12:]
            for name, expected in (("pqRoot", root), ("X", x), ("c", c), ("account", account)):
                assert unhex(v[name]) == expected
            segment = bytes([v["n"]]) + b"".join(hashes) + v["pqEpoch"].to_bytes(4, "big") + b"".join(ids) + bytes(32)
            for j, key in enumerate(v["curves"]):
                struct_hash = K(
                    K(b"GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
                    + c
                    + j.to_bytes(32, "big")
                    + hashes[j]
                )
                d = K(b"\x19\x00" + account + struct_hash)
                assert unhex(key["digest"]) == d
                raw = unhex(key["signature"])
                kind, public = key["kind"], unhex(key["key"])
                if kind == 2:
                    ad, fields = unhex(key["authenticatorData"]), unhex(key["fields"])
                    assert raw[:-64] == bytes([len(ad)]) + ad + len(fields).to_bytes(2, "big") + fields
                    d = webauthn.webauthn_message_hash(ad, webauthn.client_data_json(d, fields))
                if kind <= 2:
                    assert p256.verify(public, d, raw[-64:-32], raw[-32:])
                else:
                    if kind == 4:
                        # The seat signs the readable birth struct itself, not the blind envelope of `d`.
                        blind = _typed(account, K(K(b"GlauxAuthorize(bytes32 digest)") + d))
                        assert not k1.verify(public, blind, raw[:32], raw[32:])
                        d = _typed(account, struct_hash)
                    assert k1.verify(public, d, raw[:32], raw[32:])
                segment += bytes([kind]) + public + raw
            indices = [i for i, value in enumerate(ids) if value != bytes(32)]
            encoded = b"".join(unhex(q["encoded"]) for q in v["pqProofs"])
            assert len(g.parse_pq_proofs(encoded, indices)) == len(indices)
            for q in v["pqProofs"]:
                j, pk, sig = q["index"], unhex(q["pk"]), unhex(q["sig"])
                assert K(pk) == ids[j]
                d = K(
                    b"\x19\x00"
                    + account
                    + K(
                        K(b"GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
                        + c
                        + j.to_bytes(32, "big")
                        + ids[j]
                    )
                )
                assert d == unhex(q["digest"])
                assert slh.verify(pk, d, sig) and ossl.verify(pk, d, sig)
                assert unhex(q["encoded"]) == bytes([j]) + pk + sig
            segment += encoded
            assert unhex(v["birthSegment"]) == segment and v["birthLength"] == len(segment)
            assert unhex(v["entryCalldata"]) == c + len(segment).to_bytes(2, "big") + segment
            assert v["expected"] == "success"


@pytest.mark.parametrize(
    "variant", ["truncated", "index4", "duplicate", "decreasing", "pk31", "pk33", "sig7855", "sig7857"]
)
def test_birthpq_parser_rejects_malformed(variant: str) -> None:
    """Lengths of separate fields are checked before concatenation can hide them."""
    g = generator()
    q = {"index": 0, "pk": "0x" + bytes(32).hex(), "sig": "0x" + bytes(7856).hex()}
    if variant.startswith("pk"):
        q["pk"] = "0x" + bytes(int(variant[2:])).hex()
    elif variant.startswith("sig"):
        q["sig"] = "0x" + bytes(int(variant[3:])).hex()
    elif variant == "index4":
        q["index"] = 4
    if variant in {"pk31", "pk33", "sig7855", "sig7857", "index4"}:
        with pytest.raises(ValueError):
            g.encode_pq_proof(q)
        return
    raw = g.encode_pq_proof(q)
    if variant == "truncated":
        raw = raw[:-1]
        indices = [0]
    elif variant == "duplicate":
        raw += raw
        indices = [0, 1]
    else:
        raw = b"\x01" + raw[1:] + raw
        indices = [0, 1]
    with pytest.raises(ValueError):
        g.parse_pq_proofs(raw, indices)


def test_birthpq_negative_corpora() -> None:
    """Every stored negative changes the declared proof, retaining its valid birth."""
    g = generator()
    bases = {v["id"]: v for v in births()}
    files = sorted(CORPUS.glob("b-*.json"))
    assert len(files) == 3
    with g.OpenSSL() as ossl:
        for path in files:
            document = read_document(path)["vector"]
            base = bases[document["base"]]
            segment = unhex(base["birthSegment"])
            prefix_len = len(segment) - len(base["pqProofs"]) * 7889
            positions = [q["index"] for q in base["pqProofs"]]
            for row in document["cases"]:
                mutated = unhex(row["birthSegment"])
                assert mutated[:prefix_len] == segment[:prefix_len]
                parsed = g.parse_pq_proofs(mutated[prefix_len:], positions)
                for q, original in zip(parsed, base["pqProofs"], strict=True):
                    if q["index"] != row["index"]:
                        assert q["pk"] == original["pk"] and q["sig"] == original["sig"]
                        continue
                    pk, msg, sig = unhex(q["pk"]), unhex(original["digest"]), unhex(q["sig"])
                    assert (q["pk"] != original["pk"]) + (q["sig"] != original["sig"]) == 1
                    assert not slh.verify(pk, msg, sig) and not ossl.verify(pk, msg, sig)
                    details = row["details"]
                    if "signedDigest" in details:
                        signed, context = unhex(details["signedDigest"]), unhex(details["context"])
                        if details["mode"] == "Pure":
                            assert slh.verify(pk, signed, sig, context)
                            assert ossl.verify(pk, signed, sig, context)
                        else:
                            assert details["mode"] == "HashSLH-DSA-SHA2-256"
                            assert slh.hash_verify(pk, signed, sig, context)
                            assert ossl.verify(pk, signed, sig, context, "SHA2-256")
                assert row["expected"] == "BadAuth"
        grammar_files = sorted(CORPUS.glob("c-*.json"))
        assert len(grammar_files) == 3
        for path in grammar_files:
            doc = read_document(path)["vector"]
            base = bases[doc["base"]]
            positions = [q["index"] for q in base["pqProofs"]]
            offset = base["birthLength"] - 7889 * len(positions)
            for row in doc["cases"]:
                entry = unhex(row["entryCalldata"])
                size = int.from_bytes(entry[32:34], "big")
                segment = entry[34 : 34 + size]
                assert entry[:32] == unhex(base["c"])
                assert segment[:offset] == unhex(base["birthSegment"])[:offset]
                with pytest.raises(ValueError):
                    if size > len(entry) - 34:
                        raise ValueError("truncated Entry segment")
                    g.parse_pq_proofs(segment[offset:], positions)
                assert row["expected"] == "BadEncoding"


def test_birthpq_node_corpus() -> None:
    """A bit in each of the 491 nodes must independently invalidate each base proof."""
    g = generator()
    bases = {v["id"]: v for v in births()}
    files = sorted(CORPUS.glob("d-*.json"))
    assert len(files) == 3
    total = 0
    with g.OpenSSL() as ossl:
        for path in files:
            doc = read_document(path)["vector"]
            base = bases[doc["base"]]
            assert len(doc["proofs"]) == len(base["pqProofs"])
            for mutation, proof in zip(doc["proofs"], base["pqProofs"], strict=True):
                assert mutation["index"] == proof["index"]
                assert [row["offset"] for row in mutation["nodes"]] == list(range(0, 7856, 16))
                for row in mutation["nodes"]:
                    sig = bytearray(unhex(proof["sig"]))
                    assert row["xor"] == 1
                    sig[row["offset"]] ^= row["xor"]
                    pk, msg = unhex(proof["pk"]), unhex(proof["digest"])
                    assert not slh.verify(pk, msg, bytes(sig)) and not ossl.verify(pk, msg, bytes(sig))
                    assert row["pythonVerified"] is False and row["opensslVerified"] is False
                    total += 1
    assert total == 7 * 491


def test_birthpq_reserve_and_certificate_vectors() -> None:
    """Read transitions from disk, reconstruct roots/domains and verify every signature."""
    g = generator()
    files = sorted(CORPUS.glob("f-*.json")) + sorted(CORPUS.glob("g-*.json"))
    assert len(files) == 13
    with g.OpenSSL() as ossl:
        for path in files:
            v = read_document(path)["vector"]
            assert v["expected"] == "success"
            previous = None
            for block in v["blocks"]:
                before, after = block["before"], block["after"]
                if previous is not None:
                    assert before == previous
                previous = after
                old_ids, new_ids = [unhex(x) for x in block["V"]], [unhex(x) for x in block["W"]]
                assert len(old_ids) == len(new_ids) == 4
                assert len([x for x in new_ids if x != bytes(32)]) == len(set(new_ids) - {bytes(32)})
                assert after["pqEpoch"] == before["pqEpoch"] + 1

                def root(epoch, ids):
                    return (
                        K(b"\x12" + epoch.to_bytes(4, "big") + b"".join(ids))
                        if any(x != bytes(32) for x in ids)
                        else bytes(32)
                    )

                old_root, new_root = root(before["pqEpoch"], old_ids), root(after["pqEpoch"], new_ids)
                assert unhex(before["pqRoot"]) == old_root and unhex(after["pqRoot"]) == new_root
                account = unhex(v["account"])
                if v["family"] == "PQRESERVEKEY":
                    assert sum(x != bytes(32) for x in old_ids) < 2
                    assert all(x == bytes(32) or x == new_ids[i] for i, x in enumerate(old_ids))
                    required = [i for i in range(4) if old_ids[i] == bytes(32) and new_ids[i] != bytes(32)]
                    assert required and after["updateNonce"] == before["updateNonce"] + 1
                    config = digest.config_digest(account, after["updateNonce"], 4, 0, new_root, unhex(after["salt"]))
                    assert unhex(block["configDigest"]) == config
                    proofs = block["proofs"]
                    th = K(
                        b"GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,"
                        b"bytes32 newPqRoot,uint8 index,bytes32 keyId)"
                    )
                    expected_digests = [
                        K(
                            b"\x19\x00"
                            + account
                            + K(th + config + old_root + new_root + i.to_bytes(32, "big") + new_ids[i])
                        )
                        for i in required
                    ]
                else:
                    assert sum(x != bytes(32) for x in old_ids) >= 2 and sum(x != bytes(32) for x in new_ids) >= 2
                    required = [i for i in range(4) if new_ids[i] != bytes(32) and new_ids[i] not in old_ids]
                    assert before["updateNonce"] == after["updateNonce"] and before["salt"] == after["salt"]
                    proofs = block["proofs"]
                    th = K(b"GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)")
                    expected_digests = [
                        K(b"\x19\x00" + account + K(th + old_root + new_root + i.to_bytes(32, "big") + new_ids[i]))
                        for i in required
                    ]
                    pair = block["pqPair"]
                    assert len(pair) == 2 and pair[0]["index"] < pair[1]["index"]
                    pair_digest = digest.pqcert_digest(account, old_root, new_root)
                    for q in pair:
                        assert K(unhex(q["pk"])) == old_ids[q["index"]]
                        assert unhex(q["digest"]) == pair_digest
                        assert slh.verify(unhex(q["pk"]), pair_digest, unhex(q["sig"]))
                        assert ossl.verify(unhex(q["pk"]), pair_digest, unhex(q["sig"]))
                assert [q["index"] for q in proofs] == required
                for q, d in zip(proofs, expected_digests, strict=True):
                    assert K(unhex(q["pk"])) == new_ids[q["index"]] and unhex(q["digest"]) == d
                    assert slh.verify(unhex(q["pk"]), d, unhex(q["sig"])) and ossl.verify(
                        unhex(q["pk"]), d, unhex(q["sig"])
                    )
                for state in (before, after):
                    x = K(b"\x11" + unhex(state["pqRoot"]) + unhex(state["salt"]))
                    c = K(b"\x10" + bytes([v["n"]]) + b"".join(unhex(h) for h in v["slotHashes"]) + x)
                    assert unhex(state["commitment"]) == c
                assert unhex(block["encoded"]).endswith(b"".join(unhex(q["encoded"]) for q in proofs))
                if v["family"] == "PQRESERVEKEY":
                    opening = bytes([4 | (16 if v["n"] == 4 else 0)])
                    for i in range(v["n"]):
                        if i < 2:
                            key = block["curveSignatures"][i]
                            opening += bytes([key["kind"]]) + unhex(key["key"])
                        else:
                            opening += unhex(v["slotHashes"][i])
                    opening += K(b"\x11" + old_root + unhex(before["salt"]))
                    assert unhex(block["curveOpening"]) == opening
                    reserve_fields = (
                        after["updateNonce"].to_bytes(32, "big")
                        + old_root
                        + after["pqEpoch"].to_bytes(32, "big")
                        + K(b"".join(new_ids))
                        + unhex(after["salt"])
                    )
                    for i, key in enumerate(block["curveSignatures"]):
                        vote = _declared_vote(
                            key, i, account, config, unhex(v["slotHashes"][i]), RESERVE_VOTE_TYPE, reserve_fields
                        )
                        signature = unhex(key["signature"])
                        message = vote
                        if key["kind"] == 2:
                            message = webauthn.webauthn_message_hash(
                                unhex(key["authenticatorData"]), webauthn.client_data_json(vote, unhex(key["fields"]))
                            )
                        verify = p256.verify if key["kind"] <= 2 else k1.verify
                        assert verify(unhex(key["key"]), message, signature[-64:-32], signature[-32:])
                    expected = (
                        opening
                        + b"".join(unhex(q["signature"]) for q in block["curveSignatures"])
                        + b"\x04\x00"
                        + old_root
                        + unhex(before["salt"])
                        + unhex(after["salt"])
                        + before["pqEpoch"].to_bytes(4, "big")
                        + b"".join(old_ids)
                        + b"".join(new_ids)
                    )
                else:
                    opening = (
                        bytes([v["n"]])
                        + b"".join(unhex(h) for h in v["slotHashes"])
                        + before["pqEpoch"].to_bytes(4, "big")
                        + b"".join(old_ids)
                        + unhex(before["salt"])
                    )
                    assert unhex(block["certOpening"]) == opening
                    expected = opening + b"".join(new_ids) + b"".join(unhex(q["encoded"]) for q in block["pqPair"])
                expected += b"".join(unhex(q["encoded"]) for q in proofs)
                assert unhex(block["encoded"]) == expected
            assert v["after"] == ({**previous, "spendNonce": 1} if "spend" in v else previous)
            bodies = b"".join(unhex(block["encoded"]) for block in v["blocks"])
            if v["family"] == "PQCERTKEY":
                payload = K(b"glaux.pqCert")[:4] + bytes([len(v["blocks"])]) + bodies
            elif "spend" in v:
                spend = v["spend"]
                assert spend["calls"] == [] and spend["nonce"] == 0 and spend["expectedSpendNonce"] == 1
                d = digest.spend_digest(account, spend["chainId"], 0, spend["validUntil"], K(b""))
                assert unhex(spend["digest"]) == d
                signatures = spend["curveSignatures"]
                spend_fields = (
                    spend["chainId"].to_bytes(32, "big") + bytes(32) + spend["validUntil"].to_bytes(32, "big") + K(b"")
                )
                for i, key in enumerate(signatures):
                    vote = _declared_vote(key, i, account, d, unhex(v["slotHashes"][i]), SPEND_VOTE_TYPE, spend_fields)
                    sig = unhex(key["signature"])
                    message = vote
                    if key["kind"] == 2:
                        ad, fields = unhex(key["authenticatorData"]), unhex(key["fields"])
                        assert sig[:-64] == bytes([len(ad)]) + ad + len(fields).to_bytes(2, "big") + fields
                        message = webauthn.webauthn_message_hash(ad, webauthn.client_data_json(vote, fields))
                    verify = p256.verify if key["kind"] <= 2 else k1.verify
                    assert verify(unhex(key["key"]), message, sig[-64:-32], sig[-32:])
                opening = bytes([20])
                for i in range(v["n"]):
                    opening += (
                        (bytes([signatures[i]["kind"]]) + unhex(signatures[i]["key"]))
                        if i < 2
                        else unhex(v["slotHashes"][i])
                    )
                opening += K(b"\x11" + unhex(v["after"]["pqRoot"]) + unhex(v["after"]["salt"]))
                body = (
                    spend["validUntil"].to_bytes(5, "big")
                    + opening
                    + b"".join(unhex(q["signature"]) for q in signatures)
                    + b"\x00"
                )
                assert unhex(spend["body"]) == body
                payload = K(b"glaux.updateAndSpend")[:4] + b"\x02" + bodies + unhex(v["spend"]["body"])
            else:
                payload = K(b"glaux.config")[:4] + bodies
            assert unhex(v["payload"]) == payload


def test_birthpq_transition_negatives() -> None:
    """BadAuth mutates one signature; BadEncoding is rejected by the closed proof grammar."""
    g = generator()
    files = sorted(CORPUS.glob("h-*.json"))
    assert len(files) == 13
    with g.OpenSSL() as ossl:
        for path in files:
            doc = read_document(path)["vector"]
            base = read_document(CORPUS / doc["sourceFile"])["vector"]
            assert doc["cases"]
            assert {row.get("blockIndex", 0) for row in doc["cases"]} == set(range(len(base["blocks"])))
            for row in doc["cases"]:
                block = base["blocks"][row.get("blockIndex", 0)]
                prefix_length = len(unhex(block["encoded"])) - len(block["proofs"]) * 7889
                indices = [q["index"] for q in block["proofs"]]
                mutated = unhex(row["encodedBlock"])
                assert unhex(row["payload"]) == unhex(base["payload"]).replace(unhex(block["encoded"]), mutated, 1)
                assert mutated[:prefix_length] == unhex(block["encoded"])[:prefix_length]
                if row["expected"] == "BadEncoding":
                    final = unhex(base["payload"]).endswith(unhex(block["encoded"]))
                    assert final or row["mutation"] != "truncated", "only the last payload element can be truncated"
                    with pytest.raises(ValueError):
                        g.parse_pq_proofs(mutated[prefix_length:], indices)
                    continue
                assert row["expected"] == "BadAuth"
                parsed = g.parse_pq_proofs(mutated[prefix_length:], indices)
                for q, original in zip(parsed, block["proofs"], strict=True):
                    if q["index"] != row["index"]:
                        assert q["pk"] == original["pk"] and q["sig"] == original["sig"]
                        continue
                    assert q["pk"] == original["pk"]
                    pk, d, sig = unhex(q["pk"]), unhex(original["digest"]), unhex(q["sig"])
                    assert not slh.verify(pk, d, sig) and not ossl.verify(pk, d, sig)
                    signed = unhex(row["signedDigest"])
                    assert slh.verify(pk, signed, sig) and ossl.verify(pk, signed, sig)


def test_birthpq_flat_verifier_corpus() -> None:
    """Every flat record is independently verified, including every mutated node."""
    g = generator()
    path = CORPUS / "e-verifier.json"
    assert path.is_file()
    document = read_document(path)
    assert document["limitations"]
    rows = document["vector"]["cases"]
    expected_ids = set()
    for source in sorted(CORPUS.glob("a-*.json")):
        v = read_document(source)["vector"]
        expected_ids.update(f"a/{v['id']}/{q['index']}" for q in v["pqProofs"])
    for prefix in ("b", "h"):
        for source in sorted(CORPUS.glob(prefix + "-*.json")):
            v = read_document(source)["vector"]
            expected_ids.update(prefix + "/" + row["id"] for row in v["cases"] if row["expected"] == "BadAuth")
    for source in sorted(CORPUS.glob("d-*.json")):
        v = read_document(source)["vector"]
        for q in v["proofs"]:
            expected_ids.update(f"d/{v['base']}/{q['index']}/{row['offset']}" for row in q["nodes"])
    for prefix in ("f", "g"):
        for source in sorted(CORPUS.glob(prefix + "-*.json")):
            v = read_document(source)["vector"]
            for block in v["blocks"]:
                for collection in ("proofs", "pqPair"):
                    expected_ids.update(
                        f"{prefix}/{block['id']}/{collection}/{q['index']}" for q in block.get(collection, [])
                    )
    assert {row["id"] for row in rows} == expected_ids
    assert len({row["id"] for row in rows}) == len(rows)
    with g.OpenSSL() as ossl:
        for row in rows:
            pk, msg, ctx, sig = (unhex(row[k]) for k in ("pk", "msg", "ctx", "sig"))
            assert slh.verify(pk, msg, sig, ctx) is row["expected"]
            assert ossl.verify(pk, msg, sig, ctx) is row["expected"]


def test_compact_byte_catalog_roundtrip() -> None:
    """References, concatenation, slices and XOR reconstruct exact bytes."""
    g = generator()
    assert hasattr(g, "BytePool"), "compact byte catalog is required"
    pool = g.BytePool()
    original = bytes(range(64))
    reference = pool.add(original)
    assert pool.add(original) == reference
    changed = original[:16] + bytes([original[16] ^ 1]) + original[17:]
    mutation = pool.mutate(original, changed, "sig", xor_offset=16)
    combined = pool.add(b"prefix" + original + changed)
    reader = g.ByteReader(list(pool.entries.values()))
    assert reader.resolve(reference) == original
    assert reader.resolve(mutation) == changed
    assert reader.resolve(combined) == b"prefix" + original + changed
    assert sum("hex" in entry for entry in pool.entries.values()) <= 2


@pytest.mark.parametrize(
    "case",
    [
        "unknown",
        "duplicate",
        "offset-negative",
        "offset-past-end",
        "delete-past-end",
        "xor-at-end",
        "extra",
        "missing",
        "ref-extra",
        "slice-extra",
        "cycle",
        "wrong-id",
    ],
)
def test_compact_byte_catalog_rejects_malformed(case: str) -> None:
    """Malformed descriptors fail before crypto, including silent Python slice clipping."""
    g = generator()
    assert hasattr(g, "ByteReader"), "strict reference reader is required"
    data = bytes(range(64))
    identifier = "sha256:" + hashlib.sha256(data).hexdigest()
    base = {"id": identifier, "hex": "0x" + data.hex()}
    reference = {"ref": identifier}
    expression = {"base": identifier, "mutation": {"field": "sig", "offset": 1, "delete": 1, "insert": "0x00"}}
    entries = [base]
    if case == "unknown":
        expression["base"] = "missing"
    elif case == "duplicate":
        entries.append(dict(base))
    elif case == "offset-negative":
        expression["mutation"]["offset"] = -1
    elif case == "offset-past-end":
        expression["mutation"]["offset"] = 65
    elif case == "delete-past-end":
        expression["mutation"]["delete"] = 64
    elif case == "xor-at-end":
        expression["mutation"] = {"field": "sig", "offset": 64, "xor": 1}
    elif case == "extra":
        expression["mutation"]["extra"] = 0
    elif case == "missing":
        del expression["mutation"]["offset"]
    elif case == "ref-extra":
        expression = {**reference, "extra": 0}
    elif case == "slice-extra":
        expression = {**reference, "offset": 0, "length": 1, "extra": 0}
    elif case == "cycle":
        entries = [{"id": identifier, "parts": [reference]}]
    else:
        entries[0]["id"] = "sha256:" + "0" * 64
        expression = {"ref": entries[0]["id"]}
    with pytest.raises(ValueError):
        g.ByteReader(entries).resolve(expression)


def test_compact_corpus_budget_and_single_definitions() -> None:
    """The disk budget includes inventories; large literals are never repeated."""
    files = [p for p in CORPUS.iterdir() if p.is_file()]
    assert files and sum(p.stat().st_size for p in files) <= 10_000_000
    assert all(p.stat().st_size <= 3_000_000 for p in files)
    literals = set()

    def inspect(value):
        if isinstance(value, dict):
            for child in value.values():
                inspect(child)
        elif isinstance(value, list):
            for child in value:
                inspect(child)
        elif isinstance(value, str) and value.startswith("0x") and len(value) >= 66:
            assert value not in literals, "large byte string appears more than once"
            literals.add(value)

    for path in sorted(CORPUS.glob("*.json")):
        inspect(json.loads(path.read_text()))
    assert len(read_document(CORPUS / "e-verifier.json")["vector"]["cases"]) >= 3859
    metadata = read_document(CORPUS / "metadata.json")["vector"]
    assert metadata["counts"] == {"A": 33, "B": 90, "C": 24, "D": 3437, "F": 8, "G": 5, "H": 318, "E": 3859}


def test_compact_all_semantic_object_shapes_closed() -> None:
    """Missing and extra fields are rejected in each distinct nested schema shape."""
    import copy

    g = generator()
    seen = set()
    for name, doc in corpus().items():
        vector = doc["vector"]
        g.validate_vector(name, vector)

        def walk(value, path=()):
            if isinstance(value, dict):
                shape = (name[0], tuple(value), value.get("kind"), value.get("expected"))
                if shape not in seen:
                    seen.add(shape)
                    yield path, value
                for key, child in value.items():
                    yield from walk(child, (*path, key))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    yield from walk(child, (*path, index))

        for path, obj in walk(vector):
            for field in [*obj, None]:
                changed = copy.deepcopy(vector)
                target = changed
                for part in path:
                    target = target[part]
                if field is None:
                    target["unexpected"] = 1
                else:
                    del target[field]
                with pytest.raises((ValueError, KeyError)):
                    g.validate_vector(name, changed)


def test_compact_document_and_catalog_closed(tmp_path: Path) -> None:
    """On-disk reader rejects duplicate JSON keys and missing or extra envelope fields."""
    g = generator()
    doc = {"format": "glaux.birthpq/2", "limitations": g.LIMITATIONS, "vector": {"cases": []}}
    path = tmp_path / "e-verifier.json"
    path.write_text(json.dumps(doc))
    assert g.load_corpus(tmp_path)[path.name] == doc
    for field in [*doc, None]:
        changed = dict(doc)
        if field is None:
            changed["extra"] = 1
        else:
            del changed[field]
        path.write_text(json.dumps(changed))
        with pytest.raises(ValueError):
            g.load_corpus(tmp_path)
    path.write_text(json.dumps(doc)[:-1] + ',"vector":{"cases":[]}}')
    with pytest.raises(ValueError, match="duplicate JSON"):
        g.load_corpus(tmp_path)


def test_birthpq_curve_seed_derivation() -> None:
    """Reproduce BirthKit ABI seed derivation independently of the generator helper."""
    from eth_abi import encode

    for vector in births():
        for index, key in enumerate(vector["curves"]):
            kind = key["kind"]
            slot_seed = K(encode(["uint256", "uint256"], [int(vector["seed"], 16), index]))
            scalar = int.from_bytes(
                K(encode(["bytes32", "uint8", "uint256"], [K(b"glaux.birthkit.key"), kind, int.from_bytes(slot_seed)]))
            )
            scalar = scalar % ((p256.N if kind <= 2 else k1.N) - 1) + 1
            secret = scalar.to_bytes(32, "big")
            assert unhex(key["slotSeed"]) == slot_seed and unhex(key["sk"]) == secret
            public = p256.public_key(secret) if kind <= 2 else k1.address_of(secret)
            assert public == unhex(key["key"])
            assert K(bytes([kind]) + public) == unhex(vector["slotHashes"][index])


def test_compact_unknown_positive_base_rejected(tmp_path: Path) -> None:
    """A semantic base id is checked even when it has no byte reference."""
    g = generator()
    doc = {
        "format": "glaux.birthpq/2",
        "limitations": g.LIMITATIONS,
        "vector": {"base": "missing-positive", "cases": []},
    }
    (tmp_path / "b-unknown.json").write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="positive base"):
        g.load_corpus(tmp_path)


_DATA = bytes(range(64))
_ID = "sha256:" + hashlib.sha256(_DATA).hexdigest()
_ENTRY = {"id": _ID, "hex": "0x" + _DATA.hex()}


@pytest.mark.parametrize(
    "bounds",
    [
        {"offset": 60, "length": 5},
        {"offset": 65, "length": 0},
        {"offset": 0, "length": -1},
        {"offset": True, "length": 1},
        {"offset": 0, "length": "1"},
        {"offset": 1.0, "length": 1},
    ],
)
def test_compact_byte_catalog_rejects_malformed_slice(bounds: dict) -> None:
    """Slices never clip like Python slices and never take a non-integer bound."""
    with pytest.raises(ValueError):
        generator().ByteReader([_ENTRY]).resolve({"ref": _ID, **bounds})


@pytest.mark.parametrize(
    "mutation",
    [
        {"field": "sig", "offset": True, "delete": 1, "insert": "0x00"},
        {"field": "sig", "offset": 1, "delete": "1", "insert": "0x00"},
        {"field": "sig", "offset": 1, "delete": -1, "insert": "0x00"},
        {"field": "sig", "offset": 1, "delete": 1, "insert": 7},
        {"field": "sig", "offset": 1, "delete": 1, "insert": "0xAB"},
        {"field": "sig", "offset": 1, "delete": 1, "insert": "0xabc"},
        {"field": "sig", "offset": 1, "delete": 1, "insert": "ab"},
        {"field": "sig", "offset": 1, "delete": 1, "insert": {"ref": "sha256:" + "1" * 64}},
        {"field": "other", "offset": 1, "delete": 1, "insert": "0x00"},
        {"field": "sig", "offset": 1, "xor": 0},
        {"field": "sig", "offset": 1, "xor": 256},
        {"field": "sig", "offset": 1, "xor": True},
        {"field": "sig", "offset": -1, "xor": 1},
    ],
)
def test_compact_byte_catalog_rejects_malformed_mutation(mutation: dict) -> None:
    """Wrong types, out-of-range values, unknown fields and noncanonical literals fail before any use."""
    with pytest.raises(ValueError):
        generator().ByteReader([_ENTRY]).resolve({"base": _ID, "mutation": mutation})


@pytest.mark.parametrize(
    "entries",
    [
        [{"id": "md5:00", "hex": "0x00"}],
        [{"id": 5, "hex": "0x00"}],
        [{"id": _ID, "hex": "0x" + _DATA.hex().upper()}],
        [{"id": _ID, "parts": "0x00"}],
        [{"id": _ID, "parts": [1]}],
        ["entry"],
        [{"id": _ID, "parts": [{"ref": "sha256:" + "b" * 64}]}, {"id": "sha256:" + "b" * 64, "parts": [{"ref": _ID}]}],
        [{"id": _ID, "base": _ID, "mutation": {"field": "sig", "offset": 0, "xor": 1}}],
        [{"id": "sha256:" + hashlib.sha256(bytes(1_000_001)).hexdigest(), "hex": "0x" + bytes(1_000_001).hex()}],
    ],
)
def test_compact_byte_catalog_rejects_malformed_entry(entries: list) -> None:
    """Identifier syntax, entry types, reference cycles through two entries and oversized entries are rejected."""
    with pytest.raises(ValueError):
        reader = generator().ByteReader(entries)
        for identifier in reader.entries:
            reader.get(identifier)


def _verifier_row(identifier: str) -> dict:
    return {"id": identifier, "pk": "0x", "msg": "0x", "ctx": "0x", "sig": "0x", "expected": True}


def _birth(identifier: str) -> dict:
    keys = (
        "n pqMask seed curves slotHashes pqPublicKeys keyIds pqEpoch salt pqRoot X c account "
        "pqProofs birthSegment birthLength entryCalldata expected"
    ).split()
    return {"id": identifier, **{key: [] for key in keys}}


def _negative(identifier: str) -> dict:
    keys = "mutation expected spec index expectedDigest birthSegment entryCalldata pythonVerified opensslVerified"
    return {"id": identifier, "details": {"mutation": "pk only"}, **{key: "0x" for key in keys.split()}}


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"z-unknown.json": {"cases": []}}, "unknown corpus file"),
        ({"e-verifier.json": {"cases": {}}}, "expected array"),
        ({"e-verifier.json": {"cases": [_verifier_row("x"), _verifier_row("x")]}}, "duplicate verifier id"),
        ({"b-x.json": {"base": "x", "cases": [_negative("x/0"), _negative("x/0")]}}, "duplicate case id"),
        ({"a-x.json": _birth("x"), "a-y.json": _birth("x")}, "duplicate positive id"),
        ({"a-x.json": _birth("x"), "h-x.json": {"sourceFile": "f-x.json", "base": "x", "cases": []}}, "source file"),
        ({"a-x.json": _birth("x"), "d-x.json": {"base": "y", "proofs": []}}, "positive base"),
    ],
)
def test_compact_documents_reject_duplicates_and_unknown_members(tmp_path: Path, files: dict, message: str) -> None:
    """Duplicate semantic ids, unknown members and wrong containers are rejected by the on-disk reader."""
    g = generator()
    for name, vector in files.items():
        document = {"format": "glaux.birthpq/2", "limitations": g.LIMITATIONS, "vector": vector}
        (tmp_path / name).write_text(json.dumps(document))
    with pytest.raises(ValueError, match=message):
        g.load_corpus(tmp_path)


@pytest.mark.parametrize("text", ["[]", '{"format":"glaux.birthpq/2","limitations":[],"vector":{"cases":[]}}', "{"])
def test_compact_document_rejects_malformed_envelope(tmp_path: Path, text: str) -> None:
    """A non-object document, altered limitations and truncated JSON are rejected."""
    (tmp_path / "e-verifier.json").write_text(text)
    with pytest.raises(ValueError):
        generator().load_corpus(tmp_path)
