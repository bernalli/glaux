# SPDX-License-Identifier: MIT
"""Wire-field and rejection parity for the four PQ selectors (spec §5.6)."""

import itertools
import json
import os
import subprocess
import sys
from collections import Counter
from dataclasses import fields, is_dataclass
from pathlib import Path

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle.encoding import (
    parse_operation,
    parse_pq_opening,
    parse_pq_pair,
    parse_pq_proofs,
    parse_pq_sig,
)
from scripts.oracle.glaux_oracle.errors import GlauxError
from scripts.oracle.tests import pq_ops_spec_decoder as spec
from scripts.oracle.tests import world_support as w

ROOT = Path(__file__).resolve().parents[3]
SELECTORS = (spec.CERT, spec.MIGRA, spec.SPEND, spec.MODULE)
CONTEXT_SELECTORS = {keccak(text="glaux.publishConfig")[:4]: "publishConfig", bytes.fromhex("deadbeef"): "forwarded"}
ANY = object()
BAD = "BadEncoding"


def wire_fields(value):
    """Project public results onto wire fields and the new-position mask (spec §5.6)."""
    if is_dataclass(value):
        return {
            f.name: wire_fields(getattr(value, f.name)) for f in fields(value) if f.name not in ("pq_root", "c", "x")
        }
    if isinstance(value, tuple):
        return tuple(map(wire_fields, value))
    return value


def parity(wire, mode=False, expected=ANY, *, label="", v04=False):
    try:
        actual = spec.decode(wire, mode_pq=mode, v04=v04)
    except spec.BadEncoding:
        actual = BAD

    if wire[:4] not in SELECTORS:
        # The public dispatcher raises ValueError before entering an operation grammar.
        with pytest.raises(ValueError):
            parse_operation(wire, mode_pq=mode, v04=v04)
        assert actual == BAD, label
        other = BAD
    else:
        try:
            other = wire_fields(parse_operation(wire, mode_pq=mode, v04=v04))
        except GlauxError as exc:
            other = exc.code.value
    outcome = actual if isinstance(actual, str) else "success"
    oracle_outcome = other if isinstance(other, str) else "success"
    assert outcome == oracle_outcome, (label, "spec", outcome, "oracle", oracle_outcome)
    if expected is not ANY:
        assert outcome == expected, label
    assert actual == other, label
    return actual


ZERO = bytes(32)
KEYS = tuple(bytes([i]) * 32 for i in (1, 2, 3, 4))
ADDR = bytes(range(20))
HASH = bytes(range(32))
UNTIL = bytes.fromhex("0102030405")


def opening(keys=KEYS, epoch=1, *, slots=0):
    pq = epoch.to_bytes(4, "big") + b"".join(keys)
    if slots:
        return bytes([slots]) + b"".join(KEYS[:slots]) + pq + HASH
    return pq


def leg(i):
    return bytes([i]) + bytes([32 + i]) * 32 + bytes([64 + i]) * 7856


A, B = leg(0), leg(1)
PAIR = A + B
MODULE_FIELDS = ADDR + HASH + ZERO
TAIL = opening() + MODULE_FIELDS + PAIR
CALL = ADDR + b"\x02\x12\x34" + bytes.fromhex("01020304000003") + b"abc"


def certificate(mode, new_keys=KEYS, proofs=b"", *, old_keys=KEYS):
    return opening(old_keys, slots=0 if mode else 3) + b"".join(new_keys) + PAIR + proofs


def batch(selector, blocks):
    return selector + bytes([len(blocks)]) + b"".join(blocks) + (TAIL if selector == spec.MIGRA else b"")


def contexts():
    new_keys = (HASH, *KEYS[1:])
    return (
        (batch(spec.CERT, [certificate(False, new_keys, A)]), False),
        (batch(spec.CERT, [certificate(True, new_keys, A)]), True),
        (batch(spec.MIGRA, [certificate(True, new_keys, A)]), False),
        (spec.SPEND + UNTIL + opening() + PAIR + b"\x01" + CALL, True),
        (spec.MODULE + TAIL, True),
    )


@pytest.mark.parametrize("context", range(5))
def test_every_prefix_and_suffix(context):
    """Every proper prefix, and trailing data of different widths (spec §5.6)."""
    wire, mode = contexts()[context]
    parity(wire, mode, "success")
    for end in range(len(wire)):
        parity(wire[:end], mode, BAD, label=end)
    for extra in (b"\x00", b"\xff", HASH, A):
        parity(wire + extra, mode, BAD)


def pair_locations():
    for wire, mode in contexts():
        start = 0
        while (start := wire.find(PAIR, start)) >= 0:
            yield wire, mode, start
            start += len(PAIR)


def test_pair_indices_and_opaque_signatures():
    """All index bytes on both legs, including equal and descending pairs (spec §5.6, §6.2)."""
    for wire, mode, start in pair_locations():
        prefix, suffix = wire[:start], wire[start + len(PAIR) :]
        for a, b in itertools.product(range(4), repeat=2):
            parity(prefix + leg(a) + leg(b) + suffix, mode, "success")
        for index in range(4, 256):
            for offset in (start, start + len(A)):
                parity(wire[:offset] + bytes([index]) + wire[offset + 1 :], mode, BAD)
        # Keys and signatures carry no domain, context or signing-mode tag.
        parity(prefix + A[:1] + B[1:] + B[:1] + A[1:] + suffix, mode, "success")
        # A signature one byte short or long shifts every later field (spec §11.1).
        for end in (start + len(A), start + len(PAIR)):
            parity(wire[: end - 1] + wire[end:], mode, BAD)
            for extra in (b"\x00", b"\xff"):
                parity(wire[:end] + extra + wire[end:], mode, BAD)


@pytest.mark.parametrize("selector,mode", [(spec.CERT, False), (spec.CERT, True), (spec.MIGRA, True)])
def test_chain_counts_and_opening_modes(selector, mode):
    block = certificate(mode)
    for count in range(5):
        expected = BAD if selector == spec.CERT and count == 0 else "success"
        parity(batch(selector, [block] * count), mode, expected)
    tail = TAIL if selector == spec.MIGRA else b""
    for count in range(5, 256):
        parity(selector + bytes([count]) + block * count + tail, mode, BAD)
    for count in (1, 3, 4):
        parity(selector + bytes([count]) + block * 2 + tail, mode, BAD)
    parity(batch(selector, [certificate(not mode)]), mode, BAD)
    if not mode:
        for n in range(256):
            candidate = opening(slots=4) + b"".join(KEYS) + PAIR
            parity(batch(selector, [bytes([n]) + candidate[1:]]), mode, "success" if n == 4 else BAD)


@pytest.mark.parametrize("selector,mode", [(spec.CERT, False), (spec.CERT, True), (spec.MIGRA, True)])
def test_new_key_proofs_and_chain_order(selector, mode):
    for mask in range(16):
        positions = [i for i in range(4) if mask & (1 << i)]
        keys = tuple(bytes([16 + i]) * 32 if i in positions else KEYS[(i + 1) % 4] for i in range(4))
        proofs = [leg(i) for i in positions]
        block = certificate(mode, keys, b"".join(proofs))
        result = parity(batch(selector, [block]), mode, "success")
        assert result["certificates"][0]["new_mask"] == mask
        for pos, index in enumerate(positions):
            for replacement in ([], [proofs[pos]] * 2):
                changed = proofs[:pos] + replacement + proofs[pos + 1 :]
                parity(batch(selector, [certificate(mode, keys, b"".join(changed))]), mode, BAD)
            for wrong in range(256):
                if wrong != index:
                    changed = proofs.copy()
                    changed[pos] = bytes([wrong]) + changed[pos][1:]
                    parity(batch(selector, [certificate(mode, keys, b"".join(changed))]), mode, BAD)
        if len(proofs) > 1:
            parity(batch(selector, [certificate(mode, keys, b"".join(reversed(proofs)))]), mode, BAD)
        parity(batch(selector, [block + A]), mode, BAD)

    moved = certificate(mode, tuple(reversed(KEYS)))
    removed = certificate(mode, (ZERO, *KEYS[1:]))
    restored = certificate(mode, KEYS, A, old_keys=(ZERO, *KEYS[1:]))
    for blocks in ([moved, moved], [removed, restored], [restored, removed], [removed, restored] * 2):
        parity(batch(selector, blocks), mode, "success")
    duplicate = (HASH, HASH, *KEYS[2:])
    parity(batch(selector, [certificate(mode, duplicate, A + B)]), mode, "success")
    parity(batch(selector, [certificate(mode, duplicate, A + A)]), mode, BAD)
    # An extra proof before the next opening is parsed in that following context.
    parity(batch(selector, [moved + A, removed]), mode, BAD)


def test_opening_epoch_and_module_fields():
    for keys, epoch in itertools.product((KEYS, (ZERO,) * 4), (0, 1, 0xFFFFFFFF)):
        expected = "success" if bool(epoch) == (keys == KEYS) else BAD
        pq = opening(keys, epoch)
        for selector, mode in ((spec.CERT, False), (spec.CERT, True), (spec.MIGRA, True)):
            op = opening(keys, epoch, slots=0 if mode else 3)
            parity(batch(selector, [op + b"".join(keys) + PAIR]), mode, expected)
        parity(spec.SPEND + UNTIL + pq + PAIR + b"\x00", expected=expected)
        parity(spec.MODULE + pq + MODULE_FIELDS + PAIR, expected=expected)
        parity(spec.MIGRA + b"\x00" + pq + MODULE_FIELDS + PAIR, expected=expected)
    for selector in (spec.MIGRA, spec.MODULE):
        prefix = selector + (b"\x00" if selector == spec.MIGRA else b"") + opening()
        for module, code_hash in itertools.product((ADDR, bytes(20)), (HASH, ZERO)):
            parity(prefix + module + code_hash + ZERO + PAIR, expected="success")
        for width in (0, 1, 31):
            parity(prefix + ADDR + HASH[:width] + PAIR, expected=BAD)
        parity(prefix + ADDR + A + bytes([255]) + B[1:], expected=BAD)


def test_spend_calls():
    prefix = spec.SPEND + UNTIL + opening() + PAIR
    for count in (0, 1, 2, 255):
        parsed = parity(prefix + bytes([count]) + CALL * count, expected="success")
        assert len(parsed["calls"]["calls"]) == count
    for count in (0, 2, 255):
        parity(prefix + bytes([count]) + CALL, expected=BAD)
    for n in range(256):
        value = b"\xff" * n
        suffix = bytes.fromhex("ffffffff000001ab")
        wire = prefix + b"\x01" + ADDR + bytes([n]) + value + suffix
        parity(wire, expected="success" if n <= 32 else BAD)
        if 0 < n <= 32:
            parity(prefix + b"\x01" + ADDR + bytes([n, 0]) + value[1:] + suffix, expected=BAD)
    for gas, size in itertools.product((0, 1, 0xFFFFFFFF), (0, 1, 2, 0xFFFFFF)):
        wire = prefix + b"\x01" + ADDR + b"\x00" + gas.to_bytes(4, "big") + size.to_bytes(3, "big") + b"X"
        parity(wire, expected="success" if gas and size == 1 else BAD)


def test_spend_deadline():
    """Every five-byte validUntil is grammatical, zero included (spec §5.6, §7.8, §11.1)."""
    for until in (0, 1, 999, 1000, 0xFFFFFFFFFF):
        wire = spec.SPEND + until.to_bytes(5, "big") + opening() + PAIR + b"\x00"
        parsed = parity(wire, True, "success", label=f"validUntil={until}")
        assert parsed["valid_until"] == until


def test_zero_deadline_expires_after_exact_consumption():
    """The account refuses a zero validUntil as Expired: after the grammar, before the root (spec §7.8, §11.1)."""
    cfg = w.Config(key_ids=KEYS, pq_epoch=1)
    pre = w.make_world(cfg, state=w.pq_state(cfg, mode_pq=True, rotated=True))
    current, stale = (opening(epoch=epoch) + PAIR + b"\x00" for epoch in (1, 2))
    # The clock reads 1000. The opaque pair fails authentication before any signature check (spec §6.2).
    ladder = (
        (0, current, "Expired"),
        (0, stale, "Expired"),
        (999, current, "Expired"),
        (1000, stale, "BadConfig"),
        (1000, current, "BadAuth"),
        (0xFFFFFFFFFF, current, "BadAuth"),
    )
    for until, body, error in ladder:
        wire = spec.SPEND + until.to_bytes(5, "big") + body
        parity(wire, True, "success", label=f"validUntil={until}")
        w.assert_revert(w.run(pre, wire), pre, error)
    zero = spec.SPEND + bytes(5) + current
    for malformed in (zero + b"\x00", zero[:-1]):
        parity(malformed, True, BAD)
        w.assert_revert(w.run(pre, malformed), pre, "BadEncoding")


def test_replays_and_operation_mode():
    """A replay or an operation in the wrong account state can still have valid wire fields (spec §7.7–§7.8)."""
    migrate = batch(spec.MIGRA, [])
    spend = spec.SPEND + UNTIL + opening() + PAIR + b"\x00"
    module = spec.MODULE + TAIL
    for wire in (migrate, spend, module):
        assert parity(wire, False, "success") == parity(wire, True, "success")
    for mode in (False, True):
        old = opening(KEYS, 0xFFFFFFFF, slots=0 if mode else 4)
        cert = batch(spec.CERT, [old + b"".join((ZERO,) * 4) + PAIR])
        parity(cert, mode, "success")


def unhex(value):
    assert value.startswith("0x")
    return bytes.fromhex(value[2:])


def codec_hash(kind, parsed, end):
    """Check the corpus ABI snapshot of the successfully consumed element."""
    sig_type = "(uint8,bytes32,bytes,uint256)"

    def signature(proof, stop):
        return proof["index"], proof["pk"], proof["sig"], stop

    if kind == "pqSig":
        typ, value = sig_type, signature(parsed, end)
    elif kind == "pqPair":
        typ = f"({sig_type},{sig_type},uint256)"
        value = (signature(parsed["a"], end - len(B)), signature(parsed["b"], end), end)
    elif kind == "pqProofList":
        typ = f"({sig_type}[],uint256)"
        value = ([signature(p, end - (len(parsed) - i - 1) * len(A)) for i, p in enumerate(parsed)], end)
    elif kind == "pqOpening":
        epoch, ids = parsed["pq_epoch"], parsed["key_ids"]
        root = keccak(b"\x12" + epoch.to_bytes(4, "big") + b"".join(ids)) if epoch else ZERO
        typ, value = "(uint32,bytes32[4],bytes32,uint256)", (epoch, ids, root, end)
    else:
        typ, value = "(uint256,uint256)", (parsed, end)
    return keccak(encode([typ], [value]))


def codec_case(case):
    wire, at, mask = unhex(case["input"]), case["offset"], case["mask"]
    kind, expected = case["parser"], case["expected"]
    primitives = {
        "pqOpening": (spec.Reader.pq_opening, parse_pq_opening),
        "pqPair": (spec.Reader.pair, parse_pq_pair),
        "pqSig": (spec.Reader.signature, parse_pq_sig),
        "pqProofList": (
            lambda r: r.proofs(i for i in range(4) if mask >> i & 1),
            lambda data, offset: parse_pq_proofs(data, offset, mask),
        ),
    }
    scalar = kind in ("kMigra", "kPqCert")
    try:
        reader = spec.Reader(wire, at)
        value = reader.count(int(kind == "kPqCert")) if scalar else primitives[kind][0](reader)
        result = value, reader.offset
    except spec.BadEncoding:
        result = BAD
    if scalar:
        # The count has no standalone public reader. Supply a complete body for any legal count.
        selector = spec.CERT if kind == "kPqCert" else spec.MIGRA
        octet = wire[at : at + 1]
        count = int.from_bytes(octet, "big")
        payload = selector + octet
        if octet:
            payload += certificate(True) * min(count, 4) + (TAIL if selector == spec.MIGRA else b"")
        try:
            parsed = parse_operation(payload, mode_pq=True)
            other = len(parsed.certificates), at + 1
        except GlauxError as exc:
            other = exc.code.value
    else:
        try:
            parsed, end = primitives[kind][1](wire, at)
            other = wire_fields(parsed), end
        except GlauxError as exc:
            other = exc.code.value
    assert result == other
    if result == BAD:
        assert expected == dict(outcome=BAD, end=0, hash="0x" + ZERO.hex())
    else:
        value, end = result
        assert expected == dict(outcome="success", end=end, hash="0x" + codec_hash(kind, value, end).hex())


def mode_from(slots):
    return bool(int(slots["state"], 16) & (1 << 56))


def history(vector, counts):
    slots = vector.get("pre", {}).get("slots")
    for step in vector["steps"]:
        mode = mode_from(slots) if slots is not None else False
        if step["kind"] == "pq":
            wire = unhex(step["calldata"])
            if wire[:4] in SELECTORS:
                counts[wire[:4]] += 1
                expected = "success" if step["expected"]["outcome"] == "success" else ANY
                parity(wire, mode, expected, label=vector["id"], v04=True)
            else:
                assert wire[:4] in CONTEXT_SELECTORS, vector["id"]
                counts[CONTEXT_SELECTORS[wire[:4]]] += 1
        slots = step["expected"]["slots"]
    return mode


def check_file(document, counts):
    if document.get("family") == "VS-14":
        assert document.keys() == {"id", "family", "spec", "slhVerifications", "types", "externalTypes", "upgrade"}
        counts["signature_type_catalogs"] += 1
    elif "steps" in document:
        history(document, counts)
    elif "bases" in document:
        controls = []
        for base in document["bases"]:
            mode = history(base, counts)
            last = base["steps"][-1]
            assert last["kind"] == "pq"
            controls.append((unhex(last["calldata"]), mode))
        for index, case in enumerate(document["cases"]):
            wire, mode = controls[case["base"]]
            i = case["offset"]
            changed = wire[:i] + bytes([wire[i] ^ case["xor"]]) + wire[i + 1 :]
            expected = "success" if case["expected"]["outcome"] == "success" and changed[:4] in SELECTORS else ANY
            parity(changed, mode, expected, label=(document["id"], index), v04=True)
            counts["mutations"] += 1
    elif "cases" in document:
        for index, case in enumerate(document["cases"]):
            with_case = (document["id"], index, case["parser"])
            try:
                codec_case(case)
            except AssertionError as exc:
                raise AssertionError(with_case) from exc
            counts["elements"] += 1
    else:
        pytest.fail(f"{document.get('id')!r} (family {document.get('family')!r}) has no steps, bases or cases")


def test_verified_corpus(tmp_path):
    """Generate a small corpus or verify the directory in GLAUX_PQ_CORPUS against the committed manifest."""
    directory = os.environ.get("GLAUX_PQ_CORPUS")
    generator = [sys.executable, "-B", str(ROOT / "scripts/oracle/gen_pqb_vectors.py")]
    if directory is None:
        corpus = tmp_path / "vectors"
        manifest = tmp_path / "PQB-MANIFEST.json"
        refs = ["--seed", "7", "--manifest", str(manifest), "--pins", str(tmp_path / "PqbVectorPins.sol")]
        subprocess.run([*generator, "--small", "--out", str(corpus), *refs], check=True)
    else:
        corpus = Path(directory).resolve(strict=True)
        manifest = ROOT / "test/vectors/pqb/PQB-MANIFEST.json"
        refs = ["--seed", "account-pq-1", "--manifest", str(manifest)]
    subprocess.run([*generator, "--verify", str(corpus), *refs], check=True)
    entries = json.loads(manifest.read_bytes())["files"]
    counts = Counter()
    for item in sorted(entries, key=lambda item: item["path"]):
        document = json.loads((corpus / item["path"]).read_bytes())
        check_file(document, counts)
    assert all(counts[key] for key in (*SELECTORS, "mutations", "elements"))
    assert counts["signature_type_catalogs"] == 1
    print(
        f"{len(entries)} verified files, {sum(counts[s] for s in SELECTORS)} PQ steps, "
        f"{counts['mutations']} mutations, {counts['elements']} codec cases, "
        f"{counts['forwarded']} forwarded calls, {counts['publishConfig']} publications"
    )
