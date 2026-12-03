# SPDX-License-Identifier: MIT
"""Compare complete payloads, including the neighbours of every mutated batch element.

Parity with the oracle decoder is not independent on two boundaries that both decoders take from the same interface
document: validUntil is not checked by this decoder, and the slot index rule that depends on n is left to applyUpdate.
Those two boundaries are covered by the machine and contract tests, not by this parity.
"""

import itertools
import random
from dataclasses import asdict

import pytest

from scripts.oracle.glaux_oracle import encoding, slh
from scripts.oracle.glaux_oracle.errors import GlauxError
from scripts.oracle.tests import birth_support, world_support
from scripts.oracle.tests import birthpq_spec_decoder as spec
from scripts.oracle.tests.test_birthpq_vectors import corpus, unhex


def oracle_entry(wire):
    result, end = encoding.parse_entry_prefix(wire, 0)
    assert result.account_data_offset == end
    return result


def parity(wire, expected=None, *, entry=False, mode_pq=False):
    try:
        fields = spec.entry(wire) if entry else spec.decode(wire, mode_pq=mode_pq)
    except spec.Rejection as error:
        fields = error.args[0]
    try:
        parsed = oracle_entry(wire) if entry else encoding.parse_operation(wire, mode_pq=mode_pq)
        other = asdict(parsed)
    except GlauxError as error:
        other = error.code.value
    assert fields == other
    assert (fields if isinstance(fields, str) else None) == expected
    return fields


def test_birthpq_committed_payloads():
    """Spec lines 1258-1266, 1381-1387, 1673-1675, 2271-2277. Exercise the full A/B/C/F/G/H wires."""
    counts = dict.fromkeys("abcfgh", 0)
    for filename, document in corpus().items():
        section = filename.split("-")[0]
        if section not in counts:
            continue
        vector = document["vector"]
        for row in vector.get("cases", [vector]):
            expected = "BadEncoding" if row["expected"] == "BadEncoding" else None
            if section in ("a", "b", "c"):
                parity(unhex(row["entryCalldata"]), expected, entry=True)
                # A birthLen mutation changes only the Entry envelope.
                segment_error = None if row.get("mutation", "").startswith("birthlen-") else expected
                parity(spec.INIT + unhex(row["birthSegment"]), segment_error)
            else:
                parity(unhex(row["payload"]), expected)
            counts[section] += 1
    assert counts == dict(a=33, b=90, c=24, f=8, g=5, h=318)


@pytest.mark.parametrize("n", (3, 4))
def test_birthpq_generated_fields(n):
    """Spec lines 1253, 1256-1262, 3377-3382. Sweep all kind tuples, all masks, variable-width bounds."""
    rng = random.Random(0xB17_2026 + n)
    for seq, kinds in enumerate(itertools.product(range(1, 5), repeat=n)):
        for pattern in range(16):
            ad = (37, 255, rng.randint(37, 255))[(seq + pattern) % 3]
            cf = (0, 1966, rng.randint(1, 1965))[(seq + pattern) % 3]
            body = birth_support.grammar_birth(n, pattern, kinds, ad_len=ad, cf_len=cf)
            parsed = parity(spec.INIT + body)["segment"]
            assert parsed["pq_mask"] == pattern
            assert tuple(c["kind"] for c in parsed["curve_proofs"]) == kinds


@pytest.mark.parametrize(
    "filename",
    [
        "a-n4-mask1111-maximum.json",
        "f-reserve-batch-0-1-2.json",
        "g-certificate-batch.json",
        "f-reserve-0-to-1-n3.json",
    ],
)
def test_birthpq_every_cut_and_trailing_bytes(filename):
    """Spec lines 1242-1244, 3013-3017, 3380-3382. Every proper body prefix fails, including inner boundaries."""
    v = corpus()[filename]["vector"]
    wire = spec.INIT + unhex(v["birthSegment"]) if "birthSegment" in v else unhex(v["payload"])
    parity(wire)
    for end in range(4, len(wire)):
        parity(wire[:end], "BadEncoding")
    for suffix in (b"\x00", b"\xff" * 17, bytes(spec.PQ_SIZE)):
        parity(wire + suffix, "BadEncoding")


def test_birthpq_field_domains():
    """Spec lines 1253-1258, 3013-3043. Mutate width tags, epoch canonicality, hdr, counts and proof indices."""
    body = birth_support.grammar_birth(3, 8, (2, 3, 4))
    start = 261  # n + three slot hashes + epoch + four IDs + salt
    for offset, width, values in (
        (0, 1, [0, 1, 2, 5, 255]),
        (97, 4, [0]),
        (start, 1, [0, 5, 255]),
        (len(body) - spec.PQ_SIZE, 1, [0, 1, 2, *range(4, 256)]),
    ):
        for value in values:
            parity(spec.INIT + body[:offset] + value.to_bytes(width, "big") + body[offset + width :], "BadEncoding")
    empty = birth_support.grammar_birth(3, 0)
    for ad_len, cf_len in ((0, 0), (36, 0), (37, 1967), (37, 65535)):
        malformed = birth_support.grammar_birth(3, 8, (2, 3, 4), ad_len=ad_len, cf_len=cf_len)
        parity(spec.INIT + malformed, "BadEncoding")
    parity(spec.INIT + empty[:97] + (1).to_bytes(4, "big") + empty[101:], "BadEncoding")
    for epoch in (2, 2**32 - 1):  # Grammatical nonzero epoch. initialize applies the birth-only rule later.
        parity(spec.INIT + body[:97] + epoch.to_bytes(4, "big") + body[101:])
    block = unhex(corpus()["f-reserve-0-to-1-n3.json"]["vector"]["payload"])
    for hdr in (0, 1, 12, 36, 68, 132):
        parity(block[:4] + bytes([hdr]) + block[5:], "BadEncoding")
    single = unhex(corpus()["g-certificate-move.json"]["vector"]["payload"])
    assert single[:5] == spec.CERT + b"\x01"
    parity(single)
    for count in (0, 5, 255):
        parity(spec.CERT + bytes([count]) + single[5:] * count, "BadEncoding")


def test_birthpq_entry_boundary():
    """Spec lines 1385-1395. The length bounds a segment and preserves the arbitrary forwarding suffix."""
    body = birth_support.grammar_birth(3, 1)
    for size in (0, 1, len(body) - 1, len(body), len(body) + 1, 65535):
        wire = bytes(32) + size.to_bytes(2, "big") + body + b"\xff\x00"
        if size in (0, len(body)):
            fields = parity(wire, entry=True)
            assert wire[fields["account_data_offset"] :] == (body if size == 0 else b"") + b"\xff\x00"
        else:
            parity(wire, "BadEncoding", entry=True)


@pytest.mark.parametrize("mutation", ["reversed", "repeated"])
def test_birthpq_pair_order(mutation, monkeypatch):
    """Spec line 2270. Both whole valid legs retain their PK and signature; authority gives BadAuth."""
    v = corpus()["g-certificate-move.json"]["vector"]
    block = v["blocks"][0]
    wire = unhex(v["payload"])
    a, b = (unhex(q["encoded"]) for q in block["pqPair"])
    assert wire.endswith(a + b)
    account = unhex(v["account"])
    before = block["before"]
    st = world_support.ANCHORED | world_support.ROTATED | (int(before["commitment"], 16) & ~((1 << 64) - 1))
    pre = world_support.make_world(account=account, state=st)
    pre.accounts[account].storage[world_support.ROOT_SLOT] = int(before["pqRoot"], 16)
    assert world_support.run(pre, wire, to=account).status == "success"
    changed = wire[: -len(a + b)] + (b + a if mutation == "reversed" else a + a)
    pair = parity(changed)["certificates"][0]["pair"]
    assert pair["a"]["index"] >= pair["b"]["index"]

    def unexpected_verify(*args, **kwargs):
        pytest.fail("SLH called before rejecting the pair indices")

    monkeypatch.setattr(slh, "verify", unexpected_verify)
    world_support.assert_revert(world_support.run(pre, changed, to=account), pre, "BadAuth")


@pytest.mark.parametrize("leg", (0, 1))
def test_birthpq_pair_index_domain(leg):
    """Spec line 1258, D interface PD-04, PQPAIR-ORDER-1. A PqPair leg index outside [0, 3] is BadEncoding."""
    v = corpus()["g-certificate-move.json"]["vector"]
    wire = unhex(v["payload"])
    a, b = (unhex(q["encoded"]) for q in v["blocks"][0]["pqPair"])
    assert wire.endswith(a + b)
    at = len(wire) - len(a + b) + leg * spec.PQ_SIZE
    for index in range(4, 256):
        parity(wire[:at] + bytes([index]) + wire[at + 1 :], "BadEncoding")


def test_birthpq_certificate_opening_modes():
    """Spec lines 1266-1267, 2261-2265, 2291-2295. The old PQ vector alone frames the post-MIGRA batch."""
    v = corpus()["g-certificate-batch.json"]["vector"]
    wire = unhex(v["payload"])
    full = parity(wire)["certificates"]
    blocks = []
    for block, cert in zip(v["blocks"], full, strict=True):
        opening = unhex(block["certOpening"])
        start = 1 + 32 * cert["opening"]["n"]
        encoded = unhex(block["encoded"])
        assert encoded.startswith(opening)
        blocks.append(opening[start:-32] + encoded[len(opening) :])
    compact = wire[:5] + b"".join(blocks)
    for before, after in zip(full, parity(compact, mode_pq=True)["certificates"], strict=True):
        op = before["opening"]
        assert after == {**before, "opening": {k: op[k] for k in ("pq_epoch", "key_ids", "pq_root")}}
    parity(compact[:-1], "BadEncoding", mode_pq=True)
    parity(compact + b"\x00", "BadEncoding", mode_pq=True)


def test_birthpq_reserve_batch_boundaries():
    """Spec lines 1251-1255, 1264, 1292-1294, 3016-3028. Decode the spend after the last reserve block."""
    vector = corpus()["f-reserve-batch-0-1-2.json"]["vector"]
    batch = unhex(vector["payload"])
    assert batch.endswith(b"\x00")
    prefix = batch[:-1]  # The corpus uses an empty Calls at the end of the spend.
    to, data = bytes(range(20)), b"abc"
    for size, budget in itertools.product((0, 1, 32), (1, 0x01020304, 2**32 - 1)):
        value = b"\xff" * size
        call = to + bytes([size]) + value + budget.to_bytes(4, "big") + b"\x00\x00\x03" + data
        result = parity(prefix + b"\x01" + call)
        assert result["spend"]["calls"]["calls"] == (
            dict(to=to, value=int.from_bytes(value, "big"), min_call_gas=budget, data=data),
        )
    one = (1).to_bytes(4, "big")
    length = len(data).to_bytes(3, "big")
    element = to + b"\x00" + one + length + data
    for end in range(len(element)):
        parity(prefix + b"\x01" + element[:end], "BadEncoding")
    for bad in (
        b"\x21" + b"\xff" * 33 + one + length + data,
        b"\x01\x00" + one + length + data,
        b"\x00" + bytes(4) + length + data,
        b"\x00" + length + data,
        b"\x00" + one + b"\x00\x00\x04" + data,
    ):
        parity(prefix + b"\x01" + to + bad, "BadEncoding")
    parity(prefix + b"\x02" + element, "BadEncoding")
    parity(prefix + b"\x01" + element * 2, "BadEncoding")
    parity(batch[:4] + b"\x00" + batch[5:], "BadEncoding")
    block = vector["blocks"][0]
    op_pos = 5 + len(unhex(block["curveOpening"])) + sum(len(unhex(s["signature"])) for s in block["curveSignatures"])
    assert batch[op_pos : op_pos + 2] == b"\x04\x00"
    for pair in (b"\x00\x00", b"\xff\x00", b"\x04\x01", b"\x04\xff"):
        parity(batch[:op_pos] + pair + batch[op_pos + 2 :], "BadEncoding")
