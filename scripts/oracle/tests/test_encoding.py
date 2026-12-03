"""Independent grammar positives, exact-cause negatives and 10,000 seeded cases.

Element parsers may leave a suffix; operation/wrapper parsers consume it all.
ValidUntil and Hdr are read as dataclasses with the schema's named fields.
"""

import random
from dataclasses import FrozenInstanceError
from itertools import combinations, product
from typing import Any

import pytest

from scripts.oracle.glaux_oracle import encoding
from scripts.oracle.tests.support import (
    ACCOUNT,
    SEED,
    ZERO,
    assert_reject,
    calls,
    curve_sig,
    hash_opening,
    opening,
    operation,
    pq_opening,
    pq_operation,
    pq_operation_segments,
    pq_pair_bytes,
    selector,
    uint,
    update,
)

PAIRS = [(n, a, b) for n in (3, 4) for a, b in combinations(range(n), 2)]
KINDS = list(product(range(1, 5), repeat=2))
PHASE_ONE = ("SPEND", "UPDATE_SPEND", "CONFIG", "PUBLISH", "INIT", "EXEC4337", "WRAPPER")


def parse_operation(name: str, raw: bytes) -> Any:
    """Dispatch only the independently selected signature/operation form."""
    return encoding.parse_wrapper_signature(raw) if name == "WRAPPER" else encoding.parse_operation(raw)


def assert_element(name: str, raw: bytes, *extra: int) -> Any:
    """Assert both inverse laws, nonzero offsets, exact end and suffix preservation."""
    parser, encoder = getattr(encoding, "parse_" + name), getattr(encoding, "encode_" + name)
    value, end = parser(raw, 0, *extra)
    assert end == len(raw)
    assert encoder(value) == raw
    assert parser(encoder(value), 0, *extra) == (value, len(raw))
    assert parser(b"abc" + raw + b"suffix", 3, *extra) == (value, 3 + len(raw))
    return value


@pytest.mark.parametrize("value", [0, 1, (1 << 40) - 1])
def test_codec_valid_until_boundaries_and_zero_not_expired(value: int) -> None:
    """Expiry is never enforced by the grammar layer."""
    result = assert_element("valid_until", uint(value, 5))
    assert result.valid_until == value


@pytest.mark.parametrize("n,a,b", PAIRS)
def test_codec_hdr_all_pairs(n: int, a: int, b: int) -> None:
    """Every permitted ordered pair has one canonical header."""
    value = assert_element("hdr", bytes([a | b << 2 | (n == 4) << 4]))
    assert (value.n, value.i0, value.i1) == (n, a, b)


@pytest.mark.parametrize("n,a,b", PAIRS)
@pytest.mark.parametrize("kinds", KINDS)
def test_codec_curve_opening_all_kinds_pairs(n: int, a: int, b: int, kinds: tuple[int, int]) -> None:
    """Decoded hashes and commitment must be independently correct."""
    raw, expected = opening(n, a, b, kinds)
    value = assert_element("curve_opening", raw)
    for name, wanted in expected.items():
        assert getattr(value, name) == wanted
    with pytest.raises(FrozenInstanceError):
        value.n = 0


@pytest.mark.parametrize("kind", range(1, 5))
def test_codec_curve_sig_all_kinds(kind: int) -> None:
    """Read the trailing words and the optional authenticator and fields exactly."""
    value = assert_element("curve_sig", curve_sig(kind), kind)
    assert (value.kind, value.word0, value.word1) == (kind, uint(1), uint(2))
    assert value.authenticator_data == (bytes(37) if kind == 2 else b"")
    assert value.client_data_fields == (b'"origin":"https://example.invalid"' if kind == 2 else b"")


@pytest.mark.parametrize("count", [0, 1, 255])
@pytest.mark.parametrize("amount", [0, 1, 255, 256, (1 << 256) - 1])
def test_codec_calls_counts_and_value_boundaries(count: int, amount: int) -> None:
    """Canonical values and count extremes round-trip exactly."""
    rows = tuple((ACCOUNT, amount, bytes([i]) * (i % 4)) for i in range(count))
    value = assert_element("calls", calls(rows))
    assert tuple((c.to, c.value, c.data) for c in value.calls) == rows


@pytest.mark.parametrize("op,kind", [(op, kind) for op in (1, 2) for kind in range(1, 5)] + [(3, 1), (4, 1)])
def test_codec_update_block_all_tails(op: int, kind: int) -> None:
    """All update tails have exactly the declared fields and absent-field defaults."""
    value = assert_element("update_block", update(op, 0 if op == 4 else 3, kind))
    assert (value.old_pq_opening is None) == (op != 4)
    assert value.reserve_proofs == ()
    assert value.op == op
    assert value.index == (0 if op == 4 else 3)
    assert (value.pq_root, value.old_salt, value.new_salt) == (ZERO, ZERO, ZERO)
    if op in (1, 2):
        assert value.new_kind == kind
        assert value.new_key == bytes([8]) * (64 if kind <= 2 else 20)
        assert value.possession_sig.kind == kind
        assert value.new_key_ids == ()
    else:
        assert (value.new_kind, value.new_key, value.possession_sig) == (0, b"", None)
        assert value.new_key_ids == ((ZERO,) * 4 if op == 4 else ())


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("nonzero", [0, 1, 2, 3, 4])
def test_codec_hash_opening_fixed_lengths_and_reserves(n: int, nonzero: int) -> None:
    """The grammar permits every reserve shape consistent with its epoch."""
    ids = tuple(uint(i + 1) if i < nonzero else ZERO for i in range(4))
    raw, expected = hash_opening(n, int(nonzero != 0), ids)
    value = assert_element("hash_opening", raw)
    assert len(raw) == {3: 261, 4: 293}[n]
    for field, wanted in expected.items():
        assert getattr(value, field) == wanted


@pytest.mark.parametrize("index", range(4))
def test_codec_pq_sig_fixed_lengths(index: int) -> None:
    """The grammar treats public key and signature contents as opaque bytes."""
    raw = bytes([index]) + ZERO + bytes(7856)
    value = assert_element("pq_sig", raw)
    assert (value.index, value.pk, value.sig) == (index, ZERO, bytes(7856))
    assert len(raw) == 7889


@pytest.mark.parametrize("a,b", list(product(range(4), repeat=2)))
def test_codec_pq_pair_non_grammar_authority_not_checked(a: int, b: int) -> None:
    """Equal/reversed indices, equal keys and zero fingerprints are not grammar."""
    raw = bytes([a]) + ZERO + bytes(7856) + bytes([b]) + ZERO + bytes(7856)
    value = assert_element("pq_pair", raw)
    assert (value.a.index, value.b.index) == (a, b)
    assert len(raw) == 15778


@pytest.mark.parametrize("kinds", [(1, 1), (1, 2), (3, 3), (3, 4)])
def test_codec_equal_revealed_keys_not_bad_auth(kinds: tuple[int, int]) -> None:
    """A parser must not perform the later distinct-identity check."""
    raw, _ = opening(kinds=kinds, equal=True)
    assert_element("curve_opening", raw)


@pytest.mark.parametrize("op,index", [(1, 255), (2, 0), (3, 0), (2, 255), (3, 255)])
def test_codec_config_non_grammar_index_and_zero_candidate_accepted(op: int, index: int) -> None:
    """Machine-only index and candidate-address checks cannot leak into parsing."""
    assert_element("update_block", update(op, index, 3, bytes(20)))


@pytest.mark.parametrize("name", PHASE_ONE)
def test_codec_operation_positive_inverse(name: str) -> None:
    """Every phase-one form consumes all bytes and preserves its encoding."""
    raw = operation(name)
    value = parse_operation(name, raw)
    assert encoding.encode_operation(value) == raw
    assert parse_operation(name, encoding.encode_operation(value)) == value


@pytest.mark.parametrize("name", PHASE_ONE)
def test_codec_f01_operation_truncation_every_byte_bad_encoding(name: str) -> None:
    """All proper recognized prefixes fail; short selectors are outside this API."""
    raw = operation(name)
    parse_operation(name, raw)
    for stop in range(0 if name == "WRAPPER" else 4, len(raw)):
        assert_reject(lambda stop=stop: parse_operation(name, raw[:stop]))


@pytest.mark.parametrize("name", PHASE_ONE)
def test_codec_f02_operation_extra_byte_bad_encoding(name: str) -> None:
    """No phase-one operation or wrapper may ignore a suffix."""
    raw = operation(name)
    parse_operation(name, raw)
    assert_reject(lambda: parse_operation(name, raw + b"\x00"))


@pytest.mark.parametrize(
    "name,raw,extra",
    [
        ("valid_until", uint(1, 5), ()),
        ("hdr", b"\x04", ()),
        ("curve_opening", opening()[0], ()),
        ("curve_sig", curve_sig(1), (1,)),
        ("curve_sig", curve_sig(2), (2,)),
        ("calls", calls(((ACCOUNT, 256, b"payload"),)), ()),
        ("update_block", update(1), ()),
        ("update_block", update(4, 0), ()),
        ("hash_opening", hash_opening()[0], ()),
        ("pq_sig", b"\0" + ZERO + bytes(7856), ()),
        ("pq_pair", (b"\0" + ZERO + bytes(7856)) * 2, ()),
    ],
)
def test_codec_f01_element_truncation_every_byte_bad_encoding(name: str, raw: bytes, extra: tuple[int, ...]) -> None:
    """Every byte of every required field is protected by bounds checking."""
    parser = getattr(encoding, "parse_" + name)
    assert_element(name, raw, *extra)
    for stop in range(len(raw)):
        assert_reject(lambda stop=stop: parser(raw[:stop], 0, *extra))


@pytest.mark.parametrize("bit", [5, 6, 7])
def test_codec_curve_opening_hdr_reserved_bit_bad_encoding(bit: int) -> None:
    """Each reserved header bit is rejected independently."""
    raw = opening()[0]
    assert_reject(lambda: encoding.parse_curve_opening(bytes([raw[0] | 1 << bit]) + raw[1:], 0))


VALID_HDRS = {a | b << 2 | (n == 4) << 4 for n, a, b in PAIRS}


@pytest.mark.parametrize("hdr", [value for value in range(32) if value not in VALID_HDRS])
def test_codec_hdr_equal_reversed_outside_n_bad_encoding(hdr: int) -> None:
    """Every header with equal, reversed or out-of-range indices fails, for n = 3 and n = 4."""
    assert_reject(lambda: encoding.parse_hdr(bytes([hdr]), 0))


@pytest.mark.parametrize("kind", [0, *range(5, 256)])
def test_codec_kind_zero_high_nibble_outside_enum_bad_encoding(kind: int) -> None:
    """All forbidden kind bytes fail in openings and replacement tails."""
    raw = opening()[0]
    assert_reject(lambda: encoding.parse_curve_opening(raw[:1] + bytes([kind]) + raw[2:], 0))
    raw_update = update(1)
    tail = len(update(3))
    assert_reject(lambda: encoding.parse_update_block(raw_update[:tail] + bytes([kind]) + raw_update[tail + 1 :], 0))
    assert_reject(lambda: encoding.parse_curve_sig(bytes(3000), 0, kind))


@pytest.mark.parametrize("vlen", range(33, 256))
def test_codec_calls_vlen_too_large_bad_encoding(vlen: int) -> None:
    """Oversized vlen is rejected even with ample bytes after it."""
    raw = b"\1" + ACCOUNT + bytes([vlen]) + b"\1" * vlen + uint(1, 4) + bytes(3)
    assert_reject(lambda: encoding.parse_calls(raw, 0))


@pytest.mark.parametrize("value", [b"\0", b"\0\1", bytes(32)])
def test_codec_calls_noncanonical_value_bad_encoding(value: bytes) -> None:
    """Zero or a leading zero cannot use a nonzero value length."""
    raw = b"\1" + ACCOUNT + bytes([len(value)]) + value + uint(1, 4) + bytes(3)
    assert_reject(lambda: encoding.parse_calls(raw, 0))


@pytest.mark.parametrize("budget", [1, 63, 64, 65536, 2**32 - 1])
def test_calls_budget_exact_bounds_and_truncation(budget: int) -> None:
    head = b"\x01" + ACCOUNT + b"\x00"
    raw = head + uint(budget, 4) + bytes(3)
    parsed = assert_element("calls", raw)
    assert parsed.calls[0].min_call_gas == budget
    for cut in range(len(head), len(raw)):
        assert_reject(lambda: encoding.parse_calls(raw[:cut], 0))
    assert_reject(lambda: encoding.parse_calls(head + bytes(7), 0))


def test_codec_calls_dlen_past_end_bad_encoding() -> None:
    """The data-length field is checked before consuming the payload."""
    raw = b"\1" + ACCOUNT + b"\0" + uint(1, 4) + uint(4, 3) + b"abc"
    assert_reject(lambda: encoding.parse_calls(raw, 0))


@pytest.mark.parametrize("count", [0, 2, 255])
def test_codec_operation_count_too_low_high_bad_encoding(count: int) -> None:
    """Count too low is detected by full consumption, count too high by field bounds."""
    raw = operation("SPEND", rows=((ACCOUNT, 0, b""),))
    offset = len(raw) - len(calls(((ACCOUNT, 0, b""),)))
    assert_reject(lambda: encoding.parse_operation(raw[:offset] + bytes([count]) + raw[offset + 1 :]))


@pytest.mark.parametrize("op", [0, *range(5, 256)])
def test_codec_update_op_outside_enum_bad_encoding(op: int) -> None:
    """Every non-enum operation is rejected at the op byte."""
    raw = update()
    offset = len(opening()[0]) + 128
    assert_reject(lambda: encoding.parse_update_block(raw[:offset] + bytes([op]) + raw[offset + 1 :], 0))


@pytest.mark.parametrize("index", range(1, 256))
def test_codec_init_reserve_nonzero_index_bad_encoding(index: int) -> None:
    """INIT_RESERVE's zero index is a grammar condition."""
    assert_reject(lambda: encoding.parse_update_block(update(4, index), 0))


@pytest.mark.parametrize("n", [0, 1, 2, 5, 255])
def test_codec_hash_opening_n_bad_encoding(n: int) -> None:
    """Only three- and four-slot hash openings are grammatical."""
    assert_reject(lambda: encoding.parse_hash_opening(bytes([n]) + hash_opening()[0][1:], 0))


@pytest.mark.parametrize("epoch,ids", [(1, (ZERO,) * 4), ((1 << 32) - 1, (ZERO,) * 4), (0, (uint(1),) + (ZERO,) * 3)])
def test_codec_hash_opening_incoherent_epoch_bad_encoding(epoch: int, ids: tuple[bytes, ...]) -> None:
    """The zero-vector iff zero-epoch relation is checked without authority policy."""
    assert_reject(lambda: encoding.parse_hash_opening(hash_opening(epoch=epoch, ids=ids)[0], 0))


@pytest.mark.parametrize("index", range(4, 256))
def test_codec_pq_sig_index_bad_encoding(index: int) -> None:
    """All out-of-domain reserve positions fail despite a complete signature."""
    assert_reject(lambda: encoding.parse_pq_sig(bytes([index]) + ZERO + bytes(7856), 0))


@pytest.mark.parametrize("length", [7855, 7857])
def test_codec_pq_sig_signature_length_bad_encoding_or_unconsumed(length: int) -> None:
    """A short signature fails; an element suffix is observable in the exact end.

    A long element leaves a suffix by contract. Separate PQ operation tests
    reject shifted signature lengths when enforcing complete consumption.
    """
    raw = b"\0" + ZERO + bytes(length)
    if length < 7856:
        assert_reject(lambda: encoding.parse_pq_sig(raw, 0))
    else:
        _, end = encoding.parse_pq_sig(raw, 0)
        assert end == 7889 and end != len(raw)


@pytest.mark.parametrize("ad_len,accepted", [(36, False), (37, True), (255, True)])
def test_codec_webauthn_ad_length_boundary_bad_encoding(ad_len: int, accepted: bool) -> None:
    """Authenticator minimum and maximum are grammatical bounds."""
    raw = curve_sig(2, ad_len)
    if accepted:
        assert_element("curve_sig", raw, 2)
    else:
        assert_reject(lambda: encoding.parse_curve_sig(raw, 0, 2))


@pytest.mark.parametrize("total,accepted", [(2047, True), (2048, True), (2049, False)])
def test_codec_webauthn_client_json_length_boundary_bad_encoding(total: int, accepted: bool) -> None:
    """The exact 82-byte overhead maps JSON lengths to cfLen 1965/1966/1967."""
    raw = curve_sig(2, fields=b"a" * (total - 82))
    if accepted:
        assert_element("curve_sig", raw, 2)
    else:
        assert_reject(lambda: encoding.parse_curve_sig(raw, 0, 2))


def test_codec_webauthn_cf_length_past_end_bad_encoding() -> None:
    """A legal cfLen with missing bytes is still truncated."""
    raw = b"\x25" + bytes(37) + uint(1966, 2) + bytes(1965 + 64)
    assert_reject(lambda: encoding.parse_curve_sig(raw, 0, 2))


def test_codec_update_and_spend_k_zero_bad_encoding() -> None:
    """Zero update count is forbidden even with a valid spend tail."""
    raw = selector("UPDATE_SPEND") + b"\0" + operation("SPEND")[4:]
    assert_reject(lambda: encoding.parse_operation(raw))


@pytest.mark.parametrize("k", [1, 255])
def test_codec_update_and_spend_k_boundaries(k: int) -> None:
    """Both permitted update-count extremes round-trip."""
    raw = operation("UPDATE_SPEND", k=k)
    assert encoding.encode_operation(encoding.parse_operation(raw)) == raw


@pytest.mark.parametrize("raw", [b"", b"\x00", b"\x00\x01", b"\x00\x01\x02", bytes(4)])
def test_codec_unknown_or_short_selector_value_error(raw: bytes) -> None:
    """Unrecognized input is outside the compact-operation parser domain."""
    with pytest.raises(ValueError):
        encoding.parse_operation(raw)


def test_codec_seeded_10000_operation_inverse_cases() -> None:
    """Recorded seed spans all ten selectors, wrapper format and both certificate modes."""
    rng = random.Random(SEED)
    forms = [(name, False) for name in PHASE_ONE] + [
        ("PQ_CERT", False),
        ("PQ_CERT", True),
        ("MIGRA", False),
        ("PQ_SPEND", False),
        ("PQ_MODULE", False),
    ]
    covered: set[tuple[int, int, int, int, int]] = set()
    seen_forms: set[tuple[str, bool]] = set()
    for case in range(10000):
        n, a, b = PAIRS[case % len(PAIRS)]
        kinds = KINDS[(case // len(PAIRS)) % len(KINDS)]
        name, mode_pq = forms[(case // (len(PAIRS) * len(KINDS))) % len(forms)]
        count = (0, 1, 255)[(case // (len(PAIRS) * len(KINDS) * len(forms))) % 3]
        amount = (0, 1, 255, 256, (1 << 256) - 1)[case % 5]
        rows = tuple((rng.randbytes(20), amount, rng.randbytes(case % 7)) for _ in range(count))
        if name in ("PQ_CERT", "MIGRA", "PQ_SPEND", "PQ_MODULE"):
            k = case % 5 if name == "MIGRA" else case % 4 + 1
            raw = pq_operation(name, mode_pq=mode_pq, k=k, n=n, rows=rows)
            parsed = assert_pq_operation(raw, mode_pq)
            assert_reject(lambda raw=raw, mode_pq=mode_pq: encoding.parse_operation(raw + b"\0", mode_pq=mode_pq))
        else:
            raw = operation(name, n, (a, b), kinds, rows)
            parsed = parse_operation(name, raw)
            assert parse_operation(name, encoding.encode_operation(parsed)) == parsed, case
            assert_reject(lambda name=name, raw=raw: parse_operation(name, raw + b"\0"))
        assert encoding.encode_operation(parsed) == raw, case
        covered.add((n, a, b, *kinds))
        seen_forms.add((name, mode_pq))
    assert len(covered) == len(PAIRS) * len(KINDS)
    assert seen_forms == set(forms)


PQ_FORMS = [("PQ_CERT", mode, count, n) for mode in (False, True) for count in range(1, 5) for n in (3, 4)]
PQ_FORMS += [("MIGRA", False, count, 3) for count in range(5)]
PQ_FORMS += [("PQ_SPEND", False, 1, 3), ("PQ_MODULE", False, 1, 3)]
PQ_CUT_FORMS = [
    ("PQ_CERT", False, 1),
    ("PQ_CERT", True, 1),
    ("PQ_CERT", False, 4),
    ("PQ_CERT", True, 4),
    ("MIGRA", False, 0),
    ("MIGRA", False, 4),
    ("PQ_SPEND", False, 1),
    ("PQ_MODULE", False, 1),
]
PQ_SELECTORS = [("PQ_CERT", False), ("PQ_CERT", True), ("MIGRA", False), ("PQ_SPEND", False), ("PQ_MODULE", False)]


def assert_pq_operation(raw: bytes, mode_pq: bool = False) -> Any:
    """Assert both operation inverse laws with the certificate opening mode explicit."""
    value = encoding.parse_operation(raw, mode_pq=mode_pq)
    assert encoding.encode_operation(value) == raw
    assert encoding.parse_operation(encoding.encode_operation(value), mode_pq=mode_pq) == value
    return value


def changed_segment(parts: tuple[tuple[str, bytes], ...], field: str, replacement: bytes) -> bytes:
    """Replace exactly one independently delimited operation field."""
    assert sum(name == field for name, _ in parts) == 1
    return b"".join(replacement if name == field else raw for name, raw in parts)


@pytest.mark.parametrize("mask", range(16))
@pytest.mark.parametrize("epoch", [1, (1 << 32) - 1])
def test_codec_pq_opening_all_positions_epoch_boundaries_roundtrip(mask: int, epoch: int) -> None:
    """Each reserve shape is grammatical, including zero, single and repeated fingerprints."""
    ids = tuple(uint(7) if mask & (1 << j) else ZERO for j in range(4))
    raw, expected = pq_opening(epoch if mask else 0, ids)
    value = assert_element("pq_opening", raw)
    assert len(raw) == 132
    assert (value.pq_epoch, value.key_ids, value.pq_root) == (
        expected["pq_epoch"],
        expected["key_ids"],
        expected["pq_root"],
    )
    with pytest.raises(FrozenInstanceError):
        value.pq_epoch = 0


@pytest.mark.parametrize("offset", [0, 1, 17])
def test_codec_pq_opening_f01_every_byte_truncation_bad_encoding(offset: int) -> None:
    """All 132 required bytes are checked from both zero and nonzero offsets."""
    raw, _ = pq_opening()
    assert_element("pq_opening", raw)
    for end in range(132):
        data = b"x" * offset + raw[:end]
        assert_reject(lambda data=data: encoding.parse_pq_opening(data, offset))


@pytest.mark.parametrize("epoch", [1, (1 << 32) - 1])
def test_codec_pq_opening_f11_zero_vector_nonzero_epoch_bad_encoding(epoch: int) -> None:
    """A zero fingerprint vector requires a zero epoch even at the maximum boundary."""
    raw, _ = pq_opening(epoch, (ZERO,) * 4)
    assert_reject(lambda: encoding.parse_pq_opening(raw, 0))


@pytest.mark.parametrize("index", range(4))
def test_codec_pq_opening_f11_nonzero_vector_zero_epoch_bad_encoding(index: int) -> None:
    """Any nonzero position requires a positive epoch, not just the first position."""
    ids = tuple(uint(1) if j == index else ZERO for j in range(4))
    raw, _ = pq_opening(0, ids)
    assert_reject(lambda: encoding.parse_pq_opening(raw, 0))


@pytest.mark.parametrize("name,mode_pq,k,n", PQ_FORMS)
def test_codec_pq_operation_all_counts_modes_positive_inverse(name: str, mode_pq: bool, k: int, n: int) -> None:
    """All PQ selectors and permitted certificate counts accept their prescribed openings."""
    assert_pq_operation(pq_operation(name, mode_pq=mode_pq, k=k, n=n), mode_pq)


@pytest.mark.parametrize("name,mode_pq,k", PQ_CUT_FORMS)
def test_codec_pq_operation_f01_truncation_every_byte_bad_encoding(name: str, mode_pq: bool, k: int) -> None:
    """Every recognized proper prefix fails, including every byte of all certificate signatures."""
    raw = pq_operation(name, mode_pq=mode_pq, k=k)
    assert_pq_operation(raw, mode_pq)
    for end in range(4, len(raw)):
        assert_reject(lambda end=end: encoding.parse_operation(raw[:end], mode_pq=mode_pq))


@pytest.mark.parametrize("name,mode_pq,k,n", PQ_FORMS)
def test_codec_pq_operation_f02_extra_byte_bad_encoding(name: str, mode_pq: bool, k: int, n: int) -> None:
    """No PQ form may silently ignore trailing data."""
    raw = pq_operation(name, mode_pq=mode_pq, k=k, n=n)
    assert_pq_operation(raw, mode_pq)
    assert_reject(lambda: encoding.parse_operation(raw + b"\0", mode_pq=mode_pq))


@pytest.mark.parametrize("name,mode_pq", PQ_SELECTORS)
@pytest.mark.parametrize("leg", [0, 1])
def test_codec_pq_operation_f12_each_signature_short_long_bad_encoding(name: str, mode_pq: bool, leg: int) -> None:
    """7855/7857-byte signatures shift the rest of each pair and the enclosing operation."""
    parts = pq_operation_segments(name, mode_pq=mode_pq, k=1)
    assert_pq_operation(b"".join(raw for _, raw in parts), mode_pq)
    for field, raw in parts:
        if not field.endswith("pair"):
            continue
        signature_end = (leg + 1) * 7889
        for changed in (
            raw[: signature_end - 1] + raw[signature_end:],
            raw[:signature_end] + b"\xff" + raw[signature_end:],
        ):
            malformed = changed_segment(parts, field, changed)
            assert_reject(lambda malformed=malformed: encoding.parse_operation(malformed, mode_pq=mode_pq))


@pytest.mark.parametrize("name,mode_pq", PQ_SELECTORS)
def test_codec_pq_operation_f12_all_invalid_indices_bad_encoding(name: str, mode_pq: bool) -> None:
    """Every pair occurrence and both legs reject each index byte from four through 255."""
    parts = pq_operation_segments(name, mode_pq=mode_pq, k=1)
    assert_pq_operation(b"".join(raw for _, raw in parts), mode_pq)
    for field, raw in parts:
        if field.endswith("pair"):
            for offset in (0, 7889):
                for index in range(4, 256):
                    changed = raw[:offset] + bytes([index]) + raw[offset + 1 :]
                    malformed = changed_segment(parts, field, changed)
                    assert_reject(lambda malformed=malformed: encoding.parse_operation(malformed, mode_pq=mode_pq))


@pytest.mark.parametrize("mode_pq", [False, True])
@pytest.mark.parametrize("count", [0, 5, 255])
def test_codec_pq_cert_f15_count_outside_range_bad_encoding(mode_pq: bool, count: int) -> None:
    """Certificate counts outside one through four are rejected before body consumption."""
    raw = pq_operation("PQ_CERT", mode_pq=mode_pq)
    assert_pq_operation(raw, mode_pq)
    # Supply exactly count complete bodies: only the count bound can reject.
    changed = pq_operation("PQ_CERT", mode_pq=mode_pq, k=count)
    assert_reject(lambda: encoding.parse_operation(changed, mode_pq=mode_pq))


@pytest.mark.parametrize("count", [5, 255])
def test_codec_migra_f15_count_above_four_bad_encoding(count: int) -> None:
    """MIGRA permits zero certificates but never five or more."""
    raw = pq_operation("MIGRA", k=0)
    assert_pq_operation(raw)
    # The complete certificates and final opening isolate the upper-bound guard.
    changed = pq_operation("MIGRA", k=count)
    assert_reject(lambda: encoding.parse_operation(changed))


@pytest.mark.parametrize("mode_pq", [False, True])
@pytest.mark.parametrize("n", [3, 4])
def test_codec_pq_cert_wrong_opening_kind_for_mode_bad_encoding(mode_pq: bool, n: int) -> None:
    """A certificate's mode selects its wire grammar; the alternate transport cannot substitute."""
    raw = pq_operation("PQ_CERT", mode_pq=mode_pq, n=n)
    assert_pq_operation(raw, mode_pq)
    assert_reject(lambda: encoding.parse_operation(raw, mode_pq=not mode_pq))


@pytest.mark.parametrize("name", ["MIGRA", "PQ_SPEND", "PQ_MODULE"])
def test_codec_pq_operation_hash_opening_in_short_opening_position_bad_encoding(name: str) -> None:
    """MIGRA certificates and final opening, spend and module always use PqOpening."""
    parts = pq_operation_segments(name, k=1)
    assert_pq_operation(b"".join(raw for _, raw in parts))
    wrong_opening = hash_opening(epoch=1, ids=(uint(1), uint(2), ZERO, ZERO))[0]
    for field, _ in parts:
        if field.endswith("opening"):
            malformed = changed_segment(parts, field, wrong_opening)
            assert_reject(lambda malformed=malformed: encoding.parse_operation(malformed))


@pytest.mark.parametrize("name,mode_pq", PQ_SELECTORS)
@pytest.mark.parametrize("epoch,ids", [(1, (ZERO,) * 4), (0, (uint(1), ZERO, ZERO, ZERO))])
def test_codec_pq_operation_f11_each_opening_epoch_incoherence_bad_encoding(
    name: str, mode_pq: bool, epoch: int, ids: tuple[bytes, ...]
) -> None:
    """The epoch relation is checked independently in every certificate and final opening."""
    parts = pq_operation_segments(name, mode_pq=mode_pq, k=1)
    assert_pq_operation(b"".join(raw for _, raw in parts), mode_pq)
    for field, _ in parts:
        if field.endswith("opening"):
            changed = (
                hash_opening(epoch=epoch, ids=ids)[0]
                if name == "PQ_CERT" and not mode_pq
                else pq_opening(epoch, ids)[0]
            )
            malformed = changed_segment(parts, field, changed)
            assert_reject(lambda malformed=malformed: encoding.parse_operation(malformed, mode_pq=mode_pq))


@pytest.mark.parametrize("name,mode_pq", PQ_SELECTORS)
def test_codec_pq_operation_zero_root_non_grammar_bad_config_not_checked(name: str, mode_pq: bool) -> None:
    """Zero root is grammatical: only the machine is permitted to reject it as BadConfig."""
    raw = pq_operation(name, mode_pq=mode_pq, epoch=0, ids=(ZERO,) * 4)
    assert_pq_operation(raw, mode_pq)


@pytest.mark.parametrize("name,mode_pq", PQ_SELECTORS)
def test_codec_pq_operation_non_grammar_auth_expiry_module_and_fingerprints_accepted(name: str, mode_pq: bool) -> None:
    """Opaque authority conditions cannot become grammar checks at operation level."""
    raw = pq_operation(
        name,
        mode_pq=mode_pq,
        valid_until=0,
        module=bytes(20),
        module_hash=uint(9),
        new_ids=(ZERO,) * 4,
        pair=pq_pair_bytes((3, 0)),
    )
    assert_pq_operation(raw, mode_pq)
    repeated = pq_operation(name, mode_pq=mode_pq, new_ids=(uint(7),) * 4, pair=pq_pair_bytes((1, 1)))
    assert_pq_operation(repeated, mode_pq)


@pytest.mark.parametrize("name", [*PHASE_ONE[:-1], "MIGRA", "PQ_SPEND", "PQ_MODULE"])
def test_codec_operation_mode_pq_ignored_outside_certificate(name: str) -> None:
    """The parser ignores this flag for every other selector, unlike the vector schema."""
    raw = pq_operation(name) if name in ("MIGRA", "PQ_SPEND", "PQ_MODULE") else operation(name)
    plain = assert_pq_operation(raw, False)
    selected = assert_pq_operation(raw, True)
    assert plain == selected


@pytest.mark.parametrize("count", [0, 1, 255])
@pytest.mark.parametrize("amount", [0, 1, 255, 256, (1 << 256) - 1])
def test_codec_pq_spend_call_counts_and_values_positive(count: int, amount: int) -> None:
    """PQ spend retains the exact shared Calls grammar at both count/value extremes."""
    rows = tuple((ACCOUNT, amount, bytes([j]) * (j % 3)) for j in range(count))
    assert_pq_operation(pq_operation("PQ_SPEND", rows=rows))
