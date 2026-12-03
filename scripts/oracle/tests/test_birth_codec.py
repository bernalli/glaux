"""Birth grammar properties, exact rejection causes and seeded inverse laws."""

import inspect
import random
from itertools import product
from typing import Any

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, digest, encoding
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import support as s


def api(name: str) -> Any:
    """Fail at the individual test, rather than collection, when a new API is absent."""
    assert hasattr(encoding, name), f"Missing public API: encoding.{name}"
    return getattr(encoding, name)


def element(name: str, raw: bytes, *args: Any, offset: int = 0) -> Any:
    """Pin both inverse laws and exact offsets while permitting an element suffix."""
    parser = api("parse_" + name)
    value, end = parser(b"\xa5" * offset + raw + b"\xff", offset, *args)
    assert end == offset + len(raw)
    assert api("encode_" + name)(value) == raw
    assert parser(api("encode_" + name)(value), 0, *args) == (value, len(raw))
    return value


def cuts(name: str, raw: bytes, positions: Any, *args: Any) -> None:
    """Every selected strict prefix must raise the exact grammar error."""
    parser = api("parse_" + name)
    for cut in positions:
        assert 0 <= cut < len(raw)
        s.assert_reject(lambda cut=cut: parser(raw[:cut], 0, *args))


def boundaries(length: int, points: Any) -> list[int]:
    """Select field boundaries and neighboring truncations, excluding the full value."""
    return sorted({p + delta for p in points for delta in (-1, 0, 1) if 0 <= p + delta < length})


@pytest.mark.parametrize(
    "name,value",
    [
        ("BIRTH_TYPEHASH", bytes.fromhex("b8a949ea4a34424e3fa6b3f798781f439a466e864bdc8755899c842bc6aa9b9e")),
        ("ABI_DECODE_VALIDATION", bytes.fromhex("5b9d295d")),
        ("HASH_OPENING_LEN_3", 261),
        ("HASH_OPENING_LEN_4", 293),
        ("ENTRY_HEAD_LEN", 34),
        ("PQ_PROOF_LEN", 7889),
    ],
)
def test_birth_constants_known_answers(name: str, value: Any) -> None:
    """Literal answers follow the normative strings and fixed field widths."""
    assert getattr(consts, name, None) == value


@pytest.mark.parametrize("name", ["BIRTH_LEN_3", "BIRTH_LEN_4"])
def test_hash_opening_lengths_are_not_birth_lengths(name: str) -> None:
    """The obsolete birth-length names must disappear from the public constants."""
    assert not hasattr(consts, name)


@pytest.mark.parametrize(
    "name,text",
    [
        ("BIRTHPQ_TYPEHASH", b.BIRTHPQ),
        ("PQCERTKEY_TYPEHASH", b.CERTKEY),
        ("PQRESERVEKEY_TYPEHASH", b.RESERVEKEY),
    ],
)
def test_possession_domain_constants(name: str, text: str) -> None:
    """Pending proof domains are byte-exact and distinct from ordinary birth."""
    assert getattr(consts, name, None) == keccak(text=text)
    assert keccak(text=text) != keccak(text=b.BIRTH)


@pytest.mark.parametrize("old_pattern,new_pattern", product(range(16), repeat=2))
def test_masks_all_position_patterns_and_equalities(old_pattern: int, new_pattern: int) -> None:
    """Positions, moves, preserved values and duplicates obey three different formulas."""
    old, new = b.ids(old_pattern), b.ids(new_pattern, 4)
    cases = [
        (old, new),
        (old, b.ids(new_pattern)),
        (old, old[1:] + old[:1]),
        ((s.uint(1),) * 4, new),
        (old, (s.uint(9),) * 4),
    ]
    for v, w in cases:
        assert api("reserve_mask")(v, w) == b.reserve_mask(v, w)
        assert api("new_key_mask")(v, w) == b.new_mask(v, w)
        assert api("nonzero_mask")(w) == b.mask(w)


@pytest.mark.parametrize("expected", range(4))
@pytest.mark.parametrize("offset", [0, 1, 37])
def test_pq_proof_expected_position_and_bounds(expected: int, offset: int) -> None:
    """The expected index precedes all key and signature reads."""
    raw = b.proof(expected)
    value = element("pq_proof", raw, expected, offset=offset)
    assert (value.index, value.pk, value.sig) == (expected, b.public(expected), bytes([expected + 1]) * 7856)
    cuts("pq_proof", raw, sorted(set(range(34)) | {34, len(raw) - 1}), expected)
    for wrong in (*range(4), 4, 255):
        if wrong != expected:
            s.assert_reject(lambda wrong=wrong: api("parse_pq_proof")(bytes([wrong]) + raw[1:], 0, expected))
    for wrong_expected in (4, 255):
        s.assert_reject(lambda wrong_expected=wrong_expected: api("parse_pq_proof")(raw, 0, wrong_expected))


@pytest.mark.parametrize("data", [b"", b"abc"], ids=["empty", "nonempty"])
@pytest.mark.parametrize("k", [1, 2, 32])
def test_empty_pq_proofs_past_end(data: bytes, k: int) -> None:
    """An empty list reads no field, yet it cannot start beyond the input."""
    s.assert_reject(lambda: encoding.parse_pq_proofs(data, len(data) + k, 0))


@pytest.mark.parametrize("data", [b"", b"abc"], ids=["empty", "nonempty"])
def test_empty_pq_proofs_at_end(data: bytes) -> None:
    """The end of the input is still a valid start of an empty list."""
    assert encoding.parse_pq_proofs(data, len(data), 0) == ((), len(data))


OFFSET_PARSERS = {
    name: parser
    for name, parser in inspect.getmembers(encoding, inspect.isfunction)
    if name.startswith("parse_") and "offset" in inspect.signature(parser).parameters
}


def test_offset_parser_table_covers_parse_with() -> None:
    """The table comes from the module and holds every public caller of the shared entry."""
    callers = {
        name
        for name, parser in inspect.getmembers(encoding, inspect.isfunction)
        if not name.startswith("_") and "_parse_with" in parser.__code__.co_names
    }
    assert callers and callers <= set(OFFSET_PARSERS)


@pytest.mark.parametrize("data", [b"", b"abc"], ids=["empty", "nonempty"])
@pytest.mark.parametrize("k", [1, 2, 32])
@pytest.mark.parametrize("name", OFFSET_PARSERS)
def test_offset_parser_bounds(name: str, k: int, data: bytes) -> None:
    """A negative offset is a usage error; a start beyond the input is BadEncoding, for every parser."""
    parser = OFFSET_PARSERS[name]
    extra = {"kind": 1, "expected": 0, "mask": 0, "n": 3, "mode_pq": False}
    kwargs = {p: extra[p] for p in inspect.signature(parser).parameters if p not in ("data", "offset")}
    with pytest.raises(ValueError, match="offset"):
        parser(data, -1, **kwargs)
    s.assert_reject(lambda: parser(data, len(data) + k, **kwargs))


@pytest.mark.parametrize("pattern", range(16))
@pytest.mark.parametrize("offset", [0, 1, 37])
def test_pq_proofs_masks_missing_extra_hostile_order(pattern: int, offset: int) -> None:
    """A list consumes exactly its positional mask; only a containing operation rejects extra bytes."""
    raw = b.proofs(pattern)
    value = element("pq_proofs", raw, pattern, offset=offset)
    assert tuple(p.index for p in value) == b.bits(pattern)
    for pos, index in enumerate(b.bits(pattern)):
        start = pos * b.PROOF_LEN
        for wrong in (*range(4), 4, 255):
            if wrong != index:
                damaged = raw[:start] + bytes([wrong]) + raw[start + 1 :]
                s.assert_reject(lambda damaged=damaged: api("parse_pq_proofs")(damaged, 0, pattern))
        points = [start, start + 1, start + 33, start + b.PROOF_LEN]
        cuts("pq_proofs", raw, boundaries(len(raw), points), pattern)
    if len(value) > 1:
        reversed_raw = b"".join(b.proof(i) for i in reversed(b.bits(pattern)))
        s.assert_reject(lambda: api("parse_pq_proofs")(reversed_raw, 0, pattern))
    assert api("parse_pq_proofs")(raw + b.proof(0), 0, pattern) == (value, len(raw))
    for bad_mask in (16, 255):
        s.assert_reject(lambda bad_mask=bad_mask: api("parse_pq_proofs")(raw, 0, bad_mask))


@pytest.mark.parametrize("v,w", product(range(16), repeat=2))
def test_reserve_tail_all_patterns_are_grammar_even_when_forbidden(v: int, w: int) -> None:
    """Semantic reserve restrictions never leak into the codec."""
    old, new = b.ids(v), b.ids(w, 4)
    for before, after in (
        (old, new),
        (old, old),
        (old, old[1:] + old[:1]),
        (old, (s.uint(9),) * 4),
        ((s.uint(1),) * 4, new),
    ):
        raw = b.reserve_tail(before, after)
        value = element("reserve_tail", raw, offset=(0, 1, 37)[(v + w) % 3])
        assert value.old_opening.key_ids == before
        assert value.new_key_ids == after
        assert value.mask == b.reserve_mask(before, after)
        assert tuple(q.index for q in value.proofs) == b.bits(value.mask)


@pytest.mark.parametrize("epoch,old", [(1, (s.ZERO,) * 4), (0, b.ids(1))])
def test_reserve_tail_epoch_equivalence_bad_encoding(epoch: int, old: tuple[bytes, ...]) -> None:
    """The canonical old opening includes the zero-vector equivalence."""
    raw = b.reserve_tail(old, b.ids(3), epoch)
    s.assert_reject(lambda: api("parse_reserve_tail")(raw, 0))


def test_reserve_tail_truncation_head_and_proof_boundaries() -> None:
    """All 260 head bytes and every opaque proof field boundary are protected."""
    raw = b.reserve_tail((s.ZERO,) * 4, (s.ZERO,) * 4)
    cuts("reserve_tail", raw, range(260))
    raw = b.reserve_tail((s.ZERO,) * 4, b.ids(15))
    points = [260 + p * b.PROOF_LEN + f for p in range(4) for f in (0, 1, 33, b.PROOF_LEN)]
    cuts("reserve_tail", raw, boundaries(len(raw), points))
    swapped = (
        raw[:260]
        + raw[260 + b.PROOF_LEN : 260 + 2 * b.PROOF_LEN]
        + raw[260 : 260 + b.PROOF_LEN]
        + raw[260 + 2 * b.PROOF_LEN :]
    )
    s.assert_reject(lambda: api("parse_reserve_tail")(swapped, 0))


@pytest.mark.parametrize("n", [3, 4])
def test_birth_curve_proofs_every_kind_combination(n: int) -> None:
    """Every kind is accepted in every position, with exact typed slot hashes."""
    for kinds in product(range(1, 5), repeat=n):
        raw = b"".join(b.curve_parts(kinds))
        value = element("birth_curve_proofs", raw, n)
        assert len(value) == n
        for i, p in enumerate(value):
            key = bytes([i + 1]) * (64 if kinds[i] < 3 else 20)
            assert (p.kind, p.key, p.slot_hash, p.sig.kind) == (kinds[i], key, s.slot(kinds[i], key), kinds[i])


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("kind,ad_len,cf_len", [(1, 37, 0), (2, 37, 0), (2, 255, 1966), (3, 37, 0), (4, 37, 0)])
def test_birth_curve_proofs_truncation_every_byte_both_sizes(n: int, kind: int, ad_len: int, cf_len: int) -> None:
    """The full byte matrix covers both counts and both WebAuthn length extremes."""
    raw = b"".join(b.curve_parts((kind,) * n, ad_len, cf_len))
    element("birth_curve_proofs", raw, n)
    cuts("birth_curve_proofs", raw, range(len(raw)), n)


@pytest.mark.parametrize("n", [3, 4])
def test_birth_curve_proofs_bad_fields_missing_extra_and_semantic_nonchecks(n: int) -> None:
    """Kind/count/length defects reject, while identity and slot order belong to initialization."""
    parts = b.curve_parts((3,) * n)
    for i in range(n):
        for kind in (0, 5, 255, 0x11):
            raw = b"".join(parts[:i]) + bytes([kind]) + parts[i][1:] + b"".join(parts[i + 1 :])
            s.assert_reject(lambda raw=raw: api("parse_birth_curve_proofs")(raw, 0, n))
    for bad_n in (0, 1, 2, 5, 255):
        s.assert_reject(lambda bad_n=bad_n: api("parse_birth_curve_proofs")(b"".join(parts), 0, bad_n))
    s.assert_reject(lambda: api("parse_birth_curve_proofs")(b"".join(parts[:-1]), 0, n))
    assert api("parse_birth_curve_proofs")(b"".join(parts + parts[:1]), 0, n)[1] == sum(map(len, parts))
    for raw in (b"".join(reversed(parts)), parts[0] * n, (b"\x03" + bytes(20) + s.curve_sig(3)) * n):
        element("birth_curve_proofs", raw, n)
    for ad_len, cf_len in product((37, 255), (0, 1965, 1966)):
        element("birth_curve_proofs", b"".join(b.curve_parts((2,) * n, ad_len, cf_len)), n)
    for ad_len, cf_len in ((36, 0), (37, 1967)):
        raw = b"".join(b.curve_parts((2,) * n, ad_len, cf_len))
        s.assert_reject(lambda raw=raw: api("parse_birth_curve_proofs")(raw, 0, n))


@pytest.mark.parametrize("n,pattern", product((3, 4), range(16)))
def test_birth_segment_masks_inverse_and_operation(n: int, pattern: int) -> None:
    """Birth has one proof per nonzero position, including position three for n three."""
    raw = b.grammar_birth(n, pattern)
    value = element("birth_segment", raw, offset=(0, 1, 37)[pattern % 3])
    assert value.opening.n == n and value.pq_mask == pattern
    assert tuple(q.index for q in value.pq_proofs) == b.bits(pattern)
    op = encoding.parse_operation(s.selector("INIT") + raw)
    assert op.segment == value
    assert encoding.encode_operation(op) == s.selector("INIT") + raw
    s.assert_reject(lambda: encoding.parse_operation(s.selector("INIT") + raw + b"\x00"))


def test_birth_segment_grammar_semantics_and_field_bounds() -> None:
    """Salt, duplicates and exact nonzero epoch values are semantic, not grammatical."""
    for epoch in (2, (1 << 32) - 1):
        element("birth_segment", b.grammar_birth(pattern=1, epoch=epoch))
    element("birth_segment", b.grammar_birth(salt=s.uint(1)))
    element("birth_segment", b.grammar_birth(key_ids=(s.uint(1), s.uint(1), s.ZERO, s.ZERO)))
    for epoch, pattern in ((1, 0), (0, 1)):
        s.assert_reject(
            lambda epoch=epoch, pattern=pattern: api("parse_birth_segment")(
                b.grammar_birth(pattern=pattern, epoch=epoch), 0
            )
        )
    raw = b.grammar_birth()
    assert len(raw) == 516
    for n in (0, 1, 2, 5, 255):
        s.assert_reject(lambda n=n: api("parse_birth_segment")(bytes([n]) + raw[1:], 0))
    cuts("birth_segment", raw, range(516))
    raw = b.grammar_birth(4, 15)
    points = [0, 1, 33, 65, 97, 129, 133, 165, 197, 229, 261, 293]
    points += [293 + i * 85 + j for i in range(4) for j in (0, 1, 21, 53, 85)]
    points += [633 + i * b.PROOF_LEN + j for i in range(4) for j in (0, 1, 33, b.PROOF_LEN)]
    cuts("birth_segment", raw, boundaries(len(raw), points))


@pytest.mark.parametrize("n,pattern,offset", product((3, 4), (0, 1), (0, 1, 37)))
def test_entry_prefix_relative_offset_and_isolated_segment(n: int, pattern: int, offset: int) -> None:
    """The segment's declared end cannot borrow bytes from account calldata."""
    raw = b.grammar_birth(n, pattern)
    c = bytes([8]) * 32  # Binding to the opening is intentionally not grammar.
    for segment in (b"", raw):
        framed = c + s.uint(len(segment), 2) + segment
        value = element("entry_prefix", framed, offset=offset)
        assert value.c == c and value.birth_len == len(segment)
        assert value.account_data_offset == offset + 34 + len(segment)
        assert (value.birth is None) == (not segment)
        parsed, end = api("parse_entry_prefix")(b"\xff" * offset + framed + b"account data", offset)
        assert parsed == value and end == value.account_data_offset
    for length in (
        len(raw) - 1,
        len(raw) + 1,
        len(raw) - 32,
        len(raw) + 32,
        len(raw) - 64,
        len(raw) + 64,
        261,
        293,
        65535,
    ):
        data = c + s.uint(length, 2) + raw + bytes(80)
        s.assert_reject(lambda data=data: api("parse_entry_prefix")(data, 0))
    cuts("entry_prefix", c + s.uint(len(raw), 2) + raw, range(34))
    s.assert_reject(lambda: api("parse_entry_prefix")(c + s.uint(len(raw) - 1, 2) + raw, 0))


@pytest.mark.parametrize("n", [3, 4])
@pytest.mark.parametrize("kinds", list(product(range(1, 5), repeat=2)))
def test_user_op_split_suffix_and_1271_exactness(n: int, kinds: tuple[int, int]) -> None:
    """Split never parses suffix bytes; full parsing and 1271 enforce their own boundaries."""
    prefix = s.uint(1, 5) + s.opening(n=n, kinds=kinds)[0] + s.curve_sig(kinds[0]) + s.curve_sig(kinds[1])
    segment = b.grammar_birth(n, 1)
    for suffix in (b"", b"\xff", segment, segment[:-1], segment + b"\0"):
        assert api("split_user_op_signature")(prefix + suffix) == (len(prefix), len(suffix))
        if suffix in (b"", segment):
            value = api("parse_user_op_signature")(prefix + suffix)
            assert api("encode_user_op_signature")(value) == prefix + suffix
            assert (value.birth is None) == (not suffix)
        else:
            s.assert_reject(lambda suffix=suffix: api("parse_user_op_signature")(prefix + suffix))
        if suffix:
            s.assert_reject(lambda suffix=suffix: encoding.parse_wrapper_signature(prefix + suffix))
    for cut in range(len(prefix)):
        s.assert_reject(lambda cut=cut: api("split_user_op_signature")(prefix[:cut]))


@pytest.mark.parametrize("mode_pq,pattern", product((False, True), range(16)))
def test_certificate_new_masks_and_proof_order(mode_pq: bool, pattern: int) -> None:
    """Certificate grammar handles new fingerprints, preservation and moves without authorization checks."""
    old = b.ids(15)
    new = tuple(b.ids(15, 4)[i] if pattern & (1 << i) else old[(i + 1) % 4] for i in range(4))
    opening = s.pq_opening(1, old)[0] if mode_pq else s.hash_opening(3, 1, old)[0]
    head = opening + b"".join(new) + s.pq_pair_bytes()
    raw = head + b.proofs(pattern)
    value = element("certificate", raw, mode_pq)
    assert value.new_mask == pattern and tuple(q.index for q in value.proofs) == b.bits(pattern)
    op = s.selector("PQ_CERT") + b"\1" + raw
    assert encoding.encode_operation(encoding.parse_operation(op, mode_pq=mode_pq)) == op
    s.assert_reject(lambda: encoding.parse_operation(op + b.proof(0), mode_pq=mode_pq))
    # Every head byte is covered; the proof payloads use field-boundary sampling.
    cuts("certificate", raw, range(len(head)), mode_pq)
    for p, i in enumerate(b.bits(pattern)):
        start = len(head) + p * b.PROOF_LEN
        damaged = raw[:start] + bytes([(i + 1) % 4]) + raw[start + 1 :]
        s.assert_reject(lambda damaged=damaged: api("parse_certificate")(damaged, 0, mode_pq))
        cuts("certificate", raw, boundaries(len(raw), [start, start + 1, start + 33, start + b.PROOF_LEN]), mode_pq)
    if pattern:
        s.assert_reject(lambda: encoding.parse_operation(op[:-1], mode_pq=mode_pq))
    if len(b.bits(pattern)) > 1:
        hostile = head + b"".join(b.proof(i) for i in reversed(b.bits(pattern)))
        s.assert_reject(lambda: api("parse_certificate")(hostile, 0, mode_pq))


def test_update_reserve_new_tail_and_old_tail_rejection() -> None:
    """Every legacy new-ids-only tail is incomplete, even for a zero proof mask."""
    for pattern in range(16):
        head = s.opening()[0] + s.curve_sig(1) + s.curve_sig(3) + b"\x04\0" + s.ZERO * 3
        legacy = head + b"".join(b.ids(pattern))
        s.assert_reject(lambda legacy=legacy: encoding.parse_operation(s.selector("CONFIG") + legacy))
        raw = head + b.reserve_tail((s.ZERO,) * 4, b.ids(pattern))
        value = element("update_block", raw)
        assert value.old_pq_opening.key_ids == (s.ZERO,) * 4
        assert tuple(q.index for q in value.reserve_proofs) == b.bits(pattern)
        assert (
            encoding.encode_operation(encoding.parse_operation(s.selector("CONFIG") + raw))
            == s.selector("CONFIG") + raw
        )
        s.assert_reject(lambda raw=raw: encoding.parse_operation(s.selector("CONFIG") + raw + b"\0"))


def test_birth_digest_independent_abi_and_binding() -> None:
    """All four independently varied dimensions are inside the intended-validator envelope."""
    assert hasattr(digest, "birth_digest"), "Missing public API: digest.birth_digest"
    args = (s.ACCOUNT, s.uint(7), 2, s.uint(9))
    struct = keccak(encode(["bytes32", "bytes32", "uint8", "bytes32"], [keccak(text=b.BIRTH), *args[1:]]))
    expected = (struct, keccak(b"\x19\0" + args[0] + struct))
    # Independent ABI/keccak calculation, retained as literal known answers.
    assert expected == (
        bytes.fromhex("c1a566aa666a55c17d1a5be5eb526e56c8b1c0b75af866a4f46d1721baa5fd7f"),
        bytes.fromhex("d6b5f2557709c7c7d1e4f42388585a629e1b44729bc3665704982809b1e22f19"),
    )
    assert digest.birth_digest(*args) == expected
    for i, alternative in enumerate((bytes([9]) * 20, s.uint(8), 3, s.uint(10))):
        changed = list(args)
        changed[i] = alternative
        assert digest.birth_digest(*changed)[1] != expected[1]


def test_seeded_10000_new_productions_round_trip() -> None:
    """Seed 0xc20261113 covers every new production in a balanced deterministic schedule."""
    rng = random.Random(b.SEED)
    seen = set()
    for i in range(10000):
        n, pattern = rng.choice((3, 4)), rng.randrange(16)
        kinds = tuple(rng.randrange(1, 5) for _ in range(n))
        segment = b.grammar_birth(n, pattern, kinds, ad_len=rng.choice((37, 255)), cf_len=rng.choice((0, 1966)))
        old, new = b.ids(rng.randrange(16)), b.ids(pattern, 4)
        prefix = s.operation("WRAPPER", n=n, kinds=kinds[:2])
        form = i % 11
        seen.add(form)
        if form == 0:
            element("pq_proof", b.proof(pattern % 4), pattern % 4)
        elif form == 1:
            element("pq_proofs", b.proofs(pattern), pattern)
        elif form == 2:
            element("reserve_tail", b.reserve_tail(old, new))
        elif form == 3:
            element("birth_curve_proofs", b"".join(b.curve_parts(kinds)), n)
        elif form == 4:
            element("birth_segment", segment)
        elif form == 5:
            element("entry_prefix", rng.randbytes(32) + s.uint(len(segment), 2) + segment)
        elif form == 6:
            mode = bool(i % 2)
            opening = s.pq_opening(1, b.ids(15))[0] if mode else s.hash_opening(n, 1, b.ids(15))[0]
            element("certificate", opening + b"".join(new) + s.pq_pair_bytes() + b.proofs(pattern), mode)
        elif form == 7:
            raw = prefix + (segment if pattern else b"")
            parsed = api("parse_user_op_signature")(raw)
            assert api("encode_user_op_signature")(parsed) == raw
            assert api("parse_user_op_signature")(api("encode_user_op_signature")(parsed)) == parsed
        elif form == 8:
            raw = s.selector("INIT") + segment
            parsed = encoding.parse_operation(raw)
            assert encoding.encode_operation(parsed) == raw
            assert encoding.parse_operation(encoding.encode_operation(parsed)) == parsed
        elif form == 9:
            head = s.opening(n=n, kinds=kinds[:2])[0] + s.curve_sig(kinds[0]) + s.curve_sig(kinds[1])
            raw = s.selector("CONFIG") + head + b"\x04\x00" + s.ZERO * 3 + b.reserve_tail(old, new)
            parsed = encoding.parse_operation(raw)
            assert encoding.encode_operation(parsed) == raw
            assert encoding.parse_operation(encoding.encode_operation(parsed)) == parsed
        else:
            mode = bool(i % 2)
            opening = s.pq_opening(1, b.ids(15))[0] if mode else s.hash_opening(n, 1, b.ids(15))[0]
            raw = s.selector("PQ_CERT") + b"\x01" + opening + b"".join(new) + s.pq_pair_bytes() + b.proofs(pattern)
            parsed = encoding.parse_operation(raw, mode_pq=mode)
            assert encoding.encode_operation(parsed) == raw
            assert encoding.parse_operation(encoding.encode_operation(parsed), mode_pq=mode) == parsed
    assert seen == set(range(11))
