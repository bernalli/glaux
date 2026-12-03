"""Independent checks of the reserved upgrade envelope, not its execution."""

from typing import Any

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, encoding
from scripts.oracle.tests.support import SELECTOR_STRINGS, assert_reject
from scripts.oracle.tests.test_consts import ABI_SIGNATURES

_UPGRADE = bytes.fromhex("0a802238")
_HISTORICAL = bytes.fromhex("ad7b2e10")
_CLASSIFY = bytes.fromhex("565a9174")
_KNOWN = (
    *(keccak(text=text)[:4] for text in SELECTOR_STRINGS.values()),
    *(keccak(text=text)[:4] for text in ABI_SIGNATURES.values()),
    _UPGRADE,
)


def test_upgrade_selector_inventory_is_distinct_and_separate() -> None:
    assert consts.SEL_UPGRADE == _UPGRADE == keccak(text="glaux.upgrade")[:4]
    assert _HISTORICAL == keccak(text="glaux.execute4337")[:4]
    assert len(set(_KNOWN)) == 23
    assert consts.KNOWN_SELECTORS == frozenset(_KNOWN)
    assert {_HISTORICAL, _CLASSIFY}.isdisjoint(_KNOWN)
    assert _UPGRADE not in consts.COMPACT_SELECTORS
    assert _UPGRADE not in consts.SELECTOR_NAMES
    assert "SEL_UPGRADE" not in consts.SELECTORS_BY_NAME
    with pytest.raises(ValueError):
        encoding.parse_operation(_UPGRADE + b"\x00")


@pytest.mark.parametrize("raw", [*(_UPGRADE[:n] for n in range(4)), _HISTORICAL + b"\x01"])
def test_upgrade_envelope_rejects_foreign_or_incomplete_selector(raw: bytes) -> None:
    with pytest.raises(ValueError):
        encoding.parse_upgrade_envelope(raw)


@pytest.mark.parametrize("raw", [None, True, 0, "0x0a802238", bytearray(_UPGRADE), memoryview(_UPGRADE)])
def test_upgrade_envelope_rejects_non_bytes(raw: Any) -> None:
    with pytest.raises(TypeError, match="calldata must be bytes"):
        encoding.parse_upgrade_envelope(raw)


@pytest.mark.parametrize("tail", [b"", *(bytes([tag]) + _HISTORICAL for tag in range(2, 256))])
def test_upgrade_envelope_rejects_missing_or_invalid_tag(tail: bytes) -> None:
    assert_reject(lambda: encoding.parse_upgrade_envelope(_UPGRADE + tail))


def test_upgrade_transport_rejects_empty_payload() -> None:
    assert_reject(lambda: encoding.parse_upgrade_envelope(_UPGRADE + b"\x01"))


@pytest.mark.parametrize("head", _KNOWN)
@pytest.mark.parametrize("tail", [b"", b"\x00\x01\xff"])
def test_upgrade_transport_rejects_every_known_head(head: bytes, tail: bytes) -> None:
    assert_reject(lambda: encoding.parse_upgrade_envelope(_UPGRADE + b"\x01" + head + tail))


@pytest.mark.parametrize("head", _KNOWN)
@pytest.mark.parametrize("length", [1, 2, 3])
def test_upgrade_transport_preserves_short_known_prefixes(head: bytes, length: int) -> None:
    payload = head[:length]
    assert encoding.parse_upgrade_envelope(_UPGRADE + b"\x01" + payload) == (1, payload)


@pytest.mark.parametrize("payload", [_HISTORICAL, _CLASSIFY, _HISTORICAL + _UPGRADE + b"\x01\xff"])
def test_upgrade_transport_preserves_the_entire_unknown_payload(payload: bytes) -> None:
    assert encoding.parse_upgrade_envelope(_UPGRADE + b"\x01" + payload) == (1, payload)


@pytest.mark.parametrize("payload", [b"", b"\x01", b"\x01\x02\x03", _UPGRADE + b"\xff"])
def test_upgrade_tag_zero_leaves_body_validation_to_the_machine(payload: bytes) -> None:
    assert encoding.parse_upgrade_envelope(_UPGRADE + b"\x00" + payload) == (0, payload)
