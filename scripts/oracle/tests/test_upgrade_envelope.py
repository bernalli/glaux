"""The reserved upgrade selector has no codec and no dispatch entry: it is an unknown selector."""

import pytest
from eth_utils import keccak

from scripts.oracle import gen_machine as gen
from scripts.oracle.glaux_oracle import consts, encoding, machine
from scripts.oracle.tests.support import SELECTOR_STRINGS
from scripts.oracle.tests.test_consts import ABI_SIGNATURES

_UPGRADE = bytes.fromhex("0a802238")
_HISTORICAL = bytes.fromhex("ad7b2e10")
_KNOWN = (
    *(keccak(text=text)[:4] for text in SELECTOR_STRINGS.values()),
    *(keccak(text=text)[:4] for text in ABI_SIGNATURES.values()),
)


def test_reserved_selector_is_outside_the_closed_entry_list() -> None:
    assert consts.SEL_UPGRADE == _UPGRADE == keccak(text="glaux.upgrade")[:4]
    assert _HISTORICAL == keccak(text="glaux.execute4337")[:4]
    assert len(set(_KNOWN)) == 22
    assert _UPGRADE not in _KNOWN
    assert _UPGRADE not in consts.COMPACT_SELECTORS
    assert _UPGRADE not in consts.SELECTOR_NAMES
    assert _UPGRADE not in consts.ABI_SELECTOR_NAMES
    assert "SEL_UPGRADE" not in consts.SELECTORS_BY_NAME
    assert "SEL_UPGRADE" not in machine.COMPACT_CHECKS


def test_upgrade_machinery_is_removed() -> None:
    """No envelope parser, signer digest, scheme slot or upgrade row remains to drift from the contracts."""
    assert not hasattr(encoding, "parse_upgrade_envelope")
    assert not hasattr(consts, "KNOWN_SELECTORS")
    assert not hasattr(consts, "PQ_SCHEME_SLOT")
    assert not hasattr(consts, "PQ_SCHEME_HASH_SLOT")
    for name in ("check_upgrade", "_upgrade_authority", "_upgrade_slh"):
        assert not hasattr(machine, name)


@pytest.mark.parametrize("tail", [b"", b"\x00", b"\x01", b"\x01\x99", b"\x00" + bytes(4), b"\x02" + _HISTORICAL])
def test_reserved_selector_is_not_a_compact_operation(tail: bytes) -> None:
    with pytest.raises(ValueError):
        encoding.parse_operation(_UPGRADE + tail)


@pytest.mark.parametrize("tail", [b"", b"\x00", b"\x01" + _HISTORICAL, bytes(200)])
def test_callvalue_matrix_classifies_the_reserved_selector_as_unknown(tail: bytes) -> None:
    assert "SEL_UPGRADE" not in gen.MATRIX_ENTRIES
    assert gen._entry_of(_UPGRADE + tail) == gen.A_UNKNOWN
    assert len(gen.MATRIX_ENTRIES) == 24
