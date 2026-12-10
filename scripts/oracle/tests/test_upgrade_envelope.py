"""Wire boundaries of the v0.5.0 upgrade port."""

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, digest, encoding
from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError

UPGRADE = bytes.fromhex("0a802238")
TARGET = bytes(range(20))
CODE_HASH = keccak(b"target")
HEAD = (7).to_bytes(4, "big") + (2**39 + 5).to_bytes(5, "big") + TARGET + CODE_HASH
FRAME = UPGRADE + b"\x00" + HEAD + bytes(132 + 7889) + b"\x03" + bytes(7888)


def test_classifier_has_24_account_selectors() -> None:
    assert len(consts.COMPACT_SELECTORS) == 11
    assert len(consts.ABI_SELECTOR_NAMES) == 13
    assert len(consts.KNOWN_SELECTORS) == 24
    assert consts.SEL_LAYOUT.hex() == "4e49827e"
    assert consts.SEL_CHECK_UPGRADE.hex() == "94e68094"
    assert consts.SEL_CLASSIFY.hex() == "565a9174"
    assert consts.IID_PQ_RESERVE.hex() == "c73bddda"


def test_activate_envelope_offsets_and_round_trip() -> None:
    body = encoding.parse_operation(FRAME)
    assert len(FRAME) == 15_976
    assert (body.n, body.valid_until, body.destination, body.code_hash) == (7, 2**39 + 5, TARGET, CODE_HASH)
    assert body.opening.pq_root == bytes(32)
    assert (body.pair.a.index, body.pair.b.index) == (0, 3)
    assert encoding.encode_operation(body) == FRAME


@pytest.mark.parametrize(
    "data", [UPGRADE, UPGRADE + b"\x02", UPGRADE + b"\x01", FRAME[:-1], FRAME + b"x"],
    ids=["missing-tag", "unknown-tag", "empty-scheme", "truncated-activation", "trailing-byte"],
)
def test_malformed_upgrade_envelope(data: bytes) -> None:
    with pytest.raises(GlauxError) as caught:
        encoding.parse_operation(data)
    assert caught.value.code is ErrorCode.BAD_ENCODING


def test_scheme_payload_is_opaque_to_the_codec() -> None:
    frame = UPGRADE + b"\x01" + UPGRADE
    body = encoding.parse_operation(frame)
    assert body.payload == UPGRADE
    assert encoding.encode_operation(body) == frame


def test_upgrade_digest_abi_words() -> None:
    clone = b"\xaa" * 20
    root = keccak(b"all 32 bytes of the reserve")
    type_hash = keccak(text=(
        "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,"
        "bytes32 pqRoot,bytes32 curveConfig)"
    ))
    struct_hash = keccak(encode(
        ["bytes32", "address", "bytes32", "uint32", "uint40", "bytes32", "bytes32"],
        [type_hash, TARGET, CODE_HASH, 7, 2**39 + 5, root, bytes(32)],
    ))
    assert digest.upgrade_digest(clone, TARGET, CODE_HASH, 7, 2**39 + 5, root) == keccak(
        b"\x19\x00" + clone + struct_hash
    )
