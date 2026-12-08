"""Known-answer tests for tagged commitments and both authorization branches."""

import random

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import commitment
from scripts.oracle.glaux_oracle.errors import ErrorCode
from scripts.oracle.tests.support import ACCOUNT, NICK, SEED, ZERO, assert_reject, flip, uint


@pytest.mark.parametrize("kind", range(1, 5))
def test_commitment_slot_hash_packed_kind_and_key(kind: int) -> None:
    """The kind is one byte, without ABI padding, and commits to every key byte."""
    key = bytes(range(64 if kind <= 2 else 20))
    assert commitment.slot_hash(kind, key) == keccak(bytes([kind]) + key)


@pytest.mark.parametrize("pk", [ZERO, bytes(range(32)), bytes([255]) * 32])
def test_commitment_key_id_known_answer(pk: bytes) -> None:
    """A key identifier hashes exactly the public-key bytes."""
    assert commitment.key_id(pk) == keccak(pk)


@pytest.mark.parametrize("epoch", [0, 1, (1 << 32) - 1])
@pytest.mark.parametrize("count", range(5))
def test_commitment_pq_root_tag_epoch_and_zero_rule(epoch: int, count: int) -> None:
    """Zero rule ignores epoch here; grammar alone checks epoch coherence."""
    ids = tuple(uint(i + 1) if i < count else ZERO for i in range(4))
    expected = keccak(b"\x12" + uint(epoch, 4) + b"".join(ids)) if count else ZERO
    assert commitment.pq_root(epoch, ids) == expected


@pytest.mark.parametrize("n", [3, 4])
def test_commitment_x_and_c_known_answer(n: int) -> None:
    """Tags, order, widths and the final opaque X are independently recomputed."""
    pq_root, salt = keccak(b"reserve"), keccak(b"salt")
    expected_x = keccak(b"\x11" + pq_root + salt)
    slots = tuple(keccak(bytes([j])) for j in range(n))
    assert commitment.x_value(pq_root, salt) == expected_x
    assert commitment.commitment(n, slots, expected_x) == keccak(b"\x10" + bytes([n]) + b"".join(slots) + expected_x)


@pytest.mark.parametrize("deployer", [NICK, ACCOUNT, bytes(20)])
def test_commitment_create2_known_answer(deployer: bytes) -> None:
    """CREATE2 retains the final twenty bytes of the packed envelope hash."""
    salt, init_hash = keccak(b"salt"), keccak(b"init")
    expected = keccak(b"\xff" + deployer + salt + init_hash)[12:]
    assert commitment.create2_address(salt, init_hash, deployer) == expected
    if deployer == NICK:
        assert commitment.create2_address(salt, init_hash) == expected


def test_commitment_unrotated_create2_all_one_bit_mutations_bad_config() -> None:
    """Without ROTATED no opening holds, not even at the CREATE2 address or under matching high bits."""
    c, init_hash = keccak(b"configuration"), keccak(b"init")
    account = keccak(b"\xff" + NICK + c + init_hash)[12:]
    st = (1 << 60) | 123 | (42 << 40)
    high = (int.from_bytes(c) >> 64) << 64
    for unrotated in (st, st | high):
        assert commitment.check_commitment(unrotated, c, account, init_hash) is False
        assert_reject(
            lambda unrotated=unrotated: commitment.require_commitment(unrotated, c, account, init_hash),
            ErrorCode.BAD_CONFIG,
        )
    for field, original in enumerate((c, account, init_hash)):
        for bit in range(len(original) * 8):
            args = [c, account, init_hash]
            args[field] = flip(original, bit // 8, bit % 8)
            assert commitment.check_commitment(st, *args) is False
            assert_reject(lambda args=args: commitment.require_commitment(st, *args), ErrorCode.BAD_CONFIG)
    anchored = commitment.with_commitment(st, c)
    assert anchored == st | high | (1 << 58)
    assert commitment.check_commitment(anchored, c, account, init_hash) is True
    commitment.require_commitment(anchored, c, account, init_hash)
    assert commitment.check_commitment(anchored & ~(1 << 58), c, account, init_hash) is False


def test_commitment_rotated_high192_all_one_bit_mutations_bad_config() -> None:
    """After rotation, precisely the high 192 commitment bits are compared."""
    c, init_hash = keccak(b"configuration"), keccak(b"init")
    st = (int.from_bytes(c) & ~((1 << 64) - 1)) | (1 << 58) | 19
    assert commitment.check_commitment(st, c, ACCOUNT, init_hash) is True
    commitment.require_commitment(st, c, ACCOUNT, init_hash)
    for bit in range(256):
        changed = flip(c, bit // 8, bit % 8)
        accepted = bit >= 192
        assert commitment.check_commitment(st, changed, ACCOUNT, init_hash) is accepted
        if not accepted:
            assert_reject(
                lambda changed=changed: commitment.require_commitment(st, changed, ACCOUNT, init_hash),
                ErrorCode.BAD_CONFIG,
            )
    assert commitment.check_commitment(st, c, bytes(20), ZERO) is True


def test_commitment_with_commitment_preserves_low64_sets_rotated() -> None:
    """Preserve every low bit, except the deliberately set ROTATED bit."""
    rng = random.Random(SEED)
    for st in [0, (1 << 256) - 1, *(1 << bit for bit in range(256)), *(rng.getrandbits(256) for _ in range(100))]:
        c = rng.randbytes(32)
        actual = commitment.with_commitment(st, c)
        assert actual == (st & ((1 << 64) - 1)) | (1 << 58) | ((int.from_bytes(c) >> 64) << 64)
        assert (actual & ((1 << 64) - 1)) == ((st & ((1 << 64) - 1)) | (1 << 58))


@pytest.mark.parametrize("wrong", [bytearray(32), "0x00", 0])
def test_commitment_wrong_python_byte_type_type_error(wrong: object) -> None:
    """API usage errors are not silently converted into contract rejections."""
    with pytest.raises(TypeError):
        commitment.key_id(wrong)
