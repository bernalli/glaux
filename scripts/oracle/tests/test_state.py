"""State-word extraction and module packing from explicit bit formulas.

The normative flag predicates are mode_pq, locked, rotated, upgraded and anchored.
"""

import random

import pytest

from scripts.oracle.glaux_oracle import state
from scripts.oracle.tests.support import ACCOUNT, SEED


@pytest.mark.parametrize("st", [0, (1 << 256) - 1, *(1 << bit for bit in range(256))])
def test_state_nonce_update_nonce_and_flags_each_bit(st: int) -> None:
    """Each field excludes every unrelated bit, including reserved and high bits."""
    assert state.nonce(st) == st & ((1 << 40) - 1)
    assert state.update_nonce(st) == (st >> 40) & ((1 << 16) - 1)
    for name, bit in (("mode_pq", 56), ("locked", 57), ("rotated", 58), ("upgraded", 59), ("anchored", 60)):
        assert getattr(state, name)(st) is bool(st & (1 << bit))


@pytest.mark.parametrize("module", [bytes(20), ACCOUNT, bytes([255]) * 20])
@pytest.mark.parametrize("epoch", [0, 1, (1 << 32) - 1])
def test_state_pack_unpack_module_known_answer(module: bytes, epoch: int) -> None:
    """Address occupies the low 160 bits, epoch the following 32."""
    expected = int.from_bytes(module) | epoch << 160
    assert state.pack_module(module, epoch) == expected
    assert state.unpack_module(expected) == (module, epoch)
    assert state.unpack_module(expected | (((1 << 64) - 1) << 192)) == (module, epoch)


def test_state_seeded_module_roundtrip_independent_words() -> None:
    """Random words exercise both field boundaries and ignored high bits."""
    rng = random.Random(SEED)
    for _ in range(1000):
        word = rng.getrandbits(256)
        module, epoch = (word & ((1 << 160) - 1)).to_bytes(20), (word >> 160) & ((1 << 32) - 1)
        assert state.unpack_module(word) == (module, epoch)
        assert state.pack_module(module, epoch) == word & ((1 << 192) - 1)
