"""State-word comparison at the module return boundary (spec §5.10)."""

import random

import pytest

from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError
from scripts.oracle.glaux_oracle.machine import Delegate, Plan, execute_plan
from scripts.oracle.glaux_oracle.world import CallContext, Execution, WorldState
from scripts.oracle.tests import world_support as w

_SEED = 0x7A51_0F56


@pytest.fixture
def compare():
    """Drive the delegate effect directly, including entry states unreachable through dispatch."""
    address = w.Config().address
    world = w.make_world()
    world = WorldState(world.components, {a: world.accounts[a] for a in (address, w.MODULE)})
    ex = Execution(world, w.context(), w.ORIGIN)
    ctx = CallContext("CALL", w.ORIGIN, address, address, 0, b"unknown", False, 0, 0)
    plan = Plan((Delegate(w.MODULE),))
    module = ex.account(w.MODULE).fixture
    module.update(behavior="write", slot=w.STATE_SLOT)

    def check(before: int, after: int, *, seed: int | None = None) -> None:
        ex.account(address).storage[w.STATE_SLOT] = before
        module["value"] = after
        try:
            output = execute_plan(ex, ctx, plan)
        except GlauxError as exc:
            observed = exc.code
        else:
            assert output == b""
            observed = None
        # The protected bits stay equal; a set PQ bit must remain set.
        flags_changed = ((before >> 57) & 0x7F) != ((after >> 57) & 0x7F)
        pq_fell = bool(before & (1 << 56)) and not (after & (1 << 56))
        expected = ErrorCode.BAD_STATE if flags_changed or pq_fell else None
        assert observed == expected, f"{seed=} before={before:#066x} after={after:#066x}"

    return check


def test_all_flag_byte_pairs(compare) -> None:
    fixed = (1 << 255) | (1 << 40) | 3
    for incoming in range(256):
        for outgoing in range(256):
            compare(fixed | (incoming << 56), fixed | (outgoing << 56))


def test_random_full_words(compare) -> None:
    rng = random.Random(_SEED)
    for _ in range(1024):
        before, after = rng.getrandbits(256), rng.getrandbits(256)
        compare(before, after, seed=_SEED)
        # Exercise matching protected bits often, with all free fields still independent.
        protected = 0xFE << 56
        compare(before, (after & ~protected) | (before & protected), seed=_SEED)


def test_dispatch_gate_all_flag_bytes() -> None:
    """Zero-value unknown calldata reaches a valid module exactly when the state gate passes."""
    address = w.Config().address
    fixed = (0xABCDEF << 64) | (5 << 40) | 9
    forwarded = 0
    for flags in range(256):
        pre = w.make_world(state=fixed | (flags << 56))
        storage = pre.accounts[address].storage
        storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (7 << 160)
        storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
        # Bits 60 (ANCHORED) and 56 (MODE_PQ) set, bits 57 (LOCK) and 59 (UPGRADED) clear: UPGRADED selects no
        # module. Bits 58 (ROTATED) and 61-63 never decide.
        admitted = flags & 0x1B == 0x11
        if admitted:
            result = w.run(pre, b"unknown")
            assert (result.status, result.returndata) == ("success", b"unknown"), hex(flags)
            assert [f.code_address for f in result.frames if f.kind == "DELEGATECALL"] == [w.MODULE]
            forwarded += 1
            continue
        del storage[w.MODULE_SLOT], storage[w.MODULE_HASH_SLOT]  # The rejection precedes both module slots.
        result = w.run(pre, b"unknown")
        w.assert_revert(result, pre, "NoModule")
        assert len(result.frames) == 1, hex(flags)
    assert forwarded == 16
