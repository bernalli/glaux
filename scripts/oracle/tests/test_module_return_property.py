"""State-word comparison at the module return boundary (spec §5.10), under both profiles.

Compare both return guards against independent state-word predicates.
"""

import random

import pytest

from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError
from scripts.oracle.glaux_oracle.machine import Delegate, Plan, Profile, execute_plan
from scripts.oracle.glaux_oracle.world import CallContext, Execution, WorldState
from scripts.oracle.tests import world_support as w

_SEED = 0x7A51_0F56
_ROOT = 0x5EED


def _v04_rules_fail(before: int, after: int, root: int) -> bool:
    """The module word and hash stay as installed; only the state word moves. Rules S1, S2 and R1 can fail."""
    if before & (w.MODE_PQ | w.UPGRADED) != w.MODE_PQ:
        return False
    s1 = (before ^ after) >> 40 != 0
    s2 = (after - before) % (1 << 40) > 255
    return s1 or s2 or root == 0


@pytest.fixture(params=list(Profile), ids=lambda profile: profile.value)
def compare(request):
    """Drive the delegate effect directly, including entry states unreachable through dispatch."""
    profile: Profile = request.param
    address = w.Config().address
    world = w.make_world()
    world = WorldState(world.components, {a: world.accounts[a] for a in (address, w.MODULE)})
    world.accounts[address].storage[w.ROOT_SLOT] = _ROOT
    ex = Execution(world, w.context(), w.ORIGIN, profile=profile)
    ctx = CallContext("CALL", w.ORIGIN, address, address, 0, b"unknown", False, 0, 0)
    plan = Plan((Delegate(w.MODULE),))
    module = ex.account(w.MODULE).fixture
    module.update(behavior="write", slot=w.STATE_SLOT)

    def check(before: int, after: int, *, seed: int | None = None, root: int = _ROOT) -> None:
        storage = ex.account(address).storage
        storage[w.STATE_SLOT] = before
        storage[w.ROOT_SLOT] = root
        module["value"] = after
        try:
            output = execute_plan(ex, ctx, plan, profile=profile)
        except GlauxError as exc:
            observed = exc.code
        else:
            assert output == b""
            observed = None
        # The protected bits stay equal; a set PQ bit must remain set.
        flags_changed = ((before >> 57) & 0x7F) != ((after >> 57) & 0x7F)
        pq_fell = bool(before & (1 << 56)) and not (after & (1 << 56))
        core = profile is Profile.V04 and _v04_rules_fail(before, after, root)
        if profile is Profile.SPEC:
            if not before & w.UPGRADED:
                if before & w.LOCK:
                    fault = before != after
                else:
                    fault = (before ^ after) >> 40 != 0 or not 0 <= after - before <= 255
            else:
                pq_nonce_fault = bool(before & w.MODE_PQ) and (
                    (before ^ after) >> 40 != 0 or (after - before) % (1 << 40) > 255
                )
                fault = flags_changed or pq_fell or root == 0 or pq_nonce_fault
        else:
            fault = flags_changed or pq_fell or core
        expected = ErrorCode.BAD_STATE if fault else None
        assert observed == expected, f"{profile=} {seed=} before={before:#066x} after={after:#066x}"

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
        # A nonce step inside the bound, everything else kept, with and without a PQ root.
        step = rng.randrange(0, 512)
        nonce = (before + step) & ((1 << 40) - 1)
        compare(before, (before & ~((1 << 40) - 1)) | nonce, seed=_SEED)
        compare(before, (before & ~((1 << 40) - 1)) | nonce, seed=_SEED, root=0)


@pytest.mark.parametrize("profile", list(Profile), ids=lambda profile: profile.value)
def test_dispatch_gate_all_flag_bytes(profile: Profile) -> None:
    """Zero-value unknown calldata reaches a valid module exactly when the state gate passes."""
    cfg = w.Config()
    address = cfg.address
    fixed = (0xABCDEF << 64) | (5 << 40) | 9
    forwarded = 0
    for flags in range(256):
        pre = w.make_world(state=fixed | (flags << 56))
        storage = pre.accounts[address].storage
        storage[w.ROOT_SLOT] = _ROOT  # The PQ root of a migrated account is nonzero (rule R1).
        storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (7 << 160)
        storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
        if profile is Profile.SPEC:
            admitted = flags & 0x12 == 0x10
        else:
            admitted = flags & 0x1B == 0x11
        if admitted:
            result = w.run(pre, b"unknown", profile=profile)
            assert (result.status, result.returndata) == ("success", b"unknown"), hex(flags)
            assert [f.code_address for f in result.frames if f.kind == "DELEGATECALL"] == [w.MODULE]
            forwarded += 1
            continue
        del storage[w.MODULE_SLOT], storage[w.MODULE_HASH_SLOT]  # The rejection precedes both module slots.
        result = w.run(pre, b"unknown", profile=profile)
        w.assert_revert(result, pre, "NoModule")
        assert len(result.frames) == 1, hex(flags)
    assert forwarded == (64 if profile is Profile.SPEC else 16)
