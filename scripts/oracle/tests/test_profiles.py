# SPDX-License-Identifier: MIT
"""The two oracle profiles: `Profile.SPEC` (the current runtime) and `Profile.V04` (the v0.4.0 runtime).

Every entry takes the profile as a mandatory keyword argument with no default, and no module holds a default one.
The v0.4.0 rules checked here, against `GlauxAccount`:

- `_moduleFrameFault` (rules S1, S2, M1-M4, R1 with `STEP_MAX`) after each module frame of an account in MODE_PQ
  with UPGRADED clear;
- `_execute4337`, which answers BadState for MODE_PQ (and for a missing ANCHORED, LOCK or UPGRADED) before a
  module slot is read, and runs its batch with `STOP_ON_PQ`.
"""

import inspect
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import encoding, machine, world
from scripts.oracle.glaux_oracle.errors import ErrorCode, GlauxError, OracleModelError
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.glaux_oracle.world import CallContext, Execution
from scripts.oracle.tests import world_support as w
from scripts.oracle.tests.world_support import pq_signer as pq_signer

PROFILES = pytest.mark.parametrize("profile", list(Profile), ids=lambda profile: profile.value)
NONCE = (1 << 40) - 1
EPOCH = 7
ROOT = 0x5EED
BUDGET = 120_000
UNKNOWN = b"\x99\x88\x77\x66\x55"


# ---------------------------------------------------------------------------
# The profile is mandatory everywhere.
# ---------------------------------------------------------------------------

ENTRIES = (
    machine.plan_call,
    machine.execute_plan,
    machine.account_call,
    machine.check_unknown,
    machine.check_exec4337,
    machine.call_overhead,
    world.apply_action,
    world.Execution.__init__,
    world.Worlds.apply,
)


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda entry: entry.__qualname__)
def test_profile_is_keyword_only_without_default(entry: Callable[..., object]) -> None:
    parameter = inspect.signature(entry).parameters["profile"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_no_module_holds_a_default_profile() -> None:
    for module in (machine, world):
        assert not [name for name, value in vars(module).items() if isinstance(value, Profile)], module.__name__


def test_profile_values() -> None:
    assert [(profile.name, profile.value) for profile in Profile] == [("SPEC", "spec"), ("V04", "v04")]


def _frame(profile: Profile = Profile.V04) -> tuple[Execution, CallContext]:
    cfg = w.Config()
    ex = Execution(w.make_world(cfg), w.context(), w.ORIGIN, profile=profile)
    ctx = CallContext("CALL", w.ORIGIN, cfg.address, cfg.address, 0, UNKNOWN, False, 0, ex.open_frame())
    return ex, ctx


def _calls_without_profile() -> dict[str, Callable[..., object]]:
    """Each entry, called with every argument but the profile."""
    cfg, ctx = w.Config(), w.context()
    pre = w.make_world(cfg)
    exec4337 = w.exec4337(cfg)
    action = world.Action(w.ORIGIN, cfg.address, 0, UNKNOWN, 10_000_000)

    def worlds() -> world.Worlds:
        return world.Worlds((pre, ctx), (deepcopy(pre), w.context(chain_id=2)))

    return {
        "plan_call": lambda **kw: machine.plan_call(pre, ctx, cfg.address, UNKNOWN, 0, w.ORIGIN, **kw),
        "check_unknown": lambda **kw: machine.check_unknown(pre, ctx, cfg.address, UNKNOWN, 0, w.ORIGIN, **kw),
        "check_exec4337": lambda **kw: machine.check_exec4337(pre, ctx, cfg.address, exec4337, 0, w.EP, **kw),
        "call_overhead": lambda **kw: machine.call_overhead(1, 0, 0, **kw),
        "execute_plan": lambda **kw: machine.execute_plan(*_frame(), machine.Plan(), **kw),
        "account_call": lambda **kw: machine.account_call(*_frame(), **kw),
        "Execution": lambda **kw: Execution(pre, ctx, w.ORIGIN, **kw),
        "apply_action": lambda **kw: world.apply_action(pre, ctx, action, **kw),
        "Worlds.apply": lambda **kw: worlds().apply("A", action, **kw),
    }


@pytest.mark.parametrize("name", sorted(_calls_without_profile()))
def test_missing_profile_is_a_type_error(name: str) -> None:
    call = _calls_without_profile()[name]
    with pytest.raises(TypeError, match="profile"):
        call()


@pytest.mark.parametrize("name", sorted(_calls_without_profile()))
@pytest.mark.parametrize("bad", ["v04", "spec", None, 0])
def test_a_profile_name_is_not_a_profile(name: str, bad: object) -> None:
    call = _calls_without_profile()[name]
    with pytest.raises(TypeError, match="profile"):
        call(profile=bad)


def test_one_execution_runs_one_profile() -> None:
    ex, ctx = _frame(Profile.V04)
    with pytest.raises(OracleModelError):
        machine.execute_plan(ex, ctx, machine.Plan(), profile=Profile.SPEC)
    with pytest.raises(OracleModelError):
        machine.account_call(ex, ctx, profile=Profile.SPEC)


# ---------------------------------------------------------------------------
# `module_frame_fault`: one rule at a time.
# ---------------------------------------------------------------------------

STATE = w.ANCHORED | w.MODE_PQ | (3 << 40) | 5
WORD = int.from_bytes(w.MODULE, "big") | (EPOCH << 160)
HASH = int.from_bytes(keccak(b"module"), "big")
EMPTY = int.from_bytes(keccak(b""), "big")


def _fault(
    after_state: int = STATE,
    after_word: int = WORD,
    after_hash: int = HASH,
    *,
    before_state: int = STATE,
    before_word: int = WORD,
    root: int = ROOT,
) -> int:
    """`module_frame_fault` around an installed module (expected hash `HASH`) on a nonzero root."""
    return machine.module_frame_fault_v04(before_state, after_state, before_word, HASH, after_word, after_hash, root)


def _nonce(state: int, nonce: int) -> int:
    return (state & ~NONCE) | (nonce & NONCE)


def _epoch(word: int, epoch: int) -> int:
    return (word & ~(((1 << 32) - 1) << 160)) | ((epoch & ((1 << 32) - 1)) << 160)


def test_fault_bits_and_step_max() -> None:
    bits = (machine.FAULT_S1, machine.FAULT_S2, machine.FAULT_M1, machine.FAULT_M2)
    bits += (machine.FAULT_M3, machine.FAULT_M4, machine.FAULT_R1)
    assert bits == tuple(1 << bit for bit in range(7))
    assert machine.STEP_MAX == 255


def test_an_unchanged_frame_is_clean() -> None:
    assert _fault() == 0


@pytest.mark.parametrize(
    "before,after,fault",
    [
        (5, 5 + 1, 0),
        (5, 5 + 255, 0),
        (5, 5 + 256, machine.FAULT_S2),
        (5, 4, machine.FAULT_S2),  # A step back is a step of 2^40 - 1.
        (NONCE, 254, 0),  # The step is taken modulo 2^40.
        (NONCE, 255, machine.FAULT_S2),
        (NONCE - 1, 0, 0),
    ],
)
def test_S2_nonce_step(before: int, after: int, fault: int) -> None:
    assert _fault(_nonce(STATE, after), before_state=_nonce(STATE, before)) == fault


@pytest.mark.parametrize("bit", [40, 55, 57, 58, 60, 63, 64, 200, 255])
def test_S1_only_the_nonce_moves(bit: int) -> None:
    assert _fault(STATE ^ (1 << bit)) == machine.FAULT_S1


def test_S1_the_mode_pq_bit_is_kept() -> None:
    # Clearing MODE_PQ is a change outside the nonce; the protected-bit check refuses it as well.
    assert _fault(STATE ^ w.MODE_PQ) == machine.FAULT_S1


def test_M1_high_bits_of_the_module_word() -> None:
    # Same epoch, changed word: M3 as well.
    assert _fault(after_word=WORD | (1 << 192)) == machine.FAULT_M1 | machine.FAULT_M3
    assert _fault(after_word=_epoch(WORD, EPOCH + 1) | (1 << 255)) == machine.FAULT_M1


@pytest.mark.parametrize(
    "before,after,fault",
    [
        (EPOCH, EPOCH + 1, 0),
        (EPOCH, EPOCH + 255, 0),
        (EPOCH, EPOCH + 256, machine.FAULT_M2),
        (EPOCH, EPOCH - 1, machine.FAULT_M2),
        ((1 << 32) - 1, 254, 0),  # The step is taken modulo 2^32.
        ((1 << 32) - 1, 255, machine.FAULT_M2),
    ],
)
def test_M2_epoch_step(before: int, after: int, fault: int) -> None:
    assert _fault(after_word=_epoch(WORD, after), before_word=_epoch(WORD, before)) == fault


def test_M3_an_unchanged_epoch_keeps_word_and_hash() -> None:
    other = int.from_bytes(w.RECIPIENT, "big") | (EPOCH << 160)
    assert _fault(after_word=other) == machine.FAULT_M3
    assert _fault(after_hash=HASH ^ 1) == machine.FAULT_M3
    assert _fault(after_word=EPOCH << 160, after_hash=0) == machine.FAULT_M3


@pytest.mark.parametrize(
    "address,code_hash,fault",
    [
        (w.MODULE, HASH, 0),
        (w.RECIPIENT, HASH ^ 1, 0),
        (w.ZERO_ADDRESS, 0, 0),  # Removal.
        (w.ZERO_ADDRESS, HASH, machine.FAULT_M4),
        (w.MODULE, 0, machine.FAULT_M4),
        (w.MODULE, EMPTY, machine.FAULT_M4),
        (w.ZERO_ADDRESS, EMPTY, machine.FAULT_M4),
    ],
)
def test_M4_a_new_epoch_stores_a_valid_pair(address: bytes, code_hash: int, fault: int) -> None:
    word = int.from_bytes(address, "big") | ((EPOCH + 1) << 160)
    assert _fault(after_word=word, after_hash=code_hash) == fault


def test_R1_the_pq_root_is_nonzero() -> None:
    assert _fault(root=0) == machine.FAULT_R1
    assert _fault(root=1) == 0


@pytest.mark.parametrize(
    "before",
    [w.ANCHORED, w.ANCHORED | w.MODE_PQ | w.UPGRADED, w.MODE_PQ | w.UPGRADED, w.UPGRADED, 0],
    ids=["curve", "pq-upgraded", "unanchored-pq-upgraded", "upgraded-only", "zero"],
)
def test_rules_hold_only_for_mode_pq_without_upgraded(before: int) -> None:
    assert _fault(before_state=before, after_state=before ^ (1 << 200), after_word=WORD | (1 << 192), root=0) == 0


def test_rules_accumulate() -> None:
    """Every failed rule sets its bit; M3 (unchanged epoch) and M4 (changed epoch) exclude each other."""
    after_state = _nonce(STATE, 5 + 256) ^ (1 << 100)
    stepped = (_epoch(WORD, EPOCH + 256) | (1 << 192)) & ~((1 << 160) - 1)
    everything_but_m3 = ((1 << 7) - 1) ^ machine.FAULT_M3
    assert _fault(after_state, stepped, EMPTY, root=0) == everything_but_m3
    kept = WORD | (1 << 192)
    everything_but_m2_m4 = ((1 << 7) - 1) ^ machine.FAULT_M2 ^ machine.FAULT_M4
    assert _fault(after_state, kept, EMPTY, root=0) == everything_but_m2_m4


# ---------------------------------------------------------------------------
# The module frame end to end.
# ---------------------------------------------------------------------------


def _module_world(behavior: str, root: int = ROOT, **fixture: int) -> world.WorldState:
    cfg = w.Config()
    pre = w.make_world(cfg, state=STATE)
    storage = pre.accounts[cfg.address].storage
    storage[w.ROOT_SLOT] = root
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (EPOCH << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
    pre.accounts[w.MODULE].fixture.update(behavior=behavior, **fixture)
    return pre


def _module_hash(pre: world.WorldState) -> int:
    return int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")


OTHER_WORD = int.from_bytes(w.RECIPIENT, "big") | (EPOCH << 160)
#: Case → (slot, value, whether v0.4.0 admits the frame) of the one write of the module.
WRITES = {
    "nonce+1": lambda pre: (w.STATE_SLOT, _nonce(STATE, 6), True),
    "nonce+255": lambda pre: (w.STATE_SLOT, _nonce(STATE, 5 + 255), True),
    "nonce+256": lambda pre: (w.STATE_SLOT, _nonce(STATE, 5 + 256), False),
    "update-nonce": lambda pre: (w.STATE_SLOT, STATE + (1 << 40), False),
    "root-cleared": lambda pre: (w.ROOT_SLOT, 0, False),
    "root-changed": lambda pre: (w.ROOT_SLOT, ROOT + 1, True),
    "epoch+1": lambda pre: (w.MODULE_SLOT, _epoch(WORD, EPOCH + 1), True),
    "epoch+256": lambda pre: (w.MODULE_SLOT, _epoch(WORD, EPOCH + 256), False),
    "removed-without-hash": lambda pre: (w.MODULE_SLOT, (EPOCH + 1) << 160, False),
    "same-epoch-new-address": lambda pre: (w.MODULE_SLOT, OTHER_WORD, False),
    "hash-changed": lambda pre: (w.MODULE_HASH_SLOT, _module_hash(pre) ^ 1, False),
    "high-word": lambda pre: (w.MODULE_SLOT, WORD | (1 << 192), False),
}


@PROFILES
@pytest.mark.parametrize("case", sorted(WRITES))
def test_module_frame_writes(case: str, profile: Profile) -> None:
    """Both runtimes enforce the base PQ frame rules."""
    pre = _module_world("write")
    slot, value, admitted = WRITES[case](pre)
    pre.accounts[w.MODULE].fixture.update(slot=slot, value=value)
    result = w.run(pre, UNKNOWN, profile=profile)
    if profile is Profile.SPEC:
        admitted = case in ("nonce+1", "nonce+255")
    if admitted:
        assert (result.status, result.returndata) == ("success", b"")
        address = w.Config().address
        assert result.world.accounts[address].storage[slot] == value
        assert [(x.address, x.slot, x.value, x.reverted) for x in result.writes] == [(address, slot, value, False)]
        return
    w.assert_revert(result, pre, "BadState")
    assert [f.kind for f in result.frames] == ["CALL", "DELEGATECALL"]


@PROFILES
@pytest.mark.parametrize("behavior", ["echo", "revert"])
def test_unchanged_zero_root_after_base_module_frame(behavior: str, profile: Profile) -> None:
    """The historical profile requires a nonzero root; the current base frame preserves the root."""
    pre = _module_world(behavior, root=0)
    result = w.run(pre, UNKNOWN, profile=profile)
    if profile is Profile.V04:
        w.assert_revert(result, pre, "BadState")
    elif behavior == "revert":
        assert (result.status, result.returndata) == ("revert", b"module revert")
    else:
        assert (result.status, result.returndata) == ("success", UNKNOWN)


def test_upgraded_closes_the_gate_before_any_frame() -> None:
    """With UPGRADED the fallback selects no module: no frame runs, so a zero root is never examined."""
    pre = _module_world("echo", root=0)
    pre.accounts[w.Config().address].storage[w.STATE_SLOT] = STATE | w.UPGRADED
    w.assert_revert(w.run(pre, UNKNOWN, profile=Profile.V04), pre, "NoModule")


# ---------------------------------------------------------------------------
# EXEC4337 under the v0.4.0 runtime.
# ---------------------------------------------------------------------------


@PROFILES
def test_exec4337_in_mode_pq(profile: Profile) -> None:
    """Neither native EXEC4337 lane reads the module record after MIGRA."""
    cfg = w.Config()
    pre = _module_world("echo")
    data = w.exec4337(cfg)
    storage = pre.accounts[cfg.address].storage
    del storage[w.MODULE_SLOT], storage[w.MODULE_HASH_SLOT]
    result = w.run(pre, data, sender=w.EP, profile=profile)
    w.assert_revert(result, pre, "BadState", sender=w.EP)
    assert len(result.frames) == 1
    with pytest.raises(GlauxError) as caught:
        machine.check_exec4337(pre, w.context(), cfg.address, data, 0, w.EP, profile=profile)
    assert (caught.value.code, caught.value.detail) == (ErrorCode.BAD_STATE, "EXEC4337 2: state")


@pytest.mark.parametrize(
    "flags",
    [0, w.MODE_PQ, w.ANCHORED | w.LOCK, w.ANCHORED | w.UPGRADED, w.ANCHORED | w.MODE_PQ | w.LOCK],
    ids=["zero", "mode-pq", "lock", "upgraded", "mode-pq-lock"],
)
def test_exec4337_v04_state_guard(flags: int) -> None:
    cfg = w.Config()
    pre = w.make_world(cfg, state=flags)
    storage = pre.accounts[cfg.address].storage
    del storage[w.MODULE_SLOT], storage[w.MODULE_HASH_SLOT]
    result = w.run(pre, w.exec4337(cfg), sender=w.EP, profile=Profile.V04)
    w.assert_revert(result, pre, "BadState", sender=w.EP)


# ---------------------------------------------------------------------------
# STOP_ON_PQ: a call that migrates the account ends the EXEC4337 batch.
# ---------------------------------------------------------------------------


def _batch(state: int, stop_on_pq: bool) -> tuple[Execution, CallContext, machine.RunCalls]:
    cfg = w.Config()
    pre = w.make_world(cfg, state=state)
    ex = Execution(pre, w.context(), w.EP, profile=Profile.V04)
    ctx = CallContext("CALL", w.EP, cfg.address, cfg.address, 0, b"", False, 0, ex.open_frame())
    calls = tuple(encoding.Call(w.RECIPIENT, value, BUDGET, b"") for value in (1, 2, 4))
    return ex, ctx, machine.RunCalls(encoding.Calls(calls), stop_on_pq=stop_on_pq)


@pytest.mark.parametrize("stop_on_pq", [False, True])
@pytest.mark.parametrize("mode_pq", [False, True])
def test_stop_on_pq_reads_the_state_before_each_later_call(mode_pq: bool, stop_on_pq: bool) -> None:
    """The first call is never stopped; each later one reads MODE_PQ live, before its floor and its call."""
    ex, ctx, run = _batch(w.ANCHORED | (w.MODE_PQ if mode_pq else 0), stop_on_pq)
    if mode_pq and stop_on_pq:
        with pytest.raises(GlauxError) as caught:
            machine.execute_plan(ex, ctx, machine.Plan((run,)), profile=Profile.V04)
        assert caught.value.code is ErrorCode.BAD_STATE
        assert len(ex.call_floors) == 1
        assert [f.to for f in ex.frames[1:] if f is not None] == [w.RECIPIENT]
        return
    machine.execute_plan(ex, ctx, machine.Plan((run,)), profile=Profile.V04)
    assert len(ex.call_floors) == 3
    assert ex.account(w.RECIPIENT).balance == 7


def _migrating_batch(
    signer: w.PqSigner, migrate_first: bool, profile: Profile
) -> tuple[w.Config, world.WorldState, bytes, bytes]:
    """An EXEC4337 batch of a curve account: a self-call MIGRA (no module) and a payment, in either order."""
    cfg = w.pq_config(signer)
    pre = w.make_world(cfg)
    migra = w.pq_migra(cfg, signer, v04=profile is Profile.V04)
    migration = (cfg.address, 0, migra)
    payment = (w.RECIPIENT, 3, b"")
    calls = (migration, payment) if migrate_first else (payment, migration)
    return cfg, pre, w.exec4337(cfg, calls=calls), migra


@PROFILES
def test_stop_on_pq_after_an_intra_batch_migration(pq_signer: w.PqSigner, profile: Profile) -> None:
    """MIGRA as the first call of an EXEC4337 batch: the v0.4.0 runtime refuses the second call and the batch."""
    cfg, pre, data, migra = _migrating_batch(pq_signer, migrate_first=True, profile=profile)
    result = w.run(pre, data, sender=w.EP, profile=profile)
    migrations = [f for f in result.frames if f.to == cfg.address and f.input == migra]
    assert [(f.sender, f.status) for f in migrations] == [(cfg.address, "success")]
    payments = [f for f in result.frames if f.to == w.RECIPIENT]
    w.assert_revert(result, pre, "BadState", sender=w.EP)
    assert not payments


@PROFILES
def test_a_migration_as_the_last_call_completes(pq_signer: w.PqSigner, profile: Profile) -> None:
    """STOP_ON_PQ stops only later calls: a batch that migrates in its last call succeeds under both profiles."""
    cfg, pre, data, _ = _migrating_batch(pq_signer, migrate_first=False, profile=profile)
    result = w.run(pre, data, sender=w.EP, profile=profile)
    assert (result.status, result.returndata) == ("success", b"")
    assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] & w.MODE_PQ
    assert result.world.accounts[w.RECIPIENT].balance == pre.accounts[w.RECIPIENT].balance + 3


# ---------------------------------------------------------------------------
# CALL_OVERHEAD_NEW_ACCOUNT: the rule table.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,balance,code_size,v04",
    [
        (0, 0, 0, machine.CALL_OVERHEAD),
        (1, 0, 0, machine.CALL_OVERHEAD_NEW_ACCOUNT),
        (1, 1, 0, machine.CALL_OVERHEAD),
        (1, 0, 1, machine.CALL_OVERHEAD),
        (1, 1, 1, machine.CALL_OVERHEAD),
        ((1 << 256) - 1, 0, 0, machine.CALL_OVERHEAD_NEW_ACCOUNT),
    ],
)
def test_call_overhead_new_account(value: int, balance: int, code_size: int, v04: int) -> None:
    assert machine.call_overhead(value, balance, code_size, profile=Profile.V04) == v04
    assert machine.call_overhead(value, balance, code_size, profile=Profile.SPEC) == v04
    assert (machine.CALL_OVERHEAD, machine.CALL_OVERHEAD_NEW_ACCOUNT) == (39_456, 250_000)
    # It replaces the base overhead, it is not added to it.
    created = machine.call_gas_threshold(1, machine.CALL_OVERHEAD_NEW_ACCOUNT)
    assert created - machine.call_gas_threshold(1) == 250_000 - 39_456


def test_the_new_account_overhead_reads_the_target_as_the_call_finds_it() -> None:
    cfg = w.Config()
    pre = w.make_world(cfg)
    pre.accounts[w.RECIPIENT] = replace(pre.accounts[w.RECIPIENT], kind="none", nonce=0, code_hash=w.ZERO)
    ex = Execution(pre, w.context(), w.EP, profile=Profile.V04)
    ctx = CallContext("CALL", w.EP, cfg.address, cfg.address, 0, b"", False, 0, ex.open_frame())
    calls = (encoding.Call(w.RECIPIENT, 1, BUDGET, b""), encoding.Call(w.RECIPIENT, 1, BUDGET, b""))
    machine.execute_plan(ex, ctx, machine.Plan((machine.RunCalls(encoding.Calls(calls)),)), profile=Profile.V04)
    assert ex.call_floors == [
        machine.call_gas_threshold(BUDGET, machine.CALL_OVERHEAD_NEW_ACCOUNT),
        machine.call_gas_threshold(BUDGET),
    ]


@pytest.mark.parametrize("module_change", [False, True])
def test_module_wire_formats_and_digests_are_revision_specific(module_change):
    from scripts.oracle.glaux_oracle import consts, digest

    root = keccak(b"root")
    module_hash = keccak(b"module")
    opening = encoding.build_pq_opening(1, (root, module_hash, bytes(32), bytes(32)))
    leg = encoding.PqSig(0, bytes(32), bytes(7856))
    pair = encoding.PqPair(leg, replace(leg, index=1))
    if module_change:
        body = encoding.PqSetModule(opening, w.MODULE, module_hash, pair)
        old_type = "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)"
        fields = root + w.word(1) + w.MODULE.rjust(32, b"\x00") + module_hash
        struct = digest.pqmodule_struct_hash
        args = (root, 1, w.MODULE, module_hash)
    else:
        body = encoding.Migra((), opening, w.MODULE, module_hash, pair)
        old_type = "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)"
        fields = root + w.MODULE.rjust(32, b"\x00") + module_hash
        struct = digest.migra_struct_hash
        args = (root, w.MODULE, module_hash)
    assert struct(*args, v04=True) == keccak(keccak(text=old_type) + fields)
    assert struct(*args) != struct(*args, v04=True)
    old = encoding.encode_operation(body, v04=True)
    current = encoding.encode_operation(body)
    assert len(current) == len(old) + 32
    assert encoding.parse_operation(old, v04=True) == body == encoding.parse_operation(current)
    for data, v04 in ((old, False), (current, True)):
        with pytest.raises(GlauxError) as error:
            encoding.parse_operation(data, v04=v04)
        assert error.value.code is ErrorCode.BAD_ENCODING
    with pytest.raises(ValueError):
        encoding.encode_operation(replace(body, init_policy_hash=consts.EMPTY_CODE_HASH), v04=True)


def test_historical_migration_and_module_revocation_preserve_original_logs_and_slots(pq_signer):
    from scripts.oracle.glaux_oracle import consts

    cfg = w.pq_config(pq_signer)
    pre = w.make_world(cfg)
    policy = 1234
    pre.accounts[cfg.address].storage[consts.INIT_POLICY_SLOT] = policy
    code_hash = keccak(b"module")
    wire = w.pq_migra(cfg, pq_signer, module=w.MODULE, module_hash=code_hash, v04=True)
    migrated = w.run(pre, wire, profile=Profile.V04)
    assert migrated.status == "success"
    assert {(log.topics, log.data) for log in migrated.events} == {
        ((keccak(text="Migrated(address,bytes32)"),), w.MODULE.rjust(32, b"\x00") + code_hash)
    }
    assert migrated.world.accounts[cfg.address].storage[w.MODULE_SLOT] == (1 << 160) | int.from_bytes(w.MODULE)
    old_type = "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)"
    d = w.digest(old_type, cfg.address, ["bytes32", "uint32", "address", "bytes32"],
                 [cfg.pq_root, 2, bytes(20), bytes(32)])
    wire = w.sel("pqSetModule") + w.pq_opening(cfg) + bytes(52) + pq_signer.pair(d)
    revoked = w.run(migrated.world, wire, profile=Profile.V04)
    assert revoked.status == "success"
    assert revoked.world.accounts[cfg.address].storage[consts.INIT_POLICY_SLOT] == policy
    assert {write.slot for write in revoked.writes} == {w.MODULE_SLOT, w.MODULE_HASH_SLOT}
    assert [(log.topics, log.data) for log in revoked.events] == [
        ((keccak(text="ModuleChanged(uint32,address,bytes32)"),), w.word(2) + bytes(64))
    ]
    pre = migrated.world
    pre.accounts[cfg.address].storage[w.MODULE_SLOT] = ((1 << 32) - 1) << 160
    w.assert_revert(w.run(pre, wire, profile=Profile.V04), pre, "Overflow")
