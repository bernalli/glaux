# SPDX-License-Identifier: MIT
"""`CALL_OVERHEAD` parity with `GlauxAccount._runCalls`: the per-call gas floor, its domain and where it applies.

The oracle world counts no gas. It states the floor (`machine.call_gas_threshold`, `machine.call_overhead`,
`RunCalls.gas_thresholds`, `Execution.call_floors`) and the rows whose plans carry it, so an EVM comparator can
check admission at the exact boundary. Under `Profile.V04` a value transfer to an account with neither balance nor
code takes `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD`.
"""

import re
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from eth_utils import keccak

from scripts.oracle.glaux_oracle import consts, encoding, machine, slh
from scripts.oracle.glaux_oracle.errors import ErrorCode
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.glaux_oracle.world import CallContext, Execution, Revert
from scripts.oracle.tests import test_missing_backends as backends
from scripts.oracle.tests import world_support as w

ACCOUNT_SOURCE = Path(__file__).resolve().parents[3] / "src" / "GlauxAccount.sol"
MAX_BUDGET = (1 << 32) - 1
#: `w.calls_bytes` signs every call with this budget.
BUDGET = 120_000
CALLS = [(w.RECIPIENT, 0, b""), (w.RECIPIENT, 1, b"\x01")]


@pytest.fixture(scope="module")
def source() -> str:
    return ACCOUNT_SOURCE.read_text()


def _constant(source: str, name: str) -> int:
    match = re.search(rf"uint256\s+private\s+constant\s+{name}\s*=\s*([0-9_]+)\s*;", source)
    assert match is not None, name
    return int(match.group(1).replace("_", ""))


def test_call_overhead_matches_the_account_source(source: str) -> None:
    assert machine.CALL_OVERHEAD == _constant(source, "CALL_OVERHEAD") == 39_456
    assert machine.CALL_OVERHEAD_NEW_ACCOUNT == _constant(source, "CALL_OVERHEAD_NEW_ACCOUNT") == 250_000
    assert machine.STEP_MAX == _constant(source, "STEP_MAX") == 255


def test_threshold_and_revert_match_the_account_source(source: str) -> None:
    """`threshold := b + m + (m - 1) / 63`; below it the frame reverts with BadState, before the call.

    `b` is `CALL_OVERHEAD`, replaced by `CALL_OVERHEAD_NEW_ACCOUNT` for a value transfer to a target with neither
    balance nor code.
    """
    assert re.search(r"let\s+b\s*:=\s*CALL_OVERHEAD\s", source)
    new_account = (
        r"if\s+value\s*\{\s*if\s+iszero\(\s*or\(\s*balance\(\s*target\s*\)\s*,\s*extcodesize\(\s*target\s*\)\s*\)"
        r"\s*\)\s*\{\s*b\s*:=\s*CALL_OVERHEAD_NEW_ACCOUNT\s*\}\s*\}"
    )
    assert re.search(new_account, source)
    pattern = (
        r"threshold\s*:=\s*add\(\s*b\s*,\s*"
        r"add\(\s*m\s*,\s*div\(\s*sub\(\s*m\s*,\s*1\s*\)\s*,\s*63\s*\)\s*\)\s*\)"
    )
    assert re.search(pattern, source)
    assert re.search(r"if\s+lt\(\s*gas\(\)\s*,\s*threshold\s*\)", source)
    assert re.search(r"mstore\(\s*0\s*,\s*0x8523b62a\s*\)", source)
    assert bytes.fromhex("8523b62a") == ErrorCode.BAD_STATE.selector == keccak(text="BadState()")[:4]
    # One overhead declaration and one use, in `_runCalls`, reached from `_executeSpend` and `_execute4337` only.
    assert len(re.findall(r"\bCALL_OVERHEAD\b", source)) == 2
    assert len(re.findall(r"\bCALL_OVERHEAD_NEW_ACCOUNT\b", source)) == 2
    assert len(re.findall(r"\b_runCalls\(callsAt\);", source)) == 1
    assert len(re.findall(r"\b_runCalls\(callsAt\s*\|\s*STOP_ON_PQ\);", source)) == 1


@pytest.mark.parametrize("m", [1, 2, 62, 63, 64, 65, 126, 127, 128, 4032, 4033, BUDGET, 1_000_000, MAX_BUDGET])
@pytest.mark.parametrize("overhead", [machine.CALL_OVERHEAD, machine.CALL_OVERHEAD_NEW_ACCOUNT])
def test_threshold_is_overhead_plus_the_least_eip150_budget(m: int, overhead: int) -> None:
    """`x = threshold - overhead` is the least gas whose all-but-one-64th still covers `m`."""
    x = machine.call_gas_threshold(m, overhead) - overhead
    assert x - x // 64 >= m
    assert (x - 1) - (x - 1) // 64 < m


def test_threshold_is_exhaustive_on_small_budgets() -> None:
    for m in range(1, 4 * 64 * 63):
        x = machine.call_gas_threshold(m) - machine.CALL_OVERHEAD
        assert x - x // 64 >= m > (x - 1) - (x - 1) // 64


def test_admission_boundary() -> None:
    assert machine.call_gas_threshold(1) == machine.CALL_OVERHEAD + 1
    assert machine.call_gas_threshold(63) == machine.CALL_OVERHEAD + 63
    assert machine.call_gas_threshold(64) == machine.CALL_OVERHEAD + 65
    assert machine.call_gas_threshold(64, machine.CALL_OVERHEAD_NEW_ACCOUNT) == 250_065
    for overhead in (machine.CALL_OVERHEAD, machine.CALL_OVERHEAD_NEW_ACCOUNT):
        for m in (1, 64, BUDGET, MAX_BUDGET):
            floor = machine.call_gas_threshold(m, overhead)
            assert machine.call_admitted(floor, m, overhead)
            assert machine.call_admitted(floor + 1, m, overhead)
            assert not machine.call_admitted(floor - 1, m, overhead)
            assert not machine.call_admitted(0, m, overhead)
    # The new-account overhead replaces the base overhead; it is not added to it.
    floor = machine.call_gas_threshold(BUDGET, machine.CALL_OVERHEAD_NEW_ACCOUNT)
    assert floor - machine.call_gas_threshold(BUDGET) == 250_000 - 39_456


@pytest.mark.parametrize("m", [0, -1, 1 << 32, True, 1.0])
def test_threshold_domain_is_the_codec_domain(m: object) -> None:
    """The codec refuses a zero budget, so the on-chain `sub(m, 1)` never wraps into an unreachable floor."""
    with pytest.raises(ValueError):
        machine.call_gas_threshold(m)  # type: ignore[arg-type]
    if type(m) is int:
        with pytest.raises(ValueError):
            encoding.Call(w.RECIPIENT, 0, m, b"")


@pytest.mark.parametrize("overhead", [0, 39_455, 39_457, 289_456, True])
def test_threshold_overhead_is_one_of_the_two_constants(overhead: object) -> None:
    with pytest.raises(ValueError):
        machine.call_gas_threshold(1, overhead)  # type: ignore[arg-type]


@pytest.mark.parametrize("gas_left", [-1, True, 1.5])
def test_admission_needs_a_gas_count(gas_left: object) -> None:
    with pytest.raises(ValueError):
        machine.call_admitted(gas_left, 1)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "value,balance,code_size,v04",
    [
        (0, 0, 0, machine.CALL_OVERHEAD),
        (1, 0, 0, machine.CALL_OVERHEAD_NEW_ACCOUNT),
        ((1 << 256) - 1, 0, 0, machine.CALL_OVERHEAD_NEW_ACCOUNT),
        (1, 1, 0, machine.CALL_OVERHEAD),
        (1, 0, 1, machine.CALL_OVERHEAD),
        (1, 7, 52, machine.CALL_OVERHEAD),
        (0, 7, 52, machine.CALL_OVERHEAD),
    ],
)
def test_call_overhead_rule(value: int, balance: int, code_size: int, v04: int) -> None:
    """`b := CALL_OVERHEAD; if value { if iszero(or(balance(target), extcodesize(target))) { b := NEW } }`."""
    assert machine.call_overhead(value, balance, code_size, profile=Profile.V04) == v04
    assert machine.call_overhead(value, balance, code_size, profile=Profile.SPEC) == machine.CALL_OVERHEAD


def test_call_overhead_needs_a_profile() -> None:
    with pytest.raises(TypeError):
        machine.call_overhead(1, 0, 0)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        machine.call_overhead(1, 0, 0, profile="v04")  # type: ignore[arg-type]


def test_run_calls_carries_one_floor_per_signed_call_in_order() -> None:
    calls = encoding.Calls((encoding.Call(w.RECIPIENT, 0, 1, b""), encoding.Call(w.RECIPIENT, 5, BUDGET, b"\x01")))
    floors = (machine.CALL_OVERHEAD + 1, machine.CALL_OVERHEAD + BUDGET + (BUDGET - 1) // 63)
    assert machine.RunCalls(calls).gas_thresholds == floors
    assert machine.RunCalls(encoding.Calls(())).gas_thresholds == ()


def _run_calls(plan: machine.Plan) -> list[machine.RunCalls]:
    return [effect for effect in plan.effects if isinstance(effect, machine.RunCalls)]


def test_spend_rows_take_the_floor_inside_the_lock() -> None:
    """SPEND and PQSPEND: the floor is met after `(st + 1) | LOCK`, so a BadState revert also drops the lock."""
    cfg, ctx = w.Config(), w.context()
    spend = machine.check_spend(w.make_world(cfg), ctx, cfg.address, w.spend(cfg, calls=CALLS), 0, w.ORIGIN)
    with patch.object(slh, "verify", return_value=True):
        pq_spend = machine.check_pq_spend(
            backends.pq_world(), ctx, backends.PQ.address, backends.pq_spend_data(calls=CALLS), 0, w.ORIGIN
        )
    floor = machine.call_gas_threshold(BUDGET)
    for plan in (spend, pq_spend):
        lock, run, unlock, executed = plan.effects
        assert isinstance(lock, machine.Store) and lock.slot == consts.STATE_SLOT and lock.value & consts.LOCK
        assert isinstance(unlock, machine.Store) and not unlock.value & consts.LOCK
        assert isinstance(executed, machine.Emit)
        assert isinstance(run, machine.RunCalls) and not run.stop_on_pq
        assert run.gas_thresholds == (floor, floor)


@pytest.mark.parametrize("profile", list(Profile))
def test_exec4337_takes_the_floor_without_a_lock(profile: Profile) -> None:
    cfg = w.Config()
    data = w.exec4337(cfg, CALLS)
    plan = machine.check_exec4337(w.make_world(cfg), w.context(), cfg.address, data, 0, w.EP, profile=profile)
    (run,) = plan.effects
    assert isinstance(run, machine.RunCalls)
    assert run.gas_thresholds == (machine.call_gas_threshold(BUDGET),) * 2
    # Only the v0.4.0 port sets STOP_ON_PQ on its calls cursor.
    assert run.stop_on_pq is (profile is Profile.V04)


@pytest.mark.parametrize("profile", list(Profile))
def test_rows_without_signed_calls_carry_no_floor(profile: Profile) -> None:
    """Module delegation, publication and views forward `gas()`: no signed budget, no floor."""
    cfg, ctx = w.Config(), w.context()
    pre = w.make_world(cfg)
    publish = machine.check_publish(pre, ctx, cfg.address, consts.SEL_PUBLISH + cfg.hash_opening(), 0, w.ORIGIN)
    state = machine.plan_call(pre, ctx, cfg.address, consts.ABI_STATE, 0, w.ORIGIN, profile=profile)
    forwarded = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
    storage = forwarded.accounts[cfg.address].storage
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (1 << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(forwarded.accounts[w.MODULE].code_hash, "big")
    unknown = machine.check_unknown(forwarded, ctx, cfg.address, consts.SEL_UPGRADE, 0, w.ORIGIN, profile=profile)
    assert isinstance(unknown.effects[0], machine.Delegate)
    for plan in (publish, state, unknown):
        assert not _run_calls(plan)


# ---------------------------------------------------------------------------
# The overhead each issued call takes, from the target as the call finds it.
# ---------------------------------------------------------------------------


def _execution(profile: Profile, recipient: str) -> tuple[Execution, CallContext]:
    """An account frame whose RECIPIENT is `none` (never touched), an `eoa` with a nonce only, or a funded `eoa`."""
    cfg = w.Config()
    pre = w.make_world(cfg)
    entry = pre.accounts[w.RECIPIENT]
    assert (entry.kind, entry.balance, entry.code_size) == ("eoa", 0, 0)
    if recipient == "none":
        pre.accounts[w.RECIPIENT] = replace(entry, kind="none", nonce=0, code_hash=w.ZERO)
    elif recipient == "eoa":
        pre.accounts[w.RECIPIENT] = replace(entry, nonce=1)
    elif recipient == "funded":
        pre.accounts[w.RECIPIENT] = replace(entry, balance=1)
    ex = Execution(pre, w.context(), w.ORIGIN, profile=profile)
    ctx = CallContext("CALL", w.ORIGIN, cfg.address, cfg.address, 0, b"", False, 0, ex.open_frame())
    return ex, ctx


def _run(ex: Execution, ctx: CallContext, calls: tuple[encoding.Call, ...]) -> None:
    run = machine.RunCalls(encoding.Calls(calls))
    machine.execute_plan(ex, ctx, machine.Plan((run,)), profile=ex.profile)


@pytest.mark.parametrize("recipient", ["none", "eoa", "funded"])
def test_value_transfer_to_an_empty_account_takes_the_new_account_overhead(recipient: str) -> None:
    """The first value transfer may find RECIPIENT without balance and code; after it the target has a balance.

    A declared EOA with a nonce and no balance counts as new as well (`balance | extcodesize` only).
    """
    calls = (
        encoding.Call(w.RECIPIENT, 0, BUDGET, b""),
        encoding.Call(w.RECIPIENT, 3, BUDGET, b""),
        encoding.Call(w.RECIPIENT, 4, BUDGET, b""),
    )
    base = machine.call_gas_threshold(BUDGET)
    created = machine.call_gas_threshold(BUDGET, machine.CALL_OVERHEAD_NEW_ACCOUNT)
    ex, ctx = _execution(Profile.V04, recipient)
    _run(ex, ctx, calls)
    # A zero-value call never pays it, whatever the target.
    assert ex.call_floors == ([base, base, base] if recipient == "funded" else [base, created, base])
    assert ex.account(w.RECIPIENT).balance == (1 if recipient == "funded" else 0) + 7
    ex, ctx = _execution(Profile.SPEC, recipient)
    _run(ex, ctx, calls)
    assert ex.call_floors == [base, base, base]


def test_value_transfer_to_code_takes_the_base_overhead() -> None:
    """The account itself (code and balance) and a contract with code and no balance are not new accounts.

    The floor is taken before the call: the reverter refuses value and the frame reverts after both floors.
    """
    base = machine.call_gas_threshold(BUDGET)
    ex, ctx = _execution(Profile.V04, "eoa")
    assert ex.account(w.REVERTER).balance == 0 and ex.account(w.REVERTER).code_size > 0
    calls = (encoding.Call(ctx.address, 1, BUDGET, b""), encoding.Call(w.REVERTER, 1, BUDGET, b""))
    with pytest.raises(Revert):
        _run(ex, ctx, calls)
    assert ex.call_floors == [base, base]
