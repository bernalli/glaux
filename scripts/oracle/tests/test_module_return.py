"""Unknown calldata dispatch and module frame outcomes (spec §5.10)."""

from collections.abc import Callable

import pytest

from scripts.oracle.glaux_oracle import external
from scripts.oracle.glaux_oracle.world import ActionResult, CallContext, Execution, Revert, WorldState
from scripts.oracle.tests import world_support as w
from scripts.oracle.tests.world_support import pq_signer as pq_signer

_ACCOUNT = w.Config().address
#: The only flags that select the module: anchored, after MIGRA, UPGRADED clear.
_READY = w.ANCHORED | w.MODE_PQ
_OUTPUT = b"\x00\xff" + bytes(range(255)) + b"\x00"
_ERC1271_FAIL = b"\xff" * 4 + bytes(28)
_PORTS = ("unknown", "execute4337", "validateUserOp", "isValidSignature")


def _world(state: int) -> WorldState:
    pre = w.make_world(state=state)
    storage = pre.accounts[_ACCOUNT].storage
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (7 << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
    return pre


def _port(name: str) -> tuple[bytes, bytes]:
    """The calldata and the caller that reach one module port of the default account."""
    cfg = w.Config()
    if name == "unknown":
        return b"unknown", w.ORIGIN
    if name == "execute4337":
        return w.exec4337(cfg), w.EP
    if name == "validateUserOp":
        return w.validate_call(w.user_op(cfg), missing=9), w.EP
    return w.message_call(w.ZERO, b""), w.ORIGIN


def _forbid_module(monkeypatch) -> None:
    """Fail the test as soon as any module code would run."""

    def run(ex: Execution, ctx: CallContext) -> bytes:
        raise AssertionError(f"module code ran on 0x{ctx.data.hex()}")

    monkeypatch.setattr(external, "delegate_call", run)


def _assert_closed(result: ActionResult, pre: WorldState, port: str, sender: bytes) -> None:
    """A port that selected no module: its own revert, 1 or 0xffffffff, with nothing delegated, written or paid."""
    assert not any(f.kind == "DELEGATECALL" for f in result.frames)
    if port == "validateUserOp":
        assert (result.status, result.returndata, len(result.frames)) == ("success", w.word(1), 1)
    elif port == "isValidSignature":
        assert (result.status, result.returndata) == ("success", _ERC1271_FAIL)
    else:
        w.assert_revert(result, pre, "NoModule" if port == "unknown" else "BadState", sender)
        assert len(result.frames) == 1
    # Apart from the nonce of the origin the world is untouched: no write, no log, no prefund.
    w.assert_rollback(result, pre, sender)
    assert not result.writes


def _module(monkeypatch, writes: tuple[tuple[int, int], ...], *, reverts: bool = False) -> None:
    """Supply module code at the child-frame boundary; storage and rollback use the execution engine."""

    def run(ex: Execution, ctx: CallContext) -> bytes:
        assert ctx.code_address == w.MODULE
        for slot, value in writes:
            ex.sstore(ctx, slot, value)
        if reverts:
            raise Revert(_OUTPUT)
        return _OUTPUT

    monkeypatch.setattr(external, "delegate_call", run)


@pytest.mark.parametrize("data", [w.sel("spend")[:n] for n in (1, 2, 3)] + [b"unknown"])
def test_value_precedes_all_state_and_module_reads(data: bytes) -> None:
    pre = _world(0)
    storage = pre.accounts[_ACCOUNT].storage
    for flags in range(256):
        storage[w.STATE_SLOT] = flags << 56
        result = w.run(pre, data, value=1)
        assert (result.status, result.returndata) == ("success", b""), hex(flags)
        assert result.world.accounts[_ACCOUNT].balance == pre.accounts[_ACCOUNT].balance + 1
        assert len(result.frames) == 1 and not result.writes and not result.events
    storage.clear()  # Any storage read would now be outside the declared domain.
    assert w.run(pre, data, value=1).status == "success"


@pytest.mark.parametrize("data", [w.sel("spend")[:n] for n in (1, 2, 3)] + [b"unknown"])
@pytest.mark.parametrize(
    "state,forward",
    [
        (0, False),
        (w.MODE_PQ, False),
        (w.UPGRADED, False),
        (w.ANCHORED, False),
        (_READY | w.LOCK, False),
        (w.ANCHORED | w.UPGRADED | w.LOCK, False),
        (_READY, True),
        (_READY | w.ROTATED, True),
        (w.ANCHORED | w.UPGRADED, False),
        (_READY | w.UPGRADED, False),
        (_READY | w.UPGRADED | w.LOCK, False),
    ],
)
def test_unknown_state_gate(data: bytes, state: int, forward: bool) -> None:
    pre = _world(state)
    result = w.run(pre, data)
    if forward:
        assert (result.status, result.returndata) == ("success", data)
        assert [f.code_address for f in result.frames if f.kind == "DELEGATECALL"] == [w.MODULE]
    else:
        w.assert_revert(result, pre, "NoModule")
        assert len(result.frames) == 1


@pytest.mark.parametrize("port", _PORTS)
@pytest.mark.parametrize("lock", [0, w.LOCK])
def test_ready_ports_forward_and_lock_closes_all_but_erc1271(port: str, lock: int) -> None:
    """`ANCHORED | MODE_PQ` forwards on the four ports; under LOCK only `isValidSignature` still does."""
    pre = _world(_READY | lock)
    data, sender = _port(port)
    result = w.run(pre, data, sender=sender)
    if lock and port != "isValidSignature":
        _assert_closed(result, pre, port, sender)
        return
    assert (result.status, result.returndata) == ("success", data)
    assert [(f.kind, f.code_address, f.input) for f in result.frames[1:]] == [("DELEGATECALL", w.MODULE, data)]


@pytest.mark.parametrize("port", _PORTS)
@pytest.mark.parametrize("base", [_READY, _READY | w.LOCK, w.ANCHORED, 0])
def test_upgraded_fails_closed_without_delegating(monkeypatch, port: str, base: int) -> None:
    """UPGRADED selects no module on any port, even with an admissible module installed."""
    pre = _world(base | w.UPGRADED)
    _forbid_module(monkeypatch)
    data, sender = _port(port)
    result = w.run(pre, data, sender=sender)
    _assert_closed(result, pre, port, sender)
    if port == "isValidSignature":
        # In MODE_PQ the core issues no self-call; outside it decodeValidation refuses the upgraded state.
        refused = [] if base & w.MODE_PQ else [("STATICCALL", "revert", w.error("BadState"))]
        assert [(f.kind, f.status, f.output) for f in result.frames[1:]] == refused


@pytest.mark.parametrize(
    "state", [w.MODE_PQ, _READY | w.LOCK, w.ANCHORED, w.ANCHORED | w.UPGRADED, _READY | w.UPGRADED]
)
def test_state_rejection_precedes_module_slots(state: int) -> None:
    pre = _world(state)
    del pre.accounts[_ACCOUNT].storage[w.MODULE_SLOT]
    del pre.accounts[_ACCOUNT].storage[w.MODULE_HASH_SLOT]
    w.assert_revert(w.run(pre, b"unknown"), pre, "NoModule")


@pytest.mark.parametrize("defect", ["zero", "no_code", "wrong_hash"])
def test_invalid_module_in_spec_order(defect: str) -> None:
    pre = _world(_READY)
    storage = pre.accounts[_ACCOUNT].storage
    if defect == "wrong_hash":
        storage[w.MODULE_HASH_SLOT] ^= 1
    else:
        storage[w.MODULE_SLOT] = 0 if defect == "zero" else int.from_bytes(w.RECIPIENT, "big")
        del storage[w.MODULE_HASH_SLOT]
    result = w.run(pre, b"unknown")
    w.assert_revert(result, pre, "NoModule")
    assert len(result.frames) == 1


@pytest.mark.parametrize(
    "bit,initial",
    [
        (56, 1),
        (57, 0),
        (58, 0),
        (58, 1),
        (59, 0),
        (60, 1),
        (61, 0),
        (61, 1),
        (62, 0),
        (62, 1),
        (63, 0),
        (63, 1),
    ],
)
def test_forbidden_return_rolls_back_successful_child(monkeypatch, bit: int, initial: int) -> None:
    # Reserved bits set on entry are injected states (spec §5.4). UPGRADED set on entry never reaches the
    # module (test_upgraded_fails_closed_without_delegating), so bit 59 can only rise here.
    state = _READY | (initial << bit)
    after = state ^ (1 << bit)
    pre = _world(state)
    _module(monkeypatch, ((w.STATE_SLOT, after),))
    result = w.run(pre, b"unknown")
    w.assert_revert(result, pre, "BadState")
    child = result.frames[1]
    assert (child.kind, child.status, child.output) == ("DELEGATECALL", "success", _OUTPUT)
    assert [(item.slot, item.value, item.reverted) for item in result.writes] == [(w.STATE_SLOT, after, True)]


@pytest.mark.parametrize("delta", [0, 1, 1 << 40, 1 << 255, (1 << 255) | (1 << 40) | 1])
@pytest.mark.parametrize("reverts", [False, True])
def test_free_fields_and_root_preserve_module_output(monkeypatch, delta: int, reverts: bool) -> None:
    pre = _world(_READY)
    after = _READY ^ delta
    _module(monkeypatch, ((w.STATE_SLOT, after), (w.ROOT_SLOT, 123)), reverts=reverts)
    result = w.run(pre, b"unknown")
    assert (result.status, result.returndata) == ("revert" if reverts else "success", _OUTPUT)
    assert [(item.slot, item.value, item.reverted) for item in result.writes] == [
        (w.STATE_SLOT, after, reverts),
        (w.ROOT_SLOT, 123, reverts),
    ]
    if reverts:
        w.assert_rollback(result, pre)
    else:
        storage = result.world.accounts[_ACCOUNT].storage
        assert (storage[w.STATE_SLOT], storage[w.ROOT_SLOT]) == (after, 123)


def test_child_revert_discards_lock_before_comparison(monkeypatch) -> None:
    pre = _world(_READY)
    _module(monkeypatch, ((w.STATE_SLOT, _READY | w.LOCK),), reverts=True)
    result = w.run(pre, b"unknown")
    assert (result.status, result.returndata) == ("revert", _OUTPUT)
    w.assert_rollback(result, pre)
    assert [(item.value, item.reverted) for item in result.writes] == [(_READY | w.LOCK, True)]


def _scripted(monkeypatch, steps: dict[bytes, Callable[[Execution, CallContext], bytes]]) -> None:
    """Supply module code chosen by the calldata of each delegated frame."""

    def run(ex: Execution, ctx: CallContext) -> bytes:
        assert ctx.code_address == w.MODULE
        return steps[ctx.data](ex, ctx)

    monkeypatch.setattr(external, "delegate_call", run)


def test_lock_taken_and_released_by_module_keeps_module_outcome(monkeypatch) -> None:
    pre = _world(_READY)

    def spend(ex: Execution, ctx: CallContext) -> bytes:
        ex.sstore(ctx, w.STATE_SLOT, (_READY + 1) | w.LOCK)
        ex.sstore(ctx, w.STATE_SLOT, _READY + 1)
        return _OUTPUT

    _scripted(monkeypatch, {b"outer": spend})
    result = w.run(pre, b"outer")
    assert (result.status, result.returndata) == ("success", _OUTPUT)
    assert result.world.accounts[_ACCOUNT].storage[w.STATE_SLOT] == _READY + 1


def test_callback_under_module_lock_is_rejected_before_the_module(monkeypatch) -> None:
    pre = _world(_READY)
    seen: list[tuple[bool, bytes]] = []

    def outer(ex: Execution, ctx: CallContext) -> bytes:
        ex.sstore(ctx, w.STATE_SLOT, _READY | w.LOCK)
        inner = ex.call("CALL", ctx.address, ctx.address, 0, b"inner")
        seen.append((inner.success, inner.output))
        ex.sstore(ctx, w.STATE_SLOT, _READY)
        return _OUTPUT

    _scripted(monkeypatch, {b"outer": outer})
    result = w.run(pre, b"outer")
    assert (result.status, result.returndata) == ("success", _OUTPUT)
    assert seen == [(False, w.error("NoModule"))]
    assert [f.kind for f in result.frames].count("DELEGATECALL") == 1


@pytest.mark.parametrize("defect", ["inner", "outer"])
def test_nested_forward_checks_each_return(monkeypatch, defect: str) -> None:
    pre = _world(_READY)
    seen: list[tuple[bool, bytes]] = []

    def outer(ex: Execution, ctx: CallContext) -> bytes:
        inner = ex.call("CALL", ctx.address, ctx.address, 0, b"inner")
        seen.append((inner.success, inner.output))
        if defect == "outer":
            ex.sstore(ctx, w.STATE_SLOT, ex.sload(ctx.address, w.STATE_SLOT) | w.LOCK)
        return _OUTPUT

    def inner(ex: Execution, ctx: CallContext) -> bytes:
        ex.sstore(ctx, w.STATE_SLOT, (_READY + 1) | (w.LOCK if defect == "inner" else 0))
        return b"inner"

    _scripted(monkeypatch, {b"outer": outer, b"inner": inner})
    result = w.run(pre, b"outer")
    if defect == "inner":
        assert seen == [(False, w.error("BadState"))]
        assert (result.status, result.returndata) == ("success", _OUTPUT)
        assert result.world.accounts[_ACCOUNT].storage[w.STATE_SLOT] == _READY
        assert [(item.value, item.reverted) for item in result.writes] == [((_READY + 1) | w.LOCK, True)]
    else:
        assert seen == [(True, b"inner")]
        w.assert_revert(result, pre, "BadState")
        assert [item.reverted for item in result.writes] == [True, True]


def test_nested_forward_compares_with_its_own_entry_word(monkeypatch) -> None:
    # ROTATED never decides the dispatch gate, so the nested frame still forwards from the moved word.
    moved = _READY | w.ROTATED
    pre = _world(_READY)
    seen: list[tuple[bool, bytes]] = []

    def outer(ex: Execution, ctx: CallContext) -> bytes:
        ex.sstore(ctx, w.STATE_SLOT, moved)
        inner = ex.call("CALL", ctx.address, ctx.address, 0, b"inner")
        seen.append((inner.success, inner.output))
        ex.sstore(ctx, w.STATE_SLOT, _READY)
        return _OUTPUT

    def inner(ex: Execution, ctx: CallContext) -> bytes:
        # Equal to the entry word of the outer frame, different from the one this frame entered with.
        ex.sstore(ctx, w.STATE_SLOT, _READY)
        return b"inner"

    _scripted(monkeypatch, {b"outer": outer, b"inner": inner})
    result = w.run(pre, b"outer")
    assert seen == [(False, w.error("BadState"))]
    assert (result.status, result.returndata) == ("success", _OUTPUT)
    assert result.world.accounts[_ACCOUNT].storage[w.STATE_SLOT] == _READY
    assert [(item.value, item.reverted) for item in result.writes] == [
        (moved, False),
        (_READY, True),
        (_READY, False),
    ]


@pytest.mark.parametrize("mode", ["catch", "bubble"])
def test_unknown_callback_during_spend_calls_meets_the_lock(pq_signer: w.PqSigner, mode: str) -> None:
    cfg = w.pq_config(pq_signer)
    state = w.pq_state(cfg, mode_pq=True, rotated=True, nonce=7, update_nonce=9)
    pre = w.make_world(cfg, state=state)
    storage = pre.accounts[cfg.address].storage
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (1 << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
    pre.accounts[w.CALLER].fixture.update(target=cfg.address, data=b"unknown", value=0, mode=mode)
    result = w.run(pre, w.pq_spend(cfg, pq_signer, nonce=7, calls=((w.CALLER, 0, b"go"),)))
    callback = [f for f in result.frames if f.sender == w.CALLER and f.to == cfg.address]
    assert [(f.status, f.output) for f in callback] == [("revert", w.error("NoModule"))]
    assert not any(f.kind == "DELEGATECALL" for f in result.frames)
    if mode == "catch":
        assert result.status == "success"
        assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == state + 1
    else:
        w.assert_revert(result, pre, "NoModule")
