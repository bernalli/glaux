"""Unknown calldata dispatch and module frame outcomes (spec §5.10)."""

from collections.abc import Callable
from dataclasses import replace

import pytest

from scripts.oracle.glaux_oracle import external
from scripts.oracle.glaux_oracle.machine import ModuleFrame, Profile, module_frame_fault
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
    storage[w.ROOT_SLOT] = 1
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
def test_raw_unknown_value_obeys_the_forwarding_gate(data: bytes) -> None:
    pre = _world(0)
    storage = pre.accounts[_ACCOUNT].storage
    for flags in (0, w.ANCHORED | w.LOCK, _READY | w.LOCK):
        storage[w.STATE_SLOT] = flags
        result = w.run(pre, data, value=1)
        w.assert_revert(result, pre, "NoModule")
    storage[w.STATE_SLOT] = _READY
    result = w.run(pre, data, value=1)
    assert (result.status, result.returndata) == ("success", data)
    assert result.frames[-1].value == 1
    assert result.world.accounts[_ACCOUNT].balance == pre.accounts[_ACCOUNT].balance + 1


@pytest.mark.parametrize("data", [w.sel("spend")[:n] for n in (1, 2, 3)] + [b"unknown"])
@pytest.mark.parametrize(
    "state,forward",
    [
        (0, False),
        (w.MODE_PQ, False),
        (w.UPGRADED, False),
        (w.ANCHORED, True),
        (_READY | w.LOCK, False),
        (w.ANCHORED | w.UPGRADED | w.LOCK, False),
        (_READY, True),
        (_READY | w.ROTATED, True),
        (w.ANCHORED | w.UPGRADED, True),
        (_READY | w.UPGRADED, True),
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
    """The migrated module serves validation and unknown calls under their separate gates."""
    pre = _world(_READY | lock)
    data, sender = _port(port)
    result = w.run(pre, data, sender=sender)
    if port in ("execute4337", "validateUserOp") or (lock and port != "isValidSignature"):
        _assert_closed(result, pre, port, sender)
        return
    forwarded = data + sender if port == "isValidSignature" else data
    assert (result.status, result.returndata) == ("success", forwarded)
    assert (result.frames[-1].kind, result.frames[-1].code_address, result.frames[-1].input) == (
        "DELEGATECALL", w.MODULE, forwarded
    )
    if port == "isValidSignature":
        assert [(f.kind, f.sender, f.to) for f in result.frames[1:]] == [
            ("STATICCALL", _ACCOUNT, w.CHECKS),
            ("STATICCALL", w.CHECKS, _ACCOUNT),
            ("DELEGATECALL", w.CHECKS, _ACCOUNT),
        ]
    else:
        assert len(result.frames) == 2


@pytest.mark.parametrize("port", _PORTS)
@pytest.mark.parametrize("base", [_READY, _READY | w.LOCK, w.ANCHORED, 0])
def test_v04_upgraded_fails_closed_without_delegating(monkeypatch, port: str, base: int) -> None:
    """UPGRADED selects no module on any port, even with an admissible module installed."""
    pre = _world(base | w.UPGRADED)
    _forbid_module(monkeypatch)
    data, sender = _port(port)
    result = w.run(pre, data, sender=sender, profile=Profile.V04)
    _assert_closed(result, pre, port, sender)
    if port == "isValidSignature":
        # In MODE_PQ the core issues no self-call; outside it decodeValidation refuses the upgraded state.
        refused = [] if base & w.MODE_PQ else [("STATICCALL", "revert", w.error("BadState"))]
        assert [(f.kind, f.status, f.output) for f in result.frames[1:]] == refused


@pytest.mark.parametrize(
    "state", [w.MODE_PQ, _READY | w.LOCK, w.ANCHORED | w.LOCK, w.UPGRADED, _READY | w.LOCK | w.UPGRADED]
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
@pytest.mark.parametrize("root", [1, 123])
def test_unlocked_pq_frame_protects_root_and_nonce(monkeypatch, delta: int, reverts: bool, root: int) -> None:
    pre = _world(_READY)
    after = _READY ^ delta
    _module(monkeypatch, ((w.STATE_SLOT, after), (w.ROOT_SLOT, root)), reverts=reverts)
    result = w.run(pre, b"unknown")
    fault = not reverts and (root != 1 or delta >> 40 != 0)
    if fault:
        w.assert_revert(result, pre, "BadState")
    else:
        assert (result.status, result.returndata) == ("revert" if reverts else "success", _OUTPUT)
    assert [(item.slot, item.value, item.reverted) for item in result.writes] == [
        (w.STATE_SLOT, after, reverts or fault),
        (w.ROOT_SLOT, root, reverts or fault),
    ]
    if reverts:
        w.assert_rollback(result, pre)
    elif not fault:
        storage = result.world.accounts[_ACCOUNT].storage
        assert (storage[w.STATE_SLOT], storage[w.ROOT_SLOT]) == (after, root)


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
        inner = ex.call("CALL", w.CALLER, ctx.address, 0, b"inner")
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


@pytest.mark.parametrize("field", tuple(ModuleFrame.__dataclass_fields__))
def test_locked_frame_checks_all_eight_words(field):
    # A locked frame compares every full word, even if the root is zero and the epoch has high bits.
    before = ModuleFrame(w.ANCHORED | w.LOCK, 1 << 250, 1, 0, 0, 0, 0)
    assert not module_frame_fault(before, before)
    assert module_frame_fault(before, replace(before, **{field: getattr(before, field) ^ 1}))


@pytest.mark.parametrize("scheme", [False, True], ids=["core", "scheme"])
@pytest.mark.parametrize(
    "change,core_reverts,scheme_reverts",
    [
        ("nonce+255", False, False),
        ("nonce+256", True, True),
        ("update nonce", True, True),
        ("A address", True, True),
        ("A hash", True, True),
        ("Q high bits", True, True),
        ("Q epoch+1", False, True),
        ("Q epoch+255", False, True),
        ("Q epoch+256", True, True),
        ("Q hash at same epoch", True, True),
        ("root changed", False, True),
        ("root cleared", True, True),
        ("policy", True, True),
        ("published", True, True),
    ],
)
def test_upgraded_core_and_scheme_frame_matrix(monkeypatch, scheme, change, core_reverts, scheme_reverts):
    st = _READY | w.UPGRADED
    pre = _world(st)
    storage = pre.accounts[_ACCOUNT].storage
    storage[w.SCHEME_SLOT] = storage[w.MODULE_SLOT]
    storage[w.SCHEME_HASH_SLOT] = storage[w.MODULE_HASH_SLOT]
    q = storage[w.SCHEME_SLOT]
    slot, value = {
        "nonce+255": (w.STATE_SLOT, st + 255),
        "nonce+256": (w.STATE_SLOT, st + 256),
        "update nonce": (w.STATE_SLOT, st + (1 << 40)),
        "A address": (w.MODULE_SLOT, storage[w.MODULE_SLOT] ^ 1),
        "A hash": (w.MODULE_HASH_SLOT, storage[w.MODULE_HASH_SLOT] ^ 1),
        "Q high bits": (w.SCHEME_SLOT, q | (1 << 192)),
        "Q epoch+1": (w.SCHEME_SLOT, q + (1 << 160)),
        "Q epoch+255": (w.SCHEME_SLOT, q + (255 << 160)),
        "Q epoch+256": (w.SCHEME_SLOT, q + (256 << 160)),
        "Q hash at same epoch": (w.SCHEME_HASH_SLOT, storage[w.SCHEME_HASH_SLOT] ^ 1),
        "root changed": (w.ROOT_SLOT, 2),
        "root cleared": (w.ROOT_SLOT, 0),
        "published": (w.PUBLISHED_SLOT, 1 << 48),
        "policy": (w.INIT_POLICY_SLOT, 42),
    }[change]
    pre.accounts[w.MODULE].fixture.update(behavior="write", slot=slot, value=value)
    data = w.sel("upgrade") + b"\x01" + b"inner" if scheme else b"outer"
    result = w.run(pre, data)
    fault = scheme_reverts if scheme else core_reverts
    if fault:
        w.assert_revert(result, pre, "BadState")
    else:
        assert (result.status, result.returndata) == ("success", b"")
        assert result.world.accounts[_ACCOUNT].storage[slot] == value
    assert [(x.slot, x.value, x.reverted) for x in result.writes] == [(slot, value, fault)]


@pytest.mark.parametrize("flags", [_READY, _READY | w.LOCK, w.ANCHORED | w.UPGRADED])
@pytest.mark.parametrize("operation", ["read", "same-value-write", "log", "value", "revert"])
def test_static_erc1271_relay_keeps_raw_outcomes_and_blocks_effects(monkeypatch, flags, operation):
    pre = _world(flags)
    message = w.message_call(w.ZERO, b"")
    magic = bytes.fromhex("1626ba7e") + bytes(28)

    def verify(ex: Execution, ctx: CallContext) -> bytes:
        assert ctx.static and ctx.sender == w.CHECKS and ctx.value == 0
        if operation == "same-value-write":
            ex.sstore(ctx, w.STATE_SLOT, flags)
        elif operation == "log":
            ex.emit(ctx, (), b"log")
        elif operation == "value":
            ex.call("CALL", ctx.address, w.RECIPIENT, 1, b"")
        elif operation == "revert":
            raise Revert(_OUTPUT)
        return magic

    _scripted(monkeypatch, {message + w.ORIGIN: verify})
    result = w.run(pre, message)
    expected = {"read": ("success", magic), "revert": ("revert", _OUTPUT)}.get(operation, ("revert", b""))
    assert (result.status, result.returndata) == expected
    assert [f.kind for f in result.frames] == ["CALL", "STATICCALL", "STATICCALL", "DELEGATECALL"]
    relay = w.abi_call("relaySignature(bytes,address)", ["bytes", "address"], [message, w.ORIGIN])
    assert result.frames[1].input == relay
    w.assert_rollback(result, pre)
    assert not result.writes


def test_classical_erc1271_falls_back_to_sender_aware_module():
    cfg = w.Config()
    pre = _world(w.pq_state(cfg))
    signature = w.wrapper(cfg, w.message_digest(cfg.address, 1, w.ZERO))
    native = w.run(pre, w.message_call(w.ZERO, signature))
    assert native.returndata == bytes.fromhex("1626ba7e") + bytes(28)
    assert not any(frame.kind == "DELEGATECALL" for frame in native.frames)
    payload = w.message_call(w.ZERO, b"module signature")
    relayed = w.run(pre, payload, sender=w.BENEFICIARY)
    assert relayed.returndata == payload + w.BENEFICIARY
    assert relayed.frames[-1].sender == w.CHECKS


@pytest.mark.parametrize("operation", ["installModule", "uninstallModule"])
def test_locked_classical_module_admin_accepts_only_self(operation):
    from eth_utils import keccak

    pre = _world(w.ANCHORED | w.LOCK)
    data = keccak(text=operation + "(uint256,address,bytes)")[:4]
    w.assert_revert(w.run(pre, data), pre, "NoModule")
    result = w.run(pre, data, sender=_ACCOUNT)
    assert result.status == "success"
    assert result.frames[-1].kind == "DELEGATECALL"


def test_locked_classical_self_call_admits_any_unknown_selector():
    pre = _world(w.ANCHORED | w.LOCK)
    data = b"\x99\x88\x77\x66\x55"
    w.assert_revert(w.run(pre, data), pre, "NoModule")
    result = w.run(pre, data, sender=_ACCOUNT)
    assert result.status == "success"
    assert result.frames[-1].kind == "DELEGATECALL"


def test_locked_upgraded_unknown_forwards_only_self_under_upgraded_guard(monkeypatch) -> None:
    pre = _world(w.ANCHORED | w.LOCK | w.UPGRADED)
    data = b"unknown"
    _assert_closed(w.run(pre, data), pre, "unknown", w.ORIGIN)

    result = w.run(pre, data, sender=_ACCOUNT)
    assert (result.status, result.returndata) == ("success", data)
    assert (result.frames[-1].kind, result.frames[-1].code_address) == ("DELEGATECALL", w.MODULE)

    _module(monkeypatch, ((w.ROOT_SLOT, 2),))
    result = w.run(pre, data, sender=_ACCOUNT)
    assert (result.status, result.returndata) == ("success", _OUTPUT)
    assert result.world.accounts[_ACCOUNT].storage[w.ROOT_SLOT] == 2

    storage = pre.accounts[_ACCOUNT].storage
    faults = (
        (w.STATE_SLOT, storage[w.STATE_SLOT] ^ w.LOCK),
        (w.ROOT_SLOT, 0),
        (w.MODULE_SLOT, storage[w.MODULE_SLOT] ^ 1),
        (w.MODULE_HASH_SLOT, storage[w.MODULE_HASH_SLOT] ^ 1),
        (w.PUBLISHED_SLOT, storage[w.PUBLISHED_SLOT] ^ 1),
        (w.INIT_POLICY_SLOT, storage[w.INIT_POLICY_SLOT] ^ 1),
    )
    for slot, value in faults:
        _module(monkeypatch, ((slot, value),))
        result = w.run(pre, data, sender=_ACCOUNT)
        assert (result.frames[-1].status, result.frames[-1].output) == ("success", _OUTPUT)
        w.assert_revert(result, pre, "BadState", _ACCOUNT)


@pytest.mark.parametrize("scheme", [False, True], ids=["core", "scheme"])
def test_upgraded_frame_faults_on_any_published_word_change(scheme):
    before = ModuleFrame(_READY | w.UPGRADED, 1, 1, 1, 1, 1)
    assert not module_frame_fault(before, before, scheme=scheme)
    assert module_frame_fault(before, replace(before, published=1 << 48), scheme=scheme)


@pytest.mark.parametrize("catch", [True, False])
def test_pq_spend_reentrant_erc1271_cannot_write_under_lock(monkeypatch, pq_signer, catch):
    cfg = w.pq_config(pq_signer)
    st = w.pq_state(cfg, mode_pq=True)
    pre = w.make_world(cfg, state=st)
    storage = pre.accounts[cfg.address].storage
    storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE, "big") | (1 << 160)
    storage[w.MODULE_HASH_SLOT] = int.from_bytes(pre.accounts[w.MODULE].code_hash, "big")
    message = w.message_call(w.ZERO, b"")
    mode = "catch" if catch else "bubble"
    pre.accounts[w.CALLER].fixture.update(target=cfg.address, data=message, value=0, mode=mode)

    def verify(ex: Execution, ctx: CallContext) -> bytes:
        assert ctx.static and ctx.sender == w.CHECKS
        assert ex.sload(ctx.address, w.STATE_SLOT) == (st + 1) | w.LOCK
        ex.sstore(ctx, w.PUBLISHED_SLOT, 1 << 48)
        return _OUTPUT

    _scripted(monkeypatch, {message + w.CALLER: verify})
    spend = w.pq_spend(cfg, pq_signer, calls=((w.CALLER, 0, b"go"),))
    result = w.run(pre, spend)
    assert (result.frames[-1].kind, result.frames[-1].status, result.frames[-1].output) == (
        "DELEGATECALL", "revert", b""
    )
    assert all(x.slot != w.PUBLISHED_SLOT for x in result.writes)
    if catch:
        assert result.status == "success"
        assert result.world.accounts[cfg.address].storage[w.STATE_SLOT] == st + 1
    else:
        assert (result.status, result.returndata) == ("revert", b"")
        w.assert_rollback(result, pre)
