"""Independent transaction-level tests of the restricted entry point model."""

import json
from copy import deepcopy
from dataclasses import replace

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle import errors, machine, vectors, world
from scripts.oracle.tests import birth_support as b
from scripts.oracle.tests import world_support as ws
from scripts.oracle.tests.world_support import pq_signer as pq_signer

FAILED = keccak(text="FailedOp(uint256,string)")[:4]
FAILED_REVERT = keccak(text="FailedOpWithRevert(uint256,string,bytes)")[:4]
USER_EVENT = keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
REVERT_EVENT = keccak(text="UserOperationRevertReason(bytes32,address,uint256,bytes)")
BEFORE_EVENT = keccak(text="BeforeExecution()")


def _kat_hash(op: dict[str, object], chain_id: int = 1) -> bytes:
    """Compute the hash directly from the eight unsigned packed operation fields."""
    packed = encode(
        ["address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32"],
        [
            op["sender"],
            op["nonce"],
            keccak(bytes(op["initCode"])),
            keccak(bytes(op["callData"])),
            op["accountGasLimits"],
            op["preVerificationGas"],
            op["gasFees"],
            keccak(bytes(op["paymasterAndData"])),
        ],
    )
    return keccak(encode(["bytes32", "address", "uint256"], [keccak(packed), ws.EP, chain_id]))


def _bundle(before: world.WorldState, ops: list[dict[str, object]], *, timestamp: int = 1000) -> world.ActionResult:
    return ws.run(before, ws.handle_ops(ops), to=ws.EP, ctx=ws.context(timestamp=timestamp))


def _rollback(result: world.ActionResult, before: world.WorldState, output: bytes) -> None:
    assert result.status == "revert"
    assert result.returndata == output
    assert not result.events
    assert all(write.reverted for write in result.writes)
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=expected.accounts[ws.ORIGIN].nonce + 1)
    assert result.world == expected


def _failed(index: int, reason: str) -> bytes:
    return FAILED + encode(["uint256", "string"], [index, reason])


def _success(
    result: world.ActionResult,
    before: world.WorldState,
    cfg: ws.Config,
    count: int,
    native_delta: int = 0,
    update_delta: int = 0,
    slots: tuple[int, ...] = (),
    root: bytes | None = None,
) -> None:
    assert result.status == "success" and result.returndata == b""
    ws.assert_core(
        result, before, cfg.address, nonce_delta=native_delta, update_delta=update_delta, allowed_slots=slots, root=root
    )
    old_fixture = before.accounts[ws.EP].fixture
    new_fixture = result.world.accounts[ws.EP].fixture
    assert new_fixture["deposits"] == old_fixture["deposits"]
    assert new_fixture["nonces"][cfg.address][0] == old_fixture["nonces"][cfg.address][0] + count
    assert result.world.accounts[ws.EP].balance == before.accounts[ws.EP].balance


def _assert_user_events(result: world.ActionResult, ops: list[dict[str, object]], successes: list[bool]) -> None:
    logs = [log for log in result.events if log.address == ws.EP and log.topics[0] == USER_EVENT]
    assert len(logs) == len(ops)
    for log, op, success in zip(logs, ops, successes, strict=True):
        assert log.topics == (USER_EVENT, _kat_hash(op), bytes(12) + bytes(op["sender"]), bytes(32))
        assert log.data == encode(["uint256", "bool", "uint256", "uint256"], [op["nonce"], success, 0, 0])
        assert log.unmodelled_words == (3,)
    for log in result.events:
        if log.topics[0] != USER_EVENT:
            assert log.unmodelled_words == ()
    assert len(result.user_ops) == 1
    call = result.user_ops[0]
    assert call.status == "success"
    assert len(call.results) == len(ops)
    for index, (item, op, success) in enumerate(zip(call.results, ops, successes, strict=True)):
        assert item.index == index
        assert item.user_op_hash == _kat_hash(op)
        assert item.validated is True
        assert item.success is success
        assert item.actual_gas_cost == 0
        assert item.actual_gas_used is None
        if success:
            assert item.revert_reason == b""


def _undeployed(before: world.WorldState, account: bytes) -> None:
    before.accounts[account] = replace(
        before.accounts[account],
        kind="none",
        balance=0,
        nonce=0,
        code_size=0,
        code_hash=bytes(32),
        storage={},
        fixture={},
    )


def _birth(cfg: ws.Config) -> bytes:
    opening = b.birth(cfg)
    return ws.ENTRY + cfg.c + len(opening).to_bytes(2, "big") + opening


def _anchored(cfg: ws.Config, low: int = 0) -> world.WorldState:
    """Declare an anchored account whose state opens `cfg`: ROTATED and the high 192 bits of its commitment."""
    return ws.make_world(cfg, state=b.anchored_state(cfg, low))


def test_entrypoint_userop_hash_known_answer_excludes_signature() -> None:
    """The observable operation hash exactly matches the independent packed-field formula."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg)
    expected = _kat_hash(op)
    modified = dict(op, signature=b"not part of the operation hash")
    assert _kat_hash(modified) == expected
    result = _bundle(before, [op])
    _success(result, before, cfg, 1)
    _assert_user_events(result, [op], [True])
    assert result.events[0].topics == (BEFORE_EVENT,)
    assert result.events[0].data == b""
    frames = result.frames
    inner = [f for f in frames if f.sender == ws.EP and f.to == ws.EP and f.kind == "CALL"]
    assert len(inner) == 1
    compensation = [f for f in frames if f.sender == ws.EP and f.to == ws.BENEFICIARY]
    assert len(compensation) == 1 and compensation[0].value == 0


@pytest.mark.parametrize("case", ["AA10", "AA13", "AA14", "AA15", "AA22", "AA23", "AA24", "AA25"])
def test_entrypoint_exact_validation_failure_cause(case: str) -> None:
    """Every supported validation error has the exact canonical ABI revert payload."""
    cfg = b.config()
    before = _anchored(cfg)
    op = ws.user_op(cfg)
    reasons = {
        "AA10": "AA10 sender already constructed",
        "AA13": "AA13 initCode failed or OOG",
        "AA14": "AA14 initCode must return sender",
        "AA15": "AA15 initCode must create sender",
        "AA22": "AA22 expired or not due",
        "AA24": "AA24 signature error",
        "AA25": "AA25 invalid account nonce",
    }
    if case == "AA10":
        op = ws.user_op(cfg, init_code=_birth(cfg))
    elif case == "AA13":
        _undeployed(before, cfg.address)
        op = ws.user_op(cfg, init_code=ws.REVERTER + b"factory")
    elif case == "AA14":
        _undeployed(before, cfg.address)
        op = ws.user_op(cfg, account=ws.RECIPIENT, init_code=_birth(cfg))
    elif case == "AA15":
        # An existing account view returns the desired sender address without deploying it.
        before.accounts[cfg.address].storage[ws.STATE_SLOT] = int.from_bytes(ws.RECIPIENT)
        before.accounts[ws.CALLER] = replace(
            before.accounts[ws.CALLER],
            fixture={
                "target": cfg.address,
                "data": keccak(text="state()")[:4],
                "value": 0,
                "mode": "bubble",
            },
        )
        op = ws.user_op(cfg, account=ws.RECIPIENT, init_code=ws.CALLER + b"factory")
    elif case == "AA22":
        op = ws.user_op(cfg, valid_until=999)
    elif case == "AA23":
        payload = b"x" * 2050
        before.accounts[cfg.address] = replace(
            before.accounts[cfg.address], kind="reverter", storage={}, fixture={"revert_data": payload}
        )
    elif case == "AA24":
        op["signature"] = b""
    elif case == "AA25":
        op = ws.user_op(cfg, nonce=1)
    result = _bundle(before, [op])
    expected = (
        FAILED_REVERT + encode(["uint256", "string", "bytes"], [0, "AA23 reverted", payload[:2048]])
        if case == "AA23"
        else _failed(0, reasons[case])
    )
    _rollback(result, before, expected)


@pytest.mark.parametrize("deadline", [1000, 1001])
def test_entrypoint_AA22_exact_deadline_is_inclusive(deadline: int) -> None:
    """The entry point accepts the final valid timestamp."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg, valid_until=deadline)
    result = _bundle(before, [op])
    _success(result, before, cfg, 1)
    _assert_user_events(result, [op], [True])


@pytest.mark.parametrize(
    "bad_nonce,bad_signature,deadline,reason",
    [
        (True, True, 999, "AA25 invalid account nonce"),
        (False, True, 999, "AA24 signature error"),
        (False, False, 999, "AA22 expired or not due"),
    ],
)
def test_entrypoint_validation_order_nonce_signature_time(
    bad_nonce: bool,
    bad_signature: bool,
    deadline: int,
    reason: str,
) -> None:
    """Nonce is checked before signature failure, and signature failure before expiry."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg, nonce=1 if bad_nonce else 0, valid_until=deadline)
    if bad_signature:
        op["signature"] = b""
    _rollback(_bundle(before, [op]), before, _failed(0, reason))


def test_entrypoint_validation_failure_rolls_back_prior_creation_and_nonce() -> None:
    """A later invalid operation undoes deployment and every earlier validation effect."""
    cfg = b.config()
    before = _anchored(cfg)
    _undeployed(before, cfg.address)
    first = ws.user_op(cfg, init_code=_birth(cfg))
    second = ws.user_op(cfg, nonce=1)
    second["signature"] = b""
    result = _bundle(before, [first, second])
    _rollback(result, before, _failed(1, "AA24 signature error"))
    assert result.world.accounts[cfg.address].kind == "none"
    assert any(write.reverted for write in result.writes)


def test_entrypoint_failed_execution_keeps_nonce_and_earlier_effects() -> None:
    """A later caught account revert undoes its earlier calls but preserves the first op."""
    cfg = ws.Config()
    before = _anchored(cfg)
    first = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 5, b""),)))
    second = ws.user_op(
        cfg,
        nonce=1,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 7, b""),
                (ws.REVERTER, 0, b"fail"),
            ),
        ),
    )
    result = _bundle(before, [first, second])
    _success(result, before, cfg, 2)
    _assert_user_events(result, [first, second], [True, False])
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance + 5
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance - 5
    reason = before.accounts[ws.REVERTER].fixture["revert_data"]
    assert result.user_ops[0].results[1].revert_reason == reason
    logs = [log for log in result.events if log.topics[0] == REVERT_EVENT]
    assert len(logs) == 1
    assert logs[0].topics == (REVERT_EVENT, _kat_hash(second), bytes(12) + cfg.address)
    assert logs[0].data == encode(["uint256", "bytes"], [1, reason[:2048]])
    assert result.world.accounts[ws.TOKEN].fixture == before.accounts[ws.TOKEN].fixture


def test_S14_native_spend_inside_execution_preserves_increment() -> None:
    """The outer execution cannot overwrite the native nonce advanced by its inner spend."""
    cfg = ws.Config()
    before = _anchored(cfg, 7)
    native = ws.spend(cfg, nonce=7, calls=((ws.RECIPIENT, 3, b""),))
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((cfg.address, 0, native),)))
    result = _bundle(before, [op])
    _success(result, before, cfg, 1, native_delta=1, slots=(ws.STATE_SLOT,))
    _assert_user_events(result, [op], [True])
    assert result.world.accounts[cfg.address].storage[ws.STATE_SLOT] & ws.MAX_NONCE == 8


@pytest.mark.parametrize("operation", ["replace", "add", "remove", "reserve", "roundtrip"])
def test_S18_first_operation_changes_authority_and_second_is_stale(operation: str) -> None:
    """Every supported update invalidates already validated later execution before its calls."""
    cfg = ws.Config(keys=tuple(ws.Key(3, i) for i in range(1, 5))) if operation == "remove" else ws.Config()
    before = _anchored(cfg)
    kwargs: dict[str, object] = {"new_salt": ws.word(81)}
    if operation == "add":
        kwargs.update(op=2, index=3, new_key=ws.Key(3, 9))
    elif operation == "remove":
        kwargs.update(op=3, index=3)
    elif operation == "reserve":
        kwargs.update(op=4, index=0, new_key_ids=b.ids(3))
    else:
        kwargs.update(op=1, index=2, new_key=ws.Key(3, 9))
    block, changed = ws.update(cfg, **kwargs)
    calls = [(cfg.address, 0, ws.sel("config") + block)]
    count = 1
    if operation == "roundtrip":
        block2, restored = ws.update(
            changed, op=1, index=2, new_key=cfg.keys[2], new_salt=cfg.salt, update_nonce=2, account=cfg.address
        )
        assert restored.c == cfg.c
        changed = restored
        calls.append((cfg.address, 0, ws.sel("config") + block2))
        count = 2
    # A continues after its own deliberate authority change.
    calls.append((ws.RECIPIENT, 2, b""))
    first = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=tuple(calls)))
    approve = ws.abi_call("approve(address,uint256)", ["address", "uint256"], [ws.ROUTER, 27])
    second = ws.user_op(
        cfg,
        nonce=1,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 7, b""),
                (ws.TOKEN, 0, approve),
            ),
        ),
    )
    result = _bundle(before, [first, second])
    slots = (ws.STATE_SLOT, ws.ROOT_SLOT) if operation == "reserve" else (ws.STATE_SLOT,)
    _success(result, before, cfg, 2, update_delta=count, slots=slots, root=changed.pq_root)
    _assert_user_events(result, [first, second], [True, False])
    assert result.user_ops[0].results[1].revert_reason == ws.error("BadConfig")
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance + 2
    assert result.world.accounts[ws.TOKEN].fixture == before.accounts[ws.TOKEN].fixture
    # A fresh authorization against the resulting state succeeds.
    fresh = ws.user_op(changed, account=cfg.address, nonce=2, call_data=ws.exec4337(changed, update_nonce=count))
    again = _bundle(result.world, [fresh])
    _success(again, result.world, cfg, 1)
    _assert_user_events(again, [fresh], [True])


def test_S18_two_operations_without_change_both_execute() -> None:
    """The second operation remains executable when the first preserves its authority."""
    cfg = ws.Config()
    before = _anchored(cfg)
    ops = [ws.user_op(cfg, nonce=i) for i in range(2)]
    result = _bundle(before, ops)
    _success(result, before, cfg, 2)
    _assert_user_events(result, ops, [True, True])


@pytest.mark.parametrize("field", ["config", "update_nonce"])
@pytest.mark.parametrize("resign", [True, False])
def test_S18_expected_authority_mutation_fails_validation(field: str, resign: bool) -> None:
    """Binding fields cannot be changed before or after signatures to bypass current authority."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg)
    data = bytes(op["callData"])
    changed = data[:4] + ws.word(79) + data[36:] if field == "config" else data[:36] + b"\x00\x01" + data[38:]
    if resign:
        op = ws.user_op(cfg, call_data=changed)
    else:
        op["callData"] = changed
    _rollback(_bundle(before, [op]), before, _failed(0, "AA24 signature error"))


def test_S24_precreated_clone_initialization_then_native_spend() -> None:
    """A zero-state clone may validate and initialize itself inside one operation."""
    cfg = b.config()
    before = ws.make_world(cfg, state=0)
    calls = ((cfg.address, 0, ws.spend(cfg, calls=((ws.RECIPIENT, 5, b""),))),)
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=calls))
    op["signature"] += b.birth(cfg)
    result = _bundle(before, [op])
    _success(result, before, cfg, 1, native_delta=1, slots=(ws.STATE_SLOT, ws.ROOT_SLOT), root=cfg.pq_root)
    _assert_user_events(result, [op], [True])
    assert result.world.accounts[cfg.address].storage[ws.STATE_SLOT] == b.anchored_state(cfg) | 1


def test_S24_config_without_initialization_fails_validation() -> None:
    """No execution is reached for an unanchored account without a birth suffix."""
    cfg = ws.Config()
    before = ws.make_world(cfg, state=0)
    block, _ = ws.update(cfg)
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((cfg.address, 0, ws.sel("config") + block),)))
    _rollback(_bundle(before, [op]), before, _failed(0, "AA24 signature error"))


@pytest.mark.parametrize("validation_data,accepted", [(0, True), (1001 << 208, False)])
def test_entrypoint_helpers_zero_deadline_and_future_valid_after(validation_data: int, accepted: bool) -> None:
    """A fixture account exposes the two validation-data timing rules directly."""
    cfg = ws.Config()
    before = ws.make_world(cfg, state=validation_data)
    before.accounts[ws.CALLER] = replace(
        before.accounts[ws.CALLER],
        fixture={
            "target": cfg.address,
            "data": keccak(text="state()")[:4],
            "value": 0,
            "mode": "bubble",
        },
    )
    op = ws.user_op(cfg, account=ws.CALLER)
    result = _bundle(before, [op])
    if not accepted:
        _rollback(result, before, _failed(0, "AA22 expired or not due"))
        return
    assert result.status == "success" and result.returndata == b""
    assert not result.writes
    _assert_user_events(result, [op], [True])
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=expected.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[ws.EP].fixture["nonces"][ws.CALLER][0] = 1
    assert result.world == expected


@pytest.mark.parametrize("valid_after", [999, 1000, 1001])
def test_EP_AA22_zero_validUntil_means_no_limit(valid_after: int) -> None:
    """A nonzero validation word with no deadline still enforces the inclusive lower bound."""
    cfg = ws.Config()
    validation_data = valid_after << 208  # aggregator = 0, validUntil = 0
    before = ws.make_world(cfg, state=validation_data)
    before.accounts[ws.CALLER] = replace(
        before.accounts[ws.CALLER],
        fixture={
            "target": cfg.address,
            "data": keccak(text="state()")[:4],
            "value": 0,
            "mode": "bubble",
        },
    )
    op = ws.user_op(cfg, account=ws.CALLER)
    result = _bundle(before, [op], timestamp=1000)
    validations = [
        f for f in result.frames if f.sender == ws.EP and f.to == ws.CALLER and f.input == ws.validate_call(op)
    ]
    assert len(validations) == 1
    assert validations[0].status == "success" and validations[0].output == ws.word(validation_data)
    if valid_after > 1000:
        _rollback(result, before, _failed(0, "AA22 expired or not due"))
        assert len(result.user_ops) == 1
        call = result.user_ops[0]
        assert call.status == "revert" and len(call.results) == 1
        item = call.results[0]
        assert (item.index, item.user_op_hash, item.validated, item.success, item.revert_reason) == (
            0,
            _kat_hash(op),
            False,
            False,
            b"",
        )
        assert not any(f.sender == ws.EP and f.to == ws.CALLER and f.input == op["callData"] for f in result.frames)
        return
    assert result.status == "success" and result.returndata == b""
    assert not result.writes
    _assert_user_events(result, [op], [True])
    executions = [f for f in result.frames if f.sender == ws.EP and f.to == ws.CALLER and f.input == op["callData"]]
    assert len(executions) == 1
    assert executions[0].status == "success" and executions[0].output == ws.word(validation_data)
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=expected.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[ws.EP].fixture["nonces"][ws.CALLER][0] = 1
    assert result.world == expected


def test_entrypoint_distinct_nonce_keys_do_not_share_sequence() -> None:
    """Each uint192 key owns its own uint64 operation sequence."""
    cfg = ws.Config()
    before = _anchored(cfg)
    ops = [ws.user_op(cfg, nonce=0), ws.user_op(cfg, nonce=1 << 64)]
    result = _bundle(before, ops)
    assert result.status == "success" and result.returndata == b""
    ws.assert_core(result, before, cfg.address)
    _assert_user_events(result, ops, [True, True])
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=expected.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[ws.EP].fixture["nonces"][cfg.address] = {0: 1, 1: 1}
    assert result.world == expected


@pytest.mark.parametrize("explicit", [True, False])
def test_entrypoint_deposit_and_readers_are_exact(explicit: bool) -> None:
    """Both deposit paths credit the exact amount and preserve all nonce entries."""
    cfg = ws.Config()
    before = _anchored(cfg)
    beneficiary = cfg.address if explicit else ws.ORIGIN
    data = ws.abi_call("depositTo(address)", ["address"], [beneficiary]) if explicit else b""
    result = ws.run(before, data, to=ws.EP, value=13)
    assert result.status == "success" and result.returndata == b""
    ws.assert_core(result, before, cfg.address)
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(
        expected.accounts[ws.ORIGIN],
        nonce=expected.accounts[ws.ORIGIN].nonce + 1,
        balance=expected.accounts[ws.ORIGIN].balance - 13,
    )
    expected.accounts[ws.EP] = replace(expected.accounts[ws.EP], balance=expected.accounts[ws.EP].balance + 13)
    expected.accounts[ws.EP].fixture["deposits"][beneficiary] = (13, False, 0, 0, 0)
    assert result.world == expected
    assert all(log.unmodelled_words == () for log in result.events)
    balance = ws.run(result.world, ws.abi_call("balanceOf(address)", ["address"], [beneficiary]), to=ws.EP)
    assert balance.status == "success" and balance.returndata == ws.word(13)
    assert not balance.writes and not balance.events
    nonce = ws.run(
        balance.world, ws.abi_call("getNonce(address,uint192)", ["address", "uint192"], [beneficiary, 1]), to=ws.EP
    )
    assert nonce.status == "success" and nonce.returndata == ws.word(1 << 64)
    assert not nonce.writes and not nonce.events
    assert nonce.world.accounts[ws.EP].fixture == expected.accounts[ws.EP].fixture


def test_entrypoint_beneficiary_revert_rolls_back_successful_execution() -> None:
    """Even a zero-value compensation call must succeed or the whole bundle rolls back."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 5, b""),)))
    result = ws.run(before, ws.handle_ops([op], beneficiary=ws.REVERTER), to=ws.EP)
    expected = keccak(text="Error(string)")[:4] + encode(["string"], ["AA91 failed send to beneficiary"])
    _rollback(result, before, expected)


def test_entrypoint_factory_short_success_output_is_model_error() -> None:
    """A successful factory without a complete address word is outside the declared domain."""
    cfg = ws.Config()
    before = _anchored(cfg)
    _undeployed(before, cfg.address)
    op = ws.user_op(cfg, init_code=ws.RECIPIENT + b"factory")
    saved = deepcopy(before)
    with pytest.raises(errors.OracleModelError):
        _bundle(before, [op])
    assert before == saved


def test_entrypoint_factory_birth_succeeds_before_validation() -> None:
    """SenderCreator deploys and initializes through Entry before account validation."""
    cfg = b.config()
    before = _anchored(cfg)
    _undeployed(before, cfg.address)
    op = ws.user_op(cfg, init_code=_birth(cfg))
    result = _bundle(before, [op])
    assert result.status == "success" and result.returndata == b""
    _assert_user_events(result, [op], [True])
    account = result.world.accounts[cfg.address]
    assert account.kind == "glaux_account" and account.code_size == 52
    assert account.code_hash == keccak(ws.clone_runtime())
    assert account.storage[ws.STATE_SLOT] == b.anchored_state(cfg)
    assert account.storage[ws.ROOT_SLOT] == int.from_bytes(cfg.pq_root)
    assert account.balance == 0
    assert result.world.accounts[ws.EP].fixture["nonces"][cfg.address][0] == 1
    assert result.world.accounts[ws.EP].fixture["deposits"] == before.accounts[ws.EP].fixture["deposits"]
    assert {(w.address, w.slot) for w in result.writes if not w.reverted} == {
        (cfg.address, ws.STATE_SLOT),
        (cfg.address, ws.ROOT_SLOT),
    }
    deployed_topic = keccak(text="AccountDeployed(bytes32,address,address,address)")
    deployed = [log for log in result.events if log.topics[0] == deployed_topic]
    assert len(deployed) == 1 and deployed[0].address == ws.EP
    before_index = next(i for i, log in enumerate(result.events) if log.topics[0] == BEFORE_EVENT)
    assert result.events.index(deployed[0]) < before_index
    factory = [f for f in result.frames if f.sender == ws.CREATOR and f.to == ws.ENTRY]
    assert len(factory) == 1 and factory[0].status == "success"


@pytest.mark.parametrize(
    "outside",
    [
        "priority_fee",
        "max_fee",
        "paymaster",
        "verification_gas",
        "call_gas",
        "pre_verification_gas",
    ],
)
def test_entrypoint_outside_restricted_domain_is_model_error(outside: str) -> None:
    """Unsupported fees, sponsor data and gas widths never become contract verdicts."""
    cfg = ws.Config()
    before = _anchored(cfg)
    saved = deepcopy(before)
    op = ws.user_op(cfg)
    if outside == "priority_fee":
        op["gasFees"] = ws.word(1 << 128)
    elif outside == "max_fee":
        op["gasFees"] = ws.word(1)
    elif outside == "paymaster":
        op["paymasterAndData"] = ws.ORIGIN + bytes(32)
    elif outside == "verification_gas":
        op["accountGasLimits"] = ws.word((1 << 120) << 128 | 1_000_000)
    elif outside == "call_gas":
        op["accountGasLimits"] = ws.word((1_000_000 << 128) | (1 << 120))
    else:
        op["preVerificationGas"] = 1 << 120
    op["signature"] = ws.wrapper(cfg, ws.userop_digest(cfg.address, _kat_hash(op)))
    with pytest.raises(errors.OracleModelError):
        _bundle(before, [op])
    assert before == saved


@pytest.mark.parametrize(
    "target,selector",
    [
        (ws.EP, keccak(text="handleOps(" + ws.USEROP_TYPE + "[],address)")[:4]),
        (ws.EP, keccak(text="depositTo(address)")[:4]),
        (ws.EP, keccak(text="getNonce(address,uint192)")[:4]),
        (ws.EP, keccak(text="balanceOf(address)")[:4]),
        (ws.CREATOR, keccak(text="createSender(bytes)")[:4]),
    ],
)
def test_entrypoint_malformed_outer_abi_is_model_error(target: bytes, selector: bytes) -> None:
    """Missing canonical ABI arguments are outside the model, regardless of inner errors."""
    before = ws.make_world()
    saved = deepcopy(before)
    with pytest.raises(errors.OracleModelError):
        ws.run(before, selector, to=target, sender=ws.EP)
    assert before == saved


@pytest.mark.parametrize("sender", [ws.ORIGIN, ws.EP])
def test_sender_creator_allows_any_caller(sender: bytes) -> None:
    """Both an ordinary origin and the entry point may create a sender through the fixture."""
    cfg = b.config()
    before = _anchored(cfg)
    _undeployed(before, cfg.address)
    calldata = ws.abi_call("createSender(bytes)", ["bytes"], [_birth(cfg)])
    result = ws.run(before, calldata, to=ws.CREATOR, sender=sender)
    assert result.status == "success" and result.returndata == encode(["address"], [cfg.address])
    assert result.world.accounts[cfg.address].kind == "glaux_account"
    assert result.world.accounts[cfg.address].code_hash == keccak(ws.clone_runtime())
    assert result.world.accounts[cfg.address].storage[ws.STATE_SLOT] == b.anchored_state(cfg)
    assert result.world.accounts[cfg.address].storage[ws.ROOT_SLOT] == int.from_bytes(cfg.pq_root)
    assert result.world.accounts[sender].nonce == before.accounts[sender].nonce + 1
    assert result.world.accounts[ws.EP].fixture == before.accounts[ws.EP].fixture
    assert all(log.unmodelled_words == () for log in result.events)
    assert {(write.address, write.slot) for write in result.writes if not write.reverted} == {
        (cfg.address, ws.STATE_SLOT),
        (cfg.address, ws.ROOT_SLOT),
    }
    factory = [frame for frame in result.frames if frame.to == ws.ENTRY]
    assert len(factory) == 1 and factory[0].sender == ws.CREATOR
    assert factory[0].status == "success"


def test_S16_migration_in_first_userop_rejects_prevalidated_second(pq_signer: ws.PqSigner) -> None:
    """Migration ends the first batch and preserves the calls that preceded it.

    The migration installs no module and closes EXEC4337 before the second batch runs.
    """
    cfg = ws.pq_config(pq_signer)
    before = _anchored(cfg)
    migration_data = ws.pq_migra(cfg, pq_signer)
    approve_first = ws.abi_call("approve(address,uint256)", ["address", "uint256"], [ws.ROUTER, 11])
    approve_second = ws.abi_call("approve(address,uint256)", ["address", "uint256"], [ws.ROUTER, 99])
    first = ws.user_op(
        cfg,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 3, b""),
                (ws.TOKEN, 0, approve_first),
                (cfg.address, 0, migration_data),
            ),
        ),
    )
    second = ws.user_op(
        cfg,
        nonce=1,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 7, b""),
                (ws.TOKEN, 0, approve_second),
            ),
        ),
    )
    result = _bundle(before, [first, second])
    assert result.status == "success" and result.returndata == b""
    ws.assert_pq(
        result,
        before,
        cfg.address,
        b.anchored_state(cfg, ws.MODE_PQ),
        cfg.pq_root,
        (ws.STATE_SLOT, ws.MODULE_SLOT, ws.MODULE_HASH_SLOT, ws.INIT_POLICY_SLOT),
    )
    _assert_user_events(result, [first, second], [True, False])
    assert result.user_ops[0].results[1].revert_reason == ws.error("BadState")
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=before.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[cfg.address] = replace(
        expected.accounts[cfg.address], balance=before.accounts[cfg.address].balance - 3
    )
    expected.accounts[cfg.address].storage[ws.STATE_SLOT] = b.anchored_state(cfg, ws.MODE_PQ)
    expected.accounts[ws.RECIPIENT] = replace(
        expected.accounts[ws.RECIPIENT], balance=before.accounts[ws.RECIPIENT].balance + 3
    )
    expected.accounts[ws.TOKEN].fixture["allowances"][cfg.address][ws.ROUTER] = 11
    expected.accounts[ws.EP].fixture["nonces"][cfg.address][0] = 2
    assert result.world == expected
    migrated_topic = keccak(text="Migrated(address,bytes32,bytes32)")
    approval_topic = keccak(text="Approval(address,address,uint256)")
    actual_logs = [(log.address, log.topics, log.data, log.unmodelled_words) for log in result.events]
    assert actual_logs == [
        (ws.EP, (BEFORE_EVENT,), b"", ()),
        (ws.TOKEN, (approval_topic, bytes(12) + cfg.address, bytes(12) + ws.ROUTER), ws.word(11), ()),
        (
            cfg.address, (migrated_topic,),
            encode(["address", "bytes32", "bytes32"], [ws.ZERO_ADDRESS, ws.ZERO, ws.ZERO]), (),
        ),
        (
            ws.EP,
            (USER_EVENT, _kat_hash(first), bytes(12) + cfg.address, ws.ZERO),
            encode(["uint256", "bool", "uint256", "uint256"], [0, True, 0, 0]),
            (3,),
        ),
        (
            ws.EP,
            (REVERT_EVENT, _kat_hash(second), bytes(12) + cfg.address),
            encode(["uint256", "bytes"], [1, ws.error("BadState")]),
            (),
        ),
        (
            ws.EP,
            (USER_EVENT, _kat_hash(second), bytes(12) + cfg.address, ws.ZERO),
            encode(["uint256", "bool", "uint256", "uint256"], [1, False, 0, 0]),
            (3,),
        ),
    ]
    validation_selector = ws.validate_call(first)[:4]
    validations = [
        (index, frame)
        for index, frame in enumerate(result.frames)
        if frame.sender == ws.EP and frame.to == cfg.address and frame.input[:4] == validation_selector
    ]
    executions = [
        (index, frame)
        for index, frame in enumerate(result.frames)
        if frame.sender == ws.EP and frame.to == cfg.address and frame.input[:4] == ws.sel("execute4337WithCallGas")
    ]
    assert len(validations) == len(executions) == 2
    assert max(index for index, _ in validations) < min(index for index, _ in executions)
    assert all(frame.status == "success" and frame.output == ws.word(2000 << 160) for _, frame in validations)
    failed_index, failed_frame = executions[1]
    assert failed_frame.input == second["callData"]
    assert failed_frame.status == "revert" and failed_frame.output == ws.error("BadState")
    assert failed_index + 1 == len(result.frames) or result.frames[failed_index + 1].depth <= failed_frame.depth
    token_calls = [frame for frame in result.frames if frame.sender == cfg.address and frame.to == ws.TOKEN]
    recipient_calls = [frame for frame in result.frames if frame.sender == cfg.address and frame.to == ws.RECIPIENT]
    assert len(token_calls) == 1 and token_calls[0].input == approve_first
    assert len(recipient_calls) == 1 and recipient_calls[0].value == 3


def test_S16_migration_installing_module_rejects_prevalidated_second(pq_signer: ws.PqSigner) -> None:
    """An admissible module installed by MIGRA leaves the classical EXEC4337 port closed."""
    cfg = ws.pq_config(pq_signer)
    before = _anchored(cfg)
    module_hash = before.accounts[ws.MODULE].code_hash
    migration_data = ws.pq_migra(cfg, pq_signer, module=ws.MODULE, module_hash=module_hash)
    approve_second = ws.abi_call("approve(address,uint256)", ["address", "uint256"], [ws.ROUTER, 99])
    first = ws.user_op(
        cfg,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 3, b""),
                (cfg.address, 0, migration_data),
            ),
        ),
    )
    second = ws.user_op(
        cfg,
        nonce=1,
        call_data=ws.exec4337(
            cfg,
            calls=(
                (ws.RECIPIENT, 7, b""),
                (ws.TOKEN, 0, approve_second),
            ),
        ),
    )
    result = _bundle(before, [first, second])
    assert result.status == "success" and result.returndata == b""
    ws.assert_pq(
        result,
        before,
        cfg.address,
        b.anchored_state(cfg, ws.MODE_PQ),
        cfg.pq_root,
        (ws.STATE_SLOT, ws.MODULE_SLOT, ws.MODULE_HASH_SLOT, ws.INIT_POLICY_SLOT),
    )
    _assert_user_events(result, [first, second], [True, False])
    second_result = result.user_ops[0].results[1]
    assert second_result.validated and second_result.revert_reason == ws.error("BadState")
    expected = deepcopy(before)
    expected.accounts[ws.ORIGIN] = replace(expected.accounts[ws.ORIGIN], nonce=before.accounts[ws.ORIGIN].nonce + 1)
    expected.accounts[cfg.address] = replace(
        expected.accounts[cfg.address], balance=before.accounts[cfg.address].balance - 3
    )
    storage = expected.accounts[cfg.address].storage
    storage[ws.STATE_SLOT] = b.anchored_state(cfg, ws.MODE_PQ)
    storage[ws.MODULE_SLOT] = int.from_bytes(ws.MODULE, "big") | (1 << 160)
    storage[ws.MODULE_HASH_SLOT] = int.from_bytes(module_hash, "big")
    expected.accounts[ws.RECIPIENT] = replace(
        expected.accounts[ws.RECIPIENT], balance=before.accounts[ws.RECIPIENT].balance + 3
    )
    expected.accounts[ws.EP].fixture["nonces"][cfg.address][0] = 2
    assert result.world == expected
    migrated_topic = keccak(text="Migrated(address,bytes32,bytes32)")
    migrated = [log for log in result.events if log.address == cfg.address]
    assert [(log.topics, log.data) for log in migrated] == [
        ((migrated_topic,), encode(["address", "bytes32", "bytes32"], [ws.MODULE, module_hash, ws.ZERO]))
    ]
    assert [(log.topics, log.data) for log in result.events if log.topics[0] == REVERT_EVENT] == [
        (
            (REVERT_EVENT, _kat_hash(second), bytes(12) + cfg.address),
            encode(["uint256", "bytes"], [1, ws.error("BadState")]),
        )
    ]
    executions = [
        frame
        for frame in result.frames
        if frame.kind == "CALL"
        and frame.sender == ws.EP
        and frame.to == cfg.address
        and frame.input[:4] == ws.sel("execute4337WithCallGas")
    ]
    assert len(executions) == 2
    assert executions[1].input == second["callData"]
    assert executions[1].status == "revert" and executions[1].output == ws.error("BadState")
    assert not [frame for frame in result.frames if frame.kind == "DELEGATECALL"]
    recipient_calls = [frame for frame in result.frames if frame.sender == cfg.address and frame.to == ws.RECIPIENT]
    assert len(recipient_calls) == 1 and recipient_calls[0].value == 3
    assert not [frame for frame in result.frames if frame.sender == cfg.address and frame.to == ws.TOKEN]


def _route(before: world.WorldState, target_data: bytes, mode: str = "bubble", caller: bytes = ws.CALLER) -> None:
    """Declare a fixture CALL leg to EntryPoint, without changing any oracle function."""
    before.accounts[caller] = replace(
        before.accounts[ws.CALLER],
        fixture={
            "target": ws.EP,
            "data": target_data,
            "value": 0,
            "mode": mode,
        },
    )


def test_EP_innerHandleOp_unmodelled_input_words_and_json_round_trip() -> None:
    """Only contextOffset/preOpGas may be unknown; every modelled ABI byte stays exact."""
    from scripts.oracle.tests.test_sequence_schema import _frame, _userop_sequence

    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg)
    action = world.Action(ws.ORIGIN, ws.EP, 0, ws.handle_ops([op]), 10_000_000)
    # Inspect frames before the common grouped-result assertions, so missing frame
    # metadata is diagnosed independently of a stale userOps representation.
    result = world.apply_action(before, ws.context(), action, profile=machine.Profile.V04)
    assert result.status == "success"
    inner_input = ws.inner_handle_op(op)
    inner = [f for f in result.frames if f.sender == ws.EP and f.to == ws.EP and f.input[:4] == inner_input[:4]]
    assert len(inner) == 1
    assert inner[0].unmodelled_input_words == (13, 14)
    assert inner[0].input == inner_input
    for index in (13, 14):
        assert inner[0].input[4 + 32 * index : 36 + 32 * index] == bytes(32)
    assert inner[0].input[4 + 32 * 12 : 36 + 32 * 12] == bytes(32)  # modelled prefund
    for frame in result.frames:
        if frame is not inner[0]:
            assert frame.unmodelled_input_words == ()
    document = _userop_sequence()
    expected_frames = document["steps"][0]["expected"]["frames"]
    # VALIDATE steps 3 and 6: each decodeValidation self-STATICCALL is a frame of its own
    # (account -> account, depth + 1), after validateUserOp and before innerHandleOp.
    decode = "decodeValidation(uint8,bytes,bytes,bytes32)"
    decode_types = ["uint8", "bytes", "bytes", "bytes32"]
    self_calls = [
        _frame(
            2,
            cfg.address,
            cfg.address,
            ws.abi_call(decode, decode_types, [0, b"", op["signature"], bytes(32)]),
            encode(["uint256"] * 3, [len(op["signature"]), 0, 0]),
        ),
        _frame(
            2,
            cfg.address,
            cfg.address,
            ws.abi_call(decode, decode_types, [1, op["callData"], op["signature"], ws.userop_hash(op)]),
            encode(["uint256"] * 3, [ws.DEADLINE << 160, 0, 0]),
        ),
    ]
    for frame in self_calls:
        frame["kind"] = "STATICCALL"
    expected_frames[2:2] = self_calls
    assert [ws.frame_json(frame) for frame in result.frames] == expected_frames
    # The reader accepts the independently built markers; its return value is not part of the interface.
    assert expected_frames[4]["unmodelledInputWords"] == ["0xd", "0xe"]
    vectors.load_document(json.dumps(document))


def test_EP_handleOps_through_caller_executes_at_nested_depth() -> None:
    """An inactive guard admits handleOps reached through an ordinary contract CALL."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 7, b""),)))
    data = ws.handle_ops([op])
    _route(before, data)
    result = ws.run(before, b"forward", to=ws.CALLER)
    _success(result, before, cfg, 1)
    _assert_user_events(result, [op], [True])
    assert len(result.user_ops) == 1
    call = result.user_ops[0]
    assert call.frame_index == 1 and call.status == "success"
    frame = result.frames[call.frame_index]
    assert (frame.depth, frame.sender, frame.to, frame.input) == (1, ws.CALLER, ws.EP, data)
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance + 7
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance - 7


def test_EP_reentrant_handleOps_reverts_before_validation_and_nonce_use() -> None:
    """A nested bundle sees the active guard, while the outer op records its exact revert."""
    cfg = ws.Config()
    before = _anchored(cfg)
    # Use a different nonce key so an accidental nested consumption is observable.
    nested_op = ws.user_op(cfg, nonce=1 << 64, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 9, b""),)))
    nested_data = ws.handle_ops([nested_op])
    _route(before, nested_data)
    outer_op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.CALLER, 0, b"again"),)))
    result = _bundle(before, [outer_op])
    _success(result, before, cfg, 1)
    assert len(result.user_ops) == 2
    outer, nested = result.user_ops
    assert (outer.frame_index, outer.status) == (0, "success")
    assert len(outer.results) == 1
    item = outer.results[0]
    reason = keccak(text="ReentrancyGuardReentrantCall()")[:4]
    assert (item.index, item.user_op_hash, item.validated, item.success, item.revert_reason) == (
        0,
        _kat_hash(outer_op),
        True,
        False,
        reason,
    )
    assert nested.status == "revert" and not nested.results
    frame = result.frames[nested.frame_index]
    assert (frame.depth, frame.sender, frame.to, frame.input, frame.status, frame.output) == (
        4,
        ws.CALLER,
        ws.EP,
        nested_data,
        "revert",
        reason,
    )
    assert nested.frame_index + 1 == len(result.frames) or result.frames[nested.frame_index + 1].depth <= frame.depth
    assert not any(f.input == ws.validate_call(nested_op) for f in result.frames)
    assert result.world.accounts[ws.EP].fixture["nonces"][cfg.address] == {0: 1, 1: 0}
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance
    reasons = [log for log in result.events if log.topics[0] == REVERT_EVENT]
    assert len(reasons) == 1
    assert reasons[0].topics == (REVERT_EVENT, _kat_hash(outer_op), bytes(12) + cfg.address)
    assert reasons[0].data == encode(["uint256", "bytes"], [0, reason])
    events = [log for log in result.events if log.topics[0] == USER_EVENT]
    assert len(events) == 1
    assert events[0].topics == (USER_EVENT, _kat_hash(outer_op), bytes(12) + cfg.address, ws.ZERO)
    assert events[0].data == encode(["uint256", "bool", "uint256", "uint256"], [0, False, 0, 0])


def test_EP_sequential_handleOps_calls_have_separate_results() -> None:
    """Two completed bundles in one native spend each own their frame and op index zero."""
    cfg = ws.Config()
    before = _anchored(cfg)
    # The native spend locks cfg.address. Use an independent, unlocked account
    # for both ops so this test isolates guard reset rather than account LOCK.
    other_cfg = replace(cfg, salt=ws.word(918))
    other = other_cfg.address
    before.accounts[other] = deepcopy(_anchored(other_cfg).accounts[other])
    before.accounts[ws.EP].fixture["deposits"][other] = (0, False, 0, 0, 0)
    before.accounts[ws.EP].fixture["nonces"][other] = {0: 0, 1: 0}
    ops = [
        ws.user_op(other_cfg, nonce=i, call_data=ws.exec4337(other_cfg, calls=((ws.RECIPIENT, i + 2, b""),)))
        for i in range(2)
    ]
    second_caller = ws.ROUTER  # already declared; replace its kind/fixture explicitly
    _route(before, ws.handle_ops([ops[0]]))
    _route(before, ws.handle_ops([ops[1]]), caller=second_caller)
    data = ws.spend(cfg, calls=((ws.CALLER, 0, b"first"), (second_caller, 0, b"second")))
    result = ws.run(before, data)
    assert result.status == "success" and result.returndata == b""
    ws.assert_core(result, before, cfg.address, nonce_delta=1, allowed_slots=(ws.STATE_SLOT,))
    assert len(result.user_ops) == 2
    assert result.user_ops[0].frame_index < result.user_ops[1].frame_index
    for call, op, caller in zip(result.user_ops, ops, (ws.CALLER, second_caller), strict=True):
        assert call.status == "success" and len(call.results) == 1
        frame = result.frames[call.frame_index]
        assert (frame.depth, frame.sender, frame.to, frame.input) == (2, caller, ws.EP, ws.handle_ops([op]))
        item = call.results[0]
        assert (item.index, item.user_op_hash, item.validated, item.success, item.revert_reason) == (
            0,
            _kat_hash(op),
            True,
            True,
            b"",
        )
    assert result.world.accounts[ws.EP].fixture["nonces"][other] == {0: 2, 1: 0}
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance + 5
    assert result.world.accounts[other].balance == before.accounts[other].balance - 5
    assert result.world.accounts[other].storage == before.accounts[other].storage
    assert result.world.accounts[ws.EP].fixture["nonces"][cfg.address] == {0: 0, 1: 0}


@pytest.mark.parametrize("mode", ["catch", "bubble"])
def test_EP_account_LOCK_native_spend_nested_handleOps_AA24(mode: str) -> None:
    """An inactive EntryPoint guard reaches account validation, which rejects the live LOCK."""
    cfg = ws.Config()
    before = _anchored(cfg)
    op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 5, b""),)))
    data = ws.handle_ops([op])
    _route(before, data, mode)
    action = world.Action(ws.ORIGIN, ws.EP, 0, data, 10_000_000)
    control = world.apply_action(before, ws.context(), action, profile=machine.Profile.V04)
    _success(control, before, cfg, 1)
    assert control.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance + 5
    native = ws.spend(cfg, calls=((ws.CALLER, 0, b"locked"),))
    result = ws.run(before, native)
    _assert_user_events(control, [op], [True])
    reason = _failed(0, "AA24 signature error")
    assert len(result.user_ops) == 1
    call = result.user_ops[0]
    assert call.frame_index == 2 and call.status == "revert"
    nested = result.frames[call.frame_index]
    assert (nested.depth, nested.sender, nested.to, nested.input, nested.status, nested.output) == (
        2,
        ws.CALLER,
        ws.EP,
        data,
        "revert",
        reason,
    )
    assert len(call.results) == 1
    item = call.results[0]
    assert item.user_op_hash == _kat_hash(op) and item.index == 0
    assert item.success is False and item.revert_reason == b""
    assert item.validated is False
    validation = [frame for frame in result.frames if frame.input == ws.validate_call(op)]
    assert len(validation) == 1
    assert validation[0].status == "success" and validation[0].output == ws.word(1)
    assert not any(frame.input == op["callData"] for frame in result.frames)
    assert result.world.accounts[ws.EP].fixture == before.accounts[ws.EP].fixture
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance
    if mode == "bubble":
        _rollback(result, before, reason)
    else:
        assert result.status == "success" and result.returndata == b""
        ws.assert_core(result, before, cfg.address, nonce_delta=1, allowed_slots=(ws.STATE_SLOT,))
        expected = deepcopy(before)
        expected.accounts[ws.ORIGIN] = replace(
            expected.accounts[ws.ORIGIN], nonce=expected.accounts[ws.ORIGIN].nonce + 1
        )
        expected.accounts[cfg.address].storage[ws.STATE_SLOT] = b.anchored_state(cfg, 1)
        assert result.world == expected
        assert [(write.slot, write.value, write.reverted) for write in result.writes] == [
            (ws.STATE_SLOT, b.anchored_state(cfg, ws.LOCK | 1), False),
            (ws.STATE_SLOT, b.anchored_state(cfg, 1), False),
        ]
        assert [(log.address, log.topics, log.data) for log in result.events] == [
            (cfg.address, (ws.spend_digest(cfg.address, 1, 0, ws.DEADLINE, ((ws.CALLER, 0, b"locked"),)),), b""),
        ]


def test_EP_senderCreator_short_output_is_model_error() -> None:
    """A successful twelve-byte echo from a forwarding factory is not an address word."""
    cfg = ws.Config()
    before = ws.make_world(cfg, state=ws.ANCHORED | ws.MODE_PQ)
    before.accounts[cfg.address].storage[ws.ROOT_SLOT] = 1
    before.accounts[cfg.address].storage[ws.MODULE_SLOT] = int.from_bytes(ws.MODULE) | (1 << 160)
    before.accounts[cfg.address].storage[ws.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[ws.MODULE].code_hash)
    payload = bytes(12)
    before.accounts[ws.CALLER] = replace(
        before.accounts[ws.CALLER],
        fixture={
            "target": cfg.address,
            "data": payload,
            "value": 0,
            "mode": "bubble",
        },
    )
    control = ws.run(before, b"factory", to=ws.CALLER)
    assert control.status == "success" and control.returndata == payload
    assert [(frame.kind, frame.sender, frame.to) for frame in control.frames[:2]] == [
        ("CALL", ws.ORIGIN, ws.CALLER),
        ("CALL", ws.CALLER, cfg.address),
    ]
    assert len(control.frames) == 3
    delegated = control.frames[2]
    assert (delegated.kind, delegated.code_address, delegated.input, delegated.status, delegated.output) == (
        "DELEGATECALL",
        ws.MODULE,
        payload,
        "success",
        payload,
    )
    saved = deepcopy(before)
    data = ws.abi_call("createSender(bytes)", ["bytes"], [ws.CALLER + b"factory"])
    with pytest.raises(errors.OracleModelError):
        ws.run(before, data, to=ws.CREATOR)
    assert before == saved


def test_EP_exec4337_batch_native_spend_nested_handleOps_hits_guard_first() -> None:
    """Inside an active bundle the guard rejects before the spend's own LOCK reaches validation."""
    cfg = ws.Config()
    before = _anchored(cfg)
    nested_op = ws.user_op(cfg, nonce=1 << 64, call_data=ws.exec4337(cfg, calls=((ws.RECIPIENT, 9, b""),)))
    nested_data = ws.handle_ops([nested_op])
    _route(before, nested_data)
    inner_spend = ws.spend(cfg, calls=((ws.CALLER, 0, b"locked"),))
    outer_op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((cfg.address, 0, inner_spend),)))
    result = _bundle(before, [outer_op])
    _success(result, before, cfg, 1)
    reason = keccak(text="ReentrancyGuardReentrantCall()")[:4]
    assert len(result.user_ops) == 2
    outer, nested = result.user_ops
    assert outer.status == "success" and len(outer.results) == 1
    item = outer.results[0]
    assert (item.validated, item.success, item.revert_reason) == (True, False, reason)
    assert nested.status == "revert" and not nested.results
    assert result.frames[nested.frame_index].output == reason
    assert not any(f.input == ws.validate_call(nested_op) for f in result.frames)
    assert [(w.slot, w.value, w.reverted) for w in result.writes] == [
        (ws.STATE_SLOT, b.anchored_state(cfg, ws.LOCK | 1), True),
    ]
    assert result.world.accounts[ws.EP].fixture["nonces"][cfg.address] == {0: 1, 1: 0}
    assert result.world.accounts[ws.RECIPIENT].balance == before.accounts[ws.RECIPIENT].balance


def test_EP_reentrant_handleOps_guard_precedes_nonzero_fee_domain_check() -> None:
    """An active guard rejects before inspecting a nested op's unmodelled gas fees."""
    cfg = ws.Config()
    before = _anchored(cfg)
    nested_op = ws.user_op(cfg, nonce=1 << 64)
    control = _bundle(before, [nested_op])
    assert control.status == "success"
    assert control.world.accounts[ws.EP].fixture["nonces"][cfg.address] == {0: 0, 1: 1}
    # Change only the fee word. The guard must not even inspect it or its now
    # stale signature; the same bytes are outside the model without the guard.
    nested_op["gasFees"] = ws.word(1)
    saved = deepcopy(before)
    with pytest.raises(errors.OracleModelError):
        _bundle(before, [nested_op])
    assert before == saved
    nested_data = ws.handle_ops([nested_op])
    _route(before, nested_data)
    outer_op = ws.user_op(cfg, call_data=ws.exec4337(cfg, calls=((ws.CALLER, 0, b"again"),)))
    result = _bundle(before, [outer_op])
    _success(result, before, cfg, 1)
    reason = keccak(text="ReentrancyGuardReentrantCall()")[:4]
    assert len(result.user_ops) == 2
    outer, nested = result.user_ops
    assert (outer.frame_index, outer.status) == (0, "success")
    assert len(outer.results) == 1
    item = outer.results[0]
    assert (item.index, item.user_op_hash, item.validated, item.success, item.revert_reason) == (
        0,
        _kat_hash(outer_op),
        True,
        False,
        reason,
    )
    assert nested.status == "revert" and not nested.results
    frame = result.frames[nested.frame_index]
    assert (frame.depth, frame.sender, frame.to, frame.input, frame.status, frame.output) == (
        4,
        ws.CALLER,
        ws.EP,
        nested_data,
        "revert",
        reason,
    )
    assert nested.frame_index + 1 == len(result.frames) or result.frames[nested.frame_index + 1].depth <= frame.depth
    assert not any(frame.input == ws.validate_call(nested_op) for frame in result.frames)
    assert result.world.accounts[ws.EP].fixture["nonces"][cfg.address] == {0: 1, 1: 0}
    assert not result.writes
    expected_world = deepcopy(before)
    expected_world.accounts[ws.ORIGIN] = replace(
        expected_world.accounts[ws.ORIGIN], nonce=before.accounts[ws.ORIGIN].nonce + 1
    )
    expected_world.accounts[ws.EP].fixture["nonces"][cfg.address][0] = 1
    assert result.world == expected_world
    assert [(log.address, log.topics, log.data, log.unmodelled_words) for log in result.events] == [
        (ws.EP, (BEFORE_EVENT,), b"", ()),
        (
            ws.EP,
            (REVERT_EVENT, _kat_hash(outer_op), bytes(12) + cfg.address),
            encode(["uint256", "bytes"], [0, reason]),
            (),
        ),
        (
            ws.EP,
            (USER_EVENT, _kat_hash(outer_op), bytes(12) + cfg.address, ws.ZERO),
            encode(["uint256", "bool", "uint256", "uint256"], [0, False, 0, 0]),
            (3,),
        ),
    ]


@pytest.mark.parametrize("count", [0, 1, 2])
def test_validation_requires_current_selector_and_original_gas_budgets(count: int) -> None:
    cfg = ws.Config()
    before = _anchored(cfg)
    data = ws.exec4337(cfg, calls=[(ws.RECIPIENT, 0, b"")] * count)
    signed = ws.user_op(cfg, call_data=data)

    def validate(op: dict[str, object]) -> int:
        result = ws.run(before, ws.validate_call(op), to=cfg.address, sender=ws.EP)
        assert result.status == "success"
        return int.from_bytes(result.returndata, "big")

    assert validate(signed) == ws.DEADLINE << 160
    historical = ws.sel("execute4337") + data[4:]
    assert validate(ws.user_op(cfg, call_data=historical)) == 1
    for index in range(count):
        start = 39 + 28 * index + 21
        for byte in range(start, start + 4):
            changed = bytearray(data)
            changed[byte] ^= 0x80
            assert validate({**signed, "callData": bytes(changed)}) == 1
