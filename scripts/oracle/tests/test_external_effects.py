"""Blind fixture effects, callback frames and module forwarding tests."""

from copy import deepcopy
from dataclasses import replace

import pytest
from eth_abi import encode
from eth_utils import keccak

from scripts.oracle.glaux_oracle.errors import OracleModelError
from scripts.oracle.glaux_oracle.machine import Profile
from scripts.oracle.glaux_oracle.world import ActionResult, WorldState
from scripts.oracle.tests import world_support as w
from scripts.oracle.tests.world_support import pq_signer as pq_signer


def _log(signature: str, indexed: tuple[bytes | int, ...], data: bytes) -> tuple[tuple[bytes, ...], bytes]:
    topics = (keccak(text=signature),) + tuple(
        w.word(item) if isinstance(item, int) else item.rjust(32, b"\x00") for item in indexed
    )
    return topics, data


def _events(result: ActionResult, address: bytes, expected: list[tuple[tuple[bytes, ...], bytes]]) -> None:
    assert [(event.topics, event.data) for event in result.events if event.address == address] == expected
    assert all(event.unmodelled_words == () for event in result.events)


def _revert(result: ActionResult, before: WorldState, data: bytes) -> None:
    assert result.status == "revert" and result.returndata == data
    expected = deepcopy(before)
    expected.accounts[w.ORIGIN] = replace(expected.accounts[w.ORIGIN], nonce=expected.accounts[w.ORIGIN].nonce + 1)
    assert result.world == expected
    assert not result.events
    assert all(write.reverted for write in result.writes)


_LOW64 = (1 << 64) - 1


def _anchored(cfg: w.Config) -> WorldState:
    """Declare an account as its birth leaves it: ROTATED with the high 192 bits of its own commitment.

    Without ROTATED and those bits the state opens no commitment and every curve operation answers BadConfig.
    """
    state = w.ANCHORED | w.ROTATED | (int.from_bytes(cfg.c, "big") & ~_LOW64)
    return w.make_world(cfg, state=state)


def _spent(before: WorldState, cfg: w.Config, calls: tuple[tuple[bytes, int, bytes], ...]) -> ActionResult:
    result = w.run(before, w.spend(cfg, calls=calls), to=cfg.address)
    w.assert_core(result, before, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    assert all(event.unmodelled_words == () for event in result.events)
    return result


def _transfer(to: bytes, amount: int) -> bytes:
    return w.abi_call("transfer(address,uint256)", ["address", "uint256"], [to, amount])


def test_erc20_transfer_and_views_exact() -> None:
    """Token movement and balance/allowance getters use standard ABI encodings."""
    cfg = w.Config()
    before = _anchored(cfg)
    result = _spent(before, cfg, ((w.TOKEN, 0, _transfer(w.RECIPIENT, 31)),))
    token = result.world.accounts[w.TOKEN].fixture
    assert token["balances"][cfg.address] == 969
    assert token["balances"][w.RECIPIENT] == 31
    _events(result, w.TOKEN, [_log("Transfer(address,address,uint256)", (cfg.address, w.RECIPIENT), w.word(31))])
    for signature, types, values, expected in [
        ("balanceOf(address)", ["address"], [w.RECIPIENT], 31),
        ("allowance(address,address)", ["address", "address"], [cfg.address, w.ROUTER], 0),
    ]:
        view = w.run(result.world, w.abi_call(signature, types, values), to=w.TOKEN)
        w.assert_core(view, result.world, cfg.address)
        assert view.returndata == w.word(expected) and not view.events
        assert view.world.accounts[w.TOKEN].fixture == token


def test_erc20_approve_exact() -> None:
    """Approval changes only the selected allowance and emits Approval."""
    cfg = w.Config()
    before = _anchored(cfg)
    data = w.abi_call("approve(address,uint256)", ["address", "uint256"], [w.ROUTER, 75])
    result = _spent(before, cfg, ((w.TOKEN, 0, data),))
    assert result.world.accounts[w.TOKEN].fixture["allowances"][cfg.address][w.ROUTER] == 75
    assert result.world.accounts[w.TOKEN].fixture["balances"] == before.accounts[w.TOKEN].fixture["balances"]
    _events(result, w.TOKEN, [_log("Approval(address,address,uint256)", (cfg.address, w.ROUTER), w.word(75))])
    token_frame = [f for f in result.frames if f.to == w.TOKEN]
    assert len(token_frame) == 1 and token_frame[0].output == w.word(1)


@pytest.mark.parametrize("allowance", [40, (1 << 256) - 1])
def test_erc20_transferFrom_finite_and_infinite_allowance(allowance: int) -> None:
    """Finite approval is consumed while the maximum value remains unchanged."""
    cfg = w.Config()
    before = _anchored(cfg)
    token = before.accounts[w.TOKEN].fixture
    token["allowances"][w.ROUTER][cfg.address] = allowance
    data = w.abi_call(
        "transferFrom(address,address,uint256)", ["address", "address", "uint256"], [w.ROUTER, w.RECIPIENT, 40]
    )
    result = _spent(before, cfg, ((w.TOKEN, 0, data),))
    fixture = result.world.accounts[w.TOKEN].fixture
    assert fixture["balances"][w.ROUTER] == 960
    assert fixture["balances"][w.RECIPIENT] == 40
    assert fixture["allowances"][w.ROUTER][cfg.address] == (0 if allowance == 40 else allowance)
    _events(result, w.TOKEN, [_log("Transfer(address,address,uint256)", (w.ROUTER, w.RECIPIENT), w.word(40))])


@pytest.mark.parametrize("code", [1, 2])
@pytest.mark.parametrize("mode", ["revert", "false"])
def test_erc20_failures_exact_and_false_is_evm_success(code: int, mode: str) -> None:
    """A token's false return preserves token state but does not revert a spend."""
    cfg = w.Config()
    before = _anchored(cfg)
    fixture = before.accounts[w.TOKEN].fixture
    fixture["mode"] = mode
    if code == 1:
        data = _transfer(w.RECIPIENT, 1001)
    else:
        data = w.abi_call(
            "transferFrom(address,address,uint256)", ["address", "address", "uint256"], [w.ROUTER, w.RECIPIENT, 1]
        )
    result = w.run(before, w.spend(cfg, calls=((w.TOKEN, 0, data),)), to=cfg.address)
    if mode == "revert":
        _revert(result, before, w.fixture_error(code))
    else:
        w.assert_core(result, before, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
        assert result.world.accounts[w.TOKEN].fixture == fixture
        _events(result, w.TOKEN, [])
        frames = [frame for frame in result.frames if frame.to == w.TOKEN]
        assert len(frames) == 1 and frames[0].status == "success"
        assert frames[0].output == w.word(0)


@pytest.mark.parametrize("authority", ["owner", "approved", "operator"])
def test_erc721_transfer_authority_clears_approval(authority: str) -> None:
    """Every standard authority route moves the NFT and clears token approval."""
    cfg = w.Config()
    before = _anchored(cfg)
    nft = before.accounts[w.NFT].fixture
    owner = cfg.address if authority == "owner" else w.ROUTER
    nft["owners"][1] = owner
    nft["approvals"][1] = cfg.address if authority == "approved" else w.ORIGIN
    if authority == "operator":
        nft["operators"][owner][cfg.address] = True
    data = w.abi_call(
        "transferFrom(address,address,uint256)", ["address", "address", "uint256"], [owner, w.RECIPIENT, 1]
    )
    result = _spent(before, cfg, ((w.NFT, 0, data),))
    assert result.world.accounts[w.NFT].fixture["owners"][1] == w.RECIPIENT
    assert result.world.accounts[w.NFT].fixture["approvals"][1] == w.ZERO_ADDRESS
    _events(result, w.NFT, [_log("Transfer(address,address,uint256)", (owner, w.RECIPIENT, 1), b"")])
    view = w.run(result.world, w.abi_call("ownerOf(uint256)", ["uint256"], [1]), to=w.NFT)
    w.assert_core(view, result.world, cfg.address)
    assert view.returndata == encode(["address"], [w.RECIPIENT])


def test_erc721_approve_and_operator_events() -> None:
    """Both NFT approval mechanisms produce their exact indexed logs."""
    cfg = w.Config()
    before = _anchored(cfg)
    calls = (
        (w.NFT, 0, w.abi_call("approve(address,uint256)", ["address", "uint256"], [w.ROUTER, 1])),
        (w.NFT, 0, w.abi_call("setApprovalForAll(address,bool)", ["address", "bool"], [w.ROUTER, True])),
    )
    result = _spent(before, cfg, calls)
    fixture = result.world.accounts[w.NFT].fixture
    assert fixture["approvals"][1] == w.ROUTER
    assert fixture["operators"][cfg.address][w.ROUTER] is True
    _events(
        result,
        w.NFT,
        [
            _log("Approval(address,address,uint256)", (cfg.address, w.ROUTER, 1), b""),
            _log("ApprovalForAll(address,address,bool)", (cfg.address, w.ROUTER), w.word(1)),
        ],
    )


@pytest.mark.parametrize("function", ["approve", "transferFrom", "safeTransferFrom"])
def test_erc721_unauthorized_fixtureFailure3(function: str) -> None:
    """Each owner-restricted NFT path rejects an unapproved account."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.NFT].fixture["owners"][1] = w.ROUTER
    if function == "approve":
        data = w.abi_call("approve(address,uint256)", ["address", "uint256"], [w.RECIPIENT, 1])
    else:
        data = w.abi_call(
            function + "(address,address,uint256)", ["address", "address", "uint256"], [w.ROUTER, w.RECIPIENT, 1]
        )
    result = w.run(before, w.spend(cfg, calls=((w.NFT, 0, data),)), to=cfg.address)
    _revert(result, before, w.fixture_error(3))


@pytest.mark.parametrize("with_data", [False, True])
def test_HOOKS_721_through_locked_spend(with_data: bool) -> None:
    """Both safe-transfer overloads reach a writing-free hook during LOCK."""
    cfg = w.Config()
    before = _anchored(cfg)
    signature = "safeTransferFrom(address,address,uint256" + (",bytes)" if with_data else ")")
    types = ["address", "address", "uint256"] + (["bytes"] if with_data else [])
    values = [cfg.address, cfg.address, 1] + ([b"payload"] if with_data else [])
    data = w.abi_call(signature, types, values)
    result = _spent(before, cfg, ((w.NFT, 0, data),))
    hook_data = w.abi_call(
        "onERC721Received(address,address,uint256,bytes)",
        ["address", "address", "uint256", "bytes"],
        [cfg.address, cfg.address, 1, b"payload" if with_data else b""],
    )
    frames = [(i, f) for i, f in enumerate(result.frames) if f.input == hook_data]
    assert len(frames) == 1
    index, frame = frames[0]
    assert frame.sender == w.NFT and frame.to == cfg.address and frame.kind == "CALL"
    assert frame.status == "success" and frame.output == bytes.fromhex("150b7a02") + b"\x00" * 28
    assert not any(write.frame_index == index for write in result.writes)
    _events(result, w.NFT, [_log("Transfer(address,address,uint256)", (cfg.address, cfg.address, 1), b"")])


@pytest.mark.parametrize("hook", ["721", "1155", "1155_batch"])
@pytest.mark.parametrize("locked", [False, True])
@pytest.mark.parametrize("value", [0, 17])
def test_HOOKS_value_credited_with_lock_unchanged(hook: str, locked: bool, value: int) -> None:
    """Receiver hooks accept value in either lock state and never write account storage."""
    cfg = w.Config()
    before = w.make_world(cfg, state=w.ANCHORED | (w.LOCK if locked else 0))
    if hook == "721":
        signature = "onERC721Received(address,address,uint256,bytes)"
        types = ["address", "address", "uint256", "bytes"]
        values = [w.ORIGIN, w.ORIGIN, 1, b"payable hook"]
        magic = bytes.fromhex("150b7a02")
    elif hook == "1155":
        signature = "onERC1155Received(address,address,uint256,uint256,bytes)"
        types = ["address", "address", "uint256", "uint256", "bytes"]
        values = [w.ORIGIN, w.ORIGIN, 1, 7, b"payable hook"]
        magic = bytes.fromhex("f23a6e61")
    else:
        signature = "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"
        types = ["address", "address", "uint256[]", "uint256[]", "bytes"]
        values = [w.ORIGIN, w.ORIGIN, [1, 2], [7, 9], b"payable hook"]
        magic = bytes.fromhex("bc197c81")
    data = w.abi_call(signature, types, values)
    result = w.run(before, data, to=cfg.address, value=value)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == magic + bytes(28)
    assert not result.writes and not result.events
    expected = deepcopy(before)
    expected.accounts[w.ORIGIN] = replace(
        expected.accounts[w.ORIGIN],
        balance=before.accounts[w.ORIGIN].balance - value,
        nonce=before.accounts[w.ORIGIN].nonce + 1,
    )
    expected.accounts[cfg.address] = replace(
        expected.accounts[cfg.address], balance=before.accounts[cfg.address].balance + value
    )
    assert result.world == expected
    assert len(result.frames) == 1
    frame = result.frames[0]
    assert (frame.kind, frame.sender, frame.to, frame.value, frame.input, frame.status, frame.output) == (
        "CALL",
        w.ORIGIN,
        cfg.address,
        value,
        data,
        "success",
        magic + bytes(28),
    )


@pytest.mark.parametrize("target,expected", [(w.REVERTER, b"fixture revert"), (w.TOKEN, None)])
def test_erc721_receiver_revert_or_empty_failure(target: bytes, expected: bytes | None) -> None:
    """Nonempty receiver reverts bubble; empty reverts become receiver rejection."""
    cfg = w.Config()
    before = _anchored(cfg)
    data = w.abi_call(
        "safeTransferFrom(address,address,uint256)", ["address", "address", "uint256"], [cfg.address, target, 1]
    )
    result = w.run(before, w.spend(cfg, calls=((w.NFT, 0, data),)), to=cfg.address)
    _revert(result, before, w.fixture_error(4) if expected is None else expected)


@pytest.mark.parametrize("returned", [b"", b"\x99", b"\x00" * 32, b"\x99" * 33])
def test_erc721_receiver_bad_return_length_or_magic(returned: bytes) -> None:
    """Successful receiver calls still require exactly one ABI word of magic."""
    cfg = w.Config()
    before = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ)
    before.accounts[cfg.address].storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE)
    before.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[w.MODULE].code_hash)
    # A caller obtains arbitrary successful output through the account's echo module.
    before.accounts[w.CALLER].fixture.update(target=cfg.address, data=returned, value=0, mode="bubble")
    # Empty data is a receive; nonempty payloads use the echo module.
    before.accounts[w.NFT].fixture["owners"][1] = w.ORIGIN
    data = w.abi_call(
        "safeTransferFrom(address,address,uint256)", ["address", "address", "uint256"], [w.ORIGIN, w.CALLER, 1]
    )
    result = w.run(before, data, to=w.NFT)
    _revert(result, before, w.fixture_error(4))


def test_erc1155_operator_approval_and_balance_view() -> None:
    """Multi-token approval and balance getters use exact standard encodings."""
    cfg = w.Config()
    before = _anchored(cfg)
    data = w.abi_call("setApprovalForAll(address,bool)", ["address", "bool"], [w.ROUTER, True])
    result = _spent(before, cfg, ((w.MULTI, 0, data),))
    assert result.world.accounts[w.MULTI].fixture["operators"][cfg.address][w.ROUTER] is True
    _events(result, w.MULTI, [_log("ApprovalForAll(address,address,bool)", (cfg.address, w.ROUTER), w.word(1))])
    view = w.run(
        result.world, w.abi_call("balanceOf(address,uint256)", ["address", "uint256"], [cfg.address, 1]), to=w.MULTI
    )
    w.assert_core(view, result.world, cfg.address)
    assert view.returndata == w.word(1000)


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("to_self", [False, True])
def test_HOOKS_1155_transfers_and_locked_callbacks(batch: bool, to_self: bool) -> None:
    """Single and batch transfers emit exact logs and callback without account writes."""
    cfg = w.Config()
    before = _anchored(cfg)
    target = cfg.address if to_self else w.RECIPIENT
    if batch:
        data = w.abi_call(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            ["address", "address", "uint256[]", "uint256[]", "bytes"],
            [cfg.address, target, [1, 2], [7, 9], b"items"],
        )
        signature = "TransferBatch(address,address,address,uint256[],uint256[])"
        event_data = encode(["uint256[]", "uint256[]"], [[1, 2], [7, 9]])
        hook = "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"
        hook_types = ["address", "address", "uint256[]", "uint256[]", "bytes"]
        hook_values = [cfg.address, cfg.address, [1, 2], [7, 9], b"items"]
        magic = bytes.fromhex("bc197c81")
    else:
        data = w.abi_call(
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            ["address", "address", "uint256", "uint256", "bytes"],
            [cfg.address, target, 1, 7, b"items"],
        )
        signature = "TransferSingle(address,address,address,uint256,uint256)"
        event_data = encode(["uint256", "uint256"], [1, 7])
        hook = "onERC1155Received(address,address,uint256,uint256,bytes)"
        hook_types = ["address", "address", "uint256", "uint256", "bytes"]
        hook_values = [cfg.address, cfg.address, 1, 7, b"items"]
        magic = bytes.fromhex("f23a6e61")
    result = _spent(before, cfg, ((w.MULTI, 0, data),))
    _events(result, w.MULTI, [_log(signature, (cfg.address, cfg.address, target), event_data)])
    amounts = [(1, 7), (2, 9)] if batch else [(1, 7)]
    for token_id, amount in amounts:
        balances = result.world.accounts[w.MULTI].fixture["balances"][token_id]
        assert balances[cfg.address] == (1000 if to_self else 1000 - amount)
        if not to_self:
            assert balances[target] == amount
    if to_self:
        hook_data = w.abi_call(hook, hook_types, hook_values)
        frames = [(i, f) for i, f in enumerate(result.frames) if f.input == hook_data]
        assert len(frames) == 1
        index, frame = frames[0]
        assert frame.sender == w.MULTI and frame.to == cfg.address
        assert frame.status == "success" and frame.output == magic + b"\x00" * 28
        assert not any(write.frame_index == index for write in result.writes)


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("failure", ["balance", "authority", "receiver", "bubble"])
def test_erc1155_failures_rollback(batch: bool, failure: str) -> None:
    """Authorization, balance and receiver failure undo every batch item."""
    cfg = w.Config()
    before = _anchored(cfg)
    owner = w.ROUTER if failure == "authority" else cfg.address
    target = w.TOKEN if failure == "receiver" else w.REVERTER if failure == "bubble" else w.RECIPIENT
    amount = 1001 if failure == "balance" else 7
    if batch:
        data = w.abi_call(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            ["address", "address", "uint256[]", "uint256[]", "bytes"],
            [owner, target, [1, 2], [1, amount], b""],
        )
    else:
        data = w.abi_call(
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            ["address", "address", "uint256", "uint256", "bytes"],
            [owner, target, 1, amount, b""],
        )
    expected = {
        "balance": w.fixture_error(1),
        "authority": w.fixture_error(3),
        "receiver": w.fixture_error(4),
        "bubble": b"fixture revert",
    }[failure]
    _revert(w.run(before, w.spend(cfg, calls=((w.MULTI, 0, data),)), to=cfg.address), before, expected)


@pytest.mark.parametrize("with_hook", [False, True])
def test_HOOKS_777_send_event_and_callback(with_hook: bool) -> None:
    """Sending credits tokens and invokes only the declared recipient implementer."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.FUNGIBLE].fixture["implementers"][w.RECIPIENT] = cfg.address if with_hook else w.ZERO_ADDRESS
    data = w.abi_call("send(address,uint256,bytes)", ["address", "uint256", "bytes"], [w.RECIPIENT, 12, b"memo"])
    result = _spent(before, cfg, ((w.FUNGIBLE, 0, data),))
    balances = result.world.accounts[w.FUNGIBLE].fixture["balances"]
    assert balances[cfg.address] == 988 and balances[w.RECIPIENT] == 12
    _events(
        result,
        w.FUNGIBLE,
        [
            _log(
                "Sent(address,address,address,uint256,bytes,bytes)",
                (cfg.address, cfg.address, w.RECIPIENT),
                encode(["uint256", "bytes", "bytes"], [12, b"memo", b""]),
            )
        ],
    )
    hook_data = w.abi_call(
        "tokensReceived(address,address,address,uint256,bytes,bytes)",
        ["address", "address", "address", "uint256", "bytes", "bytes"],
        [cfg.address, cfg.address, w.RECIPIENT, 12, b"memo", b""],
    )
    frames = [(i, f) for i, f in enumerate(result.frames) if f.input == hook_data]
    assert len(frames) == int(with_hook)
    if with_hook:
        index, frame = frames[0]
        assert frame.sender == w.FUNGIBLE and frame.status == "success" and frame.output == b""
        assert not any(write.frame_index == index for write in result.writes)


@pytest.mark.parametrize("failure", ["balance", "hook"])
def test_erc777_failure_bubbles_and_rolls_back(failure: str) -> None:
    """A recipient revert restores moved tokens and erases Sent."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.FUNGIBLE].fixture["implementers"][w.RECIPIENT] = w.REVERTER
    amount = 1001 if failure == "balance" else 1
    data = w.abi_call("send(address,uint256,bytes)", ["address", "uint256", "bytes"], [w.RECIPIENT, amount, b""])
    result = w.run(before, w.spend(cfg, calls=((w.FUNGIBLE, 0, data),)), to=cfg.address)
    _revert(result, before, w.fixture_error(1) if failure == "balance" else b"fixture revert")


def test_router_swap_exact_balances_allowance_and_call_order() -> None:
    """The router takes approved input before paying output from its own balance."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.TOKEN].fixture["allowances"][cfg.address][w.ROUTER] = 23
    data = w.abi_call(
        "swap(address,address,uint256,uint256)",
        ["address", "address", "uint256", "uint256"],
        [w.TOKEN, w.TOKEN_OUT, 23, 17],
    )
    result = _spent(before, cfg, ((w.ROUTER, 0, data),))
    token_in = result.world.accounts[w.TOKEN].fixture
    token_out = result.world.accounts[w.TOKEN_OUT].fixture
    assert token_in["balances"][cfg.address] == 977 and token_in["balances"][w.ROUTER] == 1023
    assert token_out["balances"][cfg.address] == 1017 and token_out["balances"][w.ROUTER] == 983
    assert token_in["allowances"][cfg.address][w.ROUTER] == 0
    token_frames = [f for f in result.frames if f.to in (w.TOKEN, w.TOKEN_OUT)]
    assert [f.to for f in token_frames] == [w.TOKEN, w.TOKEN_OUT]
    assert all(f.sender == w.ROUTER and f.kind == "CALL" for f in token_frames)
    _events(result, w.TOKEN, [_log("Transfer(address,address,uint256)", (cfg.address, w.ROUTER), w.word(23))])
    _events(result, w.TOKEN_OUT, [_log("Transfer(address,address,uint256)", (w.ROUTER, cfg.address), w.word(17))])


@pytest.mark.parametrize("leg", ["input", "output"])
@pytest.mark.parametrize("mode", ["revert", "false"])
def test_router_failed_leg_undoes_all_prior_effects(leg: str, mode: str) -> None:
    """A false token return becomes forced failure; call reverts bubble unchanged."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.TOKEN].fixture["allowances"][cfg.address][w.ROUTER] = 23
    failing = w.TOKEN if leg == "input" else w.TOKEN_OUT
    before.accounts[failing].fixture["mode"] = mode
    holder = cfg.address if leg == "input" else w.ROUTER
    before.accounts[failing].fixture["balances"][holder] = 0
    data = w.abi_call(
        "swap(address,address,uint256,uint256)",
        ["address", "address", "uint256", "uint256"],
        [w.TOKEN, w.TOKEN_OUT, 23, 17],
    )
    result = w.run(before, w.spend(cfg, calls=((w.ROUTER, 0, data),)), to=cfg.address)
    _revert(result, before, w.fixture_error(5 if mode == "false" else 1))


@pytest.mark.parametrize("mode", ["bubble", "catch"])
@pytest.mark.parametrize("operation", ["spend", "config"])
def test_S12_caller_reentry_lock_bubble_or_catch(mode: str, operation: str) -> None:
    """Reentrant curve operations see LOCK; only explicit catch preserves the outer spend."""
    cfg = w.Config()
    before = _anchored(cfg)
    if operation == "spend":
        inner = w.spend(cfg, nonce=1)
    else:
        block, _ = w.update(cfg)
        inner = w.sel("config") + block
    before.accounts[w.CALLER].fixture.update(target=cfg.address, data=inner, value=0, mode=mode)
    data = w.spend(cfg, calls=((w.CALLER, 0, b"reenter"),))
    result = w.run(before, data, to=cfg.address)
    if mode == "bubble":
        w.assert_revert(result, before, "BadState")
    else:
        w.assert_core(result, before, cfg.address, nonce_delta=1, allowed_slots=(w.STATE_SLOT,))
    inner_frames = [f for f in result.frames if f.sender == w.CALLER and f.to == cfg.address]
    assert len(inner_frames) == 1
    assert inner_frames[0].status == "revert" and inner_frames[0].output == w.error("BadState")


def test_S12_caller_native_receive_under_lock() -> None:
    """Empty receive remains payable during a locked spend."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.CALLER] = replace(before.accounts[w.CALLER], balance=17)
    before.accounts[w.CALLER].fixture.update(target=cfg.address, data=b"", value=17, mode="bubble")
    result = _spent(before, cfg, ((w.CALLER, 0, b"refund"),))
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + 17
    assert result.world.accounts[w.CALLER].balance == 0
    callback = [f for f in result.frames if f.sender == w.CALLER and f.to == cfg.address]
    assert len(callback) == 1 and callback[0].output == b"" and callback[0].status == "success"


#: A nonzero PQ root, as every migrated account holds: v0.4.0 refuses a module frame over a zero root (rule R1).
_PQ_ROOT = 0x5EED


def _module_world(
    cfg: w.Config, behavior: str = "echo", state: int | None = None, root: int | None = None
) -> WorldState:
    world = w.make_world(cfg, state=w.ANCHORED | w.MODE_PQ if state is None else state)
    world.accounts[cfg.address].storage[w.MODULE_SLOT] = int.from_bytes(w.MODULE) | (7 << 160)
    world.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(world.accounts[w.MODULE].code_hash)
    world.accounts[cfg.address].storage[123] = 0
    if root is not None:
        world.accounts[cfg.address].storage[w.ROOT_SLOT] = root
    world.accounts[w.MODULE].fixture.update(behavior=behavior, slot=123, value=456, revert_data=b"module revert")
    return world


@pytest.mark.parametrize("data", [b"\x99", b"\x99\x88", b"\x99\x88\x77", b"unknown selector"])
def test_UNKNOWN_2_valid_module_echo_frames(data: bytes) -> None:
    """Unknown selectors and short calldata delegate with original sender context."""
    cfg = w.Config()
    before = _module_world(cfg)
    result = w.run(before, data, to=cfg.address)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == data
    frames = [f for f in result.frames if f.kind == "DELEGATECALL"]
    assert len(frames) == 1
    assert frames[0].code_address == w.MODULE
    assert frames[0].input == data and frames[0].output == data
    assert not result.writes and not result.events


def test_UNKNOWN_2_module_write_uses_account_storage() -> None:
    """Delegation writes the account slot without mutating module storage."""
    cfg = w.Config()
    before = _module_world(cfg, "write")
    result = w.run(before, b"write here", to=cfg.address)
    w.assert_core(result, before, cfg.address, allowed_slots=(123,))
    assert result.returndata == b""
    assert result.world.accounts[cfg.address].storage[123] == 456
    assert result.world.accounts[w.MODULE] == before.accounts[w.MODULE]
    assert [(item.address, item.slot, item.value, item.reverted) for item in result.writes] == [
        (cfg.address, 123, 456, False)
    ]


def test_UNKNOWN_2_module_revert_bubbles() -> None:
    """Module returndata is propagated byte-for-byte."""
    cfg = w.Config()
    before = _module_world(cfg, "revert")
    _revert(w.run(before, b"revert now", to=cfg.address), before, b"module revert")


@pytest.mark.parametrize("failure", ["mode", "zero", "no_code", "wrong_hash"])
def test_UNKNOWN_3_noModule_exact(failure: str) -> None:
    """Every independent forwarding guard denies unknown calldata without value."""
    cfg = w.Config()
    before = _module_world(cfg)
    storage = before.accounts[cfg.address].storage
    if failure == "mode":
        storage[w.STATE_SLOT] = w.ANCHORED
    elif failure == "zero":
        storage[w.MODULE_SLOT] = 0
    elif failure == "no_code":
        storage[w.MODULE_SLOT] = int.from_bytes(w.RECIPIENT)
        storage[w.MODULE_HASH_SLOT] = int.from_bytes(before.accounts[w.RECIPIENT].code_hash)
    else:
        storage[w.MODULE_HASH_SLOT] ^= 1
    result = w.run(before, b"unknown", to=cfg.address)
    w.assert_revert(result, before, "NoModule")
    assert not any(f.kind == "DELEGATECALL" for f in result.frames)


@pytest.mark.parametrize("module_valid", [False, True])
def test_UNKNOWN_1_value_precedes_forward_or_noModule(module_valid: bool) -> None:
    """`Profile.SPEC`: value reception returns empty without delegating even to a reverting module."""
    cfg = w.Config()
    before = _module_world(cfg, "revert") if module_valid else _anchored(cfg)
    result = w.run(before, b"unknown", to=cfg.address, value=17, profile=Profile.SPEC)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == b""
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + 17
    assert not result.writes and not result.events
    assert not any(f.kind == "DELEGATECALL" for f in result.frames)


def test_UNKNOWN_1_v04_state_precedes_value_on_a_curve_account() -> None:
    """`Profile.V04`: the fallback reads the state before any credit; a curve account selects no module."""
    cfg = w.Config()
    before = _anchored(cfg)
    result = w.run(before, b"unknown", to=cfg.address, value=17, profile=Profile.V04)
    w.assert_revert(result, before, "NoModule")
    assert len(result.frames) == 1


@pytest.mark.parametrize("behavior", ["echo", "revert"])
def test_UNKNOWN_1_v04_value_reaches_the_admissible_module(behavior: str) -> None:
    """`Profile.V04`: with value, unknown calldata still reaches the admissible module, which sees `msg.value`."""
    cfg = w.Config()
    before = _module_world(cfg, behavior, root=_PQ_ROOT)
    result = w.run(before, b"unknown", to=cfg.address, value=17, profile=Profile.V04)
    delegated = [(f.code_address, f.value, f.input) for f in result.frames if f.kind == "DELEGATECALL"]
    assert delegated == [(w.MODULE, 17, b"unknown")]
    if behavior == "revert":
        _revert(result, before, b"module revert")
        return
    w.assert_core(result, before, cfg.address)
    assert result.returndata == b"unknown" and not result.writes and not result.events
    assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + 17


#: The flag words of the unknown-selector guard: every combination of ANCHORED, LOCK, MODE_PQ and UPGRADED except
#: ANCHORED | MODE_PQ (the one that forwards) and ANCHORED alone (the curve account of the other rows).
_GUARD_FLAGS = (("ANCHORED", w.ANCHORED), ("LOCK", w.LOCK), ("MODE_PQ", w.MODE_PQ), ("UPGRADED", w.UPGRADED))


def _edge_states() -> tuple[tuple[str, int], ...]:
    states = []
    for mask in range(1 << len(_GUARD_FLAGS)):
        chosen = [(label, flag) for bit, (label, flag) in enumerate(_GUARD_FLAGS) if mask >> bit & 1]
        flags = sum(flag for _, flag in chosen)
        if flags not in (w.ANCHORED | w.MODE_PQ, w.ANCHORED):
            states.append(("|".join(label for label, _ in chosen) or "none", flags))
    return tuple(states)


_EDGE_STATES = _edge_states()


def test_unknown_edge_states_are_fourteen() -> None:
    assert len(_EDGE_STATES) == 14
    assert len({flags for _, flags in _EDGE_STATES}) == 14


@pytest.mark.parametrize("profile", list(Profile), ids=lambda profile: profile.value)
@pytest.mark.parametrize("value", [0, 17])
@pytest.mark.parametrize("flags", [flags for _, flags in _EDGE_STATES], ids=[name for name, _ in _EDGE_STATES])
def test_unknown_edge_state_never_reaches_an_installed_module(flags: int, value: int, profile: Profile) -> None:
    """An installed admissible module is never selected outside ANCHORED | MODE_PQ with LOCK and UPGRADED clear.

    `Profile.V04` answers NoModule with or without value. `Profile.SPEC` credits a call with value before the state
    is read and answers NoModule without value.
    """
    cfg = w.Config()
    before = _module_world(cfg, "revert", state=flags, root=_PQ_ROOT)
    result = w.run(before, b"\x99\x88\x77\x66\x55", to=cfg.address, value=value, profile=profile)
    assert len(result.frames) == 1
    assert not any(f.kind == "DELEGATECALL" for f in result.frames)
    if profile is Profile.SPEC and value:
        assert (result.status, result.returndata) == ("success", b"")
        assert not result.writes and not result.events
        assert result.world.accounts[cfg.address].balance == before.accounts[cfg.address].balance + value
        assert result.world.accounts[cfg.address].storage == before.accounts[cfg.address].storage
        return
    w.assert_revert(result, before, "NoModule")


@pytest.mark.parametrize("target", [w.TOKEN, w.NFT, w.MULTI, w.FUNGIBLE, w.ROUTER])
def test_fixture_unknown_selector_empty_revert(target: bytes) -> None:
    """Unsupported token and router selectors fail without invented custom errors."""
    before = w.make_world()
    _revert(w.run(before, b"unknown", to=target), before, b"")


@pytest.mark.parametrize(
    "target,data",
    [
        (w.TOKEN, w.abi_call("balanceOf(address)", ["address"], [w.ORIGIN])),
        (w.NFT, w.abi_call("ownerOf(uint256)", ["uint256"], [1])),
        (w.MULTI, w.abi_call("balanceOf(address,uint256)", ["address", "uint256"], [w.ORIGIN, 1])),
        (w.FUNGIBLE, w.abi_call("send(address,uint256,bytes)", ["address", "uint256", "bytes"], [w.RECIPIENT, 0, b""])),
        (
            w.ROUTER,
            w.abi_call(
                "swap(address,address,uint256,uint256)",
                ["address", "address", "uint256", "uint256"],
                [w.TOKEN, w.TOKEN_OUT, 0, 0],
            ),
        ),
    ],
)
def test_fixture_nonpayable_empty_revert(target: bytes, data: bytes) -> None:
    """Known fixture functions reject value before checking balances or authority."""
    before = w.make_world()
    _revert(w.run(before, data, to=target, value=1), before, b"")


@pytest.mark.parametrize("target", [w.IMPL, w.P256_SOFT, w.SLH_VERIFIER, w.MODULE])
def test_direct_component_call_outside_domain(target: bytes) -> None:
    """Declared implementation components cannot be called as arbitrary fixtures."""
    with pytest.raises(OracleModelError):
        w.run(w.make_world(), b"arbitrary", to=target)


@pytest.mark.parametrize("kind", ["eoa", "none"])
def test_no_code_target_accepts_arbitrary_data_and_value(kind: str) -> None:
    """Value turns a declared absent recipient into an EOA without code execution."""
    cfg = w.Config()
    before = _anchored(cfg)
    if kind == "none":
        before.accounts[w.RECIPIENT] = replace(
            before.accounts[w.RECIPIENT],
            kind="none",
            balance=0,
            nonce=0,
            code_size=0,
            code_hash=w.word(0),
            storage={},
            fixture={},
        )
    result = w.run(before, b"anything", to=w.RECIPIENT, value=17)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == b"" and not result.events and not result.writes
    recipient = result.world.accounts[w.RECIPIENT]
    assert recipient.kind == "eoa" and recipient.balance == 17 and recipient.code_size == 0
    assert recipient.code_hash == keccak(b"")


@pytest.mark.parametrize("batch", [False, True])
def test_erc1155_operator_authorized_transfer(batch: bool) -> None:
    """An explicitly approved operator may transfer another holder's balance."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.MULTI].fixture["operators"][w.ROUTER][cfg.address] = True
    if batch:
        data = w.abi_call(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            ["address", "address", "uint256[]", "uint256[]", "bytes"],
            [w.ROUTER, w.RECIPIENT, [1, 2], [3, 5], b""],
        )
    else:
        data = w.abi_call(
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            ["address", "address", "uint256", "uint256", "bytes"],
            [w.ROUTER, w.RECIPIENT, 1, 3, b""],
        )
    result = _spent(before, cfg, ((w.MULTI, 0, data),))
    balances = result.world.accounts[w.MULTI].fixture["balances"]
    assert balances[1][w.ROUTER] == 997 and balances[1][w.RECIPIENT] == 3
    if batch:
        assert balances[2][w.ROUTER] == 995 and balances[2][w.RECIPIENT] == 5
        expected = _log(
            "TransferBatch(address,address,address,uint256[],uint256[])",
            (cfg.address, w.ROUTER, w.RECIPIENT),
            encode(["uint256[]", "uint256[]"], [[1, 2], [3, 5]]),
        )
    else:
        expected = _log(
            "TransferSingle(address,address,address,uint256,uint256)",
            (cfg.address, w.ROUTER, w.RECIPIENT),
            encode(["uint256", "uint256"], [1, 3]),
        )
    _events(result, w.MULTI, [expected])


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("returned", [b"", b"\x99", bytes(32), b"\x99" * 33])
def test_erc1155_receiver_bad_return_length_or_magic(batch: bool, returned: bytes) -> None:
    """Both receiver interfaces require exactly one ABI word with their own magic."""
    cfg = w.Config()
    before = _module_world(cfg)
    before.accounts[w.CALLER].fixture.update(target=cfg.address, data=returned, value=0, mode="bubble")
    before.accounts[w.MULTI].fixture["balances"][1][w.ORIGIN] = 10
    before.accounts[w.MULTI].fixture["balances"][2][w.ORIGIN] = 10
    if batch:
        data = w.abi_call(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            ["address", "address", "uint256[]", "uint256[]", "bytes"],
            [w.ORIGIN, w.CALLER, [1, 2], [3, 5], b""],
        )
    else:
        data = w.abi_call(
            "safeTransferFrom(address,address,uint256,uint256,bytes)",
            ["address", "address", "uint256", "uint256", "bytes"],
            [w.ORIGIN, w.CALLER, 1, 3, b""],
        )
    _revert(w.run(before, data, to=w.MULTI), before, w.fixture_error(4))


def test_caller_success_returns_callee_output() -> None:
    """A generic caller preserves the bytes returned by its successful child."""
    cfg = w.Config()
    before = _anchored(cfg)
    data = w.abi_call("balanceOf(address)", ["address"], [cfg.address])
    before.accounts[w.CALLER].fixture.update(target=w.TOKEN, data=data, value=0, mode="bubble")
    result = w.run(before, b"get balance", to=w.CALLER)
    w.assert_core(result, before, cfg.address)
    assert result.returndata == w.word(1000)
    assert not result.events and not result.writes
    assert [(f.sender, f.to, f.input) for f in result.frames] == [
        (w.ORIGIN, w.CALLER, b"get balance"),
        (w.CALLER, w.TOKEN, data),
    ]


@pytest.mark.parametrize("revert_data", [b"", b"short", b"\x99" * 4096])
def test_reverter_arbitrary_data_bubbles_without_truncation(revert_data: bytes) -> None:
    """Native execution does not impose a returndata cap on a callee revert."""
    cfg = w.Config()
    before = _anchored(cfg)
    before.accounts[w.REVERTER].fixture["revert_data"] = revert_data
    data = w.spend(cfg, calls=((w.REVERTER, 0, b"arbitrary"),))
    _revert(w.run(before, data, to=cfg.address), before, revert_data)


@pytest.mark.parametrize("target", [w.CALLER, w.REVERTER])
def test_generic_fixture_nonpayable_value_rejected(target: bytes) -> None:
    """The fixture-wide nonpayable rule also applies to arbitrary-data handlers."""
    before = w.make_world()
    result = w.run(before, b"arbitrary", to=target, value=1)
    _revert(result, before, b"")


_PQMOD_PAIR_START = 4 + 132 + 20 + 32
_MODULE_EPOCH_MAX = (1 << 32) - 1


def _pqmod_world(cfg: w.Config, epoch: int = 0, state: int | None = None) -> WorldState:
    """Declare PQ authority with populated counters and a deliberately stale curve commitment."""
    if state is None:
        state = w.pq_state(cfg, mode_pq=True, rotated=True, nonce=23, update_nonce=17) ^ (1 << 200)
    world = w.make_world(cfg, state=state)
    world.accounts[cfg.address].storage[w.MODULE_SLOT] = epoch << 160
    return world


def _pqmod_data(
    cfg: w.Config,
    signer: w.PqSigner,
    account: bytes | None = None,
    module: bytes = w.MODULE,
    module_hash: bytes = keccak(b"module"),
    epoch: int = 1,
    indices: tuple[int, int] = (0, 1),
    key_indices: tuple[int, int] = (0, 1),
) -> bytes:
    """Sign even deliberately invalid authority vectors without inferring a zero fingerprint key."""
    account = cfg.address if account is None else account
    d = w.digest(
        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)",
        account,
        ["bytes32", "uint32", "address", "bytes32"],
        [cfg.pq_root, epoch, module, module_hash],
    )
    return (
        w.sel("pqSetModule")
        + w.pq_opening(cfg)
        + module
        + module_hash
        + signer.pair(d, indices=indices, key_indices=key_indices)
    )


def _pqmod_rejected(before: WorldState, cfg: w.Config, data: bytes, error: str) -> None:
    """Every module guard rejection leaves the complete world and all storage untouched."""
    result = w.run(before, data, to=cfg.address)
    w.assert_revert(result, before, error)
    assert not result.writes


def _module_changed(
    result: ActionResult,
    before: WorldState,
    cfg: w.Config,
    module: bytes,
    module_hash: bytes,
    epoch: int,
    value: int = 0,
) -> None:
    """Check exact post-state, ordered writes and the one module event, including state immutability."""
    w.assert_pq(
        result,
        before,
        cfg.address,
        expected_state=before.accounts[cfg.address].storage[w.STATE_SLOT],
        expected_root=cfg.pq_root,
        allowed_slots=(w.MODULE_SLOT, w.MODULE_HASH_SLOT),
    )
    packed = int.from_bytes(module) | (epoch << 160)
    assert result.returndata == b""
    assert [(item.frame_index, item.address, item.slot, item.value, item.reverted) for item in result.writes] == [
        (0, cfg.address, w.MODULE_SLOT, packed, False),
        (0, cfg.address, w.MODULE_HASH_SLOT, int.from_bytes(module_hash), False),
    ]
    assert not any(item.slot == w.STATE_SLOT for item in result.writes)
    expected = deepcopy(before)
    expected.accounts[w.ORIGIN] = replace(
        expected.accounts[w.ORIGIN],
        balance=before.accounts[w.ORIGIN].balance - value,
        nonce=before.accounts[w.ORIGIN].nonce + 1,
    )
    expected.accounts[cfg.address] = replace(
        expected.accounts[cfg.address], balance=before.accounts[cfg.address].balance + value
    )
    expected.accounts[cfg.address].storage[w.MODULE_SLOT] = packed
    expected.accounts[cfg.address].storage[w.MODULE_HASH_SLOT] = int.from_bytes(module_hash)
    assert result.world == expected
    assert len(result.events) == 1
    _events(
        result,
        cfg.address,
        [
            _log(
                "ModuleChanged(uint32,address,bytes32)",
                (),
                encode(["uint32", "address", "bytes32"], [epoch, module, module_hash]),
            )
        ],
    )


@pytest.mark.parametrize("value", [0, 17])
def test_PQMOD_7_positive_exact_slots_no_state_sstore(pq_signer: w.PqSigner, value: int) -> None:
    """Module replacement preserves the full state word even with stale curve commitment and value."""
    cfg = w.pq_config(pq_signer)
    before = _pqmod_world(cfg)
    data = _pqmod_data(cfg, pq_signer)
    result = w.run(before, data, to=cfg.address, value=value)
    _module_changed(result, before, cfg, w.MODULE, keccak(b"module"), 1, value)


@pytest.mark.parametrize(
    "state", [0, w.MODE_PQ, w.ANCHORED, w.ANCHORED | w.MODE_PQ | w.LOCK, w.ANCHORED | w.MODE_PQ | w.UPGRADED]
)
def test_PQMOD_1_badState_each_guard(pq_signer: w.PqSigner, state: int) -> None:
    """Every independent state restriction rejects an otherwise fully authorized operation.

    UPGRADED selects no module: the compact selector meets its own state guard, like LOCK.
    """
    cfg = w.pq_config(pq_signer)
    _pqmod_rejected(_pqmod_world(cfg, state=state), cfg, _pqmod_data(cfg, pq_signer), "BadState")


@pytest.mark.parametrize("cut", range(132))
def test_PQMOD_2_badEncoding_each_opening_truncation(pq_signer: w.PqSigner, cut: int) -> None:
    """The PQ opening cannot read padding at any missing byte."""
    cfg = w.pq_config(pq_signer)
    _pqmod_rejected(_pqmod_world(cfg), cfg, _pqmod_data(cfg, pq_signer)[: 4 + cut], "BadEncoding")


@pytest.mark.parametrize("cut", [136, 137, 155, 156, 157, 187, 188, 189, 220, 221, 8076, 8077, 8078, 8109, 8110, 15965])
def test_PQMOD_2_badEncoding_remaining_field_boundaries(pq_signer: w.PqSigner, cut: int) -> None:
    """Module, hash, public keys and both signature tails require complete fields."""
    cfg = w.pq_config(pq_signer)
    _pqmod_rejected(_pqmod_world(cfg), cfg, _pqmod_data(cfg, pq_signer)[:cut], "BadEncoding")


@pytest.mark.parametrize("defect", ["zero_epoch", "empty_vector", "first_index", "second_index", "tail"])
def test_PQMOD_2_badEncoding_complete_grammar(pq_signer: w.PqSigner, defect: str) -> None:
    """The epoch relation, index domain and complete consumption are grammatical guards."""
    cfg = w.pq_config(pq_signer)
    data = bytearray(_pqmod_data(cfg, pq_signer))
    if defect == "zero_epoch":
        data[4:8] = bytes(4)
    elif defect == "empty_vector":
        data[8:136] = bytes(128)
    elif defect == "first_index":
        data[_PQMOD_PAIR_START] = 4
    elif defect == "second_index":
        data[_PQMOD_PAIR_START + 7889] = 4
    else:
        data.append(0)
    _pqmod_rejected(_pqmod_world(cfg), cfg, bytes(data), "BadEncoding")


def test_PQMOD_3_badConfig_root_mismatch(pq_signer: w.PqSigner) -> None:
    """A grammatical opening and genuine signatures on another root cannot change the module."""
    cfg = w.pq_config(pq_signer)
    wrong = replace(cfg, pq_epoch=2)
    data = _pqmod_data(wrong, pq_signer, account=cfg.address)
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadConfig")


def test_PQMOD_3_badConfig_zero_root_even_when_matching(pq_signer: w.PqSigner) -> None:
    """A grammatical zero opening matching an empty anchor has no module authority."""
    cfg = w.Config()
    data = _pqmod_data(cfg, pq_signer)
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadConfig")


@pytest.mark.parametrize(
    "module,module_hash",
    [(w.ZERO_ADDRESS, keccak(b"module")), (w.ZERO_ADDRESS, keccak(b"")), (w.MODULE, w.ZERO), (w.MODULE, keccak(b""))],
)
def test_PQMOD_4_badConfig_invalid_pair(pq_signer: w.PqSigner, module: bytes, module_hash: bytes) -> None:
    """Signatures on an invalid address/hash pair cannot bypass the pair predicate."""
    cfg = w.pq_config(pq_signer)
    data = _pqmod_data(cfg, pq_signer, module=module, module_hash=module_hash)
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadConfig")


def test_PQMOD_5_overflow_module_epoch(pq_signer: w.PqSigner) -> None:
    """The maximum stored epoch is rejected before attempting an unrepresentable successor."""
    cfg = w.pq_config(pq_signer)
    data = _pqmod_data(cfg, pq_signer, epoch=_MODULE_EPOCH_MAX)
    _pqmod_rejected(_pqmod_world(cfg, epoch=_MODULE_EPOCH_MAX), cfg, data, "Overflow")


@pytest.mark.parametrize(
    "defect",
    [
        "same_index",
        "reverse_indices",
        "wrong_public_key",
        "first_signature",
        "second_signature",
        "wrong_epoch_digest",
        "wrong_root_digest",
        "wrong_account",
    ],
)
def test_PQMOD_6_badAuth_pair_or_signature(pq_signer: w.PqSigner, defect: str) -> None:
    """Each authority or signature defect is isolated after grammar, root, pair and epoch checks."""
    cfg = w.pq_config(pq_signer)
    if defect == "same_index":
        data = _pqmod_data(cfg, pq_signer, indices=(0, 0), key_indices=(0, 0))
    elif defect == "reverse_indices":
        data = _pqmod_data(cfg, pq_signer, indices=(1, 0), key_indices=(1, 0))
    elif defect == "wrong_public_key":
        data = _pqmod_data(cfg, pq_signer, key_indices=(2, 1))
    elif defect == "wrong_epoch_digest":
        data = _pqmod_data(cfg, pq_signer, epoch=2)
    elif defect == "wrong_account":
        data = _pqmod_data(cfg, pq_signer, account=w.RECIPIENT)
    elif defect == "wrong_root_digest":
        wrong = replace(cfg, pq_epoch=2)
        wrong_data = _pqmod_data(wrong, pq_signer, account=cfg.address)
        data = w.sel("pqSetModule") + w.pq_opening(cfg) + wrong_data[136:]
    else:
        altered = bytearray(_pqmod_data(cfg, pq_signer))
        position = _PQMOD_PAIR_START + 33 + (7889 if defect == "second_signature" else 0)
        altered[position] ^= 1
        data = bytes(altered)
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadAuth")


@pytest.mark.parametrize("defect", ["zero_fingerprint", "duplicate_fingerprints"])
def test_PQMOD_6_badAuth_fingerprint_authority(pq_signer: w.PqSigner, defect: str) -> None:
    """The current root may commit to a weak vector; that does not grant a valid pair."""
    base = w.pq_config(pq_signer)
    first = w.ZERO if defect == "zero_fingerprint" else base.key_ids[1]
    cfg = replace(base, key_ids=(first, *base.key_ids[1:]))
    keys = (0, 1) if defect == "zero_fingerprint" else (1, 1)
    data = _pqmod_data(cfg, pq_signer, key_indices=keys)
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadAuth")


def test_PQMOD_1_badState_precedes_2_badEncoding(pq_signer: w.PqSigner) -> None:
    """The state guard wins even when all payload fields are missing."""
    cfg = w.pq_config(pq_signer)
    before = _pqmod_world(cfg, state=w.ANCHORED)
    _pqmod_rejected(before, cfg, w.sel("pqSetModule"), "BadState")


def test_PQMOD_2_badEncoding_precedes_3_badConfig(pq_signer: w.PqSigner) -> None:
    """A trailing byte is rejected before the mismatched full root is examined."""
    cfg = w.pq_config(pq_signer)
    wrong = replace(cfg, pq_epoch=2)
    data = _pqmod_data(wrong, pq_signer, account=cfg.address) + b"\x00"
    _pqmod_rejected(_pqmod_world(cfg), cfg, data, "BadEncoding")


def test_PQMOD_4_badConfig_precedes_5_overflow(pq_signer: w.PqSigner) -> None:
    """A signed invalid module/hash pair wins over exhausted module epoch."""
    cfg = w.pq_config(pq_signer)
    data = _pqmod_data(cfg, pq_signer, module_hash=w.ZERO)
    _pqmod_rejected(_pqmod_world(cfg, epoch=_MODULE_EPOCH_MAX), cfg, data, "BadConfig")


def test_PQMOD_5_overflow_precedes_6_badAuth(pq_signer: w.PqSigner) -> None:
    """The overflow check precedes verification of a corrupted but grammatical signature."""
    cfg = w.pq_config(pq_signer)
    data = bytearray(_pqmod_data(cfg, pq_signer, epoch=_MODULE_EPOCH_MAX))
    data[-1] ^= 1
    _pqmod_rejected(_pqmod_world(cfg, epoch=_MODULE_EPOCH_MAX), cfg, bytes(data), "Overflow")


def test_S20_module_removal_reinstallation_and_replay(pq_signer: w.PqSigner) -> None:
    """Removing a module preserves its incremented epoch and prevents replay after reinstallation."""
    cfg = w.pq_config(pq_signer)
    before = _pqmod_world(cfg)
    original = _pqmod_data(cfg, pq_signer)
    installed = w.run(before, original, to=cfg.address)
    _module_changed(installed, before, cfg, w.MODULE, keccak(b"module"), 1)
    _pqmod_rejected(installed.world, cfg, original, "BadAuth")
    removal = _pqmod_data(cfg, pq_signer, module=w.ZERO_ADDRESS, module_hash=w.ZERO, epoch=2)
    removed = w.run(installed.world, removal, to=cfg.address)
    _module_changed(removed, installed.world, cfg, w.ZERO_ADDRESS, w.ZERO, 2)
    assert removed.world.accounts[cfg.address].storage[w.MODULE_SLOT] == 2 << 160
    absent = w.run(removed.world, b"\x99", to=cfg.address)
    w.assert_revert(absent, removed.world, "NoModule")
    reinstall = _pqmod_data(cfg, pq_signer, epoch=3)
    restored = w.run(removed.world, reinstall, to=cfg.address)
    _module_changed(restored, removed.world, cfg, w.MODULE, keccak(b"module"), 3)
    _pqmod_rejected(restored.world, cfg, original, "BadAuth")
    _pqmod_rejected(restored.world, cfg, removal, "BadAuth")
    echoed = w.run(restored.world, b"\x99", to=cfg.address)
    w.assert_core(echoed, restored.world, cfg.address)
    assert echoed.returndata == b"\x99" and not echoed.writes and not echoed.events


@pytest.mark.parametrize("unavailable", ["no_code", "wrong_hash"])
def test_S20_module_publication_checked_on_every_forward(pq_signer: w.PqSigner, unavailable: str) -> None:
    """A signed module may be installed before publication, but cannot execute until code matches."""
    cfg = w.pq_config(pq_signer)
    before = _pqmod_world(cfg)
    published = deepcopy(before.accounts[w.MODULE])
    if unavailable == "no_code":
        before.accounts[w.MODULE] = replace(
            published, kind="eoa", nonce=0, code_size=0, code_hash=keccak(b""), storage={}, fixture={}
        )
    else:
        before.accounts[w.MODULE] = replace(published, code_hash=keccak(b"different module"))
    installed = w.run(before, _pqmod_data(cfg, pq_signer), to=cfg.address)
    _module_changed(installed, before, cfg, w.MODULE, published.code_hash, 1)
    failed = w.run(installed.world, b"\x99", to=cfg.address)
    w.assert_revert(failed, installed.world, "NoModule")
    # The v0.4.0 fallback reads the state and the module before any credit; the specification credits first.
    refused = w.run(installed.world, b"\x99", to=cfg.address, value=17, profile=Profile.V04)
    w.assert_revert(refused, installed.world, "NoModule")
    received = w.run(installed.world, b"\x99", to=cfg.address, value=17, profile=Profile.SPEC)
    w.assert_core(received, installed.world, cfg.address)
    assert received.returndata == b"" and not received.writes and not received.events
    assert received.world.accounts[cfg.address].balance == installed.world.accounts[cfg.address].balance + 17
    assert received.world.accounts[w.ORIGIN].balance == installed.world.accounts[w.ORIGIN].balance - 17
    assert not any(frame.kind == "DELEGATECALL" for frame in received.frames)
    after_publication = deepcopy(installed.world)
    after_publication.accounts[w.MODULE] = published
    echoed = w.run(after_publication, b"\x99", to=cfg.address)
    w.assert_core(echoed, after_publication, cfg.address)
    assert echoed.returndata == b"\x99" and not echoed.writes and not echoed.events
    lost_code = deepcopy(echoed.world)
    lost_code.accounts[w.MODULE] = deepcopy(before.accounts[w.MODULE])
    rejected = w.run(lost_code, b"\x99", to=cfg.address)
    w.assert_revert(rejected, lost_code, "NoModule")


def test_S21_module_epoch_last_increment_then_overflow(pq_signer: w.PqSigner) -> None:
    """The last representable epoch succeeds; the next attempt cannot carry or partially change slots."""
    cfg = w.pq_config(pq_signer)
    before = _pqmod_world(cfg, epoch=_MODULE_EPOCH_MAX - 1)
    data = _pqmod_data(cfg, pq_signer, epoch=_MODULE_EPOCH_MAX)
    last = w.run(before, data, to=cfg.address)
    _module_changed(last, before, cfg, w.MODULE, keccak(b"module"), _MODULE_EPOCH_MAX)
    _pqmod_rejected(last.world, cfg, data, "Overflow")
