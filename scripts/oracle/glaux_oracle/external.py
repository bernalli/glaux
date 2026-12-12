"""External contracts of the test world (interface §4.3) and the EntryPoint v0.7 model (interface §4.4).

Every handler receives the engine and the frame context and returns the frame output or
raises `world.Revert`. Inputs of an ABI function must be canonical ABI (decoded and
re-encoded to the same bytes); anything else is outside the model. The fixture
contracts follow R-FIX-1: non-payable unless stated (value → empty revert), unknown
selector → empty revert, failures as `FixtureFailure(uint8 code)`.

The EntryPoint model is the vendored v0.7 `handleOps` restricted to zero fees, no
paymaster, no aggregator and gas values below 2^120; every other path of the reference
contract is `OracleModelError`. The two words of the `innerHandleOp` input that hold a
memory offset and a gas measurement are written as zero (the model has neither) and the
frame lists them in `unmodelled_input_words` (interface §4.1).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_abi.exceptions import DecodingError, EncodingError
from eth_utils import keccak

from . import consts, digest
from .errors import OracleModelError
from .world import (
    ACCOUNT_SLOTS,
    V050_ACCOUNT_SLOTS,
    V060_ACCOUNT_SLOTS,
    AccountEntry,
    CallContext,
    Execution,
    Frame,
    HandleOpsCall,
    Revert,
    UserOpResult,
)

# ---------------------------------------------------------------------------
# ABI helpers.
# ---------------------------------------------------------------------------


def selector(signature: str) -> bytes:
    """The 4-byte selector of a function or error signature."""
    return keccak(text=signature)[: consts.SELECTOR_LENGTH]


def topic(signature: str) -> bytes:
    """The topic of an event signature."""
    return keccak(text=signature)


def word(value: int) -> bytes:
    """A uint256 as one ABI word."""
    return value.to_bytes(consts.WORD_LENGTH, "big")


def address_word(address: bytes) -> bytes:
    """An address as one ABI word (also an indexed topic)."""
    return address.rjust(consts.WORD_LENGTH, b"\x00")


def as_address(value: object) -> bytes:
    """An address decoded by eth_abi (a checksum string) as 20 bytes."""
    if not isinstance(value, str) or len(value) != 2 + 2 * consts.ADDRESS_LENGTH:
        raise OracleModelError(f"not an ABI address: {value!r}")
    return bytes.fromhex(value[2:])


def abi_args(data: bytes, types: Sequence[str]) -> tuple[Any, ...]:
    """The canonical ABI arguments after the selector; malformed or non-canonical input is outside the model."""
    body = data[consts.SELECTOR_LENGTH :]
    try:
        values = abi_decode(list(types), body)
        canonical = abi_encode(list(types), values)
    except (DecodingError, EncodingError, ValueError, OverflowError, TypeError) as exc:
        raise OracleModelError(f"malformed ABI input: {exc}") from exc
    if canonical != body:
        raise OracleModelError("non-canonical ABI input")
    return tuple(values)


def error_string(message: str) -> bytes:
    """The `Error(string)` revert data of a Solidity `require`."""
    return ERROR_STRING + abi_encode(["string"], [message])


ERROR_STRING = selector("Error(string)")
FIXTURE_FAILURE = selector("FixtureFailure(uint8)")
FAIL_BALANCE, FAIL_ALLOWANCE, FAIL_AUTH, FAIL_RECEIVER, FAIL_FORCED = 1, 2, 3, 4, 5
MAX_UINT256 = (1 << 256) - 1


def fixture_failure(code: int) -> Revert:
    """`FixtureFailure(code)`."""
    return Revert(FIXTURE_FAILURE + word(code))


def nonpayable(ctx: CallContext) -> None:
    """A non-payable function reverts with empty data on any value."""
    if ctx.value:
        raise Revert(b"")


def fixture(ex: Execution, ctx: CallContext) -> dict[str, Any]:
    """The live fixture state of the called contract."""
    return ex.account(ctx.address).fixture


# ---------------------------------------------------------------------------
# Accounts without code, components and modules.
# ---------------------------------------------------------------------------


def no_code(ex: Execution, ctx: CallContext) -> bytes:
    """`eoa` and `none`: success with empty output (the value is already credited)."""
    return b""


def direct_component(ex: Execution, ctx: CallContext) -> bytes:
    """A direct call to the implementation, a verifier or a module is outside the model."""
    raise OracleModelError(f"direct call to a {ex.account(ctx.address).kind}")


def module_call(ex: Execution, ctx: CallContext) -> bytes:
    """Direct layout probe of a replacement fixture."""
    entry = ex.account(ctx.code_address)
    if ctx.data != consts.SEL_LAYOUT:
        return direct_component(ex, ctx)
    nonpayable(ctx)
    state = entry.fixture
    if entry.kind == "core_module":
        if state["layout_revert"]:
            raise Revert(state["layout"])
        return state["layout"]
    if state["behavior"] == "echo":
        return ctx.data
    if state["behavior"] == "revert":
        raise Revert(state["revert_data"])
    if ctx.static:
        raise Revert(b"")
    # Direct SSTORE changes the fixture's own slot. The writes trace covers clone storage.
    entry.storage[state["slot"]] = state["value"]
    return b""


SLH_VERIFY_PURE = selector("verifyPure(bytes,bytes,bytes,bytes)")
SLH_VERIFY_TYPES = ("bytes", "bytes", "bytes", "bytes")


def slh_call(ex: Execution, ctx: CallContext) -> bytes:
    """The Pure SLH backend used by checkUpgrade."""
    from . import slh

    if not ctx.data.startswith(SLH_VERIFY_PURE):
        return direct_component(ex, ctx)
    nonpayable(ctx)
    pk, context, message, signature = abi_args(ctx.data, SLH_VERIFY_TYPES)
    valid = slh.verify(pk, message, signature, context=context)
    if type(valid) is not bool:
        raise Revert(b"")
    return word(int(valid))


def delegate_call(ex: Execution, ctx: CallContext) -> bytes:
    """Run a cold runtime or delegated module fixture in the account frame."""
    from .machine import cold_call

    entry = ex.account(ctx.code_address)
    if entry.kind == "glaux_cold":
        return cold_call(ex, ctx)
    if entry.kind not in ("module", "core_module"):
        raise OracleModelError(f"delegation to a {entry.kind}")
    state = entry.fixture
    if state["behavior"] == "echo":
        return ctx.data
    if state["behavior"] == "write":
        ex.sstore(ctx, state["slot"], state["value"])
        return b""
    raise Revert(state["revert_data"])


# ---------------------------------------------------------------------------
# ERC-20.
# ---------------------------------------------------------------------------

ERC20_TRANSFER = selector("transfer(address,uint256)")
ERC20_APPROVE = selector("approve(address,uint256)")
ERC20_TRANSFER_FROM = selector("transferFrom(address,address,uint256)")
ERC20_BALANCE_OF = selector("balanceOf(address)")
ERC20_ALLOWANCE = selector("allowance(address,address)")
TOPIC_TRANSFER = topic("Transfer(address,address,uint256)")
TOPIC_APPROVAL = topic("Approval(address,address,uint256)")
TOPIC_APPROVAL_FOR_ALL = topic("ApprovalForAll(address,address,bool)")
_TRUE, _FALSE = word(1), word(0)


def _erc20_failure(state: dict[str, Any], code: int) -> bytes:
    """Mode `revert`: FixtureFailure; mode `false`: success with `false` and no change."""
    if state["mode"] == "revert":
        raise fixture_failure(code)
    return _FALSE


def _erc20_move(ex: Execution, ctx: CallContext, source: bytes, target: bytes, amount: int) -> None:
    state = fixture(ex, ctx)
    balances = state["balances"]
    ex.lookup(balances, target, "token holder")
    balances[source] -= amount
    balances[target] += amount
    ex.emit(ctx, (TOPIC_TRANSFER, address_word(source), address_word(target)), word(amount))


def erc20_call(ex: Execution, ctx: CallContext) -> bytes:
    """`erc20` fixture: transfer, approve, transferFrom, balanceOf, allowance."""
    nonpayable(ctx)
    state = fixture(ex, ctx)
    head = ctx.data[: consts.SELECTOR_LENGTH]
    if head == ERC20_TRANSFER:
        to, amount = abi_args(ctx.data, ("address", "uint256"))
        to = as_address(to)
        if ex.lookup(state["balances"], ctx.sender, "token holder") < amount:
            return _erc20_failure(state, FAIL_BALANCE)
        _erc20_move(ex, ctx, ctx.sender, to, amount)
        return _TRUE
    if head == ERC20_APPROVE:
        spender, amount = abi_args(ctx.data, ("address", "uint256"))
        spender = as_address(spender)
        row = ex.lookup(state["allowances"], ctx.sender, "allowance owner")
        ex.lookup(row, spender, "allowance spender")
        row[spender] = amount
        ex.emit(ctx, (TOPIC_APPROVAL, address_word(ctx.sender), address_word(spender)), word(amount))
        return _TRUE
    if head == ERC20_TRANSFER_FROM:
        source, to, amount = abi_args(ctx.data, ("address", "address", "uint256"))
        source, to = as_address(source), as_address(to)
        row = ex.lookup(state["allowances"], source, "allowance owner")
        allowance = ex.lookup(row, ctx.sender, "allowance spender")
        if allowance < amount:
            return _erc20_failure(state, FAIL_ALLOWANCE)
        if ex.lookup(state["balances"], source, "token holder") < amount:
            return _erc20_failure(state, FAIL_BALANCE)
        if allowance != MAX_UINT256:
            row[ctx.sender] = allowance - amount
        _erc20_move(ex, ctx, source, to, amount)
        return _TRUE
    if head == ERC20_BALANCE_OF:
        (holder,) = abi_args(ctx.data, ("address",))
        return word(ex.lookup(state["balances"], as_address(holder), "token holder"))
    if head == ERC20_ALLOWANCE:
        owner, spender = abi_args(ctx.data, ("address", "address"))
        row = ex.lookup(state["allowances"], as_address(owner), "allowance owner")
        return word(ex.lookup(row, as_address(spender), "allowance spender"))
    raise Revert(b"")


# ---------------------------------------------------------------------------
# Receiver hooks of ERC-721 and ERC-1155.
# ---------------------------------------------------------------------------


def _receiver_hook(ex: Execution, ctx: CallContext, to: bytes, data: bytes, magic: bytes) -> None:
    """CALL a receiver with code; a revert with data bubbles, every other rejection is FixtureFailure(4)."""
    if ex.code_size(to) == 0:
        return
    outcome = ex.call("CALL", ctx.address, to, 0, data)
    if not outcome.success:
        if outcome.output:
            raise Revert(outcome.output)
        raise fixture_failure(FAIL_RECEIVER)
    if len(outcome.output) != consts.WORD_LENGTH or outcome.output[: consts.SELECTOR_LENGTH] != magic:
        raise fixture_failure(FAIL_RECEIVER)


# ---------------------------------------------------------------------------
# ERC-721.
# ---------------------------------------------------------------------------

ERC721_TRANSFER_FROM = ERC20_TRANSFER_FROM
ERC721_SAFE = selector("safeTransferFrom(address,address,uint256)")
ERC721_SAFE_DATA = selector("safeTransferFrom(address,address,uint256,bytes)")
ERC721_APPROVE = ERC20_APPROVE
SET_APPROVAL_FOR_ALL = selector("setApprovalForAll(address,bool)")
ERC721_OWNER_OF = selector("ownerOf(uint256)")


def _operator(ex: Execution, state: dict[str, Any], owner: bytes, operator: bytes) -> bool:
    row = ex.lookup(state["operators"], owner, "operator owner")
    return bool(ex.lookup(row, operator, "operator"))


def _set_approval_for_all(ex: Execution, ctx: CallContext) -> bytes:
    operator, approved = abi_args(ctx.data, ("address", "bool"))
    operator = as_address(operator)
    row = ex.lookup(fixture(ex, ctx)["operators"], ctx.sender, "operator owner")
    ex.lookup(row, operator, "operator")
    row[operator] = approved
    ex.emit(ctx, (TOPIC_APPROVAL_FOR_ALL, address_word(ctx.sender), address_word(operator)), word(int(approved)))
    return b""


def erc721_call(ex: Execution, ctx: CallContext) -> bytes:
    """`erc721` fixture: transferFrom, both safeTransferFrom, approve, setApprovalForAll, ownerOf."""
    nonpayable(ctx)
    state = fixture(ex, ctx)
    head = ctx.data[: consts.SELECTOR_LENGTH]
    if head in (ERC721_TRANSFER_FROM, ERC721_SAFE, ERC721_SAFE_DATA):
        if head == ERC721_SAFE_DATA:
            source, to, token_id, payload = abi_args(ctx.data, ("address", "address", "uint256", "bytes"))
        else:
            source, to, token_id = abi_args(ctx.data, ("address", "address", "uint256"))
            payload = b""
        source, to = as_address(source), as_address(to)
        ex.account(source)
        ex.account(to)
        owner = ex.lookup(state["owners"], token_id, "token id")
        if owner != source:
            raise fixture_failure(FAIL_AUTH)
        authorised = (
            ctx.sender == owner
            or _operator(ex, state, owner, ctx.sender)
            or ex.lookup(state["approvals"], token_id, "token id") == ctx.sender
        )
        if not authorised:
            raise fixture_failure(FAIL_AUTH)
        ex.lookup(state["approvals"], token_id, "token id")
        state["owners"][token_id] = to
        state["approvals"][token_id] = consts.ZERO_ADDRESS
        ex.emit(ctx, (TOPIC_TRANSFER, address_word(source), address_word(to), word(token_id)), b"")
        if head != ERC721_TRANSFER_FROM:
            hook = consts.ABI_ON_721 + abi_encode(
                ["address", "address", "uint256", "bytes"], [ctx.sender, source, token_id, payload]
            )
            _receiver_hook(ex, ctx, to, hook, consts.HOOK_721)
        return b""
    if head == ERC721_APPROVE:
        spender, token_id = abi_args(ctx.data, ("address", "uint256"))
        spender = as_address(spender)
        ex.account(spender)
        owner = ex.lookup(state["owners"], token_id, "token id")
        if ctx.sender != owner and not _operator(ex, state, owner, ctx.sender):
            raise fixture_failure(FAIL_AUTH)
        ex.lookup(state["approvals"], token_id, "token id")
        state["approvals"][token_id] = spender
        ex.emit(ctx, (TOPIC_APPROVAL, address_word(owner), address_word(spender), word(token_id)), b"")
        return b""
    if head == SET_APPROVAL_FOR_ALL:
        return _set_approval_for_all(ex, ctx)
    if head == ERC721_OWNER_OF:
        (token_id,) = abi_args(ctx.data, ("uint256",))
        return address_word(ex.lookup(state["owners"], token_id, "token id"))
    raise Revert(b"")


# ---------------------------------------------------------------------------
# ERC-1155.
# ---------------------------------------------------------------------------

ERC1155_SAFE = selector("safeTransferFrom(address,address,uint256,uint256,bytes)")
ERC1155_SAFE_BATCH = selector("safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)")
ERC1155_BALANCE_OF = selector("balanceOf(address,uint256)")
TOPIC_TRANSFER_SINGLE = topic("TransferSingle(address,address,address,uint256,uint256)")
TOPIC_TRANSFER_BATCH = topic("TransferBatch(address,address,address,uint256[],uint256[])")


def _erc1155_move(ex: Execution, state: dict[str, Any], source: bytes, to: bytes, token_id: int, amount: int) -> None:
    balances = ex.lookup(state["balances"], token_id, "token id")
    if ex.lookup(balances, source, "token holder") < amount:
        raise fixture_failure(FAIL_BALANCE)
    ex.lookup(balances, to, "token holder")
    balances[source] -= amount
    balances[to] += amount


def erc1155_call(ex: Execution, ctx: CallContext) -> bytes:
    """`erc1155` fixture: safeTransferFrom, safeBatchTransferFrom, setApprovalForAll, balanceOf."""
    nonpayable(ctx)
    state = fixture(ex, ctx)
    head = ctx.data[: consts.SELECTOR_LENGTH]
    if head in (ERC1155_SAFE, ERC1155_SAFE_BATCH):
        batch = head == ERC1155_SAFE_BATCH
        types = (
            "address",
            "address",
            "uint256[]" if batch else "uint256",
            "uint256[]" if batch else "uint256",
            "bytes",
        )
        source, to, ids, amounts, payload = abi_args(ctx.data, types)
        source, to = as_address(source), as_address(to)
        ids, amounts = (list(ids), list(amounts)) if batch else ([ids], [amounts])
        if len(ids) != len(amounts):
            raise OracleModelError("ids and amounts of different lengths")
        if ctx.sender != source and not _operator(ex, state, source, ctx.sender):
            raise fixture_failure(FAIL_AUTH)
        for token_id, amount in zip(ids, amounts, strict=True):
            _erc1155_move(ex, state, source, to, token_id, amount)
        topics = (address_word(ctx.sender), address_word(source), address_word(to))
        if batch:
            ex.emit(ctx, (TOPIC_TRANSFER_BATCH, *topics), abi_encode(["uint256[]", "uint256[]"], [ids, amounts]))
            hook = consts.ABI_ON_1155_BATCH + abi_encode(
                ["address", "address", "uint256[]", "uint256[]", "bytes"], [ctx.sender, source, ids, amounts, payload]
            )
            _receiver_hook(ex, ctx, to, hook, consts.HOOK_1155_BATCH)
        else:
            ex.emit(ctx, (TOPIC_TRANSFER_SINGLE, *topics), abi_encode(["uint256", "uint256"], [ids[0], amounts[0]]))
            hook = consts.ABI_ON_1155 + abi_encode(
                ["address", "address", "uint256", "uint256", "bytes"], [ctx.sender, source, ids[0], amounts[0], payload]
            )
            _receiver_hook(ex, ctx, to, hook, consts.HOOK_1155)
        return b""
    if head == SET_APPROVAL_FOR_ALL:
        return _set_approval_for_all(ex, ctx)
    if head == ERC1155_BALANCE_OF:
        holder, token_id = abi_args(ctx.data, ("address", "uint256"))
        balances = ex.lookup(state["balances"], token_id, "token id")
        return word(ex.lookup(balances, as_address(holder), "token holder"))
    raise Revert(b"")


# ---------------------------------------------------------------------------
# ERC-777, router, reverter, caller.
# ---------------------------------------------------------------------------

ERC777_SEND = selector("send(address,uint256,bytes)")
TOPIC_SENT = topic("Sent(address,address,address,uint256,bytes,bytes)")
ROUTER_SWAP = selector("swap(address,address,uint256,uint256)")


def erc777_call(ex: Execution, ctx: CallContext) -> bytes:
    """`erc777` fixture: send, with the recipient implementer hook (no ERC-1820 registry)."""
    nonpayable(ctx)
    state = fixture(ex, ctx)
    if ctx.data[: consts.SELECTOR_LENGTH] != ERC777_SEND:
        raise Revert(b"")
    to, amount, payload = abi_args(ctx.data, ("address", "uint256", "bytes"))
    to = as_address(to)
    balances = state["balances"]
    if ex.lookup(balances, ctx.sender, "token holder") < amount:
        raise fixture_failure(FAIL_BALANCE)
    ex.lookup(balances, to, "token holder")
    balances[ctx.sender] -= amount
    balances[to] += amount
    topics = (TOPIC_SENT, address_word(ctx.sender), address_word(ctx.sender), address_word(to))
    ex.emit(ctx, topics, abi_encode(["uint256", "bytes", "bytes"], [amount, payload, b""]))
    implementer = ex.lookup(state["implementers"], to, "implementer holder")
    if implementer != consts.ZERO_ADDRESS:
        hook = consts.ABI_TOKENS_RECEIVED + abi_encode(
            ["address", "address", "address", "uint256", "bytes", "bytes"],
            [ctx.sender, ctx.sender, to, amount, payload, b""],
        )
        outcome = ex.call("CALL", ctx.address, implementer, 0, hook)
        if not outcome.success:
            raise Revert(outcome.output)
    return b""


def _router_leg(ex: Execution, ctx: CallContext, token: bytes, data: bytes) -> None:
    outcome = ex.call("CALL", ctx.address, token, 0, data)
    if not outcome.success:
        raise Revert(outcome.output)
    if outcome.output == _FALSE:
        raise fixture_failure(FAIL_FORCED)
    if outcome.output != _TRUE:
        raise OracleModelError("a token leg returned neither true nor false")


def router_call(ex: Execution, ctx: CallContext) -> bytes:
    """`router` fixture: swap = transferFrom of the input, then transfer of the output."""
    nonpayable(ctx)
    if ctx.data[: consts.SELECTOR_LENGTH] != ROUTER_SWAP:
        raise Revert(b"")
    token_in, token_out, amount_in, amount_out = abi_args(ctx.data, ("address", "address", "uint256", "uint256"))
    pull = ERC20_TRANSFER_FROM + abi_encode(["address", "address", "uint256"], [ctx.sender, ctx.address, amount_in])
    _router_leg(ex, ctx, as_address(token_in), pull)
    pay = ERC20_TRANSFER + abi_encode(["address", "uint256"], [ctx.sender, amount_out])
    _router_leg(ex, ctx, as_address(token_out), pay)
    return b""


def reverter_call(ex: Execution, ctx: CallContext) -> bytes:
    """`reverter` fixture: any call reverts with its revert data."""
    nonpayable(ctx)
    raise Revert(fixture(ex, ctx)["revert_data"])


def caller_call(ex: Execution, ctx: CallContext) -> bytes:
    """`caller` fixture: any call CALLs the configured target; failure bubbles or is caught."""
    nonpayable(ctx)
    state = fixture(ex, ctx)
    outcome = ex.call("CALL", ctx.address, state["target"], state["value"], state["data"])
    if outcome.success:
        return outcome.output
    if state["mode"] == "bubble":
        raise Revert(outcome.output)
    return b""


# ---------------------------------------------------------------------------
# Nick's factory and the SenderCreator.
# ---------------------------------------------------------------------------


def created_clone(impl: bytes, *, v050: bool = False, v060: bool = False) -> tuple[AccountEntry, bytes]:
    """The entry of a freshly created clone (balance set by the engine) and its runtime."""
    runtime = consts.clone_runtime(impl)
    slots = V050_ACCOUNT_SLOTS if v050 else ACCOUNT_SLOTS
    storage = dict.fromkeys(V060_ACCOUNT_SLOTS if v060 else slots, 0)
    return AccountEntry("glaux_account", 0, 1, len(runtime), keccak(runtime), storage, {"impl": impl}), runtime


def nick_call(ex: Execution, ctx: CallContext) -> bytes:
    """Nick's factory: `salt ‖ init code` → CREATE2 forwarding the value; returns the 20 address bytes."""
    from .commitment import create2_address
    from .machine import Profile

    if len(ctx.data) < consts.WORD_LENGTH:
        raise OracleModelError("Nick's factory needs a salt")
    salt, init_code = ctx.data[: consts.WORD_LENGTH], ctx.data[consts.WORD_LENGTH :]
    impl = ex.state.components["impl"]
    if init_code != consts.clone_init_code(impl):
        raise OracleModelError("Nick's factory with another init code")
    target = create2_address(salt, consts.init_hash(impl))
    created, runtime = created_clone(impl, v060=ex.profile is Profile.SPEC)
    if not ex.create2(ctx, target, init_code, ctx.value, created, runtime):
        raise Revert(b"")
    return target


SENDER_CREATOR_CREATE = selector("createSender(bytes)")


def sender_creator_call(ex: Execution, ctx: CallContext) -> bytes:
    """SenderCreator v0.7: CALL `initCode[:20]` with `initCode[20:]`; zero address on failure."""
    nonpayable(ctx)
    if ctx.data[: consts.SELECTOR_LENGTH] != SENDER_CREATOR_CREATE:
        raise Revert(b"")
    (init_code,) = abi_args(ctx.data, ("bytes",))
    if len(init_code) < consts.ADDRESS_LENGTH:
        raise OracleModelError("initCode shorter than a factory address")
    outcome = ex.call("CALL", ctx.address, init_code[: consts.ADDRESS_LENGTH], 0, init_code[consts.ADDRESS_LENGTH :])
    if not outcome.success:
        return word(0)
    if len(outcome.output) < consts.WORD_LENGTH:
        raise OracleModelError("a successful factory returned less than one word")
    result = outcome.output[: consts.WORD_LENGTH]
    if result[: consts.WORD_LENGTH - consts.ADDRESS_LENGTH] != bytes(consts.WORD_LENGTH - consts.ADDRESS_LENGTH):
        raise OracleModelError("a factory returned a word that is not an address")
    return result


# ---------------------------------------------------------------------------
# EntryPoint v0.7 (restricted domain).
# ---------------------------------------------------------------------------

_OP = consts.PACKED_USER_OPERATION
_MEMORY_USER_OP = "(address,uint256,uint256,uint256,uint256,uint256,uint256,address,uint256,uint256)"
_USER_OP_INFO = "(" + _MEMORY_USER_OP + ",bytes32,uint256,uint256,uint256)"
EP_HANDLE_OPS = selector("handleOps(" + _OP + "[],address)")
EP_DEPOSIT_TO = selector("depositTo(address)")
EP_GET_NONCE = selector("getNonce(address,uint192)")
EP_BALANCE_OF = ERC20_BALANCE_OF
EP_INNER_HANDLE_OP = selector("innerHandleOp(bytes," + _USER_OP_INFO + ",bytes)")
EXECUTE_USER_OP = selector("executeUserOp(" + _OP + ",bytes32)")
FAILED_OP = selector("FailedOp(uint256,string)")
FAILED_OP_WITH_REVERT = selector("FailedOpWithRevert(uint256,string,bytes)")
#: `ReentrancyGuardReentrantCall()` of OpenZeppelin 5.0.2 `ReentrancyGuard` (the `nonReentrant` of `handleOps`).
REENTRANT_CALL = selector("ReentrancyGuardReentrantCall()")
TOPIC_BEFORE_EXECUTION = topic("BeforeExecution()")
TOPIC_DEPOSITED = topic("Deposited(address,uint256)")
TOPIC_ACCOUNT_DEPLOYED = topic("AccountDeployed(bytes32,address,address,address)")
TOPIC_USER_OPERATION_EVENT = topic("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
TOPIC_USER_OPERATION_REVERT_REASON = topic("UserOperationRevertReason(bytes32,address,uint256,bytes)")
REVERT_REASON_MAX_LEN = 2048
MAX_GAS_VALUE = (1 << 120) - 1
_LOW128 = (1 << 128) - 1
_SEQUENCE_BITS = 64
_SEQUENCE_MASK = (1 << _SEQUENCE_BITS) - 1
_VALIDATION_DEADLINE_SHIFT = 160
_VALIDATION_AFTER_SHIFT = 208
_UINT48 = (1 << 48) - 1
#: Word index of `actualGasUsed` in the data of `UserOperationEvent` (unmodelled).
USER_OP_EVENT_GAS_USED_WORD = 3
#: Words of the `innerHandleOp(bytes,UserOpInfo,bytes)` input after the selector whose values the model
#: does not have (interface §4.1): `UserOpInfo` is a static tuple encoded in place after the callData
#: offset (word 0), as `MemoryUserOp` (ten words), `userOpHash`, `prefund`, `contextOffset`, `preOpGas`.
#: `contextOffset` is a memory pointer and `preOpGas` the gas used by the validation plus
#: `preVerificationGas`; `prefund` is modelled (zero under zero fees).
_MEMORY_USER_OP_WORDS = 10
INNER_CONTEXT_OFFSET_WORD = 1 + _MEMORY_USER_OP_WORDS + 2
INNER_PRE_OP_GAS_WORD = INNER_CONTEXT_OFFSET_WORD + 1
INNER_UNMODELLED_WORDS: tuple[int, ...] = (INNER_CONTEXT_OFFSET_WORD, INNER_PRE_OP_GAS_WORD)


def _locate_inner_words() -> tuple[int, int]:
    """The word positions of `contextOffset` and `preOpGas`, found by encoding two marker values."""
    markers = (0xC0FFEE, 0xBEEF)
    memory_op = (consts.ZERO_ADDRESS, 0, 0, 0, 0, 0, 0, consts.ZERO_ADDRESS, 0, 0)
    info = (memory_op, consts.ZERO_WORD, 0, *markers)
    body = abi_encode(["bytes", _USER_OP_INFO, "bytes"], [b"", info, b""])
    found = [body.index(word(marker)) // consts.WORD_LENGTH for marker in markers]
    return found[0], found[1]


if _locate_inner_words() != INNER_UNMODELLED_WORDS:
    raise RuntimeError("the innerHandleOp layout disagrees with the declared unmodelled words")


def is_inner_handle_op(kind: str, sender: bytes, to: bytes, code_address: bytes, data: bytes) -> bool:
    """True for the EntryPoint's CALL to its own `innerHandleOp` (the frame with unmodelled input words)."""
    return (
        kind == "CALL"
        and sender == to == code_address == consts.ENTRYPOINT
        and data[: consts.SELECTOR_LENGTH] == EP_INNER_HANDLE_OP
    )


def _failed_op(index: int, reason: str) -> Revert:
    return Revert(FAILED_OP + abi_encode(["uint256", "string"], [index, reason]))


def _packed(raw: tuple[Any, ...]) -> digest.PackedUserOperation:
    return digest.PackedUserOperation(as_address(raw[0]), *raw[1:])


def _check_domain(op: digest.PackedUserOperation) -> None:
    """No paymaster, zero fees and gas values below 2^120 (interface §4.4)."""
    if op.paymaster_and_data:
        raise OracleModelError("paymaster outside the model")
    if int.from_bytes(op.gas_fees, "big"):
        raise OracleModelError("non-zero fees outside the model")
    limits = int.from_bytes(op.account_gas_limits, "big")
    for value in (limits >> 128, limits & _LOW128, op.pre_verification_gas):
        if value > MAX_GAS_VALUE:
            raise OracleModelError("gas value of 2^120 or more outside the model")


def _deposit(ex: Execution, address: bytes) -> tuple[Any, ...]:
    return ex.lookup(ex.account(consts.ENTRYPOINT).fixture["deposits"], address, "deposit holder")


def _add_deposit(ex: Execution, address: bytes, amount: int) -> int:
    deposits = ex.account(consts.ENTRYPOINT).fixture["deposits"]
    current = _deposit(ex, address)
    total = current[0] + amount
    if total > MAX_UINT256:
        raise OracleModelError("deposit overflow")
    deposits[address] = (total, *current[1:])
    return total


def _deposit_to(ex: Execution, ctx: CallContext, account: bytes) -> bytes:
    total = _add_deposit(ex, account, ctx.value)
    ex.emit(ctx, (TOPIC_DEPOSITED, address_word(account)), word(total))
    return b""


def _create_sender(ex: Execution, ctx: CallContext, index: int, op: digest.PackedUserOperation, op_hash: bytes) -> None:
    """`_createSenderIfNeeded`: AA10, AA13, AA14, AA15 and AccountDeployed."""
    if not op.init_code:
        return
    if ex.code_size(op.sender) != 0:
        raise _failed_op(index, "AA10 sender already constructed")
    data = SENDER_CREATOR_CREATE + abi_encode(["bytes"], [op.init_code])
    outcome = ex.call("CALL", ctx.address, consts.SENDER_CREATOR, 0, data)
    if not outcome.success or len(outcome.output) != consts.WORD_LENGTH:
        raise OracleModelError("the SenderCreator failed")
    created = outcome.output[consts.WORD_LENGTH - consts.ADDRESS_LENGTH :]
    if created == consts.ZERO_ADDRESS:
        raise _failed_op(index, "AA13 initCode failed or OOG")
    if created != op.sender:
        raise _failed_op(index, "AA14 initCode must return sender")
    if ex.code_size(created) == 0:
        raise _failed_op(index, "AA15 initCode must create sender")
    factory = op.init_code[: consts.ADDRESS_LENGTH]
    topics = (TOPIC_ACCOUNT_DEPLOYED, op_hash, address_word(op.sender))
    ex.emit(ctx, topics, abi_encode(["address", "address"], [factory, consts.ZERO_ADDRESS]))


def _validate(ex: Execution, ctx: CallContext, index: int, raw: tuple[Any, ...], op: digest.PackedUserOperation) -> int:
    """`_validatePrepayment` in the domain: creation, validateUserOp (AA23), nonce (AA25), deposit."""
    op_hash = digest.user_op_hash(op, ex.ctx.chain_id, consts.ENTRYPOINT)
    _create_sender(ex, ctx, index, op, op_hash)
    data = consts.ABI_VALIDATE_USER_OP + abi_encode([_OP, "bytes32", "uint256"], [raw, op_hash, 0])
    outcome = ex.call("CALL", ctx.address, op.sender, 0, data)
    if not outcome.success:
        reason = outcome.output[:REVERT_REASON_MAX_LEN]
        raise Revert(
            FAILED_OP_WITH_REVERT + abi_encode(["uint256", "string", "bytes"], [index, "AA23 reverted", reason])
        )
    if len(outcome.output) < consts.WORD_LENGTH:
        raise OracleModelError("validateUserOp returned less than one word")
    validation_data = int.from_bytes(outcome.output[: consts.WORD_LENGTH], "big")
    _deposit(ex, op.sender)
    nonces = ex.lookup(ex.account(consts.ENTRYPOINT).fixture["nonces"], op.sender, "nonce sender")
    key, sequence = op.nonce >> _SEQUENCE_BITS, op.nonce & _SEQUENCE_MASK
    current = ex.lookup(nonces, key, "nonce key")
    nonces[key] = current + 1
    if current != sequence:
        raise _failed_op(index, "AA25 invalid account nonce")
    return validation_data


def _check_validation_data(ex: Execution, index: int, validation_data: int) -> None:
    """`_validateAccountAndPaymasterValidationData` without aggregator: AA24, then AA22 (Helpers.sol)."""
    if validation_data == 0:
        return
    aggregator = validation_data & ((1 << 160) - 1)
    valid_until = (validation_data >> _VALIDATION_DEADLINE_SHIFT) & _UINT48
    valid_after = (validation_data >> _VALIDATION_AFTER_SHIFT) & _UINT48
    if valid_until == 0:
        valid_until = _UINT48
    if aggregator != 0:
        raise _failed_op(index, "AA24 signature error")
    if ex.ctx.timestamp > valid_until or ex.ctx.timestamp < valid_after:
        raise _failed_op(index, "AA22 expired or not due")


def _inner_input(raw: tuple[Any, ...], op: digest.PackedUserOperation, op_hash: bytes) -> bytes:
    """`innerHandleOp(callData, opInfo, context)` as `_executeUserOp` encodes it.

    The words `INNER_UNMODELLED_WORDS` (`contextOffset`, `preOpGas`) are written as zero.
    """
    call_data = op.call_data
    if len(call_data) >= consts.SELECTOR_LENGTH and call_data[: consts.SELECTOR_LENGTH] == EXECUTE_USER_OP:
        call_data = EXECUTE_USER_OP + abi_encode([_OP, "bytes32"], [raw, op_hash])
    limits = int.from_bytes(op.account_gas_limits, "big")
    memory_op = (
        op.sender,
        op.nonce,
        limits >> 128,
        limits & _LOW128,
        0,
        0,
        op.pre_verification_gas,
        consts.ZERO_ADDRESS,
        0,
        0,
    )
    info = (memory_op, op_hash, 0, 0, 0)
    return EP_INNER_HANDLE_OP + abi_encode(["bytes", _USER_OP_INFO, "bytes"], [call_data, info, b""])


def _inner_handle_op(ex: Execution, ctx: CallContext) -> bytes:
    """`innerHandleOp`: CALL the sender with callData; a failure is caught; then `_postExecution`."""
    if ctx.sender != consts.ENTRYPOINT:
        raise OracleModelError("innerHandleOp from outside the EntryPoint")
    call_data, info, _context = abi_args(ctx.data, ("bytes", _USER_OP_INFO, "bytes"))
    memory_op, op_hash = info[0], info[1]
    sender, nonce = as_address(memory_op[0]), memory_op[1]
    success, reason = True, b""
    if call_data:
        outcome = ex.call("CALL", ctx.address, sender, 0, call_data)
        if not outcome.success:
            success, reason = False, outcome.output[:REVERT_REASON_MAX_LEN]
            if reason:
                topics = (TOPIC_USER_OPERATION_REVERT_REASON, op_hash, address_word(sender))
                ex.emit(ctx, topics, abi_encode(["uint256", "bytes"], [nonce, reason]))
    _add_deposit(ex, sender, 0)
    topics = (TOPIC_USER_OPERATION_EVENT, op_hash, address_word(sender), address_word(consts.ZERO_ADDRESS))
    data = abi_encode(["uint256", "bool", "uint256", "uint256"], [nonce, success, 0, 0])
    ex.emit(ctx, topics, data, (USER_OP_EVENT_GAS_USED_WORD,))
    if ex.inner_outcomes is None:
        raise OracleModelError("innerHandleOp outside a running handleOps")
    ex.inner_outcomes.append((success, reason))
    return word(0)


def _run_bundle(
    ex: Execution,
    ctx: CallContext,
    raw_ops: Sequence[tuple[Any, ...]],
    ops: Sequence[digest.PackedUserOperation],
    hashes: Sequence[bytes],
    beneficiary: bytes,
    validated: list[bool],
) -> list[tuple[bool, bytes]]:
    """The body of `handleOps` under the guard: validation loop, execution loop, compensation."""
    outcomes: list[tuple[bool, bytes]] = []
    ex.inner_outcomes = outcomes
    for index, (raw, op) in enumerate(zip(raw_ops, ops, strict=True)):
        _check_validation_data(ex, index, _validate(ex, ctx, index, raw, op))
        validated[index] = True
    ex.emit(ctx, (TOPIC_BEFORE_EXECUTION,), b"")
    for raw, op, op_hash in zip(raw_ops, ops, hashes, strict=True):
        inner = _inner_input(raw, op, op_hash)
        outcome = ex.call("CALL", ctx.address, ctx.address, 0, inner, unmodelled_input_words=INNER_UNMODELLED_WORDS)
        if not outcome.success:
            raise OracleModelError("innerHandleOp reverted")
    if len(outcomes) != len(ops):
        raise OracleModelError("an innerHandleOp did not record its outcome")
    if beneficiary == consts.ZERO_ADDRESS:
        raise Revert(error_string("AA90 invalid beneficiary"))
    if not ex.call("CALL", ctx.address, beneficiary, 0, b"").success:
        raise Revert(error_string("AA91 failed send to beneficiary"))
    return outcomes


def _handle_ops(ex: Execution, ctx: CallContext) -> bytes:
    """`handleOps(ops, beneficiary)` in the restricted domain, at any call depth (interface §4.4).

    The `nonReentrant` guard (OpenZeppelin `ReentrancyGuard`) is ENTERED from the start of the
    frame until it returns or reverts: a call while it is ENTERED reverts with
    `ReentrancyGuardReentrantCall()` before any op is read. The per-op results of this call are
    recorded under its frame index, also when it reverts.
    """
    raw_ops, beneficiary = abi_args(ctx.data, (_OP + "[]", "address"))
    if ex.entrypoint_entered:
        raise Revert(REENTRANT_CALL)
    if ctx.static:
        raise OracleModelError("handleOps inside a STATICCALL")
    beneficiary = as_address(beneficiary)
    ops = [_packed(raw) for raw in raw_ops]
    for op in ops:
        _check_domain(op)
    hashes = [digest.user_op_hash(op, ex.ctx.chain_id, consts.ENTRYPOINT) for op in ops]
    validated = [False] * len(ops)
    ex.entrypoint_entered = True
    try:
        outcomes = _run_bundle(ex, ctx, raw_ops, ops, hashes, beneficiary, validated)
    except Revert:
        failed = (UserOpResult(i, h, validated[i], False, b"", 0, None) for i, h in enumerate(hashes))
        ex.handle_ops_results[ctx.frame_index] = tuple(failed)
        raise
    finally:
        ex.entrypoint_entered = False
        ex.inner_outcomes = None
    ex.handle_ops_results[ctx.frame_index] = tuple(
        UserOpResult(i, h, True, success, reason, 0, None)
        for i, (h, (success, reason)) in enumerate(zip(hashes, outcomes, strict=True))
    )
    return b""


def is_handle_ops(kind: str, code_address: bytes, data: bytes) -> bool:
    """True for a frame that runs the EntryPoint's `handleOps` (a `handleOps` frame of interface §4.1)."""
    return (
        kind in ("CALL", "STATICCALL")
        and code_address == consts.ENTRYPOINT
        and data[: consts.SELECTOR_LENGTH] == EP_HANDLE_OPS
    )


def handle_ops_calls(
    frames: Sequence[Frame], results: Mapping[int, tuple[UserOpResult, ...]]
) -> tuple[HandleOpsCall, ...]:
    """One `HandleOpsCall` per `handleOps` frame, in frame order; empty results when no op was read."""
    calls = tuple(
        HandleOpsCall(index, frame.status, results.get(index, ()))
        for index, frame in enumerate(frames)
        if is_handle_ops(frame.kind, frame.code_address, frame.input)
    )
    if set(results) - {call.frame_index for call in calls}:
        raise OracleModelError("handleOps results recorded for a frame that is not a handleOps call")
    return calls


def entrypoint_call(ex: Execution, ctx: CallContext) -> bytes:
    """EntryPoint v0.7: handleOps, depositTo, getNonce, balanceOf, receive and the inner self-call."""
    if not ctx.data:
        return _deposit_to(ex, ctx, ctx.sender)
    head = ctx.data[: consts.SELECTOR_LENGTH]
    if head == EP_DEPOSIT_TO:
        (account,) = abi_args(ctx.data, ("address",))
        return _deposit_to(ex, ctx, as_address(account))
    if head in (EP_HANDLE_OPS, EP_GET_NONCE, EP_BALANCE_OF, EP_INNER_HANDLE_OP):
        nonpayable(ctx)
    if head == EP_HANDLE_OPS:
        return _handle_ops(ex, ctx)
    if head == EP_INNER_HANDLE_OP:
        return _inner_handle_op(ex, ctx)
    if head == EP_GET_NONCE:
        sender, key = abi_args(ctx.data, ("address", "uint192"))
        nonces = ex.lookup(ex.account(consts.ENTRYPOINT).fixture["nonces"], as_address(sender), "nonce sender")
        return word(ex.lookup(nonces, key, "nonce key") | (key << _SEQUENCE_BITS))
    if head == EP_BALANCE_OF:
        (account,) = abi_args(ctx.data, ("address",))
        return word(_deposit(ex, as_address(account))[0])
    raise OracleModelError("EntryPoint path outside the model")
