"""The test world of the transaction model: values, strict readers, the call engine and `apply_action`.

A world (interface §4.1) is a finite declared domain: every address an action touches
is an `AccountEntry` of a closed list of kinds, and every map an action reads or
writes holds explicit entries. `apply_action(world, ctx, action, profile=...)` runs one
top-level transaction under the account semantics `profile` (`machine.Profile`, no
default) and returns an `ActionResult` with a new world; it never mutates its inputs,
and the result shares no mutable object with them.

The call engine runs every message call as a frame. A frame that reverts restores
the accounts (balances, nonces, code, storage and fixture state), removes its logs
and marks its storage writes as reverted. The account semantics live in `machine`,
the external contracts in `external`; this module dispatches to them by kind.

The readers `load_world`, `load_context` and `load_action` take decoded JSON values
and raise `VectorFormatError` with an RFC 6901 pointer relative to the given object.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, fields, replace
from typing import TYPE_CHECKING, Any

from eth_utils import keccak

from . import consts
from .errors import ErrorCode, GlauxError, OracleModelError, error_from_returndata, require_bytes, require_int
from .vectors import (
    _address,
    _array,
    _bool,
    _bytes,
    _enum,
    _fail,
    _JsonPath,
    _object,
    _string,
    _uint,
    _word,
    hex_bytes,
    hex_uint,
)

if TYPE_CHECKING:
    from .machine import Profile

# ---------------------------------------------------------------------------
# Kinds and fixed components.
# ---------------------------------------------------------------------------

#: The closed list of account kinds (interface §4.1).
KINDS: tuple[str, ...] = (
    "none",
    "eoa",
    "glaux_account",
    "glaux_impl",
    "glaux_entry",
    "nick",
    "entrypoint",
    "sender_creator",
    "p256_soft",
    "slh_verifier",
    "erc20",
    "erc721",
    "erc1155",
    "erc777",
    "router",
    "reverter",
    "caller",
    "module",
    "core_module",
    "glaux_cold",
    "glaux_checks",
)
#: Kinds without code.
CODELESS_KINDS: tuple[str, ...] = ("none", "eoa")
#: Components of a world, by Python name, and the kind each must have.
COMPONENT_KINDS: dict[str, str] = {
    "impl": "glaux_impl",
    "entry": "glaux_entry",
    "p256_soft": "p256_soft",
    "slh_verifier": "slh_verifier",
}
V050_COMPONENT_KINDS: dict[str, str] = {"cold": "glaux_cold", "checks": "glaux_checks"}

#: Canonical addresses every world declares, with their kinds.
FIXED_KINDS: dict[bytes, str] = {
    consts.ENTRYPOINT: "entrypoint",
    consts.SENDER_CREATOR: "sender_creator",
    consts.NICK: "nick",
}
#: Legacy fixtures use five words. Current accounts also declare the scheme pair and initial policy.
ACCOUNT_SLOTS: tuple[int, ...] = (
    consts.STATE_SLOT,
    consts.PQ_ROOT_SLOT,
    consts.MODULE_SLOT,
    consts.MODULE_HASH_SLOT,
    consts.PUBLISHED_SLOT,
)
V050_ACCOUNT_SLOTS = (*ACCOUNT_SLOTS, consts.PQ_SCHEME_SLOT, consts.PQ_SCHEME_HASH_SLOT)
V060_ACCOUNT_SLOTS = (*V050_ACCOUNT_SLOTS, consts.INIT_POLICY_SLOT)

#: Frame kinds and statuses.
FRAME_KINDS: tuple[str, ...] = ("CALL", "STATICCALL", "DELEGATECALL", "CREATE2")
STATUSES: tuple[str, ...] = ("success", "revert")
#: Words of the topic list of a log, at most.
MAX_TOPICS = 4
#: The EVM call depth limit (never reached by a modelled action).
MAX_DEPTH = 1024
_UNDECLARED = "UNDECLARED: "


# ---------------------------------------------------------------------------
# Values (interface §4.1).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AccountEntry:
    """One declared address with balance, nonce, code, modelled storage and fixture state."""

    kind: str
    balance: int
    nonce: int
    code_size: int
    code_hash: bytes
    storage: dict[int, int]
    fixture: dict[str, Any]
    runtime_code: bytes | None = None

    def runtime(self) -> bytes:
        """Runtime bytes needed by code-prefix and clone-layout predicates."""
        if self.runtime_code is not None:
            return self.runtime_code
        if self.kind == "glaux_account":
            return consts.clone_runtime(self.fixture["impl"])
        return b""


@dataclass(frozen=True)
class WorldState:
    """The pinned components and the declared accounts by address."""

    components: dict[str, bytes]
    accounts: dict[bytes, AccountEntry]


@dataclass(frozen=True)
class WorldContext:
    """Block context; `basefee` and `gasprice` must be zero (gas is not modelled)."""

    chain_id: int
    number: int
    timestamp: int
    basefee: int
    coinbase: bytes
    prevrandao: bytes
    gasprice: int


@dataclass(frozen=True)
class Action:
    """A top-level transaction from `sender` (also the origin); `gas` is recorded, never used."""

    sender: bytes
    to: bytes
    value: int
    data: bytes
    gas: int


@dataclass(frozen=True)
class Log:
    """A committed log; `unmodelled_words` index the zero data words the oracle does not model."""

    address: bytes
    topics: tuple[bytes, ...]
    data: bytes
    unmodelled_words: tuple[int, ...] = ()


@dataclass(frozen=True)
class Frame:
    """One message call or creation of the call tree, in pre-order.

    `sender`, `to`, `code_address` and `value` describe the execution context the frame
    opens: `msg.sender`, `address(this)`, the address whose code runs and `msg.value`.
    For a CALL `to == code_address`; for a DELEGATECALL `to` is the delegating account
    and `code_address` the delegate; for a CREATE2 `to` is the created address.

    `unmodelled_input_words` lists, in increasing order, the indices of the 32-byte words of
    `input` after the 4-byte selector (word `k` = `input[4 + 32k : 36 + 32k]`) whose value the
    oracle does not model: each is 32 zero bytes in `input`, and a comparator checks only that
    the word exists in the trace (interface §4.1, closed list: the two words of the
    `innerHandleOp` input, every other frame empty).
    """

    depth: int
    kind: str
    sender: bytes
    to: bytes
    code_address: bytes
    value: int
    input: bytes
    status: str
    output: bytes
    unmodelled_input_words: tuple[int, ...] = ()


@dataclass(frozen=True)
class Write:
    """An SSTORE to an account slot; `reverted` when its frame or an ancestor reverted."""

    frame_index: int
    address: bytes
    slot: int
    value: int
    reverted: bool


@dataclass(frozen=True)
class UserOpResult:
    """The outcome of one user operation of a `handleOps` call."""

    index: int
    user_op_hash: bytes
    validated: bool
    success: bool
    revert_reason: bytes
    actual_gas_cost: int
    actual_gas_used: int | None


@dataclass(frozen=True)
class HandleOpsCall:
    """One `handleOps` frame of the call tree: its index in `frames`, its status and the result of each op.

    `results` is empty when the call stopped before reading its ops (the reentrancy guard, a
    value sent to the non-payable function); for a call that reverted every op has
    `success = False` and an empty `revert_reason`, and `validated` only for the ops whose
    validation completed before the failure (interface §4.1).
    """

    frame_index: int
    status: str
    results: tuple[UserOpResult, ...]


@dataclass(frozen=True)
class ActionResult:
    """The outcome of `apply_action`: top-level status and output, new world, logs, frames, writes, user ops.

    `user_ops` holds one `HandleOpsCall` per `handleOps` frame, in frame order, at any depth.
    """

    status: str
    returndata: bytes
    world: WorldState
    events: tuple[Log, ...]
    frames: tuple[Frame, ...]
    writes: tuple[Write, ...]
    user_ops: tuple[HandleOpsCall, ...]


@dataclass(frozen=True)
class Worlds:
    """Two independent worlds `(state, context)` with distinct chain ids (interface §4.5)."""

    a: tuple[WorldState, WorldContext]
    b: tuple[WorldState, WorldContext]

    def __post_init__(self) -> None:
        """Distinct chain ids and no shared mutable object."""
        for pair in (self.a, self.b):
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise TypeError("a world is a (WorldState, WorldContext) pair")
            if type(pair[0]) is not WorldState or type(pair[1]) is not WorldContext:
                raise TypeError("a world is a (WorldState, WorldContext) pair")
        if self.a[1].chain_id == self.b[1].chain_id:
            raise ValueError("the two worlds need distinct chain ids")
        if _mutable_ids(self.a[0]) & _mutable_ids(self.b[0]):
            raise ValueError("the two worlds share a mutable object")

    def apply(self, name: str, action: Action, *, profile: Profile) -> tuple[Worlds, ActionResult]:
        """Apply `action` under `profile` to world `name` ("A" or "B"); the other world is carried over unchanged."""
        if name == "A":
            result = apply_action(self.a[0], self.a[1], action, profile=profile)
            return Worlds((result.world, self.a[1]), self.b), result
        if name == "B":
            result = apply_action(self.b[0], self.b[1], action, profile=profile)
            return Worlds(self.a, (result.world, self.b[1])), result
        raise ValueError(f"unknown world {name!r}")


def _mutable_ids(value: object) -> set[int]:
    """Identities of the dicts and lists reachable from `value`."""
    found: set[int] = set()
    if isinstance(value, dict):
        found.add(id(value))
        for child in value.values():
            found |= _mutable_ids(child)
    elif isinstance(value, (list, tuple)):
        if isinstance(value, list):
            found.add(id(value))
        for child in value:
            found |= _mutable_ids(child)
    elif isinstance(value, (AccountEntry, WorldState)):
        for field in fields(value):
            found |= _mutable_ids(getattr(value, field.name))
    return found


# ---------------------------------------------------------------------------
# Fixture schemas: the kind-specific state, its Python form and its JSON form.
# ---------------------------------------------------------------------------


class _Spec:
    """A value type of a fixture field."""

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        """Decode and validate a JSON value."""
        raise NotImplementedError

    def write(self, value: object) -> object:
        """Encode a Python value as JSON."""
        raise NotImplementedError


class _Uint(_Spec):
    def __init__(self, bits: int) -> None:
        self.bits = bits

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        return _uint(node, path, self.bits)

    def write(self, value: object) -> object:
        return hex_uint(require_int("value", value, self.bits))


class _Bytes(_Spec):
    def __init__(self, length: int | None = None) -> None:
        self.length = length

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        return _bytes(node, path, self.length)

    def write(self, value: object) -> object:
        return hex_bytes(require_bytes("value", value, self.length))


class _Bool(_Spec):
    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        return _bool(node, path)

    def write(self, value: object) -> object:
        if type(value) is not bool:
            raise TypeError(f"expected bool, not {type(value).__name__}")
        return value


class _Enum(_Spec):
    def __init__(self, values: tuple[str, ...]) -> None:
        self.values = values

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        return _enum(node, path, self.values)

    def write(self, value: object) -> object:
        if value not in self.values:
            raise ValueError(f"{value!r} is not one of {self.values}")
        return value


class _Holder(_Spec):
    """A map key that is an address of the declared domain."""

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        address = _address(node, path)
        if address not in declared:
            _fail("UNDECLARED_REF", path, "the address is not declared in the world")
        return address

    def write(self, value: object) -> object:
        return hex_bytes(require_bytes("address", value, consts.ADDRESS_LENGTH))


class _Deposit(_Spec):
    """EntryPoint `DepositInfo`: `(deposit, staked, stake, unstakeDelaySec, withdrawTime)`."""

    _PARTS: tuple[_Spec, ...] = (_Uint(256), _Bool(), _Uint(112), _Uint(32), _Uint(48))

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        items = _array(node, path)
        if len(items) != len(self._PARTS):
            _fail("INCONSISTENT", path, f"a deposit has {len(self._PARTS)} fields")
        return tuple(
            spec.read(item, (*path, index), declared) for index, (spec, item) in enumerate(zip(self._PARTS, items))
        )

    def write(self, value: object) -> object:
        if not isinstance(value, tuple) or len(value) != len(self._PARTS):
            raise TypeError("a deposit is a tuple of five fields")
        return [spec.write(item) for spec, item in zip(self._PARTS, value, strict=True)]


class _Map(_Spec):
    """A JSON object with typed keys (addresses or canonical integers) and typed values."""

    def __init__(self, key: _Spec, value: _Spec) -> None:
        self.key = key
        self.value = value

    def read(self, node: object, path: _JsonPath, declared: frozenset[bytes]) -> object:
        if type(node) is not dict:
            _fail("WRONG_TYPE", path, "expected an object")
        result: dict[object, object] = {}
        for raw_key, raw_value in node.items():
            key_path = (*path, raw_key)
            key = self.key.read(raw_key, key_path, declared)
            result[key] = self.value.read(raw_value, key_path, declared)
        return result

    def write(self, value: object) -> object:
        if not isinstance(value, dict):
            raise TypeError("a map is a dict")
        return {self.key.write(key): self.value.write(value[key]) for key in sorted(value)}


_U256 = _Uint(256)
_ADDRESS = _Bytes(consts.ADDRESS_LENGTH)
_HOLDER = _Holder()

_MODULE_FIXTURE = (
    ("behavior", "behavior", _Enum(("echo", "write", "revert"))),
    ("slot", "slot", _U256),
    ("value", "value", _U256),
    ("revert_data", "revertData", _Bytes()),
)

#: Fixture fields of each kind, in schema order: (Python name, JSON name, type).
FIXTURE_SCHEMAS: dict[str, tuple[tuple[str, str, _Spec], ...]] = {
    "none": (),
    "eoa": (),
    "glaux_account": (("impl", "impl", _ADDRESS),),
    "glaux_impl": (),
    "glaux_entry": (),
    "nick": (),
    "entrypoint": (
        ("deposits", "deposits", _Map(_HOLDER, _Deposit())),
        ("nonces", "nonces", _Map(_HOLDER, _Map(_Uint(192), _U256))),
    ),
    "sender_creator": (),
    "p256_soft": (),
    "slh_verifier": (),
    "erc20": (
        ("mode", "mode", _Enum(("revert", "false"))),
        ("balances", "balances", _Map(_HOLDER, _U256)),
        ("allowances", "allowances", _Map(_HOLDER, _Map(_HOLDER, _U256))),
    ),
    "erc721": (
        ("owners", "owners", _Map(_U256, _HOLDER)),
        ("approvals", "approvals", _Map(_U256, _HOLDER)),
        ("operators", "operators", _Map(_HOLDER, _Map(_HOLDER, _Bool()))),
    ),
    "erc1155": (
        ("balances", "balances", _Map(_U256, _Map(_HOLDER, _U256))),
        ("operators", "operators", _Map(_HOLDER, _Map(_HOLDER, _Bool()))),
    ),
    "erc777": (
        ("balances", "balances", _Map(_HOLDER, _U256)),
        ("implementers", "implementers", _Map(_HOLDER, _HOLDER)),
    ),
    "router": (),
    "reverter": (("revert_data", "revertData", _Bytes()),),
    "caller": (
        ("target", "target", _HOLDER),
        ("data", "data", _Bytes()),
        ("value", "value", _U256),
        ("mode", "mode", _Enum(("bubble", "catch"))),
    ),
    "module": _MODULE_FIXTURE,
    "core_module": (*_MODULE_FIXTURE, ("layout", "layout", _Bytes()), ("layout_revert", "layoutRevert", _Bool())),
    "glaux_cold": (),
    "glaux_checks": (),
}
if tuple(FIXTURE_SCHEMAS) != KINDS:
    raise RuntimeError("every kind needs exactly one fixture schema")

_COMPONENT_JSON: dict[str, str] = {
    "impl": "impl",
    "entry": "entry",
    "p256_soft": "p256Soft",
    "slh_verifier": "slhVerifier",
    "cold": "cold",
    "checks": "checks",
}
_ACCOUNT_FIELDS = ("kind", "balance", "nonce", "codeSize", "codeHash", "storage", "fixture")


# ---------------------------------------------------------------------------
# Strict readers (interface §5.1, §8).
# ---------------------------------------------------------------------------


def _read_storage(node: object, path: _JsonPath) -> dict[int, int]:
    """Slot → value, both canonical uint256."""
    if type(node) is not dict:
        _fail("WRONG_TYPE", path, "expected an object")
    storage: dict[int, int] = {}
    for raw_key, raw_value in node.items():
        key_path = (*path, raw_key)
        slot = _uint(raw_key, key_path, 256)
        storage[slot] = _uint(raw_value, key_path, 256)
    return storage


def _read_fixture(kind: str, node: object, path: _JsonPath, declared: frozenset[bytes]) -> dict[str, Any]:
    """The kind-specific fixture object, closed."""
    schema = FIXTURE_SCHEMAS[kind]
    value = _object(node, path, tuple(json_name for _, json_name, _ in schema))
    return {name: spec.read(value[json_name], (*path, json_name), declared) for name, json_name, spec in schema}


def _check_entry_consistency(entry: AccountEntry, components: dict[str, bytes], path: _JsonPath) -> None:
    """Derived fields of an account entry: code of the clone, of codeless kinds, of contracts."""
    if entry.runtime_code is not None and (
        entry.code_size != len(entry.runtime_code)
        or entry.code_hash != (consts.ZERO_WORD if entry.kind == "none" else keccak(entry.runtime_code))
    ):
        _fail("INCONSISTENT", (*path, "runtimeCode"), "runtime bytes must match codeSize and codeHash")
    if entry.kind == "none":
        for name, actual, zero in (
            ("balance", entry.balance, 0),
            ("nonce", entry.nonce, 0),
            ("codeSize", entry.code_size, 0),
            ("codeHash", entry.code_hash, consts.ZERO_WORD),
        ):
            if actual != zero:
                _fail("INCONSISTENT", (*path, name), "a non-existent account is empty")
    elif entry.kind == "eoa":
        if entry.code_size != 0:
            _fail("INCONSISTENT", (*path, "codeSize"), "an EOA has no code")
        if entry.code_hash != consts.EMPTY_CODE_HASH:
            _fail("INCONSISTENT", (*path, "codeHash"), "an EOA has the hash of empty code")
    elif entry.kind == "glaux_account":
        impl = entry.fixture["impl"]
        if impl != components["impl"]:
            _fail("INCONSISTENT", (*path, "fixture", "impl"), "a clone delegates to the declared implementation")
        if entry.code_size != consts.CLONE_RUNTIME_LENGTH:
            _fail("INCONSISTENT", (*path, "codeSize"), "the clone runtime has 52 bytes")
        if entry.code_hash != keccak(consts.clone_runtime(impl)):
            _fail("INCONSISTENT", (*path, "codeHash"), "the clone code hash is derived from its implementation")
    elif entry.code_size == 0:
        _fail("INCONSISTENT", (*path, "codeSize"), "a contract kind has code")
    if entry.kind != "glaux_account" and entry.storage:
        if not (
            entry.kind == "module"
            and entry.fixture["behavior"] == "write"
            and entry.storage.keys() == {entry.fixture["slot"]}
        ):
            _fail("INCONSISTENT", (*path, "storage"), "unexpected storage for this fixture")


def _read_account(node: object, path: _JsonPath, declared: frozenset[bytes]) -> AccountEntry:
    """One account entry, without the cross-entry checks."""
    value = _object(node, path, _ACCOUNT_FIELDS, optional=("runtimeCode",))
    kind = _enum(value["kind"], (*path, "kind"), KINDS)
    return AccountEntry(
        kind,
        _uint(value["balance"], (*path, "balance"), 256),
        _uint(value["nonce"], (*path, "nonce"), 256),
        _uint(value["codeSize"], (*path, "codeSize"), 256),
        _word(value["codeHash"], (*path, "codeHash")),
        _read_storage(value["storage"], (*path, "storage")),
        _read_fixture(kind, value["fixture"], (*path, "fixture"), declared),
        _bytes(value["runtimeCode"], (*path, "runtimeCode")) if "runtimeCode" in value else None,
    )


def read_world(node: object, path: _JsonPath = ()) -> WorldState:
    """Read a WorldState JSON object at `path` (pointers of errors are prefixed by it)."""
    value = _object(node, path, ("components", "accounts"))
    components_path = (*path, "components")
    base_keys = tuple(_COMPONENT_JSON[name] for name in COMPONENT_KINDS)
    extra_keys = tuple(_COMPONENT_JSON[name] for name in V050_COMPONENT_KINDS)
    raw_components = _object(value["components"], components_path, base_keys, optional=extra_keys)
    if any(key in raw_components for key in extra_keys) and not all(key in raw_components for key in extra_keys):
        _fail("INCONSISTENT", components_path, "cold and checks components must be declared together")
    components = {name: _address(raw_components[key], (*components_path, key))
                  for name, key in _COMPONENT_JSON.items() if key in raw_components}
    accounts_path = (*path, "accounts")
    raw_accounts = value["accounts"]
    if type(raw_accounts) is not dict:
        _fail("WRONG_TYPE", accounts_path, "expected an object")
    keys = {raw_key: _address(raw_key, (*accounts_path, raw_key)) for raw_key in raw_accounts}
    declared = frozenset(keys.values())
    accounts: dict[bytes, AccountEntry] = {}
    for raw_key, raw_entry in raw_accounts.items():
        accounts[keys[raw_key]] = _read_account(raw_entry, (*accounts_path, raw_key), declared)
    kinds = COMPONENT_KINDS | V050_COMPONENT_KINDS
    for name, address in components.items():
        key = _COMPONENT_JSON[name]
        if address not in accounts:
            _fail("UNDECLARED_REF", (*components_path, key), "the component is not declared in the accounts")
        if accounts[address].kind != kinds[name]:
            _fail("INCONSISTENT", (*components_path, key), f"the component must be a {kinds[name]}")
    for address, kind in FIXED_KINDS.items():
        if address not in accounts:
            _fail("UNDECLARED_REF", (*accounts_path, hex_bytes(address)), f"the world must declare the {kind}")
        if accounts[address].kind != kind:
            _fail("INCONSISTENT", (*accounts_path, hex_bytes(address), "kind"), f"this address is the {kind}")
    for raw_key, address in keys.items():
        _check_entry_consistency(accounts[address], components, (*accounts_path, raw_key))
    return WorldState(components, accounts)


def read_context(node: object, path: _JsonPath = ()) -> WorldContext:
    """Read a WorldContext JSON object at `path`."""
    value = _object(node, path, ("chainId", "number", "timestamp", "basefee", "coinbase", "prevrandao", "gasprice"))
    return WorldContext(
        _uint(value["chainId"], (*path, "chainId"), 256),
        _uint(value["number"], (*path, "number"), 256),
        _uint(value["timestamp"], (*path, "timestamp"), 256),
        _uint(value["basefee"], (*path, "basefee"), 256),
        _address(value["coinbase"], (*path, "coinbase")),
        _word(value["prevrandao"], (*path, "prevrandao")),
        _uint(value["gasprice"], (*path, "gasprice"), 256),
    )


def read_action(node: object, path: _JsonPath = ()) -> Action:
    """Read an Action JSON object (with its calldata) at `path`."""
    value = _object(node, path, ("sender", "to", "value", "data", "gas"))
    return Action(
        _address(value["sender"], (*path, "sender")),
        _address(value["to"], (*path, "to")),
        _uint(value["value"], (*path, "value"), 256),
        _bytes(value["data"], (*path, "data")),
        _uint(value["gas"], (*path, "gas"), 256),
    )


def load_world(obj: object) -> WorldState:
    """Strict reader of a WorldState JSON object; VectorFormatError on any defect."""
    return read_world(obj)


def load_context(obj: object) -> WorldContext:
    """Strict reader of a WorldContext JSON object; VectorFormatError on any defect."""
    return read_context(obj)


def load_action(obj: object) -> Action:
    """Strict reader of an Action JSON object; VectorFormatError on any defect."""
    return read_action(obj)


def check_declared(world: WorldState, address: bytes, path: _JsonPath) -> None:
    """UNDECLARED_REF when `address` is not an account of `world`."""
    if address not in world.accounts:
        _fail("UNDECLARED_REF", path, "the address is not declared in the world")


# ---------------------------------------------------------------------------
# Results: reader and writer of the `expected` object (interface §5.3).
# ---------------------------------------------------------------------------

_EXPECTED_FIELDS = ("status", "returndata", "error", "post", "events", "frames", "writes", "userOps")
_ERROR_NAMES = tuple(code.solidity_name for code in ErrorCode)


def _read_log(node: object, path: _JsonPath) -> None:
    value = _object(node, path, ("address", "topics", "data", "unmodelledWords"))
    _address(value["address"], (*path, "address"))
    topics = _array(value["topics"], (*path, "topics"))
    for index, topic in enumerate(topics):
        _word(topic, (*path, "topics", index))
    if len(topics) > MAX_TOPICS:
        _fail("INCONSISTENT", (*path, "topics"), "a log has at most four topics")
    data = _bytes(value["data"], (*path, "data"))
    words = _array(value["unmodelledWords"], (*path, "unmodelledWords"))
    for index, item in enumerate(words):
        position = _uint(item, (*path, "unmodelledWords", index), 256)
        start = position * consts.WORD_LENGTH
        if len(data) < start + consts.WORD_LENGTH or data[start : start + consts.WORD_LENGTH] != consts.ZERO_WORD:
            _fail("INCONSISTENT", (*path, "unmodelledWords", index), "an unmodelled word is a zero word of the data")


_FRAME_FIELDS = (
    "depth",
    "kind",
    "sender",
    "to",
    "codeAddress",
    "value",
    "input",
    "status",
    "output",
    "unmodelledInputWords",
)


def input_word(data: bytes, index: int) -> bytes | None:
    """Word `index` of a call input after its 4-byte selector, or None when the input is shorter."""
    start = consts.SELECTOR_LENGTH + index * consts.WORD_LENGTH
    if len(data) < start + consts.WORD_LENGTH:
        return None
    return data[start : start + consts.WORD_LENGTH]


def _read_frame(node: object, path: _JsonPath) -> None:
    value = _object(node, path, _FRAME_FIELDS)
    _uint(value["depth"], (*path, "depth"), 256)
    kind = _enum(value["kind"], (*path, "kind"), FRAME_KINDS)
    sender, to, code_address = (_address(value[name], (*path, name)) for name in ("sender", "to", "codeAddress"))
    _uint(value["value"], (*path, "value"), 256)
    data = _bytes(value["input"], (*path, "input"))
    _enum(value["status"], (*path, "status"), STATUSES)
    _bytes(value["output"], (*path, "output"))
    words_path = (*path, "unmodelledInputWords")
    items = _array(value["unmodelledInputWords"], words_path)
    positions = [_uint(item, (*words_path, index), 256) for index, item in enumerate(items)]
    for index, position in enumerate(positions):
        if index and position <= positions[index - 1]:
            _fail("INCONSISTENT", (*words_path, index), "the unmodelled input words are listed in increasing order")
        if input_word(data, position) != consts.ZERO_WORD:
            _fail("INCONSISTENT", (*words_path, index), "an unmodelled input word is a zero word of the input")
    from .external import INNER_UNMODELLED_WORDS, is_inner_handle_op

    closed = INNER_UNMODELLED_WORDS if is_inner_handle_op(kind, sender, to, code_address, data) else ()
    if tuple(positions) != closed:
        _fail("INCONSISTENT", words_path, "only the innerHandleOp frame lists its two unmodelled words")


def _read_write(node: object, path: _JsonPath, frame_count: int) -> None:
    value = _object(node, path, ("frameIndex", "address", "slot", "value", "reverted"))
    if _uint(value["frameIndex"], (*path, "frameIndex"), 256) >= frame_count:
        _fail("INCONSISTENT", (*path, "frameIndex"), "a write belongs to a listed frame")
    _address(value["address"], (*path, "address"))
    _uint(value["slot"], (*path, "slot"), 256)
    _uint(value["value"], (*path, "value"), 256)
    _bool(value["reverted"], (*path, "reverted"))


def _read_user_op(node: object, path: _JsonPath) -> None:
    value = _object(
        node,
        path,
        ("index", "userOpHash", "validated", "success", "revertReason", "actualGasCost", "actualGasUsed"),
    )
    _uint(value["index"], (*path, "index"), 256)
    _word(value["userOpHash"], (*path, "userOpHash"))
    _bool(value["validated"], (*path, "validated"))
    _bool(value["success"], (*path, "success"))
    _bytes(value["revertReason"], (*path, "revertReason"))
    _uint(value["actualGasCost"], (*path, "actualGasCost"), 256)
    if value["actualGasUsed"] is not None:
        _fail("WRONG_TYPE", (*path, "actualGasUsed"), "the gas used is unmodelled: null")


def _read_handle_ops_call(node: object, path: _JsonPath, frames: list[dict[str, Any]], previous: int | None) -> int:
    """One `{"frameIndex", "status", "results"}` object; returns its frame index.

    The frame index names a listed `handleOps` frame (CALL into the EntryPoint with the
    `handleOps` selector), after the previous call's frame; the status is that frame's status.
    """
    value = _object(node, path, ("frameIndex", "status", "results"))
    frame_index = _uint(value["frameIndex"], (*path, "frameIndex"), 256)
    status = _enum(value["status"], (*path, "status"), STATUSES)
    results = _array(value["results"], (*path, "results"))
    for index, item in enumerate(results):
        _read_user_op(item, (*path, "results", index))
    from .external import is_handle_ops

    if frame_index >= len(frames) or (previous is not None and frame_index <= previous):
        _fail("INCONSISTENT", (*path, "frameIndex"), "a handleOps call names a later listed frame")
    frame = frames[frame_index]
    data = bytes.fromhex(frame["input"][2:])
    code_address = bytes.fromhex(frame["codeAddress"][2:])
    if not is_handle_ops(frame["kind"], code_address, data):
        _fail("INCONSISTENT", (*path, "frameIndex"), "the named frame is not a handleOps call")
    if status != frame["status"]:
        _fail("INCONSISTENT", (*path, "status"), "the status of a handleOps call is its frame status")
    return frame_index


def read_expected(node: object, path: _JsonPath) -> dict[str, Any]:
    """Validate an `expected` object of `machine.tx` or of a sequence step; returns it unchanged."""
    value = _object(node, path, _EXPECTED_FIELDS)
    _enum(value["status"], (*path, "status"), STATUSES)
    returndata = _bytes(value["returndata"], (*path, "returndata"))
    error = value["error"]
    if error is not None:
        _enum(error, (*path, "error"), _ERROR_NAMES)
    code = error_from_returndata(returndata)
    if error != (None if code is None else code.solidity_name):
        _fail("INCONSISTENT", (*path, "error"), "the error is the custom error whose selector is the returndata")
    read_world(value["post"], (*path, "post"))
    for index, item in enumerate(_array(value["events"], (*path, "events"))):
        _read_log(item, (*path, "events", index))
    frames = _array(value["frames"], (*path, "frames"))
    for index, item in enumerate(frames):
        _read_frame(item, (*path, "frames", index))
    for index, item in enumerate(_array(value["writes"], (*path, "writes"))):
        _read_write(item, (*path, "writes", index), len(frames))
    previous: int | None = None
    listed = []
    for index, item in enumerate(_array(value["userOps"], (*path, "userOps"))):
        previous = _read_handle_ops_call(item, (*path, "userOps", index), frames, previous)
        listed.append(previous)
    from .external import is_handle_ops

    calls = [
        index
        for index, frame in enumerate(frames)
        if is_handle_ops(frame["kind"], bytes.fromhex(frame["codeAddress"][2:]), bytes.fromhex(frame["input"][2:]))
    ]
    if listed != calls:
        _fail("INCONSISTENT", (*path, "userOps"), "every handleOps frame has exactly one handleOps call")
    return value


# ---------------------------------------------------------------------------
# JSON writers (deterministic: every map is written in key order).
# ---------------------------------------------------------------------------


def world_to_json(world: WorldState) -> dict[str, Any]:
    """The WorldState JSON object (camelCase, maps sorted by key)."""
    accounts = {}
    for address in sorted(world.accounts):
        entry = world.accounts[address]
        schema = FIXTURE_SCHEMAS[entry.kind]
        accounts[hex_bytes(address)] = {
            "kind": entry.kind,
            "balance": hex_uint(entry.balance),
            "nonce": hex_uint(entry.nonce),
            "codeSize": hex_uint(entry.code_size),
            "codeHash": hex_bytes(entry.code_hash),
            "storage": {hex_uint(slot): hex_uint(entry.storage[slot]) for slot in sorted(entry.storage)},
            "fixture": {json_name: spec.write(entry.fixture[name]) for name, json_name, spec in schema},
        }
        if entry.runtime_code is not None:
            accounts[hex_bytes(address)]["runtimeCode"] = hex_bytes(entry.runtime_code)
    return {
        "components": {
            key: hex_bytes(world.components[name]) for name, key in _COMPONENT_JSON.items()
            if name in world.components
        },
        "accounts": accounts,
    }


def context_to_json(ctx: WorldContext) -> dict[str, Any]:
    """The WorldContext JSON object."""
    return {
        "chainId": hex_uint(ctx.chain_id),
        "number": hex_uint(ctx.number),
        "timestamp": hex_uint(ctx.timestamp),
        "basefee": hex_uint(ctx.basefee),
        "coinbase": hex_bytes(ctx.coinbase),
        "prevrandao": hex_bytes(ctx.prevrandao),
        "gasprice": hex_uint(ctx.gasprice),
    }


def action_to_json(action: Action) -> dict[str, Any]:
    """The Action JSON object (with its calldata)."""
    return {
        "sender": hex_bytes(action.sender),
        "to": hex_bytes(action.to),
        "value": hex_uint(action.value),
        "data": hex_bytes(action.data),
        "gas": hex_uint(action.gas),
    }


def result_to_json(result: ActionResult) -> dict[str, Any]:
    """The `expected` JSON object of an action result."""
    code = error_from_returndata(result.returndata)
    return {
        "status": result.status,
        "returndata": hex_bytes(result.returndata),
        "error": None if code is None else code.solidity_name,
        "post": world_to_json(result.world),
        "events": [
            {
                "address": hex_bytes(log.address),
                "topics": [hex_bytes(topic) for topic in log.topics],
                "data": hex_bytes(log.data),
                "unmodelledWords": [hex_uint(index) for index in log.unmodelled_words],
            }
            for log in result.events
        ],
        "frames": [
            {
                "depth": hex_uint(frame.depth),
                "kind": frame.kind,
                "sender": hex_bytes(frame.sender),
                "to": hex_bytes(frame.to),
                "codeAddress": hex_bytes(frame.code_address),
                "value": hex_uint(frame.value),
                "input": hex_bytes(frame.input),
                "status": frame.status,
                "output": hex_bytes(frame.output),
                "unmodelledInputWords": [hex_uint(index) for index in frame.unmodelled_input_words],
            }
            for frame in result.frames
        ],
        "writes": [
            {
                "frameIndex": hex_uint(write.frame_index),
                "address": hex_bytes(write.address),
                "slot": hex_uint(write.slot),
                "value": hex_uint(write.value),
                "reverted": write.reverted,
            }
            for write in result.writes
        ],
        "userOps": [
            {
                "frameIndex": hex_uint(call.frame_index),
                "status": call.status,
                "results": [
                    {
                        "index": hex_uint(op.index),
                        "userOpHash": hex_bytes(op.user_op_hash),
                        "validated": op.validated,
                        "success": op.success,
                        "revertReason": hex_bytes(op.revert_reason),
                        "actualGasCost": hex_uint(op.actual_gas_cost),
                        "actualGasUsed": None,
                    }
                    for op in call.results
                ],
            }
            for call in result.user_ops
        ],
    }


# ---------------------------------------------------------------------------
# The call engine.
# ---------------------------------------------------------------------------


class Revert(Exception):  # noqa: N818 - the EVM opcode name
    """The current frame ends with REVERT and `data` as its returndata."""

    def __init__(self, data: bytes = b"") -> None:
        """Record the revert data."""
        super().__init__(data.hex())
        self.data = data


def undeclared(what: str) -> OracleModelError:
    """The model error for an access outside the declared domain."""
    return OracleModelError(_UNDECLARED + what)


@dataclass(frozen=True)
class CallContext:
    """The execution context of a frame."""

    kind: str
    sender: bytes
    address: bytes
    code_address: bytes
    value: int
    data: bytes
    static: bool
    depth: int
    frame_index: int


@dataclass(frozen=True)
class CallOutcome:
    """Success flag and returndata of a sub-call, as the caller observes them."""

    success: bool
    output: bytes


#: A frame handler: runs the code of a frame, returns its output or raises Revert / GlauxError.
Handler = Callable[["Execution", CallContext], bytes]


def account_storage_word(entry: AccountEntry, address: bytes, slot: int) -> int:
    """Return a declared slot; an undeclared one is outside the model."""
    if slot not in entry.storage:
        raise undeclared(f"slot {slot:#x} of 0x{address.hex()}")
    return entry.storage[slot]


class Execution:
    """The mutable state of one transaction: working world, logs, frames, writes and user-op results."""

    def __init__(self, world: WorldState, ctx: WorldContext, origin: bytes, *, profile: Profile) -> None:
        """Start from a deep copy of `world`; nothing of the input is ever mutated.

        `profile` (`machine.Profile`, mandatory) is the account semantics of every frame of the transaction,
        nested and recursive frames included.
        """
        from .machine import Profile as profile_type

        if type(profile) is not profile_type:
            raise TypeError(f"profile must be a Profile, not {type(profile).__name__}")
        self.profile: Profile = profile
        self.state = deepcopy(world)
        self.ctx = ctx
        self.origin = origin
        #: The gas floor of each signed call, in issue order (`machine.call_gas_threshold` with the overhead of
        #: `machine.call_overhead`). The world counts no gas: an EVM comparator checks admission against it.
        self.call_floors: list[int] = []
        self.events: list[Log] = []
        self.frames: list[Frame | None] = []
        self._writes: list[list[Any]] = []
        #: The `nonReentrant` guard of the EntryPoint: ENTERED while a `handleOps` frame runs. It is not
        #: part of the world (NOT_ENTERED before and after every transaction, interface §4.4).
        self.entrypoint_entered = False
        #: (success, revert reason) of each `innerHandleOp` of the `handleOps` frame that is running.
        self.inner_outcomes: list[tuple[bool, bytes]] | None = None
        #: The per-op results of each `handleOps` frame that read its ops, by frame index.
        self.handle_ops_results: dict[int, tuple[UserOpResult, ...]] = {}
        self.depth = 0
        self.static = False

    # -- declared domain ----------------------------------------------------

    def account(self, address: bytes) -> AccountEntry:
        """The declared entry of `address`; OracleModelError when it is not declared."""
        entry = self.state.accounts.get(address)
        if entry is None:
            raise undeclared(f"address 0x{address.hex()}")
        return entry

    def set_account(self, address: bytes, entry: AccountEntry) -> None:
        """Replace the entry of a declared address."""
        self.account(address)
        self.state.accounts[address] = entry

    @staticmethod
    def lookup(mapping: Mapping[Any, Any], key: object, what: str) -> Any:
        """A declared map entry; OracleModelError when the key is not declared."""
        if key not in mapping:
            label = f"0x{key.hex()}" if isinstance(key, bytes) else repr(key)
            raise undeclared(f"{what} {label}")
        return mapping[key]

    def require_mutable(self, ctx: CallContext) -> None:
        """A forbidden opcode faults its frame before effects are recorded."""
        if ctx.static:
            from .machine import Profile

            if self.profile is Profile.V04:
                raise OracleModelError("state change inside a STATICCALL")
            raise Revert(b"")

    def code_size(self, address: bytes) -> int:
        """EXTCODESIZE."""
        return self.account(address).code_size

    def code_hash(self, address: bytes) -> bytes:
        """EXTCODEHASH (zero word for a non-existent account)."""
        return self.account(address).code_hash

    # -- storage and logs ---------------------------------------------------

    def sload(self, address: bytes, slot: int) -> int:
        """SLOAD of a declared account slot."""
        entry = self.account(address)
        if entry.kind != "glaux_account":
            raise OracleModelError(f"storage of a {entry.kind} is not modelled")
        return account_storage_word(entry, address, slot)

    def sstore(self, ctx: CallContext, slot: int, value: int) -> None:
        """SSTORE in the storage of `ctx.address`, recorded as a write of the current frame."""
        self.require_mutable(ctx)
        self.sload(ctx.address, slot)
        self.account(ctx.address).storage[slot] = value
        self._writes.append([ctx.frame_index, ctx.address, slot, value, False])

    def emit(self, ctx: CallContext, topics: tuple[bytes, ...], data: bytes, unmodelled: tuple[int, ...] = ()) -> None:
        """LOG from `ctx.address`."""
        self.require_mutable(ctx)
        self.events.append(Log(ctx.address, topics, data, unmodelled))

    # -- value --------------------------------------------------------------

    def credit(self, address: bytes, value: int) -> None:
        """Add value; a non-existent account becomes an EOA when it receives value."""
        entry = self.account(address)
        if value and entry.kind == "none":
            entry = replace(entry, kind="eoa", code_hash=consts.EMPTY_CODE_HASH)
        self.state.accounts[address] = replace(entry, balance=entry.balance + value)

    def debit(self, address: bytes, value: int) -> None:
        """Remove value (the caller has checked the balance)."""
        entry = self.account(address)
        if entry.balance < value:
            raise OracleModelError("debit above the balance")
        self.state.accounts[address] = replace(entry, balance=entry.balance - value)

    # -- frames ---------------------------------------------------------------

    def _snapshot(self) -> tuple[dict[bytes, AccountEntry], int, int]:
        return deepcopy(self.state.accounts), len(self.events), len(self._writes)

    def _restore(self, snapshot: tuple[dict[bytes, AccountEntry], int, int]) -> None:
        accounts, events, writes = snapshot
        self.state.accounts.clear()
        self.state.accounts.update(accounts)
        del self.events[events:]
        for record in self._writes[writes:]:
            record[4] = True

    def open_frame(self) -> int:
        """Reserve the pre-order index of a new frame."""
        self.frames.append(None)
        return len(self.frames) - 1

    def close_frame(self, index: int, frame: Frame) -> None:
        """Fill the frame reserved at `index`."""
        self.frames[index] = frame

    def call(
        self,
        kind: str,
        sender: bytes,
        to: bytes,
        value: int,
        data: bytes,
        *,
        code_address: bytes | None = None,
        static: bool = False,
        unmodelled_input_words: tuple[int, ...] = (),
    ) -> CallOutcome:
        """Run a CALL, STATICCALL or DELEGATECALL frame and return what the caller observes.

        For a DELEGATECALL, `sender` and `value` are the preserved `msg.sender` and `msg.value`,
        `to` the delegating address and `code_address` the delegate; no value moves.
        `unmodelled_input_words` marks the zero words of `data` the oracle writes in place of
        values it does not model (interface §4.1); they are recorded on the frame.
        """
        if kind not in ("CALL", "STATICCALL", "DELEGATECALL"):
            raise ValueError(f"unknown call kind {kind!r}")
        if self.depth >= MAX_DEPTH:
            raise OracleModelError("call depth limit")
        if list(unmodelled_input_words) != sorted(set(unmodelled_input_words)) or any(
            input_word(data, position) != consts.ZERO_WORD for position in unmodelled_input_words
        ):
            raise OracleModelError("unmodelled input words are increasing zero words of the input")
        self.account(to)
        code = to if code_address is None else code_address
        self.account(code)
        static = static or kind == "STATICCALL" or self.static
        if static and kind == "CALL" and value:
            from .machine import Profile

            if self.profile is Profile.V04:
                raise OracleModelError("value transfer inside a STATICCALL")
            raise Revert(b"")
        index = self.open_frame()
        depth = self.depth
        marks = tuple(unmodelled_input_words)
        if kind == "CALL" and value and self.account(sender).balance < value:
            self.close_frame(index, Frame(depth, kind, sender, to, code, value, data, "revert", b"", marks))
            return CallOutcome(False, b"")
        snapshot = self._snapshot()
        if kind == "CALL" and value:
            self.debit(sender, value)
            self.credit(to, value)
        ctx = CallContext(kind, sender, to, code, value, data, static, depth, index)
        outer_static = self.static
        self.depth += 1
        self.static = static
        try:
            output = _dispatch(self, ctx)
            success = True
        except Revert as revert:
            output, success = revert.data, False
        except GlauxError as error:
            output, success = error.code.selector, False
        finally:
            self.depth -= 1
            self.static = outer_static
        if not success:
            self._restore(snapshot)
        self.close_frame(index, Frame(depth, kind, sender, to, code, value, data, STATUSES[not success], output, marks))
        return CallOutcome(success, output)

    def create2(
        self, ctx: CallContext, target: bytes, init_code: bytes, value: int, created: AccountEntry, runtime: bytes
    ) -> bool:
        """CREATE2 from `ctx.address` at `target`: a frame, the creator nonce, the value and the new entry.

        The creation fails (no code, value kept by the creator) when the target already has code or a
        nonce; the init code of the model only returns its runtime, so it cannot fail otherwise.
        """
        self.require_mutable(ctx)
        creator = self.account(ctx.address)
        existing = self.account(target)
        self.state.accounts[ctx.address] = replace(creator, nonce=creator.nonce + 1)
        index = self.open_frame()
        depth = self.depth
        if existing.code_size > 0 or existing.nonce > 0 or self.account(ctx.address).balance < value:
            self.close_frame(
                index, Frame(depth, "CREATE2", ctx.address, target, target, value, init_code, "revert", b"")
            )
            return False
        self.debit(ctx.address, value)
        self.state.accounts[target] = replace(created, balance=existing.balance + value)
        self.close_frame(
            index, Frame(depth, "CREATE2", ctx.address, target, target, value, init_code, "success", runtime)
        )
        return True

    def writes(self) -> tuple[Write, ...]:
        """The recorded writes, in execution order."""
        return tuple(Write(*record) for record in self._writes)

    def frame_list(self) -> tuple[Frame, ...]:
        """The recorded frames, in pre-order."""
        if any(frame is None for frame in self.frames):
            raise OracleModelError("a frame did not complete")
        return tuple(frame for frame in self.frames if frame is not None)


def _handlers() -> dict[str, Handler]:
    """Frame handlers by kind of the called address."""
    from . import external, machine

    def account(ex: Execution, ctx: CallContext) -> bytes:
        """A clone frame runs under the profile of its execution."""
        return machine.account_call(ex, ctx, profile=ex.profile)

    return {
        "none": external.no_code,
        "eoa": external.no_code,
        "glaux_account": account,
        "glaux_entry": machine.entry_call,
        "nick": external.nick_call,
        "entrypoint": external.entrypoint_call,
        "sender_creator": external.sender_creator_call,
        "erc20": external.erc20_call,
        "erc721": external.erc721_call,
        "erc1155": external.erc1155_call,
        "erc777": external.erc777_call,
        "router": external.router_call,
        "reverter": external.reverter_call,
        "caller": external.caller_call,
        "module": external.module_call,
        "core_module": external.module_call,
        "glaux_cold": machine.cold_call,
        "glaux_checks": machine.checks_call,
        "glaux_impl": external.direct_component,
        "p256_soft": external.direct_component,
        "slh_verifier": external.slh_call,
    }


_HANDLERS: dict[str, Handler] = {}


def _dispatch(ex: Execution, ctx: CallContext) -> bytes:
    """Run the code of a frame."""
    if not _HANDLERS:
        _HANDLERS.update(_handlers())
    if ctx.kind == "DELEGATECALL":
        from . import external

        return external.delegate_call(ex, ctx)
    return _HANDLERS[ex.account(ctx.address).kind](ex, ctx)


# ---------------------------------------------------------------------------
# apply_action.
# ---------------------------------------------------------------------------


def _check_world(world: WorldState) -> None:
    """The structural preconditions the engine relies on."""
    if type(world) is not WorldState:
        raise TypeError(f"world must be a WorldState, not {type(world).__name__}")
    kinds = COMPONENT_KINDS | V050_COMPONENT_KINDS
    if set(world.components) not in (set(COMPONENT_KINDS), set(kinds)):
        raise OracleModelError("the world must name the base components and optionally cold and checks")
    for name, address in world.components.items():
        kind = kinds[name]
        entry = world.accounts.get(address)
        if entry is None or entry.kind != kind:
            raise OracleModelError(f"component {name} must be a declared {kind}")
    for address, kind in FIXED_KINDS.items():
        entry = world.accounts.get(address)
        if entry is None or entry.kind != kind:
            raise OracleModelError(f"0x{address.hex()} must be a declared {kind}")
    for address, entry in world.accounts.items():
        require_bytes("address", address, consts.ADDRESS_LENGTH)
        if type(entry) is not AccountEntry or entry.kind not in KINDS:
            raise OracleModelError(f"0x{address.hex()} has an unknown kind")


def apply_action(world: WorldState, ctx: WorldContext, action: Action, *, profile: Profile) -> ActionResult:
    """Run one top-level transaction under `profile` and return its result with a new world.

    The origin's EVM nonce grows by one whatever the outcome; every other effect of a
    reverted top-level frame is undone. Inputs outside the modelled domain (interface
    §4.6) raise OracleModelError and are never an outcome. `profile` (`machine.Profile`)
    has no default; any other value is a TypeError.
    """
    _check_world(world)
    if type(ctx) is not WorldContext:
        raise TypeError(f"ctx must be a WorldContext, not {type(ctx).__name__}")
    if type(action) is not Action:
        raise TypeError(f"action must be an Action, not {type(action).__name__}")
    if ctx.basefee != 0 or ctx.gasprice != 0:
        raise OracleModelError("gas is not modelled: basefee and gasprice must be zero")
    require_bytes("action.sender", action.sender, consts.ADDRESS_LENGTH)
    require_bytes("action.to", action.to, consts.ADDRESS_LENGTH)
    require_int("action.value", action.value, 256)
    require_bytes("action.data", action.data)
    require_int("action.gas", action.gas, 256)
    ex = Execution(world, ctx, action.sender, profile=profile)
    origin = ex.account(action.sender)
    ex.account(action.to)
    if origin.balance < action.value:
        raise OracleModelError("the origin cannot pay the transaction value")
    ex.state.accounts[action.sender] = replace(origin, nonce=origin.nonce + 1)
    outcome = ex.call("CALL", action.sender, action.to, action.value, action.data)
    frames = ex.frame_list()
    from .external import handle_ops_calls

    return ActionResult(
        STATUSES[not outcome.success],
        outcome.output,
        ex.state,
        tuple(ex.events),
        frames,
        ex.writes(),
        handle_ops_calls(frames, ex.handle_ops_results),
    )


def glaux_error(code: ErrorCode, detail: str = "") -> GlauxError:
    """A custom error of the account (shorthand used by the machine)."""
    return GlauxError(code, detail)


def string_of(node: object, path: _JsonPath) -> str:
    """A JSON string (re-export of the strict helper for the sequence reader)."""
    return _string(node, path)
