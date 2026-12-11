"""The account state machine: one check function per row, in the normative order of checks.

Rows INIT, ENTRY, CONFIG, UPDSPEND, EXEC4337, DECODE, VALIDATE and EIP-1271
follow the ordered rows of the spec (§5.8, §7.2-§7.4); SPEND keeps the order of the
earlier rows; PUBLISH follows the five ordered steps of spec §7.9; the four PQ rows
(PQCERT, MIGRA, PQSPEND, PQMOD) follow
interface §9, with the new-key proof step 3g of the certificates. Every `check_<row>(world,
ctx, account, calldata, value, sender)` reads the world, raises the `GlauxError` of the
first failing step and otherwise returns a `Plan`: the ordered effects (storage writes,
logs, calls, delegation) and the returndata, without applying them. Parsing is interleaved
with the checks exactly as the rows order them: a field is read (R1, R2) at the step that
names it, never by a whole-operation parser at entry.

Birth, reserve and certificate-key proofs and both legs of a PqPair verify a Pure SLH-DSA signature, with an
empty context, on the 32 bytes of the wrapped digest, in one STATICCALL to the `slh_verifier` component each
(`GlauxChecks._requireSlhProof`). The key-id and position checks come first and answer BadAuth; then a verifier
without code (the call succeeds with no word), a reverting verifier or an answer other than 0 or 1 is BadState,
and 0 is BadAuth.

Kinds 1 and 2 ask the P-256 precompile `0x100` first and the `p256_soft` component only when the precompile does
not accept (`GlauxVerify.p256`). A `p256_soft` without code answers no word, so its verdict is false: a P-256
rejection is BadAuth whatever the backends, but a P-256 acceptance then rests on the precompile alone, which the
model does not declare, and raises OracleModelError. Kinds 3 and 4 never reach `p256_soft`.

`account_call` and `entry_call` are the frame handlers of the call engine (`world`):
they dispatch by calldata (interface §4.2), apply the value rule of spec §5.10 and run
the plan in the frame of the account. The wrappers `validateUserOp` and
`isValidSignature` call the account itself (`decodeValidation`, `SEL_INIT`): those
self-calls are frames of their own (account to account, depth + 1), so their rows run
in `validate_call` and `erc1271_call` with the call engine.

Profile.SPEC models v0.6.0. The immutable upgrade port delegates activation and scheme classification to
the cold runtime. After activation the module record identifies the replacement core and the scheme record
preserves the PQ scheme. Delegated ERC-1271 goes through the checks contract's static relay.

Profile.V04 models the historical runtime and selector set. It keeps publication under LOCK, direct
delegated ERC-1271, and its original module return rules.

Each signed call of SPEND, UPDSPEND, PQSPEND and EXEC4337 (`RunCalls`, `GlauxAccount._runCalls`)
is issued only when the frame still holds `call_gas_threshold(minCallGas, overhead)` gas, or the
account frame reverts with BadState. The world has no gas counter: `RunCalls.gas_thresholds`,
`call_overhead`, `call_admitted` and `Execution.call_floors` state the rule for an EVM comparator.

The account frame takes an explicit profile, which all nested calls inherit.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import keccak

from . import consts, digest, pq_proofs, slh
from .commitment import check_commitment, commitment, create2_address, pq_root, slot_hash, with_commitment, x_value
from .encoding import (
    BirthSegment,
    Calls,
    CurveOpening,
    CurveSig,
    Execute4337,
    HashOpening,
    PqOpening,
    PqPair,
    PqSig,
    WrapperSignature,
    _read_birth_segment,
    _read_calls,
    _read_classical_birth,
    _read_curve_opening,
    _read_curve_sig,
    _read_entry_prefix,
    _read_execute4337,
    _read_hash_opening,
    _read_kind,
    _read_module_triple,
    _read_pq_opening,
    _read_pq_pair,
    _read_pq_proof,
    _read_pq_proof_list,
    _read_pq_set_module,
    _read_pq_spend,
    _read_upgrade,
    _read_upgrade_head,
    _read_upgrade_tag,
    _read_valid_until,
    _read_words,
    _read_wrapper_prefix,
    _Reader,
    _require_end,
    mask_positions,
    new_key_mask,
    reserve_mask,
)
from .errors import (
    ERC1271_FAIL,
    ERC1271_MAGIC,
    VALIDATION_FAILED,
    ErrorCode,
    GlauxError,
    OracleModelError,
    error_from_returndata,
)
from .external import SLH_VERIFY_PURE, SLH_VERIFY_TYPES, abi_args, address_word, as_address, word
from .signatures import verify
from .slh import pq_pair_verify
from .state import nonce, pack_module, unpack_module, update_nonce
from .world import AccountEntry, CallContext, Execution, Revert, WorldContext, WorldState, account_storage_word

# ---------------------------------------------------------------------------
# Profiles.
# ---------------------------------------------------------------------------


class Profile(Enum):
    """The semantics an entry of the account frame models (module docstring).

    No entry has a default: `plan_call`, `execute_plan`, `account_call`, `check_unknown`, `check_exec4337` and
    `world.Execution` take the profile as a mandatory keyword argument.
    """

    SPEC = "spec"
    V04 = "v04"


def _require_profile(profile: object) -> Profile:
    """The profile itself; TypeError for any other value, a string naming a profile included."""
    if type(profile) is not Profile:
        raise TypeError(f"profile must be a Profile, not {type(profile).__name__}")
    return profile


# ---------------------------------------------------------------------------
# The gas floor of a signed call (`GlauxAccount._runCalls`).
# ---------------------------------------------------------------------------

#: `GlauxAccount.CALL_OVERHEAD`: the gas `_runCalls` requires beyond the EIP-150 bound of each signed budget.
CALL_OVERHEAD = 39_456
#: `GlauxAccount.CALL_OVERHEAD_NEW_ACCOUNT`: the overhead of a value transfer to an account with neither balance nor
#: code. It replaces `CALL_OVERHEAD`, it is not added to it.
CALL_OVERHEAD_NEW_ACCOUNT = 250_000
#: `GlauxAccount.STEP_MAX`: the largest nonce or module-epoch step one module frame may make in MODE_PQ.
STEP_MAX = consts.MAX_STEP_PQ
_OVERHEADS = (CALL_OVERHEAD, CALL_OVERHEAD_NEW_ACCOUNT)
_MAX_CALL_GAS = (1 << 32) - 1


def call_gas_threshold(min_call_gas: int, overhead: int = CALL_OVERHEAD) -> int:
    """The least `gas()` at which `_runCalls` issues `call(m, ...)` for the signed budget `m`.

    `m + (m - 1) // 63` is the least `x` with `x - x // 64 >= m` (EIP-150), so the whole budget reaches the
    callee; `overhead` (`CALL_OVERHEAD`, or `CALL_OVERHEAD_NEW_ACCOUNT` from `call_overhead`) covers the cold
    accesses, the value transfer, the account creation and the local instructions. The codec admits only
    `1 <= m < 2**32`, so the on-chain `sub(m, 1)` never wraps.
    """
    if type(min_call_gas) is not int or not 1 <= min_call_gas <= _MAX_CALL_GAS:
        raise ValueError("minCallGas must be a positive uint32")
    if type(overhead) is not int or overhead not in _OVERHEADS:
        raise ValueError("overhead must be CALL_OVERHEAD or CALL_OVERHEAD_NEW_ACCOUNT")
    return overhead + min_call_gas + (min_call_gas - 1) // 63


def call_overhead(value: int, target_balance: int, target_code_size: int, *, profile: Profile) -> int:
    """The overhead `_runCalls` takes for one signed call, from the target as the call finds it.

    A value transfer to a target with neither balance nor code takes CALL_OVERHEAD_NEW_ACCOUNT.
    """
    _require_profile(profile)
    if value != 0 and target_balance == 0 and target_code_size == 0:
        return CALL_OVERHEAD_NEW_ACCOUNT
    return CALL_OVERHEAD


def call_admitted(gas_left: int, min_call_gas: int, overhead: int = CALL_OVERHEAD) -> bool:
    """True when a frame holding `gas_left` before a signed call issues it; False means BadState, before the call."""
    if type(gas_left) is not int or gas_left < 0:
        raise ValueError("gas_left must be a non-negative int")
    return gas_left >= call_gas_threshold(min_call_gas, overhead)


# ---------------------------------------------------------------------------
# The module frame (`GlauxAccount._moduleFrameFault`, Profile.V04).
# ---------------------------------------------------------------------------

#: The failure bits of `module_frame_fault`, one per rule.
FAULT_S1, FAULT_S2, FAULT_M1, FAULT_M2, FAULT_M3, FAULT_M4, FAULT_R1 = (1 << bit for bit in range(7))
_WORD_MASK = (1 << 256) - 1
_NONCE_MASK = (1 << consts.NONCE_BITS) - 1
_EPOCH_MASK = consts.EPOCH_MAX
_ADDRESS_MASK = (1 << 160) - 1
_MODULE_EPOCH_SHIFT = 160
_MODULE_HIGH_SHIFT = 192
_EMPTY_CODE_HASH_WORD = int.from_bytes(consts.EMPTY_CODE_HASH, "big")


def module_frame_fault_v04(
    before_state: int,
    after_state: int,
    before_word: int,
    expected_hash: int,
    after_word: int,
    after_hash: int,
    pq_root_word: int,
) -> int:
    """The rules a module frame broke on the core slots of an account in MODE_PQ, as `FAULT_*` bits; 0 when none.

    `before_word` and `expected_hash` are MODULE_SLOT and MODULE_HASH_SLOT before the delegation; the other words
    are read after it. The rules hold only when `before_state` has MODE_PQ set and UPGRADED clear; in any other
    state the answer is 0 and the protected-bit check of spec §5.10 stands alone.

    S1 only the nonce (bits 0-39) of the state word changes. S2 the nonce advances by at most `STEP_MAX`, modulo
    2^40. M1 bits 192-255 of the module word are zero. M2 the module epoch advances by at most `STEP_MAX`, modulo
    2^32. M3 an unchanged epoch keeps the module word and the code hash. M4 a changed epoch stores a valid module
    pair: zero address with zero hash, or a nonzero address with a hash other than zero and keccak256(""). R1 the
    PQ root is nonzero.
    """
    if before_state & (consts.MODE_PQ | consts.UPGRADED) != consts.MODE_PQ:
        return 0
    bad = 0
    if (before_state ^ after_state) & (_WORD_MASK ^ _NONCE_MASK):
        bad |= FAULT_S1
    if (after_state - before_state) & _NONCE_MASK > STEP_MAX:
        bad |= FAULT_S2
    if pq_root_word == 0:
        bad |= FAULT_R1
    return bad | _record_fault(before_word, expected_hash, after_word, after_hash)


def _record_fault(before_word: int, expected_hash: int, after_word: int, after_hash: int) -> int:
    bad = 0
    if after_word >> _MODULE_HIGH_SHIFT:
        bad |= FAULT_M1
    epoch_step = ((after_word >> _MODULE_EPOCH_SHIFT) - (before_word >> _MODULE_EPOCH_SHIFT)) & _EPOCH_MASK
    if epoch_step > STEP_MAX:
        bad |= FAULT_M2
    if epoch_step == 0:
        if after_word != before_word or after_hash != expected_hash:
            bad |= FAULT_M3
    else:
        no_module = after_word & _ADDRESS_MASK == 0
        if no_module != (after_hash == 0) or after_hash == _EMPTY_CODE_HASH_WORD:
            bad |= FAULT_M4
    return bad


@dataclass(frozen=True)
class ModuleFrame:
    """The eight core words checked across delegation."""

    st: int
    word: int
    code_hash: int
    scheme: int = 0
    scheme_hash: int = 0
    root: int = 0
    published: int = 0
    init_policy: int = 0


def module_frame_fault(before: ModuleFrame, after: ModuleFrame, *, scheme: bool = False) -> bool:
    """Compare all guarded words after returning from module code."""
    if before.st & consts.LOCK:
        return before != after
    if (before.word, before.code_hash, before.init_policy) != (after.word, after.code_hash, after.init_policy):
        return True
    delta = before.st ^ after.st
    if not before.st & consts.UPGRADED:
        return (
            (before.scheme, before.scheme_hash, before.root, before.published)
            != (after.scheme, after.scheme_hash, after.root, after.published)
            or bool(delta >> consts.NONCE_BITS) or not 0 <= after.st - before.st <= STEP_MAX
        )
    if delta & (_MODULE_RETURN_MASK | (before.st & consts.MODE_PQ)) or after.root == 0:
        return True
    if before.st & consts.MODE_PQ:
        if delta >> consts.NONCE_BITS or (after.st - before.st) & _NONCE_MASK > STEP_MAX:
            return True
    if scheme:
        return (before.scheme, before.scheme_hash, before.root, before.published) != (
            after.scheme, after.scheme_hash, after.root, after.published
        )
    return bool(_record_fault(before.scheme, before.scheme_hash, after.scheme, after.scheme_hash))


# ---------------------------------------------------------------------------
# Plans.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Store:
    """SSTORE `value` at `slot` of the account."""

    slot: int
    value: int


@dataclass(frozen=True)
class Emit:
    """A log of the account."""

    topics: tuple[bytes, ...]
    data: bytes


@dataclass(frozen=True)
class RunCalls:
    """The signed calls, each a CALL frame; a failed call reverts the account frame with its returndata.

    Before each call the frame must hold its floor, or it reverts with BadState before that call. The check is
    per call, on the gas left after the earlier calls; module, cold, checks, self and prefund calls forward
    `gas()` and have no such floor. EXEC4337 checks live mode flags before each call after the first.
    """

    calls: Calls
    stop_on_pq: bool = False

    @property
    def gas_thresholds(self) -> tuple[int, ...]:
        """`call_gas_threshold` of each signed budget with `CALL_OVERHEAD`, in call order.

        This is the floor of a call to an existing account or without value. A value transfer
        to an account with neither balance nor code takes `CALL_OVERHEAD_NEW_ACCOUNT` instead (`call_overhead`),
        which depends on the target as the call finds it: `Execution.call_floors` records each floor taken.
        """
        return tuple(call_gas_threshold(call.min_call_gas) for call in self.calls.calls)


@dataclass(frozen=True)
class Delegate:
    """Delegate original calldata or a scheme payload, then apply the frame guard."""

    module: bytes
    scheme: bool = False


@dataclass(frozen=True)
class UpgradePort:
    """Run the validated upgrade tag through the cold bridge."""

    tag: int


Effect = Store | Emit | RunCalls | Delegate | UpgradePort


@dataclass(frozen=True)
class Plan:
    """The effects of an accepted operation, in execution order, and its returndata."""

    effects: tuple[Effect, ...] = ()
    returndata: bytes = b""


@dataclass(frozen=True)
class EntryPlan:
    """ENTRY steps 1-2: the Entry prefix, the raw birth segment and the account calldata."""

    c: bytes
    birth_len: int
    segment: bytes
    account_data: bytes


@dataclass(frozen=True)
class ValidatePlan:
    """VALIDATE steps 1-2: `result` is the early validation data, or None when steps 3-8 run.

    `forward` is the delegation to the admissible module that serves the entry in place of the core: its raw
    result is the frame output, and `result` is the answer when no admissible module is installed.
    """

    result: int | None
    signature: bytes
    call_data: bytes
    op_hash: bytes
    missing: int
    st: int
    forward: Delegate | None = None


@dataclass(frozen=True)
class MessagePlan:
    """Native message inputs or a delegated validation route."""

    hash_value: bytes
    signature: bytes
    closed: bool = False
    forward: Delegate | None = None
    relay: bool = False


# ---------------------------------------------------------------------------
# Small helpers.
# ---------------------------------------------------------------------------

_GUARD_FLAGS = consts.LOCK | consts.MODE_PQ | consts.UPGRADED
_PQ_GUARD_FLAGS = consts.LOCK | consts.UPGRADED
_DECODE_GUARD_FLAGS = consts.MODE_PQ | consts.UPGRADED
_MODULE_RETURN_MASK = 0xFE00_0000_0000_0000  # Bits 57–63, including reserved bits (spec §5.10).
_MIN_UPDATE_BLOCKS, _MIN_PQ_CERT, _MIN_MIGRA_CERT, _MAX_CERTIFICATES = 1, 1, 0, 4
_UPDATE_NONCE_STEP = 1 << consts.UPDATE_NONCE_SHIFT
_MIN_NONZERO_KEY_IDS = 2
#: INIT step 3 and CONFIG step 8d: a reserve below this many non-zero positions has no PQ quorum.
_QUORUM = 2
_SECP_KINDS = (consts.KIND_SECP256K1_RAW, consts.KIND_SECP256K1_EIP712)
_SUPPORTED_INTERFACES = (consts.IFACE_165, consts.IFACE_721R, consts.IFACE_1155R)
#: The decodeValidation modes: 0 split, 1 verify ERC-4337, 2 verify ERC-1271.
MODE_SPLIT, MODE_USER_OP, MODE_MESSAGE = 0, 1, 2
_DECODE_TYPES = ("uint8", "bytes", "bytes", "bytes32")
_DECODE_RESULT = ("uint256", "uint256", "uint256")
_DEADLINE_SHIFT = 160
#: The closed list of view and pure entries (spec §5.10): a CALL with value reverts with empty data.
VIEW_SELECTORS: tuple[bytes, ...] = (
    consts.ABI_IS_VALID_SIGNATURE,
    consts.ABI_SUPPORTS_INTERFACE,
    consts.ABI_STATE,
    consts.ABI_MODULE,
    consts.ABI_INIT_HASH,
    consts.ABI_PQ_ROOT,
    consts.ABI_IS_PQ_MODE,
    consts.ABI_DECODE_VALIDATION,
    consts.ABI_TOKENS_RECEIVED,
)
_HOOKS = {
    consts.ABI_ON_721: (("address", "address", "uint256", "bytes"), consts.HOOK_721),
    consts.ABI_ON_1155: (("address", "address", "uint256", "uint256", "bytes"), consts.HOOK_1155),
    consts.ABI_ON_1155_BATCH: (("address", "address", "uint256[]", "uint256[]", "bytes"), consts.HOOK_1155_BATCH),
}
_TOKENS_RECEIVED_TYPES = ("address", "address", "address", "uint256", "bytes", "bytes")


def fail(code: ErrorCode, detail: str = "") -> GlauxError:
    """The custom error of a failed step."""
    return GlauxError(code, detail)


def _sload(world: WorldState, account: bytes, slot: int) -> int:
    entry = world.accounts.get(account)
    if entry is None or entry.kind != "glaux_account":
        raise OracleModelError(f"0x{account.hex()} is not a declared account")
    return account_storage_word(entry, account, slot)


def _root(world: WorldState, account: bytes) -> bytes:
    return _sload(world, account, consts.PQ_ROOT_SLOT).to_bytes(consts.WORD_LENGTH, "big")


def _init_hash(world: WorldState, account: bytes) -> bytes:
    return consts.init_hash(world.accounts[account].fixture["impl"])


def _commitment_holds(world: WorldState, account: bytes, st: int, c: bytes) -> bool:
    return check_commitment(st, c, account, _init_hash(world, account))


def _distinct(opening: CurveOpening) -> bool:
    """PD-03: kinds 1-2 compare the 64-byte point, 3-4 the address; a point and an address always differ."""
    return opening.key0 != opening.key1


def _component_has_code(world: WorldState, name: str) -> bool:
    """The component `name` has runtime code; an empty account answers a STATICCALL with success and no data."""
    entry = world.accounts.get(world.components.get(name, consts.ZERO_ADDRESS))
    return entry is not None and entry.kind == name and entry.code_size > 0


_P256_KINDS = (consts.KIND_P256_RAW, consts.KIND_P256_WEBAUTHN)


def _curve_verify(world: WorldState, kind: int, key: bytes, d: bytes, sig: CurveSig, account: bytes) -> bool:
    """`signatures.verify` with the backend rule of `GlauxVerify.p256` (module docstring).

    A rejection stands whatever the backends. A P-256 acceptance needs `p256_soft` code or the undeclared
    precompile `0x100`: without code it is outside the model.
    """
    valid = verify(kind, key, d, sig, account)
    if valid and kind in _P256_KINDS and not _component_has_code(world, "p256_soft"):
        raise OracleModelError("a P-256 acceptance without p256_soft code rests on the undeclared precompile 0x100")
    return valid


def _curve_pair(
    world: WorldState, account: bytes, opening: CurveOpening, ballot: digest.Ballot, sig0: CurveSig, sig1: CurveSig
) -> bool:
    """The two revealed keys vote on `ballot`, each bound to its own slot.

    A key of kinds 1 to 3 signs the `GlauxVote` of the operation digest; a kind-4 key signs the readable vote
    struct of the operation under the EIP-712 domain of the account.
    """
    i0, i1 = opening.i0, opening.i1
    vote0 = ballot.signed_word(account, opening.kind0, i0, opening.slot_hashes[i0])
    vote1 = ballot.signed_word(account, opening.kind1, i1, opening.slot_hashes[i1])
    return _curve_verify(world, opening.kind0, opening.key0, vote0, sig0, account) and _curve_verify(
        world, opening.kind1, opening.key1, vote1, sig1, account
    )


def _nonzero(ids: tuple[bytes, ...]) -> list[bytes]:
    return [value for value in ids if value != consts.ZERO_WORD]


def _distinct_nonzero(ids: tuple[bytes, ...]) -> bool:
    """No non-zero value appears at two positions."""
    nonzero = _nonzero(ids)
    return len(set(nonzero)) == len(nonzero)


def _two_distinct_nonzero(ids: tuple[bytes, ...]) -> bool:
    """At least two non-zero key ids and no duplicate non-zero entry."""
    return len(_nonzero(ids)) >= _MIN_NONZERO_KEY_IDS and _distinct_nonzero(ids)


def valid_module_pair(module: bytes, module_code_hash: bytes) -> bool:
    """Spec §6.5: zero module with zero hash, or a non-zero module with a hash other than zero and keccak("")."""
    if module == consts.ZERO_ADDRESS:
        return module_code_hash == consts.ZERO_WORD
    return module_code_hash not in (consts.ZERO_WORD, consts.EMPTY_CODE_HASH)


def valid_module_triple(module: bytes, code_hash: bytes, policy: bytes) -> bool:
    return valid_module_pair(module, code_hash) and (module != consts.ZERO_ADDRESS or policy == consts.ZERO_WORD)


def _module_writes(
    module: bytes, code_hash: bytes, policy: bytes, epoch: int, *, v04: bool = False
) -> tuple[Store, ...]:
    record = (
        Store(consts.MODULE_SLOT, pack_module(module, epoch)),
        Store(consts.MODULE_HASH_SLOT, int.from_bytes(code_hash, "big")),
    )
    if v04:
        return record
    return (*record, Store(consts.INIT_POLICY_SLOT, int.from_bytes(policy, "big")))


def _module_changed(module: bytes, code_hash: bytes, policy: bytes, epoch: int, *, v04: bool = False) -> Emit:
    if v04:
        data = abi_encode(["uint32", "address", "bytes32"], [epoch, module, code_hash])
        return Emit((consts.V04_TOPIC_MODULE_CHANGED,), data)
    data = abi_encode(["uint32", "address", "bytes32", "bytes32"], [epoch, module, code_hash, policy])
    return Emit((consts.TOPIC_MODULE_CHANGED,), data)


def _migrated(module: bytes, code_hash: bytes, policy: bytes, *, v04: bool = False) -> Emit:
    if v04:
        return Emit((consts.V04_TOPIC_MIGRATED,), abi_encode(["address", "bytes32"], [module, code_hash]))
    return Emit((consts.TOPIC_MIGRATED,), abi_encode(["address", "bytes32", "bytes32"], [module, code_hash, policy]))


def _executed(d: bytes) -> Emit:
    """`Executed(bytes32 indexed digest) anonymous`: LOG1 with the digest as its only topic."""
    return Emit((d,), b"")


def _configured(opening: HashOpening) -> Emit:
    padded = list(opening.slot_hashes) + [consts.ZERO_WORD] * (consts.PQ_SLOTS - opening.n)
    data = abi_encode(
        ["uint8", "bytes32[4]", "uint32", "bytes32[4]", "bytes32"],
        [opening.n, padded, opening.pq_epoch, list(opening.key_ids), opening.salt],
    )
    return Emit((consts.TOPIC_CONFIGURED,), data)


def _discover(slot_hash_word: bytes) -> Emit:
    """`Discover(bytes32 indexed slotHash)`: LOG2 with the slot hash as its second topic and empty data."""
    return Emit((consts.TOPIC_DISCOVER, slot_hash_word), b"")


def _pq_changed(epoch: int, key_ids: tuple[bytes, ...]) -> Emit:
    return Emit((consts.TOPIC_PQ_CHANGED,), abi_encode(["uint32", "bytes32[4]"], [epoch, list(key_ids)]))


def _spend_effects(st: int, calls: Calls, d: bytes) -> tuple[Effect, ...]:
    """Spend step 10: `(st + 1) | LOCK`, the calls, `st + 1`, `Executed(d)`."""
    return (
        Store(consts.STATE_SLOT, (st + 1) | consts.LOCK),
        RunCalls(calls),
        Store(consts.STATE_SLOT, st + 1),
        _executed(d),
    )


def _reader(calldata: bytes) -> _Reader:
    return _Reader(calldata, consts.SELECTOR_LENGTH)


def _slh_verify(world: WorldState, pk: bytes, d: bytes, sig: bytes) -> bool:
    """One STATICCALL to the SLH verifier (`GlauxChecks._requireSlhProof`); the caller has checked the key id.

    No code, a revert or an answer other than a boolean word is BadState; otherwise the verdict.
    """
    if not _component_has_code(world, "slh_verifier"):
        raise fail(ErrorCode.BAD_STATE, "the SLH verifier has no code")
    try:
        valid = slh.verify(pk, d, sig)
    except Revert as exc:
        raise fail(ErrorCode.BAD_STATE, "the SLH verifier reverted") from exc
    if type(valid) is not bool:
        raise fail(ErrorCode.BAD_STATE, "the SLH verifier answered other than 0 or 1")
    return valid


def _pq_pair(world: WorldState, d: bytes, key_ids: tuple[bytes, ...], pair: PqPair) -> bool:
    """`pq_pair_verify`: positions and key ids first (BadAuth), then leg a, then leg b on the SLH verifier."""

    def verify_signature(pk: bytes, message: bytes, sig: bytes) -> bool:
        return _slh_verify(world, pk, message, sig)

    return pq_pair_verify(d, key_ids, pair, verify_signature=verify_signature)


def _check_slh_proof(world: WorldState, pk: bytes, d: bytes, sig: bytes, step: str) -> None:
    """Verify possession over the 32-byte family digest with the empty context."""
    if not _slh_verify(world, pk, d, sig):
        raise fail(ErrorCode.BAD_AUTH, f"{step}: proof")


# ---------------------------------------------------------------------------
# INIT, SPEND, CONFIG, UPDSPEND, PUBLISH, EXEC4337.
# ---------------------------------------------------------------------------


def _birth_semantics(world: WorldState, account: bytes, segment: BirthSegment) -> None:
    """INIT steps 3-7 on a parsed BirthSegment (spec §5.8)."""
    opening = segment.opening
    nonzero = _nonzero(opening.key_ids)
    if opening.salt != consts.ZERO_WORD or opening.pq_epoch != (1 if nonzero else 0):
        raise fail(ErrorCode.BAD_CONFIG, "INIT 3: salt and epoch")
    if opening.n == 0 and (len(nonzero) < 2 or not valid_module_triple(
        segment.initial_module, segment.initial_module_code_hash, segment.init_policy_hash
    )):
        raise fail(ErrorCode.BAD_CONFIG, "native birth reserve or module")
    if len(set(nonzero)) != len(nonzero):
        raise fail(ErrorCode.BAD_CONFIG, "INIT 3: duplicate key ids")
    if create2_address(opening.c, _init_hash(world, account)) != account:
        raise fail(ErrorCode.BAD_CONFIG, "INIT 4: the birth commitment is not this address")
    proofs = segment.curve_proofs
    for position, proof in enumerate(proofs):
        if proof.kind in _SECP_KINDS and proof.key == consts.ZERO_ADDRESS:
            raise fail(ErrorCode.BAD_CONFIG, f"INIT 5: zero address at slot {position}")
        if proof.slot_hash != opening.slot_hashes[position]:
            raise fail(ErrorCode.BAD_CONFIG, f"INIT 5: slot hash of slot {position}")
    for first in range(len(proofs)):
        for second in range(first + 1, len(proofs)):
            if proofs[first].key == proofs[second].key:
                raise fail(ErrorCode.DUPLICATE, f"INIT 5: slots {first} and {second} hold the same key")
    for position, proof in enumerate(proofs):
        struct_hash, d = digest.birth_digest(account, opening.c, position, opening.slot_hashes[position])
        signed = digest.signed_word(proof.kind, d, struct_hash)
        if not _curve_verify(world, proof.kind, proof.key, signed, proof.sig, account):
            raise fail(ErrorCode.BAD_AUTH, f"INIT 6: birth signature of slot {position}")
    for proof in segment.pq_proofs:
        key_id = opening.key_ids[proof.index]
        if keccak(proof.pk) != key_id:
            raise fail(ErrorCode.BAD_AUTH, f"INIT 7: key id of position {proof.index}")
        d = pq_proofs.birthpq_digest(account, opening.c, proof.index, key_id)
        _check_slh_proof(world, proof.pk, d, proof.sig, f"INIT 7: position {proof.index}")


def check_init(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> Plan:
    """INIT (`SEL_INIT ‖ BirthSegment`): `Configured`, then one `Discover` per active slot in ascending order."""
    if _sload(world, account, consts.STATE_SLOT) != 0:
        raise fail(ErrorCode.BAD_STATE, "INIT 1: already initialised")
    reader = _reader(calldata)
    segment = _read_birth_segment(reader, v04=profile is Profile.V04)
    _require_end(reader)
    _birth_semantics(world, account, segment)
    opening = segment.opening
    if opening.n == 0:
        module, code_hash, policy = segment.initial_module, segment.initial_module_code_hash, segment.init_policy_hash
        return Plan((
            Store(consts.PQ_ROOT_SLOT, int.from_bytes(opening.pq_root, "big")),
            Store(consts.STATE_SLOT, consts.ANCHORED | consts.MODE_PQ),
            *_module_writes(module, code_hash, policy, int(module != consts.ZERO_ADDRESS)),
            _configured(opening),
            _migrated(module, code_hash, policy),
        ))
    return Plan(
        (
            Store(consts.PQ_ROOT_SLOT, int.from_bytes(opening.pq_root, "big")),
            Store(consts.STATE_SLOT, with_commitment(consts.ANCHORED, opening.c)),
            _configured(opening),
            *(_discover(opening.slot_hashes[i]) for i in range(opening.n)),
        )
    )


def _spend_steps(world: WorldState, ctx: WorldContext, account: bytes, reader: _Reader, st: int) -> tuple[Calls, bytes]:
    """SPEND steps 3-9 on `st`; returns the calls and the digest."""
    valid_until = _read_valid_until(reader).valid_until
    if valid_until == 0 or ctx.timestamp > valid_until:
        raise fail(ErrorCode.EXPIRED, "SPEND 3")
    opening = _read_curve_opening(reader)
    if not _commitment_holds(world, account, st, opening.c):
        raise fail(ErrorCode.BAD_CONFIG, "SPEND 4: commitment")
    sig0 = _read_curve_sig(reader, opening.kind0)
    sig1 = _read_curve_sig(reader, opening.kind1)
    calls = _read_calls(reader)
    _require_end(reader)
    current = nonce(st)
    if current >= consts.MAX_NONCE:
        raise fail(ErrorCode.OVERFLOW, "SPEND 7: nonce")
    if not _distinct(opening):
        raise fail(ErrorCode.BAD_AUTH, "SPEND 8: revealed keys are equal")
    ballot = digest.spend_ballot(account, ctx.chain_id, current, valid_until, digest.calls_hash(calls))
    if not _curve_pair(world, account, opening, ballot, sig0, sig1):
        raise fail(ErrorCode.BAD_AUTH, "SPEND 9: signatures")
    return calls, ballot.d


def check_spend(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    """SPEND (`SEL_SPEND`)."""
    st = _sload(world, account, consts.STATE_SLOT)
    if not st & consts.ANCHORED:
        raise fail(ErrorCode.BAD_STATE, "SPEND 1")
    if st & _GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, "SPEND 2")
    calls, d = _spend_steps(world, ctx, account, _reader(calldata), st)
    return Plan(_spend_effects(st, calls, d))


def _config_guard(st: int) -> None:
    """CONFIG steps 1-2."""
    if st & _GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, "CONFIG 1")
    if not st & consts.ANCHORED:
        raise fail(ErrorCode.BAD_STATE, "CONFIG 2")


@dataclass(frozen=True)
class _Reserve:
    """INIT_RESERVE after CONFIG step 8: the new epoch, W, the additions A and the new root."""

    epoch: int
    key_ids: tuple[bytes, ...]
    additions: int
    root: bytes


def _reserve_step(reader: _Reader, block_root: bytes) -> _Reserve:
    """CONFIG step 8 (R1-c): the old opening V, the new vector W and their relation (8a-8g)."""
    old = _read_pq_opening(reader)
    new_key_ids = _read_words(reader, consts.PQ_SLOTS, "newKeyId")
    if old.pq_root != block_root:
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 8c: old opening")
    if not _distinct_nonzero(old.key_ids) or len(_nonzero(old.key_ids)) >= _QUORUM:
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 8d: old vector")
    for position, (old_id, new_id) in enumerate(zip(old.key_ids, new_key_ids, strict=True)):
        if old_id != consts.ZERO_WORD and new_id != old_id:
            raise fail(ErrorCode.BAD_CONFIG, f"CONFIG 8e: position {position} changed")
    additions = reserve_mask(old.key_ids, new_key_ids)
    if not additions or not _distinct_nonzero(new_key_ids):
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 8f: additions")
    if old.pq_epoch >= consts.MAX_PQ_EPOCH:
        raise fail(ErrorCode.OVERFLOW, "CONFIG 8g: epoch")
    epoch = old.pq_epoch + 1
    return _Reserve(epoch, new_key_ids, additions, pq_root(epoch, new_key_ids))


def _reserve_proofs(
    world: WorldState, account: bytes, d: bytes, block_root: bytes, reserve: _Reserve, proofs: tuple[PqSig, ...]
) -> None:
    """CONFIG step 12b: for each addition in increasing order, the key id, then the proof."""
    for position, proof in zip(mask_positions(reserve.additions), proofs, strict=True):
        key_id = reserve.key_ids[position]
        if keccak(proof.pk) != key_id:
            raise fail(ErrorCode.BAD_AUTH, f"CONFIG 12b: key id of position {position}")
        dk = pq_proofs.pqreservekey_digest(account, d, block_root, reserve.root, position, key_id)
        _check_slh_proof(world, proof.pk, dk, proof.sig, f"CONFIG 12b: position {position}")


@dataclass(frozen=True)
class _Update:
    st: int
    root: bytes
    effects: tuple[Effect, ...]


def _apply_update(
    world: WorldState, account: bytes, reader: _Reader, st: int, current_root: bytes, *, allow_module: bool
) -> _Update:
    """CONFIG steps 3-12b on the staged state and root (`applyUpdate`, spec §7.4)."""
    opening = _read_curve_opening(reader)
    if not _commitment_holds(world, account, st, opening.c):
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 3: commitment")
    sig0 = _read_curve_sig(reader, opening.kind0)
    sig1 = _read_curve_sig(reader, opening.kind1)
    op = reader.uint(1, "op")
    if op == consts.OP_SET_MODULE and not allow_module:
        raise fail(ErrorCode.BAD_ENCODING, "SET_MODULE requires standalone CONFIG")
    if op not in consts.OPS:
        raise fail(ErrorCode.BAD_ENCODING, "CONFIG 4: op")
    index = reader.uint(1, "index")
    root_field = reader.take(consts.WORD_LENGTH, "pqRoot")
    old_salt = reader.take(consts.WORD_LENGTH, "oldSalt")
    new_salt = reader.take(consts.WORD_LENGTH, "newSalt")
    if x_value(root_field, old_salt) != opening.x:
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 5: X")
    if root_field != current_root:
        raise fail(ErrorCode.BAD_CONFIG, "CONFIG 6: root")
    n = opening.n
    if op == consts.OP_REPLACE:
        valid_index, new_n = index < n, n
    elif op == consts.OP_ADD:
        valid_index, new_n = n == 3 and index == 3, 4
    elif op == consts.OP_REMOVE:
        valid_index, new_n = n == 4 and index == 3, 3
    else:
        valid_index, new_n = index == 0, n
    if not valid_index:
        raise fail(ErrorCode.BAD_ENCODING, "CONFIG 7: index")
    hashes = list(opening.slot_hashes) + [consts.ZERO_WORD] * (consts.PQ_SLOTS - n)
    new_root = root_field
    new_kind, new_key, possession = 0, b"", None
    reserve: _Reserve | None = None
    module_record = None
    if op == consts.OP_SET_MODULE:
        module_record = _read_module_triple(reader)
        _require_end(reader)
        if not valid_module_triple(*module_record):
            raise fail(ErrorCode.BAD_CONFIG, "CONFIG: invalid module record")
        subject = keccak(b"".join(module_record))
    elif op == consts.OP_INIT_RESERVE:
        reserve = _reserve_step(reader, root_field)
        new_root = reserve.root
        subject = new_root
    elif op in (consts.OP_REPLACE, consts.OP_ADD):
        new_kind = _read_kind(reader, "newKind")
        new_key = reader.take(consts.key_length(new_kind), "newKey")
        possession = _read_curve_sig(reader, new_kind)
        if new_kind in _SECP_KINDS and new_key == consts.ZERO_ADDRESS:
            raise fail(ErrorCode.BAD_CONFIG, "CONFIG 9: zero address key")
        new_hash = slot_hash(new_kind, new_key)
        twin_kind = {1: 2, 2: 1, 3: 4, 4: 3}[new_kind]
        twin_hash = slot_hash(twin_kind, new_key)
        if any(hashes[k] in (new_hash, twin_hash) for k in range(new_n) if k != index):
            raise fail(ErrorCode.DUPLICATE, "CONFIG 9")
        hashes[index] = new_hash
        subject = new_hash
    else:
        hashes[3] = consts.ZERO_WORD
        subject = consts.ZERO_WORD
    current_update = update_nonce(st)
    if current_update >= consts.MAX_UPDATE_NONCE:
        raise fail(ErrorCode.OVERFLOW, "CONFIG 10: update nonce")
    next_update = current_update + 1
    proofs: tuple[PqSig, ...] = ()
    if reserve is not None:
        proofs = _read_pq_proof_list(reader, reserve.additions)
    if not _distinct(opening):
        raise fail(ErrorCode.BAD_AUTH, "CONFIG 11: revealed keys are equal")
    if reserve is not None:
        # A kind-4 voter of INIT_RESERVE signs the vector it installs; `root_field` is the root before the block.
        ballot = digest.reserve_config_ballot(
            account, next_update, root_field, reserve.epoch, reserve.key_ids, reserve.root, new_salt
        )
    elif module_record is not None:
        ballot = digest.module_config_ballot(account, next_update, *module_record, new_salt)
    else:
        ballot = digest.config_ballot(account, next_update, op, index, subject, new_salt)
    d = ballot.d
    if not _curve_pair(world, account, opening, ballot, sig0, sig1):
        raise fail(ErrorCode.BAD_AUTH, "CONFIG 11: signatures")
    if possession is not None:
        # The candidate signs the change itself: the account digest, or `GlauxConfig` as typed data for kind 4.
        change = digest.config_struct_hash(next_update, op, index, subject, new_salt)
        signed = digest.signed_word(new_kind, d, change)
        if not _curve_verify(world, new_kind, new_key, signed, possession, account):
            raise fail(ErrorCode.BAD_AUTH, "CONFIG 12: possession")
    if reserve is not None:
        _reserve_proofs(world, account, d, root_field, reserve, proofs)
    new_c = commitment(new_n, hashes[:new_n], x_value(new_root, new_salt))
    key_changed = abi_encode(
        ["uint16", "uint8", "uint8", "bytes32", "bytes32"], [next_update, op, index, subject, new_salt]
    )
    events: tuple[Effect, ...] = () if reserve is None else (_pq_changed(reserve.epoch, reserve.key_ids),)
    if module_record is not None:
        _, old_epoch = unpack_module(_sload(world, account, consts.MODULE_SLOT))
        next_epoch = (old_epoch + 1) & consts.MAX_MODULE_EPOCH
        events = (*_module_writes(*module_record, next_epoch), _module_changed(*module_record, next_epoch))
    events += (Emit((consts.TOPIC_KEY_CHANGED,), key_changed),)
    if op in (consts.OP_REPLACE, consts.OP_ADD):
        # The new slot hash follows KeyChanged at once. REMOVE (zero subject) and INIT_RESERVE emit none.
        events += (_discover(subject),)
    return _Update(with_commitment(st + _UPDATE_NONCE_STEP, new_c), new_root, events)


def check_config(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> Plan:
    """CONFIG (`SEL_CONFIG`, body UpdateBlock from offset 4)."""
    st = _sload(world, account, consts.STATE_SLOT)
    _config_guard(st)
    current_root = _root(world, account)
    reader = _reader(calldata)
    update = _apply_update(world, account, reader, st, current_root, allow_module=profile is Profile.SPEC)
    _require_end(reader)
    writes: tuple[Effect, ...] = (Store(consts.STATE_SLOT, update.st),)
    if update.root != current_root:
        writes += (Store(consts.PQ_ROOT_SLOT, int.from_bytes(update.root, "big")),)
    return Plan((*writes, *update.effects))


def check_update_spend(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    """UPDSPEND (`SEL_UPDATE_SPEND`): each block on the root and state left by the previous one."""
    st = _sload(world, account, consts.STATE_SLOT)
    _config_guard(st)
    reader = _reader(calldata)
    k = reader.uint(1, "k")
    if not _MIN_UPDATE_BLOCKS <= k <= consts.MAX_UPDATE_BLOCKS:
        raise fail(ErrorCode.BAD_ENCODING, "UPDSPEND 2: k")
    saved_root = _root(world, account)
    root = saved_root
    events: tuple[Effect, ...] = ()
    for _ in range(k):
        update = _apply_update(world, account, reader, st, root, allow_module=False)
        st, root = update.st, update.root
        events += update.effects
    calls, d = _spend_steps(world, ctx, account, reader, st)
    writes: tuple[Effect, ...] = ()
    if root != saved_root:
        writes = (Store(consts.PQ_ROOT_SLOT, int.from_bytes(root, "big")),)
    return Plan((*events, *writes, *_spend_effects(st, calls, d)))


def check_publish(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> Plan:
    """PUBLISH writes only PUBLISHED_SLOT after authentication of the opening."""
    st = _sload(world, account, consts.STATE_SLOT)
    if not st & consts.ANCHORED or (profile is Profile.SPEC and st & consts.LOCK):
        raise fail(ErrorCode.BAD_STATE, "PUBLISH 1")
    reader = _reader(calldata)
    opening = _read_hash_opening(reader)
    _require_end(reader)
    if not _commitment_holds(world, account, st, opening.c):
        raise fail(ErrorCode.BAD_CONFIG, "PUBLISH 3: commitment")
    if opening.pq_root != _root(world, account):
        raise fail(ErrorCode.BAD_CONFIG, "PUBLISH 3: root")
    key = (1 << 48) | (update_nonce(st) << 32) | opening.pq_epoch
    if _sload(world, account, consts.PUBLISHED_SLOT) == key:
        raise fail(ErrorCode.DUPLICATE, "PUBLISH 4")
    return Plan((Store(consts.PUBLISHED_SLOT, key), _configured(opening)))


def check_exec4337(
    world: WorldState,
    ctx: WorldContext,
    account: bytes,
    calldata: bytes,
    value: int,
    sender: bytes,
    *,
    profile: Profile,
) -> Plan:
    """EXEC4337 is EntryPoint-only. The native batch runs without taking LOCK."""
    profile = _require_profile(profile)
    st = _sload(world, account, consts.STATE_SLOT)
    if sender != consts.ENTRYPOINT:
        raise fail(ErrorCode.BAD_STATE, "EXEC4337 1: sender")
    if profile is Profile.SPEC and st & consts.UPGRADED:
        return _upgraded_compact(world, account, st, consts.SEL_EXEC4337, sender)
    if st & (consts.ANCHORED | _GUARD_FLAGS) != consts.ANCHORED:
        raise fail(ErrorCode.BAD_STATE, "EXEC4337 2: state")
    reader = _reader(calldata)
    body = _read_execute4337(reader)
    _require_end(reader)
    if body.expected_update_nonce != update_nonce(st):
        raise fail(ErrorCode.BAD_CONFIG, "EXEC4337 4: update nonce")
    if not _commitment_holds(world, account, st, body.expected_config):
        raise fail(ErrorCode.BAD_CONFIG, "EXEC4337 5: commitment")
    return Plan((RunCalls(body.calls, stop_on_pq=True),))


# ---------------------------------------------------------------------------
# DECODE, VALIDATE, EIP-1271, hooks, views.
# ---------------------------------------------------------------------------


def _decode_result(a: int, b: int = 0, c: int = 0) -> Plan:
    """The three static words of a successful `decodeValidation`; no write, event or transfer."""
    return Plan((), abi_encode(list(_DECODE_RESULT), [a, b, c]))


def _user_op_call_data(call_data: bytes) -> Execute4337:
    """DECODE step 4c: the whole callData is one `SEL_EXEC4337` operation (L-4)."""
    if call_data[: consts.SELECTOR_LENGTH] != consts.SEL_EXEC4337:
        raise fail(ErrorCode.BAD_ENCODING, "DECODE 4c: callData selector")
    reader = _reader(call_data)
    body = _read_execute4337(reader)
    _require_end(reader)
    return body


def _decode_user_op(
    world: WorldState, account: bytes, st: int, call_data: bytes, signature: bytes, user_op_hash: bytes
) -> Plan:
    """DECODE step 4 (mode 1, ERC-4337): no TIMESTAMP, no birth signature, no write."""
    if st & consts.LOCK:
        raise fail(ErrorCode.BAD_STATE, "DECODE 4a: LOCK")
    reader = _Reader(signature, 0)
    prefix = _read_wrapper_prefix(reader)
    body = _user_op_call_data(call_data)
    if reader.pos != len(signature):
        segment = _read_classical_birth(reader)
        _require_end(reader)
        if create2_address(segment.opening.c, _init_hash(world, account)) != account:
            raise fail(ErrorCode.BAD_CONFIG, "DECODE 4d: the birth suffix is not this address")
    if prefix.valid_until == 0:
        raise fail(ErrorCode.EXPIRED, "DECODE 4e")
    opening = prefix.opening
    if body.expected_config != opening.c or body.expected_update_nonce != update_nonce(st):
        raise fail(ErrorCode.BAD_CONFIG, "DECODE 4f: expected configuration")
    if not _commitment_holds(world, account, st, opening.c):
        raise fail(ErrorCode.BAD_CONFIG, "DECODE 4g: commitment")
    if not _distinct(opening):
        raise fail(ErrorCode.BAD_AUTH, "DECODE 4h: revealed keys are equal")
    ballot = digest.userop_ballot(account, user_op_hash, prefix.valid_until)
    if not _curve_pair(world, account, opening, ballot, prefix.sig0, prefix.sig1):
        raise fail(ErrorCode.BAD_AUTH, "DECODE 4h: signatures")
    return _decode_result(prefix.valid_until << _DEADLINE_SHIFT)


def _decode_message(
    world: WorldState, ctx: WorldContext, account: bytes, st: int, call_data: bytes, signature: bytes, hash_value: bytes
) -> Plan:
    """DECODE step 5 (mode 2, ERC-1271): the exact prefix, with TIMESTAMP; LOCK admitted."""
    if call_data:
        raise fail(ErrorCode.BAD_ENCODING, "DECODE 5a: callData must be empty")
    reader = _Reader(signature, 0)
    prefix: WrapperSignature = _read_wrapper_prefix(reader)
    _require_end(reader)
    if prefix.valid_until == 0 or ctx.timestamp > prefix.valid_until:
        raise fail(ErrorCode.EXPIRED, "DECODE 5c")
    opening = prefix.opening
    if not _commitment_holds(world, account, st, opening.c):
        raise fail(ErrorCode.BAD_CONFIG, "DECODE 5d: commitment")
    if not _distinct(opening):
        raise fail(ErrorCode.BAD_AUTH, "DECODE 5e: revealed keys are equal")
    ballot = digest.message_ballot(account, ctx.chain_id, hash_value, prefix.valid_until)
    if not _curve_pair(world, account, opening, ballot, prefix.sig0, prefix.sig1):
        raise fail(ErrorCode.BAD_AUTH, "DECODE 5e: signatures")
    return _decode_result(1)


def check_decode(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    """DECODE (`decodeValidation(uint8,bytes,bytes,bytes32)`, view): three words or a custom error."""
    mode, call_data, signature, message = abi_args(calldata, _DECODE_TYPES)
    if mode not in (MODE_SPLIT, MODE_USER_OP, MODE_MESSAGE):
        raise fail(ErrorCode.BAD_ENCODING, "DECODE 1: mode")
    if mode == MODE_SPLIT:
        reader = _Reader(signature, 0)
        _read_wrapper_prefix(reader)
        return _decode_result(reader.pos, len(signature) - reader.pos)
    st = _sload(world, account, consts.STATE_SLOT)
    if not st & consts.ANCHORED or st & _DECODE_GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, "DECODE 3")
    if mode == MODE_USER_OP:
        return _decode_user_op(world, account, st, call_data, signature, message)
    return _decode_message(world, ctx, account, st, call_data, signature, message)


def decode_input(mode: int, call_data: bytes, signature: bytes, message: bytes) -> bytes:
    """The ABI calldata of `decodeValidation(mode, callData, signature, digest)`."""
    return consts.ABI_DECODE_VALIDATION + abi_encode(list(_DECODE_TYPES), [mode, call_data, signature, message])


def _decoded_words(output: bytes) -> tuple[int, int, int]:
    """The three words returned by a successful decodeValidation self-call."""
    if len(output) != len(_DECODE_RESULT) * consts.WORD_LENGTH:
        raise OracleModelError("decodeValidation returned other than three words")
    a, b, c = abi_decode(list(_DECODE_RESULT), output)
    return a, b, c


def check_validate(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> ValidatePlan:
    """VALIDATE gates the EntryPoint and selects either delegation or the native decoder."""
    raw_op, op_hash, missing = abi_args(calldata, (consts.PACKED_USER_OPERATION, "bytes32", "uint256"))
    call_data, signature = raw_op[3], raw_op[8]
    st = _sload(world, account, consts.STATE_SLOT)
    early, forward = None, None
    blocked = _PQ_GUARD_FLAGS if profile is Profile.V04 else consts.LOCK
    if sender != consts.ENTRYPOINT or st & blocked:
        early = VALIDATION_FAILED
    elif profile is Profile.SPEC and st & consts.MODE_PQ and not st & consts.UPGRADED and (
        call_data[:4] == consts.SEL_EXEC4337
    ):
        early = VALIDATION_FAILED
    elif st & (consts.MODE_PQ | consts.UPGRADED) or (
        profile is Profile.SPEC and st & consts.ANCHORED and call_data[:4] != consts.SEL_EXEC4337
    ):
        early = VALIDATION_FAILED
        if st & consts.ANCHORED:
            forward = _admissible_delegate(world, account)
    return ValidatePlan(early, signature, call_data, op_hash, missing, st, forward)


def validate_call(ex: Execution, ctx: CallContext) -> bytes:
    """VALIDATE steps 3-8: split, optional birth, verification, prefund outside the self-calls."""
    plan = check_validate(ex.state, ex.ctx, ctx.address, ctx.data, ctx.value, ctx.sender, profile=ex.profile)
    if plan.forward is not None:
        return execute_plan(ex, ctx, Plan((plan.forward,)), profile=ex.profile)
    if plan.result is not None:
        return word(plan.result)
    account, signature = ctx.address, plan.signature
    split = ex.call("STATICCALL", account, account, 0, decode_input(MODE_SPLIT, b"", signature, consts.ZERO_WORD))
    if not split.success:
        return word(VALIDATION_FAILED)
    prefix_end, birth_length, _unused = _decoded_words(split.output)
    if prefix_end > len(signature) or birth_length != len(signature) - prefix_end:
        return word(VALIDATION_FAILED)
    birth_ok = True
    if birth_length != 0 and plan.st == 0:
        if signature[prefix_end] == 0:
            return word(VALIDATION_FAILED)
        birth = ex.call("CALL", account, account, 0, consts.SEL_INIT + signature[prefix_end:])
        birth_ok = birth.success
    validation_data = VALIDATION_FAILED
    if birth_ok:
        verdict = ex.call(
            "STATICCALL", account, account, 0, decode_input(MODE_USER_OP, plan.call_data, signature, plan.op_hash)
        )
        if verdict.success:
            validation_data = _decoded_words(verdict.output)[0]
    if ex.sload(account, consts.STATE_SLOT) & consts.ANCHORED and plan.missing:
        ex.call("CALL", account, consts.ENTRYPOINT, plan.missing, b"")
    return word(validation_data)


def check_1271(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> MessagePlan:
    """EIP-1271 selects the native decoder or the delegated validation path."""
    st = _sload(world, account, consts.STATE_SLOT)
    from_checks = profile is Profile.SPEC and sender == world.components.get("checks")
    if from_checks:
        forward = _admissible_delegate(world, account) if st & consts.ANCHORED else None
        return MessagePlan(b"", b"", closed=True, forward=forward)
    hash_value, signature = abi_args(calldata, ("bytes32", "bytes"))
    if profile is Profile.V04:
        if not st & consts.MODE_PQ:
            return MessagePlan(hash_value, signature)
        admitted = st & (consts.ANCHORED | consts.UPGRADED) == consts.ANCHORED
        forward = _admissible_delegate(world, account) if admitted else None
        return MessagePlan(hash_value, signature, closed=True, forward=forward)
    return MessagePlan(hash_value, signature, closed=bool(st & (consts.MODE_PQ | consts.UPGRADED)),
                       relay=bool(st & consts.ANCHORED))


def erc1271_call(ex: Execution, ctx: CallContext) -> bytes:
    """EIP-1271: the magic value when the self-call succeeds with `a == 1`, otherwise 0xffffffff.

    The core path never reverts; a forwarded call returns or reverts with the raw result of the module.
    """
    plan = check_1271(ex.state, ex.ctx, ctx.address, ctx.data, ctx.value, ctx.sender, profile=ex.profile)
    if plan.forward is not None:
        return execute_plan(ex, ctx, Plan((plan.forward,)), profile=ex.profile)
    if not plan.closed:
        data = decode_input(MODE_MESSAGE, b"", plan.signature, plan.hash_value)
        verdict = ex.call("STATICCALL", ctx.address, ctx.address, 0, data)
        if verdict.success and _decoded_words(verdict.output)[0] == 1:
            return abi_encode(["bytes4"], [ERC1271_MAGIC])
    if plan.relay and _admissible_delegate(ex.state, ctx.address) is not None:
        request = consts.RELAY_SIGNATURE_SELECTOR + abi_encode(["bytes", "address"], [ctx.data, ctx.sender])
        outcome = ex.call("STATICCALL", ctx.address, _component(ex.state, "checks"), 0, request)
        _bubble(outcome.success, outcome.output)
        return outcome.output
    return abi_encode(["bytes4"], [ERC1271_FAIL])


#: The ABI entries whose rows need the call engine (they call the account itself).
FRAME_ENTRIES = {consts.ABI_VALIDATE_USER_OP: validate_call, consts.ABI_IS_VALID_SIGNATURE: erc1271_call}


def _abi_entry(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile,
) -> Plan:
    """The ABI functions of interface §4.2 item 2 that need no self-call."""
    head = calldata[: consts.SELECTOR_LENGTH]
    if head in FRAME_ENTRIES:
        raise OracleModelError(f"ABI selector 0x{head.hex()} runs in its frame handler")
    if head == consts.ABI_DECODE_VALIDATION:
        return check_decode(world, ctx, account, calldata, value, sender)
    if head in _HOOKS:
        types, magic = _HOOKS[head]
        abi_args(calldata, types)
        return Plan((), abi_encode(["bytes4"], [magic]))
    if head == consts.ABI_SUPPORTS_INTERFACE:
        (identifier,) = abi_args(calldata, ("bytes4",))
        supported = identifier in _SUPPORTED_INTERFACES or (
            profile is Profile.SPEC and identifier == consts.IID_PQ_RESERVE
        )
        return Plan((), word(int(supported)))
    if head == consts.ABI_TOKENS_RECEIVED:
        abi_args(calldata, _TOKENS_RECEIVED_TYPES)
        return Plan()
    abi_args(calldata, ())
    if head == consts.ABI_IS_PQ_MODE:
        return Plan((), word(int(bool(_sload(world, account, consts.STATE_SLOT) & consts.MODE_PQ))))
    if head == consts.ABI_STATE:
        return Plan((), word(_sload(world, account, consts.STATE_SLOT)))
    if head == consts.ABI_MODULE:
        module, epoch = unpack_module(_sload(world, account, consts.MODULE_SLOT))
        module_hash = _sload(world, account, consts.MODULE_HASH_SLOT).to_bytes(consts.WORD_LENGTH, "big")
        return Plan((), abi_encode(["address", "uint32", "bytes32"], [module, epoch, module_hash]))
    if head == consts.ABI_INIT_HASH:
        return Plan((), _init_hash(world, account))
    if head == consts.ABI_PQ_ROOT:
        return Plan((), _root(world, account))
    raise OracleModelError(f"unhandled ABI selector 0x{head.hex()}")


# ---------------------------------------------------------------------------
# UNKNOWN.
# ---------------------------------------------------------------------------


_MODULE_ADMIN = frozenset(keccak(text=name)[:4] for name in (
    "installModule(uint256,address,bytes)", "uninstallModule(uint256,address,bytes)"
))


def check_unknown(
    world: WorldState,
    ctx: WorldContext,
    account: bytes,
    calldata: bytes,
    value: int,
    sender: bytes,
    *,
    profile: Profile,
) -> Plan:
    """Forward raw unknown calldata on an anchored, unlocked account with an active delegate."""
    profile = _require_profile(profile)
    st = _sload(world, account, consts.STATE_SLOT)
    ready = st & (consts.ANCHORED | consts.LOCK) == consts.ANCHORED
    if profile is Profile.SPEC:
        self_admin = sender == account and not st & consts.UPGRADED and calldata[:4] in _MODULE_ADMIN
        ready = bool(st & consts.ANCHORED) and (ready or self_admin)
        active = bool(calldata)
    else:
        active = st & (consts.MODE_PQ | consts.UPGRADED) == consts.MODE_PQ
    if not ready or not active:
        raise fail(ErrorCode.NO_MODULE)
    return Plan((_module_delegate(world, account),))


def _code_entry(world: WorldState, module: bytes) -> AccountEntry:
    if module == consts.ZERO_ADDRESS:
        raise fail(ErrorCode.NO_MODULE)
    entry = world.accounts.get(module)
    if entry is None:
        raise OracleModelError(f"UNDECLARED: module 0x{module.hex()}")
    if entry.code_size <= 0:
        raise fail(ErrorCode.NO_MODULE)
    if entry.code_size >= 3 and entry.runtime_code is None and entry.kind != "glaux_account":
        raise OracleModelError(f"UNDECLARED: missing runtimeCode for 0x{module.hex()}")
    if entry.runtime()[:3].ljust(3, b"\x00") == bytes.fromhex("ef0100"):
        raise fail(ErrorCode.NO_MODULE)
    return entry


def _module_delegate(world: WorldState, account: bytes, *, scheme: bool = False) -> Delegate:
    """Admit the selected module record using the live target code."""
    slot = consts.PQ_SCHEME_SLOT if scheme else consts.MODULE_SLOT
    hash_slot = consts.PQ_SCHEME_HASH_SLOT if scheme else consts.MODULE_HASH_SLOT
    module, _epoch = unpack_module(_sload(world, account, slot))
    expected_hash = _sload(world, account, hash_slot).to_bytes(consts.WORD_LENGTH, "big")
    if _code_entry(world, module).code_hash != expected_hash:
        raise fail(ErrorCode.NO_MODULE)
    return Delegate(module, scheme)


def _admissible_delegate(world: WorldState, account: bytes) -> Delegate | None:
    """The delegation to the installed module, or None when no admissible module is installed."""
    try:
        return _module_delegate(world, account)
    except GlauxError as exc:
        if exc.code != ErrorCode.NO_MODULE:
            raise
        return None


# ---------------------------------------------------------------------------
# PQ rows (interface §9, step 3g of spec §7.7).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Certified:
    st: int
    root: bytes
    event: Emit


def _new_key_proofs(
    world: WorldState,
    account: bytes,
    reader: _Reader,
    opening: HashOpening | PqOpening,
    new_key_ids: tuple[bytes, ...],
    new_root: bytes,
) -> None:
    """PQCERT step 3g: one proof per new fingerprint, in increasing position order (no count)."""
    for position in mask_positions(new_key_mask(opening.key_ids, new_key_ids)):
        proof = _read_pq_proof(reader, position)
        key_id = new_key_ids[position]
        if keccak(proof.pk) != key_id:
            raise fail(ErrorCode.BAD_AUTH, f"3g: key id of position {position}")
        dk = pq_proofs.pqcertkey_digest(account, opening.pq_root, new_root, position, key_id)
        _check_slh_proof(world, proof.pk, dk, proof.sig, f"3g: position {position}")


def _certificate(world: WorldState, account: bytes, reader: _Reader, st: int, root: bytes, pq: bool) -> _Certified:
    """PQCERT step 3 (a, b, c, d, e, g, f) for one certificate on the staged state and root."""
    opening: HashOpening | PqOpening
    if pq:
        opening = _read_pq_opening(reader)
    else:
        opening = _read_hash_opening(reader)
        if not _commitment_holds(world, account, st, opening.c):
            raise fail(ErrorCode.BAD_CONFIG, "3a: commitment")
    if opening.pq_root != root or opening.pq_root == consts.ZERO_WORD:
        raise fail(ErrorCode.BAD_CONFIG, "3b: root")
    new_key_ids = _read_words(reader, consts.PQ_SLOTS, "newKeyId")
    if not _two_distinct_nonzero(new_key_ids):
        raise fail(ErrorCode.BAD_CONFIG, "3c: key ids")
    if opening.pq_epoch >= consts.MAX_PQ_EPOCH:
        raise fail(ErrorCode.OVERFLOW, "3d: epoch")
    new_root = pq_root(opening.pq_epoch + 1, new_key_ids)
    pair = _read_pq_pair(reader)
    if not _pq_pair(world, digest.pqcert_digest(account, opening.pq_root, new_root), opening.key_ids, pair):
        raise fail(ErrorCode.BAD_AUTH, "3e: PQ pair")
    _new_key_proofs(world, account, reader, opening, new_key_ids, new_root)
    if isinstance(opening, HashOpening):
        st = with_commitment(st, commitment(opening.n, opening.slot_hashes, x_value(new_root, opening.salt)))
    return _Certified(st, new_root, _pq_changed(opening.pq_epoch + 1, new_key_ids))


def check_pq_cert(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    """PQCERT (`SEL_PQ_CERT` standalone)."""
    st = _sload(world, account, consts.STATE_SLOT)
    if not st & consts.ANCHORED or st & _PQ_GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, "PQCERT 1")
    pq = bool(st & consts.MODE_PQ)
    reader = _reader(calldata)
    k = reader.uint(1, "k")
    if not _MIN_PQ_CERT <= k <= _MAX_CERTIFICATES:
        raise fail(ErrorCode.BAD_ENCODING, "PQCERT 2: k")
    root = _root(world, account)
    staged, events = st, ()
    for _ in range(k):
        certified = _certificate(world, account, reader, staged, root, pq)
        staged, root = certified.st, certified.root
        events += (certified.event,)
    _require_end(reader)
    writes: tuple[Effect, ...] = (Store(consts.PQ_ROOT_SLOT, int.from_bytes(root, "big")),)
    if not pq:
        writes += (Store(consts.STATE_SLOT, staged),)
    return Plan((*events, *writes))


def check_migra(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> Plan:
    """MIGRA (`SEL_MIGRA`)."""
    v04 = profile is Profile.V04
    st = _sload(world, account, consts.STATE_SLOT)
    if not st & consts.ANCHORED or st & _GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, "MIGRA 1")
    reader = _reader(calldata)
    k = reader.uint(1, "k")
    if not _MIN_MIGRA_CERT <= k <= _MAX_CERTIFICATES:
        raise fail(ErrorCode.BAD_ENCODING, "MIGRA 2: k")
    root = _root(world, account)
    events: tuple[Emit, ...] = ()
    for _ in range(k):
        certified = _certificate(world, account, reader, st, root, True)
        root = certified.root
        events += (certified.event,)
    opening = _read_pq_opening(reader)
    if opening.pq_root != root or root == consts.ZERO_WORD:
        raise fail(ErrorCode.BAD_CONFIG, "MIGRA 4: root")
    module, module_code_hash, policy = _read_module_triple(reader, v04=v04)
    pair = _read_pq_pair(reader)
    _require_end(reader)
    if not valid_module_triple(module, module_code_hash, policy):
        raise fail(ErrorCode.BAD_CONFIG, "MIGRA 6: module pair")
    d = digest.migra_digest(account, root, module, module_code_hash, policy, v04=v04)
    if not _pq_pair(world, d, opening.key_ids, pair):
        raise fail(ErrorCode.BAD_AUTH, "MIGRA 7: PQ pair")
    # Before classical module installation, migration always started a new record at epoch zero or one.
    old_epoch = 0 if v04 else unpack_module(_sload(world, account, consts.MODULE_SLOT))[1]
    if old_epoch == consts.MAX_MODULE_EPOCH:
        raise fail(ErrorCode.OVERFLOW, "MIGRA: module epoch")
    epoch = old_epoch + int(bool(old_epoch) or module != consts.ZERO_ADDRESS)
    writes: tuple[Effect, ...] = (Store(consts.STATE_SLOT, st | consts.MODE_PQ),)
    if k:
        writes += (Store(consts.PQ_ROOT_SLOT, int.from_bytes(root, "big")),)
    return Plan((*events, *writes, *_module_writes(module, module_code_hash, policy, epoch, v04=v04),
                 _migrated(module, module_code_hash, policy, v04=v04)))


def _pq_guard(st: int, row: str) -> None:
    """PQSPEND step 1 (also PQMOD step 1)."""
    if not st & consts.ANCHORED or not st & consts.MODE_PQ or st & _PQ_GUARD_FLAGS:
        raise fail(ErrorCode.BAD_STATE, f"{row} 1")


def _pq_root_matches(world: WorldState, account: bytes, opening: PqOpening, row: str, step: int) -> bytes:
    root = _root(world, account)
    if opening.pq_root != root or root == consts.ZERO_WORD:
        raise fail(ErrorCode.BAD_CONFIG, f"{row} {step}: root")
    return root


def check_pq_spend(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    """PQSPEND (`SEL_PQ_SPEND`)."""
    st = _sload(world, account, consts.STATE_SLOT)
    _pq_guard(st, "PQSPEND")
    reader = _reader(calldata)
    body = _read_pq_spend(reader)
    _require_end(reader)
    if body.valid_until == 0 or ctx.timestamp > body.valid_until:
        raise fail(ErrorCode.EXPIRED, "PQSPEND 3")
    root = _pq_root_matches(world, account, body.opening, "PQSPEND", 4)
    current = nonce(st)
    if current >= consts.MAX_NONCE:
        raise fail(ErrorCode.OVERFLOW, "PQSPEND 5: nonce")
    d = digest.pqspend_digest(account, root, ctx.chain_id, current, body.valid_until, digest.calls_hash(body.calls))
    if not _pq_pair(world, d, body.opening.key_ids, body.pair):
        raise fail(ErrorCode.BAD_AUTH, "PQSPEND 6: PQ pair")
    return Plan(_spend_effects(st, body.calls, d))


def check_pq_module(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> Plan:
    """Authorize the next module epoch and replace its code and bootstrap policy hashes."""
    v04 = profile is Profile.V04
    st = _sload(world, account, consts.STATE_SLOT)
    _pq_guard(st, "PQMOD")
    reader = _reader(calldata)
    body = _read_pq_set_module(reader, v04=v04)
    _require_end(reader)
    root = _pq_root_matches(world, account, body.opening, "PQMOD", 3)
    record = (body.module, body.module_code_hash, body.init_policy_hash)
    if not valid_module_triple(*record):
        raise fail(ErrorCode.BAD_CONFIG, "PQMOD 4: module pair")
    _module, epoch = unpack_module(_sload(world, account, consts.MODULE_SLOT))
    if epoch >= consts.MAX_MODULE_EPOCH:
        raise fail(ErrorCode.OVERFLOW if v04 else ErrorCode.BAD_STATE, "PQMOD 5: module epoch")
    next_epoch = epoch + 1
    d = digest.pqmodule_digest(account, root, next_epoch, *record, v04=v04)
    if not _pq_pair(world, d, body.opening.key_ids, body.pair):
        raise fail(ErrorCode.BAD_AUTH, "PQMOD 6: PQ pair")
    return Plan((*_module_writes(*record, next_epoch, v04=v04), _module_changed(*record, next_epoch, v04=v04)))


# ---------------------------------------------------------------------------
# Upgrade and static relay bridges.
# ---------------------------------------------------------------------------

_CHECKS_TYPES = ("uint256", "bytes32", "bytes32", "bytes")
_COLD_REPLY = word(1) + bytes(96)
_SCHEME_FLAGS = consts.ANCHORED | consts.MODE_PQ | consts.UPGRADED


def _component(world: WorldState, name: str) -> bytes:
    try:
        return world.components[name]
    except KeyError as exc:
        raise OracleModelError(f"UNDECLARED: {name} component") from exc


def check_upgrade(ex: Execution, ctx: CallContext, root: bytes, body: bytes) -> bytes:
    """GlauxChecks.checkUpgrade authenticates against the clone that called Checks."""
    reader = _Reader(body, 0)
    upgrade = _read_upgrade(reader)
    _require_end(reader)
    if root == consts.ZERO_WORD or upgrade.opening.pq_root != root:
        raise fail(ErrorCode.BAD_CONFIG, "UPGRADE: PQ root")
    if not _two_distinct_nonzero(upgrade.opening.key_ids):
        raise fail(ErrorCode.BAD_CONFIG, "UPGRADE: PQ quorum")
    d = digest.upgrade_digest(
        ctx.sender, upgrade.destination, upgrade.code_hash, upgrade.n, upgrade.valid_until, root
    )

    def verify_vote(pk: bytes, message: bytes, signature: bytes) -> bool:
        request = SLH_VERIFY_PURE + abi_encode(SLH_VERIFY_TYPES, [pk, b"", message, signature])
        outcome = ex.call("STATICCALL", ctx.address, _component(ex.state, "slh_verifier"), 0, request)
        if not outcome.success or outcome.output not in (word(0), word(1)):
            raise fail(ErrorCode.BAD_STATE, "UPGRADE: SLH reply")
        return outcome.output == word(1)

    if not pq_pair_verify(d, upgrade.opening.key_ids, upgrade.pair, verify_signature=verify_vote):
        raise fail(ErrorCode.BAD_AUTH, "UPGRADE: PQ pair")
    return address_word(upgrade.destination) + upgrade.code_hash


#: GlauxChecks ports evaluated inline by the account; direct calls to them are outside the model.
_CHECKS_UNMODELLED = frozenset(
    keccak(text=f"{name}(uint256,bytes32,bytes32,bytes)")[:4]
    for name in (
        "checkCertificates",
        "checkMigra",
        "checkPqSpend",
        "checkPqModule",
        "checkChange",
        "checkReserve",
        "checkReserveProofs",
        "checkBirthProofs",
    )
)


def checks_call(ex: Execution, ctx: CallContext) -> bytes:
    """The three v0.5.0 checks ports used at the upgrade and validation boundaries."""
    if ctx.value:
        raise Revert(b"")
    head = ctx.data[:4]
    if head in _CHECKS_UNMODELLED:
        raise OracleModelError(f"direct call to GlauxChecks 0x{head.hex()} is outside the model")
    if head == consts.RELAY_SIGNATURE_SELECTOR:
        payload, original_sender = abi_args(ctx.data, ("bytes", "address"))
        if not payload.startswith(consts.ABI_IS_VALID_SIGNATURE):
            raise fail(ErrorCode.BAD_ENCODING)
        outcome = ex.call("STATICCALL", ctx.address, ctx.sender, 0, payload + as_address(original_sender))
        _bubble(outcome.success, outcome.output)
        return outcome.output
    try:
        if head in (consts.SEL_CLASSIFY, consts.SEL_CHECK_UPGRADE):
            number, first, second, body = abi_args(ctx.data, _CHECKS_TYPES)
        else:
            raise Revert(b"")
    except OracleModelError as exc:
        raise Revert(b"") from exc

    if head == consts.SEL_CHECK_UPGRADE:
        return check_upgrade(ex, ctx, first, body)
    if body or second != consts.ZERO_WORD or not number or (number >= 4 and first[:4] in consts.KNOWN_SELECTORS):
        raise fail(ErrorCode.BAD_ENCODING, "UPGRADE: scheme classifier")
    return word(1)


def _call_checks(
    ex: Execution, account: bytes, selector: bytes, args: tuple[int, bytes, bytes, bytes], size: int
) -> bytes:
    request = selector + abi_encode(_CHECKS_TYPES, args)
    outcome = ex.call("STATICCALL", account, _component(ex.state, "checks"), 0, request)
    if not outcome.success:
        code = error_from_returndata(outcome.output)
        if code is not None and code is not ErrorCode.NO_MODULE:
            raise Revert(outcome.output)
        raise fail(ErrorCode.BAD_STATE, "checks bridge: unexpected revert")
    if len(outcome.output) != size:
        raise fail(ErrorCode.BAD_STATE, "checks bridge: reply size")
    return outcome.output


def _require_core_target(ex: Execution, ctx: CallContext, target: bytes, expected: bytes) -> None:
    entry = _code_entry(ex.state, target)
    implementation = ex.account(ctx.address).runtime()[15:35].ljust(20, b"\x00")
    if (
        entry.code_hash != expected
        or target in (ctx.address, implementation, ctx.code_address, _component(ex.state, "checks"))
        or consts.is_clone_runtime(entry.runtime())
    ):
        raise fail(ErrorCode.NO_MODULE, "UPGRADE: core target")
    # Solidity bounds this probe to 30,000 gas. The world does not track gas consumption.
    layout = ex.call("STATICCALL", ctx.address, target, 0, consts.SEL_LAYOUT)
    if not layout.success or layout.output != consts.CORE_LAYOUT:
        raise fail(ErrorCode.NO_MODULE, "UPGRADE: core layout")


def _activate_core(ex: Execution, ctx: CallContext) -> None:
    account, data = ctx.address, ctx.data
    st = ex.sload(account, consts.STATE_SLOT)
    if st & (consts.ANCHORED | consts.LOCK) != consts.ANCHORED:
        raise fail(ErrorCode.BAD_STATE, "UPGRADE: state")
    if len(data) < consts.UPGRADE_PREFIX_LEN:
        raise fail(ErrorCode.BAD_ENCODING, "UPGRADE: truncated prefix")
    current = 0
    if st & consts.UPGRADED:
        _, current = unpack_module(ex.sload(account, consts.MODULE_SLOT))
    if current == consts.EPOCH_MAX:
        raise fail(ErrorCode.OVERFLOW, "UPGRADE: epoch exhausted")
    reader = _Reader(data, consts.UPGRADE_BODY_AT)
    if reader.uint(4, "upgrade epoch") <= current:
        raise fail(ErrorCode.BAD_STATE, "UPGRADE: stale epoch")
    expiry = reader.uint(consts.VALID_UNTIL_LENGTH, "validUntil")
    if not expiry:
        raise fail(ErrorCode.BAD_ENCODING, "UPGRADE: zero expiry")
    if ex.ctx.timestamp > expiry:
        raise fail(ErrorCode.EXPIRED)
    if len(data) != consts.UPGRADE_LEN:
        raise fail(ErrorCode.BAD_ENCODING, "UPGRADE: frame size")

    creation = ex.call("STATICCALL", account, account, 0, consts.ABI_INIT_HASH)
    if not creation.success or len(creation.output) != consts.WORD_LENGTH:
        raise fail(ErrorCode.BAD_STATE, "UPGRADE: initHash reply")
    root = _root(ex.state, account)
    reply = _call_checks(
        ex, account, consts.SEL_CHECK_UPGRADE, (st, root, creation.output, data[consts.UPGRADE_BODY_AT:]), 64
    )
    n, _, target, code_hash = _read_upgrade_head(_Reader(data, consts.UPGRADE_BODY_AT))
    if reply != address_word(target) + code_hash:
        raise fail(ErrorCode.BAD_STATE, "UPGRADE: checks reply mismatch")
    _require_core_target(ex, ctx, target, code_hash)
    if st & (consts.MODE_PQ | consts.UPGRADED) == consts.MODE_PQ:
        saved_word = ex.sload(account, consts.MODULE_SLOT)
        saved_hash = ex.sload(account, consts.MODULE_HASH_SLOT)
        ex.sstore(ctx, consts.PQ_SCHEME_SLOT, saved_word)
        ex.sstore(ctx, consts.PQ_SCHEME_HASH_SLOT, saved_hash)
    ex.sstore(ctx, consts.MODULE_SLOT, pack_module(target, n))
    ex.sstore(ctx, consts.MODULE_HASH_SLOT, int.from_bytes(code_hash, "big"))
    ex.sstore(ctx, consts.STATE_SLOT, st | consts.UPGRADED)
    ex.emit(ctx, (consts.UPGRADED_TOPIC,), word(n) + reply)


def cold_call(ex: Execution, ctx: CallContext) -> bytes:
    """Cold dispatch of the two v0.5.0 upgrade tags."""
    if ctx.address == ctx.code_address or not ctx.data.startswith(consts.SEL_UPGRADE):
        raise fail(ErrorCode.BAD_STATE)
    if _read_upgrade_tag(_reader(ctx.data)) == 0:
        _activate_core(ex, ctx)
    else:
        payload = ctx.data[consts.UPGRADE_BODY_AT:]
        args = (len(payload), payload[:4].ljust(32, b"\x00"), consts.ZERO_WORD, b"")
        if _call_checks(ex, ctx.address, consts.SEL_CLASSIFY, args, 32) != word(1):
            raise fail(ErrorCode.BAD_STATE, "UPGRADE: classifier reply")
    return _COLD_REPLY


def _upgrade_port(ex: Execution, ctx: CallContext, tag: int) -> bytes:
    outcome = ex.call(
        "DELEGATECALL", ctx.sender, ctx.address, ctx.value, ctx.data, code_address=_component(ex.state, "cold")
    )
    _bubble(outcome.success, outcome.output)
    if len(outcome.output) != len(_COLD_REPLY) or outcome.output[:32] != word(1):
        raise fail(ErrorCode.BAD_STATE, "UPGRADE: cold reply")
    if tag == 0 or ctx.value:
        return b""
    st = ex.sload(ctx.address, consts.STATE_SLOT)
    if st & (_SCHEME_FLAGS | consts.LOCK) != _SCHEME_FLAGS:
        raise fail(ErrorCode.NO_MODULE)
    delegate = _module_delegate(ex.state, ctx.address, scheme=True)
    return _delegate(ex, ctx, delegate, ex.profile)


def _upgraded_compact(world: WorldState, account: bytes, st: int, selector: bytes, sender: bytes) -> Plan:
    if st & (consts.ANCHORED | consts.LOCK) != consts.ANCHORED:
        raise fail(ErrorCode.BAD_STATE, "upgraded compact: state")
    if selector == consts.SEL_EXEC4337 and sender != consts.ENTRYPOINT:
        raise fail(ErrorCode.BAD_STATE, "upgraded compact: sender")
    return Plan((_module_delegate(world, account),))


# ---------------------------------------------------------------------------
# ENTRY.
# ---------------------------------------------------------------------------


def check_entry(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes,
    *, profile: Profile = Profile.SPEC,
) -> EntryPlan:
    """ENTRY steps 1-2: `c ‖ birthLen ‖ BirthSegment(birthLen) ‖ accountCallData`; H.c == c before signatures."""
    reader = _Reader(calldata, 0)
    prefix = _read_entry_prefix(reader, v04=profile is Profile.V04)
    if prefix.birth is not None and prefix.birth.opening.c != prefix.c:
        raise fail(ErrorCode.BAD_CONFIG, "ENTRY 2: birth commitment")
    segment = calldata[consts.ENTRY_HEAD_LEN : prefix.account_data_offset]
    return EntryPlan(prefix.c, prefix.birth_len, segment, calldata[prefix.account_data_offset :])


def _bubble(outcome_success: bool, output: bytes) -> None:
    if not outcome_success:
        raise Revert(output)


def entry_call(ex: Execution, ctx: CallContext) -> bytes:
    """GlauxEntry frame (ENTRY steps 3-7, DS-35, R-ENTRY-1): every revert bubbles unchanged."""
    plan = check_entry(ex.state, ex.ctx, ctx.address, ctx.data, ctx.value, ctx.sender, profile=ex.profile)
    impl = ex.state.components["impl"]
    account = create2_address(plan.c, consts.init_hash(impl))
    if ex.code_size(account) == 0:
        if not plan.birth_len:
            raise fail(ErrorCode.BAD_ENCODING, "ENTRY 3: a birth segment is required to create the account")
        outcome = ex.call("CALL", ctx.address, consts.NICK, 0, plan.c + consts.clone_init_code(impl))
        _bubble(outcome.success, outcome.output)
        if ex.code_size(account) == 0:
            raise fail(ErrorCode.BAD_STATE, "ENTRY 3: no code at the account")
    state = ex.call("STATICCALL", ctx.address, account, 0, consts.ABI_STATE)
    if not state.success or len(state.output) != consts.WORD_LENGTH:
        raise OracleModelError("state() of the account did not return one word")
    if not int.from_bytes(state.output, "big") & consts.ANCHORED:
        if not plan.birth_len:
            raise fail(ErrorCode.BAD_ENCODING, "ENTRY 4: birth segment required")
        outcome = ex.call("CALL", ctx.address, account, 0, consts.SEL_INIT + plan.segment)
        _bubble(outcome.success, outcome.output)
    if not plan.account_data:
        if ctx.value:
            outcome = ex.call("CALL", ctx.address, account, ctx.value, b"")
            _bubble(outcome.success, outcome.output)
        return address_word(account)
    outcome = ex.call("CALL", ctx.address, account, ctx.value, plan.account_data)
    _bubble(outcome.success, outcome.output)
    return outcome.output


# ---------------------------------------------------------------------------
# The account frame.
# ---------------------------------------------------------------------------

def _plan_upgrade(
    world: WorldState, ctx: WorldContext, account: bytes, calldata: bytes, value: int, sender: bytes
) -> Plan:
    return Plan((UpgradePort(_read_upgrade_tag(_reader(calldata))),))


#: Compact rows by selector name. Publication and execution use the selected profile.
COMPACT_CHECKS: dict[str, Callable[..., Plan]] = {
    "SEL_INIT": check_init,
    "SEL_SPEND": check_spend,
    "SEL_CONFIG": check_config,
    "SEL_UPDATE_SPEND": check_update_spend,
    "SEL_PUBLISH": check_publish,
    "SEL_EXEC4337": check_exec4337,
    "SEL_PQ_CERT": check_pq_cert,
    "SEL_MIGRA": check_migra,
    "SEL_PQ_SPEND": check_pq_spend,
    "SEL_PQ_MODULE": check_pq_module,
    "SEL_UPGRADE": _plan_upgrade,
}


def plan_call(
    world: WorldState,
    ctx: WorldContext,
    account: bytes,
    calldata: bytes,
    value: int,
    sender: bytes,
    *,
    profile: Profile,
) -> Plan:
    """Dispatch nonempty account calldata under the selected account revision."""
    profile = _require_profile(profile)
    head = calldata[:consts.SELECTOR_LENGTH]
    if profile is Profile.V04 and head in consts.V050_SELECTORS:
        return check_unknown(world, ctx, account, calldata, value, sender, profile=profile)
    if head in consts.ABI_SELECTOR_NAMES:
        return _abi_entry(world, ctx, account, calldata, value, sender, profile=profile)
    if head == consts.SEL_UPGRADE:
        return COMPACT_CHECKS["SEL_UPGRADE"](world, ctx, account, calldata, value, sender)
    if head in consts.SELECTOR_NAMES:
        if profile is Profile.SPEC:
            st = _sload(world, account, consts.STATE_SLOT)
            if st & consts.UPGRADED:
                return _upgraded_compact(world, account, st, head, sender)
        name = consts.SELECTOR_NAMES[head]
        if head in (
            consts.SEL_INIT, consts.SEL_CONFIG, consts.SEL_MIGRA, consts.SEL_PQ_MODULE,
            consts.SEL_EXEC4337, consts.SEL_PUBLISH,
        ):
            return COMPACT_CHECKS[name](world, ctx, account, calldata, value, sender, profile=profile)
        return COMPACT_CHECKS[name](world, ctx, account, calldata, value, sender)
    return check_unknown(world, ctx, account, calldata, value, sender, profile=profile)


def _require_execution_profile(ex: Execution, profile: object) -> Profile:
    """The profile of a frame entry, which must be the profile the execution was opened with."""
    profile = _require_profile(profile)
    if profile is not ex.profile:
        raise OracleModelError(f"a {profile.value} frame inside a {ex.profile.value} execution")
    return profile


def _run_calls(ex: Execution, ctx: CallContext, effect: RunCalls, profile: Profile) -> None:
    """`GlauxAccount._runCalls`: the mode-change guard, the floor of each call, then the call.

    The parser and the spend digest bind each positive budget. This semantic world has no frame gas counter: the
    floor of each call (BadState below it) is recorded in `ex.call_floors` and checked on the EVM.
    """
    stop_flags = consts.MODE_PQ | (consts.UPGRADED if profile is Profile.SPEC else 0)
    for index, call in enumerate(effect.calls.calls):
        if effect.stop_on_pq and index != 0 and ex.sload(ctx.address, consts.STATE_SLOT) & stop_flags:
            raise fail(ErrorCode.BAD_STATE, f"EXEC4337: call {index} after the account changed mode")
        target = ex.account(call.to)
        overhead = call_overhead(call.value, target.balance, target.code_size, profile=profile)
        ex.call_floors.append(call_gas_threshold(call.min_call_gas, overhead))
        outcome = ex.call("CALL", ctx.address, call.to, call.value, call.data)
        _bubble(outcome.success, outcome.output)


def _module_snapshot(ex: Execution, address: bytes) -> ModuleFrame:
    return ModuleFrame(
        ex.sload(address, consts.STATE_SLOT), ex.sload(address, consts.MODULE_SLOT),
        ex.sload(address, consts.MODULE_HASH_SLOT), ex.sload(address, consts.PQ_SCHEME_SLOT),
        ex.sload(address, consts.PQ_SCHEME_HASH_SLOT), ex.sload(address, consts.PQ_ROOT_SLOT),
        ex.sload(address, consts.PUBLISHED_SLOT), ex.sload(address, consts.INIT_POLICY_SLOT),
    )


def _delegate(ex: Execution, ctx: CallContext, effect: Delegate, profile: Profile) -> bytes:
    """Delegate, then apply the immutable return guard before bubbling the raw result."""
    address = ctx.address
    st = ex.sload(address, consts.STATE_SLOT)
    data = ctx.data[consts.UPGRADE_BODY_AT:] if effect.scheme else ctx.data
    if profile is Profile.SPEC:
        before = _module_snapshot(ex, address)
        outcome = ex.call("DELEGATECALL", ctx.sender, address, ctx.value, data, code_address=effect.module)
        after = _module_snapshot(ex, address)
        if module_frame_fault(before, after, scheme=effect.scheme):
            raise fail(ErrorCode.BAD_STATE, "module frame: core slot rules")
    else:
        before_word = ex.sload(address, consts.MODULE_SLOT)
        expected_hash = ex.sload(address, consts.MODULE_HASH_SLOT)
        outcome = ex.call("DELEGATECALL", ctx.sender, address, ctx.value, data, code_address=effect.module)
        after_state = ex.sload(address, consts.STATE_SLOT)
        if (st ^ after_state) & (_MODULE_RETURN_MASK | (st & consts.MODE_PQ)):
            raise fail(ErrorCode.BAD_STATE)
        fault = module_frame_fault_v04(
            st,
            after_state,
            before_word,
            expected_hash,
            ex.sload(address, consts.MODULE_SLOT),
            ex.sload(address, consts.MODULE_HASH_SLOT),
            ex.sload(address, consts.PQ_ROOT_SLOT),
        )
        if fault:
            raise fail(ErrorCode.BAD_STATE, f"module frame: core slot rules {fault:#04x}")
    _bubble(outcome.success, outcome.output)
    return outcome.output


def execute_plan(ex: Execution, ctx: CallContext, plan: Plan, *, profile: Profile) -> bytes:
    """Apply the effects of a plan in the frame of the account; returns the frame output.

    `profile` must be `ex.profile`: every frame of one execution runs under the profile it was opened with.
    """
    profile = _require_execution_profile(ex, profile)
    for effect in plan.effects:
        if isinstance(effect, Store):
            ex.sstore(ctx, effect.slot, effect.value)
        elif isinstance(effect, Emit):
            ex.emit(ctx, effect.topics, effect.data)
        elif isinstance(effect, RunCalls):
            _run_calls(ex, ctx, effect, profile)
        elif isinstance(effect, UpgradePort):
            return _upgrade_port(ex, ctx, effect.tag)
        else:
            return _delegate(ex, ctx, effect, profile)
    return plan.returndata


def account_call(ex: Execution, ctx: CallContext, *, profile: Profile) -> bytes:
    """A frame whose code is a clone: the value rule, then the dispatch of interface §4.2.

    The call engine passes `ex.profile`; `profile` must be that profile.
    """
    profile = _require_execution_profile(ex, profile)
    if ctx.kind != "CALL" and ctx.kind != "STATICCALL":
        raise OracleModelError(f"{ctx.kind} into an account")
    if not ctx.data:
        return b""
    head = ctx.data[: consts.SELECTOR_LENGTH]
    is_view = head in VIEW_SELECTORS and (profile is Profile.SPEC or head not in consts.V050_SELECTORS)
    if is_view and ctx.value > 0:
        raise Revert(b"")
    if head in FRAME_ENTRIES:
        return FRAME_ENTRIES[head](ex, ctx)
    plan = plan_call(ex.state, ex.ctx, ctx.address, ctx.data, ctx.value, ctx.sender, profile=profile)
    return execute_plan(ex, ctx, plan, profile=profile)


#: The keccak of the clone runtime, for callers that derive the code hash of a created account.
def clone_code_hash(impl: bytes) -> bytes:
    """keccak256 of `clone_runtime(impl)`."""
    return keccak(consts.clone_runtime(impl))
