// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {WorldStateReader} from "./WorldStateReader.sol";

/// @notice Runs one top-level world action under explicit context and instrumentation, and checks its mutating
/// accesses against the declared domain.
/// @dev An internal library: it runs in the test contract's frame, so a snapshot revert never rolls back its data.
/// Runner errors travel as `cause` bytes and are never turned into an outcome of the called contract: a contract
/// revert is `Outcome.success == false` with its returndata, a runner error is a non-empty cause. The runner never
/// measures gas.
library WorldActionRunner {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // ---------------------------------------------------------------------------------------------------------------
    // Positions carried by the errors
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Position of a new action under WorldSwap.applyAction (not yet journaled).
    uint256 internal constant POS_NEW = type(uint256).max;

    /// @notice Position of the initial context of world 0 under WorldSwap.begin.
    uint256 internal constant POS_INITIAL_0 = type(uint256).max - 2;

    /// @notice Position of the initial context of world 1 under WorldSwap.begin.
    uint256 internal constant POS_INITIAL_1 = type(uint256).max - 1;

    // ---------------------------------------------------------------------------------------------------------------
    // Action kinds (closed list)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A CALL from `sender` (with `origin` as tx.origin) to `to`. The only kind; there is no cheat kind.
    /// @dev A birth of a glaux account is an ordinary ACTION_CALL to GlauxEntry with the birth kit's Entry calldata,
    /// built by WorldBirth.birthAction (test/worlds/WorldBirth.sol); no birth kind is defined here.
    uint8 internal constant ACTION_CALL = 0;
    uint8 internal constant ACTION_KIND_COUNT = 1;

    // ---------------------------------------------------------------------------------------------------------------
    // Context fields: bit i of Context.setMask marks field i as explicitly set
    // ---------------------------------------------------------------------------------------------------------------

    uint8 internal constant CTX_CHAIN_ID = 1 << 0;
    uint8 internal constant CTX_NUMBER = 1 << 1;
    uint8 internal constant CTX_TIMESTAMP = 1 << 2;
    uint8 internal constant CTX_BASEFEE = 1 << 3;
    uint8 internal constant CTX_COINBASE = 1 << 4;
    uint8 internal constant CTX_PREVRANDAO = 1 << 5;
    uint8 internal constant CTX_GASPRICE = 1 << 6;
    uint8 internal constant CTX_ALL = 0x7f;

    // ---------------------------------------------------------------------------------------------------------------
    // Field identifiers of FieldOutOfRange
    // ---------------------------------------------------------------------------------------------------------------

    uint8 internal constant FIELD_KIND = 1;
    uint8 internal constant FIELD_SET_MASK = 2;
    uint8 internal constant FIELD_CHAIN_ID = 3;
    uint8 internal constant FIELD_BASEFEE = 4;
    uint8 internal constant FIELD_GASPRICE = 5;
    uint8 internal constant FIELD_SENDER = 6;
    uint8 internal constant FIELD_ORIGIN = 7;
    uint8 internal constant FIELD_GAS = 8;
    uint8 internal constant FIELD_UNMODELLED = 9;

    // ---------------------------------------------------------------------------------------------------------------
    // Kinds of DomainViolation
    // ---------------------------------------------------------------------------------------------------------------

    uint8 internal constant KIND_STORAGE = 1;
    uint8 internal constant KIND_BALANCE = 2;
    uint8 internal constant KIND_CREATE = 3;
    uint8 internal constant KIND_NONCE = 4;
    uint8 internal constant KIND_FAULT = 5;
    uint8 internal constant KIND_SELFDESTRUCT = 6;

    // ---------------------------------------------------------------------------------------------------------------
    // Reasons of RunnerUnsupported
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A successful top-level call has a reverted subframe that emitted logs, and the recorder does not tell
    /// committed logs from reverted ones (decided by probe P-LOGS: on Foundry 1.7.1 the recorder keeps them).
    uint8 internal constant UNSUPPORTED_LOGS_IN_REVERTED_FRAME = 1;

    // ---------------------------------------------------------------------------------------------------------------
    // Limits and encoding
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Largest accepted `Action.gas`.
    uint64 internal constant GAS_CAP = 30_000_000;

    /// @notice Gas kept back on top of `gas + gas / 63` before the call, for the code that follows it in the runner.
    uint256 internal constant GAS_RESERVE = 100_000;

    /// @notice First four bytes of an encoded action.
    bytes4 internal constant ACTION_MAGIC = bytes4(keccak256("glaux.world.action/1"));

    /// @notice Encoded action header: ACTION_MAGIC (4 bytes) then the body length (uint32, big-endian).
    uint256 internal constant ACTION_HEADER_LEN = 8;

    // ---------------------------------------------------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Block and transaction context of a world (C.4 WorldContext).
    /// @dev Every field must be set explicitly: `setMask` must equal CTX_ALL. `chainId` is non-zero and differs
    /// between the two worlds; `basefee` and `gasprice` are 0 because the oracle does not model gas.
    struct Context {
        uint8 setMask;
        uint64 chainId;
        uint64 number;
        uint64 timestamp;
        uint256 basefee;
        address coinbase;
        bytes32 prevrandao;
        uint256 gasprice;
    }

    /// @notice A fixture fault knob (for example the mode word of a token fixture) written before the call.
    /// @dev `(target, slot)` must be declared in the domain; the write is part of the action and is replayed with it.
    struct Fault {
        address target;
        bytes32 slot;
        bytes32 value;
    }

    /// @notice The oracle of one action.
    /// @dev `events` are the committed logs in emission order with exact topics, data and emitter.
    /// `unmodelledWords[i]` lists, strictly ascending, the 32-byte words of `events[i].data` that are checked for
    /// presence only (zero in `events[i].data`); it has one entry per event.
    /// `post` is compared with the projection after the action only when `checkProjection` is true.
    struct Expected {
        bool success;
        bytes returndata;
        Vm.Log[] events;
        uint256[][] unmodelledWords;
        bool checkProjection;
        WorldStateReader.Projection post;
    }

    /// @notice One top-level action (C.4 Action), with everything the runner sets before the call.
    struct Action {
        uint8 kind;
        Context ctx;
        address sender;
        address origin;
        address to;
        uint256 value;
        uint64 gas;
        Fault[] faults;
        bytes data;
        Expected expected;
    }

    /// @notice What the runner observed. `events` are the committed logs; `accesses` the full state diff of the call,
    /// reverted entries included.
    struct Outcome {
        bool success;
        bytes returndata;
        Vm.Log[] events;
        Vm.AccountAccess[] accesses;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A context at `position` misses the fields in `missing` (CTX_ALL & ~setMask).
    error IncompleteContext(uint256 position, uint8 missing);

    /// @notice Field `field` (a FIELD_* id) of the action or context at `position` holds the out-of-range `value`.
    error FieldOutOfRange(uint256 position, uint8 field, uint256 value);

    /// @notice The encoded action at `position` has `have` bytes and the decoder needs `need`.
    error TruncatedAction(uint256 position, uint256 need, uint256 have);

    /// @notice The encoded action at `position` has `extra` bytes after the declared body.
    error TrailingBytes(uint256 position, uint256 extra);

    /// @notice The encoded action at `position` does not start with ACTION_MAGIC.
    error BadActionMagic(uint256 position, bytes4 magic);

    /// @notice The body of the encoded action at `position` decodes, but re-encoding the decoded action gives other
    /// bytes.
    error NonCanonicalAction(uint256 position);

    /// @notice The action at `position` mutated, or tried to mutate, `account` (and `slot` for KIND_STORAGE and
    /// KIND_FAULT, else zero) outside the declared domain.
    error DomainViolation(uint256 position, address account, bytes32 slot, uint8 kind);

    /// @notice The test frame has too little gas left to forward `gas` to the action at `position` without the
    /// EIP-150 cap shortening it.
    error RunnerGas(uint256 position, uint64 gas);

    /// @notice The action at `position` needs a capability the runner does not have (an UNSUPPORTED_* reason).
    error RunnerUnsupported(uint256 position, uint8 reason);

    // ---------------------------------------------------------------------------------------------------------------
    // Static checks (no cheatcode)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Checks a context. Returns empty bytes when it is valid, else the exact cause.
    /// @dev Order: missing bits (IncompleteContext(position, CTX_ALL & ~setMask)); bits outside CTX_ALL
    /// (FieldOutOfRange FIELD_SET_MASK); chainId == 0 (FIELD_CHAIN_ID); basefee != 0 (FIELD_BASEFEE);
    /// gasprice != 0 (FIELD_GASPRICE).
    function validateContext(Context memory c, uint256 position) internal pure returns (bytes memory cause) {
        uint8 missing = CTX_ALL & ~c.setMask;
        if (missing != 0) return abi.encodeWithSelector(IncompleteContext.selector, position, missing);
        if (c.setMask & ~CTX_ALL != 0) return _field(position, FIELD_SET_MASK, c.setMask);
        if (c.chainId == 0) return _field(position, FIELD_CHAIN_ID, 0);
        if (c.basefee != 0) return _field(position, FIELD_BASEFEE, c.basefee);
        if (c.gasprice != 0) return _field(position, FIELD_GASPRICE, c.gasprice);
        return "";
    }

    /// @notice Checks an action without the domain. Returns empty bytes when it is valid, else the exact cause.
    /// @dev Order: kind >= ACTION_KIND_COUNT (FIELD_KIND); validateContext(ctx); sender == 0 (FIELD_SENDER);
    /// origin == 0 (FIELD_ORIGIN); gas == 0 or gas > GAS_CAP (FIELD_GAS); then `expected`:
    /// unmodelledWords.length != events.length (FIELD_UNMODELLED, value = unmodelledWords.length), a list not
    /// strictly ascending, an index >= the word count of its event data, or a listed word that is not zero in the
    /// expected data (FIELD_UNMODELLED, value = the event index).
    function validateAction(Action memory a, uint256 position) internal pure returns (bytes memory cause) {
        if (a.kind >= ACTION_KIND_COUNT) return _field(position, FIELD_KIND, a.kind);
        cause = validateContext(a.ctx, position);
        if (cause.length != 0) return cause;
        if (a.sender == address(0)) return _field(position, FIELD_SENDER, 0);
        if (a.origin == address(0)) return _field(position, FIELD_ORIGIN, 0);
        if (a.gas == 0 || a.gas > GAS_CAP) return _field(position, FIELD_GAS, a.gas);
        return _validateUnmodelled(a.expected, position);
    }

    function _validateUnmodelled(Expected memory e, uint256 position) private pure returns (bytes memory) {
        if (e.unmodelledWords.length != e.events.length) {
            return _field(position, FIELD_UNMODELLED, e.unmodelledWords.length);
        }
        for (uint256 i = 0; i < e.events.length; i++) {
            uint256[] memory list = e.unmodelledWords[i];
            bytes memory data = e.events[i].data;
            uint256 words = data.length / 32;
            for (uint256 j = 0; j < list.length; j++) {
                bool bad = (j > 0 && list[j] <= list[j - 1]) || list[j] >= words || _word(data, list[j]) != 0;
                if (bad) return _field(position, FIELD_UNMODELLED, i);
            }
        }
        return "";
    }

    function _field(uint256 position, uint8 field, uint256 value) private pure returns (bytes memory) {
        return abi.encodeWithSelector(FieldOutOfRange.selector, position, field, value);
    }

    /// @dev Word `k` of `data`; the caller guarantees 32 * k + 32 <= data.length.
    function _word(bytes memory data, uint256 k) private pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(data, 32), mul(k, 32)))
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Codec
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Encodes an action into fresh bytes: ACTION_MAGIC || uint32(body.length) || body, body = abi.encode(a).
    /// @dev The result shares no memory with `a`, so later edits of `a` never reach a journal.
    function encodeAction(Action memory a) internal pure returns (bytes memory encoded) {
        bytes memory body = abi.encode(a);
        encoded = abi.encodePacked(ACTION_MAGIC, uint32(body.length), body);
    }

    /// @notice Decodes an encoded action into fresh memory. Returns the action and an empty cause, or the exact cause.
    /// @dev Checks in this order: length < ACTION_HEADER_LEN (TruncatedAction(position, ACTION_HEADER_LEN, length));
    /// magic (BadActionMagic); length < ACTION_HEADER_LEN + bodyLength (TruncatedAction(position,
    /// ACTION_HEADER_LEN + bodyLength, length)); length > ACTION_HEADER_LEN + bodyLength (TrailingBytes(position,
    /// length - ACTION_HEADER_LEN - bodyLength)), so the rule is end == limit; then abi.decode of the body and
    /// re-encoding equal to the body (NonCanonicalAction). A body that abi.decode itself rejects reverts with the
    /// decoder's own data, not with a cause; it can only come from a record re-sealed by hand.
    /// It does not run validateAction.
    function decodeAction(bytes memory encoded, uint256 position)
        internal
        pure
        returns (Action memory a, bytes memory cause)
    {
        uint256 length = encoded.length;
        if (length < ACTION_HEADER_LEN) {
            return (a, abi.encodeWithSelector(TruncatedAction.selector, position, ACTION_HEADER_LEN, length));
        }
        bytes4 magic = bytes4(encoded);
        if (magic != ACTION_MAGIC) return (a, abi.encodeWithSelector(BadActionMagic.selector, position, magic));
        uint256 bodyLength;
        assembly ("memory-safe") {
            bodyLength := shr(224, mload(add(encoded, 36)))
        }
        uint256 limit = ACTION_HEADER_LEN + bodyLength;
        if (length < limit) return (a, abi.encodeWithSelector(TruncatedAction.selector, position, limit, length));
        if (length > limit) return (a, abi.encodeWithSelector(TrailingBytes.selector, position, length - limit));
        bytes memory body = _tail(encoded, ACTION_HEADER_LEN);
        a = abi.decode(body, (Action));
        if (keccak256(abi.encode(a)) != keccak256(body)) {
            Action memory none;
            return (none, abi.encodeWithSelector(NonCanonicalAction.selector, position));
        }
    }

    /// @dev Fresh copy of `b` from byte `from` to its end. Copies whole words, then clears the word after the end so
    /// the padding of the copy is zero.
    function _tail(bytes memory b, uint256 from) private pure returns (bytes memory out) {
        uint256 n = b.length - from;
        out = new bytes(n);
        assembly ("memory-safe") {
            let src := add(add(b, 32), from)
            let dst := add(out, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } { mstore(add(dst, i), mload(add(src, i))) }
            mstore(add(dst, n), 0)
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Instrumentation and execution
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Sets the block and transaction context: vm.chainId, vm.roll, vm.warp, vm.fee, vm.coinbase,
    /// vm.prevrandao(bytes32), vm.txGasPrice. `c` must be valid (validateContext).
    function setContext(Context memory c) internal {
        VM.chainId(c.chainId);
        VM.roll(c.number);
        VM.warp(c.timestamp);
        VM.fee(c.basefee);
        VM.coinbase(c.coinbase);
        VM.prevrandao(c.prevrandao);
        VM.txGasPrice(c.gasprice);
    }

    /// @notice Closes every observer and removes every prank and mock a previous action could have left open.
    /// @dev Never relies on a snapshot to restore cheatcode state. Clears mocked calls, drains recorded logs, stops
    /// access recording and drains an open state-diff recording (both return an empty result when nothing is
    /// recording). A prank is stopped only when vm.readCallers reports one, so stopPrank never runs with nothing to
    /// stop; `run` itself uses a single-call prank that its call consumes, so it never leaves one open.
    function resetInstrumentation() internal {
        VM.clearMockedCalls();
        VM.getRecordedLogs();
        VM.stopRecord();
        VM.stopAndReturnStateDiff();
        (VmSafe.CallerMode mode,,) = VM.readCallers();
        if (mode == VmSafe.CallerMode.Prank || mode == VmSafe.CallerMode.RecurrentPrank) VM.stopPrank();
    }

    /// @notice Runs one action that passed validateAction, against domain `d`. Returns the outcome and an empty cause,
    /// or a runner cause; a contract revert is an outcome, never a cause.
    /// @dev Steps, in this order:
    /// 1. setContext(a.ctx);
    /// 2. each fault: (target, slot) declared in `d`, else DomainViolation(position, target, slot, KIND_FAULT);
    ///    then vm.store;
    /// 3. `origin` declared in `d`, else DomainViolation(position, origin, 0, KIND_NONCE);
    /// 4. gasleft() >= gas + gas / 63 + GAS_RESERVE, else RunnerGas(position, gas);
    /// 5. with no statement in between: vm.recordLogs; vm.startStateDiffRecording; vm.prank(sender, origin);
    ///    to.call{value: value, gas: gas}(data); vm.stopAndReturnStateDiff; vm.getRecordedLogs. Nothing stays open;
    /// 6. emulates the origin nonce: vm.setNonce(origin, vm.getNonce(origin) + 1), whatever the outcome;
    /// 7. checks every AccountAccess of the diff, reverted entries included, in diff order: Create
    ///    (account and accessor declared, KIND_CREATE), SelfDestruct (account and accessor, KIND_SELFDESTRUCT),
    ///    oldBalance != newBalance (account, KIND_BALANCE), value > 0 (accessor and account, KIND_BALANCE),
    ///    oldNonce != newNonce (account, KIND_NONCE), then each StorageAccess with isWrite (the pair
    ///    (storageAccess.account, slot) declared, KIND_STORAGE). The first violation returns DomainViolation;
    /// 8. committed events: all recorded logs on success, none on revert. Probe P-LOGS measured that the recorder
    ///    keeps the logs of reverted subframes, so a successful call returns RunnerUnsupported(position,
    ///    UNSUPPORTED_LOGS_IN_REVERTED_FRAME) when a recorded log may come from a reverted frame: a reverted Call or
    ///    Create entry whose account emitted one of the recorded logs, or any reverted DelegateCall or CallCode
    ///    entry while a log was recorded (the emitter of such a frame is not its `account`). The rule is
    ///    conservative: it may refuse a call whose reverted frame did not log, never accept a reverted log.
    /// On a cause the returned outcome is empty. On a cause after step 1 the EVM holds a partial action; only
    /// WorldSwap.activate makes it usable again.
    function run(Action memory a, WorldStateReader.Domain memory d, uint256 position)
        internal
        returns (Outcome memory o, bytes memory cause)
    {
        setContext(a.ctx);
        cause = _applyFaults(a.faults, d, position);
        if (cause.length != 0) return (o, cause);
        if (!WorldStateReader.containsAccount(d, a.origin)) {
            return (o, abi.encodeWithSelector(DomainViolation.selector, position, a.origin, bytes32(0), KIND_NONCE));
        }
        if (gasleft() < uint256(a.gas) + uint256(a.gas) / 63 + GAS_RESERVE) {
            return (o, abi.encodeWithSelector(RunnerGas.selector, position, a.gas));
        }
        Outcome memory r = _execute(a);
        VM.setNonce(a.origin, VM.getNonce(a.origin) + 1);
        cause = _checkDiff(r.accesses, d, position);
        if (cause.length != 0) return (o, cause);
        if (!r.success) {
            r.events = new Vm.Log[](0);
        } else if (_revertedFrameMayHaveLogged(r.accesses, r.events)) {
            return (o, abi.encodeWithSelector(RunnerUnsupported.selector, position, UNSUPPORTED_LOGS_IN_REVERTED_FRAME));
        }
        o = r;
    }

    function _applyFaults(Fault[] memory faults, WorldStateReader.Domain memory d, uint256 position)
        private
        returns (bytes memory)
    {
        for (uint256 i = 0; i < faults.length; i++) {
            Fault memory f = faults[i];
            if (!WorldStateReader.containsSlot(d, f.target, f.slot)) {
                return abi.encodeWithSelector(DomainViolation.selector, position, f.target, f.slot, KIND_FAULT);
            }
            VM.store(f.target, f.slot, f.value);
        }
        return "";
    }

    /// @dev Step 5 of run. Between the cheatcodes and the call there are only memory reads of `a`: no call, no
    /// cheatcode and no state change.
    function _execute(Action memory a) private returns (Outcome memory r) {
        VM.recordLogs();
        VM.startStateDiffRecording();
        VM.prank(a.sender, a.origin);
        (bool ok, bytes memory ret) = a.to.call{value: a.value, gas: a.gas}(a.data);
        r.accesses = VM.stopAndReturnStateDiff();
        r.events = VM.getRecordedLogs();
        r.success = ok;
        r.returndata = ret;
    }

    /// @dev Step 7 of run.
    function _checkDiff(Vm.AccountAccess[] memory diff, WorldStateReader.Domain memory d, uint256 position)
        private
        pure
        returns (bytes memory cause)
    {
        for (uint256 i = 0; i < diff.length; i++) {
            cause = _checkAccess(diff[i], d, position);
            if (cause.length != 0) return cause;
        }
    }

    function _checkAccess(Vm.AccountAccess memory x, WorldStateReader.Domain memory d, uint256 position)
        private
        pure
        returns (bytes memory)
    {
        if (x.kind == VmSafe.AccountAccessKind.Create) {
            if (!WorldStateReader.containsAccount(d, x.account)) return _violation(position, x.account, KIND_CREATE);
            if (!WorldStateReader.containsAccount(d, x.accessor)) return _violation(position, x.accessor, KIND_CREATE);
        }
        if (x.kind == VmSafe.AccountAccessKind.SelfDestruct) {
            if (!WorldStateReader.containsAccount(d, x.account)) {
                return _violation(position, x.account, KIND_SELFDESTRUCT);
            }
            if (!WorldStateReader.containsAccount(d, x.accessor)) {
                return _violation(position, x.accessor, KIND_SELFDESTRUCT);
            }
        }
        if (x.oldBalance != x.newBalance && !WorldStateReader.containsAccount(d, x.account)) {
            return _violation(position, x.account, KIND_BALANCE);
        }
        if (x.value > 0) {
            if (!WorldStateReader.containsAccount(d, x.accessor)) {
                return _violation(position, x.accessor, KIND_BALANCE);
            }
            if (!WorldStateReader.containsAccount(d, x.account)) return _violation(position, x.account, KIND_BALANCE);
        }
        if (x.oldNonce != x.newNonce && !WorldStateReader.containsAccount(d, x.account)) {
            return _violation(position, x.account, KIND_NONCE);
        }
        Vm.StorageAccess[] memory sa = x.storageAccesses;
        for (uint256 j = 0; j < sa.length; j++) {
            if (sa[j].isWrite && !WorldStateReader.containsSlot(d, sa[j].account, sa[j].slot)) {
                return
                    abi.encodeWithSelector(DomainViolation.selector, position, sa[j].account, sa[j].slot, KIND_STORAGE);
            }
        }
        return "";
    }

    function _violation(uint256 position, address account, uint8 kind) private pure returns (bytes memory) {
        return abi.encodeWithSelector(DomainViolation.selector, position, account, bytes32(0), kind);
    }

    /// @dev Step 8 of run: true when a recorded log may come from a reverted frame.
    function _revertedFrameMayHaveLogged(Vm.AccountAccess[] memory diff, Vm.Log[] memory logs)
        private
        pure
        returns (bool)
    {
        if (logs.length == 0) return false;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.AccountAccess memory x = diff[i];
            if (!x.reverted) continue;
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall || x.kind == VmSafe.AccountAccessKind.CallCode) {
                return true;
            }
            if (x.kind != VmSafe.AccountAccessKind.Call && x.kind != VmSafe.AccountAccessKind.Create) continue;
            for (uint256 j = 0; j < logs.length; j++) {
                if (logs[j].emitter == x.account) return true;
            }
        }
        return false;
    }
}
