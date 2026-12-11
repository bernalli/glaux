// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ECall, GlauxEncoder, GlauxGen, Rng} from "../lib/GlauxEncoder.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";

/// @notice Row UNKNOWN before MIGRA (spec §5.9; §5.10; unknown selector and short calldata, §11.1): non-empty
/// calldata without a known selector, and calldata of 1-3 bytes. Only empty calldata is a plain value transfer, which
/// the clone runtime accepts without entering the implementation. Every other unknown input, with or without value,
/// reads STATE_SLOT and reverts with exactly NoModule(), with balances, storage and logs unchanged. v0.6.0: when
/// ANCHORED is set and LOCK is clear (a pre-MIGRA opt-in module is supported), the account reads the routing record,
/// MODULE_SLOT and MODULE_HASH_SLOT once each (both zero here, so nothing is forwarded) before the refusal; on any
/// other state neither module slot is read.
/// @dev Every case runs on three states: an uninitialized clone (state 0), a forged anchored clone, and the same
/// with LOCK on; none of them passes the state guard. Forwarding to an admissible module, with or without value,
/// requires MODE_PQ or UPGRADED and is covered by the module tests. Known selectors are excluded from the unknown
/// domain through isKnown().
contract GlauxUnknownTest is GlauxTestBase {
    uint8 private constant ST_ZERO = 0;
    uint8 private constant ST_ANCHORED = 1;
    uint8 private constant ST_LOCKED = 2;

    /// @dev The 4337 execution selector before the per-call gas budget became part of the signed Calls. The current
    /// selector is bytes4(keccak256("glaux.execute4337WithCallGas")); the account no longer dispatches this one.
    bytes4 private constant HISTORIC_EXEC4337 = bytes4(keccak256("glaux.execute4337"));
    uint256 private constant HISTORIC_FUNDS = 1 ether;
    uint256 private constant HISTORIC_SENT = 7 wei;
    uint32 private constant HISTORIC_MIN_CALL_GAS = 1_000_000;

    // ======================================================================================= fixed 4-byte selectors

    // Spec §5.9: callvalue > 0 does not bypass the state guard; outside active PQ mode the call reverts with
    // NoModule and the value stays with the sender (§11.1, unknown selector).
    function test_UNKNOWN_1_fixedUnknownSelectors_valuePositive_NoModule_uninitialized() public {
        _fixedSelectorsRefusedWithValue(ST_ZERO);
    }

    function test_UNKNOWN_1_fixedUnknownSelectors_valuePositive_NoModule_anchored() public {
        _fixedSelectorsRefusedWithValue(ST_ANCHORED);
    }

    // LOCK fails the state guard: the error is still NoModule, not BadState.
    function test_UNKNOWN_1_fixedUnknownSelectors_valuePositive_NoModule_anchoredLocked() public {
        _fixedSelectorsRefusedWithValue(ST_LOCKED);
    }

    // Spec §5.9, line 1383: callvalue 0 and no module after MIGRA gives NoModule (§7.10, line 2189).
    function test_F17_UNKNOWN_3_fixedUnknownSelectors_valueZero_NoModule_uninitialized() public {
        _fixedSelectorsNoModule(ST_ZERO);
    }

    function test_F17_UNKNOWN_3_fixedUnknownSelectors_valueZero_NoModule_anchored() public {
        _fixedSelectorsNoModule(ST_ANCHORED);
    }

    // With LOCK on the error is still NoModule, not BadState: the row has no LOCK step.
    function test_F17_UNKNOWN_3_fixedUnknownSelectors_valueZero_NoModule_anchoredLocked() public {
        _fixedSelectorsNoModule(ST_LOCKED);
    }

    // The sender does not matter: from an EOA the call is refused the same way and the EOA keeps its value (spec
    // §5.9; §5.10).
    function test_UNKNOWN_1_valuePositive_fromEoa_NoModule() public {
        vm.deal(ORIGIN, 10 ether);
        for (uint8 k = 0; k < 3; k++) {
            address acct = _account(k);
            _expectNoModuleWithValue(ORIGIN, acct, 1 ether, abi.encodePacked(bytes4(0xdeadbeef), nextWord()));
            _expectNoModuleWithValue(ORIGIN, acct, 1, hex"e8");
        }
    }

    // Control: empty calldata is a plain value transfer. The clone runtime accepts it without entering the
    // implementation, so it is credited on every state of this file (spec §5.9).
    function test_UNKNOWN_emptyCalldata_valuePositive_creditedWithoutDelegate() public {
        vm.deal(ORIGIN, 10 ether);
        for (uint8 k = 0; k < 3; k++) {
            address acct = _account(k);
            _expectPlainTransferCredited(address(this), acct, 1 ether);
            _expectPlainTransferCredited(ORIGIN, acct, 1);
        }
    }

    // ===================================================================== historic execute4337 selector

    // The historic 4337 selector is unknown, so it follows the unknown row (spec §5.9; unknown selector, §11.1) even
    // from the EntryPoint and even when the bytes after it are a well-formed body of the current selector for that
    // account. A dispatcher that still matched it would run the batch (a CALL) or revert with BadState, and both
    // fail here: the expected revert is exactly NoModule, with or without value.
    function test_F17_historicExec4337Selector_isOutsideTheKnownSet() public pure {
        assertTrue(HISTORIC_EXEC4337 != SEL_EXEC4337, "historic selector equals the current one");
        assertFalse(isKnown(HISTORIC_EXEC4337), "historic selector is in the known set");
    }

    function test_UNKNOWN_1_historicExec4337Selector_wellFormedBody_valuePositive_NoModule_uninitialized() public {
        _historicRefusedWithValue(ST_ZERO);
    }

    function test_UNKNOWN_1_historicExec4337Selector_wellFormedBody_valuePositive_NoModule_anchored() public {
        _historicRefusedWithValue(ST_ANCHORED);
    }

    function test_UNKNOWN_1_historicExec4337Selector_wellFormedBody_valuePositive_NoModule_anchoredLocked() public {
        _historicRefusedWithValue(ST_LOCKED);
    }

    function test_F17_UNKNOWN_3_historicExec4337Selector_wellFormedBody_valueZero_NoModule_uninitialized() public {
        _historicNoModule(ST_ZERO);
    }

    function test_F17_UNKNOWN_3_historicExec4337Selector_wellFormedBody_valueZero_NoModule_anchored() public {
        _historicNoModule(ST_ANCHORED);
    }

    function test_F17_UNKNOWN_3_historicExec4337Selector_wellFormedBody_valueZero_NoModule_anchoredLocked() public {
        _historicNoModule(ST_LOCKED);
    }

    // =============================================================================== fuzzed 4-byte selectors

    // Spec §5.9; unknown selector (§11.1). Any selector outside the known set, any tail, any positive value.
    function testFuzz_UNKNOWN_1_unknownSelector_valuePositive_NoModule(
        bytes4 sel,
        bytes memory tail,
        uint256 value,
        uint8 kind,
        bytes32 seed
    ) public {
        // knownSelectors() includes decodeValidation (spec §5.10), so the domain excludes it.
        vm.assume(!isKnown(sel));
        reseed(seed);
        value = bound(value, 1, 100 ether);
        address acct = _account(kind % 3);
        _expectNoModuleWithValue(address(this), acct, value, abi.encodePacked(sel, tail));
    }

    // Spec §5.9, line 1383; unknown selector (§11.1, line 2824).
    function testFuzz_F17_UNKNOWN_3_unknownSelector_valueZero_NoModule(
        bytes4 sel,
        bytes memory tail,
        uint8 kind,
        bytes32 seed
    ) public {
        vm.assume(!isKnown(sel));
        reseed(seed);
        address acct = _account(kind % 3);
        _expectNoModule(acct, abi.encodePacked(sel, tail));
    }

    // ==================================================================================== 1-3 bytes of calldata

    // short calldata (spec §11.1, line 2827; §5.9, line 1383): 1-3 bytes follow unknown selector, including every prefix of a known
    // selector, so a dispatcher that matched a selector on fewer than 4 bytes fails here.
    function test_UNKNOWN_1_shortCalldata_valuePositive_NoModule_uninitialized() public {
        _shortCalldataRefusedWithValue(ST_ZERO);
    }

    function test_UNKNOWN_1_shortCalldata_valuePositive_NoModule_anchored() public {
        _shortCalldataRefusedWithValue(ST_ANCHORED);
    }

    function test_UNKNOWN_1_shortCalldata_valuePositive_NoModule_anchoredLocked() public {
        _shortCalldataRefusedWithValue(ST_LOCKED);
    }

    function test_F18_UNKNOWN_3_shortCalldata_valueZero_NoModule_uninitialized() public {
        _shortCalldataNoModule(ST_ZERO);
    }

    function test_F18_UNKNOWN_3_shortCalldata_valueZero_NoModule_anchored() public {
        _shortCalldataNoModule(ST_ANCHORED);
    }

    function test_F18_UNKNOWN_3_shortCalldata_valueZero_NoModule_anchoredLocked() public {
        _shortCalldataNoModule(ST_LOCKED);
    }

    // short calldata (spec §11.1), fuzzed bytes, length and positive value.
    function testFuzz_UNKNOWN_1_shortCalldata_valuePositive_NoModule(
        bytes3 raw,
        uint256 len,
        uint256 value,
        uint8 kind,
        bytes32 seed
    ) public {
        reseed(seed);
        len = bound(len, 1, 3);
        value = bound(value, 1, 100 ether);
        address acct = _account(kind % 3);
        _expectNoModuleWithValue(address(this), acct, value, _prefix(abi.encodePacked(raw), len));
    }

    function testFuzz_F18_UNKNOWN_3_shortCalldata_valueZero_NoModule(bytes3 raw, uint256 len, uint8 kind, bytes32 seed)
        public
    {
        reseed(seed);
        len = bound(len, 1, 3);
        address acct = _account(kind % 3);
        _expectNoModule(acct, _prefix(abi.encodePacked(raw), len));
    }

    // ================================================================== compact selector state and dispatch guards

    /// @notice State rejection and upgraded dispatch without a module precede body checks at every tested value
    /// (spec §8.1). An anchored clone with MODE_PQ alone reaches the PQ spend and module change grammars, where
    /// every tested tail is truncated (spec §7.8).
    function test_DISPATCH_compactSelectors_rejectedStates() public {
        _assertCompactSelectorErrors(_account(ST_ZERO), false, false, errBadState());

        uint256[8] memory flags = [
            uint256(0),
            LOCK,
            MODE_PQ,
            UPGRADED,
            LOCK | MODE_PQ,
            LOCK | UPGRADED,
            MODE_PQ | UPGRADED,
            LOCK | MODE_PQ | UPGRADED
        ];
        for (uint256 i = 0; i < flags.length; i++) {
            address acct = _account(ST_ANCHORED);
            orState(acct, flags[i]);
            bool certGuardPasses = flags[i] & (LOCK | UPGRADED) == 0;
            bool routesToCore = flags[i] & (LOCK | UPGRADED) == UPGRADED;
            _assertCompactSelectorErrors(
                acct, flags[i] == 0, certGuardPasses, routesToCore ? errNoModule() : errBadState()
            );
        }
    }

    function _assertCompactSelectorErrors(
        address acct,
        bool curveGuardsPass,
        bool certGuardPasses,
        bytes memory stateError
    ) private {
        bytes4[7] memory sels = [
            SEL_SPEND, SEL_UPDATE_SPEND, SEL_CONFIG, SEL_PQ_CERT, SEL_MIGRA, SEL_PQ_SPEND, SEL_PQ_MODULE
        ];
        uint256[3] memory values = [uint256(0), 1, 1 ether];
        uint256[4] memory slots = snapshotSlots(acct);
        for (uint256 i = 0; i < sels.length; i++) {
            bool curveGuarded = sels[i] == SEL_SPEND || sels[i] == SEL_UPDATE_SPEND || sels[i] == SEL_CONFIG;
            // The state guard of MIGRA is the one of the curve operations (spec §7.8, line 3116).
            if (curveGuardsPass && (curveGuarded || sels[i] == SEL_MIGRA)) continue;
            if (certGuardPasses && sels[i] == SEL_PQ_CERT) continue;
            bool pqOnly = sels[i] == SEL_PQ_SPEND || sels[i] == SEL_PQ_MODULE;
            bytes memory expected = pqOnly && certGuardPasses && !curveGuardsPass ? errBadEncoding() : stateError;
            for (uint256 shape = 0; shape < _TAIL_SHAPES; shape++) {
                bytes memory data = abi.encodePacked(sels[i], _tail(shape));
                for (uint256 v = 0; v < values.length; v++) {
                    expectRevertExactKeepsBalances(acct, values[v], data, expected);
                }
            }
        }
        assertSlotsUnchanged(acct, slots);
    }

    // ============================================================================================== runners

    function _fixedSelectorsRefusedWithValue(uint8 kind) private {
        address acct = _account(kind);
        bytes4[] memory sels = _fixedUnknownSelectors();
        uint256[3] memory values = [uint256(1), 1 gwei, 1 ether];
        for (uint256 i = 0; i < sels.length; i++) {
            _expectNoModuleWithValue(
                address(this), acct, values[i % 3], abi.encodePacked(sels[i], _tail(i % _TAIL_SHAPES))
            );
        }
    }

    function _fixedSelectorsNoModule(uint8 kind) private {
        address acct = _account(kind);
        bytes4[] memory sels = _fixedUnknownSelectors();
        for (uint256 i = 0; i < sels.length; i++) {
            _expectNoModule(acct, abi.encodePacked(sels[i], _tail(i % _TAIL_SHAPES)));
        }
    }

    function _shortCalldataRefusedWithValue(uint8 kind) private {
        address acct = _account(kind);
        bytes[] memory cds = _shortCalldatas();
        uint256[3] memory values = [uint256(1), 1 gwei, 1 ether];
        for (uint256 i = 0; i < cds.length; i++) {
            _expectNoModuleWithValue(address(this), acct, values[i % 3], cds[i]);
        }
    }

    function _shortCalldataNoModule(uint8 kind) private {
        address acct = _account(kind);
        bytes[] memory cds = _shortCalldatas();
        for (uint256 i = 0; i < cds.length; i++) {
            _expectNoModule(acct, cds[i]);
        }
    }

    /// @dev From the EntryPoint, an EOA and this contract, with a one-transfer batch and an empty batch.
    function _historicRefusedWithValue(uint8 kind) private {
        address[3] memory senders = [ENTRYPOINT, CALLER, address(this)];
        uint256[3] memory values = [uint256(1), 1 gwei, 1 ether];
        vm.deal(ENTRYPOINT, 10 ether);
        vm.deal(CALLER, 10 ether);
        for (uint256 s = 0; s < senders.length; s++) {
            for (uint256 b = 0; b < 2; b++) {
                (address acct, bytes memory body) = _historicCase(kind, b == 0);
                _expectNoModuleWithValue(
                    senders[s], acct, values[(s + b) % 3], abi.encodePacked(HISTORIC_EXEC4337, body)
                );
                _controlCurrentSelector(kind, acct, body, b == 0);
            }
        }
    }

    function _historicNoModule(uint8 kind) private {
        address[3] memory senders = [ENTRYPOINT, CALLER, address(this)];
        for (uint256 s = 0; s < senders.length; s++) {
            for (uint256 b = 0; b < 2; b++) {
                (address acct, bytes memory body) = _historicCase(kind, b == 0);
                _expectNoModuleFrom(senders[s], acct, abi.encodePacked(HISTORIC_EXEC4337, body));
                _controlCurrentSelector(kind, acct, body, b == 0);
            }
        }
    }

    /// @dev An account in state `kind`, funded, and a well-formed body of the current selector for it:
    /// expectedConfig(32) || expectedUpdateNonce(2) || Calls (spec §5.6), with the account's own commitment (its
    /// CREATE2 salt at state zero) and update nonce, and either one transfer with a signed minimum call gas or no call.
    function _historicCase(uint8 kind, bool oneCall) private returns (address acct, bytes memory body) {
        bytes32 c;
        (acct, c) = _accountAndConfig(kind);
        vm.deal(acct, HISTORIC_FUNDS);
        ECall[] memory cs = new ECall[](oneCall ? 1 : 0);
        if (oneCall) cs[0] = ECall(RECIPIENT, HISTORIC_SENT, HISTORIC_MIN_CALL_GAS, hex"c0ffee");
        body = GlauxEncoder.exec4337Body(c, uint16(stateOf(acct) >> 40), cs);
    }

    /// @dev Control that the body is not a random tail: on the anchored state without LOCK, the same bytes under the
    /// current selector, from the EntryPoint, run the batch. Called after the historic call, so it cannot mask it.
    function _controlCurrentSelector(uint8 kind, address acct, bytes memory body, bool oneCall) private {
        if (kind != ST_ANCHORED) return;
        uint256 recipientBefore = RECIPIENT.balance;
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(acct, 0, abi.encodePacked(SEL_EXEC4337, body));
        assertTrue(ok, "control: the body is not accepted under the current selector");
        assertEq(ret.length, 0, "control: returndata not empty");
        assertEq(RECIPIENT.balance, recipientBefore + (oneCall ? HISTORIC_SENT : 0), "control: batch did not run");
    }

    // ============================================================================================ assertions

    /// @dev Step 1 of the row with callvalue > 0: the value does not bypass the state guard. The call reverts with
    /// exactly NoModule(); the value is not credited and the sender keeps it; the four slots are unchanged; STATE_SLOT
    /// is read and neither module slot is (the guard precedes the module lookup); no storage write (not even a
    /// reverted or same-value one), no log, and no call, creation or selfdestruct beyond the one DELEGATECALL of the
    /// clone to the implementation (spec §5.9; §5.10; unknown selector, §11.1). No ERC-1820 access on any path.
    function _expectNoModuleWithValue(address from, address acct, uint256 value, bytes memory data) private {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 fromBefore = from.balance;
        // v0.6.0: a pre-MIGRA opt-in module is supported on an anchored account with LOCK clear, so nonempty unknown
        // calldata asks for the routing record there (MODULE_SLOT and MODULE_HASH_SLOT, once each, both zero) before
        // NoModule. On any other state the refusal precedes both slot reads.
        uint256 stBefore = stateOf(acct);
        uint256 routingReads = (stBefore & ANCHORED != 0 && stBefore & LOCK == 0) ? 1 : 0;

        vm.recordLogs();
        startDiff();
        if (from != address(this)) vm.prank(from);
        (bool ok, bytes memory ret) = callRaw(acct, value, data);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertFalse(ok, "UNKNOWN with value: call succeeded, NoModule was expected");
        assertEq(ret, errNoModule(), "UNKNOWN with value: revert data is not NoModule()");
        assertEq(acct.balance, acctBefore, "UNKNOWN with value: value credited by a reverted call");
        assertEq(from.balance, fromBefore, "UNKNOWN with value: sender balance changed by a reverted call");
        assertSlotsUnchanged(acct, slots);
        assertGt(_slotReads(a, acct, STATE_SLOT), 0, "UNKNOWN with value: STATE_SLOT not read before the refusal");
        assertEq(
            _slotReads(a, acct, MODULE_SLOT), routingReads, "UNKNOWN with value: MODULE_SLOT reads before the refusal"
        );
        assertEq(
            _slotReads(a, acct, MODULE_HASH_SLOT),
            routingReads,
            "UNKNOWN with value: MODULE_HASH_SLOT reads before the refusal"
        );
        assertEq(countWrites(a, acct, true), 0, "storage write on the account");
        assertEq(countWrites(a, IMPL_ADDR, true), 0, "storage write on the implementation");
        assertNoLogs(logs);
        assertEq(
            countCalls(a, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall),
            1,
            "the clone did not delegate exactly once to the implementation"
        );
        // The recorder does not attribute the DELEGATECALL above to the clone (see countCalls); a call issued inside
        // the delegated frame is attributed to the account or to the implementation: both must be zero.
        assertEq(_callLikeFrom(a, acct) + _callLikeFrom(a, IMPL_ADDR), 0, "call beyond clone to implementation");
        assertNoAccess(a, ERC1820_REGISTRY);
        assertNoAccess(a, MODULE);
    }

    /// @dev Empty calldata with value: success, empty returndata, the value credited, the four slots unchanged, and no
    /// DELEGATECALL to the implementation (the clone runtime stops on calldatasize() == 0).
    function _expectPlainTransferCredited(address from, address acct, uint256 value) private {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 fromBefore = from.balance;

        vm.recordLogs();
        startDiff();
        if (from != address(this)) vm.prank(from);
        (bool ok, bytes memory ret) = callRaw(acct, value, "");
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertTrue(ok, "plain transfer reverted");
        assertEq(ret.length, 0, "plain transfer: returndata not empty");
        assertEq(acct.balance, acctBefore + value, "plain transfer: value not credited");
        assertEq(from.balance, fromBefore - value, "plain transfer: sender not debited");
        assertSlotsUnchanged(acct, slots);
        assertEq(countWrites(a, acct, true), 0, "plain transfer: storage write on the account");
        assertNoLogs(logs);
        assertEq(
            countCalls(a, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall),
            0,
            "plain transfer: the clone delegated to the implementation"
        );
    }

    /// @dev Reads (not writes) of `slot` in `acct`'s storage, reverted or not.
    function _slotReads(Vm.AccountAccess[] memory a, address acct, uint256 slot) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == acct && s[j].slot == bytes32(slot) && !s[j].isWrite) n++;
            }
        }
    }

    /// @dev Step 3 of the row: exactly NoModule() (spec §5.9; §7.10). Value 0, so no balance can move; the helper
    /// still checks both balances.
    function _expectNoModule(address acct, bytes memory data) private {
        uint256[4] memory slots = snapshotSlots(acct);
        expectRevertExactKeepsBalances(acct, 0, data, errNoModule());
        assertSlotsUnchanged(acct, slots);
    }

    /// @dev Step 3 of the row from a chosen sender: exactly NoModule(), no balance moved, the four slots unchanged.
    function _expectNoModuleFrom(address from, address acct, bytes memory data) private {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 fromBefore = from.balance;
        if (from != address(this)) vm.prank(from);
        (bool ok, bytes memory ret) = callRaw(acct, 0, data);
        assertFalse(ok, "UNKNOWN with value 0: call succeeded, NoModule was expected");
        assertEq(ret, errNoModule(), "UNKNOWN with value 0: revert data is not NoModule()");
        assertEq(acct.balance, acctBefore, "account balance changed by a reverted call");
        assertEq(from.balance, fromBefore, "sender balance changed by a reverted call");
        assertSlotsUnchanged(acct, slots);
    }

    /// @dev Call, DelegateCall, CallCode, StaticCall, Create and SelfDestruct accesses issued by `from`.
    function _callLikeFrom(Vm.AccountAccess[] memory a, address from) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            VmSafe.AccountAccessKind k = a[i].kind;
            if (k == VmSafe.AccountAccessKind.DelegateCall || k == VmSafe.AccountAccessKind.CallCode) {
                if (k == VmSafe.AccountAccessKind.CallCode || a[i].account != IMPL_ADDR) n++;
                continue;
            }
            if (a[i].accessor != from) continue;
            if (
                k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall
                    || k == VmSafe.AccountAccessKind.Create || k == VmSafe.AccountAccessKind.SelfDestruct
            ) n++;
        }
    }

    /// @notice Spec 5.9, line 1382: the no-forwarding observer sees a nested DELEGATECALL.
    function test_DELEGATE_ACCESSOR1_nestedDelegatecall_isObserved() public {
        (address acct,) = freshClone();
        vm.etch(RECIPIENT, hex"00");
        vm.etch(IMPL_ADDR, abi.encodePacked(hex"5f5f5f5f73", RECIPIENT, hex"5af45000"));
        startDiff();
        callOkValue(acct, 0, hex"01");
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(countCalls(a, acct, RECIPIENT, VmSafe.AccountAccessKind.DelegateCall), 1, "nested delegate");
        assertEq(_callLikeFrom(a, acct), 1, "observer missed the nested delegate");
    }

    // ================================================================================================ inputs

    /// @dev The three states of this file. Anchored: a reachable forged anchored clone (reachableAnchoredClone: just
    /// born, updateNonce 0, or after curve changes; n 3 or 4, m 0 to 4; spec §5.4, line 1047); locked: the same
    /// with LOCK on.
    function _account(uint8 kind) private returns (address acct) {
        (acct,) = _accountAndConfig(kind);
    }

    /// @dev _account, also returning the CREATE2 salt (state zero) or the anchored commitment.
    function _accountAndConfig(uint8 kind) private returns (address acct, bytes32 c) {
        if (kind == ST_ZERO) {
            (acct, c) = freshClone();
            assertEq(stateOf(acct), 0, "fresh clone state not zero");
            return (acct, c);
        }
        (acct, c) = reachableAnchoredClone();
        if (kind == ST_LOCKED) orState(acct, LOCK);
    }

    /// @dev Fixed unknown selectors: all zero, all one, an arbitrary word, the two members of the known set that are
    /// not account functions, every known selector with its lowest or highest bit flipped, and the historic 4337
    /// selector.
    function _fixedUnknownSelectors() private pure returns (bytes4[] memory out) {
        bytes4[] memory known = knownSelectors();
        bytes4[] memory tmp = new bytes4[](6 + 2 * known.length);
        uint256 k;
        tmp[k++] = 0x00000000;
        tmp[k++] = 0xffffffff;
        tmp[k++] = 0xdeadbeef;
        // The ERC-1155 receiver interface id is an ERC-165 answer, not a function (spec §5.9, lines 1378-1380),
        // and createSender belongs to the EntryPoint's SenderCreator: neither is an account function (spec §5.10,
        // lines 1397-1398), so both reach the unknown row.
        tmp[k++] = IID_ERC1155_RECEIVER;
        tmp[k++] = SEL_CREATE_SENDER;
        for (uint256 i = 0; i < known.length; i++) {
            bytes4 low = known[i] ^ bytes4(0x00000001);
            bytes4 high = known[i] ^ bytes4(0x80000000);
            if (!isKnown(low)) tmp[k++] = low;
            if (!isKnown(high)) tmp[k++] = high;
        }
        // The 4337 selector changed when the per-call gas budget entered the signed Calls; the old one is no longer
        // dispatched, so it is an unknown selector (spec §5.9, lines 1554-1555) on every state.
        tmp[k++] = HISTORIC_EXEC4337;
        out = new bytes4[](k);
        for (uint256 i = 0; i < k; i++) {
            out[i] = tmp[i];
        }
    }

    uint256 private constant _TAIL_SHAPES = 6;

    /// @dev Tails of 0, 1, 28, 32, 33 and 293 bytes: the selector alone, unaligned lengths, a full word, and the
    /// length of an n=4 HashOpening.
    function _tail(uint256 shape) private returns (bytes memory) {
        uint256[6] memory lens = [uint256(0), 1, 28, 32, 33, 293];
        return _randBytes(lens[shape]);
    }

    /// @dev Every 1-, 2- and 3-byte prefix of every known selector, the all-zero and all-one strings of each
    /// length, and six random strings of 1-3 bytes.
    function _shortCalldatas() private returns (bytes[] memory out) {
        bytes4[] memory known = knownSelectors();
        out = new bytes[](3 * known.length + 6 + 6);
        uint256 k;
        for (uint256 i = 0; i < known.length; i++) {
            bytes memory s = abi.encodePacked(known[i]);
            for (uint256 len = 1; len <= 3; len++) {
                out[k++] = _prefix(s, len);
            }
        }
        out[k++] = hex"00";
        out[k++] = hex"0000";
        out[k++] = hex"000000";
        out[k++] = hex"ff";
        out[k++] = hex"ffff";
        out[k++] = hex"ffffff";
        for (uint256 i = 0; i < 6; i++) {
            out[k++] = _randBytes(1 + (i % 3));
        }
    }

    function _prefix(bytes memory b, uint256 len) private pure returns (bytes memory p) {
        p = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            p[i] = b[i];
        }
    }

    function _randBytes(uint256 len) private returns (bytes memory out) {
        Rng memory r = rng;
        out = GlauxGen.randBytes(r, len);
        rng = r;
    }
}
