// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ANCHORED, LOCK, MODE_PQ, SEL_UPDATE_SPEND, STATE_SLOT, UPGRADED} from "../../src/lib/GlauxConstants.sol";
import {Acct, CurveFixture, CurveOps, SpendOp} from "../spend/CurveFixture.sol";

/// @notice Test double of the cold runtime: under delegation it answers every operation with a well-formed reply
/// that carries the staged state, the staged root and the cursor fixed at construction. It reads nothing, writes
/// nothing and calls nothing.
contract StagedColdDouble {
    uint256 private immutable STAGED_STATE;
    bytes32 private immutable STAGED_ROOT;
    uint256 private immutable CURSOR;

    constructor(uint256 stagedState, bytes32 stagedRoot, uint256 cursor) {
        STAGED_STATE = stagedState;
        STAGED_ROOT = stagedRoot;
        CURSOR = cursor;
    }

    fallback(bytes calldata) external payable returns (bytes memory) {
        return abi.encode(uint256(1), STAGED_STATE, STAGED_ROOT, CURSOR);
    }
}

/// @notice The final spend of an update-and-spend is checked as a spend: the account applies the whole state guard
/// of the spend to the staged state the cold runtime returns (spec §7.1 and §7.4).
/// @dev The cold runtime is replaced by a double whose reply has the expected form and a chosen staged state. The
/// final spend is a valid spend of the account, signed for its stored state. With the stored state staged the
/// account executes it; with any forbidden flag staged, alone or combined, the account answers BadState and
/// nothing else happens: no call, no write, no log, and no access to the checks contract.
contract GlauxStagedStateGuardTest is CurveFixture {
    address internal constant SINK = address(0x51AC);
    // Selector and block count: the final spend starts at byte 5.
    uint256 internal constant CURSOR = 5;

    bytes private coldCode;

    function setUp() public override {
        super.setUp();
        coldCode = COLD.code;
    }

    function test_STAGED_forbiddenFlags_badState_n3() public {
        _everyForbiddenStagedState(_account3("glaux.staged.n3", 1, 3, 1));
    }

    function test_STAGED_forbiddenFlags_badState_n4() public {
        _everyForbiddenStagedState(_account4("glaux.staged.n4", 2, 4, 3, 2));
    }

    /// @notice Control of the root channel of the double: with the stored state staged and another root staged,
    /// the account writes that root and executes the spend.
    function test_STAGED_storedStateWithNewRoot_executes_control() public {
        Acct memory a = _account3("glaux.staged.root", 3, 1, 4);
        vm.deal(a.addr, 1 ether);
        bytes memory cd = _finalSpend(a);
        uint256 st = _state(a.addr);
        bytes32 root = keccak256("glaux.staged.new-root");
        assertTrue(root != _pqRootStored(a.addr), "control: the staged root is the stored one");

        _stage(st, root);
        (bool ok,) = a.addr.call(cd);
        vm.etch(COLD, coldCode);
        assertTrue(ok, "control: the spend on the stored state was refused");
        assertEq(_pqRootStored(a.addr), root, "control: the staged root was not written");
        assertEq(_state(a.addr), st + 1, "control: state after the spend");
        assertEq(SINK.balance, 1, "control: the call did not run");
    }

    /// @notice The final spend executes against the staged state, not against a fresh read of STATE_SLOT (ES-21).
    function test_STAGED_usesStagedStateNotStoredSlot() public {
        Acct memory a = _account3("glaux.staged.diff", 1, 2, 3);
        vm.deal(a.addr, 1 ether);
        bytes memory cd = _finalSpend(a);
        uint256 st = _state(a.addr);
        bytes32 oldRoot = _pqRootStored(a.addr);
        bytes32 newRoot = keccak256("glaux.staged.diff-root");

        // Negative: staged nonce differs from signed nonce -> spend fails and stagedRoot is rolled back.
        _stage(st + 1, newRoot);
        (bool okNeg, bytes memory retNeg) = a.addr.call(cd);
        vm.etch(COLD, coldCode);
        assertFalse(okNeg, "spend succeeded against wrong staged nonce");
        assertTrue(keccak256(retNeg) != keccak256(errBadState()), "expected auth error, got BadState");
        assertEq(_state(a.addr), st, "state changed on failed spend");
        assertEq(_pqRootStored(a.addr), oldRoot, "staged root survived failed spend");
        assertEq(SINK.balance, 0, "value moved on failed spend");

        // Positive: stored STATE_SLOT has nonce + 7, while stagedState has the signed nonce -> succeeds and writes st + 1.
        vm.store(a.addr, bytes32(STATE_SLOT), bytes32(st + 7));
        _stage(st, newRoot);
        (bool okPos,) = a.addr.call(cd);
        vm.etch(COLD, coldCode);
        assertTrue(okPos, "spend ignored stagedState and read stored STATE_SLOT");
        assertEq(_state(a.addr), st + 1, "final state did not come from stagedState");
        assertEq(_pqRootStored(a.addr), newRoot, "staged root not written");
        assertEq(SINK.balance, 1, "call did not run");
    }

    /// @notice State guard runs before expiry and encoding checks on the final spend (spec §7.1).
    function test_STAGED_guardPrecedesExpiryAndEncoding() public {
        Acct memory a = _account3("glaux.staged.order", 2, 3, 4);
        vm.deal(a.addr, 1 ether);
        uint256 st = _state(a.addr);
        bytes memory badCd = abi.encodePacked(SEL_UPDATE_SPEND, uint8(1), uint40(0));

        uint256[4] memory badStates = [st | LOCK, st | MODE_PQ, st | UPGRADED, st & ~ANCHORED];
        for (uint256 i; i < badStates.length; ++i) {
            _stage(badStates[i], keccak256("glaux.staged.order-root"));
            (bool ok, bytes memory ret) = a.addr.call(badCd);
            vm.etch(COLD, coldCode);
            assertFalse(ok, "guarded state accepted malformed spend");
            assertEq(ret, errBadState(), "guard did not precede expiry/encoding");
        }
        // Control: with valid staged state the same calldata fails with a non-BadState error.
        _stage(st, _pqRootStored(a.addr));
        (bool okCtrl, bytes memory retCtrl) = a.addr.call(badCd);
        vm.etch(COLD, coldCode);
        assertFalse(okCtrl, "control: malformed spend succeeded");
        assertTrue(keccak256(retCtrl) != keccak256(errBadState()), "control: expected expiry/encoding error");
    }

    /// @notice Out-of-range or hostile cursors returned by the cold runtime fail cleanly without effects.
    function test_STAGED_hostileCursors_revertWithoutEffects() public {
        Acct memory a = _account3("glaux.staged.cursor", 4, 1, 2);
        vm.deal(a.addr, 1 ether);
        bytes memory cd = _finalSpend(a);
        uint256 st = _state(a.addr);
        bytes32 oldRoot = _pqRootStored(a.addr);
        uint256[6] memory cursors = [uint256(0), 4, cd.length - 4, cd.length, cd.length + 1, type(uint256).max - 2];
        for (uint256 i; i < cursors.length; ++i) {
            _stageAt(st, keccak256(abi.encode("glaux.staged.cursor-root", i)), cursors[i]);
            (bool ok,) = a.addr.call(cd);
            vm.etch(COLD, coldCode);
            assertFalse(ok, "hostile cursor accepted");
            assertEq(_state(a.addr), st, "state changed on hostile cursor");
            assertEq(_pqRootStored(a.addr), oldRoot, "root changed on hostile cursor");
            assertEq(SINK.balance, 0, "value moved on hostile cursor");
        }
    }

    // ------------------------------------------------------------------------------------------------ cases

    /// @dev The fifteen staged states that leave the guard: LOCK, MODE_PQ and UPGRADED set and ANCHORED cleared,
    /// one at a time and in every combination. Then the same calldata on the stored state, as positive control.
    function _everyForbiddenStagedState(Acct memory a) private {
        vm.deal(a.addr, 1 ether);
        bytes memory cd = _finalSpend(a);
        uint256 st = _state(a.addr);
        assertEq(st & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED, "fixture: the stored state is not spendable");

        for (uint256 mask = 1; mask < 16; ++mask) {
            uint256 staged = st;
            if (mask & 1 != 0) staged |= LOCK;
            if (mask & 2 != 0) staged |= MODE_PQ;
            if (mask & 4 != 0) staged |= UPGRADED;
            if (mask & 8 != 0) staged &= ~ANCHORED;
            _refused(a, cd, staged, mask);
        }
        _executed(a, cd);
    }

    function _refused(Acct memory a, bytes memory cd, uint256 staged, uint256 mask) private {
        string memory label = string.concat("staged mask ", vm.toString(mask));
        uint256 st = _state(a.addr);
        bytes32 root = _pqRootStored(a.addr);
        uint256 balance = a.addr.balance;
        // Another root is staged as well: it must not be written.
        _stage(staged, keccak256(abi.encode("glaux.staged.other-root", mask)));

        vm.recordLogs();
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = a.addr.call(cd);
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        vm.etch(COLD, coldCode);

        assertFalse(ok, string.concat(label, ": the spend ran"));
        assertEq(ret, errBadState(), string.concat(label, ": revert data"));
        assertEq(logs.length, 0, string.concat(label, ": a log was emitted"));
        assertEq(_state(a.addr), st, string.concat(label, ": state changed"));
        assertEq(_pqRootStored(a.addr), root, string.concat(label, ": root changed"));
        assertEq(a.addr.balance, balance, string.concat(label, ": account balance changed"));
        assertEq(SINK.balance, 0, string.concat(label, ": value moved"));

        _assertOnlyColdJump(diff, a.addr, label);
    }

    /// @dev The whole trace of a refused final spend: the outer call, the clone delegating to the implementation,
    /// the cold jump. No other frame, and no storage write attempted in any of them.
    function _assertOnlyColdJump(VmSafe.AccountAccess[] memory diff, address account, string memory label)
        private
        pure
    {
        uint256 frames;
        for (uint256 i; i < diff.length; ++i) {
            VmSafe.AccountAccess memory x = diff[i];
            for (uint256 j; j < x.storageAccesses.length; ++j) {
                assertFalse(x.storageAccesses[j].isWrite, string.concat(label, ": a write was attempted"));
            }
            // A Resume entry repeats the frame that continues after a nested call: it is not an access.
            if (x.kind == VmSafe.AccountAccessKind.Resume) continue;
            if (frames == 0) {
                assertTrue(x.kind == VmSafe.AccountAccessKind.Call, string.concat(label, ": outer frame kind"));
                assertEq(x.account, account, string.concat(label, ": outer frame target"));
            } else {
                assertTrue(x.kind == VmSafe.AccountAccessKind.DelegateCall, string.concat(label, ": frame kind"));
                assertEq(x.account, frames == 1 ? IMPL : COLD, string.concat(label, ": frame target"));
            }
            ++frames;
        }
        assertEq(frames, 3, string.concat(label, ": frames of a refused final spend"));
    }

    /// @dev Positive control: the calldata refused above runs when the staged state is the stored one. After the
    /// cold jump the final spend reaches neither the cold runtime nor the checks contract (spec §4.1).
    function _executed(Acct memory a, bytes memory cd) private {
        uint256 st = _state(a.addr);
        bytes32 root = _pqRootStored(a.addr);
        _stage(st, root);

        vm.recordLogs();
        vm.startStateDiffRecording();
        (bool ok,) = a.addr.call(cd);
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        vm.etch(COLD, coldCode);

        assertTrue(ok, "control: the spend on the stored state was refused");
        assertEq(_state(a.addr), st + 1, "control: state after the spend");
        assertEq(_pqRootStored(a.addr), root, "control: root changed");
        assertEq(SINK.balance, 1, "control: the call did not run");
        assertEq(logs.length, 1, "control: logs of one spend");
        assertEq(logs[0].emitter, a.addr, "control: log emitter");

        uint256 jumps;
        uint256 calls;
        for (uint256 i; i < diff.length; ++i) {
            VmSafe.AccountAccess memory x = diff[i];
            if (x.kind == VmSafe.AccountAccessKind.Resume) continue;
            assertTrue(x.account != CHECKS, "control: the final spend reached the checks contract");
            if (x.account == COLD) {
                assertTrue(x.kind == VmSafe.AccountAccessKind.DelegateCall, "control: cold runtime not by DELEGATECALL");
                ++jumps;
            }
            if (x.kind == VmSafe.AccountAccessKind.Call && x.accessor == a.addr) {
                assertEq(x.account, SINK, "control: call target");
                ++calls;
            }
        }
        assertEq(jumps, 1, "control: the cold runtime was reached more than once");
        assertEq(calls, 1, "control: calls of the spend");
    }

    // ---------------------------------------------------------------------------------------------- helpers

    /// @dev An update-and-spend whose final spend is a valid spend of `a` for its stored state: one call that
    /// sends one wei to SINK. The double ignores the block count and returns the cursor of the spend body.
    function _finalSpend(Acct memory a) private view returns (bytes memory cd) {
        SpendOp memory op = _spendOp(a, 0, 1, CurveOps.oneCall(SINK, 1, hex""));
        bytes memory spend = _spendCalldata(op);
        cd = abi.encodePacked(SEL_UPDATE_SPEND, uint8(1));
        for (uint256 i = 4; i < spend.length; ++i) {
            cd = abi.encodePacked(cd, spend[i]);
        }
        assertEq(cd.length, spend.length + 1, "fixture: final spend length");
    }

    function _stage(uint256 stagedState, bytes32 stagedRoot) private {
        _stageAt(stagedState, stagedRoot, CURSOR);
    }

    function _stageAt(uint256 stagedState, bytes32 stagedRoot, uint256 cursor) private {
        vm.etch(COLD, address(new StagedColdDouble(stagedState, stagedRoot, cursor)).code);
    }
}
