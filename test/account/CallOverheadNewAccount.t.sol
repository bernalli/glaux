// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BBirth} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {GlauxWrapperKit} from "./GlauxDecode.t.sol";

/// @notice The gas guard before each signed call of execute4337. A call needs OVERHEAD + m + floor((m - 1) / 63)
/// gas at the guard. A value transfer to an account with no balance and no code may create that account, so it
/// needs OVERHEAD_NEW_ACCOUNT in place of OVERHEAD. A zero-value call, or a transfer to an account with a balance
/// or code, never pays the new-account overhead.
/// @dev Every frontier is measured, not assumed. A bisection runs on the gas limit of the clone frame. Each trial
/// starts from the same state with the target cooled, and the clone, the implementation and the account slots are
/// warmed once beforehand. The variants differ only in the target account, so two frontiers differ only by the
/// difference of their bounds, carried through the 63/64 rule of the clone's DELEGATECALL.
contract CallOverheadNewAccountTest is GlauxWrapperKit {
    /// @dev The two bounds of the account's call guard (src/GlauxAccount.sol).
    uint256 private constant OVERHEAD = 39_456;
    uint256 private constant OVERHEAD_NEW_ACCOUNT = 250_000;
    /// @dev The signed budget m of the call under test.
    uint32 private constant BUDGET = 30_000;
    /// @dev Gas this frame spends between the forwarding check of a trial and its CALL (prank, argument copy, CALL).
    uint256 private constant TRIAL_MARGIN = 50_000;
    /// @dev Upper end of every bisection: above each frontier measured here.
    uint256 private constant SEARCH_HIGH = 2_000_000;
    /// @dev Gas of the instructions that select the replacement bound once both target probes ran, with margin.
    uint256 private constant INSTRUCTION_SLACK = 32;
    address private constant TARGET = address(uint160(uint256(keccak256("glaux.test.callOverhead.target"))));
    /// @dev GAS, MSTORE, REVERT with the gas at entry minus two.
    bytes private constant METER = hex"5a5f5260205ffd";

    /// @dev Target states, set on the target before a measurement.
    uint8 private constant EMPTY = 0;
    uint8 private constant FUNDED = 1;
    uint8 private constant CONTRACT = 2;
    uint8 private constant NONCE_ONLY = 3;

    /// @notice A transfer to an empty account is guarded by OVERHEAD_NEW_ACCOUNT in place of OVERHEAD, not in
    /// addition to it. The two frontiers differ by (OVERHEAD_NEW_ACCOUNT - OVERHEAD) carried through 63/64. One gas
    /// below each frontier, the guard refuses with BadState() and nothing moves. At the frontier the transfer lands.
    function test_newAccount_overheadReplacesCallOverhead() public {
        BBirth memory b = _ready();
        uint256 base = vm.snapshotState();
        uint256 gNew = _frontier(b, EMPTY, 1, base);
        uint256 gFunded = _frontier(b, FUNDED, 1, base);

        // Through 63/64 a bound difference d moves the frontier by d + floor(d / 63) or one more. The guard runs the
        // same target probes on both paths; only the few instructions that select the replacement bound differ.
        uint256 delta = OVERHEAD_NEW_ACCOUNT - OVERHEAD;
        uint256 shift = gNew - gFunded;
        assertGe(shift, delta + delta / 63, "frontier shift below the replaced bound");
        assertLe(shift, delta + delta / 63 + INSTRUCTION_SLACK, "frontier shift above the replaced bound");
        uint256 added = OVERHEAD_NEW_ACCOUNT + OVERHEAD_NEW_ACCOUNT / 63;
        assertLt(shift, added, "the new-account overhead was added to the call overhead");

        _expectFrontier(b, EMPTY, 1, base, gNew);
        _expectFrontier(b, FUNDED, 1, base, gFunded);
    }

    /// @notice An account that already holds a balance or code is not charged the new-account overhead: an EOA with a
    /// balance and a contract without one share one frontier. At that limit, the same transfer to an empty account is
    /// refused by the guard with BadState(), and no value moves.
    function test_existingAccount_notChargedNewAccountOverhead() public {
        BBirth memory b = _ready();
        uint256 base = vm.snapshotState();
        uint256 gFunded = _frontier(b, FUNDED, 1, base);
        uint256 gContract = _frontier(b, CONTRACT, 1, base);
        assertEq(gContract, gFunded, "contract and funded EOA frontiers");

        _expectFrontier(b, CONTRACT, 1, base, gContract);
        _expectRefused(b, EMPTY, 1, base, gFunded);
        assertLt(gFunded, _frontier(b, EMPTY, 1, base), "empty target below the existing-account frontier");
    }

    /// @notice The guard tests balance and code only. An account with a nonce and neither balance nor code is counted
    /// as new, which overstates the bound and is safe: its frontier is the new-account one.
    function test_nonceOnlyAccount_countedAsNew() public {
        BBirth memory b = _ready();
        uint256 base = vm.snapshotState();
        uint256 gNew = _frontier(b, EMPTY, 1, base);
        uint256 gNonce = _frontier(b, NONCE_ONLY, 1, base);
        assertEq(gNonce, gNew, "nonce-only and empty frontiers");
        _expectFrontier(b, NONCE_ONLY, 1, base, gNonce);
    }

    /// @notice A zero-value call never pays the new-account overhead, even to an empty account: its frontier sits
    /// below the funded-EOA frontier of a value transfer (no balance or code probe of the target), far below the
    /// new-account one, and the call runs at it.
    function test_zeroValue_neverChargedNewAccountOverhead() public {
        BBirth memory b = _ready();
        uint256 base = vm.snapshotState();
        uint256 gZero = _frontier(b, EMPTY, 0, base);
        uint256 gFunded = _frontier(b, FUNDED, 1, base);
        uint256 gNew = _frontier(b, EMPTY, 1, base);
        assertLe(gZero, gFunded, "zero-value frontier above the ordinary bound");
        assertLt(gFunded - gZero, 5_000, "zero-value frontier off the ordinary bound");
        assertGt(gNew - gZero, OVERHEAD_NEW_ACCOUNT - OVERHEAD, "zero-value frontier near the new-account bound");

        _expectFrontier(b, EMPTY, 0, base, gZero);
        _expectRuns(b, EMPTY, 0, base, gFunded);
    }

    /// @notice The new-account bound is headroom for the transfer, not gas for the callee. A contract callee
    /// receives exactly m, plus the 2300 stipend of a value call. This holds at its own frontier, at the
    /// new-account frontier and with a large limit.
    function test_callee_receivesExactlyBudget() public {
        BBirth memory b = _ready();
        uint256 base = vm.snapshotState();
        uint256 gNew = _frontier(b, EMPTY, 1, base);
        uint256 gContract = _frontier(b, CONTRACT, 1, base);
        uint256[3] memory limits = [gContract, gNew, 20_000_000];
        for (uint256 value; value < 2; ++value) {
            for (uint256 i; i < limits.length; ++i) {
                require(vm.revertToState(base), "base state");
                vm.etch(TARGET, METER);
                vm.cool(TARGET);
                (bool ok, bytes memory ret) = _attemptExact(b.acct, _data(b, value), limits[i]);
                assertFalse(ok, "metered call did not revert");
                assertEq(ret.length, 32, "meter word");
                uint256 child = abi.decode(ret, (uint256)) + 2;
                assertEq(child, uint256(BUDGET) + (value == 0 ? 0 : 2300), "gas received by the callee");
            }
        }
    }

    // -------------------------------------------------------------------------------------------- helpers

    /// @dev A born account with 1 ether, a fresh target, and one empty batch already run. The batch warms the clone,
    /// the implementation and the account slots, so only the target's temperature can vary, and each trial cools it.
    function _ready() private returns (BBirth memory b) {
        b = _bornDefault();
        vm.deal(b.acct, 1 ether);
        assertEq(TARGET.balance, 0, "target balance");
        assertEq(TARGET.code.length, 0, "target code");
        assertEq(uint256(vm.getNonce(TARGET)), 0, "target nonce");
        (bool ok,) = _attempt(b.acct, GlauxEncoder.opExec4337(b.c, 0, new ECall[](0)), 1_000_000);
        assertTrue(ok, "empty batch");
    }

    function _prepare(uint8 kind) private {
        if (kind == FUNDED) vm.deal(TARGET, 1);
        if (kind == CONTRACT) vm.etch(TARGET, hex"00");
        if (kind == NONCE_ONLY) vm.setNonce(TARGET, 1);
        vm.cool(TARGET);
    }

    function _data(BBirth memory b, uint256 value) private pure returns (bytes memory) {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(TARGET, value, BUDGET, "");
        return GlauxEncoder.opExec4337(b.c, 0, calls);
    }

    function _attempt(address acct, bytes memory data, uint256 limit) private returns (bool, bytes memory) {
        vm.prank(ENTRYPOINT);
        return acct.call{gas: limit}(data);
    }

    /// @dev A trial that asks for more gas than this frame can forward would measure the EIP-150 cap instead of the
    /// account: every trial first checks that it receives exactly `limit`.
    function _attemptExact(address acct, bytes memory data, uint256 limit) private returns (bool, bytes memory) {
        uint256 left = gasleft();
        assertLt(limit + TRIAL_MARGIN, left - left / 64, "trial limit exceeds the gas this frame can forward");
        return _attempt(acct, data, limit);
    }

    function _trial(address acct, bytes memory data, uint256 limit) private returns (bool ok) {
        uint256 snapshot = vm.snapshotState();
        vm.cool(TARGET);
        (ok,) = _attemptExact(acct, data, limit);
        require(vm.revertToStateAndDelete(snapshot), "trial state");
    }

    /// @dev The least gas limit of the clone frame at which the one-call batch succeeds, the target set as `kind`.
    /// The upper end is tried first, so the result was always tried and succeeded.
    function _frontier(BBirth memory b, uint8 kind, uint256 value, uint256 base) private returns (uint256 hi) {
        require(vm.revertToState(base), "base state");
        _prepare(kind);
        bytes memory data = _data(b, value);
        hi = SEARCH_HIGH;
        assertTrue(_trial(b.acct, data, hi), "the upper end of the search fails");
        uint256 lo;
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_trial(b.acct, data, mid)) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
    }

    /// @dev One gas below `limit` the guard refuses with BadState() and nothing moves. At `limit` the call runs and
    /// the value lands on the target.
    function _expectFrontier(BBirth memory b, uint8 kind, uint256 value, uint256 base, uint256 limit) private {
        _expectRefused(b, kind, value, base, limit - 1);
        _expectRuns(b, kind, value, base, limit);
    }

    function _expectRuns(BBirth memory b, uint8 kind, uint256 value, uint256 base, uint256 limit) private {
        require(vm.revertToState(base), "base state");
        _prepare(kind);
        uint256 targetBefore = TARGET.balance;
        uint256 acctBefore = b.acct.balance;
        (bool ok, bytes memory ret) = _attemptExact(b.acct, _data(b, value), limit);
        if (!ok) emit log_named_bytes("revert data", ret);
        assertTrue(ok, "the call failed at or above its frontier");
        assertEq(TARGET.balance, targetBefore + value, "target balance after the call");
        assertEq(b.acct.balance, acctBefore - value, "account balance after the call");
    }

    function _expectRefused(BBirth memory b, uint8 kind, uint256 value, uint256 base, uint256 limit) private {
        require(vm.revertToState(base), "base state");
        _prepare(kind);
        uint256 targetBefore = TARGET.balance;
        uint256 acctBefore = b.acct.balance;
        (bool ok, bytes memory ret) = _attemptExact(b.acct, _data(b, value), limit);
        assertFalse(ok, "the call ran below its frontier");
        assertEq(ret, errBadState(), "the refusal is not the call guard");
        assertEq(TARGET.balance, targetBefore, "target balance after the refusal");
        assertEq(b.acct.balance, acctBefore, "account balance after the refusal");
    }
}
