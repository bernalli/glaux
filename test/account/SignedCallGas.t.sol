// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {GlauxWrapperKit} from "./GlauxDecode.t.sol";

contract SignedCallGasTest is GlauxWrapperKit {
    address private constant DEST = address(0x123456);
    address private constant BACKEND = address(0x123457);
    /// @dev Largest power of ten below 2^32; its bisection range (about 1.03G gas) fits in what the 2^30 gas test
    /// frame can forward.
    uint32 private constant M_EXEC = 1_000_000_000;
    /// @dev Gas this frame spends between the forwarding check of a trial and its CALL (prank, argument copy, CALL).
    uint256 private constant TRIAL_MARGIN = 50_000;

    function _signed(BBirth memory b, bytes memory data, uint256 limit)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op = _userOp(b.acct, data, "");
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | limit);
        op.signature = _uoSig(b, 0, 1, _vu(), IEntryPoint(ENTRYPOINT).getUserOpHash(op));
    }

    function _validation(BBirth memory b, PackedUserOperation memory op) private returns (uint256) {
        bytes32 hash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        return _validate(b.acct, ENTRYPOINT, 0, op, hash, 0).vd;
    }

    function test_everyBudgetByteBoundAndHistoricalSelectorRejected() public {
        BBirth memory b = _bornDefault();
        for (uint256 count; count <= 2; ++count) {
            ECall[] memory calls = new ECall[](count);
            for (uint256 j; j < count; ++j) {
                calls[j] = ECall(DEST, 0, 0x01020304, "");
            }
            bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
            PackedUserOperation memory op = _signed(b, data, 200_000);
            assertEq(_validation(b, op), _vd(_vu()));
            for (uint256 j; j < count; ++j) {
                uint256 at = 39 + j * 28 + 21;
                for (uint256 k; k < 4; ++k) {
                    op.callData[at + k] ^= 0x80;
                    assertEq(_validation(b, op), 1);
                    op.callData[at + k] ^= 0x80;
                }
                calls[j].minCallGas = 0;
                bytes memory malformed = GlauxEncoder.opExec4337(b.c, 0, calls);
                assertEq(_validation(b, _signed(b, malformed, 200_000)), 1);
                calls[j].minCallGas = 0x01020304;
                for (uint256 k; k < 4; ++k) {
                    assertEq(_validation(b, _signed(b, GlauxEncoder.prefix(data, at + k), 200_000)), 1);
                }
            }
            for (uint256 k; k < 4; ++k) {
                data[k] = bytes4(keccak256("glaux.execute4337"))[k];
            }
            assertEq(_validation(b, _signed(b, data, 200_000)), 1);
        }
    }

    function _attempt(address acct, bytes memory data, uint256 limit) private returns (bool, bytes memory) {
        vm.prank(ENTRYPOINT);
        return acct.call{gas: limit}(data);
    }

    // A trial that asks for more gas than this frame can forward is capped by EIP-150 and measures the cap instead of
    // the account: every bisection and frontier trial first checks that it receives exactly `limit`.
    function _attemptExact(address acct, bytes memory data, uint256 limit) private returns (bool, bytes memory) {
        uint256 left = gasleft();
        assertLt(limit + TRIAL_MARGIN, left - left / 64, "trial limit exceeds the gas this frame can forward");
        return _attempt(acct, data, limit);
    }

    function _trial(address acct, bytes memory data, uint256 limit) private returns (bool ok) {
        uint256 snapshot = vm.snapshotState();
        (ok,) = _attemptExact(acct, data, limit);
        require(vm.revertToStateAndDelete(snapshot));
    }

    // Probe the exact clone-frame threshold with identical account state and access temperatures on each trial.
    // The returned limit was always tried and succeeded: when no midpoint succeeds, the initial upper end is tried
    // and the test fails unless it succeeds, instead of returning an untried bound as a threshold.
    function _threshold(address acct, bytes memory data, uint32 budget) private returns (uint256 hi) {
        uint256 lo;
        uint256 required = uint256(budget) + (uint256(budget) - 1) / 63;
        hi = required + required / 63 + 150_000;
        bool found;
        while (lo + 1 < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_trial(acct, data, mid)) {
                hi = mid;
                found = true;
            } else {
                lo = mid;
            }
        }
        if (!found) assertTrue(_trial(acct, data, hi), "no tried limit succeeded: the upper end is not a threshold");
    }

    function _boundary(BBirth memory b, uint32 m, uint256 value, bool cold, bool delegated) private {
        bytes memory meter = hex"5a5f5260205ffd"; // GAS, MSTORE, REVERT with gas at entry minus two
        address code = delegated ? BACKEND : DEST;
        vm.etch(code, hex"5b00"); // JUMPDEST costs exactly one gas, including in the m = 1 control.
        if (delegated) vm.etch(DEST, abi.encodePacked(hex"ef0100", BACKEND));
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(DEST, value, m, "");
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
        uint256 before = DEST.balance;
        require(IMPL_ADDR.code.length != 0);
        if (cold) {
            vm.cool(DEST);
            if (delegated) vm.cool(BACKEND);
        } else {
            require(DEST.code.length > 0 && code.code.length > 0);
        }
        uint256 limit = _threshold(b.acct, data, m);
        (bool ok, bytes memory ret) = _attemptExact(b.acct, data, limit - 1);
        assertFalse(ok);
        assertEq(ret, errBadState());
        assertEq(DEST.balance, before);
        (ok, ret) = _attemptExact(b.acct, data, limit);
        assertTrue(ok);
        assertEq(DEST.balance, before + value);
        if (uint256(m) + (value == 0 ? 0 : 2300) >= 32) {
            vm.etch(code, meter);
            // The successful trial above warmed the target and its delegate: cool them again, so the child is
            // measured at the access temperature of the frontier.
            if (cold) {
                vm.cool(DEST);
                if (delegated) vm.cool(BACKEND);
            }
            (ok, ret) = _attemptExact(b.acct, data, limit);
            assertFalse(ok);
            assertEq(abi.decode(ret, (uint256)) + 2, uint256(m) + (value == 0 ? 0 : 2300));
        }
    }

    function test_childGasAcrossBudgetsValueTemperatureAndDelegation() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 1 ether);
        uint32[4] memory budgets = [uint32(1), 63, 64, 65536];
        for (uint256 i; i < budgets.length; ++i) {
            for (uint256 variant; variant < 8; ++variant) {
                _boundary(b, budgets[i], variant & 1, variant & 2 != 0, variant & 4 != 0);
            }
        }
    }

    /// Method (declared, it replaces execution at m = 2^32 - 1). That budget needs B + m + floor((m - 1) / 63) =
    /// 4_363_180_835 gas in the account frame (B = 39_456), but a forge 1.7.1 test frame has 2^30 gas: measured on
    /// this worktree, gasleft() at test entry is 1_073_720_5xx and block.gaslimit 2^30, unchanged by the inline keys
    /// `default.gas_limit`, `default.block_gas_limit` and `default.disable_block_gas_limit`; foundry.toml is frozen.
    /// The property is therefore split:
    /// 1. both frontiers are executed, in the eight variants, on M_EXEC = 10^9: one gas below the measured
    ///    threshold is BadState with no transfer, the threshold succeeds and the child receives exactly m (plus the
    ///    stipend with value); every trial is checked to receive exactly the gas it asks for;
    /// 2. at m = 2^32 - 1 (and at the executed budgets) the threshold term is checked in arithmetic: m +
    ///    floor((m - 1) / 63) is the least x with x - floor(x / 64) >= m;
    /// 3. at m = 2^32 - 1, with all the gas this frame can forward (below the threshold), the account refuses with
    ///    BadState and no transfer, in the eight variants.
    /// Weaker than execution: at m = 2^32 - 1 neither the success at the threshold nor BadState exactly one gas
    /// below it is executed.
    function test_maximumBudgetAtBothFrontiers() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 1 ether);
        for (uint256 variant; variant < 8; ++variant) {
            _boundary(b, M_EXEC, variant & 1, variant & 2 != 0, variant & 4 != 0);
        }
        uint32[6] memory budgets = [uint32(1), 63, 64, 65536, M_EXEC, type(uint32).max];
        for (uint256 i; i < budgets.length; ++i) {
            _assertLeastInput(budgets[i]);
        }
        for (uint256 variant; variant < 8; ++variant) {
            _maximumRefused(b, variant & 1, variant & 2 != 0, variant & 4 != 0);
        }
    }

    /// @dev EIP-150 leaves x - floor(x / 64) to a child; m + floor((m - 1) / 63) is the least x that leaves m.
    function _assertLeastInput(uint32 m) private pure {
        uint256 x = _eip150Input(m);
        assertGe(x - x / 64, m, "formula input leaves less than m");
        assertLt((x - 1) - (x - 1) / 64, m, "formula input is not the least");
    }

    function _maximumRefused(BBirth memory b, uint256 value, bool cold, bool delegated) private {
        uint32 m = type(uint32).max;
        address code = delegated ? BACKEND : DEST;
        vm.etch(code, hex"5b00");
        if (delegated) vm.etch(DEST, abi.encodePacked(hex"ef0100", BACKEND));
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(DEST, value, m, "");
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
        if (cold) {
            vm.cool(DEST);
            if (delegated) vm.cool(BACKEND);
        }
        uint256 before = DEST.balance;
        uint256 accountBefore = b.acct.balance;
        uint256 left = gasleft();
        // Everything this frame can forward stays below the guard threshold of the maximum budget, which is at least
        // m + floor((m - 1) / 63). The request is capped by EIP-150 on purpose: the account gets all it can.
        assertLt(left, _eip150Input(m), "frame could reach the maximum threshold");
        (bool ok, bytes memory ret) = _attempt(b.acct, data, left);
        assertFalse(ok);
        assertEq(ret, errBadState());
        assertEq(DEST.balance, before);
        assertEq(b.acct.balance, accountBefore);
    }

    function _eip150Input(uint256 child) private pure returns (uint256) {
        return child + (child - 1) / 63;
    }

    // Calibrate only the frame's fixed work on a different budget. The input width, first
    // transfer, storage and access temperatures are identical. The minimum for the signed
    // operation follows from the two EIP-150 boundaries (clone and account).
    function _predictedLimit(BBirth memory b, ECall[] memory calls) private returns (uint256) {
        uint32 budget = calls[1].minCallGas;
        calls[1].minCallGas = 64;
        bytes memory referenceData = GlauxEncoder.opExec4337(b.c, 0, calls);
        uint256 baseline = _threshold(b.acct, referenceData, 64);
        calls[1].minCallGas = budget;
        uint256 words = (referenceData.length + 31) / 32;
        // Nonempty clone path: fixed instructions 42, warm DELEGATECALL 100,
        // CALLDATACOPY 3 per word and memory expansion from zero.
        uint256 cloneCost = 142 + 6 * words + words * words / 512;
        uint256 available = baseline - cloneCost;
        uint256 entry = available - available / 64;
        return cloneCost + _eip150Input(entry - _eip150Input(64) + _eip150Input(budget));
    }

    function test_signedCallGasLimitMinimumAndOneBelow() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 1 ether);
        ECall[] memory calls = new ECall[](2);
        calls[0] = ECall(DEST, 1, 1, "");
        calls[1] = ECall(BACKEND, 0, 65536, "");
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
        assertEq(_validation(b, _signed(b, data, 500_000)), _vd(_vu()));
        uint256 before = DEST.balance;
        uint256 limit = _predictedLimit(b, calls);
        for (uint256 i; i < 2; ++i) {
            uint256 gasLimit = limit - 1 + i;
            PackedUserOperation memory op = _signed(b, data, gasLimit);
            assertEq(_validation(b, op), _vd(_vu()));
            (bool ok, bytes memory ret) = _attempt(b.acct, op.callData, uint128(uint256(op.accountGasLimits)));
            assertEq(ok, i == 1);
            if (!ok) assertEq(ret, errBadState());
            assertEq(DEST.balance, before + i);
        }
    }
}
