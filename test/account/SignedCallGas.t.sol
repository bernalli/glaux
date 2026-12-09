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
    /// @dev Fresh address that holds METER while `_preEntryGas` measures; no account call touches it.
    address private constant METER_PROBE = address(0x123458);
    /// @dev Empty account called to detect `isolate = true`; no account call touches it.
    address private constant ISOLATION_PROBE = address(0x123459);
    /// @dev GAS, MSTORE, REVERT with the gas at entry minus two.
    bytes private constant METER = hex"5a5f5260205ffd";
    /// @dev Largest power of ten below 2^32; its bisection range (about 1.03G gas) fits in what the 2^30 gas test
    /// frame can forward.
    uint32 private constant M_EXEC = 1_000_000_000;
    /// @dev Gas this frame spends between the forwarding check of a trial and its CALL (prank, argument copy, CALL).
    uint256 private constant TRIAL_MARGIN = 50_000;
    /// @dev Gas of the `_preEntryGas` call, above the intrinsic gas and the EIP-7623 floor of its payloads.
    uint256 private constant PROBE_GAS = 100_000;
    /// @dev EIP-2929: a cold account access costs 2,600 where a warm one costs 100.
    uint256 private constant COLD_ACCOUNT_SURCHARGE = 2_500;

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
            vm.etch(code, METER);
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

    /// @dev Under `isolate = true` forge runs each top-level CALL as a separate transaction and charges the caller the
    /// whole transaction gas, intrinsic cost included, so a value-free call to an empty account costs at least 21,000.
    /// Without isolation the same call costs one cold account access (2,600) plus the call overhead.
    function _callsAreIsolated() private returns (bool) {
        uint256 g0 = gasleft();
        (bool ok,) = ISOLATION_PROBE.call("");
        uint256 used = g0 - gasleft();
        assertTrue(ok, "isolation probe failed");
        return used >= 21_000;
    }

    /// @dev Gas that a top-level call with `payload` spends before the first instruction of its target, measured with
    /// METER at a fresh address and the same calldata. Without isolation the target receives the whole gas of the
    /// call: zero. Under `isolate = true` the call is a transaction whose intrinsic gas forge charges against the gas
    /// of the call before the target runs, so EIP-150 does not apply to it.
    function _preEntryGas(bytes memory payload, bool isolated) private returns (uint256 pre) {
        uint256 snapshot = vm.snapshotState();
        vm.etch(METER_PROBE, METER);
        (bool ok, bytes memory ret) = _attemptExact(METER_PROBE, payload, PROBE_GAS);
        require(vm.revertToStateAndDelete(snapshot), "meter state");
        assertFalse(ok, "the meter did not revert");
        assertEq(ret.length, 32, "meter word");
        pre = PROBE_GAS - (abi.decode(ret, (uint256)) + 2);
        assertEq(pre != 0, isolated, "gas spent before entry does not match the isolation probe");
    }

    /// @dev Gas spent from the gas of a top-level call to the clone with `payload` before the DELEGATECALL of the
    /// clone keeps back 1/64: the gas before entry, then the nonempty clone path (fixed instructions 42, DELEGATECALL
    /// 100, CALLDATACOPY 3 per word and memory expansion from zero). Without isolation the implementation is warm from
    /// the earlier calls of the test. An isolated transaction starts with only its sender, its target, the coinbase
    /// and the precompiles warm (EIP-2929, EIP-3651), so the DELEGATECALL pays a cold access to the implementation.
    function _beforeSplit(bytes memory payload, bool isolated) private returns (uint256) {
        uint256 words = (payload.length + 31) / 32;
        uint256 cloneCost = 142 + 6 * words + words * words / 512;
        if (isolated) cloneCost += COLD_ACCOUNT_SURCHARGE;
        return _preEntryGas(payload, isolated) + cloneCost;
    }

    // Calibrate only the frame's fixed work on a different budget. The input width, the calldata gas, the first
    // transfer, storage and access temperatures are identical. The minimum for the signed operation follows from the
    // two EIP-150 boundaries (clone and account); the gas spent before the clone's DELEGATECALL is outside both, so it
    // is taken out of the baseline before the clone boundary is inverted and added back after.
    function _predictedLimit(BBirth memory b, ECall[] memory calls) private returns (uint256) {
        uint32 budget = calls[1].minCallGas;
        calls[1].minCallGas = 64;
        bytes memory referenceData = GlauxEncoder.opExec4337(b.c, 0, calls);
        uint256 baseline = _threshold(b.acct, referenceData, 64);
        calls[1].minCallGas = budget;
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
        bool isolated = _callsAreIsolated();
        // At the least succeeding limit the account receives exactly the entry gas it needs: x - floor(x / 64) takes
        // every value, so the inversion is exact.
        uint256 available = baseline - _beforeSplit(referenceData, isolated);
        uint256 entry = available - available / 64;
        return _beforeSplit(data, isolated) + _eip150Input(entry - _eip150Input(64) + _eip150Input(budget));
    }

    /// @dev The calibration binds the frontier to the guard of the second call. The first call transfers value to
    /// DEST, so DEST holds a balance beforehand: the transfer then needs the ordinary call overhead, not the
    /// new-account one, which would decide the frontier at the first call instead (the two bounds and their
    /// frontiers are measured in CallOverheadNewAccount.t.sol). At the predicted limit the same operation to an
    /// empty DEST is refused by the guard of the first call.
    function test_signedCallGasLimitMinimumAndOneBelow() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 1 ether);
        vm.deal(DEST, 1);
        ECall[] memory calls = new ECall[](2);
        calls[0] = ECall(DEST, 1, 1, "");
        calls[1] = ECall(BACKEND, 0, 65536, "");
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, calls);
        assertEq(_validation(b, _signed(b, data, 500_000)), _vd(_vu()));
        uint256 before = DEST.balance;
        uint256 limit = _predictedLimit(b, calls);
        _emptyTargetRefused(b, data, limit);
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

    /// @dev With DEST emptied (no balance, no code), `limit` is below what the guard of the first call needs for a
    /// transfer that may create DEST: BadState() and no transfer. The state, DEST included, is restored afterwards.
    function _emptyTargetRefused(BBirth memory b, bytes memory data, uint256 limit) private {
        uint256 snapshot = vm.snapshotState();
        vm.deal(DEST, 0);
        assertEq(DEST.code.length, 0, "DEST has code");
        (bool ok, bytes memory ret) = _attemptExact(b.acct, data, limit);
        assertFalse(ok, "a transfer to an empty account ran at the frontier of an existing one");
        assertEq(ret, errBadState(), "the refusal is not the call guard");
        assertEq(DEST.balance, 0, "the transfer to the empty account landed");
        require(vm.revertToStateAndDelete(snapshot), "empty target state");
    }
}
