// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice Operational forwards start unlocked and must preserve LOCK at return, including across nested
/// calls. ERC-1271 remains available under LOCK in a static frame, even when the caller uses CALL.
/// @dev Both upgraded modes are constructed through UpgradedKit.upgradedAccount.
contract UpgradedLockReturnTest is UpgradedKit {
    bytes private constant OUT = hex"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";

    // ======================================================================================= LOCK equal at both ends

    /// @notice Unlocked writable ports accept a bounded nonce increment and preserve the scratch write.
    function test_LOCKRET_0to0_writablePorts_propagate_modePqOff() public {
        _lockKept(false, false);
    }

    function test_LOCKRET_0to0_writablePorts_propagate_modePqOn() public {
        _lockKept(true, false);
    }

    /// @notice With LOCK held, ERC-1271 can return while the other ports are rejected before module access.
    function test_LOCKRET_1to1_signaturePropagates_otherPortsClosed_modePqOff() public {
        _lockKept(false, true);
    }

    function test_LOCKRET_1to1_signaturePropagates_otherPortsClosed_modePqOn() public {
        _lockKept(true, true);
    }

    // ==================================================================================== LOCK different at return

    /// @notice A writable frame that turns LOCK on returns BadState() and rolls back.
    /// @dev Mutation detected: LOCK removed from the mask of the comparison.
    function test_LOCKRET_0to1_writablePorts_BadState_rollback_modePqOff() public {
        _lockChanged(false, false);
    }

    function test_LOCKRET_0to1_writablePorts_BadState_rollback_modePqOn() public {
        _lockChanged(true, false);
    }

    /// @notice A signature callback cannot clear LOCK in its relayed static frame.
    function test_LOCKRET_1to0_signatureWriteFaults_modePqOff() public {
        _lockChanged(false, true);
    }

    function test_LOCKRET_1to0_signatureWriteFaults_modePqOn() public {
        _lockChanged(true, true);
    }

    // ============================================================================================ 4337 validation

    /// @notice Spec §7.2 and §7.3 (declared exception): a module that returns from validateUserOp with a valid ABI
    /// answer, positive or negative, and a different LOCK gets BadState(), never that answer, and no prefund stays
    /// paid.
    function test_LOCKRET_validateUserOp_anyAbiAnswer_replacedByBadState_prefundRolledBack_modePqOff() public {
        _validateReplaced(false);
    }

    function test_LOCKRET_validateUserOp_anyAbiAnswer_replacedByBadState_prefundRolledBack_modePqOn() public {
        _validateReplaced(true);
    }

    /// @notice Control of the case above: with LOCK kept, the module's answer comes back and the prefund the
    /// module paid stays with the EntryPoint as the account's deposit.
    function test_LOCKRET_validateUserOp_lockKept_answerAndPrefundStay_modePqOff() public {
        _validateKept(false);
    }

    function test_LOCKRET_validateUserOp_lockKept_answerAndPrefundStay_modePqOn() public {
        _validateKept(true);
    }

    // =================================================================================================== ERC-1271

    /// @notice An ordinary CALL to ERC-1271 faults with empty returndata if the module tries to change LOCK.
    function test_LOCKRET_isValidSignature_call_writeFaults_modePqOff() public {
        _erc1271WriteFaults(false, false);
    }

    function test_LOCKRET_isValidSignature_call_writeFaults_modePqOn() public {
        _erc1271WriteFaults(true, false);
    }

    /// @notice Spec §7.3 and §11.3 S-30: under STATICCALL the module cannot write LOCK: it fails in its own SSTORE
    /// and the account propagates that failure, which carries no data.
    function test_LOCKRET_isValidSignature_staticcall_moduleWriteFails_failurePropagated_modePqOff() public {
        _erc1271WriteFaults(false, true);
    }

    function test_LOCKRET_isValidSignature_staticcall_moduleWriteFails_failurePropagated_modePqOn() public {
        _erc1271WriteFaults(true, true);
    }

    /// @notice Spec §8.1 point 4: a static callback entered and left with LOCK on keeps its own outcome, positive
    /// or negative.
    function test_LOCKRET_callback1271_staticcall_lockOnAtBothEnds_keepsItsOutcome_modePqOff() public {
        _erc1271CallbackUnderLock(false);
    }

    function test_LOCKRET_callback1271_staticcall_lockOnAtBothEnds_keepsItsOutcome_modePqOn() public {
        _erc1271CallbackUnderLock(true);
    }

    // ================================================================================ a spend of the updated account

    /// @notice Spec §8.1 point 4 and §11.3 S-30: a spend of the module takes LOCK, a called contract reads the
    /// account back through a static isValidSignature, the module releases LOCK and returns. Both delegations are
    /// accepted: 0 to 1 to 0 on the outer one (a change undone before the return), 1 to 1 on the callback.
    function test_LOCKRET_spendTakesLock_staticCallbackReads1271_thenReleases_modePqOff() public {
        _spendWithStaticCallback(false);
    }

    function test_LOCKRET_spendTakesLock_staticCallbackReads1271_thenReleases_modePqOn() public {
        _spendWithStaticCallback(true);
    }

    /// @notice An ordinary ERC-1271 re-entry faults while attempting to clear LOCK. The outer spend can
    /// catch the empty revert and complete with its nonce increment.
    function test_LOCKRET_reentryReleasesLock_staticFaultCaught_spendGoesOn_modePqOff() public {
        _reentryReleasesLock(false, true);
    }

    function test_LOCKRET_reentryReleasesLock_staticFaultCaught_spendGoesOn_modePqOn() public {
        _reentryReleasesLock(true, true);
    }

    /// @notice The same, propagated by the module: the spend is undone too.
    function test_LOCKRET_reentryReleasesLock_propagated_spendUndone_modePqOff() public {
        _reentryReleasesLock(false, false);
    }

    function test_LOCKRET_reentryReleasesLock_propagated_spendUndone_modePqOn() public {
        _reentryReleasesLock(true, false);
    }

    // ===================================================================================== through the EntryPoint

    /// @notice Spec §11.3 S-30: validateUserOp and a module selector forwarded from the real EntryPoint with a
    /// module that keeps LOCK: the user operation is validated and executed, and the EntryPoint nonce advances.
    function test_LOCKRET_handleOps_lockKept_userOpSucceeds_modePqOff() public {
        _handleOpsKept(false);
    }

    function test_LOCKRET_handleOps_lockKept_userOpSucceeds_modePqOn() public {
        _handleOpsKept(true);
    }

    /// @notice Spec §7.2: LOCK changed during validation makes validateUserOp revert with BadState(); the
    /// EntryPoint rejects the bundle, and nothing is left: state, deposit and EntryPoint nonce.
    function test_LOCKRET_handleOps_lockChangedInValidation_bundleRejected_modePqOff() public {
        _handleOpsValidationChanged(false);
    }

    function test_LOCKRET_handleOps_lockChangedInValidation_bundleRejected_modePqOn() public {
        _handleOpsValidationChanged(true);
    }

    /// @notice Spec §7.10 and §11 T6: LOCK changed during execution makes the execution frame revert with
    /// BadState(); the EntryPoint records the failed execution, the validation and its nonce stay.
    function test_LOCKRET_handleOps_lockChangedInExecution_executionFails_validationStays_modePqOff() public {
        _handleOpsExecutionChanged(false);
    }

    function test_LOCKRET_handleOps_lockChangedInExecution_executionFails_validationStays_modePqOn() public {
        _handleOpsExecutionChanged(true);
    }

    // ================================================================================================== runners

    function _account(bool modePq, bool lockAtEntry, StateWordPlan memory p)
        private
        returns (address acct, address module)
    {
        acct = upgradedAccount(modePq);
        if (lockAtEntry) setWord(acct, stateOf(acct) | LOCK);
        module = deployModule(p);
        installModule(acct, module, 2);
    }

    function _lockKept(bool modePq, bool lockAtEntry) private {
        if (lockAtEntry) {
            StateWordPlan memory reader;
            reader.out = OUT;
            (address locked, address readerModule) = _account(modePq, true, reader);
            Photo memory before = photo(locked);
            PortCall memory pc = portCall(locked, PORT_1271);
            Vm.AccountAccess[] memory a = expectPropagated(locked, readerModule, pc, 0, false, OUT, "locked signature");
            expectSignatureRelay(a, locked, pc.data, pc.from);
            assertPhoto(locked, before, "locked signature");
            _lockedPortsRefused(locked);
            return;
        }

        StateWordPlan memory p = bumpPlan(OUT);
        (address acct, address module) = _account(modePq, false, p);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            uint256 word = stateOf(acct);
            expectPropagated(acct, module, port, OUT, portName(port));
            assertEq(stateOf(acct), word + 1, portName(port));
            assertEq(uint256(vm.load(acct, bytes32(SIDE_SLOT))), p.sideValue, "scratch write");
        }
    }

    function _lockedPortsRefused(address acct) private {
        Photo memory before = photo(acct);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            PortCall memory pc = port == PORT_VALIDATE ? validateCall(acct, PREFUND) : portCall(acct, port);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pc, 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(delegateCalls(a), 1, portName(port));
            assertEq(moduleSlotAccesses(a, acct), 0, "locked entry read the module");
            assertEq(ok, port == PORT_VALIDATE, portName(port));
            bytes memory expected =
                port == PORT_VALIDATE ? abi.encode(uint256(1)) : port == PORT_UNKNOWN ? errNoModule() : errBadState();
            assertEq(ret, expected, portName(port));
            assertPhoto(acct, before, portName(port));
        }
    }

    function _lockChanged(bool modePq, bool lockAtEntry) private {
        StateWordPlan memory p = flipPlan(LOCK, OUT);
        if (lockAtEntry) {
            p.log = false;
            p.side = false;
        }
        (address acct, address module) = _account(modePq, lockAtEntry, p);
        if (lockAtEntry) {
            expectStaticSignatureFault(acct, module, false, "locked ordinary signature call");
            expectStaticSignatureFault(acct, module, true, "locked static signature call");
            return;
        }
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            expectGuardBadState(acct, module, port, portName(port));
        }
    }

    function _validateReplaced(bool modePq) private {
        uint256[3] memory answers = [uint256(0), 1, uint256(block.timestamp + 1 days) << 160];
        for (uint256 i = 0; i < answers.length; i++) {
            StateWordPlan memory p = flipPlan(LOCK, abi.encode(answers[i]));
            p.pay = PREFUND;
            (address acct, address module) = _account(modePq, false, p);
            expectGuardBadState(
                acct, module, validateCall(acct, PREFUND), string.concat("LOCK 0->1, answer ", vm.toString(i))
            );
        }
    }

    function _validateKept(bool modePq) private {
        expectValidateKept(upgradedAccount(modePq));
    }

    function _erc1271WriteFaults(bool modePq, bool useStatic) private {
        bytes32[2] memory answers = [MAGIC_WORD, NOT_MAGIC_WORD];
        for (uint256 lock; lock < 2; ++lock) {
            for (uint256 i; i < answers.length; ++i) {
                StateWordPlan memory p;
                p.writeFinal = true;
                p.finalAnd = type(uint256).max;
                p.finalXor = LOCK;
                p.out = abi.encode(answers[i]);
                (address acct, address module) = _account(modePq, lock != 0, p);
                expectStaticSignatureFault(acct, module, useStatic, "signature attempted to change LOCK");
            }
        }
    }

    function _erc1271CallbackUnderLock(bool modePq) private {
        bytes32[2] memory answers = [MAGIC_WORD, NOT_MAGIC_WORD];
        for (uint256 i = 0; i < answers.length; i++) {
            StateWordPlan memory p;
            p.out = abi.encode(answers[i]);
            (address acct, address module) = _account(modePq, true, p);
            PortCall memory pc = portCall(acct, PORT_1271);
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = staticRaw(acct, pc.data);
            Vm.AccountAccess[] memory a = stopDiff();
            if (!ok || keccak256(ret) != keccak256(p.out)) _logObserved("callback under LOCK", ok, ret);
            assertTrue(ok, "the callback under LOCK reverted");
            assertEq(ret, p.out, "the callback under LOCK lost its outcome");
            assertEq(delegateCallsTo(a, module), 1, "the module did not run exactly once");
            expectCoreDelegations(a, 2, 0, "callback under LOCK");
            expectSignatureRelay(a, acct, pc.data, pc.from);
            assertPhoto(acct, before, "callback under LOCK");
        }
    }

    function _spendWithStaticCallback(bool modePq) private {
        expectSpendWithStaticCallback(upgradedAccount(modePq));
    }

    function _reentryReleasesLock(bool modePq, bool intercepted) private {
        address acct = upgradedAccount(modePq);
        bytes memory inner1271 = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(64)));
        StateWordPlan memory p = bumpPlan(FLOW_OUT);
        p.quiet = true;
        p.quietSelector = IGlauxAccount.isValidSignature.selector;
        p.quietXor = LOCK;
        p.quietOut = abi.encode(MAGIC_WORD);
        p.tempXor = LOCK;
        p.callTarget = acct;
        p.callData = inner1271;
        p.capture = intercepted;
        p.relay = !intercepted;
        address module = deployModule(p);
        installModule(acct, module, 2);

        uint256 word = stateOf(acct);
        Photo memory before = photo(acct);
        bytes memory spend = portCall(acct, PORT_COMPACT).data;
        startDiff();
        (bool ok, bytes memory ret) = acct.call{gas: HALT_GAS}(spend);
        Vm.AccountAccess[] memory a = stopDiff();
        bytes memory expected = intercepted ? abi.encode(false, bytes("")) : bytes("");
        assertEq(delegateCallsTo(a, module), 2, "module frames: outer and re-entry");
        expectCoreDelegations(a, 3, 0, "ordinary signature re-entry");
        // The re-entry is a CALL that the module makes from the account's own frame: the sender is the account.
        expectSignatureRelay(a, acct, inner1271, acct);
        assertEq(ok, intercepted, "outcome of outer call");
        assertEq(ret, expected, "re-entry did not propagate the empty static fault");
        if (intercepted) {
            assertEq(stateOf(acct), word + 1, "final word: LOCK off and nonce change");
        } else {
            assertPhoto(acct, before, "re-entry propagated");
        }
    }

    function _handleOpsKept(bool modePq) private {
        expectHandleOpsKept(upgradedAccount(modePq));
    }

    function _handleOpsValidationChanged(bool modePq) private {
        expectHandleOpsValidationChanged(upgradedAccount(modePq));
    }

    function _handleOpsExecutionChanged(bool modePq) private {
        expectHandleOpsExecutionChanged(upgradedAccount(modePq));
    }
}
