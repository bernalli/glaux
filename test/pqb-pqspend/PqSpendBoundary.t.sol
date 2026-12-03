// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 4 real verifications per test, none in setUp.
//
// Boundary of SEL_PQ_SPEND (spec §4.1 r.783-789, §5.1 r.1355-1356, r.1388-1400, r.1429-1430; constraint on the
// auxiliary contracts, points (3) and (9)) and custody of the answer of port 3 (spec §5.6 «Ponte» and «Custodia»,
// port 3; faithless checks contract installed with vm.etch, one answer at a time). The call shape is observed on a
// second delivery of the same bytes with the verifier that answers the recorded verdict 1, so that the state-diff
// window contains no real SLH verification.

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Delivery, PqbRevertingVerifier} from "../pq/PqbKit.sol";
import {PqSpendBase, PqSpendFakeChecks, PqSpendSentinelChecks, PqSpendColdDelegator} from "./PqSpendBase.sol";

contract PqSpendBoundaryTest is PqSpendBase {
    // ------------------------------------------------------------------------------- group 5: boundary

    /// @notice First delivery with the real verifier succeeds; the second delivery of the same bytes, with the
    /// recorded verdicts, shows the shape: exactly one STATICCALL to the checks contract, no access of any kind to
    /// the cold runtime (no DELEGATECALL, no EXTCODESIZE, EXTCODEHASH, EXTCODECOPY or BALANCE), and no inspection of
    /// the checks contract besides that call.
    function test_PQSPEND_5_boundary_oneStaticCallToChecks_noColdAccess() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        uint256 snap = vm.snapshotState();
        spendAccepted(k, "first delivery, real verifier");
        vm.revertToState(snap);
        installYesVerifier();
        address to = acct;
        bytes memory wire = k.wire;
        vm.startStateDiffRecording();
        vm.prank(world.sender, world.sender);
        (bool ok, bytes memory ret) = to.call(wire);
        Vm.AccountAccess[] memory a = vm.stopAndReturnStateDiff();
        if (!ok) assertEq(ret, bytes(""), "second delivery rejected; revert data");
        assertTrue(ok, "second delivery");
        uint256 staticCalls;
        uint256 stateWrites;
        for (uint256 i = 0; i < a.length; i++) {
            for (uint256 j = 0; j < a[i].storageAccesses.length; j++) {
                VmSafe.StorageAccess memory sa = a[i].storageAccesses[j];
                if (sa.account != acct || !sa.isWrite || sa.reverted) continue;
                assertEq(sa.slot, bytes32(STATE_SLOT), "write outside STATE_SLOT");
                if (stateWrites == 0) {
                    assertEq(sa.newValue, bytes32((k.st + 1) | LOCK), "first SSTORE sets (st + 1) | LOCK");
                } else if (stateWrites == 1) {
                    assertEq(sa.newValue, bytes32(k.st + 1), "second SSTORE clears LOCK");
                }
                stateWrites++;
            }
            if (a[i].kind == VmSafe.AccountAccessKind.Resume) continue;
            if (a[i].account == COLD_ADDR) assertTrue(false, "the cold runtime was accessed");
            if (a[i].account == CHECKS_ADDR) {
                if (a[i].kind == VmSafe.AccountAccessKind.StaticCall) staticCalls++;
                else assertTrue(false, "the checks contract was reached other than by STATICCALL");
            }
        }
        assertEq(staticCalls, 1, "exactly one STATICCALL to the checks contract");
        assertEq(stateWrites, 2, "exactly two SSTOREs to STATE_SLOT");
        assertNoAccess(a, COLD_ADDR);
        // Positive control of the zero access to the cold runtime, same account, state, frame and method: the MIGRA
        // step of the same vector on the same state is a cold entry (spec §5.1: I reaches R at the dispatch of
        // SEL_MIGRA; R refuses it on MODE_PQ with BadState before the checks contract, no SLH in the window).
        vm.revertToState(snap);
        bytes memory migra = stepWire(load(V5_CALLS1), MIGRA_STEP);
        assertEq(bytes4(migra), SEL_MIGRA, "setup: the MIGRA step");
        vm.startStateDiffRecording();
        vm.prank(world.sender, world.sender);
        (ok, ret) = to.call(migra);
        a = vm.stopAndReturnStateDiff();
        assertFalse(ok, "positive control: MIGRA after MIGRA accepted");
        assertEq(ret, errBadState(), "positive control: revert data");
        uint256 coldDelegations;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.DelegateCall && a[i].account == COLD_ADDR) coldDelegations++;
        }
        assertEq(coldDelegations, 1, "positive control: the cold entry of the same account is recorded");
    }

    /// @notice Positive control of the counted expectation of zero calls to the cold runtime in the guards of step 1
    /// (expectNoChecksNoVerifier), same cheatcode, same account and state: the MIGRA step of the same vector reaches
    /// the cold runtime once and is refused there (spec §5.1 «Confine fra I e R»; §7.8 migra guard on MODE_PQ).
    function test_PQSPEND_5_boundary_coldEntryIsCounted() public {
        installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        bytes memory migra = stepWire(load(V5_CALLS0), MIGRA_STEP);
        assertEq(bytes4(migra), SEL_MIGRA, "setup: the MIGRA step");
        vm.expectCall(COLD_ADDR, migra, uint64(1));
        spendRejected(migra, errBadState(), "MIGRA after MIGRA");
    }

    /// @notice The fixtures whose own accesses serve as positive controls keep them in their code: the raw writing
    /// code writes once, the gas probe of the kit reads once, and the delegator keeps its DELEGATECALL (counted on the
    /// bytecode, skipping the immediates of PUSH1..PUSH32).
    function test_PQSPEND_bench_fixturesKeepTheirAccesses() public {
        assertEq(_opcodes(SCRIBBLE_CODE, 0x55), 1, "writing code: one SSTORE");
        assertEq(_opcodes(GAS_PROBE, 0x54), 1, "gas probe: one SLOAD");
        assertEq(_opcodes(GAS_READING_STORE, 0x54), 1, "gas-reading store: one SLOAD");
        assertEq(_opcodes(GAS_READING_STORE, 0x55), 1, "gas-reading store: one SSTORE");
        bytes memory delegator = address(new PqSpendColdDelegator()).code;
        assertEq(_opcodes(slice(delegator, 0, _stripMetadata(delegator)), 0xf4), 1, "delegator: one DELEGATECALL");
    }

    function _stripMetadata(bytes memory code) private pure returns (uint256 end) {
        end = code.length;
        if (end < 12) return end;
        uint256 meta = (uint256(uint8(code[end - 2])) << 8) | uint256(uint8(code[end - 1]));
        if (meta >= 10 && meta + 2 < end) {
            uint256 start = end - 2 - meta;
            uint8 head = uint8(code[start]);
            uint8 keyLen = uint8(code[start + 1]);
            if (head >= 0xa1 && head <= 0xa3 && (keyLen == 0x64 || keyLen == 0x65)) return start;
        }
    }

    function _opcodes(bytes memory code, uint8 op) private pure returns (uint256 n) {
        for (uint256 i = 0; i < code.length; i++) {
            uint8 c = uint8(code[i]);
            if (c == op) n++;
            if (c >= 0x60 && c <= 0x7f) i += c - 0x5f;
        }
    }

    /// @notice The STATICCALL to the checks contract happens after the guard and before the first write: when the
    /// checks contract is reached, the account still reports the state word and the anchor it had before the call.
    function test_PQSPEND_5_boundary_checksReachedBeforeTheFirstWrite() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        vm.etch(REAL_CHECKS, CHECKS_ADDR.code);
        vm.etch(CHECKS_ADDR, address(new PqSpendSentinelChecks(REAL_CHECKS)).code);
        vm.store(CHECKS_ADDR, bytes32(uint256(0)), bytes32(k.st));
        vm.store(CHECKS_ADDR, bytes32(uint256(1)), k.root);
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(1));
        spendAccepted(k, "checks reached on the pre-state");
    }

    /// @notice The cold runtime refuses SEL_PQ_SPEND in delegation: BadState, no write, no call to the checks
    /// contract (spec §5.1 «Limiti di R»), even on a storage that holds a valid state after MIGRA.
    function test_PQSPEND_5_boundary_delegationOfPqSpendToCold_BadState() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        PqSpendColdDelegator d = new PqSpendColdDelegator();
        vm.store(address(d), bytes32(STATE_SLOT), bytes32(k.st));
        vm.store(address(d), bytes32(PQ_ROOT_SLOT), k.root);
        expectNoChecksOrVerifier();
        vm.expectCall(COLD_ADDR, k.wire, uint64(1));
        vm.record();
        (bool ok, bytes memory ret) = d.run(COLD_ADDR, k.wire);
        (, bytes32[] memory writes) = vm.accesses(address(d));
        assertFalse(ok, "the cold runtime served SEL_PQ_SPEND");
        assertEq(ret, errBadState(), "revert data");
        assertEq(writes.length, 0, "the cold runtime wrote");
        assertEq(uint256(vm.load(address(d), bytes32(STATE_SLOT))), k.st, "state of the delegator");
        vm.stopRecord();
        // Positive control of the zero write count, same delegator, same DELEGATECALL frame, same method: raw writing
        // code at the cold address writes once in the storage of the delegator, and the count sees it.
        vm.etch(COLD_ADDR, SCRIBBLE_CODE);
        bytes memory other = hex"01";
        vm.record();
        (ok,) = d.run(COLD_ADDR, other);
        (, writes) = vm.accesses(address(d));
        vm.stopRecord();
        assertTrue(ok, "positive control: the writing code ran");
        assertEq(writes.length, 1, "positive control: the write in the delegator is counted");
        assertEq(writes[0], keccak256(other), "positive control: the slot written");
    }

    /// @notice SEL_PQ_SPEND does not depend on the code at the cold address (spec §5.1, r.1429-1430): with a
    /// reverting code there, and with no code at all, the spend succeeds.
    function test_PQSPEND_5_boundary_outcomeIndependentOfTheColdCode() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        uint256 snap = vm.snapshotState();
        vm.etch(COLD_ADDR, address(new PqbRevertingVerifier()).code);
        spendAccepted(k, "reverting code at the cold address");
        vm.revertToState(snap);
        vm.etch(COLD_ADDR, "");
        spendAccepted(k, "no code at the cold address");
    }

    uint32 internal constant CALL_MINIMUM = 120_000;
    uint32 internal constant CALL_MINIMUM_HIGH = 200_000;
    uint32 internal constant CALL_MINIMUM_EMPTY = 1;
    uint32 internal constant CALL_MINIMUM_EMPTY_HIGH = 79_381;
    uint256 internal constant CALL_STIPEND = 2_300;
    address internal constant GAS_TARGET = address(0xB750);
    address internal constant GAS_DELEGATE = address(0xB751);

    /// @dev Reads GAS at entry into the slot it names (GAS; SLOAD; POP), then stores calldata length + 1 at slot 0.
    bytes internal constant GAS_READING_STORE = hex"5a54503660010160005500";

    function test_PQSPEND_7_gasBoundary_valueToEmptyAccount() public {
        assertEq(GAS_TARGET.code.length, 0, "empty code");
        assertEq(GAS_TARGET.balance, 0, "empty balance");
        assertEq(vm.getNonce(GAS_TARGET), 0, "empty nonce");
        assertCallGasBoundary(CALL_MINIMUM_EMPTY, CALL_MINIMUM_EMPTY_HIGH, 1, hex"42", false);
        assertEq(GAS_TARGET.balance, 1, "new account received value");
    }

    function test_PQSPEND_7_gasBoundary_valueToDelegatedAccount() public {
        // Reads its entry gas, then stores calldata length + 1, in the storage of the delegated account.
        vm.etch(GAS_DELEGATE, GAS_READING_STORE);
        vm.etch(GAS_TARGET, abi.encodePacked(hex"ef0100", GAS_DELEGATE));
        assertCallGasBoundary(CALL_MINIMUM, CALL_MINIMUM_HIGH, 1, hex"42", true);
        assertEq(GAS_TARGET.balance, 1, "delegated account received value");
        assertEq(vm.load(GAS_TARGET, bytes32(0)), bytes32(uint256(2)), "delegated code ran");
        assertEq(vm.load(GAS_DELEGATE, bytes32(0)), bytes32(0), "delegate storage unchanged");
    }

    function test_PQSPEND_7_gasBoundary_zeroValueAndEmptyData() public {
        vm.etch(GAS_TARGET, GAS_READING_STORE);
        assertCallGasBoundary(CALL_MINIMUM, CALL_MINIMUM_HIGH, 0, "", true);
        assertEq(GAS_TARGET.balance, 0, "zero value delivered");
        assertEq(vm.load(GAS_TARGET, bytes32(0)), bytes32(uint256(1)), "empty data delivered");
    }

    /// @dev Spec §7.1 (runCalls): g is the gas after copying the input; BadState if g < B or
    /// (g - B) - floor((g - B) / 64) < m; m is the gas argument of the CALL, the value stipend not counted in it.
    /// The first x such that x - floor(x / 64) >= m is m + floor((m - 1) / 63), so the least g is B + that x.
    /// Measured without a tracer, on the least gas limit t of the outer call, for two signed minimums:
    /// (1) at t the target is entered once and, where it has code, starts with exactly m (+ the stipend for a
    ///     positive value): the gas argument is m and the guard left room for all of it;
    /// (2) at t - 1 the account answers BadState and the target is never entered: the guard, not an
    ///     out-of-gas, is the binding constraint;
    /// (3) t(m2) - t(m1) follows the guard of spec §7.1. The account is an EIP-1167 clone (spec DS-01, §5.1): its
    ///     DELEGATECALL gives the core frame a - floor(a / 64) of the gas a left in the clone, so the least outer
    ///     limit for a core requirement F is c + F + floor((F - 1) / 63). The two minimums are chosen so that their
    ///     least x differ by 63 k; then the least limits differ by exactly 64 k, whatever c and B.
    ///     Premise: the gas spent before sampling g does not depend on the value of m.
    function assertCallGasBoundary(uint32 mLow, uint32 mHigh, uint256 value, bytes memory data, bool measured)
        internal
    {
        expectVerifierCalls(0);
        uint256 snap = vm.snapshotState();
        (uint256 tHigh,) = callGasThreshold(mHigh, value, data, measured);
        assertTrue(vm.revertToState(snap), "restore after the higher minimum");
        (uint256 t, Case memory k) = callGasThreshold(mLow, value, data, measured);
        uint256 dx = leastExcess(mHigh) - leastExcess(mLow);
        assertEq(dx % 63, 0, "bench: the two minimums differ by a multiple of 63 in x");
        assertEq(tHigh - t, dx / 63 * 64, "least gas grows as the guard of spec 7.1 behind the clone");
        spendAccepted(k, "synthetic Calls");
    }

    function leastExcess(uint256 m) internal pure returns (uint256) {
        return m + (m - 1) / 63;
    }

    function callGasThreshold(uint32 m, uint256 value, bytes memory data, bool measured)
        internal
        returns (uint256 t, Case memory k)
    {
        k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        k.wire = withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(1), compactCall(GAS_TARGET, value, m, data)));
        decodeCase(k);
        installFakeChecks(1, digestOf(k), 32);

        uint256 low = 1_000;
        uint256 high = 800_000;
        uint256 snapshot = vm.snapshotState();
        assertTrue(gasTrial(k.wire, high), "upper bound must succeed");
        assertTrue(vm.revertToState(snapshot), "restore after upper bound");
        assertFalse(gasTrial(k.wire, low), "lower bound must fail");
        assertTrue(vm.revertToState(snapshot), "restore after lower bound");
        while (high - low > 1) {
            uint256 mid = low + (high - low) / 2;
            if (gasTrial(k.wire, mid)) high = mid;
            else low = mid;
            assertTrue(vm.revertToState(snapshot), "restore after trial");
        }
        t = high;
        string memory at = vm.toString(t);

        (bool ok, bytes memory ret, Vm.AccountAccess[] memory seen) = recordedGasTrial(k.wire, t - 1);
        assertFalse(ok, string.concat("one gas below: accepted; least gas ", at));
        assertEq(ret, errBadState(), string.concat("one gas below: the guard rejects; least gas ", at));
        assertEq(targetCalls(seen), 0, "one gas below: the target is never entered");
        assertTrue(vm.revertToState(snapshot), "restore after one gas below");

        (ok, ret, seen) = recordedGasTrial(k.wire, t);
        assertTrue(ok, string.concat("accepted at the least gas ", at));
        assertEq(targetCalls(seen), 1, "the target entered once at the least gas");
        if (measured) {
            assertEq(childEntryGas(seen), uint256(m) + (value > 0 ? CALL_STIPEND : 0), "gas at the entry of the target");
        }
        assertTrue(vm.revertToState(snapshot), "restore after the least gas");
    }

    function coolGasTrial() internal {
        vm.cool(acct);
        vm.cool(IMPL_ADDR);
        vm.cool(CHECKS_ADDR);
        vm.cool(GAS_TARGET);
        vm.cool(GAS_DELEGATE);
    }

    function gasTrial(bytes memory wire, uint256 limit) internal returns (bool ok) {
        (ok,,) = recordedGasTrial(wire, limit);
    }

    /// @dev Every trial of the search and of the two checks runs the same way, inside a state-diff recording (no
    /// SLH verification runs: the verifier is never called on these synthetic Calls).
    function recordedGasTrial(bytes memory wire, uint256 limit)
        internal
        returns (bool ok, bytes memory ret, Vm.AccountAccess[] memory seen)
    {
        coolGasTrial();
        address sender = world.sender;
        address account = acct;
        vm.startStateDiffRecording();
        vm.prank(sender, sender);
        (ok, ret) = account.call{gas: limit}(wire);
        seen = vm.stopAndReturnStateDiff();
    }

    /// @dev Calls that enter the target, including those reverted later.
    function targetCalls(Vm.AccountAccess[] memory seen) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < seen.length; i++) {
            if (seen[i].kind == VmSafe.AccountAccessKind.Call && seen[i].account == GAS_TARGET) n++;
        }
    }

    /// @dev The first storage read in the storage of the target is the slot named by GAS at its entry; GAS costs 2.
    function childEntryGas(Vm.AccountAccess[] memory seen) internal pure returns (uint256) {
        for (uint256 i = 0; i < seen.length; i++) {
            for (uint256 j = 0; j < seen[i].storageAccesses.length; j++) {
                VmSafe.StorageAccess memory s = seen[i].storageAccesses[j];
                if (s.account == GAS_TARGET && !s.isWrite) return uint256(s.slot) + 2;
            }
        }
        revert("no storage read by the target");
    }

    // -------------------------------------------------------------------- group 6: faithless checks

    /// @dev On this fixture, the lowest measured outer limit that reaches checks is 11,335 gas.
    /// The lowest measured limit that reaches checks once and returns BadState() is 11,436 gas.
    /// A limit of 100,000 leaves 88,564 gas above that threshold and caps the delivery because
    /// invalid() consumes all gas forwarded to checks.
    uint256 internal constant CHECKS_OOG_GAS_LIMIT = 100_000;

    /// @notice Gas exhausted inside the checks contract (spec §5.6 «Ponte»: gas esaurito in C) ⇒ BadState.
    function test_PQSPEND_6custody_BadState_checksOog() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        installFakeChecks(6, bytes32(0), 0);
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(1));
        vm.startStateDiffRecording();
        Delivery memory r = deliverGas(k.wire, 0, CHECKS_OOG_GAS_LIMIT);
        assertStaticCalls(vm.stopAndReturnStateDiff(), CHECKS_ADDR, 1);
        if (r.ok) assertTrue(false, "OOG in checks: accepted, a rejection was expected");
        assertEq(r.ret, errBadState(), "OOG in checks: revert data");
        bytes32[5] memory afterSlots = fiveSlots(acct);
        for (uint256 i = 0; i < 5; i++) {
            assertEq(afterSlots[i], before[i], "OOG in checks: five slots");
        }
        assertEq(acct.balance, accountBalance, "OOG in checks: account balance");
        assertEq(world.sender.balance, senderBalance, "OOG in checks: sender balance");
    }

    /// @notice Paired positive: a checks contract that answers exactly the digest the account computes is enough
    /// for success (the answer is used only in the comparison), and the request is the canonical one of port 3:
    /// selector ‖ abi.encode(st, PQ_ROOT_SLOT, 0, calldata from byte 4), sent once.
    function test_PQSPEND_6custody_success_checksAnswerEqualsLocalDigest() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        installFakeChecks(1, digestOf(k), 32);
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(1));
        expectVerifierCalls(0);
        vm.startStateDiffRecording();
        spendAccepted(k, "faithful answer");
        assertStaticCalls(vm.stopAndReturnStateDiff(), CHECKS_ADDR, 1);
    }

    function rejectChecksAnswer(Case memory k, bytes memory err, string memory label) internal {
        vm.startStateDiffRecording();
        spendRejected(k.wire, err, label);
        assertStaticCalls(vm.stopAndReturnStateDiff(), CHECKS_ADDR, 1);
    }

    /// @notice A 32-byte answer other than the local digest ⇒ BadState, no Call, no write (spec §5.6 «Custodia»).
    function test_PQSPEND_6custody_BadState_answerOtherThanLocalDigest() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        placeGasProbe(TARGET);
        bytes32 d = digestOf(k);
        bytes32[4] memory words = [d ^ bytes32(uint256(1)), d ^ bytes32(uint256(1) << 255), bytes32(0), ~d];
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(words.length));
        vm.expectCall(TARGET, bytes(""), uint64(0));
        for (uint256 i = 0; i < 4; i++) {
            installFakeChecks(1, words[i], 32);
            rejectChecksAnswer(k, errBadState(), string.concat("answer ", vm.toString(i)));
        }
    }

    /// @notice An answer whose length is not 32 ⇒ BadState, also when its first 32 bytes are the local digest.
    function test_PQSPEND_6custody_BadState_answerLengthNot32() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        placeGasProbe(TARGET);
        bytes32 d = digestOf(k);
        uint256[5] memory lengths = [uint256(0), 1, 31, 33, 64];
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(lengths.length));
        vm.expectCall(TARGET, bytes(""), uint64(0));
        for (uint256 i = 0; i < 5; i++) {
            installFakeChecks(1, d, lengths[i]);
            rejectChecksAnswer(k, errBadState(), string.concat("answer of ", vm.toString(lengths[i]), " bytes"));
        }
    }

    /// @notice A revert of exactly four bytes from the closed list L_C passes through unchanged (spec §5.6, «Ponte»
    /// point 3).
    function test_PQSPEND_6custody_listedErrorOfChecksPassesThrough() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        bytes[7] memory listed = [
            errBadEncoding(), errBadConfig(), errBadAuth(), errExpired(), errOverflow(), errDuplicate(), errBadState()
        ];
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(listed.length));
        for (uint256 i = 0; i < 7; i++) {
            installFakeChecks(2, bytes32(bytes4(listed[i])), 4);
            rejectChecksAnswer(k, listed[i], string.concat("listed error ", vm.toString(i)));
        }
    }

    /// @notice Every other failure of the checks contract is BadState: an error outside the list, four listed bytes
    /// with one more byte, three bytes, empty revert, Error(string), Panic, no code.
    function test_PQSPEND_6custody_BadState_otherFailuresOfChecks() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        vm.expectCall(CHECKS_ADDR, checksRequest(k), uint64(7));
        installFakeChecks(2, bytes32(bytes4(errNoModule())), 4);
        rejectChecksAnswer(k, errBadState(), "NoModule is not in the list");
        installFakeChecks(2, bytes32(bytes4(errBadAuth())), 5);
        rejectChecksAnswer(k, errBadState(), "five bytes");
        installFakeChecks(2, bytes32(bytes4(errBadAuth())), 3);
        rejectChecksAnswer(k, errBadState(), "three bytes");
        installFakeChecks(3, bytes32(0), 0);
        rejectChecksAnswer(k, errBadState(), "empty revert");
        installFakeChecks(4, bytes32(0), 0);
        rejectChecksAnswer(k, errBadState(), "Error(string)");
        installFakeChecks(5, bytes32(0), 0);
        rejectChecksAnswer(k, errBadState(), "Panic");
        vm.etch(CHECKS_ADDR, "");
        rejectChecksAnswer(k, errBadState(), "no code at the checks address");
    }
}
