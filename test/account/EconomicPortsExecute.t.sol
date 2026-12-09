// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {GlauxEncoder, ECall} from "../lib/GlauxEncoder.sol";
import {EconomicPortsKit, PortsProbe, PortsReenter} from "./EconomicPortsKit.sol";

/// @notice execute4337 called directly as the EntryPoint (spec §7.2): the order of its checks before every effect,
/// the signed lot that changes the configuration or makes a native spend by a call of the account to itself (with
/// value zero and positive), the native nonce that only the native spend advances, no LOCK around the batch, the
/// re-entrant execution under a LOCK taken by a real spend, and the atomicity of the batch.
/// @dev Bundles through the EntryPoint runtime are in the bundle test file. Every curve vote comes from the kit.
contract EconomicPortsExecuteTest is EconomicPortsKit {
    /// @dev PUSH5 deadbeef01, MSTORE at 0, REVERT(27, 5): reverts with five bytes, not aligned to a word.
    bytes private constant REVERT_FIVE = hex"64deadbeef016000526005601bfd";
    /// @dev EVENT-DISCOVERY-1, Option 4B: REPLACE and ADD emit Discover(subject) right after KeyChanged.
    bytes32 private constant DISCOVER_TOPIC = keccak256("Discover(bytes32)");

    // ============================================================================== order of the checks (§7.2)

    /// @notice Spec §7.2 (execute4337): caller, then state, then the exact parse, then expectedUpdateNonce, then the
    /// commitment, all before every effect of the userOp. Each rung keeps the defects of the later steps and adds an
    /// earlier one; the revert is the error of the earliest failing step, with value zero and positive, and no CALL
    /// of the batch runs. The valid batch then runs from the same account.
    function test_EXEC_ladder_firstFailingStepDecides() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xe001);
        vm.deal(b.acct, P_FUNDS);
        ECall[] memory lot = calls2(probeCall(P_TAG_A), payCall(7));
        bytes32 wrongC = bytes32(uint256(b.c) ^ (uint256(1) << 255));

        // Commitment only.
        _refusedLot(ENTRYPOINT, b.acct, GlauxEncoder.opExec4337(wrongC, 0, lot), errBadConfig());
        // Update nonce and commitment.
        bytes memory wrongBoth = GlauxEncoder.opExec4337(wrongC, 1, lot);
        _refusedLot(ENTRYPOINT, b.acct, wrongBoth, errBadConfig());
        // Update nonce alone.
        _refusedLot(ENTRYPOINT, b.acct, GlauxEncoder.opExec4337(b.c, 1, lot), errBadConfig());
        // One byte after Calls, on top.
        bytes memory extra = bytes.concat(wrongBoth, hex"00");
        _refusedLot(ENTRYPOINT, b.acct, extra, errBadEncoding());
        // State, on top: LOCK, MODE_PQ, both. Each is BadState(): SEL_EXEC4337 is closed after MIGRA and is never
        // forwarded to a module (spec §7.2), so MODE_PQ alone is refused by the state guard, like LOCK.
        uint256 st0 = stateOf(b.acct);
        uint256[3] memory flags = [LOCK, MODE_PQ, LOCK | MODE_PQ];
        for (uint256 i = 0; i < flags.length; i++) {
            vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | flags[i]));
            _refusedLot(ENTRYPOINT, b.acct, extra, errBadState());
            _refusedLot(ENTRYPOINT, b.acct, GlauxEncoder.opExec4337(b.c, 0, lot), errBadState());
        }
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
        // Caller, on top of the encoding and configuration defects, and alone.
        _refusedLot(CALLER, b.acct, extra, errBadState());
        _refusedLot(CALLER, b.acct, GlauxEncoder.opExec4337(b.c, 0, lot), errBadState());
        _refusedLot(b.acct, b.acct, GlauxEncoder.opExec4337(b.c, 0, lot), errBadState());
        _ladderUnborn(lot);
        _ladderControl(b, lot, st0);
    }

    /// @dev Not ANCHORED: a clone at state zero, expectedConfig = its own CREATE2 salt.
    function _ladderUnborn(ECall[] memory lot) private {
        BBirth memory u = makeBirth(3, _k(3, 4, 3, 0), 0xe002);
        address unborn = createClone(u.c);
        vm.deal(unborn, P_FUNDS);
        _refusedLot(ENTRYPOINT, unborn, GlauxEncoder.opExec4337(u.c, 0, lot), errBadState());
        _refusedLot(ENTRYPOINT, unborn, bytes.concat(GlauxEncoder.opExec4337(u.c, 1, lot), hex"00"), errBadState());
    }

    /// @dev Control: the valid lot runs, with LOCK off while its CALLs run.
    function _ladderControl(BBirth memory b, ECall[] memory lot, uint256 st0) private {
        uint256 recipient = RECIPIENT.balance;
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, lot);
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, data);
        assertTrue(ok, "control: the valid lot was refused");
        assertEq(ret.length, 0, "control: returndata");
        assertEq(probeHit(P_TAG_A).callerState, st0, "control: state word seen by the first CALL");
        assertEq(RECIPIENT.balance, recipient + 7, "control: transfer");
        assertEq(stateOf(b.acct), st0, "control: the batch wrote the state word");
    }

    /// @dev The batch is refused with exactly `err`, with value 0 and 1 wei: no probe record, no transfer, slots and
    /// balance of the account unchanged.
    function _refusedLot(address from, address acct, bytes memory data, bytes memory err) private {
        for (uint256 value = 0; value < 2; value++) {
            if (value != 0) vm.deal(from, from.balance + value);
            uint256[4] memory slots = snapshotSlots(acct);
            uint256 balance = acct.balance;
            uint256 recipient = RECIPIENT.balance;
            uint256 records = probe.count();
            vm.startStateDiffRecording();
            vm.prank(from);
            (bool ok, bytes memory ret) = callRaw(acct, value, data);
            assertNoProbeCall(vm.stopAndReturnStateDiff(), P_TAG_A);
            assertFalse(ok, "execute4337 accepted");
            assertEq(ret, err, "execute4337 revert data");
            assertSlotsUnchanged(acct, slots);
            assertEq(acct.balance, balance, "account balance");
            assertEq(RECIPIENT.balance, recipient, "a CALL of a refused lot took effect");
            assertEq(probe.count(), records, "a CALL of a refused lot ran");
        }
    }

    // ============================================================================ native spend inside a lot (S-14)

    /// @notice S-14 (spec §7.2, §11.3): a lot whose second CALL is the account calling itself with a valid SEL_SPEND
    /// for the current native nonce, with value zero and with a positive value. The native nonce grows by exactly one
    /// and nothing else of the state word changes. The batch holds no LOCK: the CALLs before and after the spend see
    /// LOCK off, with the nonce before and after; the CALL inside the spend sees LOCK on with the advanced nonce. No
    /// older copy of the state word is written back at the end. One Executed with the base digest of the spend.
    function test_S14_nativeSpendInsideLot_nonceAdvancesByOne_noLockOnTheLot() public {
        for (uint256 round = 0; round < 2; round++) {
            BBirth memory b = _born(3, _k(3, 4, 3, 0), 0x5140 + round);
            vm.deal(b.acct, P_FUNDS);
            _spendInsideLot(b, round == 0 ? 0 : 5 wei);
        }
    }

    function _spendInsideLot(BBirth memory b, uint256 selfValue) private {
        uint256 st0 = stateOf(b.acct);
        uint256 first = probe.count();
        uint256 recipient = RECIPIENT.balance;
        (bytes memory spend, bytes32 base) =
            spendCalldata(b, 0, 1, nonceOf(b.acct), _vu(), calls2(probeCall(P_TAG_B), payCall(11)));
        ECall[] memory lot = calls3(probeCall(P_TAG_A), selfCall(b.acct, selfValue, spend), probeCall(P_TAG_C));
        vm.recordLogs();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, lot));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "the batch with a native spend was refused");
        assertTrue(ok, "the batch with a native spend was refused");

        assertEq(stateOf(b.acct), st0 + 1, "state word: native nonce + 1 and nothing else");
        assertEq(probe.count(), first + 3, "probe records");
        assertEq(probe.hit(first).callerState, st0, "before the spend: LOCK off, nonce unchanged");
        assertEq(probe.hit(first + 1).callerState, (st0 + 1) | LOCK, "inside the spend: LOCK on, nonce + 1");
        assertEq(probe.hit(first + 2).callerState, st0 + 1, "after the spend: LOCK off, nonce + 1");
        assertEq(RECIPIENT.balance, recipient + 11, "transfer of the spend");
        assertEq(b.acct.balance, P_FUNDS - 11, "account balance (the self value nets to zero)");
        assertEq(countTopic(logs, b.acct, base), 1, "one Executed with the base digest of the spend");
    }

    /// @notice S-14: two native spends in one lot, for the nonces n and n + 1: each advances the native nonce by one.
    /// A lot without a native spend leaves the nonce where it is.
    function test_S14_twoNativeSpendsInOneLot_eachAdvancesByOne() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0x5142);
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        uint40 vu = _vu();
        (bytes memory first,) = spendCalldata(b, 0, 1, 0, vu, calls1(payCall(1)));
        (bytes memory second,) = spendCalldata(b, 1, 2, 1, vu, calls1(payCall(2)));
        ECall[] memory lot = calls2(selfCall(b.acct, 0, first), selfCall(b.acct, 0, second));
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, lot));
        if (!ok) assertEq(ret, bytes(""), "the batch with two native spends was refused");
        assertTrue(ok, "the batch with two native spends was refused");
        assertEq(stateOf(b.acct), st0 + 2, "state word: native nonce + 2 and nothing else");

        vm.prank(ENTRYPOINT);
        (ok,) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, calls1(payCall(3))));
        assertTrue(ok, "a lot without a native spend was refused");
        assertEq(stateOf(b.acct), st0 + 2, "a lot without a native spend moved the native nonce");
    }

    // ================================================================== configuration change inside a lot (§7.2)

    /// @notice Spec §7.2: the signed lot may change the configuration by a call of the account to itself with
    /// SEL_CONFIG. REPLACE, with value zero and positive.
    function test_EXEC_selfConfig_replace_valueZeroAndPositive() public {
        for (uint256 round = 0; round < 2; round++) {
            BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xc100 + round);
            _selfConfig(b, replaceOf(2, 0, 1, makeKey(4, 0xc110 + round), keccak256("salt")), round);
        }
    }

    /// @notice The same with ADD (n = 3 to 4).
    function test_EXEC_selfConfig_add_valueZeroAndPositive() public {
        for (uint256 round = 0; round < 2; round++) {
            BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xc200 + round);
            _selfConfig(b, addOf(0, 2, makeKey(4, 0xc210 + round), keccak256("salt")), round);
        }
    }

    /// @notice The same with REMOVE (n = 4 to 3).
    function test_EXEC_selfConfig_remove_valueZeroAndPositive() public {
        for (uint256 round = 0; round < 2; round++) {
            BBirth memory b = _born(4, _k(3, 4, 3, 4), 0xc300 + round);
            _selfConfig(b, removeOf(1, 2, keccak256("salt")), round);
        }
    }

    /// @notice The same with INIT_RESERVE from the null vector to two fingerprints (spec §6.2 R1-c). The proofs of
    /// the additions carry the tag of the declared verifier double: this test is about the batch, not about possession.
    function test_EXEC_selfConfig_initReserve_valueZeroAndPositive() public {
        installSlhDouble();
        for (uint256 round = 0; round < 2; round++) {
            BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xc400 + round);
            _selfConfig(b, initReserveOf(0, 1, keccak256("salt"), bytes32(round)), round);
        }
    }

    /// @dev Lot = [the account calls itself with the block, a probe CALL, a transfer]. The change applies (state
    /// word, PQ root, KeyChanged, PqChanged for INIT_RESERVE), the native nonce does not move, the CALLs after the
    /// change run with the new state and LOCK off, and afterwards the old (expectedConfig, expectedUpdateNonce) is
    /// BadConfig while the new one is accepted.
    function _selfConfig(BBirth memory b, PChange memory ch, uint256 selfValue) private {
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        uint256 first = probe.count();
        PBlock memory k = buildChange(b, 0, ch);
        ECall[] memory lot = calls3(selfCall(b.acct, selfValue, configCalldata(k)), probeCall(P_TAG_A), payCall(3));
        vm.recordLogs();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, lot));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "the batch with a configuration change was refused");
        assertTrue(ok, "the batch with a configuration change was refused");

        uint256 st1 = stateAfterChange(st0, k.post.c);
        assertEq(stateOf(b.acct), st1, "state word after the change (native nonce unchanged)");
        assertEq(pqRootOf(b.acct), rootOf(k.post.h), "PQ root after the change");
        assertEq(probe.count(), first + 1, "probe records");
        assertEq(probe.hit(first).callerState, st1, "the CALL after the change: new state, LOCK off");
        assertEq(b.acct.balance, P_FUNDS - 3, "account balance (the self value nets to zero)");
        _assertChangeLogs(logs, b.acct, k, ch);

        ECall[] memory next = calls1(probeCall(P_TAG_B));
        vm.prank(ENTRYPOINT);
        _expectRevertFrom(b.acct, GlauxEncoder.opExec4337(b.c, 0, next), errBadConfig());
        vm.prank(ENTRYPOINT);
        (ok,) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(k.post.c, 1, next));
        assertTrue(ok, "the new configuration is not accepted after the change");
    }

    function _expectRevertFrom(address acct, bytes memory data, bytes memory err) private {
        (bool ok, bytes memory ret) = callRaw(acct, 0, data);
        assertFalse(ok, "call accepted, a revert was expected");
        assertEq(ret, err, "revert data");
    }

    /// @dev One KeyChanged(updateNonce, op, index, subject, newSalt) from the account; for INIT_RESERVE also one
    /// PqChanged(newEpoch, W), emitted before it (spec §7.4, §7.10). For REPLACE and ADD also one Discover(subject),
    /// emitted after it; REMOVE and INIT_RESERVE emit no Discover (EVENT-DISCOVERY-1, Option 4B).
    function _assertChangeLogs(Vm.Log[] memory logs, address acct, PBlock memory k, PChange memory ch) private pure {
        uint256 keyAt = type(uint256).max;
        uint256 pqAt = type(uint256).max;
        uint256 discoverAt = type(uint256).max;
        uint256 discovers;
        uint256 fromAccount;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != acct) continue;
            fromAccount++;
            if (logs[i].topics[0] == P_KEY_CHANGED_TOPIC) {
                keyAt = i;
                assertEq(
                    logs[i].data, abi.encode(k.signedUpdateNonce, ch.op, ch.j, k.subject, ch.newSalt), "KeyChanged data"
                );
            } else if (logs[i].topics[0] == P_PQ_CHANGED_TOPIC) {
                pqAt = i;
                assertEq(logs[i].data, abi.encode(k.post.h.pqEpoch, k.post.h.keyIds), "PqChanged data");
            } else if (logs[i].topics[0] == DISCOVER_TOPIC) {
                discoverAt = i;
                discovers++;
                assertEq(logs[i].topics.length, 2, "Discover topics");
                assertEq(logs[i].topics[1], k.subject, "Discover slot hash");
                assertEq(logs[i].data.length, 0, "Discover data");
            }
        }
        assertTrue(keyAt != type(uint256).max, "KeyChanged missing");
        if (ch.op == P_REPLACE || ch.op == P_ADD) {
            assertEq(discovers, 1, "one Discover for REPLACE and ADD");
            assertTrue(discoverAt != type(uint256).max && discoverAt > keyAt, "Discover missing or before KeyChanged");
            assertEq(fromAccount, 2, "logs of the account");
        } else if (ch.op == P_INIT_RESERVE) {
            assertEq(discovers, 0, "Discover on INIT_RESERVE");
            assertTrue(pqAt < keyAt, "PqChanged missing or after KeyChanged");
            assertEq(fromAccount, 2, "logs of the account");
        } else {
            assertEq(discovers, 0, "Discover on REMOVE");
            assertEq(fromAccount, 1, "logs of the account");
        }
    }

    // ===================================================================== re-entrant execution under LOCK (§7.2)

    /// @notice Spec §7.2 ("execute4337 re-entered with LOCK already on is BadState"), with a LOCK taken by a real
    /// native spend, not written by the test. A CALL of the spend reaches a contract that calls execute4337 back as
    /// the EntryPoint, with a valid (expectedConfig, expectedUpdateNonce) and a lot of one probe CALL: the inner call
    /// reverts BadState and no CALL of its lot runs. When the contract swallows the failure the spend completes; when
    /// it re-raises it the spend reverts with the same four bytes and nothing is left. The same inner call outside a
    /// spend runs.
    function test_EXEC_reentrantUnderLockOfARealSpend_badState() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xe100);
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        bytes memory inner = GlauxEncoder.opExec4337(b.c, 0, calls1(probeCall(P_TAG_A)));

        // The failure is re-raised: the spend reverts with the bytes of the inner failure.
        (bytes memory spend,) = spendCalldata(b, 0, 1, 0, _vu(), calls1(_reenterCall(b.acct, inner, true)));
        uint256[4] memory slots = snapshotSlots(b.acct);
        expectRevertExactKeepsBalances(b.acct, 0, spend, errBadState());
        assertSlotsUnchanged(b.acct, slots);
        assertEq(probe.count(), 0, "a CALL of the re-entrant lot ran");

        // The failure is swallowed: the spend completes, the inner call was BadState.
        (spend,) = spendCalldata(b, 0, 1, 0, _vu(), calls1(_reenterCall(b.acct, inner, false)));
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, spend);
        if (!ok) assertEq(ret, bytes(""), "the spend was refused");
        assertTrue(ok, "the spend was refused");
        assertEq(stateOf(b.acct), st0 + 1, "state word after the spend");
        assertEq(reenterer.runs(), 1, "the re-entering contract ran once");
        assertFalse(reenterer.lastOk(), "execute4337 ran under LOCK");
        assertEq(reenterer.lastRet(), errBadState(), "revert data of the re-entrant execute4337");
        assertEq(probe.count(), 0, "a CALL of the re-entrant lot ran");

        // Control: the same inner call with LOCK off.
        reenterer.reenter(b.acct, inner, ENTRYPOINT, false);
        assertTrue(reenterer.lastOk(), "control: execute4337 refused with LOCK off");
        assertEq(probeHit(P_TAG_A).callerState, st0 + 1, "control: the batch ran with LOCK off");
    }

    /// @notice The same re-entry one level deeper: the EntryPoint runs a lot whose CALL is a native spend of the
    /// account on itself, and a CALL of that spend calls execute4337 back as the EntryPoint. The batch holds no LOCK,
    /// the spend does: the inner execute4337 is BadState, the spend and the batch complete.
    function test_EXEC_reentrantFromSpendInsideLot_badState() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xe101);
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        bytes memory inner = GlauxEncoder.opExec4337(b.c, 0, calls1(probeCall(P_TAG_A)));
        ECall memory back = callOf(
            address(reenterer), 0, 500_000, abi.encodeCall(PortsReenter.reenter, (b.acct, inner, ENTRYPOINT, false))
        );
        (bytes memory spend,) = spendCalldata(b, 0, 1, 0, _vu(), calls1(back));
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) =
            callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, calls1(selfCall(b.acct, 0, spend))));
        if (!ok) assertEq(ret, bytes(""), "the batch was refused");
        assertTrue(ok, "the batch was refused");
        assertEq(stateOf(b.acct), st0 + 1, "state word after the batch");
        assertEq(reenterer.runs(), 1, "the re-entering contract ran once");
        assertFalse(reenterer.lastOk(), "execute4337 ran under the LOCK of the spend");
        assertEq(reenterer.lastRet(), errBadState(), "revert data of the re-entrant execute4337");
        assertEq(probe.count(), 0, "a CALL of the re-entrant lot ran");
    }

    function _reenterCall(address acct, bytes memory inner, bool propagate) private view returns (ECall memory) {
        return callOf(
            address(reenterer),
            0,
            P_GAS_SELF,
            abi.encodeCall(PortsReenter.reenter, (acct, inner, ENTRYPOINT, propagate))
        );
    }

    // ================================================================================================ atomicity (T6)

    /// @notice T6 (spec §7.1, §7.10): when a later CALL of the batch fails, execute4337 reverts with exactly its revert
    /// data and everything the batch did is undone: the configuration change of the first CALL, its event and the
    /// probe record. The old (expectedConfig, expectedUpdateNonce) is still the current one afterwards.
    function test_T6_lot_changeThenFailingCall_everythingUndone() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0x7600);
        vm.deal(b.acct, P_FUNDS);
        vm.etch(REVERTER, REVERT_FIVE);
        PBlock memory k = buildChange(b, 0, replaceOf(2, 0, 1, makeKey(4, 0x7601), keccak256("salt")));
        ECall[] memory lot = calls3(
            selfCall(b.acct, 0, configCalldata(k)), probeCall(P_TAG_A), callOf(REVERTER, 0, P_GAS_PROBE, hex"01")
        );
        uint256[4] memory slots = snapshotSlots(b.acct);
        uint256 balance = b.acct.balance;
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, GlauxEncoder.opExec4337(b.c, 0, lot));
        assertFalse(ok, "the batch with a failing CALL was accepted");
        assertEq(ret, hex"deadbeef01", "revert data of the failing CALL, unchanged");
        assertSlotsUnchanged(b.acct, slots);
        assertEq(b.acct.balance, balance, "account balance");
        assertEq(probe.count(), 0, "the probe record survived the revert");

        // The same lot without the failing CALL applies: the first two CALLs were not the cause.
        lot = calls2(selfCall(b.acct, 0, configCalldata(k)), probeCall(P_TAG_A));
        bytes memory data = GlauxEncoder.opExec4337(b.c, 0, lot);
        vm.prank(ENTRYPOINT);
        (ok,) = callRaw(b.acct, 0, data);
        assertTrue(ok, "control: the batch without the failing CALL was refused");
        assertEq(stateOf(b.acct), stateAfterChange(slots[0], k.post.c), "control: state word after the change");
    }
}
