// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 8 real SLH verifications per test (birth 4, MIGRA 2, PQ spend 2), none in setUp.

import {Vm} from "forge-std/Vm.sol";
import {Delivery, HashOpen, PqbWire} from "../pq/PqbKit.sol";
import {ModLockBase, LockTarget, ML_SENTINEL, ML_SILENT_OUT, sentinelPayload} from "./ModLockBase.sol";

/// @notice The LOCK cell (spec §5.9, §5.10, §6.5): calldata without a known selector that reaches the account while
/// a spend runs its Calls (LOCK set). At value zero the answer is exactly NoModule(), before any read of the module
/// slots and with no write; with a positive value the value is received and the answer is empty, before the state
/// word is read. Tests S-12, S-20 and I-05.
/// @dev The re-entries come from the target of the signed Calls of the vectors (0x3f5). The tests whose name holds
/// `_synthetic_` write the two module slots of a valid probe module with vm.store after the real MIGRA (see
/// ModLockBase); no test of this file writes the state word except L6 and the direct call of L12, which say so.
contract ModLockCellTest is ModLockBase {
    bytes internal constant EMPTY = "";

    function _probeOut() internal pure returns (bytes memory) {
        return abi.encode(keccak256(abi.encode("modlock.out", TAG)));
    }

    function _assertNoModuleSeen(Seen memory s, string memory label) internal pure {
        assertTrue(s.found, string.concat(label, ": the target did not re-enter"));
        assertTrue(s.locked, string.concat(label, ": LOCK was clear at the re-entry"));
        assertFalse(s.ok, string.concat(label, ": the re-entry succeeded"));
        assertEq(s.ret, noModule(), string.concat(label, ": exactly the four bytes of NoModule()"));
        assertEq(s.ret.length, 4, string.concat(label, ": four bytes"));
    }

    function _assertForwardedSeen(Seen memory s, string memory label) internal pure {
        assertTrue(s.found, string.concat(label, ": the target did not call the account"));
        assertFalse(s.locked, string.concat(label, ": LOCK set outside the spend"));
        if (!s.ok) assertEq(s.ret, bytes(""), string.concat(label, ": rejected, forward expected; revert data"));
        assertTrue(s.ok, string.concat(label, ": rejected, forward expected"));
        assertEq(s.ret, _probeOut(), string.concat(label, ": the data of the module"));
    }

    // ------------------------------------------------------------------------------------------------- L1, L2

    /// @notice L1. During the Calls of a valid PQ spend, with a valid module installed, the target calls the
    /// account back with the plain probe payload at value 0: the account answers exactly NoModule(); the target
    /// catches it and records the bytes; the spend succeeds with st + 1, one nonce, LOCK clear; the probe module
    /// does not run (sentinel slot unchanged, no ModuleRan).
    function test_FJ09L_L1_synthetic_NoModule_reentryUnderLock_caught() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_CAPTURE, KIND_PROBE, 0);
        assertFalse(isKnown(sentinelPayload(TAG)), "the probe payload has no known selector");
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L1");
        _assertNoModuleSeen(reentered(r.logs, 0), "L1");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 0, "L1: ModuleRan emitted");
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), "L1: the probe module ran");
    }

    /// @notice L2, positive control of L1 on the same snapshot: the same call of the same target with LOCK clear is
    /// forwarded (DELEGATECALL, sentinel written, ModuleRan from the account); after the spend the same call is
    /// forwarded again.
    function test_FJ09L_L2_synthetic_forwarded_sameCallWithLockClear_beforeAndAfterTheSpend() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_CAPTURE, KIND_PROBE, 0);
        uint256 snap = vm.snapshotState();
        Vm.Log[] memory logs = callTarget(0, 0);
        _assertForwardedSeen(reentered(logs, 0), "L2 before the spend");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L2 before the spend: sentinel written once");
        assertEq(countTopic(logs, acct, MODULE_RAN_TOPIC), 1, "L2 before the spend: ModuleRan from the account");
        assertTrue(vm.revertToState(snap), "snapshot");
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L2 spend");
        _assertNoModuleSeen(reentered(r.logs, 0), "L2 spend");
        logs = callTarget(0, 0);
        _assertForwardedSeen(reentered(logs, 0), "L2 after the spend");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L2 after the spend: sentinel written once");
        assertEq(countTopic(logs, acct, MODULE_RAN_TOPIC), 1, "L2 after the spend: ModuleRan from the account");
    }

    // ----------------------------------------------------------------------------------------------------- L3

    /// @notice L3. As L1 with value 7 sent back to the account: the value is received, the answer is empty, no
    /// forward; the spend succeeds with one nonce and LOCK clear.
    function test_FJ09L_L3_synthetic_received_positiveValueUnderLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_CAPTURE, KIND_PROBE, 7);
        vm.deal(TARGET, 7);
        uint256 balance = acct.balance;
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L3");
        Seen memory x = reentered(r.logs, 0);
        assertTrue(x.found && x.locked, "L3: re-entry under LOCK");
        assertTrue(x.ok, "L3: the value is received");
        assertEq(x.ret, EMPTY, "L3: empty answer");
        assertEq(acct.balance, balance - 1 + 7, "L3: one wei leaves with the call, seven come back");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 0, "L3: ModuleRan emitted");
    }

    // ----------------------------------------------------------------------------------------------------- L4

    /// @notice L4. The target does not catch: the whole PQ spend reverts with the four bytes of NoModule(); the
    /// five slots, the balances, the sentinel and the target are at the pre-state.
    function test_FJ09L_L4_synthetic_NoModule_uncaught_wholeSpendReverts() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_BUBBLE, KIND_PROBE, 0);
        Frame memory f = frameNow();
        uint256 targetBalance = TARGET.balance;
        Delivery memory r = rejects(s[SPEND_STEP], 0, noModule(), "L4");
        assertEq(r.logs.length, 0, "L4: the reverted spend emitted events");
        assertFrame(f, "L4");
        assertEq(TARGET.balance, targetBalance, "L4: balance of the target");
    }

    /// @notice L4 with a prior successful CALL: the first call of the spend reaches the idle target (it counts the
    /// entry in its storage), the second one does not catch NoModule(). Positive control on the same snapshot: with
    /// both calls idle the spend succeeds and the target counts two entries. Then the whole spend reverts with the
    /// four bytes of NoModule() and the count of the first call is undone.
    function test_FJ09L_L4_synthetic_NoModule_uncaught_afterAPriorSuccessfulCall() public {
        bytes[] memory s = migrated(V5_CALLS2);
        installProbe();
        placeTarget();
        uint256 snap = vm.snapshotState();
        spendSucceeds(s[SPEND_STEP], "L4 control");
        assertEq(idleCount(), 2, "L4 control: the target counts both calls");
        assertTrue(vm.revertToState(snap), "snapshot");
        configureKey(1, MODE_BUBBLE, KIND_PROBE, 0);
        Frame memory f = frameNow();
        Delivery memory r = rejects(s[SPEND_STEP], 0, noModule(), "L4 second call");
        // The Idle event of the first call is recorded although the revert undid it (forge 1.7.1); the account
        // itself emitted nothing.
        assertEq(countTopic(r.logs, TARGET, keccak256("Idle(uint256)")), 1, "L4 second call: the first call ran");
        for (uint256 i = 0; i < r.logs.length; i++) {
            assertTrue(r.logs[i].emitter != acct, "L4 second call: the account emitted an event");
        }
        assertFrame(f, "L4 second call");
        assertEq(idleCount(), 0, "L4: the first call is undone");
        assertEq(TARGET.balance, 0, "L4: the values of the calls are undone");
    }

    // ----------------------------------------------------------------------------------------------------- L5

    /// @notice L5. Calldata of 1, 2 and 3 bytes, the prefixes of every compact and ABI selector and three
    /// prefixes of no selector, at value 0 under LOCK: NoModule() for each. One re-entry per call of the 255-call
    /// spend.
    function test_FJ09L_L5_synthetic_NoModule_shortCalldataUnderLock() public {
        bytes[] memory s = migrated(V5_CALLS255);
        installProbe();
        LockTarget t = placeTarget();
        configure(MODE_PREFIX, KIND_RAW, 0);
        uint256 items;
        for (uint256 i = 0; i < 255; i++) {
            (bool exists, bytes memory data) = t.prefixItem(i);
            if (!exists) break;
            assertTrue(data.length >= 1 && data.length <= 3, "L5: item length");
            items++;
        }
        assertEq(items, 72, "L5: 23 selectors times three lengths, and three more");
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L5");
        for (uint256 key = 0; key < items; key++) {
            _assertNoModuleSeen(reentered(r.logs, key), string.concat("L5 item ", vm.toString(key)));
        }
        assertFalse(reentered(r.logs, items).found, "L5: no re-entry beyond the items");
    }

    // ----------------------------------------------------------------------------------------------------- L6

    /// @notice L6. LOCK written by the test with MODE_PQ set and a valid module: a direct call at value 0 is
    /// answered with NoModule() and the frame is unchanged. Positive control on the same snapshot: with LOCK clear
    /// the same call is forwarded.
    function test_FJ09L_L6_synthetic_NoModule_lockWrittenWithModePq() public {
        migrated(V1_SPEND);
        installProbe();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        syntheticState(st | LOCK);
        Frame memory f = frameNow();
        Delivery memory r = deliver(sentinelPayload(TAG), 0);
        assertFalse(r.ok, "L6: accepted under LOCK");
        assertEq(r.ret, noModule(), "L6: exactly NoModule()");
        assertFrame(f, "L6");
        assertTrue(vm.revertToState(snap), "snapshot");
        r = forwardAccepted(sentinelPayload(TAG), _probeOut(), "L6 control, LOCK clear");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L6 control: the module ran");
    }

    // ----------------------------------------------------------------------------------------------------- L7

    /// @notice L7. With a valid module installed, empty calldata at value 0 and 3, the three receiver hooks,
    /// tokensReceived and supportsInterface called by the target under LOCK give the outcomes of spec §5.9, the same
    /// as with LOCK clear; the 3 wei are received in both states and the module never runs.
    function test_FJ09L_L7_synthetic_hooksAndEmptyCalldata_unchangedUnderLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        LockTarget t = placeTarget();
        configure(MODE_HOOKS, KIND_RAW, 3);
        vm.deal(TARGET, 6);
        bytes[7] memory c = t.hookCalls(TARGET, acct);
        assertEq(c.length, 7, "L7: seven calls");
        bytes[7] memory expected;
        expected[2] = abi.encode(bytes4(0x150b7a02));
        expected[3] = abi.encode(bytes4(0xf23a6e61));
        expected[4] = abi.encode(bytes4(0xbc197c81));
        expected[6] = abi.encode(true);
        bytes32 h;
        for (uint256 i = 0; i < 7; i++) {
            h = keccak256(abi.encode(h, true, expected[i]));
        }
        uint256 balance = acct.balance;
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L7");
        (bool found, bool locked, bytes32 got) = _hooks(r.logs);
        assertTrue(found && locked, "L7: hooks called under LOCK");
        assertEq(got, h, "L7: outcomes under LOCK");
        assertEq(acct.balance, balance - 1 + 3, "L7: one wei leaves with the call, three come back under LOCK");
        balance = acct.balance;
        Vm.Log[] memory logs = callTarget(0, 0);
        (found, locked, got) = _hooks(logs);
        assertTrue(found && !locked, "L7: hooks called with LOCK clear");
        assertEq(got, h, "L7: outcomes with LOCK clear");
        assertEq(acct.balance, balance + 3, "L7: three wei received with LOCK clear");
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), "L7: the module ran");
    }

    function _hooks(Vm.Log[] memory logs) internal pure returns (bool found, bool locked, bytes32 h) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != TARGET || logs[i].topics.length != 2 || logs[i].topics[0] != HOOKS_TOPIC) continue;
            found = true;
            (locked, h) = abi.decode(logs[i].data, (bool, bytes32));
        }
    }

    // ----------------------------------------------------------------------------------------------------- L8

    /// @notice L8. 510 calldata with selectors drawn from the recorded seed (two per call of the 255-call spend),
    /// none of them known, at value 0 under LOCK with a valid module: NoModule() for each.
    function test_FJ09L_L8_synthetic_NoModule_seededSelectorsUnderLock() public {
        bytes[] memory s = migrated(V5_CALLS255);
        installProbe();
        LockTarget t = placeTarget();
        configure(MODE_SEEDED, KIND_RAW, 0);
        for (uint256 key = 0; key < 255; key++) {
            for (uint256 j = 0; j < 2; j++) {
                assertFalse(isKnown(t.seeded(key, j)), "L8: a drawn selector is known");
            }
        }
        uint256 snap = vm.snapshotState();
        for (uint256 key = 0; key < 255; key += 127) {
            Vm.Log[] memory logs = callTarget(uint8(key), 0);
            (bool found, bool locked, uint256 g, uint256 n) = _swept(logs, key);
            assertTrue(found && !locked, "L8 control: sweep with LOCK clear");
            assertEq(n, 2, "L8 control: two calldata");
            assertEq(g, 0, "L8 control: NoModule() with LOCK clear and a valid module");
            for (uint256 j = 0; j < 2; j++) {
                assertEq(countEchoes(logs, t.seeded(key, j)), 1, "L8 control: the module did not receive the calldata");
            }
        }
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 6, "L8 control: six forwards");
        assertTrue(vm.revertToState(snap), "snapshot");
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L8");
        uint256 good;
        uint256 total;
        uint256 sweeps;
        for (uint256 i = 0; i < r.logs.length; i++) {
            Vm.Log memory e = r.logs[i];
            if (e.emitter != TARGET || e.topics.length != 2 || e.topics[0] != SWEPT_TOPIC) continue;
            (bool locked, uint256 g, uint256 n) = abi.decode(e.data, (bool, uint256, uint256));
            assertTrue(locked, "L8: LOCK clear at a re-entry");
            good += g;
            total += n;
            sweeps++;
        }
        assertEq(sweeps, 255, "L8: one sweep per call");
        assertEq(total, 510, "L8: 510 calldata");
        assertEq(good, 510, "L8: NoModule() for every calldata");
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), "L8: the module ran");
    }

    function _swept(Vm.Log[] memory logs, uint256 key)
        internal
        pure
        returns (bool found, bool locked, uint256 good, uint256 total)
    {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != TARGET || e.topics.length != 2 || e.topics[0] != SWEPT_TOPIC) continue;
            if (uint256(e.topics[1]) != key) continue;
            found = true;
            (locked, good, total) = abi.decode(e.data, (bool, uint256, uint256));
        }
    }

    /// @notice L8, known selectors under LOCK, with the probe module installed (it writes the sentinel slot on
    /// every run). The views state(), module(), initHash() and pqRoot() called by the target under LOCK never reach
    /// the module and keep their own outcome: module(), initHash() and pqRoot() give the same bytes as with LOCK
    /// clear after the spend, and state() gives the word that the spend holds during its Calls, (st + 1) | LOCK
    /// (spec §7.8), then st + 1. isValidSignature is the one of these selectors that the account forwards to the
    /// admissible module after MIGRA, LOCK included (spec §6.5): reached by a STATICCALL, the forward enters the
    /// probe module, whose write fails in the static frame, and the account reverts with empty data, under LOCK as
    /// with LOCK clear. The sentinel slot is never written and LOCK is still set after the call.
    function test_FJ09L_L8_synthetic_knownViewsUnderLock_sameOutcomeAsWithLockClear() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        LockTarget t = placeTarget();
        configure(MODE_VIEWS_STATIC, KIND_RAW, 0);
        uint256 st = stateWord();
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L8 views");
        Vm.Log[] memory clear = callTarget(0, 0);
        _assertCoreViews(r.logs, clear, 0, st, "L8");
        (ViewSeen memory v0, ViewSeen memory v1) = _viewPair(r.logs, clear, 0, 4, "L8 isValidSignature");
        assertFalse(v0.ok, "L8 isValidSignature: a writing module ran in a STATICCALL under LOCK");
        assertFalse(v1.ok, "L8 isValidSignature: a writing module ran in a STATICCALL with LOCK clear");
        assertEq(v0.ret, EMPTY, "L8 isValidSignature: revert data under LOCK");
        assertEq(v1.ret, EMPTY, "L8 isValidSignature: revert data with LOCK clear");
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), "L8 views: the module ran");
        // Positive control: the same calldata by CALL with LOCK clear reaches the probe module, which echoes it and
        // counts its run. The STATICCALL above was therefore refused inside the module, not before it.
        bytes memory message = t.viewCalls()[4];
        (bool ok, bytes memory ret) = acct.call(message);
        assertTrue(ok, "L8 control: isValidSignature by CALL rejected");
        assertEq(ret, message, "L8 control: the module did not receive the calldata");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L8 control: one run of the module");
        assertEq(stateWord(), st + 1, "L8 control: state word");
    }

    /// @notice L8, isValidSignature under LOCK with a module that keeps the read-only rule: it answers one constant
    /// word and never writes, logs or calls. After MIGRA the account forwards isValidSignature to the admissible
    /// module also while a spend holds LOCK (spec §6.5): called by the target during the Calls of the spend, by
    /// CALL (first call) and by STATICCALL (second call), it returns the word of the module, the same bytes as with
    /// LOCK clear after the spend. The forward leaves no trace: LOCK is still set when it returns, the sentinel
    /// slot stays zero, and the spend ends with st + 1, LOCK clear and its single log Executed(d). The four core
    /// views around it keep their own outcome.
    function test_FJ09L_L8_synthetic_isValidSignatureUnderLock_forwardedToNonWritingModule() public {
        bytes[] memory s = migrated(V5_CALLS2);
        installSilent();
        placeTarget();
        configureKey(0, MODE_VIEWS, KIND_RAW, 0);
        configureKey(1, MODE_VIEWS_STATIC, KIND_RAW, 0);
        uint256 st = stateWord();
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L8 silent module");
        for (uint8 key = 0; key < 2; key++) {
            string memory label = key == 0 ? "L8 silent module, CALL" : "L8 silent module, STATICCALL";
            Vm.Log[] memory clear = callTarget(key, 0);
            _assertCoreViews(r.logs, clear, key, st, label);
            (ViewSeen memory v0, ViewSeen memory v1) = _viewPair(r.logs, clear, key, 4, label);
            assertTrue(v0.ok, string.concat(label, ": isValidSignature rejected under LOCK"));
            assertTrue(v1.ok, string.concat(label, ": isValidSignature rejected with LOCK clear"));
            assertEq(v0.ret, abi.encode(ML_SILENT_OUT), string.concat(label, ": the word of the module under LOCK"));
            assertEq(v1.ret, v0.ret, string.concat(label, ": outcome changed under LOCK"));
        }
        assertEq(vm.load(acct, ML_SENTINEL), bytes32(0), "L8 silent module: sentinel slot written");
        assertEq(stateWord(), st + 1, "L8 silent module: state word after the calls with LOCK clear");
    }

    struct ViewSeen {
        bool found;
        bool locked;
        bool ok;
        bytes ret;
    }

    /// @dev The Viewed event of call `index` of key `key` in `logs` (the last one if several).
    function _viewed(Vm.Log[] memory logs, uint256 key, uint256 index) internal pure returns (ViewSeen memory v) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != TARGET || e.topics.length != 3 || e.topics[0] != VIEWED_TOPIC) continue;
            if (uint256(e.topics[1]) != key || uint256(e.topics[2]) != index) continue;
            v.found = true;
            (v.locked, v.ok, v.ret) = abi.decode(e.data, (bool, bool, bytes));
        }
    }

    /// @dev Call `index` of key `key` as the target saw it under LOCK (`held`) and with LOCK clear (`clear`).
    function _viewPair(Vm.Log[] memory held, Vm.Log[] memory clear, uint256 key, uint256 index, string memory label)
        internal
        pure
        returns (ViewSeen memory v0, ViewSeen memory v1)
    {
        v0 = _viewed(held, key, index);
        v1 = _viewed(clear, key, index);
        assertTrue(v0.found && v0.locked, string.concat(label, ": not called under LOCK"));
        assertTrue(v1.found && !v1.locked, string.concat(label, ": not called with LOCK clear"));
    }

    /// @dev The views that never reach a module: state(), module(), initHash(), pqRoot(), and state() once more
    /// after the isValidSignature call (calls 0-3 and 5 of the target). All succeed; module(), initHash() and
    /// pqRoot() give the same bytes under LOCK and with LOCK clear; both state() calls give (st + 1) | LOCK during
    /// the Calls of the spend, so LOCK is still held after isValidSignature returned, and st + 1 after the spend.
    function _assertCoreViews(Vm.Log[] memory held, Vm.Log[] memory clear, uint256 key, uint256 st, string memory tag)
        internal
        pure
    {
        for (uint256 i = 0; i < 6; i++) {
            if (i == 4) continue;
            string memory at = string.concat(tag, " view ", vm.toString(i));
            (ViewSeen memory v0, ViewSeen memory v1) = _viewPair(held, clear, key, i, at);
            assertTrue(v0.ok && v1.ok, string.concat(at, ": rejected"));
            if (i == 0 || i == 5) {
                assertEq(v0.ret, abi.encode((st + 1) | LOCK), string.concat(at, ": state() under LOCK"));
                assertEq(v1.ret, abi.encode(st + 1), string.concat(at, ": state() after the spend"));
            } else {
                assertEq(v0.ret, v1.ret, string.concat(at, ": outcome changed under LOCK"));
            }
        }
    }

    // ----------------------------------------------------------------------------------------------------- L9

    /// @notice L9. Re-entry at value 0 under LOCK in a STATICCALL (first call) and from a second call level (second
    /// call): NoModule() for both, no forward. After the spend the second-level call is forwarded.
    function test_FJ09L_L9_synthetic_NoModule_staticCallAndSecondLevelUnderLock() public {
        bytes[] memory s = migrated(V5_CALLS2);
        installProbe();
        placeTarget();
        configureKey(0, MODE_STATIC, KIND_PROBE, 0);
        configureKey(1, MODE_RELAY, KIND_PROBE, 0);
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L9");
        _assertNoModuleSeen(reentered(r.logs, 0), "L9 STATICCALL");
        _assertNoModuleSeen(reentered(r.logs, 1), "L9 second level");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 0, "L9: ModuleRan emitted");
        Vm.Log[] memory logs = callTarget(1, 0);
        _assertForwardedSeen(reentered(logs, 1), "L9 control, second level after the spend");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L9 control: the module ran");
    }

    // ---------------------------------------------------------------------------------------------------- L10

    /// @notice L10 (and L12 for it). Before MIGRA, a curve spend signed by the public test seats 0 and 1 calls the
    /// target, which re-enters at value 0 under LOCK: NoModule(); in the window around the re-entry no read of
    /// MODULE_SLOT or MODULE_HASH_SLOT and no write, while STATE_SLOT is read (positive control in the same window)
    /// and the view state() in a second window of the same frame reads it too.
    function test_FJ09L_L10_NoModule_curveSpendReentry_beforeMigra() public {
        bytes[] memory s = born(V5_CALLS1);
        placeTarget();
        configure(MODE_RECORD, KIND_PROBE, 0);
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(s[BIRTH_STEP], 4);
        assertTrue(ok, "L10: birth opening");
        bytes memory opening = slice(s[BIRTH_STEP], 4, h.end);
        bytes memory calls = abi.encodePacked(uint8(1), compactCall(TARGET, 0, 300_000, hex"00"));
        uint256 st = stateWord();
        assertEq(st & MODE_PQ, 0, "L10: before MIGRA");
        Delivery memory pre = deliver(sentinelPayload(TAG), 0);
        assertFalse(pre.ok, "L10 before MIGRA, LOCK clear: accepted");
        assertEq(pre.ret, noModule(), "L10 before MIGRA, LOCK clear: NoModule()");
        assertTrue(hasSlot(pre.reads, STATE_SLOT), "L10 before MIGRA, LOCK clear: STATE_SLOT read");
        assertFalse(hasSlot(pre.reads, MODULE_SLOT), "L10 before MIGRA, LOCK clear: MODULE_SLOT read");
        assertFalse(hasSlot(pre.reads, MODULE_HASH_SLOT), "L10 before MIGRA, LOCK clear: MODULE_HASH_SLOT read");
        assertEq(pre.writes.length, 0, "L10 before MIGRA, LOCK clear: write");
        bytes memory wire = curveSpendData(opening, [uint256(0), 1], [uint256(1), 2], 0, block.timestamp + 100, calls);
        Delivery memory r = deliver(wire, 0);
        if (!r.ok) assertEq(r.ret, bytes(""), "L10: curve spend rejected; revert data");
        assertTrue(r.ok, "L10: curve spend rejected");
        assertEq(stateWord(), st + 1, "L10: one nonce, LOCK clear");
        _assertRecordedUnderLock(recorded(r.logs, 0), "L10");
    }

    function _assertRecordedUnderLock(Rec memory x, string memory label) internal pure {
        assertTrue(x.found, string.concat(label, ": the target did not re-enter"));
        assertTrue(x.locked, string.concat(label, ": LOCK clear at the re-entry"));
        assertFalse(x.ok, string.concat(label, ": the re-entry succeeded"));
        assertEq(x.ret, noModule(), string.concat(label, ": exactly NoModule()"));
        assertGe(x.stateReads, 1, string.concat(label, ": positive control, STATE_SLOT read in the window"));
        assertGe(x.viewStateReads, 1, string.concat(label, ": positive control, the view read in the frame"));
        assertEq(x.moduleReads, 0, string.concat(label, ": MODULE_SLOT read under LOCK"));
        assertEq(x.moduleHashReads, 0, string.concat(label, ": MODULE_HASH_SLOT read under LOCK"));
        assertEq(x.writes, 0, string.concat(label, ": a write under LOCK"));
    }

    // ---------------------------------------------------------------------------------------------------- L11

    /// @dev One module of S-20 that the forward must not reach. With LOCK clear (target called by the test, same
    /// code, same snapshot) the answer is NoModule() after MODULE_SLOT is read: the positive control that the window
    /// sees the reads of the module slots. Under LOCK: NoModule(), no read of the module slots, no write (L12).
    function _invalidModule(bytes memory spend, string memory label, bool expectHashRead) internal {
        placeTarget();
        configure(MODE_RECORD, KIND_PROBE, 0);
        uint256 snap = vm.snapshotState();
        Rec memory x = recorded(callTarget(0, 0), 0);
        assertTrue(x.found && !x.locked, string.concat(label, " control: LOCK clear"));
        assertFalse(x.ok, string.concat(label, " control: an invalid module was reached"));
        assertEq(x.ret, noModule(), string.concat(label, " control: NoModule()"));
        assertGe(x.moduleReads, 1, string.concat(label, " control: MODULE_SLOT read with LOCK clear"));
        if (expectHashRead) {
            assertGe(x.moduleHashReads, 1, string.concat(label, " control: MODULE_HASH_SLOT read with LOCK clear"));
        }
        assertEq(x.writes, 0, string.concat(label, " control: a write"));
        assertTrue(vm.revertToState(snap), "snapshot");
        Delivery memory r = spendSucceeds(spend, label);
        _assertRecordedUnderLock(recorded(r.logs, 0), label);
    }

    /// @notice L11, module 0 (the state after the signed MIGRA with module 0).
    function test_FJ09L_L11_NoModule_moduleZero_underLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        _invalidModule(s[SPEND_STEP], "L11 module zero", false);
    }

    /// @notice L11, an address without code whose expected code hash is the one of the probe (code not published).
    function test_FJ09L_L11_synthetic_NoModule_codeNotPublished_underLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        syntheticModule(address(0xC0DE51), 1, address(probe).codehash);
        _invalidModule(s[SPEND_STEP], "L11 code not published", false);
    }

    /// @notice L11, an address without code with the hash of the empty code.
    function test_FJ09L_L11_synthetic_NoModule_noCodeWithEmptyHash_underLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        syntheticModule(address(0xC0DE52), 1, keccak256(""));
        _invalidModule(s[SPEND_STEP], "L11 empty hash", false);
    }

    /// @notice L11, an address with code other than the expected one.
    function test_FJ09L_L11_synthetic_NoModule_otherCode_underLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        syntheticModule(address(child), 1, address(probe).codehash);
        _invalidModule(s[SPEND_STEP], "L11 other code", true);
    }

    /// @notice L11, the code at the module address changed after the installation.
    function test_FJ09L_L11_synthetic_NoModule_codeChangedAfterInstall_underLock() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        vm.etch(address(probe), address(child).code);
        _invalidModule(s[SPEND_STEP], "L11 code changed", true);
    }

    // ---------------------------------------------------------------------------------------------------- L12

    /// @notice L12 for L1: in the window that the target opens just before the re-entry at value 0 under LOCK, no
    /// read of MODULE_SLOT or MODULE_HASH_SLOT and no write; STATE_SLOT is read in the same window. Positive control
    /// on the same snapshot, same target code with LOCK clear: the forward reads both module slots and writes.
    function test_FJ09L_L12_synthetic_order_valueZeroUnderLock_noModuleSlotRead() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_RECORD, KIND_PROBE, 0);
        uint256 snap = vm.snapshotState();
        Rec memory x = recorded(callTarget(0, 0), 0);
        assertTrue(x.found && !x.locked, "L12 control: LOCK clear");
        if (!x.ok) assertEq(x.ret, bytes(""), "L12 control: forward expected; revert data");
        assertTrue(x.ok, "L12 control: forward expected");
        assertGe(x.moduleReads, 1, "L12 control: MODULE_SLOT read by the forward");
        assertGe(x.moduleHashReads, 1, "L12 control: MODULE_HASH_SLOT read by the forward");
        assertGe(x.writes, 1, "L12 control: the module wrote the sentinel");
        assertTrue(vm.revertToState(snap), "snapshot");
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L12");
        _assertRecordedUnderLock(recorded(r.logs, 0), "L12");
    }

    /// @notice L12 for L3: with a positive value under LOCK the window sees no read of STATE_SLOT, of the module
    /// slots and no write; the view state() read in the second window of the same frame is the positive control.
    function test_FJ09L_L12_synthetic_order_positiveValueUnderLock_noStateRead() public {
        bytes[] memory s = migrated(V5_CALLS1);
        installProbe();
        placeTarget();
        configure(MODE_RECORD, KIND_PROBE, 7);
        vm.deal(TARGET, 7);
        Delivery memory r = spendSucceeds(s[SPEND_STEP], "L12 value");
        Rec memory x = recorded(r.logs, 0);
        assertTrue(x.found && x.locked, "L12 value: re-entry under LOCK");
        assertTrue(x.ok, "L12 value: received");
        assertEq(x.ret, EMPTY, "L12 value: empty answer");
        assertEq(x.stateReads, 0, "L12 value: STATE_SLOT read before the empty answer");
        assertEq(x.moduleReads, 0, "L12 value: MODULE_SLOT read");
        assertEq(x.moduleHashReads, 0, "L12 value: MODULE_HASH_SLOT read");
        assertEq(x.writes, 0, "L12 value: a write");
        assertGe(x.viewStateReads, 1, "L12 value: positive control, the view read in the same frame");
    }

    /// @notice L12 for L6: a direct call with LOCK written by the test. At value 0: NoModule(), STATE_SLOT read
    /// (positive control in the same recording), no read of the module slots, no write. At a positive value: no read
    /// of STATE_SLOT. Positive control on the same snapshot with LOCK clear: the forward reads the module slots and
    /// writes.
    function test_FJ09L_L12_synthetic_order_directCallWithLockWritten() public {
        migrated(V1_SPEND);
        installProbe();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        syntheticState(st | LOCK);
        Delivery memory r = deliver(sentinelPayload(TAG), 0);
        assertEq(r.ret, noModule(), "L12 direct: NoModule()");
        assertTrue(hasSlot(r.reads, STATE_SLOT), "L12 direct: positive control, STATE_SLOT read");
        assertFalse(hasSlot(r.reads, MODULE_SLOT), "L12 direct: MODULE_SLOT read under LOCK");
        assertFalse(hasSlot(r.reads, MODULE_HASH_SLOT), "L12 direct: MODULE_HASH_SLOT read under LOCK");
        assertEq(r.writes.length, 0, "L12 direct: a write under LOCK");
        r = deliver(sentinelPayload(TAG), 5);
        assertTrue(r.ok, "L12 direct with value: received");
        assertEq(r.ret, EMPTY, "L12 direct with value: empty answer");
        assertFalse(hasSlot(r.reads, STATE_SLOT), "L12 direct with value: STATE_SLOT read");
        assertEq(r.writes.length, 0, "L12 direct with value: a write");
        assertTrue(vm.revertToState(snap), "snapshot");
        uint256 bal = acct.balance;
        r = deliver(sentinelPayload(TAG), 5);
        assertTrue(r.ok, "L12 direct LOCK clear with value: received");
        assertEq(r.ret, EMPTY, "L12 direct LOCK clear with value: empty answer");
        assertEq(acct.balance, bal + 5, "L12 direct LOCK clear with value: balance");
        assertFalse(hasSlot(r.reads, STATE_SLOT), "L12 direct LOCK clear with value: STATE_SLOT read");
        assertFalse(hasSlot(r.reads, MODULE_SLOT), "L12 direct LOCK clear with value: MODULE_SLOT read");
        assertEq(r.writes.length, 0, "L12 direct LOCK clear with value: a write");
        r = forwardAccepted(sentinelPayload(TAG), _probeOut(), "L12 direct control, LOCK clear");
        assertTrue(hasSlot(r.reads, MODULE_SLOT), "L12 direct control: MODULE_SLOT read");
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), "L12 direct control: MODULE_HASH_SLOT read");
        assertGe(r.writes.length, 1, "L12 direct control: the module wrote");
    }
}
