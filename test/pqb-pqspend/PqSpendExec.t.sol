// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 58 real verifications per test (the gas bisection), none in setUp.
//
// Execution of the Calls of pqSpend (spec §7.8 pqSpend; §7.1 runCalls; §5.6 port 3: Calls from byte 15,919) and the
// digest that binds chainId and nonce (spec §5.7, Spesa PQ). Starting state: PqSpendBase.installPostMigra.

import {Delivery, PqbReentrant} from "../pq/PqbKit.sol";
import {PqSpendBase, PqSpendRecorder} from "./PqSpendBase.sol";

contract PqSpendExecTest is PqSpendBase {
    /// @dev Calls of the two-call vector: element 0 (to 0x3f5, value 1, minCallGas 120000, data 0x00), element 1
    /// (to 0x3f5, value 2, minCallGas 120000, data 0x01).
    uint256 internal constant E0_TO_LAST = CALLS_AT + 20;
    uint256 internal constant E0_VALUE = CALLS_AT + 22;
    uint256 internal constant E0_MIN_GAS_LAST = CALLS_AT + 26;
    uint256 internal constant E0_DATA = CALLS_AT + 30;

    // ------------------------------------------------------------------------------- group 3: execution

    /// @notice The Calls run in order, each with its value and data, while the state word reads (st + 1) | LOCK;
    /// after them the state is st + 1 with LOCK off and Executed(d) carries the local digest.
    function test_PQSPEND_7_success_callsInOrderUnderLock() public {
        Case memory k = installPostMigra(V5_CALLS2, SPEND_STEP, 0);
        placeRecorder();
        uint256 accountBefore = acct.balance;
        spendAccepted(k, "two calls");
        assertEq(PqSpendRecorder(payable(TARGET)).entries(), 2, "two entries");
        for (uint256 i = 0; i < 2; i++) {
            (uint256 first, uint256 length, uint256 value, uint256 gasAtEntry, uint256 seen) = recorded(i);
            assertEq(first, i, "data of the call, in order");
            assertEq(length, 1, "data length");
            assertEq(value, i + 1, "value of the call");
            assertGe(gasAtEntry, 120_000 - 200, "gas at entry");
            assertEq(seen, (k.st + 1) | LOCK, "state during the call: nonce advanced and LOCK on");
        }
        assertEq(TARGET.balance, 3, "target received 1 + 2");
        assertEq(acct.balance, accountBefore - 3, "account paid 1 + 2");
    }

    function test_PQSPEND_7_success_noCalls() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        assertEq(k.callCount, 0, "count 0");
        spendAccepted(k, "count 0");
    }

    /// @notice Spec §5.10 credits the incoming value while the signed Call keeps its own value and digest.
    function test_PQSPEND_7_success_creditsValueWithoutChangingSignedCalls() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        placeRecorder();
        uint256 incoming = 7;
        vm.deal(world.sender, incoming);
        uint256 beforeBalance = acct.balance;
        uint256 targetBefore = TARGET.balance;
        bytes32[5] memory before = fiveSlots(acct);
        Delivery memory r = accepts(k.wire, incoming, "payable PQ spend");
        acceptedAfter(k, r, before, "payable PQ spend");
        assertEq(acct.balance, beforeBalance + incoming - 1, "credit less signed value");
        assertEq(world.sender.balance, 0, "sender paid the incoming value");
        assertEq(TARGET.balance, targetBefore + 1, "signed value paid to the target");
        assertEq(PqSpendRecorder(payable(TARGET)).entries(), 1, "one signed Call");
        (,, uint256 signedValue,,) = recorded(0);
        assertEq(signedValue, 1, "Call value unchanged");
        rejects(bytes.concat(k.wire, hex"00"), incoming, errBadEncoding(), "malformed payable PQ spend");
    }

    /// @notice count = 255: every call, in order.
    function test_PQSPEND_7_success_255CallsInOrder() public {
        Case memory k = installPostMigra(V5_CALLS255, SPEND_STEP, 0);
        assertEq(k.callCount, 255, "count 255");
        placeRecorder();
        uint256 accountBefore = acct.balance;
        spendAccepted(k, "count 255");
        assertEq(PqSpendRecorder(payable(TARGET)).entries(), 255, "255 entries");
        uint256 total;
        for (uint256 i = 0; i < 255; i++) {
            (uint256 first,, uint256 value,, uint256 seen) = recorded(i);
            assertEq(first, i, "order of the calls");
            assertEq(value, i + 1, "value of the call");
            assertEq(seen, (k.st + 1) | LOCK, "LOCK on during every call");
            total += value;
        }
        assertEq(TARGET.balance, total, "target balance");
        assertEq(acct.balance, accountBefore - total, "account balance");
    }

    /// @notice The digest binds callsHash (spec §5.7): one byte changed in each field of a Calls element, the wire
    /// still grammatical ⇒ BadAuth.
    function test_PQSPEND_6_BadAuth_callsByteChanged() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        bytes[4] memory mutated = [
            flip(k.wire, E0_TO_LAST, 0x01),
            setByte(k.wire, E0_VALUE, 0x02),
            flip(k.wire, E0_MIN_GAS_LAST, 0x01),
            flip(k.wire, E0_DATA, 0x01)
        ];
        string[4] memory names = ["target", "value", "minCallGas", "data"];
        for (uint256 i = 0; i < 4; i++) {
            assertNotEq(keccak256(mutated[i]), keccak256(k.wire), string.concat("mutation is a no-op: ", names[i]));
            assertTrue(grammatical(mutated[i]), string.concat("grammatical after changing the ", names[i]));
            spendRejected(mutated[i], errBadAuth(), string.concat("Calls ", names[i], " changed"));
        }
    }

    /// @notice The guard of each CALL (spec §7.1): at the least gas both calls run; one gas below, the guard of the
    /// second call refuses with BadState, the first call is rolled back and the second never entered.
    function test_PQSPEND_7_BadState_secondCallGasBelowThreshold() public {
        Case memory k = installPostMigra(V5_CALLS2, SPEND_STEP, 0);
        placeGasProbe(TARGET);
        uint256 t = minimalGas(k.wire, 1_000_000, 16_000_000, "calls2");
        bytes32[5] memory before = fiveSlots(acct);
        uint256 snap = vm.snapshotState();
        Delivery memory r = deliverGas(k.wire, 0, t);
        acceptedAfter(k, r, before, "at the least gas");
        uint256[] memory entries = probeEntries();
        assertEq(entries.length, 2, "both calls entered");
        assertGe(entries[0], 120_000, "first child receives at least minCallGas");
        assertGe(entries[1], 120_000, "second child receives at least minCallGas");
        vm.revertToState(snap);
        uint256 targetBefore = TARGET.balance;
        vm.expectCall(TARGET, bytes(""), uint64(1));
        r = deliverGas(k.wire, 0, t - 1);
        assertFalse(r.ok, "one gas below: accepted");
        assertEq(r.ret, errBadState(), "one gas below: revert data");
        assertFiveSlots(before, "one gas below");
        assertEq(TARGET.balance, targetBefore, "one gas below: the value of the first call rolled back");
    }

    /// @notice A reverted Call makes the whole spend revert with the same bytes (spec §7.1, §7.10).
    function test_PQSPEND_7_callRevertBubblesByteForByte() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        PqbReentrant target = placeReentrant(TARGET);
        bytes memory reason = hex"0badc0de00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01";
        target.arm(0, reason, 0, false, false, true);
        spendRejected(k.wire, reason, "call revert bubbled");
        assertEq(TARGET.balance, 0, "target balance");
    }

    /// @notice An empty revert of the Call makes the spend revert with empty data (spec §7.1: the reason rises
    /// unchanged; §7.10).
    function test_PQSPEND_7_callEmptyRevertBubbles() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        PqbReentrant target = placeReentrant(TARGET);
        target.arm(0, "", 0, false, false, true);
        spendRejected(k.wire, "", "empty call revert bubbled");
        assertEq(TARGET.balance, 0, "target balance");
    }

    /// @notice The second element fails: the first is rolled back with the whole spend.
    function test_PQSPEND_7_secondCallReverts_firstRolledBack() public {
        Case memory k = installPostMigra(V5_CALLS2, SPEND_STEP, 0);
        PqbReentrant target = placeReentrant(TARGET);
        bytes memory reason = hex"5ec0d0";
        target.arm(1, reason, 0, false, false, true);
        spendRejected(k.wire, reason, "second call reverts");
        assertFalse(seenBy(target, 0).entered, "the record of the first call is rolled back");
        assertEq(TARGET.balance, 0, "the value of the first call is rolled back");
    }

    /// @notice A Call that re-enters the account while LOCK is on gets BadState for pqSpend, spend, pqCert, MIGRA and
    /// pqSetModule (spec §7.1, §7.8 guards); the target catches it and the spend completes.
    function test_PQSPEND_7_reentryUnderLock_getsBadState() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        bytes4[5] memory sels = [SEL_PQ_SPEND, SEL_SPEND, SEL_PQ_CERT, SEL_MIGRA, SEL_PQ_MODULE];
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 5; i++) {
            PqbReentrant target = placeReentrant(TARGET);
            target.arm(0, abi.encodePacked(sels[i], hex"00"), 0, false, false, false);
            spendAccepted(k, "spend with a re-entering call");
            PqbReentrant.Seen memory s = seenBy(target, 0);
            assertTrue(s.entered, "the call ran");
            assertTrue(s.locked, "LOCK on when the call ran");
            assertFalse(s.ok, "re-entry refused");
            assertEq(s.retLength, 4, "four bytes");
            assertEq(bytes4(s.retHead), bytes4(errBadState()), "re-entry gets BadState");
            vm.revertToState(snap);
        }
    }

    /// @notice Re-entry under LOCK with unknown non-empty calldata at value 0 ⇒ NoModule (spec §7.1, r.2621),
    /// both with no module and with a live module installed in MODULE_SLOT.
    function test_PQSPEND_7_reentryUnderLock_unknownSelectorGetsNoModule() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        uint256 snap = vm.snapshotState();
        PqbReentrant target = placeReentrant(TARGET);
        target.arm(0, hex"deadbeef00", 0, false, false, false);
        spendAccepted(k, "unknown selector under LOCK, module 0");
        PqbReentrant.Seen memory s = seenBy(target, 0);
        assertTrue(s.entered && s.locked && !s.ok, "re-entry refused under LOCK");
        assertEq(s.retLength, 4, "four bytes");
        assertEq(bytes4(s.retHead), bytes4(errNoModule()), "NoModule");
        vm.revertToState(snap);
        address mod = address(new PqSpendRecorder());
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(mod)) | (uint256(1) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), mod.codehash);
        target = placeReentrant(TARGET);
        target.arm(0, hex"deadbeef00", 0, false, false, false);
        vm.expectCall(mod, bytes(""), uint64(0));
        spendAccepted(k, "unknown selector under LOCK, live module");
        s = seenBy(target, 0);
        assertTrue(s.entered && s.locked && !s.ok, "re-entry refused under LOCK with module");
        assertEq(s.retLength, 4, "four bytes with module");
        assertEq(bytes4(s.retHead), bytes4(errNoModule()), "NoModule with module");
    }

    // --------------------------------------------------------------------- group 4: chainId and replay

    /// @notice The same bytes on a world with another chainId ⇒ BadAuth (spec §5.7: the PQ spend binds chainId).
    function test_PQSPEND_6_BadAuth_sameBytesOnAnotherChainId() public {
        Case memory k = installPostMigra(V5_CALLS1, SPEND_STEP, 0);
        vm.chainId(31338);
        spendRejected(k.wire, errBadAuth(), "chain 31337 bytes on chain 31338");
    }

    /// @notice Paired positive: the bytes signed for chain 31338, same account and calls, succeed there.
    function test_PQSPEND_7_success_bytesSignedForTheOtherChain() public {
        Case memory k = installPostMigra(V5_OTHER_CHAIN_CALLS1, SPEND_STEP, 0);
        assertEq(block.chainid, 31338, "world chain");
        spendAccepted(k, "chain 31338");
    }

    /// @notice A replay of the same accepted bytes is signed for the old nonce: the digest at the new nonce does not
    /// match ⇒ BadAuth, state left at st + 1.
    function test_PQSPEND_6_BadAuth_replayOfTheSameBytes() public {
        Case memory k = installPostMigra(V5_CALLS0, SPEND_STEP, 0);
        spendAccepted(k, "first delivery");
        spendRejected(k.wire, errBadAuth(), "second delivery of the same bytes");
        assertEq(stateWord(), k.st + 1, "nonce advanced once");
    }
}
