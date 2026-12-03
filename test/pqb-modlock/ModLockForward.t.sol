// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 4 real SLH verifications per test (birth 2, MIGRA 2), none in setUp.

import {Delivery} from "../pq/PqbKit.sol";
import {ModLockBase, LockTarget, ProbeCmd, probePayload, sentinelPayload, ML_SENTINEL} from "./ModLockBase.sol";

/// @notice The unknown branch of spec §5.9 and §5.10 called directly, outside any spend. LOCK set and clear
/// crossed with value zero and positive, after MIGRA with a valid module and before MIGRA. The same crossing for
/// calldata of 1, 2 and 3 bytes, prefixes of known selectors included. An admitted forward in CALL and in
/// STATICCALL propagates empty, long and unaligned data, of success and of revert, byte for byte; in STATICCALL a
/// module that tries an SSTORE fails and the account propagates that failure.
/// @dev The tests whose name holds `_synthetic_` write the two module slots of the probe module with vm.store, and
/// the LOCK bit where they say so; `unreachableInput` marks an input word that the base core cannot reach.
contract ModLockForwardTest is ModLockBase {
    bytes internal constant EMPTY = "";

    function _probeOut() internal pure returns (bytes memory) {
        return abi.encode(keccak256(abi.encode("modlock.out", TAG)));
    }

    function _ready() internal {
        migrated(V1_SPEND);
        installProbe();
    }

    /// @dev Value received without forward: success, empty answer, the value credited, no read of STATE_SLOT or of
    /// the module slots, no write, no log, the module not run. The positive control of the reads is the delivery at
    /// value zero that each caller makes on the same state.
    function _received(bytes memory data, uint256 value, string memory label) internal {
        uint256 balance = acct.balance;
        bytes32 sentinel = vm.load(acct, ML_SENTINEL);
        Delivery memory r = deliver(data, value);
        if (!r.ok) assertEq(r.ret, bytes(""), string.concat(label, ": rejected, received expected; revert data"));
        assertTrue(r.ok, string.concat(label, ": rejected, received expected"));
        assertEq(r.ret, EMPTY, string.concat(label, ": empty answer"));
        assertEq(acct.balance, balance + value, string.concat(label, ": value credited"));
        assertFalse(hasSlot(r.reads, STATE_SLOT), string.concat(label, ": STATE_SLOT read"));
        assertFalse(hasSlot(r.reads, MODULE_SLOT), string.concat(label, ": MODULE_SLOT read"));
        assertFalse(hasSlot(r.reads, MODULE_HASH_SLOT), string.concat(label, ": MODULE_HASH_SLOT read"));
        assertEq(r.writes.length, 0, string.concat(label, ": a write"));
        assertEq(r.logs.length, 0, string.concat(label, ": an event"));
        assertEq(vm.load(acct, ML_SENTINEL), sentinel, string.concat(label, ": the module ran"));
    }

    /// @dev NoModule() at value zero before any read of the module slots; STATE_SLOT read (positive control of the
    /// recording in the same delivery); no write, no log, the module not run.
    function _noModule(bytes memory data, string memory label) internal {
        Frame memory f = frameNow();
        Delivery memory r = deliver(data, 0);
        assertFalse(r.ok, string.concat(label, ": accepted, NoModule() expected"));
        assertEq(r.ret, noModule(), string.concat(label, ": exactly the four bytes of NoModule()"));
        assertTrue(hasSlot(r.reads, STATE_SLOT), string.concat(label, ": positive control, STATE_SLOT read"));
        assertFalse(hasSlot(r.reads, MODULE_SLOT), string.concat(label, ": MODULE_SLOT read"));
        assertFalse(hasSlot(r.reads, MODULE_HASH_SLOT), string.concat(label, ": MODULE_HASH_SLOT read"));
        assertEq(r.writes.length, 0, string.concat(label, ": a write"));
        assertEq(r.logs.length, 0, string.concat(label, ": an event"));
        assertFrame(f, label);
    }

    /// @dev Forwarded and echoed: the module received exactly `data` and its answer is `data`, byte for byte; both
    /// module slots read; the sentinel counted once more.
    function _echoed(bytes memory data, string memory label) internal {
        uint256 sentinel = uint256(vm.load(acct, ML_SENTINEL));
        Delivery memory r = forwardAccepted(data, data, label);
        assertEq(countEchoes(r.logs, data), 1, string.concat(label, ": the module did not receive the calldata"));
        assertTrue(hasSlot(r.reads, MODULE_SLOT), string.concat(label, ": MODULE_SLOT not read"));
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), string.concat(label, ": MODULE_HASH_SLOT not read"));
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), sentinel + 1, string.concat(label, ": the module ran once"));
    }

    // -----------------------------------------------------------------------------------------------------
    /// @notice after MIGRA with a valid module, the four quadrants: LOCK clear at value 0 forwards the original
    /// bytes; LOCK clear and set at value 9 receive and answer empty before STATE_SLOT is read; LOCK set at value 0
    /// gives NoModule() before the module slots are read. LOCK is written by the test.
    function test_FJ09L_F17_synthetic_quadrants_lockByValue_afterMigra() public {
        _ready();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        Delivery memory r = forwardAccepted(sentinelPayload(TAG), _probeOut(), "LOCK clear, value 0");
        assertTrue(hasSlot(r.reads, MODULE_SLOT), "LOCK clear, value 0: MODULE_SLOT not read");
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), "LOCK clear, value 0: MODULE_HASH_SLOT not read");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 1, "LOCK clear, value 0: ModuleRan");
        assertTrue(vm.revertToState(snap), "snapshot");
        _received(sentinelPayload(TAG), 9, "LOCK clear, value 9");
        syntheticState(st | LOCK);
        _noModule(sentinelPayload(TAG), "LOCK set, value 0");
        _received(sentinelPayload(TAG), 9, "LOCK set, value 9");
        assertEq(stateWord(), st | LOCK, "state word");
    }

    /// @notice before MIGRA, LOCK clear: at value 9 the value is received with an empty answer before
    /// STATE_SLOT is read; at value 0 NoModule() before the module slots are read (STATE_SLOT read in that delivery).
    function test_FJ09L_F17_received_positiveValue_beforeMigra() public {
        born(V1_SPEND);
        assertEq(stateWord() & (MODE_PQ | LOCK | UPGRADED), 0, "before MIGRA: input");
        _received(sentinelPayload(TAG), 9, "before MIGRA, value 9");
        _noModule(sentinelPayload(TAG), "before MIGRA, value 0");
    }

    /// @notice before MIGRA with the module slots of a valid module written by the test (unreachable in the
    /// base core: only MIGRA and pqSetModule write them, and both need or set MODE_PQ). MODE_PQ and UPGRADED clear:
    /// NoModule() at value 0 before the module slots are read, the module not run. Control on the same snapshot with
    /// MODE_PQ written: the same call is forwarded and reads both module slots, so the guard on MODE_PQ | UPGRADED is
    /// what refuses.
    function test_FJ09L_F17_synthetic_unreachableInput_NoModule_validModuleBeforeMigra() public {
        born(V1_SPEND);
        installProbe();
        uint256 st = stateWord();
        assertEq(st & (MODE_PQ | LOCK | UPGRADED), 0, "valid module before MIGRA: input");
        uint256 snap = vm.snapshotState();
        _noModule(sentinelPayload(TAG), "valid module before MIGRA");
        assertTrue(vm.revertToState(snap), "snapshot");
        syntheticState(st | MODE_PQ);
        Delivery memory r = forwardAccepted(sentinelPayload(TAG), _probeOut(), "control, MODE_PQ written");
        assertTrue(hasSlot(r.reads, MODULE_SLOT), "control: MODULE_SLOT not read");
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), "control: MODULE_HASH_SLOT not read");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "control: the module did not run");
    }

    // -----------------------------------------------------------------------------------------------------
    /// @dev The 72 items of 1, 2 and 3 bytes of LockTarget.prefixItem: prefixes of every compact and ABI selector
    /// and three prefixes of no selector.
    function _items() internal returns (bytes[] memory list) {
        LockTarget t = new LockTarget(address(0), address(0));
        list = new bytes[](72);
        for (uint256 i = 0; i < 72; i++) {
            (bool exists, bytes memory data) = t.prefixItem(i);
            assertTrue(exists && data.length >= 1 && data.length <= 3, "item");
            assertFalse(isKnown(data), "an item is known");
            list[i] = data;
        }
        (bool more,) = t.prefixItem(72);
        assertFalse(more, "72 items");
    }

    /// @notice at value 0 with LOCK clear after MIGRA: each item of 1, 2 and 3 bytes is forwarded as unknown
    /// calldata, and the module receives and returns exactly those bytes.
    function test_FJ09L_F18_synthetic_shortCalldata_forwardedByteForByte_lockClear() public {
        _ready();
        bytes[] memory list = _items();
        for (uint256 i = 0; i < list.length; i++) {
            _echoed(list[i], string.concat("forward, item ", vm.toString(i)));
        }
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), list.length, "one forward per item");
    }

    /// @notice with a positive value after MIGRA, LOCK clear and LOCK set (written by the test): each item is
    /// received with an empty answer before STATE_SLOT is read. Under LOCK at value 0 each item gives NoModule()
    /// with STATE_SLOT read: the positive control of the recording on the same items.
    function test_FJ09L_F18_synthetic_shortCalldata_positiveValue_received_lockClearAndSet() public {
        _ready();
        bytes[] memory list = _items();
        uint256 st = stateWord();
        for (uint256 i = 0; i < list.length; i++) {
            _received(list[i], 3, string.concat("LOCK clear, value 3, item ", vm.toString(i)));
        }
        syntheticState(st | LOCK);
        for (uint256 i = 0; i < list.length; i++) {
            _received(list[i], 3, string.concat("LOCK set, value 3, item ", vm.toString(i)));
            _noModule(list[i], string.concat("LOCK set, value 0, item ", vm.toString(i)));
        }
    }

    // -----------------------------------------------------------------------------------------------------
    /// @notice in CALL: the module returns or reverts with 0, 300 and 33 bytes; the account propagates outcome
    /// and data byte for byte. On success the effects of the module stay; on revert the frame is at its pre-state
    /// (its counters stand for its events). Calldata that is not ABI (an unknown four-byte prefix and 297 or 33 bytes) reaches the
    /// module unchanged and comes back.
    function test_FJ09L_F27_synthetic_call_emptyLongAndUnalignedData_successAndRevert() public {
        _ready();
        uint256[3] memory lengths = [uint256(0), 300, 33];
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 3; i++) {
            string memory label = string.concat("CALL, ", vm.toString(lengths[i]), " bytes");
            ProbeCmd memory c = cmdSentinel(0x270 + i);
            c.out = distinctive(0x270 + i, lengths[i]);
            Delivery memory r = forwardAccepted(probePayload(c), c.out, string.concat(label, ", success"));
            assertEq(r.ret.length, lengths[i], string.concat(label, ", success: length"));
            assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, string.concat(label, ", success: sentinel"));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
            c.fail = true;
            Frame memory f = frameNow();
            r = deliver(probePayload(c), 0);
            assertFalse(r.ok, string.concat(label, ", revert: success"));
            assertEq(r.ret, c.out, string.concat(label, ", revert: the bytes of the module"));
            assertFrame(f, string.concat(label, ", revert"));
        }
        _echoed(abi.encodePacked(bytes4(0x00c0ffee), distinctive(0x27a, 297)), "CALL, non-ABI 301 bytes");
        _echoed(abi.encodePacked(bytes4(0x00c0ffee), distinctive(0x27b, 33)), "CALL, non-ABI 37 bytes");
    }

    /// @notice in STATICCALL with a module that only reads: the module returns or reverts with 0, 300 and 33
    /// bytes; the account propagates outcome and data byte for byte, both module slots read, no write.
    function test_FJ09L_F27_synthetic_staticCall_readOnlyModule_successAndRevert() public {
        _ready();
        uint256[3] memory lengths = [uint256(0), 300, 33];
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 k = 0; k < 2; k++) {
                bool fail = k == 1;
                string memory label =
                    string.concat("STATICCALL, ", vm.toString(lengths[i]), fail ? " bytes, revert" : " bytes, success");
                ProbeCmd memory c;
                c.tag = 0x27c + i;
                c.fail = fail;
                c.out = distinctive(0x27c + i, lengths[i]);
                Delivery memory r = deliverStatic(probePayload(c));
                assertEq(r.ok, !fail, string.concat(label, ": outcome"));
                assertEq(r.ret, c.out, string.concat(label, ": the bytes of the module"));
                assertTrue(hasSlot(r.reads, MODULE_SLOT), string.concat(label, ": MODULE_SLOT not read"));
                assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), string.concat(label, ": MODULE_HASH_SLOT not read"));
                assertEq(r.writes.length, 0, string.concat(label, ": a write"));
            }
        }
    }

    /// @notice in STATICCALL with a module that tries a direct SSTORE: the module fails and the account
    /// propagates that failure (empty data, not BadState()). Control on the same snapshot: the same payload in CALL
    /// is accepted and the SSTORE of the module lands, so the failure comes from the static context.
    function test_FJ09L_F27_synthetic_staticCall_moduleSstore_failurePropagated() public {
        _ready();
        ProbeCmd memory c;
        c.tag = 0x27f;
        c.sentinel = true;
        c.out = distinctive(0x27f, 45);
        bytes memory payload = probePayload(c);
        uint256 snap = vm.snapshotState();
        forwardAccepted(payload, c.out, "STATICCALL SSTORE control, CALL");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "STATICCALL SSTORE control: the module did not write");
        assertTrue(vm.revertToState(snap), "snapshot");
        Frame memory f = frameNow();
        vm.prank(world.sender, world.sender);
        (bool ok, bytes memory ret) = acct.staticcall{gas: 5_000_000}(payload);
        assertFalse(ok, "STATICCALL SSTORE: success");
        assertEq(ret, EMPTY, "STATICCALL SSTORE: the failure of the module, not BadState()");
        assertFrame(f, "STATICCALL SSTORE");
    }
}
