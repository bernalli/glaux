// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 8 real SLH verifications per test (birth 2, MIGRA 2, a repeated MIGRA 2, a repeated birth 2),
// none in setUp. No test of this file reads the debug trace of forge: the order of the state return is in
// ModLockOrderTrace.t.sol, which needs -vvv.

import {Delivery} from "../pq/PqbKit.sol";
import {ModLockBase, LockProbeModule, ProbeCmd, probePayload, sentinelPayload, ML_SENTINEL} from "./ModLockBase.sol";

/// @notice The state return for each bit (spec §5.10, S-30): after MIGRA, an admitted forward in CALL to a
/// module that changes one bit of the state word and returns success with distinctive data. For each bit of
/// M = 0xfe00000000000000 in both directions (LOCK only 0 -> 1: the other direction belongs to the update channel)
/// and for MODE_PQ alone from 1 to 0: only the four bytes of BadState(), and the pre-state of the frame. MODE_PQ from
/// 0 to 1 is accepted. L20: the word left at zero, the repeated MIGRA after a rejected MODE_PQ fall, and a second
/// copy. The order of the revert in the frame of the core is in ModLockOrderTrace.t.sol.
/// @dev Every test installs the probe module by writing the two module slots (`_synthetic_`). Input words that the
/// base core cannot reach (ROTATED 0, UPGRADED 1, ANCHORED 0, a reserved bit 1) are written by the test in
/// STATE_SLOT before the forward; those tests also carry `unreachableInput` in their name.
contract ModLockStateBitsTest is ModLockBase {
    uint256 internal constant OP_SLOAD = 0x54;
    uint256 internal constant OP_SSTORE = 0x55;

    // ------------------------------------------------------------------------------------------- one bit each

    /// @dev Only BadState() and the pre-state of the frame.
    function _bitCase(uint256 setBits, uint256 clearBits, uint256 bit, string memory label) internal {
        (uint256 word, bytes memory payload) = bitSetup(setBits, clearBits, bit, label);
        Delivery memory r = forwardRejected(payload, label);
        assertEq(r.ret.length, 4, string.concat(label, ": four bytes"));
        assertEq(stateWord(), word, string.concat(label, ": state word"));
    }

    function test_FJ09L_L18_synthetic_BadState_lockRises() public {
        _bitCase(0, 0, LOCK, "LOCK 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_BadState_rotatedFalls() public {
        _bitCase(0, 0, ROTATED, "ROTATED 1 -> 0");
    }

    /// @notice Input ROTATED 0 with ANCHORED, MODE_PQ set: written by the test, unreachable in the base core
    /// (initialize sets ROTATED with ANCHORED, spec §5.4).
    function test_FJ09L_L18_synthetic_unreachableInput_BadState_rotatedRises() public {
        _bitCase(0, ROTATED, ROTATED, "ROTATED 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_BadState_upgradedRises() public {
        _bitCase(0, 0, UPGRADED, "UPGRADED 0 -> 1");
    }

    /// @notice Input UPGRADED 1: written by the test, unreachable in the base core. The forward follows the base
    /// branch of spec §5.10 (it reads MODULE_SLOT and MODULE_HASH_SLOT); the module clears UPGRADED: BadState().
    function test_FJ09L_L18_synthetic_unreachableInput_BadState_upgradedFalls() public {
        _bitCase(UPGRADED, 0, UPGRADED, "UPGRADED 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_BadState_anchoredFalls() public {
        _bitCase(0, 0, ANCHORED, "ANCHORED 1 -> 0");
    }

    /// @notice Input ANCHORED 0 with MODE_PQ 1 and LOCK 0: written by the test, unreachable in the base core
    /// (MODE_PQ is set only by MIGRA, which requires ANCHORED). The predicate of the unknown branch of spec §5.10
    /// reads ANCHORED: `(st & (ANCHORED | LOCK)) != ANCHORED` gives NoModule() before the module slots are read, so
    /// no forward takes place and there is no return to check. Positive control on the same snapshot with ANCHORED
    /// set back: the same plain call is forwarded and reads the module slots.
    function test_FJ09L_L18_synthetic_unreachableInput_NoModule_anchoredRises() public {
        migrated(V1_SPEND);
        installProbe();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        syntheticState(st & ~ANCHORED);
        ProbeCmd memory c = cmdSentinel(0x18);
        c.stateXor = ANCHORED;
        Frame memory f = frameNow();
        Delivery memory r = deliver(probePayload(c), 0);
        assertFalse(r.ok, "ANCHORED 0 -> 1: accepted");
        assertEq(r.ret, noModule(), "ANCHORED 0 -> 1: exactly NoModule()");
        assertFrame(f, "ANCHORED 0 -> 1");
        assertTrue(hasSlot(r.reads, STATE_SLOT), "ANCHORED 0 -> 1: positive control, STATE_SLOT read");
        assertFalse(hasSlot(r.reads, MODULE_SLOT), "ANCHORED 0 -> 1: MODULE_SLOT read");
        assertFalse(hasSlot(r.reads, MODULE_HASH_SLOT), "ANCHORED 0 -> 1: MODULE_HASH_SLOT read");
        assertTrue(vm.revertToState(snap), "snapshot");
        r = forwardAccepted(sentinelPayload(TAG), abi.encode(keccak256(abi.encode("modlock.out", TAG))), "control");
        assertTrue(hasSlot(r.reads, MODULE_SLOT), "control: MODULE_SLOT read");
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), "control: MODULE_HASH_SLOT read");
    }

    // ------------------------------------------------------------------------------------------ MODE_PQ rises

    /// @notice MODE_PQ 0 -> 1 is accepted at the return (spec §5.10: the mask is M | (stPrima & MODE_PQ), and the
    /// comparison at the two ends accepts the rise). Input written by the test and unreachable in the base core:
    /// ANCHORED, ROTATED and UPGRADED set, MODE_PQ and LOCK clear, a valid module (UPGRADED alone opens the forward of
    /// the unknown branch of §5.10). The module sets MODE_PQ and returns distinctive data: its outcome and data, byte
    /// for byte, and its write kept. A core that compared with the fixed mask 0xff << 56 would answer BadState().
    /// Controls on the same snapshot: the plain forward is admitted in this state and reads the module slots; the
    /// same rise together with LOCK gives BadState() and the pre-state, so the check of the return runs here.
    function test_FJ09L_L18_synthetic_unreachableInput_modePqRises_accepted() public {
        born(V1_SPEND);
        installProbe();
        syntheticState(stateWord() | UPGRADED);
        uint256 word = stateWord();
        assertEq(word & (MODE_PQ | LOCK), 0, "MODE_PQ 0 -> 1: input with MODE_PQ and LOCK clear");
        assertEq(word & (ANCHORED | ROTATED | UPGRADED), ANCHORED | ROTATED | UPGRADED, "MODE_PQ 0 -> 1: input bits");
        uint256 snap = vm.snapshotState();
        Delivery memory r =
            forwardAccepted(sentinelPayload(TAG), abi.encode(keccak256(abi.encode("modlock.out", TAG))), "control");
        assertTrue(hasSlot(r.reads, MODULE_SLOT), "control: MODULE_SLOT read");
        assertTrue(hasSlot(r.reads, MODULE_HASH_SLOT), "control: MODULE_HASH_SLOT read");
        assertEq(stateWord(), word, "control: state word unchanged");
        assertTrue(vm.revertToState(snap), "snapshot");
        snap = vm.snapshotState();
        ProbeCmd memory c = cmdSentinel(0x56);
        c.stateXor = MODE_PQ;
        r = forwardAccepted(probePayload(c), c.out, "MODE_PQ 0 -> 1");
        assertEq(stateWord(), word | MODE_PQ, "MODE_PQ 0 -> 1: the write of the module is kept");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "MODE_PQ 0 -> 1: sentinel written");
        assertEq(uint256(vm.load(address(child), bytes32(0))), 1, "MODE_PQ 0 -> 1: child written");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 1, "MODE_PQ 0 -> 1: ModuleRan from the account");
        assertTrue(vm.revertToState(snap), "snapshot");
        c.stateXor = MODE_PQ | LOCK;
        forwardRejected(probePayload(c), "MODE_PQ 0 -> 1 with LOCK 0 -> 1");
        assertEq(stateWord(), word, "MODE_PQ 0 -> 1 with LOCK: state word");
    }

    function test_FJ09L_L18_synthetic_BadState_reserved61Rises() public {
        _bitCase(0, 0, uint256(1) << 61, "bit 61 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_BadState_reserved62Rises() public {
        _bitCase(0, 0, uint256(1) << 62, "bit 62 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_BadState_reserved63Rises() public {
        _bitCase(0, 0, uint256(1) << 63, "bit 63 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_unreachableInput_BadState_reserved61Falls() public {
        _bitCase(uint256(1) << 61, 0, uint256(1) << 61, "bit 61 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_unreachableInput_BadState_reserved62Falls() public {
        _bitCase(uint256(1) << 62, 0, uint256(1) << 62, "bit 62 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_unreachableInput_BadState_reserved63Falls() public {
        _bitCase(uint256(1) << 63, 0, uint256(1) << 63, "bit 63 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_BadState_modePqFalls() public {
        _bitCase(0, 0, MODE_PQ, "MODE_PQ 1 -> 0");
    }

    // ----------------------------------------------------------------------------------------------------- L20

    /// @notice L20 (a). After MIGRA the module sets the whole state word to zero and returns: BadState(), pre-state
    /// kept. Then initialize with the birth dossier of the account: BadState(), no write, the five slots unchanged.
    /// Positive control of the write recording: the first delivery of the same birth recorded its writes.
    function test_FJ09L_L20a_synthetic_BadState_wordZeroed_thenInitializeRejected() public {
        bytes[] memory s = boot(V1_SPEND);
        Delivery memory first = deliverBirth(s[BIRTH_STEP]);
        assertGe(first.writes.length, 1, "L20a: positive control, the first birth recorded writes");
        migrate(s[MIGRA_STEP]);
        installProbe();
        uint256 st = stateWord();
        ProbeCmd memory c = cmdSentinel(0x20);
        c.stateXor = st;
        forwardRejected(probePayload(c), "L20a word zeroed");
        assertEq(stateWord(), st, "L20a: state word kept");
        Delivery memory r = rejects(s[BIRTH_STEP], 0, badState(), "L20a initialize again");
        assertEq(r.writes.length, 0, "L20a: initialize again wrote");
        assertEq(r.logs.length, 0, "L20a: initialize again emitted events");
    }

    /// @notice L20 (b). After the rejection of MODE_PQ 1 -> 0, the same signed MIGRA delivered again on the same copy:
    /// BadState(), MODULE_SLOT (address and moduleEpoch) and MODULE_HASH_SLOT unchanged. On a second eligible copy,
    /// born from the same birth (the state right after that birth, on another chain id), the same MIGRA succeeds.
    function test_FJ09L_L20b_synthetic_BadState_migraAgainAfterModePqFall_secondCopyMigrates() public {
        bytes[] memory s = born(V1_SPEND);
        uint256 copy2 = vm.snapshotState();
        migrate(s[MIGRA_STEP]);
        installProbe();
        ProbeCmd memory c = cmdSentinel(0x21);
        c.stateXor = MODE_PQ;
        forwardRejected(probePayload(c), "L20b MODE_PQ falls");
        bytes32 moduleWord = vm.load(acct, bytes32(MODULE_SLOT));
        bytes32 moduleHash = vm.load(acct, bytes32(MODULE_HASH_SLOT));
        rejects(s[MIGRA_STEP], 0, badState(), "L20b MIGRA again");
        assertEq(vm.load(acct, bytes32(MODULE_SLOT)), moduleWord, "L20b: MODULE_SLOT and moduleEpoch");
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), moduleHash, "L20b: MODULE_HASH_SLOT");
        assertTrue(vm.revertToState(copy2), "second copy");
        vm.chainId(world.chainId + 1);
        assertEq(stateWord() & MODE_PQ, 0, "L20b: the second copy has not migrated");
        migrate(s[MIGRA_STEP]);
    }

    // ------------------------------------------------------------------------------------------------ fixtures

    /// @notice The fixtures used as positive controls do storage work that the optimizer cannot remove: the
    /// runtime of the probe module holds SLOAD and SSTORE, the child SLOAD and SSTORE.
    function test_FJ09L_fixtures_storageOpcodesInTheRuntime() public {
        LockProbeModule m = new LockProbeModule();
        assertGe(countOpcode(address(m).code, uint8(OP_SLOAD)), 1, "probe module: no SLOAD");
        assertGe(countOpcode(address(m).code, uint8(OP_SSTORE)), 3, "probe module: fewer than three SSTORE");
        assertGe(countOpcode(address(child).code, uint8(OP_SLOAD)), 1, "child: no SLOAD");
        assertGe(countOpcode(address(child).code, uint8(OP_SSTORE)), 1, "child: no SSTORE");
    }

    /// @notice The opcode count stops at the CBOR metadata: an SSTORE byte inside the metadata is not counted, the
    /// one before it is; code without metadata is scanned to its end.
    function test_FJ09L_fixtures_countOpcodeSkipsTheMetadata() public pure {
        assertEq(countOpcode(hex"55a1550002", uint8(OP_SSTORE)), 1, "metadata scanned");
        assertEq(countOpcode(hex"555555", uint8(OP_SSTORE)), 3, "code without metadata cut");
        assertEq(countOpcode(hex"6055550001", uint8(OP_SSTORE)), 1, "PUSH data counted");
    }
}
