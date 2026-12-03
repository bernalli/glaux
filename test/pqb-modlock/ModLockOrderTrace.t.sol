// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 4 real SLH verifications per test (birth 2, MIGRA 2), none in setUp. No debug-trace window
// contains an SLH verification.
//
// Every test of this file reads the debug trace of forge (vm.startDebugTraceRecording). On forge 1.7.1 the debug
// tracer exists only at verbosity -vvv or more; without it every test of this file fails with "no tracer initiated"
// and proves nothing. Run this file alone, at -vvv:
//   forge test --match-path test/pqb-modlock/ModLockOrderTrace.t.sol -vvv
// A plain `forge test` without -vvv reports these tests red for that reason only; the other files of this directory
// do not need the tracer.

import {Vm} from "forge-std/Vm.sol";
import {ModLockBase, ProbeCmd, probePayload, sentinelPayload, ML_SENTINEL, ML_STATE_SLOT} from "./ModLockBase.sol";

/// @notice A stand-in for the frame of a core that copies the returned data of the module BEFORE it checks the
/// state word and reverts: the negative control of the order detector. It runs the module with DELEGATECALL in its
/// own storage, like a core would, and reverts with BadState() when the state word changed.
contract CopyFirstCore {
    error BadState();

    address private immutable MODULE;

    constructor(address module) {
        MODULE = module;
    }

    fallback() external payable {
        uint256 slot = ML_STATE_SLOT;
        uint256 before;
        assembly ("memory-safe") {
            before := sload(slot)
        }
        (bool ok, bytes memory ret) = MODULE.delegatecall(msg.data);
        uint256 afterward;
        assembly ("memory-safe") {
            afterward := sload(slot)
        }
        if (before != afterward) revert BadState();
        assembly ("memory-safe") {
            switch ok
            case 0 { revert(add(ret, 32), mload(ret)) }
            default { return(add(ret, 32), mload(ret)) }
        }
    }
}

/// @notice A stand-in for the frame of a core that checks the state word and reverts BEFORE it copies the returned
/// data of the module: the positive control of the order detector. DELEGATECALL with an output area of length zero.
contract RevertFirstCore {
    address private immutable MODULE;

    constructor(address module) {
        MODULE = module;
    }

    fallback() external payable {
        address m = MODULE;
        uint256 slot = ML_STATE_SLOT;
        bytes4 badState = bytes4(keccak256("BadState()"));
        assembly ("memory-safe") {
            let before := sload(slot)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), m, 0, calldatasize(), 0, 0)
            if iszero(eq(before, sload(slot))) {
                mstore(0, badState)
                revert(0, 4)
            }
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

/// @notice The order of the state return (spec §5.10,): in the frame of the core that ran the module, the
/// DELEGATECALL has an output area of length zero, STATE_SLOT is read again after it, and the REVERT with the four
/// bytes of BadState() comes before any RETURNDATACOPY of the data of the module and with no SSTORE before it. One
/// case per bit of M = 0xfe00000000000000 in both directions (LOCK only 0 -> 1) and MODE_PQ alone from 1 to 0, and
/// the controls of the detector.
/// @dev Every test installs the probe module by writing the two module slots after the real MIGRA (`_synthetic_`).
/// Input words that the base core cannot reach (ROTATED 0, UPGRADED 1, a reserved bit 1) are written by the test in
/// STATE_SLOT before the forward, with LOCK clear and MODE_PQ set; those tests also carry `unreachableInput` in their
/// name.
contract ModLockOrderTraceTest is ModLockBase {
    uint256 internal constant OP_RETURNDATACOPY = 0x3e;
    uint256 internal constant OP_SLOAD = 0x54;
    uint256 internal constant OP_SSTORE = 0x55;
    uint256 internal constant OP_RETURN = 0xf3;
    uint256 internal constant OP_DELEGATECALL = 0xf4;
    uint256 internal constant OP_REVERT = 0xfd;
    uint256 internal constant OP_STOP = 0x00;
    uint256 internal constant OP_INVALID = 0xfe;

    // ------------------------------------------------------------------------------------------ order detector

    /// @dev What the frame that ran the module did after the module returned, up to its own end.
    struct Order {
        bool moduleFound;
        bool delegateZeroOut;
        uint256 terminator;
        bool copyBeforeEnd;
        bool sstoreBeforeEnd;
        bool logBeforeEnd;
        bool stateReread;
        bytes endData;
    }

    /// @notice Sends `data` to `to` from the declared sender inside a debug-trace window and reads the trace: the
    /// module frame is the one where the sentinel slot is written; the frame one level up is the frame that ran it.
    /// From the first step back in that frame to its RETURN, REVERT, STOP or INVALID, the detector notes whether a
    /// RETURNDATACOPY ran there and whether STATE_SLOT was read there.
    function traceOrder(address to, bytes memory data) internal returns (Order memory o) {
        vm.startDebugTraceRecording();
        vm.prank(world.sender, world.sender);
        assembly ("memory-safe") {
            pop(call(gas(), to, 0, add(data, 32), mload(data), 0, 0))
        }
        Vm.DebugStep[] memory st = vm.stopAndReturnDebugTraceRecording();
        uint256 i;
        for (; i < st.length; i++) {
            if (st[i].opcode == OP_SSTORE && st[i].stack.length != 0 && bytes32(st[i].stack[0]) == ML_SENTINEL) break;
        }
        if (i == st.length) return o;
        o.moduleFound = true;
        uint64 depth = st[i].depth - 1;
        for (uint256 j = i; j > 0; j--) {
            if (st[j - 1].depth == depth) {
                o.delegateZeroOut =
                    st[j - 1].opcode == OP_DELEGATECALL && st[j - 1].stack.length >= 6 && st[j - 1].stack[5] == 0;
                break;
            }
        }
        for (; i < st.length && st[i].depth != depth; i++) {}
        for (; i < st.length; i++) {
            if (st[i].depth < depth) break;
            if (st[i].depth != depth) continue;
            uint256 op = st[i].opcode;
            if (op == OP_RETURNDATACOPY) o.copyBeforeEnd = true;
            if (op == OP_SSTORE) o.sstoreBeforeEnd = true;
            if (op >= 0xa0 && op <= 0xa4) o.logBeforeEnd = true;
            if (op == OP_SLOAD && st[i].stack.length != 0 && st[i].stack[0] == ML_STATE_SLOT) o.stateReread = true;
            if (op == OP_RETURN || op == OP_REVERT || op == OP_STOP || op == OP_INVALID) {
                o.terminator = op;
                o.endData = st[i].memoryInput;
                break;
            }
        }
    }

    /// @notice In the frame of the core that ran the module: STATE_SLOT read again, then REVERT with the four bytes
    /// of BadState(), with no RETURNDATACOPY before it.
    function assertRevertBeforeCopy(bytes memory payload, string memory label) internal {
        Order memory o = traceOrder(acct, payload);
        assertTrue(o.moduleFound, string.concat(label, ": order: the module did not run"));
        assertTrue(o.delegateZeroOut, string.concat(label, ": order: DELEGATECALL output length not zero"));
        assertTrue(o.stateReread, string.concat(label, ": order: STATE_SLOT not read after the module"));
        assertEq(o.terminator, OP_REVERT, string.concat(label, ": order: the frame of the core does not revert"));
        assertFalse(o.copyBeforeEnd, string.concat(label, ": order: RETURNDATACOPY before the revert"));
        assertFalse(o.sstoreBeforeEnd, string.concat(label, ": order: SSTORE before the revert"));
        assertFalse(o.logBeforeEnd, string.concat(label, ": order: LOG before the revert"));
        assertEq(o.endData, badState(), string.concat(label, ": order: revert data of the frame"));
    }

    /// @notice Positive control of the detector, on the account: an accepted forward copies the data of the module
    /// and returns them; the detector sees that RETURNDATACOPY in the frame of the core, before its RETURN.
    function test_FJ09L_L18_synthetic_orderDetector_acceptedForwardShowsTheCopy() public {
        migrated(V1_SPEND);
        installProbe();
        Order memory o = traceOrder(acct, sentinelPayload(TAG));
        assertTrue(o.moduleFound, "detector: the module did not run");
        assertEq(o.terminator, OP_RETURN, "detector: the frame of the core does not return");
        assertTrue(o.copyBeforeEnd, "detector: no RETURNDATACOPY seen before RETURN");
    }

    /// @dev A forward of a module that sets LOCK, sent to a core stand-in whose state word is `word`.
    function _standIn(address core, uint256 word) internal returns (Order memory o) {
        vm.store(core, bytes32(ML_STATE_SLOT), bytes32(word));
        ProbeCmd memory c = cmdSentinel(0x180);
        c.stateXor = LOCK;
        o = traceOrder(core, probePayload(c));
    }

    /// @notice Controls of the detector, without the account: a stand-in that copies the data of the module before
    /// its check and its revert, and a stand-in that reverts first, are told apart. The words are written in the
    /// storage of the stand-ins, not of the account.
    function test_FJ09L_L18_synthetic_orderDetector_tellsCopyFirstFromRevertFirst() public {
        world.sender = address(0x3f3);
        uint256 word = ANCHORED | ROTATED | MODE_PQ;
        Order memory o = _standIn(address(new CopyFirstCore(address(probe))), word);
        assertTrue(o.moduleFound, "detector: the module did not run in the copy-first stand-in");
        assertEq(o.terminator, OP_REVERT, "detector: the copy-first stand-in does not revert");
        assertTrue(o.copyBeforeEnd, "detector: the copy before the revert is not seen");
        assertTrue(o.stateReread, "detector: the read of the word after the module is not seen");
        assertEq(o.endData, badState(), "detector: revert data of the copy-first stand-in");
        o = _standIn(address(new RevertFirstCore(address(probe))), word);
        assertTrue(o.moduleFound, "detector: the module did not run in the revert-first stand-in");
        assertEq(o.terminator, OP_REVERT, "detector: the revert-first stand-in does not revert");
        assertFalse(o.copyBeforeEnd, "detector: a copy is seen where there is none");
        assertTrue(o.stateReread, "detector: the read of the word after the module is not seen");
        assertEq(o.endData, badState(), "detector: revert data of the revert-first stand-in");
    }

    /// @dev The same forward in a debug-trace window: in the frame of the core the REVERT with BadState() precedes
    /// every RETURNDATACOPY. Needs the debug tracer of forge (verbosity -vvv or more on forge 1.7.1).
    function _orderCase(uint256 setBits, uint256 clearBits, uint256 bit, string memory label) internal {
        (, bytes memory payload) = bitSetup(setBits, clearBits, bit, label);
        assertRevertBeforeCopy(payload, label);
    }

    function test_FJ09L_L18_synthetic_order_lockRises() public {
        _orderCase(0, 0, LOCK, "order LOCK 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_order_rotatedFalls() public {
        _orderCase(0, 0, ROTATED, "order ROTATED 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_unreachableInput_order_rotatedRises() public {
        _orderCase(0, ROTATED, ROTATED, "order ROTATED 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_order_upgradedRises() public {
        _orderCase(0, 0, UPGRADED, "order UPGRADED 0 -> 1");
    }

    function test_FJ09L_L18_synthetic_unreachableInput_order_upgradedFalls() public {
        _orderCase(UPGRADED, 0, UPGRADED, "order UPGRADED 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_order_anchoredFalls() public {
        _orderCase(0, 0, ANCHORED, "order ANCHORED 1 -> 0");
    }

    function test_FJ09L_L18_synthetic_order_reservedBitsRise() public {
        migrated(V1_SPEND);
        installProbe();
        uint256 snap = vm.snapshotState();
        for (uint256 b = 61; b < 64; b++) {
            ProbeCmd memory c = cmdSentinel(0x18);
            c.stateXor = uint256(1) << b;
            assertRevertBeforeCopy(probePayload(c), string.concat("order bit ", vm.toString(b), " 0 -> 1"));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
    }

    function test_FJ09L_L18_synthetic_unreachableInput_order_reservedBitsFall() public {
        migrated(V1_SPEND);
        installProbe();
        uint256 snap = vm.snapshotState();
        for (uint256 b = 61; b < 64; b++) {
            uint256 bit = uint256(1) << b;
            syntheticState(stateWord() | bit);
            ProbeCmd memory c = cmdSentinel(0x18);
            c.stateXor = bit;
            assertRevertBeforeCopy(probePayload(c), string.concat("order bit ", vm.toString(b), " 1 -> 0"));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
    }

    function test_FJ09L_L18_synthetic_order_modePqFalls() public {
        _orderCase(0, 0, MODE_PQ, "order MODE_PQ 1 -> 0");
    }
}
