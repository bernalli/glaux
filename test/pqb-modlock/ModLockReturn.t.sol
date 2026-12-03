// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 6 real SLH verifications per test (birth 2, MIGRA 2, PQ spend 2), none in setUp.

import {Vm} from "forge-std/Vm.sol";
import {Delivery} from "../pq/PqbKit.sol";
import {ModLockBase, ProbeCmd, probePayload, ML_SENTINEL} from "./ModLockBase.sol";

/// @notice The LOCK return (spec §5.10, S-30, I-05): after MIGRA, an admitted forward (unknown selector, value 0,
/// LOCK clear, valid module) whose module leaves LOCK different at its return is answered with exactly the four
/// bytes of BadState(), and the frame of the account is back at its pre-state; the positive controls of S-30; the
/// two nested forwards; LOCK clear at the end of every transaction; and the other violations of the word (S-30,
/// second part) on the same shapes.
/// @dev Every test installs the probe module by writing the two module slots after the real MIGRA (`_synthetic_`,
/// see ModLockBase). The state word is never written by these tests: every input word is the one that the signed
/// birth and MIGRA give.
contract ModLockReturnTest is ModLockBase {
    address internal constant SPEND_RECIPIENT = address(0xBEEF01);

    function _ready() internal returns (bytes[] memory s) {
        s = migrated(V1_SPEND);
        installProbe();
    }

    // ------------------------------------------------------------------------------------------------------ L13

    /// @notice L13. The module writes the sentinel slot of the account, calls the child (which writes its own
    /// storage and emits), then sets LOCK and returns 64 distinctive bytes: the caller receives only the four bytes
    /// of BadState(); storage, nonce, balances and counters of the account and of the child are at the pre-state.
    /// Right after, LOCK is clear and the signed PQ spend succeeds.
    function test_FJ09L_L13_synthetic_BadState_moduleSetsLock_thenSpendSucceeds() public {
        bytes[] memory s = _ready();
        ProbeCmd memory c = cmdSentinel(13);
        c.stateXor = LOCK;
        Delivery memory r = forwardRejected(probePayload(c), "L13");
        assertEq(r.ret.length, 4, "L13: four bytes");
        assertEq(stateWord() & LOCK, 0, "L13: LOCK clear right after");
        spendSucceeds(s[SPEND_STEP], "L13 spend after");
    }

    // ------------------------------------------------------------------------------------------------------ L14

    /// @dev The case of L13 on the snapshot `snap`, then back to it: the rejection that each positive control of
    /// L14 pairs with.
    function _l13Then(uint256 snap) internal {
        ProbeCmd memory c = cmdSentinel(13);
        c.stateXor = LOCK;
        forwardRejected(probePayload(c), "L14 paired L13");
        assertTrue(vm.revertToState(snap), "snapshot");
    }

    /// @notice L14 (a). A conforming module that does not write STATE_SLOT: its outcome and data, byte for byte;
    /// sentinel and child written, ModuleRan from the account and ChildRan from the child.
    function test_FJ09L_L14a_synthetic_conformingModule_outcomeAndDataPropagated() public {
        _ready();
        uint256 snap = vm.snapshotState();
        _l13Then(snap);
        uint256 st = stateWord();
        ProbeCmd memory c = cmdSentinel(14);
        Delivery memory r = forwardAccepted(probePayload(c), c.out, "L14a");
        assertEq(stateWord(), st, "L14a: state word unchanged");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L14a: sentinel written");
        assertEq(uint256(vm.load(address(child), bytes32(0))), 1, "L14a: child written");
        assertEq(countTopic(r.logs, acct, MODULE_RAN_TOPIC), 1, "L14a: ModuleRan from the account");
        assertEq(countTopic(r.logs, address(child), CHILD_RAN_TOPIC), 1, "L14a: ChildRan from the child");
    }

    /// @notice L14 (b). A module that spends on its own: it takes and releases its own LOCK (0 -> 1 -> 0), advances
    /// the nonce once and sends 5 wei: outcome and data of the module, nonce + 1, LOCK clear, ModuleSpent.
    function test_FJ09L_L14b_synthetic_moduleOwnSpendTakesAndReleasesLock() public {
        _ready();
        uint256 snap = vm.snapshotState();
        _l13Then(snap);
        uint256 st = stateWord();
        if (acct.balance < 5) vm.deal(acct, 5);
        uint256 balance = acct.balance;
        ProbeCmd memory c = cmdSentinel(15);
        c.ownSpend = true;
        c.spendTo = SPEND_RECIPIENT;
        c.spendValue = 5;
        Delivery memory r = forwardAccepted(probePayload(c), c.out, "L14b");
        assertEq(stateWord(), st + 1, "L14b: nonce + 1, LOCK clear");
        assertEq(SPEND_RECIPIENT.balance, 5, "L14b: the recipient got the value");
        assertEq(acct.balance, balance - 5, "L14b: the account paid the value");
        uint256 n;
        for (uint256 i = 0; i < r.logs.length; i++) {
            Vm.Log memory e = r.logs[i];
            if (e.emitter != acct || e.topics.length != 2 || e.topics[0] != MODULE_SPENT_TOPIC) continue;
            n++;
            assertEq(uint256(e.topics[1]), 15, "L14b: tag");
            assertEq(e.data, abi.encode(SPEND_RECIPIENT, uint256(5)), "L14b: ModuleSpent data");
        }
        assertEq(n, 1, "L14b: one ModuleSpent from the account");
    }

    /// @notice L14 (c). With the bits of M and MODE_PQ unchanged, the module changes nonce, updateNonce or
    /// commitmentHigh, one at a time and all three together, or only PQ_ROOT_SLOT: no BadState from the core, the
    /// outcome and data of the module, byte for byte, and its write kept. This propagation says nothing on the
    /// conformity of such a module (spec §5.10, residual).
    function test_FJ09L_L14c_synthetic_freeFieldsAndRoot_noBadState() public {
        _ready();
        uint256 snap = vm.snapshotState();
        _l13Then(snap);
        uint256 st = stateWord();
        uint256[6] memory masks = [
            uint256(1),
            uint256(1) << 40,
            uint256(1) << 64,
            uint256(1) | (uint256(1) << 40) | (uint256(1) << 64),
            uint256(1) << 255,
            ((uint256(1) << 40) - 1) | (((uint256(1) << 16) - 1) << 40) | (type(uint256).max << 64)
        ];
        for (uint256 i = 0; i < 6; i++) {
            ProbeCmd memory c = cmdSentinel(16 + i);
            c.stateXor = masks[i];
            c.out = distinctive(16 + i, 33 + i);
            forwardAccepted(probePayload(c), c.out, string.concat("L14c mask ", vm.toString(i)));
            assertEq(stateWord(), st ^ masks[i], "L14c: the write of the module is kept");
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
        bytes32 root = vm.load(acct, bytes32(PQ_ROOT_SLOT));
        ProbeCmd memory rc = cmdSentinel(30);
        rc.rootXor = bytes32(uint256(1));
        forwardAccepted(probePayload(rc), rc.out, "L14c root");
        assertEq(vm.load(acct, bytes32(PQ_ROOT_SLOT)), root ^ bytes32(uint256(1)), "L14c: PQ_ROOT_SLOT changed");
        assertEq(stateWord(), st, "L14c root: state word unchanged");
    }

    /// @notice L14 (d). A module that sets LOCK and then reverts: the account propagates the bytes of the revert of
    /// the module, not BadState(); the frame is at its pre-state.
    function test_FJ09L_L14d_synthetic_moduleSetsLockThenReverts_revertBytesPropagated() public {
        _ready();
        uint256 snap = vm.snapshotState();
        _l13Then(snap);
        ProbeCmd memory c = cmdSentinel(31);
        c.stateXor = LOCK;
        c.fail = true;
        c.out = distinctive(31, 37);
        Frame memory f = frameNow();
        Delivery memory r = deliver(probePayload(c), 0);
        assertFalse(r.ok, "L14d: success");
        assertEq(r.ret, c.out, "L14d: the revert bytes of the module, not BadState()");
        assertFrame(f, "L14d");
    }

    // ------------------------------------------------------------------------------------------------------ L15

    /// @dev Outer module: counts its run (sentinel), calls the account again with `inner` at value 0, reports what
    /// it saw, then XORs `outerXor` into the state word.
    function _outer(bytes memory inner, bool bubble, uint256 outerXor) internal pure returns (ProbeCmd memory c) {
        c.tag = 0x150;
        c.sentinel = true;
        c.nested = inner;
        c.bubbleNested = bubble;
        c.report = true;
        c.stateXor = outerXor;
        c.out = distinctive(0x150, 41);
    }

    /// @dev Inner module: calls the child, XORs `innerXor` into the state word, returns 45 distinctive bytes.
    function _inner(uint256 innerXor) internal view returns (ProbeCmd memory c) {
        c.tag = 0x151;
        c.child = address(child);
        c.stateXor = innerXor;
        c.out = distinctive(0x151, 45);
    }

    /// @notice L15 (i), positive control first: on the same snapshot the nested forward with a conforming inner
    /// module succeeds (inner outcome seen by the outer, child written). Then the inner module sets LOCK and returns:
    /// BadState() at the inner return; the outer module catches it and returns: the outcome of the outer, the
    /// effects of the inner undone (child not written), the outer sentinel kept, state word unchanged.
    function test_FJ09L_L15i_synthetic_nested_innerSetsLock_caughtByTheOuter() public {
        _ready();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        ProbeCmd memory inner = _inner(0);
        ProbeCmd memory outer = _outer(probePayload(inner), false, 0);
        forwardAccepted(probePayload(outer), abi.encode(outer.out, true, inner.out, st, st), "L15i control");
        assertEq(uint256(vm.load(address(child), bytes32(0))), 1, "L15i control: the inner module ran");
        assertTrue(vm.revertToState(snap), "snapshot");
        inner = _inner(LOCK);
        outer = _outer(probePayload(inner), false, 0);
        forwardAccepted(probePayload(outer), abi.encode(outer.out, false, badState(), st, st), "L15i caught");
        assertEq(stateWord(), st, "L15i caught: state word unchanged");
        assertEq(uint256(vm.load(acct, ML_SENTINEL)), 1, "L15i caught: the outer run is kept");
        assertEq(uint256(vm.load(address(child), bytes32(0))), 0, "L15i caught: the inner effects are undone");
    }

    /// @notice L15 (i), propagated: the outer module propagates the revert of the inner return: the whole call gives
    /// the four bytes of BadState() and the frame is at its pre-state.
    function test_FJ09L_L15i_synthetic_nested_innerSetsLock_propagatedByTheOuter() public {
        _ready();
        ProbeCmd memory outer = _outer(probePayload(_inner(LOCK)), true, 0);
        forwardRejected(probePayload(outer), "L15i propagated");
    }

    /// @notice L15 (ii). The inner forward succeeds (child written), then the outer module sets LOCK and returns:
    /// BadState() at the outer return, the effects of the successful inner forward undone.
    function test_FJ09L_L15ii_synthetic_nested_outerSetsLockAfterTheInnerSucceeded() public {
        _ready();
        ProbeCmd memory outer = _outer(probePayload(_inner(0)), true, LOCK);
        forwardRejected(probePayload(outer), "L15ii");
    }

    // ------------------------------------------------------------------------------------------------------ L17

    /// @notice L17 (I-05, separate check). LOCK is clear at the end of each transaction from a reachable word:
    /// after a PQ spend, after an accepted forward, after an accepted nested forward. The comparison of LOCK at the
    /// two ends of every delegation, at each depth, is in L13-L15 and L19.
    function test_FJ09L_L17_synthetic_lockClearAtTheEndOfEachTransaction() public {
        bytes[] memory s = _ready();
        spendSucceeds(s[SPEND_STEP], "L17 spend");
        assertEq(stateWord() & LOCK, 0, "L17: LOCK after a PQ spend");
        ProbeCmd memory c = cmdSentinel(17);
        forwardAccepted(probePayload(c), c.out, "L17 forward");
        assertEq(stateWord() & LOCK, 0, "L17: LOCK after a forward");
        uint256 st = stateWord();
        ProbeCmd memory inner = _inner(0);
        ProbeCmd memory outer = _outer(probePayload(inner), false, 0);
        forwardAccepted(probePayload(outer), abi.encode(outer.out, true, inner.out, st, st), "L17 nested");
        assertEq(stateWord() & LOCK, 0, "L17: LOCK after a nested forward");
    }

    // ------------------------------------------------------------------------------------------------------ L19

    /// @dev The four violations of S-30 (second part) with LOCK unchanged: ANCHORED 1 -> 0, UPGRADED 0 -> 1, the
    /// reserved bit 61 0 -> 1, MODE_PQ 1 -> 0. All four inputs are the reachable word after MIGRA.
    function _violations() internal pure returns (uint256[4] memory v, string[4] memory names) {
        v = [uint256(1) << 60, uint256(1) << 59, uint256(1) << 61, uint256(1) << 56];
        names = ["ANCHORED falls", "UPGRADED rises", "bit 61 rises", "MODE_PQ falls"];
    }

    /// @notice L19 on the shape of L13: each violation alone, the module returning a well-formed ABI word: BadState()
    /// and the pre-state of the frame.
    function test_FJ09L_L19_synthetic_BadState_eachViolation_singleForward() public {
        _ready();
        (uint256[4] memory v, string[4] memory names) = _violations();
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 4; i++) {
            ProbeCmd memory c = cmdSentinel(190 + i);
            c.stateXor = v[i];
            c.out = abi.encode(uint256(0xABC0 + i));
            forwardRejected(probePayload(c), string.concat("L19 single, ", names[i]));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
    }

    /// @notice L19 on the shape of L15 (i): each violation alone at the inner return, caught and propagated.
    function test_FJ09L_L19_synthetic_BadState_eachViolation_innerReturn() public {
        _ready();
        (uint256[4] memory v, string[4] memory names) = _violations();
        uint256 st = stateWord();
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 4; i++) {
            ProbeCmd memory inner = _inner(v[i]);
            inner.out = abi.encode(uint256(0xABD0 + i));
            ProbeCmd memory outer = _outer(probePayload(inner), false, 0);
            string memory label = string.concat("L19 inner caught, ", names[i]);
            forwardAccepted(probePayload(outer), abi.encode(outer.out, false, badState(), st, st), label);
            assertEq(stateWord(), st, string.concat(label, ": state word"));
            assertEq(uint256(vm.load(address(child), bytes32(0))), 0, string.concat(label, ": inner undone"));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
            outer = _outer(probePayload(inner), true, 0);
            forwardRejected(probePayload(outer), string.concat("L19 inner propagated, ", names[i]));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
    }

    /// @notice L19 on the shape of L15 (ii): each violation alone at the outer return after a successful inner
    /// forward: BadState() and the inner effects undone.
    function test_FJ09L_L19_synthetic_BadState_eachViolation_outerReturn() public {
        _ready();
        (uint256[4] memory v, string[4] memory names) = _violations();
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 4; i++) {
            ProbeCmd memory outer = _outer(probePayload(_inner(0)), true, v[i]);
            outer.report = false;
            outer.out = abi.encode(uint256(0xABE0 + i));
            forwardRejected(probePayload(outer), string.concat("L19 outer, ", names[i]));
            assertTrue(vm.revertToState(snap), "snapshot");
            snap = vm.snapshotState();
        }
    }
}
