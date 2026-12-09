// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {EPqSig} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {ISlhVerifier} from "../slh/SlhTestBase.sol";
import {StorageOpcodes, StorageWindow} from "../lib/StorageWindow.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

// Slot and values of the fixtures. The slot starts from a value that is not zero and the values are all different,
// so that an entry read from the wrong store cannot pass.
uint256 constant WINDOW_EQ_SLOT = uint256(keccak256("glaux.test.pqaKitWindowEquivalence.slot"));
uint256 constant WINDOW_EQ_START = 3;
uint256 constant WINDOW_EQ_NOTE = 5;
uint256 constant WINDOW_EQ_AGAIN = 7;
uint256 constant WINDOW_EQ_MARK = 9;

/// @notice Stores `value` in `slot` `times` times, in the storage of the frame that runs it: its own under CALL, the
/// storage of the delegating contract under DELEGATECALL.
/// @dev Test fixture. The store runs in a loop on a calldata bound, so the compiler can neither merge two stores to
/// one slot nor drop a store of the value already held.
contract WindowEqScribe {
    function scribble(uint256 slot, uint256 value, uint256 times) external {
        for (uint256 i = 0; i < times; ++i) {
            assembly {
                sstore(slot, value)
            }
        }
    }
}

/// @notice The implementation of the fixture clone: run under the DELEGATECALL of the clone, it delegates the stores
/// to a scribe (a nested DELEGATECALL, so the stores land in the storage of the clone), or calls another contract.
/// @dev Test fixture. It has no storage opcode of its own.
contract WindowEqProbe {
    error ScribeFailed();
    error ProbeUndone();
    error PokeFailed();

    /// @notice Delegates `times` stores of `value` in `slot` to `scribe`; reverts afterwards when `undo` is set.
    function run(address scribe, uint256 slot, uint256 value, uint256 times, bool undo) external {
        (bool ok,) = scribe.delegatecall(abi.encodeCall(WindowEqScribe.scribble, (slot, value, times)));
        if (!ok) revert ScribeFailed();
        if (undo) revert ProbeUndone();
    }

    /// @notice Calls `other`, which stores `value` once in `slot` of its own storage.
    function poke(address other, uint256 slot, uint256 value) external {
        (bool ok,) = other.call(abi.encodeCall(WindowEqScribe.scribble, (slot, value, 1)));
        if (!ok) revert PokeFailed();
    }
}

/// @notice Calls a target, which must succeed, and reverts afterwards: the ancestor that undoes the stores of its
/// child.
/// @dev Test fixture.
contract WindowEqUndoer {
    error ChildFailed();
    error Undone();

    function callThenRevert(address target, bytes calldata data) external {
        (bool ok,) = target.call(data);
        if (!ok) revert ChildFailed();
        revert Undone();
    }
}

/// @notice The store count of expectDirectRejected, read through a StorageWindow, is the count that the state diff
/// gives: countWrites(stopAndReturnStateDiff(), acct, true) and StorageWindow.attemptedStoresOf(window, acct) agree
/// on the same calls.
/// @dev Each scenario runs the same calls twice from one snapshot: once under startDiff/stopDiff, once inside a
/// StorageWindow. The two counts must be equal, and equal to the count written by hand. The two store lists must
/// also be the same, entry by entry. The scenarios: a rejected initialize, with a real SLH-DSA verification; a store
/// in the account undone by an ancestor; three stores to one slot; a store in another account; real verifications
/// (1 and 2) followed by one store. The positive control shows that the window does see a store in the storage of
/// the account made under a nested DELEGATECALL and undone afterwards, the kind of store that a rejected initialize
/// must not make, from a fixture whose deployed bytecode holds an SSTORE.
contract PqaKitWindowEquivalenceTest is PqaKit {
    /// @dev One call of a scenario and its expected outcome.
    struct Step {
        address to;
        uint256 value;
        bytes data;
        bool ok;
        bytes ret;
    }

    /// @dev The two readouts of the same calls.
    struct Readouts {
        Vm.AccountAccess[] diff;
        Vm.StorageAccess[] window;
    }

    WindowEqScribe private scribe;
    WindowEqProbe private probe;
    WindowEqUndoer private undoer;
    /// @dev A clone of the probe created through Nick: the account whose storage the scenarios count.
    address private acct;
    /// @dev A second scribe, called with a plain CALL: another storage owner.
    WindowEqScribe private other;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        scribe = new WindowEqScribe();
        probe = new WindowEqProbe();
        undoer = new WindowEqUndoer();
        other = new WindowEqScribe();
        acct = createCloneOf(address(probe), keccak256("glaux.test.pqaKitWindowEquivalence.clone"));
        vm.store(acct, bytes32(WINDOW_EQ_SLOT), bytes32(WINDOW_EQ_START));
        vm.store(address(other), bytes32(WINDOW_EQ_SLOT), bytes32(WINDOW_EQ_START));
        vm.label(acct, "WindowEqClone");
        vm.label(address(other), "WindowEqOther");
    }

    // ============================================================================================ scenarios

    /// @notice A rejected initialize: a birth with one fingerprint whose signature has one bit flipped, rejected
    /// with BadAuth after a real verification, with value 0 and value > 0. Both readouts count no store in the
    /// account. The kit helper itself then passes on the same birth.
    function test_window_equivalence_rejectedInit() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, false);
        pq[0].sig = flipBit(pq[0].sig, 0, 0);
        setPq(b, pq);
        if (b.acct.code.length == 0) createClone(b.c);
        bytes memory data = initCalldata(b.segment);

        Step[] memory steps = new Step[](2);
        steps[0] = Step(b.acct, 0, data, false, errBadAuth());
        steps[1] = Step(b.acct, REJECT_VALUE, data, false, errBadAuth());
        Readouts memory r = _bothReadouts(steps, "rejected init");
        _expectSameCount(r, b.acct, 0, "rejected init");
        _expectSameStores(r, "rejected init");

        expectDirectRejected(b, errBadAuth(), "rejected init, kit helper");
    }

    /// @notice A store in the account that succeeds, undone by an ancestor that reverts afterwards: both readouts
    /// count it.
    function test_window_equivalence_storeUndoneByAncestor() public {
        bytes memory inner =
            abi.encodeCall(WindowEqProbe.run, (address(scribe), WINDOW_EQ_SLOT, WINDOW_EQ_NOTE, uint256(1), false));
        Step[] memory steps = new Step[](1);
        steps[0] = Step(
            address(undoer),
            0,
            abi.encodeCall(WindowEqUndoer.callThenRevert, (acct, inner)),
            false,
            abi.encodeWithSelector(WindowEqUndoer.Undone.selector)
        );
        Readouts memory r = _bothReadouts(steps, "ancestor revert");
        _expectSameCount(r, acct, 1, "ancestor revert");
        _expectSameStores(r, "ancestor revert");
        assertEq(StorageWindow.keptStoresOf(r.window, acct), 0, "ancestor revert: a store kept");
        assertEq(uint256(vm.load(acct, bytes32(WINDOW_EQ_SLOT))), WINDOW_EQ_START, "ancestor revert: slot changed");
    }

    /// @notice Three stores to one slot, the first a change and the two others the value already held: both
    /// readouts count the three.
    function test_window_equivalence_repeatedStoresToOneSlot() public {
        Step[] memory steps = new Step[](1);
        steps[0] = Step(
            acct,
            0,
            abi.encodeCall(WindowEqProbe.run, (address(scribe), WINDOW_EQ_SLOT, WINDOW_EQ_AGAIN, uint256(3), false)),
            true,
            ""
        );
        Readouts memory r = _bothReadouts(steps, "repeated stores");
        _expectSameCount(r, acct, 3, "repeated stores");
        _expectSameStores(r, "repeated stores");
        assertEq(StorageWindow.attemptedStoresAt(r.window, acct, WINDOW_EQ_SLOT), 3, "repeated stores: in the slot");
        assertEq(uint256(vm.load(acct, bytes32(WINDOW_EQ_SLOT))), WINDOW_EQ_AGAIN, "repeated stores: final value");
    }

    /// @notice The account calls another contract, which stores in its own storage: both readouts count no store
    /// in the account and one in the other contract, and the window holds that one store and nothing else.
    function test_window_equivalence_storeInAnotherAccount() public {
        address target = address(other);
        Step[] memory steps = new Step[](1);
        steps[0] = Step(acct, 0, abi.encodeCall(WindowEqProbe.poke, (target, WINDOW_EQ_SLOT, WINDOW_EQ_NOTE)), true, "");
        Readouts memory r = _bothReadouts(steps, "another account");
        _expectSameCount(r, acct, 0, "another account: the account");
        _expectSameCount(r, target, 1, "another account: the other contract");
        _expectSameStores(r, "another account");
        assertEq(StorageWindow.attemptedStores(r.window), 1, "another account: stores of the window");
        assertEq(StorageWindow.stores(r.window)[0].account, target, "another account: owner of the store");
    }

    /// @notice One real verification, then one store in another contract: both readouts count that store and
    /// none in the verifier.
    function test_window_equivalence_realVerification_1() public {
        _realVerifications(1);
    }

    /// @notice The same with two real verifications.
    function test_window_equivalence_realVerification_2() public {
        _realVerifications(2);
    }

    // ===================================================================================== positive control

    /// @notice The clone of the probe delegates one store in its own storage to the scribe (a nested DELEGATECALL)
    /// and then reverts. In the same window the store is seen, in the storage of the account and marked as undone;
    /// the deployed bytecode of the scribe holds the SSTORE that made it.
    /// @dev Without this control, the zero of a rejected initialize could come from a window that sees no store
    /// under DELEGATECALL, or from a fixture whose store the compiler removed.
    function test_window_positiveControl_revertedNestedDelegatedStore() public {
        (, uint256 sstores) = StorageOpcodes.count(address(scribe).code);
        assertGe(sstores, 1, "control: the scribe bytecode holds no SSTORE");

        bytes memory data =
            abi.encodeCall(WindowEqProbe.run, (address(scribe), WINDOW_EQ_SLOT, WINDOW_EQ_NOTE, uint256(1), true));
        uint256 mark = StorageWindow.open();
        (bool ok, bytes memory ret) = acct.call(data);
        Vm.StorageAccess[] memory w = StorageWindow.read(mark);

        assertFalse(ok, "control: the clone did not revert");
        assertEq(ret, abi.encodeWithSelector(WindowEqProbe.ProbeUndone.selector), "control: revert data");
        assertGe(StorageWindow.attemptedStoresOf(w, acct), 1, "control: the window misses the delegated store");
        assertEq(StorageWindow.attemptedStoresOf(w, acct), 1, "control: stores in the account");
        assertEq(StorageWindow.keptStoresOf(w, acct), 0, "control: a store kept");
        Vm.StorageAccess memory s = StorageWindow.stores(w)[0];
        assertEq(s.account, acct, "control: owner of the store");
        assertEq(uint256(s.slot), WINDOW_EQ_SLOT, "control: slot of the store");
        assertEq(uint256(s.previousValue), WINDOW_EQ_START, "control: previous value");
        assertEq(uint256(s.newValue), WINDOW_EQ_NOTE, "control: new value");
        assertTrue(s.reverted, "control: the store is not marked as undone");
        assertEq(uint256(vm.load(acct, bytes32(WINDOW_EQ_SLOT))), WINDOW_EQ_START, "control: slot changed");
    }

    // ============================================================================================== helpers

    /// @dev Asks the real verifier `times` times one possession signature of the vectors, then makes one store in
    /// the other contract.
    function _realVerifications(uint256 times) private {
        PqCase memory v = loadCase("n3-mask0001");
        bytes32 pk = v.pq[0].pk;
        bytes32 digest = v.pq[0].digest;
        bytes memory sig = v.pq[0].sigDet;
        assertTrue(slhAccepts(pk, "", digest, sig), "setup: the verifier accepts the vector signature");
        bytes memory input =
            abi.encodeCall(ISlhVerifier.verifyPure, (abi.encodePacked(pk), bytes(""), abi.encodePacked(digest), sig));
        address target = address(other);

        Step[] memory steps = new Step[](times + 1);
        for (uint256 i = 0; i < times; i++) {
            steps[i] = Step(SLH_VERIFIER_ADDR, 0, input, true, abi.encode(true));
        }
        steps[times] =
            Step(target, 0, abi.encodeCall(WindowEqScribe.scribble, (WINDOW_EQ_SLOT, WINDOW_EQ_MARK, 1)), true, "");
        string memory label = string.concat("real verifications ", vm.toString(times));
        Readouts memory r = _bothReadouts(steps, label);
        _expectSameCount(r, target, 1, label);
        _expectSameCount(r, SLH_VERIFIER_ADDR, 0, string.concat(label, ": verifier"));
        _expectSameStores(r, label);
        assertEq(StorageWindow.attemptedStores(r.window), 1, string.concat(label, ": stores of the window"));
    }

    /// @dev Runs `steps` under startDiff/stopDiff, restores the state, and runs them again inside a StorageWindow.
    /// The outcomes are checked after each readout is taken, so that no assertion runs under a recording.
    function _bothReadouts(Step[] memory steps, string memory label) private returns (Readouts memory r) {
        uint256 snapshot = vm.snapshotState();
        startDiff();
        (bool[] memory okDiff, bytes[] memory retDiff) = _play(steps);
        r.diff = stopDiff();
        assertTrue(vm.revertToState(snapshot), string.concat(label, ": snapshot restore"));

        uint256 mark = StorageWindow.open();
        (bool[] memory okWindow, bytes[] memory retWindow) = _play(steps);
        r.window = StorageWindow.read(mark);

        for (uint256 i = 0; i < steps.length; i++) {
            string memory at = string.concat(label, ": call ", vm.toString(i));
            assertEq(okDiff[i], steps[i].ok, string.concat(at, ": outcome under the state diff"));
            assertEq(retDiff[i], steps[i].ret, string.concat(at, ": returndata under the state diff"));
            assertEq(okWindow[i], steps[i].ok, string.concat(at, ": outcome inside the window"));
            assertEq(retWindow[i], steps[i].ret, string.concat(at, ": returndata inside the window"));
        }
    }

    function _play(Step[] memory steps) private returns (bool[] memory oks, bytes[] memory rets) {
        oks = new bool[](steps.length);
        rets = new bytes[](steps.length);
        for (uint256 i = 0; i < steps.length; i++) {
            (oks[i], rets[i]) = steps[i].to.call{value: steps[i].value}(steps[i].data);
        }
    }

    /// @dev countWrites on the state diff, reverted stores included, and attemptedStoresOf on the window are equal,
    /// and equal to `want`.
    function _expectSameCount(Readouts memory r, address owner, uint256 want, string memory label) private {
        uint256 viaDiff = countWrites(r.diff, owner, true);
        uint256 viaWindow = StorageWindow.attemptedStoresOf(r.window, owner);
        emit log_named_uint(string.concat(label, ": countWrites on the state diff"), viaDiff);
        emit log_named_uint(string.concat(label, ": attemptedStoresOf on the window"), viaWindow);
        assertEq(viaWindow, viaDiff, string.concat(label, ": the window and the state diff disagree"));
        assertEq(viaWindow, want, string.concat(label, ": stores"));
    }

    /// @dev The stores of the window are the stores inside the records of the state diff, entry by entry: owner,
    /// slot, values and undone.
    function _expectSameStores(Readouts memory r, string memory label) private pure {
        Vm.StorageAccess[] memory a = StorageWindow.stores(r.window);
        Vm.StorageAccess[] memory b = StorageWindow.storesOf(r.diff);
        assertEq(a.length, b.length, string.concat(label, ": store lists of different lengths"));
        assertTrue(StorageWindow.same(a, b), string.concat(label, ": store lists differ"));
    }
}
