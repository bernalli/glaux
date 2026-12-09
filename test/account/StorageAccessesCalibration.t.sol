// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IPureSlhVerifier, UpgradedMigraReferenceModule} from "../base/fixtures/UpgradedMigraReferenceModule.sol";
import {StorageOpcodes, StorageWindow} from "../lib/StorageWindow.sol";
import {UpgradedPqKit} from "./UpgradedPqKit.sol";

// Slots and values of the calibration stories. Every slot starts from a value that is not zero and the values are
// all different, so that a value read from the wrong place, or assumed for a slot never set, cannot pass.
uint256 constant CAL_TURN_SLOT = uint256(keccak256("glaux.test.storageAccessesCalibration.turn"));
uint256 constant CAL_HELD_SLOT = uint256(keccak256("glaux.test.storageAccessesCalibration.held"));
uint256 constant CAL_CHILD_SLOT = uint256(keccak256("glaux.test.storageAccessesCalibration.child"));
uint256 constant CAL_PAGE_SLOT = uint256(keccak256("glaux.test.storageAccessesCalibration.page"));
uint256 constant CAL_TURN_FIRST = 1;
uint256 constant CAL_TURN_SECOND = 2;
uint256 constant CAL_TURN_START = 4;
uint256 constant CAL_HELD_START = 5;
uint256 constant CAL_PAGE_START = 6;
uint256 constant CAL_PAGE_NOTE = 7;
uint256 constant CAL_CHILD_START = 8;
uint256 constant CAL_CHILD_NOTE = 9;
/// @dev Stores of one value that the notebook makes in one call of the stories.
uint256 constant CAL_PAGE_STORES = 2;
// Values of the second story, which runs after the first one: no entry of the first story stores them.
uint256 constant CAL_TURN_AGAIN = 10;
uint256 constant CAL_CHILD_AGAIN = 11;
uint256 constant CAL_PAGE_AGAIN = 12;

/// @dev What one step of a calibration story does.
enum CalibrationStepKind {
    // The ledger frame reads one of its slots.
    Read,
    // The ledger frame stores in one of its slots.
    Store,
    // The ledger calls the notebook, which stores in its own storage.
    CallNotebook,
    // The ledger delegates to the scribe, which stores in the storage of the ledger.
    DelegateScribe
}

/// @dev One step of a calibration story. The steps come from calldata and run one for each turn of a loop: the
/// loop body has one SLOAD and one SSTORE, and the compiler cannot merge two stores to one slot, nor drop a store
/// of the value already held. Written as consecutive statements, such stores are removed by the optimizer and
/// never run.
struct CalibrationStep {
    CalibrationStepKind kind;
    // Slot of the ledger: read, stored by the ledger frame or stored by the delegated child.
    uint256 slot;
    // Value stored by the ledger frame or by a child.
    uint256 value;
    // The child reverts after its stores.
    bool undone;
}

/// @dev The steps of the calibration story: a read, four stores of the ledger frame (a change, the same value
/// again, another value, the value already held by the slot that was read), a CALL to the notebook, a DELEGATECALL
/// to the scribe and a last store that puts the starting value back. `childrenFail` makes the two children revert
/// after their stores.
function calibrationStory(bool childrenFail) pure returns (CalibrationStep[] memory steps) {
    steps = new CalibrationStep[](8);
    steps[0] = CalibrationStep(CalibrationStepKind.Read, CAL_HELD_SLOT, 0, false);
    steps[1] = CalibrationStep(CalibrationStepKind.Store, CAL_TURN_SLOT, CAL_TURN_FIRST, false);
    steps[2] = CalibrationStep(CalibrationStepKind.Store, CAL_TURN_SLOT, CAL_TURN_FIRST, false);
    steps[3] = CalibrationStep(CalibrationStepKind.Store, CAL_TURN_SLOT, CAL_TURN_SECOND, false);
    steps[4] = CalibrationStep(CalibrationStepKind.Store, CAL_HELD_SLOT, CAL_HELD_START, false);
    steps[5] = CalibrationStep(CalibrationStepKind.CallNotebook, 0, CAL_PAGE_NOTE, childrenFail);
    steps[6] = CalibrationStep(CalibrationStepKind.DelegateScribe, CAL_CHILD_SLOT, CAL_CHILD_NOTE, childrenFail);
    steps[7] = CalibrationStep(CalibrationStepKind.Store, CAL_TURN_SLOT, CAL_TURN_START, false);
}

/// @dev The steps of the second story, for a ledger on which the first story ran and survived: one store of the
/// ledger frame and one store of the delegated child, with values that the first story never stores.
function calibrationSecondStory() pure returns (CalibrationStep[] memory steps) {
    steps = new CalibrationStep[](2);
    steps[0] = CalibrationStep(CalibrationStepKind.Store, CAL_TURN_SLOT, CAL_TURN_AGAIN, false);
    steps[1] = CalibrationStep(CalibrationStepKind.DelegateScribe, CAL_CHILD_SLOT, CAL_CHILD_AGAIN, false);
}

/// @notice A contract with storage of its own, written by a plain CALL: the second storage owner of the stories.
/// @dev Calibration fixture of the test bench.
contract CalibrationNotebook {
    error PageTorn();

    /// @notice Stores `value` in the page slot `times` times; reverts afterwards when `tear` is set.
    /// @dev A loop on a calldata bound, so that every store runs.
    function note(uint256 value, uint256 times, bool tear) external {
        uint256 slot = CAL_PAGE_SLOT;
        for (uint256 i = 0; i < times; ++i) {
            assembly {
                sstore(slot, value)
            }
        }
        if (tear) revert PageTorn();
    }
}

/// @notice Code run by DELEGATECALL: it stores in the storage of the delegating contract.
/// @dev Calibration fixture of the test bench.
contract CalibrationScribe {
    error InkSpilled();

    /// @notice Stores `value` once in `slot` of the delegating contract; reverts afterwards when `spill` is set.
    function scribble(uint256 slot, uint256 value, bool spill) external {
        assembly {
            sstore(slot, value)
        }
        if (spill) revert InkSpilled();
    }
}

/// @notice The first storage owner of the stories: it plays the steps it is given, in order.
/// @dev Calibration fixture of the test bench. The word read by the story is returned, or carried by the revert,
/// so that the read is kept by the compiler.
contract CalibrationLedger {
    CalibrationNotebook public immutable NOTEBOOK;
    CalibrationScribe public immutable SCRIBE;

    error ChildOutcome(uint256 step);
    error LedgerGaveUp(uint256 readXor);

    constructor() {
        NOTEBOOK = new CalibrationNotebook();
        SCRIBE = new CalibrationScribe();
    }

    /// @notice Plays `steps`; reverts at the end when `giveUp` is set, which undoes every step.
    /// @return readXor The xor of the words read by the Read steps.
    function play(CalibrationStep[] calldata steps, bool giveUp) external returns (uint256 readXor) {
        for (uint256 i = 0; i < steps.length; ++i) {
            CalibrationStep calldata step = steps[i];
            uint256 slot = step.slot;
            uint256 value = step.value;
            if (step.kind == CalibrationStepKind.Read) {
                uint256 word;
                assembly {
                    word := sload(slot)
                }
                readXor ^= word;
            } else if (step.kind == CalibrationStepKind.Store) {
                assembly {
                    sstore(slot, value)
                }
            } else if (step.kind == CalibrationStepKind.CallNotebook) {
                bytes memory page = abi.encodeCall(CalibrationNotebook.note, (value, CAL_PAGE_STORES, step.undone));
                (bool noted,) = address(NOTEBOOK).call(page);
                if (noted == step.undone) revert ChildOutcome(i);
            } else {
                bytes memory line = abi.encodeCall(CalibrationScribe.scribble, (slot, value, step.undone));
                (bool scribbled,) = address(SCRIBE).delegatecall(line);
                if (scribbled == step.undone) revert ChildOutcome(i);
            }
        }
        if (giveUp) revert LedgerGaveUp(readXor);
    }
}

/// @dev Checks shared by the two calibration contracts of this file.
abstract contract StorageAccessesCalibrationChecks is Test {
    function calEntry(address owner, uint256 slot, bool isWrite, uint256 previous, uint256 next, bool undone)
        internal
        pure
        returns (Vm.StorageAccess memory e)
    {
        e.account = owner;
        e.slot = bytes32(slot);
        e.isWrite = isWrite;
        e.previousValue = bytes32(previous);
        e.newValue = bytes32(next);
        e.reverted = undone;
    }

    function calSameEntry(Vm.StorageAccess memory a, Vm.StorageAccess memory b) internal pure returns (bool) {
        return keccak256(abi.encode(a)) == keccak256(abi.encode(b));
    }

    /// @dev The six fields of an entry, one by one, so that a red test names the field.
    function calExpectEntry(Vm.StorageAccess memory got, Vm.StorageAccess memory want, string memory tag)
        internal
        pure
    {
        assertEq(got.account, want.account, string.concat(tag, ": storage owner"));
        assertEq(got.slot, want.slot, string.concat(tag, ": slot"));
        assertEq(got.isWrite, want.isWrite, string.concat(tag, ": isWrite"));
        assertEq(got.previousValue, want.previousValue, string.concat(tag, ": previousValue"));
        assertEq(got.newValue, want.newValue, string.concat(tag, ": newValue"));
        assertEq(got.reverted, want.reverted, string.concat(tag, ": reverted"));
    }

    /// @dev `got` holds exactly the entries of `want`, in order; a red test names the entry and the field.
    function calExpectEntries(Vm.StorageAccess[] memory got, Vm.StorageAccess[] memory want, string memory tag)
        internal
        pure
    {
        assertEq(got.length, want.length, string.concat(tag, ": entries of the list"));
        for (uint256 i = 0; i < want.length; i++) {
            calExpectEntry(got[i], want[i], string.concat(tag, ": entry ", vm.toString(i)));
        }
    }

    /// @dev The free memory pointer of the calling frame: the memory that the frame has allocated so far.
    function calFreeMemory() internal pure returns (uint256 pointer) {
        assembly ("memory-safe") {
            pointer := mload(0x40)
        }
    }
}

/// @notice Calibration of the test bench, not of the account: what Forge's `vm.getStorageAccesses()` returns while
/// a state diff recording is open, compared entry by entry with `vm.stopAndReturnStateDiff()` on the same recording.
/// @dev No contract of the repository runs here. CalibrationLedger plays one story three times:
/// a read of a slot; a store that changes a second slot; the same store again, with the value just stored; a
/// third store to that slot, with another value; a store to the slot that was read, with the value it holds; a
/// CALL to a second contract, which stores one value twice in its own storage; a DELEGATECALL to a third one,
/// which stores in the storage of the ledger; a last store that puts the starting value back in the second slot,
/// made after the children returned. That is one SLOAD and eight SSTORE in every run.
/// In the first run everything survives. In the second the two children revert and the ledger catches them. In
/// the third the children succeed and the ledger reverts.
/// The tests pin, for every access: the owner of the storage, also under DELEGATECALL; the slot; the previous and
/// the new value, also when they are equal and also when a later store restores the first value; whether it is a
/// store; whether it was undone, by the revert of its own frame or of an ancestor. They pin one entry for each
/// executed access, in the order of execution, and that the list equals the storage accesses inside the records
/// of the state diff, one to one.
/// The counts of a red run tell three cases apart: 9 entries with 8 stores is one entry for each access; 6 entries
/// with 5 stores is a list without the stores of the value already held; 5 entries with 4 stores is one store for
/// each slot.
/// Second window. A test that reads the list around a call leaves the recording open, because ending it returns
/// the state diff. The tests of the second window pin what the next recording of the same test starts from: an
/// empty list, and a state diff without the records of the window left open. They run a second story, of two
/// stores, after the first one. A list that goes on from the first window shows 9 entries right after the second
/// recording starts and 11 at the end; a state diff that goes on from it shows the call of the first story.
contract StorageAccessesBenchCalibrationTest is StorageAccessesCalibrationChecks {
    CalibrationLedger private ledger;
    address private notebook;
    address private scribe;

    /// @dev One run of the story seen by the two readouts of the same recording.
    struct Observed {
        bool ok;
        bytes ret;
        Vm.StorageAccess[] flat;
        Vm.AccountAccess[] diff;
    }

    /// @dev One run of a one-step story seen by `vm.accesses` and by a StorageWindow, with the child slot after it.
    struct RecordedRun {
        bool ok;
        bytes32[] recorded;
        Vm.StorageAccess[] window;
        uint256 childSlot;
    }

    function setUp() public {
        ledger = new CalibrationLedger();
        notebook = address(ledger.NOTEBOOK());
        scribe = address(ledger.SCRIBE());
        vm.store(address(ledger), bytes32(CAL_TURN_SLOT), bytes32(CAL_TURN_START));
        vm.store(address(ledger), bytes32(CAL_HELD_SLOT), bytes32(CAL_HELD_START));
        vm.store(address(ledger), bytes32(CAL_CHILD_SLOT), bytes32(CAL_CHILD_START));
        vm.store(notebook, bytes32(CAL_PAGE_SLOT), bytes32(CAL_PAGE_START));
    }

    // ============================================================================================ existence

    /// @notice This forge implements `vm.getStorageAccesses()`: the call answers, with an empty list before any
    /// call is recorded.
    /// @dev Run this test first. When it is red the cheatcode is missing from this forge and no other test of this
    /// file can say anything. The call is a low-level one so that a missing cheatcode gives a red assertion with
    /// the answer of the cheatcode address in the log.
    function test_bench_exists_getStorageAccesses_isImplemented() public {
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = address(vm).staticcall(abi.encodeCall(VmSafe.getStorageAccesses, ()));
        if (!ok) emit log_named_bytes("answer of the cheatcode address", ret);
        assertTrue(ok, "vm.getStorageAccesses() is not implemented by this forge");
        Vm.StorageAccess[] memory flat = abi.decode(ret, (VmSafe.StorageAccess[]));
        assertEq(flat.length, 0, "entries before any recorded call");
    }

    // ============================================================================================== content

    /// @notice Every store survives: nine entries in the order of execution, none undone.
    function test_bench_content_everyStoreSurvives() public {
        string memory tag = "all survive";
        Observed memory seen = _play(false, false);
        _logCounts(seen);
        assertTrue(seen.ok, "all survive: outcome");
        assertEq(abi.decode(seen.ret, (uint256)), CAL_HELD_START, "all survive: word read by the story");
        _expectList(seen, _expected(false, false), tag);
        _expectSameAsStateDiff(seen, tag);
        _expectDelegatedStore(seen, tag);
        _expectValues(CAL_PAGE_NOTE, CAL_CHILD_NOTE, tag);

        // Control: the comparison fails on a previous value taken as the one of a slot never set.
        Vm.StorageAccess[] memory unset = _expected(false, false);
        unset[1].previousValue = bytes32(0);
        assertTrue(_sameList(seen.flat, _expected(false, false)), "control: the right list");
        assertFalse(_sameList(seen.flat, unset), "control: previous value of a slot never set");
    }

    /// @notice Two children revert and the ledger catches them: the stores of the children are marked as undone,
    /// each with its owner, and the accesses of the ledger frame are not, the store after the children included.
    function test_bench_content_childrenUndoneAndCaught() public {
        string memory tag = "children undone";
        Observed memory seen = _play(true, false);
        _logCounts(seen);
        assertTrue(seen.ok, "children undone: outcome");
        assertEq(abi.decode(seen.ret, (uint256)), CAL_HELD_START, "children undone: word read by the story");
        _expectList(seen, _expected(true, false), tag);
        _expectSameAsStateDiff(seen, tag);
        _expectDelegatedStore(seen, tag);
        _expectValues(CAL_PAGE_START, CAL_CHILD_START, tag);

        // Control: the comparison fails when the attempted stores are taken for the surviving ones.
        assertFalse(_sameList(seen.flat, _expected(false, false)), "control: attempted taken for surviving");
    }

    /// @notice The children succeed and the ledger reverts: every entry is marked as undone, the read included.
    function test_bench_content_ancestorUndoesSuccessfulChildren() public {
        string memory tag = "ancestor reverts";
        Observed memory seen = _play(false, true);
        _logCounts(seen);
        assertFalse(seen.ok, "ancestor reverts: outcome");
        bytes memory gaveUp = abi.encodeWithSelector(CalibrationLedger.LedgerGaveUp.selector, CAL_HELD_START);
        assertEq(seen.ret, gaveUp, "ancestor reverts: returndata");
        _expectList(seen, _expected(false, true), tag);
        _expectSameAsStateDiff(seen, tag);
        _expectDelegatedStore(seen, tag);
        _expectValues(CAL_PAGE_START, CAL_CHILD_START, tag);

        // Control: the comparison fails when only the children are taken as undone, or nothing is.
        assertFalse(_sameList(seen.flat, _expected(true, false)), "control: only the children undone");
        assertFalse(_sameList(seen.flat, _expected(false, false)), "control: nothing undone");
    }

    // ======================================================================================== second window

    /// @notice A recording that starts while an earlier one is still open starts from an empty list: the entries
    /// of the first story are gone, and after the second story the list holds its two stores and nothing else.
    /// @dev The first window is read with `vm.getStorageAccesses()` and left open. The counts are logged before
    /// any assertion, so that a red run still shows what this forge does.
    function test_bench_secondWindow_listStartsEmpty_afterAWindowLeftOpen() public {
        address target = address(ledger);
        Vm.StorageAccess[] memory expected = _expectedSecond();
        _firstStoryLeftOpen(target);
        vm.startStateDiffRecording();
        uint256 carried = vm.getStorageAccesses().length;
        _secondStory(target);
        Vm.StorageAccess[] memory flat = vm.getStorageAccesses();
        emit log_named_uint("second window: entries right after it starts", carried);
        emit log_named_uint("second window: entries after the second story", flat.length);
        assertEq(carried, 0, "second window: the list goes on from the entries of the first window");
        calExpectEntries(flat, expected, "second window");
    }

    /// @notice The window of StorageWindow holds the second story alone: the entries that follow its mark.
    /// @dev The mark is the length of the list right after the recording starts, so this test holds whether the
    /// list starts empty or goes on from the first window; the test above pins which of the two this forge does.
    function test_bench_secondWindow_markedWindowHoldsTheSecondStoryOnly() public {
        address target = address(ledger);
        Vm.StorageAccess[] memory expected = _expectedSecond();
        Vm.StorageAccess[] memory first = _firstStoryLeftOpen(target);
        uint256 mark = StorageWindow.open();
        _secondStory(target);
        Vm.StorageAccess[] memory window = StorageWindow.read(mark);
        emit log_named_uint("marked window: mark", mark);
        emit log_named_uint("marked window: entries", window.length);
        calExpectEntries(window, expected, "marked window");
        assertTrue(StorageWindow.same(window, expected), "control: the right window");
        assertFalse(StorageWindow.same(window, first), "control: the window of the first story");
    }

    /// @notice Negative and edge-case checks for StorageWindow: stale mark, per-field/order mismatches in `same`,
    /// and empty or non-adjacent duplicate inputs in `owners`.
    function test_bench_storageWindow_negativeAndEdgeCases() public {
        Vm.StorageAccess[] memory empty = new Vm.StorageAccess[](0);
        assertTrue(StorageWindow.same(empty, empty), "same: empty lists");
        assertEq(StorageWindow.owners(empty).length, 0, "owners: empty list");

        Vm.StorageAccess[] memory base = _expectedSecond();
        Vm.StorageAccess[] memory swapped = new Vm.StorageAccess[](2);
        swapped[0] = base[1];
        swapped[1] = base[0];
        assertFalse(StorageWindow.same(base, swapped), "same: hostile ordering");

        for (uint256 field = 0; field < 6; field++) {
            Vm.StorageAccess[] memory mutated = _expectedSecond();
            if (field == 0) mutated[0].account = address(uint160(uint160(mutated[0].account) ^ 1));
            if (field == 1) mutated[0].slot = bytes32(uint256(mutated[0].slot) ^ 1);
            if (field == 2) mutated[0].isWrite = !mutated[0].isWrite;
            if (field == 3) mutated[0].previousValue = bytes32(uint256(mutated[0].previousValue) ^ 1);
            if (field == 4) mutated[0].newValue = bytes32(uint256(mutated[0].newValue) ^ 1);
            if (field == 5) mutated[0].reverted = !mutated[0].reverted;
            assertFalse(StorageWindow.same(base, mutated), string.concat("same: field ", vm.toString(field)));
        }

        Vm.StorageAccess[] memory dup = new Vm.StorageAccess[](5);
        dup[0] = calEntry(address(0xA1), 0, false, 0, 0, false);
        dup[1] = calEntry(address(0xB2), 0, false, 0, 0, false);
        dup[2] = calEntry(address(0xA1), 1, true, 0, 1, false);
        dup[3] = calEntry(address(0xC3), 0, false, 0, 0, false);
        dup[4] = calEntry(address(0xB2), 1, true, 0, 1, true);
        address[] memory found = StorageWindow.owners(dup);
        assertEq(found.length, 3, "owners: deduplication count");
        assertEq(found[0], address(0xA1), "owners: first");
        assertEq(found[1], address(0xB2), "owners: second");
        assertEq(found[2], address(0xC3), "owners: third");

        StorageWindow.open();
        vm.expectRevert(bytes("StorageWindow: the list is shorter than its mark"));
        this.exposedReadWindow(1);
    }

    function exposedReadWindow(uint256 mark) external returns (Vm.StorageAccess[] memory) {
        return StorageWindow.read(mark);
    }

    /// @notice A state diff read after a window that was left open returns the records of its own recording:
    /// the call of the second story, with its two stores, and no record of the first story.
    /// @dev This is what allows a test to read a state diff, of a call that verifies no SLH-DSA signature, after
    /// a window around a real verification. Were the records of the earlier window returned too, that readout
    /// would carry one record for each SHA-256 call of the verification.
    function test_bench_secondWindow_laterStateDiffHoldsItsOwnRecordsOnly() public {
        address target = address(ledger);
        Vm.StorageAccess[] memory expected = _expectedSecond();
        bytes32 firstInput = keccak256(abi.encodeCall(CalibrationLedger.play, (calibrationStory(false), false)));
        bytes32 secondInput = keccak256(abi.encodeCall(CalibrationLedger.play, (calibrationSecondStory(), false)));
        _firstStoryLeftOpen(target);
        vm.startStateDiffRecording();
        _secondStory(target);
        Vm.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();

        uint256 firstCalls;
        uint256 secondCalls;
        Vm.StorageAccess[] memory inside = new Vm.StorageAccess[](expected.length);
        uint256 found;
        for (uint256 i = 0; i < diff.length; i++) {
            if (diff[i].kind == VmSafe.AccountAccessKind.Call && diff[i].account == target) {
                bytes32 input = keccak256(diff[i].data);
                if (input == firstInput) firstCalls++;
                if (input == secondInput) secondCalls++;
            }
            Vm.StorageAccess[] memory s = diff[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (found < inside.length) inside[found] = s[j];
                found++;
            }
        }
        emit log_named_uint("later state diff: records", diff.length);
        emit log_named_uint("later state diff: calls of the first story", firstCalls);
        emit log_named_uint("later state diff: storage accesses inside the records", found);
        assertEq(diff.length, 2, "later state diff: unexpected records carried from the first window");
        assertEq(firstCalls, 0, "later state diff: it returns the call of the window left open");
        assertEq(secondCalls, 1, "later state diff: calls of the second story");
        assertEq(found, expected.length, "later state diff: storage accesses inside the records");
        calExpectEntries(inside, expected, "later state diff");
    }

    // ================================================================================== record versus window

    /// @notice A delegated store in the storage of the ledger, made by a child that reverts and that the ledger
    /// catches, seen by the two recorders of the same run: `vm.record()` with `vm.accesses(ledger)`, and a
    /// StorageWindow. The same story with a child that succeeds is the reference.
    /// The window holds the undone store with its owner, its values and its undone mark, and tells it from the kept
    /// one. `vm.accesses` returns bare slots: no owner beyond the address asked, no values, no undone mark. It
    /// either drops the undone store or reports it exactly as the kept one, so it cannot tell an attempted store
    /// from a kept one, and a count of zero from it proves nothing. Only the window can back a zero.
    /// @dev The counts are logged before any assertion, so that a red run still shows what this forge does. Of
    /// `vm.accesses` the test pins only what holds whichever way the recorder treats reverted frames; it never
    /// takes a zero from it as a result.
    function test_bench_record_vs_window_revertedDelegatedStore() public {
        address target = address(ledger);
        uint256 snapshot = vm.snapshotState();
        RecordedRun memory undone = _recordAndWindow(target, true);
        assertTrue(vm.revertToState(snapshot), "record vs window: snapshot restore");
        RecordedRun memory kept = _recordAndWindow(target, false);
        uint256 undoneInWindow = StorageWindow.attemptedStoresOf(undone.window, target);
        emit log_named_uint("undone child: stores in vm.accesses", undone.recorded.length);
        emit log_named_uint("undone child: attempted stores in the window", undoneInWindow);
        emit log_named_uint("kept child: stores in vm.accesses", kept.recorded.length);
        emit log_named_uint(
            "kept child: attempted stores in the window", StorageWindow.attemptedStoresOf(kept.window, target)
        );

        assertTrue(undone.ok, "undone child: outcome");
        assertTrue(kept.ok, "kept child: outcome");
        assertEq(undone.childSlot, CAL_CHILD_START, "undone child: child slot");
        assertEq(kept.childSlot, CAL_CHILD_NOTE, "kept child: child slot");

        // The window: the undone store, in the storage of the ledger and marked as undone; the kept one, not marked.
        Vm.StorageAccess[] memory want = new Vm.StorageAccess[](1);
        want[0] = calEntry(target, CAL_CHILD_SLOT, true, CAL_CHILD_START, CAL_CHILD_NOTE, true);
        calExpectEntries(undone.window, want, "undone child: window");
        assertEq(undoneInWindow, 1, "undone child: attempted stores in the window");
        assertEq(StorageWindow.keptStoresOf(undone.window, target), 0, "undone child: kept stores in the window");
        want[0] = calEntry(target, CAL_CHILD_SLOT, true, CAL_CHILD_START, CAL_CHILD_NOTE, false);
        calExpectEntries(kept.window, want, "kept child: window");
        assertEq(StorageWindow.keptStoresOf(kept.window, target), 1, "kept child: kept stores in the window");

        // vm.accesses: the kept delegated store is listed under the storage owner, as its bare slot.
        assertEq(kept.recorded.length, 1, "kept child: stores in vm.accesses");
        assertEq(kept.recorded[0], bytes32(CAL_CHILD_SLOT), "kept child: slot in vm.accesses");
        // The undone one is never seen more than by the window, and is either dropped or listed exactly as the
        // kept one: nothing in the list tells the two runs apart.
        assertLe(undone.recorded.length, undoneInWindow, "undone child: vm.accesses lists more than the window");
        bool dropped = undone.recorded.length == 0;
        bool sameAsKept = keccak256(abi.encode(undone.recorded)) == keccak256(abi.encode(kept.recorded));
        assertTrue(dropped || sameAsKept, "undone child: vm.accesses tells the undone store from the kept one");
    }

    // ============================================================================================= fixtures

    /// @notice The three contracts of the stories keep their storage opcodes in the bytecode that the tests
    /// deploy: one SLOAD and one SSTORE in the ledger, one SSTORE in the notebook, one SSTORE in the scribe. The
    /// test fails when a compiler drops one of them.
    /// @dev Each opcode stands in a loop or in a branch driven by calldata, so the counts of a run are those of
    /// the story, not these. Control inside the test: on a code written by hand the sweep counts the two opcodes
    /// where they are executed and not the equal bytes in the data of a PUSH.
    function test_bench_fixtures_keepEveryStorageOpcode() public view {
        _expectOpcodes(address(ledger).code, 1, 1, "ledger");
        _expectOpcodes(notebook.code, 0, 1, "notebook");
        _expectOpcodes(scribe.code, 0, 1, "scribe");

        // SLOAD, PUSH1 54, SSTORE, PUSH2 5555, SSTORE, PUSH32 of thirty-two bytes 55, SLOAD.
        bytes32 fives = bytes32(type(uint256).max / 3);
        bytes memory sample = abi.encodePacked(hex"54605455615555557f", fives, hex"54");
        _expectOpcodes(sample, 2, 2, "control");

        // Edge cases and malformed bytecode: empty, truncated PUSHn, PUSH0/DUP1 boundaries, CBOR metadata trailer.
        _expectOpcodes(hex"", 0, 0, "empty");
        _expectOpcodes(hex"60", 0, 0, "truncated PUSH1");
        _expectOpcodes(hex"6154", 0, 0, "truncated PUSH2 hiding SLOAD");
        _expectOpcodes(hex"7f5455", 0, 0, "truncated PUSH32 hiding SLOAD/SSTORE");
        _expectOpcodes(hex"5f548055", 1, 1, "PUSH0 and DUP1 boundaries");
        bytes memory cbor = hex"a26469706673580454555455";
        bytes memory withCbor = abi.encodePacked(hex"54", cbor, uint16(cbor.length));
        _expectOpcodes(withCbor, 1, 0, "CBOR metadata bytes ignored");
    }

    // ============================================================================================== helpers

    function _expectOpcodes(bytes memory code, uint256 sloads, uint256 sstores, string memory tag) private pure {
        (uint256 foundLoads, uint256 foundStores) = StorageOpcodes.count(code);
        assertEq(foundLoads, sloads, string.concat(tag, ": SLOAD opcodes in the bytecode"));
        assertEq(foundStores, sstores, string.concat(tag, ": SSTORE opcodes in the bytecode"));
    }

    /// @dev Runs the first story, every store surviving, under a recording that it leaves open; the list must
    /// hold its nine entries. `target` is read by the caller before any recording starts.
    function _firstStoryLeftOpen(address target) private returns (Vm.StorageAccess[] memory flat) {
        bytes memory input = abi.encodeCall(CalibrationLedger.play, (calibrationStory(false), false));
        Vm.StorageAccess[] memory expected = _expected(false, false);
        vm.startStateDiffRecording();
        (bool ok,) = target.call(input);
        flat = vm.getStorageAccesses();
        assertTrue(ok, "first window: outcome");
        calExpectEntries(flat, expected, "first window");
    }

    /// @dev Runs the second story; it must succeed.
    function _secondStory(address target) private {
        bytes memory input = abi.encodeCall(CalibrationLedger.play, (calibrationSecondStory(), false));
        (bool ok,) = target.call(input);
        assertTrue(ok, "second story: outcome");
    }

    /// @dev One delegated store of CAL_CHILD_NOTE in the child slot of the ledger, by a child that reverts after it
    /// when `undone` is set (the ledger catches it), run once with `vm.record()` and a StorageWindow both open.
    /// `recorded` holds the stores that `vm.accesses(target)` lists for the run alone: the list is read twice
    /// before the call, so that the mark is right whether a read empties the list or not.
    function _recordAndWindow(address target, bool undone) private returns (RecordedRun memory run) {
        CalibrationStep[] memory steps = new CalibrationStep[](1);
        steps[0] = CalibrationStep(CalibrationStepKind.DelegateScribe, CAL_CHILD_SLOT, CAL_CHILD_NOTE, undone);
        bytes memory input = abi.encodeCall(CalibrationLedger.play, (steps, false));
        vm.record();
        vm.accesses(target);
        (, bytes32[] memory stale) = vm.accesses(target);
        uint256 recordMark = stale.length;
        uint256 mark = StorageWindow.open();
        (run.ok,) = target.call(input);
        run.window = StorageWindow.read(mark);
        (, bytes32[] memory written) = vm.accesses(target);
        vm.stopRecord();
        run.recorded = new bytes32[](written.length - recordMark);
        for (uint256 i = 0; i < run.recorded.length; i++) {
            run.recorded[i] = written[recordMark + i];
        }
        run.childSlot = uint256(vm.load(target, bytes32(CAL_CHILD_SLOT)));
    }

    /// @dev The entries of the second story after a first story that survived: the store of the ledger frame
    /// finds the starting value that the first story put back, the store of the delegated child finds the value
    /// that the first story left.
    function _expectedSecond() private view returns (Vm.StorageAccess[] memory e) {
        address first = address(ledger);
        e = new Vm.StorageAccess[](2);
        e[0] = calEntry(first, CAL_TURN_SLOT, true, CAL_TURN_START, CAL_TURN_AGAIN, false);
        e[1] = calEntry(first, CAL_CHILD_SLOT, true, CAL_CHILD_NOTE, CAL_CHILD_AGAIN, false);
    }

    /// @dev The entries that the story must leave, written by hand from the steps: owner, slot, store or read,
    /// previous value, new value, undone. `childrenUndone`: the two children reverted. `allUndone`: the ledger did.
    function _expected(bool childrenUndone, bool allUndone) private view returns (Vm.StorageAccess[] memory e) {
        address first = address(ledger);
        bool child = childrenUndone || allUndone;
        e = new Vm.StorageAccess[](9);
        e[0] = calEntry(first, CAL_HELD_SLOT, false, CAL_HELD_START, CAL_HELD_START, allUndone);
        e[1] = calEntry(first, CAL_TURN_SLOT, true, CAL_TURN_START, CAL_TURN_FIRST, allUndone);
        e[2] = calEntry(first, CAL_TURN_SLOT, true, CAL_TURN_FIRST, CAL_TURN_FIRST, allUndone);
        e[3] = calEntry(first, CAL_TURN_SLOT, true, CAL_TURN_FIRST, CAL_TURN_SECOND, allUndone);
        e[4] = calEntry(first, CAL_HELD_SLOT, true, CAL_HELD_START, CAL_HELD_START, allUndone);
        e[5] = calEntry(notebook, CAL_PAGE_SLOT, true, CAL_PAGE_START, CAL_PAGE_NOTE, child);
        e[6] = calEntry(notebook, CAL_PAGE_SLOT, true, CAL_PAGE_NOTE, CAL_PAGE_NOTE, child);
        e[7] = calEntry(first, CAL_CHILD_SLOT, true, CAL_CHILD_START, CAL_CHILD_NOTE, child);
        e[8] = calEntry(first, CAL_TURN_SLOT, true, CAL_TURN_SECOND, CAL_TURN_START, allUndone);
    }

    /// @dev One run of the story under an open state diff recording, read by the two readouts.
    function _play(bool childrenFail, bool giveUp) private returns (Observed memory seen) {
        address target = address(ledger);
        bytes memory input = abi.encodeCall(CalibrationLedger.play, (calibrationStory(childrenFail), giveUp));
        vm.startStateDiffRecording();
        (seen.ok, seen.ret) = target.call(input);
        // The list is read first: the other readout ends the recording.
        seen.flat = vm.getStorageAccesses();
        seen.diff = vm.stopAndReturnStateDiff();
    }

    /// @dev The counts of the two readouts, logged before any assertion so that a red run still shows them.
    function _logCounts(Observed memory seen) private {
        uint256 stores;
        for (uint256 i = 0; i < seen.flat.length; i++) {
            if (seen.flat[i].isWrite) stores++;
        }
        uint256 inside;
        for (uint256 i = 0; i < seen.diff.length; i++) {
            inside += seen.diff[i].storageAccesses.length;
        }
        emit log_named_uint("list: entries", seen.flat.length);
        emit log_named_uint("list: stores", stores);
        emit log_named_uint("state diff: records", seen.diff.length);
        emit log_named_uint("state diff: storage accesses inside the records", inside);
    }

    function _expectList(Observed memory seen, Vm.StorageAccess[] memory expected, string memory tag) private pure {
        assertEq(seen.flat.length, expected.length, string.concat(tag, ": entries of the list"));
        for (uint256 i = 0; i < expected.length; i++) {
            calExpectEntry(seen.flat[i], expected[i], string.concat(tag, ": entry ", vm.toString(i)));
        }
    }

    /// @dev The storage accesses inside the records of the state diff, record after record and in the order of
    /// each record, are the entries of the list, one to one.
    function _expectSameAsStateDiff(Observed memory seen, string memory tag) private pure {
        uint256 at;
        for (uint256 i = 0; i < seen.diff.length; i++) {
            Vm.StorageAccess[] memory inside = seen.diff[i].storageAccesses;
            for (uint256 j = 0; j < inside.length; j++) {
                assertLt(at, seen.flat.length, string.concat(tag, ": the state diff has more storage accesses"));
                calExpectEntry(seen.flat[at], inside[j], string.concat(tag, ": state diff access ", vm.toString(at)));
                at++;
            }
        }
        assertEq(at, seen.flat.length, string.concat(tag, ": the list has more entries than the state diff"));
    }

    /// @dev Under DELEGATECALL the record of the state diff names the code that ran, and the storage access inside
    /// it names the owner of the storage.
    function _expectDelegatedStore(Observed memory seen, string memory tag) private view {
        uint256 frames;
        for (uint256 i = 0; i < seen.diff.length; i++) {
            Vm.AccountAccess memory record = seen.diff[i];
            if (record.kind != VmSafe.AccountAccessKind.DelegateCall || record.account != scribe) continue;
            frames++;
            assertEq(record.storageAccesses.length, 1, string.concat(tag, ": stores of the delegated child"));
            address holder = record.storageAccesses[0].account;
            assertEq(holder, address(ledger), string.concat(tag, ": owner of the store of the delegated child"));
        }
        assertEq(frames, 1, string.concat(tag, ": frames of the delegated child"));
    }

    /// @dev The storage after the story: the page of the notebook and the slot written by the delegated child tell
    /// whether the children survived; the two other slots end on their starting value in every run, which only the
    /// values of each access can tell from a run that never stored them.
    function _expectValues(uint256 page, uint256 child, string memory tag) private view {
        address first = address(ledger);
        assertEq(uint256(vm.load(first, bytes32(CAL_TURN_SLOT))), CAL_TURN_START, string.concat(tag, ": turn slot"));
        assertEq(uint256(vm.load(first, bytes32(CAL_HELD_SLOT))), CAL_HELD_START, string.concat(tag, ": held slot"));
        assertEq(uint256(vm.load(first, bytes32(CAL_CHILD_SLOT))), child, string.concat(tag, ": child slot"));
        assertEq(uint256(vm.load(notebook, bytes32(CAL_PAGE_SLOT))), page, string.concat(tag, ": page slot"));
    }

    function _sameList(Vm.StorageAccess[] memory a, Vm.StorageAccess[] memory b) private pure returns (bool) {
        if (a.length != b.length) return false;
        for (uint256 i = 0; i < a.length; i++) {
            if (!calSameEntry(a[i], b[i])) return false;
        }
        return true;
    }
}

/// @notice Calibration of the test bench, not of the account: what `vm.getStorageAccesses()` returns, and what a
/// test frame pays to read it, on a recording that spans real SLH-DSA verifications.
/// @dev One verification calls the SHA-256 precompile between one and three thousand times. Those calls are
/// account accesses: the state diff of the recording has one record for each of them, and a frame that reads it
/// pays the memory of all the records. No test of this file reads the state diff of a recording that spans a real
/// verification. The recording is opened, read with `vm.getStorageAccesses()` and left open, because ending it
/// returns the state diff.
/// Scale. This contract asks the real verifier the same accepted verification 1, 2 and 4 times under an open
/// recording, then calls a contract that makes one store. The list must hold that store and nothing else,
/// whatever the number of verifications.
/// Big delivery. MIGRA with the null pair after three certificates: 11 verifications in one call, two for each
/// PqPair and one for each new fingerprint (spec §7.7, §7.8). The delivery runs on test fixtures only, the
/// reference model of the forwarding step and the reference update module, with the real verifier: the code of
/// the account does not run. The list must hold accesses to the storage of the account only, with the four stores
/// of MIGRA in order, and far fewer entries than the calls to the precompile.
/// What the list holds. `vm.getStorageAccesses()` returns storage accesses only. The calls to the verifier and
/// to the precompile are account accesses: they are records of the state diff and no entry of the list.
/// Each test logs the entries returned, the memory that the readout took in the frame and its gas. Read the
/// numbers in the logs (-vv); do not ask for traces of these tests.
contract StorageAccessesMemoryBenchCalibrationTest is UpgradedPqKit, StorageAccessesCalibrationChecks {
    /// @dev Certificates of the big delivery and the verifications that it asks of the verifier.
    uint256 private constant BIG_CERTIFICATES = 3;
    uint64 private constant BIG_VERIFICATIONS = 11;
    /// @dev Stores of MIGRA after a certificate: the state word, the anchor and the two PQ scheme slots.
    uint256 private constant BIG_STORES = 4;
    /// @dev Bound on the storage accesses of the big delivery, far below one entry for each SHA-256 call.
    uint256 private constant BIG_ENTRIES_BOUND = 32;

    CalibrationNotebook private marker;

    error BigDeliveryRefused(bytes returndata);

    function setUp() public override {
        super.setUp();
        marker = new CalibrationNotebook();
        vm.store(address(marker), bytes32(CAL_PAGE_SLOT), bytes32(CAL_PAGE_START));
    }

    // ================================================================================================ scale

    /// @notice One real verification under an open recording, then one store in another contract: the list holds
    /// that store and nothing else.
    function test_bench_scale_storageAccessesReadout_1verification() public {
        _scaleStorageAccesses(1);
    }

    /// @notice The same with two verifications: still the one entry.
    function test_bench_scale_storageAccessesReadout_2verifications() public {
        _scaleStorageAccesses(2);
    }

    /// @notice The same with four verifications: still the one entry.
    function test_bench_scale_storageAccessesReadout_4verifications() public {
        _scaleStorageAccesses(4);
    }

    // ======================================================================================== second window

    /// @notice After a window that spans one real verification and is left open, the next window holds its own
    /// store and nothing else, and the list of the second recording starts empty.
    /// @dev Neither window is ended: no state diff of a recording that spans a real verification is read.
    function test_bench_secondWindow_afterARealVerification_holdsItsOwnStoreOnly() public {
        bytes memory input = _acceptedVerification();
        address book = address(marker);
        uint256 firstMark = StorageWindow.open();
        _verify(input, 1);
        _mark(book);
        Vm.StorageAccess[] memory first = StorageWindow.read(firstMark);
        uint256 secondMark = StorageWindow.open();
        _note(book, CAL_PAGE_AGAIN);
        Vm.StorageAccess[] memory second = StorageWindow.read(secondMark);
        emit log_named_uint("first window: entries", first.length);
        emit log_named_uint("second window: mark", secondMark);
        emit log_named_uint("second window: entries", second.length);

        assertEq(first.length, 1, "first window: entries");
        calExpectEntry(first[0], _markerEntry(book), "first window: marker");
        assertEq(second.length, 1, "second window: entries");
        Vm.StorageAccess memory again = calEntry(book, CAL_PAGE_SLOT, true, CAL_PAGE_NOTE, CAL_PAGE_AGAIN, false);
        calExpectEntry(second[0], again, "second window: marker");
        assertEq(secondMark, 0, "second window: the list goes on from the entries of the first window");
    }

    /// @notice A state diff read after a StorageWindow around a real verification holds only the record of its own
    /// call and none of the SHA-256 STATICCALL records of the verification.
    function test_bench_secondWindow_laterStateDiff_afterARealVerification_holdsItsOwnRecordOnly() public {
        bytes memory input = _acceptedVerification();
        address book = address(marker);
        uint256 firstMark = StorageWindow.open();
        _verify(input, 1);
        _mark(book);
        Vm.StorageAccess[] memory first = StorageWindow.read(firstMark);
        assertEq(first.length, 1, "first window: entries");

        vm.startStateDiffRecording();
        _note(book, CAL_PAGE_AGAIN);
        Vm.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        assertEq(diff.length, 1, "later state diff after SLH: carried SHA-256 records");
        assertEq(diff[0].storageAccesses.length, 1, "later state diff after SLH: storage accesses");
        Vm.StorageAccess memory again = calEntry(book, CAL_PAGE_SLOT, true, CAL_PAGE_NOTE, CAL_PAGE_AGAIN, false);
        calExpectEntry(diff[0].storageAccesses[0], again, "later state diff after SLH: marker");
    }

    // ========================================================================================= big delivery

    /// @notice MIGRA with 11 real verifications is delivered under an open recording and read with
    /// `vm.getStorageAccesses()`: the test completes, and the list holds the storage accesses of the account only,
    /// with the four stores of MIGRA in order and the previous and the new value of each.
    function test_bench_bigDelivery_storageAccessesReadout_fits() public {
        (address acct, bytes memory data) = _bigWorld();
        uint256 stateBefore = stateOf(acct);
        vm.startStateDiffRecording();
        _deliverBig(acct, data);
        uint256 gasBefore = gasleft();
        uint256 memoryBefore = calFreeMemory();
        // The recording is left open: ending it returns the state diff, which these tests never read.
        Vm.StorageAccess[] memory flat = vm.getStorageAccesses();
        uint256 memoryTaken = calFreeMemory() - memoryBefore;
        uint256 gasTaken = gasBefore - gasleft();
        _logReadout(BIG_VERIFICATIONS, flat.length, memoryTaken, gasTaken);
        assertLe(memoryTaken, 8192, "big delivery: readout memory");
        assertLe(gasTaken, 50_000, "big delivery: readout gas");
        _expectBigEntries(flat, acct, stateBefore);
    }

    // ============================================================================================== helpers

    /// @dev The real verifier at its address and the calldata of one verification that it accepts: the first leg
    /// of the MIGRA with the null pair on the starting vector of the fixed account, from the signature table.
    function _acceptedVerification() private returns (bytes memory input) {
        installSlhVerifier();
        bytes32 pk = pqKey(0);
        bytes32 digest = migraDigest(FIXED_ACCOUNT, chainRoot(0), address(0), bytes32(0));
        bytes memory sig = realSignature(pk, digest);
        require(sig.length != 0, "bench: the signature table has no entry for the scale verification");
        input = abi.encodeCall(
            IPureSlhVerifier.verifyPure, (abi.encodePacked(pk), bytes(""), abi.encodePacked(digest), sig)
        );
    }

    /// @dev Asks the verifier the same verification `times` times; each must be accepted.
    function _verify(bytes memory input, uint256 times) private view {
        uint256 gasBefore = gasleft();
        for (uint256 i = 0; i < times; i++) {
            (bool ok, bytes memory ret) = SLH_VERIFIER_ADDR.staticcall(input);
            require(ok && ret.length == 32 && uint256(bytes32(ret)) == 1, "bench: verification not accepted");
        }
        assertGt(gasBefore - gasleft(), 100_000 * times, "bench: verifier gas too low for real SLH-DSA");
    }

    /// @dev One store in a contract that is not the verifier: the entry that shows a running recorder.
    function _mark(address book) private {
        _note(book, CAL_PAGE_NOTE);
    }

    /// @dev One store of `value` in the page slot of `book`.
    function _note(address book, uint256 value) private {
        (bool ok,) = book.call(abi.encodeCall(CalibrationNotebook.note, (value, 1, false)));
        require(ok, "bench: marker call");
    }

    function _markerEntry(address book) private pure returns (Vm.StorageAccess memory) {
        return calEntry(book, CAL_PAGE_SLOT, true, CAL_PAGE_START, CAL_PAGE_NOTE, false);
    }

    /// @dev Asks the real verifier one accepted verification `verifications` times under an open recording, makes
    /// the marker store, and reads the list: the marker store must be its only entry.
    function _scaleStorageAccesses(uint256 verifications) private {
        bytes memory input = _acceptedVerification();
        address book = address(marker);
        vm.startStateDiffRecording();
        _verify(input, verifications);
        _mark(book);
        uint256 gasBefore = gasleft();
        uint256 memoryBefore = calFreeMemory();
        Vm.StorageAccess[] memory flat = vm.getStorageAccesses();
        uint256 memoryTaken = calFreeMemory() - memoryBefore;
        uint256 gasTaken = gasBefore - gasleft();
        _logReadout(verifications, flat.length, memoryTaken, gasTaken);

        // The verifier reads and stores nothing, and its calls to the precompile are account accesses: the only
        // entry is the store of the marker call, which also shows that the recorder was running.
        assertEq(flat.length, 1, "list: entries");
        assertLe(memoryTaken, 1024, "list: readout memory");
        assertLe(gasTaken, 20_000, "list: readout gas");
        calExpectEntry(flat[0], _markerEntry(book), "list: marker");
        // The recording is left open: ending it returns the state diff, which these tests never read.
    }

    function _logReadout(uint256 verifications, uint256 entries, uint256 memoryTaken, uint256 gasTaken) private {
        emit log_named_uint("verifications under the recording", verifications);
        emit log_named_uint("entries returned by the readout", entries);
        emit log_named_uint("memory taken by the readout, bytes", memoryTaken);
        emit log_named_uint("gas taken by the readout", gasTaken);
    }

    /// @dev The fixed account as an updated copy on the reference model of the forwarding step, with the reference
    /// update module and the real verifier, and the MIGRA bytes with the null pair after BIG_CERTIFICATES
    /// certificates, every signature a real one.
    function _bigWorld() private returns (address acct, bytes memory data) {
        acct = fixedAccount();
        installSlhVerifier();
        useModelCore();
        forceUpdated(acct, address(new UpgradedMigraReferenceModule(SLH_VERIFIER_ADDR)));
        data = migraCalldata(acct, BIG_CERTIFICATES, address(0), bytes32(0));
        require(placeholders == 0, "bench: a signature of the big delivery is a placeholder");
    }

    /// @dev Delivers the big MIGRA from this contract; it must be applied, after exactly BIG_VERIFICATIONS calls to
    /// the verifier, which the test checks when it ends.
    function _deliverBig(address acct, bytes memory data) private {
        uint256 stateBefore = stateOf(acct);
        vm.expectCall(
            SLH_VERIFIER_ADDR, abi.encodeWithSelector(IPureSlhVerifier.verifyPure.selector), BIG_VERIFICATIONS
        );
        (bool ok, bytes memory ret) = acct.call(data);
        if (!ok) revert BigDeliveryRefused(ret);
        assertEq(stateOf(acct), stateBefore | MODE_PQ, "big delivery: state word");
        assertEq(pqRootOf(acct), chainRoot(BIG_CERTIFICATES), "big delivery: anchor");
    }

    /// @dev Every entry is an access to the storage of the account, none undone; the stores are the four of MIGRA
    /// after a certificate, in order, each with its previous and its new value.
    function _expectBigEntries(Vm.StorageAccess[] memory flat, address acct, uint256 stateBefore) private pure {
        uint256[4] memory slots = [STATE_SLOT, PQ_ROOT_SLOT, PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT];
        uint256[4] memory previous = [stateBefore, uint256(chainRoot(0)), 0, 0];
        uint256[4] memory next = [stateBefore | MODE_PQ, uint256(chainRoot(BIG_CERTIFICATES)), 0, 0];
        uint256 stores;
        for (uint256 i = 0; i < flat.length; i++) {
            assertEq(flat[i].account, acct, "big delivery: an entry of another storage owner");
            assertFalse(flat[i].reverted, "big delivery: an entry undone");
            if (!flat[i].isWrite) continue;
            assertLt(stores, BIG_STORES, "big delivery: more stores than MIGRA makes");
            Vm.StorageAccess memory want = calEntry(acct, slots[stores], true, previous[stores], next[stores], false);
            calExpectEntry(flat[i], want, string.concat("big delivery: store ", vm.toString(stores)));
            stores++;
        }
        assertEq(stores, BIG_STORES, "big delivery: stores");
        assertLt(flat.length, BIG_ENTRIES_BOUND, "big delivery: entries above the bound");
    }
}
