// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradeDepthModule} from "../base/fixtures/UpgradeDepthModule.sol";
import {UpgradedMigraNaiveModule} from "../base/fixtures/UpgradedMigraNaiveModule.sol";
import {UpgradedKit, UpgradedGuardModel, UpgradedStaticRelay, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice Self-tests of the kit of the updated-branch tests: its constants, its trace probes, its test modules, and
/// the reference model of the forwarding step of spec §5.10.
/// @dev None of these tests exercises the account's own forwarding code: they run the test modules under the
/// reference model, which is written from the spec text. They prove that the fixtures do what the account tests
/// assume, and they show, on the model, which mutation of the comparison at the return each negative detects:
/// a bit removed from the mask M, or the rule that MODE_PQ never falls removed.
contract UpgradedKitSelfTest is UpgradedKit {
    bytes private constant OUT = hex"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";

    // ================================================================================================ constants

    /// @notice Spec §5.4 and §5.10: M = 0xfe00000000000000 is LOCK, ROTATED, UPGRADED, ANCHORED and the reserved
    /// bits; the fields of the word partition its 256 bits; the kit's unknown selector is outside the known set.
    function test_KIT_constants_matchTheSpecText() public pure {
        assertEq(GUARD_MASK, LOCK | ROTATED | UPGRADED | ANCHORED | RESERVED_BITS, "mask M");
        assertEq(GUARD_MASK, uint256(0x7f) << 57, "mask M is bits 57 to 63");
        // A sum that reaches the all-ones word without overflow proves the five fields are disjoint and complete.
        assertEq(
            NONCE_FIELD + UPDATE_NONCE_FIELD + MODE_PQ + GUARD_MASK + COMMITMENT_FIELD,
            type(uint256).max,
            "fields of the state word"
        );
        assertEq(PQ_SCHEME_SLOT, 0xa33f715dc7c09ae306c61b3dd5dc504e413e310b6d43262de88670896d3ed54b);
        assertEq(PQ_SCHEME_HASH_SLOT, 0x202cacd4d720c80d77a869b215289cbf300bb2ed329536c30bfd8a2799221d2b);
        assertTrue(PQ_SCHEME_SLOT != PQ_SCHEME_HASH_SLOT);
        uint256[5] memory slots = [STATE_SLOT, PQ_ROOT_SLOT, MODULE_SLOT, MODULE_HASH_SLOT, PUBLISHED_SLOT];
        for (uint256 i; i < slots.length; ++i) {
            assertTrue(slots[i] != PQ_SCHEME_SLOT && slots[i] != PQ_SCHEME_HASH_SLOT);
        }
        assertFalse(isKnown(UNKNOWN_SEL), "the kit's unknown selector is a known one");
        assertEq(
            VOTE_TYPEHASH,
            keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)"),
            "vote typehash"
        );
    }

    function checkPhoto(address acct, Photo calldata before) external view {
        assertPhoto(acct, before, "photograph");
    }

    function test_PHOTO_detectsWritesToThePqSchemeSlots() public {
        address acct = upgradedAccount(true);
        Photo memory before = photo(acct);
        bytes memory check = abi.encodeCall(this.checkPhoto, (acct, before));
        (bool ok,) = address(this).staticcall(check);
        assertTrue(ok, "unchanged photograph");
        uint256[2] memory slots = [PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT];
        for (uint256 i; i < slots.length; ++i) {
            bytes32 slot = bytes32(slots[i]);
            bytes32 original = vm.load(acct, slot);
            vm.store(acct, slot, original ^ bytes32(uint256(1)));
            (ok,) = address(this).staticcall(check);
            assertFalse(ok, "missed changed slot");
            vm.store(acct, slot, original);
            this.checkPhoto(acct, before);
        }
    }

    // =================================================================================================== probes

    /// @notice Positive probe of moduleSlotAccesses: the module() view reads the module slots, state() does not.
    function test_PROBE_moduleSlotAccesses_seesTheModuleView() public {
        (address acct,) = reachableAnchoredClone();
        startDiff();
        (bool ok,) = staticRaw(acct, abi.encodeCall(IGlauxAccount.module, ()));
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "module() failed");
        assertGe(moduleSlotAccesses(a, acct), 1, "the probe misses a read of the module slots");

        startDiff();
        (ok,) = staticRaw(acct, abi.encodeCall(IGlauxAccount.state, ()));
        a = stopDiff();
        assertTrue(ok, "state() failed");
        assertEq(moduleSlotAccesses(a, acct), 0, "state() read a module slot");
        assertGe(storageAccesses(a, acct), 1, "the probe misses the read of the state word");
    }

    /// @notice Positive probe of pqSchemeSlotAccesses: a write to either PQ scheme slot is seen, and a module that
    /// touches neither gives zero.
    function test_PROBE_pqSchemeSlotAccesses_seesEachSlot() public {
        uint256[2] memory slots = [PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT];
        for (uint256 i; i < slots.length; ++i) {
            StateWordPlan memory p = conformantPlan(OUT);
            p.side = true;
            p.sideSlot = slots[i];
            p.sideValue = 1;
            address module = deployModule(p);
            address model = _model(GUARD_MASK, true, _word(), module);
            Vm.AccountAccess[] memory a = expectPropagated(model, module, PORT_UNKNOWN, OUT, "probe");
            assertGe(pqSchemeSlotAccesses(a, model), 1, "the probe misses an access to a PQ scheme slot");
        }
        address quiet = deployModule(conformantPlan(OUT));
        address plain = _model(GUARD_MASK, true, _word(), quiet);
        Vm.AccountAccess[] memory none = expectPropagated(plain, quiet, PORT_UNKNOWN, OUT, "control");
        assertEq(pqSchemeSlotAccesses(none, plain), 0, "a PQ scheme slot access without one");
    }

    /// @notice Positive probe of delegateCallsTo, writesByCode and reachedLogs: a module that changes a free field,
    /// makes a sub-call and then writes again is seen as one frame with two writes, the second one after the
    /// frame resumed.
    function test_PROBE_writesByCode_countsWritesAfterASubCall() public {
        StateWordPlan memory p = rewritePlan(type(uint256).max, 0, OUT);
        p.tempXor = 1;
        p.callTarget = RECIPIENT;
        address module = deployModule(p);
        address model = _model(GUARD_MASK, true, _word(), module);
        PortCall memory pc = portCall(model, PORT_UNKNOWN);

        vm.recordLogs();
        Vm.AccountAccess[] memory a = expectPropagated(model, module, pc, 0, false, OUT, "probe");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(delegateCalls(a), 1, "one real delegation");
        assertEq(delegateCallsTo(a, module), 1, "executed module");
        assertEq(writesByCode(a, module, model, STATE_SLOT), 2, "writes of the module to the state word");
        assertEq(writesByCode(a, module, model, SIDE_SLOT), 1, "writes of the module to the scratch slot");
        assertEq(writesByCode(a, module, model, PQ_ROOT_SLOT), 0, "writes of the module to the root slot");
        assertEq(reachedLogs(logs, model, keccak256(pc.data), address(this), 0), 1, "Reached log");
        assertEq(stateOf(model), _word(), "the plan restores the entry word");
    }

    /// @notice The limit of writesByCode, pinned: a module writes, calls a contract that calls the account back
    /// (a frame that resumes after its own delegation), then writes again. Both writes are in the trace, and the
    /// second one is not attributed to the code of the module.
    function test_PROBE_writesByCode_limit_afterASubCallThatResumed() public {
        address model = _plainModel();
        address relay =
            address(new UpgradedStaticRelay(model, abi.encodeCall(IGlauxAccount.isValidSignature, (bytes32(0), ""))));
        StateWordPlan memory p = rewritePlan(type(uint256).max, 0, OUT);
        p.quiet = true;
        p.quietSelector = IGlauxAccount.isValidSignature.selector;
        p.tempXor = 1;
        p.callTarget = relay;
        address module = deployModule(p);
        installModule(model, module, 2);

        startDiff();
        (bool ok,) = send(model, portCall(model, PORT_COMPACT), 0);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "call failed");
        assertEq(delegateCallsTo(a, module), 2, "module frames");
        assertEq(slotWrites(a, model, STATE_SLOT), 2, "both writes are in the trace");
        assertEq(writesByCode(a, module, model, STATE_SLOT), 1, "the recorder now attributes the second write");
    }

    /// @notice Positive probe of the write-set check: a write that stores the value already there is still counted.
    /// @dev The root slot and the module slot are rewritten with the values they hold. The hash slot holds the
    /// module's own code hash, which the module cannot carry as an immutable, so its write is a plain change.
    function test_PROBE_netEqualWrite_isCounted() public {
        address module = address(uint160(0xD00E));
        bytes32 root = keccak256("root");
        uint256 moduleWord = uint256(uint160(module)) | (uint256(2) << 160);
        deployCodeTo(
            "UpgradedMigraNaiveModule.sol:UpgradedMigraNaiveModule",
            abi.encode(false, root, moduleWord, keccak256("hash"), true),
            module
        );
        address model = address(new UpgradedGuardModel(GUARD_MASK, true));
        setWord(model, _word());
        vm.store(model, bytes32(PQ_ROOT_SLOT), root);
        installModule(model, module, 2);
        assertEq(moduleWordOf(model), moduleWord, "module word of the fixture");

        Vm.AccountAccess[] memory a =
            expectPropagated(model, module, portCall(model, PORT_UNKNOWN), 0, false, "", "net-equal");
        assertEq(writesByCode(a, module, model, PQ_ROOT_SLOT), 1, "root slot");
        assertEq(writesByCode(a, module, model, MODULE_SLOT), 1, "module slot");
        assertEq(writesByCode(a, module, model, MODULE_HASH_SLOT), 1, "module hash slot");
        assertEq(pqRootOf(model), root, "the root write is not net-equal");
        assertEq(moduleWordOf(model), moduleWord, "the module write is not net-equal");
    }

    // ============================================================================== model: mask M, both directions

    /// @notice Spec §5.10: with the full mask, a change of any single bit of M, in either direction, is BadState()
    /// with the pre-state intact; the same entry word with a module that changes nothing propagates.
    function test_MODEL_fullMask_eachBit_bothDirections_BadState() public {
        for (uint256 bit = 57; bit <= 63; bit++) {
            for (uint256 entry = 0; entry < 2; entry++) {
                uint256 word = _withBit(_word(), bit, entry == 1);
                address module = deployModule(flipPlan(1 << bit, OUT));
                address model = _model(GUARD_MASK, true, word, module);
                expectGuardBadState(model, module, PORT_UNKNOWN, _tag(bit, entry));

                address quiet = deployModule(conformantPlan(OUT));
                installModule(model, quiet, 2);
                expectPropagated(model, quiet, PORT_UNKNOWN, OUT, _tag(bit, entry));
                assertEq(stateOf(model), word, "control changed the word");
            }
        }
    }

    /// @notice The mutation each negative detects: with one bit removed from the mask, the change of that bit
    /// survives the return, and the change of every other bit of M is still BadState().
    function test_MODEL_reducedMask_changeOfTheRemovedBitSurvives() public {
        for (uint256 bit = 57; bit <= 63; bit++) {
            uint256 reduced = GUARD_MASK & ~(uint256(1) << bit);
            for (uint256 entry = 0; entry < 2; entry++) {
                uint256 word = _withBit(_word(), bit, entry == 1);
                address module = deployModule(flipPlan(1 << bit, OUT));
                address model = _model(reduced, true, word, module);
                expectPropagated(model, module, PORT_UNKNOWN, OUT, _tag(bit, entry));
                assertEq(stateOf(model), word ^ (1 << bit), "the change did not survive under the mutant");
            }
            uint256 other = bit == 63 ? 57 : bit + 1;
            address flipOther = deployModule(flipPlan(1 << other, OUT));
            address model2 = _model(reduced, true, _word(), flipOther);
            expectGuardBadState(model2, flipOther, PORT_UNKNOWN, _tag(other, (_word() >> other) & 1));
        }
    }

    // ============================================================================================ model: MODE_PQ

    /// @notice Spec §5.10: MODE_PQ may rise and may stay; a fall is BadState(). Without the monotone rule the fall
    /// survives: that is the mutation the fall negative detects.
    function test_MODEL_modePq_risesAndStays_neverFalls() public {
        uint256 off = _word() & ~MODE_PQ;
        address rise = deployModule(flipPlan(MODE_PQ, OUT));
        address model = _model(GUARD_MASK, true, off, rise);
        expectPropagated(model, rise, PORT_UNKNOWN, OUT, "0->1");
        assertEq(stateOf(model), off | MODE_PQ, "MODE_PQ did not rise");

        address quiet = deployModule(conformantPlan(OUT));
        model = _model(GUARD_MASK, true, _word(), quiet);
        expectPropagated(model, quiet, PORT_UNKNOWN, OUT, "1->1");
        model = _model(GUARD_MASK, true, off, quiet);
        expectPropagated(model, quiet, PORT_UNKNOWN, OUT, "0->0");

        address fall = deployModule(flipPlan(MODE_PQ, OUT));
        model = _model(GUARD_MASK, true, _word(), fall);
        expectGuardBadState(model, fall, PORT_UNKNOWN, "1->0");

        model = _model(GUARD_MASK, false, _word(), fall);
        expectPropagated(model, fall, PORT_UNKNOWN, OUT, "1->0 without the monotone rule");
        assertEq(stateOf(model), off, "the fall did not survive under the mutant");
    }

    // ================================================================================= model: what is not compared

    /// @notice Spec §5.10 and §10.4 return-guard limitations: nonce, updateNonce and commitmentHigh are outside the comparison, and a
    /// change undone before the return is not seen.
    function test_MODEL_freeFields_andTemporaryChange_propagate() public {
        uint256[4] memory fields =
            [NONCE_FIELD, UPDATE_NONCE_FIELD, COMMITMENT_FIELD, NONCE_FIELD | UPDATE_NONCE_FIELD | COMMITMENT_FIELD];
        for (uint256 i = 0; i < fields.length; i++) {
            address module = deployModule(flipPlan(fields[i], OUT));
            address model = _model(GUARD_MASK, true, _word(), module);
            expectPropagated(model, module, PORT_UNKNOWN, OUT, "free field");
            assertEq(stateOf(model), _word() ^ fields[i], "free field not written");
        }
        for (uint256 bit = 56; bit <= 63; bit++) {
            StateWordPlan memory p = rewritePlan(type(uint256).max, 0, OUT);
            p.tempXor = 1 << bit;
            address module = deployModule(p);
            address model = _model(GUARD_MASK, true, _word(), module);
            Vm.AccountAccess[] memory a = expectPropagated(model, module, PORT_UNKNOWN, OUT, "temporary");
            assertEq(writesByCode(a, module, model, STATE_SLOT), 2, "the temporary change is not in the trace");
            assertEq(stateOf(model), _word(), "the temporary change was not undone");
        }
    }

    /// @notice Spec §5.10: no module, a module without code, or a code hash that differs is NoModule().
    function test_MODEL_moduleInvalid_NoModule() public {
        address module = deployModule(conformantPlan(OUT));
        address model = _model(GUARD_MASK, true, _word(), module);
        PortCall memory pc = portCall(model, PORT_UNKNOWN);

        vm.store(model, bytes32(MODULE_HASH_SLOT), bytes32(uint256(module.codehash) ^ 1));
        (bool ok, bytes memory ret) = send(model, pc, 0);
        assertFalse(ok, "wrong code hash accepted");
        assertEq(ret, errNoModule(), "wrong code hash");

        installModule(model, address(uint160(0xD00D)), 2);
        (ok, ret) = send(model, pc, 0);
        assertFalse(ok, "module without code accepted");
        assertEq(ret, errNoModule(), "module without code");

        vm.store(model, bytes32(MODULE_SLOT), bytes32(0));
        vm.store(model, bytes32(MODULE_HASH_SLOT), bytes32(0));
        (ok, ret) = send(model, pc, 0);
        assertFalse(ok, "no module accepted");
        assertEq(ret, errNoModule(), "no module");
    }

    /// @notice The EVM premise of the STATICCALL cases: a module that writes under STATICCALL halts, the
    /// delegation fails with empty data, and the forwarding step propagates that failure.
    function test_MODEL_staticcall_moduleWriteHalts_emptyFailure() public {
        StateWordPlan memory p;
        p.writeFinal = true;
        p.finalAnd = type(uint256).max;
        p.finalXor = LOCK;
        p.out = OUT;
        address module = deployModule(p);
        address model = _model(GUARD_MASK, true, _word(), module);
        PortCall memory pc = portCall(model, PORT_UNKNOWN);
        (bool ok, bytes memory ret) = model.staticcall{gas: HALT_GAS}(pc.data);
        assertFalse(ok, "a write under STATICCALL succeeded");
        assertEq(ret.length, 0, "the failure carries data");
        assertEq(stateOf(model), _word(), "state changed");
    }

    // ============================================================================ model: first update inside a delegation

    /// @notice Spec §8.1 point 5: a first update delivered from inside a delegation is BadState() at the return of
    /// the innermost delegation, with 0, 1 and 2 re-entries, propagated and intercepted.
    function test_DEPTH_model_fullMask_nestedDelivery_refused() public {
        address fx = address(new UpgradeDepthModule());
        for (uint8 n = 0; n < 3; n++) {
            for (uint8 mode = 0; mode < 2; mode++) {
                address model = _model(GUARD_MASK, true, _migratedWord(), fx);
                expectNestedDeliveryRefused(model, fx, n, mode, _fxTag(n, mode));
            }
        }
    }

    /// @notice The mutation the depth negative detects: with UPGRADED removed from the mask, the nested delivery
    /// leaves UPGRADED on at every depth.
    function test_DEPTH_model_maskWithoutUpgraded_nestedDelivery_leavesUpgradedOn() public {
        address fx = address(new UpgradeDepthModule());
        for (uint8 n = 0; n < 3; n++) {
            address model = _model(GUARD_MASK & ~UPGRADED, true, _migratedWord(), fx);
            (bool ok, bytes memory ret) = send(model, fxCall(n, FX_PROPAGATE), 0);
            assertTrue(ok, "the mutant refused the nested delivery");
            assertEq(ret, abi.encodePacked(FX_DELIVERED), "returndata of the delivery");
            assertEq(stateOf(model), _migratedWord() | UPGRADED, "UPGRADED is not on under the mutant");
        }
    }

    // ========================================================================= model: the whole scenarios of the kit

    /// @notice The validation scenario on the model: the module's answer and the prefund it paid both stay.
    function test_FLOW_model_validateKept_prefundStays() public {
        expectValidateKept(_plainModel());
    }

    /// @notice The validation scenario with LOCK changed: BadState(), and the prefund the module paid is undone.
    function test_FLOW_model_validateLockChanged_prefundRolledBack() public {
        StateWordPlan memory p = flipPlan(LOCK, abi.encode(uint256(0)));
        p.pay = PREFUND;
        address module = deployModule(p);
        address model = _plainModel();
        installModule(model, module, 2);
        expectGuardBadState(model, module, validateCall(model, PREFUND), "prefund rolled back");
    }

    function test_FLOW_model_spendWithStaticCallback() public {
        expectSpendWithStaticCallback(_plainModel());
    }

    function test_FLOW_model_reentryReleasesLock_intercepted() public {
        expectReentryReleasesLock(_plainModel(), true);
    }

    function test_FLOW_model_reentryReleasesLock_propagated() public {
        expectReentryReleasesLock(_plainModel(), false);
    }

    /// @notice The three EntryPoint scenarios with the model as the sender of the user operation: they qualify
    /// the user operation, the bundle call and the reading of the EntryPoint's answers.
    function test_FLOW_model_handleOps_lockKept() public {
        expectHandleOpsKept(_plainModel());
    }

    function test_FLOW_model_handleOps_lockChangedInValidation() public {
        expectHandleOpsValidationChanged(_plainModel());
    }

    function test_FLOW_model_handleOps_lockChangedInExecution() public {
        expectHandleOpsExecutionChanged(_plainModel());
    }

    // ================================================================================================== helpers

    function _word() private pure returns (uint256) {
        return ANCHORED | ROTATED | UPGRADED | MODE_PQ | (uint256(keccak256("glaux.test.c")) & COMMITMENT_FIELD)
            | (uint256(3) << 40) | 5;
    }

    function _migratedWord() private pure returns (uint256) {
        return _word() & ~UPGRADED;
    }

    function _withBit(uint256 word, uint256 bit, bool on) private pure returns (uint256) {
        return on ? word | (uint256(1) << bit) : word & ~(uint256(1) << bit);
    }

    function _model(uint256 mask, bool monotone, uint256 word, address module) private returns (address model) {
        model = address(new UpgradedGuardModel(mask, monotone));
        setWord(model, word);
        installModule(model, module, 2);
    }

    /// @dev A funded model with the full comparison and no module installed yet.
    function _plainModel() private returns (address model) {
        model = address(new UpgradedGuardModel(GUARD_MASK, true));
        setWord(model, _word() & ~MODE_PQ);
        vm.deal(model, 10 ether);
    }

    function _tag(uint256 bit, uint256 entry) private pure returns (string memory) {
        return string.concat("bit ", vm.toString(bit), entry == 1 ? " 1->0" : " 0->1");
    }

    function _fxTag(uint8 n, uint8 mode) private pure returns (string memory) {
        return
            string.concat("re-entries ", vm.toString(uint256(n)), mode == FX_INTERCEPT ? " intercepted" : " propagated");
    }
}
