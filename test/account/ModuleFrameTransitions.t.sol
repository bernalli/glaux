// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {UpgradedKit, PortCall, Photo} from "./UpgradedKit.sol";

/// @dev The 32 bytes that every CoreSlotModule frame returns.
bytes32 constant CORE_SLOT_OUT = keccak256("glaux.test.coreSlot.out");

/// @dev What one CoreSlotModule frame writes to the core slots of the account that delegates to it. A slot is
/// written only when its flag is set.
/// STATE_SLOT = (entry word with its nonce advanced by nonceStep modulo 2^40) ^ stateXor.
/// MODULE_SLOT = (replaceAddress ? newAddress : entry address) | (entry epoch + epochStep modulo 2^32) << 160 |
/// highBits.
/// MODULE_HASH_SLOT = sameHash ? the entry hash : newHash. PQ_ROOT_SLOT = newRoot.
struct CoreSlotPlan {
    bool writeState;
    uint256 nonceStep;
    uint256 stateXor;
    bool writeModule;
    uint256 epochStep;
    bool replaceAddress;
    address newAddress;
    uint256 highBits;
    bool writeHash;
    bool sameHash;
    bytes32 newHash;
    bool writeRoot;
    bytes32 newRoot;
}

/// @notice Test module that rewrites the core slots of the delegating account as its plan says, then returns
/// CORE_SLOT_OUT. It makes no call and writes no other slot.
contract CoreSlotModule {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 private constant NONCE_MASK = 2 ** 40 - 1;
    uint256 private constant EPOCH_MASK = 2 ** 32 - 1;
    uint256 private constant ADDRESS_MASK = 2 ** 160 - 1;

    bool private immutable WRITE_STATE;
    uint256 private immutable NONCE_STEP;
    uint256 private immutable STATE_XOR;
    bool private immutable WRITE_MODULE;
    uint256 private immutable EPOCH_STEP;
    bool private immutable REPLACE_ADDRESS;
    address private immutable NEW_ADDRESS;
    uint256 private immutable HIGH_BITS;
    bool private immutable WRITE_HASH;
    bool private immutable SAME_HASH;
    bytes32 private immutable NEW_HASH;
    bool private immutable WRITE_ROOT;
    bytes32 private immutable NEW_ROOT;

    constructor(CoreSlotPlan memory p) {
        WRITE_STATE = p.writeState;
        NONCE_STEP = p.nonceStep & NONCE_MASK;
        STATE_XOR = p.stateXor;
        WRITE_MODULE = p.writeModule;
        EPOCH_STEP = p.epochStep & EPOCH_MASK;
        REPLACE_ADDRESS = p.replaceAddress;
        NEW_ADDRESS = p.newAddress;
        HIGH_BITS = p.highBits;
        WRITE_HASH = p.writeHash;
        SAME_HASH = p.sameHash;
        NEW_HASH = p.newHash;
        WRITE_ROOT = p.writeRoot;
        NEW_ROOT = p.newRoot;
    }

    fallback(bytes calldata) external payable returns (bytes memory) {
        if (WRITE_STATE) {
            uint256 entry = _load(STATE_SLOT);
            uint256 nonce = ((entry & NONCE_MASK) + NONCE_STEP) & NONCE_MASK;
            _store(STATE_SLOT, ((entry & ~NONCE_MASK) | nonce) ^ STATE_XOR);
        }
        if (WRITE_MODULE) {
            uint256 word = _load(MODULE_SLOT);
            uint256 epoch = (((word >> 160) & EPOCH_MASK) + EPOCH_STEP) & EPOCH_MASK;
            uint256 target = REPLACE_ADDRESS ? uint256(uint160(NEW_ADDRESS)) : word & ADDRESS_MASK;
            _store(MODULE_SLOT, target | (epoch << 160) | HIGH_BITS);
        }
        if (WRITE_HASH) _store(MODULE_HASH_SLOT, SAME_HASH ? _load(MODULE_HASH_SLOT) : uint256(NEW_HASH));
        if (WRITE_ROOT) _store(PQ_ROOT_SLOT, uint256(NEW_ROOT));
        return abi.encode(CORE_SLOT_OUT);
    }

    function _load(uint256 slot) private view returns (uint256 v) {
        assembly ("memory-safe") {
            v := sload(slot)
        }
    }

    function _store(uint256 slot, uint256 v) private {
        assembly ("memory-safe") {
            sstore(slot, v)
        }
    }
}

/// @notice The transitions of the core slots that the return from a module frame admits on an account in PQ mode
/// with UPGRADED clear (spec §5.10). S1: only the nonce of the state word changes. S2: the nonce advances by at most
/// STEP_BOUND modulo 2^40. M1: bits 192-255 of the module word stay zero. M2: the epoch advances by at most
/// STEP_BOUND modulo 2^32. M3: an unchanged epoch keeps the module word and its code hash. M4: a changed epoch stores
/// a well-formed pair. R1: the PQ root stays nonzero.
/// @dev Each rule is driven to its bound on a migrated account, through the unknown port unless stated. An admitted
/// frame returns the module's bytes verbatim after one DELEGATECALL and leaves the written slots as planned. A
/// refused frame reverts with exactly BadState() after the module ran and wrote the slot under test, and the
/// pre-state of the frame is intact.
contract ModuleFrameTransitionsTest is UpgradedKit {
    /// @dev The largest nonce or epoch step of one module frame (spec §5.10).
    uint256 private constant STEP_BOUND = 255;
    uint256 private constant EPOCH_SPAN = 2 ** 32;
    uint256 private constant NONCE_SPAN = 2 ** 40;
    bytes32 private constant EMPTY_CODEHASH = keccak256("");
    bytes32 private constant FOREIGN_HASH = keccak256("glaux.test.coreSlot.foreignHash");
    bytes32 private constant NEW_ROOT = keccak256("glaux.test.coreSlot.newRoot");

    // ------------------------------------------------------------------------------------------ S1: state word

    /// @notice S1: one changed bit outside the nonce refuses the frame. Bits 40-55 hold the update nonce, bits 56-63
    /// the flags (also under the protected-bit check), bits 64-255 the commitment.
    function test_S1_everyBitOutsideNonce_refused() public {
        for (uint256 bit = 40; bit < 64; ++bit) {
            _refuseStateXor(uint256(1) << bit, 0);
        }
        uint256[8] memory high = [uint256(64), 65, 127, 128, 191, 192, 254, 255];
        for (uint256 i; i < high.length; ++i) {
            _refuseStateXor(uint256(1) << high[i], 0);
        }
    }

    /// @notice S1 holds next to an admitted nonce step: the step does not admit a change of another field.
    function test_S1_nonceStepWithOtherField_refused() public {
        _refuseStateXor(uint256(1) << 40, 1);
        _refuseStateXor(uint256(1) << 64, 1);
        _refuseStateXor(UPDATE_NONCE_FIELD, STEP_BOUND);
        _refuseStateXor(COMMITMENT_FIELD, 1);
    }

    // ------------------------------------------------------------------------------------------ S2: nonce step

    /// @notice S2: steps 0 to STEP_BOUND are admitted, a rewrite of the same word included.
    function test_S2_nonceStep_upToBound_admitted() public {
        uint256[6] memory steps = [uint256(0), 1, 2, 64, STEP_BOUND - 1, STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            _admitNonceStep(5, steps[i]);
        }
    }

    /// @notice S2: a step above STEP_BOUND is refused, and so is a nonce that goes back.
    function test_S2_nonceStep_aboveBoundOrBack_refused() public {
        uint256[6] memory steps = [STEP_BOUND + 1, STEP_BOUND + 2, 1000, 2 ** 39, 2 ** 40 - 1, 2 ** 40 - STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            _refuseNonceStep(5, steps[i]);
        }
    }

    /// @notice S2 is taken modulo 2^40: from 2^40 - 3 a step through zero is admitted up to STEP_BOUND.
    function test_S2_nonceStep_wrapsModulo2pow40() public {
        uint256 start = NONCE_SPAN - 3;
        _admitNonceStep(start, 3);
        _admitNonceStep(start, 5);
        _admitNonceStep(start, STEP_BOUND);
        _refuseNonceStep(start, STEP_BOUND + 1);
        _refuseNonceStep(start, NONCE_SPAN - 1);
    }

    // ------------------------------------------------------------------------------------- M1: module word high

    /// @notice M1: a set bit in 192-255 of the module word refuses the frame, with or without an epoch step.
    function test_M1_moduleWordHighBits_refused() public {
        uint256[4] memory bits = [uint256(192), 200, 254, 255];
        uint256[3] memory steps = [uint256(0), 1, STEP_BOUND];
        for (uint256 i; i < bits.length; ++i) {
            for (uint256 j; j < steps.length; ++j) {
                address acct = _frameAccount();
                CoreSlotPlan memory p;
                p.writeModule = true;
                p.epochStep = steps[j];
                p.highBits = uint256(1) << bits[i];
                address module = _install(acct, p, 2);
                string memory tag = string.concat("module word bit ", vm.toString(bits[i]));
                _refused(acct, module, MODULE_SLOT, string.concat(tag, ", epoch step ", vm.toString(steps[j])));
            }
        }
    }

    // ---------------------------------------------------------------------------------------- M2: epoch step

    /// @notice M2: epoch steps 1 to STEP_BOUND are admitted with the pair kept; a rewrite of the same word too.
    function test_M2_epochStep_upToBound_admitted() public {
        uint256[6] memory steps = [uint256(0), 1, 2, 64, STEP_BOUND - 1, STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            _admitEpochStep(2, steps[i]);
        }
    }

    /// @notice M2: an epoch step above STEP_BOUND is refused, and so is an epoch that goes back.
    function test_M2_epochStep_aboveBoundOrBack_refused() public {
        uint256[6] memory steps = [STEP_BOUND + 1, STEP_BOUND + 2, 1000, 2 ** 31, 2 ** 32 - 1, 2 ** 32 - STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            _refuseEpochStep(2, steps[i]);
        }
    }

    /// @notice M2 is taken modulo 2^32: from 2^32 - 3 a step through zero is admitted up to STEP_BOUND.
    function test_M2_epochStep_wrapsModulo2pow32() public {
        uint32 start = type(uint32).max - 2;
        _admitEpochStep(start, 3);
        _admitEpochStep(start, 6);
        _admitEpochStep(start, STEP_BOUND);
        _refuseEpochStep(start, STEP_BOUND + 1);
        _refuseEpochStep(start, EPOCH_SPAN - 1);
    }

    // ------------------------------------------------------------------------------------ M3: unchanged epoch

    /// @notice M3: with the epoch unchanged, a new address, a new code hash or a removal of the pair is refused,
    /// even when the new pair would be admissible.
    function test_M3_unchangedEpoch_pairChange_refused() public {
        address other = _otherModule();

        (address acct, address module) = _pairChange(0, true, other, true, other.codehash);
        _refused(acct, module, MODULE_SLOT, "epoch kept, other admissible pair");

        (acct, module) = _pairChange(0, true, other, false, 0);
        _refused(acct, module, MODULE_SLOT, "epoch kept, address only");

        (acct, module) = _pairChange(0, false, address(0), true, other.codehash);
        _refused(acct, module, MODULE_HASH_SLOT, "epoch kept, hash only");

        (acct, module) = _pairChange(0, false, address(0), true, FOREIGN_HASH);
        _refused(acct, module, MODULE_HASH_SLOT, "epoch kept, foreign hash");

        (acct, module) = _pairChange(0, true, address(0), true, 0);
        _refused(acct, module, MODULE_SLOT, "epoch kept, pair removed");
    }

    /// @notice M3 control: a frame that rewrites the module word and its hash with the same values is admitted.
    function test_M3_unchangedEpoch_sameValues_admitted() public {
        address acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeModule = true;
        p.writeHash = true;
        p.sameHash = true;
        address module = _install(acct, p, 2);
        uint256[4] memory before = snapshotSlots(acct);
        _admitted(acct, module, "same pair rewritten");
        assertEq(moduleWordOf(acct), before[2], "module word");
        assertEq(uint256(moduleHashOf(acct)), before[3], "module hash");
    }

    // ------------------------------------------------------------------------------------- M4: changed epoch

    /// @notice M4: with the epoch advanced, a new admissible pair, the removal (0, 0) and a kept pair are admitted.
    function test_M4_changedEpoch_wellFormedPair_admitted() public {
        address other = _otherModule();
        uint256[2] memory steps = [uint256(1), STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            string memory tag = string.concat("epoch step ", vm.toString(steps[i]));

            (address acct, address module) = _pairChange(steps[i], true, other, true, other.codehash);
            _admitted(acct, module, string.concat(tag, ", other pair"));
            assertEq(moduleWordOf(acct), uint256(uint160(other)) | ((2 + steps[i]) << 160), "other word");
            assertEq(moduleHashOf(acct), other.codehash, "other hash");

            (acct, module) = _pairChange(steps[i], true, address(0), true, 0);
            _admitted(acct, module, string.concat(tag, ", removal"));
            assertEq(moduleWordOf(acct), (2 + steps[i]) << 160, "removed word");
            assertEq(moduleHashOf(acct), bytes32(0), "removed hash");

            (acct, module) = _pairChange(steps[i], false, address(0), false, 0);
            bytes32 kept = moduleHashOf(acct);
            _admitted(acct, module, string.concat(tag, ", pair kept"));
            assertEq(moduleWordOf(acct), uint256(uint160(module)) | ((2 + steps[i]) << 160), "kept word");
            assertEq(moduleHashOf(acct), kept, "kept hash");
        }
    }

    /// @notice M4: a zero address goes with a zero hash and a nonzero address with a hash other than zero and
    /// keccak256(""). Each mismatch is refused.
    function test_M4_changedEpoch_malformedPair_refused() public {
        address other = _otherModule();
        uint256[2] memory steps = [uint256(1), STEP_BOUND];
        for (uint256 i; i < steps.length; ++i) {
            string memory tag = string.concat("epoch step ", vm.toString(steps[i]));

            (address acct, address module) = _pairChange(steps[i], true, address(0), true, bytes32(uint256(1)));
            _refused(acct, module, MODULE_SLOT, string.concat(tag, ", zero address with nonzero hash"));

            (acct, module) = _pairChange(steps[i], true, address(0), true, EMPTY_CODEHASH);
            _refused(acct, module, MODULE_SLOT, string.concat(tag, ", zero address with empty-code hash"));

            (acct, module) = _pairChange(steps[i], true, other, true, 0);
            _refused(acct, module, MODULE_SLOT, string.concat(tag, ", address with zero hash"));

            (acct, module) = _pairChange(steps[i], true, other, true, EMPTY_CODEHASH);
            _refused(acct, module, MODULE_SLOT, string.concat(tag, ", address with empty-code hash"));

            (acct, module) = _pairChange(steps[i], false, address(0), true, 0);
            _refused(acct, module, MODULE_SLOT, string.concat(tag, ", address kept, hash zeroed"));
        }
    }

    /// @notice M4 checks the shape of the pair only. A well-formed pair whose hash is not the code hash of its
    /// address is stored, and the next entry finds the module inadmissible and fails closed: NoModule() on the
    /// unknown port, 1 from validateUserOp, the negative word from isValidSignature.
    function test_M4_shapeOnly_mismatchedPair_failsClosedOnNextEntry() public {
        address codeless = address(uint160(uint256(keccak256("glaux.test.coreSlot.codeless"))));
        assertEq(codeless.code.length, 0, "codeless target has code");
        address[2] memory targets = [_otherModule(), codeless];
        for (uint256 i; i < targets.length; ++i) {
            (address acct, address module) = _pairChange(1, true, targets[i], true, FOREIGN_HASH);
            string memory tag = string.concat("mismatched pair ", vm.toString(targets[i]));
            _admitted(acct, module, tag);
            assertEq(moduleWordOf(acct), uint256(uint160(targets[i])) | (uint256(3) << 160), "stored word");
            assertEq(moduleHashOf(acct), FOREIGN_HASH, "stored hash");

            Photo memory before = photo(acct);
            (bool ok, bytes memory ret) = send(acct, portCall(acct, PORT_UNKNOWN), 0);
            assertFalse(ok, string.concat(tag, ": unknown selector accepted"));
            assertEq(ret, errNoModule(), string.concat(tag, ": unknown selector"));
            (ok, ret) = send(acct, portCall(acct, PORT_VALIDATE), 0);
            assertTrue(ok, string.concat(tag, ": validateUserOp reverted"));
            assertEq(ret, abi.encode(uint256(1)), string.concat(tag, ": validateUserOp"));
            (ok, ret) = send(acct, portCall(acct, PORT_1271), 0);
            assertTrue(ok, string.concat(tag, ": isValidSignature reverted"));
            assertEq(ret, abi.encode(NOT_MAGIC_WORD), string.concat(tag, ": isValidSignature"));
            assertPhoto(acct, before, tag);
        }
    }

    // ----------------------------------------------------------------------------------------- R1: PQ root

    /// @notice R1: a frame that clears the PQ root is refused, also next to an admitted nonce step.
    function test_R1_rootCleared_refused() public {
        address acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeRoot = true;
        address module = _install(acct, p, 2);
        _refused(acct, module, PQ_ROOT_SLOT, "root cleared");

        acct = _frameAccount();
        p.writeState = true;
        p.nonceStep = 1;
        module = _install(acct, p, 2);
        _refused(acct, module, PQ_ROOT_SLOT, "root cleared with nonce step");
    }

    /// @notice R1 control: a frame that replaces the root with another nonzero root is admitted.
    function test_R1_rootReplaced_admitted() public {
        address acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeRoot = true;
        p.newRoot = NEW_ROOT;
        address module = _install(acct, p, 2);
        _admitted(acct, module, "root replaced");
        assertEq(pqRootOf(acct), NEW_ROOT, "root");
    }

    // ------------------------------------------------------------------------------------------ all together

    /// @notice Every rule at its bound in one frame: nonce and epoch advanced by STEP_BOUND, a new admissible pair
    /// and a new root. The frame is admitted and each slot holds the planned value.
    function test_allRulesAtBound_admitted() public {
        address other = _otherModule();
        address acct = _frameAccount();
        address module = _install(acct, _atBound(other), 2);
        uint256 state = stateOf(acct);
        _admitted(acct, module, "every rule at its bound");
        assertEq(stateOf(acct), _nonceAdvanced(state, STEP_BOUND), "state word");
        assertEq(moduleWordOf(acct), uint256(uint160(other)) | ((2 + STEP_BOUND) << 160), "module word");
        assertEq(moduleHashOf(acct), other.codehash, "module hash");
        assertEq(pqRootOf(acct), NEW_ROOT, "root");
    }

    /// @notice The rules are combined: one fault next to the admitted changes of the other slots refuses the frame.
    function test_allRulesAtBound_oneFault_refused() public {
        address other = _otherModule();
        for (uint256 fault; fault < 6; ++fault) {
            address acct = _frameAccount();
            CoreSlotPlan memory p = _atBound(other);
            uint256 slot = MODULE_SLOT;
            if (fault == 0) (p.nonceStep, slot) = (STEP_BOUND + 1, STATE_SLOT);
            if (fault == 1) (p.stateXor, slot) = (uint256(1) << 40, STATE_SLOT);
            if (fault == 2) p.epochStep = STEP_BOUND + 1;
            if (fault == 3) p.highBits = uint256(1) << 192;
            if (fault == 4) p.newHash = EMPTY_CODEHASH;
            if (fault == 5) (p.newRoot, slot) = (bytes32(0), PQ_ROOT_SLOT);
            address module = _install(acct, p, 2);
            _refused(acct, module, slot, string.concat("fault ", vm.toString(fault)));
        }
    }

    // ---------------------------------------------------------------------------------------------- ports

    /// @notice The rules hold on each port that delegates on an account in PQ mode: validateUserOp, isValidSignature
    /// and the unknown port.
    function test_rulesHoldOnEveryForwardingPort() public {
        for (uint8 port; port < PORT_COUNT; ++port) {
            if (!forwardsInPqMode(port)) continue;
            string memory where = portName(port);

            address acct = _frameAccount();
            CoreSlotPlan memory p;
            p.writeRoot = true;
            address module = _install(acct, p, 2);
            _refusedOn(acct, module, port, PQ_ROOT_SLOT, string.concat(where, ", root cleared"));

            acct = _frameAccount();
            p.writeRoot = false;
            p.writeModule = true;
            p.epochStep = STEP_BOUND + 1;
            module = _install(acct, p, 2);
            _refusedOn(acct, module, port, MODULE_SLOT, string.concat(where, ", epoch step above bound"));

            acct = _frameAccount();
            p.writeModule = false;
            p.writeState = true;
            p.nonceStep = STEP_BOUND + 1;
            module = _install(acct, p, 2);
            _refusedOn(acct, module, port, STATE_SLOT, string.concat(where, ", nonce step above bound"));

            acct = _frameAccount();
            p.nonceStep = STEP_BOUND;
            module = _install(acct, p, 2);
            uint256 state = stateOf(acct);
            _admittedOn(acct, module, port, string.concat(where, ", nonce step at bound"));
            assertEq(stateOf(acct), _nonceAdvanced(state, STEP_BOUND), string.concat(where, ": state word"));
        }
    }

    /// @notice isValidSignature forwards under LOCK on an account in PQ mode, and the rules hold there too.
    function test_rulesHold_isValidSignature_underLock() public {
        address acct = _frameAccount();
        setWord(acct, stateOf(acct) | LOCK);
        CoreSlotPlan memory p;
        p.writeRoot = true;
        address module = _install(acct, p, 2);
        _refusedOn(acct, module, PORT_1271, PQ_ROOT_SLOT, "LOCK, root cleared");

        acct = _frameAccount();
        setWord(acct, stateOf(acct) | LOCK);
        p.writeRoot = false;
        p.writeState = true;
        p.nonceStep = 1;
        module = _install(acct, p, 2);
        uint256 state = stateOf(acct);
        _admittedOn(acct, module, PORT_1271, "LOCK, nonce step");
        assertEq(stateOf(acct), _nonceAdvanced(state, 1), "LOCK, state word");
    }

    // ------------------------------------------------------------------------------------------- UPGRADED

    /// @notice The rules apply to PQ mode with UPGRADED clear. An account in PQ mode with UPGRADED set never reaches
    /// a module through any port, so no frame of it is ever checked: the module pair is not read, the module does
    /// not run and each port gives its fail-closed answer. The same two modules on a migrated account show that the
    /// rules then decide: the faulty frame is refused, the conforming one admitted.
    function test_upgradedPqMode_neverDelegates_rulesDecideOnMigrated() public {
        CoreSlotPlan memory faulty;
        faulty.writeRoot = true;
        faulty.writeState = true;
        faulty.nonceStep = STEP_BOUND + 1;
        CoreSlotPlan memory conforming;
        conforming.writeState = true;
        conforming.nonceStep = 1;
        uint8[4] memory ports = [PORT_VALIDATE, PORT_EXEC4337, PORT_1271, PORT_UNKNOWN];

        for (uint256 i; i < 2; ++i) {
            address acct = upgradedAccount(true);
            address module = _install(acct, i == 0 ? faulty : conforming, 2);
            for (uint256 j; j < ports.length; ++j) {
                _expectNotDelegated(acct, module, ports[j], string.concat("UPGRADED, plan ", vm.toString(i)));
            }
        }

        address migrated = _frameAccount();
        address faultyModule = _install(migrated, faulty, 2);
        _refused(migrated, faultyModule, PQ_ROOT_SLOT, "migrated, faulty frame");
        migrated = _frameAccount();
        address conformingModule = _install(migrated, conforming, 2);
        _admitted(migrated, conformingModule, "migrated, conforming frame");
    }

    // -------------------------------------------------------------------------------------------- helpers

    function _expectNotDelegated(address acct, address module, uint8 port, string memory tag) private {
        tag = string.concat(tag, ", ", portName(port));
        Photo memory before = photo(acct);
        PortCall memory pc = portCall(acct, port);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (port == PORT_VALIDATE) {
            assertTrue(ok, string.concat(tag, ": reverted"));
            assertEq(ret, abi.encode(uint256(1)), string.concat(tag, ": validation data"));
        } else if (port == PORT_1271) {
            assertTrue(ok, string.concat(tag, ": reverted"));
            assertEq(ret, abi.encode(NOT_MAGIC_WORD), string.concat(tag, ": signature word"));
        } else {
            assertFalse(ok, string.concat(tag, ": succeeded"));
            assertEq(ret, port == PORT_UNKNOWN ? errNoModule() : errBadState(), string.concat(tag, ": revert data"));
        }
        assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": module reached"));
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": module pair read"));
        assertPhoto(acct, before, tag);
    }

    /// @dev A migrated account: ANCHORED, ROTATED and MODE_PQ on, LOCK and UPGRADED off, nonce 5, nonzero root.
    function _frameAccount() private returns (address acct) {
        acct = migratedAccount();
        assertEq(stateOf(acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED | MODE_PQ, "fixture state");
        assertEq(stateOf(acct) & NONCE_FIELD, 5, "fixture nonce");
        assertTrue(pqRootOf(acct) != bytes32(0), "fixture root");
    }

    function _install(address acct, CoreSlotPlan memory p, uint32 epoch) private returns (address module) {
        module = address(new CoreSlotModule(p));
        installModule(acct, module, epoch);
    }

    /// @dev A deployed contract other than the module under test: an admissible module for a new pair.
    function _otherModule() private returns (address other) {
        CoreSlotPlan memory none;
        other = address(new CoreSlotModule(none));
        assertTrue(other.codehash != bytes32(0) && other.codehash != EMPTY_CODEHASH, "other module code");
    }

    function _atBound(address other) private view returns (CoreSlotPlan memory p) {
        p.writeState = true;
        p.nonceStep = STEP_BOUND;
        p.writeModule = true;
        p.epochStep = STEP_BOUND;
        p.replaceAddress = true;
        p.newAddress = other;
        p.writeHash = true;
        p.newHash = other.codehash;
        p.writeRoot = true;
        p.newRoot = NEW_ROOT;
    }

    function _pairChange(uint256 epochStep, bool replace, address newAddress, bool writeHash, bytes32 newHash)
        private
        returns (address acct, address module)
    {
        acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeModule = true;
        p.epochStep = epochStep;
        p.replaceAddress = replace;
        p.newAddress = newAddress;
        p.writeHash = writeHash;
        p.newHash = newHash;
        module = _install(acct, p, 2);
    }

    function _refuseStateXor(uint256 xorMask, uint256 nonceStep) private {
        address acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeState = true;
        p.nonceStep = nonceStep;
        p.stateXor = xorMask;
        address module = _install(acct, p, 2);
        string memory tag = string.concat("state xor ", vm.toString(bytes32(xorMask)), ", nonce step ");
        _refused(acct, module, STATE_SLOT, string.concat(tag, vm.toString(nonceStep)));
    }

    function _nonceStepAccount(uint256 start, uint256 step) private returns (address acct, address module) {
        acct = _frameAccount();
        setWord(acct, (stateOf(acct) & ~NONCE_FIELD) | start);
        CoreSlotPlan memory p;
        p.writeState = true;
        p.nonceStep = step;
        module = _install(acct, p, 2);
    }

    function _admitNonceStep(uint256 start, uint256 step) private {
        (address acct, address module) = _nonceStepAccount(start, step);
        uint256 state = stateOf(acct);
        string memory tag = string.concat("nonce ", vm.toString(start), " + ", vm.toString(step));
        _admitted(acct, module, tag);
        assertEq(stateOf(acct), _nonceAdvanced(state, step), string.concat(tag, ": state word"));
    }

    function _refuseNonceStep(uint256 start, uint256 step) private {
        (address acct, address module) = _nonceStepAccount(start, step);
        string memory tag = string.concat("nonce ", vm.toString(start), " + ", vm.toString(step));
        _refused(acct, module, STATE_SLOT, tag);
    }

    function _epochStepAccount(uint32 start, uint256 step) private returns (address acct, address module) {
        acct = _frameAccount();
        CoreSlotPlan memory p;
        p.writeModule = true;
        p.epochStep = step;
        module = _install(acct, p, start);
    }

    function _admitEpochStep(uint32 start, uint256 step) private {
        (address acct, address module) = _epochStepAccount(start, step);
        bytes32 hash = moduleHashOf(acct);
        string memory tag = string.concat("epoch ", vm.toString(uint256(start)), " + ", vm.toString(step));
        _admitted(acct, module, tag);
        uint256 epoch = (uint256(start) + step) % EPOCH_SPAN;
        assertEq(moduleWordOf(acct), uint256(uint160(module)) | (epoch << 160), string.concat(tag, ": module word"));
        assertEq(moduleHashOf(acct), hash, string.concat(tag, ": module hash"));
    }

    function _refuseEpochStep(uint32 start, uint256 step) private {
        (address acct, address module) = _epochStepAccount(start, step);
        string memory tag = string.concat("epoch ", vm.toString(uint256(start)), " + ", vm.toString(step));
        _refused(acct, module, MODULE_SLOT, tag);
    }

    function _nonceAdvanced(uint256 word, uint256 step) private pure returns (uint256) {
        return (word & ~NONCE_FIELD) | (((word & NONCE_FIELD) + step) % NONCE_SPAN);
    }

    function _admitted(address acct, address module, string memory tag) private {
        _admittedOn(acct, module, PORT_UNKNOWN, tag);
    }

    function _admittedOn(address acct, address module, uint8 port, string memory tag) private {
        PortCall memory pc = portCall(acct, port);
        expectPropagated(acct, module, pc, 0, false, abi.encode(CORE_SLOT_OUT), tag);
    }

    function _refused(address acct, address module, uint256 slot, string memory tag) private {
        _refusedOn(acct, module, PORT_UNKNOWN, slot, tag);
    }

    function _refusedOn(address acct, address module, uint8 port, uint256 slot, string memory tag) private {
        expectGuardBadState(acct, module, portCall(acct, port), slot, tag);
    }
}
