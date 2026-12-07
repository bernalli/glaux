// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, UpgradedStaticRelay, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice Selective forwarding after MIGRA while UPGRADED is off (spec §5.10, §6.5, §7.2, §7.3). Three ports reach
/// an admissible module (code present, code hash equal to MODULE_HASH_SLOT):
/// - validateUserOp, only from the EntryPoint, on an anchored account with LOCK off;
/// - the 4337 execution selector, under the same three conditions;
/// - isValidSignature, on an anchored account at value zero, with LOCK off or on.
/// Every forward ends with the comparison of the protected state bits. Without an admissible module the three
/// ports answer 1, NoModule() and 0xffffffff. Every other core selector and decodeValidation stay with the core.
/// @dev Forged states. Each account is "forced in fixture": the state word and the module pair are written with
/// vm.store, in the shape that a MIGRA with a non-zero module leaves. The modules are test doubles.
contract ModePqForward4337And1271Test is UpgradedKit {
    bytes private constant OUT = hex"5eed00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff005eed";

    // ============================================================================================ validateUserOp

    /// @notice The EntryPoint reaches the module: the module's validationData comes back verbatim, the module sees
    /// the original calldata and caller, and the prefund that the module paid stays as the account's deposit.
    function test_PQFWD_validateUserOp_returnsModuleAnswer_modulePrefundStays() public {
        uint256 answer = uint256(block.timestamp + 1 days) << 160;
        StateWordPlan memory p = conformantPlan(abi.encode(answer));
        p.pay = PREFUND;
        (address acct, address module) = _migrated(p);
        PortCall memory pc = validateCall(acct, PREFUND);
        Photo memory before = photo(acct);

        vm.recordLogs();
        expectPropagated(acct, module, pc, 0, false, abi.encode(answer), "validateUserOp");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(reachedLogs(logs, acct, keccak256(pc.data), ENTRYPOINT, 0), 1, "the module saw another call");

        before.balance -= PREFUND;
        before.entryPointBalance += PREFUND;
        before.deposit += PREFUND;
        assertPhoto(acct, before, "validateUserOp");
    }

    /// @notice The account adds no prefund of its own: a module that answers without paying moves no balance.
    function test_PQFWD_validateUserOp_moduleDoesNotPay_noPrefund() public {
        bytes memory answer = abi.encode(uint256(0));
        (address acct, address module) = _migrated(conformantPlan(answer));
        PortCall memory pc = validateCall(acct, PREFUND);
        Photo memory before = photo(acct);
        Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, 0, false, answer, "no payment");
        assertEq(delegateCalls(a), 2, "delegations beyond clone, implementation and module");
        assertPhoto(acct, before, "no payment");
    }

    /// @notice A module that pays and then reverts: the revert data is the module's and the prefund is undone.
    function test_PQFWD_validateUserOp_moduleReverts_revertPropagates_noPrefund() public {
        StateWordPlan memory p = conformantPlan(OUT);
        p.pay = PREFUND;
        p.exitRevert = true;
        (address acct, address module) = _migrated(p);
        PortCall memory pc = validateCall(acct, PREFUND);
        Photo memory before = photo(acct);
        expectPropagated(acct, module, pc, 0, true, OUT, "module reverts");
        assertPhoto(acct, before, "module reverts");
    }

    // ============================================================================================ 4337 execution

    /// @notice The execution selector from the EntryPoint is delegated with the original bytes. The module's
    /// change of a free field stays, and every protected bit is as it was at entry.
    function test_PQFWD_execute4337_delegates_protectedBitsKept() public {
        (address acct, address module) = _migrated(flipPlan(1, OUT));
        uint256 word = stateOf(acct);
        PortCall memory pc = portCall(acct, PORT_EXEC4337);

        vm.recordLogs();
        Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, 0, false, OUT, "execute4337");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(reachedLogs(logs, acct, keccak256(pc.data), ENTRYPOINT, 0), 1, "the module saw another call");
        assertEq(delegateCalls(a), 2, "delegations beyond clone, implementation and module");
        assertEq(stateOf(acct), word ^ 1, "the module's write to a free field did not stay");
        assertEq((stateOf(acct) ^ word) & (GUARD_MASK | MODE_PQ), 0, "a protected bit changed");
        assertTrue(vm.load(acct, bytes32(SIDE_SLOT)) != bytes32(0), "the module's storage write did not stay");
    }

    /// @notice A reverting module: the revert data is the module's and the frame leaves nothing.
    function test_PQFWD_execute4337_moduleReverts_revertPropagates() public {
        StateWordPlan memory p = flipPlan(1, OUT);
        p.exitRevert = true;
        (address acct, address module) = _migrated(p);
        Photo memory before = photo(acct);
        expectPropagated(acct, module, portCall(acct, PORT_EXEC4337), 0, true, OUT, "module reverts");
        assertPhoto(acct, before, "module reverts");
    }

    // ================================================================================== value on the 4337 ports

    /// @notice A positive value on validateUserOp and on the execution selector (spec §5.10, §7.2): the module
    /// runs once with the original bytes, caller and value, its answer comes back and the account keeps the value.
    function test_PQFWD_validateAndExecute4337_withValue_moduleSeesValue_valueCredited() public {
        uint256 value = 7 wei;
        for (uint8 port = PORT_VALIDATE; port <= PORT_EXEC4337; port++) {
            (address acct, address module) = _migrated(conformantPlan(OUT));
            PortCall memory pc = portCall(acct, port);
            Photo memory before = photo(acct);

            vm.recordLogs();
            expectPropagated(acct, module, pc, value, false, OUT, portName(port));
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertEq(
                reachedLogs(logs, acct, keccak256(pc.data), ENTRYPOINT, value),
                1,
                string.concat(portName(port), ": the module did not see the value")
            );
            assertEq(acct.balance, before.balance + value, string.concat(portName(port), ": value not credited"));
        }
    }

    /// @notice A positive value without an admissible module: validateUserOp answers 1, keeps the value and pays
    /// no prefund; the execution selector reverts with NoModule() and the value goes back. No module runs.
    function test_PQFWD_inadmissibleModule_withValue_validateKeepsValue_executeNoModule() public {
        uint256 value = 7 wei;
        address acct = migratedAccount();
        address good = deployModule(conformantPlan(OUT));
        for (uint256 kind = 0; kind < 4; kind++) {
            string memory name = _installInadmissible(acct, good, kind);

            PortCall memory pc = validateCall(acct, PREFUND);
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pc, value);
            Vm.AccountAccess[] memory a = stopDiff();
            assertTrue(ok, string.concat(name, ": validateUserOp with value reverted"));
            assertEq(ret, abi.encode(uint256(1)), string.concat(name, ": validateUserOp with value"));
            assertEq(delegateCalls(a), 1, string.concat(name, ": a DELEGATECALL beyond the clone's"));
            before.balance += value;
            before.entryPointBalance -= value;
            assertPhoto(acct, before, string.concat(name, ": validateUserOp with value"));

            pc = portCall(acct, PORT_EXEC4337);
            before = photo(acct);
            startDiff();
            (ok, ret) = send(acct, pc, value);
            a = stopDiff();
            assertFalse(ok, string.concat(name, ": execute4337 with value succeeded"));
            assertEq(ret, errNoModule(), string.concat(name, ": execute4337 with value"));
            assertEq(delegateCalls(a), 1, string.concat(name, ": a DELEGATECALL beyond the clone's"));
            assertPhoto(acct, before, string.concat(name, ": execute4337 with value"));
        }
    }

    // ================================================================================== through the EntryPoint

    /// @notice A user operation through the real EntryPoint: validation and execution both reach the module.
    function test_PQFWD_handleOps_validationAndExecution_reachTheModule() public {
        expectHandleOpsKept(migratedAccount());
    }

    /// @notice LOCK changed by the module during validation: the EntryPoint rejects the bundle, nothing is left.
    function test_PQFWD_handleOps_lockChangedInValidation_bundleRejected() public {
        expectHandleOpsValidationChanged(migratedAccount());
    }

    /// @notice LOCK changed by the module during execution: the execution frame is undone and recorded as failed.
    function test_PQFWD_handleOps_lockChangedInExecution_executionUndone() public {
        expectHandleOpsExecutionChanged(migratedAccount());
    }

    // ========================================================================================== isValidSignature

    /// @notice By STATICCALL and by CALL at value zero, with LOCK off and with LOCK on, the answer is the module's
    /// word, for the magic value and for the negative value. No write, no log, nothing moves.
    function test_PQFWD_isValidSignature_staticcallAndCall_lockClearAndSet_moduleAnswer() public {
        bytes32[2] memory answers = [MAGIC_WORD, NOT_MAGIC_WORD];
        for (uint256 i = 0; i < 4; i++) {
            (address acct, address module) = _migrated(_silent(answers[i & 1]));
            if (i >= 2) setWord(acct, stateOf(acct) | LOCK);
            _expectSignatureAnswer(acct, module, answers[i & 1]);
        }
    }

    /// @notice A module operation takes LOCK and a called contract reads the account back with a static
    /// isValidSignature: the callback is forwarded while LOCK is on and keeps its answer.
    function test_PQFWD_isValidSignature_staticCallback_whileModuleHoldsLock() public {
        address acct = migratedAccount();
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150)));
        address relay = address(new UpgradedStaticRelay(acct, check));
        _lockedCallback(acct, relay, "", abi.encode(true, abi.encode(MAGIC_WORD)));
    }

    /// @notice The same callback by CALL at value zero, issued from the account while LOCK is on.
    function test_PQFWD_isValidSignature_callCallback_whileModuleHoldsLock() public {
        address acct = migratedAccount();
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150)));
        _lockedCallback(acct, acct, check, abi.encode(MAGIC_WORD));
    }

    /// @notice A module that writes under STATICCALL halts: the call reverts with no data and nothing persists.
    function test_PQFWD_isValidSignature_staticcall_writingModule_reverts_nothingPersists() public {
        StateWordPlan memory p = flipPlan(LOCK, abi.encode(MAGIC_WORD));
        p.log = false;
        (address acct, address module) = _migrated(p);
        bytes memory data = portCall(acct, PORT_1271).data;
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = acct.staticcall{gas: HALT_GAS}(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertFalse(ok, "a writing module answered under STATICCALL");
        assertEq(ret, bytes(""), "revert data of a halted module");
        assertEq(delegateCallsTo(a, module), 1, "the module did not run exactly once");
        assertPhoto(acct, before, "writing module under STATICCALL");
    }

    /// @notice isValidSignature is nonpayable: a positive value reverts at the dispatch with no data, before the
    /// state word is read, with LOCK off and with LOCK on. The module is not reached.
    function test_PQFWD_isValidSignature_withValue_revertsAtDispatch_moduleNotReached() public {
        (address acct,) = _migrated(conformantPlan(abi.encode(MAGIC_WORD)));
        bytes memory data = portCall(acct, PORT_1271).data;
        for (uint256 i = 0; i < 2; i++) {
            if (i == 1) setWord(acct, stateOf(acct) | LOCK);
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = callRaw(acct, 1, data);
            Vm.AccountAccess[] memory a = stopDiff();
            assertFalse(ok, "isValidSignature accepted value");
            assertEq(ret, bytes(""), "revert data of the nonpayable dispatch");
            assertEq(delegateCalls(a), 1, "a DELEGATECALL beyond the clone's");
            assertEq(storageAccesses(a, acct), 0, "the function body was reached");
            assertPhoto(acct, before, "isValidSignature with value");
        }
    }

    // ====================================================================================== inadmissible modules

    /// @notice No module, an address without code, or a code hash that differs: validateUserOp answers 1, pays no
    /// prefund and delegates to nothing.
    function test_PQFWD_inadmissibleModule_validateUserOp_givesOne_noPrefund() public {
        address acct = migratedAccount();
        StateWordPlan memory p = conformantPlan(abi.encode(uint256(0)));
        p.pay = PREFUND;
        address good = deployModule(p);
        for (uint256 kind = 0; kind < 4; kind++) {
            string memory name = _installInadmissible(acct, good, kind);
            _closed(acct, validateCall(acct, PREFUND), true, abi.encode(uint256(1)), name);
        }
    }

    /// @notice The same module pairs on the execution selector: NoModule(), no delegation.
    function test_PQFWD_inadmissibleModule_execute4337_NoModule() public {
        address acct = migratedAccount();
        address good = deployModule(conformantPlan(OUT));
        for (uint256 kind = 0; kind < 4; kind++) {
            string memory name = _installInadmissible(acct, good, kind);
            _closed(acct, portCall(acct, PORT_EXEC4337), false, errNoModule(), name);
        }
    }

    /// @notice The same module pairs on isValidSignature, by STATICCALL and by CALL, with LOCK off and with LOCK
    /// on: the negative word, no revert, no delegation.
    function test_PQFWD_inadmissibleModule_isValidSignature_negativeWord_lockClearAndSet() public {
        address acct = migratedAccount();
        address good = deployModule(_silent(MAGIC_WORD));
        bytes memory negative = abi.encode(NOT_MAGIC_WORD);
        for (uint256 i = 0; i < 8; i++) {
            if (i == 4) setWord(acct, stateOf(acct) | LOCK);
            string memory name = _installInadmissible(acct, good, i % 4);
            PortCall memory pc = portCall(acct, PORT_1271);
            _closedStatic(acct, pc.data, true, negative, name);
            _closed(acct, pc, true, negative, name);
        }
    }

    // ======================================================================= protected bits changed by the module

    /// @notice A module that sets LOCK, clears MODE_PQ or sets UPGRADED during validateUserOp: BadState(), the
    /// module's writes undone, no prefund left with the EntryPoint.
    function test_PQFWD_guard_validateUserOp_lockSet_modePqCleared_upgradedSet_BadState() public {
        _refused(PORT_VALIDATE, false, LOCK, "validateUserOp: LOCK 0->1");
        _refused(PORT_VALIDATE, false, MODE_PQ, "validateUserOp: MODE_PQ 1->0");
        _refused(PORT_VALIDATE, false, UPGRADED, "validateUserOp: UPGRADED 0->1");
    }

    /// @notice The same three changes during the 4337 execution.
    function test_PQFWD_guard_execute4337_lockSet_modePqCleared_upgradedSet_BadState() public {
        _refused(PORT_EXEC4337, false, LOCK, "execute4337: LOCK 0->1");
        _refused(PORT_EXEC4337, false, MODE_PQ, "execute4337: MODE_PQ 1->0");
        _refused(PORT_EXEC4337, false, UPGRADED, "execute4337: UPGRADED 0->1");
    }

    /// @notice The same three changes during a non-static isValidSignature that starts with LOCK off.
    function test_PQFWD_guard_isValidSignatureByCall_lockClearAtEntry_BadState() public {
        _refused(PORT_1271, false, LOCK, "isValidSignature: LOCK 0->1");
        _refused(PORT_1271, false, MODE_PQ, "isValidSignature: MODE_PQ 1->0");
        _refused(PORT_1271, false, UPGRADED, "isValidSignature: UPGRADED 0->1");
    }

    /// @notice A non-static isValidSignature that starts with LOCK on: releasing LOCK, clearing MODE_PQ or setting
    /// UPGRADED is BadState().
    function test_PQFWD_guard_isValidSignatureByCall_lockSetAtEntry_BadState() public {
        _refused(PORT_1271, true, LOCK, "isValidSignature under LOCK: LOCK 1->0");
        _refused(PORT_1271, true, MODE_PQ, "isValidSignature under LOCK: MODE_PQ 1->0");
        _refused(PORT_1271, true, UPGRADED, "isValidSignature under LOCK: UPGRADED 0->1");
    }

    /// @notice Every bit of the protected mask (bits 57 to 63), on each of the three forwarded ports.
    function test_PQFWD_guard_everyProtectedBit_everyForwardedPort_BadState() public {
        for (uint8 port = PORT_VALIDATE; port <= PORT_1271; port++) {
            for (uint256 bit = 57; bit < 64; bit++) {
                _refused(port, false, 1 << bit, string.concat(portName(port), ": bit ", vm.toString(bit)));
            }
        }
    }

    // ============================================================================= what stays with the core

    /// @notice With an admissible module installed, the nine other compact selectors are served by the core, from
    /// any caller and from the EntryPoint: an arbitrary body is rejected and the module never runs.
    function test_PQFWD_coreSelectors_stayWithTheCore_moduleNotReached() public {
        (address acct, address module) = _migrated(conformantPlan(OUT));
        bytes4[9] memory sels = _coreSelectors();
        for (uint256 i = 0; i < 18; i++) {
            address from = i < 9 ? address(this) : ENTRYPOINT;
            PortCall memory pc = PortCall(from, abi.encodePacked(sels[i % 9], randBytes(60 + i)));
            _expectCoreRejects(acct, module, pc);
        }
    }

    /// @notice decodeValidation in modes 1 and 2 keeps reverting with BadState() after MIGRA, by STATICCALL and by
    /// CALL, with LOCK off and with LOCK on. The module is not reached.
    function test_PQFWD_decodeValidation_modes1And2_BadState_moduleNotReached() public {
        (address acct,) = _migrated(_silent(MAGIC_WORD));
        for (uint256 i = 0; i < 4; i++) {
            if (i == 2) setWord(acct, stateOf(acct) | LOCK);
            uint8 mode = uint8(1 + (i & 1));
            bytes memory sig = randBytes(150);
            bytes memory data = abi.encodeCall(IGlauxAccount.decodeValidation, (mode, bytes(""), sig, nextWord()));
            _closedStatic(acct, data, false, errBadState(), "decodeValidation by STATICCALL");
            _closed(acct, PortCall(address(this), data), false, errBadState(), "decodeValidation by CALL");
        }
    }

    /// @notice With MODE_PQ and UPGRADED both off the three ports read no module slot and reach no module, even
    /// when a module pair is present in storage.
    /// @dev Forced in fixture: no operation writes a module pair before MIGRA.
    function test_PQFWD_modePqClear_portsReadNoModuleSlot_moduleNotReached() public {
        (address acct,) = reachableAnchoredClone();
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 1);
        for (uint8 port = PORT_VALIDATE; port <= PORT_1271; port++) {
            PortCall memory pc = portCall(acct, port);
            startDiff();
            send(acct, pc, 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(delegateCallsTo(a, module), 0, string.concat(portName(port), ": the module was reached"));
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(portName(port), ": a module slot was read"));
        }
    }

    // ============================================================== caller and state limits, admissible module

    /// @notice A caller other than the EntryPoint, the account itself included: validateUserOp answers 1 with no
    /// prefund and the execution selector is BadState(). No module slot is read and the module does not run.
    function test_PQFWD_foreignCaller_validateGivesOne_executeBadState_moduleNotReached() public {
        (address acct,) = _migrated(_silent(MAGIC_WORD));
        address[4] memory callers = [CALLER, address(this), acct, SENDER_CREATOR];
        for (uint256 i = 0; i < callers.length; i++) {
            _closedPorts(acct, callers[i], "foreign caller");
        }
    }

    /// @notice With LOCK on, the EntryPoint gets 1 from validateUserOp and BadState() from the execution selector.
    function test_PQFWD_lockSet_validateGivesOne_executeBadState_moduleNotReached() public {
        (address acct,) = _migrated(_silent(MAGIC_WORD));
        setWord(acct, stateOf(acct) | LOCK);
        _closedPorts(acct, ENTRYPOINT, "LOCK on");
    }

    /// @notice Without ANCHORED, with LOCK off and with LOCK on: validateUserOp answers 1, the execution selector
    /// is BadState() and isValidSignature answers the negative word by STATICCALL and by CALL.
    /// @dev Forced in fixture: MODE_PQ without ANCHORED is not reachable.
    function test_PQFWD_notAnchored_threePortsClosed_moduleNotReached() public {
        bytes memory negative = abi.encode(NOT_MAGIC_WORD);
        for (uint256 i = 0; i < 2; i++) {
            (address acct,) = _migrated(_silent(MAGIC_WORD));
            setWord(acct, (stateOf(acct) & ~ANCHORED) | (i == 1 ? LOCK : 0));
            _closedPorts(acct, ENTRYPOINT, "not anchored");
            PortCall memory pc = portCall(acct, PORT_1271);
            Vm.AccountAccess[] memory a = _closedStatic(acct, pc.data, true, negative, "not anchored, STATICCALL");
            assertEq(moduleSlotAccesses(a, acct), 0, "isValidSignature by STATICCALL read a module slot");
            a = _closed(acct, pc, true, negative, "not anchored, CALL");
            assertEq(moduleSlotAccesses(a, acct), 0, "isValidSignature by CALL read a module slot");
        }
    }

    // ==================================================================================================== helpers

    /// @dev An account in the state that a MIGRA leaves, with a module built from `p` installed at epoch 1.
    function _migrated(StateWordPlan memory p) private returns (address acct, address module) {
        acct = migratedAccount();
        module = deployModule(p);
        installModule(acct, module, 1);
    }

    /// @dev A module that only returns `word`: no log and no write, so it is legal under STATICCALL.
    function _silent(bytes32 word) private pure returns (StateWordPlan memory p) {
        p.out = abi.encode(word);
    }

    /// @dev Every compact selector of the core except the 4337 execution selector.
    function _coreSelectors() private pure returns (bytes4[9] memory s) {
        s[0] = SEL_SPEND;
        s[1] = SEL_UPDATE_SPEND;
        s[2] = SEL_CONFIG;
        s[3] = SEL_PQ_CERT;
        s[4] = SEL_MIGRA;
        s[5] = SEL_PQ_SPEND;
        s[6] = SEL_PQ_MODULE;
        s[7] = SEL_PUBLISH;
        s[8] = SEL_INIT;
    }

    /// @dev The four inadmissible shapes of the module pair.
    function _installInadmissible(address acct, address good, uint256 kind) private returns (string memory) {
        if (kind == 0) {
            _storePair(acct, address(0), 0, bytes32(0));
            return "null module";
        }
        if (kind == 1) {
            // A never-touched address: EXTCODEHASH is zero and so is the stored hash. Only the code check stops it.
            _storePair(acct, address(uint160(0xD00D)), 1, bytes32(0));
            return "address never touched";
        }
        if (kind == 2) {
            // An existing account without code: EXTCODEHASH is keccak256("") and so is the stored hash.
            address empty = address(uint160(0xD00F));
            vm.deal(empty, 1);
            _storePair(acct, empty, 1, keccak256(""));
            return "existing account without code";
        }
        _storePair(acct, good, 1, bytes32(uint256(good.codehash) ^ 1));
        return "code hash differs";
    }

    function _storePair(address acct, address module, uint32 epoch, bytes32 hash) private {
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(module)) | (uint256(epoch) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), hash);
    }

    /// @dev By STATICCALL, then by CALL at value zero from another caller: the module's word, one delegation to
    /// the module, no storage write, no log, nothing changed.
    function _expectSignatureAnswer(address acct, address module, bytes32 word) private {
        PortCall memory pc = portCall(acct, PORT_1271);
        pc.from = CALLER;
        Photo memory before = photo(acct);

        startDiff();
        (bool ok, bytes memory ret) = staticRaw(acct, pc.data);
        Vm.AccountAccess[] memory a = stopDiff();
        if (!ok || keccak256(ret) != keccak256(abi.encode(word))) _logObserved("STATICCALL", ok, ret);
        assertTrue(ok, "isValidSignature by STATICCALL reverted");
        assertEq(ret, abi.encode(word), "isValidSignature by STATICCALL: not the module's word");
        assertEq(delegateCallsTo(a, module), 1, "isValidSignature by STATICCALL: module not reached once");
        assertEq(countWrites(a, acct, true), 0, "isValidSignature by STATICCALL: storage write");

        vm.recordLogs();
        a = expectPropagated(acct, module, pc, 0, false, abi.encode(word), "isValidSignature by CALL");
        assertNoLogs(vm.getRecordedLogs());
        assertEq(delegateCalls(a), 2, "delegations beyond clone, implementation and module");
        assertEq(countWrites(a, acct, true), 0, "isValidSignature by CALL: storage write");
        assertPhoto(acct, before, "isValidSignature");
    }

    /// @dev A module reached through the unknown branch takes LOCK, calls `target` with `data`, releases LOCK and
    /// returns what `target` returned. The same module answers the magic value to isValidSignature.
    function _lockedCallback(address acct, address target, bytes memory data, bytes memory expected) private {
        StateWordPlan memory p = flipPlan(1, "");
        p.quiet = true;
        p.quietSelector = IGlauxAccount.isValidSignature.selector;
        p.quietOut = abi.encode(MAGIC_WORD);
        p.tempXor = LOCK;
        p.callTarget = target;
        p.callData = data;
        p.relay = true;
        address module = deployModule(p);
        installModule(acct, module, 1);

        uint256 word = stateOf(acct);
        PortCall memory pc = portCall(acct, PORT_UNKNOWN);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (!ok || keccak256(ret) != keccak256(expected)) _logObserved("callback under LOCK", ok, ret);
        assertTrue(ok, "the outer operation of the module failed");
        assertEq(ret, expected, "the callback did not keep its answer");
        assertEq(delegateCallsTo(a, module), 2, "module frames: the operation and the callback");
        assertEq(slotWrites(a, acct, STATE_SLOT), 2, "state writes: LOCK taken, LOCK released");
        assertEq(stateOf(acct), word ^ 1, "final word: LOCK off and the module's free-field change");
    }

    /// @dev A module that changes the bits of `mask` in the state word is refused at the return from the
    /// delegation: BadState(), the module's writes undone and, for validateUserOp, its prefund undone.
    function _refused(uint8 port, bool lockAtEntry, uint256 mask, string memory tag) private {
        StateWordPlan memory p = flipPlan(mask, OUT);
        if (port == PORT_VALIDATE) p.pay = PREFUND;
        (address acct, address module) = _migrated(p);
        if (lockAtEntry) setWord(acct, stateOf(acct) | LOCK);
        PortCall memory pc = port == PORT_VALIDATE ? validateCall(acct, PREFUND) : portCall(acct, port);
        expectGuardBadState(acct, module, pc, tag);
    }

    /// @dev The core rejects the call, the module does not run, the account emits nothing and nothing changes.
    function _expectCoreRejects(address acct, address module, PortCall memory pc) private {
        Photo memory before = photo(acct);
        vm.recordLogs();
        startDiff();
        (bool ok,) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogsFrom(vm.getRecordedLogs(), acct);
        assertFalse(ok, "the core accepted an arbitrary body");
        assertEq(delegateCallsTo(a, module), 0, "a core selector reached the module");
        assertPhoto(acct, before, "core selector");
    }

    /// @dev validateUserOp from `from` with a prefund asked answers 1 and the execution selector from `from` is
    /// BadState(). Neither reads a module slot.
    function _closedPorts(address acct, address from, string memory tag) private {
        PortCall memory pc = validateCall(acct, PREFUND);
        pc.from = from;
        Vm.AccountAccess[] memory a = _closed(acct, pc, true, abi.encode(uint256(1)), tag);
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": validateUserOp read a module slot"));

        pc = portCall(acct, PORT_EXEC4337);
        pc.from = from;
        a = _closed(acct, pc, false, errBadState(), tag);
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": execute4337 read a module slot"));
    }

    /// @dev A call at value zero that no module sees: the outcome and the bytes are the account's own, the only
    /// DELEGATECALL is the clone's, no storage is written and nothing changes.
    function _closed(address acct, PortCall memory pc, bool succeeds, bytes memory out, string memory tag)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        a = stopDiff();
        if (ok != succeeds || keccak256(ret) != keccak256(out)) _logObserved(tag, ok, ret);
        assertEq(ok, succeeds, string.concat(tag, ": outcome"));
        assertEq(ret, out, string.concat(tag, ": returndata"));
        assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
        assertPhoto(acct, before, tag);
    }

    /// @dev The same by STATICCALL.
    function _closedStatic(address acct, bytes memory data, bool succeeds, bytes memory out, string memory tag)
        private
        returns (Vm.AccountAccess[] memory a)
    {
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = staticRaw(acct, data);
        a = stopDiff();
        if (ok != succeeds || keccak256(ret) != keccak256(out)) _logObserved(tag, ok, ret);
        assertEq(ok, succeeds, string.concat(tag, ": outcome"));
        assertEq(ret, out, string.concat(tag, ": returndata"));
        assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
        assertPhoto(acct, before, tag);
    }
}
