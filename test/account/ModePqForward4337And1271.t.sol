// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {ECall, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {PortsForceModePq, PortsProbe} from "./EconomicPortsKit.sol";
import {UpgradedKit, UpgradedStaticRelay, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice A test module of the post-MIGRA ports (spec §6.5, §7.2) that executes a 4337 batch only when it validated
/// that same operation itself. Its validateUserOp accepts an operation whose signature is the module's own token and
/// leaves a ticket for the hash of the operation's callData; its execution selector consumes that ticket before its
/// call and reverts with BadAuth() when there is none.
/// @dev Runs by DELEGATECALL in the account's frame: the ticket lives in the account's transient storage, at a slot
/// derived from a dedicated tag and the callData hash, so it lasts from the validation phase of a bundle to its
/// execution phase and no longer. The execution selector is a module selector, which the core forwards through its
/// unknown branch; SEL_EXEC4337 is closed after MIGRA and never reaches a module. The execution payload is the
/// module's own: execSelector || abi.encode(to, value, data). The state word is never touched.
contract BoundExecModule {
    bytes32 private constant TICKET_TAG = keccak256("glaux.test.boundExecModule.ticket");

    bytes32 private immutable TOKEN_HASH;
    bytes4 private immutable EXEC_SELECTOR;

    error BadAuth();

    constructor(bytes memory token, bytes4 execSelector) {
        TOKEN_HASH = keccak256(token);
        EXEC_SELECTOR = execSelector;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external
        payable
        returns (uint256)
    {
        if (keccak256(op.signature) != TOKEN_HASH) return 1;
        if (missingAccountFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            if (!paid) return 1;
        }
        bytes32 slot = _ticketSlot(keccak256(op.callData));
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        return 0;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sig != EXEC_SELECTOR) revert BadAuth();
        bytes32 slot = _ticketSlot(keccak256(data));
        uint256 ticket;
        assembly ("memory-safe") {
            ticket := tload(slot)
        }
        if (ticket == 0) revert BadAuth();
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
        (address to, uint256 value, bytes memory callData) = abi.decode(data[4:], (address, uint256, bytes));
        (bool ok, bytes memory ret) = to.call{value: value}(callData);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return "";
    }

    function _ticketSlot(bytes32 callDataHash) private pure returns (bytes32) {
        return keccak256(abi.encode(TICKET_TAG, callDataHash));
    }
}

/// @notice A declared fixture, not a path of the account: when called, it leaves its caller in the shape that a
/// MIGRA with a non-zero module leaves (spec §7.8): MODE_PQ on in the state word, and the module pair with epoch 1
/// and the current code hash of the module. It stands for "a MIGRA was executed earlier in this bundle" without SLH
/// keys, so that the forwarding of the following operation can be observed alone.
contract ForceMigraWithModule {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 private constant MODE_PQ = 1 << 56;

    address private immutable MODULE;

    constructor(address module) {
        MODULE = module;
    }

    fallback() external {
        uint256 st = uint256(VM.load(msg.sender, bytes32(STATE_SLOT)));
        VM.store(msg.sender, bytes32(STATE_SLOT), bytes32(st | MODE_PQ));
        if (VM.load(msg.sender, bytes32(PQ_ROOT_SLOT)) == bytes32(0)) {
            VM.store(msg.sender, bytes32(PQ_ROOT_SLOT), keccak256("glaux.test.forcedMigra.pqRoot"));
        }
        VM.store(msg.sender, bytes32(MODULE_SLOT), bytes32(uint256(uint160(MODULE)) | (uint256(1) << 160)));
        VM.store(msg.sender, bytes32(MODULE_HASH_SLOT), MODULE.codehash);
    }
}

/// @dev Expose the immediate caller and calldata verbatim on either outcome of ERC-1271.
contract SignatureRelayProbe {
    fallback(bytes calldata data) external returns (bytes memory) {
        bytes memory result = abi.encodePacked(msg.sender, data);
        if (abi.decode(data[4:], (bytes32)) != bytes32(0)) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
        return result;
    }
}

/// @notice Selective forwarding after MIGRA while UPGRADED is off (spec §5.10, §6.5, §7.2, §7.3). Three ports reach
/// an admissible module (code present, code hash equal to MODULE_HASH_SLOT):
/// - validateUserOp, only from the EntryPoint, on an anchored account with LOCK off;
/// - a module selector (the unknown branch), on an anchored account with LOCK off, with or without value;
/// - isValidSignature, on an anchored account at value zero, with LOCK off or on, via the static CHECKS relay.
/// SEL_EXEC4337 is not a forwarded port: after MIGRA it is refused with BadState() before any module lookup, so the
/// ERC-4337 execution of a migrated account reaches the module through a module selector. Every forward ends with the
/// comparison of the protected state bits. Without an admissible module the three ports answer 1, NoModule() and
/// 0xffffffff. Every other core selector and decodeValidation stay with the core. v0.6.0: validateUserOp forwards only
/// when its callData does not start with SEL_EXEC4337, and the static relay appends the sender to the calldata that it
/// re-enters with; an inadmissible module answers from one core frame, without the relay.
/// @dev Forged states. Each account is "forced in fixture": the state word and the module pair are written with
/// vm.store, in the shape that a MIGRA with a non-zero module leaves. The modules are test doubles. The bundle tests
/// start from a real birth and sign their operations with the curve keys of that birth; only the MIGRA inside the
/// first batch is a declared fixture.
contract ModePqForward4337And1271Test is UpgradedKit {
    bytes private constant OUT = hex"5eed00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff005eed";

    /// @dev Gas limits of the bundle operations. Fees are zero, so no prefund is due.
    uint256 private constant BUNDLE_VERIFICATION_GAS = 3_000_000;
    uint256 private constant BUNDLE_CALL_GAS = 8_000_000;
    /// @dev Signed minCallGas of each CALL of a curve batch: enough for a probe record or a fixture write.
    uint32 private constant BUNDLE_MIN_CALL_GAS = 300_000;
    bytes4 private constant TAG_A = 0xa0000001;
    bytes4 private constant TAG_B = 0xb0000002;
    bytes4 private constant TAG_C = 0xc0000003;
    /// @dev The signature that BoundExecModule accepts in its own validateUserOp.
    bytes private constant MODULE_TOKEN = hex"b0de0000000000000000000000000000000000000000000000000000000000b0de";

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

    /// @notice SEL_EXEC4337 from the EntryPoint is closed after MIGRA (spec §7.2): BadState() before any module
    /// lookup, and the module never runs. The ERC-4337 execution of a migrated account reaches the module through a
    /// module selector instead: the unknown branch delegates with the original bytes, the module's nonce step stays,
    /// and every protected bit is as it was at entry.
    function test_PQFWD_execute4337_closed_unknownSelectorDelegates_protectedBitsKept() public {
        (address acct, address module) = _migrated(bumpPlan(OUT));
        expectExec4337Closed(acct, module, "execute4337");

        uint256 word = stateOf(acct);
        PortCall memory pc = portCall(acct, PORT_UNKNOWN);
        vm.recordLogs();
        Vm.AccountAccess[] memory a = expectPropagated(acct, module, pc, 0, false, OUT, "unknown selector");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(reachedLogs(logs, acct, keccak256(pc.data), pc.from, 0), 1, "the module saw another call");
        assertEq(delegateCalls(a), 2, "delegations beyond clone, implementation and module");
        assertEq(stateOf(acct), word + 1, "the module's nonce step did not stay");
        assertEq((stateOf(acct) ^ word) & (GUARD_MASK | MODE_PQ), 0, "a protected bit changed");
        assertTrue(vm.load(acct, bytes32(SIDE_SLOT)) != bytes32(0), "the module's storage write did not stay");
    }

    /// @notice A reverting module: SEL_EXEC4337 never reaches it (BadState()). Through a module selector its revert
    /// data comes back verbatim and the frame leaves nothing.
    function test_PQFWD_execute4337_closed_unknownSelectorModuleReverts_revertPropagates() public {
        StateWordPlan memory p = bumpPlan(OUT);
        p.exitRevert = true;
        (address acct, address module) = _migrated(p);
        expectExec4337Closed(acct, module, "execute4337, reverting module");
        Photo memory before = photo(acct);
        expectPropagated(acct, module, portCall(acct, PORT_UNKNOWN), 0, true, OUT, "module reverts");
        assertPhoto(acct, before, "module reverts");
    }

    // ================================================================================== value on the 4337 ports

    /// @notice A positive value on validateUserOp and on a module selector (spec §5.10, §7.2): the module runs once
    /// with the original bytes, caller and value, its answer comes back and the account keeps the value. The same
    /// value on SEL_EXEC4337 is refused with BadState() before any module lookup, and the value goes back.
    function test_PQFWD_validateAndUnknown_withValue_moduleSeesValue_valueCredited_execute4337Closed() public {
        uint256 value = 7 wei;
        uint8[2] memory ports = [PORT_VALIDATE, PORT_UNKNOWN];
        for (uint256 i = 0; i < ports.length; i++) {
            (address acct, address module) = _migrated(conformantPlan(OUT));
            PortCall memory pc = portCall(acct, ports[i]);
            string memory name = portName(ports[i]);
            Photo memory before = photo(acct);

            vm.recordLogs();
            expectPropagated(acct, module, pc, value, false, OUT, name);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertEq(
                reachedLogs(logs, acct, keccak256(pc.data), pc.from, value),
                1,
                string.concat(name, ": the module did not see the value")
            );
            assertEq(acct.balance, before.balance + value, string.concat(name, ": value not credited"));
        }
        (address closedAcct, address closedModule) = _migrated(conformantPlan(OUT));
        _exec4337Refused(closedAcct, closedModule, ENTRYPOINT, value, "execute4337 with value");
    }

    /// @notice A positive value without an admissible module: validateUserOp answers 1, keeps the value and pays
    /// no prefund; a module selector reverts with NoModule() and the value goes back; SEL_EXEC4337 is BadState()
    /// before any module lookup and the value goes back. No module runs.
    function test_PQFWD_inadmissibleModule_withValue_validateKeepsValue_unknownNoModule_execute4337Closed() public {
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

            pc = portCall(acct, PORT_UNKNOWN);
            before = photo(acct);
            startDiff();
            (ok, ret) = send(acct, pc, value);
            a = stopDiff();
            assertFalse(ok, string.concat(name, ": unknown selector with value succeeded"));
            assertEq(ret, errNoModule(), string.concat(name, ": unknown selector with value"));
            assertEq(delegateCalls(a), 1, string.concat(name, ": a DELEGATECALL beyond the clone's"));
            assertPhoto(acct, before, string.concat(name, ": unknown selector with value"));

            _exec4337Refused(acct, good, ENTRYPOINT, value, string.concat(name, ": execute4337 with value"));
        }
    }

    /// @notice A positive value on the execution selector from the EntryPoint, with LOCK on or without ANCHORED, with
    /// and without an admissible module: BadState(), never NoModule(). The state guards of spec §7.2 come before the
    /// module lookup, so no module slot is read, no module runs and the value goes back.
    /// @dev Forced in fixture: MODE_PQ with LOCK on outside a spend, and MODE_PQ without ANCHORED, are not reachable.
    function test_PQFWD_execute4337_withValue_lockOrUnanchored_BadStateBeforeNoModule() public {
        uint256 value = 7 wei;
        for (uint256 i = 0; i < 4; i++) {
            bool locked = i < 2;
            bool withModule = (i & 1) == 0;
            address acct;
            address module;
            if (withModule) (acct, module) = _migrated(conformantPlan(OUT));
            else acct = migratedAccount();
            uint256 st = stateOf(acct);
            setWord(acct, locked ? st | LOCK : st & ~ANCHORED);
            string memory tag =
                string.concat(locked ? "LOCK on" : "not anchored", withModule ? ", admissible module" : ", no module");

            PortCall memory pc = portCall(acct, PORT_EXEC4337);
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pc, value);
            Vm.AccountAccess[] memory a = stopDiff();
            if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved(tag, ok, ret);
            assertFalse(ok, string.concat(tag, ": execute4337 with value succeeded"));
            assertEq(ret, errBadState(), string.concat(tag, ": revert data is not BadState()"));
            assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
            if (withModule) assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": the module was reached"));
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": a module slot was read"));
            assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
            assertPhoto(acct, before, tag);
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

    // ===================================================================== MIGRA earlier in the same bundle

    /// @notice Bundle ordering without a module (spec §7.2, §11.3): the EntryPoint validates two curve operations of
    /// an anchored account with MODE_PQ off, then executes them. The first batch leaves the account in the state of a
    /// MIGRA with the null module pair; the second operation, whose curve validation passed before that, reverts with
    /// BadState() at the state guard of SEL_EXEC4337, before any module lookup, and its batch never runs.
    /// @dev Forced in fixture: the MIGRA of the first batch is stood for by PortsForceModePq, which turns MODE_PQ on
    /// and leaves the module pair at zero, as a MIGRA with (address(0), bytes32(0)) writes it.
    function test_PQFWD_handleOps_intraBundleMigra_noModule_secondOpRevertsBadState() public {
        BBirth memory b = _curveAccount(0xb0a1);
        PortsProbe probe = new PortsProbe();
        PortsForceModePq migra = new PortsForceModePq();
        PackedUserOperation memory opA = _curveOp(b, 0, _batch2(_probeCall(probe, TAG_A), _bareCall(address(migra))));
        PackedUserOperation memory opB = _curveOp(b, 1, _batch1(_probeCall(probe, TAG_B)));

        Bundle memory r = _bundle(_ops2(opA, opB));
        _assertValidatedThenExecuted(r.diff, b.acct, 2, SEL_EXEC4337);
        _assertOutcome(r, opA, true, "", "first operation");
        _assertOutcome(r, opB, false, errBadState(), "second operation");
        assertEq(moduleSlotAccesses(r.diff, b.acct), 0, "a module slot was read in the bundle");

        assertEq(_hits(probe, TAG_A), 1, "the first batch did not run");
        assertEq(_hits(probe, TAG_B), 0, "the second batch ran");
        assertEq(_targetCalls(r.diff, address(probe), TAG_B), 0, "a CALL of the second batch was issued");
        assertEq(stateOf(b.acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED | MODE_PQ, "account flags");
        assertEq(moduleWordOf(b.acct), 0, "module word after the bundle");
        assertEq(moduleHashOf(b.acct), bytes32(0), "module hash after the bundle");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 2, "EntryPoint nonce");
    }

    /// @notice Bundle ordering with a module (spec §6.4, §7.2, §11.3): the same bundle, but the first batch also
    /// installs an admissible module. The second operation's curve-validated execution is refused by the core with
    /// BadState() before any module lookup: the module, which did not validate it, is never reached, and the batch
    /// never runs. Positive control: a later operation that the module validates itself, executed through a module
    /// selector, is executed by the module.
    /// @dev Forced in fixture: the MIGRA of the first batch is stood for by ForceMigraWithModule.
    function test_PQFWD_handleOps_intraBundleMigra_withModule_secondOpBadState_moduleNotReached() public {
        BBirth memory b = _curveAccount(0xb0a2);
        PortsProbe probe = new PortsProbe();
        address module = address(new BoundExecModule(MODULE_TOKEN, UNKNOWN_SEL));
        ForceMigraWithModule migra = new ForceMigraWithModule(module);
        PackedUserOperation memory opA = _curveOp(b, 0, _batch2(_probeCall(probe, TAG_A), _bareCall(address(migra))));
        PackedUserOperation memory opB = _curveOp(b, 1, _batch1(_probeCall(probe, TAG_B)));

        Bundle memory r = _bundle(_ops2(opA, opB));
        _assertValidatedThenExecuted(r.diff, b.acct, 2, SEL_EXEC4337);
        _assertOutcome(r, opA, true, "", "first operation");
        _assertOutcome(r, opB, false, errBadState(), "second operation");
        assertEq(delegateCallsTo(r.diff, module), 0, "the module ran in the bundle");

        assertEq(_hits(probe, TAG_A), 1, "the first batch did not run");
        assertEq(_hits(probe, TAG_B), 0, "the second batch ran");
        assertEq(_targetCalls(r.diff, address(probe), TAG_B), 0, "a CALL of the second batch was issued");
        assertEq(stateOf(b.acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED | MODE_PQ, "account flags");
        assertEq(moduleWordOf(b.acct), uint256(uint160(module)) | (uint256(1) << 160), "module word after the bundle");
        assertEq(moduleHashOf(b.acct), module.codehash, "module hash after the bundle");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 2, "EntryPoint nonce after the bundle");

        PackedUserOperation memory opC = _moduleOp(b.acct, 2, address(probe), abi.encodePacked(TAG_C));
        r = _bundle(_ops1(opC));
        _assertValidatedThenExecuted(r.diff, b.acct, 1, UNKNOWN_SEL);
        _assertOutcome(r, opC, true, "", "module operation");
        assertEq(delegateCallsTo(r.diff, module), 2, "module frames: validation and execution");
        assertEq(_hits(probe, TAG_C), 1, "the module did not execute its call");
        assertEq(probe.hit(probe.count() - 1).caller, b.acct, "caller of the module's call");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(b.acct, 0), 3, "EntryPoint nonce after the control");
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

    function test_PQFWD_isValidSignature_relayPreservesCallerAndRawOutcome() public {
        address acct = migratedAccount();
        address module = address(new SignatureRelayProbe());
        installModule(acct, module, 1);
        for (uint256 i; i < 2; ++i) {
            if (i == 1) setWord(acct, stateOf(acct) | LOCK);
            _expectSignatureEcho(acct, module, false);
            _expectSignatureEcho(acct, module, true);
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

    /// @notice The same callback, but the module leaves LOCK on at the end of its frame: the comparison at the return
    /// refuses the frame with BadState() (spec §5.10) after both module frames ran, and nothing is left.
    function test_PQFWD_isValidSignature_callCallback_moduleKeepsLock_BadState() public {
        address acct = migratedAccount();
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150)));
        StateWordPlan memory p = _callbackPlan(acct, check);
        p.finalXor = LOCK;
        address module = deployModule(p);
        installModule(acct, module, 1);

        Photo memory before = photo(acct);
        PortCall memory pc = portCall(acct, PORT_UNKNOWN);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved("LOCK kept", ok, ret);
        assertFalse(ok, "a module frame that left LOCK on was accepted");
        assertEq(ret, errBadState(), "revert data is not BadState()");
        assertEq(delegateCallsTo(a, module), 2, "module frames: the operation and the callback");
        assertPhoto(acct, before, "LOCK kept");
    }

    /// @notice A write attempt halts the relayed frame for either outer call type.
    function test_PQFWD_isValidSignature_writingModule_reverts_nothingPersists() public {
        _expectSignatureWriteFault(false, LOCK, "write with LOCK clear");
        _expectSignatureWriteFault(true, LOCK, "write with LOCK set");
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

    /// @notice The same module pairs on a module selector: NoModule(), no delegation. On SEL_EXEC4337: BadState()
    /// before any module lookup, and no module slot is read.
    function test_PQFWD_inadmissibleModule_unknownNoModule_execute4337BadState() public {
        address acct = migratedAccount();
        address good = deployModule(conformantPlan(OUT));
        for (uint256 kind = 0; kind < 4; kind++) {
            string memory name = _installInadmissible(acct, good, kind);
            _closed(acct, portCall(acct, PORT_UNKNOWN), false, errNoModule(), name);
            Vm.AccountAccess[] memory a = _closed(acct, portCall(acct, PORT_EXEC4337), false, errBadState(), name);
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(name, ": execute4337 read a module slot"));
        }
    }

    /// @notice The same module pairs on isValidSignature, by STATICCALL and by CALL, with LOCK off and with LOCK
    /// on: the negative word straight from the core (v0.6.0: no relay is asked for an inadmissible module), with
    /// zero module delegations.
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
        _refused(PORT_VALIDATE, LOCK, "validateUserOp: LOCK 0->1");
        _refused(PORT_VALIDATE, MODE_PQ, "validateUserOp: MODE_PQ 1->0");
        _refused(PORT_VALIDATE, UPGRADED, "validateUserOp: UPGRADED 0->1");
    }

    /// @notice The same three changes through a module selector, the port by which ERC-4337 execution reaches the
    /// module after MIGRA. SEL_EXEC4337 with the same modules is BadState() before any module lookup.
    function test_PQFWD_guard_unknownSelector_lockSet_modePqCleared_upgradedSet_BadState() public {
        _refused(PORT_UNKNOWN, LOCK, "unknown selector: LOCK 0->1");
        _refused(PORT_UNKNOWN, MODE_PQ, "unknown selector: MODE_PQ 1->0");
        _refused(PORT_UNKNOWN, UPGRADED, "unknown selector: UPGRADED 0->1");
        _exec4337ClosedFor(LOCK, "execute4337, module sets LOCK");
        _exec4337ClosedFor(MODE_PQ, "execute4337, module clears MODE_PQ");
        _exec4337ClosedFor(UPGRADED, "execute4337, module sets UPGRADED");
    }

    /// @notice The relay blocks each attempted state change with LOCK clear.
    function test_PQFWD_guard_isValidSignature_lockClearAtEntry_staticFault() public {
        _expectSignatureWriteFault(false, MODE_PQ, "isValidSignature: MODE_PQ 1->0");
        _expectSignatureWriteFault(false, UPGRADED, "isValidSignature: UPGRADED 0->1");
    }

    /// @notice The relay also blocks each attempted state change with LOCK set.
    function test_PQFWD_guard_isValidSignature_lockSetAtEntry_staticFault() public {
        _expectSignatureWriteFault(true, MODE_PQ, "isValidSignature under LOCK: MODE_PQ 1->0");
        _expectSignatureWriteFault(true, UPGRADED, "isValidSignature under LOCK: UPGRADED 0->1");
    }

    /// @notice Every protected state bit is tested through the mutable return guard and the static relay.
    /// The base-PQ execute4337 entry guard rejects the same module before module lookup.
    function test_PQFWD_guard_everyProtectedBit_everyForwardedPort() public {
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            for (uint256 bit = 57; bit < 64; bit++) {
                string memory tag = string.concat(portName(port), ": bit ", vm.toString(bit));
                if (port == PORT_1271) _expectSignatureWriteFault(false, 1 << bit, tag);
                else if (forwardsInPqMode(port)) _refused(port, 1 << bit, tag);
                else _exec4337ClosedFor(1 << bit, tag);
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

    /// @notice With MODE_PQ and UPGRADED both off on an anchored, unlocked account, the two ports of the native
    /// ERC-4337 path stay native even when an admissible module pair is present: SEL_EXEC4337 itself and
    /// validateUserOp whose callData starts with SEL_EXEC4337 read no module slot and never reach the module.
    /// v0.6.0: the other open ports are an opt-in route to the module even before MIGRA, see
    /// `test_PQFWD_modePqClear_openPorts_optInReachTheAdmissibleModule`.
    /// @dev Forced in fixture: no operation writes a module pair before MIGRA.
    function test_PQFWD_modePqClear_portsReadNoModuleSlot_moduleNotReached() public {
        (address acct,) = reachableAnchoredClone();
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 1);

        PortCall memory exec = portCall(acct, PORT_EXEC4337);
        PackedUserOperation memory op = anyUserOp(acct);
        op.callData = abi.encodePacked(SEL_EXEC4337, randBytes(40));
        PortCall memory validate =
            PortCall(ENTRYPOINT, abi.encodeCall(IGlauxAccount.validateUserOp, (op, nextWord(), 0)));
        for (uint256 i = 0; i < 2; i++) {
            PortCall memory pc = i == 0 ? exec : validate;
            string memory name = i == 0 ? "execute4337" : "validateUserOp(SEL_EXEC4337)";
            startDiff();
            (bool ok, bytes memory ret) = send(acct, pc, 0);
            Vm.AccountAccess[] memory a = stopDiff();
            // A malformed batch is refused by the native body; a malformed operation validates to 1.
            assertEq(ok, i == 1, string.concat(name, ": outcome"));
            if (i == 1) assertEq(ret, abi.encode(uint256(1)), string.concat(name, ": validationData"));
            assertEq(delegateCallsTo(a, module), 0, string.concat(name, ": the module was reached"));
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(name, ": a module slot was read"));
        }
    }

    /// @notice v0.6.0 pre-MIGRA opt-in: on an anchored, unlocked account with MODE_PQ and UPGRADED clear, an
    /// admissible module is reached by the unknown selector, by validateUserOp whose callData does not start with
    /// SEL_EXEC4337, and by isValidSignature once the native check has failed (through the static relay). Each
    /// delegates once, with the original bytes, and the module's bytes come back.
    function test_PQFWD_modePqClear_openPorts_optInReachTheAdmissibleModule() public {
        (address acct,) = reachableAnchoredClone();
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 1);
        assertEq(stateOf(acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED, "setup: flags");

        Vm.AccountAccess[] memory a =
            expectPropagated(acct, module, validateCall(acct, 0), 0, false, OUT, "validateUserOp, other callData");
        assertGt(moduleSlotAccesses(a, acct), 0, "validateUserOp: the module record was not read");
        a = expectPropagated(acct, module, portCall(acct, PORT_UNKNOWN), 0, false, OUT, "unknown selector");
        assertGt(moduleSlotAccesses(a, acct), 0, "unknown selector: the module record was not read");

        // The relayed frame is static: a module that logs would fault. A silent module answers the magic value.
        address silent = deployModule(_silent(MAGIC_WORD));
        installModule(acct, silent, 2);
        PortCall memory pc = portCall(acct, PORT_1271);
        a = expectPropagated(acct, silent, pc, 0, false, abi.encode(MAGIC_WORD), "isValidSignature");
        // Implementation frames: the call, the failed native decoder (a self-call), and the relay's re-entry; then
        // the module once.
        assertEq(delegateCallsTo(a, IMPL_ADDR), 3, "implementation frames");
        assertEq(delegateCalls(a), 4, "implementation three times and the module once");
        expectSignatureRelay(a, acct, pc.data, pc.from);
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
        assertEq(delegateCalls(a), 3, "implementation and module frames");
        // The STATICCALL is made by this contract; the CALL below is made by `pc.from`.
        expectSignatureRelay(a, acct, pc.data, address(this));
        assertEq(countWrites(a, acct, true), 0, "isValidSignature by STATICCALL: storage write");

        vm.recordLogs();
        a = expectPropagated(acct, module, pc, 0, false, abi.encode(word), "isValidSignature by CALL");
        assertNoLogs(vm.getRecordedLogs());
        assertEq(delegateCalls(a), 3, "implementation and module frames");
        expectSignatureRelay(a, acct, pc.data, pc.from);
        assertEq(countWrites(a, acct, true), 0, "isValidSignature by CALL: storage write");
        assertPhoto(acct, before, "isValidSignature");
    }

    function _expectSignatureEcho(address acct, address module, bool reverts) private {
        bytes32 action = reverts ? bytes32(uint256(1)) : bytes32(0);
        bytes memory data = abi.encodeCall(IGlauxAccount.isValidSignature, (action, hex"a1b2c3"));
        // v0.6.0: the relay appends the 20 bytes of the sender of the outer call to the calldata that it re-enters
        // with, and the probe echoes everything it receives: its immediate caller (the checks contract), the
        // original calldata and that sender. The outer sender is this contract for the STATICCALL and CALLER for
        // the CALL below.
        bytes memory expected = abi.encodePacked(CHECKS_ADDR, data, address(this));
        bytes memory expectedFromCaller = abi.encodePacked(CHECKS_ADDR, data, CALLER);
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = staticRaw(acct, data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(ok, !reverts, "STATICCALL outcome");
        assertEq(ret, expected, "STATICCALL raw bytes, immediate caller and sender");
        assertEq(delegateCallsTo(a, module), 1, "STATICCALL module frames");
        expectSignatureRelay(a, acct, data, address(this));

        a = expectPropagated(
            acct, module, PortCall(CALLER, data), 0, reverts, expectedFromCaller, "CALL raw bytes and caller"
        );
        expectSignatureRelay(a, acct, data, CALLER);
        assertPhoto(acct, before, "signature echo");
    }

    function _expectSignatureWriteFault(bool lockAtEntry, uint256 mask, string memory tag) private {
        StateWordPlan memory p = flipPlan(mask, abi.encode(MAGIC_WORD));
        p.log = false;
        p.side = false;
        (address acct, address module) = _migrated(p);
        if (lockAtEntry) setWord(acct, stateOf(acct) | LOCK);
        expectStaticSignatureFault(acct, module, false, tag);
        expectStaticSignatureFault(acct, module, true, tag);
    }

    /// @dev A module reached through the unknown branch takes LOCK, calls `target` with `data`, releases LOCK and
    /// returns what `target` returned. The same module answers the magic value to isValidSignature without a write.
    /// LOCK is on only inside the frame, so it is the same at both ends; the frame leaves a nonce step of one, a
    /// transition that the core-slot rules of spec §5.10 admit on an account in PQ mode (a nonce that went back
    /// would be refused).
    function _callbackPlan(address target, bytes memory data) private pure returns (StateWordPlan memory p) {
        p = bumpPlan("");
        p.quiet = true;
        p.quietSelector = IGlauxAccount.isValidSignature.selector;
        p.quietOut = abi.encode(MAGIC_WORD);
        p.tempXor = LOCK;
        p.callTarget = target;
        p.callData = data;
        p.relay = true;
    }

    function _lockedCallback(address acct, address target, bytes memory data, bytes memory expected) private {
        address module = deployModule(_callbackPlan(target, data));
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
        assertEq(stateOf(acct), word + 1, "final word: LOCK off and the module's nonce step");
    }

    /// @dev SEL_EXEC4337 from `from` with `value` on an account in PQ mode: BadState() from the state guard, before
    /// any module lookup. No module slot is read, `module` is not reached, the only DELEGATECALL is the clone's, no
    /// storage is written and nothing changes: a value sent goes back.
    function _exec4337Refused(address acct, address module, address from, uint256 value, string memory tag) private {
        if (from.balance < value) vm.deal(from, value);
        PortCall memory pc = portCall(acct, PORT_EXEC4337);
        pc.from = from;
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, value);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": execute4337 succeeded"));
        assertEq(ret, errBadState(), string.concat(tag, ": revert data is not BadState()"));
        assertEq(delegateCalls(a), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": the module was reached"));
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": a module slot was read"));
        assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
        assertPhoto(acct, before, tag);
    }

    /// @dev A module that flips the bits of `mask` is installed admissibly, and SEL_EXEC4337 never reaches it.
    function _exec4337ClosedFor(uint256 mask, string memory tag) private {
        (address acct, address module) = _migrated(flipPlan(mask, OUT));
        expectExec4337Closed(acct, module, tag);
    }

    /// @dev A module that changes the bits of `mask` in the state word is refused at the return from the
    /// delegation: BadState(), the module's writes undone and, for validateUserOp, its prefund undone.
    function _refused(uint8 port, uint256 mask, string memory tag) private {
        StateWordPlan memory p = flipPlan(mask, OUT);
        if (port == PORT_VALIDATE) p.pay = PREFUND;
        (address acct, address module) = _migrated(p);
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

    /// @dev The outcome is produced by the account, with zero module frames and no storage writes.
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
        _expectClosedFrames(a, tag);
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
        _expectClosedFrames(a, tag);
        assertEq(countWrites(a, acct, true), 0, string.concat(tag, ": storage write"));
        assertPhoto(acct, before, tag);
    }

    /// @dev v0.6.0: a closed answer comes from one frame of the core. Admissibility is decided before the signature
    /// relay is asked, so even isValidSignature makes no round-trip through the checks contract: one delegation to
    /// the implementation and no access to the checks contract.
    function _expectClosedFrames(Vm.AccountAccess[] memory a, string memory tag) private pure {
        assertEq(delegateCalls(a), 1, string.concat(tag, ": implementation frames"));
        for (uint256 i = 0; i < a.length; i++) {
            assertTrue(a[i].account != CHECKS_ADDR, string.concat(tag, ": the checks contract was reached"));
        }
    }

    // ============================================================================================ bundle helpers

    /// @dev One handleOps transaction: its outcome, its logs and its state diff.
    struct Bundle {
        bool ok;
        bytes ret;
        Vm.Log[] logs;
        Vm.AccountAccess[] diff;
    }

    /// @dev A real birth through GlauxEntry (n = 3, two secp256k1 voters at seats 0 and 1), funded and with a deposit
    /// on the EntryPoint, in curve mode: ANCHORED on, LOCK, MODE_PQ and UPGRADED off.
    function _curveAccount(uint256 seed) private returns (BBirth memory b) {
        b = makeBirth(3, [uint8(3), 4, 3, 0], seed);
        bornAccount(b);
        vm.deal(b.acct, 10 ether);
        IEntryPoint(ENTRYPOINT).depositTo{value: 1 ether}(b.acct);
        assertEq(stateOf(b.acct) & (ANCHORED | LOCK | MODE_PQ | UPGRADED), ANCHORED, "setup: curve-mode flags");
    }

    /// @dev A userOp of `b` for the curve batch `cs` at EntryPoint nonce `nonce`, signed by seats 0 and 1 on the
    /// userOp family (spec §5.7) with the current commitment and update nonce. Zero fees, no initCode.
    function _curveOp(BBirth memory b, uint256 nonce, ECall[] memory cs)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = b.acct;
        op.nonce = nonce;
        op.callData = GlauxEncoder.opExec4337(b.c, uint16(stateOf(b.acct) >> 40), cs);
        op.accountGasLimits = bytes32((BUNDLE_VERIFICATION_GAS << 128) | BUNDLE_CALL_GAS);
        bytes32 h = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        uint40 vu = uint40(block.timestamp + 1 days);
        op.signature = sigPrefix(b, 0, 1, vu, userOpVote(b.acct, h, vu));
    }

    /// @dev A userOp in the format of BoundExecModule: its token as signature, one call as execution payload behind
    /// the module selector UNKNOWN_SEL, which the core forwards through its unknown branch.
    function _moduleOp(address acct, uint256 nonce, address to, bytes memory data)
        private
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = acct;
        op.nonce = nonce;
        op.callData = abi.encodePacked(UNKNOWN_SEL, abi.encode(to, uint256(0), data));
        op.accountGasLimits = bytes32((BUNDLE_VERIFICATION_GAS << 128) | BUNDLE_CALL_GAS);
        op.signature = MODULE_TOKEN;
    }

    function _probeCall(PortsProbe probe, bytes4 tag) private pure returns (ECall memory) {
        return ECall(address(probe), 0, BUNDLE_MIN_CALL_GAS, abi.encodePacked(tag));
    }

    function _bareCall(address to) private pure returns (ECall memory) {
        return ECall(to, 0, BUNDLE_MIN_CALL_GAS, "");
    }

    function _batch1(ECall memory a) private pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = a;
    }

    function _batch2(ECall memory a, ECall memory b) private pure returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = a;
        cs[1] = b;
    }

    function _ops1(PackedUserOperation memory a) private pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = a;
    }

    function _ops2(PackedUserOperation memory a, PackedUserOperation memory b)
        private
        pure
        returns (PackedUserOperation[] memory ops)
    {
        ops = new PackedUserOperation[](2);
        ops[0] = a;
        ops[1] = b;
    }

    /// @dev handleOps sent by an EOA (msg.sender = tx.origin = ORIGIN), beneficiary COINBASE. The bundle must go
    /// through: every operation passed validation.
    function _bundle(PackedUserOperation[] memory ops) private returns (Bundle memory r) {
        bytes memory data = abi.encodeCall(IEntryPoint.handleOps, (ops, payable(COINBASE)));
        vm.recordLogs();
        startDiff();
        vm.prank(ORIGIN, ORIGIN);
        (r.ok, r.ret) = ENTRYPOINT.call(data);
        r.diff = stopDiff();
        r.logs = vm.getRecordedLogs();
        if (!r.ok) _logObserved("handleOps", r.ok, r.ret);
        assertTrue(r.ok, "handleOps reverted");
    }

    /// @dev Exactly one UserOperationEvent for `op` with the expected success flag; a failed execution carries exactly
    /// one UserOperationRevertReason with `reason`, a successful one none.
    function _assertOutcome(
        Bundle memory r,
        PackedUserOperation memory op,
        bool success,
        bytes memory reason,
        string memory tag
    ) private {
        (uint256 events, bool succeeded, uint256 reasons, bytes memory got) =
            _scanOutcome(r.logs, IEntryPoint(ENTRYPOINT).getUserOpHash(op), op.sender);
        if (succeeded != success || keccak256(got) != keccak256(reason)) _logObserved(tag, succeeded, got);
        assertEq(events, 1, string.concat(tag, ": UserOperationEvent count"));
        assertEq(succeeded, success, string.concat(tag, ": UserOperationEvent success flag"));
        assertEq(reasons, success ? 0 : 1, string.concat(tag, ": UserOperationRevertReason count"));
        assertEq(got, reason, string.concat(tag, ": revert data of the execution"));
    }

    /// @dev The EntryPoint logs for the userOp `h` of `sender`: UserOperationEvent count and success flag,
    /// UserOperationRevertReason count and revert data.
    function _scanOutcome(Vm.Log[] memory logs, bytes32 h, address sender)
        private
        pure
        returns (uint256 events, bool succeeded, uint256 reasons, bytes memory got)
    {
        bytes32 who = bytes32(uint256(uint160(sender)));
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory l = logs[i];
            if (l.emitter != ENTRYPOINT || l.topics.length < 3 || l.topics[1] != h || l.topics[2] != who) continue;
            if (l.topics[0] == USER_OPERATION_EVENT) {
                events++;
                (, succeeded,,) = abi.decode(l.data, (uint256, bool, uint256, uint256));
            } else if (l.topics[0] == USER_OPERATION_REVERT_REASON) {
                reasons++;
                (, got) = abi.decode(l.data, (uint256, bytes));
            }
        }
    }

    /// @dev In one handleOps, the EntryPoint called validateUserOp on `acct` exactly `n` times, then the execution
    /// selector `execSel` exactly `n` times, and every validation precedes the first execution.
    function _assertValidatedThenExecuted(Vm.AccountAccess[] memory a, address acct, uint256 n, bytes4 execSel)
        private
        pure
    {
        uint256 validations;
        uint256 executions;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind != VmSafe.AccountAccessKind.Call || a[i].accessor != ENTRYPOINT || a[i].account != acct) {
                continue;
            }
            if (a[i].data.length < 4) continue;
            bytes4 sel = bytes4(a[i].data);
            if (sel == SEL_VALIDATE_USEROP) {
                assertEq(executions, 0, "a validation after an execution started");
                validations++;
            } else if (sel == execSel) {
                executions++;
            }
        }
        assertEq(validations, n, "validateUserOp calls from the EntryPoint");
        assertEq(executions, n, "execution calls from the EntryPoint");
    }

    /// @dev CALLs to `target` with calldata exactly `tag`, reverted ones included.
    function _targetCalls(Vm.AccountAccess[] memory a, address target, bytes4 tag) private pure returns (uint256 n) {
        bytes32 want = keccak256(abi.encodePacked(tag));
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Call && a[i].account == target && keccak256(a[i].data) == want) {
                n++;
            }
        }
    }

    /// @dev Probe records with tag `tag`.
    function _hits(PortsProbe probe, bytes4 tag) private view returns (uint256 n) {
        uint256 total = probe.count();
        for (uint256 i = 0; i < total; i++) {
            if (probe.hit(i).tag == tag) n++;
        }
    }
}
