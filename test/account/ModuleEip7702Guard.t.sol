// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {MigraKit, MigraWorld, ScriptedChecks} from "../migra/MigraKit.sol";
import {UpgradedKit, PortCall, Photo} from "./UpgradedKit.sol";

/// @dev Slot that the code behind a designator writes when it runs, in the storage of whoever delegated to it.
bytes32 constant DELEGATE_MARKER_SLOT = keccak256("glaux.test.eip7702.delegate.marker");
/// @dev The word that the code behind a designator returns to a call that is neither of the two ABI ports.
bytes32 constant DELEGATE_WORD = keccak256("glaux.test.eip7702.delegate.word");

/// @dev What one call to an account left: its outcome, its returndata and the recorded accesses.
struct Observed {
    bool ok;
    bytes ret;
    Vm.AccountAccess[] accesses;
}

/// @notice The code that a delegation designator points at. Run in the storage of an account it behaves as a module
/// that accepts everything: 0 to validateUserOp, the ERC-1271 magic value to isValidSignature and a fixed word to
/// any other call. Every run except the isValidSignature one is counted in a marker slot of that storage.
/// @dev The isValidSignature answer writes nothing, so it is legal under STATICCALL.
contract DelegateProbe {
    fallback(bytes calldata input) external payable returns (bytes memory) {
        bytes4 selector = input.length < 4 ? bytes4(0) : bytes4(input[:4]);
        if (selector == IGlauxAccount.isValidSignature.selector) return abi.encode(bytes32(bytes4(0x1626ba7e)));
        bytes32 slot = DELEGATE_MARKER_SLOT;
        assembly ("memory-safe") {
            sstore(slot, add(sload(slot), 1))
        }
        if (selector == IGlauxAccount.validateUserOp.selector) return abi.encode(uint256(0));
        return abi.encode(DELEGATE_WORD);
    }
}

/// @notice The admission rule without the designator check: code present and code hash equal to the stored one,
/// then DELEGATECALL. The control that shows what the same module pair does when nothing reads the code prefix.
contract UnguardedForwarder {
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;

    error NoModule();

    fallback(bytes calldata input) external payable returns (bytes memory) {
        uint256 moduleSlot = MODULE_SLOT;
        uint256 hashSlot = MODULE_HASH_SLOT;
        address module;
        bytes32 expected;
        assembly ("memory-safe") {
            module := and(sload(moduleSlot), 0xffffffffffffffffffffffffffffffffffffffff)
            expected := sload(hashSlot)
        }
        if (module.code.length == 0 || module.codehash != expected) revert NoModule();
        (bool ok, bytes memory ret) = module.delegatecall(input);
        if (!ok) revert NoModule();
        return ret;
    }
}

/// @notice The prefix read of the account on its own, with the scratch word written first: copy the three leading
/// code bytes of `target` to memory 0 and keep the three high bytes of that word.
/// @dev The frame of an account starts with empty memory and nothing on the forwarding paths writes the scratch
/// word before the read, so a dirty word cannot be placed there from outside. This probe holds the same three
/// instructions and takes the word as an argument.
contract PrefixReadProbe {
    function prefixOf(address target, bytes32 scratch) external view returns (uint256 prefix) {
        assembly ("memory-safe") {
            mstore(0, scratch)
            extcodecopy(target, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
    }
}

/// @notice A caller whose own scratch word is all ones when it calls `target`.
contract DirtyScratchCaller {
    function forward(address target, bytes calldata data) external returns (bool ok, bytes memory ret) {
        assembly ("memory-safe") {
            mstore(0, not(0))
        }
        (ok, ret) = target.call(data);
    }
}

/// @notice A module whose code is an EIP-7702 delegation designator (0xef0100 || address) is never admissible, even
/// when MODULE_HASH_SLOT holds its code hash: that hash pins the 23 bytes of the designator, and a DELEGATECALL to it
/// runs the code of another address. The account answers as it does without a module: NoModule() on the unknown
/// branch at every callvalue, with nothing credited, 1 with no prefund on validateUserOp, 0xffffffff on
/// isValidSignature. The 4337 execution selector is never forwarded: in PQ mode it is BadState() before any read of
/// the module pair. Every other module keeps being reached through the forwarding step of spec §5.10.
/// @dev Forged states. Each account is "forced in fixture": the state word and the module pair are written with
/// vm.store, in the shape that a MIGRA with a non-zero module leaves (MODE_PQ) or that an update leaves (UPGRADED).
/// ModuleEip7702GuardMigraTest below lets the cold runtime write the pair. The designators are placed with vm.etch.
/// Each rejection is pinned to the prefix read by the trace: the code of the module is copied exactly once, which
/// happens only after the code and code hash checks passed, and no DELEGATECALL follows.
contract ModuleEip7702GuardTest is UpgradedKit {
    bytes private constant OUT = hex"770200112233445566778899aabbccddeeff00112233445566778899aabbccddeeff007702";

    uint8 private constant ST_MODE_PQ = 0;
    uint8 private constant ST_UPGRADED = 1;
    uint8 private constant ST_UPGRADED_MODE_PQ = 2;
    uint8 private constant ST_COUNT = 3;

    address private delegateImpl;
    uint160 private placedCount;

    function setUp() public override {
        super.setUp();
        delegateImpl = address(new DelegateProbe());
        vm.label(delegateImpl, "delegate behind the designator");
    }

    // =================================================================================================== controls

    /// @notice What the guard prevents. With the code and code hash checks alone the pair is admissible, and the
    /// delegation runs the code of the delegate in the storage of the account: any signature is accepted.
    function test_control_unguardedAdmission_runsTheDelegateInTheAccountStorage() public {
        address target = _designatorOf(delegateImpl);
        address unguarded = address(new UnguardedForwarder());
        _install(unguarded, target);
        assertTrue(target.codehash != delegateImpl.codehash, "the designator has the code hash of its delegate");

        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150)));
        (bool ok, bytes memory ret) = staticRaw(unguarded, check);
        assertTrue(ok, "isValidSignature through the designator failed");
        assertEq(ret, abi.encode(MAGIC_WORD), "the delegate did not answer isValidSignature");

        (ok, ret) = callRaw(unguarded, 0, abi.encodePacked(UNKNOWN_SEL, nextWord()));
        assertTrue(ok, "the delegation to the designator failed");
        assertEq(ret, abi.encode(DELEGATE_WORD), "the delegate did not answer");
        assertEq(vm.load(unguarded, DELEGATE_MARKER_SLOT), bytes32(uint256(1)), "no write in the delegating storage");
        assertEq(vm.load(delegateImpl, DELEGATE_MARKER_SLOT), bytes32(0), "the delegate wrote its own storage");
    }

    /// @notice A regular module is reached on every MODE_PQ forwarded port after one prefix read; SEL_EXEC4337 and
    /// every port under UPGRADED fail closed without reading or delegating to the module.
    function test_control_regularModule_delegatesOnEveryPort() public {
        address acct = _account(ST_MODE_PQ);
        address module = deployModule(conformantPlan(OUT));
        _install(acct, module);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = _tag(ST_MODE_PQ, portName(port));
            if (port == PORT_EXEC4337) {
                _assertUpgradedBlocked(acct, module, ST_MODE_PQ, port, tag);
                continue;
            }
            Vm.AccountAccess[] memory a = expectPropagated(acct, module, portCall(acct, port), 0, false, OUT, tag);
            assertEq(_codeCopies(a, module), 1, string.concat(tag, ": prefix reads of the module code"));
            assertEq(delegateCalls(a), 2, string.concat(tag, ": delegations beyond clone and module"));
        }
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            address upAcct = _account(st);
            _install(upAcct, module);
            for (uint8 port = PORT_COMPACT; port < PORT_COUNT; port++) {
                _assertUpgradedBlocked(upAcct, module, st, port, _tag(st, portName(port)));
            }
        }
    }

    /// @notice The guard reads the code of the module, never the code of the account: an address whose own code is
    /// a designator of the implementation still forwards to a regular module on the four ports.
    /// @dev Such an address is outside the specification, which knows only the clone. The case is here to show
    /// that a designator on the calling side changes nothing in the admission of the module.
    function test_control_designatorOfTheImplementation_forwardsToRegularModule() public {
        address holder = _designatorOf(IMPL_ADDR);
        vm.store(holder, bytes32(STATE_SLOT), bytes32(ANCHORED | MODE_PQ));
        // A state in PQ mode always holds a nonzero root (MIGRA verifies against it); rule R1 of spec §5.10.
        vm.store(holder, bytes32(PQ_ROOT_SLOT), keccak256("glaux.test.eip7702.holder.root"));
        address module = deployModule(conformantPlan(OUT));
        _install(holder, module);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = string.concat("designator of the implementation, ", portName(port));
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(holder, module, tag);
                continue;
            }
            Vm.AccountAccess[] memory a = expectPropagated(holder, module, portCall(holder, port), 0, false, OUT, tag);
            assertEq(_codeCopies(a, module), 1, string.concat(tag, ": prefix reads of the module code"));
        }
    }

    // ============================================================================== designator as the module

    /// @notice An unknown selector at value zero: NoModule(), no delegation, nothing written.
    function test_designator_unknownSelector_valueZero_NoModule() public {
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        _rejected(
            acct, target, portCall(acct, PORT_UNKNOWN), false, errNoModule(), _tag(ST_MODE_PQ, "unknown selector")
        );
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address upAcct, address upTarget) = _withDesignator(st);
            _assertUpgradedBlocked(upAcct, upTarget, st, PORT_UNKNOWN, _tag(st, "unknown selector"));
        }
    }

    /// @notice An unknown selector with a positive value follows the rule at value zero: in PQ mode NoModule() after
    /// the prefix read, under UPGRADED NoModule() before any read of the module pair. No value is credited.
    function test_designator_unknownSelector_withValue_NoModule_noCredit() public {
        uint256 value = 7 wei;
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        string memory tag = _tag(ST_MODE_PQ, "unknown selector with value");
        Photo memory before = photo(acct);
        _assertRejected(acct, target, _observe(acct, portCall(acct, PORT_UNKNOWN), value), false, errNoModule(), tag);
        assertPhoto(acct, before, tag);

        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address upAcct, address upTarget) = _withDesignator(st);
            tag = _tag(st, "unknown selector with value");
            before = photo(upAcct);
            Observed memory o = _observe(upAcct, portCall(upAcct, PORT_UNKNOWN), value);
            if (o.ok || keccak256(o.ret) != keccak256(errNoModule())) _logObserved(tag, o.ok, o.ret);
            assertFalse(o.ok, string.concat(tag, ": the value was accepted"));
            assertEq(o.ret, errNoModule(), string.concat(tag, ": returndata"));
            assertEq(moduleSlotAccesses(o.accesses, upAcct), 0, string.concat(tag, ": module slot reads"));
            assertEq(_codeCopies(o.accesses, upTarget), 0, string.concat(tag, ": the module code was read"));
            assertEq(delegateCalls(o.accesses), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
            assertEq(vm.load(upAcct, DELEGATE_MARKER_SLOT), bytes32(0), string.concat(tag, ": the delegate ran"));
            assertPhoto(upAcct, before, tag);
        }
    }

    /// @notice validateUserOp from the EntryPoint with a prefund asked: 1, no prefund paid, no delegation.
    function test_designator_validateUserOp_givesOne_noPrefund() public {
        bytes memory one = abi.encode(uint256(1));
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        _rejected(acct, target, validateCall(acct, PREFUND), true, one, _tag(ST_MODE_PQ, "validateUserOp"));
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address upAcct, address upTarget) = _withDesignator(st);
            _assertUpgradedBlocked(upAcct, upTarget, st, PORT_VALIDATE, _tag(st, "validateUserOp"));
        }
    }

    /// @notice The 4337 execution selector from the EntryPoint: BadState() under MODE_PQ and under UPGRADED, before
    /// any read of the module pair or of the module code (spec §7.2).
    function test_designator_execute4337_BadState_noModuleRead() public {
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        _assertUpgradedBlocked(acct, target, ST_MODE_PQ, PORT_EXEC4337, _tag(ST_MODE_PQ, "execute4337"));
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address upAcct, address upTarget) = _withDesignator(st);
            _assertUpgradedBlocked(upAcct, upTarget, st, PORT_EXEC4337, _tag(st, "execute4337"));
        }
    }

    /// @notice isValidSignature by STATICCALL and by CALL at value zero, with LOCK off and with LOCK on: the
    /// negative word, no revert, no delegation.
    function test_designator_isValidSignature_negativeWord_staticcallAndCall_lockClearAndSet() public {
        _signatureRejected(ST_MODE_PQ, false);
        _signatureRejected(ST_MODE_PQ, true);
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address upAcct, address upTarget) = _withDesignator(st);
            _assertUpgradedBlocked(upAcct, upTarget, st, PORT_1271, _tag(st, "isValidSignature, LOCK off"));
            setWord(upAcct, stateOf(upAcct) | LOCK);
            _assertUpgradedBlocked(upAcct, upTarget, st, PORT_1271, _tag(st, "isValidSignature, LOCK on"));
        }
    }

    /// @notice With UPGRADED set, compact selectors fail closed with BadState() without reading or delegating to the module.
    function test_designator_upgraded_compactSelector_NoModule() public {
        for (uint8 st = ST_UPGRADED; st < ST_COUNT; st++) {
            (address acct, address target) = _withDesignator(st);
            _assertUpgradedBlocked(acct, target, st, PORT_COMPACT, _tag(st, "compact selector"));
        }
    }

    /// @notice Through the real EntryPoint: validation answers 1, the bundle is rejected with the signature error
    /// and nothing is left.
    function test_designator_handleOps_bundleRejected() public {
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        PackedUserOperation memory op = flowUserOp(acct);
        Photo memory before = photo(acct);

        startDiff();
        (bool ok, bytes memory ret) = flowHandleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        bytes memory expected =
            abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), "AA24 signature error");
        if (ok || keccak256(ret) != keccak256(expected)) _logObserved("handleOps", ok, ret);
        assertFalse(ok, "the bundle was accepted");
        assertEq(ret, expected, "the EntryPoint did not see a failed signature validation");
        assertEq(delegateCallsTo(a, target), 0, "DELEGATECALL to the designator");
        assertEq(delegateCallsTo(a, delegateImpl), 0, "DELEGATECALL to the delegate");
        assertEq(_codeCopies(a, target), 1, "prefix reads of the module code");
        assertPhoto(acct, before, "handleOps");
    }

    // ==================================================================================== order of the checks

    /// @notice The module code is read only after the code and code hash checks passed: with another stored hash,
    /// and with an address without code, the answer is NoModule() and no code is copied. The same designator with
    /// its own hash is then rejected after exactly one read.
    function test_order_codeNotReadWhenHashDiffersOrCodeIsAbsent() public {
        (address acct, address target) = _withDesignator(ST_MODE_PQ);
        vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(uint256(target.codehash) ^ 1));
        _noCodeRead(acct, target, "code hash differs");

        address empty = _freshAddress();
        vm.deal(empty, 1);
        installModule(acct, empty, 1);
        assertEq(moduleHashOf(acct), keccak256(""), "fixture: the hash of an account without code");
        _noCodeRead(acct, empty, "existing account without code");

        _install(acct, target);
        _rejected(acct, target, portCall(acct, PORT_UNKNOWN), false, errNoModule(), "designator with its own hash");
    }

    /// @notice The core selectors that never select a module never read its code either, before MIGRA and after.
    function test_order_coreSelectors_neverReadTheModuleCode() public {
        bytes4[3] memory sels = [SEL_SPEND, SEL_CONFIG, SEL_PQ_SPEND];
        for (uint256 i = 0; i < 2 * sels.length; i++) {
            address acct;
            if (i < sels.length) (acct,) = reachableAnchoredClone();
            else acct = migratedAccount();
            address target = _designatorOf(delegateImpl);
            _install(acct, target);
            PortCall memory pc = PortCall(address(this), abi.encodePacked(sels[i % sels.length], randBytes(60 + i)));
            Observed memory o = _observe(acct, pc, 0);
            assertFalse(o.ok, "the core accepted an arbitrary body");
            assertEq(_codeCopies(o.accesses, target), 0, "a core selector read the module code");
            assertEq(delegateCallsTo(o.accesses, target), 0, "a core selector reached the module");
        }
    }

    // ============================================================================================ prefix boundary
    //
    // Code that starts with 0xef and is not a 23-byte designator cannot be deployed on a chain (EIP-3541), and a
    // test EVM may refuse to hold it. The five cases below place it with vm.etch and are skipped, visibly, when the
    // EVM refuses: they describe the comparison itself, on code that no deployment can produce.

    /// @notice Code that is exactly the three bytes 0xef0100: rejected.
    function test_prefix_threeByteCode_rejected() public {
        _expectPrefixRejected(hex"ef0100", "three-byte code");
    }

    /// @notice A designator followed by two more bytes, 25 bytes in all: rejected.
    function test_prefix_designatorWithTrailingBytes_rejected() public {
        _expectPrefixRejected(abi.encodePacked(hex"ef0100", delegateImpl, hex"dead"), "25-byte code");
    }

    /// @notice The two bytes 0xef01: the copy pads the missing third byte with zero, so the code reads as the
    /// designator prefix and is rejected. Its first instruction is undefined: a delegation could only have halted.
    function test_prefix_twoByteMagic_readsAsThePrefix_rejected() public {
        _expectPrefixRejected(hex"ef01", "two-byte code 0xef01");
    }

    /// @notice 23 bytes that start with 0xef0101: not a designator, so the module is reached.
    function test_prefix_otherThirdByte_notRejected() public {
        _expectPrefixDelegates(abi.encodePacked(hex"ef0101", delegateImpl), "prefix 0xef0101");
    }

    /// @notice 23 bytes that start with 0xef0000: not a designator, so the module is reached.
    function test_prefix_otherSecondByte_notRejected() public {
        _expectPrefixDelegates(abi.encodePacked(hex"ef0000", delegateImpl), "prefix 0xef0000");
    }

    // ================================================================================================= short code

    /// @notice Modules of one and two bytes are reached on the four ports and their empty answer comes back: the
    /// zero padding of the copy does not turn them into a designator.
    function test_shortCode_notMistakenForADesignator_delegates() public {
        bytes[3] memory codes = _shortCodes();
        for (uint256 i = 0; i < codes.length; i++) {
            address module = _place(codes[i]);
            address acct = migratedAccount();
            _install(acct, module);
            for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
                string memory tag = string.concat("code ", vm.toString(codes[i]), ", ", portName(port));
                if (port == PORT_EXEC4337) {
                    expectExec4337Closed(acct, module, tag);
                    continue;
                }
                Photo memory before = photo(acct);
                Vm.AccountAccess[] memory a = expectPropagated(acct, module, portCall(acct, port), 0, false, "", tag);
                assertEq(_codeCopies(a, module), 1, string.concat(tag, ": prefix reads of the module code"));
                assertPhoto(acct, before, tag);
            }
        }
    }

    /// @notice The same modules reached from a caller whose own scratch word is all ones.
    /// @dev A frame never sees the memory of its caller, so this fixes the outer shape only; the scratch word of
    /// the reading frame itself is the subject of the two tests that follow.
    function test_shortCode_callerWithDirtyScratchWord_delegates() public {
        DirtyScratchCaller dirty = new DirtyScratchCaller();
        bytes[3] memory codes = _shortCodes();
        for (uint256 i = 0; i < codes.length; i++) {
            address module = _place(codes[i]);
            address acct = migratedAccount();
            _install(acct, module);
            bytes memory data = portCall(acct, PORT_UNKNOWN).data;
            startDiff();
            (bool ok, bytes memory ret) = dirty.forward(acct, data);
            Vm.AccountAccess[] memory a = stopDiff();
            assertTrue(ok, "a short module was refused");
            assertEq(ret, bytes(""), "returndata of a short module");
            assertEq(delegateCallsTo(a, module), 1, "the short module was not reached once");
        }
    }

    /// @notice The prefix read with a scratch word of all ones, and with one that already starts with 0xef0100:
    /// short code reads as its own bytes followed by zeros, an address without code reads as zero, and a
    /// designator reads as 0xef0100 whatever the word held.
    function test_prefixRead_dirtyScratchWord_onlyTheCodeBytesCount() public {
        PrefixReadProbe probe = new PrefixReadProbe();
        bytes32[2] memory words;
        words[0] = bytes32(type(uint256).max);
        words[1] = bytes32(bytes3(0xef0100)) | (words[0] >> 24);
        // Code 0x6001, code 0x00, code 0x5b00, no code, a designator.
        address[5] memory targets;
        targets[0] = _place(hex"6001");
        targets[1] = _place(hex"00");
        targets[2] = _place(hex"5b00");
        targets[3] = _freshAddress();
        targets[4] = _designatorOf(delegateImpl);
        uint256[5] memory expected = [uint256(0x600100), 0, 0x5b0000, 0, 0xef0100];
        for (uint256 i = 0; i < words.length; i++) {
            for (uint256 j = 0; j < targets.length; j++) {
                string memory tag = string.concat("word ", vm.toString(i), ", target ", vm.toString(j));
                assertEq(probe.prefixOf(targets[j], words[i]), expected[j], tag);
            }
        }
        assertEq(probe.prefixOf(targets[4], bytes32(0)), 0xef0100, "designator, clean word");
    }

    /// @notice For any scratch word and any code that does not start with 0xef, the read gives the three leading
    /// code bytes, zero-padded, and never the designator prefix.
    function testFuzz_prefixRead_anyScratchWord_anyCode(bytes memory code, bytes32 scratch) public {
        vm.assume(code.length == 0 || code[0] != bytes1(0xef));
        PrefixReadProbe probe = new PrefixReadProbe();
        address target = _freshAddress();
        vm.etch(target, code);
        uint256 expected;
        for (uint256 i = 0; i < 3 && i < code.length; i++) {
            expected |= uint256(uint8(code[i])) << (8 * (2 - i));
        }
        uint256 prefix = probe.prefixOf(target, scratch);
        assertEq(prefix, expected, "the read is not the three leading code bytes");
        assertTrue(prefix != 0xef0100, "code without the 0xef byte read as a designator");
    }

    // ==================================================================================================== helpers

    function _freshAddress() private returns (address) {
        placedCount++;
        return address(uint160(0x7702000000) + placedCount);
    }

    /// @dev An address whose code is the designator of `implementation`.
    function _designatorOf(address implementation) private returns (address target) {
        target = _freshAddress();
        vm.etch(target, abi.encodePacked(hex"ef0100", implementation));
    }

    /// @dev An address whose code is exactly `code`, for code that every EVM holds.
    function _place(bytes memory code) private returns (address target) {
        target = _freshAddress();
        vm.etch(target, code);
        assertEq(target.code, code, "fixture: placed code");
    }

    /// @dev An address whose code is exactly `code`, or `(target, false)` when the test EVM refuses to hold that code.
    function _tryPlace(bytes memory code) private returns (address target, bool placed) {
        target = _freshAddress();
        try vm.etch(target, code) {
            placed = keccak256(target.code) == keccak256(code);
        } catch {}
    }

    function _shortCodes() private pure returns (bytes[3] memory codes) {
        // PUSH1 1 and the implicit STOP, STOP, JUMPDEST STOP.
        codes[0] = hex"6001";
        codes[1] = hex"00";
        codes[2] = hex"5b00";
    }

    function _account(uint8 st) private returns (address) {
        if (st == ST_MODE_PQ) return migratedAccount();
        return upgradedAccount(st == ST_UPGRADED_MODE_PQ);
    }

    function _tag(uint8 st, string memory name) private pure returns (string memory) {
        if (st == ST_MODE_PQ) return string.concat("MODE_PQ, ", name);
        if (st == ST_UPGRADED) return string.concat("UPGRADED, ", name);
        return string.concat("UPGRADED and MODE_PQ, ", name);
    }

    /// @dev Writes the module pair for `target` with its current code hash, and checks what makes the pair pass
    /// the code and code hash checks.
    function _install(address acct, address target) private {
        installModule(acct, target, 1);
        assertGt(target.code.length, 0, "fixture: the module has no code");
        assertEq(moduleHashOf(acct), target.codehash, "fixture: the stored hash is not the code hash of the module");
        assertEq(vm.load(acct, DELEGATE_MARKER_SLOT), bytes32(0), "fixture: marker slot");
    }

    /// @dev An account in state `st` whose module pair names a designator of the delegate probe.
    function _withDesignator(uint8 st) private returns (address acct, address target) {
        acct = _account(st);
        target = _designatorOf(delegateImpl);
        _install(acct, target);
    }

    function _observe(address acct, PortCall memory pc, uint256 value) private returns (Observed memory o) {
        startDiff();
        (o.ok, o.ret) = send(acct, pc, value);
        o.accesses = stopDiff();
    }

    function _observeStatic(address acct, bytes memory data) private returns (Observed memory o) {
        startDiff();
        (o.ok, o.ret) = staticRaw(acct, data);
        o.accesses = stopDiff();
    }

    /// @dev EXTCODECOPY of `code` in the window.
    function _codeCopies(Vm.AccountAccess[] memory a, address code) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Extcodecopy && a[i].account == code) n++;
        }
    }

    /// @dev The account answered by itself after the prefix read: the outcome and the bytes are its own, the two
    /// module slots were read once each, the module code was copied once, the only DELEGATECALL is the clone's, no
    /// storage was written and the delegate did not run in the account.
    function _assertRejected(
        address acct,
        address target,
        Observed memory o,
        bool succeeds,
        bytes memory out,
        string memory tag
    ) private {
        if (o.ok != succeeds || keccak256(o.ret) != keccak256(out)) _logObserved(tag, o.ok, o.ret);
        assertEq(o.ok, succeeds, string.concat(tag, ": outcome"));
        assertEq(o.ret, out, string.concat(tag, ": returndata"));
        assertEq(delegateCalls(o.accesses), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(delegateCallsTo(o.accesses, target), 0, string.concat(tag, ": DELEGATECALL to the module"));
        assertEq(delegateCallsTo(o.accesses, delegateImpl), 0, string.concat(tag, ": DELEGATECALL to the delegate"));
        assertEq(_codeCopies(o.accesses, target), 1, string.concat(tag, ": prefix reads of the module code"));
        assertEq(moduleSlotAccesses(o.accesses, acct), 2, string.concat(tag, ": module slot reads"));
        assertEq(countWrites(o.accesses, acct, true), 0, string.concat(tag, ": storage write"));
        assertEq(vm.load(acct, DELEGATE_MARKER_SLOT), bytes32(0), string.concat(tag, ": the delegate ran"));
    }

    /// @dev The account answered by itself before any read of the module pair: under UPGRADED on every port, and in
    /// PQ mode on SEL_EXEC4337, which is never forwarded.
    function _assertUpgradedBlocked(address acct, address target, uint8 st, uint8 port, string memory tag) private {
        Photo memory before = photo(acct);
        PortCall memory pc = port == PORT_VALIDATE ? validateCall(acct, PREFUND) : portCall(acct, port);
        Observed memory o = _observe(acct, pc, 0);
        if (port == PORT_VALIDATE) {
            assertTrue(o.ok, string.concat(tag, ": outcome"));
            assertEq(o.ret, abi.encode(uint256(1)), string.concat(tag, ": returndata"));
        } else if (port == PORT_1271) {
            assertTrue(o.ok, string.concat(tag, ": outcome"));
            assertEq(o.ret, abi.encode(NOT_MAGIC_WORD), string.concat(tag, ": returndata"));
        } else if (port == PORT_UNKNOWN) {
            assertFalse(o.ok, string.concat(tag, ": outcome"));
            assertEq(o.ret, errNoModule(), string.concat(tag, ": returndata"));
        } else {
            assertFalse(o.ok, string.concat(tag, ": outcome"));
            assertEq(o.ret, errBadState(), string.concat(tag, ": returndata"));
        }
        uint256 expectedDelegations = (port == PORT_1271 && st == ST_UPGRADED) ? 2 : 1;
        assertEq(delegateCalls(o.accesses), expectedDelegations, string.concat(tag, ": delegations"));
        assertEq(delegateCallsTo(o.accesses, target), 0, string.concat(tag, ": DELEGATECALL to the module"));
        assertEq(delegateCallsTo(o.accesses, delegateImpl), 0, string.concat(tag, ": DELEGATECALL to the delegate"));
        assertEq(_codeCopies(o.accesses, target), 0, string.concat(tag, ": prefix reads of the module code"));
        assertEq(moduleSlotAccesses(o.accesses, acct), 0, string.concat(tag, ": module slot reads"));
        assertEq(countWrites(o.accesses, acct, true), 0, string.concat(tag, ": storage write"));
        assertEq(vm.load(acct, DELEGATE_MARKER_SLOT), bytes32(0), string.concat(tag, ": the delegate ran"));
        assertPhoto(acct, before, tag);
    }

    /// @dev A call at value zero rejected at the prefix read, with the pre-state intact.
    function _rejected(
        address acct,
        address target,
        PortCall memory pc,
        bool succeeds,
        bytes memory out,
        string memory tag
    ) private {
        Photo memory before = photo(acct);
        _assertRejected(acct, target, _observe(acct, pc, 0), succeeds, out, tag);
        assertPhoto(acct, before, tag);
    }

    /// @dev The same by STATICCALL, which always succeeds here.
    function _rejectedStatic(address acct, address target, bytes memory data, bytes memory out, string memory tag)
        private
    {
        Photo memory before = photo(acct);
        _assertRejected(acct, target, _observeStatic(acct, data), true, out, tag);
        assertPhoto(acct, before, tag);
    }

    function _signatureRejected(uint8 st, bool locked) private {
        (address acct, address target) = _withDesignator(st);
        if (locked) setWord(acct, stateOf(acct) | LOCK);
        string memory tag = _tag(st, locked ? "isValidSignature, LOCK on" : "isValidSignature, LOCK off");
        PortCall memory pc = portCall(acct, PORT_1271);
        bytes memory negative = abi.encode(NOT_MAGIC_WORD);
        _rejectedStatic(acct, target, pc.data, negative, string.concat(tag, ", STATICCALL"));
        _rejected(acct, target, pc, true, negative, string.concat(tag, ", CALL"));
    }

    /// @dev NoModule() on the unknown branch with no copy of the code of `target` and no delegation.
    function _noCodeRead(address acct, address target, string memory tag) private {
        Photo memory before = photo(acct);
        Observed memory o = _observe(acct, portCall(acct, PORT_UNKNOWN), 0);
        assertFalse(o.ok, string.concat(tag, ": the call succeeded"));
        assertEq(o.ret, errNoModule(), string.concat(tag, ": revert data"));
        assertEq(_codeCopies(o.accesses, target), 0, string.concat(tag, ": the module code was read"));
        assertEq(delegateCalls(o.accesses), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertPhoto(acct, before, tag);
    }

    /// @dev `code` as the module of an account after MIGRA: rejected on the unknown branch, on validateUserOp and
    /// on isValidSignature. If the test EVM itself refuses to hold non-designator `0xef01*` code, confirm no code was
    /// stored and an account naming that address still fails closed without delegating.
    function _expectPrefixRejected(bytes memory code, string memory tag) private {
        (address target, bool placed) = _tryPlace(code);
        address acct = migratedAccount();
        if (!placed) {
            assertEq(target.code.length, 0, string.concat(tag, ": unexpected code held by EVM"));
            installModule(acct, target, 1);
            _noCodeRead(acct, target, tag);
            return;
        }
        _install(acct, target);
        bytes memory one = abi.encode(uint256(1));
        bytes memory negative = abi.encode(NOT_MAGIC_WORD);
        bytes memory check = portCall(acct, PORT_1271).data;
        _rejected(acct, target, portCall(acct, PORT_UNKNOWN), false, errNoModule(), string.concat(tag, ": unknown"));
        _rejected(acct, target, validateCall(acct, PREFUND), true, one, string.concat(tag, ": validateUserOp"));
        _rejectedStatic(acct, target, check, negative, string.concat(tag, ": isValidSignature"));
    }

    /// @dev `code` as the module of an account after MIGRA: the account delegates to it after one prefix read.
    /// The code starts with 0xef, an undefined instruction, so the delegation halts and the account reverts as
    /// its module did, with no data: a rejection at the prefix read would give NoModule(). If the test EVM refuses
    /// to hold non-designator `0xef01*` code, confirm no code was stored.
    function _expectPrefixDelegates(bytes memory code, string memory tag) private {
        (address target, bool placed) = _tryPlace(code);
        if (!placed) {
            assertEq(target.code.length, 0, string.concat(tag, ": unexpected code held by EVM"));
            return;
        }
        address acct = migratedAccount();
        _install(acct, target);
        bytes memory data = portCall(acct, PORT_UNKNOWN).data;
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = acct.call{gas: HALT_GAS}(data);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || ret.length != 0) _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": a halted module answered"));
        assertEq(ret, bytes(""), string.concat(tag, ": revert data of a halted module"));
        assertEq(_codeCopies(a, target), 1, string.concat(tag, ": prefix reads of the module code"));
        assertEq(delegateCallsTo(a, target), 1, string.concat(tag, ": the module was not reached once"));
        assertPhoto(acct, before, tag);
    }
}

/// @notice The same guard on a module pair that the cold runtime wrote: a born account, then a MIGRA whose module
/// is a delegation designator and whose moduleCodeHash is the code hash of that designator (spec §7.8).
/// @dev The account is born through the entry contract with the real possession proofs of the pinned vector. The
/// MIGRA carries blank signature fields and the checks contract is a stand-in that answers the reply of port 2 for
/// those bytes: no key signed for this module, so the authorization is the one step that is not real here. The
/// cold runtime recomputes every value from the operation and writes MODE_PQ and the module pair itself.
contract ModuleEip7702GuardMigraTest is MigraKit {
    bytes4 private constant GUARD_UNKNOWN_SEL = 0x7a3c91e5;
    bytes32 private constant GUARD_MAGIC_WORD = bytes32(bytes4(0x1626ba7e));
    bytes32 private constant GUARD_NOT_MAGIC_WORD = bytes32(bytes4(0xffffffff));
    uint256 private constant GUARD_PREFUND = 0.01 ether;

    address private guardAccount;
    address private guardDelegate;
    address private guardTarget;
    ScriptedChecks private guardChecks;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        MigraWorld memory w = loadWorld();
        born(w);
        guardAccount = w.b.acct;
        vm.deal(guardAccount, 10 ether);
        guardDelegate = address(new DelegateProbe());
        guardTarget = address(uint160(0x7702F00D));
        vm.etch(guardTarget, abi.encodePacked(hex"ef0100", guardDelegate));
        guardChecks = installScriptedChecks();
    }

    /// @notice After a MIGRA to a designator, the ports at value zero answer as without a module: NoModule() on the
    /// unknown branch, 1 on validateUserOp, 0xffffffff on isValidSignature by STATICCALL and by CALL, with LOCK off
    /// and with LOCK on. The 4337 execution selector is BadState() before any read of the module pair.
    /// @dev LOCK is written by the test: with no admissible module nothing on this account can take it.
    function test_migra_designator_zeroValuePorts_answerAsWithoutModule() public {
        _guardMigrate(guardTarget);
        bytes memory unknown = abi.encodePacked(GUARD_UNKNOWN_SEL, bytes32(uint256(1)));
        bytes memory execute = abi.encodePacked(SEL_EXEC4337, bytes32(uint256(2)));
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (bytes32(uint256(3)), hex"00"));
        bytes memory negative = abi.encode(GUARD_NOT_MAGIC_WORD);

        _guardClosed(address(this), unknown, false, errNoModule(), "unknown selector");
        _guardClosed(ENTRYPOINT, _guardValidateData(), true, abi.encode(uint256(1)), "validateUserOp");
        _guardExecuteClosed(execute);
        for (uint256 i = 0; i < 2; i++) {
            if (i == 1) vm.store(guardAccount, bytes32(STATE_SLOT), bytes32(stateOf(guardAccount) | LOCK));
            string memory tag = i == 0 ? "isValidSignature, LOCK off" : "isValidSignature, LOCK on";
            _guardClosedStatic(check, negative, string.concat(tag, ", STATICCALL"));
            _guardClosed(address(this), check, true, negative, string.concat(tag, ", CALL"));
        }
    }

    /// @notice After the same MIGRA, an unknown selector with a positive value follows the rule at value zero:
    /// NoModule() after the prefix read of the designator, and the value is not credited.
    function test_migra_designator_unknownSelectorWithValue_NoModule_noCredit() public {
        _guardMigrate(guardTarget);
        _guardClosed(
            address(this), abi.encodePacked(GUARD_UNKNOWN_SEL, bytes32(0)), 7 wei, false, errNoModule(), "with value"
        );
    }

    /// @notice Control. The code of the delegate named directly, with its own code hash, is an admissible module:
    /// the same MIGRA flow reaches it, it runs in the storage of the account and its answers come back.
    function test_migra_control_delegateCodeNamedDirectly_isReached() public {
        _guardMigrate(guardDelegate);
        bytes memory unknown = abi.encodePacked(GUARD_UNKNOWN_SEL, bytes32(uint256(1)));
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (bytes32(uint256(3)), hex"00"));

        startDiff();
        (bool ok, bytes memory ret) = guardAccount.call(unknown);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "the module was refused");
        assertEq(ret, abi.encode(DELEGATE_WORD), "the module did not answer");
        assertEq(_guardDelegationsTo(a, guardDelegate), 1, "the module was not reached once");
        assertEq(_guardCodeCopies(a, guardDelegate), 1, "prefix reads of the module code");
        assertEq(vm.load(guardAccount, DELEGATE_MARKER_SLOT), bytes32(uint256(1)), "the module did not run");

        (ok, ret) = staticRaw(guardAccount, check);
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret, abi.encode(GUARD_MAGIC_WORD), "isValidSignature: not the module's word");
    }

    // ==================================================================================================== helpers

    /// @dev MIGRA with no certificate and the pair (`module`, its code hash). The stand-in answers the reply that
    /// the checks contract gives to an authorized operation with these bytes.
    function _guardMigrate(address module) private {
        MigraWorld memory w = loadWorld();
        bytes32 codeHash = module.codehash;
        uint256[4] memory before = snapshotSlots(guardAccount);
        guardChecks.script(plainReply(w, module, codeHash), false);
        (bool ok, bytes memory ret) = guardAccount.call(plainMigra(w, module, codeHash, blankSig(), blankSig()));
        assertTrue(ok, "setup: the MIGRA was refused");
        assertEq(ret.length, 0, "setup: MIGRA returns nothing");
        assertMigrated(guardAccount, before, w.root0, module, codeHash, "setup: MIGRA");
    }

    function _guardValidateData() private view returns (bytes memory) {
        PackedUserOperation memory op;
        op.sender = guardAccount;
        op.callData = abi.encodePacked(SEL_EXEC4337, bytes32(uint256(4)));
        op.signature = hex"00";
        return abi.encodeCall(IGlauxAccount.validateUserOp, (op, bytes32(uint256(5)), GUARD_PREFUND));
    }

    function _guardDelegations(Vm.AccountAccess[] memory a) private pure returns (uint256) {
        return countCalls(a, address(0), address(0), VmSafe.AccountAccessKind.DelegateCall, true);
    }

    function _guardDelegationsTo(Vm.AccountAccess[] memory a, address code) private pure returns (uint256) {
        return countCalls(a, address(0), code, VmSafe.AccountAccessKind.DelegateCall);
    }

    function _guardCodeCopies(Vm.AccountAccess[] memory a, address code) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Extcodecopy && a[i].account == code) n++;
        }
    }

    function _guardModuleSlotReads(Vm.AccountAccess[] memory a) private view returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account != guardAccount) continue;
                uint256 slot = uint256(s[j].slot);
                if (slot == MODULE_SLOT || slot == MODULE_HASH_SLOT) n++;
            }
        }
    }

    /// @dev The account answered by itself after the prefix read of the designator: the outcome and the bytes are
    /// its own, both module slots were read, the designator was copied once, the only DELEGATECALL is the clone's,
    /// no storage was written and the delegate did not run in the account.
    function _guardAssertClosed(Observed memory o, bool succeeds, bytes memory out, string memory tag) private view {
        assertEq(o.ok, succeeds, string.concat(tag, ": outcome"));
        assertEq(o.ret, out, string.concat(tag, ": returndata"));
        assertEq(_guardDelegations(o.accesses), 1, string.concat(tag, ": a DELEGATECALL beyond the clone's"));
        assertEq(_guardDelegationsTo(o.accesses, guardTarget), 0, string.concat(tag, ": DELEGATECALL to the module"));
        assertEq(_guardDelegationsTo(o.accesses, guardDelegate), 0, string.concat(tag, ": DELEGATECALL to delegate"));
        assertEq(_guardCodeCopies(o.accesses, guardTarget), 1, string.concat(tag, ": prefix reads of the module code"));
        assertEq(_guardModuleSlotReads(o.accesses), 2, string.concat(tag, ": module slot reads"));
        assertEq(countWrites(o.accesses, guardAccount, true), 0, string.concat(tag, ": storage write"));
        assertEq(vm.load(guardAccount, DELEGATE_MARKER_SLOT), bytes32(0), string.concat(tag, ": the delegate ran"));
    }

    /// @dev A call at value zero from `from` that the account answers by itself, with the four slots and the
    /// balance as they were.
    function _guardClosed(address from, bytes memory data, bool succeeds, bytes memory out, string memory tag) private {
        _guardClosed(from, data, 0, succeeds, out, tag);
    }

    /// @dev The same with `value` sent by `from`; a refusal leaves the value with the caller.
    function _guardClosed(
        address from,
        bytes memory data,
        uint256 value,
        bool succeeds,
        bytes memory out,
        string memory tag
    ) private {
        uint256[4] memory slots = snapshotSlots(guardAccount);
        uint256 balance = guardAccount.balance;
        Observed memory o;
        startDiff();
        if (from != address(this)) vm.prank(from);
        (o.ok, o.ret) = guardAccount.call{value: value}(data);
        o.accesses = stopDiff();
        _guardAssertClosed(o, succeeds, out, tag);
        assertSlotsUnchanged(guardAccount, slots);
        assertEq(guardAccount.balance, balance, string.concat(tag, ": balance changed"));
    }

    /// @dev SEL_EXEC4337 from the EntryPoint after MIGRA: BadState() with no read of the module pair or of the
    /// module code, nothing written (spec §7.2).
    function _guardExecuteClosed(bytes memory data) private {
        uint256[4] memory slots = snapshotSlots(guardAccount);
        uint256 balance = guardAccount.balance;
        startDiff();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = guardAccount.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertFalse(ok, "execute4337: outcome");
        assertEq(ret, errBadState(), "execute4337: returndata");
        assertEq(_guardModuleSlotReads(a), 0, "execute4337: a module slot was read");
        assertEq(_guardCodeCopies(a, guardTarget), 0, "execute4337: the module code was read");
        assertEq(_guardDelegations(a), 1, "execute4337: a DELEGATECALL beyond the clone's");
        assertEq(countWrites(a, guardAccount, true), 0, "execute4337: storage write");
        assertSlotsUnchanged(guardAccount, slots);
        assertEq(guardAccount.balance, balance, "execute4337: balance changed");
    }

    /// @dev The same by STATICCALL, which always succeeds here.
    function _guardClosedStatic(bytes memory data, bytes memory out, string memory tag) private {
        uint256[4] memory slots = snapshotSlots(guardAccount);
        Observed memory o;
        startDiff();
        (o.ok, o.ret) = staticRaw(guardAccount, data);
        o.accesses = stopDiff();
        _guardAssertClosed(o, true, out, tag);
        assertSlotsUnchanged(guardAccount, slots);
    }
}
