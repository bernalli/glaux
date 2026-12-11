// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Acct, CurveFixture, CurveOps} from "../spend/CurveFixture.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxRef, GlauxEncoder, ECall, EPqSig, EPqOpening} from "../lib/GlauxEncoder.sol";

contract ModuleEcho {
    function markReservedBit() external {
        uint256 slot = G.STATE_SLOT;
        assembly ("memory-safe") {
            sstore(slot, or(sload(slot), shl(61, 1)))
        }
    }

    fallback(bytes calldata input) external payable returns (bytes memory) {
        if (input[0] == 0xff) {
            assembly ("memory-safe") {
                let p := mload(0x40)
                calldatacopy(p, 0, calldatasize())
                revert(p, calldatasize())
            }
        }
        return input;
    }
}

contract LockedQuery {
    function query() external {
        (bool ok, bytes memory result) = msg.sender.call(hex"decafbad");
        require(!ok && keccak256(result) == keccak256(abi.encodePacked(G.NoModule.selector)));
    }
}

contract ModuleStateMutator {
    function xorState(uint256 mask) external {
        uint256 slot = G.STATE_SLOT;
        assembly ("memory-safe") {
            sstore(slot, xor(sload(slot), mask))
        }
    }
}

contract GlauxPqModuleTest is CurveFixture {
    address private account;
    address private constant MODULE = address(0xb012);
    bytes32 private moduleHash;
    bytes private callData;

    function setUp() public override {
        super.setUp();
        account = _account3("module", 3, 3, 1).addr;
        vm.etch(MODULE, type(ModuleEcho).runtimeCode);
        moduleHash = MODULE.codehash;
        (EPqOpening memory opening, EPqSig memory a, EPqSig memory b) = _opening();
        bytes32 root = GlauxRef.pqRoot(opening.pqEpoch, opening.keyIds);
        vm.store(account, bytes32(G.STATE_SLOT), bytes32(_state(account) | G.MODE_PQ));
        vm.store(account, bytes32(G.PQ_ROOT_SLOT), root);
        vm.store(account, bytes32(G.MODULE_SLOT), bytes32(uint256(7) << 160));
        // v0.6.0: the signed struct carries the module triple; the default init policy hash is zero.
        bytes32 digest = GlauxRef.wrap(
            account, keccak256(abi.encode(G.PQMODULE_TYPEHASH, root, uint32(8), MODULE, moduleHash, bytes32(0)))
        );
        _expectProof(a, digest);
        _expectProof(b, digest);
        callData = GlauxEncoder.opPqModule(opening, MODULE, moduleHash, a, b);
    }

    function _opening() private pure returns (EPqOpening memory opening, EPqSig memory a, EPqSig memory b) {
        a = EPqSig(0, bytes32(uint256(19)), new bytes(G.SLH_SIG_LEN));
        b = EPqSig(2, bytes32(uint256(37)), new bytes(G.SLH_SIG_LEN));
        opening.pqEpoch = 3;
        opening.keyIds[a.index] = keccak256(abi.encodePacked(a.pk));
        opening.keyIds[b.index] = keccak256(abi.encodePacked(b.pk));
    }

    function _expectProof(EPqSig memory sig, bytes32 digest) private {
        bytes memory request = abi.encodeCall(
            GlauxSlhVerifier.verifyPure, (abi.encodePacked(sig.pk), "", abi.encodePacked(digest), sig.sig)
        );
        vm.mockCall(SLH_VERIFIER, request, abi.encode(uint256(1)));
    }

    function test_moduleChangeWritesBothSlotsAndEmitsLocalValues() public {
        bytes memory request = callData;
        vm.record();
        vm.recordLogs();
        (bool ok, bytes memory result) = account.call(request);
        (, bytes32[] memory writes) = vm.accesses(account);
        assertTrue(ok);
        assertEq(result.length, 0);
        // v0.6.0: the module pair and the init policy hash are written together, in this order.
        assertEq(writes.length, 3);
        assertEq(writes[0], bytes32(G.MODULE_SLOT));
        assertEq(writes[1], bytes32(G.MODULE_HASH_SLOT));
        assertEq(writes[2], bytes32(G.INIT_POLICY_SLOT));
        assertEq(vm.load(account, writes[0]), bytes32((uint256(8) << 160) | uint160(MODULE)));
        assertEq(vm.load(account, writes[1]), moduleHash);
        assertEq(vm.load(account, writes[2]), bytes32(0));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, account);
        assertEq(logs[0].topics[0], keccak256("ModuleChanged(uint32,address,bytes32,bytes32)"));
        assertEq(logs[0].data, abi.encode(uint32(8), MODULE, moduleHash, bytes32(0)));
    }

    function test_eachChangedResponseWordFailsBeforeWriting() public {
        bytes memory request = callData;
        // The reply runtime copies the four constant words following its code: nextEpoch, module, codeHash and
        // initPolicyHash (128 bytes, PUSH1 0x80 for the size).
        for (uint256 i; i < 4; ++i) {
            uint256[4] memory reply = [uint256(8), uint256(uint160(MODULE)), uint256(moduleHash), uint256(0)];
            reply[i] ^= 1;
            vm.etch(CHECKS, bytes.concat(hex"6080600a5f3960805ff3", abi.encode(reply)));
            vm.record();
            (bool ok, bytes memory result) = account.call(request);
            (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(account);
            assertFalse(ok);
            assertEq(result, abi.encodePacked(G.BadState.selector));
            bool readSchema;
            for (uint256 j; j < reads.length; ++j) {
                if (reads[j] == bytes32(G.MODULE_SLOT)) readSchema = true;
            }
            assertTrue(readSchema);
            assertEq(writes.length, 0);
        }
    }

    function _installModule() private {
        (bool ok, bytes memory result) = account.call(callData);
        assertTrue(ok);
        assertEq(result.length, 0);
    }

    function test_forwardPreservesSuccessAndRevertData() public {
        _installModule();
        for (uint256 i = 1; i <= 65; ++i) {
            bytes memory input = new bytes(i);
            input[i - 1] = 0x7d;
            (bool ok, bytes memory result) = account.call(input);
            assertTrue(ok);
            assertEq(result, input);
            input[0] = 0xff;
            (ok, result) = account.call(input);
            assertFalse(ok);
            assertEq(result, input);
        }
    }

    function test_reservedBitChangeRevertsAndRollsBack() public {
        _installModule();
        uint256 beforeState = _state(account);
        assertEq(beforeState & G.RESERVED_BITS, 0);
        (bool ok, bytes memory result) = account.call(abi.encodeCall(ModuleEcho.markReservedBit, ()));
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.BadState.selector));
        assertEq(_state(account), beforeState);
        // Control the fixture's effect in its own storage.
        ModuleEcho(payable(MODULE)).markReservedBit();
        assertEq(vm.load(MODULE, bytes32(G.STATE_SLOT)), bytes32(uint256(1) << 61));
    }

    function test_fixtureRuntimeContainsItsStorageReadAndWrite() public view {
        bytes memory code = MODULE.code;
        uint256 metadataSize = uint8(code[code.length - 1]) | (uint256(uint8(code[code.length - 2])) << 8);
        uint256 stop = code.length - metadataSize - 2;
        uint256 loads;
        uint256 stores;
        for (uint256 pc; pc < stop; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op == 0x54) ++loads;
            if (op == 0x55) ++stores;
            if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
        }
        assertEq(loads, 1);
        assertEq(stores, 1);
    }

    /// @notice In active PQ mode an unknown selector with value is forwarded to the admissible module with its value:
    /// the module's revert data and return data reach the caller unchanged, and the value stays only when the
    /// delegation succeeds. Module identity is checked before forwarding, with or without value: a module whose code
    /// no longer matches the stored hash, or that has no code, gives NoModule.
    function test_valueAndModuleIdentityPrecedeForwarding() public {
        _installModule();
        uint256 balanceBefore = account.balance;

        // ModuleEcho reverts with its input when the first byte is 0xff: the value is returned to the caller.
        bytes memory input = hex"ff0123";
        (bool ok, bytes memory result) = account.call{value: 1}(input);
        assertFalse(ok);
        assertEq(result, input);
        assertEq(account.balance, balanceBefore);

        // Any other input is echoed by the payable module, and the value is credited to the account.
        bytes memory echoed = hex"7d0123";
        (ok, result) = account.call{value: 1}(echoed);
        assertTrue(ok);
        assertEq(result, echoed);
        assertEq(account.balance, balanceBefore + 1);

        vm.etch(MODULE, hex"00");
        for (uint256 value; value < 2; ++value) {
            (ok, result) = account.call{value: value}(echoed);
            assertFalse(ok);
            assertEq(result, abi.encodePacked(G.NoModule.selector));
        }
        vm.etch(MODULE, "");
        for (uint256 value; value < 2; ++value) {
            (ok, result) = account.call{value: value}(echoed);
            assertFalse(ok);
            assertEq(result, abi.encodePacked(G.NoModule.selector));
        }
        assertEq(account.balance, balanceBefore + 1);
    }

    /// @notice With an admissible module installed, an unknown selector is refused with NoModule, with or without
    /// value, unless ANCHORED is set and LOCK is clear (v0.6.0: MODE_PQ and UPGRADED no longer matter, so an
    /// anchored account whose module is installed forwards before MIGRA too). The rejected calls read only the state
    /// word and roll back the value transfer.
    function test_stateGuardPrecedesModuleSlotsForUnknownSelector() public {
        _installModule();
        uint256 installed = _state(account);
        assertEq(installed & (G.ANCHORED | G.LOCK | G.MODE_PQ | G.UPGRADED), G.ANCHORED | G.MODE_PQ);
        uint256 upgraded = (installed & ~G.MODE_PQ) | G.UPGRADED;
        uint256[6] memory states = [
            installed | G.LOCK,
            installed & ~G.ANCHORED,
            upgraded | G.LOCK,
            (installed | G.UPGRADED) & ~G.ANCHORED,
            installed | G.UPGRADED | G.LOCK,
            uint256(0)
        ];
        for (uint256 s; s < states.length; ++s) {
            vm.store(account, bytes32(G.STATE_SLOT), bytes32(states[s]));
            for (uint256 value; value < 2; ++value) {
                _assertRefusedBeforeModuleSlots(hex"7d0123", value);
                _assertRefusedBeforeModuleSlots(hex"decafbad", value);
            }
            assertEq(_state(account), states[s]);
        }

        uint256 balanceBefore = account.balance;
        // The last row is the pre-MIGRA opt-in: ANCHORED alone, LOCK, MODE_PQ and UPGRADED clear.
        uint256[4] memory admitted = [installed, upgraded, installed | G.UPGRADED, installed & ~G.MODE_PQ];
        for (uint256 s; s < admitted.length; ++s) {
            vm.store(account, bytes32(G.STATE_SLOT), bytes32(admitted[s]));
            (bool ok, bytes memory result) = account.call{value: 1}(hex"7d0123");
            assertTrue(ok);
            assertEq(result, hex"7d0123");
        }
        assertEq(account.balance, balanceBefore + admitted.length);
    }

    function _assertRefusedBeforeModuleSlots(bytes memory input, uint256 value) private {
        uint256 balanceBefore = account.balance;
        vm.record();
        (bool ok, bytes memory result) = account.call{value: value}(input);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(account);
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.NoModule.selector));
        assertEq(account.balance, balanceBefore);
        assertEq(writes.length, 0);
        assertEq(reads.length, 1);
        assertEq(reads[0], bytes32(G.STATE_SLOT));
    }

    function test_lockedCallbackReadsStateBeforeEitherModuleSlot() public {
        _installModule();
        uint256 beforeState = _state(account);
        bytes memory request = _spendWithCallback(beforeState, new LockedQuery());
        vm.startStateDiffRecording();
        (bool ok, bytes memory result) = account.call(request);
        Vm.AccountAccess[] memory frames = vm.stopAndReturnStateDiff();
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(_state(account), beforeState + 1);

        uint256 matches;
        for (uint256 i; i < frames.length; ++i) {
            Vm.AccountAccess memory f = frames[i];
            if (
                f.account != IMPL || f.kind != VmSafe.AccountAccessKind.DelegateCall
                    || keccak256(f.data) != keccak256(hex"decafbad")
            ) continue;
            ++matches;
            assertTrue(f.reverted);
            assertEq(f.storageAccesses.length, 1);
            Vm.StorageAccess memory op = f.storageAccesses[0];
            assertEq(op.account, account);
            assertFalse(op.isWrite);
            assertEq(op.slot, bytes32(G.STATE_SLOT));
            assertEq(uint256(op.previousValue), (beforeState + 1) | G.LOCK);
        }
        assertEq(matches, 1);
        (ok, result) = account.call(hex"decafbad");
        assertTrue(ok);
        assertEq(result, hex"decafbad");
    }

    function _spendWithCallback(uint256 st, LockedQuery target) private returns (bytes memory) {
        (EPqOpening memory opening, EPqSig memory a, EPqSig memory b) = _opening();
        bytes32 root = GlauxRef.pqRoot(opening.pqEpoch, opening.keyIds);
        ECall[] memory calls = CurveOps.oneCall(address(target), 0, abi.encodeCall(LockedQuery.query, ()));
        bytes32 digest = GlauxRef.wrap(
            account,
            keccak256(
                abi.encode(
                    G.PQSPEND_TYPEHASH,
                    root,
                    block.chainid,
                    uint64(st & G.NONCE_MAX),
                    DEFAULT_VALID_UNTIL,
                    GlauxRef.callsHash(calls)
                )
            )
        );
        _expectProof(a, digest);
        _expectProof(b, digest);
        return GlauxEncoder.opPqSpend(DEFAULT_VALID_UNTIL, opening, a, b, calls);
    }

    function test_curveSpendAvoidsBothHelpers() public {
        Acct memory curve = _account3("curve-with-forwarding", 3, 3, 1);
        address target = address(0xF123);
        bytes memory request = _spendCalldata(_spendOp(curve, 0, 1, CurveOps.oneCall(target, 0, hex"1234")));
        vm.startStateDiffRecording();
        (bool ok,) = curve.addr.call(request);
        Vm.AccountAccess[] memory frames = vm.stopAndReturnStateDiff();
        assertTrue(ok);
        uint256 observed;
        for (uint256 i; i < frames.length; ++i) {
            Vm.AccountAccess memory f = frames[i];
            assertTrue(f.account != CHECKS && f.account != COLD);
            if (f.accessor == curve.addr && f.account == target && f.kind == VmSafe.AccountAccessKind.Call) ++observed;
        }
        assertEq(observed, 1);
    }

    function test_moduleEpochOverflowPrecedesSignatureChecking() public {
        vm.store(account, bytes32(G.MODULE_SLOT), bytes32(uint256(type(uint32).max) << 160));
        (bool ok, bytes memory reason) = account.call(callData);
        assertFalse(ok);
        // v0.6.0: checkPqModule refuses an exhausted epoch with BadState, after the exact framing, the root and the
        // module triple and before any signature check (no verifier mock is consulted for this call).
        assertEq(reason, abi.encodePacked(G.BadState.selector));
    }

    function test_forwardReturnGuardEnforcesMaskAndMonotonicModePq() public {
        address mutator = address(0xb013);
        vm.etch(mutator, type(ModuleStateMutator).runtimeCode);
        vm.store(account, bytes32(G.MODULE_SLOT), bytes32((uint256(8) << 160) | uint160(mutator)));
        vm.store(account, bytes32(G.MODULE_HASH_SLOT), mutator.codehash);
        uint256 beforeState = _state(account);

        (bool ok, bytes memory result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (G.LOCK)));
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.BadState.selector));
        assertEq(_state(account), beforeState);

        (ok, result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (G.MODE_PQ)));
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.BadState.selector));
        assertEq(_state(account), beforeState);

        (ok, result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (1)));
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(_state(account), beforeState ^ 1);

        uint256 upgraded = (beforeState & ~G.MODE_PQ) | G.UPGRADED;
        vm.store(account, bytes32(G.STATE_SLOT), bytes32(upgraded));
        (ok, result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (G.MODE_PQ)));
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(_state(account), upgraded | G.MODE_PQ);

        (ok, result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (G.MODE_PQ)));
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.BadState.selector));
        assertEq(_state(account), upgraded | G.MODE_PQ);

        vm.store(account, bytes32(G.STATE_SLOT), bytes32(beforeState));
        (ok, result) = account.call(abi.encodeCall(ModuleStateMutator.xorState, (G.UPGRADED)));
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.BadState.selector));
        assertEq(_state(account), beforeState);

        ModuleStateMutator(mutator).xorState(G.LOCK);
        assertEq(vm.load(mutator, bytes32(G.STATE_SLOT)), bytes32(G.LOCK));
    }

    function test_dirtyHighBitsInReplyFailBeforeWriting() public {
        uint256[2] memory masks = [uint256(1) << 32, uint256(1) << 160];
        for (uint256 i; i < 2; ++i) {
            uint256[4] memory reply = [uint256(8), uint256(uint160(MODULE)), uint256(moduleHash), uint256(0)];
            reply[i] |= masks[i];
            vm.etch(CHECKS, bytes.concat(hex"6080600a5f3960805ff3", abi.encode(reply)));
            vm.record();
            (bool ok, bytes memory result) = account.call(callData);
            (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(account);
            assertFalse(ok);
            assertEq(result, abi.encodePacked(G.BadState.selector));
            bool readSchema;
            for (uint256 j; j < reads.length; ++j) {
                if (reads[j] == bytes32(G.MODULE_SLOT)) readSchema = true;
            }
            assertTrue(readSchema);
            assertEq(writes.length, 0);
        }
    }

    function test_moduleRemovalPreservesIncrementedEpoch() public {
        vm.store(account, bytes32(G.MODULE_SLOT), bytes32((uint256(7) << 160) | uint160(MODULE)));
        vm.store(account, bytes32(G.MODULE_HASH_SLOT), moduleHash);
        (EPqOpening memory opening, EPqSig memory a, EPqSig memory b) = _opening();
        bytes32 root = GlauxRef.pqRoot(opening.pqEpoch, opening.keyIds);
        bytes32 digest = GlauxRef.wrap(
            account, keccak256(abi.encode(G.PQMODULE_TYPEHASH, root, uint32(8), address(0), bytes32(0), bytes32(0)))
        );
        _expectProof(a, digest);
        _expectProof(b, digest);
        bytes memory req = GlauxEncoder.opPqModule(opening, address(0), bytes32(0), a, b);
        (bool ok, bytes memory result) = account.call(req);
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(vm.load(account, bytes32(G.MODULE_SLOT)), bytes32(uint256(8) << 160));
        assertEq(vm.load(account, bytes32(G.MODULE_HASH_SLOT)), bytes32(0));
    }
}
