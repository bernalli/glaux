// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";

bytes32 constant MARKER_SLOT = keccak256("glaux.test.marker");

/// @notice Minimal module that marks a free storage slot on any call.
contract MarkerModule {
    fallback() external {
        bytes32 slot = MARKER_SLOT;
        assembly ("memory-safe") {
            sstore(slot, 1)
        }
    }
}

contract GlauxDesignatorEmptyCalldataTest is Test {
    address private constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address private constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address private constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address private constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
    address private constant MODULE_ADDR = address(0xB012);
    address private constant HOLDER = address(0xB020);
    address private constant CLONE = address(0xB021);

    address private implementation;

    function setUp() public {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        implementation = deployCode("GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        vm.etch(MODULE_ADDR, type(MarkerModule).runtimeCode);
        vm.etch(HOLDER, abi.encodePacked(hex"ef0100", implementation));
    }

    function test_markerModuleRuntimeContainsSstore() public view {
        bytes memory code = MODULE_ADDR.code;
        assertGt(code.length, 2);
        uint256 metadataSize = uint8(code[code.length - 1]) | (uint256(uint8(code[code.length - 2])) << 8);
        assertLt(metadataSize + 2, code.length);
        uint256 stop = code.length - metadataSize - 2;
        uint256 stores;
        for (uint256 pc; pc < stop; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op == 0x55) ++stores;
            if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
        }
        assertEq(stores, 1);
    }

    function test_designatorWithFreshStorage_emptyCalldataRevertsNoModule() public {
        vm.record();
        (bool ok, bytes memory result) = HOLDER.call{value: 0}("");
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(HOLDER);

        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.NoModule.selector));

        bool readState;
        bool readModule;
        bool readModuleHash;
        for (uint256 i; i < reads.length; ++i) {
            bytes32 slot = reads[i];
            if (slot == bytes32(G.STATE_SLOT)) readState = true;
            if (slot == bytes32(G.MODULE_SLOT)) readModule = true;
            if (slot == bytes32(G.MODULE_HASH_SLOT)) readModuleHash = true;
        }
        assertTrue(readState);
        assertFalse(readModule);
        assertFalse(readModuleHash);
        assertEq(writes.length, 0);
        assertEq(vm.load(HOLDER, MARKER_SLOT), bytes32(0));

        // Positive write control for the same holder and recording session. Since v0.6.0 only nonempty calldata
        // forwards to a module, so the control sends one byte.
        _seedForwardingStorage(HOLDER);
        (ok,) = HOLDER.call{value: 0}(hex"00");
        assertTrue(ok);
        (, writes) = vm.accesses(HOLDER);
        assertEq(writes.length, 1);
        assertEq(writes[0], MARKER_SLOT);
    }

    /// @notice v0.6.0: empty calldata never forwards to a module, even on a designator with forwarding storage. It
    /// reverts NoModule and leaves the marker slot untouched; one byte of calldata does forward (next test).
    function test_designatorWithForwardingStorage_emptyCalldataRevertsNoModule() public {
        _seedForwardingStorage(HOLDER);

        (bool ok, bytes memory result) = HOLDER.call{value: 0}("");
        assertFalse(ok);
        assertEq(result, abi.encodePacked(G.NoModule.selector));
        assertEq(vm.load(HOLDER, MARKER_SLOT), bytes32(0));
        assertEq(vm.load(MODULE_ADDR, MARKER_SLOT), bytes32(0));
    }

    function test_designatorWithForwardingStorage_oneByteCalldataReachesModule() public {
        _seedForwardingStorage(HOLDER);

        (bool ok, bytes memory result) = HOLDER.call{value: 0}(hex"00");
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(vm.load(HOLDER, MARKER_SLOT), bytes32(uint256(1)));
        assertEq(vm.load(MODULE_ADDR, MARKER_SLOT), bytes32(0));
    }

    function test_cloneEmptyCalldataNeverReachesImplementation() public {
        // Execute clone creation code via CREATE instead of slicing a fixed prologue offset.
        bytes memory initCode = GlauxCommit.cloneInitCode(implementation);
        address created;
        assembly ("memory-safe") {
            created := create(0, add(initCode, 32), mload(initCode))
        }
        assertTrue(created != address(0));
        bytes memory runtime = created.code;
        assertEq(runtime.length, 52);
        vm.etch(CLONE, runtime);

        _seedForwardingStorage(CLONE);

        vm.startStateDiffRecording();
        (bool ok, bytes memory result) = CLONE.call{value: 0}("");
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(vm.load(CLONE, MARKER_SLOT), bytes32(0));

        (ok, result) = CLONE.call{value: 0}(hex"00");
        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(vm.load(CLONE, MARKER_SLOT), bytes32(uint256(1)));

        VmSafe.AccountAccess[] memory frames = vm.stopAndReturnStateDiff();
        uint256 implementationCalls;
        for (uint256 i; i < frames.length; ++i) {
            VmSafe.AccountAccess memory frame = frames[i];
            if (frame.account != implementation || frame.kind != VmSafe.AccountAccessKind.DelegateCall) continue;
            ++implementationCalls;
            assertEq(frame.data, hex"00", "only nonempty calldata may reach the implementation");
        }
        assertEq(implementationCalls, 1);
    }

    function _seedForwardingStorage(address target) private {
        vm.store(target, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ));
        // A state in PQ mode holds a nonzero root, which the return check of a forward requires (spec §5.10).
        vm.store(target, bytes32(G.PQ_ROOT_SLOT), keccak256("glaux.test.designator.root"));
        vm.store(target, bytes32(G.MODULE_SLOT), bytes32(GlauxState.packModule(MODULE_ADDR, 1)));
        vm.store(target, bytes32(G.MODULE_HASH_SLOT), MODULE_ADDR.codehash);
    }
}
