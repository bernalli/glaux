// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";

bytes32 constant MARKER_SLOT = keccak256("glaux.test.emptyCalldata.marker");

contract EmptyCalldataModule {
    fallback() external payable {
        bytes32 slot = MARKER_SLOT;
        assembly ("memory-safe") {
            sstore(slot, 1)
        }
    }
}

contract GlauxEmptyCalldataTest is BirthKit {
    address payable private account;

    function setUp() public override {
        super.setUp();
        bytes32 salt = keccak256("empty calldata");
        bytes memory deployed = callOkValue(NICK, 0, abi.encodePacked(salt, GlauxCommit.cloneInitCode(IMPL_ADDR)));
        account = payable(cloneAddress(salt));
        assertEq(deployed, abi.encodePacked(account));

        vm.etch(MODULE, type(EmptyCalldataModule).runtimeCode);
        _assertModuleContainsStore(MODULE.code);
        vm.store(account, bytes32(STATE_SLOT), bytes32(ANCHORED | MODE_PQ));
        vm.store(account, bytes32(MODULE_SLOT), bytes32((uint256(1) << 160) | uint160(MODULE)));
        vm.store(account, bytes32(MODULE_HASH_SLOT), MODULE.codehash);
    }

    function _assertModuleContainsStore(bytes memory code) private pure {
        uint256 metadataSize = (uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]);
        uint256 end = code.length - metadataSize - 2;
        uint256 stores;
        for (uint256 pc; pc < end; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op == 0x55) ++stores;
            if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
        }
        assertEq(stores, 1, "module SSTORE");
    }

    /// Spec 5.9: only the one-byte control may enter the implementation or touch storage.
    function test_cloneReceivesEmptyCalldata() public {
        address payable acct = account;
        uint256 beforeBalance = acct.balance;
        assertEq(vm.load(acct, MARKER_SLOT), bytes32(0));
        startDiff();
        assertEq(callOkValue(acct, 0, ""), hex"");
        assertEq(callOkValue(acct, 1 ether, ""), hex"");
        assertEq(acct.balance, beforeBalance + 1 ether);
        acct.transfer(2);
        assertTrue(acct.send(3));
        assertEq(callOkValue(acct, 0, hex"00"), hex"");
        Vm.AccountAccess[] memory frames = stopDiff();
        assertEq(acct.balance, beforeBalance + 1 ether + 5);
        assertEq(vm.load(acct, MARKER_SLOT), bytes32(uint256(1)));

        bool control;
        uint256 emptyCalls;
        uint256 controlCalls;
        uint256 moduleReads;
        uint256 markerWrites;
        for (uint256 i; i < frames.length; ++i) {
            Vm.AccountAccess memory f = frames[i];
            if (f.depth == 1 && f.accessor == address(this)) {
                if (f.account == address(vm)) continue;
                if (f.account == acct && f.kind == VmSafe.AccountAccessKind.Balance) continue;
            }
            bool isTopLevel = f.depth == 1 && f.kind == VmSafe.AccountAccessKind.Call && f.accessor == address(this)
                && f.account == acct;
            if (isTopLevel) {
                control = f.data.length != 0;
                if (control) {
                    assertEq(f.data, hex"00");
                    ++controlCalls;
                } else {
                    ++emptyCalls;
                }
            }
            if (!control) {
                assertTrue(f.kind != VmSafe.AccountAccessKind.DelegateCall, "empty calldata delegated");
                assertTrue(f.account != IMPL_ADDR && f.account != MODULE, "empty calldata reached a helper");
                assertTrue(isTopLevel && !f.reverted, "empty calldata spawned a subcall");
                assertEq(f.storageAccesses.length, 0, "empty calldata accessed storage");
            }
            for (uint256 j; j < f.storageAccesses.length; ++j) {
                Vm.StorageAccess memory op = f.storageAccesses[j];
                if (op.account != acct) continue;
                assertTrue(control, "empty calldata accessed account storage");
                if (f.account == IMPL_ADDR && !op.isWrite && !op.reverted && op.slot == bytes32(MODULE_SLOT)) {
                    ++moduleReads;
                }
                if (f.account == MODULE && op.isWrite && !op.reverted && op.slot == MARKER_SLOT) ++markerWrites;
            }
        }
        assertEq(emptyCalls, 4);
        assertEq(controlCalls, 1);
        assertEq(countCalls(frames, acct, IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall), 1);
        assertEq(countCalls(frames, acct, MODULE, VmSafe.AccountAccessKind.DelegateCall), 1);
        assertEq(moduleReads, 1);
        assertEq(markerWrites, 1);
    }

    function test_implementationRejectsZeroValueEmptyCalldataAndCloneOpening() public {
        _assertVirginFallback(IMPL_ADDR);
        BBirth memory birth = makeBirth(3, [uint8(3), 3, 3, 0], 0x501);
        bytes memory request = initCalldata(birth.segment);
        assertEq(createClone(birth.c), birth.acct);
        assertEq(callOkValue(birth.acct, 0, request), hex"");
        (bool ok, bytes memory reason) = IMPL_ADDR.call(request);
        assertFalse(ok);
        assertEq(reason, errBadConfig());
        assertEq(stateOf(IMPL_ADDR), 0);
    }

    function test_designatorRejectsZeroValueEmptyCalldataInVirginStorage() public {
        address delegated = address(0x7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", IMPL_ADDR));
        _assertVirginFallback(delegated);
    }

    function _assertVirginFallback(address target) private {
        startDiff();
        (bool ok, bytes memory reason) = target.call{value: 0}("");
        Vm.AccountAccess[] memory frames = stopDiff();
        assertFalse(ok);
        assertEq(reason, errNoModule());
        // The rejected CALL has no child. Its only storage access is the state guard.
        assertEq(frames.length, 1);
        Vm.AccountAccess memory f = frames[0];
        assertTrue(f.kind == VmSafe.AccountAccessKind.Call && f.reverted);
        assertEq(f.account, target);
        assertEq(f.storageAccesses.length, 1);
        Vm.StorageAccess memory op = f.storageAccesses[0];
        assertEq(op.account, target);
        assertEq(op.slot, bytes32(STATE_SLOT));
        assertFalse(op.isWrite);
        assertEq(op.previousValue, bytes32(0));
    }
}
