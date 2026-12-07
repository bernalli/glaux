// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 10 real SLH verifications per test (births included); none in setUp.
// After MIGRA (spec §6.4 «Dopo MIGRA», §7.1, §7.2, §7.3, §7.4, §7.8): MIGRA again is BadState at step 1; every curve
// operation is refused (BadState, validationData 1, 0xffffffff); MODE_PQ never goes back to zero.

import {MigraBench} from "./MigraBench.sol";
import {PqbWire, HashOpen, Delivery} from "../pq/PqbKit.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";

contract MigraAfterTest is MigraBench {
    bytes internal birthWire;

    /// @dev Birth of account A and a MIGRA without certificates (module 0). SLH: 4.
    function _migrated() private returns (bytes memory wire) {
        bytes[] memory data = born(A_K0);
        birthWire = data[0];
        wire = migraOf(data);
        migrates(wire, "setup: MIGRA");
        assertTrue(stateWord() & MODE_PQ != 0, "setup: MODE_PQ on");
    }

    /// @dev The HashOpening of the birth: the curve configuration of account A (seats 0, 1, 2 held by the public
    /// test scalars 1, 2, 3, kind 3).
    function _opening() private view returns (bytes memory) {
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(birthWire, 4);
        require(ok, "birth opening");
        return slice(birthWire, 4, h.end);
    }

    function _modePqKept(bytes32[5] memory before, string memory label) private view {
        assertTrue(stateWord() & MODE_PQ != 0, string.concat(label, ": MODE_PQ went back to zero"));
        assertFiveSlots(before, label);
    }

    // ----------------------------------------------------------------------------------- MIGRA again

    /// @dev The same bytes again, and another valid MIGRA of the same account: BadState at step 1, no call to the
    /// verifier. SLH: 4.
    function test_MIGRA_after_1_BadState_migraAgain() public {
        bytes memory wire = _migrated();
        bytes32[5] memory before = fiveSlots(acct);
        rejectsUnverified(wire, badState(), "after MIGRA: the same MIGRA");
        (, bytes[] memory other) = readVector(A_K1);
        rejectsUnverified(migraOf(other), badState(), "after MIGRA: a MIGRA with one certificate");
        rejectsUnverified(setByte(wire, 4, 5), badState(), "after MIGRA: MIGRA with k = 5");
        _modePqKept(before, "after MIGRA again");
    }

    // ------------------------------------------------------------------------- curve operations

    /// @dev A native curve spend signed by two current seats: BadState (spec §7.1: the state guard precedes every
    /// read of the body). Also with an empty and a malformed body. SLH: 4.
    function test_MIGRA_after_BadState_curveSpend() public {
        _migrated();
        bytes32[5] memory before = fiveSlots(acct);
        bytes memory spend = curveSpendData(
            _opening(), [uint256(0), uint256(1)], [uint256(1), uint256(2)], 0, block.timestamp + 1000, hex"00"
        );
        rejects(spend, 0, badState(), "after MIGRA: curve spend");
        rejects(abi.encodePacked(SEL_SPEND), 0, badState(), "after MIGRA: spend without body");
        rejects(bytes.concat(spend, hex"00"), 0, badState(), "after MIGRA: spend with one byte more");
        _modePqKept(before, "after the curve spends");
    }

    /// @dev updateAndSpend and config: BadState (spec §7.4 applyUpdate: the state guard comes first). SLH: 4.
    function test_MIGRA_after_BadState_updateAndSpendAndConfig() public {
        _migrated();
        bytes32[5] memory before = fiveSlots(acct);
        bytes memory spend = curveSpendData(
            _opening(), [uint256(0), uint256(2)], [uint256(1), uint256(3)], 0, block.timestamp + 1000, hex"00"
        );
        rejects(
            abi.encodePacked(SEL_UPDATE_SPEND, uint8(1), slice(spend, 4, spend.length)), 0, badState(), "updateAndSpend"
        );
        rejects(abi.encodePacked(SEL_UPDATE_SPEND), 0, badState(), "updateAndSpend without body");
        rejects(abi.encodePacked(SEL_CONFIG, slice(spend, 9, spend.length)), 0, badState(), "config");
        rejects(abi.encodePacked(SEL_CONFIG), 0, badState(), "config without body");
        _modePqKept(before, "after updateAndSpend and config");
    }

    /// @dev validateUserOp from EntryPoint answers 1 with no prefund (spec §7.2: MODE_PQ returns 1 before any
    /// payment); execute4337 from EntryPoint selects the module and is NoModule, the MIGRA having installed none
    /// (spec §6.5). SLH: 4.
    function test_MIGRA_after_4337Refused() public {
        _migrated();
        bytes32[5] memory before = fiveSlots(acct);
        bytes32 userOpHash = keccak256("user operation after MIGRA");
        bytes memory callData = abi.encodePacked(SEL_EXEC4337, bytes32(0), uint16(0), uint8(0));
        PackedUserOperation memory op;
        op.sender = acct;
        op.callData = callData;
        op.signature = userOpSignature(
            _opening(), [uint256(0), uint256(1)], [uint256(1), uint256(2)], userOpHash, block.timestamp + 1000
        );
        uint256 entryBalance = ENTRYPOINT.balance;
        uint256 accountBalance = acct.balance;
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) =
            acct.call(abi.encodeCall(IGlauxAccount.validateUserOp, (op, userOpHash, uint256(1 ether / 1000))));
        assertTrue(ok, "validateUserOp does not revert");
        assertEq(ret, abi.encode(uint256(1)), "validateUserOp answers 1");
        assertEq(ENTRYPOINT.balance, entryBalance, "no prefund to EntryPoint");
        assertEq(acct.balance, accountBalance, "account balance");
        vm.prank(ENTRYPOINT);
        (ok, ret) = acct.call(callData);
        assertFalse(ok, "execute4337 refused");
        assertEq(ret, errorOf("NoModule"), "execute4337: NoModule");
        _modePqKept(before, "after the 4337 entries");
    }

    /// @dev isValidSignature answers 0xffffffff; decodeValidation in modes 1 and 2 is BadState (spec §7.2, §7.3).
    /// SLH: 4.
    function test_MIGRA_after_1271AndDecodeRefused() public {
        _migrated();
        bytes32[5] memory before = fiveSlots(acct);
        bytes32 message = keccak256("message after MIGRA");
        bytes memory signature = userOpSignature(
            _opening(), [uint256(0), uint256(1)], [uint256(1), uint256(2)], message, block.timestamp + 1000
        );
        (bool ok, bytes memory ret) = acct.call(abi.encodeCall(IGlauxAccount.isValidSignature, (message, signature)));
        assertTrue(ok, "isValidSignature does not revert");
        assertEq(ret, abi.encode(bytes4(0xffffffff)), "isValidSignature answers 0xffffffff");
        bytes memory callData = abi.encodePacked(SEL_EXEC4337, bytes32(0), uint16(0), uint8(0));
        (ok, ret) = acct.call(abi.encodeCall(IGlauxAccount.decodeValidation, (1, callData, signature, message)));
        assertFalse(ok, "decodeValidation mode 1 refused");
        assertEq(ret, badState(), "decodeValidation mode 1: BadState");
        (ok, ret) = acct.call(abi.encodeCall(IGlauxAccount.decodeValidation, (2, bytes(""), signature, message)));
        assertFalse(ok, "decodeValidation mode 2 refused");
        assertEq(ret, badState(), "decodeValidation mode 2: BadState");
        _modePqKept(before, "after 1271 and decodeValidation");
    }

    // ------------------------------------------------------------------------- MODE_PQ never goes down

    /// @dev The PQ operations that the corpus delivers after the same MIGRA (a certificate, a PQ spend, a module
    /// change), whatever their outcome: MODE_PQ stays on after each (spec §5.4: MIGRA applied, irreversible).
    /// SLH: 4 + 2 + 2 + 2.
    function test_MIGRA_after_modePqNeverDrops() public {
        bytes memory wire = _migrated();
        string[3] memory ids = ["vs-1-n3-m3-p01-pq-k1-det", "vs-1-n3-m3-p01-spend-det", "vs-1-n3-m3-p01-module-det"];
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < 3; i++) {
            vm.revertToState(snap);
            (, bytes[] memory data) = readVector(ids[i]);
            assertEq(keccak256(migraOf(data)), keccak256(wire), "the vector starts with the same MIGRA");
            bytes memory next = data[data.length - 1];
            deliver(next, 0);
            assertTrue(stateWord() & MODE_PQ != 0, string.concat(ids[i], ": MODE_PQ went back to zero"));
            assertTrue(stateWord() & ANCHORED != 0, string.concat(ids[i], ": ANCHORED went back to zero"));
        }
        vm.revertToState(snap);
        bytes32[5] memory before = fiveSlots(acct);
        rejectsUnverified(wire, badState(), "MIGRA after the other PQ operations");
        _modePqKept(before, "end");
    }
}
