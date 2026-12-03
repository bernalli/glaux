// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 62 real SLH verifications per test (births included); none in setUp.
// Boundary and bridge of SEL_MIGRA (spec §5.1 «Confine fra I e R», §5.6 «Ponte», port 2 and «Custodia»; §11
// ES-20, ES-21): the implementation reaches the cold runtime once, with the whole calldata; the cold runtime
// calls port 2 once, with the canonical request; an answer of the checks contract altered in one word, replaced
// by the answer of another valid request, of another length, or a revert outside the closed list is BadState with
// no effect. The doubles run the real runtimes (copies) in the same frames: with mode 0 they change no outcome.

import {MigraBench} from "./MigraBench.sol";
import {PqbWorld, Delivery} from "../pq/PqbKit.sol";

contract MigraColdReturnStub {
    bytes32 private constant STATE_SLOT = bytes32(uint256(keccak256("glaux.account.state")) - 1);
    address private immutable REAL;
    uint256 private immutable MODE;

    constructor(address real, uint256 mode) {
        REAL = real;
        MODE = mode;
    }

    fallback(bytes calldata input) external payable returns (bytes memory) {
        if (MODE == 0) return "";
        if (MODE == 1) return abi.encode(uint256(1));
        if (MODE == 2) return new bytes(127);
        if (MODE == 3) return new bytes(129);
        if (MODE == 4) {
            (bool ok,) = REAL.delegatecall(input);
            require(ok, "cold stub: real");
            return abi.encode(uint256(0), uint256(0), uint256(0), uint256(0));
        }
        bytes32 slot = STATE_SLOT;
        assembly {
            sstore(slot, or(sload(slot), shl(56, 1)))
        }
        return abi.encode(uint256(2), uint256(0), uint256(0), uint256(0));
    }
}

contract MigraChecksWriteStub {
    address private immutable REAL;

    constructor(address real) {
        REAL = real;
    }

    fallback(bytes calldata input) external payable returns (bytes memory out) {
        assembly {
            sstore(99, 1)
        }
        bool ok;
        (ok, out) = REAL.delegatecall(input);
        if (!ok) {
            assembly {
                revert(add(out, 32), mload(out))
            }
        }
    }
}

contract MigraBridgeTest is MigraBench {
    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev Delivers `wire` with the doubles in place and expects exactly `err`, the five slots and the balances
    /// unchanged; returns what the doubles saw.
    function _refused(bytes memory wire, bytes memory request, bytes memory err, string memory label)
        private
        returns (BridgeSeen memory s)
    {
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        Delivery memory r;
        (r, s) = deliverBridged(wire, request);
        assertFalse(r.ok, string.concat(label, ": accepted, a rejection was expected"));
        assertEq(r.ret, err, string.concat(label, ": revert data"));
        assertFiveSlots(before, label);
        assertEq(acct.balance, accountBalance, string.concat(label, ": account balance"));
        assertEq(world.sender.balance, senderBalance, string.concat(label, ": sender balance"));
    }

    /// @dev Birth of `id` with the doubles in place; returns the MIGRA wire and the request of port 2.
    function _bridged(string memory id) private returns (bytes memory wire, bytes memory request, Migra memory m) {
        installBridgeDoubles();
        wire = migraOf(born(id));
        m = parseMigra(wire);
        request = migraRequest(wire, pqRootNow());
    }

    // --------------------------------------------------------------------------- faithful: once and once

    /// @dev The implementation reaches the cold runtime once, with the calldata unchanged; the cold runtime calls
    /// port 2 once, with selector || abi.encode(0, PQ_ROOT_SLOT, 0, calldata from byte 4); every effect of §7.8.
    function _faithful(string memory id) private {
        (bytes memory wire, bytes memory request,) = _bridged(id);
        migratesBridged(wire, request, id);
    }

    /// @dev SLH: 4.
    function test_MIGRA_bridge_faithful_k0() public {
        _faithful(A_K0);
    }

    /// @dev SLH: 6.
    function test_MIGRA_bridge_faithful_k1() public {
        _faithful(A_K1);
    }

    /// @dev SLH: 4 + 9.
    function test_MIGRA_bridge_faithful_k2_q3_module1() public {
        _faithful(bVector(2, 3, true));
    }

    /// @dev A refusal of the state guard happens in the cold runtime before the bridge: one entry of the cold
    /// runtime, no request to the checks contract (spec §5.1 «Limiti di R», §5.6). Then the paired positive, bridged:
    /// one entry of each double, counted with the same method on the same frames (positive control of the zeros).
    /// SLH: 4.
    function test_MIGRA_bridge_1_BadState_guardBeforeTheBridge() public {
        installBridgeDoubles();
        (PqbWorld memory w, bytes[] memory data) = readVector(A_K0);
        boot(w, data[0]);
        bytes memory wire = migraOf(data);
        BridgeSeen memory s = _refused(wire, "", badState(), "state zero");
        assertEq(s.coldEntries, 1, "state zero: the cold runtime is reached once");
        assertEq(s.checksEntries, 0, "state zero: no request to the checks contract");
        assertTrue(deliver(data[0], 0).ok, "setup: birth");
        uint256 snap = vm.snapshotState();
        syntheticState(stateWord() | LOCK);
        s = _refused(wire, "", badState(), "LOCK on (synthetic)");
        assertEq(s.coldEntries, 1, "LOCK on: the cold runtime is reached once");
        assertEq(s.checksEntries, 0, "LOCK on: no request to the checks contract");
        vm.revertToState(snap);
        syntheticState(stateWord() | MODE_PQ);
        s = _refused(wire, "", badState(), "MODE_PQ on (synthetic)");
        assertEq(s.coldEntries, 1, "MODE_PQ on: the cold runtime is reached once");
        assertEq(s.checksEntries, 0, "MODE_PQ on: no request to the checks contract");
        vm.revertToState(snap);
        migratesBridged(wire, migraRequest(wire, pqRootNow()), "paired positive, bridged");
    }

    // ------------------------------------------------------------------- unfaithful: one word at a time

    /// @dev Each word of the answer of port 2 flipped in its lowest bit, one at a time: BadState with no effect.
    function _flipWords(string memory id, uint256 from, uint256 to) private {
        (bytes memory wire, bytes memory request,) = _bridged(id);
        uint256 snap = vm.snapshotState();
        for (uint256 w = from; w < to; w++) {
            vm.revertToState(snap);
            alterMigraAnswer(1, w, 1);
            BridgeSeen memory s = _refused(wire, request, badState(), string.concat("word ", vm.toString(w)));
            assertEq(s.checksEntries, 1, "one request to port 2");
        }
        vm.revertToState(snap);
        migrates(wire, "paired positive with the faithful checks contract");
    }

    /// @dev MIGRA without certificates: words 0 (zero), 1 (rootFinal), 2 (module), 3 (moduleCodeHash), 4 (k).
    /// SLH: 2 + 6 x 2.
    function test_MIGRA_bridge_BadState_headWords_k0() public {
        _flipWords(A_K0, 0, 5);
    }

    /// @dev MIGRA without certificates: the twenty words of the four unused records. SLH: 2 + 21 x 2 = 44.
    function test_MIGRA_bridge_BadState_unusedRecords_k0() public {
        _flipWords(A_K0, 5, 25);
    }

    /// @dev One certificate: head words and the record of the certificate (pqEpoch, keyIds[4]). SLH: 2 + 11 x 4.
    function test_MIGRA_bridge_BadState_headAndRecordWords_k1() public {
        _flipWords(A_K1, 0, 10);
    }

    /// @dev Words out of their domain: module with a bit above 2^160, k = 5, k + 1, k - 1, the epoch of the
    /// record above 2^32 - 1, a non-zero first word, rootFinal zero. SLH: 2 + 8 x 4.
    function test_MIGRA_bridge_BadState_wordsOutOfDomain_k1() public {
        (bytes memory wire, bytes memory request, Migra memory m) = _bridged(A_K1);
        uint256 snap = vm.snapshotState();
        uint256[2][8] memory sets = [
            [uint256(2), uint256(1) << 160],
            [uint256(4), uint256(5)],
            [uint256(4), m.k + 1],
            [uint256(4), m.k - 1],
            [uint256(4), (uint256(1) << 8) | m.k],
            [uint256(5), (uint256(1) << 32) | (uint256(m.certs[0].epoch) + 1)],
            [uint256(0), uint256(1)],
            [uint256(1), uint256(0)]
        ];
        for (uint256 i = 0; i < sets.length; i++) {
            vm.revertToState(snap);
            alterMigraAnswer(2, sets[i][0], sets[i][1]);
            BridgeSeen memory s =
                _refused(wire, request, badState(), string.concat("word ", vm.toString(sets[i][0]), " out of domain"));
            assertEq(s.checksEntries, 1, "one request to port 2");
        }
        vm.revertToState(snap);
        migrates(wire, "paired positive with the faithful checks contract");
    }

    // ------------------------------------------------------------------- answers of another shape

    /// @dev Case 2 of ES-20: the answer of another valid request of the same account and port (the MIGRA without
    /// certificates, k = 0) given to the MIGRA with one certificate, and the converse; answers one byte shorter or
    /// longer, empty, or of 32 bytes. BadState with no effect. SLH: 2 + 4 (paired positive).
    function test_MIGRA_bridge_BadState_answerOfAnotherRequestOrLength() public {
        (, bytes[] memory zero) = readVector(A_K0);
        (bytes memory wire, bytes memory request, Migra memory m) = _bridged(A_K1);
        bytes32 root = pqRootNow();
        bytes memory own = migraAnswer(m, root);
        bytes memory other = migraAnswer(parseMigra(migraOf(zero)), root);
        assertEq(own.length, 800, "bench: an answer of port 2 has 800 bytes");
        uint256 snap = vm.snapshotState();
        bytes[6] memory answers = [
            other,
            slice(own, 0, 799),
            bytes.concat(own, hex"00"),
            bytes(""),
            slice(own, 0, 32),
            bytes.concat(own, new bytes(32))
        ];
        for (uint256 i = 0; i < answers.length; i++) {
            vm.revertToState(snap);
            storeMigraAnswer(3, answers[i]);
            _refused(wire, request, badState(), string.concat("answer ", vm.toString(i)));
        }
        // The spec answer itself, stored: the account recomputes the same values and accepts it.
        vm.revertToState(snap);
        storeMigraAnswer(3, own);
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        (Delivery memory r,) = deliverBridged(wire, request);
        assertMigrated(wire, before, accountBalance, senderBalance, r, "the answer of the specification, stored");
        vm.revertToState(snap);
        migrates(wire, "paired positive with the faithful checks contract");
    }

    /// @dev The converse of case 2: the MIGRA without certificates receives the answer of the one with one
    /// certificate. SLH: 2 + 2 (paired positive).
    function test_MIGRA_bridge_BadState_answerOfTheLongerRequest() public {
        (, bytes[] memory one) = readVector(A_K1);
        (bytes memory wire, bytes memory request,) = _bridged(A_K0);
        bytes32 root = pqRootNow();
        uint256 snap = vm.snapshotState();
        storeMigraAnswer(3, migraAnswer(parseMigra(migraOf(one)), root));
        _refused(wire, request, badState(), "the answer of the MIGRA with one certificate");
        vm.revertToState(snap);
        migrates(wire, "paired positive with the faithful checks contract");
    }

    /// @dev The checks contract is replaced by a double that emits each error in L_C. The bridge returns the
    /// exact four bytes unchanged on port 2 (spec §5.6 «Ponte», step 3). NoModule(), an empty revert, 3, 5 or
    /// 36 bytes, Error(string) and Panic give BadState. SLH: 2.
    function test_MIGRA_bridge_revertsOfPort2() public {
        (bytes memory wire, bytes memory request,) = _bridged(A_K0);
        uint256 snap = vm.snapshotState();
        string[6] memory listed = ["BadEncoding", "BadConfig", "BadAuth", "Overflow", "BadState", "Duplicate"];
        for (uint256 i = 0; i < listed.length; i++) {
            vm.revertToState(snap);
            storeMigraAnswer(4, errorOf(listed[i]));
            _refused(wire, request, errorOf(listed[i]), string.concat("revert ", listed[i]));
        }
        vm.revertToState(snap);
        storeMigraAnswer(4, errorOf("Expired"));
        _refused(wire, request, errorOf("Expired"), "revert Expired");
        bytes[7] memory others = [
            errorOf("NoModule"),
            bytes(""),
            slice(errorOf("BadAuth"), 0, 3),
            bytes.concat(errorOf("BadAuth"), hex"00"),
            bytes.concat(errorOf("BadAuth"), bytes32(0)),
            abi.encodeWithSignature("Error(string)", "down"),
            abi.encodeWithSignature("Panic(uint256)", uint256(0x11))
        ];
        for (uint256 i = 0; i < others.length; i++) {
            vm.revertToState(snap);
            storeMigraAnswer(4, others[i]);
            BridgeSeen memory s =
                _refused(wire, request, badState(), string.concat("revert outside the closed list ", vm.toString(i)));
            assertEq(s.checksEntries, 1, "one request to port 2");
        }
        vm.revertToState(snap);
        migrates(wire, "paired positive with the faithful checks contract");
    }

    /// @dev No code at the address of the checks contract: BadState with no effect (spec §5.1 «C assente o
    /// guasto»). Then the paired positive. SLH: 2 + 2.
    function test_MIGRA_bridge_BadState_checksWithoutCode() public {
        bytes memory wire = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        bytes memory checks = CHECKS_ADDR.code;
        vm.etch(CHECKS_ADDR, "");
        rejectsUnverified(wire, badState(), "no code at the checks address");
        vm.revertToState(snap);
        assertEq(keccak256(CHECKS_ADDR.code), keccak256(checks), "the checks contract is back");
        migrates(wire, "paired positive");
    }

    /// @dev No code at the address of the cold runtime: BadState with no effect (spec §5.1). SLH: 4.
    function test_MIGRA_bridge_BadState_coldWithoutCode() public {
        bytes memory wire = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        vm.etch(COLD_ADDR, "");
        rejectsUnverified(wire, badState(), "no code at the cold address");
        vm.revertToState(snap);
        migrates(wire, "paired positive");
    }

    /// @dev Cold helper requires RETURNDATASIZE == 128 and word 0 == 1, else BadState rolling back writes
    /// (spec §5.1 step 3). SLH: 6.
    function test_MIGRA_bridge_BadState_coldBadReturnFormat() public {
        bytes memory wire = migraOf(born(A_K0));
        vm.etch(REAL_COLD, COLD_ADDR.code);
        uint256 snap = vm.snapshotState();
        for (uint256 mode = 0; mode < 6; mode++) {
            vm.revertToState(snap);
            vm.etch(COLD_ADDR, address(new MigraColdReturnStub(REAL_COLD, mode)).code);
            rejects(wire, 0, badState(), string.concat("cold return mode ", vm.toString(mode)));
        }
        vm.revertToState(snap);
        migrates(wire, "paired positive");
    }

    /// @dev Port 2 must be called via STATICCALL, not CALL (spec §5.1, §7.8): a write attempt in C reverts
    /// under STATICCALL and becomes BadState. SLH: 4.
    function test_MIGRA_bridge_BadState_checksMustBeStaticCall() public {
        bytes memory wire = migraOf(born(A_K0));
        vm.etch(REAL_CHECKS, CHECKS_ADDR.code);
        uint256 snap = vm.snapshotState();
        vm.etch(CHECKS_ADDR, address(new MigraChecksWriteStub(REAL_CHECKS)).code);
        rejectsUnverified(wire, badState(), "checks write attempt under STATICCALL");
        vm.revertToState(snap);
        migrates(wire, "paired positive");
    }
}
