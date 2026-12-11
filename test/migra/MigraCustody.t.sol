// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {EPqOpening, EPqSig, ECert, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {MigraKit, MigraWorld, ScriptedChecks} from "./MigraKit.sol";

/// @notice Custody of port 2 (spec §5.6): the cold runtime recomputes every value it writes or emits from the bytes of
/// the operation and compares it with the reply of the checks contract. Here the checks contract is a stand-in that
/// verifies nothing and answers scripted bytes: a faithful reply is accepted, and a reply that differs in one word is
/// BadState with no write and no event.
/// @dev No signature is verified in this file: the operations carry blank signature fields, and the state diff is
/// safe to use.
contract MigraCustodyTest is MigraKit {
    /// @dev keccak256("glaux.account.initPolicy") - 1 (src/lib/GlauxConstants.sol).
    uint256 private constant INIT_POLICY_SLOT_ = uint256(keccak256("glaux.account.initPolicy")) - 1;

    address private acct;
    ScriptedChecks private scripted;
    bytes private plainData;
    bytes private chainData;
    bytes private plainRef;
    bytes private chainRef;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        MigraWorld memory w = loadWorld();
        born(w);
        acct = w.b.acct;
        plainData = plainMigra(w, w.module, w.moduleCodeHash, blankSig(), blankSig());
        chainData = chainMigra(w, blankSigs());
        plainRef = plainReply(w, w.module, w.moduleCodeHash);
        chainRef = chainReply(w);
        assertEq(plainRef.length, 832, "reference reply: 832 bytes");
        assertEq(chainRef.length, 32 * MIGRA_REPLY_WORDS, "reference reply: 26 words");
        assertEq(MIGRA_REPLY_WORDS, 26, "reply words: 26 (word 25 is initPolicyHash)");
        scripted = installScriptedChecks();
    }

    // =========================================================================================================
    // Controls: the faithful reply is accepted
    // =========================================================================================================

    function test_custody_faithfulReply_noCertificate_accepted() public {
        MigraWorld memory w = loadWorld();
        uint256[4] memory before = snapshotSlots(acct);
        scripted.script(plainRef, false);
        (Vm.Log[] memory logs, bytes32[] memory writes) = _accepted(plainData);
        assertEq(logs.length, 1, "one event");
        assertMigratedLog(logs[0], acct, w.module, w.moduleCodeHash);
        assertMigrated(acct, before, w.root0, w.module, w.moduleCodeHash, "no certificate");
        // v0.6.0: state, module word, module hash and the initPolicy slot.
        assertEq(writes.length, 4, "four writes");
        assertEq(writesTo(writes, PQ_ROOT_SLOT), 0, "the root slot is not written");
        assertEq(writesTo(writes, INIT_POLICY_SLOT_), 1, "the initPolicy slot is written once");
        assertEq(vm.load(acct, bytes32(INIT_POLICY_SLOT_)), bytes32(0), "initPolicy slot");
    }

    /// @notice A non-zero initPolicyHash with a module is part of the operation: echoed by the reply, it is accepted,
    /// stored in the initPolicy slot and emitted as the third word of Migrated.
    function test_custody_initPolicyHash_echoed_accepted() public {
        MigraWorld memory w = loadWorld();
        bytes32 policy = keccak256("glaux.migra.custody.initPolicy");
        scripted.script(_policyReply(w, w.module, w.moduleCodeHash, policy), false);
        (Vm.Log[] memory logs, bytes32[] memory writes) =
            _accepted(_policyMigra(w, w.module, w.moduleCodeHash, policy));
        assertEq(logs.length, 1, "one event");
        assertMigratedLog(logs[0], acct, w.module, w.moduleCodeHash, policy);
        assertEq(logs[0].data.length, 96, "Migrated carries three words");
        assertEq(writes.length, 4, "four writes");
        assertEq(vm.load(acct, bytes32(INIT_POLICY_SLOT_)), policy, "initPolicy slot");
    }

    /// @notice An initPolicyHash without a module is invalid, even when the checks contract echoes it.
    function test_custody_initPolicyHash_withoutModule_badState() public {
        MigraWorld memory w = loadWorld();
        bytes32 policy = keccak256("glaux.migra.custody.initPolicy");
        scripted.script(_policyReply(w, address(0), bytes32(0), policy), false);
        expectRefused(
            acct, _policyMigra(w, address(0), bytes32(0), policy), errBadState(), "initPolicyHash without a module"
        );
    }

    /// @notice The reply and the operation must agree on the initPolicyHash.
    function test_custody_initPolicyHash_mismatch_badState() public {
        MigraWorld memory w = loadWorld();
        bytes32 policy = keccak256("glaux.migra.custody.initPolicy");
        scripted.script(_policyReply(w, w.module, w.moduleCodeHash, bytes32(0)), false);
        expectRefused(
            acct,
            _policyMigra(w, w.module, w.moduleCodeHash, policy),
            errBadState(),
            "operation carries a policy, reply does not"
        );
        scripted.script(_policyReply(w, w.module, w.moduleCodeHash, policy), false);
        expectRefused(acct, plainData, errBadState(), "reply carries a policy, operation does not");
    }

    function _policyReply(MigraWorld memory w, address module, bytes32 codeHash, bytes32 policy)
        private
        pure
        returns (bytes memory)
    {
        uint32[4] memory epochs;
        bytes32[4][4] memory vectors;
        return migraReply(w.root0, module, codeHash, policy, 0, epochs, vectors);
    }

    function _policyMigra(MigraWorld memory w, address module, bytes32 codeHash, bytes32 policy)
        private
        pure
        returns (bytes memory)
    {
        return GlauxEncoder.opMigra(
            new ECert[](0),
            EPqOpening(1, w.ids0),
            module,
            codeHash,
            policy,
            EPqSig(0, w.pk0, blankSig()),
            EPqSig(2, w.pk2, blankSig())
        );
    }

    function test_custody_faithfulReply_twoCertificates_accepted() public {
        MigraWorld memory w = loadWorld();
        uint256[4] memory before = snapshotSlots(acct);
        scripted.script(chainRef, false);
        (Vm.Log[] memory logs, bytes32[] memory writes) = _accepted(chainData);
        assertEq(logs.length, 3, "two PqChanged and Migrated");
        assertPqChanged(logs[0], acct, 2, w.ids1);
        assertPqChanged(logs[1], acct, 3, w.ids2);
        assertMigratedLog(logs[2], acct, w.module, w.moduleCodeHash);
        assertMigrated(acct, before, w.root2, w.module, w.moduleCodeHash, "two certificates");
        assertEq(writes.length, 5, "five writes");
        assertEq(writesTo(writes, PQ_ROOT_SLOT), 1, "the root slot is written once");
    }

    function _accepted(bytes memory data) private returns (Vm.Log[] memory logs, bytes32[] memory writes) {
        vm.recordLogs();
        vm.record();
        (bool ok, bytes memory ret) = acct.call(data);
        (, writes) = vm.accesses(acct);
        logs = vm.getRecordedLogs();
        assertTrue(ok, "the faithful reply was refused");
        assertEq(ret.length, 0, "MIGRA returns nothing");
    }

    // =========================================================================================================
    // One altered word at a time
    // =========================================================================================================

    /// @notice Each of the 26 words (word 25 is initPolicyHash), altered in three ways, with no certificate and with two: BadState, no write, no
    /// event. The words of the unused records are zero and must stay zero.
    function test_custody_everyWordAltered_badState() public {
        _everyWord(plainData, plainRef, "no certificate");
        _everyWord(chainData, chainRef, "two certificates");
    }

    function _everyWord(bytes memory data, bytes memory reference_, string memory label) private {
        for (uint256 i = 0; i < MIGRA_REPLY_WORDS; i++) {
            bytes32 word = replyWord(reference_, i);
            bytes32[3] memory altered =
                [word ^ bytes32(uint256(1)), word ^ bytes32(uint256(1) << 255), bytes32(uint256(word) + 2)];
            for (uint256 j = 0; j < altered.length; j++) {
                scripted.script(withReplyWord(reference_, i, altered[j]), false);
                expectRefused(
                    acct,
                    data,
                    errBadState(),
                    string.concat(label, ", word ", vm.toString(i), ", form ", vm.toString(j))
                );
            }
        }
    }

    function testFuzz_custody_anyWordAltered_badState(uint256 index, bytes32 value, bool chain) public {
        index = bound(index, 0, MIGRA_REPLY_WORDS - 1);
        bytes memory reference_ = chain ? chainRef : plainRef;
        vm.assume(value != replyWord(reference_, index));
        scripted.script(withReplyWord(reference_, index, value), false);
        expectRefused(acct, chain ? chainData : plainData, errBadState(), "altered word");
    }

    /// @notice A record in the wrong place: the two records of the chain exchanged, and each moved one place down.
    function test_custody_recordsMoved_badState() public {
        bytes memory swapped = bytes.concat(chainRef);
        bytes memory shifted = bytes.concat(chainRef);
        for (uint256 j = 0; j < 5; j++) {
            swapped = withReplyWord(swapped, 5 + j, replyWord(chainRef, 10 + j));
            swapped = withReplyWord(swapped, 10 + j, replyWord(chainRef, 5 + j));
            shifted = withReplyWord(shifted, 5 + j, bytes32(0));
            shifted = withReplyWord(shifted, 10 + j, replyWord(chainRef, 5 + j));
            shifted = withReplyWord(shifted, 15 + j, replyWord(chainRef, 10 + j));
        }
        scripted.script(swapped, false);
        expectRefused(acct, chainData, errBadState(), "records exchanged");
        scripted.script(shifted, false);
        expectRefused(acct, chainData, errBadState(), "records moved down");
    }

    /// @notice The reply to another operation is refused.
    function test_custody_replyOfAnotherOperation_badState() public {
        scripted.script(chainRef, false);
        expectRefused(acct, plainData, errBadState(), "reply of the chain to the plain operation");
        scripted.script(plainRef, false);
        expectRefused(acct, chainData, errBadState(), "reply of the plain operation to the chain");
        // Fewer certificates than the operation carries, with the final root of the operation.
        MigraWorld memory w = loadWorld();
        uint32[4] memory epochs = [uint32(2), 0, 0, 0];
        bytes32[4][4] memory vectors;
        vectors[0] = w.ids1;
        scripted.script(migraReply(w.root2, w.module, w.moduleCodeHash, 1, epochs, vectors), false);
        expectRefused(acct, chainData, errBadState(), "one record for two certificates");
    }

    // =========================================================================================================
    // Shape of the reply and errors of the checks contract (spec §5.6)
    // =========================================================================================================

    function test_custody_replyLength_badState() public {
        // Every length except 832 (26 words) is refused. 800 is the pre-v0.6.0 25-word length, 864 is one word too
        // many. The 832-byte reply is the faithful one (see the controls above).
        uint16[9] memory lengths = [0, 4, 32, 768, 799, 800, 801, 831, 833];
        for (uint256 i = 0; i < lengths.length; i++) {
            bytes memory reply = new bytes(lengths[i]);
            for (uint256 j = 0; j < reply.length && j < plainRef.length; j++) {
                reply[j] = plainRef[j];
            }
            scripted.script(reply, false);
            expectRefused(acct, plainData, errBadState(), string.concat("reply of ", vm.toString(lengths[i]), " bytes"));
        }
    }

    /// @notice The seven single-selector errors of the checks contract cross the bridge as they are. Any other revert
    /// data is BadState, the faithful reply sent as revert data included.
    function test_custody_errorsOfTheChecksContract() public {
        bytes[7] memory listed = [
            errBadEncoding(), errBadConfig(), errBadAuth(), errExpired(), errOverflow(), errDuplicate(), errBadState()
        ];
        for (uint256 i = 0; i < listed.length; i++) {
            scripted.script(listed[i], true);
            expectRefused(acct, plainData, listed[i], string.concat("listed error ", vm.toString(i)));
            scripted.script(bytes.concat(listed[i], hex"00"), true);
            expectRefused(acct, plainData, errBadState(), string.concat("listed error plus a byte ", vm.toString(i)));
        }
        bytes[5] memory other;
        other[1] = errNoModule();
        other[2] = hex"deadbeef";
        other[3] = abi.encodeWithSignature("Error(string)", "x");
        other[4] = plainRef;
        for (uint256 i = 0; i < other.length; i++) {
            scripted.script(other[i], true);
            expectRefused(acct, plainData, errBadState(), string.concat("other revert data ", vm.toString(i)));
        }
    }

    // =========================================================================================================
    // What the cold runtime requires of the operation itself (spec §5.6)
    // =========================================================================================================

    /// @notice An invalid module pair is refused even when the checks contract echoes it.
    function test_custody_invalidModulePair_badState() public {
        MigraWorld memory w = loadWorld();
        address[3] memory modules = [w.module, address(0), w.module];
        bytes32[3] memory hashes = [bytes32(0), w.moduleCodeHash, EMPTY_CODE_HASH];
        for (uint256 i = 0; i < modules.length; i++) {
            scripted.script(plainReply(w, modules[i], hashes[i]), false);
            bytes memory data = plainMigra(w, modules[i], hashes[i], blankSig(), blankSig());
            expectRefused(acct, data, errBadState(), string.concat("invalid module pair ", vm.toString(i)));
        }
    }

    /// @notice The body must be non-empty, start with k <= 4 equal to the k of the reply, and end exactly after the
    /// signature pair.
    function test_custody_bodyShape_badState() public {
        scripted.script(plainRef, false);
        expectRefused(acct, abi.encodePacked(SEL_MIGRA), errBadState(), "empty body");
        expectRefused(acct, bytes.concat(plainData, hex"00"), errBadState(), "trailing byte");

        bytes memory five = bytes.concat(plainData);
        five[4] = 0x05;
        scripted.script(withReplyWord(plainRef, 4, bytes32(uint256(5))), false);
        expectRefused(acct, five, errBadState(), "k = 5 in the body and in the reply");

        bytes memory one = bytes.concat(plainData);
        one[4] = 0x01;
        scripted.script(plainRef, false);
        expectRefused(acct, one, errBadState(), "k = 1 in the body, k = 0 in the reply");
    }

    // =========================================================================================================
    // Frames (spec §5.1): the account may read state for routing, then cold performs one call to checks
    // =========================================================================================================

    function test_frames_oneJump_oneCheck_accountReadsAtMostState() public {
        MigraWorld memory w = loadWorld();
        scripted.script(plainRef, false);
        bytes memory data = plainData;
        startDiff();
        (bool ok,) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "MIGRA rejected");
        assertEq(CoreFrames.checkOperation(a, acct), 1, "cold jumps");
        assertEq(countCalls(a, acct, COLD_ADDR, VmSafe.AccountAccessKind.DelegateCall), 1, "jumps to the cold runtime");
        assertEq(countCalls(a, acct, CHECKS_ADDR, VmSafe.AccountAccessKind.StaticCall), 1, "calls to the checks");
        assertNoAccess(a, SLH_VERIFIER_ADDR);
        bytes32 request = keccak256(migraRequest(w.root0, data));
        uint256 ownReads;
        bool enteredCold;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account == CHECKS_ADDR) assertEq(keccak256(a[i].data), request, "request of port 2");
            if (a[i].account == COLD_ADDR && a[i].kind == VmSafe.AccountAccessKind.DelegateCall) {
                enteredCold = true;
                assertEq(keccak256(a[i].data), keccak256(data), "calldata forwarded to the cold runtime");
            }
            if (a[i].account == IMPL_ADDR) {
                for (uint256 j = 0; j < a[i].storageAccesses.length; ++j) {
                    VmSafe.StorageAccess memory access = a[i].storageAccesses[j];
                    assertFalse(access.isWrite, "the account wrote storage");
                    assertFalse(enteredCold, "the account read storage after the cold jump");
                    assertEq(access.slot, bytes32(STATE_SLOT), "the account read a slot other than state");
                    ++ownReads;
                }
            }
        }
        assertLe(ownReads, 1, "the account read state more than once");
    }

    /// @notice The account delegates MIGRA to the cold helper with at most a routing read of STATE_SLOT and
    /// accepts the four-word reply with first word 1. It refuses any other reply with BadState and bubbles revert data.
    function test_account_servesMigra_throughTheColdHelperOnly() public {
        bytes memory data = plainData;
        vm.expectCall(CHECKS_ADDR, "", 0);

        installColdDouble(1, 128, false);
        uint256[4] memory slots = snapshotSlots(acct);
        vm.recordLogs();
        vm.record();
        (bool ok, bytes memory ret) = acct.call(data);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(acct);
        assertTrue(ok, "four-word reply refused");
        assertEq(ret.length, 0, "the account returns nothing");
        assertLe(reads.length, 1, "the account read state more than once");
        if (reads.length == 1) assertEq(reads[0], bytes32(STATE_SLOT), "the account read a slot other than state");
        assertEq(writes.length, 0, "the account wrote storage");
        assertEq(vm.getRecordedLogs().length, 0, "the account emitted");
        assertSlotsUnchanged(acct, slots);

        uint256[3] memory firsts = [uint256(0), 2, (uint256(1) << 255) | 1];
        for (uint256 i = 0; i < firsts.length; i++) {
            installColdDouble(firsts[i], 128, false);
            expectRefused(acct, data, errBadState(), string.concat("first word form ", vm.toString(i)));
        }
        uint16[6] memory lengths = [uint16(0), 32, 96, 127, 129, 160];
        for (uint256 i = 0; i < lengths.length; i++) {
            installColdDouble(1, lengths[i], false);
            expectRefused(acct, data, errBadState(), string.concat("reply of ", vm.toString(lengths[i]), " bytes"));
        }
        installColdDouble(uint256(bytes32(hex"0badc0de11")), 5, true);
        expectRefused(acct, data, hex"0badc0de11", "revert data of the cold runtime");
        installColdDouble(1, 128, true);
        expectRefused(acct, data, abi.encode(uint256(1), uint256(0), uint256(0), uint256(0)), "revert of four words");
    }
}
