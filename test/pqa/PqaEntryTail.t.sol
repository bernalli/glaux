// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {EPqSig, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice Bytes around the BirthSegment of a birth with real possession proofs, through GlauxEntry: inside birthLen
/// every extra, missing or cut byte is BadEncoding; after the segment the bytes are accountCallData, forwarded with
/// one CALL after the birth.
/// @dev Spec §5.8, lines 1431-1448 (Entry grammar; a tail is accountCallData, never a field of the prefix) and
/// 1513-1532 (Entry pseudocode); §11.1 and (lines 3119-3144). The extra-proof negatives of
/// initialize called directly, for m = 0 to 4 with random proof bytes, are in GlauxInitializeProofTrail.t.sol and
/// are not repeated; this file adds the cases that need a birth with fingerprints that succeeds. The three tests
/// of the first section are decided by the Entry grammar alone; that their base segments are complete births is
/// shown by PqaBirthPositive on the same vectors. The factory path of through EntryPoint is not exercised with
/// fingerprints: such a birth is native (spec §7.2, line 2112).
contract PqaEntryTailTest is PqaKit {
    uint256 private constant VALUE = 0.5 ether;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    // =========================================================================================================
    // Inside birthLen
    // =========================================================================================================

    /// @notice birthLen larger than the complete segment, with the extra bytes inside it (1 byte, one word, a copy
    /// of the last PqSig): BadEncoding before Nick, before the state read and before any call to the account, with
    /// the account absent, a bare clone, and an anchored account (spec lines 1436-1437, 1518 and 1538).
    function test_F24_extraBytesInsideBirthLen_badEncoding() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = pqBirth(v, false);
        bytes[3] memory extras =
            [bytes(hex"00"), abi.encodePacked(keccak256("glaux.pqa.extra")), GlauxEncoder.pqSig(pqSigs(v, false)[1])];
        for (uint8 state = 0; state < 3; state++) {
            uint256 snapshot = vm.snapshotState();
            placeAccount(b.c, state, rootOf(b.h));
            for (uint256 i = 0; i < extras.length; i++) {
                bytes memory data = trailingCalldata(b.c, b.segment, extras[i], "");
                expectEntryRejected(data, b.acct, 0, errBadEncoding());
                expectEntryRejected(data, b.acct, VALUE, errBadEncoding());
            }
            assertTrue(vm.revertToState(snapshot), "snapshot restore");
        }
    }

    /// @notice birthLen smaller than the complete segment: the bytes past birthLen are accountCallData, and the
    /// segment that remains is cut. One byte short, and one whole PqSig short (the last proof would be forwarded as
    /// accountCallData): BadEncoding, nothing created (spec lines 1436-1437; lines 3131-3134).
    function test_F24_birthLenShorterThanSegment_badEncoding() public {
        PqCase memory v = loadCase("n4-mask0101");
        BBirth memory b = pqBirth(v, true);
        uint256[3] memory cuts = [uint256(1), 32, PQ_SIG_LENGTH];
        for (uint256 i = 0; i < cuts.length; i++) {
            uint16 birthLen = uint16(b.segment.length - cuts[i]);
            bytes memory data = abi.encodePacked(b.c, birthLen, b.segment);
            expectEntryRejected(data, b.acct, 0, errBadEncoding());
            expectEntryRejected(data, b.acct, VALUE, errBadEncoding());
        }
        assertEq(b.acct.code.length, 0, "account created");
    }

    /// @notice A segment that lacks its last proof, or carries one proof more, with birthLen equal to its length:
    /// BadEncoding (spec lines 1436-1437: missing and extra proofs).
    function test_F24_missingOrExtraProof_exactBirthLen_badEncoding() public {
        PqCase memory v = loadCase("n3-mask0111");
        BBirth memory b = pqBirth(v, false);
        bytes memory missing = GlauxEncoder.prefix(b.segment, b.segment.length - PQ_SIG_LENGTH);
        expectEntryRejected(entryCalldata(b.c, missing, ""), b.acct, 0, errBadEncoding());
        bytes memory extra = bytes.concat(b.segment, GlauxEncoder.pqSig(EPqSig(3, v.pq[2].pk, v.pq[2].sigDet)));
        expectEntryRejected(entryCalldata(b.c, extra, ""), b.acct, 0, errBadEncoding());
    }

    // =========================================================================================================
    // After the segment: accountCallData
    // =========================================================================================================

    /// @notice A birth with fingerprints followed by accountCallData = pqRoot(): Entry returns the returndata of
    /// the account, the root just installed, not abi.encode(acct); the account is born; after initialize there is
    /// exactly one forwarding CALL with the tail as data and value 0 (spec lines 1444 and 1531-1532;).
    function test_F24_tailAfterSegment_forwardedOnce_returnsAccountData() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = pqBirth(v, false);
        bytes memory tail = abi.encodeCall(IGlauxAccount.pqRoot, ());

        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call(entryCalldata(b.c, b.segment, tail));
        Vm.AccountAccess[] memory accesses = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "birth with a tail rejected, revert data");
        assertTrue(ok, "birth with a tail rejected");

        assertEq(ret, abi.encode(v.pqRoot), "Entry returns the returndata of the forwarded call");
        assertTrue(keccak256(ret) != keccak256(abi.encode(b.acct)), "Entry returned the factory value");
        assertBornState(b, "birth with a tail");
        assertConfiguredOnly(logs, b, "birth with a tail");
        _assertEntryCalls(accesses, b, tail, 0);
    }

    /// @notice The same with value > 0 and a tail that accepts value (onERC721Received): the whole value reaches
    /// the account in the forwarding CALL, none in a separate credit (spec line 1448; lines 3119-3122).
    function test_F22_tailAfterSegment_valueForwardedInTheSameCall() public {
        BBirth memory b = pqBirth(loadCase("n4-mask0010"), true);
        bytes memory tail = abi.encodeCall(IGlauxAccount.onERC721Received, (address(this), address(this), 7, ""));

        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: VALUE}(entryCalldata(b.c, b.segment, tail));
        Vm.AccountAccess[] memory accesses = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "birth with a tail and value rejected, revert data");
        assertTrue(ok, "birth with a tail and value rejected");

        assertEq(ret, abi.encode(ERC721_MAGIC), "returndata of the hook");
        assertEq(b.acct.balance, VALUE, "value credited to the account");
        assertEq(ENTRY_ADDR.balance, 0, "value left in Entry");
        assertBornState(b, "birth with a tail and value");
        assertConfiguredOnly(logs, b, "birth with a tail and value");
        _assertEntryCalls(accesses, b, tail, VALUE);
    }

    /// @notice A tail that the born account refuses undoes the birth too: an unknown selector without value is
    /// NoModule, and nothing of the transaction remains, value included (spec line 1537; lines 3124-3128).
    function test_F23_tailReverts_birthUndone() public {
        BBirth memory b = pqBirth(loadCase("n3-mask0001"), false);
        controlBorn(b, "tail reverts");
        bytes memory tail = abi.encodeWithSelector(bytes4(keccak256("glaux.pqa.unknown()")));
        assertFalse(isKnown(bytes4(tail)), "setup: the selector is unknown");
        uint256 balance = address(this).balance;

        vm.recordLogs();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call(entryCalldata(b.c, b.segment, tail));
        assertFalse(ok, "birth kept although the tail reverted");
        assertEq(ret, errNoModule(), "revert data of the forwarded call");
        assertConfiguredOnly(vm.getRecordedLogs(), b, "birth before the reverted tail");
        assertEq(b.acct.code.length, 0, "clone kept");
        assertUnbornState(b.acct, "tail reverts");
        assertEq(address(this).balance, balance, "caller balance");
    }

    /// @notice One byte after the segment is accountCallData too, not a grammar error: the account is born and the
    /// byte is forwarded (under v0.4.0 a call of one byte is the unknown-selector rule, NoModule, regardless of
    /// value, which undoes the birth and returns any sent value). Spec lines 1441-1442.
    function test_F24_oneByteAfterSegment_isAccountCallData() public {
        BBirth memory b = pqBirth(loadCase("n3-mask1000"), true);
        controlBorn(b, "one byte tail");
        (bool ok, bytes memory ret) = ENTRY_ADDR.call(entryCalldata(b.c, b.segment, hex"00"));
        assertFalse(ok, "one byte without value accepted");
        assertEq(ret, errNoModule(), "one byte without value: forwarded and refused by the account, not BadEncoding");
        assertEq(b.acct.code.length, 0, "clone kept");

        uint256 balance = address(this).balance;
        vm.recordLogs();
        (ok, ret) = ENTRY_ADDR.call{value: VALUE}(entryCalldata(b.c, b.segment, hex"00"));
        assertFalse(ok, "one byte with value accepted");
        assertEq(ret, errNoModule(), "one byte with value: forwarded and refused by the account, not BadEncoding");
        assertEq(b.acct.code.length, 0, "clone kept after value refusal");
        assertEq(b.acct.balance, 0, "value kept by account after refusal");
        assertConfiguredOnly(vm.getRecordedLogs(), b, "one byte tail with value");
        assertUnbornState(b.acct, "one byte tail with value");
        assertEq(address(this).balance, balance, "caller balance after refusal");
    }

    /// @dev Entry made exactly two CALLs to the account: initialize with value 0 and SEL_INIT || segment, then the
    /// forwarding CALL with `tail` and `value`.
    function _assertEntryCalls(Vm.AccountAccess[] memory accesses, BBirth memory b, bytes memory tail, uint256 value)
        private
        pure
    {
        uint256 n;
        for (uint256 i = 0; i < accesses.length; i++) {
            Vm.AccountAccess memory x = accesses[i];
            if (x.kind != VmSafe.AccountAccessKind.Call || x.accessor != ENTRY_ADDR || x.account != b.acct) continue;
            if (n == 0) {
                assertEq(x.data, initCalldata(b.segment), "first call: initialize with the segment");
                assertEq(x.value, 0, "first call: value");
            } else {
                assertEq(x.data, tail, "second call: the tail, unchanged");
                assertEq(x.value, value, "second call: the whole value");
            }
            n++;
        }
        assertEq(n, 2, "calls from Entry to the account");
    }
}
