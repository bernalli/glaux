// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECall, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice Atomicity of a birth with fingerprints: initialize repeated on the born account, re-entered from the
/// forwarded call, and a deposit that precedes the proofs.
/// @dev Spec §5.8 step 1 (line 1460) and lines 1527 and 1537-1540 (an anchored account: grammar and H.c only, no
/// signature recheck, no authority rewrite; a failure undoes the whole transaction; funds that precede the
/// transaction are not part of it); spec §11.3 T6 with its addition (lines 3473-3480: repeated initialize with the
/// same dossier, with an alternative valid dossier, and re-entered from the forwarded CALL: always BadState, no
/// write, no event) and T11 (lines 3505-3507). The alternative dossiers used here are the hedged proofs of the same
/// configuration and the complete valid dossier of another configuration; an alternative configuration with the
/// same address needs the reduced address model of T7 and is not built here.
contract PqaAtomicityTest is PqaKit {
    uint256 private constant T0 = 1_750_000_000;
    uint256 private constant DEPOSIT = 3 ether;
    bytes4 private constant MAGIC_NO = 0xffffffff;
    bytes32 private constant ANY_DIGEST = keccak256("glaux.pqa.any digest");

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        vm.warp(T0);
    }

    // =========================================================================================================
    // T6: initialize repeated
    // =========================================================================================================

    /// @notice On the account born with fingerprints, initialize called again is BadState with the same dossier,
    /// with the hedged dossier of the same configuration, with the complete valid dossier of another configuration,
    /// and with no verifier left: step 1 comes before everything (spec line 1460).
    function test_T6_initializeRepeated_onBornAccount_badState() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = pqBirth(v, false);
        expectNativeBirth(b, 0, "first birth");

        expectInitRejected(b.acct, initCalldata(b.segment), errBadState(), "same dossier");
        BBirth memory hedged = pqBirth(v, true);
        assertTrue(keccak256(hedged.segment) != keccak256(b.segment), "setup: another dossier of the same c");
        expectInitRejected(b.acct, initCalldata(hedged.segment), errBadState(), "hedged dossier of the same c");
        BBirth memory other = pqBirth(loadCase("n3-mask0111"), false);
        expectInitRejected(b.acct, initCalldata(other.segment), errBadState(), "dossier of another configuration");
        expectInitRejected(
            b.acct, initCalldata(makeBirth(3, [uint8(3), 4, 3, 0], 0x76).segment), errBadState(), "m = 0"
        );

        vm.etch(SLH_VERIFIER_ADDR, "");
        expectInitRejected(b.acct, initCalldata(hedged.segment), errBadState(), "hedged dossier, no verifier");
        assertBornState(b, "after the repeated calls");
    }

    /// @notice Through GlauxEntry on the born account: a complete segment of the same c is tolerated without a new
    /// verification and without any write or event, whatever its proofs (the hedged ones, or proofs that would not
    /// verify), and Entry returns abi.encode(acct); a complete segment of another c under this c is BadConfig (spec
    /// lines 1519, 1527 and 1538-1539).
    function test_T6_entryOnBornAccount_noRecheck_noRewrite() public {
        PqCase memory v = loadCase("n4-mask0101");
        BBirth memory b = pqBirth(v, false);
        expectNativeBirth(b, 0, "first birth");
        uint256[4] memory slots = snapshotSlots(b.acct);

        BBirth memory hedged = pqBirth(v, true);
        _entryTolerated(b, hedged.segment, slots);

        EPqSig[] memory pq = pqSigs(v, false);
        pq[1].sig = flipBit(pq[1].sig, 4000, 2);
        BBirth memory broken = curveBirth(v);
        setPq(broken, pq);
        _entryTolerated(b, broken.segment, slots);

        BBirth memory other = pqBirth(loadCase("n4-mask1011"), false);
        vm.recordLogs();
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(b.c, other.segment, ""), errBadConfig());
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(b.acct, slots);
    }

    function _entryTolerated(BBirth memory b, bytes memory segment, uint256[4] memory slots) private {
        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, segment, ""));
        Vm.AccountAccess[] memory accesses = stopDiff();
        assertEq(ret, abi.encode(b.acct), "Entry on a born account returns abi.encode(acct)");
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(b.acct, slots);
        assertEq(countWrites(accesses, b.acct, true), 0, "write attempted on the born account");
        assertEq(verifierCalls(accesses).length, 0, "possession proofs verified again");
    }

    /// @notice Re-entry from the forwarded CALL: a native birth whose accountCallData is initialize itself (the same
    /// dossier, the hedged one, the dossier of another configuration). The birth succeeds, the forwarded initialize
    /// finds the account anchored and is BadState, and the whole transaction is undone: no clone, no anchor, no
    /// root, no event (spec T6 addition, line 3480; lines 1531 and 1537).
    function test_T6_initializeReenteredFromForwardedCall_badState_allUndone() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "re-entry");
        bytes[3] memory tails = [
            initCalldata(b.segment),
            initCalldata(pqBirth(v, true).segment),
            initCalldata(pqBirth(loadCase("n3-mask1000"), false).segment)
        ];
        uint256[2] memory values = [uint256(0), 1 ether];
        for (uint256 i = 0; i < tails.length; i++) {
            for (uint256 k = 0; k < values.length; k++) {
                uint256 balance = address(this).balance;
                vm.recordLogs();
                (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: values[k]}(entryCalldata(b.c, b.segment, tails[i]));
                assertFalse(ok, "birth kept after a re-entered initialize");
                assertEq(ret, errBadState(), "revert data of the re-entered initialize");
                assertConfiguredOnly(vm.getRecordedLogs(), b, "birth before re-entry");
                assertEq(b.acct.code.length, 0, "clone kept");
                assertUnbornState(b.acct, "re-entry");
                assertEq(b.acct.balance, 0, "value kept");
                assertEq(address(this).balance, balance, "caller balance");
            }
        }
    }

    /// @notice A birth that fails at the possession step on a clone that already exists keeps the clone and its
    /// earlier balance, and writes nothing (spec T6, lines 3474-3476).
    function test_T6_failedBirth_onExistingClone_keepsCodeAndEarlierBalance() public {
        PqCase memory v = loadCase("n4-mask1011");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "failed birth on a clone");
        createClone(b.c);
        callOkValue(b.acct, DEPOSIT, "");
        bytes32 codeHash = b.acct.codehash;

        EPqSig[] memory pq = pqSigs(v, false);
        pq[2].sig = flipBit(pq[2].sig, 7000, 0);
        setPq(b, pq);
        expectNativeRejected(b, errBadAuth(), "one false proof on an existing clone");
        assertEq(b.acct.codehash, codeHash, "clone code");
        assertEq(b.acct.balance, DEPOSIT, "earlier balance");
        assertUnbornState(b.acct, "failed birth on a clone");
    }

    // =========================================================================================================
    // T11: deposit before the proofs
    // =========================================================================================================

    /// @notice A deposit reaches the address before the birth, and one possession signature was never produced.
    /// Without it no birth exists: the segment without that proof is BadEncoding, with a signature of the other key
    /// or with arbitrary signature bytes it is BadAuth; and on the bare clone every operating path refuses (spend
    /// BadState, execute4337 BadState, ERC-1271 negative, validateUserOp 1 with no prefund). The
    /// deposit stays where it is. No recoverability is claimed (spec T11, lines 3505-3506; §5.4, lines 1250-1253).
    function test_T11_depositBeforeProofs_missingSignature_nothingOperates() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "deposit before the proofs");

        (bool sent,) = b.acct.call{value: DEPOSIT}("");
        assertTrue(sent, "deposit to the address without code");
        createClone(b.c);
        callOkValue(b.acct, DEPOSIT, "");
        assertEq(b.acct.balance, 2 * DEPOSIT, "setup: both deposits");

        // The proof of position 3 does not exist.
        EPqSig[] memory one = new EPqSig[](1);
        one[0] = pqSigs(v, false)[0];
        setPq(b, one);
        expectInitRejected(b.acct, initCalldata(b.segment), errBadEncoding(), "missing proof");
        EPqSig[] memory pq = pqSigs(v, false);
        pq[1].sig = bytes.concat(pq[0].sig);
        setPq(b, pq);
        expectInitRejected(b.acct, initCalldata(b.segment), errBadAuth(), "signature of the other key");
        pq[1].sig = new bytes(SLH_SIG_LENGTH);
        setPq(b, pq);
        expectInitRejected(b.acct, initCalldata(b.segment), errBadAuth(), "arbitrary signature bytes");

        _nothingOperates(b);
        assertEq(b.acct.balance, 2 * DEPOSIT, "deposit moved");
        assertUnbornState(b.acct, "deposit before the proofs");
    }

    /// @notice The distinct positive: every proof was published before the keys were lost. The complete dossier,
    /// used as bytes only, gives birth to the account at the same address with the earlier deposit intact (spec T11,
    /// line 3507; line 1540: Entry does not require a zero initial balance).
    function test_T11_depositBeforeProofs_publishedDossier_birthReproducible() public {
        PqCase memory v = loadCase("n3-mask1010");
        bytes memory published;
        bytes32 c;
        address acct;
        {
            BBirth memory signedOnce = pqBirth(v, true);
            published = entryCalldata(signedOnce.c, signedOnce.segment, "");
            (c, acct) = (signedOnce.c, signedOnce.acct);
        }
        (bool sent,) = acct.call{value: DEPOSIT}("");
        assertTrue(sent, "deposit to the address without code");

        vm.recordLogs();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call(published);
        if (!ok) assertEq(ret, bytes(""), "birth from the published dossier rejected, revert data");
        assertTrue(ok, "birth from the published dossier rejected");
        assertEq(ret, abi.encode(acct), "factory return");
        assertEq(vm.getRecordedLogs().length, 1 + v.n, "Configured plus n Discover");
        assertEq(stateOf(acct), birthWord(c), "STATE_SLOT");
        assertEq(pqRootOf(acct), v.pqRoot, "PQ_ROOT_SLOT");
        assertEq(acct.balance, DEPOSIT, "earlier deposit intact");
    }

    /// @dev Every operating path on the clone at state zero, with valid curve signatures of slots 1 and 2 of b.
    function _nothingOperates(BBirth memory b) private {
        uint256[4] memory slots = snapshotSlots(b.acct);
        uint256 balance = b.acct.balance;
        _spendAndExecuteRefused(b);
        _messageRefused(b);
        _userOpRefused(b);
        assertEq(b.acct.balance, balance, "prefund or value moved");
        assertSlotsUnchanged(b.acct, slots);
    }

    function _spendAndExecuteRefused(BBirth memory b) private {
        uint40 vu = uint40(block.timestamp + 1 days);
        VoteOp memory d = spendVote(b.acct, block.chainid, uint64(0), vu, GlauxRef.callsHash(new ECall[](0)));
        bytes memory spend = abi.encodePacked(SEL_SPEND, sigPrefix(b, 1, 2, vu, d), uint8(0));
        expectRevertExactKeepsBalances(b.acct, 0, spend, errBadState());
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(abi.encodePacked(SEL_EXEC4337, b.c, uint16(0), uint8(0)));
        assertFalse(ok, "execute4337 at state zero");
        assertEq(ret, errBadState(), "execute4337 at state zero: error");
    }

    function _messageRefused(BBirth memory b) private view {
        uint40 vu = uint40(block.timestamp + 1 days);
        bytes memory sig = sigPrefix(b, 1, 2, vu, messageVote(b.acct, block.chainid, ANY_DIGEST, vu));
        (bool ok, bytes memory ret) =
            b.acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (ANY_DIGEST, sig)));
        assertTrue(ok, "isValidSignature reverted");
        assertEq(bytes4(ret), MAGIC_NO, "ERC-1271 at state zero");
    }

    function _userOpRefused(BBirth memory b) private {
        uint40 vu = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op;
        op.sender = b.acct;
        op.callData = abi.encodePacked(SEL_EXEC4337, b.c, uint16(0), uint8(0));
        op.signature = sigPrefix(b, 1, 2, vu, userOpVote(b.acct, ANY_DIGEST, vu));
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) =
            b.acct.call(abi.encodeCall(IGlauxAccount.validateUserOp, (op, ANY_DIGEST, 1 ether)));
        assertTrue(ok, "validateUserOp reverted");
        assertEq(abi.decode(ret, (uint256)), 1, "validateUserOp at state zero");
    }
}
