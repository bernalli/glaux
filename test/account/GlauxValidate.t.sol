// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxWrapperKit} from "./GlauxDecode.t.sol";

/// @notice validateUserOp (spec 7.2, lines 1766-1789; VALIDATE steps 1-8): the wrapper never reverts on the admitted
/// ABI inputs, normalizes every failure to 1, completes a birth in validation on a zero-state clone, and pays the
/// prefund only when the account is ANCHORED after the reread, ignoring the outcome.
/// @dev validateUserOp is called directly with vm.prank(ENTRYPOINT) and a hand-built PackedUserOperation; the full
/// EntryPoint.handleOps chain belongs to the integration suite.
contract GlauxValidateTest is GlauxWrapperKit {
    bytes32 private constant UOH = keccak256("glaux.test.userOpHash");
    uint256 private constant MISSING = 0.01 ether;
    uint256 private constant FUNDS = 1 ether;

    /// @notice Spec §11.2, lines 2886-2888, 2920-2921: P-256 scalar failures normalize to 1.
    function test_corpus_validate_p256Scalars_returns1() public {
        _corpusP256Scalars(1);
    }

    /// @notice Spec §11.2, lines 2920-2921: malformed committed points normalize to 1.
    function test_corpus_validate_p256Points_returns1() public {
        _corpusP256Points(1);
    }

    /// @notice Spec §11.2, lines 2922-2924: verifier low-s rule discriminates on vote digest; unrelated high-s normalizes to 1.
    function test_corpus_validate_secpLowS_discriminates() public {
        _corpusSecpLowS(1);
    }

    /// @notice Spec §5.2, lines 956-960: secp scalar/null-key failures normalize to 1.
    function test_corpus_validate_secpScalars_returns1() public {
        _corpusSecpScalars(1);
    }

    /// @notice Spec §11.2, lines 2902-2904, 2928-2934: flags, illegal lengths and variable-field truncations.
    function test_corpus_validate_webauthn_returns1() public {
        _corpusWebAuthn(1);
    }

    /// @notice VALIDATE steps 6-7; spec §11.2, lines 2930-2933: backend failure/OOG is caught; prefund stays.
    function test_corpus_validate_backends_returns1() public {
        _corpusBackends(1);
    }

    /// @notice Spec §5.7, line 1167: zero-digest forgeries fail, including userOpHash = 0.
    function test_corpus_validate_zeroDigestForgery_returns1() public {
        _corpusZeroDigest(1);
    }

    // ================================================================================== step 1: caller

    /// @notice VALIDATE step 1 (spec 7.2, line 1767 and line 1824): a caller other than ENTRYPOINT gets 1, no
    /// prefund, no self-call, no write; the same op from ENTRYPOINT validates.
    function test_VALIDATE_1_notEntryPoint_returns1_noPayment() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        PackedUserOperation memory op = _okOp(b, vu);
        VRun memory r = _validate(b.acct, CALLER, 0, op, UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        _assertNotPaid(r, b.acct);
        assertEq(_selfCalls(r.diff, b.acct, VmSafe.AccountAccessKind.StaticCall, W_SEL_DECODE), 0, "decoder called");
        assertEq(countWrites(r.diff, b.acct, true), 0, "storage write");

        VRun memory ok = _validate(b.acct, ENTRYPOINT, 0, op, UOH, MISSING);
        assertEq(ok.vd, _vd(vu), "control: EntryPoint validates");
    }

    /// @notice VALIDATE step 1 for any caller other than ENTRYPOINT.
    function testFuzz_VALIDATE_1_anySender_returns1(address sender) public {
        vm.assume(sender != ENTRYPOINT);
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        VRun memory r = _validate(b.acct, sender, 0, _okOp(b, _vu()), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        assertEq(_prefundCalls(r.diff, b.acct), 0, "prefund to EntryPoint");
    }

    // ================================================================================== step 2: flags

    /// @notice VALIDATE step 2: LOCK, MODE_PQ or UPGRADED gives 1, no prefund, no decoder self-call.
    function test_VALIDATE_2_flags_return1_noPayment() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        PackedUserOperation memory op = _okOp(b, _vu());
        uint256 st0 = stateOf(b.acct);
        uint256[3] memory flags = [LOCK, MODE_PQ, UPGRADED];
        for (uint256 i = 0; i < flags.length; i++) {
            vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | flags[i]));
            uint256[4] memory before = snapshotSlots(b.acct);
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, op, UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertNotPaid(r, b.acct);
            assertEq(_selfCalls(r.diff, b.acct, VmSafe.AccountAccessKind.StaticCall, W_SEL_DECODE), 0, "decoder");
            assertSlotsUnchanged(b.acct, before);
        }
    }

    // ================================================================================== steps 3-4: split

    /// @notice VALIDATE step 3: a signature whose ordinary prefix does not parse gives 1 and no prefund, also on a
    /// born account (the return precedes step 7). Includes the EM-T witness (spec 7.3, line 1876).
    function test_VALIDATE_3_splitFails_returns1_noPayment() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        bytes memory good = _uoSig(b, 0, 1, _vu(), UOH);
        bytes[4] memory sigs = [bytes(""), W_WITNESS, _cut(good, good.length - 1), _withKindZero(good)];
        for (uint256 i = 0; i < sigs.length; i++) {
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sigs[i]), UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertNotPaid(r, b.acct);
            assertEq(countWrites(r.diff, b.acct, true), 0, "storage write");
        }
    }

    /// @notice VALIDATE step 3: an empty revert of the split self-call is caught: 1, no prefund.
    function test_VALIDATE_3_splitEmptyRevert_returns1_noPayment() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        vm.mockCallRevert(b.acct, abi.encodeWithSelector(W_SEL_DECODE, uint8(0)), "");
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, _vu()), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        _assertNotPaid(r, b.acct);
    }

    /// @notice VALIDATE step 4: prefixEnd beyond the signature gives 1 without a checked-arithmetic revert, no
    /// prefund (spec 7.2, lines 1773-1775). The split result is replaced with vm.mockCall.
    function test_VALIDATE_4_prefixEndBeyondSignature_returns1() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        PackedUserOperation memory op = _okOp(b, _vu());
        uint256[2] memory ends = [op.signature.length + 1, type(uint256).max];
        for (uint256 i = 0; i < ends.length; i++) {
            vm.mockCall(b.acct, abi.encodeWithSelector(W_SEL_DECODE, uint8(0)), abi.encode(ends[i], 0, 0));
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, op, UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertNotPaid(r, b.acct);
            vm.clearMockedCalls();
        }
    }

    /// @notice VALIDATE step 4: birthLength different from len - prefixEnd gives 1, no prefund.
    function test_VALIDATE_4_birthLengthIncoherent_returns1() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        bytes memory prefix = _uoSig(b, 0, 1, _vu(), UOH);
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), bytes.concat(prefix, b.segment));
        uint256 seg = b.segment.length;
        uint256[4] memory lens = [seg + 1, seg - 1, 0, type(uint256).max];
        for (uint256 i = 0; i < lens.length; i++) {
            vm.mockCall(b.acct, abi.encodeWithSelector(W_SEL_DECODE, uint8(0)), abi.encode(prefix.length, lens[i], 0));
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, op, UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertNotPaid(r, b.acct);
            vm.clearMockedCalls();
        }
    }

    // ================================================================================== step 5: birth

    /// @notice VALIDATE step 5 (spec 7.2, lines 1777-1781 and 1842-1844; T5 S4-5, line 3182): on a zero-state
    /// clone with empty initCode, the birth segment after the ordinary prefix runs initialize through a self-CALL to
    /// SEL_INIT with value 0; the account is ANCHORED with withCommitment(ANCHORED, c), Configured is emitted, mode 1
    /// validates on the new state and the prefund follows the birth. n = 3.
    function test_VALIDATE_5_birthInValidation_n3() public {
        _birthInValidation(makeBirth(3, _k(3, 4, 1, 0), 0xa3), 0, 2);
    }

    /// @notice Same, n = 4 with every kind.
    function test_VALIDATE_5_birthInValidation_n4() public {
        _birthInValidation(makeBirth(4, _k(1, 2, 3, 4), 0xa4), 1, 3);
    }

    /// @notice VALIDATE steps 5-7: a valid birth with invalid userOp signatures leaves the account born (the birth
    /// is not inside the mode 1 catch) and pays the prefund, with validationData 1. The rollback of the birth by
    /// handleOps belongs to the EntryPoint integration tests.
    function test_VALIDATE_5_birthOk_userOpSigInvalid_bornAndPaid() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0xa5);
        address acct = createClone(b.c);
        vm.deal(acct, FUNDS);
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, _vu(), keccak256("another userOp")), b.segment);
        VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        assertEq(stateOf(acct), birthWord(b.c), "born state");
        _assertConfigured(r.logs, b);
        _assertPaid(r, acct, MISSING);
    }

    /// @notice VALIDATE step 5: a birth proof on the wrong digest makes initialize fail; 1, no write, no event, no
    /// prefund (T5 S4-5 negatives, spec 11.3).
    function test_VALIDATE_5_birthBadProof_returns1_noEffects() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0xa6);
        b.proofs[0] = curveProof(b.keys[0], signCurve(b.keys[0], b.acct, keccak256("not the birth digest")));
        b.segment = rebuildSegment(b);
        address acct = createClone(b.c);
        vm.deal(acct, FUNDS);
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, _vu(), UOH), b.segment);
        VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        assertEq(_selfCalls(r.diff, acct, VmSafe.AccountAccessKind.Call, SEL_INIT), 1, "initialize attempted once");
        _assertUnborn(r, acct);
    }

    /// @notice VALIDATE step 5 with a truncated segment, a segment with an extra byte, the segment of another
    /// account, and a segment with a non-zero salt: 1, no write, no event, no prefund.
    function test_VALIDATE_5_birthBadSegment_returns1_noEffects() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0xa7);
        address acct = createClone(b.c);
        vm.deal(acct, FUNDS);
        BBirth memory salted = makeBirth(3, _k(3, 4, 1, 0), 0xa7);
        salted.h.salt = bytes32(uint256(1));
        bytes[4] memory segs = [
            _cut(b.segment, b.segment.length - 1),
            bytes.concat(b.segment, hex"00"),
            makeBirth(3, _k(3, 4, 1, 0), W_OTHER_SEED).segment,
            rebuildSegment(salted)
        ];
        bytes memory prefix = _uoSig(b, 0, 1, _vu(), UOH);
        for (uint256 i = 0; i < segs.length; i++) {
            bytes memory sig = bytes.concat(prefix, segs[i]);
            VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertUnborn(r, acct);
        }
    }

    /// @notice VALIDATE steps 5-7 (spec 5.4, lines 1044-1046): a zero-state clone without a suffix gives 1, no
    /// initialize, no prefund.
    function test_VALIDATE_5_zeroStateNoSuffix_returns1_noPayment() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0xa8);
        address acct = createClone(b.c);
        vm.deal(acct, FUNDS);
        VRun memory r =
            _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), _uoSig(b, 0, 1, _vu(), UOH)), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        assertEq(_selfCalls(r.diff, acct, VmSafe.AccountAccessKind.Call, SEL_INIT), 0, "initialize called");
        _assertUnborn(r, acct);
    }

    /// @notice Spec 7.2, lines 1845-1846: on a born account the complete own segment is tolerated, with no initialize,
    /// no write and no event; the prefund is paid.
    function test_VALIDATE_5_bornAccountSuffix_tolerated() public {
        BBirth memory b = _bornDefault();
        // Spec 7.2, lines 1845-1846: tolerate a grammatical suffix without rechecking birth proofs.
        b.proofs[0] = curveProof(b.keys[0], new bytes(64));
        b.segment = rebuildSegment(b);
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, vu, UOH), b.segment);
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData");
        assertEq(_selfCalls(r.diff, b.acct, VmSafe.AccountAccessKind.Call, SEL_INIT), 0, "initialize called");
        assertEq(countWrites(r.diff, b.acct, true), 0, "storage write");
        assertNoLogsFrom(r.logs, b.acct);
        _assertPaid(r, b.acct, MISSING);
    }

    // ================================================================================== step 6: verification

    /// @notice VALIDATE steps 3 and 6: both decoder calls are self-STATICCALLs with the exact arguments
    /// decodeValidation(0, "", signature, 0) and decodeValidation(1, callData, signature, userOpHash).
    function test_VALIDATE_6_decoderSelfCallsAreStatic() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        PackedUserOperation memory op = _okOp(b, _vu());
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, op, UOH, MISSING);
        assertEq(_selfCalls(r.diff, b.acct, VmSafe.AccountAccessKind.StaticCall, W_SEL_DECODE), 2, "static calls");
        assertEq(_selfCalls(r.diff, b.acct, VmSafe.AccountAccessKind.Call, W_SEL_DECODE), 0, "non-static calls");
        bytes32[2] memory expected =
            [keccak256(_decodeData(0, "", op.signature, 0)), keccak256(_decodeData(1, op.callData, op.signature, UOH))];
        uint256 k;
        for (uint256 i = 0; i < r.diff.length; i++) {
            Vm.AccountAccess memory x = r.diff[i];
            if (x.kind != VmSafe.AccountAccessKind.StaticCall || x.accessor != b.acct || x.account != b.acct) continue;
            assertEq(keccak256(x.data), expected[k], "decoder arguments, in order");
            k++;
        }
    }

    /// @notice VALIDATE steps 6-8 on n = 4, every i0 < i1 over the ten kind pairs: validUntil << 160, prefund paid.
    function test_VALIDATE_6_allPairs_n4() public {
        _validateAllPairs(_pairBirths(4));
    }

    /// @notice Same, n = 3.
    function test_VALIDATE_6_allPairs_n3() public {
        _validateAllPairs(_pairBirths(3));
    }

    /// @notice VALIDATE step 7 (spec 7.2, lines 1786-1789; PD-27): on a born account a failed mode 1 still pays the
    /// prefund, outside the catch; validationData 1. Wrong signature, wrong expectedConfig, foreign birth suffix.
    function test_VALIDATE_6_bornAccountFailure_returns1_paid() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 10 * FUNDS);
        uint40 vu = _vu();
        bytes memory good = _uoSig(b, 0, 1, vu, UOH);
        bytes memory foreign = makeBirth(3, _k(3, 4, 1, 0), W_OTHER_SEED).segment;
        PackedUserOperation[] memory ops = new PackedUserOperation[](3);
        ops[0] = _userOp(b.acct, _exec(b.c, 0), _uoSig(b, 0, 1, vu, keccak256("another userOp")));
        ops[1] = _userOp(b.acct, _exec(bytes32(uint256(b.c) ^ 1), 0), good);
        ops[2] = _userOp(b.acct, _exec(b.c, 0), bytes.concat(good, foreign));
        for (uint256 i = 0; i < ops.length; i++) {
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, ops[i], UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            _assertPaid(r, b.acct, MISSING);
            assertEq(countWrites(r.diff, b.acct, true), 0, "storage write");
        }
    }

    /// @notice Spec 7.3, line 1877 and V-18 (line 2932): a validUntil in the past is returned in the validationData
    /// (EntryPoint rejects it); the wrapper does not judge it.
    function test_VALIDATE_6_pastValidUntil_returnedNotJudged() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        vm.warp(W_T0 + 365 days);
        uint40 vu = uint40(W_T0);
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, vu), UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData carries the past validUntil");
    }

    /// @notice V-18: validUntil 0 is negative in 4337: 1, prefund paid on the born account.
    function test_VALIDATE_6_validUntilZero_returns1() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, 0), UOH, MISSING);
        assertEq(r.vd, 1, "validationData");
        _assertPaid(r, b.acct, MISSING);
    }

    /// @notice EM-T (spec 7.3, lines 1874-1876): every truncation of the ordinary prefix gives 1 without revert.
    function test_VALIDATE_EMT_everyTruncation_returns1() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        bytes memory cd = _exec(b.c, 0);
        for (uint256 len = 0; len < sig.length; len++) {
            bytes memory data =
                abi.encodeCall(IGlauxAccount.validateUserOp, (_userOp(b.acct, cd, _cut(sig, len)), UOH, 0));
            vm.prank(ENTRYPOINT);
            (bool ok, bytes memory ret) = b.acct.call(data);
            assertTrue(ok, string.concat("validateUserOp reverted at length ", vm.toString(len)));
            assertEq(ret, abi.encode(uint256(1)), string.concat("validationData at length ", vm.toString(len)));
        }
    }

    // ================================================================================== step 7: prefund

    /// @notice VALIDATE step 7: missing = 0 makes no CALL to EntryPoint.
    function test_VALIDATE_7_missingZero_noCall() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, vu), UOH, 0);
        assertEq(r.vd, _vd(vu), "validationData");
        _assertNotPaid(r, b.acct);
    }

    /// @notice VALIDATE step 7 (PD-27): an EntryPoint that reverts on receipt does not change the outcome; the
    /// account keeps its balance.
    function test_VALIDATE_7_entryPointRevertsOnReceipt_ignored() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        vm.etch(ENTRYPOINT, hex"5f5ffd"); // PUSH0 PUSH0 REVERT
        uint40 vu = _vu();
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, vu), UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData");
        assertEq(_prefundCalls(r.diff, b.acct), 1, "one prefund attempt");
        assertEq(b.acct.balance, FUNDS, "account balance");
    }

    /// @notice VALIDATE step 7: a balance below missing does not make the wrapper revert.
    function test_VALIDATE_7_insufficientBalance_ignored() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, 0);
        uint40 vu = _vu();
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _okOp(b, vu), UOH, FUNDS);
        assertEq(r.vd, _vd(vu), "validationData");
        assertEq(b.acct.balance, 0, "account balance");
    }

    // ================================================================================== call value / DS-34

    /// @notice call value / DS-34 (spec 7.2, lines 1726-1727): validateUserOp is payable. From ENTRYPOINT the value is
    /// credited and the outcome unchanged; from another caller the value is credited and the result is 1.
    function test_F21_validateUserOp_acceptsValue() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        VRun memory r = _validate(b.acct, ENTRYPOINT, 1 ether, _okOp(b, vu), UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData with value");
        _assertPaid(r, b.acct, MISSING);
        VRun memory s = _validate(b.acct, CALLER, 1 ether, _okOp(b, vu), UOH, MISSING);
        assertEq(s.vd, 1, "validationData from another caller");
        _assertNotPaid(s, b.acct);
    }

    /// @notice Outside the wrapper domain (spec 7.3, lines 1883-1885): malformed ABI calldata reverts in the dispatcher
    /// without effects.
    function test_VALIDATE_abiMalformed_revertsWithoutEffects() public {
        BBirth memory b = _bornDefault();
        vm.deal(b.acct, FUNDS);
        uint256[4] memory before = snapshotSlots(b.acct);
        bytes memory data = abi.encodePacked(SEL_VALIDATE_USEROP, uint256(0x1000), UOH, uint256(MISSING));
        vm.prank(ENTRYPOINT);
        (bool ok,) = b.acct.call(data);
        assertFalse(ok, "malformed ABI calldata accepted");
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, FUNDS, "account balance");
    }

    // ================================================================================== DIGEST-ZERO-1

    /// @notice DIGEST-ZERO-1, kind 1: the forged P-256 signature on d = 0 gives 1, with userOpHash 0 too.
    function test_DIGESTZERO1_validate_kind1_returns1() public {
        _digestZeroValidate(1);
    }

    /// @notice DIGEST-ZERO-1, kind 3: the forged secp256k1 signature on d = 0 gives 1, with userOpHash 0 too.
    function test_DIGESTZERO1_validate_kind3_returns1() public {
        _digestZeroValidate(3);
    }

    // ================================================================================== private helpers

    function _okOp(BBirth memory b, uint40 vu) private pure returns (PackedUserOperation memory) {
        return _userOp(b.acct, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH));
    }

    /// @dev The signature with the kind byte of the first revealed slot set to 0 (spec 5.6, line 1094).
    function _withKindZero(bytes memory sig) private pure returns (bytes memory out) {
        out = bytes.concat(sig);
        out[6] = 0x00;
    }

    function _birthInValidation(BBirth memory b, uint8 i0, uint8 i1) private {
        address acct = createClone(b.c);
        assertEq(stateOf(acct), 0, "setup: zero state");
        vm.deal(acct, FUNDS);
        uint40 vu = _vu();
        bytes memory sig = bytes.concat(_uoSig(b, i0, i1, vu, UOH), b.segment);
        VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), UOH, MISSING);
        assertEq(r.vd, _vd(vu), "validationData");
        assertEq(stateOf(acct), birthWord(b.c), "state word after the birth");
        assertEq(pqRootOf(acct), bytes32(0), "PQ root after the birth");
        _assertConfigured(r.logs, b);
        uint256 initAt = _initSelfCall(r, acct, b.segment);
        _assertPaid(r, acct, MISSING);
        for (uint256 i = 0; i < initAt; i++) {
            Vm.AccountAccess memory x = r.diff[i];
            bool prefund = x.kind == VmSafe.AccountAccessKind.Call && x.accessor == acct && x.account == ENTRYPOINT;
            assertFalse(prefund, "prefund before the birth");
        }
    }

    /// @dev The one self-CALL to SEL_INIT: value 0, data SEL_INIT || segment. Returns its index in the diff.
    function _initSelfCall(VRun memory r, address acct, bytes memory segment) private pure returns (uint256 at) {
        uint256 n;
        for (uint256 i = 0; i < r.diff.length; i++) {
            Vm.AccountAccess memory x = r.diff[i];
            if (x.kind != VmSafe.AccountAccessKind.Call || x.accessor != acct || x.account != acct) continue;
            if (x.data.length < 4 || bytes4(x.data) != SEL_INIT) continue;
            n++;
            at = i;
            assertEq(x.value, 0, "initialize self-call value");
            assertEq(x.data, abi.encodePacked(SEL_INIT, segment), "initialize self-call data");
        }
        assertEq(n, 1, "one initialize self-call");
    }

    /// @dev Zero state, zero PQ root, no surviving write, no log from the account, no prefund.
    function _assertUnborn(VRun memory r, address acct) private view {
        assertEq(stateOf(acct), 0, "state written");
        assertEq(pqRootOf(acct), bytes32(0), "PQ root written");
        assertEq(countWrites(r.diff, acct, false), 0, "surviving storage write");
        assertNoLogsFrom(r.logs, acct);
        _assertNotPaid(r, acct);
    }

    function _validateAllPairs(BBirth[] memory bs) private {
        uint40 vu = _vu();
        for (uint256 k = 0; k < bs.length; k++) {
            vm.deal(bs[k].acct, 10 * FUNDS);
            for (uint8 i0 = 0; i0 < bs[k].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < bs[k].n; i1++) {
                    bytes32 uoh = keccak256(abi.encode(k, i0, i1));
                    bytes memory sig = _uoSig(bs[k], i0, i1, vu, uoh);
                    PackedUserOperation memory op = _userOp(bs[k].acct, _exec(bs[k].c, 0), sig);
                    VRun memory r = _validate(bs[k].acct, ENTRYPOINT, 0, op, uoh, MISSING);
                    assertEq(r.vd, _vd(vu), "validationData");
                    _assertPaid(r, bs[k].acct, MISSING);
                }
            }
        }
    }

    function _digestZeroValidate(uint8 kind) private {
        (BBirth memory b, bytes memory forged) = _digestZeroAccount(kind);
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        bytes memory cd = _exec(b.c, W_FORGED_UN);
        bytes32[2] memory hashes = [bytes32(0), UOH];
        for (uint256 i = 0; i < hashes.length; i++) {
            VRun memory ctl =
                _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, cd, _uoSig(b, 1, 2, vu, hashes[i])), hashes[i], 0);
            assertEq(ctl.vd, _vd(vu), "control: the honest slots validate");
            bytes memory sig = _forgedPrefix(b, forged, vu, userOpDigest(b.acct, hashes[i], vu));
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, cd, sig), hashes[i], 0);
            assertEq(r.vd, 1, "forged zero-digest signature accepted");
        }
    }
}
