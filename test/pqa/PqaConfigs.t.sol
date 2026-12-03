// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {EPqSig, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice The shapes of the PQ vector at birth and the placement of the proofs, on births whose possession proofs
/// are real signatures.
/// @dev Spec §0.1, line 481 (0 to 4 non-zero fingerprints, all distinct); §5.8 steps 2, 3 and 5 (lines 1461-1466)
/// and the grammar (lines 1433 and 1436-1437); §11.1 (lines 3086-3088) and (line 3091); §11.3 S-23 (lines
/// 3324-3329: [k,k,0,0] and [k,k,l,0] are BadConfig, [k,0,0,0] is positive with the proof of k, the negative must
/// not pass through an already wrong binding); spec §11.3 T2 and T3 (lines 3442-3451); client rule (line 3016).
/// Every rejection here is decided before the possession step, so it does not depend on the verifier: each case
/// runs with the real verifier and again with no code at its address.
contract PqaConfigsTest is PqaKit {
    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    // =========================================================================================================
    // Duplicate fingerprints
    // =========================================================================================================

    /// @notice [k, k, 0, 0]: BadConfig. The opening is a complete birth of its own CREATE2 address and each of the
    /// two proofs is a real signature of k on the possession digest of its position: the repetition is the only
    /// defect (spec S-23, lines 3325-3326 and 3329).
    function test_S23_duplicate_kk00_badConfig() public {
        _duplicate("n3-dup-kk00", 0, 1);
    }

    /// @notice [k, k, l, 0]: BadConfig, with three real proofs.
    function test_S23_duplicate_kkl0_badConfig() public {
        _duplicate("n4-dup-kkl0", 0, 1);
    }

    /// @notice [k, 0, l, k]: the repetition need not be adjacent.
    function test_S23_duplicate_k0lk_badConfig() public {
        _duplicate("n4-dup-k0lk", 0, 3);
    }

    function _duplicate(string memory id, uint8 first, uint8 second) private {
        PqCase memory v = loadCase(id);
        assertEq(v.keyIds[first], v.keyIds[second], "setup: repeated fingerprint");
        assertTrue(v.keyIds[first] != 0, "setup: non-zero fingerprint");
        BBirth memory b = pqBirth(v, false);
        assertEq(b.acct, v.account, "setup: the target is the account of the opening");
        for (uint256 k = 0; k < v.pq.length; k++) {
            assertTrue(slhAccepts(v.pq[k].pk, "", v.pq[k].digest, v.pq[k].sigDet), "setup: every proof is genuine");
        }
        expectBirthRejected(b, errBadConfig(), id);
        vm.etch(SLH_VERIFIER_ADDR, "");
        expectBirthRejected(b, errBadConfig(), string.concat(id, ", no verifier"));
    }

    // =========================================================================================================
    // Epoch and salt of the opening
    // =========================================================================================================

    /// @notice With fingerprints the birth epoch is exactly 1: 0 is a non-canonical vector/epoch pair, BadEncoding
    /// at step 2; 2 and the maximum are BadConfig at step 3 (spec lines 1461-1462; lines 3086-3087; T1, line
    /// 3436). Without fingerprints, epoch 1 is BadEncoding.
    function test_F11_birthEpoch_withFingerprints() public {
        PqCase memory v = loadCase("n3-mask1010");
        uint32[3] memory epochs = [uint32(0), 2, type(uint32).max];
        for (uint256 i = 0; i < epochs.length; i++) {
            BBirth memory b = curveBirth(v);
            b.h.pqEpoch = epochs[i];
            bindCurveVotes(b);
            setPq(b, pqSigs(v, false));
            expectBirthRejected(b, epochs[i] == 0 ? errBadEncoding() : errBadConfig(), "epoch with fingerprints");
        }
        BBirth memory plain = makeBirth(3, [uint8(3), 4, 3, 0], 0xE90C);
        plain.h.pqEpoch = 1;
        bindCurveVotes(plain);
        expectBirthRejected(plain, errBadEncoding(), "epoch 1 without fingerprints");
    }

    /// @notice A birth salt other than zero is BadConfig, with the opening otherwise complete for its own address
    /// (spec line 1462; §5.3, line 1188; T1, line 3440).
    function test_T1_birthSalt_nonZero_badConfig() public {
        PqCase memory v = loadCase("n4-mask0100");
        bytes32[3] memory salts = [bytes32(uint256(1)), bytes32(uint256(1) << 255), keccak256("glaux.pqa.salt")];
        for (uint256 i = 0; i < salts.length; i++) {
            BBirth memory b = curveBirth(v);
            b.h.salt = salts[i];
            bindCurveVotes(b);
            setPq(b, pqSigs(v, true));
            expectBirthRejected(b, errBadConfig(), "non-zero birth salt");
        }
    }

    // =========================================================================================================
    // Curve proofs of a birth with fingerprints: kind and slot
    // =========================================================================================================

    /// @notice A curve proof that declares the twin kind of the committed one (1 and 2, 3 and 4), with the same key
    /// and a signature valid under the declared kind, is BadConfig at step 5: slotHash(kind, key) differs from the
    /// committed slot hash (spec lines 1464 and 1495).
    function test_step5_curveProofTwinKind_badConfig() public {
        PqCase memory v = loadCase("n4-mask1011");
        for (uint8 j = 0; j < v.n; j++) {
            BBirth memory b = pqBirth(v, false);
            uint8 twin = b.keys[j].kind % 2 == 1 ? b.keys[j].kind + 1 : b.keys[j].kind - 1;
            BKey memory k = BKey(twin, b.keys[j].sk, bytes.concat(b.keys[j].key));
            b.proofs[j] = curveProof(k, signCurve(k, b.acct, birthDigest(b.c, j, b.h.slotHashes[j])));
            setPq(b, pqSigs(v, false));
            expectBirthRejected(b, errBadConfig(), "twin kind in the curve proof");
        }
    }

    /// @notice Two curve proofs exchanged between their slots, each still a valid signature of its key: BadConfig
    /// at step 5 (spec T2, line 3442: it is the declared order that is committed).
    function test_T2_curveProofsExchanged_badConfig() public {
        PqCase memory v = loadCase("n3-mask0111");
        BBirth memory b = pqBirth(v, true);
        (b.proofs[0], b.proofs[2]) = (b.proofs[2], b.proofs[0]);
        setPq(b, pqSigs(v, true));
        expectBirthRejected(b, errBadConfig(), "curve proofs exchanged");
    }

    /// @notice A committed slot hash that is not the hash of the proven key: BadConfig at step 5, on the account of
    /// that opening (the CREATE2 binding of step 4 holds).
    function test_step5_slotHashOfAnotherKey_badConfig() public {
        PqCase memory v = loadCase("n3-mask1000");
        BBirth memory b = curveBirth(v);
        b.h.slotHashes[1] = keccak256("glaux.pqa.another slot");
        bindCurveVotes(b);
        setPq(b, pqSigs(v, false));
        expectBirthRejected(b, errBadConfig(), "slot hash of another key");
    }

    // =========================================================================================================
    // Placement of the possession proofs
    // =========================================================================================================

    /// @notice One fingerprint at position 0 and its real proof with another index byte: a null position (1, 2, 3)
    /// or an index outside [0, 3] is BadEncoding (spec lines 1436-1437 and 1504; line 3091; T2, line 3446).
    function test_F12_proofIndex_notThePosition_badEncoding() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = curveBirth(v);
        uint8[5] memory wrong = [1, 2, 3, 4, 255];
        for (uint256 i = 0; i < wrong.length; i++) {
            EPqSig[] memory pq = pqSigs(v, false);
            pq[0].index = wrong[i];
            setPq(b, pq);
            expectBirthRejected(b, errBadEncoding(), "index of a single proof");
        }
    }

    /// @notice Two fingerprints at positions 1 and 3: proofs in decreasing order, a repeated index, and an index of
    /// a null position are BadEncoding (spec lines 1433 and 1436-1437).
    function test_T2_proofOrderAndRepetition_badEncoding() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory b = curveBirth(v);

        EPqSig[] memory pq = pqSigs(v, false);
        (pq[0], pq[1]) = (pq[1], pq[0]);
        setPq(b, pq);
        expectBirthRejected(b, errBadEncoding(), "decreasing positions");

        uint8[2][4] memory indexes = [[uint8(1), 1], [uint8(3), 3], [uint8(1), 2], [uint8(0), 3]];
        for (uint256 i = 0; i < indexes.length; i++) {
            pq = pqSigs(v, false);
            pq[0].index = indexes[i][0];
            pq[1].index = indexes[i][1];
            setPq(b, pq);
            expectBirthRejected(b, errBadEncoding(), "index pair");
        }
    }

    /// @notice Registering more fingerprints than proofs: with three fingerprints, any two of the three real proofs
    /// are BadEncoding (spec T3, lines 3448-3450: signing only a quorum while registering other keys fails); a
    /// fourth proof for the null position is BadEncoding as well.
    function test_T3_proofMissingOrForNullPosition_badEncoding() public {
        PqCase memory v = loadCase("n4-mask1011");
        BBirth memory b = curveBirth(v);
        for (uint256 drop = 0; drop < 3; drop++) {
            EPqSig[] memory all = pqSigs(v, false);
            EPqSig[] memory two = new EPqSig[](2);
            uint256 n;
            for (uint256 k = 0; k < 3; k++) {
                if (k != drop) two[n++] = all[k];
            }
            setPq(b, two);
            expectBirthRejected(b, errBadEncoding(), "one proof missing");
        }
        EPqSig[] memory four = new EPqSig[](4);
        EPqSig[] memory three = pqSigs(v, false);
        four[0] = three[0];
        four[1] = three[1];
        four[2] = EPqSig(2, three[1].pk, bytes.concat(three[1].sig));
        four[3] = three[2];
        setPq(b, four);
        expectBirthRejected(b, errBadEncoding(), "proof for the null position");
    }

    /// @notice A fingerprint in the opening with no proof at all, and proofs with no fingerprint in the opening.
    function test_T3_openingAndProofsDisagree_badEncoding() public {
        PqCase memory v = loadCase("n3-mask0001");
        BBirth memory b = curveBirth(v);
        expectBirthRejected(b, errBadEncoding(), "fingerprint without proof");

        BBirth memory plain = makeBirth(3, [uint8(3), 4, 3, 0], 0xE90D);
        setPq(plain, pqSigs(v, false));
        expectBirthRejected(plain, errBadEncoding(), "proof without fingerprint");
    }

    /// @notice A proof at the right position that is the genuine proof of another fingerprint: the key does not hash
    /// to the committed fingerprint, BadAuth (spec line 1505; T3, line 3447).
    function test_T3_proofOfAnotherFingerprint_badAuth() public {
        PqCase memory v = loadCase("n3-mask1010");
        PqCase memory other = loadCase("n3-mask0111");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "proof of another fingerprint");
        EPqSig[] memory pq = pqSigs(v, false);
        assertEq(other.pq[1].index, 1, "setup: the other vector has a proof at position 1");
        pq[0] = EPqSig(1, other.pq[1].pk, bytes.concat(other.pq[1].sigDet));
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "proof of another fingerprint");
    }

    /// @notice The same fingerprints at other positions are another configuration: the proofs of positions 1 and 3
    /// presented for an opening that holds those fingerprints at 0 and 2 are BadAuth (spec T2, lines 3442-3445: no
    /// signature under another order opens the same commitment).
    function test_T2_fingerprintsMoved_proofsDoNotFollow_badAuth() public {
        PqCase memory v = loadCase("n3-mask1010");
        BBirth memory control = pqBirth(v, false);
        controlBorn(control, "fingerprints moved");

        BBirth memory b = curveBirth(v);
        b.h.keyIds = [v.keyIds[1], bytes32(0), v.keyIds[3], bytes32(0)];
        bindCurveVotes(b);
        assertTrue(b.c != v.c, "setup: another commitment");
        EPqSig[] memory pq = pqSigs(v, false);
        pq[0].index = 0;
        pq[1].index = 2;
        setPq(b, pq);
        expectBirthRejected(b, errBadAuth(), "fingerprints moved");
    }
}
