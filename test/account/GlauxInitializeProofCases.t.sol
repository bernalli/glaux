// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BKey, BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";

/// @notice birth proofs semantic negatives on initialize (SEL_INIT, called directly on the clone), one defect per case, the
/// rest valid: the proof kind differs from the committed kind (BadConfig), the same P-256 key with the same kind in two
/// slots (Duplicate), the key of another slot signing the proof of slot j (BadAuth), r or s zero or not below the curve
/// order (BadAuth), and a secp256k1 s above half the order (BadAuth). Every rejection is exact and rolls back
/// everything, with value 0 and with value > 0.
/// @dev Spec §11.1 birth proofs, lines 3089-3094; §5.8 steps 5-6, lines 1414-1419; §5.2, lines 1109-1110 (P-256:
/// 1 <= r, s < order) and 1114-1116 (EIP-2098: r non-zero and below the order, s non-zero in the low half). Each case
/// changes only proof bytes or only the key of a slot; when the opening changes (Duplicate), c and the account are
/// recomputed, so the CREATE2 target is always the account of the segment's own c and step 4 passes.
contract GlauxInitializeProofCasesTest is InitMatrixKit {
    /// @dev The low 255 bits of vs are s (EIP-2098); bit 255 is the parity of R.
    uint256 private constant S_MASK = (1 << 255) - 1;
    uint256 private constant PARITY_BIT = 1 << 255;

    // ------------------------------------------------------ proof kind differs from the committed kind (BadConfig)

    /// @notice Committed kind 1, proof kind 2, 3 or 4, in every slot of n = 3 and in the last slot of n = 4.
    function test_F25_proofKindDiffers_committed1_badConfig() public {
        _kindDiffers(1);
    }

    /// @notice Committed kind 2, proof kind 1 (same curve), 3 or 4 (the other curve).
    function test_F25_proofKindDiffers_committed2_badConfig() public {
        _kindDiffers(2);
    }

    function test_F25_proofKindDiffers_committed3_badConfig() public {
        _kindDiffers(3);
    }

    function test_F25_proofKindDiffers_committed4_badConfig() public {
        _kindDiffers(4);
    }

    // ------------------------------------------------------ the same P-256 key with the same kind (Duplicate)

    /// @notice The same P-256 point with kind 1 in two slots, slotHashes consistent: every pair of n = 3 and n = 4.
    function test_F25_sameKeyTwoSlots_kinds11_duplicate() public {
        _sameKey(1);
    }

    /// @notice The same P-256 point with kind 2 in two slots, slotHashes consistent: every pair of n = 3 and n = 4.
    function test_F25_sameKeyTwoSlots_kinds22_duplicate() public {
        _sameKey(2);
    }

    // ------------------------------------------------------ the key of slot k signs the proof of slot j (BadAuth)

    function test_F25_otherSlotKeySigns_kind1_badAuth() public {
        _otherSlotSigns(1);
    }

    function test_F25_otherSlotKeySigns_kind2_badAuth() public {
        _otherSlotSigns(2);
    }

    function test_F25_otherSlotKeySigns_kind3_badAuth() public {
        _otherSlotSigns(3);
    }

    function test_F25_otherSlotKeySigns_kind4_badAuth() public {
        _otherSlotSigns(4);
    }

    // ------------------------------------------------------ r or s zero or not below the order (BadAuth)

    /// @notice Kind 1: r and s each set to 0, n, n + 1 and 2^256 - 1.
    function test_F25_scalarsOutOfRange_kind1_badAuth() public {
        _scalars(1);
    }

    /// @notice Kind 2: r and s each set to 0, n, n + 1 and 2^256 - 1, inside a valid WebAuthn envelope.
    function test_F25_scalarsOutOfRange_kind2_badAuth() public {
        _scalars(2);
    }

    /// @notice Kind 3: r set to 0, n, n + 1 and 2^256 - 1; s set to 0 with the parity bit kept.
    function test_F25_scalarsOutOfRange_kind3_badAuth() public {
        _scalars(3);
    }

    /// @notice Kind 4: r set to 0, n, n + 1 and 2^256 - 1; s set to 0 with the parity bit kept.
    function test_F25_scalarsOutOfRange_kind4_badAuth() public {
        _scalars(4);
    }

    // ------------------------------------------------------ secp256k1 s above half the order (BadAuth)

    /// @notice Kind 3, s in the high half of the order that the 255-bit field can carry: BadAuth.
    /// @dev Spec §5.2, lines 1115-1116: "s nella metà bassa non nulla dell'ordine". Limit of this test: in r || vs
    /// the field for s has 255 bits, so the only high values it can carry lie in (n/2, 2^255), a window of about
    /// 2^128 values. The high twin n - s of an honest low s falls in that window only for about 2^-127 of the low
    /// half, and a birth proof binds its own key through c, so no high-s signature that recovers to the committed
    /// address can be built here. The expected error is therefore the same with or without the low-s rule: the test
    /// pins the outcome of the representable high values, not the cause.
    function test_F25_secpHighS_kind3_badAuth() public {
        _highS(3);
    }

    /// @notice Kind 4, the same as kind 3 on the EIP-712 message.
    function test_F25_secpHighS_kind4_badAuth() public {
        _highS(4);
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function _seed(string memory tag, uint256 a, uint256 b) private pure returns (uint256) {
        return uint256(keccak256(abi.encode("glaux.test.proofCases", tag, a, b)));
    }

    function _sameCurve(uint8 a, uint8 b) private pure returns (bool) {
        return (a <= 2) == (b <= 2);
    }

    /// @dev Births with every slot of the committed kind; slot j carries a proof of `proofKind` that is valid for its
    /// own key on the birth digest of slot j. Same curve: the same key material under the other kind, so only the kind
    /// byte differs. Other curve: a fresh key of `proofKind`. Step 5 recomputes slotHash(proofKind, key) and finds
    /// another value than slotHash[j] (spec §5.8, line 1414): BadConfig.
    function _kindDiffers(uint8 committed) private {
        BBirth memory b3 = makeBirth(3, [committed, committed, committed, 0], _seed("kindDiffers", committed, 3));
        BBirth memory b4 =
            makeBirth(4, [committed, committed, committed, committed], _seed("kindDiffers", committed, 4));
        createClone(b3.c);
        createClone(b4.c);
        for (uint8 proofKind = 1; proofKind <= 4; proofKind++) {
            if (proofKind == committed) continue;
            for (uint8 j = 0; j < 3; j++) {
                _kindDiffersAt(b3, j, proofKind);
            }
            _kindDiffersAt(b4, 3, proofKind);
        }
        expectBorn(b3, "control: n=3 birth");
        expectBorn(b4, "control: n=4 birth");
    }

    function _kindDiffersAt(BBirth memory b, uint8 j, uint8 proofKind) private {
        BKey memory k;
        if (_sameCurve(b.keys[j].kind, proofKind)) {
            k = BKey(proofKind, b.keys[j].sk, b.keys[j].key);
        } else {
            k = makeKey(proofKind, _seed("otherCurve", j, proofKind));
        }
        bytes32 d = birthDigest(b.c, j, b.h.slotHashes[j]);
        bytes memory proof = curveProof(k, signCurve(k, b.acct, d));
        string memory label =
            string.concat(labelField("n=", b.n), labelField(" slot=", j), labelField(" committed=", b.keys[j].kind));
        label = string.concat(label, labelField(" proof kind=", proofKind));
        expectInitRejected(b.acct, initCalldata(segmentWithProof(b, j, proof)), errBadConfig(), label);
    }

    /// @dev Slot k gets the key of slot j (same kind, same point, same private key), the opening commits
    /// slotHash(kind, key) in both slots, every proof is valid on its own digest: step 5 finds no mismatch and then
    /// the same point in two slots (spec §5.8, lines 1415-1416): Duplicate.
    function _sameKey(uint8 kind) private {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 j = 0; j < n; j++) {
                for (uint8 k = j + 1; k < n; k++) {
                    _sameKeyAt(kind, n, j, k);
                }
            }
        }
    }

    function _sameKeyAt(uint8 kind, uint8 n, uint8 j, uint8 k) private {
        BBirth memory b = makeBirth(n, [kind, kind, kind, kind], _seed("sameKey", kind, uint256(n) * 16 + j * 4 + k));
        b.keys[k] = copyKey(b.keys[j]);
        rebind(b);
        assertEq(b.h.slotHashes[j], b.h.slotHashes[k], "the two slots commit the same slot hash");
        createClone(b.c);
        string memory label = string.concat(labelField("kind=", kind), labelField(" n=", n));
        label = string.concat(label, labelField(" slots=", j), labelField(",", k));
        expectInitRejected(b.acct, initCalldata(b.segment), errDuplicate(), label);
    }

    /// @dev n = 3, every slot of `kind`; the proof of slot j keeps the kind and key of slot j and carries the
    /// signature of the key of slot k on the birth digest of slot j: steps 1-5 pass, step 6 fails at slot j (spec
    /// §5.8): BadAuth.
    function _otherSlotSigns(uint8 kind) private {
        BBirth memory b = makeBirth(3, [kind, kind, kind, 0], _seed("otherSlot", kind, 0));
        createClone(b.c);
        for (uint8 j = 0; j < 3; j++) {
            for (uint8 k = 0; k < 3; k++) {
                if (k == j) continue;
                bytes32 d = birthDigest(b.c, j, b.h.slotHashes[j]);
                bytes memory proof = curveProof(b.keys[j], signCurve(b.keys[k], b.acct, d));
                string memory label = string.concat(
                    labelField("kind=", kind), labelField(" proof of slot ", j), labelField(" signed by slot ", k)
                );
                expectInitRejected(b.acct, initCalldata(segmentWithProof(b, j, proof)), errBadAuth(), label);
            }
        }
        expectBorn(b, "control: unmutated birth");
    }

    /// @dev Slot 1 has `kind`; its r (and s for P-256) is replaced in place, the encoding stays valid for the kind.
    /// For secp256k1, s >= n cannot be carried by the 255-bit field of vs (n > 2^255), so only s = 0 is a case there.
    function _scalars(uint8 kind) private {
        BBirth memory b = makeBirth(3, [uint8(3), kind, 4, 0], _seed("scalars", kind, 0));
        createClone(b.c);
        bytes memory proof = b.proofs[1];
        uint256 rAt = proof.length - 64;
        uint256 sAt = proof.length - 32;
        uint256 order = kind <= 2 ? P256_N : SECP256K1_N;
        uint256[4] memory bad = [uint256(0), order, order + 1, type(uint256).max];
        for (uint256 i = 0; i < 4; i++) {
            _scalarCase(b, withWord(proof, rAt, bad[i]), string.concat("r=", vm.toString(bad[i])));
            if (kind <= 2) {
                _scalarCase(b, withWord(proof, sAt, bad[i]), string.concat("s=", vm.toString(bad[i])));
            }
        }
        if (kind >= 3) {
            uint256 parity = wordAt(proof, sAt) & PARITY_BIT;
            _scalarCase(b, withWord(proof, sAt, parity), "s=0, parity kept");
        }
        expectBorn(b, "control: unmutated birth");
    }

    function _scalarCase(BBirth memory b, bytes memory proof, string memory what) private {
        string memory label = string.concat("kind=", vm.toString(uint256(b.keys[1].kind)), " ", what);
        expectInitRejected(b.acct, initCalldata(segmentWithProof(b, 1, proof)), errBadAuth(), label);
    }

    /// @dev Slot 1 has `kind`. vs is rebuilt with s = n/2 + 1 and s = 2^255 - 1, each with the honest parity bit and
    /// with the flipped one. The kit emits low-s, checked first.
    function _highS(uint8 kind) private {
        BBirth memory b = makeBirth(3, [uint8(4), kind, 3, 0], _seed("highS", kind, 0));
        createClone(b.c);
        bytes memory proof = b.proofs[1];
        uint256 sAt = proof.length - 32;
        uint256 vs = wordAt(proof, sAt);
        uint256 parity = vs & PARITY_BIT;
        assertLe(vs & S_MASK, SECP256K1_HALF_N, "the kit emits low-s");
        uint256[2] memory highs = [SECP256K1_HALF_N + 1, S_MASK];
        for (uint256 i = 0; i < 2; i++) {
            string memory what = string.concat("s=", vm.toString(highs[i]));
            _scalarCase(b, withWord(proof, sAt, highs[i] | parity), string.concat(what, " parity kept"));
            _scalarCase(
                b, withWord(proof, sAt, highs[i] | (parity ^ PARITY_BIT)), string.concat(what, " parity flipped")
            );
        }
        expectBorn(b, "control: unmutated birth");
    }
}
