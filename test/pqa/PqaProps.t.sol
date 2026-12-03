// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {EPqSig, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice Properties of initialize on malformed births with fingerprints, at the level of the account and with real
/// possession signatures: indexes, masks, truncations, trailing bytes, kinds, epoch, salt, duplicates, order, and any
/// bit of a proof.
/// @dev Spec §5.8, steps 2, 3 and 7 (lines 1461-1462 and 1470-1473) and the grammar (lines 1432-1437); §11.1 and §11.3 T1, T2 and T3 (lines 3434-3451). Each property starts from a complete birth
/// of the vectors, valid for its own CREATE2 address, and changes one thing; the generator of the change is the fuzz
/// input. The properties decided by the grammar or by the shape of the opening do not reach the verifier; the last
/// two (any bit of a signature, any bit of a key) are decided at the possession step. Every rejection is checked on
/// the clone for the exact error, with value 0 and value > 0, unchanged slots, code and balances, and no log.
contract PqaPropsTest is PqaKit {
    string[10] internal BIRTHS = [
        "n3-mask0001",
        "n3-mask1000",
        "n3-mask1010",
        "n3-mask0111",
        "n3-mask1111",
        "n4-mask0010",
        "n4-mask0100",
        "n4-mask0101",
        "n4-mask1011",
        "n4-mask1111"
    ];

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    function _pick(uint256 pick) private view returns (PqCase memory) {
        return loadCase(BIRTHS[pick % BIRTHS.length]);
    }

    // =========================================================================================================
    // Grammar (step 2)
    // =========================================================================================================

    /// @notice Any index byte other than the position of its proof is BadEncoding: a null position, a position that
    /// another proof holds, or a value outside [0, 3].
    function testFuzz_F12_anyWrongProofIndex_badEncoding(uint256 pick, uint256 which, uint8 index) public {
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, pick % 2 == 0);
        uint256 k = which % pq.length;
        vm.assume(index != pq[k].index);
        pq[k].index = index;
        setPq(b, pq);
        assertFalse(grammarAccepts(b.segment), "setup: the test-side grammar accepts the change");
        expectDirectRejected(b, errBadEncoding(), "wrong proof index");
    }

    /// @notice Any proper prefix of the complete segment is BadEncoding ( every field is required).
    function testFuzz_F01_anyTruncation_badEncoding(uint256 pick, uint256 cut) public {
        PqCase memory v = _pick(pick);
        BBirth memory b = pqBirth(v, pick % 2 == 1);
        b.segment = GlauxEncoder.prefix(b.segment, cut % b.segment.length);
        assertFalse(grammarAccepts(b.segment), "setup: the test-side grammar accepts a prefix");
        expectDirectRejected(b, errBadEncoding(), "truncated segment");
    }

    /// @notice Any bytes after the complete segment are BadEncoding for initialize ( exact consumption).
    function testFuzz_F02_anyTrailingBytes_badEncoding(uint256 pick, bytes memory extra) public {
        vm.assume(extra.length != 0);
        PqCase memory v = _pick(pick);
        BBirth memory b = pqBirth(v, false);
        b.segment = bytes.concat(b.segment, extra);
        expectDirectRejected(b, errBadEncoding(), "trailing bytes");
    }

    /// @notice Any two proofs exchanged are BadEncoding: the positions must increase (T2, line 3446).
    function testFuzz_T2_proofsOutOfOrder_badEncoding(uint256 pick, uint256 first, uint256 second) public {
        PqCase memory v = _pick(pick);
        for (uint256 t = 1; v.pq.length < 2; t++) {
            v = _pick(pick % BIRTHS.length + t);
        }
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, false);
        uint256 i = first % pq.length;
        uint256 k = (i + 1 + second % (pq.length - 1)) % pq.length;
        (pq[i], pq[k]) = (pq[k], pq[i]);
        setPq(b, pq);
        expectDirectRejected(b, errBadEncoding(), "proofs out of order");
    }

    /// @notice The proofs and the mask must agree: a proof removed, or a real proof added for a null position (in
    /// its place in the order), is BadEncoding (T3, lines 3448-3449; m is derived, never a trusted field).
    function testFuzz_T3_proofCountDisagreesWithMask_badEncoding(uint256 pick, uint256 which, bool remove) public {
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, false);
        if (remove || v.pq.length == 4) {
            setPq(b, _without(pq, which % pq.length));
        } else {
            setPq(b, _withNullPosition(v, pq, which));
        }
        assertFalse(grammarAccepts(b.segment), "setup: the test-side grammar accepts the change");
        expectDirectRejected(b, errBadEncoding(), "proof count");
    }

    /// @notice A kind byte outside {1, 2, 3, 4} in any curve proof of a birth with fingerprints is BadEncoding
    /// (; T1, line 3436).
    function testFuzz_F05_anyKindOutOfDomain_badEncoding(uint256 pick, uint256 slot, uint8 kind) public {
        vm.assume(kind == 0 || kind > 4);
        PqCase memory v = _pick(pick);
        BBirth memory b = pqBirth(v, false);
        uint256 at = proofOffset(b, slot % v.n);
        b.segment = GlauxEncoder.withByte(b.segment, at, kind);
        expectDirectRejected(b, errBadEncoding(), "kind out of domain");
    }

    /// @notice n outside {3, 4} is BadEncoding, whatever follows ( line 3086; T1, line 3435).
    function testFuzz_F11_anyNOutOfDomain_badEncoding(uint256 pick, uint8 n) public {
        vm.assume(n != 3 && n != 4);
        PqCase memory v = _pick(pick);
        BBirth memory b = pqBirth(v, false);
        b.segment = GlauxEncoder.withByte(b.segment, 0, n);
        expectDirectRejected(b, errBadEncoding(), "n out of domain");
    }

    // =========================================================================================================
    // Shape of the opening (steps 2 and 3)
    // =========================================================================================================

    /// @notice With fingerprints, every epoch but 1 refuses the birth: 0 is BadEncoding (non-canonical pair), any
    /// other value BadConfig. The opening is re-bound to its own address, so the binding is not the cause.
    function testFuzz_T1_anyBirthEpochButOne_refused(uint256 pick, uint32 epoch) public {
        vm.assume(epoch != 1);
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        b.h.pqEpoch = epoch;
        bindCurveVotes(b);
        setPq(b, pqSigs(v, false));
        expectDirectRejected(b, epoch == 0 ? errBadEncoding() : errBadConfig(), "birth epoch");
    }

    /// @notice Any non-zero salt is BadConfig (T1, line 3440: every byte of the salt).
    function testFuzz_T1_anyNonZeroSalt_badConfig(uint256 pick, bytes32 salt) public {
        vm.assume(salt != 0);
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        b.h.salt = salt;
        bindCurveVotes(b);
        setPq(b, pqSigs(v, true));
        expectDirectRejected(b, errBadConfig(), "birth salt");
    }

    /// @notice Any repeated non-zero fingerprint is BadConfig: the fingerprint of position `from` copied to any
    /// other position, null or not, with one well-formed proof per non-zero position ( line 3137: every
    /// non-zero duplicate is BadConfig).
    function testFuzz_S23_anyDuplicateFingerprint_badConfig(uint256 pick, uint256 from, uint8 to) public {
        PqCase memory v = _pick(pick);
        uint8 source = v.pq[from % v.pq.length].index;
        to = to % 4;
        vm.assume(to != source);
        BBirth memory b = curveBirth(v);
        b.h.keyIds[to] = v.keyIds[source];
        bindCurveVotes(b);

        EPqSig[] memory pq = new EPqSig[](fingerprintCount(b.h.keyIds));
        uint256 n;
        for (uint8 j = 0; j < 4; j++) {
            if (b.h.keyIds[j] == 0) continue;
            uint8 owner = j == to ? source : j;
            pq[n++] = EPqSig(j, _proofAt(v, owner).pk, bytes.concat(_proofAt(v, owner).sig));
        }
        setPq(b, pq);
        assertTrue(grammarAccepts(b.segment), "setup: the segment must be well formed");
        expectDirectRejected(b, errBadConfig(), "duplicate fingerprint");
    }

    // =========================================================================================================
    // Possession (step 7)
    // =========================================================================================================

    /// @notice Any single bit of any possession signature, flipped, is BadAuth.
    function testFuzz_step7_anySignatureBit_badAuth(uint256 pick, uint256 which, uint256 at, uint8 bit) public {
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, pick % 2 == 0);
        uint256 k = which % pq.length;
        pq[k].sig = flipBit(pq[k].sig, at % SLH_SIG_LENGTH, bit % 8);
        setPq(b, pq);
        expectDirectRejected(b, errBadAuth(), "signature bit");
    }

    /// @notice Any single bit of any proof key, flipped, is BadAuth.
    function testFuzz_step7_anyKeyBit_badAuth(uint256 pick, uint256 which, uint8 bit) public {
        PqCase memory v = _pick(pick);
        BBirth memory b = curveBirth(v);
        EPqSig[] memory pq = pqSigs(v, pick % 2 == 1);
        uint256 k = which % pq.length;
        pq[k].pk = pq[k].pk ^ bytes32(uint256(1) << bit);
        setPq(b, pq);
        expectDirectRejected(b, errBadAuth(), "key bit");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function _proofAt(PqCase memory v, uint8 position) private pure returns (EPqSig memory) {
        for (uint256 k = 0; k < v.pq.length; k++) {
            if (v.pq[k].index == position) return EPqSig(position, v.pq[k].pk, v.pq[k].sigDet);
        }
        revert("no proof at that position");
    }

    function _without(EPqSig[] memory pq, uint256 drop) private pure returns (EPqSig[] memory out) {
        out = new EPqSig[](pq.length - 1);
        uint256 n;
        for (uint256 k = 0; k < pq.length; k++) {
            if (k != drop) out[n++] = pq[k];
        }
    }

    /// @dev The proofs of `v` plus a copy of one of them for a null position, placed where that position belongs.
    function _withNullPosition(PqCase memory v, EPqSig[] memory pq, uint256 which)
        private
        pure
        returns (EPqSig[] memory out)
    {
        uint8 target = type(uint8).max;
        uint256 skip = which % (4 - pq.length);
        for (uint8 j = 0; j < 4; j++) {
            if (v.keyIds[j] != 0) continue;
            if (skip == 0) {
                target = j;
                break;
            }
            skip--;
        }
        out = new EPqSig[](pq.length + 1);
        uint256 n;
        bool placed;
        for (uint256 k = 0; k < pq.length; k++) {
            if (!placed && pq[k].index > target) {
                out[n++] = EPqSig(target, pq[0].pk, bytes.concat(pq[0].sig));
                placed = true;
            }
            out[n++] = pq[k];
        }
        if (!placed) out[n] = EPqSig(target, pq[0].pk, bytes.concat(pq[0].sig));
    }
}
