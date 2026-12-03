// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxEncoder, GlauxGen, EPqSig, Rng} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {TrailKit} from "../base/TrailKit.sol";

/// @notice PROOF-TRAIL-1 on initialize (SEL_INIT) called directly on an uninitialized clone: one more PqSig after the
/// last expected BirthPqProof is rejected by the operation (exact consumption, INIT step 2: BadEncoding), for m = 0
/// to 4, before every later check, including the PQ step 7.
/// @dev The codec element does not consume the extra proof and the account operation rejects it (spec §5.6;
/// §5.8 initialize steps 1-8, steps 2 and 7).
/// With fingerprints present, an extra proof fails exact consumption at step 2 (BadEncoding).
/// The exact segment passes the fingerprint check and reaches the absent SLH backend at step 7 (BadState).
/// See spec §5.8, lines 1502 and 1511-1514.
/// Already covered in GlauxInitialize.t.sol and not repeated: one extra byte, one extra word and one extra curve proof
/// at m = 0 (test_INIT_2_extraBytes_badEncoding), the missing PQ proof (test_INIT_2_fingerprintWithoutPqProof_*).
contract GlauxInitializeProofTrailTest is TrailKit {
    uint256 private constant VALUE = 1 ether;

    function setUp() public override {
        super.setUp();
        // Step 7 backend absent, on purpose and explicitly (the base installs the real SLH verifier).
        vm.etch(SLH_VERIFIER_ADDR, hex"");
    }

    // =========================================================================================================
    // m = 0: no BirthPqProofs expected, one PqSig appended
    // =========================================================================================================

    /// @notice PROOF-TRAIL-1 at m = 0 (spec §5.8, lines 1386-1387 and 1411; pseudocode line 1435): a whole PqSig
    /// (7,889 B, line 1258) after BirthCurveProofs, with index 0, 1, 2 and 3, n = 3 and 4, is BadEncoding with value 0
    /// and > 0; nothing changes. Control: the same clone is then born from the segment without the extra proof (step
    /// 8, line 1425), so the extra proof is the only cause.
    function test_PROOFTRAIL_INIT_2_m0_extraPqSigEveryIndex_badEncoding() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 idx = 0; idx < 4; idx++) {
                BBirth memory b = secpBirth(n, 0x7A110000 + 16 * uint256(n) + idx);
                createClone(b.c);
                bytes memory extra = extraPqSig(idx, keccak256(abi.encode("proof-trail.m0", n, idx)));
                assertEq(extra.length, PQ_SIG_LEN, "setup: PqSig length");
                _expectInitRevert(b.acct, initCalldata(bytes.concat(b.segment, extra)), errBadEncoding());
                callOkValue(b.acct, 0, initCalldata(b.segment));
                assertEq(stateOf(b.acct), birthWord(b.c), "control: birth without the extra proof");
            }
        }
    }

    /// @notice PROOF-TRAIL-1 order at m = 0, step 2 before step 6 (spec §5.8, lines 1411 and 1419): every curve
    /// proof signed on another index and one extra PqSig is BadEncoding. Control: the same broken segment without the
    /// extra proof is BadAuth.
    function test_PROOFTRAIL_INIT_order_2before6_m0_extraPqSigAndBrokenSignatures_badEncoding() public {
        BBirth memory b = secpBirth(4, 0x7A120001);
        _breakSignatures(b);
        createClone(b.c);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadAuth());
        bytes memory extra = extraPqSig(1, keccak256("proof-trail.order.2before6"));
        _expectInitRevert(b.acct, initCalldata(bytes.concat(b.segment, extra)), errBadEncoding());
    }

    /// @notice PROOF-TRAIL-1 order at m = 0, step 2 before step 4 (spec §5.8, lines 1411 and 1413): the segment
    /// on the clone of another salt (create2Address(H.c) != address(this)) with one extra PqSig is BadEncoding.
    /// Control: without the extra proof it is BadConfig.
    function test_PROOFTRAIL_INIT_order_2before4_m0_extraPqSigOnOtherClone_badEncoding() public {
        BBirth memory b = secpBirth(3, 0x7A130001);
        address other = createClone(keccak256(abi.encode(b.c, "other clone")));
        _expectInitRevert(other, initCalldata(b.segment), errBadConfig());
        bytes memory extra = extraPqSig(2, keccak256("proof-trail.order.2before4"));
        _expectInitRevert(other, initCalldata(bytes.concat(b.segment, extra)), errBadEncoding());
    }

    // =========================================================================================================
    // m = 1 to 4: complete BirthPqProofs, one PqSig appended
    // =========================================================================================================

    /// @notice Extra proof after the last BirthPqProof at m = 1 (spec §5.8, INIT step 2), n = 4
    /// position 0 and n = 3 position 3: one more PqSig after the last is BadEncoding whether it repeats the last
    /// proof, names a zero position, has index 4 or any other index. Control: without it, step 7 BadState.
    function test_PROOFTRAIL_INIT_2_m1_extraPqSig_badEncoding() public {
        _mPositive(4, 0x1, 0x7A140001);
        _mPositive(3, 0x8, 0x7A140002);
    }

    /// @notice PROOF-TRAIL-1 at m = 2 (positions 0 and 2 with n = 4; 1 and 3 with n = 3): as at m = 1.
    function test_PROOFTRAIL_INIT_2_m2_extraPqSig_badEncoding() public {
        _mPositive(4, 0x5, 0x7A150001);
        _mPositive(3, 0xA, 0x7A150002);
    }

    /// @notice PROOF-TRAIL-1 at m = 3 (positions 0-2 with n = 4; 1-3 with n = 3): as at m = 1.
    function test_PROOFTRAIL_INIT_2_m3_extraPqSig_badEncoding() public {
        _mPositive(4, 0x7, 0x7A160001);
        _mPositive(3, 0xE, 0x7A160002);
    }

    /// @notice PROOF-TRAIL-1 at m = 4 (every position, the largest BirthPqProofs, spec §5.8, line 1387): as at
    /// m = 1; the repeated last proof and a fresh proof at index 0-3 are the only in-domain extras.
    function test_PROOFTRAIL_INIT_2_m4_extraPqSig_badEncoding() public {
        _mPositive(4, 0xF, 0x7A170001);
        _mPositive(3, 0xF, 0x7A170002);
    }

    // =========================================================================================================
    // property
    // =========================================================================================================

    /// @notice PROOF-TRAIL-1 as a property (spec §5.6, lines 1242-1243; §5.8, lines 1386-1387 and 1411): for any
    /// n (3, 4), any fingerprint mask (m = 0 to 4) and any one extra PqSig appended after the complete BirthSegment (a
    /// fresh proof with any index 0-255, a copy of an expected proof, or a proof with an expected position and key but
    /// another signature), initialize reverts with exactly BadEncoding for value 0 and > 0, writes nothing and logs
    /// nothing.
    function testFuzz_PROOFTRAIL_INIT_anyExtraProof_badEncoding(uint256 seed, uint8 mask, uint8 index, uint8 how)
        public
    {
        BBirth memory b = secpBirth(seed % 2 == 0 ? uint8(3) : uint8(4), seed);
        EPqSig[] memory pq = addFingerprints(b, mask % 16, keccak256(abi.encode(seed, "pq")));
        createClone(b.c);
        bytes memory extra = _anyExtra(pq, index, how, keccak256(abi.encode(seed, "extra")));
        assertEq(extra.length, PQ_SIG_LEN, "setup: PqSig length");
        _expectInitRevert(b.acct, initCalldata(bytes.concat(b.segment, extra)), errBadEncoding());

        if (pq.length == 0) {
            callOkValue(b.acct, 0, initCalldata(b.segment));
            assertEq(stateOf(b.acct), birthWord(b.c), "exact segment initializes the clone");
        } else {
            _expectInitRevert(b.acct, initCalldata(b.segment), errBadState());
        }
    }

    function testFuzz_PROOFTRAIL_INIT_malformedPqList_badEncoding(uint256 seed, uint16 pick, uint8 defect) public {
        BBirth memory b = secpBirth(seed % 2 == 0 ? uint8(3) : uint8(4), seed);
        EPqSig[] memory pq = addFingerprints(b, 0x5, bytes32(seed));
        createClone(b.c);
        bytes memory bad = malformedTwoProofs(b.segment, pq, pick, defect);
        _expectInitRevert(b.acct, initCalldata(bad), errBadEncoding());
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadState());

        _breakSignatures(b);
        bytes memory badAuth = bytes.concat(b.segment, pqProofBytes(pq));
        _expectInitRevert(b.acct, initCalldata(badAuth), errBadAuth());
    }

    function testFuzz_PROOFTRAIL_INIT_badPqConfig_afterExactGrammar(uint256 seed, uint32 epoch, bool duplicate) public {
        BBirth memory b = secpBirth(seed % 2 == 0 ? uint8(3) : uint8(4), seed);
        EPqSig[] memory pq = addFingerprints(b, 0x5, bytes32(seed));

        if (duplicate) {
            b.h.keyIds[2] = b.h.keyIds[0];
            pq[1].pk = pq[0].pk;
        } else {
            b.h.pqEpoch = uint32(bound(uint256(epoch), 2, type(uint32).max));
        }
        bindBirthProofs(b, pq);
        createClone(b.c);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadConfig());

        bytes memory extra = GlauxEncoder.pqSig(pq[1]);
        _expectInitRevert(b.acct, initCalldata(bytes.concat(b.segment, extra)), errBadEncoding());
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev A birth of n places with fingerprints at `mask` on a fresh clone: the control (complete proofs, step 7
    /// BadState with no SLH backend) and four extra-proof negatives (BadEncoding).
    function _mPositive(uint8 n, uint8 mask, uint256 seed) private {
        BBirth memory b = secpBirth(n, seed);
        EPqSig[] memory pq = addFingerprints(b, mask, keccak256(abi.encode(seed, "pq")));
        createClone(b.c);
        assertEq(b.segment.length, _curveEnd(b) + PQ_SIG_LEN * pq.length, "setup: BirthPqProofs length");
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadState());

        bytes[4] memory extras;
        extras[0] = GlauxEncoder.pqSig(pq[pq.length - 1]);
        extras[1] = extraPqSig(_lowestZero(mask), keccak256(abi.encode(seed, "zero position")));
        extras[2] = extraPqSig(4, keccak256(abi.encode(seed, "index 4")));
        extras[3] = extraPqSig(uint8(seed % 4), keccak256(abi.encode(seed, "any index")));
        for (uint256 k = 0; k < extras.length; k++) {
            _expectInitRevert(b.acct, initCalldata(bytes.concat(b.segment, extras[k])), errBadEncoding());
        }
        assertEq(stateOf(b.acct), 0, "clone initialized");
    }

    /// @dev Length of HashOpening || BirthCurveProofs(n): the BirthPqProofs start there.
    function _curveEnd(BBirth memory b) private pure returns (uint256 len) {
        len = 1 + 32 * uint256(b.n) + 4 + 128 + 32;
        for (uint256 j = 0; j < b.n; j++) {
            len += b.proofs[j].length;
        }
    }

    /// @dev The first position with no fingerprint; 0 when all four are set.
    function _lowestZero(uint8 mask) private pure returns (uint8) {
        for (uint8 j = 0; j < 4; j++) {
            if (((uint256(mask) >> j) & 1) == 0) return j;
        }
        return 0;
    }

    /// @dev how % 3 == 1: a copy of the expected proof pq[index % m]; how % 3 == 2: a proof with that proof's index and
    /// key and another signature; otherwise (and at m = 0) a fresh proof with index `index`.
    function _anyExtra(EPqSig[] memory pq, uint8 index, uint8 how, bytes32 seed) private pure returns (bytes memory) {
        if (pq.length != 0 && how % 3 == 1) return GlauxEncoder.pqSig(pq[index % pq.length]);
        if (pq.length != 0 && how % 3 == 2) {
            EPqSig memory model = pq[index % pq.length];
            Rng memory r = Rng(seed);
            EPqSig memory p = GlauxGen.makePqSig(r, model.index);
            p.pk = model.pk;
            return GlauxEncoder.pqSig(p);
        }
        return extraPqSig(index, seed);
    }

    /// @dev Every curve proof signed by its own key on the birth digest of the next index: grammar, slot hashes and
    /// H.c unchanged, every signature invalid (step 6).
    function _breakSignatures(BBirth memory b) private pure {
        for (uint8 j = 0; j < b.n; j++) {
            uint8 next = (j + 1) % b.n;
            b.proofs[j] = curveProof(b.keys[j], signCurve(b.keys[j], b.acct, birthDigest(b.c, next, b.h.slotHashes[j])));
        }
        b.segment = rebuildSegment(b);
    }

    /// @dev Value 0 and value > 0 both revert with exactly `err`; slots, code and balances unchanged; no log.
    function _expectInitRevert(address acct, bytes memory data, bytes memory err) private {
        uint256[4] memory before = snapshotSlots(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        expectRevertExactKeepsBalances(acct, 0, data, err);
        expectRevertExactKeepsBalances(acct, VALUE, data, err);
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(acct.codehash, codeHash, "code changed by a rejected initialize");
    }
}
