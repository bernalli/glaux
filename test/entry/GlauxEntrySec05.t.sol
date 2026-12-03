// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxGen, EPqSig, Rng} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {TrailKit} from "../base/TrailKit.sol";

/// @notice SEC-05 on GlauxEntry: bytes inside birthLen after a complete BirthSegment are BadEncoding (GlauxEntry step 2,
/// exact consumption) before any binding check (BadConfig), on the absent account, on an uninitialized clone and on an
/// ANCHORED account, for m = 0 to 4. PROOF-TRAIL-1 on the Entry path: a whole extra PqSig inside birthLen is the same.
/// @dev Spec §5.6 and §5.8 (GlauxEntry steps 1-5: trailing bytes and extra proofs inside birthLen yield
/// BadEncoding before any binding check). Already in GlauxEntry.t.sol: the own segment with
/// +1/+32/+64 zero bytes at m = 0 on the three states (test_ENTRY_2_birthLenNotExact_*) and the other segment without
/// extra bytes on ANCHORED (test_ENTRY_2_anchored_mismatchAndGrammar_rejected). Here the own segment at m = 0 comes
/// back only inside the own/other pair, with the PqSig extra, the tail and the call-trace order check that those
/// tests do not have. The corpus vectors are replayed in GlauxEntrySec05Vectors.t.sol.
contract GlauxEntrySec05Test is TrailKit {
    uint256 private constant VALUE = 0.25 ether;

    /// @dev One random case of the property test.
    struct TrailCase {
        uint8 state;
        bool otherC;
        uint256 value;
        uint8 n;
        uint8 mask;
        uint256 extraLen;
        uint256 tailLen;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
    }

    // =========================================================================================================
    // SEC-05, the n2-segment-trailing-commitment shape: segment of another birth (H.c != c) + bytes inside birthLen
    // =========================================================================================================

    /// @notice The complete segment of another
    /// birth followed by 1 zero byte, 32 zero bytes or a whole PqSig inside birthLen is BadEncoding, not BadConfig,
    /// on the absent account, on an uninitialized clone and on an ANCHORED account, with value 0 and > 0 and with an
    /// accountCallData tail. Control: the same segment without the extra bytes is BadConfig in the same state (spec
    /// §5.8: exact consumption, then H.c == c; GlauxEntry step 2).
    function test_SEC05_otherSegmentPlusTrailing_badEncodingBeforeBadConfig_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            BBirth memory b = secpBirth(4, 0x5E050100 + uint256(s));
            BBirth memory other = secpBirth(3, 0x5E050200 + uint256(s));
            address acct = placeAccount(b.c, s, rootOf(b.h));
            expectEntryRejected(entryCalldata(b.c, other.segment, ""), acct, VALUE, errBadConfig());
            _expectTrailingRejected(b.c, other.segment, acct);
            _assertStateKept(acct, s);
        }
    }

    // =========================================================================================================
    // SEC-05 with m = 0 to 4: own segment (H.c == c) and other segment (H.c != c), every state
    // =========================================================================================================

    /// @notice SEC-05 and PROOF-TRAIL-1 at m = 0 (spec §5.8, lines 1386-1387: extra proofs are BadEncoding;
    /// lines 1467-1469): own and other segment + extra bytes inside birthLen, three states. On ANCHORED the own
    /// segment without extra bytes returns abi.encode(acct) and the other one is BadConfig (lines 1477-1481).
    function test_SEC05_trailing_m0_badEncoding_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            _trailingOwnAndOther(4, 0x0, s, 0x5E050300 + uint256(s));
        }
    }

    /// @notice SEC-05 with one fingerprint (n = 3, position 3; spec §5.8, lines 1376-1378 and 1383): the segment
    /// ends after its single PqSig; bytes inside birthLen after it are BadEncoding in the three states; controls as at
    /// m = 0.
    function test_SEC05_trailing_m1_badEncoding_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            _trailingOwnAndOther(3, 0x8, s, 0x5E050400 + uint256(s));
        }
    }

    /// @notice SEC-05 with two fingerprints at positions 1 and 2 (spec §5.8, line 1383), n = 4: as at m = 1.
    function test_SEC05_trailing_m2_badEncoding_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            _trailingOwnAndOther(4, 0x6, s, 0x5E050500 + uint256(s));
        }
    }

    function test_SEC05_trailing_m3_badEncoding_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            _trailingOwnAndOther(4, 0x7, s, 0x5E050700 + uint256(s));
        }
    }

    /// @notice SEC-05 with four fingerprints (the largest BirthPqProofs, spec §5.8, line 1387), n = 4: as at m =
    /// 1.
    function test_SEC05_trailing_m4_badEncoding_threeStates() public {
        for (uint8 s = 0; s < 3; s++) {
            _trailingOwnAndOther(4, 0xF, s, 0x5E050600 + uint256(s));
        }
    }

    // =========================================================================================================
    // SEC-05 property: any bytes inside birthLen after the segment, any c, any state, any m, any tail
    // =========================================================================================================

    /// @notice SEC-05 as a property (spec §5.6, lines 1242-1243; §5.8, lines 1386-1387 and 1467-1469; birth segment,
    /// lines 3070-3079): for any number k >= 1 of random bytes inside birthLen after a complete BirthSegment (n 3 or
    /// 4, m 0 to 4), any c (the segment's own or any other), any state of the account of c (absent, clone, ANCHORED),
    /// any accountCallData after birthLen (the cut position) and value 0 or > 0, GlauxEntry reverts with exactly
    /// BadEncoding before Nick, before state() and before any CALL to the account; nothing of the account changes.
    function testFuzz_SEC05_bytesInsideBirthLen_badEncoding(
        uint256 seed,
        bytes32 cOther,
        uint16 extraLen,
        uint8 tailLen,
        uint8 shape,
        uint8 mask
    ) public {
        TrailCase memory t;
        t.state = shape % 3;
        t.otherC = (shape / 3) % 2 == 1;
        t.value = (shape / 6) % 2 == 1 ? VALUE : uint256(0);
        t.n = (shape / 12) % 2 == 1 ? uint8(4) : uint8(3);
        t.mask = mask % 16;
        t.extraLen = extraLen;
        t.tailLen = tailLen;
        _runTrailCase(t, seed, cOther);
    }

    function testFuzz_SEC05_malformedPqList_badEncoding(uint256 seed, uint16 pick, uint8 shape, uint8 defect) public {
        BBirth memory b = secpBirth(shape % 2 == 0 ? uint8(3) : uint8(4), seed);
        EPqSig[] memory pq = addFingerprints(b, 0x5, bytes32(seed));
        uint8 state = (shape / 2) % 3;
        address acct = placeAccount(b.c, state, rootOf(b.h));
        bytes memory bad = malformedTwoProofs(b.segment, pq, pick, defect);
        bytes memory data = entryCalldata(b.c, bad, abi.encodePacked(SEL_STATE));
        expectEntryRejected(data, acct, shape < 128 ? 0 : VALUE, errBadEncoding());
        _assertStateKept(acct, state);
        _checkExactOwn(b, state);
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev For a birth with fingerprints at `mask`: the own segment (right c) and another birth's segment (wrong c),
    /// each with the three extras, in state `s` of the account of the own c. On ANCHORED the two controls show that
    /// both segments are complete BirthSegments: the own one passes, the other one reaches the binding.
    function _trailingOwnAndOther(uint8 n, uint8 mask, uint8 s, uint256 seed) private {
        BBirth memory b = secpBirth(n, seed);
        addFingerprints(b, mask, keccak256(abi.encode(seed, "own")));
        BBirth memory other = secpBirth(n == 3 ? uint8(4) : uint8(3), seed + 0x1000);
        addFingerprints(other, mask, keccak256(abi.encode(seed, "other")));
        address acct = placeAccount(b.c, s, rootOf(b.h));

        _expectTrailingRejected(b.c, b.segment, acct);
        _expectTrailingRejected(b.c, other.segment, acct);

        if (s == 2) _anchoredControls(b.c, b.segment, other.segment, acct);
        _assertStateKept(acct, s);
    }

    /// @dev On ANCHORED (spec §5.8, lines 1477-1481 and 1488-1489): the exact own segment returns
    /// abi.encode(acct) without writes; the exact other segment is BadConfig. Both are therefore complete segments,
    /// and the BadEncoding above comes from the extra bytes alone.
    function _anchoredControls(bytes32 c, bytes memory own, bytes memory foreign, address acct) private {
        uint256[4] memory before = snapshotSlots(acct);
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(c, own, ""));
        assertEq(ret, abi.encode(acct), "control: exact own segment on ANCHORED returns abi.encode(acct)");
        assertSlotsUnchanged(acct, before);
        expectEntryRejected(entryCalldata(c, foreign, ""), acct, 0, errBadConfig());
    }

    /// @dev `segment` + each extra inside birthLen: value > 0, value 0, and value 0 with a state() tail after birthLen.
    function _expectTrailingRejected(bytes32 c, bytes memory segment, address acct) private {
        bytes[3] memory extras = _extras(c);
        bytes memory tail = abi.encodePacked(SEL_STATE);
        for (uint256 k = 0; k < extras.length; k++) {
            expectEntryRejected(trailingCalldata(c, segment, extras[k], ""), acct, VALUE, errBadEncoding());
            expectEntryRejected(trailingCalldata(c, segment, extras[k], ""), acct, 0, errBadEncoding());
            expectEntryRejected(trailingCalldata(c, segment, extras[k], tail), acct, 0, errBadEncoding());
        }
    }

    /// @dev 1 zero byte (the n2-segment-trailing shape), 32 zero bytes (the n2-segment-trailing-commitment shape)
    /// and one whole PqSig with index 0.
    function _extras(bytes32 seed) private pure returns (bytes[3] memory e) {
        e[0] = hex"00";
        e[1] = new bytes(32);
        e[2] = extraPqSig(0, keccak256(abi.encode(seed, "extra-proof")));
    }

    /// @dev State 0 stays absent, state 1 stays an uninitialized clone. State 2 is checked slot by slot by
    /// expectEntryRejected.
    function _assertStateKept(address acct, uint8 s) private view {
        if (s == 0) assertAbsentAccount(acct);
        if (s == 1) {
            assertEq(keccak256(acct.code), keccak256(cloneRuntime(IMPL_ADDR)), "clone code changed");
            assertEq(stateOf(acct), 0, "clone initialized");
        }
    }

    function _runTrailCase(TrailCase memory t, uint256 seed, bytes32 cOther) private {
        BBirth memory b = secpBirth(t.n, seed);
        addFingerprints(b, t.mask, keccak256(abi.encode(seed, "pq")));

        bytes32 c = t.otherC ? cOther : b.c;
        if (t.otherC && c == b.c) c ^= bytes32(uint256(1));
        address acct = placeAccount(c, t.state, t.otherC ? bytes32(0) : rootOf(b.h));

        expectEntryRejected(_trailingData(t, seed, c, b.segment), acct, t.value, errBadEncoding());
        _assertStateKept(acct, t.state);

        if (t.otherC) {
            expectEntryRejected(entryCalldata(c, b.segment, ""), acct, t.value, errBadConfig());
        } else {
            _checkExactOwn(b, t.state);
        }
    }

    function _checkExactOwn(BBirth memory b, uint8 state) private {
        if (state == 0) createClone(b.c);
        if (state < 2) forgeBirth(b.acct, b.c, rootOf(b.h));

        uint256[4] memory before = snapshotSlots(b.acct);
        bytes memory tail = abi.encodePacked(SEL_STATE);
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, tail));
        assertEq(ret, abi.encode(before[0]), "exact segment forwards state()");
        assertSlotsUnchanged(b.acct, before);
    }

    /// @dev k = bound(extraLen, 1, 65535 - len(segment)) random bytes inside birthLen, then tailLen random bytes of
    /// accountCallData.
    function _trailingData(TrailCase memory t, uint256 seed, bytes32 c, bytes memory segment)
        private
        pure
        returns (bytes memory)
    {
        Rng memory r = Rng(keccak256(abi.encode(seed, "extra")));
        bytes memory extra = GlauxGen.fastBytes(r, bound(t.extraLen, 1, type(uint16).max - segment.length));
        return trailingCalldata(c, segment, extra, GlauxGen.fastBytes(r, t.tailLen));
    }
}
