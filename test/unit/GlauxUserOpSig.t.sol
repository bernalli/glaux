// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ExtHarnessTest, GlauxEncoder, GlauxGen, EOpening, ESig, EBirth, Rng} from "../lib/GlauxEncoder.sol";
import {ILibHarness, SigBodyOut} from "../harness/ILibHarness.sol";
import {ILibHarnessExt, BirthSegmentOut} from "../harness/ILibHarnessExt.sol";

/// @notice The ERC-4337 signature (spec r.1143, r.1796-1799): `validUntil || CurveOpening || CurveSig || CurveSig ||
/// [BirthSegment]`, split by the prefix grammar alone (mode 0 of decodeValidation) and parsed with an optional
/// BirthSegment that must end exactly at the slice end; the ERC-1271 signature (r.1144) stays exact, with no suffix.
/// @dev Embedded slices: limit = slice end; bytes after the slice are never read (R1). The nested ends of SigBodyOut
/// are relative to the slice start; `prefixLength` and `suffixLength` are byte counts of the slice.
contract GlauxUserOpSigTest is ExtHarnessTest {
    struct Pre {
        uint40 vu;
        EOpening o;
        ESig s0;
        ESig s1;
    }

    function _pre(Rng memory r, uint8 n, uint8 k0, uint8 k1) internal pure returns (Pre memory p) {
        p.vu = uint40(1_700_000_000 + GlauxGen.next(r) % 1000);
        p.o = GlauxGen.makeOpening(r, n, 0, n - 1, k0, k1);
        p.s0 = GlauxGen.sig(r, k0);
        p.s1 = GlauxGen.sig(r, k1);
    }

    function _prefix(Pre memory p) internal pure returns (bytes memory) {
        return GlauxEncoder.sigBody(p.vu, p.o, p.s0, p.s1);
    }

    function _checkBody(SigBodyOut memory o, Pre memory p) internal pure {
        assertEq(o.validUntil, p.vu, "validUntil");
        checkOpening(o.opening, p.o, 5);
        uint256 q = 5 + GlauxEncoder.opening(p.o).length;
        checkSig(o.sig0, p.s0, q);
        checkSig(o.sig1, p.s1, q + GlauxEncoder.curveSig(p.s0).length);
    }

    function _split(bytes memory sig) internal view returns (SigBodyOut memory b, uint256 pl, uint256 sl) {
        return x.splitEmbeddedUserOpSig(sig);
    }

    function _splitCall(bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodeCall(ILibHarnessExt.splitEmbeddedUserOpSig, (sig));
    }

    function _parseCall(bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodeCall(ILibHarnessExt.parseEmbeddedUserOpSig, (sig));
    }

    /// @dev `selector || 0x20 || len || slice || after`: the slice is the first `body.length - cut` bytes of `body`, and
    /// `after` (non-zero) starts with the bytes the slice is missing.
    function _sliceCall(bytes4 sel, bytes memory body, uint256 cut) internal pure returns (bytes memory) {
        bytes memory junk = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            junk[i] = 0xa5;
        }
        return abi.encodePacked(sel, uint256(0x20), uint256(body.length - cut), body, junk);
    }

    function _rejectSliceLengths(bytes4 sel, bytes memory body, uint256 from, uint256 to) internal {
        bytes memory data = _sliceCall(sel, body, 0);
        bytes memory expected = errBadEncoding();
        for (uint256 len = from; len < to; ++len) {
            assembly ("memory-safe") {
                mstore(add(data, 68), len)
            }
            xErr(data, expected);
        }
    }

    // ================================================================== split (mode 0)

    /// @dev r.1796-1799: every kind pair, n 3 and 4; no suffix, a 1-byte garbage suffix (the split succeeds with
    /// suffix length 1), and a valid BirthSegment suffix.
    function test_r1799_splitUserOpSig_everyKindPairAndSuffixShape() public {
        Rng memory r = Rng(keccak256("seed.uos.split"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 k0 = 1; k0 <= 4; k0++) {
                for (uint8 k1 = 1; k1 <= 4; k1++) {
                    Pre memory p = _pre(r, n, k0, k1);
                    bytes memory pre = _prefix(p);
                    bytes[3] memory suffixes =
                        [bytes(""), bytes(hex"5a"), GlauxEncoder.birthSegment(GlauxGen.minBirth(r))];
                    for (uint256 s = 0; s < 3; s++) {
                        (SigBodyOut memory b, uint256 pl, uint256 sl) = _split(bytes.concat(pre, suffixes[s]));
                        _checkBody(b, p);
                        assertEq(pl, pre.length, "prefixLength");
                        assertEq(sl, suffixes[s].length, "suffixLength");
                    }
                }
            }
        }
    }

    /// @dev The split never parses the suffix: garbage of any length (also a truncated segment) is only counted.
    function test_r1797_splitUserOpSig_suffixNeverParsed() public view {
        Rng memory r = Rng(keccak256("seed.uos.split.garbage"));
        Pre memory p = _pre(r, 4, 2, 3);
        bytes memory pre = _prefix(p);
        bytes memory seg = GlauxEncoder.birthSegment(GlauxGen.makeBirth(r, 3, [uint8(1), 2, 4, 0], 0x1));
        bytes[3] memory suffixes =
            [bytes(hex"ffffffff"), GlauxEncoder.prefix(seg, seg.length - 1), bytes.concat(seg, hex"00")];
        for (uint256 s = 0; s < 3; s++) {
            (SigBodyOut memory b, uint256 pl, uint256 sl) = _split(bytes.concat(pre, suffixes[s]));
            _checkBody(b, p);
            assertEq(pl, pre.length);
            assertEq(sl, suffixes[s].length);
        }
    }

    /// @dev Prefix truncation at every byte (no suffix) -> BadEncoding.
    function test_r1799_splitUserOpSig_prefixTruncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.split.trunc"));
        Pre[2] memory ps = [_pre(r, 4, 2, 4), _pre(r, 3, 3, 1)];
        for (uint256 k; k < 2; ++k) {
            bytes memory pre = _prefix(ps[k]);
            _split(pre);
            _rejectSliceLengths(ILibHarnessExt.splitEmbeddedUserOpSig.selector, pre, 0, pre.length);
        }
    }

    /// @dev Element rules of the prefix still apply in the split: hdr reserved bit, kind out of range, adLen 36,
    /// clientDataJSON 2049 (cfLen 1967) -> BadEncoding; 2048 (cfLen 1966) accepted (WebAuthn bounds).
    function test_F14_splitUserOpSig_prefixElementRules() public {
        Rng memory r = Rng(keccak256("seed.uos.split.rules"));
        Pre memory p = _pre(r, 4, 2, 3);
        bytes memory pre = _prefix(p);
        xErr(_splitCall(GlauxEncoder.withByte(pre, 5, uint8(pre[5]) | 0x20)), errBadEncoding());
        xErr(_splitCall(GlauxEncoder.withByte(pre, 6, 9)), errBadEncoding());
        p.s0 = GlauxGen.webauthnSig(r, 36, 3);
        xErr(_splitCall(_prefix(p)), errBadEncoding());
        p.s0 = GlauxGen.webauthnSig(r, 37, 1967);
        xErr(_splitCall(_prefix(p)), errBadEncoding());
        p.s0 = GlauxGen.webauthnSig(r, 255, 1966);
        (SigBodyOut memory b, uint256 pl, uint256 sl) = _split(_prefix(p));
        _checkBody(b, p);
        assertEq(pl, _prefix(p).length);
        assertEq(sl, 0);
    }

    /// @dev R1: the split of a slice cut inside the prefix fails although the bytes after the slice would complete it.
    function test_R1_splitUserOpSig_bytesAfterSliceNeverRead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.split.r1"));
        Pre memory p = _pre(r, 3, 1, 2);
        p.s1.s = bytes32(uint256(p.s1.s) | 0x0102030405060708);
        bytes memory pre = _prefix(p);
        uint256[5] memory cuts = [uint256(1), 2, 8, 32, 64];
        for (uint256 i = 0; i < 5; i++) {
            xErr(_sliceCall(ILibHarnessExt.splitEmbeddedUserOpSig.selector, pre, cuts[i]), errBadEncoding());
        }
        (SigBodyOut memory b, uint256 pl, uint256 sl) = abi.decode(
            xOk(_sliceCall(ILibHarnessExt.splitEmbeddedUserOpSig.selector, pre, 0)), (SigBodyOut, uint256, uint256)
        );
        _checkBody(b, p);
        assertEq(pl, pre.length);
        assertEq(sl, 0, "the bytes after the slice are not a suffix");
    }

    // ================================================================== parse with the optional BirthSegment

    function _parse(bytes memory sig) internal view returns (SigBodyOut memory b, bool has, BirthSegmentOut memory s) {
        return x.parseEmbeddedUserOpSig(sig);
    }

    /// @dev r.1143: no suffix (hasBirth false, birth zero) and a valid suffix ending exactly at the slice end.
    function test_r1143_parseUserOpSig_noSuffixAndValidSuffix() public view {
        Rng memory r = Rng(keccak256("seed.uos.parse"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 mask = 0; mask < 16; mask += 5) {
                Pre memory p = _pre(r, n, uint8(1 + mask % 4), uint8(4 - mask % 4));
                bytes memory pre = _prefix(p);
                (SigBodyOut memory b, bool has, BirthSegmentOut memory s) = _parse(pre);
                _checkBody(b, p);
                assertFalse(has, "hasBirth without suffix");
                checkZeroBirthSegment(s);
                EBirth memory e = GlauxGen.makeBirth(r, n, [uint8(1), 2, 3, 4], mask);
                (b, has, s) = _parse(bytes.concat(pre, GlauxEncoder.birthSegment(e)));
                _checkBody(b, p);
                assertTrue(has, "hasBirth with suffix");
                checkBirthSegment(s, e, pre.length);
            }
        }
    }

    /// @dev r.1143, r.1799: a suffix truncated by one byte, a suffix plus one extra byte, a garbage suffix (1 byte, 4
    /// bytes, 600 bytes) -> BadEncoding: the segment is not exact.
    function test_r1799_parseUserOpSig_inexactSuffix_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.parse.bad"));
        Pre memory p = _pre(r, 4, 3, 2);
        bytes memory pre = _prefix(p);
        bytes memory seg = GlauxEncoder.birthSegment(GlauxGen.makeBirth(r, 4, [uint8(4), 3, 2, 1], 0x3));
        xErr(_parseCall(bytes.concat(pre, GlauxEncoder.prefix(seg, seg.length - 1))), errBadEncoding());
        xErr(_parseCall(bytes.concat(pre, seg, hex"00")), errBadEncoding());
        xErr(_parseCall(bytes.concat(pre, hex"5a")), errBadEncoding());
        xErr(_parseCall(bytes.concat(pre, hex"03000000")), errBadEncoding());
        xErr(_parseCall(bytes.concat(pre, GlauxGen.randBytes(r, 600))), errBadEncoding());
    }

    /// @dev Truncation of the suffix at its field boundaries: the minimum segment cut at every byte -> BadEncoding.
    function test_r1799_parseUserOpSig_minimumSegmentTruncatedEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.parse.trunc"));
        bytes memory pre = _prefix(_pre(r, 3, 4, 4));
        bytes memory seg = GlauxEncoder.birthSegment(GlauxGen.minBirth(r));
        bytes memory body = bytes.concat(pre, seg);
        _parse(body);
        _rejectSliceLengths(ILibHarnessExt.parseEmbeddedUserOpSig.selector, body, pre.length + 1, body.length);
    }

    /// @dev R1: a slice that ends one byte before the end of its segment fails although the next calldata byte would
    /// complete it; the same body as the whole slice parses.
    function test_R1_parseUserOpSig_bytesAfterSliceNeverRead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.parse.r1"));
        Pre memory p = _pre(r, 4, 1, 4);
        bytes memory seg = GlauxEncoder.birthSegment(GlauxGen.makeBirth(r, 3, [uint8(2), 3, 1, 0], 0x4));
        bytes memory body = bytes.concat(_prefix(p), seg);
        uint256[3] memory cuts = [uint256(1), 16, 7889];
        for (uint256 i = 0; i < 3; i++) {
            xErr(_sliceCall(ILibHarnessExt.parseEmbeddedUserOpSig.selector, body, cuts[i]), errBadEncoding());
        }
        (SigBodyOut memory b, bool has,) = abi.decode(
            xOk(_sliceCall(ILibHarnessExt.parseEmbeddedUserOpSig.selector, body, 0)),
            (SigBodyOut, bool, BirthSegmentOut)
        );
        _checkBody(b, p);
        assertTrue(has);
    }

    // ================================================================== ERC-1271 unchanged

    /// @dev r.1144: the ERC-1271 signature is the exact prefix; any suffix, a valid BirthSegment included -> BadEncoding.
    function test_r1144_parseEmbeddedSig1271_rejectsAnySuffix_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uos.1271"));
        Pre memory p = _pre(r, 3, 2, 1);
        bytes memory pre = _prefix(p);
        _checkBody(h.parseEmbeddedSig(pre), p);
        expectErr(abi.encodeCall(ILibHarness.parseEmbeddedSig, (bytes.concat(pre, hex"00"))), errBadEncoding());
        bytes memory seg = GlauxEncoder.birthSegment(GlauxGen.minBirth(r));
        expectErr(abi.encodeCall(ILibHarness.parseEmbeddedSig, (bytes.concat(pre, seg))), errBadEncoding());
        // The ERC-4337 parse accepts the same bytes.
        (, bool has,) = _parse(bytes.concat(pre, seg));
        assertTrue(has);
    }
}
