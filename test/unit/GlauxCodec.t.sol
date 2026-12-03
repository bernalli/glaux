// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    HarnessTest,
    ExtHarnessTest,
    GlauxEncoder,
    GlauxRef,
    GlauxGen,
    EOpening,
    ESig,
    ECall,
    EHashOpening,
    EPqSig,
    Rng
} from "../lib/GlauxEncoder.sol";
import {
    ValueOut,
    HashOut,
    HdrOut,
    CurveOpeningOut,
    CurveSigOut,
    CallsOut,
    HashOpeningOut,
    PqSigOut,
    PqPairOut
} from "../harness/ILibHarness.sol";
import {
    HTAG_U8,
    HTAG_U16,
    HTAG_U24,
    HTAG_U32,
    HTAG_U40,
    HTAG_B20,
    HTAG_B32,
    HTAG_VALID_UNTIL,
    HTAG_HDR,
    HTAG_CURVE_OPENING,
    HTAG_CURVE_SIG,
    HTAG_CALLS,
    HTAG_CALLS_HASH,
    HTAG_HASH_OPENING,
    HTAG_PQ_SIG,
    HTAG_PQ_PAIR,
    HTAG_K_UPDATE_SPEND,
    HTAG_K_PQ_CERT,
    HTAG_K_MIGRA
} from "../harness/HarnessTags.sol";

/// @notice Plan D.3 at element level, through the raw tags: bounded readers (R1), the element parsers of spec 5.6
/// r.840-853 (R2) and the boundaries of plan D.3 / spec 11.1 encoding and call boundaries, opening grammar, signature length and index, WebAuthn bounds, proof count.
/// @dev Raw call = `tag(4) || off(4) || input` (curveSig: `tag || off || kind(1) || input`); every `end` is relative
/// to `input`. Inputs come from the encoder and the generator; every generated element ends with zero bytes, so a
/// parser that read zero padding past calldatasize would accept a truncation.
contract GlauxCodecTest is HarnessTest {
    uint256 internal constant RAW_BASE = 8;
    uint256 internal constant SIG_BASE = 9;

    // ================================================================== encoder self-check (no harness)

    /// @dev Pins the encoder to spec 5.6 on hand-written bytes, so a defect of the encoder cannot hide behind the
    /// harness.
    function test_ref_encoderMatchesSpecLayout() public pure {
        assertEq(GlauxEncoder.hdrByte(4, 1, 3), bytes1(0x1d)); // i0 = 1 (bits 0-1), i1 = 3 (bits 2-3), n4 (bit 4)
        assertEq(GlauxEncoder.hdrByte(3, 0, 2), bytes1(0x08));
        assertEq(GlauxEncoder.valueBytes(0), "");
        assertEq(GlauxEncoder.valueBytes(1), hex"01");
        assertEq(GlauxEncoder.valueBytes(256), hex"0100");
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(0x1111111111111111111111111111111111111111, 0x0102, 1_000_000, hex"aabb");
        assertEq(GlauxEncoder.calls(cs), hex"011111111111111111111111111111111111111111020102000f4240000002aabb");
        ESig memory w;
        w.kind = 2;
        w.authenticatorData = hex"0102";
        w.fields = hex"03";
        w.r = bytes32(uint256(4));
        w.s = bytes32(uint256(5));
        assertEq(
            GlauxEncoder.curveSig(w),
            abi.encodePacked(hex"02", hex"0102", hex"0001", hex"03", bytes32(uint256(4)), bytes32(uint256(5)))
        );
        EHashOpening memory e;
        e.n = 3;
        assertEq(GlauxEncoder.hashOpening(e).length, 1 + 3 * 32 + 4 + 4 * 32 + 32);
        EOpening memory o;
        o.n = 4;
        o.i0 = 1;
        o.i1 = 3;
        o.kind0 = 2;
        o.key0 = new bytes(64);
        o.kind1 = 4;
        o.key1 = new bytes(20);
        assertEq(GlauxEncoder.opening(o).length, 1 + 32 + 65 + 32 + 21 + 32);
        assertEq(GlauxEncoder.validUntil(0x0102030405), hex"0102030405");
        assertEq(GlauxEncoder.SPEND, bytes4(0xd8e7e184));
        assertEq(GlauxEncoder.EXEC4337, bytes4(0x6249eb4f));
    }

    // ================================================================== bounded readers (R1)

    function _readers() internal pure returns (bytes4[7] memory tags, uint256[7] memory lens) {
        tags = [HTAG_U8, HTAG_U16, HTAG_U24, HTAG_U32, HTAG_U40, HTAG_B20, HTAG_B32];
        lens = [uint256(1), 2, 3, 4, 5, 20, 32];
    }

    function _be(bytes memory b) internal pure returns (uint256 v) {
        for (uint256 i = 0; i < b.length; i++) {
            v = (v << 8) | uint8(b[i]);
        }
    }

    function test_R1_readers_bigEndianValues() public {
        (bytes4[7] memory tags, uint256[7] memory lens) = _readers();
        Rng memory r = Rng(keccak256("seed.readers"));
        for (uint256 t = 0; t < 7; t++) {
            for (uint256 k = 0; k < 8; k++) {
                bytes memory field = GlauxGen.randBytes(r, lens[t]);
                if (k == 0) field = new bytes(lens[t]); // all zero
                if (k == 1) {
                    for (uint256 i = 0; i < lens[t]; i++) {
                        field[i] = 0xff;
                    }
                }
                ValueOut memory o = abi.decode(rawOk(rawCall(tags[t], field)), (ValueOut));
                assertEq(o.value, _be(field), "reader value");
                assertEq(o.end, lens[t], "reader end");
            }
        }
    }

    function test_F02_readers_extraBytesIgnored() public {
        (bytes4[7] memory tags, uint256[7] memory lens) = _readers();
        Rng memory r = Rng(keccak256("seed.readers.extra"));
        for (uint256 t = 0; t < 7; t++) {
            bytes memory field = GlauxGen.randBytes(r, lens[t]);
            bytes memory input = bytes.concat(field, hex"ffee");
            ValueOut memory o = abi.decode(rawOk(rawCall(tags[t], input)), (ValueOut));
            assertEq(o.value, _be(field));
            assertEq(o.end, lens[t]);
        }
    }

    /// @dev A field cut short by k bytes must fail even when the missing bytes would be zero padding.
    function test_F01_readers_truncationZeroPadding_BadEncoding() public {
        (bytes4[7] memory tags, uint256[7] memory lens) = _readers();
        for (uint256 t = 0; t < 7; t++) {
            for (uint256 len = 0; len < lens[t]; len++) {
                expectErr(rawCall(tags[t], new bytes(len)), errBadEncoding());
                bytes memory ones = new bytes(len);
                for (uint256 i = 0; i < len; i++) {
                    ones[i] = 0x01;
                }
                expectErr(rawCall(tags[t], ones), errBadEncoding());
            }
        }
    }

    function test_R1_offset_nonZero() public {
        // input = 3 junk bytes || u16 field: the element starts 3 bytes into the input; end is relative to input.
        ValueOut memory o = abi.decode(rawOk(rawCallAt(HTAG_U16, 3, hex"aabbcc1234")), (ValueOut));
        assertEq(o.value, 0x1234);
        assertEq(o.end, 5);
        o = abi.decode(rawOk(rawCallAt(HTAG_B32, 1, abi.encodePacked(hex"ff", keccak256("w")))), (ValueOut));
        assertEq(o.value, uint256(keccak256("w")));
        assertEq(o.end, 33);
        // The field ends exactly at calldatasize.
        o = abi.decode(rawOk(rawCallAt(HTAG_U8, 2, hex"000007")), (ValueOut));
        assertEq(o.value, 7);
        assertEq(o.end, 3);
    }

    function test_R1_offsetPastCalldata_BadEncoding() public {
        // base + off > calldatasize.
        expectErr(rawCallAt(HTAG_U8, 1, ""), errBadEncoding());
        expectErr(rawCallAt(HTAG_U8, 4, hex"010203"), errBadEncoding());
        expectErr(rawCallAt(HTAG_B32, type(uint32).max, abi.encodePacked(keccak256("w"))), errBadEncoding());
        expectErr(rawCallAt(HTAG_CURVE_OPENING, 1000, hex"0400"), errBadEncoding());
        // base + off == calldatasize: the element is empty, its first read fails.
        expectErr(rawCallAt(HTAG_U8, 3, hex"010203"), errBadEncoding());
        // An offset that leaves fewer bytes than the field.
        expectErr(rawCallAt(HTAG_U16, 2, hex"010203"), errBadEncoding());
    }

    // ================================================================== validUntil and expiry (expiry)

    function test_F09_validUntilReader_noExpiryCheck() public {
        ValueOut memory o = abi.decode(rawOk(rawCall(HTAG_VALID_UNTIL, hex"0000000000")), (ValueOut));
        assertEq(o.value, 0);
        assertEq(o.end, 5);
        vm.warp(2_000_000_000);
        o = abi.decode(rawOk(rawCall(HTAG_VALID_UNTIL, hex"0000000001")), (ValueOut));
        assertEq(o.value, 1);
        o = abi.decode(rawOk(rawCall(HTAG_VALID_UNTIL, hex"ffffffffff")), (ValueOut));
        assertEq(o.value, 2 ** 40 - 1);
        o = abi.decode(rawOk(rawCall(HTAG_VALID_UNTIL, hex"0102030405ff")), (ValueOut));
        assertEq(o.value, 0x0102030405);
        assertEq(o.end, 5);
    }

    function test_F01_validUntil_truncation_BadEncoding() public {
        expectPrefixesRevert(rawCall(HTAG_VALID_UNTIL, hex"0000000000"), RAW_BASE, errBadEncoding());
        expectPrefixesRevert(rawCall(HTAG_VALID_UNTIL, hex"0102030400"), RAW_BASE, errBadEncoding());
    }

    function test_F09_checkValidUntil_zero_Expired() public {
        vm.warp(1_700_000_000);
        expectErr(abi.encodeCall(h.checkValidUntil, (0)), errExpired());
        vm.warp(0);
        expectErr(abi.encodeCall(h.checkValidUntil, (0)), errExpired());
    }

    function test_F09_checkValidUntil_boundaries() public {
        uint40 t = 1_700_000_000;
        vm.warp(t);
        h.checkValidUntil(t); // validUntil == block.timestamp: valid
        h.checkValidUntil(t + 1);
        h.checkValidUntil(type(uint40).max);
        expectErr(abi.encodeCall(h.checkValidUntil, (t - 1)), errExpired());
        vm.warp(uint256(t) + 1); // one second after validUntil
        expectErr(abi.encodeCall(h.checkValidUntil, (t)), errExpired());
        h.checkValidUntil(t + 1);
    }

    // ================================================================== hdr (header, header bounds)

    function test_F03_F04_hdr_exhaustive() public {
        for (uint256 b = 0; b < 256; b++) {
            uint256 n = (b & 0x10) != 0 ? 4 : 3;
            uint256 i0 = b & 3;
            uint256 i1 = (b >> 2) & 3;
            bool ok = (b >> 5) == 0 && i0 < i1 && i1 < n;
            bytes memory data = rawCall(HTAG_HDR, abi.encodePacked(uint8(b)));
            if (ok) {
                HdrOut memory o = abi.decode(rawOk(data), (HdrOut));
                assertEq(o.n, n);
                assertEq(o.i0, i0);
                assertEq(o.i1, i1);
                assertEq(o.end, 1);
            } else {
                expectErr(data, errBadEncoding());
            }
        }
    }

    function test_F01_hdr_empty_BadEncoding() public {
        expectErr(rawCall(HTAG_HDR, ""), errBadEncoding());
    }

    // ================================================================== CurveOpening

    function _pairs(uint8 n) internal pure returns (uint8[2][] memory p) {
        p = new uint8[2][](n == 3 ? 3 : 6);
        uint256 k;
        for (uint8 i0 = 0; i0 < n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < n; i1++) {
                p[k++] = [i0, i1];
            }
        }
    }

    function _parseOpening(bytes memory input) internal returns (CurveOpeningOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_CURVE_OPENING, input)), (CurveOpeningOut));
    }

    function test_F01_curveOpening_everyShapeAndKind() public {
        Rng memory r = Rng(keccak256("seed.opening.shapes"));
        for (uint8 n = 3; n <= 4; n++) {
            uint8[2][] memory p = _pairs(n);
            for (uint256 q = 0; q < p.length; q++) {
                for (uint8 k0 = 1; k0 <= 4; k0++) {
                    for (uint8 k1 = 1; k1 <= 4; k1++) {
                        EOpening memory e = GlauxGen.makeOpening(r, n, p[q][0], p[q][1], k0, k1);
                        checkOpening(_parseOpening(GlauxEncoder.opening(e)), e, 0);
                    }
                }
            }
        }
    }

    function test_F01_curveOpening_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.truncation"));
        for (uint8 n = 3; n <= 4; n++) {
            uint8[2][] memory p = _pairs(n);
            for (uint256 q = 0; q < p.length; q++) {
                for (uint8 k = 1; k <= 4; k++) {
                    EOpening memory e = GlauxGen.makeOpening(r, n, p[q][0], p[q][1], k, (k % 4) + 1);
                    expectPrefixesRevert(
                        rawCall(HTAG_CURVE_OPENING, GlauxEncoder.opening(e)), RAW_BASE, errBadEncoding()
                    );
                }
            }
        }
    }

    function test_F02_curveOpening_extraByte_endBeforeInputEnd() public {
        Rng memory r = Rng(keccak256("seed.opening.extra"));
        EOpening memory e = GlauxGen.makeOpening(r, 4, 1, 3, 2, 3);
        bytes memory enc = GlauxEncoder.opening(e);
        CurveOpeningOut memory o = _parseOpening(bytes.concat(enc, hex"ff"));
        checkOpening(o, e, 0);
        assertEq(o.end, enc.length);
    }

    function test_F01_curveOpening_nonZeroOffset() public {
        Rng memory r = Rng(keccak256("seed.opening.offset"));
        EOpening memory e = GlauxGen.makeOpening(r, 3, 0, 2, 1, 4);
        bytes memory input = bytes.concat(hex"11223344556677", GlauxEncoder.opening(e));
        CurveOpeningOut memory o = abi.decode(rawOk(rawCallAt(HTAG_CURVE_OPENING, 7, input)), (CurveOpeningOut));
        checkOpening(o, e, 7);
        assertEq(o.end, input.length);
    }

    function test_F03_curveOpening_hdrHighBits_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.hdrbits"));
        for (uint8 n = 3; n <= 4; n++) {
            EOpening memory e = GlauxGen.makeOpening(r, n, 0, n - 1, 1, 3);
            bytes1 hdr = GlauxEncoder.hdrByte(e.n, e.i0, e.i1);
            for (uint8 bit = 5; bit < 8; bit++) {
                bytes1 bad = hdr | bytes1(uint8(1) << bit);
                expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.openingWithHdr(bad, e)), errBadEncoding());
            }
        }
    }

    function test_F04_curveOpening_i0EqI1_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.eq"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 i = 0; i < n; i++) {
                // Laid out with one revealed key at position i, the other positions opaque.
                EOpening memory e = GlauxGen.makeOpening(r, n, i, i, 1, 1);
                bytes1 hdr = GlauxEncoder.hdrByte(n, i, i);
                expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.openingWithHdr(hdr, e)), errBadEncoding());
            }
        }
    }

    function test_F04_curveOpening_i0GtI1_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.gt"));
        for (uint8 n = 3; n <= 4; n++) {
            uint8[2][] memory p = _pairs(n);
            for (uint256 q = 0; q < p.length; q++) {
                // The stream of the pair (a, b) with hdr (b, a): the same positions are revealed, so only the
                // ordering rule rejects it. Equal kinds keep every key length consistent with both readings.
                EOpening memory e = GlauxGen.makeOpening(r, n, p[q][0], p[q][1], 2, 2);
                bytes1 swapped = GlauxEncoder.hdrByte(n, p[q][1], p[q][0]);
                expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.openingWithHdr(swapped, e)), errBadEncoding());
            }
        }
    }

    function test_F04_curveOpening_i1GeN_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.ge"));
        // n = 3 and i1 = 3 (the only i1 >= n encodable in two bits); laid out with one revealed key at i0.
        for (uint8 i0 = 0; i0 < 3; i0++) {
            EOpening memory e = GlauxGen.makeOpening(r, 3, i0, 3, 3, 3);
            bytes1 hdr = GlauxEncoder.hdrByte(3, i0, 3);
            expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.openingWithHdr(hdr, e)), errBadEncoding());
            // The same with a fourth slot appended, as if n were 4.
            bytes memory longer =
                abi.encodePacked(GlauxEncoder.openingWithHdr(hdr, e), keccak256("slot3"), keccak256("x"));
            expectErr(rawCall(HTAG_CURVE_OPENING, longer), errBadEncoding());
        }
    }

    /// @dev Offset of the kind byte of the revealed key at `which` (0: i0, 1: i1) in the encoded opening.
    function _kindOffset(EOpening memory e, uint256 which) internal pure returns (uint256 p) {
        p = 1;
        for (uint256 j = 0; j < e.n; j++) {
            if (j == e.i0) {
                if (which == 0) return p;
                p += 1 + e.key0.length;
            } else if (j == e.i1) {
                if (which == 1) return p;
                p += 1 + e.key1.length;
            } else {
                p += 32;
            }
        }
        revert("unreachable");
    }

    function test_F05_curveOpening_kindOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.kind"));
        EOpening[2] memory shapes = [GlauxGen.makeOpening(r, 3, 0, 2, 1, 3), GlauxGen.makeOpening(r, 4, 1, 2, 4, 2)];
        for (uint256 s = 0; s < 2; s++) {
            bytes memory enc = GlauxEncoder.opening(shapes[s]);
            for (uint256 which = 0; which < 2; which++) {
                uint256 p = _kindOffset(shapes[s], which);
                for (uint256 kind = 0; kind < 256; kind++) {
                    if (kind >= 1 && kind <= 4) continue;
                    expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.withByte(enc, p, uint8(kind))), errBadEncoding());
                }
            }
        }
    }

    function test_F05_curveOpening_kindHighNibble_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.opening.nibble"));
        EOpening memory e = GlauxGen.makeOpening(r, 3, 0, 1, 1, 3);
        bytes memory enc = GlauxEncoder.opening(e);
        uint256 p0 = _kindOffset(e, 0);
        uint256 p1 = _kindOffset(e, 1);
        for (uint256 hi = 1; hi < 16; hi++) {
            expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.withByte(enc, p0, uint8(hi << 4) | 1)), errBadEncoding());
            expectErr(rawCall(HTAG_CURVE_OPENING, GlauxEncoder.withByte(enc, p1, uint8(hi << 4) | 3)), errBadEncoding());
        }
    }

    /// @dev PD-03 is not a codec rule: two equal revealed keys parse (authentication rejects them with BadAuth).
    function test_PD03_curveOpening_equalRevealedKeysAccepted() public {
        Rng memory r = Rng(keccak256("seed.opening.equal"));
        EOpening memory e = GlauxGen.makeOpening(r, 3, 0, 1, 1, 1);
        e.key1 = e.key0;
        checkOpening(_parseOpening(GlauxEncoder.opening(e)), e, 0);
        // The same point under kinds 1 and 2, and the same address under kinds 3 and 4.
        e = GlauxGen.makeOpening(r, 4, 2, 3, 1, 2);
        e.key1 = e.key0;
        checkOpening(_parseOpening(GlauxEncoder.opening(e)), e, 0);
        e = GlauxGen.makeOpening(r, 4, 0, 3, 3, 4);
        e.key1 = e.key0;
        checkOpening(_parseOpening(GlauxEncoder.opening(e)), e, 0);
    }

    function test_F01_curveOpening_seededProperty() public {
        Rng memory r = Rng(keccak256("seed.opening.property"));
        for (uint256 i = 0; i < 48; i++) {
            EOpening memory e = GlauxGen.randomOpening(r);
            bytes memory enc = GlauxEncoder.opening(e);
            checkOpening(_parseOpening(enc), e, 0);
            if (i % 8 == 0) {
                expectPrefixesRevert(rawCall(HTAG_CURVE_OPENING, enc), RAW_BASE, errBadEncoding());
            }
        }
    }

    // ================================================================== CurveSig (WebAuthn bounds)

    function _parseSig(uint8 kind, bytes memory input) internal returns (CurveSigOut memory) {
        return abi.decode(rawOk(rawSigCall(HTAG_CURVE_SIG, kind, input)), (CurveSigOut));
    }

    function test_F01_curveSig_kinds134() public {
        Rng memory r = Rng(keccak256("seed.sig.134"));
        uint8[3] memory kinds = [uint8(1), 3, 4];
        for (uint256 i = 0; i < 3; i++) {
            ESig memory s = GlauxGen.sig(r, kinds[i]);
            bytes memory enc = GlauxEncoder.curveSig(s);
            assertEq(enc.length, 64);
            checkSig(_parseSig(kinds[i], enc), s, 0);
            CurveSigOut memory o = _parseSig(kinds[i], bytes.concat(enc, hex"01"));
            checkSig(o, s, 0);
            expectPrefixesRevert(rawSigCall(HTAG_CURVE_SIG, kinds[i], enc), SIG_BASE, errBadEncoding());
        }
    }

    function test_F01_curveSig_kind2() public {
        Rng memory r = Rng(keccak256("seed.sig.2"));
        for (uint256 i = 0; i < 6; i++) {
            ESig memory s = GlauxGen.sig(r, 2);
            bytes memory enc = GlauxEncoder.curveSig(s);
            checkSig(_parseSig(2, enc), s, 0);
            checkSig(_parseSig(2, bytes.concat(enc, hex"0000")), s, 0);
            if (i < 2) expectPrefixesRevert(rawSigCall(HTAG_CURVE_SIG, 2, enc), SIG_BASE, errBadEncoding());
        }
    }

    function test_F01_curveSig_nonZeroOffset() public {
        Rng memory r = Rng(keccak256("seed.sig.offset"));
        ESig memory s = GlauxGen.webauthnSig(r, 37, 0);
        bytes memory input = bytes.concat(hex"0202", GlauxEncoder.curveSig(s));
        CurveSigOut memory o =
            abi.decode(rawOk(abi.encodePacked(HTAG_CURVE_SIG, uint32(2), uint8(2), input)), (CurveSigOut));
        checkSig(o, s, 2);
        expectErr(abi.encodePacked(HTAG_CURVE_SIG, uint32(3), uint8(1), hex"0102"), errBadEncoding());
    }

    function test_F05_curveSig_kindOutOfRange_BadEncoding() public {
        bytes memory sig = abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(2)));
        for (uint256 kind = 0; kind < 256; kind++) {
            if (kind >= 1 && kind <= 4) continue;
            expectErr(rawSigCall(HTAG_CURVE_SIG, uint8(kind), sig), errBadEncoding());
        }
    }

    function test_F14_curveSig_adLenBelow37_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.sig.adlen"));
        for (uint256 adLen = 0; adLen < 37; adLen++) {
            ESig memory s = GlauxGen.webauthnSig(r, adLen, 20);
            expectErr(rawSigCall(HTAG_CURVE_SIG, 2, GlauxEncoder.curveSig(s)), errBadEncoding());
        }
    }

    function test_F14_curveSig_adLen37And255Accepted() public {
        Rng memory r = Rng(keccak256("seed.sig.adlen.ok"));
        uint256[3] memory lens = [uint256(37), 38, 255];
        for (uint256 i = 0; i < 3; i++) {
            ESig memory s = GlauxGen.webauthnSig(r, lens[i], 30);
            checkSig(_parseSig(2, GlauxEncoder.curveSig(s)), s, 0);
        }
    }

    function test_F14_curveSig_clientDataJson2047And2048Accepted() public {
        Rng memory r = Rng(keccak256("seed.sig.cf.ok"));
        // clientDataJSON = 82 + cfLen: 2047 and 2048 bytes.
        uint256[3] memory cf = [uint256(0), 1965, 1966];
        for (uint256 i = 0; i < 3; i++) {
            ESig memory s = GlauxGen.webauthnSig(r, 37, cf[i]);
            checkSig(_parseSig(2, GlauxEncoder.curveSig(s)), s, 0);
        }
    }

    function test_F14_curveSig_clientDataJson2049_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.sig.cf.bad"));
        ESig memory s = GlauxGen.webauthnSig(r, 37, 1967);
        expectErr(rawSigCall(HTAG_CURVE_SIG, 2, GlauxEncoder.curveSig(s)), errBadEncoding());
        s = GlauxGen.webauthnSig(r, 255, 4000);
        expectErr(rawSigCall(HTAG_CURVE_SIG, 2, GlauxEncoder.curveSig(s)), errBadEncoding());
    }

    function test_F14_curveSig_cfLenPastEnd_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.sig.cf.past"));
        ESig memory s = GlauxGen.webauthnSig(r, 40, 100);
        bytes memory enc = GlauxEncoder.curveSig(s);
        // cfLen field sits right after adLen(1) || authenticatorData(40). Every cfLen larger than the bytes present.
        uint256 present = enc.length - 1 - 40 - 2; // fields + r + s
        uint256[3] memory bad = [present + 1, present + 2, uint256(1966)];
        for (uint256 i = 0; i < 3; i++) {
            bytes memory m = GlauxEncoder.withByte(enc, 41, uint8(bad[i] >> 8));
            m = GlauxEncoder.withByte(m, 42, uint8(bad[i]));
            expectErr(rawSigCall(HTAG_CURVE_SIG, 2, m), errBadEncoding());
        }
    }

    // ================================================================== Calls (call encoding, call bounds, call list)

    function _parseCalls(bytes memory input) internal returns (CallsOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_CALLS, input)), (CallsOut));
    }

    function test_F01_calls_emptyList() public {
        CallsOut memory o = _parseCalls(hex"00");
        assertEq(o.calls.length, 0);
        assertEq(o.end, 1);
        // An empty input must not read count = 0 from padding.
        expectErr(rawCall(HTAG_CALLS, ""), errBadEncoding());
    }

    function test_F01_calls_seededProperty() public {
        Rng memory r = Rng(keccak256("seed.calls.property"));
        for (uint256 i = 0; i < 24; i++) {
            ECall[] memory cs = GlauxGen.makeCalls(r, 1 + (i % 6));
            bytes memory enc = GlauxEncoder.calls(cs);
            CallsOut memory o = _parseCalls(enc);
            checkCalls(o.calls, cs);
            assertEq(o.end, enc.length);
            if (i % 6 == 5) expectPrefixesRevert(rawCall(HTAG_CALLS, enc), RAW_BASE, errBadEncoding());
        }
    }

    function test_F01_calls_count255() public {
        Rng memory r = Rng(keccak256("seed.calls.255"));
        ECall[] memory cs = new ECall[](255);
        for (uint256 i = 0; i < 255; i++) {
            cs[i].minCallGas = 1_000_000;
            cs[i].to = address(uint160(GlauxGen.next(r)));
            cs[i].value = i;
            cs[i].data = abi.encodePacked(uint8(i));
        }
        bytes memory enc = GlauxEncoder.calls(cs);
        CallsOut memory o = _parseCalls(enc);
        checkCalls(o.calls, cs);
        assertEq(o.end, enc.length);
    }

    function test_F06_calls_vlenBoundariesAccepted() public {
        for (uint256 vlen = 0; vlen <= 32; vlen++) {
            ECall[] memory cs = new ECall[](2);
            // Smallest and largest value of each canonical length.
            cs[0] = ECall(
                address(0x1111111111111111111111111111111111111111), vlen == 0 ? 0 : 1 << (8 * vlen - 1), 1_000_000, ""
            );
            cs[1] = ECall(
                address(0x2222222222222222222222222222222222222222),
                vlen == 0 ? 0 : (vlen == 32 ? type(uint256).max : (1 << (8 * vlen)) - 1),
                1_000_000,
                hex"00"
            );
            bytes memory enc = GlauxEncoder.calls(cs);
            CallsOut memory o = _parseCalls(enc);
            checkCalls(o.calls, cs);
            assertEq(o.end, enc.length);
        }
    }

    function test_F06_calls_vlen33to255_BadEncoding() public {
        for (uint256 vlen = 33; vlen < 256; vlen++) {
            bytes memory value = new bytes(vlen);
            for (uint256 i = 0; i < vlen; i++) {
                value[i] = 0x01;
            }
            bytes memory enc = abi.encodePacked(
                uint8(1),
                address(0x1111111111111111111111111111111111111111),
                uint8(vlen),
                value,
                uint32(1_000_000),
                uint24(0)
            );
            expectErr(rawCall(HTAG_CALLS, enc), errBadEncoding());
        }
    }

    function test_F06_calls_nonCanonicalValue_BadEncoding() public {
        address to = address(0x1111111111111111111111111111111111111111);
        // vlen > 0 with value 0.
        expectErr(
            rawCall(HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(1), hex"00", uint32(1_000_000), uint24(0))),
            errBadEncoding()
        );
        expectErr(
            rawCall(HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(32), bytes32(0), uint32(1_000_000), uint24(0))),
            errBadEncoding()
        );
        // Leading zero byte.
        expectErr(
            rawCall(HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(2), hex"0005", uint32(1_000_000), uint24(0))),
            errBadEncoding()
        );
        expectErr(
            rawCall(
                HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(32), bytes32(uint256(1)), uint32(1_000_000), uint24(0))
            ),
            errBadEncoding()
        );
        // The same mutation on the second call of a valid list.
        bytes memory first = GlauxEncoder.callBytes(ECall(to, 5, 1_000_000, hex"aa"));
        expectErr(
            rawCall(
                HTAG_CALLS, abi.encodePacked(uint8(2), first, to, uint8(3), hex"000102", uint32(1_000_000), uint24(0))
            ),
            errBadEncoding()
        );
        // Control: the canonical forms of the same values parse.
        _parseCalls(abi.encodePacked(uint8(1), to, uint8(1), hex"05", uint32(1_000_000), uint24(0)));
        _parseCalls(abi.encodePacked(uint8(1), to, uint8(0), uint32(1_000_000), uint24(0)));
    }

    function test_F07_calls_dlenPastEnd_BadEncoding() public {
        address to = address(0x1111111111111111111111111111111111111111);
        bytes memory data = hex"deadbeef00";
        expectErr(
            rawCall(
                HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(0), uint32(1_000_000), uint24(data.length + 1), data)
            ),
            errBadEncoding()
        );
        expectErr(
            rawCall(
                HTAG_CALLS, abi.encodePacked(uint8(1), to, uint8(0), uint32(1_000_000), uint24(type(uint24).max), data)
            ),
            errBadEncoding()
        );
        // Control: the exact dlen parses.
        _parseCalls(abi.encodePacked(uint8(1), to, uint8(0), uint32(1_000_000), uint24(data.length), data));
    }

    function test_F08_calls_countGreaterThanPresent_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.calls.count"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 3);
        bytes memory enc = GlauxEncoder.calls(cs);
        for (uint256 count = 4; count < 256; count += 7) {
            expectErr(rawCall(HTAG_CALLS, GlauxEncoder.withByte(enc, 0, uint8(count))), errBadEncoding());
        }
        expectErr(rawCall(HTAG_CALLS, GlauxEncoder.withByte(enc, 0, 4)), errBadEncoding());
    }

    /// @dev At element level the harness does not require the element to end at the input end: a count smaller
    /// than the calls present parses fewer calls and stops earlier. The operation level rejects it (GlauxOps).
    function test_F08_calls_countSmallerThanPresent_stopsEarly() public {
        Rng memory r = Rng(keccak256("seed.calls.count.small"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 3);
        bytes memory enc = GlauxEncoder.calls(cs);
        ECall[] memory two = new ECall[](2);
        two[0] = cs[0];
        two[1] = cs[1];
        CallsOut memory o = _parseCalls(GlauxEncoder.withByte(enc, 0, 2));
        checkCalls(o.calls, two);
        assertEq(o.end, GlauxEncoder.calls(two).length);
        assertLt(o.end, enc.length);
    }

    function test_F02_calls_extraByte_endBeforeInputEnd() public {
        Rng memory r = Rng(keccak256("seed.calls.extra"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 2);
        bytes memory enc = GlauxEncoder.calls(cs);
        CallsOut memory o = _parseCalls(bytes.concat(enc, hex"07"));
        checkCalls(o.calls, cs);
        assertEq(o.end, enc.length);
    }

    // ================================================================== callsHash (spec 5.7 r.891)

    function test_D4_callsHash_knownAnswer() public {
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(address(0x1111111111111111111111111111111111111111), 0, 1_000_000, "");
        cs[1] = ECall(address(0x2222222222222222222222222222222222222222), 1 ether, 1_000_000, hex"deadbeef");
        HashOut memory o = abi.decode(rawOk(rawCall(HTAG_CALLS_HASH, GlauxEncoder.calls(cs))), (HashOut));
        // Python: keccak(callHash0 || callHash1), callHash_i = keccak(CALL_TYPEHASH || pad32(to) || pad32(value)
        // || keccak(data)) with eth_utils.keccak.
        assertEq(o.hash, 0xb5b6842884fb42c19500d89d55205624eb83a077bbdd5ea3f8c43edc6d3bdb0e);
        assertEq(o.hash, GlauxRef.callsHash(cs));
        assertEq(o.end, GlauxEncoder.calls(cs).length);
    }

    function test_D4_callsHash_emptyIsKeccakEmpty() public {
        HashOut memory o = abi.decode(rawOk(rawCall(HTAG_CALLS_HASH, hex"00")), (HashOut));
        assertEq(o.hash, keccak256(""));
        assertEq(o.end, 1);
    }

    function test_D4_callsHash_seededProperty() public {
        Rng memory r = Rng(keccak256("seed.callshash"));
        for (uint256 i = 0; i < 16; i++) {
            ECall[] memory cs = GlauxGen.makeCalls(r, i % 5);
            bytes memory enc = GlauxEncoder.calls(cs);
            HashOut memory o = abi.decode(rawOk(rawCall(HTAG_CALLS_HASH, bytes.concat(enc, hex"ff"))), (HashOut));
            assertEq(o.hash, GlauxRef.callsHash(cs));
            assertEq(o.end, enc.length);
        }
    }

    function test_F06_callsHash_malformedCalls_BadEncoding() public {
        address to = address(0x1111111111111111111111111111111111111111);
        expectErr(
            rawCall(
                HTAG_CALLS_HASH,
                abi.encodePacked(uint8(1), to, uint8(33), hex"01", bytes32(0), uint32(1_000_000), uint24(0))
            ),
            errBadEncoding()
        );
        expectErr(
            rawCall(HTAG_CALLS_HASH, abi.encodePacked(uint8(1), to, uint8(1), hex"00", uint32(1_000_000), uint24(0))),
            errBadEncoding()
        );
        Rng memory r = Rng(keccak256("seed.callshash.trunc"));
        expectPrefixesRevert(
            rawCall(HTAG_CALLS_HASH, GlauxEncoder.calls(GlauxGen.makeCalls(r, 2))), RAW_BASE, errBadEncoding()
        );
    }

    // ================================================================== HashOpening (opening grammar, PD-06)

    function _parseHashOpening(bytes memory input) internal returns (HashOpeningOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_HASH_OPENING, input)), (HashOpeningOut));
    }

    function test_F11_hashOpening_validShapes() public {
        Rng memory r = Rng(keccak256("seed.hashopening"));
        uint32[3] memory epochs = [uint32(1), 2, type(uint32).max];
        for (uint8 n = 3; n <= 4; n++) {
            EHashOpening memory e = GlauxGen.makeHashOpening(r, n, false, 0);
            HashOpeningOut memory o = _parseHashOpening(GlauxEncoder.hashOpening(e));
            checkHashOpening(o, e, 0);
            assertEq(o.pqRoot, bytes32(0));
            for (uint256 i = 0; i < 3; i++) {
                e = GlauxGen.makeHashOpening(r, n, true, epochs[i]);
                checkHashOpening(_parseHashOpening(GlauxEncoder.hashOpening(e)), e, 0);
            }
        }
    }

    function test_F11_hashOpening_singleNonZeroKeyId() public {
        Rng memory r = Rng(keccak256("seed.hashopening.single"));
        for (uint256 j = 0; j < 4; j++) {
            EHashOpening memory e = GlauxGen.makeHashOpening(r, 4, false, 0);
            e.keyIds[j] = keccak256(abi.encodePacked("k", j));
            e.pqEpoch = 1;
            checkHashOpening(_parseHashOpening(GlauxEncoder.hashOpening(e)), e, 0);
        }
    }

    function test_F11_hashOpening_nOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.hashopening.n"));
        bytes memory enc3 = GlauxEncoder.hashOpening(GlauxGen.makeHashOpening(r, 3, true, 1));
        bytes memory enc4 = GlauxEncoder.hashOpening(GlauxGen.makeHashOpening(r, 4, false, 0));
        for (uint256 n = 0; n < 256; n++) {
            if (n == 3 || n == 4) continue;
            expectErr(rawCall(HTAG_HASH_OPENING, GlauxEncoder.withByte(enc3, 0, uint8(n))), errBadEncoding());
            expectErr(rawCall(HTAG_HASH_OPENING, GlauxEncoder.withByte(enc4, 0, uint8(n))), errBadEncoding());
        }
        // n = 5 with a fifth slotHash present, laid out consistently.
        bytes memory five = abi.encodePacked(uint8(5), new bytes(5 * 32), uint32(0), new bytes(128), keccak256("s"));
        expectErr(rawCall(HTAG_HASH_OPENING, five), errBadEncoding());
    }

    function test_F11_PD06_hashOpening_epochWithoutReserve_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.hashopening.epoch0"));
        uint32[3] memory epochs = [uint32(1), 2, type(uint32).max];
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 i = 0; i < 3; i++) {
                EHashOpening memory e = GlauxGen.makeHashOpening(r, n, false, 0);
                e.pqEpoch = epochs[i];
                expectErr(rawCall(HTAG_HASH_OPENING, GlauxEncoder.hashOpening(e)), errBadEncoding());
            }
        }
    }

    function test_F11_PD06_hashOpening_reserveWithEpochZero_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.hashopening.reserve0"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 j = 0; j < 4; j++) {
                EHashOpening memory e = GlauxGen.makeHashOpening(r, n, false, 0);
                e.keyIds[j] = keccak256(abi.encodePacked("k", j));
                expectErr(rawCall(HTAG_HASH_OPENING, GlauxEncoder.hashOpening(e)), errBadEncoding());
            }
            EHashOpening memory full = GlauxGen.makeHashOpening(r, n, true, 1);
            full.pqEpoch = 0;
            expectErr(rawCall(HTAG_HASH_OPENING, GlauxEncoder.hashOpening(full)), errBadEncoding());
        }
    }

    function test_F01_hashOpening_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.hashopening.trunc"));
        for (uint8 n = 3; n <= 4; n++) {
            expectPrefixesRevert(
                rawCall(HTAG_HASH_OPENING, GlauxEncoder.hashOpening(GlauxGen.makeHashOpening(r, n, true, 3))),
                RAW_BASE,
                errBadEncoding()
            );
            expectPrefixesRevert(
                rawCall(HTAG_HASH_OPENING, GlauxEncoder.hashOpening(GlauxGen.makeHashOpening(r, n, false, 0))),
                RAW_BASE,
                errBadEncoding()
            );
        }
    }

    function test_F02_hashOpening_extraByteAndOffset() public {
        Rng memory r = Rng(keccak256("seed.hashopening.extra"));
        EHashOpening memory e = GlauxGen.makeHashOpening(r, 4, true, 9);
        bytes memory enc = GlauxEncoder.hashOpening(e);
        HashOpeningOut memory o = _parseHashOpening(bytes.concat(enc, hex"ff"));
        checkHashOpening(o, e, 0);
        assertEq(o.end, enc.length);
        o = abi.decode(rawOk(rawCallAt(HTAG_HASH_OPENING, 5, bytes.concat(hex"0303030303", enc))), (HashOpeningOut));
        checkHashOpening(o, e, 5);
    }

    // ================================================================== PqSig, PqPair (signature length and index, PD-04)

    function _parsePqSig(bytes memory input) internal returns (PqSigOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_PQ_SIG, input)), (PqSigOut));
    }

    function _parsePqPair(bytes memory input) internal returns (PqPairOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_PQ_PAIR, input)), (PqPairOut));
    }

    function _checkPqSig(PqSigOut memory o, EPqSig memory e, uint256 start) internal pure {
        assertEq(o.index, e.index, "pqSig.index");
        assertEq(o.pk, e.pk, "pqSig.pk");
        assertEq(o.sig.length, 7856, "pqSig.sig length");
        assertEq(keccak256(o.sig), keccak256(e.sig), "pqSig.sig");
        assertEq(o.end, start + 7889, "pqSig.end");
    }

    function test_F12_pqSig_index0to3Accepted() public {
        Rng memory r = Rng(keccak256("seed.pqsig"));
        for (uint8 i = 0; i < 4; i++) {
            EPqSig memory p = GlauxGen.makePqSig(r, i);
            _checkPqSig(_parsePqSig(GlauxEncoder.pqSig(p)), p, 0);
        }
    }

    function test_F12_pqSig_index4to255_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqsig.index"));
        bytes memory enc = GlauxEncoder.pqSig(GlauxGen.makePqSig(r, 1));
        bytes memory data = rawCall(HTAG_PQ_SIG, enc);
        for (uint256 i = 4; i < 256; i++) {
            data[RAW_BASE] = bytes1(uint8(i));
            expectErr(data, errBadEncoding());
        }
    }

    function test_F12_pqSig_sig7855_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqsig.7855"));
        EPqSig memory p = GlauxGen.makePqSig(r, 2);
        p.sig = GlauxEncoder.prefix(p.sig, 7855);
        expectErr(rawCall(HTAG_PQ_SIG, GlauxEncoder.pqSig(p)), errBadEncoding());
    }

    /// @dev A 7857 B signature is a 7856 B signature followed by one byte the element does not consume.
    function test_F12_pqSig_sig7857_consumesExactly7856() public {
        Rng memory r = Rng(keccak256("seed.pqsig.7857"));
        EPqSig memory p = GlauxGen.makePqSig(r, 3);
        bytes memory enc = bytes.concat(GlauxEncoder.pqSig(p), hex"5a");
        PqSigOut memory o = _parsePqSig(enc);
        _checkPqSig(o, p, 0);
        assertEq(o.end, enc.length - 1);
    }

    function test_F01_pqSig_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqsig.trunc"));
        expectPrefixesRevert(
            rawCall(HTAG_PQ_SIG, GlauxEncoder.pqSig(GlauxGen.makePqSig(r, 0))), RAW_BASE, errBadEncoding()
        );
    }

    function test_F12_pqPair_valid() public {
        Rng memory r = Rng(keccak256("seed.pqpair"));
        EPqSig memory a = GlauxGen.makePqSig(r, 0);
        EPqSig memory b = GlauxGen.makePqSig(r, 3);
        bytes memory enc = GlauxEncoder.pqPair(a, b);
        assertEq(enc.length, 15778);
        PqPairOut memory o = _parsePqPair(enc);
        _checkPqSig(o.a, a, 0);
        _checkPqSig(o.b, b, 7889);
        assertEq(o.end, 15778);
        o = _parsePqPair(bytes.concat(enc, hex"01"));
        assertEq(o.end, 15778);
    }

    /// @dev PD-04: a < b, distinct and non-null fingerprints and keccak(pk) == keyId are not codec rules.
    function test_PD04_pqPair_semanticRulesNotCodec() public {
        Rng memory r = Rng(keccak256("seed.pqpair.pd04"));
        EPqSig memory a = GlauxGen.makePqSig(r, 3);
        EPqSig memory b = GlauxGen.makePqSig(r, 1);
        PqPairOut memory o = _parsePqPair(GlauxEncoder.pqPair(a, b)); // a > b
        _checkPqSig(o.a, a, 0);
        _checkPqSig(o.b, b, 7889);
        b.index = 3; // a == b
        b.pk = a.pk; // same public key
        o = _parsePqPair(GlauxEncoder.pqPair(a, b));
        _checkPqSig(o.b, b, 7889);
    }

    function test_F12_pqPair_indexOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqpair.index"));
        bytes memory data =
            rawCall(HTAG_PQ_PAIR, GlauxEncoder.pqPair(GlauxGen.makePqSig(r, 0), GlauxGen.makePqSig(r, 1)));
        for (uint256 i = 4; i < 256; i++) {
            data[RAW_BASE] = bytes1(uint8(i));
            expectErr(data, errBadEncoding());
            data[RAW_BASE] = 0x00;
            data[RAW_BASE + 7889] = bytes1(uint8(i));
            expectErr(data, errBadEncoding());
            data[RAW_BASE + 7889] = 0x01;
        }
    }

    function test_F12_pqPair_firstSig7855_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqpair.7855"));
        EPqSig memory a = GlauxGen.makePqSig(r, 0);
        a.sig = GlauxEncoder.prefix(a.sig, 7855);
        expectErr(rawCall(HTAG_PQ_PAIR, GlauxEncoder.pqPair(a, GlauxGen.makePqSig(r, 2))), errBadEncoding());
    }

    /// @dev A 7857 B first signature shifts the second PqSig by one byte: the extra byte is read as b.index.
    function test_F12_pqPair_firstSig7857_shiftsSecond() public {
        Rng memory r = Rng(keccak256("seed.pqpair.7857"));
        EPqSig memory a = GlauxGen.makePqSig(r, 0);
        EPqSig memory b = GlauxGen.makePqSig(r, 2);
        bytes memory longA = abi.encodePacked(a.index, a.pk, a.sig, uint8(0x07));
        // The shifted b.index is 7: BadEncoding.
        expectErr(rawCall(HTAG_PQ_PAIR, bytes.concat(longA, GlauxEncoder.pqSig(b))), errBadEncoding());
        // The shifted b.index is 2: the pair parses and leaves the last byte of the input unconsumed.
        longA[longA.length - 1] = 0x02;
        bytes memory input = bytes.concat(longA, GlauxEncoder.pqSig(b));
        PqPairOut memory o = _parsePqPair(input);
        assertEq(o.b.index, 2);
        assertEq(o.b.pk, bytes32(abi.encodePacked(b.index, bytes31(b.pk))));
        assertEq(o.end, 15778);
        assertEq(o.end, input.length - 1);
    }

    function test_F01_pqPair_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqpair.trunc"));
        expectPrefixesRevert(
            rawCall(HTAG_PQ_PAIR, GlauxEncoder.pqPair(GlauxGen.makePqSig(r, 1), GlauxGen.makePqSig(r, 2))),
            RAW_BASE,
            errBadEncoding()
        );
    }

    // ================================================================== k readers (proof count)

    function _kReader(bytes4 tag, uint256 lo, uint256 hi) internal {
        for (uint256 k = 0; k < 256; k++) {
            bytes memory data = rawCall(tag, abi.encodePacked(uint8(k)));
            if (k >= lo && k <= hi) {
                ValueOut memory o = abi.decode(rawOk(data), (ValueOut));
                assertEq(o.value, k);
                assertEq(o.end, 1);
            } else {
                expectErr(data, errBadEncoding());
            }
        }
        expectErr(rawCall(tag, ""), errBadEncoding());
        ValueOut memory e = abi.decode(rawOk(rawCall(tag, abi.encodePacked(uint8(hi), uint8(0xff)))), (ValueOut));
        assertEq(e.value, hi);
        assertEq(e.end, 1);
    }

    function test_F15_kUpdateSpend_range1to255() public {
        _kReader(HTAG_K_UPDATE_SPEND, 1, 255);
    }

    function test_F15_kPqCert_range1to4() public {
        _kReader(HTAG_K_PQ_CERT, 1, 4);
    }

    function test_F15_kMigra_range0to4() public {
        _kReader(HTAG_K_MIGRA, 0, 4);
    }

    /// @dev The curveSig element base is 9 (tag, off, kind): 8 bytes of calldata put the base past the limit.
    function test_R1_curveSig_basePastCalldata_BadEncoding() public {
        expectErr(abi.encodePacked(HTAG_CURVE_SIG, uint32(0)), errBadEncoding());
    }

    /// @dev As firstSig7855, with a valid index in the byte that shifts into b.index: only the length rule rejects.
    function test_F12_pqPair_firstSig7855_lengthRuleOnly_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqpair.7855.len"));
        EPqSig memory a = GlauxGen.makePqSig(r, 0);
        a.sig = GlauxEncoder.prefix(a.sig, 7855);
        EPqSig memory b = GlauxGen.makePqSig(r, 2);
        // b.pk[0] is read as the shifted b.index.
        b.pk = bytes32((uint256(b.pk) & ~(uint256(0xff) << 248)) | (uint256(2) << 248));
        expectErr(rawCall(HTAG_PQ_PAIR, GlauxEncoder.pqPair(a, b)), errBadEncoding());
    }

    /// @dev Calldata shorter than the 4-byte tag.
    function test_R1_tagTruncated_BadEncoding() public {
        for (uint256 len = 0; len < 4; len++) {
            expectErr(GlauxEncoder.prefix(abi.encodePacked(HTAG_U8), len), errBadEncoding());
        }
    }

    /// @dev An element tag followed by fewer than the 4 bytes of off.
    function test_R1_offTruncated_BadEncoding() public {
        for (uint256 len = 4; len < 8; len++) {
            expectErr(GlauxEncoder.prefix(abi.encodePacked(HTAG_U8, uint32(0)), len), errBadEncoding());
        }
    }
}

/// @notice PD-03 key identity at codec level, through the `sameKey` probe of LibHarnessExt: each input is
/// `kind(1) || key`, parsed by GlauxCodec.curveKey over its own slice and compared with GlauxCodec.sameKey.
contract GlauxCodecExtTest is ExtHarnessTest {
    /// @dev sameKey compares the key material across kinds; Key.hash binds the kind. The same point under kinds 1
    /// and 2 and the same address under kinds 3 and 4 are one key with two slot hashes; one inverted byte of the
    /// point is another key; a point never matches an address.
    function test_PD03_sameKey_materialAcrossKindsNotSlotHash() public view {
        Rng memory r = Rng(keccak256("seed.pd03.sameKey"));
        bytes memory point = GlauxGen.randBytes(r, 64);
        bytes memory addr = GlauxGen.randBytes(r, 20);
        (bool same, bool sameHash) = x.sameKey(bytes.concat(hex"01", point), bytes.concat(hex"02", point));
        assertTrue(same, "0x01||P vs 0x02||P: same key");
        assertFalse(sameHash, "0x01||P vs 0x02||P: two slot hashes");
        (same, sameHash) = x.sameKey(bytes.concat(hex"03", addr), bytes.concat(hex"04", addr));
        assertTrue(same, "0x03||A vs 0x04||A: same key");
        assertFalse(sameHash, "0x03||A vs 0x04||A: two slot hashes");
        bytes memory flipped = bytes.concat(point);
        flipped[17] = ~flipped[17];
        (same, sameHash) = x.sameKey(bytes.concat(hex"01", point), bytes.concat(hex"01", flipped));
        assertFalse(same, "one inverted byte of P: another key");
        assertFalse(sameHash, "one inverted byte of P: another slot hash");
        (same,) = x.sameKey(bytes.concat(hex"01", point), bytes.concat(hex"03", addr));
        assertFalse(same, "0x01||P vs 0x03||A: a point never matches an address");
    }
}
