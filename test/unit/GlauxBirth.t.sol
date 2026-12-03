// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ExtHarnessTest, GlauxEncoder, GlauxGen, EBirth, EBirthCurveProof, Rng} from "../lib/GlauxEncoder.sol";
import {OpOut} from "../harness/ILibHarness.sol";
import {BirthCurveProofsOut, BirthSegmentOut, EntryPrefixOut} from "../harness/ILibHarnessExt.sol";
import {HTAG_BIRTH_CURVE_PROOFS, HTAG_BIRTH_SEGMENT, HTAG_ENTRY_PREFIX, HTAG_OP} from "../harness/HarnessTags.sol";

/// @notice Birth grammar: BirthCurveProofs(n) (birth proofs grammar part), BirthSegment and SEL_INIT (T1, opening grammar, birth segment grammar
/// part), the Entry prefix `c(32) || birthLen(2) || BirthSegment(birthLen)` (birth segment grammar part).
/// @dev Spec lines (`rNNNN` = line NNNN of the spec): BirthCurveProofs r.1102, r.1224; BirthPqProofs r.1103, r.1225;
/// BirthSegment r.1104, r.1226; SEL_INIT r.1141; Entry r.1227-1229, r.1305-1317; WebAuthn bounds r.1095 and WebAuthn bounds (adLen in
/// [37,255], cfLen <= 1966, clientDataJSON 2048 accepted and 2049 rejected). Salt, the exact birth epoch (0 or 1),
/// duplicates, zero addresses, slotHash agreement, equal keys, H.c == c and birthLen == 0 on an account that is not
/// ANCHORED are NOT grammar. BirthPqProofs bytes follow the proof layout of the codec.
contract GlauxBirthTest is ExtHarnessTest {
    uint256 internal constant HDR_P = 9; // tag(4) || off(4) || n(1)
    uint256 internal constant HDR = 8; // tag(4) || off(4)

    // ================================================================== BirthCurveProofs (item 6)

    function _curveCall(uint32 off, uint8 n, bytes memory input) internal pure returns (bytes memory) {
        return xCallP(HTAG_BIRTH_CURVE_PROOFS, off, n, input);
    }

    function _parseCurve(uint32 off, uint8 n, bytes memory input) internal returns (BirthCurveProofsOut memory) {
        return abi.decode(xOk(_curveCall(off, n, input)), (BirthCurveProofsOut));
    }

    function _proofs(Rng memory r, uint8 n, uint256 kindsWord) internal pure returns (EBirthCurveProof[] memory ps) {
        ps = new EBirthCurveProof[](n);
        for (uint256 j = 0; j < n; j++) {
            uint8 kind = uint8(1 + ((kindsWord >> (2 * j)) & 3));
            ps[j].kind = kind;
            ps[j].key = GlauxGen.key(r, kind);
            ps[j].sig = GlauxGen.sig(r, kind);
        }
    }

    function _homogeneous(Rng memory r, uint8 n, uint8 kind) internal pure returns (EBirthCurveProof[] memory ps) {
        uint256 w;
        for (uint256 j = 0; j < n; j++) {
            w |= uint256(kind - 1) << (2 * j);
        }
        return _proofs(r, n, w);
    }

    function _checkCurve(BirthCurveProofsOut memory o, EBirthCurveProof[] memory e, uint256 start) internal pure {
        uint256 end = checkBirthCurveProofs(o.proofs, e, start);
        assertEq(o.end, end, "end");
    }

    /// @dev birth proofs: n = 3 and 4 with every combination of kinds 1-4 in the posts (4^n).
    function test_F25_r1102_birthCurveProofs_everyKindCombination() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.kinds"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 t = 0; t < (n == 3 ? 64 : 256); t++) {
                EBirthCurveProof[] memory ps = _proofs(r, n, t);
                _checkCurve(_parseCurve(0, n, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
            }
        }
    }

    /// @dev birth proofs, r.1095: kind 2 with adLen 37 and 255 and cfLen 0 and 1966 (clientDataJSON 82 and 2048 bytes).
    function test_F25_F14_birthCurveProofs_webauthnBoundsAccepted() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.bounds"));
        uint256[2] memory ad = [uint256(37), 255];
        uint256[2] memory cf = [uint256(0), 1966];
        for (uint256 i = 0; i < 2; i++) {
            for (uint256 j = 0; j < 2; j++) {
                EBirthCurveProof[] memory ps = _proofs(r, 3, 0x15); // kinds 2, 2, 2
                ps[1].sig = GlauxGen.webauthnSig(r, ad[i], cf[j]);
                _checkCurve(_parseCurve(0, 3, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
            }
        }
    }

    /// @dev WebAuthn bounds: clientDataJSON totals 2047 and 2048 accepted (cfLen 1965, 1966), 2049 rejected (cfLen 1967).
    function test_F14_birthCurveProofs_clientDataJsonTotals() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.2048"));
        EBirthCurveProof[] memory ps = _proofs(r, 4, 0x55); // kinds 2, 2, 2, 2
        ps[3].sig = GlauxGen.webauthnSig(r, 40, 1965);
        _checkCurve(_parseCurve(0, 4, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
        ps[3].sig = GlauxGen.webauthnSig(r, 40, 1966);
        _checkCurve(_parseCurve(0, 4, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
        ps[3].sig = GlauxGen.webauthnSig(r, 40, 1967);
        xErr(_curveCall(0, 4, GlauxEncoder.birthCurveProofs(ps)), errBadEncoding());
    }

    /// @dev birth proofs: kind 0, 5, 255 and 0x11 in each slot (field: kind of that post) -> BadEncoding.
    function test_F25_birthCurveProofs_kindOutOfRangeInEachSlot_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.kindbad"));
        EBirthCurveProof[] memory ps = _proofs(r, 4, 0xe4); // kinds 1, 2, 3, 4
        bytes memory input = GlauxEncoder.birthCurveProofs(ps);
        uint8[4] memory bad = [uint8(0), 5, 255, 0x11];
        uint256 at;
        for (uint256 j = 0; j < 4; j++) {
            for (uint256 b = 0; b < 4; b++) {
                xErr(_curveCall(0, 4, GlauxEncoder.withByte(input, at, bad[b])), errBadEncoding());
            }
            at += GlauxEncoder.birthCurveProof(ps[j]).length;
        }
    }

    /// @dev birth proofs, WebAuthn bounds: adLen 36 (field: adLen) and cfLen 1967 (field: cfLen) -> BadEncoding.
    function test_F25_birthCurveProofs_adLen36AndCfLen1967_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.lens"));
        EBirthCurveProof[] memory ps = _proofs(r, 3, 0x11); // kinds 2, 1, 2
        ps[2].sig = GlauxGen.webauthnSig(r, 36, 10);
        xErr(_curveCall(0, 3, GlauxEncoder.birthCurveProofs(ps)), errBadEncoding());
        ps[2].sig = GlauxGen.webauthnSig(r, 37, 1967);
        xErr(_curveCall(0, 3, GlauxEncoder.birthCurveProofs(ps)), errBadEncoding());
        ps[0].sig = GlauxGen.webauthnSig(r, 36, 0);
        ps[2].sig = GlauxGen.webauthnSig(r, 37, 0);
        xErr(_curveCall(0, 3, GlauxEncoder.birthCurveProofs(ps)), errBadEncoding());
    }

    function _truncateCurve(EBirthCurveProof[] memory ps, uint8 n) internal {
        bytes memory data = _curveCall(0, n, GlauxEncoder.birthCurveProofs(ps));
        xPrefixesErr(data, HDR_P, data.length, errBadEncoding());
        _checkCurve(abi.decode(xOk(data), (BirthCurveProofsOut)), ps, 0);
    }

    /// @dev Truncation at every byte for n = 3 and n = 4, for each homogeneous kind 1, 3 and 4.
    function test_F25_birthCurveProofs_truncationEveryByte_homogeneousKinds134_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.trunc"));
        uint8[3] memory kinds = [uint8(1), 3, 4];
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 k = 0; k < 3; k++) {
                _truncateCurve(_homogeneous(r, n, kinds[k]), n);
            }
        }
    }

    /// @dev Truncation at every byte for n = 3 and n = 4, homogeneous kind 2 at minimum length (adLen 37, cfLen 0).
    function test_F25_birthCurveProofs_truncationEveryByte_kind2Minimum_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.trunc.min"));
        for (uint8 n = 3; n <= 4; n++) {
            EBirthCurveProof[] memory ps = _homogeneous(r, n, 2);
            for (uint256 j = 0; j < n; j++) {
                ps[j].sig = GlauxGen.webauthnSig(r, 37, 0);
            }
            _truncateCurve(ps, n);
        }
    }

    /// @dev Truncation at every byte for n = 3, homogeneous kind 2 at maximum length (adLen 255, cfLen 1966).
    function test_F25_birthCurveProofs_truncationEveryByte_kind2MaximumN3_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.trunc.max3"));
        EBirthCurveProof[] memory ps = _homogeneous(r, 3, 2);
        for (uint256 j = 0; j < 3; j++) {
            ps[j].sig = GlauxGen.webauthnSig(r, 255, 1966);
        }
        _truncateCurve(ps, 3);
    }

    /// @dev Truncation at every byte for n = 4, homogeneous kind 2 at maximum length (adLen 255, cfLen 1966).
    function test_F25_birthCurveProofs_truncationEveryByte_kind2MaximumN4_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.trunc.max4"));
        EBirthCurveProof[] memory ps = _homogeneous(r, 4, 2);
        for (uint256 j = 0; j < 4; j++) {
            ps[j].sig = GlauxGen.webauthnSig(r, 255, 1966);
        }
        _truncateCurve(ps, 4);
    }

    /// @dev One proof missing by n framing (n = 4, three proofs) -> BadEncoding; one extra (n = 3, four proofs) ->
    /// accepted, end before the fourth.
    function test_F25_birthCurveProofs_missingOrExtraByN() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.count"));
        EBirthCurveProof[] memory three = _proofs(r, 3, 0x39);
        xErr(_curveCall(0, 4, GlauxEncoder.birthCurveProofs(three)), errBadEncoding());
        EBirthCurveProof[] memory four = _proofs(r, 4, 0x93);
        bytes memory input = GlauxEncoder.birthCurveProofs(four);
        BirthCurveProofsOut memory o = _parseCurve(0, 3, input);
        assertEq(o.proofs.length, 3);
        assertEq(o.end, input.length - GlauxEncoder.birthCurveProof(four[3]).length, "end before the extra proof");
    }

    /// @dev Parameter rule: n outside {3, 4} -> BadEncoding.
    function test_F25_birthCurveProofs_nParameterOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.nparam"));
        bytes memory input = GlauxEncoder.birthCurveProofs(_proofs(r, 4, 0));
        uint8[6] memory bad = [uint8(0), 1, 2, 5, 16, 255];
        for (uint256 i = 0; i < 6; i++) {
            xErr(_curveCall(0, bad[i], input), errBadEncoding());
        }
    }

    /// @dev Not grammar (BadConfig or Duplicate of initialize): proofs permuted between slots, a zero address for
    /// kinds 3/4, equal keys in two slots (same kind, and kinds of the same curve).
    function test_F25_birthCurveProofs_semanticCasesAccepted() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.sem"));
        EBirthCurveProof[] memory ps = _proofs(r, 4, 0xe4);
        (ps[0], ps[3]) = (ps[3], ps[0]);
        _checkCurve(_parseCurve(0, 4, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
        ps[1].kind = 3;
        ps[1].key = new bytes(20);
        ps[1].sig = GlauxGen.sig(r, 3);
        ps[2].kind = 4;
        ps[2].key = new bytes(20);
        ps[2].sig = GlauxGen.sig(r, 4);
        _checkCurve(_parseCurve(0, 4, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
        ps = _proofs(r, 3, 0x14); // kinds 1, 2, 2
        ps[1].key = ps[0].key; // the same P-256 point as kind 1 and kind 2
        ps[2].key = ps[0].key;
        _checkCurve(_parseCurve(0, 3, GlauxEncoder.birthCurveProofs(ps)), ps, 0);
    }

    function test_F25_birthCurveProofs_offsets1_37() public {
        Rng memory r = Rng(keccak256("seed.birth.curve.off"));
        uint32[2] memory offs = [uint32(1), 37];
        for (uint256 i = 0; i < 2; i++) {
            EBirthCurveProof[] memory ps = _proofs(r, 4, 0x1b);
            _checkCurve(_parseCurve(offs[i], 4, padded(offs[i], GlauxEncoder.birthCurveProofs(ps))), ps, offs[i]);
        }
    }

    // ================================================================== BirthSegment and SEL_INIT (item 7)

    function _segCall(uint32 off, bytes memory input) internal pure returns (bytes memory) {
        return xCall(HTAG_BIRTH_SEGMENT, off, input);
    }

    function _parseSeg(uint32 off, bytes memory input) internal returns (BirthSegmentOut memory) {
        return abi.decode(xOk(_segCall(off, input)), (BirthSegmentOut));
    }

    function _kinds(Rng memory r) internal pure returns (uint8[4] memory k) {
        uint256 t = GlauxGen.next(r);
        for (uint256 j = 0; j < 4; j++) {
            k[j] = uint8(1 + ((t >> (2 * j)) & 3));
        }
    }

    function _opOk(bytes memory operation) internal {
        OpOut memory o = abi.decode(rawOk(abi.encodePacked(HTAG_OP, operation)), (OpOut));
        assertEq(o.selector, bytes4(operation), "op selector");
        assertEq(o.end, operation.length, "op end");
    }

    function _opErr(bytes memory operation) internal {
        expectErr(abi.encodePacked(HTAG_OP, operation), errBadEncoding());
    }

    /// @dev T1, opening grammar: n 3 and 4, every one of the 16 PQ masks (m = 0..4), element and SEL_INIT.
    function test_T1_r1104_birthSegment_everyNAndMask() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.masks"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 mask = 0; mask < 16; mask++) {
                EBirth memory b = GlauxGen.makeBirth(r, n, _kinds(r), mask);
                bytes memory seg = GlauxEncoder.birthSegment(b);
                checkBirthSegment(_parseSeg(0, seg), b, 0);
                _opOk(GlauxEncoder.opInit(b));
            }
        }
    }

    function test_T1_birthSegment_offsets1_37() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.off"));
        uint32[2] memory offs = [uint32(1), 37];
        for (uint256 i = 0; i < 2; i++) {
            EBirth memory b = GlauxGen.makeBirth(r, 4, _kinds(r), 0x6);
            checkBirthSegment(_parseSeg(offs[i], padded(offs[i], GlauxEncoder.birthSegment(b))), b, offs[i]);
        }
    }

    /// @dev opening grammar (field: pqEpoch): zero vector with epoch 1, 2 and 2^32-1; non-zero vector with epoch 0.
    function test_F11_T1_birthSegment_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.epoch"));
        uint32[3] memory nz = [uint32(1), 2, type(uint32).max];
        for (uint256 i = 0; i < 3; i++) {
            EBirth memory b = GlauxGen.makeBirth(r, 3, _kinds(r), 0);
            b.opening.pqEpoch = nz[i];
            xErr(_segCall(0, GlauxEncoder.birthSegment(b)), errBadEncoding());
            _opErr(GlauxEncoder.opInit(b));
        }
        for (uint256 mask = 1; mask < 16; mask++) {
            EBirth memory b = GlauxGen.makeBirth(r, 4, _kinds(r), mask);
            b.opening.pqEpoch = 0;
            xErr(_segCall(0, GlauxEncoder.birthSegment(b)), errBadEncoding());
        }
    }

    /// @dev opening grammar, T1 (field: n): n 0, 1, 2, 5, 255 -> BadEncoding, element and SEL_INIT.
    function test_F11_T1_birthSegment_nOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.n"));
        EBirth memory b = GlauxGen.makeBirth(r, 4, _kinds(r), 0x1);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        uint8[5] memory bad = [uint8(0), 1, 2, 5, 255];
        for (uint256 i = 0; i < 5; i++) {
            bytes memory m = GlauxEncoder.withByte(seg, 0, bad[i]);
            xErr(_segCall(0, m), errBadEncoding());
            _opErr(bytes.concat(GlauxEncoder.INIT, m));
        }
    }

    /// @dev Not grammar (BadConfig of initialize, r.1254): epoch 2 and 2^32-1 with a non-zero vector, salt != 0,
    /// duplicate non-zero keyIds (one proof per position), slotHash disagreeing with the proof key.
    function test_T1_F24_birthSegment_semanticCasesAccepted() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.sem"));
        uint32[2] memory epochs = [uint32(2), type(uint32).max];
        for (uint256 i = 0; i < 2; i++) {
            EBirth memory b = GlauxGen.makeBirth(r, 3, _kinds(r), 0x5);
            b.opening.pqEpoch = epochs[i];
            checkBirthSegment(_parseSeg(0, GlauxEncoder.birthSegment(b)), b, 0);
            _opOk(GlauxEncoder.opInit(b));
        }
        EBirth memory s = GlauxGen.makeBirth(r, 4, _kinds(r), 0);
        s.opening.salt = keccak256("salt");
        checkBirthSegment(_parseSeg(0, GlauxEncoder.birthSegment(s)), s, 0);
        _opOk(GlauxEncoder.opInit(s));
        EBirth memory d = GlauxGen.makeBirth(r, 3, _kinds(r), 0xb);
        d.opening.keyIds[1] = d.opening.keyIds[0];
        d.opening.keyIds[3] = d.opening.keyIds[0];
        assertEq(d.pq.length, 3, "one proof per non-zero position, duplicates included");
        checkBirthSegment(_parseSeg(0, GlauxEncoder.birthSegment(d)), d, 0);
        _opOk(GlauxEncoder.opInit(d));
        EBirth memory w = GlauxGen.makeBirth(r, 4, _kinds(r), 0x8);
        w.opening.slotHashes[2] = keccak256("another slot");
        checkBirthSegment(_parseSeg(0, GlauxEncoder.birthSegment(w)), w, 0);
    }

    /// @dev T1, opening grammar: truncation at every byte of the minimum segment (516 B), element and SEL_INIT.
    function test_T1_birthSegment_truncationEveryByteOfMinimum_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.trunc.min"));
        EBirth memory b = GlauxGen.minBirth(r);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        assertEq(seg.length, 516, "minimum segment");
        xPrefixesErr(_segCall(0, seg), HDR, HDR + 516, errBadEncoding());
        expectPrefixesRevert(abi.encodePacked(HTAG_OP, GlauxEncoder.opInit(b)), 8, errBadEncoding());
    }

    /// @dev The field boundaries of an encoded segment: every field start and the last byte of every PQ signature.
    function _boundaries(EBirth memory b) internal pure returns (uint256[] memory out, uint256 count) {
        out = new uint256[](64);
        uint256 p;
        out[count++] = p; // n
        p += 1;
        for (uint256 j = 0; j < b.opening.n; j++) {
            out[count++] = p; // slotHash j
            p += 32;
        }
        out[count++] = p; // pqEpoch
        p += 4;
        for (uint256 j = 0; j < 4; j++) {
            out[count++] = p; // keyId j
            p += 32;
        }
        out[count++] = p; // salt
        p += 32;
        for (uint256 j = 0; j < b.curve.length; j++) {
            out[count++] = p; // kind
            out[count++] = p + 1; // key
            uint256 s = p + 1 + b.curve[j].key.length;
            out[count++] = s; // CurveSig
            if (b.curve[j].kind == 2) {
                uint256 ad = b.curve[j].sig.authenticatorData.length;
                uint256 cf = b.curve[j].sig.fields.length;
                out[count++] = s + 1; // authenticatorData
                out[count++] = s + 1 + ad; // cfLen
                out[count++] = s + 3 + ad; // fields
                out[count++] = s + 3 + ad + cf; // r
                s += 3 + ad + cf;
            }
            out[count++] = s + 32; // s (or vs)
            p = s + 64;
        }
        for (uint256 k = 0; k < b.pq.length; k++) {
            out[count++] = p; // index
            out[count++] = p + 1; // pk
            out[count++] = p + 33; // sig
            out[count++] = p + PQ_SIG_BYTES - 1; // last byte of sig
            p += PQ_SIG_BYTES;
        }
    }

    /// @dev T1: truncation at every field boundary +-1 of a segment with m = 4 (n = 4, kinds 1-4).
    function test_T1_birthSegment_truncationAtFieldBoundariesM4_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.trunc.m4"));
        EBirth memory b = GlauxGen.makeBirth(r, 4, [uint8(1), 2, 3, 4], 0xf);
        bytes memory data = _segCall(0, GlauxEncoder.birthSegment(b));
        (uint256[] memory bs, uint256 count) = _boundaries(b);
        for (uint256 i = 0; i < count; i++) {
            for (uint256 d = 0; d < 3; d++) {
                if (bs[i] + d == 0) continue;
                uint256 len = HDR + bs[i] + d - 1;
                if (len >= data.length) continue;
                xPrefixErr(data, len, errBadEncoding());
            }
        }
        checkBirthSegment(abi.decode(xOk(data), (BirthSegmentOut)), b, 0);
    }

    /// @dev One extra byte: element level ends before it; SEL_INIT (exact consumption) -> BadEncoding.
    function test_T1_birthSegment_extraByte() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.extra"));
        EBirth memory b = GlauxGen.makeBirth(r, 3, _kinds(r), 0x2);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        BirthSegmentOut memory o = _parseSeg(0, bytes.concat(seg, hex"00"));
        checkBirthSegment(o, b, 0);
        assertEq(o.end, seg.length);
        _opErr(bytes.concat(GlauxEncoder.opInit(b), hex"00"));
        _opErr(bytes.concat(GlauxEncoder.opInit(b), hex"ff"));
    }

    /// @dev birth segment, T1: discordance between n and the number of curve proofs (field: n), missing PQ proof, extra PQ
    /// proof at op level, and a PQ proof on a null position (T2) -> BadEncoding.
    function test_F24_T2_birthSegment_proofCountDefects_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.seg.count"));
        // n = 4 in the opening, three curve proofs.
        EBirth memory b = GlauxGen.makeBirth(r, 4, [uint8(3), 3, 3, 3], 0);
        EBirthCurveProof[] memory three = new EBirthCurveProof[](3);
        (three[0], three[1], three[2]) = (b.curve[0], b.curve[1], b.curve[2]);
        b.curve = three;
        xErr(_segCall(0, GlauxEncoder.birthSegment(b)), errBadEncoding());
        _opErr(GlauxEncoder.opInit(b));
        // A PQ proof missing.
        b = GlauxGen.makeBirth(r, 3, _kinds(r), 0x9);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        xErr(_segCall(0, GlauxEncoder.prefix(seg, seg.length - PQ_SIG_BYTES)), errBadEncoding());
        // An extra PQ proof: the operation does not end there.
        _opErr(bytes.concat(GlauxEncoder.opInit(b), GlauxEncoder.pqSig(GlauxGen.pqProof(r, 3))));
        // A PQ proof whose index refers to a null position (mask 0x9: positions 0 and 3).
        b.pq[1].index = 2;
        xErr(_segCall(0, GlauxEncoder.birthSegment(b)), errBadEncoding());
        // PQ proofs in decreasing order.
        b.pq[1].index = 3;
        (b.pq[0], b.pq[1]) = (b.pq[1], b.pq[0]);
        xErr(_segCall(0, GlauxEncoder.birthSegment(b)), errBadEncoding());
    }

    /// @dev birth proofs at segment level: a curve proof with kind 0 or 5 (field: kind) -> BadEncoding through SEL_INIT.
    function test_F25_op_init_curveKindOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.birth.op.kind"));
        EBirth memory b = GlauxGen.makeBirth(r, 3, [uint8(1), 2, 3, 0], 0);
        bytes memory op = GlauxEncoder.opInit(b);
        uint256 at = 4 + GlauxEncoder.hashOpening(b.opening).length; // kind of post 0
        _opErr(GlauxEncoder.withByte(op, at, 0));
        _opErr(GlauxEncoder.withByte(op, at, 5));
    }

    // ================================================================== Entry prefix (item 8)

    function _entryCall(uint32 off, bytes memory input) internal pure returns (bytes memory) {
        return xCall(HTAG_ENTRY_PREFIX, off, input);
    }

    function _parseEntry(uint32 off, bytes memory input) internal returns (EntryPrefixOut memory) {
        return abi.decode(xOk(_entryCall(off, input)), (EntryPrefixOut));
    }

    function _accountData() internal pure returns (bytes memory d) {
        d = new bytes(96);
        for (uint256 i = 0; i < 96; i++) {
            d[i] = bytes1(uint8(0x80 + i));
        }
    }

    function _checkEntry(EntryPrefixOut memory o, bytes32 c, EBirth memory b, bool hasBirth, uint256 off)
        internal
        pure
    {
        assertEq(o.c, c, "c");
        uint256 len = hasBirth ? GlauxEncoder.birthSegment(b).length : 0;
        assertEq(o.birthLen, len, "birthLen");
        assertEq(o.hasBirth, hasBirth, "hasBirth");
        if (hasBirth) checkBirthSegment(o.birth, b, off + 34);
        else checkZeroBirthSegment(o.birth);
        assertEq(o.accountDataOffset, off + 34 + len, "accountDataOffset = off + 34 + birthLen");
    }

    /// @dev birth segment, r.1306-1310: accepted cases at offsets 0, 1 and 37: birthLen 0 with and without account data; exact
    /// birthLen for n 3 and 4 and PQ masks 0 and 1, with and without account data.
    function test_F24_r1227_entryPrefix_acceptedCasesAtOffsets0_1_37() public {
        Rng memory r = Rng(keccak256("seed.entry.ok"));
        uint32[3] memory offs = [uint32(0), 1, 37];
        bytes32 c = keccak256("c");
        EBirth memory none;
        for (uint256 i = 0; i < 3; i++) {
            uint32 off = offs[i];
            _checkEntry(_parseEntry(off, padded(off, abi.encodePacked(c, uint16(0)))), c, none, false, off);
            bytes memory withData = GlauxEncoder.entryPrefix(c, 0, "", _accountData());
            _checkEntry(_parseEntry(off, padded(off, withData)), c, none, false, off);
            for (uint8 n = 3; n <= 4; n++) {
                for (uint256 mask = 0; mask < 2; mask++) {
                    EBirth memory b = GlauxGen.makeBirth(r, n, _kinds(r), mask);
                    bytes memory seg = GlauxEncoder.birthSegment(b);
                    bytes memory bare = GlauxEncoder.entryPrefix(c, uint16(seg.length), seg, "");
                    _checkEntry(_parseEntry(off, padded(off, bare)), c, b, true, off);
                    bytes memory full = GlauxEncoder.entryPrefix(c, uint16(seg.length), seg, _accountData());
                    _checkEntry(_parseEntry(off, padded(off, full)), c, b, true, off);
                }
            }
        }
    }

    /// @dev birth segment (field: birthLen): -1, +1, +-32, +-64, 261, 293 and 65535, with enough account data after the segment
    /// for every value that stays inside the calldata -> BadEncoding.
    function test_F24_entryPrefix_birthLenMismatch_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.entry.len"));
        bytes32 c = keccak256("c");
        for (uint8 n = 3; n <= 4; n++) {
            EBirth memory b = GlauxGen.makeBirth(r, n, _kinds(r), n == 3 ? 0 : 0x1);
            bytes memory seg = GlauxEncoder.birthSegment(b);
            uint256 L = seg.length;
            uint256[9] memory lens = [L - 1, L + 1, L - 32, L + 32, L - 64, L + 64, 261, 293, 65535];
            for (uint256 i = 0; i < 9; i++) {
                bytes memory input = GlauxEncoder.entryPrefix(c, uint16(lens[i]), seg, _accountData());
                xErr(_entryCall(0, input), errBadEncoding());
            }
        }
    }

    /// @dev birth segment: birthLen larger than the remaining calldata -> BadEncoding.
    function test_F24_entryPrefix_birthLenBeyondCalldata_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.entry.beyond"));
        EBirth memory b = GlauxGen.minBirth(r);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        bytes32 c = keccak256("c");
        xErr(_entryCall(0, GlauxEncoder.entryPrefix(c, uint16(seg.length + 1), seg, "")), errBadEncoding());
        xErr(_entryCall(0, GlauxEncoder.entryPrefix(c, 1, "", "")), errBadEncoding());
        xErr(_entryCall(5, padded(5, GlauxEncoder.entryPrefix(c, uint16(seg.length + 1), seg, ""))), errBadEncoding());
    }

    /// @dev birth segment: truncation at every byte of the 34-byte head (field: c, then birthLen).
    function test_F24_entryPrefix_truncationEveryByteOfHead_BadEncoding() public {
        bytes memory data = _entryCall(0, abi.encodePacked(keccak256("c"), uint16(0)));
        xPrefixesErr(data, HDR, HDR + 34, errBadEncoding());
        abi.decode(xOk(data), (EntryPrefixOut));
    }

    /// @dev r.1229: the bytes after the segment are never read by the prefix. A segment declared one byte short,
    /// followed by account data whose first byte would complete it -> BadEncoding (limit = segment end).
    function test_F24_r1229_entryPrefix_bytesAfterSegmentNeverRead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.entry.r1"));
        bytes32 c = keccak256("c");
        for (uint256 mask = 0; mask < 2; mask++) {
            EBirth memory b = GlauxGen.makeBirth(r, 3, _kinds(r), mask);
            bytes memory seg = GlauxEncoder.birthSegment(b);
            // The whole segment is present, but birthLen stops one byte before its end.
            bytes memory input = GlauxEncoder.entryPrefix(c, uint16(seg.length - 1), seg, _accountData());
            xErr(_entryCall(0, input), errBadEncoding());
        }
    }

    /// @dev The birth segment grammar does not check H.c == c (BadConfig of Entry): a segment whose opening commits to another
    /// c is accepted with the c of the prefix.
    function test_F24_entryPrefix_cNotBoundByGrammar() public {
        Rng memory r = Rng(keccak256("seed.entry.c"));
        EBirth memory b = GlauxGen.makeBirth(r, 4, _kinds(r), 0x4);
        bytes memory seg = GlauxEncoder.birthSegment(b);
        bytes32 c = keccak256("unrelated");
        _checkEntry(_parseEntry(0, GlauxEncoder.entryPrefix(c, uint16(seg.length), seg, "")), c, b, true, 0);
    }

    /// @dev An inner defect of the segment inside an exact birthLen (epoch rule, n out of range) -> BadEncoding.
    function test_F24_entryPrefix_innerSegmentDefects_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.entry.inner"));
        EBirth memory b = GlauxGen.makeBirth(r, 3, _kinds(r), 0);
        b.opening.pqEpoch = 1;
        bytes memory seg = GlauxEncoder.birthSegment(b);
        bytes32 c = keccak256("c");
        xErr(_entryCall(0, GlauxEncoder.entryPrefix(c, uint16(seg.length), seg, "")), errBadEncoding());
        b.opening.pqEpoch = 0;
        seg = GlauxEncoder.withByte(GlauxEncoder.birthSegment(b), 0, 5);
        xErr(_entryCall(0, GlauxEncoder.entryPrefix(c, uint16(seg.length), seg, "")), errBadEncoding());
    }
}
