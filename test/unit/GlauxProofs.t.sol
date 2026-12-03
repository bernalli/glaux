// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ExtHarnessTest, GlauxEncoder, GlauxRef, GlauxGen, EPqSig, Rng} from "../lib/GlauxEncoder.sol";
import {PqSigOut} from "../harness/ILibHarness.sol";
import {ILibHarnessExt, PqProofsOut} from "../harness/ILibHarnessExt.sol";
import {HTAG_PQ_PROOF, HTAG_PQ_PROOFS} from "../harness/HarnessTags.sol";

/// @notice The masks that size the PQ proof lists and the proof layout (one PqSig per required position,
/// increasing, no count): `reserveMask`, `newKeyMask`, `nonzeroMask`, the raw tags `pqProof` and `pqProofs`.
/// @dev Spec lines (`rNNNN` in test names = line NNNN of the spec): masks r.1225, r.1295, r.1474, r.1932, r.2065;
/// proof lists r.1103, r.1106-1107, r.1491, r.1501-1502, r.2065-2066; PqSig r.1100 (signature length and index). Masks count positions,
/// never distinct values. The proof bytes follow the proof layout; no signature is verified here.
contract GlauxProofsTest is ExtHarnessTest {
    uint256 internal constant BASE_P = 9; // tag(4) || off(4) || param(1)

    // ================================================================== masks (item 1)

    function _checkMasks(bytes32[4] memory v, bytes32[4] memory w) internal view {
        assertEq(x.reserveMask(v, w), GlauxRef.reserveMask(v, w), "reserveMask");
        assertEq(x.newKeyMask(v, w), GlauxRef.newKeyMask(v, w), "newKeyMask");
        assertEq(x.nonzeroMask(w), GlauxRef.nonzeroMask(w), "nonzeroMask(W)");
        assertEq(x.nonzeroMask(v), GlauxRef.nonzeroMask(v), "nonzeroMask(V)");
    }

    /// @dev Every zero/non-zero pattern pair of (V, W), with fresh values where both are non-zero and again with
    /// W[i] == V[i] there; the expected bits come from the formulas of the spec lines in the name.
    function test_r1474_r2065_r1225_masks_every16x16Pattern() public {
        Rng memory r = Rng(keccak256("seed.masks.patterns"));
        for (uint256 vm_ = 0; vm_ < 16; vm_++) {
            for (uint256 wm = 0; wm < 16; wm++) {
                for (uint256 same = 0; same < 2; same++) {
                    bytes32[4] memory v;
                    bytes32[4] memory w;
                    for (uint256 i = 0; i < 4; i++) {
                        if (vm_ & (1 << i) != 0) v[i] = GlauxGen.word(r);
                        if (wm & (1 << i) != 0) {
                            w[i] = (same == 1 && v[i] != 0) ? v[i] : GlauxGen.word(r);
                        }
                    }
                    _checkMasks(v, w);
                    // The pattern alone decides reserveMask and nonzeroMask.
                    assertEq(x.reserveMask(v, w), uint8(wm & ~vm_ & 0xf), "reserveMask by pattern");
                    assertEq(x.nonzeroMask(w), uint8(wm), "nonzeroMask by pattern");
                    if (same == 0) assertEq(x.newKeyMask(v, w), uint8(wm), "newKeyMask, all values fresh");
                    else assertEq(x.newKeyMask(v, w), uint8(wm & ~vm_ & 0xf), "newKeyMask, kept values");
                }
            }
        }
    }

    /// @dev W[i] == V[i]: a preserved key needs no reserve proof and no new-key proof.
    function test_r1474_r2065_masks_preservedKeyNoBit() public view {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        bytes32[4] memory v = [a, b, bytes32(0), bytes32(0)];
        bytes32[4] memory w = [a, b, bytes32(0), bytes32(0)];
        assertEq(x.reserveMask(v, w), 0);
        assertEq(x.newKeyMask(v, w), 0);
        assertEq(x.nonzeroMask(w), 0x3);
    }

    /// @dev W[i] == V[k] with k != i (a move): no new-key proof (r.2065-2066), but the position is empty in V, so
    /// reserveMask sets it (the move is BadConfig for INIT_RESERVE later, not grammar).
    function test_r2066_r1474_masks_moveIsNotNewButFillsAnEmptyPosition() public view {
        bytes32 a = keccak256("a");
        bytes32[4] memory v = [a, bytes32(0), bytes32(0), bytes32(0)];
        bytes32[4] memory w = [bytes32(0), a, bytes32(0), bytes32(0)];
        assertEq(x.newKeyMask(v, w), 0, "a moved key is not new");
        assertEq(x.reserveMask(v, w), 0x2, "the moved key fills an empty position");
        _checkMasks(v, w);
        // Moved to the last position, from the last position.
        v = [bytes32(0), bytes32(0), bytes32(0), a];
        w = [a, bytes32(0), bytes32(0), bytes32(0)];
        assertEq(x.newKeyMask(v, w), 0);
        assertEq(x.reserveMask(v, w), 0x1);
    }

    /// @dev Duplicates inside W: every position counts (DR: positions, never distinct values).
    function test_r1225_r2065_masks_duplicatesInsideWCountByPosition() public view {
        bytes32 d = keccak256("d");
        bytes32[4] memory zero;
        bytes32[4] memory w = [d, d, bytes32(0), d];
        assertEq(x.reserveMask(zero, w), 0xb);
        assertEq(x.newKeyMask(zero, w), 0xb);
        assertEq(x.nonzeroMask(w), 0xb);
        _checkMasks(zero, w);
    }

    /// @dev Duplicates inside V: a value present twice in V is still not new; empty positions still count.
    function test_r1474_r2065_masks_duplicatesInsideV() public view {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        bytes32[4] memory v = [a, a, bytes32(0), bytes32(0)];
        bytes32[4] memory w = [a, bytes32(0), b, a];
        assertEq(x.reserveMask(v, w), 0xc);
        assertEq(x.newKeyMask(v, w), 0x4);
        assertEq(x.nonzeroMask(v), 0x3);
        _checkMasks(v, w);
    }

    /// @dev Seeded property over a four-value alphabet {0, a, b, c}, so that collisions are frequent.
    function test_r1474_r2065_r1225_masks_seededSmallAlphabet() public view {
        Rng memory r = Rng(keccak256("seed.masks.alphabet"));
        bytes32[4] memory alphabet = [bytes32(0), keccak256("a"), keccak256("b"), keccak256("c")];
        for (uint256 t = 0; t < 128; t++) {
            bytes32[4] memory v;
            bytes32[4] memory w;
            uint256 bits = GlauxGen.next(r);
            for (uint256 i = 0; i < 4; i++) {
                v[i] = alphabet[(bits >> (4 * i)) & 3];
                w[i] = alphabet[(bits >> (4 * i + 2)) & 3];
            }
            _checkMasks(v, w);
        }
    }

    // ================================================================== pqProof (item 2)

    function _proofCall(uint32 off, uint8 expected, bytes memory input) internal pure returns (bytes memory) {
        return xCallP(HTAG_PQ_PROOF, off, expected, input);
    }

    function test_r1106_pqProof_expected0to3_positive() public {
        Rng memory r = Rng(keccak256("seed.pqproof.pos"));
        for (uint8 e = 0; e < 4; e++) {
            EPqSig memory p = GlauxGen.pqProof(r, e);
            PqSigOut memory o = abi.decode(xOk(_proofCall(0, e, GlauxEncoder.pqSig(p))), (PqSigOut));
            checkPqSig(o, p, 0);
        }
    }

    /// @dev Offsets 1 and 37: the element starts `off` bytes into the input and `end` is relative to the input.
    function test_r1106_pqProof_nonZeroOffset() public {
        Rng memory r = Rng(keccak256("seed.pqproof.off"));
        uint32[2] memory offs = [uint32(1), 37];
        for (uint256 i = 0; i < 2; i++) {
            EPqSig memory p = GlauxGen.pqProof(r, 2);
            bytes memory input = padded(offs[i], GlauxEncoder.pqSig(p));
            PqSigOut memory o = abi.decode(xOk(_proofCall(offs[i], 2, input)), (PqSigOut));
            checkPqSig(o, p, offs[i]);
        }
    }

    /// @dev One extra byte after the proof: accepted, `end` before it (no production requires end == limit).
    function test_r1106_pqProof_extraByteEndsBefore() public {
        Rng memory r = Rng(keccak256("seed.pqproof.extra"));
        EPqSig memory p = GlauxGen.pqProof(r, 1);
        PqSigOut memory o = abi.decode(xOk(_proofCall(0, 1, bytes.concat(GlauxEncoder.pqSig(p), hex"ff"))), (PqSigOut));
        checkPqSig(o, p, 0);
    }

    /// @dev signature length and index: PqSig.index 4 and 255 (field: index) -> BadEncoding, whatever the expected index.
    function test_F12_pqProof_index4And255_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproof.idx"));
        uint8[2] memory bad = [uint8(4), 255];
        for (uint256 i = 0; i < 2; i++) {
            EPqSig memory p = GlauxGen.pqProof(r, bad[i]);
            for (uint8 e = 0; e < 4; e++) {
                xErr(_proofCall(0, e, GlauxEncoder.pqSig(p)), errBadEncoding());
            }
        }
    }

    /// @dev r.1501-1502, T2: the index must equal the expected position; every (index, expected) pair in 0..3 with
    /// index != expected (field: index) -> BadEncoding.
    function test_r1502_T2_pqProof_indexNotExpected_everyPair_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproof.pair"));
        EPqSig memory p = GlauxGen.pqProof(r, 0);
        bytes memory enc = GlauxEncoder.pqSig(p);
        for (uint8 index = 0; index < 4; index++) {
            enc[0] = bytes1(index);
            for (uint8 e = 0; e < 4; e++) {
                if (index == e) continue;
                xErr(_proofCall(0, e, enc), errBadEncoding());
            }
        }
    }

    /// @dev Truncation at every byte of the first 33 bytes (index, pk), at the start of sig +-1 and at the last byte of
    /// sig (field boundaries +-1 on the PQ parts of a codec test).
    function test_F12_pqProof_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproof.trunc"));
        EPqSig memory p = GlauxGen.pqProof(r, 3);
        bytes memory data = _proofCall(0, 3, GlauxEncoder.pqSig(p));
        xPrefixesErr(data, BASE_P, BASE_P + 34, errBadEncoding()); // input lengths 0..33
        xPrefixErr(data, BASE_P + 32, errBadEncoding());
        xPrefixErr(data, BASE_P + 34, errBadEncoding());
        xPrefixErr(data, BASE_P + 7888, errBadEncoding());
        xPrefixErr(data, BASE_P + 7856, errBadEncoding());
        // Control: the full proof parses.
        checkPqSig(abi.decode(xOk(data), (PqSigOut)), p, 0);
    }

    /// @dev Parameter rule: expected > 3 in the framing byte -> BadEncoding, even over a proof with that index byte.
    function test_r1106_pqProof_expectedAbove3InFraming_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproof.frame"));
        EPqSig memory p = GlauxGen.pqProof(r, 0);
        bytes memory enc = GlauxEncoder.pqSig(p);
        uint8[4] memory bad = [uint8(4), 5, 16, 255];
        for (uint256 i = 0; i < 4; i++) {
            xErr(_proofCall(0, bad[i], enc), errBadEncoding());
            enc[0] = bytes1(bad[i]);
            xErr(_proofCall(0, bad[i], enc), errBadEncoding());
            enc[0] = 0;
        }
    }

    /// @dev Framing of a parameterised tag: incomplete off, or missing parameter byte -> BadEncoding.
    function test_r1106_pqProof_framingIncomplete_BadEncoding() public {
        for (uint256 len = 0; len < 9; len++) {
            bytes memory data = GlauxEncoder.prefix(abi.encodePacked(HTAG_PQ_PROOF, uint32(0), uint8(0)), len);
            xErr(data, errBadEncoding());
        }
    }

    // ================================================================== pqProofs (item 3)

    function _proofsCall(uint32 off, uint8 mask, bytes memory input) internal pure returns (bytes memory) {
        return xCallP(HTAG_PQ_PROOFS, off, mask, input);
    }

    function test_r1106_r1107_pqProofs_everyMask_endIsPopcountTimes7889() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.masks"));
        for (uint8 mask = 0; mask < 16; mask++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, mask);
            PqProofsOut memory o = abi.decode(xOk(_proofsCall(0, mask, GlauxEncoder.pqProofList(ps))), (PqProofsOut));
            uint256 end = checkPqSigs(o.proofs, ps, 0);
            assertEq(o.end, end, "end");
            assertEq(o.end, PQ_SIG_BYTES * GlauxRef.popcount(mask), "end = 7889 x popcount");
        }
    }

    /// @dev Offsets 0, 1 and 37 for a full mask.
    function test_r1106_pqProofs_offsets0_1_37() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.off"));
        EPqSig[] memory ps = GlauxGen.proofsForMask(r, 0xd);
        uint32[3] memory offs = [uint32(0), 1, 37];
        for (uint256 i = 0; i < 3; i++) {
            bytes memory input = padded(offs[i], GlauxEncoder.pqProofList(ps));
            PqProofsOut memory o = abi.decode(xOk(_proofsCall(offs[i], 0xd, input)), (PqProofsOut));
            assertEq(o.end, checkPqSigs(o.proofs, ps, offs[i]), "end");
        }
    }

    /// @dev For each set bit, the proof at that position with a wrong index (each other value in 0..3, then 4 and
    /// 255; field: index of that proof) -> BadEncoding.
    function test_r1502_pqProofs_wrongIndexAtEveryPosition_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.idx"));
        for (uint8 mask = 1; mask < 16; mask++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, mask);
            bytes memory data = _proofsCall(0, mask, GlauxEncoder.pqProofList(ps));
            for (uint256 k = 0; k < ps.length; k++) {
                uint256 at = BASE_P + k * PQ_SIG_BYTES;
                bytes1 orig = data[at];
                uint8[6] memory vals = [uint8(0), 1, 2, 3, 4, 255];
                for (uint256 t = 0; t < 6; t++) {
                    if (vals[t] == uint8(orig)) continue;
                    data[at] = bytes1(vals[t]);
                    xErr(data, errBadEncoding());
                }
                data[at] = orig;
            }
            abi.decode(xOk(data), (PqProofsOut)); // control: restored input parses
        }
    }

    /// @dev Proofs in decreasing order (hostile order; fields: the two index bytes) -> BadEncoding.
    function test_r1502_T2_pqProofs_decreasingOrder_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.order"));
        EPqSig[] memory ps = new EPqSig[](2);
        ps[0] = GlauxGen.pqProof(r, 3);
        ps[1] = GlauxGen.pqProof(r, 1);
        xErr(_proofsCall(0, 0xa, GlauxEncoder.pqProofList(ps)), errBadEncoding());
        ps[0] = GlauxGen.pqProof(r, 2);
        ps[1] = GlauxGen.pqProof(r, 0);
        xErr(_proofsCall(0, 0x5, GlauxEncoder.pqProofList(ps)), errBadEncoding());
    }

    /// @dev A duplicated proof (the same position twice) -> BadEncoding.
    function test_T2_pqProofs_duplicatePosition_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.dup"));
        EPqSig[] memory ps = new EPqSig[](2);
        ps[0] = GlauxGen.pqProof(r, 1);
        ps[1] = GlauxGen.pqProof(r, 1);
        xErr(_proofsCall(0, 0x6, GlauxEncoder.pqProofList(ps)), errBadEncoding());
    }

    /// @dev A proof referring to a position whose bit is clear (T2: index on a null position) -> BadEncoding.
    function test_T2_pqProofs_proofForClearBit_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.clear"));
        EPqSig[] memory ps = new EPqSig[](2);
        ps[0] = GlauxGen.pqProof(r, 0);
        ps[1] = GlauxGen.pqProof(r, 1); // mask 0x5 expects positions 0 and 2
        xErr(_proofsCall(0, 0x5, GlauxEncoder.pqProofList(ps)), errBadEncoding());
    }

    /// @dev One proof missing: the list ends one proof early -> BadEncoding.
    function test_r1106_pqProofs_oneMissing_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.missing"));
        for (uint8 mask = 1; mask < 16; mask++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, mask);
            bytes memory data = _proofsCall(0, mask, GlauxEncoder.pqProofList(ps));
            xPrefixErr(data, data.length - PQ_SIG_BYTES, errBadEncoding());
        }
    }

    /// @dev One proof extra: no count field, so the list ends at the last required proof; end before the extra bytes.
    function test_r1106_pqProofs_oneExtraAcceptedEndBefore() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.extra"));
        uint8[3] memory masks = [uint8(0), 0x3, 0xf];
        for (uint256 m = 0; m < 3; m++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, masks[m]);
            bytes memory list = GlauxEncoder.pqProofList(ps);
            bytes memory extra = GlauxEncoder.pqSig(GlauxGen.pqProof(r, 3));
            PqProofsOut memory o = abi.decode(xOk(_proofsCall(0, masks[m], bytes.concat(list, extra))), (PqProofsOut));
            assertEq(o.end, checkPqSigs(o.proofs, ps, 0), "end");
            assertEq(o.end, list.length, "end before the extra proof");
        }
    }

    /// @dev Truncation at each proof field boundary +-1 (start of index, pk, sig, last byte of sig) for mask 15, plus
    /// every byte of the first 33 bytes of the first proof.
    function test_F12_pqProofs_truncationAtFieldBoundaries_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.trunc"));
        bytes memory data = _proofsCall(0, 0xf, GlauxEncoder.pqProofList(GlauxGen.proofsForMask(r, 0xf)));
        xPrefixesErr(data, BASE_P + 1, BASE_P + 34, errBadEncoding());
        for (uint256 k = 0; k < 4; k++) {
            uint256 s = BASE_P + k * PQ_SIG_BYTES;
            uint256[4] memory starts = [s, s + 1, s + 33, s + PQ_SIG_BYTES - 1];
            for (uint256 b = 0; b < 4; b++) {
                for (uint256 d = 0; d < 3; d++) {
                    uint256 len = starts[b] + d - 1;
                    if (len <= BASE_P || len >= data.length) continue;
                    xPrefixErr(data, len, errBadEncoding());
                }
            }
        }
        abi.decode(xOk(data), (PqProofsOut));
    }

    /// @dev Parameter rule: mask > 15 -> BadEncoding, also with a complete list after it.
    function test_r1106_pqProofs_maskAbove15InFraming_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.frame"));
        bytes memory list = GlauxEncoder.pqProofList(GlauxGen.proofsForMask(r, 0xf));
        uint8[4] memory bad = [uint8(16), 17, 0x1f, 255];
        for (uint256 i = 0; i < 4; i++) {
            xErr(_proofsCall(0, bad[i], list), errBadEncoding());
            xErr(_proofsCall(0, bad[i], ""), errBadEncoding());
        }
    }

    /// @dev Mask 0 consumes zero bytes, with or without bytes after it.
    function test_r1106_pqProofs_maskZeroConsumesNothing() public {
        PqProofsOut memory o = abi.decode(xOk(_proofsCall(0, 0, "")), (PqProofsOut));
        assertEq(o.proofs.length, 0);
        assertEq(o.end, 0);
        o = abi.decode(xOk(_proofsCall(5, 0, hex"0102030405ff")), (PqProofsOut));
        assertEq(o.proofs.length, 0);
        assertEq(o.end, 5);
    }

    /// @dev signature length and index at list level: a proof whose SLH signature is 7855 or 7857 bytes (the rest shifted) -> BadEncoding.
    function test_F12_pqProofs_slhLength7855And7857_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pqproofs.slh"));
        EPqSig[] memory ps = GlauxGen.proofsForMask(r, 0x3);
        bytes memory good = GlauxEncoder.pqProofList(ps);
        // First proof one byte short: the second proof's index byte lands inside the first signature.
        ps[0].sig = GlauxEncoder.prefix(ps[0].sig, 7855);
        xErr(_proofsCall(0, 0x3, GlauxEncoder.pqProofList(ps)), errBadEncoding());
        // Last proof one byte short at the end of the input.
        xErr(_proofsCall(0, 0x3, GlauxEncoder.prefix(good, good.length - 1)), errBadEncoding());
        // First proof one byte long: the second proof starts one byte late, its index byte is a signature byte.
        ps = GlauxGen.proofsForMask(r, 0x3);
        ps[0].sig = bytes.concat(ps[0].sig, hex"aa");
        xErr(_proofsCall(0, 0x3, GlauxEncoder.pqProofList(ps)), errBadEncoding());
    }
}
