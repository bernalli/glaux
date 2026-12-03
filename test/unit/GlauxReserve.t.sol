// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    ExtHarnessTest,
    GlauxEncoder,
    GlauxRef,
    GlauxGen,
    EUpdate,
    EPqOpening,
    EPqSig,
    Rng
} from "../lib/GlauxEncoder.sol";
import {Expect} from "../lib/Expect.sol";
import {UpdateBlockOut, OpOut} from "../harness/ILibHarness.sol";
import {ReserveTailOut} from "../harness/ILibHarnessExt.sol";
import {HTAG_RESERVE_TAIL, HTAG_UPDATE_BLOCK, HTAG_OP} from "../harness/HarnessTags.sol";

/// @notice The INIT_RESERVE tail of UpdateBlock (update index, spec §5.6): `PqOpeningOld(132) || newKeyIds(128) ||
/// ReserveProofs(A)`, through the raw `reserveTail` tag of LibHarnessExt, the `updateBlock` tag of LibHarness (op 4)
/// and the `op` tag (SEL_CONFIG, SEL_UPDATE_SPEND).
/// @dev Grammar follows spec §5.6 (UpdateBlock, PqOpeningOld, ReserveProofs). A = reserveMask(V, W) (spec §6.2); the semantic reserve rules (m(V) < 2,
/// preservation, growth, distinct values) are BadConfig of the account, never grammar. Proof bytes follow the
/// proof layout of the codec.
contract GlauxReserveTest is ExtHarnessTest {
    uint256 internal constant HEAD = 260; // PqOpeningOld(132) || newKeyIds(128)

    function _tailCall(uint32 off, bytes memory input) internal pure returns (bytes memory) {
        return xCall(HTAG_RESERVE_TAIL, off, input);
    }

    function _parseTail(uint32 off, bytes memory input) internal returns (ReserveTailOut memory) {
        return abi.decode(xOk(_tailCall(off, input)), (ReserveTailOut));
    }

    function _checkTail(
        ReserveTailOut memory o,
        EPqOpening memory v,
        bytes32[4] memory w,
        EPqSig[] memory proofs,
        uint256 start
    ) internal pure {
        checkPqOpeningOut(o.oldOpening, v, start);
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.newKeyIds[j], w[j], "newKeyIds");
        }
        assertEq(o.mask, GlauxRef.reserveMask(v.keyIds, w), "mask");
        uint256 end = checkPqSigs(o.proofs, proofs, start + HEAD);
        assertEq(o.end, end, "end");
    }

    /// @dev An op-4 block with the reserve case (vMask, wMask, sameMask) and a valid proof list.
    function _op4(Rng memory r, uint8 n, uint256 vMask, uint256 wMask, uint256 sameMask)
        internal
        pure
        returns (EUpdate memory u)
    {
        u = GlauxGen.makeUpdate(r, 4, n, 0, 0);
        (u.oldPq, u.newKeyIds, u.reserveProofs) =
            GlauxGen.reserveCase(r, vMask, wMask, sameMask, uint32(1 + GlauxGen.next(r) % 7));
    }

    // ================================================================== reserveTail element

    /// @dev Every (V, W) zero/non-zero pattern pair with valid proofs; W[i] == V[i] where both are non-zero on odd
    /// pattern pairs, fresh values on even ones.
    function test_F10_r1106_reserveTail_every16x16PatternWithValidProofs() public {
        Rng memory r = Rng(keccak256("seed.reserve.patterns"));
        for (uint256 vMask = 0; vMask < 16; vMask++) {
            for (uint256 wMask = 0; wMask < 16; wMask++) {
                uint256 same = (vMask + wMask) % 2 == 1 ? 0xf : 0;
                (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) =
                    GlauxGen.reserveCase(r, vMask, wMask, same, 3);
                bytes memory input = GlauxEncoder.reserveTail(v, w, ps);
                _checkTail(_parseTail(0, input), v, w, ps, 0);
                assertEq(GlauxRef.popcount(wMask & ~vMask & 0xf), ps.length, "one proof per added position");
            }
        }
    }

    /// @dev The equality cases of the masks: preserved key, move, duplicates inside W, duplicates inside V.
    function test_F10_r1474_reserveTail_equalityCases() public {
        Rng memory r = Rng(keccak256("seed.reserve.equal"));
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        EPqOpening[4] memory vs;
        bytes32[4][4] memory ws;
        vs[0] = EPqOpening(1, [a, bytes32(0), bytes32(0), bytes32(0)]); // preserved
        ws[0] = [a, b, bytes32(0), bytes32(0)];
        vs[1] = EPqOpening(1, [a, bytes32(0), bytes32(0), bytes32(0)]); // move 0 -> 2
        ws[1] = [bytes32(0), bytes32(0), a, bytes32(0)];
        vs[2] = EPqOpening(0, [bytes32(0), bytes32(0), bytes32(0), bytes32(0)]); // duplicates inside W
        ws[2] = [b, b, bytes32(0), b];
        vs[3] = EPqOpening(5, [a, a, bytes32(0), bytes32(0)]); // duplicates inside V
        ws[3] = [a, a, a, b];
        for (uint256 c = 0; c < 4; c++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, GlauxRef.reserveMask(vs[c].keyIds, ws[c]));
            _checkTail(_parseTail(0, GlauxEncoder.reserveTail(vs[c], ws[c], ps)), vs[c], ws[c], ps, 0);
        }
    }

    /// @dev opening grammar (spec §5.6): the canonical zero PqOpeningOld (epoch 0, zero vector) is grammatical.
    function test_F11_r1105_reserveTail_zeroOldOpeningAccepted() public {
        Rng memory r = Rng(keccak256("seed.reserve.zero"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0, 0x9, 0, 1);
        ReserveTailOut memory o = _parseTail(0, GlauxEncoder.reserveTail(v, w, ps));
        _checkTail(o, v, w, ps, 0);
        assertEq(o.oldOpening.pqRoot, bytes32(0), "zero root");
        (v, w, ps) = GlauxGen.reserveCase(r, 0, 0, 0, 1);
        _checkTail(_parseTail(0, GlauxEncoder.reserveTail(v, w, ps)), v, w, ps, 0);
    }

    /// @dev opening grammar for PqOpeningOld (field: pqEpoch): zero vector with epoch 1 and 2^32-1, non-zero vector with epoch 0.
    function test_F11_reserveTail_oldOpeningEpochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.epoch"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0, 0x3, 0, 1);
        v.pqEpoch = 1;
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
        v.pqEpoch = type(uint32).max;
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
        for (uint256 vMask = 1; vMask < 16; vMask++) {
            (v, w, ps) = GlauxGen.reserveCase(r, vMask, 0xf, 0xf, 1);
            v.pqEpoch = 0;
            xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
        }
    }

    /// @dev Truncation at every byte of the 260-byte head with mask 0 (W == V: no proof follows).
    function test_F10_reserveTail_truncationEveryByteOfHead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.trunc.head"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0xb, 0xb, 0xf, 2);
        assertEq(ps.length, 0);
        bytes memory data = _tailCall(0, GlauxEncoder.reserveTail(v, w, ps));
        assertEq(data.length, 8 + HEAD);
        xPrefixesErr(data, 8, data.length, errBadEncoding());
        _checkTail(abi.decode(xOk(data), (ReserveTailOut)), v, w, ps, 0);
    }

    /// @dev Truncation at every proof field boundary +-1 (index, pk, sig, last byte of sig), mask 15.
    function test_IR1T08_reserveTail_truncationAtProofBoundaries_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.trunc.proofs"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0, 0xf, 0, 1);
        bytes memory data = _tailCall(0, GlauxEncoder.reserveTail(v, w, ps));
        for (uint256 k = 0; k < 4; k++) {
            uint256 s = 8 + HEAD + k * PQ_SIG_BYTES;
            uint256[4] memory starts = [s, s + 1, s + 33, s + PQ_SIG_BYTES - 1];
            for (uint256 b = 0; b < 4; b++) {
                for (uint256 d = 0; d < 3; d++) {
                    uint256 len = starts[b] + d - 1;
                    if (len >= data.length) continue;
                    xPrefixErr(data, len, errBadEncoding());
                }
            }
        }
    }

    /// @dev Proofs absent (W adds positions, list empty) -> BadEncoding.
    function test_IR1T08_reserveTail_proofsAbsent_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.absent"));
        (EPqOpening memory v, bytes32[4] memory w,) = GlauxGen.reserveCase(r, 0x1, 0x7, 0xf, 1);
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, new EPqSig[](0))), errBadEncoding());
    }

    /// @dev The index bytes of two proofs swapped (positions 1 and 3 -> indices 3, 1) -> BadEncoding.
    function test_IR1T08_reserveTail_proofIndexSwapped_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.swap"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0x5, 0xf, 0xf, 1);
        assertEq(ps.length, 2);
        (ps[0].index, ps[1].index) = (ps[1].index, ps[0].index);
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
        // Whole proofs swapped (decreasing order).
        (ps[0].index, ps[1].index) = (ps[1].index, ps[0].index);
        (ps[0], ps[1]) = (ps[1], ps[0]);
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
    }

    /// @dev A doubled proof (the first proof repeated in place of the second) -> BadEncoding.
    function test_IR1T08_reserveTail_proofDoubled_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.double"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0, 0x3, 0, 1);
        ps[1] = ps[0];
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
    }

    /// @dev A proof for an unchanged or null position (the extra proof has the index of a position outside A)
    /// -> BadEncoding.
    function test_IR1T08_reserveTail_proofOnPositionOutsideA_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.outside"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0x1, 0x3, 0xf, 1);
        assertEq(ps.length, 1); // A = {1}
        ps[0].index = 0; // position 0 is unchanged
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
        ps[0].index = 2; // position 2 is null in W
        xErr(_tailCall(0, GlauxEncoder.reserveTail(v, w, ps)), errBadEncoding());
    }

    /// @dev An extra proof after a complete list: element level accepts and ends before it (no count field).
    function test_IR1T08_reserveTail_extraProofEndsBefore() public {
        Rng memory r = Rng(keccak256("seed.reserve.extra"));
        (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0, 0x2, 0, 1);
        bytes memory tail = GlauxEncoder.reserveTail(v, w, ps);
        bytes memory input = bytes.concat(tail, GlauxEncoder.pqSig(GlauxGen.pqProof(r, 3)));
        ReserveTailOut memory o = _parseTail(0, input);
        _checkTail(o, v, w, ps, 0);
        assertEq(o.end, tail.length);
    }

    function test_F10_reserveTail_offsets0_1_37() public {
        Rng memory r = Rng(keccak256("seed.reserve.off"));
        uint32[3] memory offs = [uint32(0), 1, 37];
        for (uint256 i = 0; i < 3; i++) {
            (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory ps) = GlauxGen.reserveCase(r, 0x1, 0x5, 0xf, 1);
            bytes memory input = padded(offs[i], GlauxEncoder.reserveTail(v, w, ps));
            _checkTail(_parseTail(offs[i], input), v, w, ps, offs[i]);
        }
    }

    /// @dev Reserve preservation/growth violations are BadConfig of the account, not grammar: V with two non-zero, a move, a removal,
    /// duplicates in W, no growth (W == V) are all accepted by the element grammar.
    function test_F10_R1c_reserveTail_semanticViolationsAccepted() public {
        Rng memory r = Rng(keccak256("seed.reserve.r1c"));
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        bytes32 c = keccak256("c");
        EPqOpening[5] memory vs;
        bytes32[4][5] memory ws;
        vs[0] = EPqOpening(1, [a, b, bytes32(0), bytes32(0)]); // m(V) = 2
        ws[0] = [a, b, c, bytes32(0)];
        vs[1] = EPqOpening(1, [a, bytes32(0), bytes32(0), bytes32(0)]); // move
        ws[1] = [bytes32(0), a, bytes32(0), bytes32(0)];
        vs[2] = EPqOpening(1, [a, bytes32(0), bytes32(0), bytes32(0)]); // removal
        ws[2] = [bytes32(0), bytes32(0), bytes32(0), bytes32(0)];
        vs[3] = EPqOpening(0, [bytes32(0), bytes32(0), bytes32(0), bytes32(0)]); // duplicates in W
        ws[3] = [c, c, bytes32(0), bytes32(0)];
        vs[4] = EPqOpening(2, [a, bytes32(0), bytes32(0), bytes32(0)]); // no growth
        ws[4] = [a, bytes32(0), bytes32(0), bytes32(0)];
        for (uint256 i = 0; i < 5; i++) {
            EPqSig[] memory ps = GlauxGen.proofsForMask(r, GlauxRef.reserveMask(vs[i].keyIds, ws[i]));
            _checkTail(_parseTail(0, GlauxEncoder.reserveTail(vs[i], ws[i], ps)), vs[i], ws[i], ps, 0);
        }
    }

    // ================================================================== updateBlock op 4 (LibHarness)

    function _parseBlock(uint32 off, bytes memory input) internal returns (UpdateBlockOut memory) {
        return abi.decode(rawOk(rawCallAt(HTAG_UPDATE_BLOCK, off, input)), (UpdateBlockOut));
    }

    /// @dev Interface 12.5: pqRoot = the oldPqRoot of the head; newKeyIds = W; end = end of the whole block; the
    /// PqOpeningOld and the proofs are observed through reserveTail at offset sig1.end + 98 of the same input.
    function _checkOp4(UpdateBlockOut memory o, EUpdate memory u, uint32 off, bytes memory input) internal {
        checkOpening(o.opening, u.opening, off);
        uint256 p = off + GlauxEncoder.opening(u.opening).length;
        checkSig(o.sig0, u.sig0, p);
        p += GlauxEncoder.curveSig(u.sig0).length;
        checkSig(o.sig1, u.sig1, p);
        assertEq(o.op, 4, "op");
        assertEq(o.index, 0, "index");
        assertEq(o.pqRoot, u.pqRoot, "pqRoot = oldPqRoot of the head");
        assertEq(o.oldSalt, u.oldSalt, "oldSalt");
        assertEq(o.newSalt, u.newSalt, "newSalt");
        assertEq(o.newKind, 0, "newKind");
        assertEq(o.newKey.length, 0, "newKey");
        checkZeroSig(o.newSig);
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.newKeyIds[j], u.newKeyIds[j], "newKeyIds = W");
        }
        assertEq(o.end, off + GlauxEncoder.updateBlock(u).length, "end includes the proofs");
        uint256 headEnd = o.sig1.end + 98;
        assertEq(headEnd, off + GlauxEncoder.updateHead(u).length, "head end");
        ReserveTailOut memory t = _parseTail(uint32(headEnd), input);
        _checkTail(t, u.oldPq, u.newKeyIds, u.reserveProofs, headEnd);
        assertEq(t.end, o.end, "reserveTail end = block end");
    }

    function test_F10_r1097_updateBlockOp4_patternsWithProofs() public {
        bytes32 seed = keccak256("seed.reserve.ub");
        for (uint256 vMask = 0; vMask < 16; vMask++) {
            for (uint256 wMask = 0; wMask < 16; wMask++) {
                seed = this.checkUpdateBlockOp4Pattern(seed, vMask, wMask);
            }
        }
    }

    function checkUpdateBlockOp4Pattern(bytes32 seed, uint256 vMask, uint256 wMask) external returns (bytes32) {
        require(msg.sender == address(this), "internal only");
        Rng memory r = Rng(seed);
        EUpdate memory u = _op4(r, uint8(3 + (vMask + wMask) % 2), vMask, wMask, vMask % 2 == 0 ? 0xf : 0);
        bytes memory input = GlauxEncoder.updateBlock(u);
        _checkOp4(_parseBlock(0, input), u, 0, input);
        return r.s;
    }

    function test_F10_r1097_updateBlockOp4_offsets1_37() public {
        Rng memory r = Rng(keccak256("seed.reserve.ub.off"));
        uint32[2] memory offs = [uint32(1), 37];
        for (uint256 i = 0; i < 2; i++) {
            EUpdate memory u = _op4(r, 4, 0x1, 0x7, 0xf);
            bytes memory input = padded(offs[i], GlauxEncoder.updateBlock(u));
            _checkOp4(_parseBlock(offs[i], input), u, offs[i], input);
        }
    }

    /// @dev Truncation at every byte of the 260-byte tail head (mask 0) and at the proof boundaries +-1 (mask 3).
    function test_F10_updateBlockOp4_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.ub.trunc"));
        EUpdate memory u = _op4(r, 3, 0x3, 0x3, 0xf);
        bytes memory data = rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(u));
        uint256 headEnd = 8 + GlauxEncoder.updateHead(u).length;
        expectPrefixesRevert(data, headEnd, errBadEncoding());
        u = _op4(r, 4, 0, 0x3, 0);
        data = rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(u));
        headEnd = 8 + GlauxEncoder.updateHead(u).length;
        for (uint256 len = headEnd; len < headEnd + HEAD + 1; len++) {
            Expect.expectRevertExactPrefix(address(h), data, len, errBadEncoding());
        }
        for (uint256 k = 0; k < 2; k++) {
            uint256 st = headEnd + HEAD + k * PQ_SIG_BYTES;
            uint256[4] memory starts = [st, st + 1, st + 33, st + PQ_SIG_BYTES - 1];
            for (uint256 b = 0; b < 4; b++) {
                for (uint256 d = 0; d < 3; d++) {
                    uint256 len = starts[b] + d - 1;
                    if (len >= data.length) continue;
                    Expect.expectRevertExactPrefix(address(h), data, len, errBadEncoding());
                }
            }
        }
    }

    /// @dev Proof index swapped between two positions inside an op-4 block (field: index bytes) -> BadEncoding.
    function test_IR1T08_updateBlockOp4_proofIndexSwapped_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.ub.swap"));
        EUpdate memory u = _op4(r, 3, 0, 0x6, 0);
        (u.reserveProofs[0].index, u.reserveProofs[1].index) = (u.reserveProofs[1].index, u.reserveProofs[0].index);
        expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(u)), errBadEncoding());
    }

    /// @dev update index: op 4 with index != 0 (field: index) -> BadEncoding, also with a complete reserve tail and proofs.
    function test_F10_updateBlockOp4_indexNonZero_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.ub.index"));
        EUpdate memory u = _op4(r, 4, 0, 0x5, 0);
        uint8[4] memory bad = [uint8(1), 2, 3, 255];
        for (uint256 i = 0; i < 4; i++) {
            u.index = bad[i];
            expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(u)), errBadEncoding());
            expectErr(abi.encodePacked(HTAG_OP, GlauxEncoder.opConfig(u)), errBadEncoding());
        }
    }

    /// @dev Spec §5.6: the previous INIT_RESERVE tail (newKeyIds only) is no longer a valid tail, through
    /// `op` with SEL_CONFIG and through `updateBlock`, for every generated block of that shape.
    function test_r1120_oldTailNewKeyIdsOnly_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.oldtail"));
        for (uint256 i = 0; i < 24; i++) {
            EUpdate memory u = GlauxGen.makeUpdate(r, 4, uint8(3 + i % 2), 0, 0);
            u.newKeyIds = [GlauxGen.word(r), GlauxGen.word(r), GlauxGen.word(r), GlauxGen.zeroTailWord(r)];
            bytes memory oldBlock = GlauxEncoder.updateBlockOldTail(u);
            expectErr(abi.encodePacked(HTAG_OP, GlauxEncoder.CONFIG, oldBlock), errBadEncoding());
            expectErr(rawCall(HTAG_UPDATE_BLOCK, oldBlock), errBadEncoding());
        }
    }

    // ================================================================== operations with op-4 blocks

    function _opOk(bytes memory operation) internal {
        OpOut memory o = abi.decode(rawOk(abi.encodePacked(HTAG_OP, operation)), (OpOut));
        assertEq(o.selector, bytes4(operation), "op selector");
        assertEq(o.end, operation.length, "op end");
    }

    function _opErr(bytes memory operation) internal {
        expectErr(abi.encodePacked(HTAG_OP, operation), errBadEncoding());
    }

    function test_F10_op_configOp4WithProofs() public {
        Rng memory r = Rng(keccak256("seed.reserve.op.config"));
        for (uint256 wMask = 0; wMask < 16; wMask++) {
            _opOk(GlauxEncoder.opConfig(_op4(r, uint8(3 + wMask % 2), 0x1, wMask, 0xf)));
        }
    }

    /// @dev Reserve proof grammar at operation level: a missing proof, an extra proof and one extra byte -> BadEncoding (the
    /// operation consumes exactly calldatasize).
    function test_IR1T08_op_configOp4_missingExtraProof_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.reserve.op.extra"));
        EUpdate memory u = _op4(r, 3, 0, 0x3, 0);
        bytes memory op = GlauxEncoder.opConfig(u);
        _opErr(GlauxEncoder.prefix(op, op.length - PQ_SIG_BYTES));
        _opErr(bytes.concat(op, GlauxEncoder.pqSig(GlauxGen.pqProof(r, 3))));
        _opErr(bytes.concat(op, hex"00"));
        _opOk(op);
    }

    function test_F10_op_updateSpendOp4WithProofs() public {
        Rng memory r = Rng(keccak256("seed.reserve.op.us"));
        EUpdate[] memory blocks = new EUpdate[](2);
        blocks[0] = _op4(r, 3, 0, 0x5, 0);
        blocks[1] = GlauxGen.makeUpdate(r, 1, 3, 1, 2);
        EUpdate memory s = GlauxGen.makeUpdate(r, 3, 4, 3, 0);
        bytes memory body = GlauxEncoder.spendBody(1_700_000_000, s.opening, s.sig0, s.sig1, GlauxGen.makeCalls(r, 1));
        bytes memory op = GlauxEncoder.opUpdateSpend(blocks, body);
        _opOk(op);
        // The proof list of the first block one proof short: the second block is read from inside the proofs.
        blocks[0].reserveProofs = GlauxGen.proofsForMask(r, 0x1);
        _opErr(GlauxEncoder.opUpdateSpend(blocks, body));
    }
}
