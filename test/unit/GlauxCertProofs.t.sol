// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    ExtHarnessTest,
    GlauxEncoder,
    GlauxRef,
    GlauxGen,
    EUpdate,
    EHashOpening,
    EPqOpening,
    EPqSig,
    ECert,
    ECall,
    EOpening,
    ESig,
    Rng
} from "../lib/GlauxEncoder.sol";
import {Expect} from "../lib/Expect.sol";
import {PqPairOut, OpOut} from "../harness/ILibHarness.sol";
import {CertificateOut} from "../harness/ILibHarnessExt.sol";
import {HTAG_CERTIFICATE, HTAG_OP, HTAG_OP_MODE_PQ} from "../harness/HarnessTags.sol";

/// @notice Certificates with NewKeyProofs (T3 S4-3 grammar part, proof count): `CertOpening || newKeyId x 4 || PqPair ||
/// NewKeyProofs`, through the raw `certificate` tag of LibHarnessExt and the `op` / `opModePq` tags for SEL_PQ_CERT
/// and the certificates in front of SEL_MIGRA.
/// @dev Spec lines (`rNNNN` = line NNNN of the spec): SEL_PQ_CERT r.1136, SEL_MIGRA r.1137, NewKeyProofs r.1107,
/// pqCert r.2052-2093 (proofs r.2065-2066, r.2084-2088). newMask = newKeyMask(opening keyIds, W): a fingerprint that
/// only moves, or stays, carries no proof. `a < b`, distinct fingerprints and keccak256(pk) == keyId are not grammar.
/// Proof bytes follow the proof layout of the codec.
contract GlauxCertProofsTest is ExtHarnessTest {
    uint256 internal constant PAIR = 15778;

    /// @dev A certificate and the decoded opening it carries. `modePq` selects the PqOpening, else the HashOpening.
    struct Case {
        bool modePq;
        EHashOpening ho;
        EPqOpening po;
        ECert c;
    }

    function _pair(Rng memory r) internal pure returns (EPqSig memory a, EPqSig memory b) {
        a = GlauxGen.makePqSig(r, 1);
        b = GlauxGen.makePqSig(r, 3);
    }

    function _keyIds(Case memory k) internal pure returns (bytes32[4] memory) {
        return k.modePq ? k.po.keyIds : k.ho.keyIds;
    }

    /// @dev A certificate over the opening vector `v` (epoch `epoch`) with newKeyIds `w`; its proofs follow
    /// newKeyMask(v, w).
    function _case(Rng memory r, bool modePq, uint8 n, bytes32[4] memory v, uint32 epoch, bytes32[4] memory w)
        internal
        pure
        returns (Case memory k)
    {
        k.modePq = modePq;
        if (modePq) {
            k.po.pqEpoch = epoch;
            k.po.keyIds = GlauxGen.copy4(v);
            k.c.opening = GlauxEncoder.pqOpening(k.po);
        } else {
            k.ho = GlauxGen.makeHashOpening(r, n, false, 0);
            k.ho.pqEpoch = epoch;
            k.ho.keyIds = GlauxGen.copy4(v);
            k.c.opening = GlauxEncoder.hashOpening(k.ho);
        }
        k.c.newKeyIds = GlauxGen.copy4(w);
        (k.c.a, k.c.b) = _pair(r);
        k.c.proofs = GlauxGen.proofsForMask(r, GlauxRef.newKeyMask(v, w));
    }

    /// @dev V = [a, b, c, 0] (epoch 1); W has a fresh value at every bit of `m`, and elsewhere: position 0 keeps a,
    /// position 1 takes c (a move), position 2 is null, position 3 takes b (a move).
    function _maskCase(Rng memory r, bool modePq, uint8 n, uint256 m) internal pure returns (Case memory) {
        bytes32[4] memory v = [GlauxGen.zeroTailWord(r), GlauxGen.zeroTailWord(r), GlauxGen.zeroTailWord(r), bytes32(0)];
        bytes32[4] memory keep = [v[0], v[2], bytes32(0), v[1]];
        bytes32[4] memory w;
        for (uint256 j = 0; j < 4; j++) {
            w[j] = m & (1 << j) != 0 ? GlauxGen.zeroTailWord(r) : keep[j];
        }
        return _case(r, modePq, n, v, 1, w);
    }

    function _certCall(uint32 off, bool modePq, bytes memory input) internal pure returns (bytes memory) {
        return xCallP(HTAG_CERTIFICATE, off, modePq ? 1 : 0, input);
    }

    function _parse(uint32 off, bool modePq, bytes memory input) internal returns (CertificateOut memory) {
        return abi.decode(xOk(_certCall(off, modePq, input)), (CertificateOut));
    }

    function _check(CertificateOut memory o, Case memory k, uint256 start) internal pure {
        assertEq(o.modePq, k.modePq, "modePq");
        uint256 p = start + k.c.opening.length;
        if (k.modePq) {
            checkPqOpeningOut(o.pqOpening, k.po, start);
            checkZeroHashOpening(o.hashOpening);
        } else {
            checkHashOpening(o.hashOpening, k.ho, start);
            checkZeroPqOpening(o.pqOpening);
        }
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.newKeyIds[j], k.c.newKeyIds[j], "newKeyIds");
        }
        p += 128;
        _checkPair(o.pair, k.c.a, k.c.b, p);
        p += PAIR;
        assertEq(o.newMask, GlauxRef.newKeyMask(_keyIds(k), k.c.newKeyIds), "newMask");
        p = checkPqSigs(o.proofs, k.c.proofs, p);
        assertEq(o.end, p, "end");
        assertEq(o.end, start + GlauxEncoder.cert(k.c).length, "end (encoded length)");
    }

    function _checkPair(PqPairOut memory o, EPqSig memory a, EPqSig memory b, uint256 start) internal pure {
        checkPqSig(o.a, a, start);
        checkPqSig(o.b, b, start + PQ_SIG_BYTES);
        assertEq(o.end, start + PAIR, "pair.end");
    }

    // ================================================================== certificate element

    /// @dev T3 S4-3: modePq 0 and 1, every newMask 0..15, with preserved keys and moves (no proof) beside the new ones.
    function test_T3_r2065_certificate_everyNewMaskBothModes() public {
        Rng memory r = Rng(keccak256("seed.cert.masks"));
        for (uint256 mode = 0; mode < 2; mode++) {
            for (uint256 m = 0; m < 16; m++) {
                Case memory k = _maskCase(r, mode == 1, uint8(3 + m % 2), m);
                assertEq(GlauxRef.newKeyMask(_keyIds(k), k.c.newKeyIds), m, "fixture mask");
                _check(_parse(0, mode == 1, GlauxEncoder.cert(k.c)), k, 0);
            }
        }
    }

    /// @dev r.2066: a fingerprint that only changes position carries no proof; a zero opening vector makes every
    /// non-zero W position new.
    function test_T3_r2066_certificate_movesOnlyAndZeroOpening() public {
        Rng memory r = Rng(keccak256("seed.cert.moves"));
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        for (uint256 mode = 0; mode < 2; mode++) {
            Case memory k = _case(r, mode == 1, 4, [a, b, bytes32(0), bytes32(0)], 3, [bytes32(0), a, b, a]);
            assertEq(k.c.proofs.length, 0);
            _check(_parse(0, mode == 1, GlauxEncoder.cert(k.c)), k, 0);
            bytes32[4] memory zero;
            k = _case(r, mode == 1, 3, zero, 0, [a, bytes32(0), b, b]);
            assertEq(k.c.proofs.length, 3);
            _check(_parse(0, mode == 1, GlauxEncoder.cert(k.c)), k, 0);
        }
    }

    function test_T3_certificate_offsets0_1_37() public {
        Rng memory r = Rng(keccak256("seed.cert.off"));
        uint32[3] memory offs = [uint32(0), 1, 37];
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 mode = 0; mode < 2; mode++) {
                Case memory k = _maskCase(r, mode == 1, 4, 0x9);
                _check(_parse(offs[i], mode == 1, padded(offs[i], GlauxEncoder.cert(k.c))), k, offs[i]);
            }
        }
    }

    /// @dev T3 S4-3: one proof missing (the list ends one proof early) -> BadEncoding.
    function test_T3_certificate_proofMissing_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.missing"));
        for (uint256 mode = 0; mode < 2; mode++) {
            for (uint256 m = 1; m < 16; m += 2) {
                Case memory k = _maskCase(r, mode == 1, 3, m);
                bytes memory data = _certCall(0, mode == 1, GlauxEncoder.cert(k.c));
                Expect.expectRevertExactPrefix(address(x), data, data.length - PQ_SIG_BYTES, errBadEncoding());
            }
        }
    }

    /// @dev T3 S4-3: proofs out of order (decreasing) and a wrong index (each other value, 4 and 255) -> BadEncoding.
    function test_T3_certificate_proofOutOfOrderOrWrongIndex_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.order"));
        for (uint256 mode = 0; mode < 2; mode++) {
            Case memory k = _maskCase(r, mode == 1, 4, 0x6);
            (k.c.proofs[0], k.c.proofs[1]) = (k.c.proofs[1], k.c.proofs[0]);
            xErr(_certCall(0, mode == 1, GlauxEncoder.cert(k.c)), errBadEncoding());
            (k.c.proofs[0], k.c.proofs[1]) = (k.c.proofs[1], k.c.proofs[0]);
            uint8[5] memory vals = [uint8(0), 3, 2, 4, 255];
            for (uint256 t = 0; t < 5; t++) {
                uint8 orig = k.c.proofs[0].index;
                if (vals[t] == orig) continue;
                k.c.proofs[0].index = vals[t];
                xErr(_certCall(0, mode == 1, GlauxEncoder.cert(k.c)), errBadEncoding());
                k.c.proofs[0].index = orig;
            }
        }
    }

    /// @dev T3 S4-3: a proof for a moved key's position. Position 0 moves (W[0] = V[1]), position 1 is new: a proof
    /// with index 0 in front is an index mismatch; a proof with index 0 after the required one is extra bytes (op).
    function test_T3_certificate_proofForMovedKey_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.moved"));
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        Case memory k =
            _case(r, true, 3, [a, b, bytes32(0), bytes32(0)], 1, [b, keccak256("n"), bytes32(0), bytes32(0)]);
        assertEq(k.c.proofs.length, 1);
        EPqSig memory moved = GlauxGen.pqProof(r, 0);
        EPqSig[] memory front = new EPqSig[](2);
        front[0] = moved;
        front[1] = k.c.proofs[0];
        EPqSig[] memory required = k.c.proofs;
        k.c.proofs = front;
        xErr(_certCall(0, true, GlauxEncoder.cert(k.c)), errBadEncoding());
        // After the required proof: element level ends before it; op level rejects the extra bytes.
        EPqSig[] memory back = new EPqSig[](2);
        back[0] = required[0];
        back[1] = moved;
        k.c.proofs = back;
        ECert[] memory one = new ECert[](1);
        one[0] = k.c;
        expectErr(abi.encodePacked(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one)), errBadEncoding());
        k.c.proofs = required;
        bytes memory exact = GlauxEncoder.cert(k.c);
        CertificateOut memory o = _parse(0, true, bytes.concat(exact, GlauxEncoder.pqSig(moved)));
        assertEq(o.end, exact.length, "end before the extra proof");
    }

    /// @dev T3 S4-3: a proof with the index of a fingerprint already in the old vector, or of a null position.
    function test_T3_certificate_proofForOldOrNullPosition_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.oldnull"));
        Case memory k = _maskCase(r, false, 3, 0x2); // position 1 new; 0 kept, 2 null, 3 moved
        assertEq(k.c.proofs.length, 1);
        uint8[3] memory wrong = [uint8(0), 2, 3];
        for (uint256 t = 0; t < 3; t++) {
            k.c.proofs[0].index = wrong[t];
            xErr(_certCall(0, false, GlauxEncoder.cert(k.c)), errBadEncoding());
        }
    }

    /// @dev Truncation at every byte of the certificate head (CertOpening || newKeyIds), and at the field boundaries
    /// +-1 of the PqPair and of every proof (field boundaries +-1 on the PQ parts of a codec test).
    function test_T3_certificate_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.trunc"));
        for (uint256 mode = 0; mode < 2; mode++) {
            Case memory k = _maskCase(r, mode == 1, 3, 0x5);
            bytes memory data = _certCall(0, mode == 1, GlauxEncoder.cert(k.c));
            uint256 headEnd = 9 + k.c.opening.length + 128;
            xPrefixesErr(data, 9, headEnd + 1, errBadEncoding());
            for (uint256 s = 0; s < 4; s++) {
                uint256 st = headEnd + s * PQ_SIG_BYTES;
                uint256[4] memory starts = [st, st + 1, st + 33, st + PQ_SIG_BYTES - 1];
                for (uint256 b = 0; b < 4; b++) {
                    for (uint256 d = 0; d < 3; d++) {
                        uint256 len = starts[b] + d - 1;
                        if (len >= data.length) continue;
                        xPrefixErr(data, len, errBadEncoding());
                    }
                }
            }
        }
    }

    /// @dev Parameter rule: modePq outside {0, 1} -> BadEncoding.
    function test_T3_certificate_modePqParameterOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.param"));
        Case memory k = _maskCase(r, true, 3, 0);
        bytes memory enc = GlauxEncoder.cert(k.c);
        uint8[3] memory bad = [uint8(2), 0x10, 255];
        for (uint256 i = 0; i < 3; i++) {
            xErr(xCallP(HTAG_CERTIFICATE, 0, bad[i], enc), errBadEncoding());
        }
    }

    /// @dev CertOpening per mode: each layout fails under the other mode parameter.
    function test_PQCERT_certificate_openingPerMode_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.mode"));
        Case memory on = _maskCase(r, true, 3, 0x1);
        xErr(_certCall(0, false, GlauxEncoder.cert(on.c)), errBadEncoding());
        Case memory off = _maskCase(r, false, 3, 0x1);
        xErr(_certCall(0, true, GlauxEncoder.cert(off.c)), errBadEncoding());
    }

    // ================================================================== SEL_PQ_CERT and SEL_MIGRA

    function _opOk(bytes4 tag, bytes memory operation) internal {
        OpOut memory o = abi.decode(rawOk(abi.encodePacked(tag, operation)), (OpOut));
        assertEq(o.selector, bytes4(operation), "op selector");
        assertEq(o.end, operation.length, "op end");
    }

    function _opErr(bytes4 tag, bytes memory operation) internal {
        expectErr(abi.encodePacked(tag, operation), errBadEncoding());
    }

    function _certs(Rng memory r, bool modePq, uint256 k, uint256 m) internal pure returns (ECert[] memory cs) {
        cs = new ECert[](k);
        for (uint256 i = 0; i < k; i++) {
            cs[i] = _maskCase(r, modePq, uint8(3 + i % 2), (m + i) % 16).c;
        }
    }

    function _migra(Rng memory r, ECert[] memory cs) internal pure returns (bytes memory) {
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        return GlauxEncoder.opMigra(cs, GlauxGen.makePqOpening(r, 0x3, 2), address(0x1234), keccak256("m"), a, b);
    }

    /// @dev proof count unchanged: SEL_PQ_CERT k in 1..4 accepted with proofs in both modes; SEL_MIGRA k in 0..4.
    function test_F15_T3_op_pqCertAndMigra_kRangesWithProofs() public {
        Rng memory r = Rng(keccak256("seed.cert.op.k"));
        for (uint256 k = 1; k <= 4; k++) {
            _opOk(HTAG_OP, GlauxEncoder.opPqCert(_certs(r, false, k, 4 * k + 1)));
            _opOk(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(_certs(r, true, k, 4 * k + 2)));
        }
        for (uint256 k = 0; k <= 4; k++) {
            bytes memory op = _migra(r, _certs(r, true, k, 3 * k + 1));
            _opOk(HTAG_OP, op);
            _opOk(HTAG_OP_MODE_PQ, op);
        }
    }

    /// @dev proof count: k = 0 or 5 for SEL_PQ_CERT and k = 5 for SEL_MIGRA, with complete proof-bearing payloads.
    function test_F15_op_kOutOfRangeWithProofs_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.op.kbad"));
        _opErr(HTAG_OP, GlauxEncoder.opPqCert(_certs(r, false, 5, 3)));
        _opErr(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(_certs(r, true, 5, 7)));
        bytes memory one = GlauxEncoder.opPqCert(_certs(r, false, 1, 5));
        _opErr(HTAG_OP, GlauxEncoder.withByte(one, 4, 0));
        _opErr(HTAG_OP, _migra(r, _certs(r, true, 5, 1)));
        _opErr(HTAG_OP_MODE_PQ, _migra(r, _certs(r, true, 5, 1)));
    }

    /// @dev T3 S4-3 at operation level: missing, extra, out-of-order and wrong-index proofs -> BadEncoding, for
    /// SEL_PQ_CERT (both modes) and for the certificate in front of SEL_MIGRA.
    function test_T3_op_pqCertAndMigra_proofDefects_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.op.defects"));
        for (uint256 path = 0; path < 3; path++) {
            bool modePq = path != 0;
            ECert[] memory one = new ECert[](1);
            one[0] = _maskCase(r, modePq, 4, 0xa).c;
            EPqSig[] memory good = one[0].proofs;
            // Missing: the second proof removed.
            EPqSig[] memory less = new EPqSig[](1);
            less[0] = good[0];
            one[0].proofs = less;
            _pathErr(r, path, one);
            // Extra: a proof for position 2 appended (also a duplicate-shaped tail).
            EPqSig[] memory more = new EPqSig[](3);
            (more[0], more[1], more[2]) = (good[0], good[1], GlauxGen.pqProof(r, 2));
            one[0].proofs = more;
            _pathErr(r, path, one);
            // Out of order.
            EPqSig[] memory swapped = new EPqSig[](2);
            (swapped[0], swapped[1]) = (good[1], good[0]);
            one[0].proofs = swapped;
            _pathErr(r, path, one);
            // Wrong index on the first proof.
            one[0].proofs = good;
            good[0].index = 0;
            _pathErr(r, path, one);
            good[0].index = 1;
            _pathOk(r, path, one);
        }
    }

    /// @dev path 0: SEL_PQ_CERT mode off; 1: SEL_PQ_CERT mode on; 2: SEL_MIGRA (always PqOpening).
    function _pathErr(Rng memory r, uint256 path, ECert[] memory one) internal {
        if (path == 0) _opErr(HTAG_OP, GlauxEncoder.opPqCert(one));
        else if (path == 1) _opErr(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one));
        else _opErr(HTAG_OP, _migra(r, one));
    }

    function _pathOk(Rng memory r, uint256 path, ECert[] memory one) internal {
        if (path == 0) _opOk(HTAG_OP, GlauxEncoder.opPqCert(one));
        else if (path == 1) _opOk(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one));
        else _opOk(HTAG_OP, _migra(r, one));
    }

    /// @dev Truncation of SEL_PQ_CERT (mode on) at every byte of the certificate head and at the proof boundaries +-1.
    function test_T3_op_pqCert_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.cert.op.trunc"));
        ECert[] memory one = _certs(r, true, 1, 0x3);
        bytes memory data = abi.encodePacked(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one));
        uint256 headEnd = 4 + 5 + one[0].opening.length + 128;
        for (uint256 len = 9; len <= headEnd; len++) {
            Expect.expectRevertExactPrefix(address(h), data, len, errBadEncoding());
        }
        for (uint256 s = 0; s < 4; s++) {
            uint256 st = headEnd + s * PQ_SIG_BYTES;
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

    /// @dev opModePq equals op for every selector except SEL_PQ_CERT, on the new shapes (birth, op-4 block with
    /// proofs, MIGRA certificates with proofs).
    function test_PQCERT_opModePq_equalsOpForEveryOtherSelector_newShapes() public {
        Rng memory r = Rng(keccak256("seed.cert.op.equal"));
        bytes[] memory ops = new bytes[](4);
        ops[0] = GlauxEncoder.opInit(GlauxGen.makeBirth(r, 3, [uint8(2), 1, 3, 0], 0xf));
        EUpdate memory u = GlauxGen.makeUpdate(r, 4, 3, 0, 0);
        (u.oldPq, u.newKeyIds, u.reserveProofs) = GlauxGen.reserveCase(r, 0x1, 0x7, 0xf, 1);
        ops[1] = GlauxEncoder.opConfig(u);
        ops[2] = _migra(r, _certs(r, true, 2, 0x5));
        EUpdate[] memory blocks = new EUpdate[](1);
        blocks[0] = u;
        EOpening memory o = GlauxGen.randomOpening(r);
        ESig memory s0 = GlauxGen.sig(r, o.kind0);
        ESig memory s1 = GlauxGen.sig(r, o.kind1);
        ECall[] memory cs = GlauxGen.makeCalls(r, 1);
        ops[3] = GlauxEncoder.opUpdateSpend(blocks, GlauxEncoder.spendBody(1_700_000_000, o, s0, s1, cs));
        for (uint256 i = 0; i < ops.length; i++) {
            bytes memory a = rawOk(abi.encodePacked(HTAG_OP, ops[i]));
            bytes memory b = rawOk(abi.encodePacked(HTAG_OP_MODE_PQ, ops[i]));
            assertEq(a, b, "op and opModePq differ");
            assertEq(abi.decode(a, (OpOut)).end, ops[i].length, "op end");
            _opErr(HTAG_OP, bytes.concat(ops[i], hex"00"));
            _opErr(HTAG_OP_MODE_PQ, bytes.concat(ops[i], hex"00"));
        }
    }
}
