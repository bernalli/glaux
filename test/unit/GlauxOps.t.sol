// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    HarnessTest,
    GlauxEncoder,
    GlauxGen,
    EOpening,
    ESig,
    ECall,
    EUpdate,
    EHashOpening,
    EBirth,
    Rng
} from "../lib/GlauxEncoder.sol";
import {ILibHarness, OpOut, SigBodyOut, Exec4337Out} from "../harness/ILibHarness.sol";
import {HTAG_OP} from "../harness/HarnessTags.sol";

/// @notice Plan D.3 at operation level: the `op` raw entry (spec 5.6 operations, end == calldatasize) and the
/// embedded ABI slices of ERC-4337 / ERC-1271 (limit = slice end, R1 with non-zero bytes after the slice).
/// @dev The `op` raw call is `tag(4) || operation calldata` (base 4); `OpOut.end` and the nested ends of the
/// embedded outputs are relative to the operation calldata or to the slice start.
contract GlauxOpsTest is HarnessTest {
    uint256 internal constant OP_BASE = 4;
    uint8 internal constant REPLACE = 1;
    uint8 internal constant ADD = 2;
    uint8 internal constant REMOVE = 3;
    uint8 internal constant INIT_RESERVE = 4;

    // ------------------------------------------------------------------ fixtures

    struct Spend {
        uint40 vu;
        EOpening o;
        ESig s0;
        ESig s1;
        ECall[] cs;
    }

    function _spend(Rng memory r, uint256 count) internal pure returns (Spend memory s) {
        s.vu = uint40(1_700_000_000 + GlauxGen.next(r) % 1000);
        s.o = GlauxGen.randomOpening(r);
        s.s0 = GlauxGen.sig(r, s.o.kind0);
        s.s1 = GlauxGen.sig(r, s.o.kind1);
        s.cs = GlauxGen.makeCalls(r, count);
    }

    function _spendWithKinds(Rng memory r, uint8 n, uint8 k0, uint8 k1) internal pure returns (Spend memory s) {
        s.vu = 1_700_000_000;
        s.o = GlauxGen.makeOpening(r, n, 0, n - 1, k0, k1);
        s.s0 = GlauxGen.sig(r, k0);
        s.s1 = GlauxGen.sig(r, k1);
        s.cs = GlauxGen.makeCalls(r, 2);
    }

    function _spendOp(Spend memory s) internal pure returns (bytes memory) {
        return GlauxEncoder.opSpend(s.vu, s.o, s.s0, s.s1, s.cs);
    }

    function _spendBody(Spend memory s) internal pure returns (bytes memory) {
        return GlauxEncoder.spendBody(s.vu, s.o, s.s0, s.s1, s.cs);
    }

    function _sigBody(Spend memory s) internal pure returns (bytes memory) {
        return GlauxEncoder.sigBody(s.vu, s.o, s.s0, s.s1);
    }

    function _block(Rng memory r, uint8 op, uint8 n) internal pure returns (EUpdate memory) {
        uint8 index = op == REPLACE ? uint8(GlauxGen.next(r) % n) : (op == INIT_RESERVE ? 0 : 3);
        return GlauxGen.makeUpdate(r, op, n, index, uint8(1 + GlauxGen.next(r) % 4));
    }

    function _opCall(bytes memory operation) internal pure returns (bytes memory) {
        return abi.encodePacked(HTAG_OP, operation);
    }

    function _opOk(bytes memory operation) internal {
        OpOut memory o = abi.decode(rawOk(_opCall(operation)), (OpOut));
        assertEq(o.selector, bytes4(operation), "op selector");
        assertEq(o.end, operation.length, "op end");
    }

    function _opErr(bytes memory operation) internal {
        expectErr(_opCall(operation), errBadEncoding());
    }

    /// @dev Every strict prefix that keeps the 4-byte selector (body truncated at every byte).
    function _opTruncations(bytes memory operation) internal {
        expectPrefixesRevert(_opCall(operation), OP_BASE + 4, errBadEncoding());
    }

    // ================================================================== SEL_SPEND

    function test_F01_op_spend_valid() public {
        Rng memory r = Rng(keccak256("seed.op.spend"));
        for (uint256 i = 0; i < 16; i++) {
            _opOk(_spendOp(_spend(r, i % 4)));
        }
        for (uint8 k0 = 1; k0 <= 4; k0++) {
            for (uint8 k1 = 1; k1 <= 4; k1++) {
                _opOk(_spendOp(_spendWithKinds(r, k0 % 2 == 0 ? 3 : 4, k0, k1)));
            }
        }
    }

    function test_F01_op_spend_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.trunc"));
        _opTruncations(_spendOp(_spendWithKinds(r, 4, 2, 1)));
        _opTruncations(_spendOp(_spendWithKinds(r, 3, 3, 2)));
        _opTruncations(_spendOp(_spend(r, 0)));
    }

    function test_F02_op_spend_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.extra"));
        for (uint256 i = 0; i < 4; i++) {
            bytes memory op = _spendOp(_spend(r, i));
            _opErr(bytes.concat(op, hex"00"));
            _opErr(bytes.concat(op, hex"ff"));
        }
    }

    /// @dev expiry: validUntil is read with its bounds only; 0 is the separate Expired check, not grammar.
    function test_F09_op_spend_validUntilZero_grammarAccepts() public {
        Rng memory r = Rng(keccak256("seed.op.spend.vu0"));
        Spend memory s = _spend(r, 1);
        s.vu = 0;
        _opOk(_spendOp(s));
    }

    function test_F08_op_spend_countWrong_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.count"));
        Spend memory s = _spend(r, 3);
        bytes memory op = _spendOp(s);
        uint256 p = op.length - GlauxEncoder.calls(s.cs).length; // offset of count
        _opErr(GlauxEncoder.withByte(op, p, 2)); // fewer than present
        _opErr(GlauxEncoder.withByte(op, p, 0));
        _opErr(GlauxEncoder.withByte(op, p, 4)); // more than present
    }

    function test_F03_F05_op_spend_openingMutations_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.opening"));
        Spend memory s = _spendWithKinds(r, 3, 1, 3);
        bytes memory op = _spendOp(s);
        uint256 hdrAt = 4 + 5;
        for (uint8 bit = 5; bit < 8; bit++) {
            _opErr(GlauxEncoder.withByte(op, hdrAt, uint8(op[hdrAt]) | uint8(1 << bit)));
        }
        // i0 == i1 and i0 > i1 in the hdr byte.
        _opErr(GlauxEncoder.withByte(op, hdrAt, uint8(GlauxEncoder.hdrByte(3, 2, 2))));
        _opErr(GlauxEncoder.withByte(op, hdrAt, uint8(GlauxEncoder.hdrByte(3, 2, 0))));
        // kind of the key at i0 (first byte after hdr, since i0 = 0).
        _opErr(GlauxEncoder.withByte(op, hdrAt + 1, 0));
        _opErr(GlauxEncoder.withByte(op, hdrAt + 1, 5));
        _opErr(GlauxEncoder.withByte(op, hdrAt + 1, 0xff));
    }

    function test_F14_op_spend_webauthnBounds() public {
        Rng memory r = Rng(keccak256("seed.op.spend.webauthn"));
        Spend memory s = _spendWithKinds(r, 4, 2, 2);
        s.s0 = GlauxGen.webauthnSig(r, 36, 5);
        _opErr(_spendOp(s));
        s.s0 = GlauxGen.webauthnSig(r, 37, 1966);
        s.s1 = GlauxGen.webauthnSig(r, 255, 1965);
        _opOk(_spendOp(s));
        s.s1 = GlauxGen.webauthnSig(r, 255, 1967);
        _opErr(_spendOp(s));
    }

    function test_F06_F07_op_spend_callMutations_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.calls"));
        Spend memory s = _spendWithKinds(r, 3, 1, 1);
        address to = address(0x1111111111111111111111111111111111111111);
        bytes memory head = abi.encodePacked(GlauxEncoder.SPEND, GlauxEncoder.sigBody(s.vu, s.o, s.s0, s.s1));
        _opErr(abi.encodePacked(head, uint8(1), to, uint8(33), hex"01", bytes32(0), uint32(1_000_000), uint24(0)));
        _opErr(abi.encodePacked(head, uint8(1), to, uint8(1), hex"00", uint32(1_000_000), uint24(0)));
        _opErr(abi.encodePacked(head, uint8(1), to, uint8(2), hex"0001", uint32(1_000_000), uint24(0)));
        _opErr(abi.encodePacked(head, uint8(1), to, uint8(0), uint32(1_000_000), uint24(3), hex"0102"));
        _opOk(abi.encodePacked(head, uint8(1), to, uint8(1), hex"01", uint32(1_000_000), uint24(2), hex"0102"));
    }

    // ================================================================== SEL_UPDATE_SPEND

    function _updateSpendOp(EUpdate[] memory blocks, Spend memory s) internal pure returns (bytes memory) {
        return GlauxEncoder.opUpdateSpend(blocks, _spendBody(s));
    }

    function test_F01_op_updateSpend_valid() public {
        Rng memory r = Rng(keccak256("seed.op.us"));
        for (uint256 k = 1; k <= 3; k++) {
            EUpdate[] memory blocks = new EUpdate[](k);
            for (uint256 i = 0; i < k; i++) {
                uint8 op = uint8(1 + (i + k) % 4);
                blocks[i] = _block(r, op, op == ADD ? 3 : 4);
            }
            _opOk(_updateSpendOp(blocks, _spend(r, k)));
        }
    }

    function test_F15_op_updateSpend_k254And255Accepted() public {
        Rng memory r = Rng(keccak256("seed.op.us.upper"));
        for (uint256 k = 254; k <= 255; k++) {
            EUpdate[] memory blocks = new EUpdate[](k);
            for (uint256 i = 0; i < k; i++) {
                blocks[i] = _block(r, REMOVE, 4);
            }
            _opOk(_updateSpendOp(blocks, _spend(r, 0)));
        }
    }

    function test_F15_op_updateSpend_kZero_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.us.k0"));
        Spend memory s = _spend(r, 1);
        // k = 0 followed directly by a valid spend body.
        _opErr(abi.encodePacked(GlauxEncoder.UPDATE_SPEND, uint8(0), _spendBody(s)));
        // k = 0 in front of one block and the spend body.
        EUpdate[] memory blocks = new EUpdate[](1);
        blocks[0] = _block(r, REPLACE, 3);
        bytes memory op = _updateSpendOp(blocks, s);
        _opErr(GlauxEncoder.withByte(op, 4, 0));
    }

    function test_F15_op_updateSpend_kWrong_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.us.kwrong"));
        Spend memory s = _spend(r, 1);
        EUpdate[] memory one = new EUpdate[](1);
        one[0] = _block(r, REMOVE, 4);
        bytes memory op = _updateSpendOp(one, s);
        _opErr(GlauxEncoder.withByte(op, 4, 2)); // k = 2 with one block
        EUpdate[] memory two = new EUpdate[](2);
        two[0] = _block(r, INIT_RESERVE, 3);
        two[1] = _block(r, ADD, 3);
        op = _updateSpendOp(two, s);
        _opErr(GlauxEncoder.withByte(op, 4, 1)); // k = 1 with two blocks
        _opOk(op);
    }

    function test_F01_op_updateSpend_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.us.trunc"));
        EUpdate[] memory two = new EUpdate[](2);
        two[0] = _block(r, REPLACE, 4);
        two[1] = _block(r, INIT_RESERVE, 3);
        _opTruncations(_updateSpendOp(two, _spend(r, 1)));
    }

    function test_F02_op_updateSpend_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.us.extra"));
        EUpdate[] memory one = new EUpdate[](1);
        one[0] = _block(r, ADD, 3);
        _opErr(bytes.concat(_updateSpendOp(one, _spend(r, 2)), hex"00"));
    }

    function test_F10_op_updateSpend_blockGrammar() public {
        Rng memory r = Rng(keccak256("seed.op.us.blockgrammar"));
        Spend memory s = _spend(r, 1);
        EUpdate[] memory one = new EUpdate[](1);
        // INIT_RESERVE index != 0 is element grammar: BadEncoding.
        one[0] = GlauxGen.makeUpdate(r, INIT_RESERVE, 4, 1, 0);
        _opErr(_updateSpendOp(one, s));
        // op out of range: BadEncoding.
        one[0] = _block(r, REMOVE, 4);
        one[0].op = 5;
        _opErr(_updateSpendOp(one, s));
        // The n-dependent index rules are not grammar of `op` (they are checkIndexRule).
        one[0] = GlauxGen.makeUpdate(r, ADD, 4, 3, 1);
        _opOk(_updateSpendOp(one, s));
        one[0] = GlauxGen.makeUpdate(r, REMOVE, 3, 3, 0);
        _opOk(_updateSpendOp(one, s));
    }

    // ================================================================== SEL_CONFIG

    function test_F01_op_config_everyOp() public {
        Rng memory r = Rng(keccak256("seed.op.config"));
        _opOk(GlauxEncoder.opConfig(_block(r, REPLACE, 3)));
        _opOk(GlauxEncoder.opConfig(_block(r, REPLACE, 4)));
        _opOk(GlauxEncoder.opConfig(_block(r, ADD, 3)));
        _opOk(GlauxEncoder.opConfig(_block(r, REMOVE, 4)));
        _opOk(GlauxEncoder.opConfig(_block(r, INIT_RESERVE, 4)));
    }

    function test_F01_op_config_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.config.trunc"));
        _opTruncations(GlauxEncoder.opConfig(_block(r, REPLACE, 4)));
        _opTruncations(GlauxEncoder.opConfig(_block(r, REMOVE, 4)));
        _opTruncations(GlauxEncoder.opConfig(_block(r, INIT_RESERVE, 3)));
    }

    function test_F02_op_config_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.config.extra"));
        _opErr(bytes.concat(GlauxEncoder.opConfig(_block(r, REMOVE, 4)), hex"00"));
        _opErr(bytes.concat(GlauxEncoder.opConfig(_block(r, INIT_RESERVE, 4)), hex"01"));
    }

    function test_F10_op_config_opOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.config.op"));
        EUpdate memory u = _block(r, REMOVE, 4);
        bytes memory op = GlauxEncoder.opConfig(u);
        uint256 p = 4 + GlauxEncoder.updateHead(u).length - 98;
        _opErr(GlauxEncoder.withByte(op, p, 0));
        _opErr(GlauxEncoder.withByte(op, p, 5));
        _opErr(GlauxEncoder.withByte(op, p, 255));
    }

    // ================================================================== SEL_INIT, SEL_PUBLISH

    /// @dev Spec 5.6 r.1141: the body of SEL_INIT is a complete BirthSegment (HashOpening || BirthCurveProofs(n) ||
    /// BirthPqProofs); SEL_PUBLISH keeps a HashOpening.
    function test_F01_op_initAndPublish_valid() public {
        Rng memory r = Rng(keccak256("seed.op.hash"));
        for (uint8 n = 3; n <= 4; n++) {
            EHashOpening memory a = GlauxGen.makeHashOpening(r, n, false, 0);
            EHashOpening memory b = GlauxGen.makeHashOpening(r, n, true, 1);
            _opOk(GlauxEncoder.opInit(GlauxGen.makeBirth(r, n, [uint8(1), 2, 3, 4], 0)));
            _opOk(GlauxEncoder.opInit(GlauxGen.makeBirth(r, n, [uint8(4), 3, 2, 1], 0x5)));
            _opOk(GlauxEncoder.opPublish(a));
            _opOk(GlauxEncoder.opPublish(b));
        }
    }

    function test_F01_op_initAndPublish_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.hash.trunc"));
        _opTruncations(GlauxEncoder.opInit(GlauxGen.minBirth(r)));
        _opTruncations(GlauxEncoder.opPublish(GlauxGen.makeHashOpening(r, 4, false, 0)));
    }

    function test_F02_op_initAndPublish_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.hash.extra"));
        _opErr(bytes.concat(GlauxEncoder.opInit(GlauxGen.makeBirth(r, 4, [uint8(2), 1, 4, 3], 0x9)), hex"00"));
        _opErr(bytes.concat(GlauxEncoder.opPublish(GlauxGen.makeHashOpening(r, 3, false, 0)), hex"00"));
    }

    /// @dev PD-06: the epoch rule of HashOpening applies to SEL_INIT (inside the BirthSegment) and SEL_PUBLISH too.
    function test_F11_PD06_op_initAndPublish_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.hash.epoch"));
        EHashOpening memory e = GlauxGen.makeHashOpening(r, 3, false, 0);
        e.pqEpoch = 1;
        _opErr(GlauxEncoder.opPublish(e));
        EBirth memory b = GlauxGen.makeBirth(r, 3, [uint8(3), 3, 3, 0], 0);
        b.opening.pqEpoch = 1; // zero vector with epoch 1
        _opErr(GlauxEncoder.opInit(b));
        e = GlauxGen.makeHashOpening(r, 4, true, 1);
        e.pqEpoch = 0;
        _opErr(GlauxEncoder.opPublish(e));
        b = GlauxGen.makeBirth(r, 4, [uint8(3), 3, 3, 3], 0x2);
        b.opening.pqEpoch = 0; // non-zero vector with epoch 0
        _opErr(GlauxEncoder.opInit(b));
    }

    function test_F11_op_initAndPublish_nOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.hash.n"));
        bytes memory op = GlauxEncoder.opInit(GlauxGen.makeBirth(r, 4, [uint8(3), 4, 1, 2], 0));
        bytes memory pub = GlauxEncoder.opPublish(GlauxGen.makeHashOpening(r, 3, false, 0));
        uint8[5] memory bad = [uint8(0), 1, 2, 5, 255];
        for (uint256 i = 0; i < 5; i++) {
            _opErr(GlauxEncoder.withByte(op, 4, bad[i]));
            _opErr(GlauxEncoder.withByte(pub, 4, bad[i]));
        }
    }

    // ================================================================== SEL_EXEC4337

    function test_F01_op_exec4337_valid() public {
        Rng memory r = Rng(keccak256("seed.op.exec"));
        for (uint256 i = 0; i < 6; i++) {
            _opOk(GlauxEncoder.opExec4337(GlauxGen.word(r), uint16(GlauxGen.next(r)), GlauxGen.makeCalls(r, i)));
        }
        _opOk(GlauxEncoder.opExec4337(bytes32(0), type(uint16).max, new ECall[](0)));
    }

    function test_F01_op_exec4337_truncation_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.exec.trunc"));
        _opTruncations(GlauxEncoder.opExec4337(GlauxGen.word(r), 7, GlauxGen.makeCalls(r, 2)));
        _opTruncations(GlauxEncoder.opExec4337(GlauxGen.word(r), 0, new ECall[](0)));
    }

    function test_F02_F08_op_exec4337_extraByteAndCount_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.exec.count"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 3);
        bytes memory op = GlauxEncoder.opExec4337(GlauxGen.word(r), 1, cs);
        _opErr(bytes.concat(op, hex"00"));
        _opErr(GlauxEncoder.withByte(op, 4 + 34, 2));
        _opErr(GlauxEncoder.withByte(op, 4 + 34, 4));
    }

    // ================================================================== selectors outside the op grammar

    function test_op_unknownSelector_Unsupported() public {
        Rng memory r = Rng(keccak256("seed.op.unknown"));
        bytes memory body = _spendBody(_spend(r, 1));
        bytes4[3] memory sels = [bytes4(0xdeadbeef), bytes4(0x00000000), bytes4(0xffffffff)];
        for (uint256 i = 0; i < 3; i++) {
            expectErr(_opCall(abi.encodePacked(sels[i], body)), errUnsupported());
        }
    }

    // ================================================================== embedded ERC-4337 / ERC-1271 signature

    function _checkSigBody(SigBodyOut memory o, Spend memory s) internal pure {
        assertEq(o.validUntil, s.vu, "validUntil");
        checkOpening(o.opening, s.o, 5);
        uint256 p = 5 + GlauxEncoder.opening(s.o).length;
        checkSig(o.sig0, s.s0, p);
        checkSig(o.sig1, s.s1, p + GlauxEncoder.curveSig(s.s0).length);
    }

    function _embeddedSigCall(bytes memory slice) internal pure returns (bytes memory) {
        return abi.encodeCall(ILibHarness.parseEmbeddedSig, (slice));
    }

    function test_F01_embeddedSig_valid() public view {
        Rng memory r = Rng(keccak256("seed.emb.sig"));
        for (uint256 i = 0; i < 12; i++) {
            Spend memory s = _spend(r, 0);
            _checkSigBody(h.parseEmbeddedSig(_sigBody(s)), s);
        }
    }

    function test_F09_embeddedSig_validUntilZero_grammarAccepts() public view {
        Rng memory r = Rng(keccak256("seed.emb.sig.vu0"));
        Spend memory s = _spend(r, 0);
        s.vu = 0;
        _checkSigBody(h.parseEmbeddedSig(_sigBody(s)), s);
    }

    /// @dev ABI encoding pads the slice with zeros: a parser bounded by calldatasize instead of the slice end
    /// would accept these truncations (the generated bodies end with zero bytes).
    function test_F01_embeddedSig_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.sig.trunc"));
        Spend[2] memory ss = [_spendWithKinds(r, 4, 2, 4), _spendWithKinds(r, 3, 3, 1)];
        for (uint256 k = 0; k < 2; k++) {
            bytes memory body = _sigBody(ss[k]);
            for (uint256 len = 0; len < body.length; len++) {
                expectErr(_embeddedSigCall(GlauxEncoder.prefix(body, len)), errBadEncoding());
            }
        }
    }

    function test_F02_embeddedSig_extraByteInSlice_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.sig.extra"));
        bytes memory body = _sigBody(_spend(r, 0));
        expectErr(_embeddedSigCall(bytes.concat(body, hex"00")), errBadEncoding());
        expectErr(_embeddedSigCall(bytes.concat(body, hex"ff")), errBadEncoding());
    }

    /// @dev Calldata built by hand: `selector || 0x20 || len || slice || after`, where `after` starts with the
    /// bytes the truncated slice is missing (non-zero) and continues with non-zero junk. R1: limit = slice end.
    function _sliceCall(bytes4 sel, bytes memory body, uint256 cut, bytes memory junk)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(sel, uint256(0x20), uint256(body.length - cut), body, junk);
    }

    function _junk() internal pure returns (bytes memory j) {
        j = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            j[i] = 0xa5;
        }
    }

    function test_R1_embeddedSig_bytesAfterSliceNeverRead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.sig.r1"));
        Spend memory s = _spendWithKinds(r, 3, 1, 2);
        s.s1.s = bytes32(uint256(s.s1.s) | 0x0102030405060708); // non-zero tail
        bytes memory body = _sigBody(s);
        uint256[6] memory cuts = [uint256(1), 2, 8, 32, 64, body.length - 5];
        for (uint256 i = 0; i < 6; i++) {
            expectErr(_sliceCall(ILibHarness.parseEmbeddedSig.selector, body, cuts[i], _junk()), errBadEncoding());
        }
        // Control: the whole body as the slice, with the same junk after it, parses.
        SigBodyOut memory o =
            abi.decode(rawOk(_sliceCall(ILibHarness.parseEmbeddedSig.selector, body, 0, _junk())), (SigBodyOut));
        _checkSigBody(o, s);
    }

    function test_F03_F05_F14_embeddedSig_elementRules_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.sig.rules"));
        Spend memory s = _spendWithKinds(r, 4, 2, 3);
        bytes memory body = _sigBody(s);
        expectErr(_embeddedSigCall(GlauxEncoder.withByte(body, 5, uint8(body[5]) | 0x20)), errBadEncoding());
        expectErr(_embeddedSigCall(GlauxEncoder.withByte(body, 6, 9)), errBadEncoding());
        s.s0 = GlauxGen.webauthnSig(r, 36, 3);
        expectErr(_embeddedSigCall(_sigBody(s)), errBadEncoding());
        s.s0 = GlauxGen.webauthnSig(r, 37, 1967);
        expectErr(_embeddedSigCall(_sigBody(s)), errBadEncoding());
        s.s0 = GlauxGen.webauthnSig(r, 37, 1966);
        _checkSigBody(h.parseEmbeddedSig(_sigBody(s)), s);
    }

    // ================================================================== embedded ERC-4337 callData

    function _embeddedExecCall(bytes memory slice) internal pure returns (bytes memory) {
        return abi.encodeCall(ILibHarness.parseEmbeddedExec4337, (slice));
    }

    function test_F01_embeddedExec4337_valid() public view {
        Rng memory r = Rng(keccak256("seed.emb.exec"));
        for (uint256 i = 0; i < 6; i++) {
            bytes32 cfg = GlauxGen.word(r);
            uint16 un = uint16(GlauxGen.next(r));
            ECall[] memory cs = GlauxGen.makeCalls(r, i);
            Exec4337Out memory o = h.parseEmbeddedExec4337(GlauxEncoder.opExec4337(cfg, un, cs));
            assertEq(o.selector, GlauxEncoder.EXEC4337);
            assertEq(o.expectedConfig, cfg);
            assertEq(o.expectedUpdateNonce, un);
            checkCalls(o.calls, cs);
        }
    }

    function test_ERC4337_embeddedExec4337_selectorReturnedNotChecked() public view {
        Rng memory r = Rng(keccak256("seed.emb.exec.sel"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 1);
        bytes memory body = GlauxEncoder.exec4337Body(keccak256("cfg"), 3, cs);
        bytes4[3] memory sels = [bytes4(0xdeadbeef), GlauxEncoder.SPEND, bytes4(0)];
        for (uint256 i = 0; i < 3; i++) {
            Exec4337Out memory o = h.parseEmbeddedExec4337(abi.encodePacked(sels[i], body));
            assertEq(o.selector, sels[i]);
            assertEq(o.expectedConfig, keccak256("cfg"));
            assertEq(o.expectedUpdateNonce, 3);
            checkCalls(o.calls, cs);
        }
    }

    function test_F01_embeddedExec4337_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.exec.trunc"));
        bytes memory body = GlauxEncoder.opExec4337(GlauxGen.word(r), 9, GlauxGen.makeCalls(r, 2));
        for (uint256 len = 0; len < body.length; len++) {
            expectErr(_embeddedExecCall(GlauxEncoder.prefix(body, len)), errBadEncoding());
        }
    }

    function test_F02_F08_embeddedExec4337_extraByteAndCount_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.exec.count"));
        bytes memory body = GlauxEncoder.opExec4337(GlauxGen.word(r), 9, GlauxGen.makeCalls(r, 3));
        expectErr(_embeddedExecCall(bytes.concat(body, hex"00")), errBadEncoding());
        expectErr(_embeddedExecCall(GlauxEncoder.withByte(body, 38, 2)), errBadEncoding());
        expectErr(_embeddedExecCall(GlauxEncoder.withByte(body, 38, 4)), errBadEncoding());
    }

    function test_R1_embeddedExec4337_bytesAfterSliceNeverRead_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.exec.r1"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 2);
        cs[1].data = hex"0102030405060708090a"; // non-zero tail
        bytes memory body = GlauxEncoder.opExec4337(keccak256("cfg"), 1, cs);
        uint256[4] memory cuts = [uint256(1), 3, 10, body.length - 2];
        for (uint256 i = 0; i < 4; i++) {
            expectErr(_sliceCall(ILibHarness.parseEmbeddedExec4337.selector, body, cuts[i], _junk()), errBadEncoding());
        }
        Exec4337Out memory o =
            abi.decode(rawOk(_sliceCall(ILibHarness.parseEmbeddedExec4337.selector, body, 0, _junk())), (Exec4337Out));
        checkCalls(o.calls, cs);
    }

    function test_F06_embeddedExec4337_callMutations_BadEncoding() public {
        address to = address(0x1111111111111111111111111111111111111111);
        bytes memory head = abi.encodePacked(GlauxEncoder.EXEC4337, keccak256("cfg"), uint16(1));
        expectErr(
            _embeddedExecCall(
                abi.encodePacked(head, uint8(1), to, uint8(33), hex"01", bytes32(0), uint32(1_000_000), uint24(0))
            ),
            errBadEncoding()
        );
        expectErr(
            _embeddedExecCall(abi.encodePacked(head, uint8(1), to, uint8(1), hex"00", uint32(1_000_000), uint24(0))),
            errBadEncoding()
        );
        h.parseEmbeddedExec4337(abi.encodePacked(head, uint8(1), to, uint8(1), hex"01", uint32(1_000_000), uint24(0)));
    }

    /// @dev A kind above 4 over a 20-byte key keeps the stream aligned: only the kind range rejects it.
    function test_F05_op_spend_kindAboveRangeOverAddressKey_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.op.spend.kind20"));
        Spend memory s = _spendWithKinds(r, 3, 1, 3);
        bytes memory op = _spendOp(s);
        // selector 4, validUntil 5, hdr 1, key0 (kind 1) 65, slotHash 32: kind byte of key1 (kind 3, slot 2).
        uint256 at = 4 + 5 + 1 + 65 + 32;
        assertEq(uint8(op[at]), 3, "kind of key1");
        uint8[3] memory bad = [uint8(5), 0x80, 0xff];
        for (uint256 i = 0; i < 3; i++) {
            _opErr(GlauxEncoder.withByte(op, at, bad[i]));
        }
    }

    function test_F05_embeddedSig_kindAboveRangeOverAddressKey_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.emb.sig.kind20"));
        Spend memory s = _spendWithKinds(r, 4, 2, 3);
        bytes memory body = _sigBody(s);
        // validUntil 5, hdr 1, key0 (kind 2) 65, two slotHashes 64: kind byte of key1 (kind 3, slot 3).
        uint256 at = 5 + 1 + 65 + 64;
        assertEq(uint8(body[at]), 3, "kind of key1");
        uint8[3] memory bad = [uint8(5), 0x80, 0xff];
        for (uint256 i = 0; i < 3; i++) {
            expectErr(_embeddedSigCall(GlauxEncoder.withByte(body, at, bad[i])), errBadEncoding());
        }
    }

    /// @dev The op tag followed by fewer than the 4 bytes of the operation selector.
    function test_F01_op_selectorTruncated_BadEncoding() public {
        for (uint256 len = 4; len < 8; len++) {
            expectErr(GlauxEncoder.prefix(abi.encodePacked(HTAG_OP, GlauxEncoder.SPEND), len), errBadEncoding());
        }
    }
}
