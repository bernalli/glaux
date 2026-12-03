// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {HarnessTest, GlauxEncoder, GlauxGen, EUpdate, Rng} from "../lib/GlauxEncoder.sol";
import {UpdateBlockOut, ValueOut} from "../harness/ILibHarness.sol";
import {HTAG_UPDATE_BLOCK, HTAG_UPDATE_HEAD} from "../harness/HarnessTags.sol";

/// @notice Plan D.3 for the UpdateBlock element (spec 5.6 r.1097) and the separate index rule of the dispatch rules
/// CONFIG step 7 (update index).
/// @dev Element grammar: op in 1..4; INIT_RESERVE index == 0; newKind in 1..4 with its key and possession
/// signature for REPLACE/ADD; for INIT_RESERVE the tail `PqOpeningOld || newKeyIds || ReserveProofs` (r.1097,
/// r.1119-1120; the encoder's default INIT_RESERVE block preserves its keys, so its proof list is empty; the tails with
/// proofs are in GlauxReserve.t.sol). The n-dependent index rules are NOT element grammar: they are `checkIndexRule`.
contract GlauxUpdateBlockTest is HarnessTest {
    uint256 internal constant RAW_BASE = 8;
    uint8 internal constant REPLACE = 1;
    uint8 internal constant ADD = 2;
    uint8 internal constant REMOVE = 3;
    uint8 internal constant INIT_RESERVE = 4;

    function _parse(bytes memory input) internal returns (UpdateBlockOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_UPDATE_BLOCK, input)), (UpdateBlockOut));
    }

    function _check(UpdateBlockOut memory o, EUpdate memory u, uint256 start) internal pure {
        checkOpening(o.opening, u.opening, start);
        uint256 p = start + GlauxEncoder.opening(u.opening).length;
        checkSig(o.sig0, u.sig0, p);
        p += GlauxEncoder.curveSig(u.sig0).length;
        checkSig(o.sig1, u.sig1, p);
        p += GlauxEncoder.curveSig(u.sig1).length;
        assertEq(o.op, u.op, "op");
        assertEq(o.index, u.index, "index");
        assertEq(o.pqRoot, u.pqRoot, "pqRoot");
        assertEq(o.oldSalt, u.oldSalt, "oldSalt");
        assertEq(o.newSalt, u.newSalt, "newSalt");
        p += 2 + 96;
        if (u.op == REPLACE || u.op == ADD) {
            assertEq(o.newKind, u.newKind, "newKind");
            assertEq(o.newKey, u.newKey, "newKey");
            checkSig(o.newSig, u.newSig, p + 1 + u.newKey.length);
        } else {
            assertEq(o.newKind, 0, "newKind not zero");
            assertEq(o.newKey.length, 0, "newKey not empty");
            checkZeroSig(o.newSig);
        }
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.newKeyIds[j], u.op == INIT_RESERVE ? u.newKeyIds[j] : bytes32(0), "newKeyIds");
        }
        assertEq(o.end, start + GlauxEncoder.updateBlock(u).length, "end");
    }

    /// @dev An index that satisfies the n-dependent rule of CONFIG step 7.
    function _validIndex(Rng memory r, uint8 op, uint8 n) internal pure returns (uint8) {
        if (op == REPLACE) return uint8(GlauxGen.next(r) % n);
        if (op == ADD || op == REMOVE) return 3;
        return 0;
    }

    function _block(Rng memory r, uint8 op, uint8 n, uint8 newKind) internal pure returns (EUpdate memory) {
        return GlauxGen.makeUpdate(r, op, n, _validIndex(r, op, n), newKind);
    }

    /// @dev Offset of the op byte in an encoded block.
    function _opOffset(EUpdate memory u) internal pure returns (uint256) {
        return GlauxEncoder.updateHead(u).length - 98;
    }

    // ------------------------------------------------------------------ positives

    function test_F10_updateBlock_everyOpNAndNewKind() public {
        Rng memory r = Rng(keccak256("seed.ub.ops"));
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 kind = 1; kind <= 4; kind++) {
                EUpdate memory u = _block(r, REPLACE, n, kind);
                _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
            }
            EUpdate memory ir = _block(r, INIT_RESERVE, n, 0);
            _check(_parse(GlauxEncoder.updateBlock(ir)), ir, 0);
        }
        for (uint8 kind = 1; kind <= 4; kind++) {
            EUpdate memory a = _block(r, ADD, 3, kind);
            _check(_parse(GlauxEncoder.updateBlock(a)), a, 0);
        }
        EUpdate memory rm = _block(r, REMOVE, 4, 0);
        _check(_parse(GlauxEncoder.updateBlock(rm)), rm, 0);
    }

    function test_F10_updateBlock_seededProperty() public {
        Rng memory r = Rng(keccak256("seed.ub.property"));
        for (uint256 i = 0; i < 32; i++) {
            uint8 op = uint8(1 + GlauxGen.next(r) % 4);
            uint8 n = op == ADD ? 3 : (op == REMOVE ? 4 : uint8(3 + GlauxGen.next(r) % 2));
            EUpdate memory u = _block(r, op, n, uint8(1 + GlauxGen.next(r) % 4));
            _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
        }
    }

    function test_F02_updateBlock_extraByteAndOffset() public {
        Rng memory r = Rng(keccak256("seed.ub.extra"));
        EUpdate memory u = _block(r, REPLACE, 4, 2);
        bytes memory enc = GlauxEncoder.updateBlock(u);
        UpdateBlockOut memory o = _parse(bytes.concat(enc, hex"01"));
        _check(o, u, 0);
        assertEq(o.end, enc.length);
        o = abi.decode(rawOk(rawCallAt(HTAG_UPDATE_BLOCK, 4, bytes.concat(hex"ffffffff", enc))), (UpdateBlockOut));
        _check(o, u, 4);
    }

    // ------------------------------------------------------------------ truncation

    function test_F01_updateBlock_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.trunc"));
        EUpdate[5] memory blocks = [
            _block(r, REPLACE, 3, 2), // newSig of kind 2 at the end
            _block(r, ADD, 3, 3),
            _block(r, REMOVE, 4, 0),
            _block(r, INIT_RESERVE, 3, 0),
            _block(r, REPLACE, 4, 4)
        ];
        for (uint256 i = 0; i < 5; i++) {
            expectPrefixesRevert(
                rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(blocks[i])), RAW_BASE, errBadEncoding()
            );
        }
    }

    // ------------------------------------------------------------------ op, index, newKind

    function test_F10_updateBlock_opOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.op"));
        EUpdate memory rm = _block(r, REMOVE, 4, 0);
        EUpdate memory rp = _block(r, REPLACE, 3, 1);
        bytes memory encRm = GlauxEncoder.updateBlock(rm);
        bytes memory encRp = GlauxEncoder.updateBlock(rp);
        for (uint256 op = 0; op < 256; op++) {
            if (op >= 1 && op <= 4) continue;
            expectErr(
                rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.withByte(encRm, _opOffset(rm), uint8(op))), errBadEncoding()
            );
            expectErr(
                rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.withByte(encRp, _opOffset(rp), uint8(op))), errBadEncoding()
            );
        }
    }

    function test_F10_updateBlock_initReserveIndexNonZero_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.initindex"));
        for (uint8 n = 3; n <= 4; n++) {
            EUpdate memory u = _block(r, INIT_RESERVE, n, 0);
            bytes memory enc = GlauxEncoder.updateBlock(u);
            uint256 p = _opOffset(u) + 1;
            for (uint256 index = 1; index < 256; index++) {
                expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.withByte(enc, p, uint8(index))), errBadEncoding());
            }
        }
    }

    /// @dev REPLACE index < n, ADD n == 3 and index == 3, REMOVE n == 4 and index == 3 are not element grammar.
    function test_F10_updateBlock_nDependentIndexRulesNotElementGrammar() public {
        Rng memory r = Rng(keccak256("seed.ub.ndep"));
        uint8[3] memory idx = [uint8(3), 4, 255];
        for (uint256 i = 0; i < 3; i++) {
            EUpdate memory u = GlauxGen.makeUpdate(r, REPLACE, 3, idx[i], 1);
            _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
        }
        EUpdate memory a = GlauxGen.makeUpdate(r, ADD, 4, 3, 3); // ADD with n = 4
        _check(_parse(GlauxEncoder.updateBlock(a)), a, 0);
        a = GlauxGen.makeUpdate(r, ADD, 3, 0, 1); // ADD with index != 3
        _check(_parse(GlauxEncoder.updateBlock(a)), a, 0);
        EUpdate memory m = GlauxGen.makeUpdate(r, REMOVE, 3, 3, 0); // REMOVE with n = 3
        _check(_parse(GlauxEncoder.updateBlock(m)), m, 0);
        m = GlauxGen.makeUpdate(r, REMOVE, 4, 1, 0); // REMOVE with index != 3
        _check(_parse(GlauxEncoder.updateBlock(m)), m, 0);
    }

    function test_CONFIG9_updateBlock_newKindOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.newkind"));
        EUpdate[2] memory blocks = [_block(r, REPLACE, 4, 1), _block(r, ADD, 3, 3)];
        for (uint256 b = 0; b < 2; b++) {
            bytes memory enc = GlauxEncoder.updateBlock(blocks[b]);
            uint256 p = GlauxEncoder.updateHead(blocks[b]).length;
            for (uint256 kind = 0; kind < 256; kind++) {
                if (kind >= 1 && kind <= 4) continue;
                expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.withByte(enc, p, uint8(kind))), errBadEncoding());
            }
        }
    }

    /// @dev `newKind in {3,4} => newKey != 0` is BadConfig of CONFIG step 9, not a codec rule.
    function test_CONFIG9_updateBlock_zeroAddressNewKeyNotCodec() public {
        Rng memory r = Rng(keccak256("seed.ub.zerokey"));
        for (uint8 kind = 3; kind <= 4; kind++) {
            EUpdate memory u = _block(r, REPLACE, 3, kind);
            u.newKey = new bytes(20);
            _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
        }
    }

    /// @dev INIT_RESERVE newKeyIds with fewer than two non-null, a removal or a duplicate is BadConfig of the account
    /// (R1-c, spec r.1467-1481), not a codec rule. The old vector of the fixture is non-zero at 0, 1 and 3, so these
    /// W need no reserve proof.
    function test_CONFIG8_updateBlock_initReserveKeyIdsNotCodec() public {
        Rng memory r = Rng(keccak256("seed.ub.keyids"));
        EUpdate memory u = _block(r, INIT_RESERVE, 4, 0);
        u.newKeyIds = [bytes32(0), bytes32(0), bytes32(0), bytes32(0)];
        _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
        bytes32 k = keccak256("dup");
        u.newKeyIds = [k, k, bytes32(0), bytes32(0)];
        _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
    }

    // ------------------------------------------------------------------ sub-elements validated while read (R2)

    function test_F03_updateBlock_openingHdrBit_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.hdr"));
        EUpdate memory u = _block(r, REPLACE, 3, 1);
        bytes memory enc = GlauxEncoder.updateBlock(u);
        for (uint8 bit = 5; bit < 8; bit++) {
            expectErr(
                rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.withByte(enc, 0, uint8(enc[0]) | uint8(1 << bit))),
                errBadEncoding()
            );
        }
    }

    function test_F14_updateBlock_webauthnSigsChecked_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.ub.webauthn"));
        // sig0 of kind 2 with adLen 36.
        EUpdate memory u = _block(r, REMOVE, 4, 0);
        u.opening.kind0 = 2;
        u.opening.key0 = GlauxGen.key(r, 2);
        u.sig0 = GlauxGen.webauthnSig(r, 36, 10);
        expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(u)), errBadEncoding());
        u.sig0 = GlauxGen.webauthnSig(r, 37, 10);
        _check(_parse(GlauxEncoder.updateBlock(u)), u, 0);
        // Possession signature of kind 2 with cfLen 1967 (clientDataJSON 2049), then 1966 (2048).
        EUpdate memory p = _block(r, REPLACE, 4, 2);
        p.newSig = GlauxGen.webauthnSig(r, 37, 1967);
        expectErr(rawCall(HTAG_UPDATE_BLOCK, GlauxEncoder.updateBlock(p)), errBadEncoding());
        p.newSig = GlauxGen.webauthnSig(r, 255, 1966);
        _check(_parse(GlauxEncoder.updateBlock(p)), p, 0);
    }

    // ------------------------------------------------------------------ checkIndexRule (CONFIG step 7, update index)

    function _rule(uint256 op, uint256 index, uint256 n) internal pure returns (bool) {
        if (op == REPLACE) return index < n;
        if (op == ADD) return n == 3 && index == 3;
        if (op == REMOVE) return n == 4 && index == 3;
        if (op == INIT_RESERVE) return index == 0;
        return false;
    }

    function test_F10_checkIndexRule_exhaustive() public {
        for (uint256 op = 1; op <= 4; op++) {
            for (uint256 n = 3; n <= 4; n++) {
                for (uint256 index = 0; index < 256; index++) {
                    bytes memory data = abi.encodeCall(h.checkIndexRule, (uint8(op), uint8(index), n));
                    if (_rule(op, index, n)) {
                        rawOk(data);
                    } else {
                        expectErr(data, errBadEncoding());
                    }
                }
            }
        }
    }

    function test_F10_checkIndexRule_namedBoundaries() public {
        h.checkIndexRule(ADD, 3, 3);
        h.checkIndexRule(REMOVE, 3, 4);
        h.checkIndexRule(REPLACE, 2, 3);
        h.checkIndexRule(REPLACE, 3, 4);
        h.checkIndexRule(INIT_RESERVE, 0, 3);
        h.checkIndexRule(INIT_RESERVE, 0, 4);
        expectErr(abi.encodeCall(h.checkIndexRule, (ADD, 3, 4)), errBadEncoding()); // ADD with n = 4
        expectErr(abi.encodeCall(h.checkIndexRule, (REMOVE, 3, 3)), errBadEncoding()); // REMOVE with n = 3
        expectErr(abi.encodeCall(h.checkIndexRule, (ADD, 2, 3)), errBadEncoding()); // ADD with index != 3
        expectErr(abi.encodeCall(h.checkIndexRule, (REMOVE, 0, 4)), errBadEncoding()); // REMOVE with index != 3
        expectErr(abi.encodeCall(h.checkIndexRule, (REPLACE, 3, 3)), errBadEncoding()); // index == n
        expectErr(abi.encodeCall(h.checkIndexRule, (REPLACE, 4, 4)), errBadEncoding());
        expectErr(abi.encodeCall(h.checkIndexRule, (INIT_RESERVE, 1, 4)), errBadEncoding());
    }

    function test_F10_checkIndexRule_opOutOfRange_BadEncoding() public {
        uint8[4] memory ops = [uint8(0), 5, 128, 255];
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 n = 3; n <= 4; n++) {
                for (uint256 index = 0; index < 5; index++) {
                    expectErr(abi.encodeCall(h.checkIndexRule, (ops[i], uint8(index), n)), errBadEncoding());
                }
            }
        }
    }

    /// @dev updateHead alone, as an account that checks the commitment before the tail uses it: op outside [1, 4].
    function test_F10_updateHead_opOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.uh.op"));
        EUpdate memory u = _block(r, REPLACE, 3, 1);
        bytes memory head = GlauxEncoder.updateHead(u);
        uint256 at = _opOffset(u);
        ValueOut memory o = abi.decode(rawOk(rawCall(HTAG_UPDATE_HEAD, head)), (ValueOut));
        assertEq(o.value, REPLACE, "op");
        assertEq(o.end, head.length, "end");
        for (uint256 op = 0; op < 256; op++) {
            if (op >= 1 && op <= 4) continue;
            expectErr(rawCall(HTAG_UPDATE_HEAD, GlauxEncoder.withByte(head, at, uint8(op))), errBadEncoding());
        }
    }
}
