// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";

/// @notice birth proofs, one byte removed inside each field of a BirthCurveProofs element, with every later field and every
/// later proof still present: initialize (SEL_INIT, called directly on the clone) fails with exactly BadEncoding and
/// rolls back everything, with value 0 and with value > 0. Kinds 1-4; for kind 2 also adLen, authenticatorData,
/// cfLen, clientDataFields, r and s.
/// @dev Spec §11.1 birth proofs, line 3088 ("troncatura di 1 B in ogni campo", one field at a time with the rest valid);
/// §5.6, lines 1253 and 1260 (the fields of CurveSig and of BirthCurveProofs); §5.8, lines 1386 and 1411 (exact
/// length, truncation is BadEncoding at step 2). The element under test is slot 0 of n = 3, so two complete proofs
/// follow it. For each field the first and the last byte are removed (once for a one-byte field, both bytes of cfLen).
/// Removing a byte shifts every later byte: in rare fixtures the shifted bytes read as another string of the grammar
/// (a later kind byte lands on 1-4 and the lengths close exactly). Such a string has no grammar defect, so the test
/// checks each cut with grammarAccepts, an oracle written from §5.6 and independent of the codec, and moves to the
/// next deterministic seed when the cut is accepted there. The opening, c and the account are those of the birth, so
/// the CREATE2 target is the account of the segment's own c. Each test ends with a control: the uncut birth of the
/// first seed is accepted.
contract GlauxInitializeFieldCutTest is InitMatrixKit {
    /// @dev Seeds tried per cut before the test gives up.
    uint256 private constant MAX_SEEDS = 16;

    struct Field {
        string name;
        uint256 start;
        uint256 len;
    }

    function test_F25_fieldCut_kind1_badEncoding() public {
        _cutAll(1);
    }

    function test_F25_fieldCut_kind2_badEncoding() public {
        _cutAll(2);
    }

    function test_F25_fieldCut_kind3_badEncoding() public {
        _cutAll(3);
    }

    function test_F25_fieldCut_kind4_badEncoding() public {
        _cutAll(4);
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function _kinds(uint8 kind) private pure returns (uint8[4] memory) {
        return [kind, 3, 4, 0];
    }

    function _seed(uint8 kind, uint256 attempt) private pure returns (uint256) {
        return uint256(keccak256(abi.encode("glaux.test.fieldCut", kind, attempt)));
    }

    function _cutAll(uint8 kind) private {
        Field[] memory fields = _fields(kind);
        // The last field must end exactly where the kit's element ends: the offsets describe the bytes under test.
        Field memory last = fields[fields.length - 1];
        BBirth memory first = makeBirth(3, _kinds(kind), _seed(kind, 0));
        assertEq(last.start + last.len, first.proofs[0].length, "field layout differs from the element");
        for (uint256 i = 0; i < fields.length; i++) {
            _cutAt(kind, fields[i], 0);
            if (fields[i].len > 1) _cutAt(kind, fields[i], fields[i].len - 1);
        }
        expectBorn(first, "control: uncut birth");
    }

    /// @dev Removes byte `within` of field `f` of proof 0 and expects BadEncoding on the first seed whose cut the
    /// grammar oracle rejects.
    function _cutAt(uint8 kind, Field memory f, uint256 within) private {
        string memory label =
            string.concat("kind=", vm.toString(uint256(kind)), " field=", f.name, " byte=", vm.toString(within));
        for (uint256 attempt = 0; attempt < MAX_SEEDS; attempt++) {
            BBirth memory b = makeBirth(3, _kinds(kind), _seed(kind, attempt));
            assertTrue(grammarAccepts(b.segment), "oracle: the uncut segment must parse");
            bytes memory cut = withoutByte(b.segment, openingLength(3) + f.start + within);
            if (grammarAccepts(cut)) continue;
            if (b.acct.code.length == 0) createClone(b.c);
            expectInitRejected(b.acct, initCalldata(cut), errBadEncoding(), label);
            return;
        }
        assertTrue(false, string.concat(label, ": no seed gives a cut outside the grammar"));
    }

    /// @dev The fields of one BirthCurveProofs element of `kind`, as offsets from its first byte (spec §5.6,
    /// lines 1253 and 1260). Kind 2 uses the kit's default WebAuthn envelope.
    function _fields(uint8 kind) private pure returns (Field[] memory f) {
        if (kind == 1) {
            f = new Field[](4);
            f[0] = Field("kind", 0, 1);
            f[1] = Field("key", 1, 64);
            f[2] = Field("r", 65, 32);
            f[3] = Field("s", 97, 32);
        } else if (kind == 2) {
            uint256 ad = DEFAULT_AUTH_DATA.length;
            uint256 cf = DEFAULT_CLIENT_FIELDS.length;
            f = new Field[](8);
            f[0] = Field("kind", 0, 1);
            f[1] = Field("key", 1, 64);
            f[2] = Field("adLen", 65, 1);
            f[3] = Field("authenticatorData", 66, ad);
            f[4] = Field("cfLen", 66 + ad, 2);
            f[5] = Field("clientDataFields", 68 + ad, cf);
            f[6] = Field("r", 68 + ad + cf, 32);
            f[7] = Field("s", 100 + ad + cf, 32);
        } else {
            f = new Field[](4);
            f[0] = Field("kind", 0, 1);
            f[1] = Field("key", 1, 20);
            f[2] = Field("r", 21, 32);
            f[3] = Field("vs", 53, 32);
        }
    }
}
