// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: no real verification in any test (every case fails on the grammar, before PqPair), none in setUp.
//
// Malformed classes of the closed list on the grammar of SEL_PQ_SPEND (spec §5.6: validUntil ‖ PqOpening ‖ PqPair ‖
// Calls, exact end; every forbidden value is BadEncoding). Before each delivery the kit's reader of the closed grammar
// confirms that the case is outside the grammar, so the expected error is BadEncoding (spec §7.8 pqSpend, step 2:
// the grammar of the whole body comes before expiry, root, nonce and PqPair). Generated cases use the seed below.

import {PqSpendBase} from "./PqSpendBase.sol";

contract PqSpendMalformedTest is PqSpendBase {
    /// @dev Registered seed of the generated cases.
    bytes32 internal constant MALFORMED_SEED = keccak256("glaux.pqspend.malformed.v1");

    bytes internal e0;
    bytes internal e1;

    function _two() internal returns (Case memory k) {
        k = installPostMigra(V5_CALLS2, SPEND_STEP, 0);
        e0 = abi.encodePacked(TARGET, uint8(1), uint8(1), uint32(120_000), uint24(1), hex"00");
        e1 = abi.encodePacked(TARGET, uint8(1), uint8(2), uint32(120_000), uint24(1), hex"01");
        assertEq(slice(k.wire, CALLS_AT, k.wire.length), abi.encodePacked(uint8(2), e0, e1), "the two calls");
        expectVerifierCalls(0);
    }

    function _bad(bytes memory wire, string memory label) internal {
        assertFalse(grammatical(wire), string.concat(label, ": the case is inside the grammar"));
        spendRejected(wire, errBadEncoding(), label);
    }

    // ------------------------------------------------------------------------------------------ truncations

    /// @notice Every prefix at a field boundary and one byte on each side of it.
    function test_PQSPEND_2_BadEncoding_truncationAtEveryFieldBoundary() public {
        Case memory k = _two();
        uint256 c = CALLS_AT;
        uint256[25] memory cut = [
            uint256(4),
            9,
            13,
            45,
            77,
            109,
            141,
            LEG_A + 1,
            LEG_A + 33,
            LEG_B,
            LEG_B + 1,
            LEG_B + 33,
            c,
            c + 1,
            c + 21,
            c + 22,
            c + 23,
            c + 27,
            c + 30,
            c + 31,
            c + 51,
            c + 52,
            c + 53,
            c + 57,
            c + 60
        ];
        for (uint256 i = 0; i < cut.length; i++) {
            uint256 from = cut[i] > 4 ? cut[i] - 1 : 4;
            uint256 to = cut[i] + 2 < k.wire.length ? cut[i] + 2 : k.wire.length;
            for (uint256 len = from; len < to; len++) {
                _bad(truncate(k.wire, len), string.concat("prefix of ", vm.toString(len), " bytes"));
            }
        }
    }

    /// @notice With the selector intact, sweep every truncated header or Calls length (spec §5.6).
    function test_PQSPEND_2_BadEncoding_everyHeaderAndCallsPrefix() public {
        Case memory k = _two();
        rejectsEveryPrefix(k.wire, 4, LEG_A, errBadEncoding(), "header");
        rejectsEveryPrefix(k.wire, CALLS_AT, k.wire.length, errBadEncoding(), "Calls");
    }

    // ---------------------------------------------------------------------------------------- extra bytes

    function test_PQSPEND_2_BadEncoding_bytesAfterTheEnd() public {
        Case memory k = _two();
        _bad(bytes.concat(k.wire, hex"00"), "one zero byte after the end");
        _bad(bytes.concat(k.wire, hex"ff"), "one 0xff byte after the end");
        _bad(bytes.concat(k.wire, new bytes(32)), "a zero word after the end");
        _bad(bytes.concat(k.wire, e1), "a whole element after the end, count unchanged");
    }

    // ------------------------------------------------------------------------------- malformed Calls

    function test_PQSPEND_2_BadEncoding_callsCountDisagreesWithTheElements() public {
        Case memory k = _two();
        _bad(withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(3), e0, e1)), "count + 1");
        _bad(withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(1), e0, e1)), "count - 1");
        _bad(withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(0), e0, e1)), "count 0 with elements");
        _bad(withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(255), e0, e1)), "count 255 with two elements");
        _bad(withTail(k.wire, CALLS_AT, ""), "no count byte");
    }

    function test_PQSPEND_2_BadEncoding_callValueOutOfDomain() public {
        Case memory k = _two();
        bytes memory value33 = new bytes(33);
        value33[0] = 0x01;
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(33), value33, uint32(120_000), uint24(1), hex"00", e1)
            ),
            "vlen 33"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(1), hex"00", uint32(120_000), uint24(1), hex"00", e1)
            ),
            "value zero written in one byte"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(2), hex"0001", uint32(120_000), uint24(1), hex"00", e1)
            ),
            "value with a leading zero byte"
        );
        bytes memory leadZero32 = new bytes(32);
        leadZero32[31] = 0x01;
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(32), leadZero32, uint32(120_000), uint24(1), hex"00", e1)
            ),
            "vlen 32 with a leading zero byte"
        );
        bytes memory cut31 = new bytes(31);
        cut31[0] = 0x01;
        _bad(
            withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(2), e0, TARGET, uint8(32), cut31)),
            "vlen 32 truncated to 31 bytes"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(255), value33, uint32(120_000), uint24(1), hex"00", e1)
            ),
            "vlen 255"
        );
    }

    function test_PQSPEND_2_BadEncoding_callGasOrDataOutOfDomain() public {
        Case memory k = _two();
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), TARGET, uint8(1), uint8(1), uint32(0), uint24(1), hex"00", e1)
            ),
            "minCallGas 0"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), e0, TARGET, uint8(1), uint8(2), uint32(120_000), uint24(2), hex"01")
            ),
            "dlen beyond the end"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(uint8(2), e0, TARGET, uint8(1), uint8(2), uint32(120_000), uint24(0), hex"01")
            ),
            "dlen shorter than the data"
        );
        _bad(
            withTail(
                k.wire,
                CALLS_AT,
                abi.encodePacked(
                    uint8(2), e0, TARGET, uint8(1), uint8(2), uint32(120_000), uint24(type(uint24).max), hex"01"
                )
            ),
            "dlen 2^24 - 1"
        );
        _bad(
            withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(2), e0, TARGET, uint8(1), uint8(2))),
            "element without minCallGas"
        );
        _bad(
            withTail(k.wire, CALLS_AT, abi.encodePacked(uint8(2), e0, bytes19(bytes20(TARGET)))),
            "element with a cut target"
        );
    }

    // ------------------------------------------------------------------------- indices and opening

    function test_PQSPEND_2_BadEncoding_legIndexOutOfRange() public {
        Case memory k = _two();
        _bad(setByte(k.wire, LEG_A, 4), "first leg index 4");
        _bad(setByte(k.wire, LEG_A, 255), "first leg index 255");
        _bad(setByte(k.wire, LEG_A, 128), "first leg index 128");
        _bad(setByte(k.wire, LEG_B, 4), "second leg index 4");
        _bad(setByte(k.wire, LEG_B, 255), "second leg index 255");
    }

    function test_PQSPEND_2_BadEncoding_openingNotCanonical() public {
        Case memory k = _two();
        (, bytes32[4] memory ids) = openingIds(k.wire);
        bytes32[4] memory none;
        _bad(withOpening(k.wire, 0, ids), "epoch 0 with fingerprints");
        for (uint256 i = 0; i < 4; i++) {
            bytes32[4] memory one;
            one[i] = ids[i];
            _bad(withOpening(k.wire, 0, one), string.concat("epoch 0 with single fingerprint at ", vm.toString(i)));
        }
        _bad(withOpening(k.wire, 1, none), "epoch 1 without fingerprints");
        _bad(withOpening(k.wire, type(uint32).max, none), "epoch 2^32 - 1 without fingerprints");
    }

    // ------------------------------------------------------------------ hostile order and multiple defects

    /// @notice Legs exchanged (an authentication defect) together with a grammar defect: the grammar decides.
    function test_PQSPEND_2_BadEncoding_hostileOrderWithAGrammarDefect() public {
        Case memory k = _two();
        bytes memory swapped = swapLegs(k.wire, LEG_A);
        assertTrue(grammatical(swapped), "exchanged legs are grammatical");
        _bad(bytes.concat(swapped, hex"00"), "legs exchanged and a trailing byte");
        _bad(setByte(swapped, LEG_A, 4), "legs exchanged and an index out of range");
        _bad(withTail(swapped, CALLS_AT, abi.encodePacked(uint8(3), e0, e1)), "legs exchanged and count + 1");
        bytes memory repeated = repeatLeg(k.wire, LEG_A, true);
        _bad(truncate(repeated, repeated.length - 1), "a leg repeated and the last byte missing");
    }

    /// @notice Opening of the other mode (HashOpening from step 0 in place of PqOpening) ⇒ BadEncoding.
    function test_PQSPEND_2_BadEncoding_hashOpeningInPlaceOfPqOpening() public {
        Case memory k = _two();
        bytes memory birth = stepWire(load(V5_CALLS2), 0);
        bytes memory hashOpen = slice(birth, 4, 4 + 261);
        bytes memory wire = bytes.concat(slice(k.wire, 0, 9), hashOpen, slice(k.wire, LEG_A, k.wire.length));
        _bad(wire, "HashOpening in place of PqOpening");
    }

    // ---------------------------------------------------------------------------------- generated cases

    /// @notice Generated single defects from the registered seed: a byte set in the Calls, a cut, a byte inserted in
    /// the Calls, a leg index set above 3, a byte deleted after the selector. A case that stays inside the grammar is
    /// counted and not delivered; at least 32 of the 48 cases must be outside it.
    function test_PQSPEND_2_BadEncoding_generatedFromSeed() public {
        Case memory k = _two();
        reseed(MALFORMED_SEED);
        uint256 delivered;
        for (uint256 i = 0; i < 48; i++) {
            uint256 r = uint256(nextWord());
            uint256 kind = r % 5;
            bytes memory m;
            if (kind == 0) {
                uint256 at = CALLS_AT + (r >> 8) % (k.wire.length - CALLS_AT);
                uint8 v = uint8(r >> 200);
                if (uint8(k.wire[at]) == v) v ^= 0x01;
                m = setByte(k.wire, at, v);
            } else if (kind == 1) {
                m = truncate(k.wire, 4 + (r >> 8) % (k.wire.length - 4));
            } else if (kind == 2) {
                uint256 at = CALLS_AT + (r >> 8) % (k.wire.length - CALLS_AT + 1);
                m = bytes.concat(slice(k.wire, 0, at), bytes1(uint8(r >> 200)), slice(k.wire, at, k.wire.length));
            } else if (kind == 3) {
                m = setByte(k.wire, (r >> 8) % 2 == 0 ? LEG_A : LEG_B, uint8(4 + (r >> 16) % 252));
            } else {
                uint256 at = 9 + (r >> 8) % (k.wire.length - 9);
                m = bytes.concat(slice(k.wire, 0, at), slice(k.wire, at + 1, k.wire.length));
            }
            if (grammatical(m)) continue;
            delivered++;
            spendRejected(m, errBadEncoding(), string.concat("generated case ", vm.toString(i)));
        }
        assertGe(delivered, 32, "generated cases outside the grammar");
    }
}
