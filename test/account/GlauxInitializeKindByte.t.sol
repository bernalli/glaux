// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";

/// @notice birth proofs, kind byte out of range: every value 0 and 5-255 in the kind byte of a BirthCurveProofs element, in
/// each slot of n = 3 and in the last slot of n = 4, makes initialize (SEL_INIT, called directly on the clone) fail with
/// exactly BadEncoding and roll back everything, with value 0 and with value > 0.
/// @dev Spec §11.1 birth proofs, line 3088 ("kind 0 e 5-255"); §5.6, line 1260 ("kind ∈ {1,2,3,4}, altrimenti
/// BadEncoding"); §5.8 step 2, line 1411. Only the kind byte changes: the opening, c and the account are those of the
/// valid birth, so the target is the CREATE2 address of the segment's own c, and every other byte is the valid one.
/// The account rejects at the kind byte whatever follows, because the key length depends on the kind (line 1260).
/// Each test ends with a control: the unmutated segment is accepted on the same clone, so the kind byte was the only
/// defect. The 252 values are split into four ranges per slot to keep each test short.
contract GlauxInitializeKindByteTest is InitMatrixKit {
    uint256 private constant SEED_N3 = uint256(keccak256("glaux.test.kindByte.n3"));
    uint256 private constant SEED_N4 = uint256(keccak256("glaux.test.kindByte.n4"));

    // n = 3, slot 0

    function test_F25_kindByte_n3Slot0_values0to63_badEncoding() public {
        _sweep(3, 0, 0, 63);
    }

    function test_F25_kindByte_n3Slot0_values64to127_badEncoding() public {
        _sweep(3, 0, 64, 127);
    }

    function test_F25_kindByte_n3Slot0_values128to191_badEncoding() public {
        _sweep(3, 0, 128, 191);
    }

    function test_F25_kindByte_n3Slot0_values192to255_badEncoding() public {
        _sweep(3, 0, 192, 255);
    }

    // n = 3, slot 1

    function test_F25_kindByte_n3Slot1_values0to63_badEncoding() public {
        _sweep(3, 1, 0, 63);
    }

    function test_F25_kindByte_n3Slot1_values64to127_badEncoding() public {
        _sweep(3, 1, 64, 127);
    }

    function test_F25_kindByte_n3Slot1_values128to191_badEncoding() public {
        _sweep(3, 1, 128, 191);
    }

    function test_F25_kindByte_n3Slot1_values192to255_badEncoding() public {
        _sweep(3, 1, 192, 255);
    }

    // n = 3, slot 2

    function test_F25_kindByte_n3Slot2_values0to63_badEncoding() public {
        _sweep(3, 2, 0, 63);
    }

    function test_F25_kindByte_n3Slot2_values64to127_badEncoding() public {
        _sweep(3, 2, 64, 127);
    }

    function test_F25_kindByte_n3Slot2_values128to191_badEncoding() public {
        _sweep(3, 2, 128, 191);
    }

    function test_F25_kindByte_n3Slot2_values192to255_badEncoding() public {
        _sweep(3, 2, 192, 255);
    }

    // n = 4, last slot

    function test_F25_kindByte_n4Slot3_values0to63_badEncoding() public {
        _sweep(4, 3, 0, 63);
    }

    function test_F25_kindByte_n4Slot3_values64to127_badEncoding() public {
        _sweep(4, 3, 64, 127);
    }

    function test_F25_kindByte_n4Slot3_values128to191_badEncoding() public {
        _sweep(4, 3, 128, 191);
    }

    function test_F25_kindByte_n4Slot3_values192to255_badEncoding() public {
        _sweep(4, 3, 192, 255);
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev Base births: every kind appears, and the slot under test is followed by other proofs where it can be
    /// (n = 3: kinds 2, 4, 1; n = 4: kinds 3, 1, 4, 2, the last slot of kind 2 with its WebAuthn fields).
    function _base(uint8 n) private pure returns (BBirth memory) {
        if (n == 3) return makeBirth(3, [uint8(2), 4, 1, 0], SEED_N3);
        return makeBirth(4, [uint8(3), 1, 4, 2], SEED_N4);
    }

    /// @dev Values from..to except 1-4, in the kind byte of proof `slot`. The calldata is mutated in place and
    /// restored, so the loop allocates only what the checks need.
    function _sweep(uint8 n, uint8 slot, uint256 from, uint256 to) private {
        BBirth memory b = _base(n);
        createClone(b.c);
        bytes memory data = initCalldata(b.segment);
        uint256 at = 4 + proofOffset(b, slot);
        bytes1 original = data[at];
        assertEq(uint256(uint8(original)), uint256(b.keys[slot].kind), "kind byte offset");
        for (uint256 v = from; v <= to; v++) {
            if (v >= 1 && v <= 4) continue;
            data[at] = bytes1(uint8(v));
            expectInitRejected(b.acct, data, errBadEncoding(), _label(n, slot, v));
        }
        data[at] = original;
        expectBorn(b, "control: unmutated segment");
    }

    function _label(uint8 n, uint8 slot, uint256 v) private pure returns (string memory) {
        return string.concat(
            "n=", vm.toString(uint256(n)), " slot=", vm.toString(uint256(slot)), " kind byte=", vm.toString(v)
        );
    }
}
