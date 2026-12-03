// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";

/// @notice birth proofs positives, exhaustive and deterministic: initialize (SEL_INIT) called directly on the clone accepts a
/// birth for every ordered assignment of kinds 1-4 to the slots, 4^3 = 64 for n = 3 and 4^4 = 256 for n = 4, with
/// distinct keys and m = 0. Each birth must leave the state of step 8 and exactly one Configured event.
/// @dev Spec §11.1 birth proofs, lines 3086-3087 ("per n=3/4 e ogni combinazione di kind 1-4 nei posti ... verificare il
/// successo"); §5.8, lines 1409-1425 and 2413. The combinations are enumerated, not drawn: a red names its
/// combination ("n=4 kinds=2143"). One test per kind of the first slot (n = 3) or of the first two slots (n = 4)
/// keeps each test at 16 births, so a red points at a small set and no test runs long.
/// The keys derive from a fixed seed per combination, so every run checks the same 320 births.
contract GlauxInitializeKindCombosTest is InitMatrixKit {
    // ------------------------------------------------------------------------------------------------ n = 3

    function test_F25_born_n3_firstKind1() public {
        _bornN3(1);
    }

    function test_F25_born_n3_firstKind2() public {
        _bornN3(2);
    }

    function test_F25_born_n3_firstKind3() public {
        _bornN3(3);
    }

    function test_F25_born_n3_firstKind4() public {
        _bornN3(4);
    }

    // ------------------------------------------------------------------------------------------------ n = 4

    function test_F25_born_n4_firstKinds11() public {
        _bornN4(1, 1);
    }

    function test_F25_born_n4_firstKinds12() public {
        _bornN4(1, 2);
    }

    function test_F25_born_n4_firstKinds13() public {
        _bornN4(1, 3);
    }

    function test_F25_born_n4_firstKinds14() public {
        _bornN4(1, 4);
    }

    function test_F25_born_n4_firstKinds21() public {
        _bornN4(2, 1);
    }

    function test_F25_born_n4_firstKinds22() public {
        _bornN4(2, 2);
    }

    function test_F25_born_n4_firstKinds23() public {
        _bornN4(2, 3);
    }

    function test_F25_born_n4_firstKinds24() public {
        _bornN4(2, 4);
    }

    function test_F25_born_n4_firstKinds31() public {
        _bornN4(3, 1);
    }

    function test_F25_born_n4_firstKinds32() public {
        _bornN4(3, 2);
    }

    function test_F25_born_n4_firstKinds33() public {
        _bornN4(3, 3);
    }

    function test_F25_born_n4_firstKinds34() public {
        _bornN4(3, 4);
    }

    function test_F25_born_n4_firstKinds41() public {
        _bornN4(4, 1);
    }

    function test_F25_born_n4_firstKinds42() public {
        _bornN4(4, 2);
    }

    function test_F25_born_n4_firstKinds43() public {
        _bornN4(4, 3);
    }

    function test_F25_born_n4_firstKinds44() public {
        _bornN4(4, 4);
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function _bornN3(uint8 k0) private {
        for (uint8 k1 = 1; k1 <= 4; k1++) {
            for (uint8 k2 = 1; k2 <= 4; k2++) {
                _bornOne(3, [k0, k1, k2, uint8(0)]);
            }
        }
    }

    function _bornN4(uint8 k0, uint8 k1) private {
        for (uint8 k2 = 1; k2 <= 4; k2++) {
            for (uint8 k3 = 1; k3 <= 4; k3++) {
                _bornOne(4, [k0, k1, k2, k3]);
            }
        }
    }

    /// @dev makeBirth refuses repeated key material, so every combination has n distinct keys, also when two slots
    /// share a kind.
    function _bornOne(uint8 n, uint8[4] memory kinds) private {
        uint256 seed = uint256(keccak256(abi.encode("glaux.test.kindCombos", n, kinds)));
        BBirth memory b = makeBirth(n, kinds, seed);
        createClone(b.c);
        expectBorn(b, kindsLabel(n, kinds));
    }
}
