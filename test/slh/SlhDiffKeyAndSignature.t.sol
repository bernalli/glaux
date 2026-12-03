// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";

/// @notice Negatives that change only the public key (test/vectors/slh-diff/pk.json). Each verdict equals the
/// recorded verdict of the FIPS 205 oracle (false), and the unchanged parent is accepted first.
contract SlhDiffKeyTest is SlhHarnessTestBase {
    function _run(string memory category) internal view returns (uint256) {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("pk.json");
        return _runMutations(json, cases, mutations, category, 0, 0);
    }

    /// @dev One bit of PK.seed at every byte position (bit 7 on even bytes, bit 0 on odd bytes).
    function test_SLH_pk_seedBitFlip_everyByte_rejected() public view {
        assertEq(_run("pk.seedFlip"), 16, "PK.seed flips");
    }

    /// @dev One bit of PK.root at every byte position.
    function test_SLH_pk_rootBitFlip_everyByte_rejected() public view {
        assertEq(_run("pk.rootFlip"), 16, "PK.root flips");
    }

    function test_SLH_pk_halvesSwapped_rejected() public view {
        assertEq(_run("pk.halvesSwapped"), 1, "PK.root || PK.seed");
    }

    function test_SLH_pk_otherKey_rejected() public view {
        assertEq(_run("pk.otherKey"), 1, "public key of another key pair");
    }

    /// @dev PK.seed of another key with PK.root of this key, and the reverse: each half is bound on its own.
    function test_SLH_pk_mixedHalves_rejected() public view {
        assertEq(_run("pk.mixedHalves"), 2, "mixed halves");
    }

    function test_SLH_pk_allZeroAndAllOnes_rejected() public view {
        assertEq(_run("pk.constant"), 2, "constant keys");
    }

    /// @dev Lengths 0, 1, 16, 31 (first or last byte dropped), 33 (0x00 appended or prepended), 64 (pk || pk),
    /// 65 and 1024: false, never a revert (every call asserts the 32-byte return shape).
    function test_SLH_pk_wrongLength_rejectedWithoutRevert() public view {
        assertEq(_run("pk.length"), 10, "pk lengths");
    }
}

/// @notice Negatives that change only the signature (sig-fors.json, sig-ht.json, sig-other.json). Layout of
/// SLH-DSA-SHA2-128s (FIPS 205 Table 2): R = bytes 0..15; FORS tree t secret at 16 + 208 t, authentication
/// node j at 16 + 208 t + 16 + 16 j; hypertree layer l at 2928 + 704 l, WOTS+ chain i at + 16 i, XMSS
/// authentication node j at + 560 + 16 j. Every node is flipped at its first byte (bit 7) and its last byte
/// (bit 0).
contract SlhDiffSignatureTest is SlhHarnessTestBase {
    function _run(string memory file, string memory category, uint256 segFrom, uint256 segTo)
        internal
        view
        returns (uint256)
    {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile(file);
        return _runMutations(json, cases, mutations, category, segFrom, segTo);
    }

    function test_SLH_sig_rBitFlip_everyByte_rejected() public view {
        assertEq(_run("sig-fors.json", "sig.rFlip", 0, 0), 16, "R flips");
    }

    function test_SLH_sig_forsSecretBitFlip_everyTree_rejected() public view {
        assertEq(_run("sig-fors.json", "sig.forsSecretFlip", 0, 13), 28, "FORS secret flips");
    }

    function test_SLH_sig_forsAuthBitFlip_trees0to6_rejected() public view {
        assertEq(_run("sig-fors.json", "sig.forsAuthFlip", 0, 6), 168, "FORS authentication flips, trees 0-6");
    }

    function test_SLH_sig_forsAuthBitFlip_trees7to13_rejected() public view {
        assertEq(_run("sig-fors.json", "sig.forsAuthFlip", 7, 13), 168, "FORS authentication flips, trees 7-13");
    }

    function test_SLH_sig_wotsChainBitFlip_layers0to1_rejected() public view {
        assertEq(_run("sig-ht.json", "sig.wotsChainFlip", 0, 1), 140, "WOTS+ flips, layers 0-1");
    }

    function test_SLH_sig_wotsChainBitFlip_layers2to3_rejected() public view {
        assertEq(_run("sig-ht.json", "sig.wotsChainFlip", 2, 3), 140, "WOTS+ flips, layers 2-3");
    }

    function test_SLH_sig_wotsChainBitFlip_layers4to5_rejected() public view {
        assertEq(_run("sig-ht.json", "sig.wotsChainFlip", 4, 5), 140, "WOTS+ flips, layers 4-5");
    }

    function test_SLH_sig_wotsChainBitFlip_layer6_rejected() public view {
        assertEq(_run("sig-ht.json", "sig.wotsChainFlip", 6, 6), 70, "WOTS+ flips, layer 6");
    }

    function test_SLH_sig_xmssAuthBitFlip_everyLayer_rejected() public view {
        assertEq(_run("sig-ht.json", "sig.xmssAuthFlip", 0, 6), 126, "XMSS authentication flips");
    }

    /// @dev Adjacent FORS trees, adjacent hypertree layers, WOTS+ chains (0,1), (31,32) and (33,34) in layers
    /// 0 and 6, authentication nodes 0 and 1, reversed authentication paths, FORS secret and node 0.
    function test_SLH_sig_segmentsSwapped_rejected() public view {
        assertEq(_run("sig-other.json", "sig.segmentSwap", 0, 0), 32, "swaps");
    }

    /// @dev Hypertree layer 0 or 6 taken from a valid signature of another digest under the same key.
    function test_SLH_sig_layerFromOtherSignature_rejected() public view {
        assertEq(_run("sig-other.json", "sig.layerFromOther", 0, 0), 2, "foreign layers");
    }

    function test_SLH_sig_allZeroAndAllOnes_rejected() public view {
        assertEq(_run("sig-other.json", "sig.constant", 0, 0), 2, "constant signatures");
    }

    /// @dev R, the FORS block, the hypertree block and layer 3, each set to all 0x00 and to all 0xff.
    function test_SLH_sig_segmentConstant_rejected() public view {
        assertEq(_run("sig-other.json", "sig.segmentConstant", 0, 0), 8, "constant segments");
    }

    /// @dev Lengths 0, 16, 7840, 7855 (either end dropped), 7857 (0x00 appended or prepended, 0xff appended),
    /// 7872 and 15712 (sig || sig, a valid prefix): false, never a revert.
    function test_SLH_sig_wrongLength_rejectedWithoutRevert() public view {
        assertEq(_run("sig-other.json", "sig.length", 0, 0), 10, "signature lengths");
    }

    function test_SLH_sig_signatureOfOtherDigest_rejected() public view {
        assertEq(_run("sig-other.json", "sig.otherMessage", 0, 0), 1, "signature of another digest");
    }

    /// @dev Two valid hedged signatures of the same key and digest, with different R: R of one with the rest
    /// of the other, and R and FORS of one with the hypertree of the other.
    function test_SLH_sig_hedgedSplice_rejected() public view {
        assertEq(_run("sig-other.json", "sig.hedgedSplice", 0, 0), 2, "splices");
    }
}
