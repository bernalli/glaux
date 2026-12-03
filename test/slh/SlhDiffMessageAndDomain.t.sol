// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";

/// @notice Negatives that change only the 32-byte digest (test/vectors/slh-diff/message.json).
contract SlhDiffMessageTest is SlhHarnessTestBase {
    function _run(string memory category) internal view returns (uint256) {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("message.json");
        return _runMutations(json, cases, mutations, category, 0, 0);
    }

    /// @dev One bit at every byte of d (bit 7 on even bytes: the first bit; bit 0 on odd bytes: the last bit).
    function test_SLH_digest_bitFlip_everyByte_rejected() public view {
        assertEq(_run("m.flip"), 32, "digest flips");
    }

    /// @dev d with 31 bytes (either end dropped), 33 bytes (0x00 appended or prepended) and 0 bytes.
    function test_SLH_digest_wrongLength_rejectedWithoutRevert() public view {
        assertEq(_run("m.length"), 5, "digest lengths");
    }

    function test_SLH_digest_allZeroAndAllOnes_rejected() public view {
        assertEq(_run("m.constant"), 2, "constant digests");
    }
}

/// @notice Context negatives (test/vectors/slh-diff/context.json). The negatives that carry a signature of
/// another context use real signatures, valid in their own domain: each one's anchor (same signature, its
/// signing context and message) is asserted first.
contract SlhDiffContextTest is SlhHarnessTestBase {
    function _cases(string memory category) internal view returns (uint256) {
        (string memory json, uint256 cases,) = _diffFile("context.json");
        return _runCases(json, cases, category);
    }

    function _mutations(string memory category) internal view returns (uint256) {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("context.json");
        return _runMutations(json, cases, mutations, category, 0, 0);
    }

    /// @dev Signatures made with contexts of 1, 32 and 255 bytes and with the one-byte context 0x00, verified
    /// with the empty context on the same digest.
    function test_SLH_context_signedWithContext_verifiedWithEmpty_rejected() public view {
        assertEq(_cases("negative.context"), 4, "context substitutions");
    }

    /// @dev Same concatenation ctx || m, different length byte: (ctx[:-1], ctx[-1:] || m), (ctx || m[:1], m[1:])
    /// and, for the empty context, (d[:1], d[1:]).
    function test_SLH_context_boundaryShift_rejected() public view {
        assertEq(_cases("negative.contextShift"), 3, "boundary shifts");
    }

    /// @dev Contexts of 256, 257 and 511 bytes with signatures valid for the uint8-wrapped encoding
    /// (0x00 || u8(|ctx|) || ctx || d), for the encoding with the context cut to 255 bytes, and for the split
    /// 0x00 || 0xff || ctx[:255] || ctx[255:] || d: false, never a revert (FIPS 205 Algorithm 24 lines 1-2).
    function test_SLH_context_above255_craftedSignatures_rejected() public view {
        assertEq(_cases("negative.contextLength"), 5, "contexts above 255 bytes");
    }

    /// @dev The anchors of the crafted cases are accepted in their own domain.
    function test_SLH_context_craftedAnchors_accepted() public view {
        assertEq(_cases("positive.crafted"), 5, "crafted anchors");
        assertEq(_cases("positive.context"), 4, "context anchors");
    }

    /// @dev Signed with the empty context, verified with the context 0x00 and with "x".
    function test_SLH_context_emptyReplacedByOneByte_rejected() public view {
        assertEq(_mutations("ctx.value"), 2, "one-byte contexts");
    }

    /// @dev Contexts of 256, 300, 1024 and 65536 bytes with a valid signature of the empty context.
    function test_SLH_context_tooLong_rejectedWithoutRevert() public view {
        assertEq(_mutations("ctx.tooLong"), 4, "long contexts");
    }

    function test_SLH_context_bitFlip_rejected() public view {
        assertEq(_mutations("ctx.flip"), 2, "context flips");
    }

    function test_SLH_context_lengthPlusOrMinusOne_rejected() public view {
        assertEq(_mutations("ctx.length"), 2, "context lengths");
    }
}

/// @notice Signatures of the wrong mode carried in the pure format (test/vectors/slh-diff/mode.json):
/// HashSLH-DSA, Algorithm 19 on raw M', double wrapping. Each anchor proves the signature is genuine in its
/// own domain (the HashSLH-DSA and internal ones through the harness).
contract SlhDiffModeTest is SlhHarnessTestBase {
    function _cases(string memory category) internal view returns (uint256) {
        (string memory json, uint256 cases,) = _diffFile("mode.json");
        return _runCases(json, cases, category);
    }

    /// @dev HashSLH-DSA signatures of d with SHA2-256, SHA2-512, SHA3-256, SHAKE-128 and SHAKE-256, verified
    /// with verifyPure(pk, "", m, sig) for m = d, m = OID || PH(d) and m = 0x01 || 0x00 || OID || PH(d).
    function test_SLH_mode_preHashSignature_asPure_rejected() public view {
        assertEq(_cases("negative.prehash"), 15, "HashSLH-DSA signatures as pure");
    }

    /// @dev Algorithm 19 signatures over d, 0x01 || 0x00 || d, 0x02 || 0x00 || d and 0xff || 0x00 || d,
    /// verified as pure signatures of d.
    function test_SLH_mode_internalSignature_asPure_rejected() public view {
        assertEq(_cases("negative.internalAsPure"), 4, "internal signatures as pure");
    }

    /// @dev A pure signature over 0x00 || 0x00 || d is not a signature of d, and the reverse.
    function test_SLH_mode_doubleWrap_rejected() public view {
        assertEq(_cases("negative.doubleWrap"), 2, "double wrapping");
    }

    /// @dev The HashSLH-DSA and internal signatures verify through the harness on their own M'.
    function test_SLH_mode_anchorsInOwnDomain_accepted() public view {
        assertEq(_cases("positive.internal"), 9, "internal anchors");
        assertEq(_cases("positive.crafted"), 1, "double-wrap anchor");
    }
}

/// @notice FIPS 205 Algorithm 20 through the harness (test/vectors/slh-diff/internal.json).
contract SlhDiffInternalTest is SlhHarnessTestBase {
    /// @dev Raw M', empty M', the pure encoding of d (deterministic and hedged signatures) and the
    /// HashSLH-DSA encoding of d.
    function test_SLH_internal_positives_accepted() public view {
        (string memory json, uint256 cases,) = _diffFile("internal.json");
        assertEq(_runCases(json, cases, "positive.internal"), 5, "internal positives");
    }

    /// @dev A pure signature of d does not verify on the raw d nor on the HashSLH-DSA (SHA2-256) encoding of d; a
    /// HashSLH-DSA signature of d does not verify on the raw d.
    function test_SLH_internal_signatureOnRawDigest_rejected() public view {
        (string memory json, uint256 cases,) = _diffFile("internal.json");
        assertEq(_runCases(json, cases, "negative.pureAsInternal"), 2, "pure signature on raw d and on the PH encoding");
        assertEq(_runCases(json, cases, "negative.prehashAsInternal"), 1, "HashSLH-DSA signature on raw d");
    }

    /// @dev M' changed: first or last bit, one byte appended or dropped, domain byte 0x00 -> 0x01, 0x02, 0xff,
    /// length byte omitted, two length bytes, empty M'; and one bit of R of the empty-M' signature.
    function test_SLH_internal_mPrimeChanged_rejected() public view {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("internal.json");
        assertEq(_runMutations(json, cases, mutations, "mprime.flip", 0, 0), 4, "M' flips");
        assertEq(_runMutations(json, cases, mutations, "mprime.length", 0, 0), 5, "M' lengths");
        assertEq(_runMutations(json, cases, mutations, "mprime.domain", 0, 0), 1, "M' domain byte 0xff");
        assertEq(_runMutations(json, cases, mutations, "sig.rFlip", 0, 0), 1, "R of the empty-M' signature");
    }
}
