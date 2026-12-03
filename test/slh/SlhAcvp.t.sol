// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";

/// @notice Every NIST ACVP sigVer and sigGen case of SLH-DSA-SHA2-128s (test/vectors/acvp).
/// @dev Interfaces: pure through `verifyPure` and, on M' = 0x00 || u8(|ctx|) || ctx || m, through the harness;
/// preHash through the harness on the generator's M' = 0x01 || u8(|ctx|) || ctx || OID || PH(m), while
/// `verifyPure` on the same fields is always false; internal through the harness on the raw message, while
/// `verifyPure` with an empty context is false. Every call asserts the account's shape (no revert, 32 bytes,
/// word 0 or 1). Each test also asserts its case counts, so a reader that drops cases fails.
contract SlhAcvpTest is SlhHarnessTestBase {
    struct AcvpCase {
        string id;
        string iface;
        bytes pk;
        bytes context;
        bytes message;
        bytes signature;
        bytes mPrime;
        bool expectedPure;
        bool expectedInternal;
    }

    function _acvpCase(string memory json, uint256 i) internal pure returns (AcvpCase memory c) {
        c.id = vm.parseJsonString(json, _key(".vectors", i, "id"));
        c.iface = vm.parseJsonString(json, _key(".vectors", i, "interface"));
        c.pk = vm.parseJsonBytes(json, _key(".vectors", i, "pk"));
        c.context = vm.parseJsonBytes(json, _key(".vectors", i, "context"));
        c.message = vm.parseJsonBytes(json, _key(".vectors", i, "message"));
        c.signature = vm.parseJsonBytes(json, _key(".vectors", i, "signature"));
        c.mPrime = vm.parseJsonBytes(json, _key(".vectors", i, "mPrime"));
        c.expectedPure = vm.parseJsonBool(json, _key(".vectors", i, "expectedPure"));
        c.expectedInternal = vm.parseJsonBool(json, _key(".vectors", i, "expectedInternal"));
    }

    function _testPassed(string memory json, uint256 i) internal pure returns (bool) {
        return vm.parseJsonBool(json, _key(".vectors", i, "testPassed"));
    }

    function _reason(string memory json, uint256 i) internal pure returns (string memory) {
        return vm.parseJsonString(json, _key(".vectors", i, "reason"));
    }

    /// @dev The verdict through the case's own interface (pure: verifyPure; preHash: harness on the
    /// generator's M'; internal: harness on the raw message), on `signature`.
    function _own(AcvpCase memory c, bytes memory signature) internal view returns (bool) {
        if (_eq(c.iface, "pure")) return _pure(c.pk, c.context, c.message, signature, c.id);
        if (_eq(c.iface, "preHash")) return _internal(c.pk, c.mPrime, signature, c.id);
        return _internal(c.pk, c.message, signature, c.id);
    }

    function _assertInterface(AcvpCase memory c, string memory iface) internal pure {
        assertEq(c.iface, iface, string.concat(c.id, ": interface"));
    }

    // ------------------------------------------------------------------ sigVer, external pure (tg 19)

    function test_acvp_sigVer_pure_verifyPure_equalsTestPassed() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg19.json");
        uint256 accepted;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "pure");
            bool verdict = _pure(c.pk, c.context, c.message, c.signature, c.id);
            assertEq(verdict, _testPassed(json, i), string.concat(c.id, ": verdict differs from testPassed"));
            assertEq(verdict, c.expectedPure, string.concat(c.id, ": verdict differs from expectedPure"));
            if (verdict) ++accepted;
            _restoreMemoryPointer(fmp);
        }
        assertEq(count, 14, "tg 19 cases");
        assertEq(accepted, 2, "tg 19 valid cases (tc 258 and 266)");
    }

    function test_acvp_sigVer_pure_harnessOnPureEncoding_equalsTestPassed() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg19.json");
        uint256 accepted;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            bytes memory encoding = _pureEncoding(c.context, c.message);
            assertEq(keccak256(encoding), keccak256(c.mPrime), string.concat(c.id, ": generator M' differs"));
            bool verdict = _internal(c.pk, encoding, c.signature, c.id);
            assertEq(verdict, _testPassed(json, i), string.concat(c.id, ": verdict on M' differs from testPassed"));
            if (verdict) ++accepted;
            _restoreMemoryPointer(fmp);
        }
        assertEq(accepted, 2, "tg 19 valid cases through the harness");
    }

    // ------------------------------------------------------------------ sigVer, external preHash (tg 20)

    /// @dev verifyPure has no HashSLH-DSA mode: the same fields are false, the two valid cases included. Each
    /// valid case is first accepted on its own M' through the harness (anchor: the signature is genuine).
    function test_acvp_sigVer_preHash_verifyPureOnSameFields_alwaysFalse() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg20.json");
        uint256 valid;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "preHash");
            if (_testPassed(json, i)) {
                assertTrue(_internal(c.pk, c.mPrime, c.signature, c.id), string.concat(c.id, ": anchor on M'"));
                ++valid;
            }
            assertFalse(_pure(c.pk, c.context, c.message, c.signature, c.id), string.concat(c.id, ": accepted"));
            assertFalse(c.expectedPure, string.concat(c.id, ": expectedPure"));
            _restoreMemoryPointer(fmp);
        }
        assertEq(count, 14, "tg 20 cases");
        assertEq(valid, 2, "tg 20 valid cases (tc 268 and 271) are among the rejected ones");
    }

    function test_acvp_sigVer_preHash_harnessOnPreHashEncoding_equalsTestPassed() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg20.json");
        uint256 accepted;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            assertEq(uint8(c.mPrime[0]), 1, string.concat(c.id, ": preHash domain byte"));
            assertEq(uint8(c.mPrime[1]), c.context.length, string.concat(c.id, ": context length byte"));
            bool verdict = _internal(c.pk, c.mPrime, c.signature, c.id);
            assertEq(verdict, _testPassed(json, i), string.concat(c.id, ": verdict on M' differs from testPassed"));
            assertEq(verdict, c.expectedInternal, string.concat(c.id, ": expectedInternal"));
            if (verdict) ++accepted;
            _restoreMemoryPointer(fmp);
        }
        assertEq(accepted, 2, "tg 20 valid cases through the harness");
    }

    // ------------------------------------------------------------------ sigVer, internal (tg 31)

    function test_acvp_sigVer_internal_harness_equalsTestPassed() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg31.json");
        uint256 accepted;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "internal");
            assertEq(keccak256(c.mPrime), keccak256(c.message), string.concat(c.id, ": M' is the message"));
            bool verdict = _internal(c.pk, c.message, c.signature, c.id);
            assertEq(verdict, _testPassed(json, i), string.concat(c.id, ": verdict differs from testPassed"));
            if (verdict) ++accepted;
            _restoreMemoryPointer(fmp);
        }
        assertEq(count, 14, "tg 31 cases");
        assertEq(accepted, 2, "tg 31 valid cases (tc 422 and 424)");
    }

    /// @dev Each valid case is first accepted on its raw message through the harness (anchor).
    function test_acvp_sigVer_internal_verifyPureWithEmptyContext_false() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg31.json");
        uint256 valid;
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            if (_testPassed(json, i)) {
                assertTrue(_internal(c.pk, c.message, c.signature, c.id), string.concat(c.id, ": anchor"));
                ++valid;
            }
            assertFalse(_pure(c.pk, "", c.message, c.signature, c.id), string.concat(c.id, ": accepted as pure"));
            assertFalse(c.expectedPure, string.concat(c.id, ": expectedPure"));
            _restoreMemoryPointer(fmp);
        }
        assertEq(valid, 2, "tg 31 valid cases (tc 422 and 424) are among the rejected ones");
    }

    // ------------------------------------------------------------------ sigVer, negatives by cause

    /// @dev Runs the cases of `reason` in the three sigVer groups through their own interface (all false),
    /// after the valid cases of the same group (all true). Returns the number of cases of `reason`.
    function _runReason(string memory reason) internal view returns (uint256 ran) {
        string[3] memory files = ["sigver-tg19.json", "sigver-tg20.json", "sigver-tg31.json"];
        for (uint256 f = 0; f < files.length; ++f) {
            (string memory json, uint256 count) = _acvpFile(files[f]);
            for (uint256 i = 0; i < count; ++i) {
                uint256 fmp = _freeMemoryPointer();
                if (_testPassed(json, i)) {
                    AcvpCase memory anchor = _acvpCase(json, i);
                    assertTrue(_own(anchor, anchor.signature), string.concat(anchor.id, ": valid case rejected"));
                }
                _restoreMemoryPointer(fmp);
            }
            for (uint256 i = 0; i < count; ++i) {
                uint256 fmp = _freeMemoryPointer();
                if (_eq(_reason(json, i), reason)) {
                    AcvpCase memory c = _acvpCase(json, i);
                    assertFalse(_own(c, c.signature), string.concat(c.id, ": ", reason, " accepted"));
                    ++ran;
                }
                _restoreMemoryPointer(fmp);
            }
        }
    }

    function test_acvp_sigVer_modifiedMessage_rejected() public view {
        assertEq(_runReason("modified message"), 6, "cases");
    }

    function test_acvp_sigVer_modifiedSignatureR_rejected() public view {
        assertEq(_runReason("modified signature - R"), 6, "cases");
    }

    function test_acvp_sigVer_modifiedSignatureSigFors_rejected() public view {
        assertEq(_runReason("modified signature - SIGFORS"), 6, "cases");
    }

    function test_acvp_sigVer_modifiedSignatureSigHt_rejected() public view {
        assertEq(_runReason("modified signature - SIGHT"), 6, "cases");
    }

    /// @dev 7855-byte signatures give false without reverting (the shape is asserted by every call).
    function test_acvp_sigVer_signatureTooSmall_rejectedWithoutRevert() public view {
        assertEq(_runReason("invalid signature - too small"), 6, "cases");
    }

    /// @dev 7857-byte signatures give false, although their first 7856 bytes are a valid signature: a
    /// verifier that reads only a prefix of the signature fails here (see the next test).
    function test_acvp_sigVer_signatureTooLarge_rejectedWithoutRevert() public view {
        assertEq(_runReason("invalid signature - too large"), 6, "cases");
    }

    function test_acvp_sigVer_signatureTooLarge_validPrefixAccepted() public view {
        string[3] memory files = ["sigver-tg19.json", "sigver-tg20.json", "sigver-tg31.json"];
        uint256 ran;
        for (uint256 f = 0; f < files.length; ++f) {
            (string memory json, uint256 count) = _acvpFile(files[f]);
            for (uint256 i = 0; i < count; ++i) {
                uint256 fmp = _freeMemoryPointer();
                if (_eq(_reason(json, i), "invalid signature - too large")) {
                    AcvpCase memory c = _acvpCase(json, i);
                    assertEq(c.signature.length, 7857, string.concat(c.id, ": length"));
                    assertTrue(
                        vm.parseJsonBool(json, _key(".vectors", i, "prefixVerdict")),
                        string.concat(c.id, ": oracle verdict on the prefix")
                    );
                    bytes memory prefix = new bytes(7856);
                    for (uint256 b = 0; b < 7856; ++b) {
                        prefix[b] = c.signature[b];
                    }
                    assertTrue(_own(c, prefix), string.concat(c.id, ": valid prefix rejected"));
                    assertFalse(_own(c, c.signature), string.concat(c.id, ": prefix plus one byte accepted"));
                    ++ran;
                }
                _restoreMemoryPointer(fmp);
            }
        }
        assertEq(ran, 6, "too-large cases");
    }

    // ------------------------------------------------------------------ sigGen (all positives)

    /// @dev Pure signatures (deterministic tg 19, hedged tg 55): verifyPure and the harness on the pure
    /// encoding accept them.
    function _runSigGenPure(string memory name) internal view returns (uint256 ran) {
        (string memory json, uint256 count) = _acvpFile(name);
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "pure");
            assertTrue(c.expectedPure && c.expectedInternal, string.concat(c.id, ": expected values"));
            assertTrue(_pure(c.pk, c.context, c.message, c.signature, c.id), string.concat(c.id, ": rejected"));
            bytes memory encoding = _pureEncoding(c.context, c.message);
            assertEq(keccak256(encoding), keccak256(c.mPrime), string.concat(c.id, ": generator M' differs"));
            assertTrue(_internal(c.pk, encoding, c.signature, c.id), string.concat(c.id, ": rejected on M'"));
            ++ran;
            _restoreMemoryPointer(fmp);
        }
    }

    function test_acvp_sigGen_pureDeterministic_accepted() public view {
        assertEq(_runSigGenPure("siggen-tg19.json"), 7, "tg 19 cases");
    }

    function test_acvp_sigGen_pureHedged_accepted() public view {
        assertEq(_runSigGenPure("siggen-tg55.json"), 7, "tg 55 cases");
    }

    /// @dev HashSLH-DSA signatures (deterministic tg 20, hedged tg 56), one per hash function: false through
    /// verifyPure on the same fields, true through the harness on their own M'.
    function _runSigGenPreHash(string memory name) internal view returns (uint256 ran) {
        (string memory json, uint256 count) = _acvpFile(name);
        bytes32[] memory hashes = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "preHash");
            assertFalse(c.expectedPure, string.concat(c.id, ": expectedPure"));
            assertFalse(_pure(c.pk, c.context, c.message, c.signature, c.id), string.concat(c.id, ": accepted"));
            assertTrue(_internal(c.pk, c.mPrime, c.signature, c.id), string.concat(c.id, ": rejected on M'"));
            bytes32 hashAlg = keccak256(bytes(vm.parseJsonString(json, _key(".vectors", i, "hashAlg"))));
            for (uint256 j = 0; j < ran; ++j) {
                assertTrue(hashes[j] != hashAlg, string.concat(c.id, ": hash function repeated"));
            }
            hashes[ran++] = hashAlg;
        }
    }

    function test_acvp_sigGen_preHashDeterministic_verifyPureFalse_harnessTrue() public view {
        assertEq(_runSigGenPreHash("siggen-tg20.json"), 12, "tg 20 cases (12 hash functions)");
    }

    function test_acvp_sigGen_preHashHedged_verifyPureFalse_harnessTrue() public view {
        assertEq(_runSigGenPreHash("siggen-tg56.json"), 12, "tg 56 cases (12 hash functions)");
    }

    /// @dev Internal signatures (deterministic tg 31, hedged tg 67): the harness accepts them on the raw
    /// message; verifyPure with an empty context does not.
    function _runSigGenInternal(string memory name) internal view returns (uint256 ran) {
        (string memory json, uint256 count) = _acvpFile(name);
        for (uint256 i = 0; i < count; ++i) {
            uint256 fmp = _freeMemoryPointer();
            AcvpCase memory c = _acvpCase(json, i);
            _assertInterface(c, "internal");
            assertTrue(_internal(c.pk, c.message, c.signature, c.id), string.concat(c.id, ": rejected"));
            assertFalse(_pure(c.pk, "", c.message, c.signature, c.id), string.concat(c.id, ": accepted as pure"));
            assertFalse(c.expectedPure, string.concat(c.id, ": expectedPure"));
            ++ran;
            _restoreMemoryPointer(fmp);
        }
    }

    function test_acvp_sigGen_internalDeterministic_harnessTrue_verifyPureFalse() public view {
        assertEq(_runSigGenInternal("siggen-tg31.json"), 7, "tg 31 cases");
    }

    function test_acvp_sigGen_internalHedged_harnessTrue_verifyPureFalse() public view {
        assertEq(_runSigGenInternal("siggen-tg67.json"), 7, "tg 67 cases");
    }
}
