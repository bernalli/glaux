// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhTestBase} from "./SlhTestBase.sol";

/// @notice Threshold search and below-threshold scans shared by the gas tests.
/// @dev The threshold is measured, not assumed: a binary search over the gas forwarded by a STATICCALL finds
/// the least gas g* with which the account's predicate (success, 32 bytes, word 1) holds. The tests do not
/// assume that acceptance is monotonic in gas; they scan levels, the 512 values just below g*, and fuzz the
/// whole range below. Every call first checks that the test frame can forward the full amount (63/64 rule).
abstract contract SlhGasScan is SlhTestBase {
    function _acceptedWithGas(bytes memory data, uint256 g) internal view returns (bool) {
        assertGt(gasleft(), g + g / 63 + 200_000, "the test frame cannot forward this much gas");
        (bool ok, bytes memory ret) = verifier.staticcall{gas: g}(data);
        return _accepted(ok, ret);
    }

    /// @dev One STATICCALL with exactly `g` gas; true when it reverts. Below the threshold a verification must
    /// revert: insufficient gas and a failing SHA-256 call never become a word, not even 0.
    function _revertsWithGas(bytes memory data, uint256 g) internal view returns (bool) {
        assertGt(gasleft(), g + g / 63 + 200_000, "the test frame cannot forward this much gas");
        (bool ok,) = verifier.staticcall{gas: g}(data);
        return !ok;
    }

    /// @dev Least g with acceptance, between 0 and VERIFY_GAS, found by bisection (g accepted, g - 1 not).
    function _threshold(bytes memory data) internal view returns (uint256) {
        assertTrue(_acceptedWithGas(data, VERIFY_GAS), "positive not accepted with 2^24 gas");
        uint256 lo;
        uint256 hi = VERIFY_GAS;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            if (_acceptedWithGas(data, mid)) hi = mid;
            else lo = mid;
        }
        return hi;
    }

    /// @dev Accepted at the threshold `t`, not one gas below it, and `t` within the per-transaction cap.
    function _atThreshold(bytes memory data, uint256 t, string memory label) internal view {
        assertTrue(_acceptedWithGas(data, t), string.concat(label, ": not accepted at the threshold"));
        assertTrue(_revertsWithGas(data, t - 1), string.concat(label, ": no revert one gas below the threshold"));
        assertLe(t, VERIFY_GAS, string.concat(label, ": the threshold exceeds the per-transaction cap"));
    }

    /// @dev Fifteen gas levels from 0 to `t - 1` revert.
    function _levelScan(bytes memory data, uint256 t, string memory label) internal view {
        assertGt(t, 100_000, string.concat(label, ": implausibly low threshold"));
        uint256[15] memory levels = [
            uint256(0),
            1,
            2300,
            10_000,
            100_000,
            t / 4,
            t / 2,
            (3 * t) / 4,
            t - 50_000,
            t - 10_000,
            t - 1000,
            t - 100,
            t - 10,
            t - 2,
            t - 1
        ];
        for (uint256 i = 0; i < levels.length; ++i) {
            assertTrue(
                _revertsWithGas(data, levels[i]),
                string.concat(label, ": no revert with ", vm.toString(levels[i]), " gas")
            );
        }
    }

    /// @dev Every gas value from `t - from` to `t - to` (inclusive) reverts.
    function _denseScan(bytes memory data, uint256 t, uint256 from, uint256 to, string memory label) internal view {
        assertGt(t, from, string.concat(label, ": threshold below the scanned range"));
        for (uint256 g = t - from; g <= t - to; ++g) {
            assertTrue(_revertsWithGas(data, g), string.concat(label, ": no revert with ", vm.toString(g), " gas"));
        }
    }
}

/// @notice Insufficient gas and a failing SHA-256 precompile never turn into acceptance.
/// @dev The scans of SlhGasScan run on the account-shape positive pos/k0/d0/det. The precompile tests assume
/// the verifier hashes through the SHA-256 precompile at 0x02 (SLH-DSA-SHA2 needs SHA-256); they assert the
/// mock is active before relying on it.
contract SlhGasTest is SlhGasScan {
    address internal constant SHA256_PRECOMPILE = address(0x02);
    /// @dev SHA-256 of the single byte 0x00.
    bytes32 internal constant SHA256_OF_ZERO_BYTE = 0x6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d;

    bytes internal positiveCall;
    bytes internal negativeCall;
    uint256 internal threshold;

    function setUp() public override {
        super.setUp();
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        DiffCase memory c = _case(json, _caseIndex(json, cases, "pos/k0/d0/det"));
        positiveCall = _pureCall(c.pk, c.ctx, c.m, c.sig);
        c.m[31] = bytes1(uint8(c.m[31]) ^ 0x01);
        negativeCall = _pureCall(c.pk, c.ctx, c.m, c.sig);
        threshold = _threshold(positiveCall);
    }

    function test_gas_threshold_acceptedAtThreshold_notOneBelow() public {
        _atThreshold(positiveCall, threshold, "pos/k0/d0/det");
        emit log_named_uint("verifyPure gas threshold (account shape)", threshold);
    }

    function test_gas_belowThreshold_levels_neverAccepted() public view {
        _levelScan(positiveCall, threshold, "pos/k0/d0/det");
    }

    function test_gas_denseScan_512to385BelowThreshold_neverAccepted() public view {
        _denseScan(positiveCall, threshold, 512, 385, "pos/k0/d0/det");
    }

    function test_gas_denseScan_384to257BelowThreshold_neverAccepted() public view {
        _denseScan(positiveCall, threshold, 384, 257, "pos/k0/d0/det");
    }

    function test_gas_denseScan_256to129BelowThreshold_neverAccepted() public view {
        _denseScan(positiveCall, threshold, 256, 129, "pos/k0/d0/det");
    }

    function test_gas_denseScan_128to1BelowThreshold_neverAccepted() public view {
        _denseScan(positiveCall, threshold, 128, 1, "pos/k0/d0/det");
    }

    function testFuzz_gas_belowThreshold_neverAccepted(uint256 g) public view {
        g = bound(g, 0, threshold - 1);
        assertTrue(_revertsWithGas(positiveCall, g), "no revert below the threshold");
    }

    /// @dev Above the threshold the verdict does not depend on the gas. A negative may cost more than the
    /// positive, so below 2^24 only "never accepted" is asserted for it; at 2^24 its full shape is asserted.
    function test_gas_aboveThreshold_verdictStable() public view {
        uint256[4] memory levels = [threshold, threshold + 1, threshold + 10_000, VERIFY_GAS];
        for (uint256 i = 0; i < levels.length; ++i) {
            assertTrue(_acceptedWithGas(positiveCall, levels[i]), "positive rejected above the threshold");
            assertFalse(_acceptedWithGas(negativeCall, levels[i]), "negative accepted");
        }
        (bool ok, bytes memory ret) = verifier.staticcall(positiveCall);
        assertTrue(_accepted(ok, ret), "positive rejected with all the gas of the frame");
        assertFalse(_word(verifier, negativeCall, "negative at 2^24"), "negative accepted at 2^24");
    }

    /// @dev Every gas value from the threshold to 128 above it gives the correct word: the verdict does not
    /// depend on the gas once the verification completes.
    function test_gas_denseScan_thresholdTo128Above_accepted() public view {
        for (uint256 g = threshold; g <= threshold + 128; ++g) {
            assertTrue(_acceptedWithGas(positiveCall, g), string.concat("rejected with ", vm.toString(g), " gas"));
        }
    }

    /// @dev Every boundary positive (index extremes) has its own threshold: t - 1, t - 100 and t / 2 are
    /// rejected for all six. The idx_leaf and FORS extremes also get the full scans (SlhGasBoundaryScan).
    function _boundaryThresholds(uint256 from, uint256 to) internal view {
        (string memory json, uint256 cases,) = _diffFile("boundary.json");
        uint256 ran;
        for (uint256 i = from; i < to; ++i) {
            DiffCase memory c = _case(json, i);
            assertEq(c.category, "positive.boundary", string.concat(c.id, ": category"));
            bytes memory data = _pureCall(c.pk, c.ctx, c.m, c.sig);
            uint256 t = _threshold(data);
            assertTrue(_revertsWithGas(data, t - 1), string.concat(c.id, ": no revert one gas below"));
            assertTrue(_revertsWithGas(data, t - 100), string.concat(c.id, ": no revert 100 gas below"));
            assertTrue(_revertsWithGas(data, t / 2), string.concat(c.id, ": no revert at half the threshold"));
            ++ran;
        }
        assertEq(cases, 6, "boundary positives");
        assertEq(ran, to - from, "boundary positives scanned");
    }

    function test_gas_boundaryPositives0to2_neverAcceptedBelowOwnThreshold() public view {
        _boundaryThresholds(0, 3);
    }

    function test_gas_boundaryPositives3to5_neverAcceptedBelowOwnThreshold() public view {
        _boundaryThresholds(3, 6);
    }

    // ------------------------------------------------------------------ failing SHA-256 precompile

    function test_gas_sha256Failure_zeroRoot_neverAccepted() public {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        DiffCase memory c = _case(json, _caseIndex(json, cases, "pos/k0/d0/det"));
        assertTrue(_word(verifier, positiveCall, "healthy anchor"));

        for (uint256 i = 16; i < 32; ++i) {
            c.pk[i] = bytes1(0);
        }
        bytes memory data = _pureCall(c.pk, c.ctx, c.m, c.sig);
        assertFalse(_word(verifier, data, "zero-root negative"));

        for (uint256 fault = 0; fault < 4; ++fault) {
            if (fault == 0) {
                vm.mockCallRevert(SHA256_PRECOMPILE, bytes(""), bytes("mocked SHA-256 failure"));
            } else {
                uint256 size = fault == 1 ? 0 : fault == 2 ? 2 : 31;
                vm.mockCall(SHA256_PRECOMPILE, bytes(""), new bytes(size));
            }

            (bool ok, bytes memory ret) = SHA256_PRECOMPILE.staticcall(hex"00");
            if (fault == 0) {
                assertFalse(ok, "revert mock inactive");
            } else {
                uint256 size = fault == 1 ? 0 : fault == 2 ? 2 : 31;
                assertTrue(ok, "return mock reverted");
                assertEq(ret, new bytes(size), "return mock inactive");
            }

            assertFalse(_acceptedWithGas(data, VERIFY_GAS), "accepted zero-root negative after SHA-256 failure");
            assertTrue(_revertsWithGas(data, VERIFY_GAS), "a word was returned after SHA-256 failure");
            vm.clearMockedCalls();
            assertTrue(_word(verifier, positiveCall, "restored anchor"));
            assertFalse(_word(verifier, data, "restored zero-root negative"));
        }
    }

    /// @dev Layer-0 prefixes for the anchor: FORS_TREE (site h) and WOTS_HASH (in-place chain site).
    function _tweakPrefixes(DiffCase memory c) internal pure returns (bytes[2] memory prefixes) {
        bytes memory r = new bytes(16);
        bytes memory seed = new bytes(16);
        for (uint256 i = 0; i < 16; ++i) {
            r[i] = c.sig[i];
            seed[i] = c.pk[i];
        }
        bytes32 inner = sha256(abi.encodePacked(r, c.pk, _pureEncoding(c.ctx, c.m)));
        uint256 digest = uint256(sha256(abi.encodePacked(r, seed, inner, bytes4(0))));
        uint64 tree = uint64((digest >> 32) & ((uint256(1) << 54) - 1));
        bytes memory head = abi.encodePacked(seed, new bytes(48), bytes1(0), tree);
        prefixes[0] = abi.encodePacked(head, bytes1(uint8(3)));
        prefixes[1] = abi.encodePacked(head, bytes1(0));
    }

    /// @dev Installs `fault` on the precompile inputs that start with `prefix` (0: revert with empty data,
    /// 1: empty return, 2: 31-byte return, 3: revert with 32 bytes), then checks that the mock answers such an input and that another
    /// input still reaches the real precompile.
    function _injectTweakFault(bytes memory prefix, uint256 fault) internal {
        bool shouldRevert = fault == 0 || fault == 3;
        uint256 size = fault == 3 ? 32 : fault == 2 ? 31 : 0;
        if (shouldRevert) {
            vm.mockCallRevert(SHA256_PRECOMPILE, prefix, new bytes(size));
        } else {
            vm.mockCall(SHA256_PRECOMPILE, prefix, new bytes(size));
        }
        (bool okMock, bytes memory mocked) = SHA256_PRECOMPILE.staticcall(abi.encodePacked(prefix, bytes32(0)));
        assertEq(okMock, !shouldRevert, "unexpected mock status");
        assertEq(mocked.length, size, "unexpected mock returndata size");
        (bool okReal, bytes memory real) = SHA256_PRECOMPILE.staticcall(hex"00");
        assertTrue(okReal && real.length == 32, "an unmatched input does not reach the precompile");
        assertEq(bytes32(real), SHA256_OF_ZERO_BYTE, "an unmatched input is mocked");
    }

    /// @dev H_msg runs on the real precompile. Prefix [0] makes the first FORS leaf fail (the shared helper of
    /// F, H and T); prefix [1] makes only the layer-0 WOTS+ chain steps fail (the in-place call of the chain
    /// loop). Every fault reverts the verification. The global faults above stop at the first H_msg call and
    /// never reach these two call sites.
    function test_gas_sha256Failure_inTweakableHashes_reverts() public {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        bytes[2] memory prefixes = _tweakPrefixes(_case(json, _caseIndex(json, cases, "pos/k0/d0/det")));
        for (uint256 site = 0; site < 2; ++site) {
            for (uint256 fault = 0; fault < 4; ++fault) {
                _injectTweakFault(prefixes[site], fault);
                assertTrue(_revertsWithGas(positiveCall, VERIFY_GAS), "a word was returned after a failing hash");
                vm.clearMockedCalls();
                assertTrue(_word(verifier, positiveCall, "restored anchor"));
            }
        }
    }

    function test_gas_sha256PrecompileReverts_neverAccepted() public {
        vm.mockCallRevert(SHA256_PRECOMPILE, bytes(""), bytes("mocked SHA-256 failure"));
        (bool ok,) = SHA256_PRECOMPILE.staticcall(hex"00");
        assertFalse(ok, "the mock is not active");
        assertFalse(_acceptedWithGas(positiveCall, VERIFY_GAS), "accepted with a reverting precompile");
        assertTrue(_revertsWithGas(positiveCall, VERIFY_GAS), "a word was returned with a reverting precompile");
    }

    function test_gas_sha256PrecompileShortReturn_neverAccepted() public {
        vm.mockCall(SHA256_PRECOMPILE, bytes(""), hex"0102");
        (bool ok, bytes memory ret) = SHA256_PRECOMPILE.staticcall(hex"00");
        assertTrue(ok && ret.length == 2, "the mock is not active");
        assertFalse(_acceptedWithGas(positiveCall, VERIFY_GAS), "accepted with a 2-byte precompile output");
        assertTrue(_revertsWithGas(positiveCall, VERIFY_GAS), "a word was returned with a 2-byte precompile output");
    }

    function test_gas_sha256PrecompileEmptyReturn_neverAccepted() public {
        vm.mockCall(SHA256_PRECOMPILE, bytes(""), bytes(""));
        (bool ok, bytes memory ret) = SHA256_PRECOMPILE.staticcall(hex"00");
        assertTrue(ok && ret.length == 0, "the mock is not active");
        assertFalse(_acceptedWithGas(positiveCall, VERIFY_GAS), "accepted with an empty precompile output");
        assertTrue(_revertsWithGas(positiveCall, VERIFY_GAS), "a word was returned with an empty precompile output");
    }

    function test_gas_sha256PrecompileConstantOutput_neverAccepted() public {
        bytes32 constantWord = keccak256("constant SHA-256 output");
        vm.mockCall(SHA256_PRECOMPILE, bytes(""), abi.encode(constantWord));
        (bool ok, bytes memory ret) = SHA256_PRECOMPILE.staticcall(hex"00");
        assertTrue(ok && bytes32(ret) == constantWord, "the mock is not active");
        assertFalse(_acceptedWithGas(positiveCall, VERIFY_GAS), "accepted with a constant precompile output");
    }
}

/// @notice The level scan and the dense scan of SlhGasScan, repeated on one boundary positive of
/// boundary.json with its own threshold. One concrete contract per positive keeps each contract light.
abstract contract SlhGasBoundaryScan is SlhGasScan {
    bytes internal boundaryCall;
    uint256 internal boundaryThreshold;
    string internal boundaryId;

    /// @dev Id of the boundary positive in boundary.json.
    function _boundaryId() internal pure virtual returns (string memory);

    function setUp() public override {
        super.setUp();
        boundaryId = _boundaryId();
        (string memory json, uint256 cases,) = _diffFile("boundary.json");
        assertEq(cases, 6, "boundary positives");
        DiffCase memory c = _case(json, _caseIndex(json, cases, boundaryId));
        assertEq(c.category, "positive.boundary", string.concat(boundaryId, ": category"));
        assertTrue(c.expected, string.concat(boundaryId, ": not a positive"));
        assertFalse(c.internalApi, string.concat(boundaryId, ": not a verifyPure case"));
        boundaryCall = _pureCall(c.pk, c.ctx, c.m, c.sig);
        boundaryThreshold = _threshold(boundaryCall);
    }

    function test_gas_boundary_acceptedAtOwnThreshold_notOneBelow() public {
        _atThreshold(boundaryCall, boundaryThreshold, boundaryId);
        emit log_named_uint(string.concat("verifyPure gas threshold (", boundaryId, ")"), boundaryThreshold);
    }

    function test_gas_boundary_belowOwnThreshold_levels_neverAccepted() public view {
        _levelScan(boundaryCall, boundaryThreshold, boundaryId);
    }

    function test_gas_boundary_denseScan_512to385BelowOwnThreshold_neverAccepted() public view {
        _denseScan(boundaryCall, boundaryThreshold, 512, 385, boundaryId);
    }

    function test_gas_boundary_denseScan_384to257BelowOwnThreshold_neverAccepted() public view {
        _denseScan(boundaryCall, boundaryThreshold, 384, 257, boundaryId);
    }

    function test_gas_boundary_denseScan_256to129BelowOwnThreshold_neverAccepted() public view {
        _denseScan(boundaryCall, boundaryThreshold, 256, 129, boundaryId);
    }

    function test_gas_boundary_denseScan_128to1BelowOwnThreshold_neverAccepted() public view {
        _denseScan(boundaryCall, boundaryThreshold, 128, 1, boundaryId);
    }
}

/// @notice idx_leaf = 0 in layer 0 (and 511 in layer 6).
contract SlhGasBoundaryLeaf0Test is SlhGasBoundaryScan {
    function _boundaryId() internal pure override returns (string memory) {
        return "bnd/leaf0";
    }
}

/// @notice idx_leaf = 511 in layer 0 (and 0 in layer 6).
contract SlhGasBoundaryLeaf511Test is SlhGasBoundaryScan {
    function _boundaryId() internal pure override returns (string memory) {
        return "bnd/leaf511";
    }
}

/// @notice FORS index 0 in tree 0.
contract SlhGasBoundaryFors0Test is SlhGasBoundaryScan {
    function _boundaryId() internal pure override returns (string memory) {
        return "bnd/fors0";
    }
}

/// @notice FORS index 4095 in tree 13.
contract SlhGasBoundaryFors4095Test is SlhGasBoundaryScan {
    function _boundaryId() internal pure override returns (string memory) {
        return "bnd/fors4095";
    }
}
