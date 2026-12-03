// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {SlhFileChecker, SlhVectorReader} from "./SlhTestBase.sol";
import {SlhVectorPins} from "./SlhVectorPins.sol";

/// @notice Integrity of the two vector trees before any test uses them: pinned manifests, file hashes,
/// exact counts, closed directories and the exact errors of the file checker. The expected counts are
/// written here from the ACVP sources and from the FIPS 205 parameters, not read from the generator.
contract SlhVectorIntegrityTest is SlhVectorReader {
    uint256 internal constant ACVP_FILES = 10;
    uint256 internal constant DIFF_FILES = 10;

    function _acvpCount(string memory name) internal pure returns (uint256) {
        if (_eq(name, "keygen-tg01.json")) return 10;
        if (_eq(name, "siggen-tg19.json") || _eq(name, "siggen-tg31.json")) return 7;
        if (_eq(name, "siggen-tg55.json") || _eq(name, "siggen-tg67.json")) return 7;
        if (_eq(name, "siggen-tg20.json") || _eq(name, "siggen-tg56.json")) return 12;
        if (_eq(name, "sigver-tg19.json") || _eq(name, "sigver-tg20.json") || _eq(name, "sigver-tg31.json")) {
            return 14;
        }
        revert(string.concat("unexpected ACVP file ", name));
    }

    /// @dev (cases, mutations) of each differential file; the flip families follow FIPS 205 Table 2:
    /// R 16 bytes, 14 FORS trees with 12 authentication nodes, 7 layers with 35 WOTS+ chains and 9 nodes,
    /// every node flipped at its first and its last byte.
    function _diffCounts(string memory name) internal pure returns (uint256 cases, uint256 mutations) {
        if (_eq(name, "boundary.json")) return (6, 6 * 7);
        if (_eq(name, "context.json")) return (22, 10);
        if (_eq(name, "internal.json")) return (8, 11);
        if (_eq(name, "message.json")) return (1, 32 + 5 + 2);
        if (_eq(name, "mode.json")) return (32, 0);
        if (_eq(name, "pk.json")) return (1, 16 + 16 + 1 + 1 + 2 + 2 + 10);
        if (_eq(name, "positive.json")) return (11 + 4 + 18, 11 + 17 + 1);
        if (_eq(name, "sig-fors.json")) return (1, 16 + 14 * 2 + 14 * 12 * 2);
        if (_eq(name, "sig-ht.json")) return (1, 7 * 35 * 2 + 7 * 9 * 2);
        if (_eq(name, "sig-other.json")) return (3, 32 + 2 + 2 + 8 + 10 + 1 + 2);
        revert(string.concat("unexpected differential file ", name));
    }

    function test_vectors_acvpManifestMatchesPin() public view {
        string memory manifest = _manifest(ACVP_ROOT, SlhVectorPins.ACVP_MANIFEST);
        assertEq(_length(manifest, ".files"), ACVP_FILES, "ACVP manifest entries");
        assertEq(
            vm.parseJsonString(manifest, ".source.commit"),
            "975de31eb83d87039ec88934fdc47d8c312b892d",
            "ACVP source commit"
        );
    }

    function test_vectors_diffManifestMatchesPin() public view {
        string memory manifest = _manifest(DIFF_ROOT, SlhVectorPins.DIFF_MANIFEST);
        assertEq(_length(manifest, ".files"), DIFF_FILES, "differential manifest entries");
    }

    /// @dev Every ACVP file has its manifest hash and the ACVP case count: sigVer 3 x 14 (2 valid each),
    /// sigGen 7 + 12 + 7 deterministic and 7 + 12 + 7 hedged, keyGen 10.
    function test_vectors_acvpEveryFileMatchesManifestAndSourceCounts() public view {
        string memory manifest = _manifest(ACVP_ROOT, SlhVectorPins.ACVP_MANIFEST);
        uint256 total;
        uint256 passed;
        for (uint256 i = 0; i < ACVP_FILES; ++i) {
            string memory name = vm.parseJsonString(manifest, _key(".files", i, "path"));
            (string memory json, uint256 count) = _acvpFile(name);
            assertEq(count, _acvpCount(name), string.concat(name, ": case count"));
            if (_eq(vm.parseJsonString(json, ".mode"), "sigVer")) {
                for (uint256 j = 0; j < count; ++j) {
                    if (vm.parseJsonBool(json, _key(".vectors", j, "testPassed"))) ++passed;
                }
            }
            total += count;
        }
        assertEq(total, 10 + 52 + 42, "ACVP cases in total");
        assertEq(passed, 6, "valid sigVer cases (2 per group)");
    }

    function test_vectors_diffEveryFileMatchesManifestAndStructureCounts() public view {
        string memory manifest = _manifest(DIFF_ROOT, SlhVectorPins.DIFF_MANIFEST);
        uint256 totalCases;
        uint256 totalMutations;
        for (uint256 i = 0; i < DIFF_FILES; ++i) {
            string memory name = vm.parseJsonString(manifest, _key(".files", i, "path"));
            (, uint256 cases, uint256 mutations) = _diffFile(name);
            (uint256 expectedCases, uint256 expectedMutations) = _diffCounts(name);
            assertEq(cases, expectedCases, string.concat(name, ": cases"));
            assertEq(mutations, expectedMutations, string.concat(name, ": mutations"));
            totalCases += cases;
            totalMutations += mutations;
        }
        assertEq(totalCases, 108, "differential cases in total");
        assertEq(totalMutations, 1232, "differential mutations in total");
    }

    function _assertClosedDirectory(string memory root, string memory manifest, uint256 listed, uint256 extra)
        internal
        view
    {
        VmSafe.DirEntry[] memory entries = vm.readDir(root);
        assertEq(entries.length, listed + extra, string.concat(root, ": directory entries"));
        for (uint256 i = 0; i < entries.length; ++i) {
            assertFalse(entries[i].isDir, string.concat(entries[i].path, ": unexpected directory"));
            bool known = _endsWith(entries[i].path, "/MANIFEST.json") || _endsWith(entries[i].path, "/README.md");
            for (uint256 j = 0; j < listed && !known; ++j) {
                string memory name = vm.parseJsonString(manifest, _key(".files", j, "path"));
                known = _endsWith(entries[i].path, string.concat("/", name));
            }
            assertTrue(known, string.concat(entries[i].path, ": file not listed in the manifest"));
        }
    }

    function _endsWith(string memory value, string memory suffix) internal pure returns (bool) {
        bytes memory a = bytes(value);
        bytes memory b = bytes(suffix);
        if (b.length > a.length) return false;
        for (uint256 i = 0; i < b.length; ++i) {
            if (a[a.length - b.length + i] != b[i]) return false;
        }
        return true;
    }

    /// @dev acvp/ holds the listed files, MANIFEST.json and README.md, nothing else.
    function test_vectors_acvpDirectoryIsClosed() public view {
        string memory manifest = _manifest(ACVP_ROOT, SlhVectorPins.ACVP_MANIFEST);
        _assertClosedDirectory("test/vectors/acvp", manifest, ACVP_FILES, 2);
    }

    /// @dev slh-diff/ holds the listed files and MANIFEST.json, nothing else.
    function test_vectors_diffDirectoryIsClosed() public view {
        string memory manifest = _manifest(DIFF_ROOT, SlhVectorPins.DIFF_MANIFEST);
        _assertClosedDirectory("test/vectors/slh-diff", manifest, DIFF_FILES, 1);
    }

    // ------------------------------------------------------------------ exact errors of the checker

    function _checkerCall(bytes memory raw, bytes32 sha, uint256 expected, uint256 actual)
        internal
        view
        returns (bool ok, bytes memory ret)
    {
        (ok, ret) =
            address(checker).staticcall(abi.encodeCall(SlhFileChecker.check, (raw, sha, expected, actual, 0, 0)));
    }

    function _keygenFile() internal view returns (bytes memory raw, bytes32 sha, uint256 count) {
        string memory manifest = _manifest(ACVP_ROOT, SlhVectorPins.ACVP_MANIFEST);
        uint256 entry = _entry(manifest, "keygen-tg01.json");
        raw = bytes(vm.readFile(string.concat(ACVP_ROOT, "keygen-tg01.json")));
        sha = vm.parseJsonBytes32(manifest, _key(".files", entry, "sha256"));
        count = vm.parseJsonUint(manifest, _key(".files", entry, "count"));
    }

    function test_vectors_checker_acceptsTheCommittedFile() public view {
        (bytes memory raw, bytes32 sha, uint256 count) = _keygenFile();
        (bool ok,) = _checkerCall(raw, sha, count, count);
        assertTrue(ok, "the committed keyGen file is rejected");
    }

    function test_vectors_checker_oneByteChanged_revertsFileHashMismatch() public view {
        (bytes memory raw, bytes32 sha, uint256 count) = _keygenFile();
        raw[raw.length / 2] = bytes1(uint8(raw[raw.length / 2]) ^ 0x01);
        (bool ok, bytes memory ret) = _checkerCall(raw, sha, count, count);
        assertFalse(ok, "a changed file is accepted");
        assertEq(
            keccak256(ret),
            keccak256(abi.encodeWithSelector(SlhFileChecker.FileHashMismatch.selector, sha, sha256(raw))),
            "revert data differs from FileHashMismatch(expected, actual)"
        );
    }

    function test_vectors_checker_countAboveAndBelow_revertCountMismatch() public view {
        (bytes memory raw, bytes32 sha, uint256 count) = _keygenFile();
        for (uint256 delta = 0; delta < 2; ++delta) {
            uint256 declared = delta == 0 ? count + 1 : count - 1;
            (bool ok, bytes memory ret) = _checkerCall(raw, sha, declared, count);
            assertFalse(ok, "a wrong count is accepted");
            assertEq(
                keccak256(ret),
                keccak256(abi.encodeWithSelector(SlhFileChecker.CountMismatch.selector, declared, count)),
                "revert data differs from CountMismatch(expected, actual)"
            );
        }
    }

    function test_vectors_checker_zeroCases_revertsNoCases() public view {
        (bytes memory raw, bytes32 sha,) = _keygenFile();
        (bool ok, bytes memory ret) = _checkerCall(raw, sha, 0, 0);
        assertFalse(ok, "a file without cases is accepted");
        assertEq(keccak256(ret), keccak256(abi.encodeWithSelector(SlhFileChecker.NoCases.selector)), "NoCases()");
    }

    /// @dev The probe that counts array elements agrees with the declared counts in both directions.
    function test_vectors_lengthProbe_countsExactly() public view {
        (string memory json, uint256 count) = _acvpFile("sigver-tg19.json");
        assertEq(_length(json, ".vectors"), count, "probe and declared count");
        assertTrue(vm.keyExistsJson(json, _key(".vectors", count - 1, "id")), "last element present");
        assertFalse(vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(count), "]")), "no extra element");
    }

    /// @dev Distribution of the sigVer reasons: 2 of each of the 7 reasons per group.
    function test_vectors_acvpSigVerReasonDistribution() public view {
        string[3] memory files = ["sigver-tg19.json", "sigver-tg20.json", "sigver-tg31.json"];
        string[7] memory reasons = [
            "valid signature and message - signature should verify successfully",
            "modified message",
            "modified signature - R",
            "modified signature - SIGFORS",
            "modified signature - SIGHT",
            "invalid signature - too small",
            "invalid signature - too large"
        ];
        for (uint256 f = 0; f < files.length; ++f) {
            (string memory json, uint256 count) = _acvpFile(files[f]);
            for (uint256 r = 0; r < reasons.length; ++r) {
                uint256 seen;
                for (uint256 i = 0; i < count; ++i) {
                    if (_eq(vm.parseJsonString(json, _key(".vectors", i, "reason")), reasons[r])) ++seen;
                }
                assertEq(seen, 2, string.concat(files[f], ": ", reasons[r]));
            }
        }
    }
}
