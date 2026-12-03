// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PqbKit} from "./PqbKit.sol";

contract PqbMissingVectorTest is PqbKit {
    string private constant VECTOR_ID = "vs-14-signature-types";
    string private constant SIMULATED_READ_ERR = "simulated missing file";
    string private constant EXPECTED_CORPUS_ERROR = "PQB vector missing. Prepare the corpus from the repository root.\n"
        "pqb_dir=$(mktemp -d /tmp/glaux-pqb.XXXXXX)\n" "python3 scripts/oracle/gen_pqb_vectors.py --out \"$pqb_dir\"\n"
        "find \"$pqb_dir\" -name 'vs-*.json' -exec sh -c 'cp \"$@\" test/vectors/pqb/' sh {} +\n"
        "python3 scripts/oracle/gen_pqb_vectors.py --verify \"$pqb_dir\" && "
        "diff -qr -x PQB-MANIFEST.json \"$pqb_dir\" test/vectors/pqb\n"
        "python3 scripts/oracle/gen_pqb_vectors.py --verify test/vectors/pqb rejects the tracked "
        "PQB-MANIFEST.json as an extra file.";

    mapping(bytes32 => bool) private hiddenPaths;
    bytes32 private unreadablePath;
    bool private replaceManifest;
    bytes private replacementManifest;

    // This test only reads files and performs no signature verifications.
    function setUp() public override {}

    function _readFileRaw(string memory path) internal view override returns (bool ok, bytes memory out) {
        bytes32 key = keccak256(bytes(path));
        if (replaceManifest && key == keccak256(bytes(string.concat(PQB_DIR, MANIFEST_FILE)))) {
            return (true, replacementManifest);
        }
        if (key == unreadablePath) return (false, _errorBytes("simulated unreadable file"));
        if (hiddenPaths[key]) return (false, _errorBytes(SIMULATED_READ_ERR));
        return super._readFileRaw(path);
    }

    function _fileMissing(string memory path) internal view override returns (bool) {
        bytes32 key = keccak256(bytes(path));
        if (key == unreadablePath) return false;
        if (hiddenPaths[key]) return true;
        return super._fileMissing(path);
    }

    function test_existingUnreadableFilesPreserveReadError() public {
        string memory vectorPath = string.concat(PQB_DIR, VECTOR_ID, ".json");
        bytes memory expected = _errorBytes("simulated unreadable file");

        unreadablePath = keccak256(bytes(vectorPath));
        _expectReadRevert(vectorPath, expected, "unreadable vector was accepted");

        _hide(vectorPath);
        unreadablePath = keccak256(bytes(string.concat(PQB_DIR, MANIFEST_FILE)));
        _expectReadRevert(vectorPath, expected, "unreadable manifest was accepted");
    }

    function _errorBytes(string memory message) private pure returns (bytes memory) {
        return abi.encodeWithSignature("Error(string)", message);
    }

    function _hide(string memory path) private {
        hiddenPaths[keccak256(bytes(path))] = true;
    }

    function _expectReadRevert(string memory path, bytes memory expected, string memory label) private view {
        try this.readVectorExt(path) {
            assertTrue(false, label);
        } catch (bytes memory reason) {
            assertEq(reason, expected);
        }
    }

    function readVectorExt(string calldata path) external view returns (bytes memory) {
        return readBytes(path);
    }

    function test_missingListedVectorRevertsWithCorpusInstructions() public {
        string memory file = string.concat(VECTOR_ID, ".json");
        string memory vectorPath = string.concat(PQB_DIR, file);
        this.manifestRowExt(file);

        _hide(vectorPath);
        bytes memory expected = _errorBytes(EXPECTED_CORPUS_ERROR);
        _expectReadRevert(vectorPath, expected, "missing listed vector was accepted");

        try this.textExt(VECTOR_ID) {
            assertTrue(false, "textExt accepted missing listed vector");
        } catch (bytes memory reason) {
            assertEq(reason, expected);
        }
    }

    function test_missingManifestUsesDistinctError() public {
        string memory file = string.concat(VECTOR_ID, ".json");
        string memory manifestPath = string.concat(PQB_DIR, MANIFEST_FILE);
        string memory vectorPath = string.concat(PQB_DIR, file);

        _hide(manifestPath);
        bytes memory originalErr = _errorBytes(SIMULATED_READ_ERR);
        _expectReadRevert(manifestPath, originalErr, "missing manifest direct read was accepted");

        try this.manifestRowExt(file) {
            assertTrue(false, "manifestRowExt accepted missing manifest");
        } catch (bytes memory reason) {
            assertEq(reason, originalErr);
        }

        _hide(vectorPath);
        _expectReadRevert(
            vectorPath,
            _errorBytes(string.concat("PQB manifest missing: ", PQB_DIR, MANIFEST_FILE)),
            "missing vector without manifest was accepted"
        );
    }

    function test_missingUnlistedVectorDoesNotEmitCorpusError() public {
        string memory unlistedPath = string.concat(PQB_DIR, "vs-999999-unlisted.json");
        _hide(unlistedPath);
        _expectReadRevert(unlistedPath, _errorBytes(SIMULATED_READ_ERR), "missing unlisted vector was accepted");
    }

    function testFuzz_missingNonChildPreservesReadError(bytes32 component) public {
        string memory file = string.concat(VECTOR_ID, ".json");
        string memory segment = string(abi.encodePacked(component));
        string memory subdirPath = string.concat(PQB_DIR, segment, "/", file);
        string memory outsidePath = string.concat("test/vectors/parity/", segment, "/", file);
        bytes memory expected = _errorBytes(SIMULATED_READ_ERR);

        _hide(subdirPath);
        _hide(outsidePath);
        _hide(PQB_DIR);
        _expectReadRevert(subdirPath, expected, "nested path was accepted");
        _expectReadRevert(outsidePath, expected, "outside path was accepted");
        _expectReadRevert(PQB_DIR, expected, "empty basename was accepted");
    }

    function testFuzz_missingListedVectorRejectsUnpinnedManifest(bytes calldata candidate) public {
        string memory manifestPath = string.concat(PQB_DIR, MANIFEST_FILE);
        this.manifestRowExt(string.concat(VECTOR_ID, ".json"));
        vm.assume(sha256Of(candidate) != sha256Of(vm.readFileBinary(manifestPath)));

        string memory vectorPath = string.concat(PQB_DIR, VECTOR_ID, ".json");
        _hide(vectorPath);
        replacementManifest = candidate;
        replaceManifest = true;
        _expectReadRevert(vectorPath, _errorBytes("manifest differs from its pin"), "unpinned manifest was accepted");
    }

    function test_presentVectorPreservesDirectReadBytes() public view {
        string memory file = string.concat(VECTOR_ID, ".json");
        string memory vectorPath = string.concat(PQB_DIR, file);
        bytes memory expected = vm.readFileBinary(vectorPath);

        assertEq(this.textExt(VECTOR_ID), expected);
        assertEq(this.readVectorExt(vectorPath), expected);
    }
}
