// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {PqbKit, PqbJson, PqbRejected} from "./PqbKit.sol";
import {PqbVectorPins} from "./PqbVectorPins.sol";

abstract contract PqbParityCasesCheck is Test {
    string private constant SETUP_ERROR = "GLAUX_KIT_PARITY_CASES must point to a directory under test/vectors/ with index.json.\n"
        "From the repository root, prepare the corpus in $pqb_dir as described in test/pq/README.md, then run:\n"
        "pqb_cases_dir=$(mktemp -d /tmp/glaux-pqb-cases.XXXXXX) &&\n"
        "python3 scripts/oracle/tests/kit_parity_cases.py \"$pqb_dir\" \"$pqb_cases_dir/cases\" &&\n"
        "rm -rf test/vectors/cases &&\n" "mkdir -p test/vectors/cases/ &&\n"
        "cp -R \"$pqb_cases_dir/cases/.\" test/vectors/cases/ &&\n" "export GLAUX_KIT_PARITY_CASES=test/vectors/cases";

    function _requireParityCases(string memory variable) internal view {
        string memory indexPath = string.concat(vm.envOr(variable, string("")), "/index.json");
        bool underVectors = vm.indexOf(indexPath, "test/vectors/") == 0 || vm.indexOf(indexPath, "./test/vectors/") == 0
            || vm.indexOf(indexPath, string.concat(vm.projectRoot(), "/test/vectors/")) == 0;
        require(underVectors && !vm.contains(indexPath, "/../") && _parityIndexIsFile(indexPath), SETUP_ERROR);
    }

    function _parityIndexIsFile(string memory path) internal view virtual returns (bool) {
        try vm.isFile(path) returns (bool present) {
            return present;
        } catch {
            return false;
        }
    }
}

/// @notice One independent reader invocation per reference decision (plan §3).
contract PqbKitParityTest is PqbKit, PqbParityCasesCheck {
    function setUp() public override {
        installReaderVerifier();
    }

    // Foundry hides fixture reverts, so report setup instructions from an ordinary test.
    function test_parityCasesPrepared() public view {
        _requireParityCases("GLAUX_KIT_PARITY_CASES");
    }

    function _index() private view returns (string memory) {
        return vm.readFile(string.concat(vm.envString("GLAUX_KIT_PARITY_CASES"), "/index.json"));
    }

    function fixtureDocument() public view returns (string[] memory names) {
        names = vm.parseJsonStringArray(_index(), ".corpus");
        require(names.length == PqbVectorPins.GENERATED_FILES, "incomplete reference inventory");
        bytes memory previous;
        for (uint256 i = 0; i < names.length; i++) {
            bytes memory file = abi.encodePacked(names[i], ".json");
            require(_before(previous, file) < 0, "duplicate or unordered reference inventory");
            previous = file;
        }
    }

    function fixtureMutation() public view returns (string[] memory names) {
        names = vm.parseJsonStringArray(_index(), ".mutations");
        require(names.length != 0, "missing reference mutations");
    }

    function table_corpus(string calldata document) public view {
        string memory file = string.concat(document, ".json");
        (bytes32 sha, string memory family, string memory spec) = this.manifestRowExt(file);
        string memory directory = vm.envOr("GLAUX_PQ_CORPUS", string("test/vectors/pqb"));
        validate(readDocument(readBytes(string.concat(directory, "/", file)), file, sha, family, spec));
    }

    function validateFile(string calldata path) external view {
        validate(PqbJson.parse(readBytes(path)));
    }

    function table_mutations(string calldata mutation) public view {
        string[] memory accepted = vm.parseJsonStringArray(_index(), ".accept");
        bool expected;
        for (uint256 i = 0; i < accepted.length; i++) {
            if (eq(accepted[i], mutation)) expected = true;
        }
        string memory path = string.concat(vm.envString("GLAUX_KIT_PARITY_CASES"), "/", mutation);
        // Only a typed reader rejection counts as a negative decision.
        try this.validateFile(path) {
            assertTrue(expected, mutation);
        } catch (bytes memory reason) {
            assertEq(bytes4(reason), PqbRejected.selector, mutation);
            assertFalse(expected, mutation);
            string memory key = string.concat('.causes["', mutation, '"]');
            string memory cause = vm.parseJsonString(_index(), key);
            if (bytes(cause).length != 0) {
                assertEq(reason, abi.encodeWithSelector(PqbRejected.selector, cause), mutation);
            }
        }
    }
}
