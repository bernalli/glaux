// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PqbParityCasesCheck} from "./PqbKitParity.t.sol";

contract PqbKitParityCasesTest is PqbParityCasesCheck {
    string private constant EXPECTED_ERROR = "GLAUX_KIT_PARITY_CASES must point to a directory under test/vectors/ with index.json.\n"
        "From the repository root, prepare the corpus in $pqb_dir as described in test/pq/README.md, then run:\n"
        "pqb_cases_dir=$(mktemp -d /tmp/glaux-pqb-cases.XXXXXX) &&\n"
        "python3 scripts/oracle/tests/kit_parity_cases.py \"$pqb_dir\" \"$pqb_cases_dir/cases\" &&\n"
        "rm -rf test/vectors/cases &&\n" "mkdir -p test/vectors/cases/ &&\n"
        "cp -R \"$pqb_cases_dir/cases/.\" test/vectors/cases/ &&\n" "export GLAUX_KIT_PARITY_CASES=test/vectors/cases";

    string private presentIndex;

    // Simulate file presence so these tests need neither generated cases nor disk writes.
    function _parityIndexIsFile(string memory path) internal view override returns (bool) {
        return keccak256(bytes(path)) == keccak256(bytes(presentIndex));
    }

    function checkParityCases(string calldata variable) external view {
        _requireParityCases(variable);
    }

    function _expectSetupError(string memory variable) private {
        vm.expectRevert(abi.encodeWithSignature("Error(string)", EXPECTED_ERROR));
        this.checkParityCases(variable);
    }

    function test_unsetParityCasesVariableShowsSetupInstructions() public {
        string memory variable = "GLAUX_TEST_PARITY_CASES_UNSET";
        assertFalse(vm.envExists(variable));
        _expectSetupError(variable);
    }

    function test_emptyParityCasesVariableShowsSetupInstructions() public {
        string memory variable = "GLAUX_TEST_PARITY_CASES_EMPTY";
        vm.setEnv(variable, "");
        _expectSetupError(variable);
    }

    function test_missingParityIndexShowsSetupInstructions() public {
        string memory variable = "GLAUX_TEST_PARITY_CASES_MISSING_INDEX";
        vm.setEnv(variable, "test/vectors/cases");
        _expectSetupError(variable);
    }

    function test_parityIndexOutsideVectorsShowsSetupInstructions() public {
        string memory variable = "GLAUX_TEST_PARITY_CASES_OUTSIDE";
        string[] memory rejected = new string[](10);
        rejected[0] = "out";
        rejected[1] = "/tmp/cases";
        rejected[2] = "test/vectors2/cases";
        rejected[3] = "foo/test/vectors/cases";
        rejected[4] = " test/vectors/cases";
        rejected[5] = "test/vectors/../../out";
        rejected[6] = "test/vectors/..";
        rejected[7] = "test/vectors/cases/..";
        rejected[8] = "./test/vectors/../../out";
        rejected[9] = string.concat(vm.projectRoot(), "/test/vectors/../../out");
        for (uint256 i = 0; i < rejected.length; i++) {
            vm.setEnv(variable, rejected[i]);
            presentIndex = string.concat(rejected[i], "/index.json");
            _expectSetupError(variable);
        }

        vm.setEnv(variable, "test/vectors/cases/index.json");
        presentIndex = "test/vectors/cases/index.json";
        _expectSetupError(variable);
    }

    function test_presentParityIndexPassesPreflight() public {
        string memory variable = "GLAUX_TEST_PARITY_CASES_PRESENT";
        string[] memory accepted = new string[](3);
        accepted[0] = "test/vectors/cases";
        accepted[1] = "./test/vectors/cases";
        accepted[2] = string.concat(vm.projectRoot(), "/test/vectors/cases");
        for (uint256 i = 0; i < accepted.length; i++) {
            vm.setEnv(variable, accepted[i]);
            presentIndex = string.concat(accepted[i], "/index.json");
            this.checkParityCases(variable);
        }
    }

    function test_realParityIndexFilesystemChecks() public {
        PqbParityCasesRealFsHarness realFs = new PqbParityCasesRealFsHarness();
        assertTrue(realFs.parityIndexIsFile("test/vectors/pqb/PQB-MANIFEST.json"));
        assertFalse(realFs.parityIndexIsFile("test/vectors/pqb"));
        assertFalse(realFs.parityIndexIsFile("test/vectors/pqb/index.json"));
        assertFalse(realFs.parityIndexIsFile("test/pq/README.md"));

        string memory variable = "GLAUX_TEST_PARITY_CASES_REAL_MISSING";
        vm.setEnv(variable, "test/vectors/pqb");
        vm.expectRevert(abi.encodeWithSignature("Error(string)", EXPECTED_ERROR));
        realFs.checkParityCases(variable);
    }
}

contract PqbParityCasesRealFsHarness is PqbParityCasesCheck {
    function checkParityCases(string calldata variable) external view {
        _requireParityCases(variable);
    }

    function parityIndexIsFile(string calldata path) external view returns (bool) {
        return _parityIndexIsFile(path);
    }
}
