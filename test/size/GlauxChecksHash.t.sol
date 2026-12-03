// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {CHECKS_HASH} from "../../src/GlauxCold.sol";
import {GlauxChecks} from "../../src/GlauxChecks.sol";
import {BadState} from "../../src/lib/GlauxConstants.sol";

contract GlauxChecksHashTest is Test {
    address internal constant P256_SOFT_ADDR = address(0xA003);
    address internal constant SLH_VERIFIER_ADDR = address(0xA004);
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";

    address internal checks;

    function setUp() public {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        checks = address(new GlauxChecks(P256_SOFT_ADDR, SLH_VERIFIER_ADDR));
    }

    function test_checksHash_matchesDeployedRuntime() public {
        assertEq(checks.codehash, CHECKS_HASH);
        address cold = deployCode(COLD_ARTIFACT, abi.encode(P256_SOFT_ADDR, checks));
        assertGt(cold.code.length, 0);
    }

    /// @notice CHECKS_HASH is a literal of the creation code of both GlauxCold and GlauxAccount, with the same value,
    /// and takes no byte of either runtime (spec §5.1).
    function test_checksHash_literalInBothCreationCodesAndInNoRuntime() public view {
        assertGt(_occurrences32(vm.getCode(COLD_ARTIFACT), CHECKS_HASH), 0, "CHECKS_HASH missing from BR");
        assertGt(_occurrences32(vm.getCode(ACCOUNT_ARTIFACT), CHECKS_HASH), 0, "CHECKS_HASH missing from BI");
        assertEq(_occurrences32(vm.getDeployedCode(COLD_ARTIFACT), CHECKS_HASH), 0, "CHECKS_HASH in the cold runtime");
        assertEq(
            _occurrences32(vm.getDeployedCode(ACCOUNT_ARTIFACT), CHECKS_HASH), 0, "CHECKS_HASH in the account runtime"
        );
    }

    function test_coldConstructor_rejectsOneChangedRuntimeByte() public {
        bytes memory runtime = checks.code;
        runtime[0] ^= bytes1(0x01);
        vm.etch(checks, runtime);
        _expectConstructorBadState(checks);
    }

    function test_coldConstructor_rejectsMissingChecksCode() public {
        address missing = address(0xA005);
        assertEq(missing.code.length, 0);
        _expectConstructorBadState(missing);
    }

    /// @notice An address with a balance and no code is not the checks contract.
    function test_coldConstructor_rejectsFundedAddressWithoutCode() public {
        address funded = address(0xA015);
        vm.deal(funded, 1 wei);
        assertEq(funded.code.length, 0, "fixture: the funded address has code");
        assertEq(funded.codehash, keccak256(""), "fixture: the funded address is not an account without code");
        _expectConstructorBadState(funded);
    }

    /// @notice A checks contract bound to another curve backend or to another SLH verifier, and a contract other
    /// than the checks contract, are refused.
    function test_coldConstructor_rejectsChecksOfOtherBackendsOrAnotherContract() public {
        address otherF = address(new GlauxChecks(address(0xA013), SLH_VERIFIER_ADDR));
        assertTrue(otherF.codehash != CHECKS_HASH, "fixture: another curve backend, same hash");
        _expectConstructorBadState(otherF);
        address otherV = address(new GlauxChecks(P256_SOFT_ADDR, address(0xA014)));
        assertTrue(otherV.codehash != CHECKS_HASH, "fixture: another SLH verifier, same hash");
        _expectConstructorBadState(otherV);
        assertGt(P256_SOFT_ADDR.code.length, 0, "fixture: the curve backend has no code");
        _expectConstructorBadState(P256_SOFT_ADDR);
    }

    function _expectConstructorBadState(address candidate) private {
        bytes memory initcode = abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(P256_SOFT_ADDR, candidate));
        address target = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        // Issue CREATE directly, without a revert cheatcode, so the EVM result and the constructor's original revert
        // data are what the assertions see.
        (address created, bytes memory reason) = _create(initcode);
        assertEq(created, address(0), "the refused constructor returned an address");
        assertEq(reason, abi.encodePacked(BadState.selector), "the constructor's revert data");
        assertEq(target.code.length, 0, "the address of the refused deployment holds code");
    }

    /// @dev CREATE of `initcode`: the address (zero on failure) and the return data of the creation.
    function _create(bytes memory initcode) private returns (address created, bytes memory reason) {
        assembly ("memory-safe") {
            created := create(0, add(initcode, 32), mload(initcode))
            reason := mload(0x40)
            mstore(reason, returndatasize())
            returndatacopy(add(reason, 32), 0, returndatasize())
            mstore(0x40, add(add(reason, 32), and(add(returndatasize(), 31), not(31))))
        }
    }

    /// @dev Occurrences of the 32 bytes of `word` anywhere in `code`.
    function _occurrences32(bytes memory code, bytes32 word) private pure returns (uint256 n) {
        for (uint256 i; i + 32 <= code.length; ++i) {
            bytes32 slice;
            assembly ("memory-safe") {
                slice := mload(add(add(code, 32), i))
            }
            if (slice == word) ++n;
        }
    }
}
