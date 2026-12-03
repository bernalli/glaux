// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {COLD_HASH} from "../../src/GlauxAccount.sol";
import {GlauxCold} from "../../src/GlauxCold.sol";
import {BadState} from "../../src/lib/GlauxConstants.sol";

contract GlauxColdHashTest is Test {
    address internal constant P256_SOFT_ADDR = address(0xA003);
    address internal constant SLH_VERIFIER_ADDR = address(0xA004);
    address internal constant CHECKS_ADDR = address(0xA005);
    address internal constant COLD_ADDR = address(0xA006);
    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";

    function setUp() public {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
    }

    function test_coldHash_matchesDeployedRuntime() public {
        assertEq(COLD_ADDR.codehash, COLD_HASH);
        address account = deployCode(ACCOUNT_ARTIFACT, abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        assertGt(account.code.length, 0);
    }

    /// @notice COLD_HASH is a literal of the creation code of GlauxAccount and takes no byte of its runtime (spec
    /// §5.1).
    function test_coldHash_literalInCreationCodeOnly() public view {
        assertGt(_occurrences32(vm.getCode(ACCOUNT_ARTIFACT), COLD_HASH), 0, "COLD_HASH missing from BI");
        assertEq(_occurrences32(vm.getDeployedCode(ACCOUNT_ARTIFACT), COLD_HASH), 0, "COLD_HASH in the account runtime");
    }

    function test_accountConstructor_rejectsMissingOrChangedColdCode() public {
        bytes memory runtime = COLD_ADDR.code;
        vm.etch(COLD_ADDR, "");
        _expectAccountBadState();

        // The same address with a balance and no code.
        vm.deal(COLD_ADDR, 1 wei);
        assertEq(COLD_ADDR.codehash, keccak256(""), "fixture: the funded address is not an account without code");
        _expectAccountBadState();

        runtime[0] ^= bytes1(0x01);
        vm.etch(COLD_ADDR, runtime);
        _expectAccountBadState();
    }

    /// @notice The pinned hash covers the three addresses embedded in the cold runtime: its curve backend, its
    /// checks contract and its own address.
    function test_accountConstructor_rejectsColdBoundToOtherAddresses() public {
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(address(0xA013), CHECKS_ADDR), COLD_ADDR);
        assertTrue(COLD_ADDR.codehash != COLD_HASH, "another curve backend, same hash");
        _expectAccountBadState(COLD_ADDR);

        address checksCopy = address(0xA015);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), checksCopy);
        assertEq(checksCopy.codehash, CHECKS_ADDR.codehash, "the copy is not the same checks runtime");
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, checksCopy), COLD_ADDR);
        assertTrue(COLD_ADDR.codehash != COLD_HASH, "another checks address, same hash");
        _expectAccountBadState(COLD_ADDR);

        address moved = address(0xA016);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), moved);
        assertTrue(moved.codehash != COLD_HASH, "another own address, same hash");
        _expectAccountBadState(moved);
    }

    function test_coldConstructor_rejectsChangedChecksCode() public {
        bytes memory runtime = CHECKS_ADDR.code;
        runtime[0] ^= bytes1(0x01);
        vm.etch(CHECKS_ADDR, runtime);
        vm.expectRevert(BadState.selector);
        new GlauxCold(P256_SOFT_ADDR, CHECKS_ADDR);
    }

    function _expectAccountBadState() private {
        _expectAccountBadState(COLD_ADDR);
    }

    function _expectAccountBadState(address cold) private {
        bytes memory args = abi.encode(P256_SOFT_ADDR, cold, CHECKS_ADDR);
        bytes memory initcode = abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), args);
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
