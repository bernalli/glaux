// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {COLD_HASH} from "../../src/GlauxAccount.sol";
import {GlauxCold} from "../../src/GlauxCold.sol";
import {BadState, P256_SOFT_HASH} from "../../src/lib/GlauxConstants.sol";

contract GlauxColdHashTest is Test {
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
    /// @dev A second address for a curve backend: empty until a test places code there.
    address internal constant OTHER_SOFT_ADDR = address(0xA013);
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
        // The other curve backend carries the pinned runtime at another address, so the cold constructor accepts it
        // and only the embedded address moves the runtime hash.
        vm.etch(OTHER_SOFT_ADDR, P256_SOFT_ADDR.code);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(OTHER_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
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

    // ------------------------------------------------------------------------------------- curve backend pin

    /// @notice The account constructor refuses a curve backend without code while the cold runtime and the checks
    /// contract are the pinned ones: the zero address, an untouched address and an address with a balance (spec
    /// §5.1). Control: the same constructor accepts the pinned triple.
    function test_accountConstructor_rejectsCurveBackendWithoutCode() public {
        address account = deployCode(ACCOUNT_ARTIFACT, abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        assertGt(account.code.length, 0, "control: the pinned triple is refused");

        _expectAccountBadState(address(0), COLD_ADDR);

        assertEq(OTHER_SOFT_ADDR.code.length, 0, "fixture: the empty address has code");
        _expectAccountBadState(OTHER_SOFT_ADDR, COLD_ADDR);

        _fundWithoutCode(OTHER_SOFT_ADDR);
        _expectAccountBadState(OTHER_SOFT_ADDR, COLD_ADDR);
    }

    /// @notice The account constructor refuses a curve backend whose runtime differs from the pinned one by one
    /// bit. Control: the unchanged runtime at the same address is accepted.
    function test_accountConstructor_rejectsCurveBackendWithOneChangedBit() public {
        vm.etch(OTHER_SOFT_ADDR, P256_SOFT_ADDR.code);
        address account = deployCode(ACCOUNT_ARTIFACT, abi.encode(OTHER_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        assertGt(account.code.length, 0, "control: the pinned copy is refused");

        _etchChangedBackend(OTHER_SOFT_ADDR);
        _expectAccountBadState(OTHER_SOFT_ADDR, COLD_ADDR);
    }

    /// @notice The cold constructor refuses a curve backend without code, or with one changed bit, while the checks
    /// contract is the pinned one (spec §5.1). Control: the same constructor accepts the pinned pair.
    function test_coldConstructor_rejectsCurveBackendWithoutCodeOrChanged() public {
        assertGt(address(new GlauxCold(P256_SOFT_ADDR, CHECKS_ADDR)).code.length, 0, "control: the pinned pair");

        vm.expectRevert(BadState.selector);
        new GlauxCold(address(0), CHECKS_ADDR);

        assertEq(OTHER_SOFT_ADDR.code.length, 0, "fixture: the empty address has code");
        vm.expectRevert(BadState.selector);
        new GlauxCold(OTHER_SOFT_ADDR, CHECKS_ADDR);

        _fundWithoutCode(OTHER_SOFT_ADDR);
        vm.expectRevert(BadState.selector);
        new GlauxCold(OTHER_SOFT_ADDR, CHECKS_ADDR);

        _etchChangedBackend(OTHER_SOFT_ADDR);
        vm.expectRevert(BadState.selector);
        new GlauxCold(OTHER_SOFT_ADDR, CHECKS_ADDR);
    }

    /// @dev Gives `at` a balance and requires that it stays an account without code.
    function _fundWithoutCode(address at) private {
        vm.deal(at, 1 wei);
        assertEq(at.code.length, 0, "fixture: the funded address has code");
        assertEq(at.codehash, keccak256(""), "fixture: the funded address is not a codeless account");
    }

    /// @dev Places at `at` the pinned curve backend runtime with the lowest bit of its first byte flipped.
    function _etchChangedBackend(address at) private {
        bytes memory runtime = P256_SOFT_ADDR.code;
        assertEq(keccak256(runtime), P256_SOFT_HASH, "fixture: the source runtime is not the pinned one");
        runtime[0] ^= bytes1(0x01);
        vm.etch(at, runtime);
        assertEq(at.code.length, P256_SOFT_ADDR.code.length, "fixture: the changed runtime has another length");
        assertTrue(at.codehash != P256_SOFT_HASH, "fixture: the changed runtime keeps the pinned hash");
    }

    function _expectAccountBadState() private {
        _expectAccountBadState(COLD_ADDR);
    }

    function _expectAccountBadState(address cold) private {
        _expectAccountBadState(P256_SOFT_ADDR, cold);
    }

    function _expectAccountBadState(address p256Soft, address cold) private {
        bytes memory args = abi.encode(p256Soft, cold, CHECKS_ADDR);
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
