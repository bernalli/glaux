// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {CHECKS_HASH} from "../../src/GlauxCold.sol";
import {GlauxChecks} from "../../src/GlauxChecks.sol";
import {BadState, P256_SOFT_HASH, SLH_VERIFIER_HASH} from "../../src/lib/GlauxConstants.sol";

contract GlauxChecksHashTest is Test {
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    /// @dev A second address for a curve backend: empty until a test places code there.
    address internal constant OTHER_SOFT_ADDR = address(0xA013);
    /// @dev A second address for an SLH verifier: empty until a test places code there.
    address internal constant OTHER_SLH_ADDR = address(0xA014);
    string internal constant CHECKS_ARTIFACT = "GlauxChecks.sol:GlauxChecks";
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";
    string internal constant P256_SOFT_ARTIFACT = "P256Verifier.sol:P256Verifier";
    string internal constant SLH_VERIFIER_ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";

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

    /// @notice P256_SOFT_HASH is the runtime hash of the vendored software verifier, as compiled and as placed by
    /// the fixture.
    function test_p256SoftHash_matchesVendoredRuntime() public view {
        assertEq(keccak256(vm.getDeployedCode(P256_SOFT_ARTIFACT)), P256_SOFT_HASH, "artifact runtime hash");
        assertEq(P256_SOFT_ADDR.codehash, P256_SOFT_HASH, "fixture runtime hash");
    }

    /// @notice P256_SOFT_HASH is a literal of the creation code of GlauxChecks, GlauxCold and GlauxAccount and takes
    /// no byte of any of the three runtimes: the pin costs nothing after deployment (spec §5.1).
    function test_p256SoftHash_literalInThreeCreationCodesAndInNoRuntime() public view {
        _assertPinInCreationCodeOnly(CHECKS_ARTIFACT, "GlauxChecks");
        _assertPinInCreationCodeOnly(COLD_ARTIFACT, "GlauxCold");
        _assertPinInCreationCodeOnly(ACCOUNT_ARTIFACT, "GlauxAccount");
        // The same scan on a deployed runtime, immutables filled in.
        assertEq(_occurrences32(checks.code, P256_SOFT_HASH), 0, "P256_SOFT_HASH in the deployed checks runtime");
    }

    /// @dev The creation code of an artifact ends with its runtime, so a literal found in the first and absent from
    /// the second lives in the constructor.
    function _assertPinInCreationCodeOnly(string memory artifact, string memory name) private view {
        uint256 inCreation = _occurrences32(vm.getCode(artifact), P256_SOFT_HASH);
        uint256 inRuntime = _occurrences32(vm.getDeployedCode(artifact), P256_SOFT_HASH);
        assertGt(inCreation, 0, string.concat(name, ": P256_SOFT_HASH missing from the creation code"));
        assertEq(inRuntime, 0, string.concat(name, ": P256_SOFT_HASH in the runtime"));
    }

    // ------------------------------------------------------------------------- curve backend pin: GlauxChecks

    /// @notice The checks constructor refuses a curve backend without code: the zero address, an untouched address
    /// and an address with a balance (spec §5.1). Control: the same constructor accepts the pinned runtime.
    function test_checksConstructor_rejectsCurveBackendWithoutCode() public {
        _createChecks(P256_SOFT_ADDR, SLH_VERIFIER_ADDR);

        _expectChecksBadState(address(0), SLH_VERIFIER_ADDR);

        assertEq(OTHER_SOFT_ADDR.code.length, 0, "fixture: the empty address has code");
        _expectChecksBadState(OTHER_SOFT_ADDR, SLH_VERIFIER_ADDR);

        _fundWithoutCode(OTHER_SOFT_ADDR);
        _expectChecksBadState(OTHER_SOFT_ADDR, SLH_VERIFIER_ADDR);
    }

    /// @notice The checks constructor refuses a curve backend whose runtime differs from the pinned one by one bit.
    /// Control: the unchanged runtime at the same address is accepted.
    function test_checksConstructor_rejectsCurveBackendWithOneChangedBit() public {
        vm.etch(OTHER_SOFT_ADDR, P256_SOFT_ADDR.code);
        _createChecks(OTHER_SOFT_ADDR, SLH_VERIFIER_ADDR);

        _etchChangedBackend(OTHER_SOFT_ADDR);
        _expectChecksBadState(OTHER_SOFT_ADDR, SLH_VERIFIER_ADDR);
    }

    /// @notice The checks constructor refuses the curve backend as the SLH verifier: it pins both verifier code hashes
    /// and P256_SOFT_HASH != SLH_VERIFIER_HASH, so the two roles are bound to two addresses for good and no runtime
    /// check repeats it (spec §5.1).
    function test_checksConstructor_rejectsCurveBackendAsSlhVerifier() public {
        assertTrue(P256_SOFT_HASH != SLH_VERIFIER_HASH, "the two verifier pins coincide");
        assertEq(P256_SOFT_ADDR.codehash, P256_SOFT_HASH, "fixture: the curve backend is not the pinned runtime");
        _expectChecksBadState(P256_SOFT_ADDR, P256_SOFT_ADDR);
        vm.expectRevert(BadState.selector);
        new GlauxChecks(P256_SOFT_ADDR, P256_SOFT_ADDR);
    }

    // ---------------------------------------------------------------------------- SLH verifier pin: GlauxChecks

    /// @notice SLH_VERIFIER_HASH is the runtime hash of GlauxSlhVerifier, as compiled and as placed by the fixture.
    function test_slhVerifierHash_matchesRuntime() public view {
        assertEq(keccak256(vm.getDeployedCode(SLH_VERIFIER_ARTIFACT)), SLH_VERIFIER_HASH, "artifact runtime hash");
        assertEq(SLH_VERIFIER_ADDR.codehash, SLH_VERIFIER_HASH, "fixture runtime hash");
    }

    /// @notice SLH_VERIFIER_HASH is a literal of the creation code of GlauxChecks and takes no byte of its runtime,
    /// neither the template nor the deployed code with its immutables filled in (spec §5.1).
    function test_slhVerifierHash_literalInChecksCreationCodeOnly() public view {
        assertGt(_occurrences32(vm.getCode(CHECKS_ARTIFACT), SLH_VERIFIER_HASH), 0, "SLH_VERIFIER_HASH missing from BC");
        assertEq(
            _occurrences32(vm.getDeployedCode(CHECKS_ARTIFACT), SLH_VERIFIER_HASH),
            0,
            "SLH_VERIFIER_HASH in the checks runtime template"
        );
        assertEq(_occurrences32(checks.code, SLH_VERIFIER_HASH), 0, "SLH_VERIFIER_HASH in the deployed runtime");
    }

    /// @notice The checks constructor refuses an SLH verifier without code: the zero address, an untouched address
    /// and an address with a balance (spec §5.1). Control: the same constructor accepts the pinned runtime.
    function test_checksConstructor_rejectsSlhVerifierWithoutCode() public {
        _createChecks(P256_SOFT_ADDR, SLH_VERIFIER_ADDR);

        _expectChecksBadState(P256_SOFT_ADDR, address(0));

        assertEq(OTHER_SLH_ADDR.code.length, 0, "fixture: the empty address has code");
        _expectChecksBadState(P256_SOFT_ADDR, OTHER_SLH_ADDR);

        _fundWithoutCode(OTHER_SLH_ADDR);
        _expectChecksBadState(P256_SOFT_ADDR, OTHER_SLH_ADDR);
    }

    /// @notice The checks constructor refuses an SLH verifier whose runtime differs from the pinned one by one bit.
    /// Control: the unchanged runtime at the same address is accepted.
    function test_checksConstructor_rejectsSlhVerifierWithOneChangedBit() public {
        bytes memory runtime = SLH_VERIFIER_ADDR.code;
        assertEq(keccak256(runtime), SLH_VERIFIER_HASH, "fixture: the source runtime is not the pinned one");
        vm.etch(OTHER_SLH_ADDR, runtime);
        _createChecks(P256_SOFT_ADDR, OTHER_SLH_ADDR);

        runtime[0] ^= bytes1(0x01);
        vm.etch(OTHER_SLH_ADDR, runtime);
        assertEq(OTHER_SLH_ADDR.code.length, runtime.length, "fixture: the changed runtime has another length");
        assertTrue(OTHER_SLH_ADDR.codehash != SLH_VERIFIER_HASH, "fixture: the changed runtime keeps the pinned hash");
        _expectChecksBadState(P256_SOFT_ADDR, OTHER_SLH_ADDR);
    }

    // --------------------------------------------------------------------------- curve backend pin: GlauxCold

    /// @notice The cold constructor refuses a curve backend without code while the checks contract is the pinned
    /// one (spec §5.1). Control: the same constructor accepts the pinned pair.
    function test_coldConstructor_rejectsCurveBackendWithoutCode() public {
        address cold = deployCode(COLD_ARTIFACT, abi.encode(P256_SOFT_ADDR, checks));
        assertGt(cold.code.length, 0, "control: the pinned pair is refused");

        _expectColdBadState(address(0), checks);

        assertEq(OTHER_SOFT_ADDR.code.length, 0, "fixture: the empty address has code");
        _expectColdBadState(OTHER_SOFT_ADDR, checks);

        _fundWithoutCode(OTHER_SOFT_ADDR);
        _expectColdBadState(OTHER_SOFT_ADDR, checks);
    }

    /// @notice The cold constructor refuses a curve backend whose runtime differs from the pinned one by one bit.
    /// Control: the unchanged runtime at the same address is accepted.
    function test_coldConstructor_rejectsCurveBackendWithOneChangedBit() public {
        vm.etch(OTHER_SOFT_ADDR, P256_SOFT_ADDR.code);
        address cold = deployCode(COLD_ARTIFACT, abi.encode(OTHER_SOFT_ADDR, checks));
        assertGt(cold.code.length, 0, "control: the pinned copy is refused");

        _etchChangedBackend(OTHER_SOFT_ADDR);
        _expectColdBadState(OTHER_SOFT_ADDR, checks);
    }

    // ------------------------------------------------------------------------------ checks pin: GlauxCold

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
        // The other curve backend carries the pinned runtime at another address, so the checks constructor accepts
        // it and only the embedded address moves the runtime hash.
        vm.etch(OTHER_SOFT_ADDR, P256_SOFT_ADDR.code);
        address otherF = address(new GlauxChecks(OTHER_SOFT_ADDR, SLH_VERIFIER_ADDR));
        assertTrue(otherF.codehash != CHECKS_HASH, "fixture: another curve backend, same hash");
        _expectConstructorBadState(otherF);
        // The other SLH verifier carries the pinned runtime, so the checks constructor accepts it.
        vm.etch(OTHER_SLH_ADDR, SLH_VERIFIER_ADDR.code);
        address otherV = address(new GlauxChecks(P256_SOFT_ADDR, OTHER_SLH_ADDR));
        assertTrue(otherV.codehash != CHECKS_HASH, "fixture: another SLH verifier, same hash");
        _expectConstructorBadState(otherV);
        assertGt(P256_SOFT_ADDR.code.length, 0, "fixture: the curve backend has no code");
        _expectConstructorBadState(P256_SOFT_ADDR);
    }

    function _expectConstructorBadState(address candidate) private {
        _expectColdBadState(P256_SOFT_ADDR, candidate);
    }

    function _expectColdBadState(address p256Soft, address candidate) private {
        _expectCreateBadState(abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(p256Soft, candidate)));
    }

    function _expectChecksBadState(address p256Soft, address slhVerifier) private {
        _expectCreateBadState(abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(p256Soft, slhVerifier)));
    }

    /// @dev CREATE of the checks contract with these arguments; fails the test when the constructor refuses them.
    function _createChecks(address p256Soft, address slhVerifier) private returns (address created) {
        bytes memory initcode = abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(p256Soft, slhVerifier));
        (created,) = _create(initcode);
        assertTrue(created != address(0), "control: the checks constructor refused its arguments");
        assertGt(created.code.length, 0, "control: the created checks contract has no code");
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

    function _expectCreateBadState(bytes memory initcode) private {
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
