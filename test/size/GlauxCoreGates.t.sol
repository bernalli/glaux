// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {BadState, P256_SOFT_HASH} from "../../src/lib/GlauxConstants.sol";
import {Acct, ConfigOp, CurveFixture, CurveModel, CurveOps, CurveRef, SpendOp} from "../spend/CurveFixture.sol";

/// @notice Gates on the three runtimes of the account core: the account implementation, its cold runtime and the
/// checks contract (spec §4.1, §5.1 and §6.2).
/// @dev The static gates read the compiled artifacts and the code deployed by the fixture: the SLH driver lives only
/// in the checks contract, neither the account nor the cold runtime can reach the SLH verifier, the account
/// constructor takes the curve backend, the cold runtime and the checks contract, and the account reads the cold
/// address at one site. The trace gate runs curve spends and finds no access to the cold runtime or to the checks
/// contract.
contract GlauxCoreGatesTest is CurveFixture {
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant CHECKS_ARTIFACT = "GlauxChecks.sol:GlauxChecks";
    /// @dev A second address for a curve backend: empty until a test places code there.
    address internal constant OTHER_SOFT = address(0xA013);

    // ------------------------------------------------------------------------------------------------ SLH driver

    /// @notice Neither the account nor the cold runtime holds the selector of the SLH verifier entry.
    function test_GATE_slhDriver_selectorOnlyInChecks() public view {
        bytes4 selector = GlauxSlhVerifier.verifyPure.selector;
        assertEq(_occurrences(IMPL.code, selector), 0, "the account holds the SLH verifier selector");
        assertEq(_occurrences(COLD.code, selector), 0, "the cold runtime holds the SLH verifier selector");
        // Control: the same scan sees the driver where it lives.
        assertGt(_occurrences(CHECKS.code, selector), 0, "control: the scan misses the driver of the checks contract");
    }

    /// @notice Every address a runtime can call without taking it from its input is an immutable. The account binds
    /// the cold runtime, the checks contract, the curve backend and its creation hash; the cold runtime binds the
    /// checks contract, the curve backend and itself. Neither binds the SLH verifier.
    function test_GATE_immutables_noVerifierInAccountOrCold() public view {
        bytes32 verifier = _word(SLH_VERIFIER);
        assertTrue(P256_SOFT != SLH_VERIFIER && P256_SOFT != CHECKS && P256_SOFT != COLD, "fixture addresses collide");
        assertTrue(SLH_VERIFIER != CHECKS && SLH_VERIFIER != COLD && CHECKS != COLD, "fixture addresses collide");
        // Raw scans, outside the immutable sites too: a constant or a literal address is seen here.
        assertEq(_occurrences20(IMPL.code, SLH_VERIFIER), 0, "the account holds the SLH verifier address");
        assertEq(_occurrences20(COLD.code, SLH_VERIFIER), 0, "the cold runtime holds the SLH verifier address");
        assertGt(_occurrences20(CHECKS.code, SLH_VERIFIER), 0, "control: the raw scan misses the SLH verifier");

        bytes32[] memory account = _immutableWords(ACCOUNT_ARTIFACT, IMPL);
        bytes32 creationHash = CurveRef.initHash(IMPL);
        for (uint256 i; i < account.length; ++i) {
            bool known = account[i] == _word(COLD) || account[i] == _word(CHECKS) || account[i] == _word(P256_SOFT)
                || account[i] == creationHash;
            assertTrue(known, "account: an immutable site holds an unexpected word");
        }
        assertEq(_count(account, verifier), 0, "the account binds the SLH verifier");
        assertGt(_count(account, _word(P256_SOFT)), 0, "control: the account does not bind its curve backend");
        assertGt(_count(account, creationHash), 0, "control: the account does not bind its creation hash");

        bytes32[] memory cold = _immutableWords(COLD_ARTIFACT, COLD);
        for (uint256 i; i < cold.length; ++i) {
            bool known = cold[i] == _word(CHECKS) || cold[i] == _word(P256_SOFT) || cold[i] == _word(COLD);
            assertTrue(known, "cold runtime: an immutable site holds an unexpected word");
        }
        assertEq(_count(cold, verifier), 0, "the cold runtime binds the SLH verifier");
        assertGt(_count(cold, _word(P256_SOFT)), 0, "control: the cold runtime does not bind its curve backend");
        assertGt(_count(cold, _word(COLD)), 0, "control: the cold runtime does not bind its own address");

        // Control: the verifier is visible to this method where it is bound.
        assertGt(_count(_immutableWords(CHECKS_ARTIFACT, CHECKS), verifier), 0, "control: verifier site not seen");
    }

    // ----------------------------------------------------------------------------------- immutable address loads

    /// @notice The account loads COLD once. In v0.6.0 it loads CHECKS at four sites: the bridge (`_callChecks`), the
    /// ERC-1271 sender gate in `_forwardIfAdmissible` (`msg.sender != CHECKS`), the same gate in `isValidSignature`,
    /// and the relay call (`_relaySignature`). The cold runtime loads CHECKS for its bridge and its upgrade target
    /// exclusion.
    function test_GATE_coldAndChecks_immutableReadingSites() public view {
        bytes32[] memory account = _immutableWords(ACCOUNT_ARTIFACT, IMPL);
        assertEq(_count(account, _word(COLD)), 1, "account: sites that read the cold address");
        assertEq(_occurrences20(IMPL.code, COLD), 1, "account: raw occurrences of the cold address");
        assertEq(_count(account, _word(CHECKS)), 4, "account: sites that read the checks address");
        assertEq(_occurrences20(IMPL.code, CHECKS), 4, "account: raw occurrences of the checks address");

        bytes32[] memory cold = _immutableWords(COLD_ARTIFACT, COLD);
        assertEq(_count(cold, _word(CHECKS)), 2, "cold runtime: sites that read the checks address");
        assertEq(_occurrences20(COLD.code, CHECKS), 2, "cold runtime: raw occurrences of the checks address");
    }

    // ----------------------------------------------------------------------------------------------- constructor

    /// @notice The account constructor takes the curve backend, the cold runtime and the checks contract, in this
    /// order (spec §5.1).
    function test_GATE_accountConstructor_signature() public view {
        string memory json = _artifactJson(ACCOUNT_ARTIFACT);
        uint256 at;
        uint256 found;
        for (uint256 k; vm.keyExistsJson(json, string.concat(".abi[", vm.toString(k), "]")); ++k) {
            string memory kind = vm.parseJsonString(json, string.concat(".abi[", vm.toString(k), "].type"));
            if (keccak256(bytes(kind)) == keccak256("constructor")) {
                at = k;
                ++found;
            }
        }
        assertEq(found, 1, "constructor entries in the ABI");
        string memory inputs = string.concat(".abi[", vm.toString(at), "].inputs");
        string[3] memory names = ["p256Soft", "cold", "checks"];
        for (uint256 i; i < names.length; ++i) {
            string memory input = string.concat(inputs, "[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(json, string.concat(input, ".type")), "address", "input type");
            assertEq(vm.parseJsonString(json, string.concat(input, ".name")), names[i], "input name");
        }
        assertFalse(vm.keyExistsJson(json, string.concat(inputs, "[3]")), "a fourth constructor input");
    }

    /// @notice The constructor accepts the pinned pair and rejects the two addresses swapped, a checks contract
    /// without code, with or without a balance, a checks contract bound to another curve backend or to another SLH
    /// verifier, and a checks contract whose runtime differs by one byte, while the cold runtime is the pinned one
    /// (spec §5.1). After each refusal the address of the deployment holds no code.
    function test_GATE_accountConstructor_requiresBothPinnedRuntimes() public {
        assertGt(deployCode(ACCOUNT_ARTIFACT, abi.encode(P256_SOFT, COLD, CHECKS)).code.length, 0, "pinned pair");
        _expectConstructorBadState(P256_SOFT, CHECKS, COLD);
        _expectConstructorBadState(P256_SOFT, COLD, address(0xA015));

        address funded = address(0xA017);
        vm.deal(funded, 1 wei);
        assertEq(funded.code.length, 0, "fixture: the funded address has code");
        assertEq(funded.codehash, keccak256(""), "fixture: the funded address is not an account without code");
        _expectConstructorBadState(P256_SOFT, COLD, funded);

        // The other curve backend carries the pinned runtime at another address, so the checks constructor accepts
        // it and only the embedded address moves the runtime hash.
        vm.etch(OTHER_SOFT, P256_SOFT.code);
        address otherF = deployCode(CHECKS_ARTIFACT, abi.encode(OTHER_SOFT, SLH_VERIFIER));
        assertTrue(otherF.codehash != CHECKS.codehash, "fixture: another curve backend, same checks runtime");
        _expectConstructorBadState(P256_SOFT, COLD, otherF);
        // The other SLH verifier carries the pinned runtime, so the checks constructor accepts it.
        vm.etch(address(0xA014), SLH_VERIFIER.code);
        address otherV = deployCode(CHECKS_ARTIFACT, abi.encode(P256_SOFT, address(0xA014)));
        assertTrue(otherV.codehash != CHECKS.codehash, "fixture: another SLH verifier, same checks runtime");
        _expectConstructorBadState(P256_SOFT, COLD, otherV);

        bytes memory runtime = CHECKS.code;
        runtime[runtime.length / 2] ^= bytes1(0x01);
        vm.etch(CHECKS, runtime);
        _expectConstructorBadState(P256_SOFT, COLD, CHECKS);
    }

    /// @notice Each of the three constructors pins the runtime of the curve backend (spec §5.1). With every other
    /// argument as the fixture deploys it, each refuses a curve backend without code (the zero address, an untouched
    /// address, an address with a balance) and one whose runtime differs from the pinned one by one bit. The checks
    /// constructor also refuses the curve backend as the SLH verifier. Control: each accepts the pinned runtime
    /// placed at another address.
    function test_GATE_constructors_requirePinnedCurveBackend() public {
        assertEq(P256_SOFT.codehash, P256_SOFT_HASH, "fixture: the curve backend is not the pinned runtime");
        assertEq(OTHER_SOFT.code.length, 0, "fixture: the empty address has code");
        _expectCurveBackendRefused(address(0));
        _expectCurveBackendRefused(OTHER_SOFT);

        vm.deal(OTHER_SOFT, 1 wei);
        assertEq(OTHER_SOFT.code.length, 0, "fixture: the funded address has code");
        assertEq(OTHER_SOFT.codehash, keccak256(""), "fixture: the funded address is not a codeless account");
        _expectCurveBackendRefused(OTHER_SOFT);

        // Control: the three constructors accept the pinned runtime at this address.
        vm.etch(OTHER_SOFT, P256_SOFT.code);
        address made = deployCode(CHECKS_ARTIFACT, abi.encode(OTHER_SOFT, SLH_VERIFIER));
        assertGt(made.code.length, 0, "control: checks constructor");
        made = deployCode(COLD_ARTIFACT, abi.encode(OTHER_SOFT, CHECKS));
        assertGt(made.code.length, 0, "control: cold constructor");
        made = deployCode(ACCOUNT_ARTIFACT, abi.encode(OTHER_SOFT, COLD, CHECKS));
        assertGt(made.code.length, 0, "control: account constructor");

        bytes memory runtime = P256_SOFT.code;
        runtime[0] ^= bytes1(0x01);
        vm.etch(OTHER_SOFT, runtime);
        assertEq(OTHER_SOFT.code.length, P256_SOFT.code.length, "fixture: the changed runtime has another length");
        assertTrue(OTHER_SOFT.codehash != P256_SOFT_HASH, "fixture: the changed runtime keeps the pinned hash");
        _expectCurveBackendRefused(OTHER_SOFT);

        _expectCreateBadState(abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(P256_SOFT, P256_SOFT)));
    }

    /// @notice P256_SOFT_HASH is a literal of the three creation codes and takes no byte of the three runtimes, as
    /// compiled and as deployed by the fixture: the pin costs nothing after deployment.
    function test_GATE_curveBackendPin_inCreationCodeOnly() public view {
        _assertPinInCreationCodeOnly(ACCOUNT_ARTIFACT, IMPL, "account");
        _assertPinInCreationCodeOnly(COLD_ARTIFACT, COLD, "cold runtime");
        _assertPinInCreationCodeOnly(CHECKS_ARTIFACT, CHECKS, "checks contract");
    }

    /// @dev The creation code of an artifact ends with its runtime, so a literal found in the first and absent from
    /// the second lives in the constructor.
    function _assertPinInCreationCodeOnly(string memory artifact, address deployed, string memory name) private view {
        uint256 inCreation = _occurrences32(vm.getCode(artifact), P256_SOFT_HASH);
        uint256 inRuntime = _occurrences32(vm.getDeployedCode(artifact), P256_SOFT_HASH);
        uint256 inDeployed = _occurrences32(deployed.code, P256_SOFT_HASH);
        assertGt(inCreation, 0, string.concat(name, ": P256_SOFT_HASH missing from the creation code"));
        assertEq(inRuntime, 0, string.concat(name, ": P256_SOFT_HASH in the compiled runtime"));
        assertEq(inDeployed, 0, string.concat(name, ": P256_SOFT_HASH in the deployed runtime"));
    }

    // ---------------------------------------------------------------------------------------------- curve spend

    /// @notice A curve spend touches neither the checks contract nor the cold runtime: no call and no inspection,
    /// for every kind of the two signers, with three and with four slots (spec §4.1).
    function test_GATE_curveSpend_reachesNeitherChecksNorCold() public {
        for (uint8 n = 3; n <= 4; ++n) {
            for (uint8 k0 = 1; k0 <= 4; ++k0) {
                for (uint8 k1 = 1; k1 <= 4; ++k1) {
                    Acct memory a = _gateAccount(n, k0, k1);
                    vm.deal(a.addr, 1 ether);
                    SpendOp memory op = _spendOp(a, 0, 1, CurveOps.oneCall(address(0xB0B), 1, hex"c0ffee"));
                    vm.startStateDiffRecording();
                    _callOkInDiff(a.addr, 0, _spendCalldata(op));
                    VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
                    assertEq(_accesses(diff, CHECKS), 0, "a curve spend reached the checks contract");
                    assertEq(_accesses(diff, COLD), 0, "a curve spend reached the cold runtime");
                    assertEq(address(0xB0B).balance, uint256(n - 3) * 16 + uint256(k0 - 1) * 4 + k1, "spend effect");
                }
            }
        }
    }

    /// @notice Control of the trace gate: a key change of the same account does reach both, once each, the cold
    /// runtime by DELEGATECALL and the checks contract by STATICCALL.
    function test_GATE_keyChange_reachesColdAndChecks_control() public {
        Acct memory a = _gateAccount(3, 1, 3);
        ConfigOp memory op = _replaceOp(a, 0, 1, 2, 1, CurveModel.deriveKey("gate.candidate", 0), "gate.salt");
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, 0, _configCalldata(op));
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        uint256 jumps;
        uint256 bridges;
        for (uint256 i; i < diff.length; ++i) {
            // A Resume entry repeats the frame that continues after a nested call: it is not an access.
            if (diff[i].kind == VmSafe.AccountAccessKind.Resume) continue;
            if (diff[i].account == COLD) {
                assertTrue(diff[i].kind == VmSafe.AccountAccessKind.DelegateCall, "cold runtime not by DELEGATECALL");
                ++jumps;
            }
            if (diff[i].account == CHECKS) {
                assertTrue(diff[i].kind == VmSafe.AccountAccessKind.StaticCall, "checks contract not by STATICCALL");
                assertEq(diff[i].accessor, a.addr, "checks contract not called from the account frame");
                ++bridges;
            }
        }
        assertEq(jumps, 1, "cold jumps of one key change");
        assertEq(bridges, 1, "bridge calls of one key change");
    }

    // ------------------------------------------------------------------------------------------------- helpers

    function _gateAccount(uint8 n, uint8 k0, uint8 k1) private returns (Acct memory) {
        bytes32 seed = keccak256(abi.encode("glaux.gate", n, k0, k1));
        return n == 3 ? _account3(seed, k0, k1, 1) : _account4(seed, k0, k1, 3, 2);
    }

    function _expectConstructorBadState(address p256Soft, address cold, address checks) private {
        _expectCreateBadState(abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), abi.encode(p256Soft, cold, checks)));
    }

    /// @dev The checks, cold and account constructors each refuse `p256Soft`, every other argument being the
    /// fixture's.
    function _expectCurveBackendRefused(address p256Soft) private {
        _expectCreateBadState(abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(p256Soft, SLH_VERIFIER)));
        _expectCreateBadState(abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(p256Soft, CHECKS)));
        _expectConstructorBadState(p256Soft, COLD, CHECKS);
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

    function _artifactJson(string memory artifact) private view returns (string memory) {
        return vm.readFile(vm.getArtifactPathByDeployedCode(vm.getDeployedCode(artifact)));
    }

    /// @dev The word the deployed code holds at every immutable site of `artifact`, in the compiler's order.
    function _immutableWords(string memory artifact, address deployed) private view returns (bytes32[] memory words) {
        string memory json = _artifactJson(artifact);
        string memory root = ".deployedBytecode.immutableReferences";
        string[] memory ids = vm.parseJsonKeys(json, root);
        bytes memory code = deployed.code;
        bytes memory template = vm.getDeployedCode(artifact);
        assertEq(code.length, template.length, "deployed code is not this artifact");
        bool[] memory site = new bool[](code.length);
        words = new bytes32[](0);
        for (uint256 i; i < ids.length; ++i) {
            string memory arrPath = string.concat(root, "['", ids[i], "']");
            uint256 count = _refCount(json, arrPath);
            bytes32[] memory grown = new bytes32[](words.length + count);
            for (uint256 j; j < words.length; ++j) {
                grown[j] = words[j];
            }
            for (uint256 j; j < count; ++j) {
                uint256 start = _refStart(json, arrPath, j);
                assertGt(start, 0, "immutable site at offset zero");
                assertLe(start + 32, code.length, "immutable site past the end of the code");
                assertEq(uint8(code[start - 1]), 0x7f, "immutable site not preceded by PUSH32");
                for (uint256 k; k < 32; ++k) {
                    assertFalse(site[start + k], "immutable sites overlap");
                    site[start + k] = true;
                }
                assertEq(_wordAt(template, start), bytes32(0), "the artifact placeholder of a site is not zero");
                grown[words.length + j] = _wordAt(code, start);
            }
            words = grown;
        }
        uint256 differences;
        for (uint256 i; i < code.length; ++i) {
            if (!site[i] && code[i] != template[i]) ++differences;
        }
        assertEq(differences, 0, "deployed code differs from the artifact outside the immutable sites");
        assertGt(words.length, 0, "no immutable site found");
    }

    function _refCount(string memory json, string memory arrPath) private view returns (uint256 count) {
        while (vm.keyExistsJson(json, string.concat(arrPath, "[", vm.toString(count), "]"))) {
            ++count;
        }
    }

    function _refStart(string memory json, string memory arrPath, uint256 index) private pure returns (uint256) {
        string memory item = string.concat(arrPath, "[", vm.toString(index), "]");
        assertEq(vm.parseJsonUint(json, string.concat(item, ".length")), 32, "immutable site is not one word");
        return vm.parseJsonUint(json, string.concat(item, ".start"));
    }

    function _wordAt(bytes memory code, uint256 start) private pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(code, 32), start))
        }
    }

    /// @dev Occurrences of the 32 bytes of `word` anywhere in `code`, PUSH immediates and data included.
    function _occurrences32(bytes memory code, bytes32 word) private pure returns (uint256 n) {
        for (uint256 i; i + 32 <= code.length; ++i) {
            if (_wordAt(code, i) == word) ++n;
        }
    }

    /// @dev Occurrences of the 20 address bytes anywhere in `code`, PUSH immediates and data included.
    function _occurrences20(bytes memory code, address target) private pure returns (uint256 n) {
        bytes20 pattern = bytes20(target);
        for (uint256 i; i + 20 <= code.length; ++i) {
            bytes20 slice;
            assembly ("memory-safe") {
                // The 20 bytes at i, the 12 that follow them cleared.
                slice := and(mload(add(add(code, 32), i)), shl(96, sub(shl(160, 1), 1)))
            }
            if (slice == pattern) ++n;
        }
    }

    function _word(address a) private pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _count(bytes32[] memory words, bytes32 word) private pure returns (uint256 n) {
        for (uint256 i; i < words.length; ++i) {
            if (words[i] == word) ++n;
        }
    }

    /// @dev Occurrences of the four bytes anywhere in `code`, PUSH immediates and data included.
    function _occurrences(bytes memory code, bytes4 pattern) private pure returns (uint256 n) {
        for (uint256 i; i + 4 <= code.length; ++i) {
            if (
                code[i] == pattern[0] && code[i + 1] == pattern[1] && code[i + 2] == pattern[2]
                    && code[i + 3] == pattern[3]
            ) {
                ++n;
            }
        }
    }

    /// @dev Every recorded access to `target`, whatever its kind: calls and the code, hash and balance reads.
    function _accesses(VmSafe.AccountAccess[] memory diff, address target) private pure returns (uint256 n) {
        for (uint256 i; i < diff.length; ++i) {
            if (diff[i].account == target) ++n;
        }
    }
}
