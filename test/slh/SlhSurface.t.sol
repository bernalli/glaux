// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";
import {ISlhVerifier, ISlhVerifierHarness} from "./SlhTestBase.sol";

/// @notice Deploys an init code with CREATE from its own address (two instances give two deployers).
contract SlhCodeDeployer {
    function deploy(bytes memory initCode) external returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(0, add(initCode, 0x20), mload(initCode))
        }
        require(deployed != address(0), "deployment failed");
    }
}

/// @notice The external surface of the deployed verifier: only `verifyPure`, callable by STATICCALL, no
/// state, no logs, no ether, no other entry point; malformed inputs and calldata never yield acceptance;
/// the verdict depends only on the inputs.
contract SlhSurfaceTest is SlhHarnessTestBase {
    address internal constant SHA256_PRECOMPILE = address(0x02);
    uint256 internal constant RUNTIME_LIMIT = 24_576;
    uint256 internal constant INITCODE_LIMIT = 49_152;

    bytes internal pk;
    bytes internal digest;
    bytes internal sig;
    bytes internal positiveCall;
    bytes internal negativeCall;

    function setUp() public override {
        super.setUp();
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        DiffCase memory c = _case(json, _caseIndex(json, cases, "pos/k0/d0/det"));
        pk = c.pk;
        digest = c.m;
        sig = c.sig;
        positiveCall = _pureCall(c.pk, "", c.m, c.sig);
        c.m[31] = bytes1(uint8(c.m[31]) ^ 0x01);
        negativeCall = _pureCall(c.pk, "", c.m, c.sig);
        assertTrue(_word(verifier, positiveCall, "positive"), "positive not accepted");
        assertFalse(_word(verifier, negativeCall, "negative"), "negative accepted");
    }

    function _args() internal view returns (bytes memory out) {
        bytes memory call = positiveCall;
        out = new bytes(call.length - 4);
        for (uint256 i = 0; i < out.length; ++i) {
            out[i] = call[i + 4];
        }
    }

    function _call(bytes memory data) internal view returns (bool ok, bytes memory ret) {
        (ok, ret) = verifier.staticcall{gas: VERIFY_GAS}(data);
    }

    // ------------------------------------------------------------------ selectors and calldata

    /// @dev An external Algorithm 20 entry point `verifyInternal(bytes,bytes,bytes)`, called with arguments it
    /// would accept (M' = 0x00 || 0x00 || d), does not exist: a leak would show as acceptance.
    function test_surface_verifyInternalSelector_notCallable() public view {
        bytes memory mPrime = _pureEncoding("", digest);
        (bool ok, bytes memory ret) =
            _call(abi.encodeWithSignature("verifyInternal(bytes,bytes,bytes)", pk, mPrime, sig));
        assertFalse(_accepted(ok, ret), "verifyInternal accepted");
        assertFalse(ok, "verifyInternal returned normally");
    }

    /// @dev The harness entry point exists only on the harness.
    function test_surface_harnessSelectorOnDeployedVerifier_notCallable() public view {
        bytes memory mPrime = _pureEncoding("", digest);
        (bool ok, bytes memory ret) =
            _call(abi.encodeCall(ISlhVerifierHarness.exposedVerifyInternal, (pk, mPrime, sig)));
        assertFalse(_accepted(ok, ret), "exposedVerifyInternal accepted");
        assertFalse(ok, "exposedVerifyInternal returned normally");
        assertTrue(_internal(pk, mPrime, sig, "harness control"), "the harness rejects the control");
    }

    /// @dev No other function exists (no fallback): each selector reverts, with the positive's arguments.
    function test_surface_otherSelectors_revert() public view {
        bytes4[7] memory selectors = [
            bytes4(0x00000000),
            bytes4(0xffffffff),
            bytes4(keccak256("verify(bytes,bytes,bytes,bytes)")),
            bytes4(keccak256("verify(bytes,bytes,bytes)")),
            bytes4(keccak256("isValidSignature(bytes32,bytes)")),
            bytes4(keccak256("supportsInterface(bytes4)")),
            bytes4(keccak256("owner()"))
        ];
        bytes memory args = _args();
        for (uint256 i = 0; i < selectors.length; ++i) {
            (bool ok, bytes memory ret) = _call(abi.encodePacked(selectors[i], args));
            assertFalse(_accepted(ok, ret), "accepted under another selector");
            assertFalse(ok, "another selector returned normally");
        }
        bytes4 own = ISlhVerifier.verifyPure.selector;
        for (uint256 bit = 0; bit < 32; ++bit) {
            bytes4 flipped = own ^ bytes4(uint32(1) << bit);
            (bool ok, bytes memory ret) = _call(abi.encodePacked(flipped, args));
            assertFalse(_accepted(ok, ret), "accepted under a selector one bit away");
            assertFalse(ok, "a selector one bit away returned normally");
        }
    }

    function testFuzz_surface_unknownSelector_reverts(bytes4 selector) public view {
        vm.assume(selector != ISlhVerifier.verifyPure.selector);
        (bool ok, bytes memory ret) = _call(abi.encodePacked(selector, _args()));
        assertFalse(_accepted(ok, ret), "accepted under an unknown selector");
        assertFalse(ok, "an unknown selector returned normally");
    }

    /// @dev Empty calldata and 1 to 3 bytes (prefixes of the verifyPure selector): no receive, no fallback.
    function test_surface_emptyAndShortCalldata_revert() public view {
        bytes4 own = ISlhVerifier.verifyPure.selector;
        for (uint256 n = 0; n < 4; ++n) {
            bytes memory data = new bytes(n);
            for (uint256 i = 0; i < n; ++i) {
                data[i] = own[i];
            }
            (bool ok, bytes memory ret) = _call(data);
            assertFalse(_accepted(ok, ret), "short calldata accepted");
            assertFalse(ok, "short calldata returned normally");
        }
    }

    /// @dev The selector without arguments is never accepted.
    function test_surface_selectorWithoutArguments_neverAccepted() public view {
        (bool ok, bytes memory ret) = _call(abi.encodePacked(ISlhVerifier.verifyPure.selector));
        assertFalse(_accepted(ok, ret), "selector without arguments accepted");
    }

    /// @dev verifyPure is a view function and the contract takes no ether: a call with value reverts and the
    /// balance stays zero; a plain transfer reverts.
    function test_surface_callWithValue_reverts() public {
        vm.deal(address(this), 10);
        (bool ok, bytes memory ret) = verifier.call{value: 1, gas: VERIFY_GAS}(positiveCall);
        assertFalse(_accepted(ok, ret), "accepted with value");
        assertFalse(ok, "a call with value returned normally");
        (ok,) = verifier.call{value: 1}("");
        assertFalse(ok, "a plain transfer succeeded");
        assertEq(verifier.balance, 0, "the verifier holds ether");
    }

    // ------------------------------------------------------------------ effects

    /// @dev During a verification the only account accessed besides the verifier is the SHA-256 precompile,
    /// by STATICCALL; no storage access, no log, no creation, no value.
    function _assertOnlyPrecompile(bytes memory data, bool expected) internal {
        vm.recordLogs();
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = verifier.staticcall{gas: VERIFY_GAS}(data);
        VmSafe.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        VmSafe.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(ok && ret.length == 32, "the call failed");
        assertEq(uint256(bytes32(ret)) == 1, expected, "verdict");
        assertEq(logs.length, 0, "the verifier emitted logs");
        uint256 hashes;
        for (uint256 i = 0; i < accesses.length; ++i) {
            VmSafe.AccountAccess memory a = accesses[i];
            if (a.kind == VmSafe.AccountAccessKind.Resume || a.account == address(vm)) continue;
            assertEq(a.storageAccesses.length, 0, "storage accessed");
            assertEq(a.value, 0, "value transferred");
            assertTrue(a.kind != VmSafe.AccountAccessKind.Create, "contract created");
            if (a.account == verifier && a.accessor == address(this)) {
                assertTrue(a.kind == VmSafe.AccountAccessKind.StaticCall, "the test call is a STATICCALL");
                continue;
            }
            if (a.account == SHA256_PRECOMPILE && a.accessor == verifier) {
                assertTrue(a.kind == VmSafe.AccountAccessKind.StaticCall, "SHA-256 reached without STATICCALL");
                ++hashes;
                continue;
            }
            revert(string.concat("unexpected account access to ", vm.toString(a.account)));
        }
        assertGt(hashes, 0, "no STATICCALL to the SHA-256 precompile");
    }

    function test_surface_staticcall_onlySha256Precompile_noStateNoLogs() public {
        _assertOnlyPrecompile(positiveCall, true);
        _assertOnlyPrecompile(negativeCall, false);
    }

    // ------------------------------------------------------------------ code

    function _containsPush4(bytes memory code, bytes4 selector) internal pure returns (bool) {
        for (uint256 i = 0; i + 5 <= code.length; ++i) {
            if (
                code[i] == 0x63 && code[i + 1] == selector[0] && code[i + 2] == selector[1]
                    && code[i + 3] == selector[2] && code[i + 4] == selector[3]
            ) return true;
        }
        return false;
    }

    /// @dev The runtime dispatches verifyPure and has no dispatch entry for an internal verification; the
    /// same scan finds the harness entry in the harness (the scan works).
    function test_surface_runtimeCode_dispatchesOnlyVerifyPure() public view {
        bytes memory code = verifier.code;
        assertTrue(_containsPush4(code, ISlhVerifier.verifyPure.selector), "verifyPure selector missing");
        assertFalse(
            _containsPush4(code, bytes4(keccak256("verifyInternal(bytes,bytes,bytes)"))), "verifyInternal selector"
        );
        assertFalse(
            _containsPush4(code, ISlhVerifierHarness.exposedVerifyInternal.selector), "harness selector in runtime"
        );
        assertTrue(
            _containsPush4(harness.code, ISlhVerifierHarness.exposedVerifyInternal.selector), "scan control failed"
        );
    }

    /// @dev One deployable contract under EIP-170 and EIP-3860 (forge does not enforce them inside tests).
    function test_surface_codeSize_withinLimits() public view {
        uint256 runtime = verifier.code.length;
        uint256 initcode = vm.getCode(VERIFIER).length;
        assertGt(runtime, 0, "no runtime code");
        assertLe(runtime, RUNTIME_LIMIT, "runtime above 24,576 bytes");
        assertLe(initcode, INITCODE_LIMIT, "initcode above 49,152 bytes");
    }

    /// @dev The runtime does not depend on the deployer or the address (CREATE from two deployers, CREATE2
    /// with two salts): the codehash a lock records is the same everywhere.
    function test_surface_runtimeIndependentOfDeployer() public {
        bytes memory initCode = vm.getCode(VERIFIER);
        bytes32 expected = verifier.codehash;
        address first = new SlhCodeDeployer().deploy(initCode);
        address second = new SlhCodeDeployer().deploy(initCode);
        address third = vm.deployCode(VERIFIER, bytes32(uint256(1)));
        address fourth = vm.deployCode(VERIFIER, bytes32(uint256(2)));
        assertEq(first.codehash, expected, "CREATE from the first deployer");
        assertEq(second.codehash, expected, "CREATE from the second deployer");
        assertEq(third.codehash, expected, "CREATE2 with salt 1");
        assertEq(fourth.codehash, expected, "CREATE2 with salt 2");
    }

    // ------------------------------------------------------------------ malformed calldata

    function _wordAt(bytes memory data, uint256 position) internal pure returns (uint256 value) {
        assembly ("memory-safe") {
            value := mload(add(add(data, 0x20), position))
        }
    }

    function _setWord(bytes memory data, uint256 position, uint256 value) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(data, 0x20), position), value)
        }
    }

    /// @dev Length fields beyond the calldata, offsets beyond or aliased, trailing bytes after a negative: never
    /// accepted (the decoder may revert).
    function test_abi_malformedEncoding_neverAccepted() public view {
        bytes memory base = positiveCall;
        uint256 sigOffset = _wordAt(base, 4 + 3 * 32);
        uint256 pkOffset = _wordAt(base, 4);
        uint256[3] memory lengths = [uint256(7857), 7856 + 32, type(uint256).max];
        for (uint256 i = 0; i < lengths.length; ++i) {
            bytes memory data = bytes.concat(base);
            _setWord(data, 4 + sigOffset, lengths[i]);
            (bool ok, bytes memory ret) = _call(data);
            assertFalse(_accepted(ok, ret), "a forged signature length is accepted");
        }
        bytes memory beyond = bytes.concat(base);
        _setWord(beyond, 4 + 3 * 32, base.length);
        (bool ok1, bytes memory ret1) = _call(beyond);
        assertFalse(_accepted(ok1, ret1), "a signature offset beyond the calldata is accepted");
        bytes memory aliased = bytes.concat(base);
        _setWord(aliased, 4 + 3 * 32, pkOffset);
        (bool ok2, bytes memory ret2) = _call(aliased);
        assertFalse(_accepted(ok2, ret2), "a signature aliased to pk is accepted");
        (bool ok3, bytes memory ret3) = _call(bytes.concat(negativeCall, new bytes(32)));
        assertFalse(_accepted(ok3, ret3), "a negative with trailing bytes is accepted");
    }

    /// @dev The positive's calldata cut anywhere before the end of the signature bytes is never accepted. The
    /// last 16 bytes are ABI padding, which the decoder does not require.
    function testFuzz_abi_truncatedPositive_neverAccepted(uint256 cut) public view {
        bytes memory base = positiveCall;
        cut = bound(cut, 0, base.length - 17);
        bytes memory data = new bytes(cut);
        for (uint256 i = 0; i < cut; ++i) {
            data[i] = base[i];
        }
        (bool ok, bytes memory ret) = _call(data);
        assertFalse(_accepted(ok, ret), "a truncated positive is accepted");
    }

    // ------------------------------------------------------------------ exact lengths, crafted neighbours

    /// @dev A 7,855-byte signature whose missing last byte is written into the ABI padding right after it. A
    /// length check that let shorter signatures through would read that byte with the last node and accept.
    function test_surface_truncatedSignature_genuineByteInPadding_rejected() public view {
        bytes memory full = sig;
        bytes memory short = new bytes(7855);
        for (uint256 i = 0; i < short.length; ++i) {
            short[i] = full[i];
        }
        bytes memory data = _pureCall(pk, "", digest, short);
        uint256 sigOffset = _wordAt(data, 4 + 3 * 32);
        assertEq(_wordAt(data, 4 + sigOffset), 7855, "signature length word");
        uint256 at = 4 + sigOffset + 32 + 7855;
        assertEq(uint8(data[at]), 0, "padding byte");
        data[at] = full[7855];
        (bool ok, bytes memory ret) = _call(data);
        assertTrue(ok && ret.length == 32, "the call reverted");
        assertEq(uint256(bytes32(ret)), 0, "7,855-byte signature with its last byte in the padding accepted");
    }

    /// @dev pk || 0x00 with an empty context and 31 zero bytes gives the H_msg input R || pk || 0^34 of the genuine
    /// signature of 32 zero bytes (pos/k0/dzero/det), and PK.seed and PK.root lie at the same offsets. A length
    /// check that let longer keys through would accept.
    function test_surface_keyWithAppendedByte_shiftedMessage_rejected() public view {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        DiffCase memory c = _case(json, _caseIndex(json, cases, "pos/k0/dzero/det"));
        assertEq(c.ctx.length, 0, "anchor context");
        assertEq(keccak256(c.m), keccak256(new bytes(32)), "anchor digest");
        assertTrue(_pure(c.pk, "", c.m, c.sig, "dzero anchor"), "anchor rejected");
        bytes memory longKey = bytes.concat(c.pk, hex"00");
        assertFalse(_pure(longKey, "", new bytes(31), c.sig, "pk || 0x00"), "33-byte key accepted");
    }

    // ------------------------------------------------------------------ determinism

    function test_determinism_repeatedAndInterleaved_sameWord() public view {
        for (uint256 round = 0; round < 3; ++round) {
            assertTrue(_word(verifier, positiveCall, "positive"), "positive rejected");
            assertFalse(_word(verifier, negativeCall, "negative"), "negative accepted");
        }
    }

    /// @dev Chain id, block fields, gas price, coinbase, msg.sender and tx.origin do not change the verdict.
    function test_determinism_environmentIndependent() public {
        vm.chainId(31_337_999);
        vm.warp(4_102_444_800);
        vm.roll(99_999_999);
        vm.prevrandao(bytes32(uint256(0xdeadbeef)));
        vm.fee(123 gwei);
        vm.txGasPrice(77 gwei);
        vm.coinbase(address(0xC0FFEE));
        assertTrue(_word(verifier, positiveCall, "positive"), "positive rejected in another environment");
        assertFalse(_word(verifier, negativeCall, "negative"), "negative accepted in another environment");
        vm.startPrank(address(0xBEEF), address(0xCAFE));
        (bool ok, bytes memory ret) = verifier.staticcall{gas: VERIFY_GAS}(positiveCall);
        (bool okNeg, bytes memory retNeg) = verifier.staticcall{gas: VERIFY_GAS}(negativeCall);
        vm.stopPrank();
        assertTrue(_accepted(ok, ret), "positive rejected for another sender and origin");
        assertTrue(okNeg && retNeg.length == 32 && uint256(bytes32(retNeg)) == 0, "negative for another sender");
    }

    /// @dev CALL and STATICCALL give the same word.
    function test_determinism_callAndStaticcall_sameWord() public {
        (bool ok, bytes memory ret) = verifier.call{gas: VERIFY_GAS}(positiveCall);
        assertTrue(_accepted(ok, ret), "positive rejected through CALL");
        (ok, ret) = verifier.call{gas: VERIFY_GAS}(negativeCall);
        assertTrue(ok && ret.length == 32 && uint256(bytes32(ret)) == 0, "negative through CALL");
    }

    // ------------------------------------------------------------------ fuzz

    function _expand(bytes32 seed, string memory label, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i = 0; i < length; i += 32) {
            bytes32 block_ = keccak256(abi.encode(seed, label, i));
            for (uint256 j = 0; j < 32 && i + j < length; ++j) {
                out[i + j] = block_[j];
            }
        }
    }

    /// @dev Random inputs, with the exact valid lengths most of the time: false, never a revert.
    function testFuzz_inputs_randomLengths_rejectedWithoutRevert(
        bytes32 seed,
        uint16 pkSelector,
        uint16 ctxLength,
        uint16 mLength,
        uint16 sigSelector
    ) public view {
        uint256 pkLength = pkSelector % 4 == 0 ? bound(pkSelector, 0, 64) : 32;
        uint256 sigLength = sigSelector % 4 == 0 ? bound(sigSelector, 0, 8000) : 7856;
        bool verdict = _pure(
            _expand(seed, "pk", pkLength),
            _expand(seed, "ctx", bound(ctxLength, 0, 300)),
            _expand(seed, "m", bound(mLength, 0, 300)),
            _expand(seed, "sig", sigLength),
            "random input"
        );
        assertFalse(verdict, "random input accepted");
    }

    /// @dev A non-zero XOR on any byte of pk, d or the signature of the positive is rejected. Expected value
    /// from FIPS 205 (a changed byte that is used changes the computed root except with probability about
    /// 2^-128), not checked by the oracle per input.
    function testFuzz_positive_singleByteXor_rejected(uint256 position, uint8 mask) public view {
        uint8 nonZero = uint8(bound(mask, 1, 255));
        bytes memory k = pk;
        bytes memory m = digest;
        bytes memory s = sig;
        position = bound(position, 0, k.length + m.length + s.length - 1);
        if (position < k.length) {
            k[position] = bytes1(uint8(k[position]) ^ nonZero);
        } else if (position < k.length + m.length) {
            m[position - k.length] = bytes1(uint8(m[position - k.length]) ^ nonZero);
        } else {
            uint256 at = position - k.length - m.length;
            s[at] = bytes1(uint8(s[at]) ^ nonZero);
        }
        assertFalse(_pure(k, "", m, s, "mutated positive"), "mutated positive accepted");
    }
}
