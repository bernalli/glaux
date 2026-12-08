// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {SlhTestBase, ISlhVerifier} from "../slh/SlhTestBase.sol";
import {ReserveRef, ReserveOps, BindingSlhVerifierDouble} from "./InitReserveFixture.sol";

/// @notice Guard of the binding SLH verifier double of InitReserveFixture.sol. The op 4 tests put the declared test
/// double BindingSlhVerifierDouble at SLH_VERIFIER. These tests check rejection of the double's binding tags
/// on fuzzed and fixed inputs, with a genuine signature as the positive control.
/// @dev Calls to the real verifier use the account's verifyPure(pk, "", m, sig) calldata and STATICCALL with
/// the test gas limit VERIFY_GAS. On a binding tag, only a successful call returning exactly 32 bytes with
/// word 0 passes. A revert fails the guard.
contract SlhDoubleGuardTest is SlhTestBase {
    /// @dev The value of CurveFixture.SLH_VERIFIER, where the op 4 tests install the double.
    address internal constant SLH_VERIFIER = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    /// @dev The positive differential case used as the non-vacuity control: empty context, 32-byte message.
    string internal constant POSITIVE_ID = "pos/k0/d0/det";

    address internal doubleVerifier;

    function setUp() public override {
        super.setUp();
        deployCodeTo(VERIFIER, SLH_VERIFIER);
        verifier = SLH_VERIFIER;
        doubleVerifier = address(new BindingSlhVerifierDouble());
    }

    // ============================================================================================ helpers

    /// @dev The KAT inputs of InitReserveFixtureSelfTest (ConfigInitReserve.t.sol): pk and d.
    function _katPk() internal pure returns (bytes32) {
        return keccak256("glaux.test.kat.pk");
    }

    function _katD() internal pure returns (bytes32) {
        return keccak256("glaux.test.kat.d");
    }

    /// @dev The account's call data on (pk, m, sig) with the empty context.
    function _call(bytes memory pk, bytes memory m, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodeCall(ISlhVerifier.verifyPure, (pk, "", m, sig));
    }

    /// @dev Requires a successful call returning exactly 32 bytes with word 0 for the binding tag of (pk, m).
    function _assertRealRejectsTag(bytes32 pk, bytes32 m, string memory label) internal view {
        bytes memory data = _call(abi.encodePacked(pk), abi.encodePacked(m), ReserveRef.bindingTag(pk, m));
        (bool ok, bytes memory ret) = SLH_VERIFIER.staticcall{gas: VERIFY_GAS}(data);
        assertFalse(_accepted(ok, ret), string.concat(label, ": the real verifier accepted a binding tag"));
        assertTrue(ok, string.concat(label, ": the real verifier reverted on a binding tag"));
        assertEq(ret.length, 32, string.concat(label, ": the real verifier returned another size"));
        assertEq(uint256(bytes32(ret)), 0, string.concat(label, ": the real verifier did not return false"));
    }

    /// @dev Asserts that the double accepts the binding tag of (pk, m) through the account's call.
    function _assertDoubleAcceptsTag(bytes32 pk, bytes32 m, string memory label) internal view {
        bytes memory data = _call(abi.encodePacked(pk), abi.encodePacked(m), ReserveRef.bindingTag(pk, m));
        assertTrue(_word(doubleVerifier, data, label), string.concat(label, ": the double rejected its own tag"));
    }

    function _positive() internal view returns (DiffCase memory c) {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        c = _case(json, _caseIndex(json, cases, POSITIVE_ID));
        assertTrue(c.expected, "control: the case is not a positive");
        assertFalse(c.internalApi, "control: the case is not a verifyPure case");
        assertEq(c.ctx.length, 0, "control: the case has a context");
        assertEq(c.pk.length, ReserveRef.PQ_PK_LEN, "control: the case key is not 32 bytes");
        assertEq(c.m.length, 32, "control: the case message is not 32 bytes");
    }

    // ============================================================================================ tags

    /// @notice For every 32-byte pk and m, the real verifier does not accept the binding tag, and the double accepts it
    /// (except on its poison key, where it reverts on purpose for the CONFIG 12b backend tests).
    function testFuzz_slhDoubleGuard_realVerifierRejectsBindingTag(bytes32 pk, bytes32 m) public view {
        _assertRealRejectsTag(pk, m, "fuzz real");
        if (pk != BindingSlhVerifierDouble(doubleVerifier).POISON_PK()) _assertDoubleAcceptsTag(pk, m, "fuzz double");
    }

    function testFuzz_slhDoubleGuard_doubleRejectsMalformedLengths(uint8 shortLen, uint8 extraLen, uint16 sigCut)
        public
        view
    {
        BindingSlhVerifierDouble v = BindingSlhVerifierDouble(doubleVerifier);
        bytes memory word = new bytes(32);
        bytes memory sig = ReserveRef.bindingTag(bytes32(0), bytes32(0));
        assertTrue(v.verifyPure(word, "", word, sig), "canonical tag rejected");

        bytes memory shorter = new bytes(uint256(shortLen) % 32);
        bytes memory extra = new bytes(1 + uint256(extraLen));
        bytes memory longer = bytes.concat(word, extra);
        assertFalse(v.verifyPure(shorter, "", word, sig), "short key accepted");
        assertFalse(v.verifyPure(longer, "", word, sig), "long key accepted");
        assertFalse(v.verifyPure(word, "", shorter, sig), "short message accepted");
        assertFalse(v.verifyPure(word, "", longer, sig), "long message accepted");
        assertFalse(v.verifyPure(word, extra, word, sig), "nonempty context accepted");
        bytes memory truncated = ReserveOps.cut(sig, uint256(sigCut) % sig.length);
        assertFalse(v.verifyPure(word, "", word, truncated), "short tag accepted");
        assertFalse(v.verifyPure(word, "", word, bytes.concat(sig, extra)), "long tag accepted");
    }

    /// @notice The same on the KAT inputs of InitReserveFixtureSelfTest.
    function test_slhDoubleGuard_realVerifierRejectsKatBindingTag() public view {
        _assertDoubleAcceptsTag(_katPk(), _katD(), "kat double");
        _assertRealRejectsTag(_katPk(), _katD(), "kat real");
    }

    // ============================================================================================ non-vacuity

    /// @notice The guard is not vacuous: on a real signature of the differential vectors the real verifier answers
    /// true and the double answers false; on the binding tag of the same pk and message the double answers true and
    /// the real verifier false.
    function test_slhDoubleGuard_realSignatureSeparatesTheVerifiers() public view {
        DiffCase memory c = _positive();
        bytes memory real = _call(c.pk, c.m, c.sig);
        assertTrue(_word(SLH_VERIFIER, real, "real on real"), "control: the real verifier rejected a real signature");
        assertFalse(_word(doubleVerifier, real, "double on real"), "the double accepted a real SLH-DSA signature");
        _assertDoubleAcceptsTag(bytes32(c.pk), bytes32(c.m), "double on tag");
        _assertRealRejectsTag(bytes32(c.pk), bytes32(c.m), "real on tag");
    }

    // ============================================================================================ interface

    /// @notice The double and the real verifier answer the same selector, verifyPure(bytes,bytes,bytes,bytes).
    function test_slhDoubleGuard_sameSelector() public pure {
        bytes4 expected = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
        assertEq(GlauxSlhVerifier.verifyPure.selector, expected, "real verifier selector");
        assertEq(BindingSlhVerifierDouble.verifyPure.selector, expected, "double selector");
    }

    /// @notice Both answer a STATICCALL of verifyPure with exactly 32 bytes and the word 0 or 1 (`_word`), on a real
    /// signature and on a binding tag, so the account reads both answers the same way.
    function test_slhDoubleGuard_sameStaticCallReturnShape() public view {
        DiffCase memory c = _positive();
        bytes memory real = _call(c.pk, c.m, c.sig);
        bytes memory tag = _call(c.pk, c.m, ReserveRef.bindingTag(bytes32(c.pk), bytes32(c.m)));
        _word(SLH_VERIFIER, real, "real verifier, real signature");
        _word(SLH_VERIFIER, tag, "real verifier, binding tag");
        _word(doubleVerifier, real, "double, real signature");
        _word(doubleVerifier, tag, "double, binding tag");
    }
}
