// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";
import {ISlhVerifier} from "./SlhTestBase.sol";

/// @notice The account's format check (V17) at the level of the verifier: a valid Pure SLH-DSA-SHA2-128s signature with an empty context
/// over exactly the 32 bytes of d is the positive control; changing pk, the signature or d separately, a
/// non-empty signing context and the HashSLH-DSA mode each give false. The last two use signatures produced in
/// the wrong domain by the FIPS 205 oracle and carried in the fixed format, `verifyPure(pk, "", d, sig)`.
/// Every call is the account's call: a STATICCALL of
/// `verifyPure(pk, "", abi.encodePacked(d), sig)`, accepted only on success, 32 bytes of return data, word 1.
contract SlhV17Test is SlhHarnessTestBase {
    /// @dev The account's call on (pk, d, sig) and its exact acceptance predicate.
    function _accountAccepts(bytes memory pk, bytes32 d, bytes memory sig) internal view returns (bool) {
        bytes memory data = abi.encodeCall(ISlhVerifier.verifyPure, (pk, "", abi.encodePacked(d), sig));
        (bool ok, bytes memory ret) = verifier.staticcall{gas: VERIFY_GAS}(data);
        assertTrue(ok, "the account's call reverted");
        assertEq(ret.length, 32, "the account's call returned another size");
        assertLe(uint256(bytes32(ret)), 1, "the account's call returned a word above 1");
        return _accepted(ok, ret);
    }

    function _digest(bytes memory m) internal pure returns (bytes32 d) {
        assertEq(m.length, 32, "d has 32 bytes");
        d = bytes32(m);
    }

    function _positive(string memory id) internal view returns (DiffCase memory c) {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        c = _case(json, _caseIndex(json, cases, id));
        assertEq(c.category, "positive.v17", string.concat(id, ": category"));
        assertEq(c.ctx.length, 0, string.concat(id, ": context"));
    }

    /// @dev Mutation `id` of `file` applied to its parent; the parent is accepted by the account's call first.
    function _mutationOf(string memory file, string memory id) internal view returns (DiffCase memory c) {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile(file);
        Mutation memory x = _mutation(json, _mutationIndex(json, mutations, id));
        DiffCase memory parent = _case(json, _caseIndex(json, cases, x.parent));
        assertTrue(_accountAccepts(parent.pk, _digest(parent.m), parent.sig), string.concat(x.parent, ": parent"));
        assertFalse(x.expected, string.concat(id, ": oracle verdict"));
        c = _applied(parent, x);
    }

    function test_V17_positive_pureEmptyContext32ByteDigest_accepted() public view {
        DiffCase memory det = _positive("pos/k0/d0/det");
        assertTrue(_accountAccepts(det.pk, _digest(det.m), det.sig), "deterministic signature rejected");
        DiffCase memory hedged = _positive("pos/k0/d0/hedged-random");
        assertTrue(_accountAccepts(hedged.pk, _digest(hedged.m), hedged.sig), "hedged signature rejected");
    }

    /// @dev Only pk changes: one bit of PK.seed, one bit of PK.root, the key of another key pair.
    function test_V17_changedPk_rejected() public view {
        string[3] memory ids = ["pk/seed-flip/b00", "pk/root-flip/b16", "pk/other-key"];
        for (uint256 i = 0; i < ids.length; ++i) {
            DiffCase memory c = _mutationOf("pk.json", ids[i]);
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(ids[i], ": accepted"));
        }
    }

    /// @dev Only the signature changes: one bit of R, of a FORS node, of a WOTS+ chain, of an XMSS node.
    function test_V17_changedSignature_rejected() public view {
        string[2] memory fors = ["sig/r-flip/b00", "sig/fors-auth/t00/j00/first"];
        for (uint256 i = 0; i < fors.length; ++i) {
            DiffCase memory c = _mutationOf("sig-fors.json", fors[i]);
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(fors[i], ": accepted"));
        }
        string[2] memory ht = ["sig/wots/l0/c00/first", "sig/xmss-auth/l6/j8/last"];
        for (uint256 i = 0; i < ht.length; ++i) {
            DiffCase memory c = _mutationOf("sig-ht.json", ht[i]);
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(ht[i], ": accepted"));
        }
    }

    /// @dev Only d changes: its first bit and its last bit.
    function test_V17_changedDigest_rejected() public view {
        string[2] memory ids = ["m/flip/b00", "m/flip/b31"];
        for (uint256 i = 0; i < ids.length; ++i) {
            DiffCase memory c = _mutationOf("message.json", ids[i]);
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(ids[i], ": accepted"));
        }
    }

    /// @dev Signatures over d made with a context of 1 and of 255 bytes: genuine with their context (the anchor,
    /// also through the harness on its M'), false in the fixed format.
    function test_V17_nonEmptyContextSignature_rejected() public view {
        (string memory json, uint256 cases,) = _diffFile("context.json");
        string[2] memory ids = ["ctx/signed-ctx1/verified-empty", "ctx/signed-ctx255/verified-empty"];
        for (uint256 i = 0; i < ids.length; ++i) {
            DiffCase memory c = _case(json, _caseIndex(json, cases, ids[i]));
            DiffCase memory anchor = _case(json, _caseIndex(json, cases, c.anchor));
            assertGt(anchor.ctx.length, 0, string.concat(c.anchor, ": signing context"));
            assertEq(keccak256(anchor.sig), keccak256(c.sig), string.concat(ids[i], ": same signature"));
            assertTrue(
                _pure(anchor.pk, anchor.ctx, anchor.m, anchor.sig, anchor.id), string.concat(c.anchor, ": anchor")
            );
            assertTrue(
                _internal(anchor.pk, _pureEncoding(anchor.ctx, anchor.m), anchor.sig, anchor.id),
                string.concat(c.anchor, ": anchor on M'")
            );
            assertEq(c.ctx.length, 0, string.concat(ids[i], ": carried with the empty context"));
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(ids[i], ": accepted"));
        }
    }

    /// @dev HashSLH-DSA signatures of d (SHA2-256 and SHAKE-256): genuine on their own M' (the anchor, through
    /// the harness), false in the fixed format.
    function test_V17_preHashSignature_rejected() public view {
        (string memory json, uint256 cases,) = _diffFile("mode.json");
        string[2] memory ids = ["mode/prehash-sha2-256/as-pure", "mode/prehash-shake-256/as-pure"];
        for (uint256 i = 0; i < ids.length; ++i) {
            DiffCase memory c = _case(json, _caseIndex(json, cases, ids[i]));
            DiffCase memory anchor = _case(json, _caseIndex(json, cases, c.anchor));
            assertTrue(anchor.internalApi, string.concat(c.anchor, ": anchor on M'"));
            assertEq(uint8(anchor.m[0]), 1, string.concat(c.anchor, ": HashSLH-DSA domain byte"));
            assertEq(keccak256(anchor.sig), keccak256(c.sig), string.concat(ids[i], ": same signature"));
            assertTrue(_internal(anchor.pk, anchor.m, anchor.sig, anchor.id), string.concat(c.anchor, ": anchor"));
            assertFalse(_accountAccepts(c.pk, _digest(c.m), c.sig), string.concat(ids[i], ": accepted"));
        }
    }

    /// @dev The verifier accepts both signer profiles on the same key and digest, and the two signatures differ.
    function test_V17_hedgedAndDeterministic_bothAccepted() public view {
        DiffCase memory det = _positive("pos/k0/d0/det");
        DiffCase memory hedged = _positive("pos/k0/d0/hedged-random");
        assertEq(keccak256(det.pk), keccak256(hedged.pk), "same key");
        assertEq(keccak256(det.m), keccak256(hedged.m), "same digest");
        assertTrue(keccak256(det.sig) != keccak256(hedged.sig), "the two signatures are equal");
        assertTrue(_accountAccepts(det.pk, _digest(det.m), det.sig), "deterministic signature rejected");
        assertTrue(_accountAccepts(hedged.pk, _digest(hedged.m), hedged.sig), "hedged signature rejected");
    }
}
