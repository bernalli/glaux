// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {GlauxWrapperKit} from "./GlauxDecode.t.sol";

/// @notice isValidSignature (spec 7.3, lines 1861-1886; EIP1271 steps 1-2): 0x1626ba7e only for a well-formed, unexpired
/// two-key signature of the anchored configuration on wrap(MESSAGE_TYPEHASH, chainId, hash, validUntil); every other
/// outcome is 0xffffffff without revert under STATICCALL and under CALL with value 0; a CALL with value reverts.
contract Glaux1271Test is GlauxWrapperKit {
    bytes32 private constant HASH = keccak256("glaux.test.message");

    /// @notice Spec §11.2, lines 2886-2888, 2920-2921: P-256 scalar failures normalize to 0xffffffff.
    function test_corpus_1271_p256Scalars_no() public {
        _corpusP256Scalars(2);
    }

    /// @notice Spec §11.2, lines 2920-2921: malformed committed points normalize to 0xffffffff.
    function test_corpus_1271_p256Points_no() public {
        _corpusP256Points(2);
    }

    /// @notice Spec §11.2, lines 2922-2924: verifier low-s rule discriminates on vote digest; unrelated high-s fails closed.
    function test_corpus_1271_secpLowS_discriminates() public {
        _corpusSecpLowS(2);
    }

    /// @notice Spec §5.2, lines 956-960: secp scalar/null-key failures normalize to 0xffffffff.
    function test_corpus_1271_secpScalars_no() public {
        _corpusSecpScalars(2);
    }

    /// @notice Spec §11.2, lines 2902-2904, 2928-2934: flags, illegal lengths and variable-field truncations.
    function test_corpus_1271_webauthn_no() public {
        _corpusWebAuthn(2);
    }

    /// @notice EIP1271 step 1; spec §11.2, lines 2930-2933: backend failures and real callee OOG are caught.
    function test_corpus_1271_backends_no() public {
        _corpusBackends(2);
    }

    /// @notice Spec §5.7, line 1168: zero-digest forgeries fail, including hash = 0.
    function test_corpus_1271_zeroDigestForgery_no() public {
        _corpusZeroDigest(2);
    }

    // ================================================================================== positives

    /// @notice EIP1271 step 1 on n = 4, every i0 < i1 over the ten kind pairs: 0x1626ba7e.
    function test_EIP1271_1_valid_allPairs_n4() public {
        _allPairs(_pairBirths(4));
    }

    /// @notice EIP1271 step 1 on n = 3.
    function test_EIP1271_1_valid_allPairs_n3() public {
        _allPairs(_pairBirths(3));
    }

    /// @notice EIP1271 step 1 on a forged anchor with updateNonce 1.
    function test_EIP1271_1_valid_forgedAnchor() public {
        BKey[4] memory keys;
        keys[0] = makeKey(4, 0xb1);
        keys[1] = makeKey(2, 0xb2);
        keys[2] = makeKey(3, 0xb3);
        BBirth memory f = _forged(3, keys);
        _expect1271(f.acct, HASH, _msgSig(f, 0, 2, _vu(), HASH), W_MAGIC_OK);
    }

    /// @notice V-06 (spec 11.2, line 2897): P-256 signatures in the forms s and n - s both give 0x1626ba7e, for kind 1
    /// and kind 2 (no nonce in 1271).
    function test_EIP1271_1_p256Malleability_bothForms() public {
        BBirth memory b = _born(3, _k(1, 2, 3, 0), 0xb4);
        uint40 vu = _vu();
        VoteOp memory d = messageVote(b.acct, block.chainid, HASH, vu);
        bytes memory opening = curveOpeningOf(b, 0, 1);
        bytes memory s0 = signVote(b, 0, d);
        bytes memory s1 = signVote(b, 1, d);
        _expect1271(b.acct, HASH, abi.encodePacked(vu, opening, s0, s1), W_MAGIC_OK);
        _expect1271(b.acct, HASH, abi.encodePacked(vu, opening, _malleate(s0), s1), W_MAGIC_OK);
        _expect1271(b.acct, HASH, abi.encodePacked(vu, opening, s0, _malleate(s1)), W_MAGIC_OK);
    }

    /// @notice EIP1271 step 1: the decoder is reached through exactly one self-STATICCALL
    /// decodeValidation(2, "", signature, hash), and no non-static self-call.
    function test_EIP1271_1_selfStaticCall() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        startDiff();
        (bool ok, bytes memory ret) = b.acct.call(abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, sig)));
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret, abi.encode(W_MAGIC_OK), "result");
        assertEq(_selfCalls(a, b.acct, VmSafe.AccountAccessKind.StaticCall, W_SEL_DECODE), 1, "static self-calls");
        assertEq(_selfCalls(a, b.acct, VmSafe.AccountAccessKind.Call, W_SEL_DECODE), 0, "non-static self-calls");
        bytes32 expected = keccak256(_decodeData(2, "", sig, HASH));
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.StaticCall && a[i].accessor == b.acct && a[i].account == b.acct) {
                assertEq(keccak256(a[i].data), expected, "decoder arguments");
            }
        }
    }

    // ================================================================================== state

    /// @notice Spec 7.3, line 1865; 5.4, lines 1044-1046: a clone at state zero gives 0xffffffff, also with a valid
    /// signature of the configuration of its own address and with that birth segment appended (no 6492 here).
    function test_EIP1271_1_zeroState_no() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0xb5);
        address acct = createClone(b.c);
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        _expect1271(acct, HASH, sig, W_MAGIC_NO);
        _expect1271(acct, HASH, bytes.concat(sig, b.segment), W_MAGIC_NO);
        (address fresh,) = freshClone();
        _expect1271(fresh, HASH, W_WITNESS, W_MAGIC_NO);
    }

    /// @notice Spec 7.3, line 1865: MODE_PQ or UPGRADED gives 0xffffffff with a valid signature.
    function test_EIP1271_1_modePqOrUpgraded_no() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        uint256 st0 = stateOf(b.acct);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | MODE_PQ));
        _expect1271(b.acct, HASH, sig, W_MAGIC_NO);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | UPGRADED));
        _expect1271(b.acct, HASH, sig, W_MAGIC_NO);
    }

    /// @notice Spec 7.3, line 1865 lists MODE_PQ and UPGRADED, not LOCK (DECODE step 3): with LOCK on, a valid
    /// signature still gives 0x1626ba7e.
    function test_EIP1271_1_lock_stillValid() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, LOCK);
        _expect1271(b.acct, HASH, _msgSig(b, 0, 1, _vu(), HASH), W_MAGIC_OK);
    }

    // ================================================================================== signatures

    /// @notice V-04/V-05/V-02 through 1271 (spec 11.2, lines 2891-2895): another hash, another chainId, another
    /// account, the userOp family, swapped signatures: 0xffffffff.
    function test_EIP1271_1_wrongSignature_no() public {
        BBirth memory b = _born(3, _k(3, 3, 4, 0), 0xb6);
        uint40 vu = _vu();
        _expect1271(b.acct, HASH, _msgSig(b, 0, 1, vu, keccak256("another message")), W_MAGIC_NO);
        _expect1271(b.acct, HASH, sigPrefix(b, 0, 1, vu, messageVote(b.acct, block.chainid + 1, HASH, vu)), W_MAGIC_NO);
        bytes memory otherAcct = sigPrefix(b, 0, 1, vu, messageVote(RECIPIENT, block.chainid, HASH, vu));
        _expect1271(b.acct, HASH, otherAcct, W_MAGIC_NO);
        _expect1271(b.acct, HASH, _uoSig(b, 0, 1, vu, HASH), W_MAGIC_NO);
        VoteOp memory d = messageVote(b.acct, block.chainid, HASH, vu);
        bytes memory swapped = abi.encodePacked(vu, curveOpeningOf(b, 0, 1), signVote(b, 1, d), signVote(b, 0, d));
        _expect1271(b.acct, HASH, swapped, W_MAGIC_NO);
    }

    /// @notice L-7 / PD-03 through 1271: equal revealed material (kinds 1/2, 3/4, 3/3) with valid signatures gives
    /// 0xffffffff.
    function test_EIP1271_1_equalRevealedKeys_no() public {
        uint8[2][3] memory pairs = [[uint8(1), 2], [uint8(3), 4], [uint8(3), 3]];
        for (uint256 i = 0; i < pairs.length; i++) {
            BKey memory base = makeKey(pairs[i][0], 0xc1 + i);
            BKey[4] memory keys;
            keys[0] = base;
            keys[1] = BKey({kind: pairs[i][1], sk: base.sk, key: base.key});
            keys[2] = makeKey(pairs[i][0] == 1 ? 3 : 1, 0xc9 + i);
            BBirth memory f = _forged(3, keys);
            _expect1271(f.acct, HASH, _msgSig(f, 0, 1, _vu(), HASH), W_MAGIC_NO);
        }
    }

    /// @notice DECODE step 5d through 1271: an opening that does not open the anchored commitment gives 0xffffffff.
    function test_EIP1271_1_openingNotCommitted_no() public {
        BBirth memory b = _bornDefault();
        (bytes memory sig,) = _alterX(b, 0, 1, _msgSig(b, 0, 1, _vu(), HASH));
        _expect1271(b.acct, HASH, sig, W_MAGIC_NO);
    }

    // ================================================================================== expiry

    /// @notice Spec 7.3, lines 1865-1866 and 1877-1878: validUntil 0 and a past validUntil give 0xffffffff;
    /// block.timestamp == validUntil gives 0x1626ba7e.
    function test_EIP1271_1_expiry() public {
        BBirth memory b = _bornDefault();
        _expect1271(b.acct, HASH, _msgSig(b, 0, 1, 0, HASH), W_MAGIC_NO);
        _expect1271(b.acct, HASH, _msgSig(b, 0, 1, uint40(block.timestamp - 1), HASH), W_MAGIC_NO);
        _expect1271(b.acct, HASH, _msgSig(b, 0, 1, uint40(block.timestamp), HASH), W_MAGIC_OK);
    }

    // ================================================================================== encoding (EM-T, V-18)

    /// @notice EM-T (spec 7.3, lines 1874-1876): empty signature, the witness hex"0000000001e0", a byte after the
    /// prefix, the own birth segment after it, reserved hdr bits, kind 0: 0xffffffff without revert.
    function test_EIP1271_1_brokenEncoding_no() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        _expect1271(b.acct, HASH, "", W_MAGIC_NO);
        _expect1271(b.acct, HASH, W_WITNESS, W_MAGIC_NO);
        _expect1271(b.acct, HASH, bytes.concat(sig, hex"00"), W_MAGIC_NO);
        _expect1271(b.acct, HASH, bytes.concat(sig, b.segment), W_MAGIC_NO);
        _expect1271(b.acct, HASH, GlauxEncoder.withByte(sig, 5, uint8(sig[5]) | 0x80), W_MAGIC_NO);
        _expect1271(b.acct, HASH, GlauxEncoder.withByte(sig, 6, 0), W_MAGIC_NO);
    }

    /// @notice V-18 (spec 11.2, lines 2928-2930): every truncation of the signature gives 0xffffffff under
    /// STATICCALL, without revert.
    function test_EIP1271_1_everyTruncation_no() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        for (uint256 len = 0; len < sig.length; len++) {
            (bool ok, bytes memory ret) =
                b.acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, _cut(sig, len))));
            assertTrue(ok, string.concat("isValidSignature reverted at length ", vm.toString(len)));
            assertEq(ret, abi.encode(W_MAGIC_NO), string.concat("result at length ", vm.toString(len)));
        }
    }

    // ================================================================================== value (R5, call value)

    /// @notice EIP1271 step 2 / call value (spec 5.10, lines 1404-1406; 7.3, line 1868): a CALL with value reverts with empty
    /// data, for a valid and for an invalid signature; the value is not credited.
    function test_EIP1271_2_callWithValue_revertsEmpty() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        uint256[4] memory before = snapshotSlots(b.acct);
        expectRevertExactKeepsBalances(b.acct, 1 wei, abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, sig)), "");
        expectRevertExactKeepsBalances(
            b.acct, 1 wei, abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, W_WITNESS)), ""
        );
        assertSlotsUnchanged(b.acct, before);
    }

    /// @notice Outside the wrapper domain (spec 7.3, lines 1883-1885): malformed ABI calldata reverts in the
    /// dispatcher without effects.
    function test_EIP1271_abiMalformed_revertsWithoutEffects() public {
        BBirth memory b = _bornDefault();
        uint256[4] memory before = snapshotSlots(b.acct);
        (bool ok,) = b.acct.call(abi.encodePacked(SEL_IS_VALID_SIGNATURE, HASH, uint256(0x1000)));
        assertFalse(ok, "malformed ABI calldata accepted");
        assertSlotsUnchanged(b.acct, before);
    }

    // ================================================================================== DIGEST-ZERO-1

    /// @notice DIGEST-ZERO-1, kind 1: the forged P-256 signature on d = 0 gives 0xffffffff, with hash 0 too.
    function test_DIGESTZERO1_1271_kind1_no() public {
        _digestZero1271(1);
    }

    /// @notice DIGEST-ZERO-1, kind 3: the forged secp256k1 signature on d = 0 gives 0xffffffff, with hash 0 too.
    function test_DIGESTZERO1_1271_kind3_no() public {
        _digestZero1271(3);
    }

    // ================================================================================== private helpers

    function _allPairs(BBirth[] memory bs) private {
        uint40 vu = _vu();
        for (uint256 k = 0; k < bs.length; k++) {
            for (uint8 i0 = 0; i0 < bs[k].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < bs[k].n; i1++) {
                    bytes32 h = keccak256(abi.encode("message", k, i0, i1));
                    _expect1271(bs[k].acct, h, _msgSig(bs[k], i0, i1, vu, h), W_MAGIC_OK);
                }
            }
        }
    }

    function _digestZero1271(uint8 kind) private {
        (BBirth memory b, bytes memory forged) = _digestZeroAccount(kind);
        uint40 vu = _vu();
        bytes32[2] memory hashes = [bytes32(0), HASH];
        for (uint256 i = 0; i < hashes.length; i++) {
            _expect1271(b.acct, hashes[i], _msgSig(b, 1, 2, vu, hashes[i]), W_MAGIC_OK);
            bytes memory sig = _forgedPrefix(b, forged, vu, messageVote(b.acct, block.chainid, hashes[i], vu));
            _expect1271(b.acct, hashes[i], sig, W_MAGIC_NO);
        }
    }

    /// @dev The same CurveSig with its final s replaced by n - s (kinds 1 and 2 end with r || s, spec 5.6, line 1095).
    function _malleate(bytes memory curveSig) private pure returns (bytes memory out) {
        out = bytes.concat(curveSig);
        uint256 at = out.length - 32;
        uint256 s = uint256(_word(out, at));
        bytes32 ns = bytes32(P256_N - s);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), ns)
        }
    }
}
