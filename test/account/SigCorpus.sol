// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {VoteOp} from "../lib/Vote.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";

/// @notice One corpus for spec §11.2, lines 2886-2888, 2920-2934: decoder, 4337 and 1271.
/// @dev surface 0 exercises decoder modes 1 and 2; surface 1 exercises 4337; surface 2 exercises 1271.
/// Each wrapper case first proves the exact decoder error on the same bytes. Forged anchors let malformed keys
/// reach authentication with a coherent commitment, without asking birth to accept an invalid key (DECODE 4g/5d).
abstract contract SigCorpus is BirthKit {
    uint256 private constant C_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 private constant C_HIGH_S = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1;
    bytes32 private constant C_R = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
    bytes32 private constant C_INPUT = keccak256("glaux.signature.corpus");
    bytes private constant C_SOFT_ALWAYS_ONE = hex"60015f5260205ff3";
    uint256 private constant C_MISSING = 17;
    uint256 private constant C_GAS = 4_000_000;
    bytes32 private constant C_PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 private constant C_PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 private constant C_PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 private constant C_PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 private constant C_PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    struct CCase {
        BBirth b;
        uint8 flavor; // 0 = decode mode 1, 1 = decode mode 2, 2 = validateUserOp, 3 = isValidSignature
        uint40 vu;
        bytes32 input;
    }

    struct CBefore {
        uint256[4] slots;
        uint256 account;
        uint256 entryPoint;
        uint256 deposit;
        uint256 caller;
        uint256 recipient;
        bytes32 codeHash;
    }

    function _cP256NativePresent() internal view returns (bool) {
        address native = address(0x100);
        (bool ok, bytes memory result) = native.staticcall(abi.encode(C_PV_H, C_PV_R, C_PV_S, C_PV_X, C_PV_Y));
        bool nativePresent = ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
        if (!nativePresent) {
            assertEq(native.code.length, 0, "0x100 has code without a native precompile");
        }
        return nativePresent;
    }

    /// @dev Spec §5.2, lines 951-954; V-16, lines 2920-2921: mutate one scalar in a valid signature.
    /// @dev Osaka runs the native backend only because its precompile cannot be emptied.
    function _corpusP256Scalars(uint8 surface) internal {
        if (_cP256NativePresent()) {
            _cP256Scalars(surface);
            return;
        }
        bytes memory nativeBefore = address(0x100).code;
        for (uint256 backend = 0; backend < 2; backend++) {
            vm.etch(address(0x100), backend == 0 ? bytes("") : P256_SOFT_ADDR.code);
            _cP256Scalars(surface);
        }
        vm.etch(address(0x100), nativeBefore);
    }

    function _cP256Scalars(uint8 surface) private {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 1; kind <= 2; kind++) {
                CCase memory c = _cCase(f, kind);
                bytes memory good = signVote(c.b, 0, _cDigest(c));
                _cCheck(c, _cPrefix(c, good), "", true);
                uint256[3] memory values = [uint256(0), P256_N, P256_N + 1];
                for (uint256 which = 0; which < 2; which++) {
                    for (uint256 j = 0; j < values.length; j++) {
                        bytes memory bad = _cSetWord(good, good.length - 64 + which * 32, bytes32(values[j]));
                        _cCheck(c, _cPrefix(c, bad), errBadAuth(), true);
                    }
                }
            }
        }
    }

    /// @dev Spec §5.2, lines 951-954; V-16, line 2920: invalid points with an otherwise coherent opening.
    /// @dev Osaka runs the native backend only because its precompile cannot be emptied.
    function _corpusP256Points(uint8 surface) internal {
        if (_cP256NativePresent()) {
            _cP256Points(surface);
            return;
        }
        bytes memory nativeBefore = address(0x100).code;
        for (uint256 backend = 0; backend < 2; backend++) {
            vm.etch(address(0x100), backend == 0 ? bytes("") : P256_SOFT_ADDR.code);
            _cP256Points(surface);
        }
        vm.etch(address(0x100), nativeBefore);
    }

    function _cP256Points(uint8 surface) private {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 1; kind <= 2; kind++) {
                _cP256PointCase(f, kind);
            }
        }
    }

    function _cP256PointCase(uint8 f, uint8 kind) private {
        CCase memory c = _cCase(f, kind);
        c.b.keys[0].sk = 1;
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        c.b.keys[0].key = abi.encode(x, y);
        _cRecommit(c, stateOf(c.b.acct));
        bytes memory original = bytes.concat(c.b.keys[0].key);
        bytes memory sig = signVote(c.b, 0, _cDigest(c));
        _cCheck(c, _cPrefix(c, sig), "", true);
        uint256 originalState = stateOf(c.b.acct);
        uint256[4] memory values = [uint256(0), C_P - 1, C_P, C_P + 1];
        for (uint256 coordinate = 0; coordinate < 2; coordinate++) {
            for (uint256 j = 0; j < values.length; j++) {
                _cCheckBadP256Key(c, originalState, _cSetWord(original, coordinate * 32, bytes32(values[j])));
            }
        }
        _cCheckBadP256Key(c, originalState, new bytes(64)); // The affine encoding (0,0) is not a finite P-256 point.
        _cCheckBadP256Key(c, originalState, GlauxEncoder.withByte(original, 63, uint8(original[63]) ^ 1));
    }

    function _cCheckBadP256Key(CCase memory c, uint256 originalState, bytes memory key) private {
        c.b.keys[0].key = key;
        _cRecommit(c, originalState);
        _cCheck(c, _cPrefix(c, signVote(c.b, 0, _cDigest(c))), errBadAuth(), true);
    }

    /// @dev Spec §5.2, lines 956-960; V-16, lines 2922-2924: a recoverable high-s below 2^255.
    /// The per-slot vote hashes the committed key, so no committed key can recover from a fixed (r, high-s):
    /// the low-s rule is pinned on the verifier with the recovered key over the same vote digest, and the
    /// account is exercised with its committed key (positive) and with an unrelated-key high-s (fail closed).
    function _corpusSecpLowS(uint8 surface) internal {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 3; kind <= 4; kind++) {
                for (uint8 parity = 0; parity < 2; parity++) {
                    CCase memory c = _cCase(f, kind);
                    bytes32 d = keyVoteMessage(c.b, 0, _cDigest(c));
                    bytes32 low = bytes32(SECP256K1_N - C_HIGH_S);
                    address q = ecrecover(d, 27 + parity, C_R, bytes32(C_HIGH_S));
                    assertTrue(q != address(0), "corpus: high-s recovery failed");
                    assertTrue(q != address(bytes20(c.b.keys[1].key)), "corpus: recovered keys coincide");
                    assertEq(ecrecover(d, 28 - parity, C_R, low), q, "corpus: low-s twin has another key");
                    assertGt(C_HIGH_S, SECP256K1_HALF_N, "corpus: s is not high");
                    assertLt(C_HIGH_S, uint256(1) << 255, "corpus: s overlaps parity");
                    // Removing the low-s rule admits the second call; reading the parity bit as part of s
                    // rejects the first.
                    assertTrue(
                        GlauxVerify.secp256k1(d, C_R, bytes32(uint256(low) | (uint256(1 - parity) << 255)), q),
                        "corpus: low-s twin rejected"
                    );
                    assertFalse(
                        GlauxVerify.secp256k1(d, C_R, bytes32(C_HIGH_S | (uint256(parity) << 255)), q),
                        "corpus: recoverable high-s accepted"
                    );

                    bytes memory good = signVote(c.b, 0, _cDigest(c));
                    bytes memory bad = abi.encodePacked(C_R, C_HIGH_S | (uint256(parity) << 255));
                    _cCheck(c, _cPrefix(c, good), "", true);
                    _cCheck(c, _cPrefix(c, bad), errBadAuth(), true);
                }
            }
        }
    }

    /// @dev Spec §5.2, lines 956-960; V-16, lines 2922-2924: scalar failures and recovery against a null key.
    function _corpusSecpScalars(uint8 surface) internal {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 3; kind <= 4; kind++) {
                CCase memory c = _cCase(f, kind);
                bytes memory good = signVote(c.b, 0, _cDigest(c));
                _cCheck(c, _cPrefix(c, good), "", true);
                uint256[3] memory values = [uint256(0), SECP256K1_N, SECP256K1_N + 1];
                for (uint256 j = 0; j < values.length; j++) {
                    _cCheck(c, _cPrefix(c, _cSetWord(good, 0, bytes32(values[j]))), errBadAuth(), true);
                }
                bytes32 parityOnly = bytes32(uint256(_cWord(good, 32)) & (uint256(1) << 255));
                _cCheck(c, _cPrefix(c, _cSetWord(good, 32, parityOnly)), errBadAuth(), true);
                c.b.keys[0].key = new bytes(20);
                _cRecommit(c, stateOf(c.b.acct));
                _cCheck(c, _cPrefix(c, good), errBadAuth(), true);
                // r = 5 is not a secp256k1 x-coordinate: ecrecover returns address(0), equal to the null key.
                _cCheck(c, _cPrefix(c, _cSetWord(good, 0, bytes32(uint256(5)))), errBadAuth(), true);
            }
        }
    }

    /// @dev Spec §5.2, lines 939, 948; §5.6, line 1095; V-09/V-18: flags remain invalid after re-signing.
    function _corpusWebAuthn(uint8 surface) internal {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            CCase memory c = _cCase(f, 2);
            bytes32 d = keyVote(c.b, 0, _cDigest(c));
            bytes memory good = signCurve(c.b.keys[0], c.b.acct, d);
            _cCheck(c, _cPrefix(c, good), "", true);
            for (uint8 mask = 1; mask <= 4; mask += 3) {
                bytes memory ad = GlauxEncoder.withByte(DEFAULT_AUTH_DATA, 32, uint8(5 ^ mask));
                bytes memory bad = signWebAuthn(c.b.keys[0], d, ad, DEFAULT_CLIENT_FIELDS);
                _cCheck(c, _cPrefix(c, bad), errBadAuth(), true);
            }
            // A complete body of length 36 isolates the lower adLen bound from truncation.
            bytes memory shortAd = GlauxEncoder.prefix(DEFAULT_AUTH_DATA, 36);
            _cCheck(
                c, _cPrefix(c, signWebAuthn(c.b.keys[0], d, shortAd, DEFAULT_CLIENT_FIELDS)), errBadEncoding(), false
            );
            bytes memory maxFields = _cFields(1966);
            _cCheck(c, _cPrefix(c, signWebAuthn(c.b.keys[0], d, DEFAULT_AUTH_DATA, maxFields)), "", true);
            _cCheck(
                c, _cPrefix(c, signWebAuthn(c.b.keys[0], d, DEFAULT_AUTH_DATA, _cFields(1967))), errBadEncoding(), false
            );
            // Place the variable-length signature LAST: shortening it cannot consume bytes of the other signer.
            bytes memory reversed = _cWebLast(c);
            _cCheck(c, reversed, "", true);
            uint256 at = 5 + curveOpeningOf(c.b, 0, 1).length + 64;
            for (uint256 len = at; len < reversed.length; len++) {
                _cCheck(c, GlauxEncoder.prefix(reversed, len), errBadEncoding(), false);
            }
        }
    }

    /// @dev Spec §5.2, lines 943-946; V-07/V-18: bad native responses fall back to real software.
    /// Breaking only the software backend then fails, including a genuine callee OOG caught by the wrapper.
    /// The substitute native verifier has the same raw 160-byte interface, using the independent oracle runtime.
    /// @dev Empty, reverting, malformed and oracle code at 0x100 are Prague-only cases because Osaka cannot replace it.
    function _corpusBackends(uint8 surface) internal {
        bool nativePresent = _cP256NativePresent();
        bytes memory oracle = P256_SOFT_ADDR.code;
        if (nativePresent) _cExpectNoSoft(oracle);
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 1; kind <= 2; kind++) {
                if (!nativePresent) vm.etch(address(0x100), "");
                vm.etch(P256_SOFT_ADDR, oracle);
                CCase memory c = _cCase(f, kind);
                VoteOp memory goodVote = _cDigest(c);
                bytes memory good = signVote(c.b, 0, goodVote);
                bytes memory wrong = signVote(c.b, 0, VoteOp(goodVote.digest ^ bytes32(uint256(1)), goodVote.voteBody));
                _cBackendCase(c, good, wrong, oracle, nativePresent);
                if (nativePresent) _cSoftAlwaysOne(c, good, wrong, oracle);
                if (!nativePresent) vm.etch(address(0x100), "");
                vm.etch(P256_SOFT_ADDR, oracle);
            }
        }
    }

    function _cBackendCase(
        CCase memory c,
        bytes memory good,
        bytes memory wrong,
        bytes memory oracle,
        bool nativePresent
    ) private {
        bytes[6] memory failures = [
            bytes(""),
            bytes(hex"5f5ffd"), // Empty revert.
            bytes(hex"60015f52601f6001f3"), // 31 bytes: numeric one, wrong length.
            bytes(hex"60015f5260405ff3"), // 64 bytes, first word one, wrong length.
            bytes(hex"60025f5260205ff3"), // One word, value two.
            bytes(hex"5b600056") // Infinite loop: actual OOG, no synthetic revert.
        ];
        for (uint256 j = 0; j < failures.length; j++) {
            if (!nativePresent) vm.etch(address(0x100), "");
            vm.etch(P256_SOFT_ADDR, oracle);
            _cCheck(c, _cPrefix(c, good), "", true);
            if (nativePresent) _cCheck(c, _cPrefix(c, wrong), errBadAuth(), true);
            vm.etch(P256_SOFT_ADDR, failures[j]);
            if (nativePresent) {
                _cCheck(c, _cPrefix(c, good), "", true);
                _cCheck(c, _cPrefix(c, wrong), errBadAuth(), true);
                continue;
            }
            _cCheck(c, _cPrefix(c, good), errBadAuth(), true);
            if (j == failures.length - 1) continue; // Two exhausting native probes can OOG the decoder.
            vm.etch(P256_SOFT_ADDR, oracle);
            vm.etch(address(0x100), failures[j]);
            _cCheck(c, _cPrefix(c, good), "", true);
            _cCheck(c, _cPrefix(c, wrong), errBadAuth(), true);
            // Native positive while software is unavailable; mutate ONLY the native code afterwards.
            vm.etch(address(0x100), oracle);
            vm.etch(P256_SOFT_ADDR, failures[j]);
            _cCheck(c, _cPrefix(c, good), "", true);
            vm.etch(address(0x100), failures[j]);
            _cCheck(c, _cPrefix(c, good), errBadAuth(), true);
        }
    }

    /// @dev Spec §5.2, lines 1100-1102: only a failed native presence vector permits the software call.
    /// Validate the mock before arming one zero-call expectation for the entire native corpus test.
    function _cExpectNoSoft(bytes memory oracle) private {
        vm.etch(P256_SOFT_ADDR, C_SOFT_ALWAYS_ONE); // mstore(0, 1); return(0, 32).
        (bool ok, bytes memory ret) = P256_SOFT_ADDR.staticcall("");
        assertTrue(ok, "corpus: always-one software reverted");
        assertEq(ret, abi.encode(uint256(1)), "corpus: software is not always one");
        vm.etch(P256_SOFT_ADDR, oracle);
        vm.expectCall(P256_SOFT_ADDR, bytes(""), uint64(0));
    }

    function _cSoftAlwaysOne(CCase memory c, bytes memory good, bytes memory wrong, bytes memory oracle) private {
        vm.etch(P256_SOFT_ADDR, C_SOFT_ALWAYS_ONE);
        _cCheck(c, _cPrefix(c, good), "", true);
        _cCheck(c, _cPrefix(c, wrong), errBadAuth(), true);
        vm.etch(P256_SOFT_ADDR, oracle);
    }

    /// @dev Spec §5.7, lines 1167-1168; V-04/V-18: a raw d=0 forgery is not a UserOp/message signature.
    function _corpusZeroDigest(uint8 surface) internal {
        for (uint8 f = _cFirst(surface); f < _cEnd(surface); f++) {
            for (uint8 kind = 1; kind <= 3; kind += 2) {
                CCase memory c = _cCase(f, kind);
                (BKey memory key, bytes memory forged) = forgedZeroDigest(kind);
                _cAssertZero(key, forged);
                c.b.keys[0] = key;
                _cRecommit(c, stateOf(c.b.acct));
                bytes32[2] memory inputs = [bytes32(0), C_INPUT];
                for (uint256 j = 0; j < inputs.length; j++) {
                    c.input = inputs[j];
                    // Honest slots prove that an input hash of zero is itself allowed.
                    _cCheck(c, sigPrefix(c.b, 1, 2, c.vu, _cDigest(c)), "", true);
                    _cCheck(c, _cPrefix(c, forged), errBadAuth(), true);
                }
            }
        }
    }

    function _cFirst(uint8 surface) private pure returns (uint8) {
        return surface == 0 ? 0 : surface + 1;
    }

    function _cEnd(uint8 surface) private pure returns (uint8) {
        return surface == 0 ? 2 : surface + 2;
    }

    function _cCase(uint8 flavor, uint8 kind) private returns (CCase memory c) {
        c.flavor = flavor;
        c.vu = uint40(block.timestamp + 1 days);
        c.input = C_INPUT;
        // The clone address stays fixed while the corpus varies the committed keys.
        (c.b.acct,) = freshClone();
        c.b.n = 3;
        c.b.h.n = 3;
        c.b.keys[0] = makeKey(kind, 0xc001);
        c.b.keys[1] = makeKey(3, 0xc002);
        c.b.keys[2] = makeKey(4, 0xc003);
        _cRecommit(c, ANCHORED | ROTATED | (uint256(1) << 40));
        vm.deal(c.b.acct, 1 ether);
    }

    function _cRecommit(CCase memory c, uint256 st) private {
        for (uint256 j = 0; j < 3; j++) {
            c.b.h.slotHashes[j] = slotHashOf(c.b.keys[j]);
        }
        c.b.c = commitmentOf(c.b.h);
        vm.store(c.b.acct, bytes32(STATE_SLOT), bytes32(withCommitment(st, c.b.c)));
    }

    function _cDigest(CCase memory c) private view returns (VoteOp memory) {
        if (c.flavor == 1 || c.flavor == 3) {
            return messageVote(c.b.acct, block.chainid, c.input, c.vu);
        }
        return userOpVote(c.b.acct, c.input, c.vu);
    }

    function _cPrefix(CCase memory c, bytes memory first) private view returns (bytes memory) {
        return abi.encodePacked(c.vu, curveOpeningOf(c.b, 0, 1), first, signVote(c.b, 1, _cDigest(c)));
    }

    function _cWebLast(CCase memory c) private returns (bytes memory) {
        BKey memory first = c.b.keys[0];
        c.b.keys[0] = c.b.keys[1];
        c.b.keys[1] = first;
        _cRecommit(c, stateOf(c.b.acct));
        return sigPrefix(c.b, 0, 1, c.vu, _cDigest(c));
    }

    function _cSetWord(bytes memory src, uint256 at, bytes32 value) private pure returns (bytes memory dst) {
        dst = bytes.concat(src);
        require(at + 32 <= dst.length, "corpus: word outside signature");
        assembly ("memory-safe") {
            mstore(add(add(dst, 32), at), value)
        }
    }

    function _cWord(bytes memory src, uint256 at) private pure returns (bytes32 value) {
        assembly ("memory-safe") {
            value := mload(add(add(src, 32), at))
        }
    }

    function _cAssertZero(BKey memory key, bytes memory sig) private view {
        bytes32 r = _cWord(sig, 0);
        bytes32 s = _cWord(sig, 32);
        if (key.kind == 3) {
            uint8 v = uint8(27 + (uint256(s) >> 255));
            s &= bytes32(type(uint256).max >> 1);
            assertEq(ecrecover(bytes32(0), v, r, s), address(bytes20(key.key)), "corpus: not a zero-digest forgery");
            assertTrue(ecrecover(bytes32(uint256(1)), v, r, s) != address(bytes20(key.key)), "corpus: also valid on 1");
        } else {
            (bytes32 x, bytes32 y) = abi.decode(key.key, (bytes32, bytes32));
            (bool ok, bytes memory ret) = P256_SOFT_ADDR.staticcall(abi.encode(bytes32(0), r, s, x, y));
            assertTrue(ok, "corpus: zero-digest oracle reverted");
            assertEq(ret, abi.encode(uint256(1)), "corpus: not a zero-digest forgery");
            (ok, ret) = P256_SOFT_ADDR.staticcall(abi.encode(bytes32(uint256(1)), r, s, x, y));
            assertTrue(ok, "corpus: nonzero-digest oracle reverted");
            assertEq(ret, abi.encode(uint256(0)), "corpus: also valid on 1");
        }
    }

    function _cFields(uint256 len) private pure returns (bytes memory fields) {
        fields = new bytes(len);
        for (uint256 j = 0; j < len; j++) {
            fields[j] = 0x20;
        }
    }

    function _cCallData(CCase memory c) private pure returns (bytes memory) {
        return abi.encodePacked(SEL_EXEC4337, c.b.c, uint16(1), uint8(0));
    }

    function _cCheck(CCase memory c, bytes memory sig, bytes memory err, bool parses) private {
        // DECODE 2 vs 4h/5e: prove that authentication negatives pass the ordinary-prefix parser.
        bytes memory split = abi.encodeCall(IGlauxAccount.decodeValidation, (uint8(0), bytes(""), sig, bytes32(0)));
        _cObserve(c, split, parses, parses ? abi.encode(sig.length, uint256(0), uint256(0)) : errBadEncoding(), false);
        uint8 mode = c.flavor == 1 || c.flavor == 3 ? 2 : 1;
        bytes memory cd = mode == 1 ? _cCallData(c) : bytes("");
        bytes memory data = abi.encodeCall(IGlauxAccount.decodeValidation, (mode, cd, sig, c.input));
        bytes memory want = mode == 1 ? abi.encode(uint256(c.vu) << 160, uint256(0), uint256(0)) : abi.encode(1, 0, 0);
        _cObserve(c, data, err.length == 0, err.length == 0 ? want : err, false);
        if (c.flavor < 2) return;
        if (c.flavor == 2) {
            PackedUserOperation memory op;
            op.sender = c.b.acct;
            op.callData = cd;
            op.signature = sig;
            data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, c.input, C_MISSING));
            want = abi.encode(err.length == 0 ? uint256(c.vu) << 160 : uint256(1));
            _cObserve(c, data, true, want, parses);
        } else {
            data = abi.encodeCall(IGlauxAccount.isValidSignature, (c.input, sig));
            want = abi.encode(err.length == 0 ? bytes4(0x1626ba7e) : bytes4(0xffffffff));
            (bool ok, bytes memory ret) = c.b.acct.staticcall{gas: C_GAS}(data);
            assertTrue(ok, "corpus: 1271 STATICCALL reverted");
            assertEq(ret, want, "corpus: 1271 STATICCALL result");
            _cObserve(c, data, true, want, false);
        }
    }

    /// @dev DECODE step 6, VALIDATE steps 3/6/7 and EIP1271 step 1: compare storage, logs and value effects.
    function _cObserve(CCase memory c, bytes memory data, bool success, bytes memory want, bool pays) private {
        CBefore memory before = CBefore({
            slots: snapshotSlots(c.b.acct),
            account: c.b.acct.balance,
            entryPoint: ENTRYPOINT.balance,
            deposit: IEntryPoint(ENTRYPOINT).balanceOf(c.b.acct),
            caller: address(this).balance,
            recipient: RECIPIENT.balance,
            codeHash: keccak256(c.b.acct.code)
        });
        vm.recordLogs();
        startDiff();
        if (bytes4(data) == SEL_VALIDATE_USEROP) vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = c.b.acct.call{gas: C_GAS}(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(ok, success, "corpus: unexpected success/revert");
        assertEq(ret, want, "corpus: exact result/error");
        _cLogs(vm.getRecordedLogs(), c.b.acct, before.deposit, pays);
        assertSlotsUnchanged(c.b.acct, before.slots);
        assertEq(keccak256(c.b.acct.code), before.codeHash, "corpus: account code changed");
        assertEq(countWrites(a, c.b.acct, true), 0, "corpus: account storage write");
        uint256 payments;
        for (uint256 j = 0; j < a.length; j++) {
            if (a[j].kind != VmSafe.AccountAccessKind.Call || a[j].accessor == address(this)) continue;
            if (pays && a[j].accessor == c.b.acct && a[j].account == ENTRYPOINT) {
                payments++;
                assertEq(a[j].value, C_MISSING, "corpus: prefund amount");
                assertEq(a[j].data.length, 0, "corpus: prefund input");
                assertFalse(a[j].reverted, "corpus: prefund failed");
            } else {
                assertEq(a[j].value, 0, "corpus: unexpected value transfer");
            }
        }
        assertEq(payments, pays ? 1 : 0, "corpus: prefund count");
        assertEq(c.b.acct.balance, before.account - (pays ? C_MISSING : 0), "corpus: account balance");
        assertEq(ENTRYPOINT.balance, before.entryPoint + (pays ? C_MISSING : 0), "corpus: EntryPoint balance");
        assertEq(
            IEntryPoint(ENTRYPOINT).balanceOf(c.b.acct),
            before.deposit + (pays ? C_MISSING : 0),
            "corpus: EntryPoint deposit"
        );
        assertEq(address(this).balance, before.caller, "corpus: caller balance");
        assertEq(RECIPIENT.balance, before.recipient, "corpus: recipient balance");
    }

    /// @dev VALIDATE step 7 calls the real EntryPoint receive(), which emits Deposited even on auth failure.
    /// Decoder/1271/early-parser failures emit nothing; the account itself never emits a log in this corpus.
    function _cLogs(Vm.Log[] memory logs, address acct, uint256 deposit, bool pays) private pure {
        if (!pays) {
            assertNoLogs(logs);
            return;
        }
        assertEq(logs.length, 1, "corpus: only the prefund deposit event is allowed");
        assertEq(logs[0].emitter, ENTRYPOINT, "corpus: unexpected log emitter");
        assertEq(logs[0].topics.length, 2, "corpus: Deposited topics");
        assertEq(logs[0].topics[0], keccak256("Deposited(address,uint256)"), "corpus: Deposited signature");
        assertEq(logs[0].topics[1], bytes32(uint256(uint160(acct))), "corpus: Deposited account");
        assertEq(logs[0].data, abi.encode(deposit + C_MISSING), "corpus: Deposited total");
    }
}
