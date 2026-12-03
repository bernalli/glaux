// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {IVerifyHarness} from "../harness/IVerifyHarness.sol";

/// @notice WebAuthn verification: interface sections 2.2 (webauthn) and 2.0 (totality); spec 5.2 WebAuthn
/// rules; spec 11.2 V-09 and the backend clause of V-16; constraint L04-2048.
/// @dev Blind tests, written from the interface and the specification only. Every assertion is synthetic:
/// authenticatorData = rpIdHash (32 B) || flags (1 B) || signCount (4 B) || optional extra bytes. clientDataJSON is
/// rebuilt here with the reference formula of 2.2 step 3, and m = sha256(authenticatorData || sha256(clientDataJSON))
/// is signed with the P-256 signing cheatcode. Each negative changes one thing from a valid case. Where the guard is
/// not cryptographic, the signature is valid over the exact bytes, so only the guard can reject. The library never
/// reverts: every negative is assertFalse on the returned bool.
/// Profiles: under Prague 0x100 has no code and the harness uses the software verifier; under Osaka 0x100 is the
/// native precompile. The verdicts are the same under both. The tests that etch 0x100 detect native presence first
/// and use the real precompile instead of etching.
abstract contract GlauxVerifyWebAuthnBase is Test {
    struct Assertion {
        bytes32 d;
        bytes ad;
        bytes fields;
        bytes32 r;
        bytes32 s;
    }

    address internal constant P256_PRECOMPILE = address(uint160(0x100));
    uint256 internal constant P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

    // Known vector of interface 2.5: answers 32 bytes equal to 1 on a present native precompile.
    bytes32 internal constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 internal constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 internal constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 internal constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 internal constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    uint256 internal constant PK = 0x1d1b0c1f3a5e7c9b2d4f6a8c0e1f3a5b7c9d0e2f4a6b8c0d1e3f5a7b9c0d2e4f;
    uint256 internal constant PK_OTHER = 0x2e3f405162738495a6b7c8d9eaf00112233445566778899aabbccddeeff00112;

    bytes32 internal constant D = keccak256("glaux.verify.webauthn.digest");
    bytes32 internal constant D_OTHER = keccak256("glaux.verify.webauthn.other-digest");
    bytes32 internal constant RP_ID_HASH = keccak256("example.org");
    uint8 internal constant UP_UV = 0x05;

    bytes internal constant FIELDS = '"origin":"https://example.org","crossOrigin":false';
    bytes internal constant PAD_HEAD = '"origin":"https://example.org","crossOrigin":false,"pad":"';

    bytes internal constant URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    bytes internal constant STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    address internal soft;
    IVerifyHarness internal h;
    bytes32 internal kx;
    bytes32 internal ky;

    function setUp() public {
        soft = deployCode("P256Verifier.sol:P256Verifier");
        h = IVerifyHarness(deployCode("VerifyHarness.sol:VerifyHarness", abi.encode(soft)));
        (uint256 x, uint256 y) = vm.publicKeyP256(PK);
        kx = bytes32(x);
        ky = bytes32(y);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Reference builders (interface 2.2 steps 3-4)
    // ------------------------------------------------------------------------------------------------------------

    /// @dev Base64 of `data` with the URL-safe or the standard alphabet, with or without "=" padding.
    function _b64(bytes memory data, bool url, bool pad) internal pure returns (bytes memory out) {
        bytes memory table = url ? URL_ALPHABET : STD_ALPHABET;
        uint256 len = data.length;
        uint256 full = (len * 4 + 2) / 3;
        uint256 outLen = pad ? ((len + 2) / 3) * 4 : full;
        out = new bytes(outLen);
        uint256 j;
        for (uint256 i = 0; i < len; i += 3) {
            uint256 b1 = i + 1 < len ? uint256(uint8(data[i + 1])) : 0;
            uint256 b2 = i + 2 < len ? uint256(uint8(data[i + 2])) : 0;
            uint256 t = (uint256(uint8(data[i])) << 16) | (b1 << 8) | b2;
            for (uint256 q = 0; q < 4 && j < full; q++) {
                out[j++] = table[(t >> (18 - 6 * q)) & 63];
            }
        }
        while (j < outLen) {
            out[j++] = "=";
        }
    }

    function _challenge(bytes32 d) internal pure returns (bytes memory) {
        return _b64(abi.encodePacked(d), true, false);
    }

    /// @dev clientDataJSON with an arbitrary challenge string between the built prefix and the fields.
    function _cdjWith(bytes memory challenge, bytes memory fields) internal pure returns (bytes memory) {
        return abi.encodePacked('{"type":"webauthn.get","challenge":"', challenge, '",', fields, "}");
    }

    function _cdj(bytes32 d, bytes memory fields) internal pure returns (bytes memory) {
        return _cdjWith(_challenge(d), fields);
    }

    function _msg(bytes memory ad, bytes memory cdj) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(ad, sha256(cdj)));
    }

    function _msgOf(Assertion memory a) internal pure returns (bytes32) {
        return _msg(a.ad, _cdj(a.d, a.fields));
    }

    function _ad(bytes32 rpIdHash, uint8 flags, uint32 signCount, bytes memory extra)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(rpIdHash, flags, signCount, extra);
    }

    /// @dev authenticatorData of exactly `len` bytes: rpIdHash, then `flags` at byte 32, then deterministic filler.
    function _adOfLen(uint256 len, uint8 flags) internal pure returns (bytes memory out) {
        out = new bytes(len);
        bytes32 rp = RP_ID_HASH;
        for (uint256 i = 0; i < len; i++) {
            if (i < 32) {
                out[i] = rp[i];
            } else if (i == 32) {
                out[i] = bytes1(flags);
            } else {
                out[i] = bytes1(uint8(i * 7 + 3));
            }
        }
    }

    /// @dev Fields of exactly `len` bytes that read as JSON members: an origin, then a padding string member.
    function _fieldsOfLen(uint256 len) internal pure returns (bytes memory out) {
        bytes memory head = PAD_HEAD;
        require(len > head.length, "fields length below the head");
        out = new bytes(len);
        for (uint256 i = 0; i < head.length; i++) {
            out[i] = head[i];
        }
        for (uint256 i = head.length; i < len - 1; i++) {
            out[i] = "a";
        }
        out[len - 1] = '"';
    }

    /// @dev Opaque filler of `len` bytes (no JSON shape required).
    function _filler(uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = bytes1(uint8(0x61 + (i % 26)));
        }
    }

    function _withByte(bytes memory b, uint256 i, bytes1 v) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] = v;
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        return _withByte(b, i, b[i] ^ bytes1(0x01));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Signing and calling
    // ------------------------------------------------------------------------------------------------------------

    function _signWith(uint256 pk, bytes32 d, bytes memory ad, bytes memory fields)
        internal
        pure
        returns (Assertion memory a)
    {
        a.d = d;
        a.ad = ad;
        a.fields = fields;
        (a.r, a.s) = vm.signP256(pk, _msg(ad, _cdj(d, fields)));
    }

    function _sign(bytes32 d, bytes memory ad, bytes memory fields) internal pure returns (Assertion memory) {
        return _signWith(PK, d, ad, fields);
    }

    /// @dev Signs over an explicit clientDataJSON (used to build signatures over a wrong challenge encoding).
    function _signCdj(bytes32 d, bytes memory ad, bytes memory fields, bytes memory cdj)
        internal
        pure
        returns (Assertion memory a)
    {
        a.d = d;
        a.ad = ad;
        a.fields = fields;
        (a.r, a.s) = vm.signP256(PK, _msg(ad, cdj));
    }

    function _valid() internal pure returns (Assertion memory) {
        return _sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), FIELDS);
    }

    function _verifyOn(IVerifyHarness hh, Assertion memory a) internal view returns (bool) {
        return hh.webauthn(a.d, a.ad, a.fields, a.r, a.s, kx, ky);
    }

    function _verify(Assertion memory a) internal view returns (bool) {
        return _verifyOn(h, a);
    }

    /// @dev Verdict of the software verifier called directly on the message of `a`.
    function _softSays(Assertion memory a) internal view returns (bool) {
        (bool ok, bytes memory ret) = soft.staticcall(abi.encodePacked(_msgOf(a), a.r, a.s, kx, ky));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @dev Native presence at run time: 0x100 answers the known vector with exactly 32 bytes equal to 1.
    function _nativePresent() internal view returns (bool) {
        (bool ok, bytes memory ret) = P256_PRECOMPILE.staticcall(abi.encodePacked(PV_H, PV_R, PV_S, PV_X, PV_Y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @dev Makes 0x100 a native backend and returns a harness without software verifier, so a true verdict can only
    /// come from 0x100. Prague: the software verifier runtime is etched at 0x100 (simulated native). Osaka: the real
    /// precompile is used, no etch.
    function _nativeOnlyHarness() internal returns (IVerifyHarness) {
        if (!_nativePresent()) {
            vm.etch(P256_PRECOMPILE, soft.code);
        }
        assertTrue(_nativePresent(), "0x100 must answer the known vector after the setup");
        return IVerifyHarness(deployCode("VerifyHarness.sol:VerifyHarness", abi.encode(address(0))));
    }

    function _isUrlChar(bytes1 c) internal pure returns (bool) {
        uint8 u = uint8(c);
        return
            (u >= 0x41 && u <= 0x5a) || (u >= 0x61 && u <= 0x7a) || (u >= 0x30 && u <= 0x39) || u == 0x2d || u == 0x5f;
    }

    // ------------------------------------------------------------------------------------------------------------
    // Reference checks (no harness involved)
    // ------------------------------------------------------------------------------------------------------------
}

contract GlauxVerifyWebAuthnPositiveTest is GlauxVerifyWebAuthnBase {
    function test_ref_clientDataJSON_matchesInterfaceFormula() public pure {
        bytes memory c = _cdj(D, FIELDS);
        assertEq(c.length, 82 + FIELDS.length, "clientDataJSON = 82 + fields.length");
        assertEq(c, GlauxRef.clientDataJSON(D, FIELDS), "same bytes as the shared reference");
        assertEq(
            _msg(_ad(RP_ID_HASH, UP_UV, 7, ""), c),
            GlauxRef.webauthnMessage(D, _ad(RP_ID_HASH, UP_UV, 7, ""), FIELDS),
            "same message as the shared reference"
        );
        bytes memory ch = _challenge(D);
        assertEq(ch.length, 43, "challenge is 43 characters");
        for (uint256 i = 0; i < ch.length; i++) {
            assertTrue(_isUrlChar(ch[i]), "challenge alphabet is A-Z a-z 0-9 - _");
        }
        assertEq(_challenge(bytes32(0)), bytes("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assertEq(_challenge(bytes32(type(uint256).max)), bytes("__________________________________________8"));
        assertEq(
            _b64(abi.encodePacked(bytes32(type(uint256).max)), false, true),
            bytes("//////////////////////////////////////////8=")
        );
        assertEq(_fieldsOfLen(1966).length, 1966);
        assertEq(_cdj(D, _fieldsOfLen(1966)).length, 2048);
        assertEq(_cdj(D, _fieldsOfLen(1967)).length, 2049);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Positive cases (interface 2.2)
    // ------------------------------------------------------------------------------------------------------------

    function test_W22_validAssertion_accepted() public view {
        assertTrue(_verify(_valid()));
    }

    function test_W22_arbitraryRpIdHashSignCountExtra_accepted() public view {
        bytes memory extra = hex"a16b6372656450726f74656374026a68756d616e2d65787472613b";
        Assertion memory a = _sign(D, _ad(keccak256("unrelated.rp.example"), UP_UV, 0xfffffffe, extra), FIELDS);
        assertTrue(_verify(a));
    }

    function test_W22_extremeDigests_accepted() public view {
        assertTrue(_verify(_sign(bytes32(0), _ad(RP_ID_HASH, UP_UV, 1, ""), FIELDS)));
        assertTrue(_verify(_sign(bytes32(type(uint256).max), _ad(RP_ID_HASH, UP_UV, 1, ""), FIELDS)));
    }

    function test_W22_emptyFields_accepted() public view {
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), "")));
    }

    function test_W22_highS_malleable_accepted() public view {
        Assertion memory a = _valid();
        assertTrue(_verify(a), "s accepted");
        a.s = bytes32(P256_N - uint256(a.s));
        assertTrue(_verify(a), "n - s accepted");
    }

    function test_V09_rpIdHashChanged_resigned_accepted() public view {
        assertTrue(_verify(_sign(D, _ad(bytes32(0), UP_UV, 7, ""), FIELDS)));
        assertTrue(_verify(_sign(D, _ad(keccak256("another.example"), UP_UV, 7, ""), FIELDS)));
        assertTrue(_verify(_sign(D, _ad(bytes32(type(uint256).max), UP_UV, 7, ""), FIELDS)));
    }

    function test_V09_signCountChanged_resigned_accepted() public view {
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 1000, ""), FIELDS)));
        // A lower counter than before is not checked: the counter is never read.
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 0, ""), FIELDS)));
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, type(uint32).max, ""), FIELDS)));
    }

    function test_V09_decoyChallengeInFields_accepted() public view {
        bytes memory fields = abi.encodePacked(
            '"challenge":"',
            _challenge(D_OTHER),
            '","type":"webauthn.create","origin":"https://example.org","challenge":"AAAA"'
        );
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), fields)));
    }

    function test_V09_fieldsOpaqueBinary_accepted() public view {
        bytes memory fields = hex"00ff227d7b5c0a2c3a22000000ffff7d";
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), fields)));
    }

    function test_V09_flagsOtherBitsSet_upUvPresent_accepted() public view {
        uint8[8] memory flags = [uint8(0x05), 0x07, 0x0d, 0x1d, 0x45, 0x85, 0xc5, 0xff];
        for (uint256 i = 0; i < flags.length; i++) {
            Assertion memory a = _sign(D, _ad(RP_ID_HASH, flags[i], 7, ""), FIELDS);
            assertTrue(_verify(a), vm.toString(uint256(flags[i])));
        }
    }

    function test_W22_adLen37_accepted() public view {
        assertTrue(_verify(_sign(D, _adOfLen(37, UP_UV), FIELDS)));
    }

    function test_W22_adLen255_accepted() public view {
        assertTrue(_verify(_sign(D, _adOfLen(255, UP_UV), FIELDS)));
    }

    function test_L04_2048_fieldsLen1965_accepted() public view {
        bytes memory f = _fieldsOfLen(1965);
        assertEq(_cdj(D, f).length, 2047);
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), f)));
    }

    function test_L04_2048_fieldsLen1966_accepted() public view {
        bytes memory f = _fieldsOfLen(1966);
        assertEq(_cdj(D, f).length, 2048);
        assertTrue(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), f)));
    }

    function test_W22_challenge_base64url43_accepted() public view {
        // Digest whose URL-safe encoding uses "_" (the standard alphabet would use "/").
        bytes32 d = bytes32(type(uint256).max);
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        Assertion memory a = _signCdj(d, ad, FIELDS, _cdjWith(_b64(abi.encodePacked(d), true, false), FIELDS));
        assertTrue(_verify(a));
    }

    // ------------------------------------------------------------------------------------------------------------
    // V-09 negatives: bytes changed without re-signing (interface 2.2 step 4, message binding)
    // ------------------------------------------------------------------------------------------------------------
}

contract GlauxVerifyWebAuthnNegativeTest is GlauxVerifyWebAuthnBase {
    function test_V09_fieldsByteChanged_notResigned_rejected() public view {
        Assertion memory a = _valid();
        a.fields = _flip(a.fields, 12);
        assertFalse(_verify(a));
    }

    function test_V09_rpIdHashByteChanged_notResigned_rejected() public view {
        Assertion memory a = _valid();
        a.ad = _flip(a.ad, 0);
        assertFalse(_verify(a));
    }

    function test_V09_flagsByteChanged_upUvKept_notResigned_rejected() public view {
        Assertion memory a = _valid();
        a.ad = _withByte(a.ad, 32, bytes1(uint8(0x0d)));
        assertFalse(_verify(a));
    }

    function test_V09_signCountByteChanged_notResigned_rejected() public view {
        Assertion memory a = _valid();
        a.ad = _flip(a.ad, 36);
        assertFalse(_verify(a));
    }

    function test_V09_extraAuthenticatorByteChanged_notResigned_rejected() public view {
        Assertion memory a = _sign(D, _ad(RP_ID_HASH, UP_UV, 7, hex"0102030405060708"), FIELDS);
        assertTrue(_verify(a), "positive control");
        a.ad = _flip(a.ad, 40);
        assertFalse(_verify(a));
    }

    function test_V09_digestChanged_notResigned_rejected() public view {
        Assertion memory a = _valid();
        a.d = a.d ^ bytes32(uint256(1));
        assertFalse(_verify(a));
    }

    function test_V09_decoyChallenge_otherDigestPresented_rejected() public view {
        // Signed for D with D_OTHER's challenge as a decoy inside fields; presenting D_OTHER must fail, because the
        // prefix is rebuilt from the presented digest and the decoy never decides.
        bytes memory decoy = _challenge(D_OTHER);
        bytes memory fields = abi.encodePacked('"challenge":"', decoy, '","origin":"https://example.org"');
        Assertion memory a = _sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), fields);
        assertTrue(_verify(a), "positive control");
        a.d = D_OTHER;
        assertFalse(_verify(a));
    }

    function test_W22_otherKey_rejected() public view {
        Assertion memory a = _signWith(PK_OTHER, D, _ad(RP_ID_HASH, UP_UV, 7, ""), FIELDS);
        assertFalse(_verify(a));
    }

    // ------------------------------------------------------------------------------------------------------------
    // V-09 negatives: UP / UV (interface 2.2 step 2), signature valid over the exact bytes
    // ------------------------------------------------------------------------------------------------------------

    function test_V09_upOff_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0x04, 7, ""), FIELDS)));
    }

    function test_V09_uvOff_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0x01, 7, ""), FIELDS)));
    }

    function test_V09_upAndUvOff_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0x00, 7, ""), FIELDS)));
    }

    function test_V09_upOff_otherBitsSet_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0xfe, 7, ""), FIELDS)));
    }

    function test_V09_uvOff_otherBitsSet_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0xfb, 7, ""), FIELDS)));
    }

    function test_V09_upAndUvOff_otherBitsSet_rejected() public view {
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, 0xfa, 7, ""), FIELDS)));
    }

    function test_V09_flagsReadAtByte32Only_rejected() public view {
        // Every byte except byte 32 carries 0x05; byte 32 lacks UV (0x01) or UP (0x04).
        bytes32 rp = 0x0505050505050505050505050505050505050505050505050505050505050505;
        assertFalse(_verify(_sign(D, _ad(rp, 0x01, 0x05050505, hex"05"), FIELDS)), "byte 32 = 0x01");
        assertFalse(_verify(_sign(D, _ad(rp, 0x04, 0x05050505, hex"05"), FIELDS)), "byte 32 = 0x04");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Length bounds (interface 2.2 step 1, L04-2048), signature valid over the exact bytes
    // ------------------------------------------------------------------------------------------------------------

    function test_W22_adLen36_rejected() public view {
        assertFalse(_verify(_sign(D, _adOfLen(36, UP_UV), FIELDS)));
    }

    function test_W22_adLen256_rejected() public view {
        assertFalse(_verify(_sign(D, _adOfLen(256, UP_UV), FIELDS)));
    }

    function test_W22_adLen33_flagsPresent_rejected() public view {
        assertFalse(_verify(_sign(D, _adOfLen(33, UP_UV), FIELDS)));
    }

    /// @dev Interface 2.0: authenticatorData too short to hold byte 32 must give false, never an out-of-range revert.
    function test_T20_adShorterThanFlagsByte_rejectedWithoutRevert() public view {
        assertFalse(_verify(_sign(D, "", FIELDS)), "length 0");
        assertFalse(_verify(_sign(D, hex"05", FIELDS)), "length 1");
        assertFalse(_verify(_sign(D, abi.encodePacked(RP_ID_HASH), FIELDS)), "length 32");
    }

    function test_L04_2048_fieldsLen1967_rejected() public view {
        bytes memory f = _fieldsOfLen(1967);
        assertEq(_cdj(D, f).length, 2049);
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), f)));
    }

    function test_L04_2048_fieldsLen4096_rejected() public view {
        bytes memory f = _fieldsOfLen(4096);
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, UP_UV, 7, ""), f)));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Challenge encoding (interface 2.2 step 3): 43 base64url characters, no padding
    // ------------------------------------------------------------------------------------------------------------

    function test_W22_challenge_base64urlPadded_rejected() public view {
        bytes32 d = bytes32(type(uint256).max);
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        bytes memory ch = _b64(abi.encodePacked(d), true, true);
        assertEq(ch.length, 44);
        assertFalse(_verify(_signCdj(d, ad, FIELDS, _cdjWith(ch, FIELDS))));
    }

    function test_W22_challenge_standardBase64_rejected() public view {
        bytes32 d = bytes32(type(uint256).max);
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        bytes memory ch = _b64(abi.encodePacked(d), false, false);
        assertEq(ch.length, 43);
        assertTrue(keccak256(ch) != keccak256(_challenge(d)), "standard and URL-safe encodings differ for this d");
        assertFalse(_verify(_signCdj(d, ad, FIELDS, _cdjWith(ch, FIELDS))));
    }

    function test_W22_challenge_standardBase64Padded_rejected() public view {
        bytes32 d = bytes32(type(uint256).max);
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        bytes memory ch = _b64(abi.encodePacked(d), false, true);
        assertEq(ch, bytes("//////////////////////////////////////////8="));
        assertFalse(_verify(_signCdj(d, ad, FIELDS, _cdjWith(ch, FIELDS))));
    }

    function test_W22_challenge_truncated42_rejected() public view {
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        bytes memory full = _challenge(D);
        bytes memory ch = new bytes(42);
        for (uint256 i = 0; i < 42; i++) {
            ch[i] = full[i];
        }
        assertFalse(_verify(_signCdj(D, ad, FIELDS, _cdjWith(ch, FIELDS))));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Backends (V-16 clause "same verdict through native and software backend")
    // ------------------------------------------------------------------------------------------------------------
}

contract GlauxVerifyWebAuthnBackendTest is GlauxVerifyWebAuthnBase {
    function test_V16_webauthn_sameVerdict_softBackend() public view {
        Assertion memory good = _valid();
        Assertion memory bad = _valid();
        bad.fields = _flip(bad.fields, 12);
        // The software verifier, called directly on the rebuilt message.
        assertTrue(_softSays(good), "software verifier accepts the valid message");
        assertFalse(_softSays(bad), "software verifier rejects the changed message");
        // The harness: under Prague 0x100 is empty and the software verifier decides; under Osaka the precompile
        // decides. The verdict is the same in both.
        if (!_nativePresent()) {
            assertEq(P256_PRECOMPILE.code.length, 0, "Prague: 0x100 is empty");
        }
        assertTrue(_verify(good));
        assertFalse(_verify(bad));
    }

    function test_V16_webauthn_sameVerdict_nativeBackend() public {
        IVerifyHarness nativeOnly = _nativeOnlyHarness();
        Assertion memory good = _valid();
        Assertion memory bad = _valid();
        bad.fields = _flip(bad.fields, 12);
        assertTrue(_verifyOn(nativeOnly, good), "native backend accepts");
        assertFalse(_verifyOn(nativeOnly, bad), "native backend rejects");
        assertTrue(_verify(good), "harness with software verifier accepts");
        assertFalse(_verify(bad), "harness with software verifier rejects");
        assertTrue(_softSays(good), "software verifier accepts");
        assertFalse(_softSays(bad), "software verifier rejects");
    }

    /// @dev The non-cryptographic guards hold when the native backend would accept the signature.
    function test_V09_flagsAndLengthGuards_rejected_nativeBackend() public {
        IVerifyHarness nativeOnly = _nativeOnlyHarness();
        bytes memory ad = _ad(RP_ID_HASH, UP_UV, 7, "");
        assertTrue(_verifyOn(nativeOnly, _sign(D, ad, _fieldsOfLen(1966))), "control 1966");
        assertTrue(_verifyOn(nativeOnly, _sign(D, _adOfLen(37, UP_UV), FIELDS)), "control ad 37");
        // Malleability through the native backend: (r, n - s) gives the same verdict as (r, s).
        Assertion memory hi = _valid();
        hi.s = bytes32(P256_N - uint256(hi.s));
        assertTrue(_verifyOn(nativeOnly, hi), "n - s accepted");
        Assertion memory hiUpOff = _sign(D, _ad(RP_ID_HASH, 0x04, 7, ""), FIELDS);
        hiUpOff.s = bytes32(P256_N - uint256(hiUpOff.s));
        assertFalse(_verifyOn(nativeOnly, hiUpOff), "n - s with UP off");
        assertFalse(_verifyOn(nativeOnly, _sign(D, _ad(RP_ID_HASH, 0x04, 7, ""), FIELDS)), "UP off");
        assertFalse(_verifyOn(nativeOnly, _sign(D, _ad(RP_ID_HASH, 0x01, 7, ""), FIELDS)), "UV off");
        assertFalse(_verifyOn(nativeOnly, _sign(D, _adOfLen(36, UP_UV), FIELDS)), "ad 36");
        assertFalse(_verifyOn(nativeOnly, _sign(D, _adOfLen(256, UP_UV), FIELDS)), "ad 256");
        assertFalse(_verifyOn(nativeOnly, _sign(D, ad, _fieldsOfLen(1967))), "fields 1967");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Fuzz: totality (interface 2.0) and guard properties
    // ------------------------------------------------------------------------------------------------------------
}

contract GlauxVerifyWebAuthnFuzzTest is GlauxVerifyWebAuthnBase {
    function testFuzz_T20_webauthn_neverReverts(
        bytes32 d,
        bytes memory ad,
        bytes memory fields,
        bytes32 r,
        bytes32 s,
        bytes32 x,
        bytes32 y
    ) public view {
        (bool ok, bytes memory ret) = address(h)
            .staticcall(abi.encodeWithSelector(IVerifyHarness.webauthn.selector, d, ad, fields, r, s, x, y));
        assertTrue(ok, "webauthn reverted");
        assertEq(ret.length, 32, "one bool word");
    }

    function testFuzz_T20_webauthn_neverReverts_edgeLengths(
        uint256 adLen,
        uint256 fieldsLen,
        uint8 flags,
        bytes32 r,
        bytes32 s
    ) public view {
        adLen = bound(adLen, 0, 300);
        fieldsLen = bound(fieldsLen, 0, 2100);
        (bool ok, bytes memory ret) = address(h)
            .staticcall(
                abi.encodeWithSelector(
                    IVerifyHarness.webauthn.selector, D, _adOfLen(adLen, flags), _filler(fieldsLen), r, s, kx, ky
                )
            );
        assertTrue(ok, "webauthn reverted");
        assertEq(ret.length, 32, "one bool word");
    }

    /// @dev With a signature valid over the exact bytes, the verdict is exactly the conjunction of the guards of
    /// interface 2.2 steps 1 and 2.
    function testFuzz_W22_lengthAndFlagGuards_property(uint256 adLen, uint256 fieldsLen, uint8 flags, bytes32 d)
        public
        view
    {
        adLen = bound(adLen, 0, 300);
        fieldsLen = bound(fieldsLen, 0, 2100);
        Assertion memory a = _sign(d, _adOfLen(adLen, flags), _filler(fieldsLen));
        bool expected = adLen >= 37 && adLen <= 255 && fieldsLen <= 1966 && (flags & 0x05) == 0x05;
        assertEq(_verify(a), expected);
    }

    function testFuzz_W22_validAssertion_accepted(
        uint256 pk,
        bytes32 d,
        bytes32 rpIdHash,
        uint32 signCount,
        uint8 flagsHigh,
        uint256 extraLen,
        uint256 fieldsLen
    ) public view {
        pk = bound(pk, 1, P256_N - 1);
        extraLen = bound(extraLen, 0, 218);
        fieldsLen = bound(fieldsLen, 0, 1966);
        bytes memory ad = _ad(rpIdHash, flagsHigh | UP_UV, signCount, _filler(extraLen));
        Assertion memory a = _signWith(pk, d, ad, _filler(fieldsLen));
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        assertTrue(h.webauthn(a.d, a.ad, a.fields, a.r, a.s, bytes32(x), bytes32(y)));
    }

    function testFuzz_V09_flagsWithoutUpOrUv_rejected(uint8 flags, uint8 which) public view {
        uint8[3] memory low = [uint8(0x00), 0x01, 0x04];
        uint8 f = (flags & 0xfa) | low[which % 3];
        assertFalse(_verify(_sign(D, _ad(RP_ID_HASH, f, 7, ""), FIELDS)));
    }

    function testFuzz_V09_singleByteChange_notResigned_rejected(uint256 where, uint8 delta) public view {
        Assertion memory a = _sign(D, _ad(RP_ID_HASH, UP_UV, 7, hex"0a0b0c0d"), FIELDS);
        uint256 total = a.ad.length + a.fields.length;
        where = bound(where, 0, total - 1);
        bytes1 dl = bytes1(uint8(bound(delta, 1, 255)));
        if (where < a.ad.length) {
            a.ad = _withByte(a.ad, where, a.ad[where] ^ dl);
        } else {
            uint256 j = where - a.ad.length;
            a.fields = _withByte(a.fields, j, a.fields[j] ^ dl);
        }
        assertFalse(_verify(a));
    }
}
