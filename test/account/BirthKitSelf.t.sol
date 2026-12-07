// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {GlauxRef, EHashOpening} from "../lib/GlauxEncoder.sol";
import {VoteOp, voteStructHash} from "../lib/Vote.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {
    SPEND_TYPEHASH as SRC_SPEND_TYPEHASH,
    CALL_TYPEHASH as SRC_CALL_TYPEHASH,
    USEROP_TYPEHASH as SRC_USEROP_TYPEHASH,
    MESSAGE_TYPEHASH as SRC_MESSAGE_TYPEHASH,
    CONFIG_TYPEHASH as SRC_CONFIG_TYPEHASH,
    DOMAIN_TYPEHASH as SRC_DOMAIN_TYPEHASH,
    DOMAIN_NAME_HASH as SRC_DOMAIN_NAME_HASH,
    DOMAIN_VERSION_HASH as SRC_DOMAIN_VERSION_HASH
} from "../../src/lib/GlauxConstants.sol";

// ----------------------------------------------------------------------------------- literals, from Python
//
// Computed with Python from the spec text alone (keccak from pycryptodome, sha256 from hashlib, elliptic-curve
// arithmetic written out), never from the kit. `k("s")` below is keccak256 of the UTF-8 bytes of s.

// Spec §5.7, lines 1184, 1185, 1191, 1192; §5.2, line 941; §7.2, line 1737.
bytes32 constant LIT_BIRTH_TYPEHASH = 0xb8a949ea4a34424e3fa6b3f798781f439a466e864bdc8755899c842bc6aa9b9e;
bytes32 constant LIT_USEROP_TYPEHASH = 0x625174557498fa2348563db4f7f3c1d5c236529fe6a88de7a5200be2012b843c;
bytes32 constant LIT_MESSAGE_TYPEHASH = 0x04541812a10320e839448a50ceafc965a1c919eb52b50d753ad2d41c08fc9877;
// k("GlauxAuthorize(bytes32 digest)"): no longer a protocol type; its struct over d serves as a fixed struct hash for
// the known answer of the EIP-712 envelope below.
bytes32 constant LIT_AUTHORIZE_TYPEHASH = 0xfc88fd8f213faa0b22aceb654503206d9d044ca669f3825c874a4d694e1aeaf5;
bytes32 constant LIT_DOMAIN_TYPEHASH = 0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766;
bytes4 constant LIT_SEL_DECODE_VALIDATION = 0x5b9d295d;
bytes32 constant LIT_KEY_TAG = 0xa576d5c99cb1a864389b519357c10fddfe63e68a19955d37e7e995a33bba101a; // gitleaks:allow
bytes32 constant LIT_SHA256_GLAUX_TEST = 0x8872b5cff791ffcfa3007b2a8b34cdb808608c338001c1808c696e8f304fbc82;

// HashOpening n = 4: slotHashes k("sh0")..k("sh3"), pqEpoch 7, keyIds k("id0"), 0, k("id2"), k("id3"),
// salt k("salt").
bytes32 constant LIT_HO4_KECCAK = 0x09a11c9825c2f86c97da25ce81adb278444ec48801a9c0ae9583eb6b04bd3c66;
uint256 constant LIT_HO4_LEN = 293;
bytes32 constant LIT_C_HO4 = 0xaeb971430d1374e409e62f9e5ec4e004828bf790f87ef79dd19401076d062d61;
// HashOpening n = 3: slotHashes k("sh0")..k("sh2"), pqEpoch 0, zero vector, salt 0. 261 bytes.
bytes constant LIT_HO3 = hex"03cfd86eeb62b5f63870685fb0d3d344e237779710464a2e8162d41162a3e9dbc6233642adcca4f7bbf22431db7fdb1b"
    hex"413fc47dab43ee4d0879b4cbb4063ee300cd7557a7a50011cdfc91c036ffecc82ec910cb924c76f6c2b1852c5fbd209f"
    hex"7e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000";

// Entry grammar with c = k("glaux.birthkit.c"), segment aabbcc, accountCallData dd. 38 bytes.
bytes constant LIT_ENTRY_CD = hex"9da8e9871727e7ab6a01a008333a0ab60003e122a402c484b5160c5bc45959f50003aabbccdd";
// SEL_INIT = bytes4(k("glaux.initialize")), then aabbcc.
bytes constant LIT_INIT_CD = hex"3da5981faabbcc";
// kind 3 || 45af..889f || 32 x 0x11 || 32 x 0x22. 85 bytes.
bytes constant LIT_CURVE_PROOF_K3 = hex"0345af4d4ae976f655f948ff992c9f59f0b4dc889f111111111111111111111111111111111111111111111111111111"
    hex"11111111112222222222222222222222222222222222222222222222222222222222222222";

// Clone of IMPL 0xA001 with salt k("glaux.birthkit.c"), and its birth digest for slot 2, subject k("sh2").
bytes20 constant LIT_CLONE_CF = hex"6efe3b59aa52ca6c3e97aa42c7f71b3b21275984";
bytes32 constant LIT_BIRTH_DIGEST_CF_2 = 0x15850fd98b4f73b1e45801067eb54b3fe3110227c5acea7a0ef1e83709dfc545;
// Account 0x1234; userOpHash k("uop"), hash k("msg"), chainId 31337, validUntil 0x0102030405;
// d = k("glaux.birthkit.d").
bytes32 constant LIT_USEROP_DIGEST = 0x8ea105fc00a179dd7ee61a718c38c27a0b1012c31c07106727c99c73d9fdd417;
bytes32 constant LIT_MESSAGE_DIGEST = 0xbb1ac663639fed1f2128ddb292a21e0ee414fad2238e648fa3841cc999c77679;
// keccak256(0x1901 || domain(0x1234) || keccak256(abi.encode(LIT_AUTHORIZE_TYPEHASH, d))): the EIP-712 typed digest
// of that struct hash for account 0x1234.
bytes32 constant LIT_AUTHORIZE_DIGEST = 0x59b90c97d0389c93f488f47d7ba855733279c6dfafbb80614aff0a49478fd758;
// clientDataJSON of d = k("glaux.birthkit.d") with the default fields, 131 bytes, and the kind-2 hash.
bytes constant LIT_CLIENT_DATA_JSON = hex"7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a2279475031455149416f68725f"
    hex"6f47774c6f6669724b5053726632656a4e61304c4a684d42545f48584d4e59222c226f726967696e223a226874747073"
    hex"3a2f2f676c6175782e74657374222c2263726f73734f726967696e223a66616c73657d";
// forgefmt: disable-next-line
bytes32 constant LIT_WEBAUTHN_HASH = 0xaa360330fc25de517d3035540db22ee9654a2a764f29929732d827182663fb7e; // gitleaks:allow

// makeKey(kind, 1) for kinds 1 to 4 (P-256 public key x || y; secp256k1 address).
bytes constant LIT_KEY1_SEED1 = hex"ea27279fb9d2abe7b4bcf2db2dfbaa20db561b4942df802375d620c876ae8a498a6444ff7acb88dd5011430e7a68aa1d"
    hex"460b9126702459d59cc547b8b2b5df89";
bytes constant LIT_KEY2_SEED1 = hex"35ce482d38fe2e8f1c18c090062e5cf56a2dd6f19ca707cf2b89fcce4a0f842412234ace150845edc9ad38df499ec003"
    hex"4a9db8cff088365a519a605655075d2d";
bytes constant LIT_KEY3_SEED1 = hex"45af4d4ae976f655f948ff992c9f59f0b4dc889f";
bytes constant LIT_KEY4_SEED1 = hex"07db2845986c36c39ccfadbafee0102846e385f4";

// Birth A = makeBirth(3, [3, 3, 3, 0], 1).
bytes20 constant LIT_A_KEY0 = hex"2281268b341265bc3d1a0a231cdfb14b5c16e786";
bytes20 constant LIT_A_KEY1 = hex"cd91337bc7e7c287c41adb772170a79046aa2f23";
bytes20 constant LIT_A_KEY2 = hex"dd947dda44b7968a1d9752132696672694c38a30";
bytes constant LIT_A_HO = hex"03363f6e9a80434df3d1dac2bff255f993c682a85d0b19584bac1351c3d449b5ce76b05577f3dd8734dc2b6e4dd71555"
    hex"412dfcd7d1b18b3df278ec2c387dd6e3a8a528a398b675952ed6a865dab9fcbabfd6352b975d178591399f2b47367e48"
    hex"110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    hex"000000000000000000000000000000000000000000";
bytes32 constant LIT_A_C = 0xae8c5c492c3e27a722460125884808b981700414490feb5608509db6e3ef2911;
bytes20 constant LIT_A_ACCT = hex"99d1bdfab3c8553b4cb25bae223f2f8af5dcde54";
bytes32 constant LIT_A_BIRTH_DIGEST_0 = 0xe042751786606b5c4c9d5633c2fb8630383dee2151a9f79d1aafc097083c69b9;
// X with a zero PQ root and a zero salt: k(0x11 || 0^32 || 0^32).
bytes32 constant LIT_X_ZERO = 0x33a051fff235d7f24db7309d397672e50d50c8c8f3939d1fb5679feffdb1b688;
// CurveOpening of birth A revealing slots 0 and 2: hdr 0x08. 107 bytes.
bytes constant LIT_A_OPENING_0_2 = hex"08032281268b341265bc3d1a0a231cdfb14b5c16e78676b05577f3dd8734dc2b6e4dd71555412dfcd7d1b18b3df278ec"
    hex"2c387dd6e3a803dd947dda44b7968a1d9752132696672694c38a3033a051fff235d7f24db7309d397672e50d50c8c8f3"
    hex"939d1fb5679feffdb1b688";

// Birth B = makeBirth(4, [1, 2, 4, 3], 7).
bytes constant LIT_B_KEY0 = hex"0e18cc6560eb26adc2cd04c70fa97ff4c24141432abf63ae351440bc894d57c4e58005ec60fe5eca5bef4567fe0e5f14"
    hex"f9cbb1685438db66fd0ec9fce48bb682";
bytes constant LIT_B_KEY1 = hex"fc81d8db7f0d9f9b3cef060e9d609d5c82a7ca3af3654493b53ca2f71a494a75759252be337cea759cf2f851319f04cf"
    hex"a60b28d374a76bcae70bd5423d01f4f8";
bytes constant LIT_B_KEY2 = hex"9af75a349008470f4c39934297bc7b59dc4d3393";
bytes constant LIT_B_KEY3 = hex"ec204b0e6618277cc2cefe782966270a8723e7c8";
bytes32 constant LIT_B_C = 0xc07d6643ebb72ef3e033715efbcc85ee5e24d7b225577ac215e473ea8377ceef;
bytes20 constant LIT_B_ACCT = hex"c26a945c417e290b1997de46f732e39ef38d159c";
bytes32 constant LIT_B_HO_KECCAK = 0x2696c31ae7aa97b172f083aa8a512bcadd883827d085f0e043e09d4f2f9853bf;

// ----------------------------------------------------------------------------- P-256 parameters (SEC 2)

uint256 constant VP_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
uint256 constant VP_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;
uint256 constant VP_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296;
uint256 constant VP_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5;

/// @notice Self-tests of the birth kit that need neither GlauxAccount nor GlauxEntry: constants, byte layouts,
/// digests, keys, signatures of the four kinds and the forged zero-digest signatures.
/// @dev P-256 signatures are checked by a verifier written here (Jacobian coordinates, a = -3, no inversion of the
/// result): under the default execution fork 0x100 is not a precompile, and this suite skips the base setUp, so
/// it does not depend on the vendored software verifier that the base places at P256_SOFT_ADDR. When the fork has
/// 0x100 (FOUNDRY_CONFIG=foundry.osaka.toml), every P-256 verdict is also compared with the precompile. secp256k1
/// signatures are checked with ecrecover. src/ is used only as a comparison, never to produce data.
contract BirthKitSelfTest is BirthKit {
    /// @dev Neither the implementation nor the P-256 software verifier is deployed: these checks run before the
    /// account source exists, and the verifier is installed by the base setUp for the account suites only.
    function setUp() public override {}

    // ----------------------------------------------------------------------------------------------- constants

    /// The typehashes and the domain of spec §5.7 (lines 1184-1192) and §5.2 (line 941), the decoder
    /// selector of §7.2 (line 1737), against Python.
    function test_KIT_constants_matchPythonLiterals() public pure {
        assertEq(BIRTH_TYPEHASH, LIT_BIRTH_TYPEHASH, "BIRTH_TYPEHASH");
        assertEq(USEROP_TYPEHASH, LIT_USEROP_TYPEHASH, "USEROP_TYPEHASH");
        assertEq(MESSAGE_TYPEHASH, LIT_MESSAGE_TYPEHASH, "MESSAGE_TYPEHASH");
        assertEq(EIP712_DOMAIN_TYPEHASH, LIT_DOMAIN_TYPEHASH, "EIP712 domain typehash");
        assertEq(bytes32(SEL_DECODE_VALIDATION), bytes32(LIT_SEL_DECODE_VALIDATION), "SEL_DECODE_VALIDATION");
        assertEq(KEY_TAG, LIT_KEY_TAG, "KEY_TAG");
        assertEq(P256_HALF_N * 2 + 1, P256_N, "P-256 half order");
        assertEq(SECP256K1_HALF_N * 2 + 1, SECP256K1_N, "secp256k1 half order");
    }

    /// The same constants against src/lib/GlauxConstants.sol (comparison only; BIRTH_TYPEHASH is not there yet).
    function test_KIT_constants_matchSrcLib() public pure {
        assertEq(SPEND_TYPEHASH, SRC_SPEND_TYPEHASH, "SPEND_TYPEHASH");
        assertEq(CALL_TYPEHASH, SRC_CALL_TYPEHASH, "CALL_TYPEHASH");
        assertEq(USEROP_TYPEHASH, SRC_USEROP_TYPEHASH, "USEROP_TYPEHASH");
        assertEq(MESSAGE_TYPEHASH, SRC_MESSAGE_TYPEHASH, "MESSAGE_TYPEHASH");
        assertEq(CONFIG_TYPEHASH, SRC_CONFIG_TYPEHASH, "CONFIG_TYPEHASH");
        assertEq(EIP712_DOMAIN_TYPEHASH, SRC_DOMAIN_TYPEHASH, "DOMAIN_TYPEHASH");
        assertEq(EIP712_NAME_HASH, SRC_DOMAIN_NAME_HASH, "domain name hash");
        assertEq(EIP712_VERSION_HASH, SRC_DOMAIN_VERSION_HASH, "domain version hash");
    }

    /// The default authenticatorData has the minimum length 37 and flags 0x05 (spec §5.2, lines 939, 948).
    function test_KIT_defaultWebAuthn_shape() public pure {
        bytes memory ad = DEFAULT_AUTH_DATA;
        assertEq(ad.length, 37, "authData length");
        assertEq(_word(ad, 0), LIT_SHA256_GLAUX_TEST, "rpIdHash");
        assertEq(uint8(ad[32]), 0x05, "flags UP and UV");
        assertEq(uint8(ad[33]) | uint8(ad[34]) | uint8(ad[35]) | uint8(ad[36]), 0, "signCount");
        assertEq(bytes(DEFAULT_CLIENT_FIELDS).length, 49, "fields length");
    }

    // ----------------------------------------------------------------------------------------------- encodings

    /// HashOpening n = 3 (spec §5.6, line 1098), byte for byte.
    function test_KIT_encodeHashOpening_n3_bytes() public pure {
        EHashOpening memory h;
        h.n = 3;
        h.slotHashes[0] = keccak256("sh0");
        h.slotHashes[1] = keccak256("sh1");
        h.slotHashes[2] = keccak256("sh2");
        assertEq(encodeHashOpening(h), LIT_HO3, "HashOpening n=3");
    }

    /// HashOpening n = 4 with a reserve and a salt: length 293 (spec §5.8, line 1229), keccak from Python, and
    /// the field offsets.
    function test_KIT_encodeHashOpening_n4_bytes() public pure {
        EHashOpening memory h = _ho4();
        bytes memory out = encodeHashOpening(h);
        assertEq(out.length, LIT_HO4_LEN, "length");
        assertEq(keccak256(out), LIT_HO4_KECCAK, "bytes");
        assertEq(uint8(out[0]), 4, "n");
        assertEq(_word(out, 97), keccak256("sh3"), "slotHash[3]");
        assertEq(uint8(out[132]), 7, "pqEpoch low byte");
        assertEq(_word(out, 133), keccak256("id0"), "keyId[0]");
        assertEq(_word(out, 165), bytes32(0), "keyId[1]");
        assertEq(_word(out, 261), keccak256("salt"), "salt");
    }

    /// c of spec §5.3 (lines 968-973) for the n = 4 opening, against Python and src/lib/GlauxCommit.sol.
    function test_KIT_commitment_matchesPythonAndSrc() public pure {
        EHashOpening memory h = _ho4();
        bytes32 src = GlauxCommit.commitC(
            h.n, h.slotHashes, GlauxCommit.commitX(GlauxCommit.pqRoot(h.pqEpoch, h.keyIds), h.salt)
        );
        assertEq(commitmentOf(h), LIT_C_HO4, "c against Python");
        assertEq(commitmentOf(h), src, "c against src");
    }

    /// Entry grammar c || birthLen(2) || segment || accountCallData (spec §5.8, line 1227) and SEL_INIT ||
    /// segment (§5.6, line 1141).
    function test_KIT_entryAndInitCalldata_bytes() public pure {
        bytes32 c = keccak256("glaux.birthkit.c");
        assertEq(entryCalldata(c, hex"aabbcc", hex"dd"), LIT_ENTRY_CD, "entry calldata");
        assertEq(entryCalldata(c, "", ""), abi.encodePacked(c, hex"0000"), "entry calldata, birthLen 0");
        assertEq(initCalldata(hex"aabbcc"), LIT_INIT_CD, "init calldata");
    }

    /// One BirthCurveProofs element kind || key || CurveSig (spec §5.6, line 1102), byte for byte.
    function test_KIT_curveProof_bytes() public pure {
        BKey memory k = BKey({kind: 3, sk: 0, key: LIT_KEY3_SEED1});
        bytes memory sig =
            abi.encodePacked(bytes32(type(uint256).max / 255 * 0x11), bytes32(type(uint256).max / 255 * 0x22));
        assertEq(curveProof(k, sig), LIT_CURVE_PROOF_K3, "curve proof");
    }

    // ------------------------------------------------------------------------------------------------- digests

    /// create2Address and the birth digest (spec §5.1, line 924; §5.7, line 1174), against Python and src.
    function test_KIT_cloneAndBirthDigest_matchPython() public pure {
        bytes32 c = keccak256("glaux.birthkit.c");
        assertEq(cloneAddress(c), address(LIT_CLONE_CF), "clone address");
        assertEq(cloneAddress(c), GlauxCommit.create2Address(c, GlauxCommit.initHash(IMPL_ADDR)), "clone vs src");
        assertEq(birthDigest(c, 2, keccak256("sh2")), LIT_BIRTH_DIGEST_CF_2, "birth digest");
    }

    /// The birth digest binds c, the slot and the subject (spec §5.7, lines 1202-1205).
    function test_KIT_birthDigest_bindsEveryField() public pure {
        bytes32 c = keccak256("glaux.birthkit.c");
        bytes32 s = keccak256("sh2");
        bytes32 d = birthDigest(c, 2, s);
        assertTrue(d != birthDigest(c, 1, s), "slot");
        assertTrue(d != birthDigest(c, 2, keccak256("sh1")), "subject");
        assertTrue(d != birthDigest(keccak256("other"), 2, s), "commitment");
        assertEq(d, wrapFor(cloneAddress(c), keccak256(abi.encode(LIT_BIRTH_TYPEHASH, c, uint256(2), s))), "layout");
    }

    /// UserOp and 1271 digests (spec §5.7, lines 1167-1168) and the EIP-712 typed digest that a kind-4 key signs
    /// (§5.2, line 941), on a fixed struct hash.
    function test_KIT_userOpMessageTypedDigests_matchPython() public pure {
        address acct = address(0x1234);
        assertEq(userOpDigest(acct, keccak256("uop"), 0x0102030405), LIT_USEROP_DIGEST, "userOp digest");
        assertEq(messageDigest(acct, 31337, keccak256("msg"), 0x0102030405), LIT_MESSAGE_DIGEST, "message digest");
        bytes32 structHash = keccak256(abi.encode(LIT_AUTHORIZE_TYPEHASH, keccak256("glaux.birthkit.d")));
        assertEq(typedDigest(acct, structHash), LIT_AUTHORIZE_DIGEST, "typed digest");
        assertTrue(typedDigest(address(0x1235), structHash) != LIT_AUTHORIZE_DIGEST, "the account is the domain");
    }

    /// The same digests against src/lib/GlauxDigest.sol, which binds address(this): the account is this contract.
    function test_KIT_digests_matchSrcLibOnThisAccount() public view {
        bytes32 h = keccak256("glaux.birthkit.d");
        assertEq(wrapFor(address(this), h), GlauxDigest.wrap(h), "wrap");
        assertEq(userOpDigest(address(this), h, 77), GlauxDigest.userOpDigest(h, 77), "userOp");
        assertEq(messageDigest(address(this), block.chainid, h, 77), GlauxDigest.messageDigest(h, 77), "message");
        bytes32 typed = keccak256(abi.encodePacked(hex"1901", GlauxDigest.domainSeparator(), h));
        assertEq(typedDigest(address(this), h), typed, "EIP-712");
    }

    /// clientDataJSON and the kind-2 hash (spec §5.2, line 939) against Python; base64url against src.
    function test_KIT_webauthn_clientDataAndHash_matchPython() public pure {
        bytes32 d = keccak256("glaux.birthkit.d");
        assertEq(GlauxRef.clientDataJSON(d, DEFAULT_CLIENT_FIELDS), LIT_CLIENT_DATA_JSON, "clientDataJSON");
        assertEq(webauthnHash(d, DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS), LIT_WEBAUTHN_HASH, "WebAuthn hash");
        bytes memory challenge = GlauxRef.base64url(abi.encodePacked(d));
        assertEq(challenge.length, 43, "43 characters");
        assertEq(challenge, GlauxDigest.base64url(d), "base64url against src");
    }

    // ---------------------------------------------------------------------------------------------------- keys

    /// makeKey is deterministic and gives the Python keys (spec §5.2, lines 936-941).
    function test_KIT_makeKey_matchesPython() public pure {
        assertEq(makeKey(1, 1).key, LIT_KEY1_SEED1, "kind 1");
        assertEq(makeKey(2, 1).key, LIT_KEY2_SEED1, "kind 2");
        assertEq(makeKey(3, 1).key, LIT_KEY3_SEED1, "kind 3");
        assertEq(makeKey(4, 1).key, LIT_KEY4_SEED1, "kind 4");
        BKey memory k = makeKey(2, 9);
        assertEq(k.kind, 2, "kind field");
        assertTrue(k.sk != 0 && k.sk < P256_N, "P-256 private key range");
        assertEq(keccak256(abi.encode(makeKey(2, 9))), keccak256(abi.encode(k)), "deterministic");
    }

    /// slotHash = keccak256(kind || key) (spec §5.3, line 968): kinds of one curve share material, not slot.
    function test_KIT_slotHashOf_and_sameMaterial() public pure {
        BKey memory a = BKey({kind: 3, sk: 0, key: abi.encodePacked(LIT_A_KEY0)});
        assertEq(slotHashOf(a), _word(LIT_A_HO, 1), "slotHash of birth A slot 0");

        BKey memory p1 = makeKey(1, 5);
        BKey memory p2 = BKey({kind: 2, sk: p1.sk, key: p1.key});
        BKey memory s3 = makeKey(3, 5);
        BKey memory s4 = BKey({kind: 4, sk: s3.sk, key: s3.key});
        assertTrue(sameMaterial(p1, p2), "same P-256 point, kinds 1 and 2");
        assertTrue(sameMaterial(s3, s4), "same secp256k1 address, kinds 3 and 4");
        assertTrue(slotHashOf(p1) != slotHashOf(p2), "the kind enters the slot hash");
        assertFalse(sameMaterial(p1, s3), "different curves");
        assertFalse(sameMaterial(p1, makeKey(1, 6)), "different points");
        assertFalse(sameMaterial(BKey({kind: 0, sk: 0, key: p1.key}), BKey({kind: 0, sk: 0, key: p1.key})), "kind 0");
    }

    // ---------------------------------------------------------------------------------------------- signatures

    /// Kind 3: r || vs on d itself, low s (spec §5.2, lines 940, 956-960).
    function test_KIT_signCurve_kind3_recoversOnDigest() public pure {
        BKey memory k = makeKey(3, 11);
        bytes32 d = keccak256("d3");
        bytes memory sig = signCurve(k, address(0xBEEF), d);
        assertEq(sig.length, 64, "length");
        _assertLowS(sig, SECP256K1_HALF_N);
        assertEq(_recover(d, sig), address(bytes20(k.key)), "ecrecover(d)");
        assertTrue(_recover(keccak256("other"), sig) != address(bytes20(k.key)), "other digest");
    }

    /// Kind 4: signCurve takes a struct hash and recovers on its EIP-712 typed digest with verifyingContract =
    /// account, not on the struct hash itself (§5.2, line 941).
    function test_KIT_signCurve_kind4_recoversOnEip712Only() public pure {
        BKey memory k = makeKey(4, 12);
        bytes32 structHash = keccak256("d4");
        address acct = address(0xBEEF);
        bytes memory sig = signCurve(k, acct, structHash);
        _assertLowS(sig, SECP256K1_HALF_N);
        assertEq(_recover(typedDigest(acct, structHash), sig), address(bytes20(k.key)), "EIP-712 message");
        assertTrue(_recover(structHash, sig) != address(bytes20(k.key)), "raw struct hash");
        assertTrue(_recover(wrapFor(acct, structHash), sig) != address(bytes20(k.key)), "wrapped digest");
        assertTrue(_recover(typedDigest(address(0xCAFE), structHash), sig) != address(bytes20(k.key)), "other account");
    }

    /// signStruct and signBirth: kinds 1-3 sign the wrapped digest of the struct, kind 4 its EIP-712 typed digest; the
    /// birth proof is signed for account = create2Address(c).
    function test_KIT_signStruct_and_signBirth_perKind() public view {
        bytes32 c = keccak256("glaux.birthkit.c");
        bytes32 subject = keccak256("sh2");
        address acct = cloneAddress(c);
        bytes32 structHash = birthStructHash(c, 2, subject);
        assertEq(structHash, keccak256(abi.encode(LIT_BIRTH_TYPEHASH, c, uint256(2), subject)), "birth struct");
        assertEq(wrapFor(acct, structHash), LIT_BIRTH_DIGEST_CF_2, "wrapped birth struct");
        for (uint8 kind = 1; kind <= 4; kind++) {
            BKey memory k = makeKey(kind, 40 + kind);
            bytes32 d = kind == 4 ? structHash : wrapFor(acct, structHash);
            assertTrue(_verifies(k, acct, d, signStruct(k, acct, structHash)), "signStruct");
            assertTrue(_verifies(k, acct, d, signBirth(k, c, 2, subject)), "signBirth");
        }
    }

    /// Kind 1: r || s, low s, valid on d; the n - s twin is valid too (malleability accepted, §5.2, lines 945, 953).
    function test_KIT_signCurve_kind1_verifiesP256() public view {
        BKey memory k = makeKey(1, 13);
        bytes32 d = keccak256("d1");
        bytes memory sig = signCurve(k, address(0xBEEF), d);
        assertEq(sig.length, 64, "length");
        _assertLowS(sig, P256_HALF_N);
        (uint256 x, uint256 y) = _point(k);
        bytes32 r = _word(sig, 0);
        bytes32 s = _word(sig, 32);
        assertTrue(_p256(d, r, s, x, y), "valid on d");
        assertTrue(_p256(d, r, bytes32(P256_N - uint256(s)), x, y), "high-s twin valid");
        assertFalse(_p256(keccak256("other"), r, s, x, y), "other digest");
        assertFalse(_p256(d, r, s, y, x), "swapped coordinates");
    }

    /// Kind 2: adLen || authData || cfLen || fields || r || s with the defaults, valid on the WebAuthn hash only.
    function test_KIT_signCurve_kind2_layoutAndVerifies() public view {
        BKey memory k = makeKey(2, 14);
        bytes32 d = keccak256("d2");
        bytes memory sig = signCurve(k, address(0xBEEF), d);
        (bytes memory ad, bytes memory fields, bytes32 r, bytes32 s) = _parseWebAuthn(sig);
        assertEq(ad, DEFAULT_AUTH_DATA, "authData");
        assertEq(fields, DEFAULT_CLIENT_FIELDS, "fields");
        assertEq(sig.length, 1 + 37 + 2 + 49 + 64, "length");
        assertTrue(uint256(s) <= P256_HALF_N, "low s");
        (uint256 x, uint256 y) = _point(k);
        assertTrue(_p256(webauthnHash(d, ad, fields), r, s, x, y), "valid on the WebAuthn hash");
        assertFalse(_p256(d, r, s, x, y), "not on d itself");
    }

    /// Every kind, any seed and digest: the signature verifies under the rule of its kind.
    function testFuzz_KIT_signCurve_allKinds(uint256 seed, bytes32 d, uint8 kindRaw, address acct) public view {
        BKey memory k = makeKey(uint8(1 + kindRaw % 4), seed);
        assertTrue(_verifies(k, acct, d, signCurve(k, acct, d)), "signature does not verify");
    }

    /// WebAuthn bounds of spec §5.2 (line 948) and §5.6 (line 1102): the proof is 169 B at adLen 37 and
    /// cfLen 0, 2353 B at adLen 255 and cfLen 1966 (clientDataJSON 2048 B); both signatures verify.
    function test_KIT_signWebAuthn_lengthBounds() public view {
        BKey memory k = makeKey(2, 15);
        bytes32 d = keccak256("bounds");
        bytes memory ad = _bytesOf(37, 0x05);
        bytes memory sigMin = signWebAuthn(k, d, ad, "");
        assertEq(curveProof(k, sigMin).length, 169, "minimum kind-2 proof");
        assertTrue(_verifies(k, address(0), d, sigMin), "minimum verifies");

        ad = _bytesOf(255, 0x05);
        bytes memory fields = _bytesOf(1966, 0x61);
        bytes memory sigMax = signWebAuthn(k, d, ad, fields);
        assertEq(curveProof(k, sigMax).length, 2353, "maximum kind-2 proof");
        assertEq(GlauxRef.clientDataJSON(d, fields).length, 2048, "clientDataJSON at the cap");
        assertTrue(_verifies(k, address(0), d, sigMax), "maximum verifies");
    }

    /// BirthCurveProofs lengths of spec §5.6 (line 1102): 85 B for kinds 3 and 4, 129 B for kind 1, and
    /// kind 2 with the defaults inside 169-2353.
    function test_KIT_birthCurveProof_lengths() public pure {
        bytes32 d = keccak256("len");
        for (uint8 kind = 1; kind <= 4; kind++) {
            BKey memory k = makeKey(kind, 20 + kind);
            uint256 len = curveProof(k, signCurve(k, address(0xBEEF), d)).length;
            if (kind >= 3) assertEq(len, 85, "kinds 3 and 4");
            else if (kind == 1) assertEq(len, 129, "kind 1");
            else assertTrue(len >= 169 && len <= 2353, "kind 2 range");
        }
    }

    // ---------------------------------------------------------------------------------------------------- births

    /// The birth opening has m = 0: pqEpoch 0, zero vector, salt 0, root 0 (spec §5.8, lines 1218-1221).
    function test_KIT_birthOpening_m0_shape() public pure {
        BBirth memory b = makeBirth(3, [uint8(3), 1, 4, 0], 3);
        assertEq(b.h.n, 3, "n");
        assertEq(b.h.pqEpoch, 0, "pqEpoch");
        assertEq(b.h.salt, bytes32(0), "salt");
        assertEq(b.h.slotHashes[3], bytes32(0), "slot 3 unused");
        for (uint256 i = 0; i < 4; i++) {
            assertEq(b.h.keyIds[i], bytes32(0), "keyId");
        }
        assertEq(rootOf(b.h), bytes32(0), "root");
        for (uint256 j = 0; j < 3; j++) {
            assertEq(b.h.slotHashes[j], slotHashOf(b.keys[j]), "slotHash of the key");
        }
    }

    /// Birth A (n = 3, kind 3): keys, opening, c, account and segment against Python; each proof recovers on its
    /// birth digest (spec §5.8, steps 4-6, lines 1255-1261).
    function test_KIT_makeBirth_n3_secp_matchesPython() public pure {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 1);
        assertEq(b.keys[0].key, abi.encodePacked(LIT_A_KEY0), "key 0");
        assertEq(b.keys[1].key, abi.encodePacked(LIT_A_KEY1), "key 1");
        assertEq(b.keys[2].key, abi.encodePacked(LIT_A_KEY2), "key 2");
        assertEq(encodeHashOpening(b.h), LIT_A_HO, "HashOpening");
        assertEq(b.c, LIT_A_C, "c");
        assertEq(b.c, GlauxCommit.commitC(3, b.h.slotHashes, GlauxCommit.commitX(bytes32(0), bytes32(0))), "c vs src");
        assertEq(b.acct, address(LIT_A_ACCT), "account");
        assertEq(birthDigest(b.c, 0, b.h.slotHashes[0]), LIT_A_BIRTH_DIGEST_0, "birth digest of slot 0");
        assertEq(b.segment.length, 516, "segment length");
        assertEq(b.segment, abi.encodePacked(LIT_A_HO, b.proofs[0], b.proofs[1], b.proofs[2]), "segment");
        for (uint8 j = 0; j < 3; j++) {
            bytes memory p = b.proofs[j];
            assertEq(p.length, 85, "proof length");
            assertEq(_slice(p, 0, 21), abi.encodePacked(uint8(3), b.keys[j].key), "kind || key");
            bytes32 d = birthDigest(b.c, j, b.h.slotHashes[j]);
            assertEq(_recover(d, _slice(p, 21, 64)), address(bytes20(b.keys[j].key)), "proof on the birth digest");
        }
    }

    /// Birth B (n = 4, kinds 1, 2, 4, 3): keys, c, account and opening against Python; every proof verifies under
    /// its own kind on its birth digest (kind 4: the typed digest of the birth struct); segment = 293 + 129 + 218 +
    /// 85 + 85 bytes.
    function test_KIT_makeBirth_n4_mixedKinds_matchesPython() public view {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 4, 3], 7);
        assertEq(b.keys[0].key, LIT_B_KEY0, "key 0");
        assertEq(b.keys[1].key, LIT_B_KEY1, "key 1");
        assertEq(b.keys[2].key, LIT_B_KEY2, "key 2");
        assertEq(b.keys[3].key, LIT_B_KEY3, "key 3");
        assertEq(b.c, LIT_B_C, "c");
        assertEq(b.acct, address(LIT_B_ACCT), "account");
        assertEq(keccak256(encodeHashOpening(b.h)), LIT_B_HO_KECCAK, "HashOpening");
        assertEq(b.segment.length, 293 + 129 + 218 + 85 + 85, "segment length");
        uint256 off = 293;
        for (uint8 j = 0; j < 4; j++) {
            bytes memory p = b.proofs[j];
            assertEq(_slice(b.segment, off, p.length), p, "proof in place");
            off += p.length;
            uint256 kl = b.keys[j].key.length;
            assertEq(_slice(p, 0, 1 + kl), abi.encodePacked(b.keys[j].kind, b.keys[j].key), "kind || key");
            bytes memory sig = _slice(p, 1 + kl, p.length - 1 - kl);
            bytes32 d = b.keys[j].kind == 4
                ? birthStructHash(b.c, j, b.h.slotHashes[j])
                : birthDigest(b.c, j, b.h.slotHashes[j]);
            assertTrue(_verifies(b.keys[j], b.acct, d, sig), "proof");
        }
        assertEq(off, b.segment.length, "exact consumption");
    }

    /// The m = 0 minimum of spec §5.8 (line 1229) is 516 B for n = 3 with kinds 3/4: 261 + 3 x 85. For n = 4
    /// it is 293 + 4 x 85 = 633 B.
    function test_KIT_segment_minimum516() public pure {
        assertEq(makeBirth(3, [uint8(3), 3, 3, 0], 31).segment.length, 516, "kinds 3, 3, 3");
        assertEq(makeBirth(3, [uint8(4), 4, 4, 0], 32).segment.length, 516, "kinds 4, 4, 4");
        assertEq(makeBirth(3, [uint8(3), 4, 3, 0], 33).segment.length, 516, "kinds 3, 4, 3");
        assertEq(makeBirth(4, [uint8(3), 4, 3, 4], 34).segment.length, 633, "n = 4, kinds 3/4");
    }

    /// rebuildSegment re-encodes b.h and the proofs: unchanged, it equals the segment; with a mutated salt only
    /// the 32 salt bytes at offset 229 change.
    function test_KIT_rebuildSegment_tracksMutation() public pure {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 1);
        assertEq(rebuildSegment(b), b.segment, "unchanged");
        bytes memory before = b.segment;
        b.h.salt = bytes32(uint256(1));
        bytes memory after_ = rebuildSegment(b);
        assertEq(after_.length, before.length, "length");
        assertEq(_slice(after_, 0, 229), _slice(before, 0, 229), "head");
        assertEq(_word(after_, 229), bytes32(uint256(1)), "salt");
        assertEq(_slice(after_, 261, 255), _slice(before, 261, 255), "proofs");
    }

    // ------------------------------------------------------------------------------- ordinary curve authorization

    /// CurveOpening (spec §5.6, lines 1093-1094) of birth A revealing slots 0 and 2, byte for byte; the n4
    /// bit of hdr for n = 4.
    function test_KIT_curveOpeningOf_bytes() public pure {
        BBirth memory a = makeBirth(3, [uint8(3), 3, 3, 0], 1);
        assertEq(curveOpeningOf(a, 0, 2), LIT_A_OPENING_0_2, "opening of birth A");
        assertEq(_word(LIT_A_OPENING_0_2, 75), LIT_X_ZERO, "X");
        BBirth memory b = makeBirth(4, [uint8(3), 3, 3, 3], 1);
        bytes memory o = curveOpeningOf(b, 1, 3);
        assertEq(uint8(o[0]), 0x10 | 1 | (3 << 2), "hdr n = 4");
        assertEq(o.length, 1 + 32 + 21 + 32 + 21 + 32, "length n = 4");
    }

    /// validUntil(5) || CurveOpening || CurveSig || CurveSig (spec §5.6, lines 1143-1144): each key signs its slot vote.
    function test_KIT_sigPrefix_layout() public pure {
        BBirth memory a = makeBirth(3, [uint8(3), 3, 3, 0], 1);
        VoteOp memory t = userOpVote(a.acct, keccak256("prefix"), 0x0102030405);
        bytes memory p = sigPrefix(a, 0, 2, 0x0102030405, t);
        assertEq(p.length, 5 + 107 + 64 + 64, "length");
        assertEq(_slice(p, 0, 5), hex"0102030405", "validUntil");
        assertEq(_slice(p, 5, 107), LIT_A_OPENING_0_2, "opening");
        assertEq(t.digest, userOpDigest(a.acct, keccak256("prefix"), 0x0102030405), "operation digest");
        assertTrue(keyVote(a, 0, t) != keyVote(a, 2, t));
        assertEq(_recover(keyVoteMessage(a, 0, t), _slice(p, 112, 64)), address(LIT_A_KEY0), "signature of slot 0");
        assertEq(_recover(keyVoteMessage(a, 2, t), _slice(p, 176, 64)), address(LIT_A_KEY2), "signature of slot 2");
    }

    /// Kind 4 seats sign the readable vote: the EIP-712 typed digest of voteStructHash(t, index, slotHash) for the
    /// account, not the wrapped vote of kinds 1-3; each seat binds its own index and slot hash.
    function test_KIT_sigPrefix_kind4_signsReadableVote() public pure {
        BBirth memory b = makeBirth(3, [uint8(4), 3, 4, 0], 5);
        VoteOp memory t = messageVote(b.acct, 31337, keccak256("msg"), 0x0102030405);
        assertEq(t.digest, messageDigest(b.acct, 31337, keccak256("msg"), 0x0102030405), "operation digest");
        bytes memory p = sigPrefix(b, 0, 2, 0x0102030405, t);
        uint256 at = 5 + curveOpeningOf(b, 0, 2).length;
        assertEq(p.length, at + 64 + 64, "length");
        uint8[2] memory seats = [uint8(0), 2];
        for (uint256 s = 0; s < 2; s++) {
            uint8 i = seats[s];
            address signer = address(bytes20(b.keys[i].key));
            bytes memory sig = _slice(p, at + 64 * s, 64);
            bytes32 structHash = voteStructHash(t, i, slotHashOf(b.keys[i]));
            assertEq(_recover(typedDigest(b.acct, structHash), sig), signer, "readable vote");
            assertTrue(_recover(keyVote(b, i, t), sig) != signer, "not the wrapped vote");
            assertTrue(structHash != voteStructHash(t, seats[1 - s], slotHashOf(b.keys[i])), "index bound");
            assertTrue(structHash != voteStructHash(t, i, slotHashOf(b.keys[1])), "slot hash bound");
        }
    }

    // ------------------------------------------------------------------------------------------ DIGEST-ZERO-1

    /// Kind 1: a public key with no private key; the signature verifies on d = 0 and on nothing else tried.
    function test_KIT_forgedZeroDigest_kind1_validOnZeroOnly() public view {
        (BKey memory k, bytes memory sig) = forgedZeroDigest(1);
        assertEq(k.sk, 0, "no private key");
        assertEq(k.kind, 1, "kind");
        (uint256 x, uint256 y) = _point(k);
        assertTrue(_onCurve(x, y), "on the curve");
        assertEq(sig.length, 64, "length");
        assertTrue(_p256(bytes32(0), _word(sig, 0), _word(sig, 32), x, y), "valid on d = 0");
        assertFalse(_p256(bytes32(uint256(1)), _word(sig, 0), _word(sig, 32), x, y), "invalid on d = 1");
    }

    /// Kind 2: the same r, s in the default envelope; valid on the raw zero, not on the WebAuthn hash of d = 0.
    function test_KIT_forgedZeroDigest_kind2_rawZeroOnly() public view {
        (BKey memory k, bytes memory sig) = forgedZeroDigest(2);
        assertEq(k.sk, 0, "no private key");
        assertEq(k.kind, 2, "kind");
        (bytes memory ad, bytes memory fields, bytes32 r, bytes32 s) = _parseWebAuthn(sig);
        assertEq(ad, DEFAULT_AUTH_DATA, "authData");
        (uint256 x, uint256 y) = _point(k);
        assertTrue(_p256(bytes32(0), r, s, x, y), "valid on the raw zero");
        assertFalse(_p256(webauthnHash(bytes32(0), ad, fields), r, s, x, y), "invalid on the WebAuthn hash of 0");
    }

    /// Kind 3: ecrecover(0, sig) is the key address; ecrecover(1, sig) is not.
    function test_KIT_forgedZeroDigest_kind3_recoversOnZeroOnly() public pure {
        (BKey memory k, bytes memory sig) = forgedZeroDigest(3);
        assertEq(k.sk, 0, "no private key");
        assertEq(k.key, abi.encodePacked(FORGED_SECP_ADDR), "key");
        _assertLowS(sig, SECP256K1_HALF_N);
        assertEq(_recover(bytes32(0), sig), FORGED_SECP_ADDR, "ecrecover(0)");
        assertTrue(_recover(bytes32(uint256(1)), sig) != FORGED_SECP_ADDR, "ecrecover(1)");
    }

    /// Kind 4: the same r || vs; valid on the raw zero only, not on the EIP-712 message of d = 0.
    function test_KIT_forgedZeroDigest_kind4_rawZeroOnly() public pure {
        (BKey memory k, bytes memory sig) = forgedZeroDigest(4);
        assertEq(k.kind, 4, "kind");
        assertEq(_recover(bytes32(0), sig), FORGED_SECP_ADDR, "raw zero");
        assertTrue(_recover(typedDigest(address(0xBEEF), bytes32(0)), sig) != FORGED_SECP_ADDR, "EIP-712 of 0");
    }

    /// Spec §5.2, lines 938 and 940: ECDSA reduces the raw digest modulo the curve order.
    /// A signature valid on zero also verifies on that order; neither test feeds an account operation digest.
    function test_KIT_forgedZeroDigest_curveOrdersEquivalentToZero() public view {
        (BKey memory k1, bytes memory sig1) = forgedZeroDigest(1);
        (uint256 x, uint256 y) = _point(k1);
        assertTrue(_p256(bytes32(P256_N), _word(sig1, 0), _word(sig1, 32), x, y), "P-256 order equals zero");
        (, bytes memory sig3) = forgedZeroDigest(3);
        assertEq(_recover(bytes32(SECP256K1_N), sig3), FORGED_SECP_ADDR, "secp256k1 order equals zero");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev The n = 4 HashOpening of the literals: slotHashes k("sh0")..k("sh3"), epoch 7, a reserve, a salt.
    function _ho4() private pure returns (EHashOpening memory h) {
        h.n = 4;
        h.slotHashes = [keccak256("sh0"), keccak256("sh1"), keccak256("sh2"), keccak256("sh3")];
        h.pqEpoch = 7;
        h.keyIds = [keccak256("id0"), bytes32(0), keccak256("id2"), keccak256("id3")];
        h.salt = keccak256("salt");
    }

    /// @dev True when `sig` (CurveSig of k.kind) verifies on `d` under the rule of spec §5.2. For kind 4, `d` is the
    /// struct hash and the key signs its EIP-712 typed digest for `account`.
    function _verifies(BKey memory k, address account, bytes32 d, bytes memory sig) private view returns (bool) {
        if (k.kind == 3) return _recover(d, sig) == address(bytes20(k.key));
        if (k.kind == 4) return _recover(typedDigest(account, d), sig) == address(bytes20(k.key));
        (uint256 x, uint256 y) = _point(k);
        if (k.kind == 1) return _p256(d, _word(sig, 0), _word(sig, 32), x, y);
        (bytes memory ad, bytes memory fields, bytes32 r, bytes32 s) = _parseWebAuthn(sig);
        return _p256(webauthnHash(d, ad, fields), r, s, x, y);
    }

    /// @dev Splits a kind-2 CurveSig and requires exact consumption.
    function _parseWebAuthn(bytes memory sig)
        private
        pure
        returns (bytes memory ad, bytes memory fields, bytes32 r, bytes32 s)
    {
        uint256 adLen = uint8(sig[0]);
        ad = _slice(sig, 1, adLen);
        uint256 cfLen = (uint256(uint8(sig[1 + adLen])) << 8) | uint8(sig[2 + adLen]);
        fields = _slice(sig, 3 + adLen, cfLen);
        r = _word(sig, 3 + adLen + cfLen);
        s = _word(sig, 35 + adLen + cfLen);
        assertEq(sig.length, 67 + adLen + cfLen, "kind-2 CurveSig length");
    }

    /// @dev ecrecover of an EIP-2098 r || vs signature; address(0) when invalid.
    function _recover(bytes32 h, bytes memory sig) private pure returns (address) {
        require(sig.length == 64, "_recover: 64 bytes");
        uint256 vs = uint256(_word(sig, 32));
        return ecrecover(h, uint8(27 + (vs >> 255)), _word(sig, 0), bytes32(vs & (type(uint256).max >> 1)));
    }

    function _assertLowS(bytes memory sig, uint256 halfN) private pure {
        uint256 s = uint256(_word(sig, 32)) & (type(uint256).max >> 1);
        assertTrue(s != 0 && s <= halfN, "s in the low half");
    }

    function _point(BKey memory k) private pure returns (uint256 x, uint256 y) {
        x = uint256(_word(k.key, 0));
        y = uint256(_word(k.key, 32));
    }

    function _bytesOf(uint256 len, uint8 v) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = bytes1(v);
        }
    }

    function _word(bytes memory b, uint256 off) private pure returns (bytes32 w) {
        require(off + 32 <= b.length, "_word: out of bounds");
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), off))
        }
    }

    function _slice(bytes memory b, uint256 start, uint256 len) private pure returns (bytes memory out) {
        require(start + len <= b.length, "_slice: out of bounds");
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[start + i];
        }
    }

    // ------------------------------------------------------------------------- P-256 verifier for the tests

    /// @dev The test verifier, and the 0x100 precompile when the execution fork has it: the two must agree.
    function _p256(bytes32 e, bytes32 r, bytes32 s, uint256 x, uint256 y) private view returns (bool ok) {
        ok = _p256Verify(e, r, s, x, y);
        (bool called, bytes memory ret) = address(0x100).staticcall(abi.encode(e, r, s, x, y));
        if (called && ret.length == 32) {
            assertEq(abi.decode(ret, (uint256)) == 1, ok, "0x100 and the test verifier disagree");
        }
    }

    /// @dev Textbook ECDSA on P-256: 1 <= r, s < n, Q on the curve, R = u1 * G + u2 * Q with u1 = e / s and
    /// u2 = r / s, accepted when R.x mod n = r. R stays in Jacobian coordinates: R.x = X / Z^2, so the check is
    /// X = r * Z^2 or, when r + n < p, X = (r + n) * Z^2.
    function _p256Verify(bytes32 e, bytes32 rWord, bytes32 sWord, uint256 qx, uint256 qy) private pure returns (bool) {
        uint256 r = uint256(rWord);
        uint256 s = uint256(sWord);
        if (r == 0 || r >= P256_N || s == 0 || s >= P256_N) return false;
        if (!_onCurve(qx, qy)) return false;
        uint256 w = _invMod(s, P256_N);
        (uint256 x,, uint256 z) = _shamir(mulmod(uint256(e), w, P256_N), mulmod(r, w, P256_N), qx, qy);
        if (z == 0) return false;
        uint256 zz = mulmod(z, z, VP_P);
        if (x == mulmod(r, zz, VP_P)) return true;
        return r < VP_P - P256_N && x == mulmod(r + P256_N, zz, VP_P);
    }

    function _onCurve(uint256 x, uint256 y) private pure returns (bool) {
        if (x >= VP_P || y >= VP_P) return false;
        uint256 rhs = addmod(mulmod(mulmod(x, x, VP_P), x, VP_P), VP_P - mulmod(3, x, VP_P), VP_P);
        return mulmod(y, y, VP_P) == addmod(rhs, VP_B, VP_P);
    }

    /// @dev u1 * G + u2 * Q, one double-and-add pass over both scalars.
    function _shamir(uint256 u1, uint256 u2, uint256 qx, uint256 qy)
        private
        pure
        returns (uint256 x, uint256 y, uint256 z)
    {
        (x, y, z) = (0, 1, 0);
        for (uint256 bit = 256; bit > 0; bit--) {
            (x, y, z) = _jDouble(x, y, z);
            if ((u1 >> (bit - 1)) & 1 == 1) (x, y, z) = _jAddAffine(x, y, z, VP_GX, VP_GY);
            if ((u2 >> (bit - 1)) & 1 == 1) (x, y, z) = _jAddAffine(x, y, z, qx, qy);
        }
    }

    /// @dev Jacobian doubling for a = -3 (dbl-2001-b); z = 0 is the point at infinity.
    function _jDouble(uint256 x, uint256 y, uint256 z) private pure returns (uint256 x3, uint256 y3, uint256 z3) {
        if (z == 0 || y == 0) return (0, 1, 0);
        uint256 delta = mulmod(z, z, VP_P);
        uint256 gamma = mulmod(y, y, VP_P);
        uint256 beta = mulmod(x, gamma, VP_P);
        uint256 alpha = mulmod(3, mulmod(addmod(x, VP_P - delta, VP_P), addmod(x, delta, VP_P), VP_P), VP_P);
        x3 = addmod(mulmod(alpha, alpha, VP_P), VP_P - mulmod(8, beta, VP_P), VP_P);
        z3 = addmod(mulmod(addmod(y, z, VP_P), addmod(y, z, VP_P), VP_P), VP_P - addmod(gamma, delta, VP_P), VP_P);
        y3 = addmod(
            mulmod(alpha, addmod(mulmod(4, beta, VP_P), VP_P - x3, VP_P), VP_P),
            VP_P - mulmod(8, mulmod(gamma, gamma, VP_P), VP_P),
            VP_P
        );
    }

    /// @dev Jacobian (x1, y1, z1) plus affine (x2, y2). x3 holds H = U2 - X1 and y3 holds R = S2 - Y1 until the end.
    function _jAddAffine(uint256 x1, uint256 y1, uint256 z1, uint256 x2, uint256 y2)
        private
        pure
        returns (uint256 x3, uint256 y3, uint256 z3)
    {
        if (z1 == 0) return (x2, y2, 1);
        z3 = mulmod(z1, z1, VP_P);
        x3 = addmod(mulmod(x2, z3, VP_P), VP_P - x1, VP_P);
        y3 = addmod(mulmod(y2, mulmod(z1, z3, VP_P), VP_P), VP_P - y1, VP_P);
        if (x3 == 0) {
            if (y3 == 0) return _jDouble(x1, y1, z1);
            return (0, 1, 0);
        }
        z3 = mulmod(z1, x3, VP_P);
        uint256 hh = mulmod(x3, x3, VP_P);
        uint256 hhh = mulmod(x3, hh, VP_P);
        uint256 v = mulmod(x1, hh, VP_P);
        x3 = addmod(addmod(mulmod(y3, y3, VP_P), VP_P - hhh, VP_P), VP_P - mulmod(2, v, VP_P), VP_P);
        y3 = addmod(mulmod(y3, addmod(v, VP_P - x3, VP_P), VP_P), VP_P - mulmod(y1, hhh, VP_P), VP_P);
    }

    /// @dev a^-1 mod m by the extended Euclidean algorithm, coefficients kept in [0, m).
    function _invMod(uint256 a, uint256 m) private pure returns (uint256 t) {
        uint256 newT = 1;
        uint256 r = m;
        uint256 newR = a % m;
        while (newR != 0) {
            uint256 q = r / newR;
            (t, newT) = (newT, addmod(t, m - mulmod(q, newT, m), m));
            (r, newR) = (newR, r - q * newR);
        }
        require(r == 1, "_invMod: not invertible");
    }
}
