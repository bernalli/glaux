// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxRef, ECall} from "../lib/GlauxEncoder.sol";
import {IVerifyHarness} from "../harness/IVerifyHarness.sol";

/// @notice the dispatcher `verify` (interface 2.4) and its totality (interface 2.0), plus the verifier-level
/// rules V-01, V-02, V-04, V-05, V-08, V-15 and V-16 (secp256k1 range, through the dispatcher) of spec 11.2.
/// @dev Written from the interface and the spec only. Every test runs unchanged under the default (Prague) and the
/// Osaka profile: no test etches 0x100, so the P-256 backend is the software verifier under Prague and the native
/// precompile under Osaka, with the same verdicts. Every negative changes one thing from a case that the same test
/// first accepts. Key material, by kind (interface 2.4): kinds 1 and 2 `x || y` (64 B), kinds 3 and 4 the signer
/// address (20 B); signatures of kinds 3 and 4 are `r || vs` (EIP-2098), passed in the `r` and `s` words.
abstract contract GlauxVerifyDispatchBase is Test {
    /// @dev One signature with the key it claims, in the shape `verify` takes.
    struct Mat {
        uint8 kind;
        bytes key;
        bytes ad;
        bytes fields;
        bytes32 r;
        bytes32 s;
    }

    /// @dev The fields of the spend family (spec 5.7).
    struct SpendFields {
        address account;
        uint256 chainId;
        uint64 nonce;
        uint40 validUntil;
        bytes32 callsHash;
    }

    uint256 internal constant N_K1 = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant N_P256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;

    // P-256 private keys. The public y of P256_KEY_Z ends with the byte 0x00.
    uint256 internal constant P256_KEY_A = 0xA11CE;
    uint256 internal constant P256_KEY_B = 0xB0B;
    uint256 internal constant P256_KEY_Z = 0xA12E7;
    // secp256k1 private keys. The address of K1_KEY_Z ends with the byte 0x00.
    uint256 internal constant K1_KEY_A = 0xC0FFEE;
    uint256 internal constant K1_KEY_B = 0xDEC0DE;
    uint256 internal constant K1_KEY_Z = 0xC10083;

    address internal constant ACC = 0x4000000000000000000000000000000000000004;
    address internal constant ACC_OTHER = 0x5000000000000000000000000000000000000005;
    uint256 internal constant CHAIN = 10;
    uint64 internal constant NONCE = 7;
    uint40 internal constant VU = 1_700_000_000;
    uint16 internal constant UPDATE_NONCE = 3;
    bytes32 internal constant SALT = keccak256("newSalt");

    bytes32 internal constant SPEND_TH =
        keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant MESSAGE_TH = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
    bytes32 internal constant CONFIG_TH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
    bytes32 internal constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");

    IVerifyHarness internal hv;
    address internal softVerifier;

    function setUp() public {
        softVerifier = deployCode("P256Verifier.sol:P256Verifier");
        hv = IVerifyHarness(deployCode("VerifyHarness.sol:VerifyHarness", abi.encode(softVerifier)));
    }

    // ------------------------------------------------------------------ reference material

    /// @dev Synthetic authenticator data: rpIdHash || flags UP|UV || signCount 1 (37 B).
    function _ad() internal pure returns (bytes memory) {
        return abi.encodePacked(sha256(bytes("example.org")), uint8(0x05), uint32(1));
    }

    function _fields() internal pure returns (bytes memory) {
        return bytes('"origin":"https://example.org","crossOrigin":false');
    }

    function _calls(uint256 value) internal pure returns (bytes32) {
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(0x1111111111111111111111111111111111111111, 0, 1_000_000, "");
        cs[1] = ECall(0x2222222222222222222222222222222222222222, value, 1_000_000, hex"deadbeef");
        return GlauxRef.callsHash(cs);
    }

    function _baseSpend() internal pure returns (SpendFields memory) {
        return SpendFields(ACC, CHAIN, NONCE, VU, _calls(1 ether));
    }

    function _spendDigest(SpendFields memory sp) internal pure returns (bytes32) {
        return
            GlauxRef.wrap(
                sp.account, keccak256(abi.encode(SPEND_TH, sp.chainId, sp.nonce, sp.validUntil, sp.callsHash))
            );
    }

    /// @dev The spend digest every test signs unless it says otherwise.
    function _d() internal pure returns (bytes32) {
        return _spendDigest(_baseSpend());
    }

    function _messageDigest(uint256 chainId, bytes32 hash, uint40 validUntil) internal pure returns (bytes32) {
        return GlauxRef.wrap(ACC, keccak256(abi.encode(MESSAGE_TH, chainId, hash, validUntil)));
    }

    function _configDigest(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(ACC, keccak256(abi.encode(CONFIG_TH, updateNonce, op, index, subject, newSalt)));
    }

    /// @dev The kind-4 envelope of interface 2.4, bound to `verifyingContract`: `d` is the readable EIP-712
    /// struct hash, wrapped directly as keccak256(0x1901 || domain || d) with no outer authorize struct.
    function _e712At(address verifyingContract, bytes32 d) internal pure returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TH, keccak256("Glaux"), keccak256("1"), verifyingContract));
        return keccak256(abi.encodePacked(hex"1901", domain, d));
    }

    function _e712(bytes32 d) internal view returns (bytes32) {
        return _e712At(address(hv), d);
    }

    function _p256Key(uint256 pk) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        return abi.encodePacked(bytes32(x), bytes32(y));
    }

    function _keyOf(uint8 kind, uint256 pk) internal pure returns (bytes memory) {
        if (kind <= 2) return _p256Key(pk);
        return abi.encodePacked(vm.addr(pk));
    }

    function _pkA(uint8 kind) internal pure returns (uint256) {
        return kind <= 2 ? P256_KEY_A : K1_KEY_A;
    }

    function _pkB(uint8 kind) internal pure returns (uint256) {
        return kind <= 2 ? P256_KEY_B : K1_KEY_B;
    }

    /// @dev secp256k1 signature in EIP-2098 form, with `s` in the low half (the parity bit follows the flip).
    function _k1Sign(uint256 pk, bytes32 h) internal pure returns (bytes32 r, bytes32 vs) {
        (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(pk, h);
        uint256 s = uint256(ss);
        uint256 parity = v >= 27 ? v - 27 : v;
        if (s > N_K1 / 2) {
            s = N_K1 - s;
            parity ^= 1;
        }
        r = rr;
        vs = bytes32(s | (parity << 255));
    }

    /// @dev A valid signature of `kind` by `pk` over `d`, with the key bytes of interface 2.4.
    function _sign(uint8 kind, uint256 pk, bytes32 d) internal view returns (Mat memory m) {
        m.kind = kind;
        m.key = _keyOf(kind, pk);
        if (kind == 1) {
            (m.r, m.s) = vm.signP256(pk, d);
        } else if (kind == 2) {
            m.ad = _ad();
            m.fields = _fields();
            (m.r, m.s) = vm.signP256(pk, GlauxRef.webauthnMessage(d, m.ad, m.fields));
        } else if (kind == 3) {
            (m.r, m.s) = _k1Sign(pk, d);
        } else {
            (m.r, m.s) = _k1Sign(pk, _e712(d));
        }
    }

    function _verify(Mat memory m, bytes32 d) internal view returns (bool) {
        return hv.verify(m.kind, m.key, m.ad, m.fields, m.r, m.s, d);
    }

    function _prefix(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[i];
        }
    }

    function _bytesFrom(bytes32 seed, bytes32 tag, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, tag, i));
            for (uint256 j = 0; j < 32 && i + j < len; j++) {
                out[i + j] = w[j];
            }
        }
    }

    /// @dev Calls `verify` with a low-level static call: it must not revert and must return one boolean word.
    function _callTotal(
        uint8 kind,
        bytes memory key,
        bytes memory ad,
        bytes memory fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) internal view returns (uint256 w) {
        (bool ok, bytes memory ret) = address(hv)
            .staticcall(abi.encodeWithSelector(IVerifyHarness.verify.selector, kind, key, ad, fields, r, s, d));
        assertTrue(ok, "verify reverted");
        assertEq(ret.length, 32, "verify did not return exactly one word");
        w = abi.decode(ret, (uint256));
        assertLe(w, 1, "verify returned a non-boolean word");
    }

    /// @dev Totality plus the verdicts that the dispatcher table fixes for any material (interface 2.4).
    function _checkTotalAndTable(
        uint8 kind,
        bytes memory key,
        bytes memory ad,
        bytes memory fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) internal view {
        uint256 w = _callTotal(kind, key, ad, fields, r, s, d);
        if (kind == 0 || kind > 4) {
            assertEq(w, 0, "unknown kind accepted");
        }
        if ((kind == 1 || kind == 2) && key.length != 64) {
            assertEq(w, 0, "P-256 key of length other than 64 accepted");
        }
        if ((kind == 3 || kind == 4) && key.length != 20) {
            assertEq(w, 0, "secp256k1 key of length other than 20 accepted");
        }
        if ((kind == 3 || kind == 4) && key.length == 20 && bytes20(key) == bytes20(0)) {
            assertEq(w, 0, "zero address key accepted");
        }
        if ((kind == 1 || kind == 3 || kind == 4) && (ad.length != 0 || fields.length != 0)) {
            assertEq(w, 0, "non-empty extras accepted for a kind without extras");
        }
    }

    function _k1KeyWithParity(bytes32 h, uint256 parity) internal pure returns (uint256 pk) {
        for (uint256 i = 0; i < 64; i++) {
            pk = K1_KEY_A + i;
            (, bytes32 vs) = _k1Sign(pk, h);
            if (uint256(vs) >> 255 == parity) return pk;
        }
        revert("no key with the requested parity");
    }
}

contract GlauxVerifyDispatchKindsTest is GlauxVerifyDispatchBase {
    // ------------------------------------------------------------------ harness wiring

    function test_DISP_harness_softIsTheDeployedVerifier() public view {
        assertEq(hv.soft(), softVerifier, "harness soft");
        assertGt(softVerifier.code.length, 0, "software verifier has no code");
    }

    // ------------------------------------------------------------------ each kind accepted (interface 2.4)

    function test_DISP_kind1_validP256Raw_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(1, P256_KEY_A, d);
        assertEq(m.key.length, 64);
        assertTrue(_verify(m, d), "kind 1 valid signature rejected");
    }

    function test_DISP_kind2_validWebauthn_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(2, P256_KEY_A, d);
        assertEq(m.key.length, 64);
        assertEq(m.ad.length, 37);
        assertTrue(_verify(m, d), "kind 2 valid signature rejected");
    }

    function test_DISP_kind3_validSecp256k1Raw_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(3, K1_KEY_A, d);
        assertEq(m.key.length, 20);
        assertTrue(_verify(m, d), "kind 3 valid signature rejected");
    }

    function test_DISP_kind4_validSecp256k1Eip712_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(4, K1_KEY_A, d);
        assertEq(m.key.length, 20);
        assertTrue(_verify(m, d), "kind 4 valid signature rejected");
    }

    /// @dev Kind 4 signs the envelope bound to the harness, the contract in whose context the library runs.
    function test_DISP_kind4_envelopeIsBoundToHarnessAddress() public view {
        bytes32 d = _d();
        assertTrue(_e712At(address(hv), d) != _e712At(ACC, d), "precondition: envelopes differ");
        assertEq(hv.eip712TypedDigest(d), _e712(d), "eip712TypedDigest differs from the reference envelope");
    }

    /// @dev The second signature word is passed as `vs`: a signature whose parity bit is set is accepted.
    function test_DISP_kind3_vsParityBitSet_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(3, _k1KeyWithParity(d, 1), d);
        assertEq(uint256(m.s) >> 255, 1, "precondition: parity bit set");
        assertTrue(_verify(m, d), "kind 3 signature with parity bit set rejected");
    }

    function test_DISP_kind3_vsParityBitClear_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(3, _k1KeyWithParity(d, 0), d);
        assertEq(uint256(m.s) >> 255, 0, "precondition: parity bit clear");
        assertTrue(_verify(m, d), "kind 3 signature with parity bit clear rejected");
    }

    function test_DISP_kind4_vsParityBitSet_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(4, _k1KeyWithParity(_e712(d), 1), d);
        assertEq(uint256(m.s) >> 255, 1, "precondition: parity bit set");
        assertTrue(_verify(m, d), "kind 4 signature with parity bit set rejected");
    }

    function test_DISP_kind4_vsParityBitClear_accepted() public view {
        bytes32 d = _d();
        Mat memory m = _sign(4, _k1KeyWithParity(_e712(d), 0), d);
        assertEq(uint256(m.s) >> 255, 0, "precondition: parity bit clear");
        assertTrue(_verify(m, d), "kind 4 signature with parity bit clear rejected");
    }

    function test_DISP_kind3_vsParityBitFlipped_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(3, K1_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        m.s = m.s ^ bytes32(uint256(1) << 255);
        assertFalse(_verify(m, d), "kind 3 signature with flipped parity accepted");
    }

    function test_DISP_kind4_vsParityBitFlipped_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(4, K1_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        m.s = m.s ^ bytes32(uint256(1) << 255);
        assertFalse(_verify(m, d), "kind 4 signature with flipped parity accepted");
    }

    // ------------------------------------------------------------------ unknown kinds (interface 2.4, any other)

    /// @dev Every valid material of kinds 1-4, accepted under its own kind, is rejected under `kind`.
    function _checkUnknownKind(uint8 kind) internal view {
        bytes32 d = _d();
        for (uint8 k = 1; k <= 4; k++) {
            Mat memory m = _sign(k, _pkA(k), d);
            assertTrue(_verify(m, d), "control: valid material under its own kind");
            m.kind = kind;
            assertFalse(_verify(m, d), "valid material accepted under an unknown kind");
        }
    }

    function test_DISP_unknownKind0_rejected() public view {
        _checkUnknownKind(0);
    }

    function test_DISP_unknownKind5_rejected() public view {
        _checkUnknownKind(5);
    }

    function test_DISP_unknownKind255_rejected() public view {
        _checkUnknownKind(255);
    }

    function test_DISP_everyKindFrom5To255_rejected() public view {
        bytes32 d = _d();
        Mat[4] memory ms;
        for (uint8 k = 1; k <= 4; k++) {
            ms[k - 1] = _sign(k, _pkA(k), d);
        }
        for (uint256 kind = 5; kind <= 255; kind++) {
            for (uint256 i = 0; i < 4; i++) {
                Mat memory m = ms[i];
                assertFalse(
                    hv.verify(uint8(kind), m.key, m.ad, m.fields, m.r, m.s, d),
                    string.concat("unknown kind accepted: ", vm.toString(kind))
                );
            }
        }
    }
}

contract GlauxVerifyDispatchKeysTest is GlauxVerifyDispatchBase {
    // ------------------------------------------------------------------ key length, kinds 1 and 2 (64 B)

    /// @dev A valid signature by P256_KEY_Z, whose key ends with 0x00: a 63-byte prefix followed by the zero ABI
    /// padding reads back as the valid key, so only the length check can reject it.
    function _p256Z(uint8 kind) internal view returns (Mat memory m, bytes32 d) {
        d = _d();
        m = _sign(kind, P256_KEY_Z, d);
        assertEq(uint8(m.key[63]), 0, "precondition: P-256 key ends with 0x00");
        assertTrue(_verify(m, d), "control: 64-byte key accepted");
    }

    function test_DISP_kind1_keyLen63_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(1);
        m.key = _prefix(m.key, 63);
        assertFalse(_verify(m, d), "kind 1 key of 63 bytes accepted");
    }

    function test_DISP_kind1_keyLen65_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(1);
        m.key = bytes.concat(m.key, hex"00");
        assertFalse(_verify(m, d), "kind 1 key of 65 bytes accepted");
    }

    function test_DISP_kind1_keyLen0_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(1);
        m.key = "";
        assertFalse(_verify(m, d), "kind 1 empty key accepted");
    }

    function test_DISP_kind2_keyLen63_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(2);
        m.key = _prefix(m.key, 63);
        assertFalse(_verify(m, d), "kind 2 key of 63 bytes accepted");
    }

    function test_DISP_kind2_keyLen65_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(2);
        m.key = bytes.concat(m.key, hex"00");
        assertFalse(_verify(m, d), "kind 2 key of 65 bytes accepted");
    }

    function test_DISP_kind2_keyLen0_rejected() public view {
        (Mat memory m, bytes32 d) = _p256Z(2);
        m.key = "";
        assertFalse(_verify(m, d), "kind 2 empty key accepted");
    }

    /// @dev key[0:32] is x and key[32:64] is y: the halves swapped are another (invalid) key.
    function test_DISP_kind1_keyHalvesSwapped_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(1, P256_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        (uint256 x, uint256 y) = vm.publicKeyP256(P256_KEY_A);
        m.key = abi.encodePacked(bytes32(y), bytes32(x));
        assertFalse(_verify(m, d), "kind 1 key y || x accepted");
    }

    function test_DISP_kind2_keyHalvesSwapped_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(2, P256_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        (uint256 x, uint256 y) = vm.publicKeyP256(P256_KEY_A);
        m.key = abi.encodePacked(bytes32(y), bytes32(x));
        assertFalse(_verify(m, d), "kind 2 key y || x accepted");
    }

    // ------------------------------------------------------------------ key length and zero address, kinds 3 and 4

    /// @dev A valid signature by K1_KEY_Z, whose address ends with 0x00: a 19-byte prefix followed by the zero ABI
    /// padding reads back as the valid address, so only the length check can reject it.
    function _k1Z(uint8 kind) internal view returns (Mat memory m, bytes32 d) {
        d = _d();
        m = _sign(kind, K1_KEY_Z, d);
        assertEq(uint8(m.key[19]), 0, "precondition: address ends with 0x00");
        assertTrue(_verify(m, d), "control: 20-byte key accepted");
    }

    function test_DISP_kind3_keyLen19_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(3);
        m.key = _prefix(m.key, 19);
        assertFalse(_verify(m, d), "kind 3 key of 19 bytes accepted");
    }

    function test_DISP_kind3_keyLen21_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(3);
        m.key = bytes.concat(m.key, hex"00");
        assertFalse(_verify(m, d), "kind 3 key of 21 bytes accepted");
    }

    function test_DISP_kind3_keyLen0_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(3);
        m.key = "";
        assertFalse(_verify(m, d), "kind 3 empty key accepted");
    }

    function test_DISP_kind4_keyLen19_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(4);
        m.key = _prefix(m.key, 19);
        assertFalse(_verify(m, d), "kind 4 key of 19 bytes accepted");
    }

    function test_DISP_kind4_keyLen21_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(4);
        m.key = bytes.concat(m.key, hex"00");
        assertFalse(_verify(m, d), "kind 4 key of 21 bytes accepted");
    }

    function test_DISP_kind4_keyLen0_rejected() public view {
        (Mat memory m, bytes32 d) = _k1Z(4);
        m.key = "";
        assertFalse(_verify(m, d), "kind 4 empty key accepted");
    }

    function test_DISP_kind3_zeroAddressKey_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(3, K1_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        m.key = new bytes(20);
        assertFalse(_verify(m, d), "kind 3 zero address key accepted");
    }

    function test_DISP_kind4_zeroAddressKey_rejected() public view {
        bytes32 d = _d();
        Mat memory m = _sign(4, K1_KEY_A, d);
        assertTrue(_verify(m, d), "control");
        m.key = new bytes(20);
        assertFalse(_verify(m, d), "kind 4 zero address key accepted");
    }

    /// @dev The first r in [1, 255] that is not the x coordinate of a secp256k1 point: ecrecover returns 0 for it
    /// with either parity and s = 1.
    function _noPointR(bytes32 h) internal pure returns (bytes32) {
        for (uint256 i = 1; i < 256; i++) {
            bytes32 r = bytes32(i);
            if (
                ecrecover(h, 27, r, bytes32(uint256(1))) == address(0)
                    && ecrecover(h, 28, r, bytes32(uint256(1))) == address(0)
            ) return r;
        }
        revert("no r without a curve point");
    }

    /// @dev V-08 at verifier level: ecrecover returning 0 never matches a zero address key.
    function test_V08_kind3_ecrecoverZeroAgainstZeroAddressKey_rejected() public view {
        bytes32 d = _d();
        bytes32 r = _noPointR(d);
        bytes memory zeroKey = new bytes(20);
        assertFalse(hv.verify(3, zeroKey, "", "", r, bytes32(uint256(1)), d), "parity 0");
        assertFalse(hv.verify(3, zeroKey, "", "", r, bytes32(uint256(1) | (uint256(1) << 255)), d), "parity 1");
    }

    function test_V08_kind4_ecrecoverZeroAgainstZeroAddressKey_rejected() public view {
        bytes32 d = _d();
        bytes32 r = _noPointR(_e712(d));
        bytes memory zeroKey = new bytes(20);
        assertFalse(hv.verify(4, zeroKey, "", "", r, bytes32(uint256(1)), d), "parity 0");
        assertFalse(hv.verify(4, zeroKey, "", "", r, bytes32(uint256(1) | (uint256(1) << 255)), d), "parity 1");
    }

    // ------------------------------------------------------------------ V-16 secp256k1 s range through verify

    /// @dev Kind 3 reaches interface 2.3. The low-s signature has parity 0, so its high-s form N - s (which fills bit
    /// 255) is read as parity 1, the parity under which ecrecover accepts it: a dispatcher that hands `vs` to
    /// ecrecover without the 2.3 split and range check would accept it.
    function test_V16_K3_highSFormThroughVerify_rejected() public view {
        bytes32 d = _d();
        uint256 pk = _k1KeyWithParity(d, 0);
        (bytes32 r, bytes32 vs) = _k1Sign(pk, d);
        address signer = vm.addr(pk);
        assertTrue(hv.verify(3, abi.encodePacked(signer), "", "", r, vs, d), "control");
        uint256 hs = N_K1 - uint256(vs);
        assertEq(hs >> 255, 1, "precondition: the high-s value fills bit 255");
        assertEq(ecrecover(d, 28, r, bytes32(hs)), signer, "precondition: ecrecover accepts the high-s form");
        assertFalse(hv.verify(3, abi.encodePacked(signer), "", "", r, bytes32(hs), d), "kind 3 high-s form accepted");
    }

    /// @dev Verdict of `verify` for a kind 3 or 4 signature with the given `s` and parity, against the address that
    /// ecrecover returns for it: ecrecover matches the key, so only the 2.3 range check can reject.
    function _k1Boundary(uint8 kind, uint256 parity, uint256 s) internal view returns (bool) {
        bytes32 d = _d();
        bytes32 h = kind == 3 ? d : _e712(d);
        (bytes32 r,) = _k1Sign(K1_KEY_A, h);
        address signer = ecrecover(h, uint8(27 + parity), r, bytes32(s));
        assertTrue(signer != address(0), "precondition: ecrecover returns a signer");
        return hv.verify(kind, abi.encodePacked(signer), "", "", r, bytes32(s | (parity << 255)), d);
    }

    function test_V16_K3_sHalf_accepted() public view {
        assertTrue(_k1Boundary(3, 0, N_K1 / 2), "kind 3, s = floor(N/2), parity 0 rejected");
        assertTrue(_k1Boundary(3, 1, N_K1 / 2), "kind 3, s = floor(N/2), parity 1 rejected");
    }

    function test_V16_K3_sHalfPlusOne_rejected() public view {
        assertTrue(_k1Boundary(3, 0, N_K1 / 2), "control: s = floor(N/2)");
        assertFalse(_k1Boundary(3, 0, N_K1 / 2 + 1), "kind 3, s = floor(N/2) + 1, parity 0 accepted");
        assertFalse(_k1Boundary(3, 1, N_K1 / 2 + 1), "kind 3, s = floor(N/2) + 1, parity 1 accepted");
    }

    function test_V16_K4_sHalf_accepted() public view {
        assertTrue(_k1Boundary(4, 0, N_K1 / 2), "kind 4, s = floor(N/2), parity 0 rejected");
        assertTrue(_k1Boundary(4, 1, N_K1 / 2), "kind 4, s = floor(N/2), parity 1 rejected");
    }

    function test_V16_K4_sHalfPlusOne_rejected() public view {
        assertTrue(_k1Boundary(4, 0, N_K1 / 2), "control: s = floor(N/2)");
        assertFalse(_k1Boundary(4, 0, N_K1 / 2 + 1), "kind 4, s = floor(N/2) + 1, parity 0 accepted");
        assertFalse(_k1Boundary(4, 1, N_K1 / 2 + 1), "kind 4, s = floor(N/2) + 1, parity 1 accepted");
    }

    // ------------------------------------------------------------------ extras must be empty for kinds 1, 3, 4

    /// @dev Valid material of `kind` with `ad` and `fields` replaced: everything else stays valid.
    function _checkExtras(uint8 kind, bytes memory ad, bytes memory fields, string memory what) internal view {
        bytes32 d = _d();
        Mat memory m = _sign(kind, _pkA(kind), d);
        assertTrue(_verify(m, d), "control");
        m.ad = ad;
        m.fields = fields;
        assertFalse(_verify(m, d), what);
    }

    function test_DISP_kind1_nonEmptyAuthenticatorData_rejected() public view {
        _checkExtras(1, hex"00", "", "kind 1 with 1-byte authenticatorData accepted");
        _checkExtras(1, _ad(), "", "kind 1 with 37-byte authenticatorData accepted");
    }

    function test_DISP_kind1_nonEmptyFields_rejected() public view {
        _checkExtras(1, "", hex"00", "kind 1 with 1-byte fields accepted");
        _checkExtras(1, "", _fields(), "kind 1 with fields accepted");
    }

    function test_DISP_kind3_nonEmptyAuthenticatorData_rejected() public view {
        _checkExtras(3, hex"00", "", "kind 3 with 1-byte authenticatorData accepted");
        _checkExtras(3, _ad(), "", "kind 3 with 37-byte authenticatorData accepted");
    }

    function test_DISP_kind3_nonEmptyFields_rejected() public view {
        _checkExtras(3, "", hex"00", "kind 3 with 1-byte fields accepted");
        _checkExtras(3, "", _fields(), "kind 3 with fields accepted");
    }

    function test_DISP_kind4_nonEmptyAuthenticatorData_rejected() public view {
        _checkExtras(4, hex"00", "", "kind 4 with 1-byte authenticatorData accepted");
        _checkExtras(4, _ad(), "", "kind 4 with 37-byte authenticatorData accepted");
    }

    function test_DISP_kind4_nonEmptyFields_rejected() public view {
        _checkExtras(4, "", hex"00", "kind 4 with 1-byte fields accepted");
        _checkExtras(4, "", _fields(), "kind 4 with fields accepted");
    }
}

contract GlauxVerifyDispatchCrossUseTest is GlauxVerifyDispatchBase {
    // ------------------------------------------------------------------ cross-use between kinds

    function test_DISP_rawP256SignatureAsKind2_rejected() public view {
        bytes32 d = _d();
        Mat memory raw = _sign(1, P256_KEY_A, d);
        assertTrue(_verify(raw, d), "control");
        assertFalse(
            _verify(Mat(2, raw.key, _ad(), _fields(), raw.r, raw.s), d), "raw signature over d accepted as kind 2"
        );
        assertFalse(
            _verify(Mat(2, raw.key, new bytes(0), new bytes(0), raw.r, raw.s), d),
            "raw signature over d accepted as kind 2 without envelope"
        );
    }

    function test_DISP_webauthnSignatureAsKind1_rejected() public view {
        bytes32 d = _d();
        Mat memory wa = _sign(2, P256_KEY_A, d);
        assertTrue(_verify(wa, d), "control");
        assertFalse(
            _verify(Mat(1, wa.key, new bytes(0), new bytes(0), wa.r, wa.s), d), "webauthn signature accepted as kind 1"
        );
        assertFalse(
            _verify(Mat(1, wa.key, wa.ad, wa.fields, wa.r, wa.s), d),
            "webauthn signature with its envelope accepted as kind 1"
        );
    }

    /// @dev The same P-256 key is accepted under kind 1 and kind 2, each only with its own signature format.
    function test_DISP_sameP256Key_kind1AndKind2_onlyRightFormat() public view {
        bytes32 d = _d();
        Mat memory raw = _sign(1, P256_KEY_B, d);
        Mat memory wa = _sign(2, P256_KEY_B, d);
        assertEq(raw.key, wa.key, "precondition: same key bytes");
        assertTrue(_verify(raw, d), "kind 1 with raw format rejected");
        assertTrue(_verify(wa, d), "kind 2 with webauthn format rejected");
        assertFalse(_verify(Mat(2, raw.key, wa.ad, wa.fields, raw.r, raw.s), d), "kind 2 with raw r, s accepted");
        assertFalse(_verify(Mat(1, wa.key, raw.ad, raw.fields, wa.r, wa.s), d), "kind 1 with webauthn r, s accepted");
    }

    function test_DISP_secp256k1RawSignatureAsKind4_rejected() public view {
        bytes32 d = _d();
        Mat memory raw = _sign(3, K1_KEY_A, d);
        assertTrue(_verify(raw, d), "control");
        raw.kind = 4;
        assertFalse(_verify(raw, d), "raw signature over d accepted as kind 4");
    }

    function test_DISP_eip712SignatureAsKind3_rejected() public view {
        bytes32 d = _d();
        Mat memory env = _sign(4, K1_KEY_A, d);
        assertTrue(_verify(env, d), "control");
        env.kind = 3;
        assertFalse(_verify(env, d), "EIP-712 signature accepted as kind 3");
    }
}

contract GlauxVerifyDispatchBindingsTest is GlauxVerifyDispatchBase {
    // ------------------------------------------------------------------ V-01 signature of another key

    function _checkV01(uint8 kind) internal view {
        bytes32 d = _d();
        Mat memory good = _sign(kind, _pkA(kind), d);
        Mat memory other = _sign(kind, _pkB(kind), d);
        assertTrue(_verify(good, d), "control");
        assertTrue(_verify(other, d), "control: other key");
        assertFalse(
            _verify(Mat(kind, good.key, other.ad, other.fields, other.r, other.s), d),
            "signature of another key accepted"
        );
    }

    function test_V01_kind1_signatureOfAnotherKey_rejected() public view {
        _checkV01(1);
    }

    function test_V01_kind2_signatureOfAnotherKey_rejected() public view {
        _checkV01(2);
    }

    function test_V01_kind3_signatureOfAnotherKey_rejected() public view {
        _checkV01(3);
    }

    function test_V01_kind4_signatureOfAnotherKey_rejected() public view {
        _checkV01(4);
    }

    // ------------------------------------------------------------------ V-02 the two signatures of a pair swapped

    function _checkV02(uint8 kindA, uint8 kindB) internal view {
        bytes32 d = _d();
        Mat memory a = _sign(kindA, _pkA(kindA), d);
        Mat memory b = _sign(kindB, _pkB(kindB), d);
        assertTrue(_verify(a, d), "control: sig0");
        assertTrue(_verify(b, d), "control: sig1");
        assertFalse(_verify(Mat(kindA, a.key, b.ad, b.fields, b.r, b.s), d), "sig1 accepted for key0");
        assertFalse(_verify(Mat(kindB, b.key, a.ad, a.fields, a.r, a.s), d), "sig0 accepted for key1");
    }

    function test_V02_swappedPair_sameKind_rejected() public view {
        for (uint8 k = 1; k <= 4; k++) {
            _checkV02(k, k);
        }
    }

    function test_V02_swappedPair_mixedKinds_rejected() public view {
        for (uint8 a = 1; a <= 4; a++) {
            for (uint8 b = a + 1; b <= 4; b++) {
                _checkV02(a, b);
            }
        }
    }

    // ------------------------------------------------------------------ V-04 digest of another spend

    /// @dev For every kind: the signature over the base spend digest is accepted on it and rejected on `other`,
    /// the digest rebuilt with the reference formula after changing one field.
    function _checkV04(SpendFields memory other, string memory what) internal view {
        bytes32 d = _d();
        bytes32 dOther = _spendDigest(other);
        assertTrue(dOther != d, "precondition: digests differ");
        for (uint8 k = 1; k <= 4; k++) {
            Mat memory m = _sign(k, _pkA(k), d);
            assertTrue(_verify(m, d), "control");
            assertFalse(_verify(m, dOther), what);
        }
    }

    function test_V04_digestOfOtherChain_rejected_everyKind() public view {
        SpendFields memory x = _baseSpend();
        x.chainId = CHAIN + 1;
        _checkV04(x, "signature accepted on the digest of another chain");
    }

    function test_V04_digestOfOtherAccount_rejected_everyKind() public view {
        SpendFields memory x = _baseSpend();
        x.account = ACC_OTHER;
        _checkV04(x, "signature accepted on the digest of another account");
    }

    function test_V04_digestOfOtherNonce_rejected_everyKind() public view {
        SpendFields memory x = _baseSpend();
        x.nonce = NONCE + 1;
        _checkV04(x, "signature accepted on the digest of another nonce");
    }

    function test_V04_digestOfOtherValidUntil_rejected_everyKind() public view {
        SpendFields memory x = _baseSpend();
        x.validUntil = VU + 1;
        _checkV04(x, "signature accepted on the digest of another validUntil");
    }

    function test_V04_digestOfOtherCalls_rejected_everyKind() public view {
        SpendFields memory x = _baseSpend();
        x.callsHash = _calls(2 ether);
        _checkV04(x, "signature accepted on the digest of other calls");
    }

    // ------------------------------------------------------------------ V-05 digest of another family

    /// @dev Spend, config and message digests built with the same field values where the families share them.
    function _families() internal pure returns (bytes32[3] memory f) {
        SpendFields memory sp = _baseSpend();
        f[0] = _spendDigest(sp);
        f[1] = _configDigest(uint16(sp.nonce), 1, 0, sp.callsHash, SALT);
        f[2] = _messageDigest(sp.chainId, sp.callsHash, sp.validUntil);
    }

    function _checkV05(uint256 from) internal view {
        bytes32[3] memory f = _families();
        for (uint8 k = 1; k <= 4; k++) {
            Mat memory m = _sign(k, _pkA(k), f[from]);
            assertTrue(_verify(m, f[from]), "control: own family");
            for (uint256 j = 0; j < 3; j++) {
                if (j == from) continue;
                assertFalse(_verify(m, f[j]), "signature of one family accepted for another");
            }
        }
    }

    function test_V05_familyDigests_distinct() public pure {
        bytes32[3] memory f = _families();
        assertTrue(f[0] != f[1] && f[0] != f[2] && f[1] != f[2], "family digests collide");
    }

    function test_V05_spendSignatureAsConfigOrMessage_rejected_everyKind() public view {
        _checkV05(0);
    }

    function test_V05_configSignatureAsSpendOrMessage_rejected_everyKind() public view {
        _checkV05(1);
    }

    function test_V05_messageSignatureAsSpendOrConfig_rejected_everyKind() public view {
        _checkV05(2);
    }

    // ------------------------------------------------------------------ V-15 possession proof over another digest

    /// @dev The six digests that V-15 signs instead of the right config digest; built one by one to keep the stack
    /// of the caller shallow.
    function _v15Others(uint8 k, bytes32 subject) internal pure returns (bytes32[6] memory o) {
        o[0] = _configDigest(UPDATE_NONCE + 1, 1, 2, subject, SALT);
        o[1] = _configDigest(UPDATE_NONCE, 1, 2, GlauxRef.slotHash(k, _keyOf(k, _pkA(k))), SALT);
        o[2] = _configDigest(UPDATE_NONCE, 1, 1, subject, SALT);
        o[3] = _configDigest(UPDATE_NONCE, 2, 2, subject, SALT);
        o[4] = _configDigest(UPDATE_NONCE, 1, 2, subject, keccak256("otherSalt"));
        o[5] = _d();
    }

    /// @dev The candidate key signs the config digest whose subject is its own slotHash. A proof by the same key over
    /// another digest (other update nonce, other subject, other index, other op, other salt, a spend digest) is
    /// rejected on the right config digest.
    function test_V15_possessionProofOverOtherDigest_rejected_everyKind() public view {
        for (uint8 k = 1; k <= 4; k++) {
            uint256 pkNew = _pkB(k);
            bytes32 subject = GlauxRef.slotHash(k, _keyOf(k, pkNew));
            bytes32 dCfg = _configDigest(UPDATE_NONCE, 1, 2, subject, SALT);
            Mat memory proof = _sign(k, pkNew, dCfg);
            assertTrue(_verify(proof, dCfg), "control: possession proof over the config digest");
            bytes32[6] memory others = _v15Others(k, subject);
            for (uint256 i = 0; i < others.length; i++) {
                assertTrue(others[i] != dCfg, "precondition: other digest differs");
                Mat memory wrong = _sign(k, pkNew, others[i]);
                assertFalse(_verify(wrong, dCfg), "possession proof over another digest accepted");
            }
        }
    }

    // ------------------------------------------------------------------ fuzz: totality and validity

    /// @dev Interface 2.0: verify never reverts and returns one boolean word, on arbitrary input; the table of
    /// interface 2.4 fixes the verdict for unknown kinds, wrong key lengths, the zero address and non-empty extras.
    function testFuzz_DISP_totality_arbitraryInputs(
        uint8 kind,
        bytes memory key,
        bytes memory ad,
        bytes memory fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) public view {
        _checkTotalAndTable(kind, key, ad, fields, r, s, d);
    }

    /// @dev Same property with the lengths drawn around every boundary of the table and of the WebAuthn bounds.
    function testFuzz_DISP_totality_boundaryLengths(
        uint8 kindSeed,
        uint8 keyLenSeed,
        uint16 adLenSeed,
        uint16 fieldsLenSeed,
        uint8 flags,
        bytes32 seed,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) public view {
        (uint8 kind, bytes memory key, bytes memory ad, bytes memory fields) =
            _boundaryMaterial(kindSeed, keyLenSeed, adLenSeed, fieldsLenSeed, flags, seed);
        _checkTotalAndTable(kind, key, ad, fields, r, s, d);
    }

    function _boundaryMaterial(
        uint8 kindSeed,
        uint8 keyLenSeed,
        uint16 adLenSeed,
        uint16 fieldsLenSeed,
        uint8 flags,
        bytes32 seed
    ) internal pure returns (uint8 kind, bytes memory key, bytes memory ad, bytes memory fields) {
        kind = uint8(bound(kindSeed, 0, 6));
        key = _bytesFrom(seed, "key", _pickLen(0, keyLenSeed));
        ad = _bytesFrom(seed, "ad", _pickLen(1, adLenSeed));
        if (ad.length > 32) ad[32] = bytes1(flags);
        fields = _bytesFrom(seed, "fields", _pickLen(2, fieldsLenSeed));
    }

    /// @dev Boundary lengths: 0 for keys, 1 for authenticatorData, 2 for fields. One array per branch keeps the
    /// stack shallow.
    function _pickLen(uint256 which, uint256 sel) internal pure returns (uint256) {
        if (which == 0) {
            uint256[7] memory keyLens = [uint256(0), 19, 20, 21, 63, 64, 65];
            return keyLens[sel % 7];
        }
        if (which == 1) {
            uint256[8] memory adLens = [uint256(0), 1, 36, 37, 38, 254, 255, 256];
            return adLens[sel % 8];
        }
        uint256[7] memory fieldsLens = [uint256(0), 1, 31, 32, 1965, 1966, 1967];
        return fieldsLens[sel % 7];
    }

    /// @dev For random keys and digests of every kind: the valid signature is accepted and the same signature on a
    /// digest that differs in one bit is rejected.
    function testFuzz_DISP_validSignature_acceptedAndOneBitOtherDigestRejected(
        uint8 kindSeed,
        uint256 pkSeed,
        bytes32 d,
        uint8 bit
    ) public view {
        // Interface 2.1 and 2.3 step 0 reject a raw digest congruent to zero modulo the curve order (kinds 1 and 3,
        // GlauxVerifyDispatchZeroDigestTest): this positive property holds on the other digests only.
        if (uint256(d) % N_P256 == 0 || uint256(d) % N_K1 == 0) d = bytes32(uint256(d) ^ 1);
        uint8 kind = uint8(bound(kindSeed, 1, 4));
        uint256 pk = kind <= 2 ? bound(pkSeed, 1, N_P256 - 1) : bound(pkSeed, 1, N_K1 - 1);
        Mat memory m = _sign(kind, pk, d);
        assertTrue(_verify(m, d), "valid signature rejected");
        assertFalse(_verify(m, d ^ bytes32(uint256(1) << bit)), "signature accepted on another digest");
    }
}

/// @notice Interface 2.4 with 2.1 and 2.3 step 0 (zero-digest guard): `verify` kinds 1 and 3 reject a digest d
/// congruent to zero modulo the curve order, for which a valid signature can be computed from the public key alone.
/// Kinds 2 and 4 hash d before the curve check, so a real signature over d = 0 or d = n stays valid there.
/// @dev The forged vectors are the ones of GlauxVerifyP256ZeroDigestTest and GlauxVerifySecp256k1ZeroDigestTest,
/// where their offline derivation is described: a public key with no known private key (x from a SHA-256 tag,
/// try-and-increment), a nonce k, R = k * Q, r = R.x mod n, s = r * k^-1 mod n (low-s form for secp256k1). Each test
/// first proves the forgery on the backend of the current profile (P-256: the software verifier answers 32 bytes equal
/// to 1, and so does 0x100 when it is a native precompile, detected with the known vector PV as under Osaka;
/// secp256k1: ecrecover returns the signer), then
/// requires false from `verify`. No test etches 0x100. Guard sites: interface 2.1 step 0 (kind 1) and 2.3 step 0
/// (kind 3).
contract GlauxVerifyDispatchZeroDigestTest is GlauxVerifyDispatchBase {
    address internal constant P256_SLOT = address(0x100);

    // P-256 forgery key and signatures over h = 0 and h = n.
    bytes32 internal constant DZ_P256_X = 0x3d36730c5143c4ca3ba318a5d6e21cd894bdb9a4a38f40d2684e952e53266d73;
    bytes32 internal constant DZ_P256_Y = 0x2fdce4daaa9b6c33eb8ef0ecb1e0a2bf434618eb36c93a0b4ca28845d012b074;
    bytes32 internal constant DZ0_P256_R = 0xf10daf83af2705d25edd7ecb3ae41033de51189d589b156a2568fe5710295005;
    bytes32 internal constant DZ0_P256_S = 0x73bbb9cd9aac12262f29d1c381da048016c6bdc5ce0f43e6235e167d6ee73166;
    bytes32 internal constant DZN_P256_R = 0xce45797d24456cea495ee56e6208a153858300c690bf109698b9c76b4c94cec1;
    bytes32 internal constant DZN_P256_S = 0x880ff102dbd82333b999d5625e21b0855b389b71c8f63711a59eccee9b52243e;

    // secp256k1 forgery signer and EIP-2098 signatures over h = 0 (parity 1) and h = N (parity 0).
    address internal constant DZ_K1_SIGNER = 0x89F79B8611B44669D41B351f6edF0FE58bb0a3B6;
    bytes32 internal constant DZ0_K1_R = 0xc44113ca662396214c89cb231f5ede222fa4b42a9166ee0954b95116d023f92f;
    bytes32 internal constant DZ0_K1_VS = 0xea4ccd2856ab2a301a2b07ccca3bfb9f8a62eb7a8a9687452f662a4e059d9554;
    bytes32 internal constant DZN_K1_R = 0xc8bce7da9c7bbc97bb5550269cb874fe39339f8043c8cda182586046a68ebfa0;
    bytes32 internal constant DZN_K1_VS = 0x44e3fc8e12a0dbc958bcc1023cf36364144938b249771bfa9dd9c93ad47985d2;

    uint256 internal constant VS_S_MASK = (uint256(1) << 255) - 1;

    // Known vector PV of interface 2.5 (a valid P-256 signature): detects a native precompile at 0x100.
    bytes32 internal constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 internal constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 internal constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 internal constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 internal constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    /// @dev ok := success && returndatasize == 32 && word == 1 (interface 2.1).
    function _okAt0x100(bytes memory input) internal view returns (bool) {
        (bool success, bytes memory ret) = P256_SLOT.staticcall(input);
        return success && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    /// @dev P-256 precondition on the backend of the current profile, then false from `verify` kind 1.
    function _assertKind1ForgeryRejected(bytes32 d, bytes32 r, bytes32 s, string memory label) internal view {
        assertEq(uint256(d) % N_P256, 0, string.concat(label, ": precondition: digest not congruent to zero"));
        bytes memory input = abi.encodePacked(d, r, s, DZ_P256_X, DZ_P256_Y);
        (bool ok, bytes memory ret) = softVerifier.staticcall(input);
        assertTrue(
            ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1,
            string.concat(label, ": precondition: software verifier rejects the forgery")
        );
        // Native present (Osaka: 0x100 accepts the known vector PV of interface 2.5): it must accept the forgery too.
        if (_okAt0x100(abi.encodePacked(PV_H, PV_R, PV_S, PV_X, PV_Y))) {
            assertTrue(_okAt0x100(input), string.concat(label, ": precondition: native precompile rejects the forgery"));
        }
        assertFalse(
            hv.verify(1, abi.encodePacked(DZ_P256_X, DZ_P256_Y), "", "", r, s, d),
            string.concat(label, ": verify kind 1 accepted a forgery over a zero digest")
        );
    }

    /// @dev secp256k1 precondition (ecrecover returns the signer), then false from `verify` kind 3.
    function _assertKind3ForgeryRejected(bytes32 d, bytes32 r, bytes32 vs, string memory label) internal view {
        assertEq(uint256(d) % N_K1, 0, string.concat(label, ": precondition: digest not congruent to zero"));
        uint256 s = uint256(vs) & VS_S_MASK;
        assertLe(s, N_K1 / 2, string.concat(label, ": precondition: s is not low"));
        assertEq(
            ecrecover(d, uint8(27 + (uint256(vs) >> 255)), r, bytes32(s)),
            DZ_K1_SIGNER,
            string.concat(label, ": precondition: ecrecover rejects the forgery")
        );
        assertFalse(
            hv.verify(3, abi.encodePacked(DZ_K1_SIGNER), "", "", r, vs, d),
            string.concat(label, ": verify kind 3 accepted a forgery over a zero digest")
        );
    }

    function test_V16_DISP_kind1_forgedDigestZero_rejected() public view {
        _assertKind1ForgeryRejected(bytes32(0), DZ0_P256_R, DZ0_P256_S, "kind 1 forged d = 0");
    }

    function test_V16_DISP_kind1_forgedDigestN_rejected() public view {
        _assertKind1ForgeryRejected(bytes32(N_P256), DZN_P256_R, DZN_P256_S, "kind 1 forged d = n");
    }

    function test_V16_DISP_kind3_forgedDigestZero_rejected() public view {
        _assertKind3ForgeryRejected(bytes32(0), DZ0_K1_R, DZ0_K1_VS, "kind 3 forged d = 0");
    }

    function test_V16_DISP_kind3_forgedDigestN_rejected() public view {
        _assertKind3ForgeryRejected(bytes32(N_K1), DZN_K1_R, DZN_K1_VS, "kind 3 forged d = N");
    }

    /// @notice Positive control of the guard site: kinds 2 and 4 verify sha256(...) and the EIP-712 envelope of d,
    /// never d itself, so a real signature over d = 0, d = n (P-256 order) and d = N (secp256k1 order) is accepted.
    /// A guard placed on the `verify` argument d instead of on the curve digest rejects these.
    function test_DISP_kinds2And4_digestCongruentZero_realSignature_accepted() public view {
        bytes32[3] memory ds = [bytes32(0), bytes32(N_P256), bytes32(N_K1)];
        for (uint256 i = 0; i < ds.length; i++) {
            Mat memory wa = _sign(2, P256_KEY_A, ds[i]);
            assertTrue(_verify(wa, ds[i]), string.concat("kind 2 rejected d = ", vm.toString(ds[i])));
            Mat memory env = _sign(4, K1_KEY_A, ds[i]);
            assertTrue(_verify(env, ds[i]), string.concat("kind 4 rejected d = ", vm.toString(ds[i])));
        }
    }
}
