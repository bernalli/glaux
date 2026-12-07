// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, voteFor, voteStructHash, userOpVoteOp, messageVoteOp, spendVoteOp, configVoteOp} from "../lib/Vote.sol";
import {GlauxTestBase} from "./GlauxTestBase.sol";
import {GlauxRef, EHashOpening, EOpening} from "../lib/GlauxEncoder.sol";

/// @dev A typed curve key of spec §5.2 (lines 936-941). `sk` is 0 when no private key is known (a forged key).
/// `key` is `x || y` (64 B) for kinds 1 and 2, the 20-byte address for kinds 3 and 4.
struct BKey {
    uint8 kind;
    uint256 sk;
    bytes key;
}

/// @dev A birth with m = 0 (spec §5.8, lines 1218-1229): n slots, salt 0, pqEpoch 0, zero PQ vector.
/// `proofs[j] = kind || key || CurveSig(kind)` on the birth digest of slot j; `segment` = HashOpening ||
/// BirthCurveProofs(n), with no BirthPqProofs because m = 0.
struct BBirth {
    uint8 n;
    BKey[4] keys;
    EHashOpening h;
    bytes32 c;
    address acct;
    bytes[4] proofs;
    bytes segment;
}

/// @notice Shared birth kit of the account tests: typed keys, the digests and signatures of every curve kind, the
/// compact encodings of the birth and of the ordinary signature prefix, a birth through GlauxEntry, and forged
/// signatures on the zero digest.
/// @dev Everything is written from the spec text; nothing here reads src/. The HashOpening layout of spec §5.6
/// (line 1098) is the one of EHashOpening in the test-side encoder, so that type is reused.
/// Signature form: the kit always emits low-s, for P-256 too. The spec accepts both s and n - s for P-256 (§5.2,
/// lines 945-946 and 953); for secp256k1 it requires low-s (line 958).
abstract contract BirthKit is GlauxTestBase {
    // --------------------------------------------------------------------- typehashes (spec §5.7, 1182-1192)

    bytes32 internal constant SPEND_TYPEHASH =
        keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant CALL_TYPEHASH =
        keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");
    bytes32 internal constant USEROP_TYPEHASH = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
    bytes32 internal constant MESSAGE_TYPEHASH =
        keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
    bytes32 internal constant CONFIG_TYPEHASH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
    bytes32 internal constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");

    /// @dev The EIP-712 domain of kind 4 (spec §5.2, line 941): name "Glaux", version "1", verifyingContract
    /// = the account, no chainId.
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    bytes32 internal constant EIP712_NAME_HASH = keccak256("Glaux");
    bytes32 internal constant EIP712_VERSION_HASH = keccak256("1");

    // SEL_DECODE_VALIDATION (spec §7.2, line 1737) is declared by GlauxTestBase.

    // ------------------------------------------------------------------------------------------- curve orders

    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N = P256_N / 2;
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant SECP256K1_HALF_N = SECP256K1_N / 2;

    /// @dev Domain tag of the deterministic private keys of makeKey.
    bytes32 internal constant KEY_TAG = keccak256("glaux.birthkit.key");

    // ------------------------------------------------------------------------- WebAuthn defaults (spec §5.2)

    /// @dev 37 bytes: rpIdHash = sha256("glaux.test"), flags 0x05 (UP and UV, line 939), signCount 0. The account
    /// reads neither rpIdHash nor signCount (line 949).
    bytes internal constant DEFAULT_AUTH_DATA =
        hex"8872b5cff791ffcfa3007b2a8b34cdb808608c338001c1808c696e8f304fbc820500000000";
    /// @dev The clientDataJSON fields after the challenge, 49 bytes.
    bytes internal constant DEFAULT_CLIENT_FIELDS = '"origin":"https://glaux.test","crossOrigin":false';

    // ------------------------------------------------- forged signatures on the zero digest (DIGEST-ZERO-1)
    //
    // Computed from a public key alone, with no private key. The P-256 point and the secp256k1 point are found by
    // try-and-increment on a keccak tag, so nobody knows their discrete logarithm. With u fixed, R = u * Q,
    // r = R.x mod n and s = r * u^-1 mod n: on e = 0, u1 = 0 and u2 = r * s^-1 = u, so u1 * G + u2 * Q = R. s is
    // moved to the low half (the parity of R flips with it). Each value was verified by the generator script, which
    // also checks that the same signature fails on e = 1 and on the kind's derived message.

    uint256 internal constant FORGED_P256_X = 0x379e1c424b2aaab705b430ccb2606d498509fdad82fc0d7e197f008dddaaaa66;
    uint256 internal constant FORGED_P256_Y = 0x1a5d80a7a63f88bba2a4ca7087894c4f120536f689cdfe7c8b4d9a8847f511ae;
    bytes32 internal constant FORGED_P256_R = 0x3580ccd1d49c51983ff7737aa5eeb8835f34f8d2d82e956334b975c000cd432a;
    bytes32 internal constant FORGED_P256_S = 0x5d1f5ea26757fc6f2f84652b0773ba7ef4c168958f2c1b7449c476ab98cb3e72;
    /// @dev ecrecover(0, 28, FORGED_SECP_R, s) with s the low 255 bits of FORGED_SECP_VS.
    address internal constant FORGED_SECP_ADDR = 0x401d8942BE4b28BC73CCF2e4B4ba1f97F6351688;
    bytes32 internal constant FORGED_SECP_R = 0xef4f5bb9ea8c100f6c0fc7477d170ca48c68b201e332bd5d922ee9b8468b08bd;
    bytes32 internal constant FORGED_SECP_VS = 0xa20bc135be52b672d2fa181c5d1f4b73d8cd0ef4eb87ba41a5903db0fbd939f9;

    // ------------------------------------------------------------------------------------------------ GlauxEntry

    /// @notice Places GlauxEntry at ENTRY_ADDR by artifact name, with the implementation address as its only
    /// constructor argument.
    /// @dev Spec §5.1 (line 917) gives GlauxEntry no state and no permission, and its fallback derives the
    /// account from c and cloneInitCode(IMPL) (§5.8, lines 1308 and 1314); the spec does not fix the constructor.
    /// Assumption, declared: `constructor(address impl)`, with INIT_HASH computed inside.
    function installEntry() internal {
        deployCodeTo("GlauxEntry.sol:GlauxEntry", abi.encode(IMPL_ADDR), ENTRY_ADDR);
        vm.label(ENTRY_ADDR, "GlauxEntry");
    }

    // ------------------------------------------------------------------------------------------------------ keys

    /// @notice A key of `kind` whose private key derives from `seed`: sk = keccak256(abi.encode(KEY_TAG, kind,
    /// seed)) mod (n - 1) + 1, with n the order of the kind's curve.
    function makeKey(uint8 kind, uint256 seed) internal pure returns (BKey memory k) {
        require(kind >= 1 && kind <= 4, "makeKey: kind must be 1 to 4");
        uint256 order = kind <= 2 ? P256_N : SECP256K1_N;
        k.kind = kind;
        k.sk = uint256(keccak256(abi.encode(KEY_TAG, kind, seed))) % (order - 1) + 1;
        if (kind <= 2) {
            (uint256 x, uint256 y) = vm.publicKeyP256(k.sk);
            k.key = abi.encodePacked(x, y);
        } else {
            k.key = abi.encodePacked(vm.addr(k.sk));
        }
    }

    /// @dev slotHash(kind, key) = keccak256(uint8 kind || key) (spec §5.3, line 968).
    function slotHashOf(BKey memory k) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(k.kind, k.key));
    }

    /// @notice True when both keys are the same P-256 point or the same secp256k1 address, whatever their kinds
    /// within the curve (spec §5.8 step 5, lines 1257-1258).
    function sameMaterial(BKey memory a, BKey memory b) internal pure returns (bool) {
        uint8 ca = _curveOf(a.kind);
        return ca != 0 && ca == _curveOf(b.kind) && keccak256(a.key) == keccak256(b.key);
    }

    /// @dev 1 = P-256 (kinds 1, 2), 2 = secp256k1 (kinds 3, 4), 0 = no kind.
    function _curveOf(uint8 kind) private pure returns (uint8) {
        if (kind == 1 || kind == 2) return 1;
        if (kind == 3 || kind == 4) return 2;
        return 0;
    }

    // --------------------------------------------------------------------------------------------------- digests

    /// @dev d = keccak256(0x19 || 0x00 || account || structHash) (spec §5.7, line 1161).
    function wrapFor(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), account, structHash));
    }

    /// @dev Birth family (spec §5.7, line 1174; §5.8, lines 1244-1246): structHash = keccak256(abi.encode(
    /// BIRTH_TYPEHASH, c, uint8 j, subject)), wrapped with account = create2Address(c). No chainId, no expiry.
    function birthDigest(bytes32 c, uint8 j, bytes32 subject) internal pure returns (bytes32) {
        return wrapFor(cloneAddress(c), birthStructHash(c, j, subject));
    }

    /// @dev keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 j, subject)): wrapped for kinds 1 to 3, the readable
    /// EIP-712 struct of a kind 4 seat.
    function birthStructHash(bytes32 c, uint8 j, bytes32 subject) internal pure returns (bytes32) {
        return keccak256(abi.encode(BIRTH_TYPEHASH, c, j, subject));
    }

    /// @dev UserOp family (spec §5.7, line 1167).
    function userOpDigest(address acct, bytes32 userOpHash, uint40 validUntil) internal pure returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, validUntil)));
    }

    /// @dev ERC-1271 message family (spec §5.7, line 1168).
    function messageDigest(address acct, uint256 chainId, bytes32 hash, uint40 validUntil)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(MESSAGE_TYPEHASH, chainId, hash, validUntil)));
    }

    /// @dev The voted UserOp of `acct`: its digest and the readable kind 4 vote body.
    function userOpVote(address acct, bytes32 userOpHash, uint40 validUntil) internal pure returns (VoteOp memory) {
        return userOpVoteOp(acct, userOpHash, validUntil);
    }

    /// @dev The voted ERC-1271 message of `acct`: its digest and the readable kind 4 vote body.
    function messageVote(address acct, uint256 chainId, bytes32 hash, uint40 validUntil)
        internal
        pure
        returns (VoteOp memory)
    {
        return messageVoteOp(acct, chainId, hash, validUntil);
    }

    /// @dev The voted SPEND of `acct`: its digest and the readable kind 4 vote body.
    function spendVote(address acct, uint256 chainId, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        pure
        returns (VoteOp memory)
    {
        return spendVoteOp(acct, chainId, nonce, validUntil, callsHash);
    }

    /// @dev The voted CONFIG (ops 1 to 3) of `acct`: its digest and the readable kind 4 vote body.
    function configVote(address acct, uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (VoteOp memory)
    {
        return configVoteOp(acct, updateNonce, op, index, subject, newSalt);
    }

    /// @dev The message that a kind-4 key signs for the readable struct `structHash` (spec §5.2):
    /// keccak256(0x1901 || domain(account) || structHash).
    function typedDigest(address account, bytes32 structHash) internal pure returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, account));
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    /// @dev The 32-byte value that P-256 verifies for kind 2 (spec §5.2, line 939): sha256(authenticatorData
    /// || sha256(clientDataJSON)), clientDataJSON = {"type":"webauthn.get","challenge":"<base64url(d)>",fields}.
    /// The test-side GlauxRef builds exactly that JSON (43-character challenge, no padding).
    function webauthnHash(bytes32 d, bytes memory authData, bytes memory fields) internal pure returns (bytes32) {
        return GlauxRef.webauthnMessage(d, authData, fields);
    }

    // ------------------------------------------------------------------------------------------------ signatures

    /// @notice CurveSig(kind) of key `k` on the digest `d`, encoded as in calldata (spec §5.6, line 1095).
    /// Kind 1: r || s. Kind 2: WebAuthn with DEFAULT_AUTH_DATA and DEFAULT_CLIENT_FIELDS. Kind 3: r || vs on d.
    /// Kind 4: `d` is the readable EIP-712 structHash, r || vs on typedDigest(account, d). `account` matters for
    /// kind 4 only.
    function signCurve(BKey memory k, address account, bytes32 d) internal pure returns (bytes memory) {
        require(k.sk != 0, "signCurve: the key has no private key");
        if (k.kind == 1) {
            (bytes32 r, bytes32 s) = _signP256(k.sk, d);
            return abi.encodePacked(r, s);
        }
        if (k.kind == 2) return signWebAuthn(k, d, DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS);
        if (k.kind == 3) return _signSecp(k.sk, d);
        if (k.kind == 4) return _signSecp(k.sk, typedDigest(account, d));
        revert("signCurve: kind must be 1 to 4");
    }

    /// @notice CurveSig of `k` on one family struct: kinds 1 to 3 sign wrapFor(account, structHash), kind 4 signs
    /// typedDigest(account, structHash).
    function signStruct(BKey memory k, address account, bytes32 structHash) internal pure returns (bytes memory) {
        return signCurve(k, account, k.kind == 4 ? structHash : wrapFor(account, structHash));
    }

    /// @notice CurveSig of `k` for birth seat `j` of commitment `c` with `subject`, under the account of `c`.
    function signBirth(BKey memory k, bytes32 c, uint8 j, bytes32 subject) internal pure returns (bytes memory) {
        return signStruct(k, cloneAddress(c), birthStructHash(c, j, subject));
    }

    /// @notice A kind-2 CurveSig: adLen(1) || authData || cfLen(2) || fields || r || s, signed on webauthnHash.
    /// @dev Lengths outside the spec domain (adLen < 37, cfLen > 1966) are encoded as given, for negatives; only a
    /// length that does not fit its field is refused, so the encoding never truncates.
    function signWebAuthn(BKey memory k, bytes32 d, bytes memory authData, bytes memory fields)
        internal
        pure
        returns (bytes memory)
    {
        require(k.sk != 0, "signWebAuthn: the key has no private key");
        require(_curveOf(k.kind) == 1, "signWebAuthn: P-256 key required");
        require(authData.length <= type(uint8).max, "signWebAuthn: authData longer than 255");
        require(fields.length <= type(uint16).max, "signWebAuthn: fields longer than 65535");
        (bytes32 r, bytes32 s) = _signP256(k.sk, webauthnHash(d, authData, fields));
        return abi.encodePacked(uint8(authData.length), authData, uint16(fields.length), fields, r, s);
    }

    /// @dev P-256 signature on the 32-byte value h, moved to low-s.
    function _signP256(uint256 sk, bytes32 h) private pure returns (bytes32 r, bytes32 s) {
        (r, s) = vm.signP256(sk, h);
        if (uint256(s) > P256_HALF_N) s = bytes32(P256_N - uint256(s));
    }

    /// @dev secp256k1 signature on h as r || vs (EIP-2098): vs = s | (v - 27) << 255, s low.
    function _signSecp(uint256 sk, bytes32 h) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, h);
        if (uint256(s) > SECP256K1_HALF_N) {
            s = bytes32(SECP256K1_N - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        require(v == 27 || v == 28, "signSecp: v must be 27 or 28");
        return abi.encodePacked(r, bytes32(uint256(s) | (uint256(v - 27) << 255)));
    }

    // -------------------------------------------------------------------- encodings (big-endian, no padding)

    /// @notice HashOpening (spec §5.6, line 1098): n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32).
    /// @dev Any n up to 4 is encoded as given, for negatives on n.
    function encodeHashOpening(EHashOpening memory h) internal pure returns (bytes memory out) {
        require(h.n <= 4, "encodeHashOpening: n above 4 has no slot hashes");
        out = abi.encodePacked(h.n);
        for (uint256 j = 0; j < h.n; j++) {
            out = abi.encodePacked(out, h.slotHashes[j]);
        }
        out = abi.encodePacked(out, h.pqEpoch, h.keyIds[0], h.keyIds[1], h.keyIds[2], h.keyIds[3], h.salt);
    }

    /// @dev One BirthCurveProofs element (spec §5.6, line 1102): kind(1) || key || CurveSig(kind).
    function curveProof(BKey memory k, bytes memory curveSig) internal pure returns (bytes memory) {
        return abi.encodePacked(k.kind, k.key, curveSig);
    }

    /// @dev BirthSegment with m = 0 (spec §5.6, line 1104): HashOpening || the proofs in the given order.
    /// The count is not checked, for negatives on missing or extra proofs.
    function birthSegment(EHashOpening memory h, bytes[] memory proofs) internal pure returns (bytes memory out) {
        out = encodeHashOpening(h);
        for (uint256 j = 0; j < proofs.length; j++) {
            out = abi.encodePacked(out, proofs[j]);
        }
    }

    /// @dev The Entry grammar (spec §5.8, line 1227): c(32) || birthLen(2) || BirthSegment || accountCallData.
    function entryCalldata(bytes32 c, bytes memory segment, bytes memory accountCallData)
        internal
        pure
        returns (bytes memory)
    {
        require(segment.length <= type(uint16).max, "entryCalldata: segment longer than 65535");
        return abi.encodePacked(c, uint16(segment.length), segment, accountCallData);
    }

    /// @dev SEL_INIT || BirthSegment (spec §5.6, line 1141).
    function initCalldata(bytes memory segment) internal pure returns (bytes memory) {
        return abi.encodePacked(SEL_INIT, segment);
    }

    // -------------------------------------------------------------------------------------------------- births

    /// @notice The birth HashOpening with m = 0 (spec §5.8, lines 1218-1221): slotHash of each of the first n
    /// keys, pqEpoch 0, zero PQ vector, salt 0.
    /// @dev GlauxTestBase.randomBirthOpening draws random slot hashes and any m instead.
    function birthOpening(uint8 n, BKey[4] memory keys) internal pure returns (EHashOpening memory h) {
        require(n == 3 || n == 4, "birthOpening: n must be 3 or 4");
        h.n = n;
        for (uint256 j = 0; j < n; j++) {
            h.slotHashes[j] = slotHashOf(keys[j]);
        }
    }

    /// @notice A valid birth with m = 0: slot j holds makeKey(kinds[j], keccak256(abi.encode(seed, j))), every
    /// slot signs its birth digest, and the segment is HashOpening || BirthCurveProofs(n).
    /// @dev Requires distinct key material (a duplicate would be Duplicate at step 5 of initialize).
    function makeBirth(uint8 n, uint8[4] memory kinds, uint256 seed) internal pure returns (BBirth memory b) {
        require(n == 3 || n == 4, "makeBirth: n must be 3 or 4");
        b.n = n;
        for (uint256 j = 0; j < n; j++) {
            require(kinds[j] >= 1 && kinds[j] <= 4, "makeBirth: kind must be 1 to 4");
            b.keys[j] = makeKey(kinds[j], uint256(keccak256(abi.encode(seed, j))));
            for (uint256 q = 0; q < j; q++) {
                require(!sameMaterial(b.keys[q], b.keys[j]), "makeBirth: duplicate key material");
            }
        }
        b.h = birthOpening(n, b.keys);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint256 j = 0; j < n; j++) {
            b.proofs[j] = curveProof(b.keys[j], signBirth(b.keys[j], b.c, uint8(j), b.h.slotHashes[j]));
        }
        b.segment = rebuildSegment(b);
    }

    /// @notice Re-encodes the segment from b.h and the first b.n proofs, after a test mutated them. b.c, b.acct
    /// and the signatures are left as they are.
    function rebuildSegment(BBirth memory b) internal pure returns (bytes memory) {
        require(b.n <= 4, "rebuildSegment: n above 4");
        bytes[] memory proofs = new bytes[](b.n);
        for (uint256 j = 0; j < b.n; j++) {
            proofs[j] = b.proofs[j];
        }
        return birthSegment(b.h, proofs);
    }

    /// @notice A real birth through GlauxEntry with no accountCallData (spec §5.8, lines 1305-1322). Needs the
    /// GlauxAccount and GlauxEntry artifacts; installs GlauxEntry when ENTRY_ADDR has no code.
    /// @dev Checks the factory return abi.encode(acct) (line 1322), and the state written at step 8 (line 1267):
    /// STATE_SLOT = withCommitment(ANCHORED, c) = ANCHORED | ROTATED | high192(c) (§5.4, lines 1035 and 1047), and
    /// PQ_ROOT_SLOT = the root of the opening.
    function bornAccount(BBirth memory b) internal returns (address) {
        if (ENTRY_ADDR.code.length == 0) installEntry();
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        assertEq(ret, abi.encode(b.acct), "bornAccount: Entry must return abi.encode(acct)");
        assertEq(stateOf(b.acct), ANCHORED | ROTATED | (uint256(b.c) & ~LOW64), "bornAccount: state after birth");
        assertEq(pqRootOf(b.acct), rootOf(b.h), "bornAccount: PQ root after birth");
        return b.acct;
    }

    // ------------------------------------------------------------------ ordinary curve authorization (4337, 1271)

    /// @notice The CurveOpening of b that reveals slots i0 < i1 (spec §5.6, lines 1093-1094): hdr, then per
    /// slot kind || key at i0 and i1 and slotHash elsewhere, then X = keccak256(0x11 || pqRoot || salt) (§5.3).
    function curveOpeningOf(BBirth memory b, uint8 i0, uint8 i1) internal pure returns (bytes memory out) {
        require(i0 < i1 && i1 < b.n, "curveOpeningOf: need i0 < i1 < n");
        out = abi.encodePacked(i0 | (i1 << 2) | (b.n == 4 ? uint8(0x10) : uint8(0)));
        for (uint256 j = 0; j < b.n; j++) {
            if (j == i0 || j == i1) {
                out = abi.encodePacked(out, b.keys[j].kind, b.keys[j].key);
            } else {
                out = abi.encodePacked(out, b.h.slotHashes[j]);
            }
        }
        out = abi.encodePacked(out, keccak256(abi.encodePacked(uint8(0x11), rootOf(b.h), b.h.salt)));
    }

    /// @notice The input of signCurve for the vote of seat `i` on `t`: vote_A(d_F, i, slotHash) for kinds 1 to 3, the
    /// readable vote struct hash for kind 4.
    function keyVote(BBirth memory b, uint8 i, VoteOp memory t) internal pure returns (bytes32) {
        bytes32 h = slotHashOf(b.keys[i]);
        if (b.keys[i].kind == 4) return voteStructHash(t, i, h);
        return voteFor(b.acct, t.digest, i, h);
    }

    /// @notice The 32-byte message the key of seat `i` signs for `t` (typedDigest of the vote struct for kind 4).
    function keyVoteMessage(BBirth memory b, uint8 i, VoteOp memory t) internal pure returns (bytes32) {
        bytes32 v = keyVote(b, i, t);
        return b.keys[i].kind == 4 ? typedDigest(b.acct, v) : v;
    }

    function signVote(BBirth memory b, uint8 i, VoteOp memory t) internal pure returns (bytes memory) {
        return signCurve(b.keys[i], b.acct, keyVote(b, i, t));
    }

    /// @notice The validation prefix with one vote for each revealed seat.
    function sigPrefix(BBirth memory b, uint8 i0, uint8 i1, uint40 validUntil, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(validUntil, curveOpeningOf(b, i0, i1), signVote(b, i0, t), signVote(b, i1, t));
    }

    // -------------------------------------------------------------------------------------------- DIGEST-ZERO-1

    /// @notice A key with no private key (sk = 0) and its CurveSig that verifies on the zero message.
    /// @dev Kind 1: r || s with P-256 valid on d = 0. Kind 3: r || vs with ecrecover(0, ...) = the address.
    /// Kinds 2 and 4 never pass d itself to the curve: kind 2 verifies sha256(authData || sha256(clientDataJSON))
    /// and kind 4 recovers on the EIP-712 message, neither of which is 0. For them the kit returns the same r, s
    /// (kind 2 inside the default WebAuthn envelope), valid only on the raw zero message: a negative for an
    /// implementation that skipped the kind's own message construction. A signature valid on the derived message
    /// of d = 0 cannot be forged without the private key.
    function forgedZeroDigest(uint8 kind) internal pure returns (BKey memory k, bytes memory curveSig) {
        k.kind = kind;
        if (kind == 1 || kind == 2) {
            k.key = abi.encodePacked(FORGED_P256_X, FORGED_P256_Y);
            if (kind == 1) {
                curveSig = abi.encodePacked(FORGED_P256_R, FORGED_P256_S);
            } else {
                bytes memory ad = DEFAULT_AUTH_DATA;
                bytes memory fields = DEFAULT_CLIENT_FIELDS;
                curveSig =
                    abi.encodePacked(uint8(ad.length), ad, uint16(fields.length), fields, FORGED_P256_R, FORGED_P256_S);
            }
        } else if (kind == 3 || kind == 4) {
            k.key = abi.encodePacked(FORGED_SECP_ADDR);
            curveSig = abi.encodePacked(FORGED_SECP_R, FORGED_SECP_VS);
        } else {
            revert("forgedZeroDigest: kind must be 1 to 4");
        }
    }
}
