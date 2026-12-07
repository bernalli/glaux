// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {ESig, EOpening, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp, voteFor, voteStructHash} from "../lib/Vote.sol";

/// @notice Signs a digest for each curve key kind of spec 5.2 and verifies a signature by the same rules, written from
/// the spec only. Kind 1 signs `d`; kind 2 signs `sha256(authenticatorData || sha256(clientDataJSON))`; kind 3 signs
/// `d` with an EIP-2098 compact signature; kind 4 signs keccak256(0x1901 || domainSeparator(account) || structHash)
/// over the flat readable struct of the operation.
library CurveSigner {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint8 internal constant KIND_P256_RAW = 1;
    uint8 internal constant KIND_P256_WEBAUTHN = 2;
    uint8 internal constant KIND_SECP256K1_RAW = 3;
    uint8 internal constant KIND_SECP256K1_EIP712 = 4;

    /// @dev Order of the NIST P-256 group.
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    /// @dev Order of the secp256k1 group and its low half (EIP-2: s <= n / 2).
    uint256 internal constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant SECP_HALF_N = SECP_N / 2;

    /// @dev WebAuthn flags byte (offset 32 of authenticatorData): UP (0x01) and UV (0x04) are mandatory.
    uint8 internal constant FLAGS_UP_UV = 0x05;
    uint256 internal constant FLAGS_OFFSET = 32;
    uint256 internal constant AD_LEN_MIN = 37;
    uint256 internal constant AD_LEN_MAX = 255;
    uint256 internal constant CF_LEN_MAX = 1966;
    /// @dev clientDataJSON = 36-byte prefix || 43-byte challenge || `",` || fields || `}`.
    uint256 internal constant CLIENT_DATA_FIXED_LEN = 82;
    uint256 internal constant CHALLENGE_OFFSET = 36;
    uint256 internal constant CHALLENGE_LEN = 43;
    /// @dev The client data fields and the rpIdHash source of the synthetic authenticator, as in the oracle.
    bytes internal constant DEFAULT_FIELDS = '"origin":"https://example.invalid"';
    bytes internal constant RP_ID = "example.invalid";

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");

    // ---------------------------------------------------------------------------------------------------- keys

    /// @notice The 64-byte `x || y` key of a P-256 secret.
    function p256Key(uint256 sk) internal pure returns (bytes memory) {
        (uint256 x, uint256 y) = VM.publicKeyP256(sk);
        return abi.encodePacked(x, y);
    }

    /// @notice The 20-byte address key of a secp256k1 secret.
    function secpKey(uint256 sk) internal pure returns (bytes memory) {
        return abi.encodePacked(VM.addr(sk));
    }

    /// @notice The key material of `sk` for `kind` (64 B for kinds 1-2, 20 B for kinds 3-4).
    function keyOf(uint8 kind, uint256 sk) internal pure returns (bytes memory) {
        if (kind == KIND_P256_RAW || kind == KIND_P256_WEBAUTHN) return p256Key(sk);
        if (kind == KIND_SECP256K1_RAW || kind == KIND_SECP256K1_EIP712) return secpKey(sk);
        revert("CurveSigner: unknown kind");
    }

    // ------------------------------------------------------------------------------------------------- P-256

    /// @notice Signs the 32-byte hash `h` with a P-256 secret and returns both accepted forms of `s`.
    /// @dev The cheatcode output is normalised first, so `sLow <= n / 2` and `sHigh = n - sLow` whatever its own rule.
    function p256Sign(uint256 sk, bytes32 h) internal pure returns (bytes32 r, bytes32 sLow, bytes32 sHigh) {
        bytes32 s;
        (r, s) = VM.signP256(sk, h);
        uint256 lo = uint256(s) > P256_N / 2 ? P256_N - uint256(s) : uint256(s);
        sLow = bytes32(lo);
        sHigh = bytes32(P256_N - lo);
    }

    /// @notice Kind 1 signature over `d`; `highS` selects `n - s` instead of the low form.
    function p256RawSig(uint256 sk, bytes32 d, bool highS) internal pure returns (ESig memory sig) {
        (bytes32 r, bytes32 lo, bytes32 hi) = p256Sign(sk, d);
        sig.kind = KIND_P256_RAW;
        sig.r = r;
        sig.s = highS ? hi : lo;
    }

    /// @notice Synthetic authenticatorData of `len` bytes: sha256(RP_ID) || flags || zero sign count || zero padding.
    /// @dev Any length is allowed, so negatives below 37 bytes can be built; the flags byte exists only if len > 32.
    function authenticatorData(uint8 flags, uint256 len) internal pure returns (bytes memory ad) {
        ad = new bytes(len);
        bytes32 rpIdHash = sha256(RP_ID);
        for (uint256 i = 0; i < len && i < FLAGS_OFFSET; i++) {
            ad[i] = rpIdHash[i];
        }
        if (len > FLAGS_OFFSET) ad[FLAGS_OFFSET] = bytes1(flags);
    }

    /// @notice Client data fields of exactly `len` bytes: `"p":"aaa…"` when len >= 6, else `a` repeated.
    /// @dev The account treats the fields as opaque bytes; the JSON shape only keeps the fixture realistic.
    function clientFields(uint256 len) internal pure returns (bytes memory f) {
        f = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            f[i] = "a";
        }
        if (len >= 6) {
            f[0] = '"';
            f[1] = "p";
            f[2] = '"';
            f[3] = ":";
            f[4] = '"';
            f[len - 1] = '"';
        }
    }

    /// @notice sha256(authenticatorData || sha256(clientDataJSON)): the hash a WebAuthn P-256 key signs.
    function webauthnMessageRaw(bytes memory ad, bytes memory clientDataJson) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(ad, sha256(clientDataJson)));
    }

    /// @notice The hash signed for a kind 2 assertion over `d` (challenge = base64url(d), 43 characters).
    function webauthnMessage(bytes32 d, bytes memory ad, bytes memory fields) internal pure returns (bytes32) {
        return webauthnMessageRaw(ad, GlauxRef.clientDataJSON(d, fields));
    }

    /// @notice Kind 2 signature over `d` with the given authenticatorData and fields; `highS` selects `n - s`.
    function webauthnSig(uint256 sk, bytes32 d, bytes memory ad, bytes memory fields, bool highS)
        internal
        pure
        returns (ESig memory sig)
    {
        (bytes32 r, bytes32 lo, bytes32 hi) = p256Sign(sk, webauthnMessage(d, ad, fields));
        sig.kind = KIND_P256_WEBAUTHN;
        sig.authenticatorData = ad;
        sig.fields = fields;
        sig.r = r;
        sig.s = highS ? hi : lo;
    }

    /// @notice Kind 2 signature over `d` with UP|UV, a 37-byte authenticatorData and DEFAULT_FIELDS, low s.
    function webauthnSigDefault(uint256 sk, bytes32 d) internal pure returns (ESig memory) {
        return webauthnSig(sk, d, authenticatorData(FLAGS_UP_UV, AD_LEN_MIN), DEFAULT_FIELDS, false);
    }

    /// @notice Kind 2 signature over `d` with UP|UV and the given authenticatorData and fields lengths, low s.
    function webauthnSigSized(uint256 sk, bytes32 d, uint256 adLen, uint256 cfLen) internal pure returns (ESig memory) {
        return webauthnSig(sk, d, authenticatorData(FLAGS_UP_UV, adLen), clientFields(cfLen), false);
    }

    /// @notice A copy of a kind 1 or kind 2 signature with `s` replaced by `n - s` (the other accepted form).
    function flipS(ESig memory sig) internal pure returns (ESig memory out) {
        require(sig.kind == KIND_P256_RAW || sig.kind == KIND_P256_WEBAUTHN, "CurveSigner: flipS on a non P-256 kind");
        out.kind = sig.kind;
        out.authenticatorData = bytes.concat(sig.authenticatorData);
        out.fields = bytes.concat(sig.fields);
        out.r = sig.r;
        out.s = bytes32(P256_N - uint256(sig.s));
    }

    // --------------------------------------------------------------------------------------------- secp256k1

    /// @notice EIP-2098 compact signature `(r, vs)` over `h`, always in the low-s form.
    function secpCompact(uint256 sk, bytes32 h) internal pure returns (bytes32 r, bytes32 vs) {
        (uint8 v, bytes32 rr, bytes32 ss) = VM.sign(sk, h);
        uint256 s = uint256(ss);
        if (s > SECP_HALF_N) {
            s = SECP_N - s;
            v = v == 27 ? 28 : 27;
        }
        r = rr;
        vs = bytes32(s | (v == 28 ? uint256(1) << 255 : 0));
    }

    /// @notice Kind 3 signature over `d`.
    function secpRawSig(uint256 sk, bytes32 d) internal pure returns (ESig memory sig) {
        sig.kind = KIND_SECP256K1_RAW;
        (sig.r, sig.s) = secpCompact(sk, d);
    }

    /// @notice EIP712Domain("Glaux", "1", account), without chainId.
    function domainSeparator(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Glaux"), keccak256("1"), account));
    }

    /// @notice keccak256(0x1901 || domainSeparator(account) || structHash): the message a kind 4 key signs.
    function typedDigest(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(account), structHash));
    }

    /// @notice Kind 4 signature over the readable EIP-712 struct `structHash` for `account` (the account is the
    /// EIP-712 verifyingContract).
    function signTyped(uint256 sk, address account, bytes32 structHash) internal pure returns (ESig memory sig) {
        sig.kind = KIND_SECP256K1_EIP712;
        (sig.r, sig.s) = secpCompact(sk, typedDigest(account, structHash));
    }

    // -------------------------------------------------------------------------------------------- dispatcher

    /// @notice The default valid signature of `kind` for `account`: low s, WebAuthn with UP|UV, 37-byte
    /// authenticatorData and DEFAULT_FIELDS. Kinds 1 to 3 sign the digest `d`; kind 4 reads `d` as the EIP-712
    /// structHash and signs typedDigest(account, d). `account` matters for kind 4 only.
    function sign(uint8 kind, uint256 sk, address account, bytes32 d) internal pure returns (ESig memory) {
        if (kind == KIND_P256_RAW) return p256RawSig(sk, d, false);
        if (kind == KIND_P256_WEBAUTHN) return webauthnSigDefault(sk, d);
        if (kind == KIND_SECP256K1_RAW) return secpRawSig(sk, d);
        if (kind == KIND_SECP256K1_EIP712) return signTyped(sk, account, d);
        revert("CurveSigner: unknown kind");
    }

    /// @notice A signature of `kind` on one family struct: kinds 1 to 3 sign wrap(account, structHash), kind 4 signs
    /// typedDigest(account, structHash). Used for the birth seats and the CONFIG candidate, whose kind 4 struct is
    /// the family struct itself.
    function signStruct(uint8 kind, uint256 sk, address account, bytes32 structHash)
        internal
        pure
        returns (ESig memory)
    {
        if (kind == KIND_SECP256K1_EIP712) return signTyped(sk, account, structHash);
        return sign(kind, sk, account, GlauxRef.wrap(account, structHash));
    }

    /// @notice The vote of seat (index, slotHash) on `t` for `account`: kinds 1 to 3 sign vote_A(d_F, index, slotHash),
    /// kind 4 signs the flat readable vote struct of the family.
    function signVote(uint8 kind, uint256 sk, address account, VoteOp memory t, uint8 index, bytes32 slotHash)
        internal
        pure
        returns (ESig memory)
    {
        if (kind == KIND_SECP256K1_EIP712) return signTyped(sk, account, voteStructHash(t, index, slotHash));
        return sign(kind, sk, account, voteFor(account, t.digest, index, slotHash));
    }

    /// @notice Kind, index and slot hash of the seat at `position` (0 or 1) of `o`.
    function seatOf(EOpening memory o, uint256 position)
        internal
        pure
        returns (uint8 kind, uint8 index, bytes32 slotHash)
    {
        if (position == 0) return (o.kind0, o.i0, GlauxRef.slotHash(o.kind0, o.key0));
        require(position == 1, "CurveSigner: position must be 0 or 1");
        return (o.kind1, o.i1, GlauxRef.slotHash(o.kind1, o.key1));
    }

    /// @notice The vote of the seat at `position` (0 or 1) of `o`, signed under the kind of that seat with `sk`.
    function signOpeningVote(uint256 sk, address account, VoteOp memory t, EOpening memory o, uint256 position)
        internal
        pure
        returns (ESig memory)
    {
        (uint8 kind, uint8 index, bytes32 slotHash) = seatOf(o, position);
        return signVote(kind, sk, account, t, index, slotHash);
    }

    /// @notice The vote of the seat at `position` (0 or 1) of `o`, signed under `kind` (which may differ from the kind
    /// of the seat) with `sk`.
    function signVoteAt(uint8 kind, uint256 sk, address account, VoteOp memory t, EOpening memory o, uint256 position)
        internal
        pure
        returns (ESig memory)
    {
        (, uint8 index, bytes32 slotHash) = seatOf(o, position);
        return signVote(kind, sk, account, t, index, slotHash);
    }

    /// @notice The `sign` input of the seat at `position` of `o` voting on `t` under the kind of that seat.
    function openingVoteMessage(address account, VoteOp memory t, EOpening memory o, uint256 position)
        internal
        pure
        returns (bytes32)
    {
        (uint8 kind, uint8 index, bytes32 slotHash) = seatOf(o, position);
        return voteMessage(kind, account, t, index, slotHash);
    }

    /// @notice The 32-byte message that a seat of `kind` votes on for `t`: vote_A(d_F, index, slotHash) for kinds 1 to
    /// 3, the kind 4 vote struct hash for kind 4 (the input of `sign` and `verifyRef` for that kind).
    function voteMessage(uint8 kind, address account, VoteOp memory t, uint8 index, bytes32 slotHash)
        internal
        pure
        returns (bytes32)
    {
        if (kind == KIND_SECP256K1_EIP712) return voteStructHash(t, index, slotHash);
        return voteFor(account, t.digest, index, slotHash);
    }

    // ---------------------------------------------------------------------------------------------- verifier

    /// @notice ecrecover of an EIP-2098 signature; zero for an out-of-range `r` or `s` (spec 5.2 rules).
    function recover(bytes32 h, bytes32 r, bytes32 vs) internal pure returns (address) {
        uint256 s = uint256(vs) & ((uint256(1) << 255) - 1);
        uint8 v = uint8(uint256(vs) >> 255) + 27;
        if (uint256(r) == 0 || uint256(r) >= SECP_N || s == 0 || s > SECP_HALF_N) return address(0);
        return ecrecover(h, v, r, bytes32(s));
    }

    /// @notice Verdict of spec 5.2 for `sig` by `key` of `kind` over `d` on `account`. P-256 kinds use the
    /// RIP-7212-format verifier at `p256Verifier` (valid only on exactly 32 bytes equal to 1). For kind 4, `d` is the
    /// EIP-712 structHash and the key recovers on typedDigest(account, d).
    /// Message hashes that are zero modulo the curve order are rejected before signature verification.
    function verifyRef(address p256Verifier, uint8 kind, bytes memory key, bytes32 d, ESig memory sig, address account)
        internal
        view
        returns (bool)
    {
        if (sig.kind != kind) return false;
        if (kind == KIND_P256_RAW) {
            return key.length == 64 && _p256(p256Verifier, d, sig.r, sig.s, key);
        }
        if (kind == KIND_P256_WEBAUTHN) {
            if (key.length != 64) return false;
            uint256 adLen = sig.authenticatorData.length;
            if (adLen < AD_LEN_MIN || adLen > AD_LEN_MAX || sig.fields.length > CF_LEN_MAX) return false;
            if ((uint8(sig.authenticatorData[FLAGS_OFFSET]) & FLAGS_UP_UV) != FLAGS_UP_UV) return false;
            return _p256(p256Verifier, webauthnMessage(d, sig.authenticatorData, sig.fields), sig.r, sig.s, key);
        }
        if (kind == KIND_SECP256K1_RAW || kind == KIND_SECP256K1_EIP712) {
            if (key.length != 20) return false;
            address signer = address(bytes20(key));
            if (signer == address(0)) return false;
            bytes32 h = kind == KIND_SECP256K1_RAW ? d : typedDigest(account, d);
            if (uint256(h) % SECP_N == 0) return false;
            return recover(h, sig.r, sig.s) == signer;
        }
        return false;
    }

    function _p256(address verifier, bytes32 h, bytes32 r, bytes32 s, bytes memory key) private view returns (bool) {
        if (uint256(h) % P256_N == 0) return false;
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodePacked(h, r, s, key));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}
