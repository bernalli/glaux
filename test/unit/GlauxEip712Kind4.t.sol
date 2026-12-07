// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {
    BIRTH_TYPEHASH as SRC_BIRTH_TYPEHASH,
    CONFIG_TYPEHASH as SRC_CONFIG_TYPEHASH,
    CONFIG_VOTE_TYPEHASH as SRC_CONFIG_VOTE_TYPEHASH,
    RESERVE_CONFIG_VOTE_TYPEHASH as SRC_RESERVE_CONFIG_VOTE_TYPEHASH,
    SPEND_VOTE_TYPEHASH as SRC_SPEND_VOTE_TYPEHASH,
    USEROP_VOTE_TYPEHASH as SRC_USEROP_VOTE_TYPEHASH,
    MESSAGE_VOTE_TYPEHASH as SRC_MESSAGE_VOTE_TYPEHASH,
    DOMAIN_TYPEHASH as SRC_DOMAIN_TYPEHASH,
    DOMAIN_NAME_HASH as SRC_DOMAIN_NAME_HASH,
    DOMAIN_VERSION_HASH as SRC_DOMAIN_VERSION_HASH
} from "../../src/lib/GlauxConstants.sol";
import {
    VoteOp,
    voteFor,
    voteStructHash,
    reserveVoteBody,
    configVoteOp,
    spendVoteOp,
    userOpVoteOp,
    messageVoteOp
} from "../lib/Vote.sol";
import {ESig, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {
    Acct,
    AccountSpec,
    AccountSnap,
    SpendOp,
    ConfigOp,
    CurveModel,
    CurveOps,
    CurveRef
} from "../spend/CurveFixture.sol";
import {InitReserveFixture, ReserveOps, ReserveOp} from "../config/InitReserveFixture.sol";
import {GlauxWrapperKit, BBirth} from "../account/GlauxDecode.t.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";

// Independent EIP-712 reference for kind 4 (secp256k1 over typed data). Every value below is rebuilt from the type
// strings; nothing is read from the library under test.

bytes32 constant K4_DOMAIN_TH = keccak256("EIP712Domain(string name,string version,address verifyingContract)");
bytes32 constant K4_DOMAIN_CHAIN_TH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant K4_NAME_HASH = keccak256("Glaux");
bytes32 constant K4_VERSION_HASH = keccak256("1");

bytes32 constant K4_BIRTH_TH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
bytes32 constant K4_CONFIG_TH =
    keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
bytes32 constant K4_CONFIG_VOTE_TH = keccak256(
    "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant K4_RESERVE_VOTE_TH = keccak256(
    "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant K4_SPEND_VOTE_TH = keccak256(
    "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant K4_USEROP_VOTE_TH =
    keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
bytes32 constant K4_MESSAGE_VOTE_TH = keccak256(
    "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
);

/// @dev The removed blind envelope: one opaque bytes32 member, nothing a wallet can display.
bytes32 constant K4_AUTHORIZE_TH = keccak256("GlauxAuthorize(bytes32 digest)");

/// @dev A verifyingContract that is no account of the tests.
address constant K4_FOREIGN = address(uint160(0xB0B0));
bytes32 constant K4_BIT = bytes32(uint256(1));

/// @dev Members of GlauxConfigVote.
struct K4Config {
    uint16 un;
    uint8 op;
    uint8 index;
    bytes32 subject;
    bytes32 newSalt;
    uint8 vi;
    bytes32 vsh;
}

/// @dev Members of GlauxReserveConfigVote.
struct K4Reserve {
    uint16 un;
    bytes32 oldRoot;
    uint32 epoch;
    bytes32[4] ids;
    bytes32 newSalt;
    uint8 vi;
    bytes32 vsh;
}

/// @dev Members of GlauxSpendVote.
struct K4Spend {
    uint256 chainId;
    uint64 nonce;
    uint40 vu;
    bytes32 callsHash;
    uint8 vi;
    bytes32 vsh;
}

/// @dev Members of GlauxUserOpVote.
struct K4UserOp {
    bytes32 uoh;
    uint40 vu;
    uint8 vi;
    bytes32 vsh;
}

/// @dev Members of GlauxMessageVote.
struct K4Message {
    uint256 chainId;
    bytes32 hash;
    uint40 vu;
    uint8 vi;
    bytes32 vsh;
}

/// @notice EIP712Domain(name, version, verifyingContract) from its member hashes. No chainId member.
function k4Domain(bytes32 nameHash, bytes32 versionHash, address verifier) pure returns (bytes32) {
    return keccak256(abi.encode(K4_DOMAIN_TH, nameHash, versionHash, verifier));
}

/// @notice The domain of `account`: name "Glaux", version "1", verifyingContract `account`.
function k4DomainOf(address account) pure returns (bytes32) {
    return k4Domain(K4_NAME_HASH, K4_VERSION_HASH, account);
}

/// @notice The same domain with a uint256 chainId member, which the account does not use.
function k4DomainWithChainId(uint256 chainId, address account) pure returns (bytes32) {
    return keccak256(abi.encode(K4_DOMAIN_CHAIN_TH, K4_NAME_HASH, K4_VERSION_HASH, chainId, account));
}

/// @notice keccak256(0x1901 || domain || structHash).
function k4Typed(bytes32 domain, bytes32 structHash) pure returns (bytes32) {
    return keccak256(abi.encodePacked(hex"1901", domain, structHash));
}

/// @notice The struct hash of GlauxAuthorize(bytes32 digest) around `inner`.
function k4Blind(bytes32 inner) pure returns (bytes32) {
    return keccak256(abi.encode(K4_AUTHORIZE_TH, inner));
}

/// @notice A kind 4 CurveSig on the 32-byte message `m`: EIP-2098 r || vs, low s.
function k4Sig(uint256 sk, bytes32 m) pure returns (ESig memory sig) {
    sig.kind = 4;
    (sig.r, sig.s) = CurveSigner.secpCompact(sk, m);
}

function k4BirthHash(bytes32 c, uint8 index, bytes32 subject) pure returns (bytes32) {
    return keccak256(abi.encode(K4_BIRTH_TH, c, index, subject));
}

function k4ConfigHash(uint16 un, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt) pure returns (bytes32) {
    return keccak256(abi.encode(K4_CONFIG_TH, un, op, index, subject, newSalt));
}

function k4ConfigVoteHash(K4Config memory f) pure returns (bytes32) {
    return keccak256(abi.encode(K4_CONFIG_VOTE_TH, f.un, f.op, f.index, f.subject, f.newSalt, f.vi, f.vsh));
}

/// @notice EIP-712 encodeData of a fixed-size array member: keccak256 of the concatenated encoded elements.
function k4ReserveVoteHash(K4Reserve memory f) pure returns (bytes32) {
    bytes32 idsHash = keccak256(abi.encodePacked(f.ids[0], f.ids[1], f.ids[2], f.ids[3]));
    return keccak256(abi.encode(K4_RESERVE_VOTE_TH, f.un, f.oldRoot, f.epoch, idsHash, f.newSalt, f.vi, f.vsh));
}

function k4SpendVoteHash(K4Spend memory f) pure returns (bytes32) {
    return keccak256(abi.encode(K4_SPEND_VOTE_TH, f.chainId, f.nonce, f.vu, f.callsHash, f.vi, f.vsh));
}

function k4UserOpVoteHash(K4UserOp memory f) pure returns (bytes32) {
    return keccak256(abi.encode(K4_USEROP_VOTE_TH, f.uoh, f.vu, f.vi, f.vsh));
}

function k4MessageVoteHash(K4Message memory f) pure returns (bytes32) {
    return keccak256(abi.encode(K4_MESSAGE_VOTE_TH, f.chainId, f.hash, f.vu, f.vi, f.vsh));
}

/// @notice A copy of `f` with one member changed: 0 updateNonce, 1 op, 2 index, 3 subject, 4 newSalt, 5 voterIndex,
/// 6 voterSlotHash.
function k4MutateConfig(K4Config memory f, uint256 m) pure returns (K4Config memory g) {
    g = K4Config(f.un, f.op, f.index, f.subject, f.newSalt, f.vi, f.vsh);
    if (m == 0) g.un = f.un + 1;
    else if (m == 1) g.op = f.op ^ 3;
    else if (m == 2) g.index = f.index ^ 1;
    else if (m == 3) g.subject = f.subject ^ K4_BIT;
    else if (m == 4) g.newSalt = f.newSalt ^ K4_BIT;
    else if (m == 5) g.vi = f.vi ^ 1;
    else g.vsh = f.vsh ^ K4_BIT;
}

/// @notice A copy of `f` with one change: 0 updateNonce, 1 oldPqRoot, 2 newPqEpoch, 3 to 6 newKeyIds[m - 3],
/// 7 to 9 newKeyIds[m - 7] swapped with newKeyIds[m - 6], 10 newSalt, 11 voterIndex, 12 voterSlotHash.
function k4MutateReserve(K4Reserve memory f, uint256 m) pure returns (K4Reserve memory g) {
    bytes32[4] memory ids = [f.ids[0], f.ids[1], f.ids[2], f.ids[3]];
    g = K4Reserve(f.un, f.oldRoot, f.epoch, ids, f.newSalt, f.vi, f.vsh);
    if (m == 0) g.un = f.un + 1;
    else if (m == 1) g.oldRoot = f.oldRoot ^ K4_BIT;
    else if (m == 2) g.epoch = f.epoch + 1;
    else if (m < 7) g.ids[m - 3] = g.ids[m - 3] ^ K4_BIT;
    else if (m < 10) (g.ids[m - 7], g.ids[m - 6]) = (g.ids[m - 6], g.ids[m - 7]);
    else if (m == 10) g.newSalt = f.newSalt ^ K4_BIT;
    else if (m == 11) g.vi = f.vi ^ 1;
    else g.vsh = f.vsh ^ K4_BIT;
}

/// @notice A copy of `f` with one member changed: 0 chainId, 1 nonce, 2 validUntil, 3 callsHash, 4 voterIndex,
/// 5 voterSlotHash.
function k4MutateSpend(K4Spend memory f, uint256 m) pure returns (K4Spend memory g) {
    g = K4Spend(f.chainId, f.nonce, f.vu, f.callsHash, f.vi, f.vsh);
    if (m == 0) g.chainId = f.chainId + 1;
    else if (m == 1) g.nonce = f.nonce + 1;
    else if (m == 2) g.vu = f.vu + 1;
    else if (m == 3) g.callsHash = f.callsHash ^ K4_BIT;
    else if (m == 4) g.vi = f.vi ^ 1;
    else g.vsh = f.vsh ^ K4_BIT;
}

/// @notice A copy of `f` with one member changed: 0 userOpHash, 1 validUntil, 2 voterIndex, 3 voterSlotHash.
function k4MutateUserOp(K4UserOp memory f, uint256 m) pure returns (K4UserOp memory g) {
    g = K4UserOp(f.uoh, f.vu, f.vi, f.vsh);
    if (m == 0) g.uoh = f.uoh ^ K4_BIT;
    else if (m == 1) g.vu = f.vu + 1;
    else if (m == 2) g.vi = f.vi ^ 1;
    else g.vsh = f.vsh ^ K4_BIT;
}

/// @notice A copy of `f` with one member changed: 0 chainId, 1 hash, 2 validUntil, 3 voterIndex, 4 voterSlotHash.
function k4MutateMessage(K4Message memory f, uint256 m) pure returns (K4Message memory g) {
    g = K4Message(f.chainId, f.hash, f.vu, f.vi, f.vsh);
    if (m == 0) g.chainId = f.chainId + 1;
    else if (m == 1) g.hash = f.hash ^ K4_BIT;
    else if (m == 2) g.vu = f.vu + 1;
    else if (m == 3) g.vi = f.vi ^ 1;
    else g.vsh = f.vsh ^ K4_BIT;
}

/// @notice Six messages that differ from the typed digest of `structHash` under the domain of `account`: another
/// verifyingContract, version "2", another name, a domain with a chainId member, the bare struct hash, and the
/// EIP-191 version 0 envelope of the account.
function k4WrongEnvelopes(address account, bytes32 structHash) view returns (bytes32[6] memory w) {
    w[0] = k4Typed(k4Domain(K4_NAME_HASH, K4_VERSION_HASH, K4_FOREIGN), structHash);
    w[1] = k4Typed(k4Domain(K4_NAME_HASH, keccak256("2"), account), structHash);
    w[2] = k4Typed(k4Domain(keccak256("GlauxAccount"), K4_VERSION_HASH, account), structHash);
    w[3] = k4Typed(k4DomainWithChainId(block.chainid, account), structHash);
    w[4] = structHash;
    w[5] = keccak256(abi.encodePacked(hex"1900", account, structHash));
}

/// @notice Kind 4 EIP-712: the domain, the six readable primary types, their struct hashes and their typed digests.
/// @dev Each expected value is rebuilt word by word from the type strings and compared with the library under test
/// and with the vote helpers of the test kit. The hexadecimal known answers were computed outside Solidity with
/// Python: `eth_utils.keccak` for type strings and member hashes, and `eth_account.messages.encode_typed_data` for the
/// GlauxReserveConfigVote typed data (domain "Glaux", "1", verifyingContract 0x1111...1111, no chainId).
contract GlauxEip712Kind4KnownAnswerTest is Test {
    address internal constant A = 0x2000000000000000000000000000000000000002;
    address internal constant KAT_ACCOUNT = 0x1111111111111111111111111111111111111111;
    /// @dev keccak(DOMAIN_TYPEHASH || k("Glaux") || k("1") || pad32(A)).
    bytes32 internal constant DOMAIN_A = 0x6860258c89aafe11323c85cacab5b104e6f72524b4b1e1d5c148842d1931d2c6;
    uint256 internal constant CHAIN = 10;
    uint40 internal constant VU = 1_700_000_000;

    function _w(uint256 x) internal pure returns (bytes32) {
        return bytes32(x);
    }

    /// @dev The 32-byte word made of `b` repeated.
    function _fill(uint8 b) internal pure returns (bytes32) {
        return bytes32(uint256(b) * 0x0101010101010101010101010101010101010101010101010101010101010101);
    }

    /// @dev keccak256(0x1901 || DOMAIN_A || sh), 66 bytes hashed, equal for the reference and the library.
    function _assertTypedDigestA(bytes32 sh) internal pure {
        bytes memory envelope = abi.encodePacked(hex"1901", DOMAIN_A, sh);
        assertEq(envelope.length, 66);
        assertEq(k4Typed(k4DomainOf(A), sh), keccak256(envelope));
        assertEq(GlauxDigest.eip712TypedDigestFor(A, sh), keccak256(envelope));
    }

    // ------------------------------------------------------------------------------------------------ domain

    function test_domainSeparator_fromScratchWithoutChainId() public pure {
        bytes32 th = keccak256("EIP712Domain(string name,string version,address verifyingContract)");
        bytes32 nameHash = keccak256("Glaux");
        bytes32 versionHash = keccak256("1");
        assertEq(th, 0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766);
        assertEq(nameHash, 0x4b304007268152ef76ee0904839cfd397404ba5b26bba425396e86efc2422fae);
        assertEq(versionHash, 0xc89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6);
        assertEq(th, SRC_DOMAIN_TYPEHASH);
        assertEq(nameHash, SRC_DOMAIN_NAME_HASH);
        assertEq(versionHash, SRC_DOMAIN_VERSION_HASH);
        // Four words: typehash, name, version, verifyingContract. No chainId word.
        bytes memory enc = abi.encode(th, nameHash, versionHash, A);
        assertEq(enc.length, 128);
        assertEq(keccak256(enc), DOMAIN_A);
        assertEq(k4DomainOf(A), DOMAIN_A);
        assertEq(GlauxDigest.domainSeparatorFor(A), DOMAIN_A);
        bytes32 withChain = keccak256(abi.encode(K4_DOMAIN_CHAIN_TH, nameHash, versionHash, uint256(1), A));
        assertTrue(withChain != DOMAIN_A, "a chainId member changes the domain");
        assertEq(k4DomainWithChainId(1, A), withChain);
        assertTrue(k4Domain(nameHash, keccak256("2"), A) != DOMAIN_A, "version");
        assertTrue(k4Domain(keccak256("GlauxAccount"), versionHash, A) != DOMAIN_A, "name");
        assertTrue(k4DomainOf(KAT_ACCOUNT) != DOMAIN_A, "verifyingContract");
    }

    // ------------------------------------------------------------------------------------------- type strings

    function test_typehashes_knownAnswers() public pure {
        assertEq(K4_BIRTH_TH, 0xb8a949ea4a34424e3fa6b3f798781f439a466e864bdc8755899c842bc6aa9b9e);
        assertEq(K4_CONFIG_TH, 0x6aec1f705c0677f7c30e6d4e8540c1c730390ca7bbe84ed35c983406da2e15b6);
        assertEq(K4_CONFIG_VOTE_TH, 0x308c1621ac6540424bbe0556029e17580e7a5f79d7b14db51c7a46135b7b1124);
        assertEq(K4_RESERVE_VOTE_TH, 0x82f8d2031ba97f8480e5af73ca9ea65f12ecc3e63de16a7afd24079b1e35feec);
        assertEq(K4_SPEND_VOTE_TH, 0xbe80396576c65f0a937fdfdac0e06170da3e306fc77396d31d3e1d0f062d9d7d);
        assertEq(K4_USEROP_VOTE_TH, 0xdf352cc7244650c110b9fe21b48637320f5a54d1541285ff930496f5e246793e);
        assertEq(K4_MESSAGE_VOTE_TH, 0xbb91af2333443f3569fc28555ab5ca159836087bd70251b24d74dce3cd4f406e);
        assertEq(SRC_BIRTH_TYPEHASH, K4_BIRTH_TH);
        assertEq(SRC_CONFIG_TYPEHASH, K4_CONFIG_TH);
        assertEq(SRC_CONFIG_VOTE_TYPEHASH, K4_CONFIG_VOTE_TH);
        assertEq(SRC_RESERVE_CONFIG_VOTE_TYPEHASH, K4_RESERVE_VOTE_TH);
        assertEq(SRC_SPEND_VOTE_TYPEHASH, K4_SPEND_VOTE_TH);
        assertEq(SRC_USEROP_VOTE_TYPEHASH, K4_USEROP_VOTE_TH);
        assertEq(SRC_MESSAGE_VOTE_TYPEHASH, K4_MESSAGE_VOTE_TH);
        // The first member of GlauxBirth is named `config`: a type string with another member name is another type.
        assertTrue(keccak256("GlauxBirth(bytes32 c,uint8 index,bytes32 subject)") != K4_BIRTH_TH, "member name");
    }

    // --------------------------------------------------------------------------------------------- GlauxBirth

    function test_birth_knownAnswerAndTypedDigest() public pure {
        bytes32 c = keccak256("c");
        bytes32 subject = keccak256("subject");
        bytes memory w = bytes.concat(K4_BIRTH_TH, c, _w(2), subject);
        assertEq(w.length, 128);
        bytes32 sh = keccak256(w);
        assertEq(sh, 0x888974feb1b949398bcc15b3abfbedd9ba30f4e91dd68f0bba9dcf7b1d155685);
        assertEq(k4BirthHash(c, 2, subject), sh);
        assertEq(GlauxDigest.birthStructHash(c, 2, subject), sh);
        _assertTypedDigestA(sh);
    }

    // ---------------------------------------------------------------------------- GlauxConfig (the candidate)

    function test_configCandidate_wordLayoutAndWrappedKnownAnswer() public pure {
        bytes32 subject = keccak256("subject");
        bytes32 salt = keccak256("newSalt");
        bytes memory w = bytes.concat(K4_CONFIG_TH, _w(3), _w(1), _w(2), subject, salt);
        assertEq(w.length, 192);
        bytes32 sh = keccak256(w);
        assertEq(k4ConfigHash(3, 1, 2, subject, salt), sh);
        assertEq(GlauxDigest.configStructHash(3, 1, 2, subject, salt), sh);
        // The same struct under the EIP-191 version 0 envelope is the CONFIG digest that kinds 1 to 3 vote on.
        bytes32 wrapped = keccak256(abi.encodePacked(hex"1900", A, sh));
        assertEq(wrapped, 0x87f0cbde77e96b7b07b038c1be280b9aadfa59650adb6833268c009eaebc05b2);
        _assertTypedDigestA(sh);
        assertTrue(k4Typed(DOMAIN_A, sh) != wrapped, "typed and wrapped envelopes differ");
    }

    // ---------------------------------------------------------------------------------------- GlauxConfigVote

    function test_configVote_wordLayoutAndTypedDigest() public pure {
        K4Config memory f = K4Config(3, 1, 2, keccak256("subject"), keccak256("newSalt"), 1, keccak256("slot"));
        bytes memory w = bytes.concat(K4_CONFIG_VOTE_TH, _w(f.un), _w(f.op), _w(f.index), f.subject, f.newSalt);
        w = bytes.concat(w, _w(f.vi), f.vsh);
        assertEq(w.length, 256);
        bytes32 sh = keccak256(w);
        assertEq(k4ConfigVoteHash(f), sh);
        assertEq(GlauxDigest.configVoteStructHash(f.un, f.op, f.index, f.subject, f.newSalt, f.vi, f.vsh), sh);
        assertEq(voteStructHash(configVoteOp(A, f.un, f.op, f.index, f.subject, f.newSalt), f.vi, f.vsh), sh);
        _assertTypedDigestA(sh);
    }

    // --------------------------------------------------------------------------------- GlauxReserveConfigVote

    function _katReserve() internal pure returns (K4Reserve memory f) {
        f.un = 7;
        f.oldRoot = _fill(0xaa);
        f.epoch = 2;
        f.ids = [_fill(0x10), _fill(0x11), _fill(0x12), _fill(0x13)];
        f.newSalt = _fill(0x55);
        f.vi = 1;
        f.vsh = _fill(0x77);
    }

    /// @dev Struct hash and typed digest of `eth_account.messages.encode_typed_data` on GlauxReserveConfigVote with
    /// updateNonce 7, oldPqRoot 0xaa.., newPqEpoch 2, newKeyIds [0x10.., 0x11.., 0x12.., 0x13..], newSalt 0x55..,
    /// voterIndex 1, voterSlotHash 0x77.., under the domain of 0x1111...1111.
    function test_reserveConfigVote_ethAccountKnownAnswer() public pure {
        K4Reserve memory f = _katReserve();
        bytes32 sh = k4ReserveVoteHash(f);
        assertEq(sh, 0x3f1fbec6cb01549c7132c9a6c026378095244de7b19bc168b64b749d3877a365);
        bytes32 digest = k4Typed(k4DomainOf(KAT_ACCOUNT), sh);
        assertEq(digest, 0x4bb93c131ed442c5537b693afc8ad6bd3666220cad8310d730dcb39c32ef087d);
        assertEq(GlauxDigest.reserveConfigVoteStructHash(f.un, f.oldRoot, f.epoch, f.ids, f.newSalt, f.vi, f.vsh), sh);
        assertEq(GlauxDigest.eip712TypedDigestFor(KAT_ACCOUNT, sh), digest);
        VoteOp memory t;
        t.voteBody = reserveVoteBody(f.un, f.oldRoot, f.epoch, f.ids, f.newSalt);
        assertEq(voteStructHash(t, f.vi, f.vsh), sh);
    }

    /// @dev EIP-712 encodeData: the bytes32[4] member enters the struct as one word, keccak256 of the four packed
    /// members, in order.
    function test_reserveConfigVote_fixedArrayEncoding() public pure {
        K4Reserve memory f = _katReserve();
        bytes32 idsHash = keccak256(abi.encodePacked(f.ids[0], f.ids[1], f.ids[2], f.ids[3]));
        bytes memory head = bytes.concat(K4_RESERVE_VOTE_TH, _w(f.un), f.oldRoot, _w(f.epoch));
        bytes memory tail = bytes.concat(idsHash, f.newSalt, _w(f.vi), f.vsh);
        assertEq(head.length + tail.length, 256);
        assertEq(keccak256(bytes.concat(head, tail)), k4ReserveVoteHash(f));
        assertEq(
            keccak256(bytes.concat(head, tail)), 0x3f1fbec6cb01549c7132c9a6c026378095244de7b19bc168b64b749d3877a365
        );
        // The four members inline: eleven words instead of eight.
        bytes memory inlined = abi.encode(K4_RESERVE_VOTE_TH, f.un, f.oldRoot, f.epoch, f.ids, f.newSalt, f.vi, f.vsh);
        assertEq(inlined.length, 352);
        assertTrue(keccak256(inlined) != k4ReserveVoteHash(f), "members inline");
        // The ABI encoding of a dynamic array adds an offset and a length word.
        bytes32[] memory dyn = new bytes32[](4);
        for (uint256 i; i < 4; ++i) {
            dyn[i] = f.ids[i];
        }
        assertTrue(keccak256(abi.encode(dyn)) != idsHash, "dynamic array encoding");
        // A static bytes32[4] has no offset and no length word: its ABI encoding is the packed members.
        assertEq(keccak256(abi.encode(f.ids)), idsHash);
        // Order matters: each swap of two adjacent members changes the struct hash.
        for (uint256 m = 7; m < 10; ++m) {
            K4Reserve memory g = k4MutateReserve(f, m);
            assertEq(g.ids[m - 7], f.ids[m - 6]);
            assertEq(g.ids[m - 6], f.ids[m - 7]);
            assertTrue(k4ReserveVoteHash(g) != k4ReserveVoteHash(f), "member order");
        }
        assertEq(f.ids[0], _fill(0x10), "the mutation copied the array");
    }

    // ----------------------------------------------------------------------------------------- GlauxSpendVote

    function test_spendVote_wordLayoutAndTypedDigest() public pure {
        K4Spend memory f = K4Spend(CHAIN, 7, VU, keccak256("calls"), 2, keccak256("slot"));
        bytes memory w = bytes.concat(K4_SPEND_VOTE_TH, _w(f.chainId), _w(f.nonce), _w(f.vu), f.callsHash);
        w = bytes.concat(w, _w(f.vi), f.vsh);
        assertEq(w.length, 224);
        bytes32 sh = keccak256(w);
        assertEq(k4SpendVoteHash(f), sh);
        assertEq(GlauxDigest.spendVoteStructHash(f.chainId, f.nonce, f.vu, f.callsHash, f.vi, f.vsh), sh);
        assertEq(voteStructHash(spendVoteOp(A, f.chainId, f.nonce, f.vu, f.callsHash), f.vi, f.vsh), sh);
        _assertTypedDigestA(sh);
    }

    // ---------------------------------------------------------------------------------------- GlauxUserOpVote

    function test_userOpVote_wordLayoutAndTypedDigest() public pure {
        K4UserOp memory f = K4UserOp(keccak256("userop"), VU, 2, keccak256("slot"));
        bytes memory w = bytes.concat(K4_USEROP_VOTE_TH, f.uoh, _w(f.vu), _w(f.vi), f.vsh);
        assertEq(w.length, 160);
        bytes32 sh = keccak256(w);
        assertEq(k4UserOpVoteHash(f), sh);
        assertEq(GlauxDigest.userOpVoteStructHash(f.uoh, f.vu, f.vi, f.vsh), sh);
        assertEq(voteStructHash(userOpVoteOp(A, f.uoh, f.vu), f.vi, f.vsh), sh);
        _assertTypedDigestA(sh);
    }

    // --------------------------------------------------------------------------------------- GlauxMessageVote

    function test_messageVote_wordLayoutAndTypedDigest() public pure {
        K4Message memory f = K4Message(CHAIN, keccak256("message"), VU, 2, keccak256("slot"));
        bytes memory w = bytes.concat(K4_MESSAGE_VOTE_TH, _w(f.chainId), f.hash, _w(f.vu), _w(f.vi), f.vsh);
        assertEq(w.length, 192);
        bytes32 sh = keccak256(w);
        assertEq(k4MessageVoteHash(f), sh);
        assertEq(GlauxDigest.messageVoteStructHash(f.chainId, f.hash, f.vu, f.vi, f.vsh), sh);
        assertEq(voteStructHash(messageVoteOp(A, f.chainId, f.hash, f.vu), f.vi, f.vsh), sh);
        _assertTypedDigestA(sh);
    }

    // ------------------------------------------------------------------------------------ the blind envelope

    function test_blindAuthorize_isNoReadableType() public pure {
        bytes32[7] memory th = [
            K4_BIRTH_TH,
            K4_CONFIG_TH,
            K4_CONFIG_VOTE_TH,
            K4_RESERVE_VOTE_TH,
            K4_SPEND_VOTE_TH,
            K4_USEROP_VOTE_TH,
            K4_MESSAGE_VOTE_TH
        ];
        for (uint256 i; i < th.length; ++i) {
            assertTrue(th[i] != K4_AUTHORIZE_TH, "a readable typehash equals GlauxAuthorize");
        }
        bytes32 d = keccak256("operation digest");
        assertEq(k4Blind(d), keccak256(bytes.concat(K4_AUTHORIZE_TH, d)));
        // The blind typed digest of a seat vote differs from the typed digest of the readable vote it replaced.
        K4Spend memory f = K4Spend(CHAIN, 7, VU, keccak256("calls"), 1, keccak256("slot"));
        bytes32 readable = k4Typed(DOMAIN_A, k4SpendVoteHash(f));
        assertTrue(k4Typed(DOMAIN_A, k4Blind(voteFor(A, d, f.vi, f.vsh))) != readable, "blind equals readable");
    }
}

/// @notice Kind 4 seats on the state-changing surfaces: CONFIG ops 1 to 3, INIT_RESERVE (op 4) and SPEND, plus the
/// msg.sender binding of the checks contract.
/// @dev Each account is a real clone with an injected anchored state. Seats 0 and 1 are kind 4 unless stated, so every
/// rejection is the verdict on one kind 4 vote and the companion vote stays valid. For INIT_RESERVE the SLH verifier
/// is the binding double of the reserve fixture; its proofs bind the CONFIG digest only, so a change of one curve vote
/// alone decides the verdict. Every rejection is BadAuth with the state word, the PQ root, the balance and the code
/// unchanged, and every group ends with the valid transaction applied as a positive control.
contract GlauxEip712Kind4OperationTest is InitReserveFixture {
    uint256 internal constant CANDIDATE_SK = 0x4b4b;

    // ------------------------------------------------------------------------------------------------ helpers

    function _reject(address account, bytes memory wire) internal {
        AccountSnap memory before = _snap(account);
        _expectRevert(account, 0, wire, errBadAuth());
        _assertUnchanged(account, before);
    }

    /// @notice The kind 4 CurveSig of `sk` on `structHash` under the domain of `account`.
    function _signAt(uint256 sk, address account, bytes32 structHash) internal pure returns (ESig memory) {
        return k4Sig(sk, k4Typed(k4DomainOf(account), structHash));
    }

    function _assertSameSig(ESig memory x, ESig memory y) internal pure {
        assertEq(x.kind, y.kind, "signature kind");
        assertEq(x.r, y.r, "signature r");
        assertEq(x.s, y.s, "signature vs");
    }

    /// @notice A fresh account and a valid block of `op`: REPLACE of slot 2 (n = 4), ADD at slot 3 (n = 3) or REMOVE
    /// of slot 3 (n = 4), voted by the kind 4 seats 0 and 1. The REPLACE and ADD candidate is a kind 4 key.
    function _configCase(uint8 op) internal returns (Acct memory a, ConfigOp memory c) {
        bytes32 seed = keccak256(abi.encode("kind4.config", op));
        bytes32 salt = keccak256(abi.encode("kind4.config.salt", op));
        if (op == 2) {
            a = _account3(seed, 4, 4, 3);
            c = _addOp(a, 0, 1, 4, CANDIDATE_SK, salt);
        } else {
            a = _account4(seed, 4, 4, 3, 1);
            c = op == 1 ? _replaceOp(a, 0, 1, 2, 4, CANDIDATE_SK, salt) : _removeOp(a, 0, 1, salt);
        }
    }

    function _configFields(Acct memory a, ConfigOp memory c, uint8 seat) internal pure returns (K4Config memory) {
        return K4Config(c.updateNonce, c.u.op, c.u.index, c.subject, c.u.newSalt, seat, a.slotHashes[seat]);
    }

    function _applies(Acct memory a, ConfigOp memory c) internal {
        _callOk(a.addr, 0, _configCalldata(c));
        assertEq(_updateNonce(a.addr), c.updateNonce, "control: updateNonce");
        assertEq(_commitmentHigh(a.addr), uint256(c.next.c) >> 64, "control: commitment");
    }

    /// @notice A fresh account (kinds 4, 4, 3, 1) with one old fingerprint at position 0 and epoch 1, and the valid
    /// INIT_RESERVE block voted by seats 0 and 1 that keeps it and adds fresh fingerprints at positions 1, 2 and 3.
    function _reserveCase(bytes32 tag) internal returns (Acct memory a, ReserveOp memory r) {
        bytes32 seed = keccak256(abi.encode("kind4.reserve", tag));
        AccountSpec memory s = CurveModel.defaultSpec(seed, 4, [uint8(4), 4, 3, 1]);
        s.keyIds[1] = 0;
        a = _createAccount(s);
        r = _reserveOp(a, 0, 1, 0x0e, tag);
    }

    function _reserveFields(Acct memory a, ReserveOp memory r, uint8 seat) internal pure returns (K4Reserve memory) {
        return K4Reserve(r.updateNonce, r.oldRoot, r.newEpoch, r.newKeyIds, r.u.newSalt, seat, a.slotHashes[seat]);
    }

    function _reserveApplies(Acct memory a, ReserveOp memory r) internal {
        _callOk(a.addr, 0, ReserveOps.encode(r));
        assertEq(_pqRootStored(a.addr), r.newRoot, "control: PQ root");
        assertEq(_updateNonce(a.addr), r.updateNonce, "control: updateNonce");
        assertEq(_commitmentHigh(a.addr), uint256(r.next.c) >> 64, "control: commitment");
    }

    /// @notice A fresh account (kinds 4, 4, 3, 1) and a valid spend with no call voted by seats 0 and 1.
    function _spendCase(bytes32 tag) internal returns (Acct memory a, SpendOp memory sp) {
        a = _account4(keccak256(abi.encode("kind4.spend", tag)), 4, 4, 3, 1);
        sp = _spendOp(a, 0, 1, CurveOps.noCalls());
    }

    function _spendFields(Acct memory a, SpendOp memory sp, uint8 seat) internal pure returns (K4Spend memory) {
        return K4Spend(sp.chainId, sp.nonce, sp.validUntil, GlauxRef.callsHash(sp.calls), seat, a.slotHashes[seat]);
    }

    function _spendApplies(Acct memory a, SpendOp memory sp) internal {
        _callOk(a.addr, 0, _spendCalldata(sp));
        assertEq(_nonce(a.addr), sp.nonce + 1, "control: spend nonce");
    }

    // ------------------------------------------------------------------------ CONFIG ops 1 to 3: blind envelope

    /// @notice A kind 4 voter that signs GlauxAuthorize(voteFor(account, d_F, i, h)), and a kind 4 candidate that
    /// signs GlauxAuthorize(d_F), are BadAuth for REPLACE, ADD and REMOVE; the readable block then applies.
    function test_config_blindAuthorize_rejected_readableAccepted() public {
        for (uint8 op = 1; op <= 3; ++op) {
            _configBlind(op);
        }
    }

    function _configBlind(uint8 op) internal {
        (Acct memory a, ConfigOp memory c) = _configCase(op);
        bytes memory control = _configCalldata(c);
        ESig memory good0 = c.u.sig0;
        ESig memory good1 = c.u.sig1;
        c.u.sig0 = _signAt(a.sks[0], a.addr, k4Blind(voteFor(a.addr, c.digest, 0, a.slotHashes[0])));
        _reject(a.addr, _configCalldata(c));
        c.u.sig0 = good0;
        c.u.sig1 = _signAt(a.sks[1], a.addr, k4Blind(voteFor(a.addr, c.digest, 1, a.slotHashes[1])));
        _reject(a.addr, _configCalldata(c));
        c.u.sig1 = good1;
        if (op != 3) {
            ESig memory pop = c.u.newSig;
            c.u.newSig = _signAt(CANDIDATE_SK, a.addr, k4Blind(c.digest));
            _reject(a.addr, _configCalldata(c));
            c.u.newSig = pop;
        }
        // The accepted votes are exactly the independent readable GlauxConfigVote signatures.
        _assertSameSig(good0, _signAt(a.sks[0], a.addr, k4ConfigVoteHash(_configFields(a, c, 0))));
        _assertSameSig(good1, _signAt(a.sks[1], a.addr, k4ConfigVoteHash(_configFields(a, c, 1))));
        assertEq(keccak256(_configCalldata(c)), keccak256(control));
        _applies(a, c);
    }

    // ---------------------------------------------------------------------- CONFIG ops 1 to 3: field mutations

    /// @notice Seat 0 signs GlauxConfigVote with exactly one member changed: BadAuth for each member and each op.
    function test_config_singleFieldMutations_badAuth() public {
        for (uint8 op = 1; op <= 3; ++op) {
            (Acct memory a, ConfigOp memory c) = _configCase(op);
            K4Config memory f = _configFields(a, c, 0);
            ESig memory good = c.u.sig0;
            _assertSameSig(good, _signAt(a.sks[0], a.addr, k4ConfigVoteHash(f)));
            for (uint256 m; m < 7; ++m) {
                c.u.sig0 = _signAt(a.sks[0], a.addr, k4ConfigVoteHash(k4MutateConfig(f, m)));
                _reject(a.addr, _configCalldata(c));
            }
            c.u.sig0 = good;
            _applies(a, c);
        }
    }

    // ------------------------------------------------------------------- CONFIG: candidate and voter proofs

    /// @notice REPLACE and ADD: the kind 4 candidate proves possession with the readable GlauxConfig struct only, and
    /// a voter votes with its GlauxConfigVote struct only. GlauxConfigVote or GlauxBirth(c_next, index, subject) as
    /// the candidate proof, and GlauxConfig or GlauxBirth as the vote of seat 0, are BadAuth.
    function test_config_candidateAndVoterProofsNotInterchangeable() public {
        for (uint8 op = 1; op <= 2; ++op) {
            (Acct memory a, ConfigOp memory c) = _configCase(op);
            _candidateRoles(a, c);
        }
    }

    function _candidateRoles(Acct memory a, ConfigOp memory c) internal {
        EUpdate memory u = c.u;
        ESig memory pop = u.newSig;
        ESig memory vote0 = u.sig0;
        bytes32 cNext = c.next.c;
        bytes32 popHash = k4ConfigHash(c.updateNonce, u.op, u.index, c.subject, u.newSalt);
        bytes32[3] memory notPop = [
            k4ConfigVoteHash(K4Config(c.updateNonce, u.op, u.index, c.subject, u.newSalt, u.index, c.subject)),
            k4BirthHash(cNext, u.index, c.subject),
            k4Blind(c.digest)
        ];
        for (uint256 i; i < notPop.length; ++i) {
            u.newSig = _signAt(c.newSk, a.addr, notPop[i]);
            _reject(a.addr, _configCalldata(c));
        }
        u.newSig = pop;
        bytes32[3] memory notVote =
            [popHash, k4BirthHash(cNext, 0, a.slotHashes[0]), k4BirthHash(cNext, u.index, c.subject)];
        for (uint256 i; i < notVote.length; ++i) {
            u.sig0 = _signAt(a.sks[0], a.addr, notVote[i]);
            _reject(a.addr, _configCalldata(c));
        }
        u.sig0 = vote0;
        _assertSameSig(pop, _signAt(c.newSk, a.addr, popHash));
        _applies(a, c);
    }

    // ------------------------------------------------------------------------------- INIT_RESERVE (op 4)

    /// @notice A kind 4 voter that signs GlauxAuthorize(voteFor(account, d_F, i, h)) on INIT_RESERVE is BadAuth; the
    /// readable GlauxReserveConfigVote block then applies.
    function test_initReserve_blindAuthorize_rejected_readableAccepted() public {
        (Acct memory a, ReserveOp memory r) = _reserveCase("blind");
        ESig memory good0 = r.u.sig0;
        ESig memory good1 = r.u.sig1;
        r.u.sig0 = _signAt(a.sks[0], a.addr, k4Blind(voteFor(a.addr, r.digest, 0, a.slotHashes[0])));
        _reject(a.addr, ReserveOps.encode(r));
        r.u.sig0 = good0;
        r.u.sig1 = _signAt(a.sks[1], a.addr, k4Blind(voteFor(a.addr, r.digest, 1, a.slotHashes[1])));
        _reject(a.addr, ReserveOps.encode(r));
        r.u.sig1 = good1;
        _assertSameSig(good0, _signAt(a.sks[0], a.addr, k4ReserveVoteHash(_reserveFields(a, r, 0))));
        _assertSameSig(good1, _signAt(a.sks[1], a.addr, k4ReserveVoteHash(_reserveFields(a, r, 1))));
        _reserveApplies(a, r);
    }

    /// @notice Seat 0 signs GlauxReserveConfigVote with one change: updateNonce, oldPqRoot, newPqEpoch, each of the
    /// four newKeyIds, each swap of two adjacent newKeyIds, newSalt, voterIndex or voterSlotHash. Each is BadAuth, as
    /// is a GlauxConfigVote over the CONFIG fields of the same block.
    function test_initReserve_singleFieldMutations_badAuth() public {
        (Acct memory a, ReserveOp memory r) = _reserveCase("mutations");
        K4Reserve memory f = _reserveFields(a, r, 0);
        ESig memory good = r.u.sig0;
        assertTrue(r.oldRoot != 0, "setup: the old root is not zero");
        for (uint256 i; i < 4; ++i) {
            assertTrue(f.ids[i] != 0, "setup: every new fingerprint is set");
        }
        for (uint256 m; m < 13; ++m) {
            r.u.sig0 = _signAt(a.sks[0], a.addr, k4ReserveVoteHash(k4MutateReserve(f, m)));
            _reject(a.addr, ReserveOps.encode(r));
        }
        K4Config memory cv = K4Config(r.updateNonce, 4, 0, r.newRoot, r.u.newSalt, 0, a.slotHashes[0]);
        r.u.sig0 = _signAt(a.sks[0], a.addr, k4ConfigVoteHash(cv));
        _reject(a.addr, ReserveOps.encode(r));
        r.u.sig0 = good;
        _reserveApplies(a, r);
    }

    // ------------------------------------------------------------------------------------------------- SPEND

    /// @notice A kind 4 voter that signs GlauxAuthorize(voteFor(account, d_F, i, h)) on a spend is BadAuth; the
    /// readable GlauxSpendVote spend then executes.
    function test_spend_blindAuthorize_rejected_readableAccepted() public {
        (Acct memory a, SpendOp memory sp) = _spendCase("blind");
        ESig memory good0 = sp.sig0;
        ESig memory good1 = sp.sig1;
        sp.sig0 = _signAt(a.sks[0], a.addr, k4Blind(voteFor(a.addr, sp.digest, 0, a.slotHashes[0])));
        _reject(a.addr, _spendCalldata(sp));
        sp.sig0 = good0;
        sp.sig1 = _signAt(a.sks[1], a.addr, k4Blind(voteFor(a.addr, sp.digest, 1, a.slotHashes[1])));
        _reject(a.addr, _spendCalldata(sp));
        sp.sig1 = good1;
        _assertSameSig(good0, _signAt(a.sks[0], a.addr, k4SpendVoteHash(_spendFields(a, sp, 0))));
        _assertSameSig(good1, _signAt(a.sks[1], a.addr, k4SpendVoteHash(_spendFields(a, sp, 1))));
        _spendApplies(a, sp);
    }

    /// @notice Seat 0 signs GlauxSpendVote with exactly one member changed: BadAuth for chainId, nonce, validUntil,
    /// callsHash, voterIndex and voterSlotHash.
    function test_spend_singleFieldMutations_badAuth() public {
        (Acct memory a, SpendOp memory sp) = _spendCase("mutations");
        K4Spend memory f = _spendFields(a, sp, 0);
        ESig memory good = sp.sig0;
        for (uint256 m; m < 6; ++m) {
            sp.sig0 = _signAt(a.sks[0], a.addr, k4SpendVoteHash(k4MutateSpend(f, m)));
            _reject(a.addr, _spendCalldata(sp));
        }
        sp.sig0 = good;
        _spendApplies(a, sp);
    }

    /// @notice Two kind 4 voters: a vote under the slot hash or the index of the other seat, and the two valid votes
    /// in swapped positions, are BadAuth.
    function test_spend_crossSlotVotes_badAuth() public {
        (Acct memory a, SpendOp memory sp) = _spendCase("cross slot");
        ESig memory good0 = sp.sig0;
        ESig memory good1 = sp.sig1;
        K4Spend memory f = _spendFields(a, sp, 0);
        f.vsh = a.slotHashes[1];
        sp.sig0 = _signAt(a.sks[0], a.addr, k4SpendVoteHash(f));
        _reject(a.addr, _spendCalldata(sp));
        f.vi = 1;
        sp.sig0 = _signAt(a.sks[0], a.addr, k4SpendVoteHash(f));
        _reject(a.addr, _spendCalldata(sp));
        f = _spendFields(a, sp, 0);
        f.vi = 1;
        sp.sig0 = _signAt(a.sks[0], a.addr, k4SpendVoteHash(f));
        _reject(a.addr, _spendCalldata(sp));
        sp.sig0 = good1;
        sp.sig1 = good0;
        _reject(a.addr, _spendCalldata(sp));
        sp.sig0 = good0;
        sp.sig1 = good1;
        _spendApplies(a, sp);
    }

    /// @notice A kind 4 seat (1) and a kind 3 seat (2): the kind 4 vote under the index and slot hash of the kind 3
    /// seat, the kind 3 vote under those of the kind 4 seat, and the kind 3 key signing the readable typed vote of its
    /// own seat, are BadAuth.
    function test_spend_kind4AndKind3SeatsNotInterchangeable() public {
        Acct memory a = _account4("kind4 and kind3", 4, 4, 3, 1);
        SpendOp memory sp = _spendOp(a, 1, 2, CurveOps.noCalls());
        ESig memory good1 = sp.sig0;
        ESig memory good2 = sp.sig1;
        K4Spend memory f = _spendFields(a, sp, 1);
        f.vi = 2;
        f.vsh = a.slotHashes[2];
        sp.sig0 = _signAt(a.sks[1], a.addr, k4SpendVoteHash(f));
        _reject(a.addr, _spendCalldata(sp));
        sp.sig0 = good1;
        sp.sig1 = CurveSigner.secpRawSig(a.sks[2], voteFor(a.addr, sp.digest, 1, a.slotHashes[1]));
        _reject(a.addr, _spendCalldata(sp));
        bytes32 typed2 = k4Typed(k4DomainOf(a.addr), k4SpendVoteHash(_spendFields(a, sp, 2)));
        sp.sig1 = CurveSigner.secpRawSig(a.sks[2], typed2);
        _reject(a.addr, _spendCalldata(sp));
        sp.sig1 = good2;
        _spendApplies(a, sp);
    }

    /// @notice The readable GlauxSpendVote of seat 0 signed under another verifyingContract, version "2", another
    /// name, a domain with chainId, with no envelope, or under the EIP-191 version 0 envelope: BadAuth.
    function test_spend_wrongDomains_badAuth() public {
        (Acct memory a, SpendOp memory sp) = _spendCase("domains");
        bytes32 sh = k4SpendVoteHash(_spendFields(a, sp, 0));
        bytes32[6] memory wrong = k4WrongEnvelopes(a.addr, sh);
        ESig memory good = sp.sig0;
        for (uint256 i; i < wrong.length; ++i) {
            sp.sig0 = k4Sig(a.sks[0], wrong[i]);
            _reject(a.addr, _spendCalldata(sp));
        }
        sp.sig0 = good;
        _assertSameSig(good, k4Sig(a.sks[0], k4Typed(k4DomainOf(a.addr), sh)));
        _spendApplies(a, sp);
    }

    // ----------------------------------------------------------------------- checks contract: msg.sender custody

    /// @notice GlauxChecks.checkChange builds the kind 4 domain from msg.sender. A REPLACE voted and proven by kind 4
    /// keys under the domain of account A passes when A calls, and is BadAuth when another caller presents the same
    /// bytes with the same state, root and creation hash. The block signed under the domain of that caller passes for
    /// it and is BadAuth for A, at the checks contract and at the account.
    function test_checks_checkChange_msgSenderEntersTheDomain() public {
        Acct memory a = _account4("custody", 4, 4, 3, 1);
        bytes32 salt = keccak256("kind4.custody.salt");
        ConfigOp memory c = _replaceOp(a, 0, 1, 2, 4, CANDIDATE_SK, salt);
        bytes memory reply = _changeReply(c);
        bytes memory callA = _checkChangeCall(a.addr, c.u);
        _checkChangeOk(a.addr, callA, reply);
        _checkChangeBadAuth(K4_FOREIGN, callA);

        Acct memory b = CurveModel.copy(a);
        b.addr = K4_FOREIGN;
        ConfigOp memory cb = CurveOps.replace(b, 0, 1, 2, 4, CANDIDATE_SK, salt, _updateNonce(a.addr));
        bytes memory callB = _checkChangeCall(a.addr, cb.u);
        _checkChangeOk(K4_FOREIGN, callB, reply);
        _checkChangeBadAuth(a.addr, callB);

        _reject(a.addr, _configCalldata(cb));
        _applies(a, c);
    }

    /// @dev checkChange(state, root, creationHash, block) of the account's current state and root.
    function _checkChangeCall(address account, EUpdate memory u) internal view returns (bytes memory) {
        uint256 st = _state(account);
        bytes32 root = _pqRootStored(account);
        bytes32 ch = CurveRef.initHash(IMPL);
        bytes memory body = GlauxEncoder.updateBlock(u);
        return abi.encodeWithSignature("checkChange(uint256,bytes32,bytes32,bytes)", st, root, ch, body);
    }

    /// @dev ChangeReply: updateNonce, op, index, subject, newSalt, the new commitment, and the bytes consumed.
    function _changeReply(ConfigOp memory c) internal pure returns (bytes memory) {
        uint256 consumed = GlauxEncoder.updateBlock(c.u).length;
        bytes memory head = abi.encode(uint256(c.updateNonce), uint256(c.u.op), uint256(c.u.index), c.subject);
        return bytes.concat(head, abi.encode(c.u.newSalt, c.next.c, consumed));
    }

    function _checkChangeOk(address caller, bytes memory data, bytes memory reply) internal {
        vm.prank(caller);
        (bool ok, bytes memory ret) = CHECKS.call(data);
        assertTrue(ok, "checkChange reverted");
        assertEq(ret, reply, "checkChange reply");
    }

    function _checkChangeBadAuth(address caller, bytes memory data) internal {
        vm.prank(caller);
        (bool ok, bytes memory ret) = CHECKS.call(data);
        assertFalse(ok, "checkChange accepted a vote of another domain");
        assertEq(ret, errBadAuth(), "checkChange revert data");
    }
}

/// @notice Kind 4 seats on initialize and on the two validation surfaces, validateUserOp and isValidSignature.
/// @dev Accounts are real births through the entry contract (kinds 4, 4, 3, 1 unless stated). A kind 4 failure in
/// validation never reverts: validateUserOp returns 1 and isValidSignature returns 0xffffffff, with no storage write,
/// no log, no value moved and the slots unchanged. Every group ends with the readable votes accepted.
contract GlauxEip712Kind4ValidationTest is GlauxWrapperKit {
    bytes32 internal constant K4_UOH = keccak256("kind4.userOpHash");
    bytes32 internal constant K4_MSG = keccak256("kind4.message");

    // ------------------------------------------------------------------------------------------------ helpers

    function _born4(uint256 seed) internal returns (BBirth memory) {
        return _born(4, _k(4, 4, 3, 1), seed);
    }

    function _rawSig(uint256 sk, bytes32 m) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 vs) = CurveSigner.secpCompact(sk, m);
        return abi.encodePacked(r, vs);
    }

    /// @notice The kind 4 CurveSig of seat `seat` on `structHash` under the domain of the account.
    function _seatSig(BBirth memory b, uint8 seat, bytes32 structHash) internal pure returns (bytes memory) {
        return _rawSig(b.keys[seat].sk, k4Typed(k4DomainOf(b.acct), structHash));
    }

    /// @notice validUntil || CurveOpening(i0, i1) || s0 || s1.
    function _wire(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(vu, curveOpeningOf(b, i0, i1), s0, s1);
    }

    function _uoFields(BBirth memory b, uint8 seat, uint40 vu) internal pure returns (K4UserOp memory) {
        return K4UserOp(K4_UOH, vu, seat, slotHashOf(b.keys[seat]));
    }

    function _msgFields(BBirth memory b, uint8 seat, uint40 vu) internal view returns (K4Message memory) {
        return K4Message(block.chainid, K4_MSG, vu, seat, slotHashOf(b.keys[seat]));
    }

    /// @notice The vote of `seat` over (`hash`, vu) in one family: 0 GlauxUserOpVote, 1 GlauxMessageVote, 2
    /// GlauxSpendVote with nonce 0 and `hash` as callsHash.
    function _familySig(BBirth memory b, uint8 seat, uint256 family, bytes32 hash, uint40 vu)
        internal
        view
        returns (bytes memory)
    {
        bytes32 h = slotHashOf(b.keys[seat]);
        bytes32 sh;
        if (family == 0) sh = k4UserOpVoteHash(K4UserOp(hash, vu, seat, h));
        else if (family == 1) sh = k4MessageVoteHash(K4Message(block.chainid, hash, vu, seat, h));
        else sh = k4SpendVoteHash(K4Spend(block.chainid, 0, vu, hash, seat, h));
        return _seatSig(b, seat, sh);
    }

    /// @notice The prefix of seats 0 and 1, both voting in `family` over (`hash`, vu).
    function _familyWire(BBirth memory b, uint256 family, bytes32 hash, uint40 vu)
        internal
        view
        returns (bytes memory)
    {
        return _wire(b, 0, 1, vu, _familySig(b, 0, family, hash, vu), _familySig(b, 1, family, hash, vu));
    }

    /// @notice validateUserOp from the EntryPoint returns 1, writes nothing, emits nothing and pays nothing.
    function _userOpRejected(BBirth memory b, bytes memory sig) internal {
        uint256[4] memory before = snapshotSlots(b.acct);
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), K4_UOH, 0);
        assertEq(r.vd, 1, "validateUserOp: SIG_VALIDATION_FAILED expected");
        assertSlotsUnchanged(b.acct, before);
        assertEq(countWrites(r.diff, b.acct, false), 0, "validateUserOp: storage write kept");
        assertNoLogsFrom(r.logs, b.acct);
        _assertNotPaid(r, b.acct);
    }

    function _userOpAccepted(BBirth memory b, bytes memory sig, uint40 vu) internal {
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), K4_UOH, 0);
        assertEq(r.vd, _vd(vu), "validateUserOp: validation data of the readable votes");
    }

    function _rawValidate(BBirth memory b, bytes memory sig) internal returns (bool ok, bytes memory ret) {
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), sig);
        vm.prank(ENTRYPOINT);
        (ok, ret) = b.acct.call(abi.encodeCall(IGlauxAccount.validateUserOp, (op, K4_UOH, 0)));
    }

    function _raw1271(BBirth memory b, bytes memory sig) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = b.acct.call(abi.encodeCall(IGlauxAccount.isValidSignature, (K4_MSG, sig)));
    }

    // --------------------------------------------------------------------------------------------- initialize

    /// @notice A kind 4 birth seat that signs GlauxAuthorize(d_birth), or the readable GlauxBirth struct under the
    /// domain of another contract, is BadAuth and leaves the clone uninitialized; the readable GlauxBirth birth then
    /// succeeds.
    function test_initialize_blindAuthorize_badAuth_readableBirthAccepted() public {
        BBirth memory b = makeBirth(4, _k(1, 2, 3, 4), 0x4b10);
        createClone(b.c);
        bytes memory good = b.proofs[3];
        bytes32 sh = k4BirthHash(b.c, 3, b.h.slotHashes[3]);
        bytes32 dBirth = birthDigest(b.c, 3, b.h.slotHashes[3]);
        bytes32[3] memory wrong = [
            k4Typed(k4DomainOf(b.acct), k4Blind(dBirth)),
            k4Typed(k4DomainOf(ENTRY_ADDR), sh),
            k4Typed(k4DomainOf(IMPL_ADDR), sh)
        ];
        for (uint256 i; i < wrong.length; ++i) {
            b.proofs[3] = curveProof(b.keys[3], _rawSig(b.keys[3].sk, wrong[i]));
            _initRejected(b, initCalldata(rebuildSegment(b)));
        }
        b.proofs[3] = good;
        assertEq(good, curveProof(b.keys[3], _rawSig(b.keys[3].sk, k4Typed(k4DomainOf(b.acct), sh))));
        callOkValue(b.acct, 0, initCalldata(rebuildSegment(b)));
        assertEq(stateOf(b.acct), birthWord(b.c), "control: born state word");
    }

    function _initRejected(BBirth memory b, bytes memory data) internal {
        uint256[4] memory before = snapshotSlots(b.acct);
        expectRevertExactKeepsBalances(b.acct, 0, data, errBadAuth());
        assertSlotsUnchanged(b.acct, before);
        assertEq(stateOf(b.acct), 0, "a rejected birth wrote the state word");
    }

    // ------------------------------------------------------------------------------------------ validateUserOp

    /// @notice A kind 4 seat that signs GlauxAuthorize(voteFor(account, d_F, i, h)) on a userOp: validateUserOp
    /// returns 1, without reverting; the readable GlauxUserOpVote prefix returns the validation data.
    function test_userOp_blindAuthorize_returnsOne_readableAccepted() public {
        BBirth memory b = _born4(0x4b01);
        uint40 vu = _vu();
        VoteOp memory t = userOpVote(b.acct, K4_UOH, vu);
        bytes memory good0 = _seatSig(b, 0, k4UserOpVoteHash(_uoFields(b, 0, vu)));
        bytes memory good1 = _seatSig(b, 1, k4UserOpVoteHash(_uoFields(b, 1, vu)));
        assertEq(good0, signVote(b, 0, t), "setup: independent and kit votes differ");
        bytes memory blind0 = _seatSig(b, 0, k4Blind(voteFor(b.acct, t.digest, 0, slotHashOf(b.keys[0]))));
        bytes memory blind1 = _seatSig(b, 1, k4Blind(voteFor(b.acct, t.digest, 1, slotHashOf(b.keys[1]))));
        _userOpRejected(b, _wire(b, 0, 1, vu, blind0, good1));
        _userOpRejected(b, _wire(b, 0, 1, vu, good0, blind1));
        _userOpRejected(b, _wire(b, 0, 1, vu, blind0, blind1));
        _userOpAccepted(b, _wire(b, 0, 1, vu, good0, good1), vu);
    }

    /// @notice Seat 0 signs GlauxUserOpVote with one member changed: userOpHash, validUntil, voterIndex or
    /// voterSlotHash. validateUserOp returns 1 each time.
    function test_userOp_singleFieldMutations_returnOne() public {
        BBirth memory b = _born4(0x4b02);
        uint40 vu = _vu();
        K4UserOp memory f = _uoFields(b, 0, vu);
        bytes memory good1 = _seatSig(b, 1, k4UserOpVoteHash(_uoFields(b, 1, vu)));
        for (uint256 m; m < 4; ++m) {
            bytes memory s0 = _seatSig(b, 0, k4UserOpVoteHash(k4MutateUserOp(f, m)));
            _userOpRejected(b, _wire(b, 0, 1, vu, s0, good1));
        }
        _userOpAccepted(b, _wire(b, 0, 1, vu, _seatSig(b, 0, k4UserOpVoteHash(f)), good1), vu);
    }

    // ---------------------------------------------------------------------------------------- isValidSignature

    /// @notice A kind 4 seat that signs GlauxAuthorize(voteFor(account, d_F, i, h)) on a message: isValidSignature
    /// returns 0xffffffff, without reverting; the readable GlauxMessageVote prefix returns the magic value.
    function test_message_blindAuthorize_returnsInvalid_readableAccepted() public {
        BBirth memory b = _born4(0x4b03);
        uint40 vu = _vu();
        VoteOp memory t = messageVote(b.acct, block.chainid, K4_MSG, vu);
        bytes memory good0 = _seatSig(b, 0, k4MessageVoteHash(_msgFields(b, 0, vu)));
        bytes memory good1 = _seatSig(b, 1, k4MessageVoteHash(_msgFields(b, 1, vu)));
        assertEq(good0, signVote(b, 0, t), "setup: independent and kit votes differ");
        bytes memory blind0 = _seatSig(b, 0, k4Blind(voteFor(b.acct, t.digest, 0, slotHashOf(b.keys[0]))));
        bytes memory blind1 = _seatSig(b, 1, k4Blind(voteFor(b.acct, t.digest, 1, slotHashOf(b.keys[1]))));
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, blind0, good1), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, good0, blind1), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, blind0, blind1), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, good0, good1), W_MAGIC_OK);
    }

    /// @notice Seat 0 signs GlauxMessageVote with one member changed: chainId, hash, validUntil, voterIndex or
    /// voterSlotHash. isValidSignature returns 0xffffffff each time.
    function test_message_singleFieldMutations_returnInvalid() public {
        BBirth memory b = _born4(0x4b04);
        uint40 vu = _vu();
        K4Message memory f = _msgFields(b, 0, vu);
        bytes memory good1 = _seatSig(b, 1, k4MessageVoteHash(_msgFields(b, 1, vu)));
        for (uint256 m; m < 5; ++m) {
            bytes memory s0 = _seatSig(b, 0, k4MessageVoteHash(k4MutateMessage(f, m)));
            _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, s0, good1), W_MAGIC_NO);
        }
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, _seatSig(b, 0, k4MessageVoteHash(f)), good1), W_MAGIC_OK);
    }

    /// @notice Two kind 4 seats (0, 1) and a kind 4 seat with a kind 3 seat (1, 2): a vote under the index or slot
    /// hash of the other seat, and two valid votes in swapped positions, return 0xffffffff.
    function test_message_crossSlotVotes_returnInvalid() public {
        BBirth memory b = _born4(0x4b05);
        uint40 vu = _vu();
        VoteOp memory t = messageVote(b.acct, block.chainid, K4_MSG, vu);
        bytes memory good0 = signVote(b, 0, t);
        bytes memory good1 = signVote(b, 1, t);
        bytes memory good2 = signVote(b, 2, t);
        K4Message memory f = _msgFields(b, 0, vu);
        f.vsh = slotHashOf(b.keys[1]);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, _seatSig(b, 0, k4MessageVoteHash(f)), good1), W_MAGIC_NO);
        f.vi = 1;
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, _seatSig(b, 0, k4MessageVoteHash(f)), good1), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, good1, good0), W_MAGIC_NO);
        // Kind 4 seat 1 under the index and slot hash of kind 3 seat 2.
        f = _msgFields(b, 1, vu);
        f.vi = 2;
        f.vsh = slotHashOf(b.keys[2]);
        _expect1271(b.acct, K4_MSG, _wire(b, 1, 2, vu, _seatSig(b, 1, k4MessageVoteHash(f)), good2), W_MAGIC_NO);
        // Kind 3 seat 2 under the index and slot hash of kind 4 seat 1.
        bytes memory k3 = _rawSig(b.keys[2].sk, voteFor(b.acct, t.digest, 1, slotHashOf(b.keys[1])));
        _expect1271(b.acct, K4_MSG, _wire(b, 1, 2, vu, good1, k3), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _wire(b, 1, 2, vu, good1, good2), W_MAGIC_OK);
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, good0, good1), W_MAGIC_OK);
    }

    /// @notice The readable GlauxMessageVote of seat 0 signed under another verifyingContract, version "2", another
    /// name, a domain with chainId, with no envelope, or under the EIP-191 version 0 envelope: 0xffffffff.
    function test_message_wrongDomains_returnInvalid() public {
        BBirth memory b = _born4(0x4b08);
        uint40 vu = _vu();
        bytes32 sh = k4MessageVoteHash(_msgFields(b, 0, vu));
        bytes memory good1 = _seatSig(b, 1, k4MessageVoteHash(_msgFields(b, 1, vu)));
        bytes32[6] memory wrong = k4WrongEnvelopes(b.acct, sh);
        for (uint256 i; i < wrong.length; ++i) {
            bytes memory s0 = _rawSig(b.keys[0].sk, wrong[i]);
            _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, s0, good1), W_MAGIC_NO);
        }
        _expect1271(b.acct, K4_MSG, _wire(b, 0, 1, vu, _seatSig(b, 0, sh), good1), W_MAGIC_OK);
    }

    // --------------------------------------------------------------------------------------- cross-family votes

    /// @notice GlauxMessageVote and GlauxSpendVote presented to validateUserOp return 1; GlauxUserOpVote and
    /// GlauxSpendVote presented to isValidSignature return 0xffffffff. Each family is accepted on its own surface.
    function test_crossFamily_votesRejected() public {
        BBirth memory b = _born4(0x4b06);
        uint40 vu = _vu();
        _userOpRejected(b, _familyWire(b, 1, K4_UOH, vu));
        _userOpRejected(b, _familyWire(b, 2, K4_UOH, vu));
        _expect1271(b.acct, K4_MSG, _familyWire(b, 0, K4_MSG, vu), W_MAGIC_NO);
        _expect1271(b.acct, K4_MSG, _familyWire(b, 2, K4_MSG, vu), W_MAGIC_NO);
        _userOpAccepted(b, _familyWire(b, 0, K4_UOH, vu), vu);
        _expect1271(b.acct, K4_MSG, _familyWire(b, 1, K4_MSG, vu), W_MAGIC_OK);
    }

    // -------------------------------------------------------------------------------- non-revert semantics

    /// @notice A wrong readable struct and a blind GlauxAuthorize vote, on both validation surfaces: the call
    /// succeeds, validateUserOp returns exactly 1 and isValidSignature exactly 0xffffffff, and the account keeps its
    /// state word, root, module slots and balance.
    function test_validationFailures_neverRevert_stateUntouched() public {
        BBirth memory b = _born4(0x4b07);
        uint40 vu = _vu();
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 balance = b.acct.balance;
        bytes32 h0 = slotHashOf(b.keys[0]);
        _assertNoRevertValidate(b, vu, h0);
        _assertNoRevert1271(b, vu, h0);
        assertSlotsUnchanged(b.acct, before);
        assertEq(b.acct.balance, balance, "balance changed");
        assertEq(stateOf(b.acct), birthWord(b.c), "state word changed");
    }

    function _assertNoRevertValidate(BBirth memory b, uint40 vu, bytes32 h0) private {
        bytes32 uoDigest = userOpVote(b.acct, K4_UOH, vu).digest;
        bytes memory blind0 = _seatSig(b, 0, k4Blind(voteFor(b.acct, uoDigest, 0, h0)));
        bytes memory good1 = _familySig(b, 1, 0, K4_UOH, vu);
        bytes[2] memory uoSigs = [_familyWire(b, 1, K4_UOH, vu), _wire(b, 0, 1, vu, blind0, good1)];
        for (uint256 i; i < 2; ++i) {
            (bool ok, bytes memory ret) = _rawValidate(b, uoSigs[i]);
            assertTrue(ok, "validateUserOp reverted on a kind 4 failure");
            assertEq(ret, abi.encode(uint256(1)), "validateUserOp result");
            _userOpRejected(b, uoSigs[i]);
        }
    }

    function _assertNoRevert1271(BBirth memory b, uint40 vu, bytes32 h0) private {
        bytes32 msgDigest = messageVote(b.acct, block.chainid, K4_MSG, vu).digest;
        bytes memory blind0 = _seatSig(b, 0, k4Blind(voteFor(b.acct, msgDigest, 0, h0)));
        bytes memory good1 = _familySig(b, 1, 1, K4_MSG, vu);
        bytes[2] memory msgSigs = [_familyWire(b, 0, K4_MSG, vu), _wire(b, 0, 1, vu, blind0, good1)];
        for (uint256 i; i < 2; ++i) {
            (bool ok, bytes memory ret) = _raw1271(b, msgSigs[i]);
            assertTrue(ok, "isValidSignature reverted on a kind 4 failure");
            assertEq(ret, abi.encode(W_MAGIC_NO), "isValidSignature result");
            _expect1271(b.acct, K4_MSG, msgSigs[i], W_MAGIC_NO);
        }
    }
}
