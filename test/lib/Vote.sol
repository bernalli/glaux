// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {EOpening, GlauxRef} from "./GlauxEncoder.sol";

bytes32 constant VOTE_TYPEHASH = keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");

// ---------------------------------------------------------------------------- readable EIP-712 votes (kind 4)
//
// Kinds 1 to 3 sign vote_A(d_F, i, h), which binds the operation through its wrapped digest d_F. Kind 4 signs
// keccak256(0x1901 || domainSeparator(account) || structHash), where structHash is a flat struct carrying the readable
// fields of the operation followed by uint8 voterIndex and bytes32 voterSlotHash. Every family below ends in those two
// fields, so a vote struct hash is keccak256(voteBody || abi.encode(uint8 i, h)) with voteBody = abi.encode(TYPEHASH,
// fields...).

bytes32 constant SPEND_TYPEHASH_V =
    keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
bytes32 constant USEROP_TYPEHASH_V = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
bytes32 constant MESSAGE_TYPEHASH_V = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
bytes32 constant CONFIG_TYPEHASH_V =
    keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");

bytes32 constant CONFIG_VOTE_TYPEHASH = 0x308c1621ac6540424bbe0556029e17580e7a5f79d7b14db51c7a46135b7b1124;
bytes32 constant RESERVE_CONFIG_VOTE_TYPEHASH = 0x82f8d2031ba97f8480e5af73ca9ea65f12ecc3e63de16a7afd24079b1e35feec;
bytes32 constant SPEND_VOTE_TYPEHASH = 0xbe80396576c65f0a937fdfdac0e06170da3e306fc77396d31d3e1d0f062d9d7d;
bytes32 constant USEROP_VOTE_TYPEHASH = 0xdf352cc7244650c110b9fe21b48637320f5a54d1541285ff930496f5e246793e;
bytes32 constant MESSAGE_VOTE_TYPEHASH = 0xbb91af2333443f3569fc28555ab5ca159836087bd70251b24d74dce3cd4f406e;

bytes32 constant EIP712_DOMAIN_TYPEHASH_V =
    keccak256("EIP712Domain(string name,string version,address verifyingContract)");

/// @dev An operation as a curve voter sees it. `digest` is the wrapped operation digest d_F that kinds 1 to 3 vote on;
/// `voteBody` is abi.encode(VOTE_TYPEHASH_F, fields of F), the readable prefix of the kind 4 vote struct.
struct VoteOp {
    bytes32 digest;
    bytes voteBody;
}

function voteFor(address account, bytes32 base, uint8 index, bytes32 slotHash) pure returns (bytes32) {
    return GlauxDigest.wrapFor(account, keccak256(abi.encode(VOTE_TYPEHASH, base, index, slotHash)));
}

function openingVote(address account, bytes32 base, EOpening memory opening, uint256 position) pure returns (bytes32) {
    if (position == 0) return voteFor(account, base, opening.i0, GlauxRef.slotHash(opening.kind0, opening.key0));
    require(position == 1);
    return voteFor(account, base, opening.i1, GlauxRef.slotHash(opening.kind1, opening.key1));
}

/// @notice EIP712Domain("Glaux", "1", account), without chainId.
function eip712Domain(address account) pure returns (bytes32) {
    return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH_V, keccak256("Glaux"), keccak256("1"), account));
}

/// @notice keccak256(0x1901 || domainSeparator(account) || structHash): the message a kind 4 key signs.
function typedDigest(address account, bytes32 structHash) pure returns (bytes32) {
    return keccak256(abi.encodePacked(hex"1901", eip712Domain(account), structHash));
}

/// @notice SPEND: d_F = wrap(account, GlauxSpend(...)); kind 4 body = (SPEND_VOTE_TYPEHASH, chainId, nonce,
/// validUntil, callsHash).
function spendVoteOp(address account, uint256 chainId, uint64 nonce, uint40 validUntil, bytes32 callsHash)
    pure
    returns (VoteOp memory t)
{
    t.digest = GlauxDigest.wrapFor(
        account, keccak256(abi.encode(SPEND_TYPEHASH_V, chainId, nonce, validUntil, callsHash))
    );
    t.voteBody = abi.encode(SPEND_VOTE_TYPEHASH, chainId, nonce, validUntil, callsHash);
}

/// @notice USEROP: d_F = wrap(account, GlauxUserOp(...)); kind 4 body = (USEROP_VOTE_TYPEHASH, userOpHash,
/// validUntil).
function userOpVoteOp(address account, bytes32 userOpHash, uint40 validUntil) pure returns (VoteOp memory t) {
    t.digest = GlauxDigest.wrapFor(account, keccak256(abi.encode(USEROP_TYPEHASH_V, userOpHash, validUntil)));
    t.voteBody = abi.encode(USEROP_VOTE_TYPEHASH, userOpHash, validUntil);
}

/// @notice MESSAGE: d_F = wrap(account, GlauxMessage(...)); kind 4 body = (MESSAGE_VOTE_TYPEHASH, chainId, hash,
/// validUntil).
function messageVoteOp(address account, uint256 chainId, bytes32 hash, uint40 validUntil)
    pure
    returns (VoteOp memory t)
{
    t.digest = GlauxDigest.wrapFor(account, keccak256(abi.encode(MESSAGE_TYPEHASH_V, chainId, hash, validUntil)));
    t.voteBody = abi.encode(MESSAGE_VOTE_TYPEHASH, chainId, hash, validUntil);
}

/// @notice CONFIG ops 1 to 3: d_F = wrap(account, GlauxConfig(...)); kind 4 body = (CONFIG_VOTE_TYPEHASH,
/// updateNonce, op, index, subject, newSalt).
function configVoteOp(address account, uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
    pure
    returns (VoteOp memory t)
{
    t.digest = GlauxDigest.wrapFor(
        account, keccak256(abi.encode(CONFIG_TYPEHASH_V, updateNonce, op, index, subject, newSalt))
    );
    t.voteBody = configVoteBody(updateNonce, op, index, subject, newSalt);
}

/// @notice abi.encode(CONFIG_VOTE_TYPEHASH, updateNonce, op, index, subject, newSalt).
function configVoteBody(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
    pure
    returns (bytes memory)
{
    return abi.encode(CONFIG_VOTE_TYPEHASH, updateNonce, op, index, subject, newSalt);
}

/// @notice INIT_RESERVE (op 4): d_F = wrap(account, GlauxConfig(updateNonce, 4, index, newPqRoot, newSalt)); kind 4
/// body = (RESERVE_CONFIG_VOTE_TYPEHASH, updateNonce, oldPqRoot, newPqEpoch, keccak256(ids[0] || ... || ids[3]),
/// newSalt).
function reserveVoteOp(
    address account,
    uint16 updateNonce,
    uint8 index,
    bytes32 newPqRoot,
    bytes32 newSalt,
    bytes32 oldPqRoot,
    uint32 newPqEpoch,
    bytes32[4] memory ids
) pure returns (VoteOp memory t) {
    t = configVoteOp(account, updateNonce, 4, index, newPqRoot, newSalt);
    t.voteBody = reserveVoteBody(updateNonce, oldPqRoot, newPqEpoch, ids, newSalt);
}

/// @notice abi.encode(RESERVE_CONFIG_VOTE_TYPEHASH, updateNonce, oldPqRoot, newPqEpoch, keccak256(ids[0] || ... ||
/// ids[3]), newSalt).
function reserveVoteBody(
    uint16 updateNonce,
    bytes32 oldPqRoot,
    uint32 newPqEpoch,
    bytes32[4] memory ids,
    bytes32 newSalt
) pure returns (bytes memory) {
    bytes32 idsHash = keccak256(abi.encodePacked(ids[0], ids[1], ids[2], ids[3]));
    return abi.encode(RESERVE_CONFIG_VOTE_TYPEHASH, updateNonce, oldPqRoot, newPqEpoch, idsHash, newSalt);
}

/// @notice keccak256(voteBody || abi.encode(uint8 voterIndex, voterSlotHash)): the kind 4 vote struct hash.
function voteStructHash(VoteOp memory t, uint8 index, bytes32 slotHash) pure returns (bytes32) {
    return keccak256(bytes.concat(t.voteBody, abi.encode(index, slotHash)));
}

/// @notice The vote struct hash of the seat at `position` (0 or 1) of `opening`.
function openingVoteStructHash(VoteOp memory t, EOpening memory opening, uint256 position) pure returns (bytes32) {
    if (position == 0) return voteStructHash(t, opening.i0, GlauxRef.slotHash(opening.kind0, opening.key0));
    require(position == 1);
    return voteStructHash(t, opening.i1, GlauxRef.slotHash(opening.kind1, opening.key1));
}
