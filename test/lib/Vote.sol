// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {EOpening, GlauxRef} from "./GlauxEncoder.sol";

bytes32 constant VOTE_TYPEHASH = keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");

function voteFor(address account, bytes32 base, uint8 index, bytes32 slotHash) pure returns (bytes32) {
    return GlauxDigest.wrapFor(account, keccak256(abi.encode(VOTE_TYPEHASH, base, index, slotHash)));
}

function openingVote(address account, bytes32 base, EOpening memory opening, uint256 position) pure returns (bytes32) {
    if (position == 0) return voteFor(account, base, opening.i0, GlauxRef.slotHash(opening.kind0, opening.key0));
    require(position == 1);
    return voteFor(account, base, opening.i1, GlauxRef.slotHash(opening.kind1, opening.key1));
}
