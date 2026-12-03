// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {TAG_C, TAG_X, TAG_PQ, NICK, ROTATED, LOW64, BadConfig, BadEncoding} from "./GlauxConstants.sol";

/// @notice Configuration commitments and deterministic account addresses.
library GlauxCommit {
    /// @dev Hashes the supplied material; the codec validates kind and key length separately.
    function slotHash(uint8 kind, bytes calldata key) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(kind, key));
    }

    function keyId(bytes32 pk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pk));
    }

    /// @dev The all-zero vector has root zero for any epoch. Epoch grammar belongs to the codec.
    function pqRoot(uint32 epoch, bytes32[4] memory ids) internal pure returns (bytes32) {
        if ((ids[0] | ids[1] | ids[2] | ids[3]) == bytes32(0)) return bytes32(0);
        return keccak256(abi.encodePacked(TAG_PQ, epoch, ids[0], ids[1], ids[2], ids[3]));
    }

    /// @dev Root equality where a zero root is allowed: publish, update blocks, the old opening of INIT_RESERVE.
    /// A certificate uses requirePqRoot even when it opens a HashOpening.
    function requireHashRoot(bytes32 opened, bytes32 current) internal pure {
        if (opened != current) revert BadConfig();
    }

    /// @dev PQ authority (PQ spend, PQ module, MIGRA, every certificate): matching, nonzero full root.
    function requirePqRoot(bytes32 opened, bytes32 current) internal pure {
        if (opened == bytes32(0) || opened != current) revert BadConfig();
    }

    function commitX(bytes32 root, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(TAG_X, root, salt));
    }

    /// @dev Only the first n entries participate; n must be 3 or 4.
    function commitC(uint8 n, bytes32[4] memory hashes, bytes32 x) internal pure returns (bytes32) {
        if (n == 3) return keccak256(abi.encodePacked(TAG_C, n, hashes[0], hashes[1], hashes[2], x));
        if (n != 4) revert BadEncoding();
        return keccak256(abi.encodePacked(TAG_C, n, hashes[0], hashes[1], hashes[2], hashes[3], x));
    }

    function create2Address(bytes32 c, bytes32 creationHash) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, c, creationHash)))));
    }

    /// @dev Checks the caller's account address before rotation, or its stored high commitment afterwards.
    function checkCommitment(uint256 st, bytes32 c, bytes32 creationHash) internal view {
        if (st & ROTATED != 0) {
            if ((uint256(c) ^ st) >> 64 != 0) revert BadConfig();
        } else if (create2Address(c, creationHash) != address(this)) {
            revert BadConfig();
        }
    }

    /// @dev Spec §6.2. The account performing the check supplies its own address through CALLER.
    function checkCommitmentFor(address account, uint256 st, bytes32 c, bytes32 creationHash) internal pure {
        if (st & ROTATED != 0) {
            if ((uint256(c) ^ st) >> 64 != 0) revert BadConfig();
        } else if (create2Address(c, creationHash) != account) {
            revert BadConfig();
        }
    }

    function withCommitment(uint256 st, bytes32 c) internal pure returns (uint256) {
        return (st & LOW64) | ROTATED | (uint256(c) & ~LOW64);
    }

    /// @dev 62-byte creation code for the 52-byte clone runtime with an empty-calldata receive path.
    function cloneInitCode(address impl) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3d603480600a3d3981f3",
            hex"3615603257",
            hex"363d3d373d3d3d363d73",
            impl,
            hex"5af43d82803e903d91603057fd5bf3",
            hex"5b00"
        );
    }

    function initHash(address impl) internal pure returns (bytes32) {
        return keccak256(cloneInitCode(impl));
    }
}
