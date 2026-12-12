// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    PQ_SCHEME_SLOT,
    PQ_SCHEME_HASH_SLOT,
    INIT_POLICY_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    EPOCH_MAX,
    MODE_PQ,
    LOCK,
    ROTATED,
    UPGRADED,
    ANCHORED,
    RESERVED_BITS,
    BadState,
    Overflow
} from "./GlauxConstants.sol";

/// @notice State-word operations and access to the two base account slots.
library GlauxState {
    struct Decoded {
        uint256 nonce;
        uint256 updateNonce;
        bool modePq;
        bool lock;
        bool rotated;
        bool upgraded;
        bool anchored;
        uint256 reserved;
        uint256 commitmentHigh;
    }

    function nonceOf(uint256 st) internal pure returns (uint256) {
        return st & NONCE_MAX;
    }

    function updateNonceOf(uint256 st) internal pure returns (uint256) {
        return (st >> 40) & UPDATE_NONCE_MAX;
    }

    function bumpNonce(uint256 st) internal pure returns (uint256) {
        if (nonceOf(st) == NONCE_MAX) revert Overflow();
        return st + 1;
    }

    function bumpUpdateNonce(uint256 st) internal pure returns (uint256) {
        if (updateNonceOf(st) == UPDATE_NONCE_MAX) revert Overflow();
        return st + (1 << 40);
    }

    function bumpEpoch(uint32 e) internal pure returns (uint32) {
        if (e == EPOCH_MAX) revert Overflow();
        return e + 1;
    }

    function requireAnchored(uint256 st) internal pure {
        if (st & ANCHORED == 0) revert BadState();
    }

    function requireClear(uint256 st, uint256 mask) internal pure {
        if (st & mask != 0) revert BadState();
    }

    function loadState() internal view returns (uint256 st) {
        uint256 slot = STATE_SLOT;
        assembly ("memory-safe") {
            st := sload(slot)
        }
    }

    function storeState(uint256 st) internal {
        uint256 slot = STATE_SLOT;
        assembly ("memory-safe") {
            sstore(slot, st)
        }
    }

    function loadPqRoot() internal view returns (bytes32 root) {
        uint256 slot = PQ_ROOT_SLOT;
        assembly ("memory-safe") {
            root := sload(slot)
        }
    }

    function storePqRoot(bytes32 root) internal {
        uint256 slot = PQ_ROOT_SLOT;
        assembly ("memory-safe") {
            sstore(slot, root)
        }
    }

    /// @dev Decodes all fields without asserting that the state is reachable.
    function decodeState(uint256 st) internal pure returns (Decoded memory d) {
        d.nonce = nonceOf(st);
        d.updateNonce = updateNonceOf(st);
        d.modePq = st & MODE_PQ != 0;
        d.lock = st & LOCK != 0;
        d.rotated = st & ROTATED != 0;
        d.upgraded = st & UPGRADED != 0;
        d.anchored = st & ANCHORED != 0;
        d.reserved = (st & RESERVED_BITS) >> 61;
        d.commitmentHigh = st >> 64;
    }

    function packModule(address module, uint32 moduleEpoch) internal pure returns (uint256) {
        return uint256(uint160(module)) | (uint256(moduleEpoch) << 160);
    }

    function loadModuleWord() internal view returns (uint256 word) {
        uint256 slot = MODULE_SLOT;
        assembly ("memory-safe") {
            word := sload(slot)
        }
    }

    function loadWord(uint256 slot) internal view returns (bytes32 word) {
        assembly ("memory-safe") { word := sload(slot) }
    }

    function preservePqScheme() internal {
        uint256 q = PQ_SCHEME_SLOT;
        uint256 h = PQ_SCHEME_HASH_SLOT;
        uint256 word = loadModuleWord();
        bytes32 codeHash = loadWord(MODULE_HASH_SLOT);
        assembly ("memory-safe") {
            sstore(q, word)
            sstore(h, codeHash)
        }
    }

    function admissible(address target, bytes32 expected) internal view returns (bool) {
        if (target == address(0) || target.code.length == 0 || target.codehash != expected) return false;
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
        return prefix != 0xef0100;
    }

    function unpackModule(uint256 word) internal pure returns (address module, uint32 moduleEpoch) {
        return (address(uint160(word)), uint32(word >> 160));
    }

    /// @dev The two module slots, always written together (spec §5.4).
    function storeModule(address module, uint32 moduleEpoch, bytes32 moduleCodeHash) internal {
        uint256 slot = MODULE_SLOT;
        uint256 hashSlot = MODULE_HASH_SLOT;
        uint256 word = packModule(module, moduleEpoch);
        assembly ("memory-safe") {
            sstore(slot, word)
            sstore(hashSlot, moduleCodeHash)
        }
    }

    /// @dev Spec §6.5: no module with no hash, or a module with a hash other than zero and other than the hash of
    /// empty code. Publication of the module is not required.
    function validModulePair(address module, bytes32 moduleCodeHash) internal pure returns (bool) {
        if (module == address(0)) return moduleCodeHash == bytes32(0);
        return moduleCodeHash != bytes32(0) && moduleCodeHash != keccak256("");
    }

    function validModuleTriple(address module, bytes32 codeHash, bytes32 initPolicyHash) internal pure returns (bool) {
        return validModulePair(module, codeHash) && (module != address(0) || initPolicyHash == bytes32(0));
    }

    function storeModulePolicy(address module, uint32 epoch, bytes32 codeHash, bytes32 initPolicyHash) internal {
        storeModule(module, epoch, codeHash);
        uint256 slot = INIT_POLICY_SLOT;
        assembly ("memory-safe") { sstore(slot, initPolicyHash) }
    }
}
