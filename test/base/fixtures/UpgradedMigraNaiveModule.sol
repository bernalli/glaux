// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Mutant of the module qualifier: the literal reading of spec §7.8 in the code of an update module. On
/// SEL_MIGRA the module itself commits MODE_PQ, the root left by the leading certificates and the module pair with
/// epoch 1 (or the zero pair) to MODULE_SLOT and MODULE_HASH_SLOT, and emits Migrated.
/// @dev Spec §8.1 point 4(a) fixes what an update module does instead: it never writes MODULE_SLOT or
/// MODULE_HASH_SLOT, it keeps the epoch of the update module, and it installs the signed pair in PQ_SCHEME_SLOT and
/// PQ_SCHEME_HASH_SLOT. This fixture breaks the three obligations at once: it writes the destination slots, lowers
/// the epoch of the update module to 1 (or to 0 with the zero pair) and never writes the PQ scheme slots. The
/// qualifier must reject it; it is never installed as a candidate module.
/// It checks no signature and parses nothing: the values to commit are immutables computed by the test.
/// `moduleWord` is the whole word for MODULE_SLOT: (module, 1) or zero under §7.8.
/// A selector other than SEL_MIGRA returns empty without writing. `rewrite` makes every call store the three
/// immutables in the three slots and nothing else: with the values the slots already hold, it is the case of a
/// net-equal write.
contract UpgradedMigraNaiveModule {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 private constant MODE_PQ = 1 << 56;
    bytes4 private constant SEL_MIGRA = bytes4(keccak256("glaux.migra"));

    event Migrated(address module, bytes32 moduleCodeHash);

    bool private immutable WRITE_ROOT;
    bytes32 private immutable NEW_ROOT;
    uint256 private immutable MODULE_WORD;
    bytes32 private immutable NEW_HASH;
    bool private immutable REWRITE;

    constructor(bool writeRoot, bytes32 newRoot, uint256 moduleWord, bytes32 newHash, bool rewrite) {
        WRITE_ROOT = writeRoot;
        NEW_ROOT = newRoot;
        MODULE_WORD = moduleWord;
        NEW_HASH = newHash;
        REWRITE = rewrite;
    }

    fallback(bytes calldata input) external payable returns (bytes memory output) {
        uint256 rootSlot = PQ_ROOT_SLOT;
        uint256 moduleSlot = MODULE_SLOT;
        uint256 hashSlot = MODULE_HASH_SLOT;
        bytes32 root = NEW_ROOT;
        uint256 moduleWord = MODULE_WORD;
        bytes32 hash = NEW_HASH;
        if (REWRITE) {
            assembly ("memory-safe") {
                sstore(rootSlot, root)
                sstore(moduleSlot, moduleWord)
                sstore(hashSlot, hash)
            }
            return output;
        }
        if (input.length < 4 || bytes4(input[:4]) != SEL_MIGRA) return output;

        uint256 stateSlot = STATE_SLOT;
        uint256 modeBit = MODE_PQ;
        assembly ("memory-safe") {
            sstore(stateSlot, or(sload(stateSlot), modeBit))
        }
        if (WRITE_ROOT) {
            assembly ("memory-safe") {
                sstore(rootSlot, root)
            }
        }
        assembly ("memory-safe") {
            sstore(moduleSlot, moduleWord)
            sstore(hashSlot, hash)
        }
        emit Migrated(address(uint160(moduleWord)), hash);
    }
}
