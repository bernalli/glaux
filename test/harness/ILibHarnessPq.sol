// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Output of the raw `pqOpening` entry; `end` is relative to the input, as for the other raw entries.
struct PqOpeningOut {
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 pqRoot; // computed
    uint256 end;
}

/// @notice ABI functions of the library harness for the post-quantum parts: the two root checks and the PqSpend
/// digest. Tests reach them by casting the harness address to this interface.
interface ILibHarnessPq {
    function requireHashRoot(bytes32 opened, bytes32 current) external pure;
    function requirePqRoot(bytes32 opened, bytes32 current) external pure;
    function pqSpendDigest(bytes32 pqRoot, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        external
        view
        returns (bytes32);
}
