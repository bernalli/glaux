// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice ABI surface of LibHarnessPure: the address-independent digest entries. Every function is `external pure`,
/// so its result does not depend on the address the harness runs at.
interface ILibHarnessPure {
    function checkedCallHash(bytes calldata singleton, bytes32 candidate) external pure returns (bytes32);
    function clientDataJSON(bytes32 d, bytes calldata fields) external pure returns (bytes memory);
    function webauthnMessage(bytes32 d, bytes calldata authenticatorData, bytes calldata fields)
        external
        pure
        returns (bytes32);
    function webauthnMessageRaw(bytes calldata authenticatorData, bytes calldata clientDataJson)
        external
        pure
        returns (bytes32);
}
