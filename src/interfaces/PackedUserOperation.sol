// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Packed operation passed by the ERC-4337 v0.7 EntryPoint.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}
