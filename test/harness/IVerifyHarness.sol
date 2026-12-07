// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice External surface of the curve verifier harness. Each function forwards to the library function of the
/// same name with the software P-256 verifier fixed at deployment.
/// @dev For kind 4, the `d` of `verify` is the EIP-712 struct hash of what the key signs: the library applies the
/// envelope of the harness address, the one `eip712TypedDigest` returns.
interface IVerifyHarness {
    function soft() external view returns (address);
    function p256(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y) external view returns (bool);
    function webauthn(
        bytes32 d,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 x,
        bytes32 y
    ) external view returns (bool);
    function secp256k1(bytes32 h, bytes32 r, bytes32 vs, address signer) external view returns (bool);
    function verify(
        uint8 kind,
        bytes calldata key,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) external view returns (bool);
    function eip712TypedDigest(bytes32 structHash) external view returns (bytes32);
}
