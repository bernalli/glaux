// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

/// @notice The 13 ABI functions of the v0.5.0 account, used to build test calldata.
/// @dev The spec fixes the selectors, not the return types of state(), initHash() and pqRoot(); module() returns
/// (address, uint32, bytes32) and decodeValidation returns three uint256. Tests send these calls through low-level
/// calls and compare the raw returndata, so a different but word-sized return type does not change any outcome.
/// Mutability follows the value rule of spec §5.10.
interface IGlauxAccount {
    /// @dev Signature only: the behaviour is not tested by this base.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        payable
        returns (uint256 validationData);

    /// @dev Nonpayable ERC-1271 entry point (spec §5.10, §7.3).
    function isValidSignature(bytes32 hash, bytes calldata signature) external returns (bytes4);

    function supportsInterface(bytes4 interfaceId) external view returns (bool);

    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        payable
        returns (bytes4);

    function onERC1155Received(address operator, address from, uint256 id, uint256 value, bytes calldata data)
        external
        payable
        returns (bytes4);

    function onERC1155BatchReceived(
        address operator,
        address from,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata data
    ) external payable returns (bytes4);

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes calldata userData,
        bytes calldata operatorData
    ) external pure;

    function state() external view returns (uint256);

    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash);

    function initHash() external view returns (bytes32);

    function pqRoot() external view returns (bytes32);

    function isPqMode() external view returns (bool);

    /// @dev Mode 0 splits an ordinary signature, mode 1 verifies a userOp, mode 2 verifies an ERC-1271 message (spec
    /// r2.8 §7.2, lines 1736-1764). View: a CALL with value reverts by construction (§5.10, lines 1404-1407).
    function decodeValidation(uint8 mode, bytes calldata callData, bytes calldata signature, bytes32 digest)
        external
        view
        returns (uint256 a, uint256 b, uint256 c);
}
