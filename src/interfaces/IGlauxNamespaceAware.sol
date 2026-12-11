// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "./PackedUserOperation.sol";

interface IGlauxNamespaceAware {
    function supportsGlauxNamespace() external view returns (bool);
}

interface IGlauxInstallContext {
    function setInstallContext(address module, bytes32 namespace, uint64 generation) external;
    function installContext(address account, address module)
        external
        view
        returns (bytes32 namespace, uint64 generation);
}

interface IGlauxValidatorContext {
    function validatorContext(address validator) external view returns (bytes32 namespace, uint64 generation);
}

/// @dev Advertised through ERC-165. Both amounts are denominated in wei.
interface IFalconSessionChargeable {
    function executionGasCost(bytes32 sessionId, PackedUserOperation calldata op) external view returns (uint256);
    function chargeExecution(bytes32 sessionId, uint256 valueSpent, uint256 maxGasCost) external;
}
