// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "./PackedUserOperation.sol";

struct Execution {
    address target;
    uint256 value;
    bytes callData;
}

struct ModuleInit {
    uint256 typeId;
    address module;
    bytes32 codeHash;
    bytes initData;
}

interface IERC7579Account {
    event ModuleInstalled(uint256 moduleTypeId, address module);
    event ModuleUninstalled(uint256 moduleTypeId, address module);
    event TryExecuteUnsuccessful(uint256 batchExecutionindex, bytes result);

    function execute(bytes32 mode, bytes calldata executionCalldata) external payable;
    function executeFromExecutor(bytes32 mode, bytes calldata executionCalldata)
        external
        payable
        returns (bytes[] memory);
    function installModule(uint256 typeId, address module, bytes calldata initData) external payable;
    function uninstallModule(uint256 typeId, address module, bytes calldata deInitData) external payable;
    function isModuleInstalled(uint256 typeId, address module, bytes calldata context) external view returns (bool);
    function supportsModule(uint256 typeId) external view returns (bool);
    function supportsExecutionMode(bytes32 mode) external view returns (bool);
    function accountId() external view returns (string memory);
}

interface IUserOpExecution {
    function executeUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external;
}

interface IModule {
    function isModuleType(uint256 typeId) external view returns (bool);
    function onInstall(bytes calldata data) external payable;
    function onUninstall(bytes calldata data) external payable;
}

interface IValidator is IModule {
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external returns (uint256);
    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4);
}

interface IHook is IModule {
    function preCheck(address sender, uint256 value, bytes calldata data) external returns (bytes memory);
    function postCheck(bytes calldata hookData) external;
}
