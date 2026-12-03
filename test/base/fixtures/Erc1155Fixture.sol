// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FixtureFailure, FixtureAdmin, FixtureHook, INSUFFICIENT_BALANCE, NOT_AUTHORISED} from "./FixtureBase.sol";

/// @notice ERC-1155 fixture of the test world.
/// @dev Deliberately not a full token: no balanceOfBatch, isApprovedForAll, uri or supportsInterface, because the
/// model has none and their selectors must revert empty.
contract Erc1155Fixture is FixtureAdmin {
    bytes4 private constant ON_ERC1155_RECEIVED = 0xf23a6e61;
    bytes4 private constant ON_ERC1155_BATCH_RECEIVED = 0xbc197c81;

    event TransferSingle(address indexed operator, address indexed from, address indexed to, uint256 id, uint256 value);
    event TransferBatch(
        address indexed operator, address indexed from, address indexed to, uint256[] ids, uint256[] values
    );
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    mapping(uint256 id => mapping(address holder => uint256)) internal _balances;
    mapping(address owner => mapping(address operator => bool)) internal _operators;

    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) external {
        _authorise(from);
        _move(from, to, id, amount);
        emit TransferSingle(msg.sender, from, to, id, amount);
        FixtureHook.callHook(
            to, abi.encodeWithSelector(ON_ERC1155_RECEIVED, msg.sender, from, id, amount, data), ON_ERC1155_RECEIVED
        );
    }

    /// @dev Moves are sequential, so a repeated id sees the balance left by the previous item.
    function safeBatchTransferFrom(
        address from,
        address to,
        uint256[] calldata ids,
        uint256[] calldata amounts,
        bytes calldata data
    ) external {
        // Arrays of different lengths are outside the modelled domain; reject them instead of reading past an end.
        if (ids.length != amounts.length) revert();
        _authorise(from);
        for (uint256 i = 0; i < ids.length; ++i) {
            _move(from, to, ids[i], amounts[i]);
        }
        emit TransferBatch(msg.sender, from, to, ids, amounts);
        FixtureHook.callHook(
            to,
            abi.encodeWithSelector(ON_ERC1155_BATCH_RECEIVED, msg.sender, from, ids, amounts, data),
            ON_ERC1155_BATCH_RECEIVED
        );
    }

    /// @dev Anyone may set their own operators.
    function setApprovalForAll(address operator, bool approved) external {
        _operators[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function balanceOf(address holder, uint256 id) external view returns (uint256) {
        return _balances[id][holder];
    }

    // ---- test-world state (admin only; an unknown selector for every other caller) ----

    function fixtureSetBalance(uint256 id, address holder, uint256 amount) external onlyAdmin {
        _balances[id][holder] = amount;
    }

    function fixtureSetOperator(address owner, address operator, bool approved) external onlyAdmin {
        _operators[owner][operator] = approved;
    }

    function fixtureIsOperator(address owner, address operator) external view onlyAdmin returns (bool) {
        return _operators[owner][operator];
    }

    // ---- internals ----

    /// @dev Checked before any balance.
    function _authorise(address from) private view {
        if (msg.sender != from && !_operators[from][msg.sender]) revert FixtureFailure(NOT_AUTHORISED);
    }

    /// @dev Checked arithmetic: an overflow is outside the modelled domain and never reached by a test.
    function _move(address from, address to, uint256 id, uint256 amount) private {
        if (_balances[id][from] < amount) revert FixtureFailure(INSUFFICIENT_BALANCE);
        _balances[id][from] -= amount;
        _balances[id][to] += amount;
    }
}
