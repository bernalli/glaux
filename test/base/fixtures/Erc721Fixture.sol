// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FixtureFailure, FixtureAdmin, FixtureHook, NOT_AUTHORISED} from "./FixtureBase.sol";

/// @notice ERC-721 fixture of the test world.
/// @dev Deliberately not a full token: no balanceOf, getApproved, isApprovedForAll or supportsInterface, because
/// the model has none and their selectors must revert empty. Every function is non-payable, unlike the EIP-721
/// interface, because the model rejects value. No zero-address check and no special case for from == to.
contract Erc721Fixture is FixtureAdmin {
    bytes4 private constant ON_ERC721_RECEIVED = 0x150b7a02;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    mapping(uint256 tokenId => address) internal _owners;
    mapping(uint256 tokenId => address) internal _approvals;
    mapping(address owner => mapping(address operator => bool)) internal _operators;

    function transferFrom(address from, address to, uint256 tokenId) external {
        _transfer(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        _transfer(from, to, tokenId);
        _hook(from, to, tokenId, "");
    }

    function safeTransferFrom(address from, address to, uint256 tokenId, bytes calldata data) external {
        _transfer(from, to, tokenId);
        _hook(from, to, tokenId, data);
    }

    /// @dev Only the owner or an operator of the owner may approve; the approved address may not
    /// (the authorisation list of owner, approved address and operator describes the transfer path).
    function approve(address spender, uint256 tokenId) external {
        address owner = _owners[tokenId];
        if (msg.sender != owner && !_operators[owner][msg.sender]) revert FixtureFailure(NOT_AUTHORISED);
        _approvals[tokenId] = spender;
        emit Approval(owner, spender, tokenId);
    }

    /// @dev Anyone may set their own operators.
    function setApprovalForAll(address operator, bool approved) external {
        _operators[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    /// @dev Never reverts: an unowned id returns the zero address.
    function ownerOf(uint256 tokenId) external view returns (address) {
        return _owners[tokenId];
    }

    // ---- test-world state (admin only; an unknown selector for every other caller) ----

    function fixtureSetOwner(uint256 tokenId, address owner) external onlyAdmin {
        _owners[tokenId] = owner;
    }

    function fixtureSetApproval(uint256 tokenId, address approved) external onlyAdmin {
        _approvals[tokenId] = approved;
    }

    function fixtureSetOperator(address owner, address operator, bool approved) external onlyAdmin {
        _operators[owner][operator] = approved;
    }

    function fixtureApprovalOf(uint256 tokenId) external view onlyAdmin returns (address) {
        return _approvals[tokenId];
    }

    function fixtureIsOperator(address owner, address operator) external view onlyAdmin returns (bool) {
        return _operators[owner][operator];
    }

    // ---- internals ----

    /// @dev Order of the model: owner check, authorisation, then the move. The approval is cleared
    /// without an Approval event.
    function _transfer(address from, address to, uint256 tokenId) private {
        address owner = _owners[tokenId];
        if (owner != from) revert FixtureFailure(NOT_AUTHORISED);
        if (msg.sender != owner && !_operators[owner][msg.sender] && _approvals[tokenId] != msg.sender) {
            revert FixtureFailure(NOT_AUTHORISED);
        }
        _owners[tokenId] = to;
        _approvals[tokenId] = address(0);
        emit Transfer(from, to, tokenId);
    }

    function _hook(address from, address to, uint256 tokenId, bytes memory data) private {
        FixtureHook.callHook(
            to, abi.encodeWithSelector(ON_ERC721_RECEIVED, msg.sender, from, tokenId, data), ON_ERC721_RECEIVED
        );
    }
}
