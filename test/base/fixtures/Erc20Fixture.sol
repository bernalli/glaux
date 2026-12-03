// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FixtureFailure, FixtureAdmin, INSUFFICIENT_BALANCE, INSUFFICIENT_ALLOWANCE} from "./FixtureBase.sol";

/// @dev Failure modes of the ERC-20 fixture.
uint8 constant ERC20_MODE_REVERT = 0;
uint8 constant ERC20_MODE_FALSE = 1;

/// @notice ERC-20 fixture of the test world.
/// @dev Deliberately not a full token: no totalSupply, decimals, name or symbol, because the model has none and
/// their selectors must revert empty. A failure in mode REVERT is FixtureFailure(1|2); in mode FALSE the function
/// returns `false` with no state change and no event.
contract Erc20Fixture is FixtureAdmin {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    uint8 internal _mode;
    mapping(address holder => uint256) internal _balances;
    mapping(address owner => mapping(address spender => uint256)) internal _allowances;

    function transfer(address to, uint256 amount) external returns (bool) {
        if (_balances[msg.sender] < amount) return _fail(INSUFFICIENT_BALANCE);
        _move(msg.sender, to, amount);
        return true;
    }

    /// @dev Never fails.
    function approve(address spender, uint256 amount) external returns (bool) {
        _allowances[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    /// @dev The allowance is checked before the balance, so a call that fails both is code 2. An allowance of
    /// 2^256-1 is never decremented. Only Transfer is emitted, never Approval.
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = _allowances[from][msg.sender];
        if (allowed < amount) return _fail(INSUFFICIENT_ALLOWANCE);
        if (_balances[from] < amount) return _fail(INSUFFICIENT_BALANCE);
        if (allowed != type(uint256).max) _allowances[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function balanceOf(address holder) external view returns (uint256) {
        return _balances[holder];
    }

    function allowance(address owner, address spender) external view returns (uint256) {
        return _allowances[owner][spender];
    }

    // ---- test-world state (admin only; an unknown selector for every other caller) ----

    /// @dev `mode` is ERC20_MODE_REVERT or ERC20_MODE_FALSE; any other value reverts empty.
    function fixtureSetMode(uint8 mode) external onlyAdmin {
        if (mode > ERC20_MODE_FALSE) revert();
        _mode = mode;
    }

    function fixtureSetBalance(address holder, uint256 amount) external onlyAdmin {
        _balances[holder] = amount;
    }

    function fixtureSetAllowance(address owner, address spender, uint256 amount) external onlyAdmin {
        _allowances[owner][spender] = amount;
    }

    // ---- internals ----

    /// @dev Subtract first, then add: a self-transfer leaves the balance unchanged but still emits Transfer.
    /// Checked arithmetic: an overflow is outside the modelled domain and never reached by a test.
    function _move(address from, address to, uint256 amount) private {
        _balances[from] -= amount;
        _balances[to] += amount;
        emit Transfer(from, to, amount);
    }

    function _fail(uint8 code) private view returns (bool) {
        if (_mode == ERC20_MODE_REVERT) revert FixtureFailure(code);
        return false;
    }
}
