// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FixtureFailure, FixtureAdmin, FixtureHook, INSUFFICIENT_BALANCE} from "./FixtureBase.sol";

/// @notice ERC-777 fixture of the test world.
/// @dev No ERC-1820 registry exists in the test world: the recipient's implementer is fixture state, set by the
/// test. `send` is the only public function of the model; there is no ERC-20 surface and no Transfer event.
contract Erc777Fixture is FixtureAdmin {
    bytes4 private constant TOKENS_RECEIVED = 0x0023de29;

    event Sent(
        address indexed operator,
        address indexed from,
        address indexed to,
        uint256 amount,
        bytes data,
        bytes operatorData
    );

    mapping(address holder => uint256) internal _balances;
    mapping(address holder => address) internal _implementers;

    /// @dev After the move and the event, a recipient with a non-zero implementer gets tokensReceived on that
    /// implementer, with value 0 and no code-size gate (an implementer without code succeeds). A failed hook
    /// reverts with its returndata verbatim, even when empty: never FixtureFailure(4). Its output is ignored.
    function send(address to, uint256 amount, bytes calldata data) external {
        if (_balances[msg.sender] < amount) revert FixtureFailure(INSUFFICIENT_BALANCE);
        _balances[msg.sender] -= amount;
        _balances[to] += amount;
        emit Sent(msg.sender, msg.sender, to, amount, data, "");
        address implementer = _implementers[to];
        if (implementer != address(0)) {
            (bool ok, bytes memory ret) = implementer.call(
                abi.encodeWithSelector(TOKENS_RECEIVED, msg.sender, msg.sender, to, amount, data, bytes(""))
            );
            if (!ok) FixtureHook.bubble(ret);
        }
    }

    // ---- test-world state (admin only; an unknown selector for every other caller) ----

    function fixtureSetBalance(address holder, uint256 amount) external onlyAdmin {
        _balances[holder] = amount;
    }

    function fixtureSetImplementer(address holder, address implementer) external onlyAdmin {
        _implementers[holder] = implementer;
    }

    /// @dev The model exposes no balance getter, so this read is admin only.
    function fixtureBalanceOf(address holder) external view onlyAdmin returns (uint256) {
        return _balances[holder];
    }
}
