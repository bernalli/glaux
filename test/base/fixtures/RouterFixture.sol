// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FixtureFailure} from "./FixtureBase.sol";

/// @notice Swap router of the test world.
/// @dev No state, no fallback and no receive: every selector other than `swap` reverts with empty data, and `swap`
/// is non-payable, so a call with value reverts with empty data before the first leg.
contract RouterFixture {
    uint8 private constant FAILURE_FORCED = 5;
    /// @dev transferFrom(address,address,uint256)
    bytes4 private constant TRANSFER_FROM = 0x23b872dd;
    /// @dev transfer(address,uint256)
    bytes4 private constant TRANSFER = 0xa9059cbb;

    /// @notice Pulls `amountIn` of `tokenIn` from the caller, then pays `amountOut` of `tokenOut` to the caller.
    /// @dev The input leg always runs first. Returns empty data.
    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut) external {
        _leg(tokenIn, abi.encodeWithSelector(TRANSFER_FROM, msg.sender, address(this), amountIn));
        _leg(tokenOut, abi.encodeWithSelector(TRANSFER, msg.sender, amountOut));
    }

    /// @dev One low-level CALL with value 0 and all gas. A low-level call has no code-size check, so the call frame
    /// matches the model's. A failed call re-reverts its returndata verbatim, even when empty; an exact
    /// `abi.encode(false)` is FixtureFailure(5); an exact `abi.encode(true)` continues.
    function _leg(address token, bytes memory data) private {
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        if (ret.length == 32) {
            uint256 word = abi.decode(ret, (uint256));
            if (word == 0) revert FixtureFailure(FAILURE_FORCED);
            if (word == 1) return;
        }
        // Any other output (empty from a token without code, a longer output, a non-boolean word) is outside the
        // model's domain; tests never reach it, and the empty revert keeps it from passing.
        revert();
    }
}
