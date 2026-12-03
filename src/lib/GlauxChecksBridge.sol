// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "./GlauxConstants.sol" as G;

/// @dev The checks boundary shared by both account runtimes (spec §5.6).
abstract contract GlauxChecksBridge {
    address private immutable CHECKS;

    constructor(address checks) {
        CHECKS = checks;
    }

    /// @dev Only fixed-size success replies and the seven single-selector errors cross this boundary.
    function _callChecks(bytes4 selector, uint256 w0, bytes32 w1, bytes32 w2, bytes calldata body, uint256 size)
        internal
        view
        returns (uint256 result)
    {
        bytes memory input = abi.encodeWithSelector(selector, w0, w1, w2, body);
        address checks = CHECKS;
        bool ok;
        uint256 length;
        assembly ("memory-safe") {
            // Keep enough gas for the error path even if a cold callee consumes its entire allowance.
            let available := gas()
            let forward := 0
            if gt(available, 5000) { forward := sub(available, 5000) }
            ok := staticcall(forward, checks, add(input, 32), mload(input), 0, 0)
            length := returndatasize()
        }
        if (!ok) {
            if (length == 4) {
                bytes4 reason;
                assembly ("memory-safe") {
                    mstore(0, 0)
                    returndatacopy(0, 0, 4)
                    reason := mload(0)
                }
                if (
                    reason == G.BadEncoding.selector || reason == G.BadConfig.selector || reason == G.BadAuth.selector
                        || reason == G.Expired.selector || reason == G.Overflow.selector
                        || reason == G.Duplicate.selector || reason == G.BadState.selector
                ) {
                    assembly ("memory-safe") {
                        mstore(0, reason)
                        revert(0, 4)
                    }
                }
            }
            revert G.BadState();
        }
        if (length != size) revert G.BadState();
        assembly ("memory-safe") {
            // Each expected reply size is a fixed whole number of words.
            result := mload(0x40)
            mstore(0x40, add(result, size))
            returndatacopy(result, 0, size)
        }
    }
}
