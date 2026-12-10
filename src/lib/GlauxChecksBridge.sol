// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "./GlauxConstants.sol" as G;

/// @dev The checks boundary shared by both account runtimes (spec §5.6).
abstract contract GlauxChecksBridge {
    address internal immutable CHECKS;

    constructor(address checks) {
        CHECKS = checks;
    }

    /// @dev Only fixed-size success replies and the seven single-selector errors cross this boundary.
    /// The input is `abi.encodeWithSelector(selector, w0, w1, w2, body)`, assembled in scratch memory past the
    /// free-memory pointer and dead once the call returns: the pointer advances by the `size` bytes of the reply
    /// alone, so a caller that loops over blocks does not keep one copy of the body per call.
    function _callChecks(bytes4 selector, uint256 w0, bytes32 w1, bytes32 w2, bytes calldata body, uint256 size)
        internal
        view
        returns (uint256 result)
    {
        address checks = CHECKS;
        bool ok;
        uint256 length;
        assembly ("memory-safe") {
            let scratch := mload(0x40)
            // A bytes4 is left-aligned: the selector takes bytes 0 to 3 and the next store covers the rest.
            mstore(scratch, selector)
            mstore(add(scratch, 4), w0)
            mstore(add(scratch, 36), w1)
            mstore(add(scratch, 68), w2)
            // Head of four words, then the length and the bytes of the body, zero-padded to a whole word.
            mstore(add(scratch, 100), 0x80)
            mstore(add(scratch, 132), body.length)
            let padded := and(add(body.length, 31), not(31))
            // Scratch memory may be dirty: clear the last word before the copy so the padding is zero.
            if padded { mstore(add(add(scratch, 164), sub(padded, 32)), 0) }
            calldatacopy(add(scratch, 164), body.offset, body.length)
            let totalLen := add(164, padded)
            // Keep enough gas for the error path even if a cold callee consumes its entire allowance.
            let available := gas()
            let forward := 0
            if gt(available, 5000) { forward := sub(available, 5000) }
            ok := staticcall(forward, checks, scratch, totalLen, 0, 0)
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
            // Each expected reply size is a fixed whole number of words. The reply overwrites the dead input.
            result := mload(0x40)
            mstore(0x40, add(result, size))
            returndatacopy(result, 0, size)
        }
    }
}
