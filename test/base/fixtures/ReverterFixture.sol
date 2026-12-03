// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Contract that reverts on every call.
/// @dev Zero selectors: only a non-payable fallback and no receive, so calldata of any length, empty included,
/// reaches the fallback, and a call with value reverts with empty data. The revert data is set once by the
/// constructor; deploy it with deployCodeTo to place it at a fixed address with its storage.
/// Storage layout (for vm.store): slot 0 = `bytes` revert data.
contract ReverterFixture {
    bytes private _revertData;

    constructor(bytes memory revertData) {
        _revertData = revertData;
    }

    /// @notice Reverts with the configured data verbatim, of any length (empty included).
    fallback() external {
        bytes memory data = _revertData;
        assembly ("memory-safe") {
            revert(add(data, 32), mload(data))
        }
    }
}
