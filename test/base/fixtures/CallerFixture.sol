// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Contract that makes one configured CALL on every call it receives.
/// @dev Zero selectors: only a non-payable fallback and no receive. Its own calldata is ignored; a call with value
/// reverts with empty data. The CALL value comes from this contract's balance, so fund it with vm.deal. A value
/// above the balance makes the CALL fail with empty output, which then follows the mode.
/// Mode 0 (Bubble): a failure re-reverts the callee's output verbatim. Mode 1 (Catch): a failure returns empty.
/// Storage layout (for vm.store): slot 0 target, slot 1 `bytes` data, slot 2 value, slot 3 mode.
contract CallerFixture {
    uint8 private constant MODE_BUBBLE = 0;
    uint8 private constant MODE_CATCH = 1;

    address private _target;
    bytes private _data;
    uint256 private _value;
    uint8 private _mode;

    /// @dev A mode outside {0, 1} reverts with empty data, so a misconfigured fixture never deploys.
    constructor(address target, bytes memory data, uint256 value, uint8 mode) {
        if (mode > MODE_CATCH) revert();
        _target = target;
        _data = data;
        _value = value;
        _mode = mode;
    }

    /// @notice CALLs the target with all gas, the configured value and the configured data.
    /// @return output The callee's output on success; empty when a failure is caught.
    fallback(bytes calldata) external returns (bytes memory output) {
        (bool ok, bytes memory ret) = _target.call{value: _value}(_data);
        if (ok) return ret;
        if (_mode == MODE_BUBBLE) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return output;
    }
}
