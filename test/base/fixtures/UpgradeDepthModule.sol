// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Test module for the first update of the code channel (spec §8.1 point 5): reached by DELEGATECALL from an
/// account, it re-enters the account a chosen number of times through the forwarding of an unknown selector and, at
/// the innermost level, turns UPGRADED on.
/// @dev Spec §8.1 also installs the destination, signed epoch and code hash. At the first update in PQ mode it
/// first copies the pre-state module pair into PQ_SCHEME_SLOT and PQ_SCHEME_HASH_SLOT. This fixture simulates
/// only the state-word write observed by the guard when the delegation returns.
/// Calldata, exactly 6 bytes: selector(4) || remaining(1) || mode(1). The selector is whatever unknown selector the
/// test used to reach the module, and each re-entry repeats it with `remaining - 1`.
/// Mode 0 (propagate): a failed re-entry reverts with the bytes it returned; a successful one returns them.
/// Mode 1 (intercept): the level returns abi.encode(ok, returndata) of its re-entry and never reverts.
/// Zero selectors: only a payable fallback.
contract UpgradeDepthModule {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant UPGRADED = 1 << 59;
    uint8 private constant MODE_PROPAGATE = 0;
    uint8 private constant MODE_INTERCEPT = 1;

    /// @dev Returned by the innermost level after the write.
    bytes32 private constant DELIVERED = keccak256("fixture.upgradeDepth.delivered");

    event Delivered(uint256 stateBefore, uint256 stateAfter);

    error BadFixtureCall();

    fallback(bytes calldata input) external payable returns (bytes memory) {
        if (input.length != 6) revert BadFixtureCall();
        uint8 remaining = uint8(input[4]);
        uint8 mode = uint8(input[5]);
        if (mode > MODE_INTERCEPT) revert BadFixtureCall();

        if (remaining == 0) {
            uint256 slot = STATE_SLOT;
            uint256 before;
            assembly ("memory-safe") {
                before := sload(slot)
            }
            uint256 upgraded = before | UPGRADED;
            assembly ("memory-safe") {
                sstore(slot, upgraded)
            }
            emit Delivered(before, upgraded);
            return abi.encodePacked(DELIVERED);
        }

        // Under DELEGATECALL address(this) is the account: this is a CALL of the account to itself, value 0.
        (bool ok, bytes memory ret) = address(this).call(abi.encodePacked(bytes4(input[:4]), remaining - 1, mode));
        if (mode == MODE_INTERCEPT) return abi.encode(ok, ret);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}
