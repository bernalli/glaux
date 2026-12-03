// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Shared pieces of the test-world fixtures. The fixtures reproduce the external contracts of the reference
// model with identical semantics, so that a Solidity run and the model agree on every outcome, returndata, event
// and call frame:
// - every function is non-payable unless stated: value > 0 reverts with empty data before anything else;
// - an unknown selector reverts with empty data (no fallback, no receive on the token fixtures);
// - a failure reverts with FixtureFailure(code), revert data = 0xbb3d5c0b || uint256(code), 36 bytes.

/// @notice The failure of a fixture. Selector 0xbb3d5c0b.
error FixtureFailure(uint8 code);

/// @dev The failure codes of the model.
uint8 constant INSUFFICIENT_BALANCE = 1;
uint8 constant INSUFFICIENT_ALLOWANCE = 2;
uint8 constant NOT_AUTHORISED = 3;
uint8 constant RECEIVER_REJECTED = 4;
uint8 constant FORCED = 5;

/// @notice The state setters of a token fixture.
/// @dev The model has no setters: its fixture state is declared in the world. Here the test sets that state through
/// `fixture*` functions. They are gated on the deployer, so for any other caller (an account under test, another
/// fixture) they revert with empty data, exactly as an unknown selector of the model does. The deployer is
/// `msg.sender` of the constructor: with `deployCodeTo` (forge-std StdCheats) that is the test contract, and any
/// constructor arguments appended to the creation code are ignored.
abstract contract FixtureAdmin {
    address internal immutable ADMIN;

    constructor() {
        ADMIN = msg.sender;
    }

    modifier onlyAdmin() {
        if (msg.sender != ADMIN) revert();
        _;
    }
}

/// @notice Low-level helpers shared by the token fixtures.
library FixtureHook {
    /// @notice The receiver hook of the ERC-721 and ERC-1155 safe transfers.
    /// @dev Called after the state change and the event. An address without code is not called. The hook is a CALL
    /// with value 0 and all the gas. A revert with data bubbles verbatim; an empty revert, an output that is not
    /// exactly 32 bytes, or one whose first 4 bytes differ from `magic`, is FixtureFailure(RECEIVER_REJECTED).
    /// Only the first 4 bytes are compared and the output is never ABI-decoded: the 28 trailing bytes are free.
    function callHook(address to, bytes memory hookData, bytes4 magic) internal {
        if (to.code.length == 0) return;
        (bool ok, bytes memory ret) = to.call(hookData);
        if (!ok) {
            if (ret.length != 0) bubble(ret);
            revert FixtureFailure(RECEIVER_REJECTED);
        }
        if (ret.length != 32 || bytes4(ret) != magic) revert FixtureFailure(RECEIVER_REJECTED);
    }

    /// @notice Reverts with `data` verbatim, of any length (empty included).
    function bubble(bytes memory data) internal pure {
        assembly ("memory-safe") {
            revert(add(data, 0x20), mload(data))
        }
    }
}
