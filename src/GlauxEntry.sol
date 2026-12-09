// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ANCHORED, ENTRY_HEAD_LEN, NICK, SEL_INIT, BadConfig, BadEncoding, BadState} from "./lib/GlauxConstants.sol";
import {GlauxCodec} from "./lib/GlauxCodec.sol";
import {GlauxCommit} from "./lib/GlauxCommit.sol";

/// @notice Create or locate a deterministic account, initialize it and deliver its first call.
contract GlauxEntry {
    address private immutable IMPL;
    bytes32 private immutable INIT_HASH;

    /// @notice Bind deterministic clone creation to the supplied implementation.
    /// @dev The implementation must already run at `impl` and report the creation hash of the clones of `impl`. An
    /// address without code, other code, or an implementation deployed at another address fails (spec §5.2).
    constructor(address impl) {
        bytes32 hash = GlauxCommit.initHash(impl);
        bool ok;
        assembly ("memory-safe") {
            // initHash() returns exactly one ABI word.
            mstore(0, shl(224, 0xbce633c5))
            ok := staticcall(gas(), impl, 0, 4, 0, 32)
            ok := and(ok, and(eq(returndatasize(), 32), eq(mload(0), hash)))
        }
        if (!ok) revert BadState();
        IMPL = impl;
        INIT_HASH = hash;
    }

    /// @notice Deliver a packed commitment, length-delimited birth segment and optional account call.
    /// @dev The account receives the entire trailing operation and its value in one call.
    fallback(bytes calldata input) external payable returns (bytes memory) {
        GlauxCodec.EntryPrefix memory entry = GlauxCodec.entryPrefix(0, input.length);
        if (entry.hasBirth && entry.birth.opening.c != entry.c) revert BadConfig();
        address account = GlauxCommit.create2Address(entry.c, INIT_HASH);
        if (account.code.length == 0) {
            if (!entry.hasBirth) revert BadEncoding();
            _call(NICK, 0, abi.encodePacked(entry.c, GlauxCommit.cloneInitCode(IMPL)));
            if (account.code.length == 0) revert BadState();
        }

        if (_state(account) & ANCHORED == 0) {
            if (!entry.hasBirth) revert BadEncoding();
            _call(account, 0, abi.encodePacked(SEL_INIT, input[ENTRY_HEAD_LEN:entry.accountDataOffset]));
        }
        if (entry.accountDataOffset == input.length) {
            if (msg.value != 0) _call(account, msg.value, "");
            return abi.encode(account);
        }
        return _call(account, msg.value, input[entry.accountDataOffset:]);
    }

    function _state(address account) private view returns (uint256 st) {
        bool ok;
        assembly ("memory-safe") {
            // state() returns exactly one ABI word.
            mstore(0, shl(224, 0xc19d93fb))
            ok := staticcall(gas(), account, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            if ok { st := mload(0) }
        }
        if (!ok) revert BadState();
    }

    function _call(address target, uint256 value, bytes memory data) private returns (bytes memory result) {
        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
    }
}
