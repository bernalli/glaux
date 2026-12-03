// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Exact-revert assertions for the negative tests.
/// @dev The expectRevert cheatcode is not used: it accepts trailing bytes after the expected revert data. Here the
/// call is a low-level call and the whole returndata must hash to the expected bytes; a successful call fails.
library Expect {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice Calls `target` with `value` and `data`; the call must revert with exactly `expected`.
    function expectRevertExact(address target, uint256 value, bytes memory data, bytes memory expected) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        VM.assertFalse(ok, "Expect: call succeeded, a revert was expected");
        VM.assertEq(keccak256(ret), keccak256(expected), "Expect: revert data differs");
        VM.assertEq(ret, expected, "Expect: revert data differs");
    }

    /// @notice Same as `expectRevertExact`, on the first `len` bytes of `data`, without copying them.
    /// @dev The length word of `data` is lowered for the call and restored afterwards; `len` must not exceed it.
    function expectRevertExactPrefix(address target, bytes memory data, uint256 len, bytes memory expected) internal {
        uint256 full = data.length;
        VM.assertLe(len, full, "Expect: prefix longer than data");
        assembly ("memory-safe") {
            mstore(data, len)
        }
        (bool ok, bytes memory ret) = target.call(data);
        assembly ("memory-safe") {
            mstore(data, full)
        }
        if (ok) {
            VM.assertTrue(false, string.concat("Expect: prefix accepted, length ", VM.toString(len)));
        }
        if (keccak256(ret) != keccak256(expected)) {
            VM.assertEq(ret, expected, string.concat("Expect: revert data differs, length ", VM.toString(len)));
        }
    }

    /// @notice Calls `target` with `data`; the call must succeed. Returns the returndata.
    function callOk(address target, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call(data);
        if (!ok) {
            VM.assertEq(ret, bytes(""), "Expect: call reverted, success was expected");
            VM.assertTrue(false, "Expect: call reverted, success was expected");
        }
    }
}
