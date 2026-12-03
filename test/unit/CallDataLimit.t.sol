// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";

contract CallDataLimitReader {
    fallback(bytes calldata input) external returns (bytes memory) {
        GlauxCodec.Call memory item = GlauxCodec.readCall(0, input.length);
        return abi.encode(item.data.length, item.end);
    }
}

contract CallDataLimitTest is Test {
    /// @dev Element header: to(20) || vlen(1) = 0 || minCallGas(4) = 1 || dlen(3).
    uint256 private constant HEADER = 28;

    /// The largest data length, 0xffffff, ends exactly at the end of calldata and is accepted; the same element
    /// with one data byte missing (its declared end one byte past calldata) is BadEncoding.
    /// @dev Method: the 16 MiB element is materialized once in memory (about 538M gas of memory expansion, inside the
    /// 2^30 gas of the test frame) and passed to the reader with an assembly CALL that uses that memory in place. A
    /// Solidity `address.call(bytes)` copies its argument to fresh memory first: two 16 MiB regions cost about 2.15G
    /// gas of quadratic expansion, which is what made the previous version fail with MemoryOOG.
    function test_fullUint24DataAtExactCalldataEnd() public {
        CallDataLimitReader reader = new CallDataLimitReader();
        uint256 length = type(uint24).max;
        bytes memory element = new bytes(HEADER + length);
        element[24] = 0x01;
        element[25] = 0xff;
        element[26] = 0xff;
        element[27] = 0xff;
        (bool ok, bytes memory result) = _callInPlace(address(reader), element, element.length);
        assertTrue(ok, "full-length element rejected");
        assertEq(result, abi.encode(length, element.length));
        (ok, result) = _callInPlace(address(reader), element, element.length - 1);
        assertFalse(ok, "element one byte past calldata accepted");
        assertEq(result, abi.encodeWithSignature("BadEncoding()"));
    }

    /// @dev CALL with the first `size` bytes of `data` as calldata, read in place without a memory copy.
    function _callInPlace(address target, bytes memory data, uint256 size)
        private
        returns (bool ok, bytes memory result)
    {
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(data, 32), size, 0, 0)
            result := mload(0x40)
            mstore(result, returndatasize())
            returndatacopy(add(result, 32), 0, returndatasize())
            mstore(0x40, add(add(result, 32), and(add(returndatasize(), 31), not(31))))
        }
    }
}
