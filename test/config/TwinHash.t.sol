// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxChecks} from "../../src/GlauxChecks.sol";
import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {BadEncoding} from "../../src/lib/GlauxConstants.sol";

contract TwinHashHarness is GlauxChecks {
    constructor(address p256Soft, address slhVerifier) GlauxChecks(p256Soft, slhVerifier) {}

    // Raw key bytes follow the ABI arguments, so the tested slice can end at calldatasize.
    function probe(uint256 at, uint256 limit) external pure returns (bytes32 result) {
        GlauxCodec.Key memory key = GlauxCodec.curveKey(at, limit);
        bytes memory live = abi.encode(key.hash, at, limit);
        bytes32 before = keccak256(live);
        uint256 entry;
        assembly ("memory-safe") {
            entry := mload(0x40)
            mstore(entry, not(0))
            mstore(add(entry, 32), not(0))
            mstore(add(entry, 64), not(0))
        }
        result = _twinHash(key);
        uint256 afterHash;
        uint256 zeroSlot;
        assembly ("memory-safe") {
            afterHash := mload(0x40)
            zeroSlot := mload(0x60)
        }
        require(afterHash == entry, "free memory advanced");
        require(zeroSlot == 0, "zero slot overwritten");
        bytes memory next = abi.encode(result, before, key.hash);
        require(next.length == 96 && keccak256(live) == before, "live allocation changed");
        (bytes32 a, bytes32 b, bytes32 c) = abi.decode(next, (bytes32, bytes32, bytes32));
        require(a == result && b == before && c == key.hash, "subsequent allocation changed");
    }
}

contract TwinHashTest is Test {
    TwinHashHarness private h;

    function setUp() public {
        address p256Soft = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
        address slhVerifier = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", slhVerifier);
        deployCodeTo("P256Verifier.sol:P256Verifier", p256Soft);
        bytes memory args = abi.encode(p256Soft, slhVerifier);
        h = TwinHashHarness(deployCode("TwinHash.t.sol:TwinHashHarness", args));
    }

    function _probe(uint8 kind, bytes memory key, uint256 pad, bytes memory suffix, bool cut)
        private
        view
        returns (bool, bytes memory)
    {
        uint256 at = 68 + pad;
        uint256 end = at + 1 + key.length - (cut ? 1 : 0);
        return address(h)
            .staticcall(
                bytes.concat(abi.encodeCall(h.probe, (at, end)), new bytes(pad), abi.encodePacked(kind, key), suffix)
            );
    }

    function test_twinKindMap() public view {
        uint8[4] memory twin = [uint8(2), 1, 4, 3];
        for (uint8 k = 1; k <= 4; ++k) {
            bytes memory key = new bytes(k <= 2 ? 64 : 20);
            (bool ok, bytes memory ret) = _probe(k, key, 7, "", false);
            assertTrue(ok);
            assertEq(abi.decode(ret, (bytes32)), keccak256(abi.encodePacked(twin[k - 1], key)));
        }
    }

    /// @notice A kind outside 1..4, an empty slice and every truncation of the key of a 64-byte or a 20-byte kind
    /// are BadEncoding.
    function test_codec_kindOutOfDomainEmptySliceAndTruncations_badEncoding() public view {
        bytes memory badEncoding = abi.encodeWithSelector(BadEncoding.selector);
        uint8[3] memory badKinds = [uint8(0), 5, 255];
        for (uint256 i; i < badKinds.length; ++i) {
            (bool ok64, bytes memory ret64) = _probe(badKinds[i], new bytes(64), 0, "", false);
            assertFalse(ok64, "out-of-domain kind accepted with 64 key bytes");
            assertEq(ret64, badEncoding, "out-of-domain kind with 64 key bytes");
            (bool ok20, bytes memory ret20) = _probe(badKinds[i], new bytes(20), 0, "", false);
            assertFalse(ok20, "out-of-domain kind accepted with 20 key bytes");
            assertEq(ret20, badEncoding, "out-of-domain kind with 20 key bytes");
        }
        // An empty slice: the key starts at the limit, a byte follows outside it.
        (bool okEmpty, bytes memory retEmpty) =
            address(h).staticcall(bytes.concat(abi.encodeCall(h.probe, (68, 68)), hex"01"));
        assertFalse(okEmpty, "empty slice accepted");
        assertEq(retEmpty, badEncoding, "empty slice");
        uint256[6] memory cuts64 = [uint256(0), 1, 19, 20, 32, 63];
        for (uint8 kind = 1; kind <= 2; ++kind) {
            for (uint256 i; i < cuts64.length; ++i) {
                (bool ok, bytes memory ret) = _probe(kind, new bytes(cuts64[i]), 3, "", false);
                assertFalse(ok, "truncated 64-byte key accepted");
                assertEq(ret, badEncoding, "truncated 64-byte key");
            }
        }
        uint256[4] memory cuts20 = [uint256(0), 1, 10, 19];
        for (uint8 kind = 3; kind <= 4; ++kind) {
            for (uint256 i; i < cuts20.length; ++i) {
                (bool ok, bytes memory ret) = _probe(kind, new bytes(cuts20[i]), 3, "", false);
                assertFalse(ok, "truncated 20-byte key accepted");
                assertEq(ret, badEncoding, "truncated 20-byte key");
            }
        }
    }

    function testFuzz_codecSliceAndTemporaryMemory(bytes32 left, bytes32 right, uint8 pad) public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            bytes memory key = kind <= 2 ? abi.encode(left, right) : abi.encodePacked(bytes20(left));
            uint8 twin = kind % 2 == 0 ? kind - 1 : kind + 1;
            for (uint256 i; i < 2; ++i) {
                bytes memory suffix = i == 0 ? bytes("") : abi.encodePacked(bytes17(type(uint136).max));
                (bool ok, bytes memory ret) = _probe(kind, key, pad, suffix, false);
                assertTrue(ok);
                assertEq(abi.decode(ret, (bytes32)), keccak256(abi.encodePacked(twin, key)));
                (ok, ret) = _probe(kind, key, pad, suffix, true);
                assertFalse(ok);
                assertEq(ret, abi.encodeWithSelector(BadEncoding.selector));
            }
        }
    }
}
