// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {ILibHarnessPure} from "./ILibHarnessPure.sol";

/// @notice Test adapter for the address-independent entries: every function here is `external pure`, so its result
/// does not depend on the address it runs at. Split from LibHarness to keep both under the EIP-170 limit.
contract LibHarnessPure is ILibHarnessPure {
    function checkedCallHash(bytes calldata singleton, bytes32 candidate) external pure returns (bytes32) {
        uint256 start;
        assembly ("memory-safe") { start := singleton.offset }
        (bytes32 hash, uint256 end) = GlauxCodec.callsHash(start, start + singleton.length);
        require(singleton[0] == 0x01 && end == start + singleton.length, "not a singleton");
        require(hash == keccak256(abi.encode(candidate)), "production call hash differs");
        return candidate;
    }

    function clientDataJSON(bytes32 d, bytes calldata fields) external pure returns (bytes memory) {
        return GlauxDigest.clientDataJSON(d, fields);
    }

    function webauthnMessage(bytes32 d, bytes calldata authenticatorData, bytes calldata fields)
        external
        pure
        returns (bytes32)
    {
        return GlauxDigest.webauthnMessage(d, authenticatorData, fields);
    }

    function webauthnMessageRaw(bytes calldata authenticatorData, bytes calldata clientDataJson)
        external
        pure
        returns (bytes32)
    {
        return GlauxDigest.webauthnMessageRaw(authenticatorData, clientDataJson);
    }
}
