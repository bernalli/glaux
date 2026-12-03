// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";

/// @notice Diagnostic forwarders for one property: the caller leaves a chosen word in scratch word 0x00 before the
/// library call, as any Solidity caller may. No other logic, no state.
contract VerifyScratchHarness {
    function secp256k1StaleScratch(bytes32 h, bytes32 r, bytes32 vs, address signer) external view returns (bool) {
        assembly ("memory-safe") {
            mstore(0x00, signer)
        }
        return GlauxVerify.secp256k1(h, r, vs, signer);
    }

    function p256StaleScratch(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y, address soft)
        external
        view
        returns (bool)
    {
        assembly ("memory-safe") {
            mstore(0x00, 1)
        }
        return GlauxVerify.p256(h, r, s, x, y, soft);
    }
}
