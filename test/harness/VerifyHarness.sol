// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IVerifyHarness} from "./IVerifyHarness.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";

contract VerifyHarness is IVerifyHarness {
    address public immutable override soft;

    constructor(address soft_) {
        soft = soft_;
    }

    function p256(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y) external view returns (bool) {
        return GlauxVerify.p256(h, r, s, x, y, soft);
    }

    function webauthn(
        bytes32 d,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 x,
        bytes32 y
    ) external view returns (bool) {
        return GlauxVerify.webauthn(d, authenticatorData, fields, r, s, x, y, soft);
    }

    function secp256k1(bytes32 h, bytes32 r, bytes32 vs, address signer) external view returns (bool) {
        return GlauxVerify.secp256k1(h, r, vs, signer);
    }

    function verify(
        uint8 kind,
        bytes calldata key,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) external view returns (bool) {
        return GlauxVerify.verify(kind, key, authenticatorData, fields, r, s, d, soft);
    }

    function eip712TypedDigest(bytes32 structHash) external view returns (bytes32) {
        return GlauxDigest.eip712TypedDigest(structHash);
    }
}
