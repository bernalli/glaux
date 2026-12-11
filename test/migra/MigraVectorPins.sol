// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// SHA-256 of test/vectors/migra/migra-conformance.json and the number of signatures it holds. Written by
/// test/migra/gen/gen_migra_vectors.py (do not edit); `gen_migra_vectors.py --check` fails when this file and
/// the vectors disagree.
library MigraVectorPins {
    bytes32 internal constant VECTORS_SHA256 = 0x1da1a270d096fbbb4c31fd002ced0ae1df7756edee09d2c223bef3f4d7fe7453;
    uint256 internal constant SIGNATURES = 11;
}
