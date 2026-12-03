// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// SHA-256 of test/vectors/migra/migra-conformance.json and the number of signatures it holds. Written by
/// test/migra/gen/gen_migra_vectors.py (do not edit); `gen_migra_vectors.py --check` fails when this file and
/// the vectors disagree.
library MigraVectorPins {
    bytes32 internal constant VECTORS_SHA256 = 0x8685c97a5dfd133601652d4d4791dbcc34aeadf3730d607325da2dc5df7240ca;
    uint256 internal constant SIGNATURES = 11;
}
