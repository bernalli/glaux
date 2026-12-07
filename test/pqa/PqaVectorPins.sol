// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// SHA-256 of test/vectors/birthpq/PQA-MANIFEST.json, the number of generated files it lists and the runtime
/// code hash of GlauxSlhVerifier recorded in codehash.lock. Written by test/pqa/gen/gen_pqa_vectors.py (do not
/// edit); `gen_pqa_vectors.py --check` fails when this file and the vectors disagree.
library PqaVectorPins {
    bytes32 internal constant MANIFEST_SHA256 = 0xcf957b2d9e8f3debaa135af5cb082f83dacf0c9965f6bec3dd1000d9a5027281;
    uint256 internal constant GENERATED_FILES = 19;
    bytes32 internal constant SLH_VERIFIER_RUNTIME_KECCAK =
        0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
}
