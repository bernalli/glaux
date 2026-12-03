// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// SHA-256 of test/vectors/birthpq/PQA-MANIFEST.json, the number of generated files it lists and the runtime
/// code hash of GlauxSlhVerifier recorded in codehash.lock. Written by test/pqa/gen/gen_pqa_vectors.py (do not
/// edit); `gen_pqa_vectors.py --check` fails when this file and the vectors disagree.
library PqaVectorPins {
    bytes32 internal constant MANIFEST_SHA256 = 0xad9887973fe4cba67c8572c6b35c298acde17533ba95a961eb65a6e61a4e7bc2;
    uint256 internal constant GENERATED_FILES = 19;
    bytes32 internal constant SLH_VERIFIER_RUNTIME_KECCAK =
        0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
}
