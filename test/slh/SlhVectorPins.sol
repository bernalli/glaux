// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// SHA-256 of the two vector manifests, written by scripts/slh/gen_slh_vectors.py (do not edit).
/// `gen_slh_vectors.py --check` fails when this file and the manifests disagree.
library SlhVectorPins {
    bytes32 internal constant ACVP_MANIFEST = 0x55dfb958c92ed99bef6ba6b0a35859d27b0e0fc8bda7e6cd7d1b12193676b351;
    bytes32 internal constant DIFF_MANIFEST = 0x1c6f60b2fc23b3cc676384aba77b40af1aa2ab25de928c78adf10cd4840116fc;
}
