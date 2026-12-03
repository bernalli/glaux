// SPDX-License-Identifier: MIT
pragma solidity 0.8.21;

// Pulls the vendored P-256 software verifier into the build, so that the curve fixture can place the artifact
// "P256Verifier.sol:P256Verifier" at its fixed address. The vendored source pins solc 0.8.21 and needs the IR
// pipeline, so the 0.8.28 test files cannot import it; this file is its own compilation unit.
import {P256Verifier} from "p256-verifier/P256Verifier.sol";
