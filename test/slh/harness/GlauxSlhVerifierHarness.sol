// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "../../../src/GlauxSlhVerifier.sol";

/// @notice Test-only exposure of FIPS 205 Algorithm 20 (`slh_verify_internal` on an opaque M').
/// @dev The deployed verifier has no such entry point; this harness exists only in tests, to run the
/// ACVP vectors of the internal and pre-hash interfaces against the same code as `verifyPure`.
contract GlauxSlhVerifierHarness is GlauxSlhVerifier {
    function exposedVerifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return _verifyInternal(pk, mPrime, sig);
    }
}
