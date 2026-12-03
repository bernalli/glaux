// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Backend stubs for the address of the SLH verifier, on the model of the stubs of the reserve fixture
// (RevertingSlhVerifier, NonCanonicalSlhVerifier and WideSlhVerifier, which the tests reuse as they are). Each one
// answers every call the same way, whatever the calldata. They exercise the map of the infrastructure failures of
// the possession step; none of them proves possession, and no test uses one as a positive.

/// @notice Succeeds with empty returndata.
contract PqaEmptyReturnBackend {
    fallback() external {
        assembly {
            return(0, 0)
        }
    }
}

/// @notice Succeeds with 31 bytes, the last one 0x01: one byte short of the canonical word 1.
contract PqaShortBackend {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(1, 31)
        }
    }
}

/// @notice Succeeds with 33 bytes: the canonical word 1 followed by one zero byte.
contract PqaLongBackend {
    fallback() external {
        assembly {
            mstore(0, 1)
            mstore(32, 0)
            return(0, 33)
        }
    }
}

/// @notice Succeeds with the 32-byte word type(uint256).max.
contract PqaMaxWordBackend {
    fallback() external {
        assembly {
            mstore(0, not(0))
            return(0, 32)
        }
    }
}

/// @notice Succeeds with the 32-byte word 0x0101: the low byte is 1, the word is not.
contract PqaDirtyWordBackend {
    fallback() external {
        assembly {
            mstore(0, 0x0101)
            return(0, 32)
        }
    }
}

/// @notice Reverts with the 32-byte word 1 as revert data: a failed call that carries the canonical answer.
contract PqaRevertWithOneBackend {
    fallback() external {
        assembly {
            mstore(0, 1)
            revert(0, 32)
        }
    }
}

/// @notice Halts with INVALID: the frame consumes all the gas it was given.
contract PqaBurnBackend {
    fallback() external {
        assembly {
            invalid()
        }
    }
}

/// @notice Succeeds with the canonical word 0: a well-formed verdict "invalid signature".
contract PqaRejectAllBackend {
    fallback() external {
        assembly {
            mstore(0, 0)
            return(0, 32)
        }
    }
}

/// @notice Succeeds with the canonical word 1 for any input. A mock for the order of the checks only: it shows which
/// checks the account performs itself. It is never the backend of a positive test.
contract PqaAcceptAllBackend {
    fallback() external {
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}
