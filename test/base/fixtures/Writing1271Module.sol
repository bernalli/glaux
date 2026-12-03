// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Single-effect controls for qualifying ERC-1271 in a zero-value CALL (spec §8.1).
contract Writing1271Module {
    enum Effect {
        Store,
        Log,
        Pay
    }

    Effect private immutable EFFECT;
    event SignatureChecked();

    constructor(Effect effect) {
        EFFECT = effect;
    }

    function isValidSignature(bytes32, bytes calldata) external returns (bytes4) {
        if (EFFECT == Effect.Store) {
            bytes32 scratch = keccak256("glaux.test.signature.scratch");
            assembly ("memory-safe") {
                sstore(scratch, 0)
            }
        } else if (EFFECT == Effect.Log) {
            emit SignatureChecked();
        } else {
            // A self-payment leaves both observed balances unchanged. Only the CALL trace detects it.
            (bool ok,) = address(this).call{value: 1}("");
            require(ok, "self-payment failed");
        }
        return 0x1626ba7e;
    }
}
