// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {GlauxEncoder} from "../lib/GlauxEncoder.sol";

struct ValidationOutcome {
    bool returned;
    uint256 word;
    uint256 prefund;
}

library ValidationObservation {
    function matches(ValidationOutcome memory expected, bool ok, bytes memory ret, uint256 prefundCalls)
        internal
        pure
        returns (bool)
    {
        return ok == expected.returned && (!ok || keccak256(ret) == keccak256(abi.encode(expected.word)))
            && prefundCalls == (expected.prefund == 0 ? 0 : 1);
    }
}

/// @dev Spec §7.2 and §7.3. Use the compiler's typed field reader in the wrapper's order. The fixed corpus has
/// one signed operation and no valid birth segment. Matching its signed inputs is an independent oracle for
/// final validation within this corpus. A clone at state zero cannot become anchored with these inputs.
contract ValidationDispatchModel {
    bytes32 private immutable SIGNATURE;
    bytes32 private immutable CALL_DATA;
    bytes32 private immutable DIGEST;
    uint256 private immutable VALIDATION_DATA;
    bool private immutable ANCHORED;

    constructor(bytes memory canonicalArguments, uint256 validationData, bool anchored) {
        (PackedUserOperation memory op, bytes32 digest,) =
            abi.decode(canonicalArguments, (PackedUserOperation, bytes32, uint256));
        SIGNATURE = keccak256(op.signature);
        CALL_DATA = keccak256(op.callData);
        DIGEST = digest;
        VALIDATION_DATA = validationData;
        ANCHORED = anchored;
    }

    function entryPointOutcome(bytes memory data) external view returns (ValidationOutcome memory outcome) {
        (outcome.returned, data) = address(this).staticcall(data);
        if (outcome.returned) (outcome.word, outcome.prefund) = abi.decode(data, (uint256, uint256));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 digest, uint256 missing)
        external
        view
        returns (uint256 word, uint256 prefund)
    {
        // v0.6.0: callData is read first. On an anchored account without a module (the only anchored fixture of the
        // corpus), an operation whose callData does not start with SEL_EXEC4337 never enters the native decoder: the
        // account answers 1 with no prefund, and the signature is never read. An unborn account has no such rung.
        bytes calldata cd = op.callData;
        if (ANCHORED && !(cd.length >= 4 && bytes4(cd[:4]) == GlauxEncoder.EXEC4337)) return (1, 0);
        bytes calldata sig = op.signature;
        uint256 prefix = _prefixEnd(sig);
        if (prefix == 0) return (1, 0);
        if (!ANCHORED && prefix != sig.length) return (1, 0);

        // Fetch callData even when final validation will fail on the account state or the signed digest.
        bytes32 callsHash = keccak256(op.callData);
        bool valid = ANCHORED && callsHash == CALL_DATA && digest == DIGEST && keccak256(sig) == SIGNATURE;
        return (valid ? VALIDATION_DATA : 1, ANCHORED ? missing : 0);
    }

    /// @dev Spec §5.6. Split the ordinary prefix by grammar, before authenticating either vote.
    function _prefixEnd(bytes calldata sig) private pure returns (uint256) {
        if (sig.length < 6) return 0;
        uint8 hdr = uint8(sig[5]);
        uint256 first = hdr & 3;
        uint256 second = (hdr >> 2) & 3;
        uint256 seats = hdr & 16 == 0 ? 3 : 4;
        if (hdr >> 5 != 0 || first >= second || second >= seats) return 0;

        uint256 cursor = 6;
        uint8[2] memory kinds;
        for (uint256 i = 0; i < seats; i++) {
            if (i != first && i != second) {
                cursor += 32;
                continue;
            }
            if (cursor >= sig.length) return 0;
            uint8 kind = uint8(sig[cursor]);
            if (kind == 0 || kind > 4) return 0;
            kinds[i == first ? 0 : 1] = kind;
            cursor += kind <= 2 ? 65 : 21;
        }
        cursor += 32;
        for (uint256 i = 0; i < kinds.length; i++) {
            if (kinds[i] == 2) {
                if (cursor >= sig.length) return 0;
                uint256 authLength = uint8(sig[cursor]);
                if (authLength < 37) return 0;
                cursor += 1 + authLength;
                if (cursor + 2 > sig.length) return 0;
                uint256 fieldsLength = uint16(bytes2(sig[cursor:cursor + 2]));
                if (fieldsLength > 1966) return 0;
                cursor += 2 + fieldsLength;
            }
            cursor += 64;
        }
        return cursor <= sig.length ? cursor : 0;
    }
}
