// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SigBodyOut, PqSigOut, PqPairOut, CurveSigOut, HashOpeningOut} from "./ILibHarness.sol";
import {PqOpeningOut} from "./ILibHarnessPq.sol";

/// @dev Output of the raw `pqProofs` entry. `end` is relative to the input, as for every raw entry.
struct PqProofsOut {
    PqSigOut[] proofs;
    uint256 end;
}

/// @dev Output of the raw `reserveTail` entry: PqOpeningOld (V), newKeyIds (W), reserveMask(V, W) and one proof per
/// set bit of the mask, in increasing position order.
struct ReserveTailOut {
    PqOpeningOut oldOpening;
    bytes32[4] newKeyIds;
    uint8 mask;
    PqSigOut[] proofs;
    uint256 end;
}

/// @dev One element of BirthCurveProofs: the kind, the key slice (64 B for kinds 1-2, 20 B for kinds 3-4), the
/// computed slotHash(kind, key) and the CurveSig of that kind.
struct BirthCurveProofOut {
    uint8 kind;
    bytes key;
    bytes32 slotHash;
    CurveSigOut sig;
    uint256 end;
}

struct BirthCurveProofsOut {
    BirthCurveProofOut[] proofs;
    uint256 end;
}

/// @dev Output of the raw `birthSegment` entry: HashOpening, BirthCurveProofs(n) and BirthPqProofs.
struct BirthSegmentOut {
    HashOpeningOut opening;
    BirthCurveProofOut[] curveProofs;
    uint8 pqMask;
    PqSigOut[] pqProofs;
    address initialModule; // n = 0 (PQ birth) only; zero otherwise
    bytes32 initialModuleCodeHash; // n = 0 (PQ birth) only; zero otherwise
    bytes32 initPolicyHash; // n = 0 (PQ birth) only; zero otherwise
    uint256 end;
}

/// @dev Output of the raw `entryPrefix` entry. `birth` is zero/empty when `hasBirth` is false; `accountDataOffset`
/// is relative to the input (= off + 34 + birthLen).
struct EntryPrefixOut {
    bytes32 c;
    uint16 birthLen;
    bool hasBirth;
    BirthSegmentOut birth;
    uint256 accountDataOffset;
}

/// @dev Output of the raw `certificate` entry. The opening that `modePq` does not select is zero/empty.
struct CertificateOut {
    bool modePq;
    HashOpeningOut hashOpening;
    PqOpeningOut pqOpening;
    bytes32[4] newKeyIds;
    PqPairOut pair;
    uint8 newMask;
    PqSigOut[] proofs;
    uint256 end;
}

/// @notice ABI surface of LibHarnessExt, the harness of the codec productions added for the birth segment, the
/// reserve tail, the certificate proofs and the ERC-4337 signature split. Raw entries are reached through its
/// fallback with `tag(4) || off(4) || input`, or `tag(4) || off(4) || param(1) || input` for the tags that take a
/// parameter byte (see HarnessTags.sol); every `end` of an output is relative to the input.
interface ILibHarnessExt {
    function reserveMask(bytes32[4] calldata oldKeyIds, bytes32[4] calldata newKeyIds) external pure returns (uint8);
    function newKeyMask(bytes32[4] calldata oldKeyIds, bytes32[4] calldata newKeyIds) external pure returns (uint8);
    function nonzeroMask(bytes32[4] calldata keyIds) external pure returns (uint8);
    /// @dev PD-03 probe: `a` and `b` are `kind(1) || key`, each parsed by GlauxCodec.curveKey within its own slice;
    /// returns GlauxCodec.sameKey and whether the two slot hashes are equal.
    function sameKey(bytes calldata a, bytes calldata b) external pure returns (bool same, bool sameHash);
    function splitEmbeddedUserOpSig(bytes calldata sig)
        external
        view
        returns (SigBodyOut memory body, uint256 prefixLength, uint256 suffixLength);
    function parseEmbeddedUserOpSig(bytes calldata sig)
        external
        view
        returns (SigBodyOut memory body, bool hasBirth, BirthSegmentOut memory birth);
    function birthDigest(bytes32 c, uint8 index, bytes32 subject) external view returns (bytes32);
    function wrap(bytes32 structHash) external view returns (bytes32);
}
