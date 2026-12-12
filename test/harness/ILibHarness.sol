// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Raised by the harness for a raw tag it does not know, and by `raise` for an index outside 0..7.
error UnknownTag();
/// @dev Raised by the `op` raw entry for a selector whose grammar it does not parse.
error Unsupported();

struct ValueOut {
    uint256 value;
    uint256 end;
}

struct HashOut {
    bytes32 hash;
    uint256 end;
}

struct HdrOut {
    uint256 n;
    uint256 i0;
    uint256 i1;
    uint256 end;
}

struct CurveOpeningOut {
    uint256 n;
    uint256 i0;
    uint256 i1;
    uint8 kind0;
    bytes key0; // revealed key at i0: 64 B for kinds 1-2, 20 B for kinds 3-4
    uint8 kind1;
    bytes key1; // revealed key at i1
    bytes32[4] slotHashes; // positions 0..n-1: computed slotHash for i0/i1, given for the others; position 3 = 0 when n = 3
    bytes32 x; // X as read
    bytes32 c; // c = keccak256(0x10 || uint8 n || slotHashes[0..n-1] || X)
    uint256 end;
}

struct CurveSigOut {
    uint8 kind;
    bytes authenticatorData; // kind 2 only; empty otherwise
    bytes fields; // kind 2 only; empty otherwise
    bytes32 r; // kinds 1-2: r; kinds 3-4: r
    bytes32 s; // kinds 1-2: s; kinds 3-4: vs (EIP-2098, unsplit)
    uint256 end;
}

struct CallOut {
    address to;
    uint256 value;
    uint32 minCallGas;
    bytes data;
}

struct CallsOut {
    CallOut[] calls;
    uint256 end;
}

struct UpdateBlockOut {
    CurveOpeningOut opening;
    CurveSigOut sig0;
    CurveSigOut sig1;
    uint8 op;
    uint8 index;
    bytes32 pqRoot;
    bytes32 oldSalt;
    bytes32 newSalt;
    uint8 newKind; // REPLACE/ADD only; zero otherwise
    bytes newKey; // REPLACE/ADD only; empty otherwise
    CurveSigOut newSig; // REPLACE/ADD only; every field zero/empty otherwise (end = 0)
    bytes32[4] newKeyIds; // INIT_RESERVE only; zero otherwise
    address module; // SET_MODULE only; zero otherwise
    bytes32 moduleCodeHash; // SET_MODULE only; zero otherwise
    bytes32 initPolicyHash; // SET_MODULE only; zero otherwise
    uint256 end;
}

struct HashOpeningOut {
    uint256 n;
    bytes32[4] slotHashes;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 salt;
    bytes32 pqRoot; // computed
    bytes32 x; // computed
    bytes32 c; // computed
    uint256 end;
}

struct PqSigOut {
    uint8 index;
    bytes32 pk;
    bytes sig; // the 7856 B
    uint256 end;
}

struct PqPairOut {
    PqSigOut a;
    PqSigOut b;
    uint256 end;
}

struct OpOut {
    bytes4 selector;
    uint256 end;
}

struct SigBodyOut {
    uint40 validUntil;
    CurveOpeningOut opening;
    CurveSigOut sig0;
    CurveSigOut sig1;
}

struct Exec4337Out {
    bytes4 selector;
    bytes32 expectedConfig;
    uint16 expectedUpdateNonce;
    CallOut[] calls;
}

struct StateOut {
    uint256 nonce;
    uint256 updateNonce;
    bool modePq;
    bool lock;
    bool rotated;
    bool upgraded;
    bool anchored;
    uint256 reserved; // bits 61-63, as a 3-bit integer
    uint256 commitmentHigh; // st >> 64
}

/// @notice ABI surface of the test harness that adapts the pure libraries. Raw element parsers are reached through
/// the harness fallback with `tag(4) || off(4) || input` (curveSig: `tag || off || kind(1) || input`); the element
/// starts `off` bytes into `input` and every `end` of the output is relative to `input`. The `op` entry is
/// `tag(4) || operation calldata` (see HarnessTags.sol).
interface ILibHarness {
    // Embedded slices: the limit is the slice end; bytes after the slice are never read.
    function parseEmbeddedSig(bytes calldata sig) external view returns (SigBodyOut memory);
    function parseEmbeddedExec4337(bytes calldata callData) external view returns (Exec4337Out memory);

    // Expiry.
    function checkValidUntil(uint40 v) external view;

    // Commitment.
    function slotHash(uint8 kind, bytes calldata key) external pure returns (bytes32);
    function keyId(bytes32 pk) external pure returns (bytes32);
    function pqRoot(uint32 pqEpoch, bytes32[4] calldata keyIds) external pure returns (bytes32);
    function commitX(bytes32 root, bytes32 salt) external pure returns (bytes32);
    function commitC(uint8 n, bytes32[4] calldata slotHashes, bytes32 x) external pure returns (bytes32);
    function create2Address(bytes32 c, bytes32 initHash) external pure returns (address);
    function checkCommitment(uint256 st, bytes32 c, bytes32 initHash) external view;
    function withCommitment(uint256 st, bytes32 c) external pure returns (uint256);
    function cloneInitCode(address impl) external pure returns (bytes memory);
    function initHash(address impl) external pure returns (bytes32);
    function checkIndexRule(uint8 op, uint8 index, uint256 n) external pure;

    // Digests.
    function wrap(bytes32 structHash) external view returns (bytes32);
    function spendDigest(uint64 nonce, uint40 validUntil, bytes32 callsHash) external view returns (bytes32);
    function userOpDigest(bytes32 userOpHash, uint40 validUntil) external view returns (bytes32);
    function messageDigest(bytes32 hash, uint40 validUntil) external view returns (bytes32);
    function configDigest(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        external
        view
        returns (bytes32);
    function pqCertDigest(bytes32 oldPqRoot, bytes32 newPqRoot) external view returns (bytes32);
    function migraDigest(bytes32 pqRoot, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        external
        view
        returns (bytes32);
    function pqModuleDigest(
        bytes32 pqRoot,
        uint32 moduleEpoch,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash
    ) external view returns (bytes32);
    function domainSeparator() external view returns (bytes32);
    function eip712TypedDigest(bytes32 structHash) external view returns (bytes32);

    // State.
    function nonceOf(uint256 st) external pure returns (uint256);
    function updateNonceOf(uint256 st) external pure returns (uint256);
    function bumpNonce(uint256 st) external pure returns (uint256);
    function bumpUpdateNonce(uint256 st) external pure returns (uint256);
    function bumpEpoch(uint32 e) external pure returns (uint32);
    function requireAnchored(uint256 st) external pure;
    function requireClear(uint256 st, uint256 mask) external pure;
    function loadState() external view returns (uint256);
    function storeState(uint256 st) external;
    function loadPqRoot() external view returns (bytes32);
    function storePqRoot(bytes32 r) external;
    function decodeState(uint256 st) external pure returns (StateOut memory);
    function packModule(address module, uint32 moduleEpoch) external pure returns (uint256);
    function unpackModule(uint256 word) external pure returns (address module, uint32 moduleEpoch);

    // Errors and events.
    function raise(uint8 i) external pure;
    function emitExecuted(bytes32 digest) external;
    function emitKeyChanged(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt) external;
    function emitPqChanged(uint32 pqEpoch, bytes32[4] calldata keyIds) external;
    function emitMigrated(address module, bytes32 moduleCodeHash, bytes32 initPolicyHash) external;
    function emitModuleChanged(uint32 moduleEpoch, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        external;
    function emitConfigured(
        uint8 n,
        bytes32[4] calldata slotHashes,
        uint32 pqEpoch,
        bytes32[4] calldata keyIds,
        bytes32 salt
    ) external;
}
