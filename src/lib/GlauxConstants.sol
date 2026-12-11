// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

uint256 constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
uint256 constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
uint256 constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
uint256 constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
uint256 constant PQ_SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
uint256 constant PQ_SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;
uint256 constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;
uint256 constant INIT_POLICY_SLOT = uint256(keccak256("glaux.account.initPolicy")) - 1;
uint256 constant NONCE_MAX = 2 ** 40 - 1;
uint256 constant UPDATE_NONCE_MAX = 2 ** 16 - 1;
uint256 constant EPOCH_MAX = 2 ** 32 - 1;
uint256 constant MODE_PQ = 1 << 56;
uint256 constant LOCK = 1 << 57;
uint256 constant ROTATED = 1 << 58;
uint256 constant UPGRADED = 1 << 59;
uint256 constant ANCHORED = 1 << 60;
uint256 constant RESERVED_BITS = 7 << 61;
uint256 constant LOW64 = 2 ** 64 - 1;

uint8 constant TAG_C = 0x10;
uint8 constant TAG_X = 0x11;
uint8 constant TAG_PQ = 0x12;
uint8 constant KIND_P256_RAW = 1;
uint8 constant KIND_P256_WEBAUTHN = 2;
uint8 constant KIND_SECP256K1_RAW = 3;
uint8 constant KIND_SECP256K1_EIP712 = 4;
uint8 constant OP_REPLACE = 1;
uint8 constant OP_ADD = 2;
uint8 constant OP_REMOVE = 3;
uint8 constant OP_INIT_RESERVE = 4;
uint8 constant OP_SET_MODULE = 5;

bytes4 constant SEL_SPEND = bytes4(keccak256("glaux.spend"));
bytes4 constant SEL_UPDATE_SPEND = bytes4(keccak256("glaux.updateAndSpend"));
bytes4 constant SEL_CONFIG = bytes4(keccak256("glaux.config"));
bytes4 constant SEL_PQ_CERT = bytes4(keccak256("glaux.pqCert"));
bytes4 constant SEL_MIGRA = bytes4(keccak256("glaux.migra"));
bytes4 constant SEL_PQ_SPEND = bytes4(keccak256("glaux.pqSpend"));
bytes4 constant SEL_PQ_MODULE = bytes4(keccak256("glaux.pqSetModule"));
bytes4 constant SEL_PUBLISH = bytes4(keccak256("glaux.publishConfig"));
bytes4 constant SEL_INIT = bytes4(keccak256("glaux.initialize"));
bytes4 constant SEL_EXEC4337 = bytes4(keccak256("glaux.execute4337WithCallGas"));
bytes4 constant SEL_UPGRADE = bytes4(keccak256("glaux.upgrade"));
bytes4 constant SEL_LAYOUT = bytes4(keccak256("glauxCoreUpgradeLayout()"));
bytes32 constant CORE_LAYOUT = keccak256("glaux.coreUpgrade.layout.v1");
bytes32 constant UPGRADE_TYPEHASH = keccak256(
    "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)"
);
bytes4 constant SEL_DECODE_VALIDATION = bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"));

function isCompactSelector(bytes4 sel) pure returns (bool) {
    return sel == SEL_SPEND || sel == SEL_UPDATE_SPEND || sel == SEL_CONFIG || sel == SEL_PQ_CERT || sel == SEL_MIGRA
        || sel == SEL_PQ_SPEND || sel == SEL_PQ_MODULE || sel == SEL_PUBLISH || sel == SEL_INIT || sel == SEL_EXEC4337
        || sel == SEL_UPGRADE;
}

bytes32 constant VOTE_TYPEHASH = keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
bytes32 constant SPEND_TYPEHASH =
    keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
bytes32 constant CALL_TYPEHASH = keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");
bytes32 constant USEROP_TYPEHASH = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
bytes32 constant MESSAGE_TYPEHASH = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
bytes32 constant CONFIG_TYPEHASH =
    keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
bytes32 constant PQCERT_TYPEHASH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
bytes32 constant PQCERTKEY_TYPEHASH =
    keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
bytes32 constant MIGRA_TYPEHASH =
    keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
bytes32 constant PQSPEND_TYPEHASH =
    keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
bytes32 constant PQMODULE_TYPEHASH = keccak256(
    "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
);
bytes32 constant CONFIG_VOTE_TYPEHASH = keccak256(
    "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant MODULE_CONFIG_VOTE_TYPEHASH = keccak256(
    "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant RESERVE_CONFIG_VOTE_TYPEHASH = keccak256(
    "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant SPEND_VOTE_TYPEHASH = keccak256(
    "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant USEROP_VOTE_TYPEHASH =
    keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
bytes32 constant MESSAGE_VOTE_TYPEHASH = keccak256(
    "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
);
bytes32 constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
bytes32 constant BIRTHPQ_TYPEHASH = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
bytes32 constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,address verifyingContract)");
bytes32 constant DOMAIN_NAME_HASH = keccak256("Glaux");
bytes32 constant DOMAIN_VERSION_HASH = keccak256("1");

address constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
address constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
// Runtime code hash of the vendored software P-256 verifier. Constructors compare it; no runtime carries it.
bytes32 constant P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4;
// Runtime code hash of the SLH-DSA-SHA2-128s verifier. GlauxChecks compares it in its constructor; no runtime carries it.
bytes32 constant SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039;
uint256 constant AD_LEN_MIN = 37;
uint256 constant AD_LEN_MAX = 255;
uint256 constant CF_LEN_MAX = 1966;
uint256 constant SLH_PK_LEN = 32;
uint256 constant SLH_SIG_LEN = 7856;
uint256 constant PQ_OPENING_LEN = 132;
uint256 constant PQ_SIG_LEN = 7889;
uint256 constant PQ_PAIR_LEN = 15778;
uint256 constant PQ_PROOF_LEN = 7889;
uint256 constant ENTRY_HEAD_LEN = 34;

error BadState();
error BadEncoding();
error BadConfig();
error BadAuth();
error Expired();
error Overflow();
error Duplicate();
error NoModule();

event Executed(bytes32 indexed digest) anonymous;
event KeyChanged(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt);
event PqChanged(uint32 pqEpoch, bytes32[4] keyIds);
event Migrated(address module, bytes32 moduleCodeHash, bytes32 initPolicyHash);
event Upgraded(uint32 n, address destination, bytes32 codeHash);
event ModuleChanged(uint32 moduleEpoch, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash);
event Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt);
// Discovery index: one log per curve slot hash entering the configuration, at birth and on REPLACE or ADD.
event Discover(bytes32 indexed slotHash);

bytes32 constant PQRESERVEKEY_TYPEHASH =
    keccak256("GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)");
