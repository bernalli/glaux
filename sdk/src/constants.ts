// SPDX-License-Identifier: MIT

/**
 * Closed constants of the account.
 *
 * Selectors, typehashes, storage slots and event topics are derived from their ASCII preimages. Integers are
 * the bit positions, bounds and lengths of the specification.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import { type Address, type Hex, type Hex32, bytesToHex, bytesToUint, uintToBytes } from "./bytes.js";
import { CodecError } from "./errors.js";

function asciiBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code > 0x7f) {
      throw new CodecError("a constant preimage must be ASCII");
    }
    out[index] = code;
  }
  return out;
}

/** keccak256 of an ASCII string. */
function hashOf(text: string): Hex32 {
  return bytesToHex(keccak_256(asciiBytes(text)));
}

/** The first four bytes of keccak256 of an ASCII string. */
function selectorOf(text: string): Hex {
  return bytesToHex(keccak_256(asciiBytes(text)).subarray(0, 4));
}

/** The storage slot `uint256(keccak256(name)) - 1`, as a 32-byte word. */
function slotOf(name: string): Hex32 {
  return bytesToHex(uintToBytes(bytesToUint(keccak_256(asciiBytes(name))) - 1n, 32));
}

// ---------------------------------------------------------------------------------------------------------------
// Compact selectors: bytes4(keccak256(<string>)), in the order of the operation table.
// ---------------------------------------------------------------------------------------------------------------

export const SEL_SPEND: Hex = selectorOf("glaux.spend");
export const SEL_UPDATE_SPEND: Hex = selectorOf("glaux.updateAndSpend");
export const SEL_CONFIG: Hex = selectorOf("glaux.config");
export const SEL_PQ_CERT: Hex = selectorOf("glaux.pqCert");
export const SEL_MIGRA: Hex = selectorOf("glaux.migra");
export const SEL_PQ_SPEND: Hex = selectorOf("glaux.pqSpend");
export const SEL_PQ_MODULE: Hex = selectorOf("glaux.pqSetModule");
export const SEL_PUBLISH: Hex = selectorOf("glaux.publishConfig");
export const SEL_INIT: Hex = selectorOf("glaux.initialize");
export const SEL_EXEC4337: Hex = selectorOf("glaux.execute4337WithCallGas");
export const SEL_UPGRADE: Hex = selectorOf("glaux.upgrade");

/** The eleven compact selectors by name, in table order. */
export const COMPACT_SELECTORS = Object.freeze({
  SEL_SPEND,
  SEL_UPDATE_SPEND,
  SEL_CONFIG,
  SEL_PQ_CERT,
  SEL_MIGRA,
  SEL_PQ_SPEND,
  SEL_PQ_MODULE,
  SEL_PUBLISH,
  SEL_INIT,
  SEL_EXEC4337,
  SEL_UPGRADE,
});

/** Layout probe implemented by a core upgrade target. */
export const SEL_LAYOUT: Hex = selectorOf("glauxCoreUpgradeLayout()");
/** Layout identifier returned by a compatible core upgrade target. */
export const CORE_LAYOUT: Hex32 = hashOf("glaux.coreUpgrade.layout.v1");

// ---------------------------------------------------------------------------------------------------------------
// ABI selectors of the account, from the canonical signatures.
// ---------------------------------------------------------------------------------------------------------------

/** ABI tuple of the ERC-4337 v0.7 packed user operation. */
export const PACKED_USER_OPERATION_ABI = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";

export const ABI_VALIDATE_USER_OP: Hex = selectorOf(`validateUserOp(${PACKED_USER_OPERATION_ABI},bytes32,uint256)`);
export const ABI_IS_VALID_SIGNATURE: Hex = selectorOf("isValidSignature(bytes32,bytes)");
export const ABI_SUPPORTS_INTERFACE: Hex = selectorOf("supportsInterface(bytes4)");
export const ABI_ON_ERC721_RECEIVED: Hex = selectorOf("onERC721Received(address,address,uint256,bytes)");
export const ABI_ON_ERC1155_RECEIVED: Hex = selectorOf("onERC1155Received(address,address,uint256,uint256,bytes)");
export const ABI_ON_ERC1155_BATCH_RECEIVED: Hex = selectorOf(
  "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
);
export const ABI_TOKENS_RECEIVED: Hex = selectorOf("tokensReceived(address,address,address,uint256,bytes,bytes)");
export const ABI_STATE: Hex = selectorOf("state()");
export const ABI_MODULE: Hex = selectorOf("module()");
export const ABI_INIT_HASH: Hex = selectorOf("initHash()");
export const ABI_PQ_ROOT: Hex = selectorOf("pqRoot()");
export const ABI_IS_PQ_MODE: Hex = selectorOf("isPqMode()");
export const ABI_DECODE_VALIDATION: Hex = selectorOf("decodeValidation(uint8,bytes,bytes,bytes32)");

/** ERC-165 interface ID of `pqRoot() ^ isPqMode()`. */
export const IID_PQ_RESERVE: Hex = "0xc73bddda";

/** The thirteen ABI selectors of the account by name. */
export const ABI_SELECTORS = Object.freeze({
  ABI_VALIDATE_USER_OP,
  ABI_IS_VALID_SIGNATURE,
  ABI_SUPPORTS_INTERFACE,
  ABI_ON_ERC721_RECEIVED,
  ABI_ON_ERC1155_RECEIVED,
  ABI_ON_ERC1155_BATCH_RECEIVED,
  ABI_TOKENS_RECEIVED,
  ABI_STATE,
  ABI_MODULE,
  ABI_INIT_HASH,
  ABI_PQ_ROOT,
  ABI_IS_PQ_MODE,
  ABI_DECODE_VALIDATION,
});

// ---------------------------------------------------------------------------------------------------------------
// Typehashes of the signature domains.
// ---------------------------------------------------------------------------------------------------------------

export const VOTE_TYPEHASH: Hex32 = hashOf("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
export const SPEND_TYPEHASH: Hex32 = hashOf(
  "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
);
export const CALL_TYPEHASH: Hex32 = hashOf("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");
export const USEROP_TYPEHASH: Hex32 = hashOf("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
export const MESSAGE_TYPEHASH: Hex32 = hashOf("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
export const CONFIG_TYPEHASH: Hex32 = hashOf(
  "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
);
export const PQCERT_TYPEHASH: Hex32 = hashOf("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
export const PQCERTKEY_TYPEHASH: Hex32 = hashOf(
  "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)",
);
export const MIGRA_TYPEHASH: Hex32 = hashOf("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
export const PQSPEND_TYPEHASH: Hex32 = hashOf(
  "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
);
export const PQMODULE_TYPEHASH: Hex32 = hashOf(
  "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
);
export const UPGRADE_TYPEHASH: Hex32 = hashOf(
  "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)",
);
export const CONFIG_VOTE_TYPEHASH: Hex32 = hashOf(
  "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const MODULE_CONFIG_VOTE_TYPEHASH = hashOf(
  "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const RESERVE_CONFIG_VOTE_TYPEHASH: Hex32 = hashOf(
  "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const SPEND_VOTE_TYPEHASH: Hex32 = hashOf(
  "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const USEROP_VOTE_TYPEHASH: Hex32 = hashOf(
  "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const MESSAGE_VOTE_TYPEHASH: Hex32 = hashOf(
  "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)",
);
export const BIRTH_TYPEHASH: Hex32 = hashOf("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
export const BIRTHPQ_TYPEHASH: Hex32 = hashOf("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
export const PQRESERVEKEY_TYPEHASH: Hex32 = hashOf(
  "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)",
);

/** The twenty-one operational typehashes by name. */
export const TYPEHASHES = Object.freeze({
  VOTE_TYPEHASH,
  SPEND_TYPEHASH,
  CALL_TYPEHASH,
  USEROP_TYPEHASH,
  MESSAGE_TYPEHASH,
  CONFIG_TYPEHASH,
  PQCERT_TYPEHASH,
  PQCERTKEY_TYPEHASH,
  MIGRA_TYPEHASH,
  PQSPEND_TYPEHASH,
  PQMODULE_TYPEHASH,
  UPGRADE_TYPEHASH,
  CONFIG_VOTE_TYPEHASH,
  MODULE_CONFIG_VOTE_TYPEHASH,
  RESERVE_CONFIG_VOTE_TYPEHASH,
  SPEND_VOTE_TYPEHASH,
  USEROP_VOTE_TYPEHASH,
  MESSAGE_VOTE_TYPEHASH,
  BIRTH_TYPEHASH,
  BIRTHPQ_TYPEHASH,
  PQRESERVEKEY_TYPEHASH,
});

/** Name of the EIP-712 domain of kind 4. */
export const DOMAIN_NAME = "Glaux";
/** Version of the EIP-712 domain of kind 4. */
export const DOMAIN_VERSION = "1";
/** The domain has no chainId: the structs that must not travel between networks carry `chainId` as a member. */
export const DOMAIN_TYPEHASH: Hex32 = hashOf("EIP712Domain(string name,string version,address verifyingContract)");
export const DOMAIN_NAME_HASH: Hex32 = hashOf(DOMAIN_NAME);
export const DOMAIN_VERSION_HASH: Hex32 = hashOf(DOMAIN_VERSION);

// ---------------------------------------------------------------------------------------------------------------
// Storage slots: uint256(keccak256(<string>)) - 1.
// ---------------------------------------------------------------------------------------------------------------

export const STATE_SLOT: Hex32 = slotOf("glaux.account.state");
export const PQ_ROOT_SLOT: Hex32 = slotOf("glaux.account.pqRoot");
export const MODULE_SLOT: Hex32 = slotOf("glaux.account.module");
export const MODULE_HASH_SLOT: Hex32 = slotOf("glaux.account.moduleHash");
export const INIT_POLICY_SLOT = slotOf("glaux.account.initPolicy");
export const PUBLISHED_SLOT: Hex32 = slotOf("glaux.account.published");
export const PQ_SCHEME_SLOT: Hex32 = slotOf("glaux.account.pqScheme");
export const PQ_SCHEME_HASH_SLOT: Hex32 = slotOf("glaux.account.pqSchemeHash");

/** The eight storage slots of the account by name. */
export const STORAGE_SLOTS = Object.freeze({
  STATE_SLOT,
  PQ_ROOT_SLOT,
  MODULE_SLOT,
  MODULE_HASH_SLOT,
  INIT_POLICY_SLOT,
  PUBLISHED_SLOT,
  PQ_SCHEME_SLOT,
  PQ_SCHEME_HASH_SLOT,
});

// ---------------------------------------------------------------------------------------------------------------
// Layout of the word stored at STATE_SLOT.
// ---------------------------------------------------------------------------------------------------------------

/** Mask of the spend nonce, bits 0 to 39. */
export const NONCE_MAX = (1n << 40n) - 1n;
/** Bit position of the configuration nonce. */
export const UPDATE_NONCE_SHIFT = 40n;
/** Maximum of the configuration nonce, bits 40 to 55. */
export const UPDATE_NONCE_MAX = (1n << 16n) - 1n;
/** Maximum of the PQ epoch and of the module epoch. */
export const EPOCH_MAX = (1n << 32n) - 1n;
export const MODE_PQ = 1n << 56n;
export const LOCK = 1n << 57n;
export const ROTATED = 1n << 58n;
export const UPGRADED = 1n << 59n;
export const ANCHORED = 1n << 60n;
/** Bit position of the three reserved bits. */
export const RESERVED_SHIFT = 61n;
/** Mask of the three reserved bits, 61 to 63. */
export const RESERVED_BITS = 7n << RESERVED_SHIFT;
/** Mask of the low 64 bits: counters, flags and reserved bits. */
export const LOW64 = (1n << 64n) - 1n;
/** Bit position of the high 192 bits of the commitment. */
export const COMMITMENT_SHIFT = 64n;

// ---------------------------------------------------------------------------------------------------------------
// Tags, key kinds and configuration operations.
// ---------------------------------------------------------------------------------------------------------------

export const TAG_C = 0x10;
export const TAG_X = 0x11;
export const TAG_PQ = 0x12;

export const KIND_P256_RAW = 1;
export const KIND_P256_WEBAUTHN = 2;
export const KIND_SECP256K1_RAW = 3;
export const KIND_SECP256K1_EIP712 = 4;

export const OP_REPLACE = 1;
export const OP_ADD = 2;
export const OP_REMOVE = 3;
export const OP_INIT_RESERVE = 4;
export const OP_SET_MODULE = 5;

/** Length of a P-256 public point, `x || y`. */
export const P256_POINT_LENGTH = 64;
/** Length of an SLH-DSA-SHA2-128s public value. */
export const SLH_PK_LEN = 32;
/** Number of positions of the PQ reserve. */
export const PQ_SLOTS = 4;

/** Characters of the unpadded base64url form of a 32-byte digest. */
export const CHALLENGE_LENGTH = 43;
/** Maximum length of the reconstructed clientDataJSON. */
export const CLIENT_DATA_JSON_LEN_MAX = 2048;
/** Maximum length of the opaque clientDataJSON fields: 2048 minus the 82 fixed bytes. */
export const CF_LEN_MAX = 1966;

/**
 * Gas reserved around each call of a spend, on top of the signed `minCallGas`: two cold accesses, value transfer,
 * account creation and local instructions.
 */
export const CALL_OVERHEAD = 39_456;

/**
 * Gas reserved around a call of a spend that transfers value to an account with no balance and no code, in place of
 * `CALL_OVERHEAD`: the call may create the account, and the bound leaves headroom for a fork that reprices account
 * creation. A call with zero value never takes it.
 */
export const CALL_OVERHEAD_NEW_ACCOUNT = 250_000;

// ---------------------------------------------------------------------------------------------------------------
// Addresses and fixed hashes.
// ---------------------------------------------------------------------------------------------------------------

/** The deterministic deployment proxy that creates every clone with CREATE2. */
export const NICK: Address = "0x4e59b44847b379578588920ca78fbf26c0b4956c";
/** The ERC-4337 EntryPoint v0.7. */
export const ENTRYPOINT: Address = "0x0000000071727de22e5e9d8baf0edac6f37da032";
export const ZERO_ADDRESS: Address = "0x0000000000000000000000000000000000000000";
export const ZERO_WORD: Hex32 = "0x0000000000000000000000000000000000000000000000000000000000000000";
/** keccak256 of empty code. */
export const EMPTY_CODE_HASH: Hex32 = hashOf("");

// ---------------------------------------------------------------------------------------------------------------
// Event topics. `Executed(bytes32 indexed digest)` is anonymous and has no topic0.
// ---------------------------------------------------------------------------------------------------------------

export const TOPIC_KEY_CHANGED: Hex32 = hashOf("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)");
export const TOPIC_PQ_CHANGED: Hex32 = hashOf("PqChanged(uint32,bytes32[4])");
export const TOPIC_MIGRATED: Hex32 = hashOf("Migrated(address,bytes32,bytes32)");
export const TOPIC_MODULE_CHANGED: Hex32 = hashOf("ModuleChanged(uint32,address,bytes32,bytes32)");
export const TOPIC_CONFIGURED: Hex32 = hashOf("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
/** `Discover(bytes32 indexed slotHash)`: the slot hash is the second topic and the data is empty. */
export const TOPIC_DISCOVER: Hex32 = hashOf("Discover(bytes32)");
export const EVENT_UPGRADED: Hex32 = hashOf("Upgraded(uint32,address,bytes32)");

/** The topic0 of every non-anonymous event by name. */
export const EVENT_TOPICS = Object.freeze({
  TOPIC_KEY_CHANGED,
  TOPIC_PQ_CHANGED,
  TOPIC_MIGRATED,
  TOPIC_MODULE_CHANGED,
  TOPIC_CONFIGURED,
  TOPIC_DISCOVER,
  EVENT_UPGRADED,
});

// ---------------------------------------------------------------------------------------------------------------
// Custom error selectors, in the normative order.
// ---------------------------------------------------------------------------------------------------------------

export const ERR_BAD_STATE: Hex = selectorOf("BadState()");
export const ERR_BAD_ENCODING: Hex = selectorOf("BadEncoding()");
export const ERR_BAD_CONFIG: Hex = selectorOf("BadConfig()");
export const ERR_BAD_AUTH: Hex = selectorOf("BadAuth()");
export const ERR_EXPIRED: Hex = selectorOf("Expired()");
export const ERR_OVERFLOW: Hex = selectorOf("Overflow()");
export const ERR_DUPLICATE: Hex = selectorOf("Duplicate()");
export const ERR_NO_MODULE: Hex = selectorOf("NoModule()");

/** The eight custom error selectors by name. */
export const ERROR_SELECTORS = Object.freeze({
  ERR_BAD_STATE,
  ERR_BAD_ENCODING,
  ERR_BAD_CONFIG,
  ERR_BAD_AUTH,
  ERR_EXPIRED,
  ERR_OVERFLOW,
  ERR_DUPLICATE,
  ERR_NO_MODULE,
});
