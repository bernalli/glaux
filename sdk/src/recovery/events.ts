// SPDX-License-Identifier: MIT

/**
 * Chain evidence for recovery: a pinned block, the clone check of an account at that block, strict decoders of the
 * account events and the artifacts (birth segment, update blocks, publications, certificates) carried by a
 * transaction.
 *
 * Everything a provider returns is untrusted: it is parsed strictly and never repaired.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  toBytes,
  toHex,
  toUint,
  utf8ToBytes,
} from "../bytes.js";
import {
  birthCommitment,
  type BirthSegment,
  type Certificate,
  type PqCertificate,
  type UpdateBlock,
  decodeConfigCalldata,
  decodeExecute4337Calldata,
  decodeGlauxEntryCalldata,
  decodeInitializeCalldata,
  decodeMigraCalldata,
  decodePqCertCalldata,
  decodePublishConfigCalldata,
  decodeUpdateAndSpendCalldata,
  decodeUserOpSignature,
  encodeConfigCalldata,
  encodeInitializeCalldata,
} from "../codec/index.js";
import { cloneRuntime, create2Address, decodeStateWord } from "../commitment.js";
import {
  ABI_MODULE,
  ABI_PQ_ROOT,
  ABI_STATE,
  ENTRYPOINT,
  EVENT_UPGRADED,
  EMPTY_CODE_HASH,
  PUBLISHED_SLOT,
  PQ_SCHEME_SLOT,
  PQ_SCHEME_HASH_SLOT,
  PACKED_USER_OPERATION_ABI,
  SEL_CONFIG,
  SEL_EXEC4337,
  SEL_INIT,
  SEL_MIGRA,
  SEL_PQ_CERT,
  SEL_PUBLISH,
  SEL_UPDATE_SPEND,
  TOPIC_CONFIGURED,
  OP_SET_MODULE,
  TOPIC_MIGRATED,
  TOPIC_MODULE_CHANGED,
  TOPIC_KEY_CHANGED,
  TOPIC_PQ_CHANGED,
  ZERO_ADDRESS,
  ZERO_WORD,
} from "../constants.js";
import { CodecError, CommitmentError, EquivocationError, GlauxError } from "../errors.js";
import type { Eip1193Provider } from "../signers/types.js";
import { pinBlockTag, requireBlockTag, requireRecord, rpcData, rpcRead } from "../support.js";
import { type DeploymentRef, validateDeployment } from "./descriptor.js";

// ---------------------------------------------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------------------------------------------

/** The block every read of one recovery run is pinned to. */
export interface PinnedBlock {
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32;
  readonly timestamp: bigint;
}

/** The state of a verified clone at one block. */
export interface OnChainState {
  readonly anchored: boolean;
  readonly rotated: boolean;
  readonly modePq: boolean;
  readonly lock: boolean;
  readonly upgraded: boolean;
  readonly reserved: number;
  readonly nonce: bigint;
  readonly updateNonce: number;
  readonly commitmentPrefix192: Hex;
  readonly pqRoot: Hex32;
  /** module() describes the core after activation, or the scheme before activation. */
  readonly moduleAddress: Address;
  readonly moduleEpoch: number;
  readonly moduleCodeHash: Hex32;
  readonly moduleAvailable: boolean;
  readonly schemeAddress: Address;
  readonly schemeEpoch: number;
  readonly schemeCodeHash: Hex32;
  readonly schemeAvailable: boolean;
  /** Publication slot preserved across a core activation. */
  readonly publicationKey?: Hex32;
  readonly codeHash: Hex32;
}

export interface RpcLog {
  readonly address: Address;
  readonly topics: readonly Hex32[];
  readonly data: Hex;
  readonly blockNumber: bigint;
  readonly blockHash?: Hex32;
  readonly txHash: Hex32;
  readonly logIndex: number;
  readonly removed?: boolean;
}

export interface RpcTx {
  readonly to: Address | null;
  readonly input: Hex;
  readonly txHash: Hex32;
  readonly blockNumber?: bigint;
  readonly from?: Address;
}

/** Where a decoded event was emitted. */
interface LogPosition {
  readonly blockNumber: bigint;
  readonly txHash: Hex32;
  readonly logIndex: number;
}

type FourWords = readonly [Hex32, Hex32, Hex32, Hex32];

export interface ConfiguredEvent extends LogPosition {
  readonly n: number;
  /** The `n` slot hashes in use. */
  readonly slotHashes: readonly Hex32[];
  readonly pqEpoch: number;
  readonly keyIds: FourWords;
  readonly salt: Hex32;
}

export interface UpgradedEvent extends LogPosition {
  readonly epoch: number;
  readonly target: Address;
  readonly codeHash: Hex32;
}

export interface KeyChangedEvent extends LogPosition {
  readonly updateNonce: number;
  readonly op: number;
  readonly index: number;
  readonly subject: Hex32;
  readonly newSalt: Hex32;
}

export interface PqChangedEvent extends LogPosition {
  readonly pqEpoch: number;
  readonly keyIds: FourWords;
}

/** One call carried by a Multicall3 batch. `data` is a copy. */
export interface ExtractedCall {
  readonly to: Address;
  readonly data: Uint8Array;
}

/**
 * What one transaction carries for one account. `raw` is the encoded segment or block.
 *
 * For a transaction to the EntryPoint, `userOps` lists the user operations of the account in execution order, and
 * the other fields assume that every one of them succeeded: `settleUserOps` keeps what the receipt confirms.
 */
export interface TxArtifacts {
  readonly birth?: { readonly raw: Uint8Array; readonly segment: BirthSegment };
  readonly updates: readonly { readonly raw: Uint8Array; readonly block: UpdateBlock }[];
  readonly publishCount: number;
  /**
   * The certificates of the `glaux.pqCert` calls and of the `glaux.migra` calls, in execution order: each emits one
   * `PqChanged`. Each one is under the `PqOpening` of the reserve it opens, the form a Recovery Descriptor records:
   * the slots and the salt of a hash opening are dropped, since they are those of the state the certificate is
   * applied to. Absent when the transaction carries none.
   */
  readonly certificates?: readonly PqCertificate[];
  readonly userOps?: readonly UserOpArtifacts[];
}

/** What one user operation of the account carries. */
export interface UserOpArtifacts {
  /** What `initCode` and `signature` carry: validation runs them whatever the outcome of the execution. */
  readonly validation: TxArtifacts;
  /** What `callData` carries: it takes effect only when the `UserOperationEvent` of the operation reports success. */
  readonly execution: TxArtifacts;
}

// ---------------------------------------------------------------------------------------------------------------
// Words, selectors and RPC values.
// ---------------------------------------------------------------------------------------------------------------

const SELECTOR_LENGTH = 4;
const CLONE_RUNTIME_LENGTH = 52;
/** The bytes of the state word that hold the high 192 bits of the commitment. */
const COMMITMENT_PREFIX_LENGTH = 24;
const QUANTITY_PATTERN = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/;

const lower = <T extends string>(value: T): T => value.toLowerCase() as T;
const topicOf = (signature: string): Hex32 => toHex(keccak_256(utf8ToBytes(signature)), signature, WORD_LENGTH) as Hex32;
const selectorOf = (signature: string): string =>
  toHex(keccak_256(utf8ToBytes(signature)).subarray(0, SELECTOR_LENGTH), signature, SELECTOR_LENGTH);

const TOPIC_USER_OPERATION_EVENT = topicOf(
  "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)",
);
/** `0x765e827f`. */
const SEL_HANDLE_OPS = selectorOf(`handleOps(${PACKED_USER_OPERATION_ABI}[],address)`);
/** `0xdbed18e0`. */
const SEL_HANDLE_AGGREGATED_OPS = selectorOf(
  `handleAggregatedOps((${PACKED_USER_OPERATION_ABI}[],address,bytes)[],address)`,
);
/** The most user operations one EntryPoint transaction may carry before it is refused. */
const MAX_USER_OPS = 64;

/** A view of the 32-byte word at `offset`, refused when it does not lie inside `data`. */
function wordAt(data: Uint8Array, offset: number, name: string): Uint8Array {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset + WORD_LENGTH > data.length) {
    throw new CodecError(`${name} lies outside the data`);
  }
  return data.subarray(offset, offset + WORD_LENGTH);
}

function uintAt(data: Uint8Array, offset: number, name: string): bigint {
  let value = 0n;
  for (const byte of wordAt(data, offset, name)) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

/** The word at `offset` as an integer of at most `max`. `max` must fit a JavaScript number. */
function smallAt(data: Uint8Array, offset: number, max: number, name: string): number {
  const value = uintAt(data, offset, name);
  if (value > BigInt(max)) {
    throw new CodecError(`${name} must be at most ${max}, got ${value}`);
  }
  return Number(value);
}

function hex32At(data: Uint8Array, offset: number, name: string): Hex32 {
  return lower(toHex(wordAt(data, offset, name), name, WORD_LENGTH) as Hex32);
}

/** The address in the word at `offset`: the twelve high bytes must be zero. */
function addressAt(data: Uint8Array, offset: number, name: string): Address {
  const word = wordAt(data, offset, name);
  if (word.subarray(0, WORD_LENGTH - ADDRESS_LENGTH).some((byte) => byte !== 0)) {
    throw new CodecError(`${name} is not an ABI address word`);
  }
  return lower(toHex(word.subarray(WORD_LENGTH - ADDRESS_LENGTH), name, ADDRESS_LENGTH) as Address);
}

function fourAt(data: Uint8Array, offset: number, name: string): [Hex32, Hex32, Hex32, Hex32] {
  const at = (index: number): Hex32 => hex32At(data, offset + index * WORD_LENGTH, `${name}[${index}]`);
  return [at(0), at(1), at(2), at(3)];
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

/**
 * Code that is, or starts like, an EIP-7702 delegation designator `0xef0100 || address`. A prefix of two bytes is
 * enough: no contract code starts with `0xef` (EIP-3541), so it never passes for a clone.
 */
function isDelegation(code: Uint8Array): boolean {
  return code.length >= 2 && code[0] === 0xef && code[1] === 0x01 && (code.length === 2 || code[2] === 0x00);
}

function parseQuantity(value: unknown, name: string): bigint {
  if (typeof value !== "string" || !QUANTITY_PATTERN.test(value)) {
    throw new CodecError(`${name} is not an RPC quantity`);
  }
  return BigInt(value);
}

async function readData(provider: Eip1193Provider, method: string, params: unknown[], name: string): Promise<Uint8Array> {
  const result = await rpcRead(provider, method, params);
  if (typeof result !== "string") {
    throw new GlauxError(`${name}: ${method} returned no data`);
  }
  // A provider may answer hex digits of either case: the bytes are read from the lowercase text.
  return toBytes(rpcData(result, name), name);
}

// ---------------------------------------------------------------------------------------------------------------
// The pinned block and the clone at that block.
// ---------------------------------------------------------------------------------------------------------------

/** Resolve the block to pin: `latest`, or `toBlock`. A hash other than `expectedHash` is an equivocation. */
export async function resolvePinnedBlock(
  provider: Eip1193Provider,
  toBlock?: bigint,
  expectedHash?: Hex32,
): Promise<PinnedBlock> {
  const targetBlock = toBlock === undefined ? undefined : toUint(toBlock, 64, "toBlock");
  const pinnedHash = expectedHash === undefined ? undefined : toHex(expectedHash, "expectedHash", WORD_LENGTH);
  const chainId = parseQuantity(await rpcRead(provider, "eth_chainId", []), "chainId");
  if (chainId === 0n) {
    throw new CodecError("chainId must be at least 1");
  }
  const tag = targetBlock === undefined ? "latest" : `0x${targetBlock.toString(16)}`;
  const block: unknown = await rpcRead(provider, "eth_getBlockByNumber", [tag, false]);
  if (block === null || block === undefined) {
    throw new GlauxError(`block ${tag} is missing or pruned on chain ${chainId}`);
  }
  const fields = requireRecord(block, "block");
  const own = (key: string): unknown => (Object.hasOwn(fields, key) ? fields[key] : undefined);
  const blockNumber = toUint(parseQuantity(own("number"), "block.number"), 64, "block.number");
  const blockHash = toHex(rpcData(own("hash"), "block.hash"), "block.hash", WORD_LENGTH) as Hex32;
  const timestamp = parseQuantity(own("timestamp"), "block.timestamp");
  if (targetBlock !== undefined && blockNumber !== targetBlock) {
    throw new EquivocationError(`asked for block ${targetBlock}, the provider answered with block ${blockNumber}`);
  }
  if (pinnedHash !== undefined && pinnedHash !== blockHash) {
    throw new EquivocationError(`block ${blockNumber} has hash ${blockHash}, expected ${pinnedHash}`);
  }
  return { chainId, blockNumber, blockHash, timestamp };
}

/** Resolve the core and scheme records at an already pinned block. */
export async function readModuleRouting(provider: Eip1193Provider, account: Address, blockTag: string, upgraded: boolean) {
  const moduleData = await readData(provider, "eth_call", [{ to: account, data: ABI_MODULE }, blockTag], "module()");
  if (moduleData.length !== 3 * WORD_LENGTH) throw new CodecError("module() must return 96 bytes");
  const moduleAddress = addressAt(moduleData, 0, "module() address");
  const moduleEpoch = smallAt(moduleData, WORD_LENGTH, 0xffffffff, "module() epoch");
  const moduleCodeHash = hex32At(moduleData, 2 * WORD_LENGTH, "module() code hash");
  if (upgraded && (moduleAddress === ZERO_ADDRESS || moduleEpoch === 0)) throw new CommitmentError("invalid active core record");

  async function available(address: Address, hash: Hex32): Promise<boolean> {
    if (address === ZERO_ADDRESS) {
      if (hash !== ZERO_WORD) throw new CommitmentError("empty module has a nonzero code hash");
      return false;
    }
    if (hash === ZERO_WORD || hash === EMPTY_CODE_HASH) throw new CommitmentError("nonzero module requires a runtime code hash");
    const code = await readData(provider, "eth_getCode", [address, blockTag], "module code");
    if (isDelegation(code)) throw new CommitmentError("the module code is an EIP-7702 delegation");
    return code.length > 0 && toHex(keccak_256(code), "module code hash") === hash;
  }
  const moduleAvailable = await available(moduleAddress, moduleCodeHash);
  const module = { moduleAddress, moduleEpoch, moduleCodeHash, moduleAvailable };
  if (!upgraded) return { ...module, schemeAddress: moduleAddress, schemeEpoch: moduleEpoch,
    schemeCodeHash: moduleCodeHash, schemeAvailable: moduleAvailable };

  const storage = async (slot: Hex32): Promise<Uint8Array> => {
    const data = await readData(provider, "eth_getStorageAt", [account, slot, blockTag], "scheme storage");
    if (data.length !== WORD_LENGTH) throw new CodecError("scheme storage must return 32 bytes");
    return data;
  };
  const [packed, hash] = await Promise.all([storage(PQ_SCHEME_SLOT), storage(PQ_SCHEME_HASH_SLOT)]);
  if (packed.subarray(0, 8).some((byte) => byte !== 0)) throw new CodecError("scheme word has reserved bits set");
  const schemeAddress = toHex(packed.subarray(12), "scheme address", ADDRESS_LENGTH);
  const schemeEpoch = new DataView(packed.buffer, packed.byteOffset, packed.byteLength).getUint32(8);
  const schemeCodeHash = hex32At(hash, 0, "scheme code hash");
  return { ...module, schemeAddress, schemeEpoch, schemeCodeHash,
    schemeAvailable: await available(schemeAddress, schemeCodeHash) };
}

/** Check that `account` is a clone of the deployment at `blockTag` and read its state there. */
export async function verifyCloneAtBlock(
  provider: Eip1193Provider,
  account: Address,
  deployment: DeploymentRef,
  trustedManifest?: Parameters<typeof validateDeployment>[1],
  blockTag = "latest",
): Promise<OnChainState> {
  validateDeployment(deployment, trustedManifest);
  blockTag = await pinBlockTag(provider, requireBlockTag(blockTag));
  const codeOf = (address: Address, name: string): Promise<Uint8Array> =>
    readData(provider, "eth_getCode", [address, blockTag], name);
  const code = await codeOf(account, "account code");
  if (isDelegation(code)) {
    throw new CommitmentError("the account code is an EIP-7702 delegation, not a clone");
  }
  const runtime = toBytes(cloneRuntime(deployment.implementation), "clone runtime");
  if (runtime.length !== CLONE_RUNTIME_LENGTH || !sameBytes(code, runtime)) {
    throw new CommitmentError("the account code is not the clone runtime of the implementation");
  }
  const implementationCode = await codeOf(deployment.implementation, "implementation code");
  if (implementationCode.length === 0 || isDelegation(implementationCode)) {
    throw new CommitmentError("the implementation has no contract code at this block");
  }
  if (trustedManifest !== undefined) {
    const nodes = trustedManifest.nick_dag?.nodes;
    const implementation = Array.isArray(nodes) ? nodes.find((node) => node?.role === "I") : undefined;
    const expectedCodeHash = implementation?.runtime_codehash;
    const codeHash = lower(toHex(keccak_256(implementationCode), "implementation code hash", WORD_LENGTH) as Hex32);
    if (typeof expectedCodeHash !== "string" || codeHash !== expectedCodeHash.toLowerCase()) {
      throw new CommitmentError("the implementation code hash does not match the trusted manifest");
    }
  }
  const call = (selector: Hex, name: string): Promise<Uint8Array> =>
    readData(provider, "eth_call", [{ to: account, data: selector }, blockTag], name);
  const stateData = await call(ABI_STATE, "state()");
  if (stateData.length !== WORD_LENGTH) {
    throw new CodecError(`state() must return ${WORD_LENGTH} bytes, got ${stateData.length}`);
  }
  const pqData = await call(ABI_PQ_ROOT, "pqRoot()");
  if (pqData.length !== WORD_LENGTH) {
    throw new CodecError(`pqRoot() must return ${WORD_LENGTH} bytes, got ${pqData.length}`);
  }
  const word = decodeStateWord(stateData);
  const routing = await readModuleRouting(provider, account, blockTag, word.upgraded);
  const publicationKey = word.upgraded ? toHex(await readData(provider, "eth_getStorageAt",
    [account, PUBLISHED_SLOT, blockTag], "publication key"), "publication key", WORD_LENGTH) : undefined;
  return {
    anchored: word.anchored,
    rotated: word.rotated,
    modePq: word.modePq,
    lock: word.lock,
    upgraded: word.upgraded,
    reserved: word.reserved,
    nonce: word.nonce,
    updateNonce: word.updateNonce,
    commitmentPrefix192: lower(
      toHex(stateData.subarray(0, COMMITMENT_PREFIX_LENGTH), "state() commitment prefix", COMMITMENT_PREFIX_LENGTH),
    ),
    pqRoot: hex32At(pqData, 0, "pqRoot() root"),
    ...routing,
    ...(publicationKey === undefined ? {} : { publicationKey }),
    codeHash: lower(toHex(keccak_256(code), "account code hash", WORD_LENGTH) as Hex32),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Event decoders.
// ---------------------------------------------------------------------------------------------------------------

/** The data of a live log with exactly `topics` and `words` 32-byte words. */
function logData(log: RpcLog, topics: readonly (Hex32 | undefined)[], words: number, name: string): Uint8Array {
  if (log.removed === true) {
    throw new CodecError(`${name} was removed by a reorganization`);
  }
  if (log.topics.length !== topics.length) {
    throw new CodecError(`${name} must have ${topics.length} topics, got ${log.topics.length}`);
  }
  topics.forEach((topic, index) => {
    if (topic !== undefined && lower(log.topics[index] ?? "") !== topic) {
      throw new CodecError(`${name}.topics[${index}] must be ${topic}`);
    }
  });
  const data = toBytes(log.data, `${name}.data`);
  if (data.length !== words * WORD_LENGTH) {
    throw new CodecError(`${name}.data must be ${words * WORD_LENGTH} bytes, got ${data.length}`);
  }
  return data;
}

const positionOf = (log: RpcLog): LogPosition => ({
  blockNumber: log.blockNumber,
  txHash: log.txHash,
  logIndex: log.logIndex,
});

/** Decode `Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt)`. */
export function decodeConfiguredLog(log: RpcLog): ConfiguredEvent {
  const data = logData(log, [TOPIC_CONFIGURED], 11, "Configured");
  const n = smallAt(data, 0, 0xff, "Configured.n");
  const slotHashes = fourAt(data, WORD_LENGTH, "Configured.slotHashes");
  if (n !== 0 && n !== 3 && n !== 4) {
    throw new CodecError(`Configured.n must be 0, 3 or 4, got ${n}`);
  }
  if (slotHashes.slice(n).some(hash => hash !== ZERO_WORD)) {
    throw new CodecError("unused Configured.slotHashes must be zero");
  }
  return {
    n,
    slotHashes: slotHashes.slice(0, n),
    pqEpoch: smallAt(data, 5 * WORD_LENGTH, 0xffffffff, "Configured.pqEpoch"),
    keyIds: fourAt(data, 6 * WORD_LENGTH, "Configured.keyIds"),
    salt: hex32At(data, 10 * WORD_LENGTH, "Configured.salt"),
    ...positionOf(log),
  };
}

export interface MigratedEvent extends LogPosition {
  readonly module: Address;
  readonly moduleCodeHash: Hex32;
  readonly initPolicyHash: Hex32;
}

export interface ModuleChangedEvent extends MigratedEvent {
  readonly moduleEpoch: number;
}

function moduleFields(data: Uint8Array, offset: number) {
  return {
    module: addressAt(data, offset, "module"),
    moduleCodeHash: hex32At(data, offset + WORD_LENGTH, "moduleCodeHash"),
    initPolicyHash: hex32At(data, offset + 2 * WORD_LENGTH, "initPolicyHash"),
  };
}

export function decodeMigratedLog(log: RpcLog): MigratedEvent {
  const data = logData(log, [TOPIC_MIGRATED], 3, "Migrated");
  return { ...positionOf(log), ...moduleFields(data, 0) };
}

export function decodeModuleChangedLog(log: RpcLog): ModuleChangedEvent {
  const data = logData(log, [TOPIC_MODULE_CHANGED], 4, "ModuleChanged");
  return { ...positionOf(log), moduleEpoch: smallAt(data, 0, 0xffffffff, "moduleEpoch"), ...moduleFields(data, WORD_LENGTH) };
}

/** The Solidity event has one signature topic and three non-indexed ABI words. */
export function decodeUpgradedLog(log: RpcLog): UpgradedEvent {
  const data = logData(log, [EVENT_UPGRADED], 3, "Upgraded");
  const epoch = smallAt(data, 0, 0xffffffff, "Upgraded.n");
  const target = addressAt(data, WORD_LENGTH, "Upgraded.destination");
  const codeHash = hex32At(data, 2 * WORD_LENGTH, "Upgraded.codeHash");
  if (epoch === 0) throw new CodecError("Upgraded.n must be positive");
  if (target === ZERO_ADDRESS || target === lower(log.address)) {
    throw new CodecError("Upgraded.destination must be a nonzero address distinct from the account");
  }
  if (codeHash === ZERO_WORD || codeHash === EMPTY_CODE_HASH) throw new CodecError("Upgraded requires a runtime code hash");
  return { ...positionOf(log), epoch, target, codeHash };
}

/** Decode `KeyChanged(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)`. */
export function decodeKeyChangedLog(log: RpcLog): KeyChangedEvent {
  const data = logData(log, [TOPIC_KEY_CHANGED], 5, "KeyChanged");
  // The account emits the configuration nonce after its increment: 0 is never the nonce of an update.
  const updateNonce = smallAt(data, 0, 0xffff, "KeyChanged.updateNonce");
  if (updateNonce === 0) {
    throw new CodecError("KeyChanged.updateNonce must not be 0");
  }
  const op = smallAt(data, WORD_LENGTH, 0xff, "KeyChanged.op");
  if (op < 1 || op > 5) {
    throw new CodecError(`KeyChanged.op must be 1 to 5, got ${op}`);
  }
  const index = smallAt(data, 2 * WORD_LENGTH, 0xff, "KeyChanged.index");
  if (op === OP_SET_MODULE && index !== 0) throw new CodecError("SET_MODULE index must be zero");
  return {
    updateNonce,
    op,
    index,
    subject: hex32At(data, 3 * WORD_LENGTH, "KeyChanged.subject"),
    newSalt: hex32At(data, 4 * WORD_LENGTH, "KeyChanged.newSalt"),
    ...positionOf(log),
  };
}

/** Decode `PqChanged(uint32 pqEpoch, bytes32[4] keyIds)`. */
export function decodePqChangedLog(log: RpcLog): PqChangedEvent {
  const data = logData(log, [TOPIC_PQ_CHANGED], 5, "PqChanged");
  const pqEpoch = smallAt(data, 0, 0xffffffff, "PqChanged.pqEpoch");
  if (pqEpoch === 0) {
    throw new CodecError("PqChanged.pqEpoch must not be 0");
  }
  const keyIds = fourAt(data, WORD_LENGTH, "PqChanged.keyIds");
  if (keyIds.every((id) => id === ZERO_WORD)) {
    throw new CodecError("PqChanged.keyIds must hold at least one nonzero fingerprint");
  }
  return { pqEpoch, keyIds, ...positionOf(log) };
}

/** The indexed `sender` topic of a `UserOperationEvent`. */
function senderTopic(sender: Address): Hex32 {
  const bare = lower(toHex(sender, "expectedSender", ADDRESS_LENGTH)).slice(2);
  return `0x${"00".repeat(WORD_LENGTH - ADDRESS_LENGTH)}${bare}` as Hex32;
}

/** The `success` flag of the EntryPoint `UserOperationEvent` of a user operation sent by `expectedSender`. */
export function decodeUserOpEventSuccess(log: RpcLog, expectedSender: Address): boolean {
  if (lower(log.address) !== ENTRYPOINT) {
    throw new CodecError("UserOperationEvent was not emitted by the EntryPoint");
  }
  const topics = [TOPIC_USER_OPERATION_EVENT, undefined, senderTopic(expectedSender), undefined];
  const data = logData(log, topics, 4, "UserOperationEvent");
  return smallAt(data, WORD_LENGTH, 1, "UserOperationEvent.success") === 1;
}

/**
 * The `success` flags of the `UserOperationEvent`s the EntryPoint emitted for `sender` among `logs`, in log order:
 * one per user operation of `sender` that the transaction executed. Other emitters, events and senders are skipped;
 * a malformed `UserOperationEvent` of `sender` is a `CodecError`.
 */
export function userOpOutcomes(logs: readonly RpcLog[], sender: Address): boolean[] {
  const senderWord = senderTopic(sender);
  const outcomes: boolean[] = [];
  for (const log of logs) {
    if (lower(log.address) !== ENTRYPOINT || lower(log.topics[0] ?? "") !== TOPIC_USER_OPERATION_EVENT) {
      continue;
    }
    if (log.topics.length === 4 && lower(log.topics[2] ?? "") !== senderWord) {
      continue;
    }
    outcomes.push(decodeUserOpEventSuccess(log, sender));
  }
  return outcomes;
}

// ---------------------------------------------------------------------------------------------------------------
// Multicall3.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The canonical Multicall3 deployment, at the same address on every chain. Only calls to it are read as batches:
 * another contract may answer the same selectors with any semantics.
 */
export const MULTICALL3: Address = "0xca11bde05977b3631167028862be2a173976ca11";

/**
 * Per Multicall3 selector: the head word that points to the array and the tuple word that points to the bytes. A
 * layout whose array sits in head word 1 carries a `requireSuccess` flag in head word 0.
 */
const MULTICALL_LAYOUTS: Readonly<Record<string, readonly [arrayWord: number, bytesWord: number]>> = {
  /** `0x252dba42`. */
  [selectorOf("aggregate((address,bytes)[])")]: [0, 1],
  /** `0xbce38bd7`. */
  [selectorOf("tryAggregate(bool,(address,bytes)[])")]: [1, 1],
  /** `0xc3077fa9`. */
  [selectorOf("blockAndAggregate((address,bytes)[])")]: [0, 1],
  /** `0x399542e9`. */
  [selectorOf("tryBlockAndAggregate(bool,(address,bytes)[])")]: [1, 1],
  /** `0x82ad56cb`. */
  [selectorOf("aggregate3((address,bool,bytes)[])")]: [0, 2],
  /** `0x174dea71`. */
  [selectorOf("aggregate3Value((address,bool,uint256,bytes)[])")]: [0, 3],
};

/** A batch the reader refuses to interpret. It is never downgraded to an opaque call, nor skipped. */
class MulticallRefusal extends CodecError {}

/** A batch deeper or larger than the caller allows. */
class MulticallLimitError extends MulticallRefusal {}

/**
 * A batch that lets an inner call fail without reverting the batch: `tryAggregate(false, ...)` or
 * `tryBlockAndAggregate(false, ...)`, or an `aggregate3`
 * or `aggregate3Value` call with `allowFailure` set. Its calldata does not tell which inner calls took effect.
 */
class MulticallAtomicityError extends MulticallRefusal {}

function selectorIn(data: Uint8Array): string | undefined {
  return data.length < SELECTOR_LENGTH
    ? undefined
    : lower(toHex(data.subarray(0, SELECTOR_LENGTH), "selector", SELECTOR_LENGTH));
}

function unwrapMulticall(
  calldata: Uint8Array,
  layout: readonly [number, number],
  depth: number,
  budget: { left: number; readonly maxDepth: number },
  out: ExtractedCall[],
): void {
  if (depth > budget.maxDepth) {
    throw new MulticallLimitError(`Multicall3 nesting exceeds ${budget.maxDepth} levels`);
  }
  const [arrayWord, bytesWord] = layout;
  const args = calldata.subarray(SELECTOR_LENGTH);
  if (arrayWord === 1 && smallAt(args, 0, 1, "multicall.requireSuccess") !== 1) {
    throw new MulticallAtomicityError(
      "Multicall3 tryAggregate or tryBlockAndAggregate with requireSuccess false is not atomic",
    );
  }
  const arrayAt = smallAt(args, arrayWord * WORD_LENGTH, args.length, "multicall.calls offset");
  const count = smallAt(args, arrayAt, args.length, "multicall.calls length");
  if (count > budget.left) {
    throw new MulticallLimitError("Multicall3 batch exceeds the allowed number of calls");
  }
  budget.left -= count;
  const items = args.subarray(arrayAt + WORD_LENGTH);
  for (let index = 0; index < count; index++) {
    const name = `multicall.calls[${index}]`;
    const tuple = items.subarray(smallAt(items, index * WORD_LENGTH, items.length, `${name} offset`));
    const to = addressAt(tuple, 0, `${name}.target`);
    if (bytesWord >= 2 && smallAt(tuple, WORD_LENGTH, 1, `${name}.allowFailure`) !== 0) {
      throw new MulticallAtomicityError(`Multicall3 ${name}.allowFailure is set: the batch is not atomic`);
    }
    const bytesAt = smallAt(tuple, bytesWord * WORD_LENGTH, tuple.length, `${name}.callData offset`);
    const length = smallAt(tuple, bytesAt, tuple.length, `${name}.callData length`);
    const start = bytesAt + WORD_LENGTH;
    if (start + length > tuple.length) {
      throw new CodecError(`${name}.callData lies outside the data`);
    }
    const inner = tuple.subarray(start, start + length);
    // Only a call to Multicall3 itself is a nested batch: the same selector sent elsewhere is an opaque call.
    const nested = to === MULTICALL3 ? MULTICALL_LAYOUTS[selectorIn(inner) ?? ""] : undefined;
    if (nested !== undefined) {
      const calls: ExtractedCall[] = [];
      try {
        unwrapMulticall(inner, nested, depth + 1, budget, calls);
        out.push(...calls);
        continue;
      } catch (error) {
        // Calldata that only looks like a batch would revert in Multicall3, and with it the atomic outer batch:
        // it stays an opaque call. A limit or a non-atomic batch is never swallowed.
        if (error instanceof MulticallRefusal || !(error instanceof CodecError)) {
          throw error;
        }
      }
    }
    out.push({ to, data: new Uint8Array(inner) });
  }
}

/**
 * The calls of a Multicall3 batch, with nested batches unwrapped: `calldata` is read as sent to `MULTICALL3`, and
 * only an inner call to `MULTICALL3` is unwrapped. Calldata with another selector gives no call.
 *
 * A malformed batch, more than `maxDepth` levels, more than `maxCalls` calls in total, or a batch at any level that
 * is not atomic (`tryAggregate(false, ...)`, `tryBlockAndAggregate(false, ...)`, `allowFailure` set) is a
 * `CodecError`.
 */
export function extractMulticallInnerCalls(calldata: Uint8Array, maxDepth = 3, maxCalls = 64): readonly ExtractedCall[] {
  if (!Number.isSafeInteger(maxDepth) || maxDepth < 1 || !Number.isSafeInteger(maxCalls) || maxCalls < 1) {
    throw new CodecError("maxDepth and maxCalls must be positive integers");
  }
  const out: ExtractedCall[] = [];
  const layout = MULTICALL_LAYOUTS[selectorIn(calldata) ?? ""];
  if (layout !== undefined) {
    unwrapMulticall(calldata, layout, 1, { left: maxCalls, maxDepth }, out);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Transaction artifacts.
// ---------------------------------------------------------------------------------------------------------------

type Birth = NonNullable<TxArtifacts["birth"]>;
type Update = TxArtifacts["updates"][number];

/** The artifacts of a transaction: `birth` and `certificates` are present only when it carries them. */
function artifactsOf(
  birth: Birth | undefined,
  updates: Update[],
  publishCount: number,
  certificates: PqCertificate[],
): TxArtifacts {
  return {
    ...(birth === undefined ? {} : { birth }),
    updates,
    publishCount,
    ...(certificates.length === 0 ? {} : { certificates }),
  };
}

/**
 * A certificate under the `PqOpening` of the reserve it opens. The signatures of a certificate bind the account and
 * the two roots alone, so the slots and the salt of a hash opening are dropped without loss.
 */
function certificatePqForm(certificate: Certificate): PqCertificate {
  const { opening, newKeyIds, pair, proofs } = certificate;
  return { opening: { pqEpoch: opening.pqEpoch, keyIds: opening.keyIds }, newKeyIds, pair, proofs };
}

/**
 * The certificates of `glaux.pqCert` calldata. The state of the account selects the opening of every certificate,
 * a `HashOpening` outside PQ mode and a `PqOpening` in it, and that state is not known here: exactly one of the two
 * readings must hold. Calldata that both readings accept, or neither, is a `CodecError`.
 */
function decodePqCertCertificates(data: Uint8Array): readonly Certificate[] {
  const readings: (readonly Certificate[])[] = [];
  for (const modePq of [false, true]) {
    try {
      readings.push(decodePqCertCalldata(data, modePq).certificates);
    } catch (error) {
      if (!(error instanceof CodecError)) {
        throw error;
      }
    }
  }
  const [only, other] = readings;
  if (only === undefined) {
    throw new CodecError("pqCert calldata parses with neither a HashOpening nor a PqOpening");
  }
  if (other !== undefined) {
    throw new CodecError("pqCert calldata is ambiguous: it parses with a HashOpening and with a PqOpening");
  }
  return only;
}

/** Run `read`. Bytes that do not decode cannot have executed as that operation, so they carry nothing. */
function quietly(read: () => void): void {
  try {
    read();
  } catch (error) {
    if (!(error instanceof CodecError) && !(error instanceof GlauxError)) {
      throw error;
    }
  }
}

/** Collects, in execution order, what calls carry for one account. */
interface Collector {
  /** One call. */
  readonly dispatch: (to: Address, data: Uint8Array) => void;
  /**
   * The calls of the Multicall3 batch that `data` may be, nested batches unwrapped, when `to` is `MULTICALL3`; a
   * call to another address is left to `dispatch`. A batch past the limits, or one that is not atomic, is a
   * `CodecError`: what it carries cannot be told, so it is never read as carrying nothing.
   */
  readonly unwrap: (to: Address, data: Uint8Array) => void;
  /** A birth segment: kept only when it opens the account and no birth was kept before. */
  readonly offerBirth: (segment: BirthSegment) => void;
  readonly result: () => TxArtifacts;
}

function collector(target: Address, deployment: DeploymentRef): Collector {
  const entry = lower(deployment.entry);
  let birth: Birth | undefined;
  const updates: Update[] = [];
  let publishCount = 0;
  const certificates: PqCertificate[] = [];

  const opens =(segment: BirthSegment): boolean =>
    lower(create2Address(birthCommitment(segment), deployment.init_hash)) === target;
  // Only a segment that opens the address can initialize the account: a call that failed in a batch, with a
  // segment of another account, never sets the birth.
  const offerBirth = (segment: BirthSegment): void => {
    quietly(() => {
      if (birth === undefined && opens(segment)) {
        birth = {
          raw: new Uint8Array(encodeInitializeCalldata({ birth: segment }).subarray(SELECTOR_LENGTH)),
          segment,
        };
      }
    });
  };
  const addUpdate = (block: UpdateBlock): void => {
    updates.push({ raw: new Uint8Array(encodeConfigCalldata({ block }).subarray(SELECTOR_LENGTH)), block });
  };
  const onAccount = (data: Uint8Array): void => {
    const selector = selectorIn(data);
    if (selector === SEL_INIT) {
      offerBirth(decodeInitializeCalldata(data).birth);
    } else if (selector === SEL_CONFIG) {
      addUpdate(decodeConfigCalldata(data).block);
    } else if (selector === SEL_UPDATE_SPEND) {
      decodeUpdateAndSpendCalldata(data).blocks.forEach(addUpdate);
    } else if (selector === SEL_PUBLISH) {
      decodePublishConfigCalldata(data);
      publishCount += 1;
    } else if (selector === SEL_PQ_CERT) {
      certificates.push(...decodePqCertCertificates(data).map(certificatePqForm));
    } else if (selector === SEL_MIGRA) {
      certificates.push(...decodeMigraCalldata(data).certificates.map(certificatePqForm));
    }
  };
  const dispatch = (to: Address, data: Uint8Array): void => {
    quietly(() => {
      if (to === target) {
        onAccount(data);
      } else if (to === entry) {
        const call = decodeGlauxEntryCalldata(data);
        if (lower(create2Address(call.c, deployment.init_hash)) !== target) {
          return;
        }
        if (call.birth !== undefined) {
          if (!opens(call.birth)) {
            return;
          }
          offerBirth(call.birth);
        }
        // An entry call without a birth still carries the updates and publications of an account already born.
        onAccount(toBytes(call.accountCallData, "entry.accountCallData"));
      }
    });
  };
  const unwrap = (to: Address, data: Uint8Array): void => {
    if (lower(to) !== MULTICALL3) {
      return;
    }
    let inner: readonly ExtractedCall[] = [];
    try {
      inner = extractMulticallInnerCalls(data);
    } catch (error) {
      // Malformed calldata reverts in Multicall3 and carries nothing. A limit or a non-atomic batch is rethrown.
      if (error instanceof MulticallLimitError || error instanceof MulticallRefusal || !(error instanceof CodecError)) {
        throw error;
      }
    }
    inner.forEach((call) => dispatch(call.to, call.data));
  };
  const result = (): TxArtifacts => artifactsOf(birth, [...updates], publishCount, [...certificates]);
  return { dispatch, unwrap, offerBirth, result };
}

/** The artifacts of `parts` in order: the first birth, then every update, publication and certificate. */
function combine(parts: readonly TxArtifacts[]): TxArtifacts {
  let birth: Birth | undefined;
  const updates: Update[] = [];
  let publishCount = 0;
  const certificates: PqCertificate[] = [];
  for (const part of parts) {
    birth ??= part.birth;
    updates.push(...part.updates);
    publishCount += part.publishCount;
    certificates.push(...(part.certificates ?? []));
  }
  return artifactsOf(birth, updates, publishCount, certificates);
}

// ---------------------------------------------------------------------------------------------------------------
// EntryPoint transactions.
// ---------------------------------------------------------------------------------------------------------------

/** The fields of a `PackedUserOperation` the recovery reads. Each byte string is a view of the calldata. */
interface AbiUserOp {
  readonly sender: Address;
  readonly initCode: Uint8Array;
  readonly callData: Uint8Array;
  readonly signature: Uint8Array;
}

/** The ABI `bytes` whose offset, relative to `data`, is the word at `head`. It must lie inside `data`. */
function abiBytesAt(data: Uint8Array, head: number, name: string): Uint8Array {
  const at = smallAt(data, head, data.length, `${name} offset`);
  const length = smallAt(data, at, data.length, `${name} length`);
  const start = at + WORD_LENGTH;
  if (start + length > data.length) {
    throw new CodecError(`${name} lies outside the data`);
  }
  return data.subarray(start, start + length);
}

/** The elements of the ABI array of dynamic elements whose offset is the word at `head`, within `budget`. */
function abiDynamicArrayAt(data: Uint8Array, head: number, budget: { left: number }, name: string): Uint8Array[] {
  const at = smallAt(data, head, data.length, `${name} offset`);
  const count = smallAt(data, at, data.length, `${name} length`);
  if (count > budget.left) {
    throw new CodecError(`${name} exceeds ${MAX_USER_OPS} entries`);
  }
  budget.left -= count;
  const items = data.subarray(at + WORD_LENGTH);
  const out: Uint8Array[] = [];
  for (let index = 0; index < count; index++) {
    out.push(items.subarray(smallAt(items, index * WORD_LENGTH, items.length, `${name}[${index}] offset`)));
  }
  return out;
}

/**
 * `(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits,
 * uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)`.
 */
function readUserOp(tuple: Uint8Array, name: string): AbiUserOp {
  const sender = addressAt(tuple, 0, `${name}.sender`);
  const initCode = abiBytesAt(tuple, 2 * WORD_LENGTH, `${name}.initCode`);
  const callData = abiBytesAt(tuple, 3 * WORD_LENGTH, `${name}.callData`);
  abiBytesAt(tuple, 7 * WORD_LENGTH, `${name}.paymasterAndData`);
  const signature = abiBytesAt(tuple, 8 * WORD_LENGTH, `${name}.signature`);
  return { sender, initCode, callData, signature };
}

/**
 * The user operations of `handleOps(PackedUserOperation[], address)` or of
 * `handleAggregatedOps((PackedUserOperation[], address, bytes)[], address)`, in execution order; `undefined` for
 * another call. A malformed call, or one with more than `MAX_USER_OPS` operations or groups, is a `CodecError`.
 */
function entryPointUserOps(input: Uint8Array): AbiUserOp[] | undefined {
  const selector = selectorIn(input);
  if (selector !== SEL_HANDLE_OPS && selector !== SEL_HANDLE_AGGREGATED_OPS) {
    return undefined;
  }
  const args = input.subarray(SELECTOR_LENGTH);
  addressAt(args, WORD_LENGTH, "beneficiary");
  const opsBudget = { left: MAX_USER_OPS };
  const tuples: Uint8Array[] = [];
  if (selector === SEL_HANDLE_OPS) {
    tuples.push(...abiDynamicArrayAt(args, 0, opsBudget, "handleOps.ops"));
  } else {
    const groups = abiDynamicArrayAt(args, 0, { left: MAX_USER_OPS }, "handleAggregatedOps.opsPerAggregator");
    groups.forEach((group, index) => {
      const name = `handleAggregatedOps.opsPerAggregator[${index}]`;
      addressAt(group, WORD_LENGTH, `${name}.aggregator`);
      abiBytesAt(group, 2 * WORD_LENGTH, `${name}.signature`);
      tuples.push(...abiDynamicArrayAt(group, 0, opsBudget, `${name}.userOps`));
    });
  }
  return tuples.map((tuple, index) => readUserOp(tuple, `userOps[${index}]`));
}

/** What each user operation of `target` in an EntryPoint call carries, in execution order. */
function userOpArtifacts(input: Uint8Array, target: Address, deployment: DeploymentRef): UserOpArtifacts[] {
  const entry = lower(deployment.entry);
  const out: UserOpArtifacts[] = [];
  for (const op of entryPointUserOps(input) ?? []) {
    if (op.sender !== target) {
      continue;
    }
    // Validation: the EntryPoint runs `initCode` through its factory, then `validateUserOp` initializes an
    // untouched account from the birth segment that ends the signature.
    const validation = collector(target, deployment);
    if (op.initCode.length > ADDRESS_LENGTH) {
      const factory = lower(toHex(op.initCode.subarray(0, ADDRESS_LENGTH), "initCode.factory", ADDRESS_LENGTH));
      if (factory === entry) {
        validation.dispatch(entry, new Uint8Array(op.initCode.subarray(ADDRESS_LENGTH)));
      }
    }
    quietly(() => {
      const birth = decodeUserOpSignature(new Uint8Array(op.signature)).birth;
      if (birth !== undefined) {
        validation.offerBirth(birth);
      }
    });
    // Execution: the calls of the ERC-4337 port, each to the account, the entry contract or a Multicall3 batch.
    const execution = collector(target, deployment);
    const callData = new Uint8Array(op.callData);
    if (selectorIn(callData) === SEL_EXEC4337) {
      let calls: readonly { readonly to: Address; readonly data: Uint8Array }[] = [];
      quietly(() => {
        calls = decodeExecute4337Calldata(callData).calls.map((call) => ({
          to: lower(call.to),
          data: toBytes(call.data, "call.data"),
        }));
      });
      // A refused Multicall3 batch is not quieted: it fails the read instead of being read as carrying nothing.
      for (const call of calls) {
        execution.dispatch(call.to, call.data);
        execution.unwrap(call.to, call.data);
      }
    } else {
      execution.dispatch(target, callData);
    }
    out.push({ validation: validation.result(), execution: execution.result() });
  }
  return out;
}

/**
 * The artifacts of an EntryPoint transaction once its receipt is known. `outcomes` holds the `success` flag of each
 * `UserOperationEvent` of the account, in log order (`userOpOutcomes`). Validation artifacts are kept whatever the
 * outcome; execution artifacts only for the operations that succeeded. A count that differs from the operations the
 * transaction carries is a `CommitmentError`.
 */
export function settleUserOps(artifacts: TxArtifacts, outcomes: readonly boolean[]): TxArtifacts {
  const ops = artifacts.userOps;
  if (ops === undefined) {
    if (outcomes.length !== 0) {
      throw new CommitmentError("the receipt reports user operations of the account the transaction does not carry");
    }
    return artifacts;
  }
  if (outcomes.length !== ops.length) {
    throw new CommitmentError(
      `the receipt reports ${outcomes.length} user operations of the account, the transaction carries ${ops.length}`,
    );
  }
  const executed = ops.filter((_, index) => outcomes[index] === true).map((op) => op.execution);
  return { ...combine([...ops.map((op) => op.validation), ...executed]), userOps: ops };
}

/**
 * The birth segment, update blocks, publications and certificates that `tx` carries for `account`. Foreign calls
 * are ignored.
 *
 * Only a call to `MULTICALL3` is read as a batch, and only an atomic one: a batch past the limits of
 * `extractMulticallInnerCalls`, or one that lets an inner call fail, is a `CodecError`.
 *
 * A transaction to the EntryPoint is read as `handleOps` or `handleAggregatedOps`: see `TxArtifacts.userOps`.
 */
export function extractTxArtifacts(tx: RpcTx, account: Address, deployment: DeploymentRef): TxArtifacts {
  const target = lower(account);
  const input = toBytes(tx.input, "tx.input");
  if (tx.to !== null && lower(tx.to) === ENTRYPOINT) {
    const userOps = userOpArtifacts(input, target, deployment);
    // Every operation is validated before the first one is executed.
    const all = combine([...userOps.map((op) => op.validation), ...userOps.map((op) => op.execution)]);
    return { ...all, userOps };
  }
  const calls = collector(target, deployment);
  if (tx.to !== null) {
    const to = lower(tx.to);
    calls.dispatch(to, input);
    calls.unwrap(to, input);
  }
  return calls.result();
}
