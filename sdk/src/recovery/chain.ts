// SPDX-License-Identifier: MIT

/**
 * Recovery from the chain alone: the history of one account rebuilt from its logs and transactions at one pinned
 * block, and the discovery of accounts by the `Configured` topic or by a slot hash.
 *
 * Every read of one run is pinned to one block, and the hash of that block is read again once the run is done: a
 * reorganization in between fails the run. A log is a pointer and proves nothing: an account is returned only
 * after its code was verified to be a clone of the deployment, and a history only after it validates as a
 * descriptor and ends in the state the clone holds.
 */

import { birthCommitment as computeBirth } from "../codec/operations.js";
import { type Address, type BytesLike, type Hex, type Hex32, ADDRESS_LENGTH, WORD_LENGTH, toHex, toUint } from "../bytes.js";
import { type BirthSegment, type UpdateBlock, encodePqCertificate } from "../codec/index.js";
import { moduleConfigSubject, commitC, commitX, create2Address, pqRoot, slotHash } from "../commitment.js";
import {
  ENTRYPOINT,
  EVENT_UPGRADED,
  OP_SET_MODULE,
  OP_REMOVE,
  TOPIC_CONFIGURED,
  TOPIC_DISCOVER,
  TOPIC_KEY_CHANGED,
  TOPIC_PQ_CHANGED,
  ZERO_WORD,
} from "../constants.js";
import { type DeploymentManifest, V040_CANDIDATE_INIT_HASH, V050_CANDIDATE_INIT_HASH } from "../deployments.js";
import { CodecError, CommitmentError, EquivocationError, GlauxError } from "../errors.js";
import type { Eip1193Provider } from "../signers/types.js";
import {
  type Fields,
  requireKnownFields,
  requireProvider,
  requireRecord,
  rpcData,
  rpcQuantity,
  rpcRead,
  toQuantity,
} from "../support.js";
import {
  type DeploymentRef,
  type DerivedHistoryState,
  type PqChangeRecord,
  type RecoveryDescriptor,
  type TxAnchor,
  type UpdateOpName,
  type UpdateRecord,
  DEFAULT_PROTOCOL_VERSION,
  DESCRIPTOR_SCHEMA,
  mergeRecoveryDescriptors,
  readRecoveryDescriptor,
  validateDeployment,
  validateRecoveryDescriptor,
} from "./descriptor.js";
import {
  type ConfiguredEvent,
  type UpgradedEvent,
  type KeyChangedEvent,
  type OnChainState,
  type PinnedBlock,
  type PqChangedEvent,
  type RpcLog,
  type RpcTx,
  type TxArtifacts,
  decodeConfiguredLog,
  decodeUpgradedLog,
  decodeKeyChangedLog,
  decodePqChangedLog,
  extractTxArtifacts,
  resolvePinnedBlock,
  settleUserOps,
  userOpOutcomes,
  verifyCloneAtBlock,
} from "./events.js";

// ---------------------------------------------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------------------------------------------

/** Options of `reconstructChainState`. An unknown key is refused. */
export interface ReconstructChainOptions {
  readonly provider: Eip1193Provider;
  readonly account: Address;
  readonly deployment: DeploymentRef;
  readonly trustedManifest?: DeploymentManifest;
  /** First block of the scan, 0 when omitted. */
  readonly fromBlock?: bigint;
  /** The block every read is pinned to, the latest one when omitted. */
  readonly toBlock?: bigint;
  /** Blocks per `eth_getLogs` request, 10 000 when omitted. */
  readonly chunkSize?: number;
  /** The hash the pinned block must have. */
  readonly blockHash?: Hex32;
}

/** One account as the chain shows it at one block. */
export interface ChainAccountView {
  readonly account: Address;
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32;
  readonly state: OnChainState;
  readonly keyIds: readonly [Hex32, Hex32, Hex32, Hex32];
  readonly pqEpoch: number;
  readonly commitment: Hex32;
  readonly birth?: { readonly segment: BirthSegment; readonly bytes: Hex; readonly anchor: TxAnchor };
  readonly updates: readonly UpdateRecord[];
  readonly pqChanges: readonly PqChangeRecord[];
  readonly descriptor?: RecoveryDescriptor;
}

export interface DiscoveryCandidate {
  readonly account: Address;
  readonly configured: ConfiguredEvent;
}

export interface DiscoveryMetrics {
  readonly blocksScanned: number;
  readonly chunksQueried: number;
  readonly logsMatched: number;
  readonly authenticatedCount: number;
  readonly rejectedCount: number;
}

export interface DiscoveryResult {
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32;
  readonly candidates: readonly DiscoveryCandidate[];
  readonly metrics: DiscoveryMetrics;
}

export interface SlotHashCandidate {
  readonly account: Address;
  readonly slotHash: Hex32;
  readonly txHash: Hex32;
  readonly blockNumber: bigint;
  readonly logIndex: number;
}

export interface SlotHashDiscoveryMetrics {
  readonly blocksScanned: number;
  readonly chunksQueried: number;
  readonly logsMatched: number;
  readonly authenticatedCount: number;
  readonly rejectedCount: number;
}

export interface SlotHashDiscoveryResult {
  readonly chainId: bigint;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32;
  readonly candidates: readonly SlotHashCandidate[];
  readonly metrics: SlotHashDiscoveryMetrics;
}

/** Options of the discovery functions. An unknown key is refused. */
export interface DiscoverOptions {
  readonly provider: Eip1193Provider;
  readonly deployment: DeploymentRef;
  readonly trustedManifest?: DeploymentManifest;
  readonly fromBlock?: bigint;
  readonly toBlock?: bigint;
  readonly chunkSize?: number;
  readonly blockHash?: Hex32;
  /** The slot hashes `discoverAccountsBySlotHash` looks for. */
  readonly slotHashes?: readonly BytesLike[];
  /** Stop after this many authenticated candidates. */
  readonly maxCandidates?: number;
}

// ---------------------------------------------------------------------------------------------------------------
// Options, chunked logs and transactions.
// ---------------------------------------------------------------------------------------------------------------

const SCAN_KEYS = ["provider", "deployment", "trustedManifest", "fromBlock", "toBlock", "chunkSize", "blockHash"];
const DISCOVER_KEYS = [...SCAN_KEYS, "slotHashes", "maxCandidates"];
const DEFAULT_CHUNK_SIZE = 10_000;
const OP_INIT_RESERVE = 4;
const OP_NAMES: Readonly<Record<number, UpdateOpName>> = { 1: "REPLACE", 2: "ADD", 3: "REMOVE", 4: "INIT_RESERVE", 5: "SET_MODULE" };

/** The checked options every scan shares and the block the run is pinned to. */
interface Scan {
  readonly provider: Eip1193Provider;
  readonly deployment: DeploymentRef;
  readonly trustedManifest: DeploymentManifest | undefined;
  readonly fromBlock: bigint;
  readonly toBlock: bigint | undefined;
  readonly chunkSize: bigint;
  readonly pinned: PinnedBlock;
  readonly blockTag: string;
}

function word(value: unknown, name: string): Hex32 {
  return toHex(value, name, WORD_LENGTH) as Hex32;
}

function address(value: unknown, name: string): Address {
  return toHex(value, name, ADDRESS_LENGTH) as Address;
}

/** A 32-byte word answered by a provider, as lowercase hex text. A provider may answer hex digits of either case. */
const rpcWord = (value: unknown, name: string): Hex32 => word(rpcData(value, name), name);

/** An address answered by a provider, as lowercase hex text. A provider may answer an EIP-55 checksum. */
const rpcAddress = (value: unknown, name: string): Address => address(rpcData(value, name), name);

/** The own field `key` of a provider answer: an inherited property is no answer. */
const own = (record: Fields, key: string): unknown => (Object.hasOwn(record, key) ? record[key] : undefined);

function positiveInteger(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new CodecError(`${name} must be a positive integer`);
  }
  return value;
}

async function openScan(record: Fields, name: string): Promise<Scan> {
  const provider = requireProvider(record.provider);
  const deployment = requireRecord(record.deployment, `${name}.deployment`) as unknown as DeploymentRef;
  const trustedManifest =
    record.trustedManifest === undefined
      ? undefined
      : (requireRecord(record.trustedManifest, `${name}.trustedManifest`) as unknown as DeploymentManifest);
  const fromBlock = record.fromBlock === undefined ? 0n : toUint(record.fromBlock, 64, `${name}.fromBlock`);
  const requestedBlock = record.toBlock;
  const toBlock = requestedBlock === undefined ? undefined : toUint(requestedBlock, 64, `${name}.toBlock`);
  const chunkSize =
    record.chunkSize === undefined ? DEFAULT_CHUNK_SIZE : positiveInteger(record.chunkSize, `${name}.chunkSize`);
  const blockHash = record.blockHash === undefined ? undefined : word(record.blockHash, `${name}.blockHash`);
  // The upper block is resolved once: every later read names it.
  const pinned = await resolvePinnedBlock(provider, toBlock, blockHash);
  return {
    provider,
    deployment,
    trustedManifest,
    fromBlock,
    toBlock,
    chunkSize: BigInt(chunkSize),
    pinned,
    blockTag: toQuantity(pinned.blockNumber),
  };
}

/** Convert one raw log strictly. Whether its content is well formed is left to the decoders. */
function toRpcLog(value: unknown, name: string): RpcLog {
  const raw = requireRecord(value, name);
  if (!Array.isArray(raw.topics)) {
    throw new GlauxError(`${name}.topics must be an array`);
  }
  const logIndex = rpcQuantity(raw.logIndex, `${name}.logIndex`);
  if (logIndex > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new CodecError(`${name}.logIndex is too large: ${logIndex}`);
  }
  const hasBlockHash = Object.hasOwn(raw, "blockHash") && raw.blockHash !== undefined;
  if (hasBlockHash && typeof raw.blockHash !== "string") {
    throw new CodecError(`${name}.blockHash must be a block hash`);
  }
  return {
    address: rpcAddress(raw.address, `${name}.address`),
    topics: raw.topics.map((topic: unknown, index: number) => rpcWord(topic, `${name}.topics[${index}]`)),
    data: rpcData(raw.data, `${name}.data`),
    blockNumber: rpcQuantity(raw.blockNumber, `${name}.blockNumber`),
    ...(hasBlockHash ? { blockHash: rpcWord(raw.blockHash, `${name}.blockHash`) } : {}),
    txHash: rpcWord(raw.transactionHash, `${name}.transactionHash`),
    logIndex: Number(logIndex),
    ...(raw.removed === true ? { removed: true } : {}),
  };
}

const byPosition = (a: RpcLog, b: RpcLog): number =>
  a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1;

/** True when two answers for one log position carry the same log. */
function sameLog(a: RpcLog, b: RpcLog): boolean {
  return (
    a.txHash === b.txHash &&
    a.address === b.address &&
    a.data === b.data &&
    (a.removed === true) === (b.removed === true) &&
    a.topics.length === b.topics.length &&
    a.topics.every((topic, index) => topic === b.topics[index])
  );
}

/** What a scan of logs queried, and the hash every block was reported with. */
interface LogScan {
  readonly chunks: number;
  readonly blocks: number;
  /** The pinned block and every block a log named, with its hash. */
  readonly hashByBlock: ReadonlyMap<bigint, Hex32>;
}

/**
 * The logs of `[fromBlock, pinned]` that match, one chunk of blocks per `eth_getLogs` request. `onChunk` receives
 * the logs of each chunk once each, ascending by `(blockNumber, logIndex)`, and returns `false` to stop before the
 * next request. A block reported with two hashes, or two different logs at one position, is an equivocation.
 */
async function forEachLogChunk(
  scan: Scan,
  emitter: Address | undefined,
  topics: readonly (Hex32 | readonly Hex32[])[],
  onChunk: (logs: readonly RpcLog[]) => boolean | Promise<boolean>,
): Promise<LogScan> {
  const last = scan.pinned.blockNumber;
  const hashByBlock = new Map<bigint, Hex32>([[last, scan.pinned.blockHash]]);
  const seen = new Map<string, RpcLog>();
  let chunks = 0;
  let blocks = 0n;
  for (let start = scan.fromBlock; start <= last; start += scan.chunkSize) {
    const end = start + scan.chunkSize - 1n < last ? start + scan.chunkSize - 1n : last;
    const filter = {
      ...(emitter === undefined ? {} : { address: emitter }),
      topics,
      fromBlock: toQuantity(start),
      toBlock: toQuantity(end),
    };
    const result: unknown = await rpcRead(scan.provider, "eth_getLogs", [filter]);
    if (!Array.isArray(result)) {
      throw new GlauxError("eth_getLogs did not return an array");
    }
    chunks += 1;
    blocks += end - start + 1n;
    const fresh: RpcLog[] = [];
    result.forEach((entry: unknown, index: number) => {
      const log = toRpcLog(entry, `logs[${index}]`);
      if (log.blockNumber < start || log.blockNumber > end) {
        throw new GlauxError("eth_getLogs returned a log outside the requested blocks");
      }
      if (log.blockHash !== undefined) {
        const knownHash = hashByBlock.get(log.blockNumber);
        if (knownHash === undefined) {
          hashByBlock.set(log.blockNumber, log.blockHash);
        } else if (knownHash !== log.blockHash) {
          throw new EquivocationError(`block ${log.blockNumber} is reported with two hashes`);
        }
      }
      const position = `${log.blockNumber}:${log.logIndex}`;
      const known = seen.get(position);
      if (known === undefined) {
        seen.set(position, log);
        fresh.push(log);
      } else if (!sameLog(known, log)) {
        throw new EquivocationError(`eth_getLogs returned two different logs at position ${position}`);
      }
    });
    fresh.sort(byPosition);
    if (!(await onChunk(fresh))) {
      break;
    }
  }
  return { chunks, blocks: Number(blocks), hashByBlock };
}

/** Every log of `[fromBlock, pinned]` that matches, once each, ascending by `(blockNumber, logIndex)`. */
async function scanLogs(
  scan: Scan,
  emitter: Address | undefined,
  topics: readonly (Hex32 | readonly Hex32[])[],
): Promise<LogScan & { readonly logs: RpcLog[] }> {
  const logs: RpcLog[] = [];
  const done = await forEachLogChunk(scan, emitter, topics, (chunk) => {
    logs.push(...chunk);
    return true;
  });
  return { ...done, logs };
}

/** Where the logs of a transaction place it: its block and, when known, the hash of that block. */
interface TxPlace {
  readonly txHash: Hex32;
  readonly blockNumber: bigint;
  readonly blockHash: Hex32 | undefined;
}

/** Check the transaction hash and the block that a transaction or a receipt reports against `place`. */
function checkPlace(raw: Fields, hashKey: string, place: TxPlace, name: string): void {
  const hash = own(raw, hashKey);
  if (hash !== undefined && rpcWord(hash, `${name}.${hashKey}`) !== place.txHash) {
    throw new EquivocationError(`the provider answered another ${name} than the one of ${place.txHash}`);
  }
  const blockNumber = own(raw, "blockNumber");
  if (blockNumber === null) {
    throw new GlauxError(`the ${name} of ${place.txHash} is pending, yet it emitted logs`);
  }
  if (blockNumber !== undefined && rpcQuantity(blockNumber, `${name}.blockNumber`) !== place.blockNumber) {
    throw new EquivocationError(`the ${name} of ${place.txHash} is in another block than its logs`);
  }
  const blockHash = own(raw, "blockHash");
  if (blockHash !== undefined) {
    const reported = rpcWord(blockHash, `${name}.blockHash`);
    if (place.blockHash !== undefined && reported !== place.blockHash) {
      throw new EquivocationError(`the ${name} of ${place.txHash} is in another block than its logs`);
    }
  }
}

async function fetchTx(provider: Eip1193Provider, place: TxPlace): Promise<RpcTx> {
  const result: unknown = await rpcRead(provider, "eth_getTransactionByHash", [place.txHash]);
  if (result === null || result === undefined) {
    throw new GlauxError(`transaction ${place.txHash} is missing from the provider`);
  }
  const raw = requireRecord(result, "transaction");
  checkPlace(raw, "hash", place, "transaction");
  const to = raw.to === null || raw.to === undefined ? null : rpcAddress(raw.to, "transaction.to");
  const input = rpcData(raw.input ?? raw.data, "transaction.input");
  return { to, input, txHash: place.txHash, blockNumber: place.blockNumber };
}

/** The logs of the receipt of a transaction, which must have succeeded where its logs place it. */
async function fetchReceiptLogs(provider: Eip1193Provider, place: TxPlace): Promise<RpcLog[]> {
  const result: unknown = await rpcRead(provider, "eth_getTransactionReceipt", [place.txHash]);
  if (result === null || result === undefined) {
    throw new GlauxError(`the receipt of transaction ${place.txHash} is missing from the provider`);
  }
  const raw = requireRecord(result, "receipt");
  checkPlace(raw, "transactionHash", place, "receipt");
  const status = own(raw, "status");
  if (status !== undefined && rpcQuantity(status, "receipt.status") !== 1n) {
    throw new EquivocationError(`the receipt of ${place.txHash} reports a failure, yet the transaction emitted logs`);
  }
  const entries = own(raw, "logs");
  if (!Array.isArray(entries)) {
    throw new GlauxError("receipt.logs must be an array");
  }
  return entries.map((entry: unknown, index: number) => {
    const log = toRpcLog(entry, `receipt.logs[${index}]`);
    if (
      log.txHash !== place.txHash ||
      log.blockNumber !== place.blockNumber ||
      (log.blockHash !== undefined && place.blockHash !== undefined && log.blockHash !== place.blockHash)
    ) {
      throw new EquivocationError(`the receipt of ${place.txHash} holds a log of another transaction or block`);
    }
    return log;
  });
}

// ---------------------------------------------------------------------------------------------------------------
// State reconstruction.
// ---------------------------------------------------------------------------------------------------------------

const RECONSTRUCT_KEYS = [...SCAN_KEYS, "account"];

/** The `PqChanged` an INIT_RESERVE update emits: the epoch after the one it opens, and the reserve it installs. */
interface ReserveChange {
  readonly pqEpoch: number;
  readonly keyIds: readonly Hex32[];
}

/**
 * One transaction of the account: what it carries, how many of its update blocks and of its certificates the logs
 * have claimed so far, how many `PqChanged` events its INIT_RESERVE updates still own, and the `PqChanged` each of
 * its INIT_RESERVE blocks emits, in execution order, with how many of them the logs have claimed.
 */
interface TxState {
  readonly artifacts: TxArtifacts;
  readonly anchor: TxAnchor;
  readonly reserves: readonly ReserveChange[];
  taken: number;
  certificatesTaken: number;
  reserveBudget: number;
  reservesTaken: number;
}

const sameWord = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/**
 * The `subject` of the `KeyChanged` event an update block emits: the slot hash of the new key for REPLACE and ADD,
 * the zero word for REMOVE, and the new PQ root for INIT_RESERVE.
 */
function updateSubject(block: UpdateBlock): Hex32 {
  if (block.op === OP_SET_MODULE) return moduleConfigSubject(block);
  if (block.op === OP_INIT_RESERVE) {
    return pqRoot(block.oldPqOpening.pqEpoch + 1, block.newKeyIds);
  }
  if (block.op === OP_REMOVE) {
    return ZERO_WORD;
  }
  return slotHash(block.newKey.kind, block.newKey.key);
}

/** The `PqChanged` events the INIT_RESERVE blocks of `artifacts` emit, in execution order. */
function reserveChanges(artifacts: TxArtifacts): ReserveChange[] {
  const out: ReserveChange[] = [];
  for (const { block } of artifacts.updates) {
    if (block.op === OP_INIT_RESERVE) {
      out.push({ pqEpoch: block.oldPqOpening.pqEpoch + 1, keyIds: block.newKeyIds });
    }
  }
  return out;
}

function sameReserveChange(expected: ReserveChange, pq: PqChangedEvent): boolean {
  return (
    expected.pqEpoch === pq.pqEpoch &&
    expected.keyIds.length === pq.keyIds.length &&
    expected.keyIds.every((id, position) => sameWord(id, pq.keyIds[position] ?? ""))
  );
}

/**
 * Read the pinned block again once every other read is done. Each read named the block by its number: a provider
 * that moved to another branch in between answered some of them from another chain, so the run is refused.
 */
async function confirmPinned(scan: Scan): Promise<void> {
  const { chainId, blockNumber, blockHash } = scan.pinned;
  const again = await resolvePinnedBlock(scan.provider, blockNumber);
  if (again.chainId !== chainId) {
    throw new EquivocationError(`the provider moved from chain ${chainId} to chain ${again.chainId} during the read`);
  }
  if (!sameWord(again.blockHash, blockHash)) {
    throw new EquivocationError(
      `block ${blockNumber} changed from ${blockHash} to ${again.blockHash} during the read: the chain reorganized, ` +
        "retry the recovery",
    );
  }
}

/** Fetch the transaction of `log` once, with its receipt when it went through the EntryPoint. */
async function openTx(
  scan: Scan,
  account: Address,
  log: RpcLog,
  hashByBlock: ReadonlyMap<bigint, Hex32>,
): Promise<TxState> {
  const place = {
    txHash: log.txHash,
    blockNumber: log.blockNumber,
    blockHash: log.blockHash ?? hashByBlock.get(log.blockNumber),
  };
  const tx = await fetchTx(scan.provider, place);
  let artifacts = extractTxArtifacts(tx, account, scan.deployment);
  if (tx.to === ENTRYPOINT) {
    // One bundle may carry several operations of the account, and one of them may revert in its execution without
    // reverting the bundle: only the receipt tells which executions took effect.
    const receipt = await fetchReceiptLogs(scan.provider, place);
    artifacts = settleUserOps(artifacts, userOpOutcomes(receipt, account));
  }
  const anchor = { chain_id: scan.pinned.chainId, block_number: log.blockNumber, tx_hash: log.txHash };
  const reserves = reserveChanges(artifacts);
  return { artifacts, anchor, reserves, taken: 0, certificatesTaken: 0, reserveBudget: 0, reservesTaken: 0 };
}

async function reconstruct(record: Fields): Promise<ChainAccountView> {
  const account = address(record.account, "options.account");
  const scan = await openScan(record, "options");
  const { view } = await readHistory(scan, account);
  await confirmPinned(scan);
  return view;
}

/** The history of `account` at the block `scan` is pinned to, checked against the clone there. */
async function readHistory(
  scan: Scan,
  account: Address,
  classicalOnly = false,
): Promise<{ view: ChainAccountView; slotHashes: readonly Hex32[] }> {
  const { provider, deployment, pinned } = scan;
  const liveState = await verifyCloneAtBlock(provider, account, deployment, scan.trustedManifest, scan.blockTag);
  if (classicalOnly && (!liveState.anchored || liveState.modePq)) {
    throw new CommitmentError("discovery requires an anchored account in classical mode");
  }
  const topics = [[TOPIC_CONFIGURED, TOPIC_KEY_CHANGED, TOPIC_PQ_CHANGED, EVENT_UPGRADED]];
  let lastUpgrade: UpgradedEvent | undefined;
  const { logs, hashByBlock } = await scanLogs(scan, account, topics);

  // Each transaction is fetched once. An INIT_RESERVE update owns one `PqChanged` of its transaction.
  const txs = new Map<Hex32, TxState>();
  const events: { tx: TxState; key?: KeyChangedEvent; pq?: PqChangedEvent }[] = [];
  for (const log of logs) {
    if (log.address !== account) {
      throw new GlauxError("eth_getLogs returned a log of another address");
    }
    // Every log is decoded before its transaction is fetched: a removed or malformed one is a `CodecError`.
    let key: KeyChangedEvent | undefined;
    let pq: PqChangedEvent | undefined;
    if (log.topics[0] === EVENT_UPGRADED) {
      const upgrade = decodeUpgradedLog(log);
      if (upgrade.epoch <= (lastUpgrade?.epoch ?? 0)) throw new CommitmentError("upgrade epochs must increase");
      lastUpgrade = upgrade;
      continue;
    }
    if (log.topics[0] === TOPIC_CONFIGURED) {
      decodeConfiguredLog(log);
    } else if (log.topics[0] === TOPIC_KEY_CHANGED) {
      key = decodeKeyChangedLog(log);
    } else if (log.topics[0] === TOPIC_PQ_CHANGED) {
      pq = decodePqChangedLog(log);
    } else {
      throw new GlauxError("eth_getLogs returned a log outside the requested topics");
    }
    let tx = txs.get(log.txHash);
    if (tx === undefined) {
      tx = await openTx(scan, account, log, hashByBlock);
      txs.set(log.txHash, tx);
    } else if (tx.anchor.block_number !== log.blockNumber) {
      throw new EquivocationError(`transaction ${log.txHash} has logs in two blocks`);
    }
    if (key !== undefined) {
      if (key.op === OP_INIT_RESERVE) {
        tx.reserveBudget += 1;
      }
      events.push({ tx, key });
    } else if (pq !== undefined) {
      events.push({ tx, pq });
    }
  }

  if (lastUpgrade !== undefined && (!liveState.upgraded || lastUpgrade.epoch !== liveState.moduleEpoch ||
      lastUpgrade.target !== liveState.moduleAddress || lastUpgrade.codeHash !== liveState.moduleCodeHash)) {
    throw new CommitmentError("last Upgraded log disagrees with the pinned core record");
  }
  if (liveState.upgraded && scan.fromBlock === 0n && lastUpgrade === undefined) {
    throw new CommitmentError("missing Upgraded event for the pinned core");
  }
  let birth: ChainAccountView["birth"];
  let birthCommitment: Hex32 = ZERO_WORD;
  for (const tx of txs.values()) {
    const found = tx.artifacts.birth;
    if (found !== undefined) {
      birthCommitment = word(computeBirth(found.segment), "birth commitment");
      if (address(create2Address(birthCommitment, deployment.init_hash), "birth address") !== account) {
        throw new CommitmentError("the birth segment does not open the address of the account");
      }
      birth = { segment: found.segment, bytes: toHex(found.raw, "birth segment"), anchor: tx.anchor };
      break;
    }
  }

  const at = { account, chainId: pinned.chainId, blockNumber: pinned.blockNumber, blockHash: pinned.blockHash };
  if (birth === undefined) {
    if (classicalOnly) {
      throw new CommitmentError("the account's birth is not in the scanned blocks");
    }
    if (liveState.anchored) {
      throw new GlauxError("the account is anchored and its birth is not in the scanned blocks");
    }
    // A clone that was never initialized has no history: a log or a state word that shows one is a contradiction.
    if (
      logs.length !== 0 ||
      liveState.updateNonce !== 0 ||
      liveState.pqRoot !== ZERO_WORD ||
      liveState.rotated ||
      liveState.modePq
    ) {
      throw new CommitmentError("the account is not anchored, yet its logs or its state show a history");
    }
    const keyIds = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD] as const;
    return {
      view: { ...at, state: liveState, keyIds, pqEpoch: 0, commitment: ZERO_WORD, updates: [], pqChanges: [] },
      slotHashes: [],
    };
  }

  // Every `KeyChanged` claims the next update block of its transaction, and the nonces run 1, 2, 3, ... with no
  // repetition: a log the account cannot have emitted is refused, never skipped.
  const updates: UpdateRecord[] = [];
  const pqChanges: PqChangeRecord[] = [];
  const blockByNonce = new Map<number, Hex>();
  let lastNonce = 0;
  let lastEpoch = 0;
  for (const { tx, key, pq } of events) {
    if (key !== undefined) {
      const carried = tx.artifacts.updates[tx.taken];
      const op = OP_NAMES[key.op];
      if (op === undefined) {
        throw new CommitmentError(`update ${key.updateNonce} names unknown operation ${key.op}`);
      }
      if (carried === undefined) {
        // The transaction was served and holds no block for this event: the update was delivered through a call
        // path the reader does not parse. The read fails: the event is never skipped.
        throw new CommitmentError(
          `update ${key.updateNonce} has no update block in its transaction ${tx.anchor.tx_hash}: the update was ` +
            "delivered through a call path the reader does not parse, and its signed block has to come from a " +
            "descriptor",
        );
      }
      if (carried.block.op !== key.op) {
        throw new CommitmentError(`update ${key.updateNonce} is ${op}, its transaction carries another operation`);
      }
      // The event names the slot, the subject and the new salt of the block it was emitted for: a block that
      // disagrees with its event is not the one the account applied.
      if (carried.block.index !== key.index) {
        throw new CommitmentError(
          `update ${key.updateNonce} changes slot ${key.index}, its update block changes slot ${carried.block.index}`,
        );
      }
      if (!sameWord(updateSubject(carried.block), key.subject)) {
        throw new CommitmentError(`update ${key.updateNonce}: the KeyChanged subject disagrees with its update block`);
      }
      if (!sameWord(carried.block.newSalt, key.newSalt)) {
        throw new CommitmentError(`update ${key.updateNonce}: the KeyChanged newSalt disagrees with its update block`);
      }
      tx.taken += 1;
      const blockBytes = toHex(carried.raw, "update block");
      const known = blockByNonce.get(key.updateNonce);
      if (known !== undefined) {
        throw known === blockBytes
          ? new CommitmentError(`update ${key.updateNonce} is applied twice`)
          : new EquivocationError(`update ${key.updateNonce} is applied with two different blocks`);
      }
      if (key.updateNonce !== lastNonce + 1) {
        throw new CommitmentError(`update ${key.updateNonce} does not follow update ${lastNonce}`);
      }
      blockByNonce.set(key.updateNonce, blockBytes);
      updates.push({ update_nonce: key.updateNonce, op, block_bytes: blockBytes, published_on: [tx.anchor] });
      lastNonce = key.updateNonce;
    } else if (pq !== undefined) {
      if (pq.pqEpoch <= lastEpoch) {
        throw new CommitmentError(`pqEpoch ${pq.pqEpoch} does not follow pqEpoch ${lastEpoch}`);
      }
      lastEpoch = pq.pqEpoch;
      // A `PqChanged` of an INIT_RESERVE update must be the one its next INIT_RESERVE block emits: the epoch after
      // the reserve it opens and the fingerprints it installs.
      const reserve = tx.reserveBudget > 0 ? tx.reserves[tx.reservesTaken] : undefined;
      if (reserve !== undefined && sameReserveChange(reserve, pq)) {
        tx.reserveBudget -= 1;
        tx.reservesTaken += 1;
      } else {
        // Every other `PqChanged` claims the next certificate of its transaction, which must install the same
        // fingerprints from the epoch before. The record carries that certificate, so the replay verifies it.
        const certificate = tx.artifacts.certificates?.[tx.certificatesTaken];
        if (certificate === undefined && reserve !== undefined) {
          throw new CommitmentError(
            `PqChanged pqEpoch=${pq.pqEpoch} in transaction ${tx.anchor.tx_hash} disagrees with the INIT_RESERVE ` +
              `update of its transaction, which installs pqEpoch=${reserve.pqEpoch}`,
          );
        }
        if (certificate === undefined) {
          const HistoryError = classicalOnly ? CommitmentError : GlauxError;
          throw new HistoryError(
            `PqChanged pqEpoch=${pq.pqEpoch} in transaction ${tx.anchor.tx_hash} has no certificate in its ` +
              "calldata: the change was delivered through a call path the reader does not parse, and its signed " +
              "certificate has to come from a descriptor",
          );
        }
        if (
          certificate.opening.pqEpoch + 1 !== pq.pqEpoch ||
          certificate.newKeyIds.length !== pq.keyIds.length ||
          certificate.newKeyIds.some((id, position) => id !== pq.keyIds[position])
        ) {
          throw new CommitmentError(
            `certificate ${tx.certificatesTaken} of transaction ${tx.anchor.tx_hash} disagrees with PqChanged ` +
              `pqEpoch=${pq.pqEpoch}`,
          );
        }
        tx.certificatesTaken += 1;
        pqChanges.push({
          after_update_nonce: lastNonce,
          pq_epoch: pq.pqEpoch,
          key_ids: [...pq.keyIds],
          certificate: toHex(encodePqCertificate(certificate), "certificate"),
        });
      }
    }
  }
  for (const tx of txs.values()) {
    if (tx.taken !== tx.artifacts.updates.length) {
      throw new CommitmentError("a transaction carries an update block that no KeyChanged event accounts for");
    }
    if (tx.reserveBudget !== 0 || tx.reservesTaken !== tx.reserves.length) {
      throw new CommitmentError("an INIT_RESERVE update has no PqChanged event in its transaction");
    }
    const certificates = tx.artifacts.certificates?.length ?? 0;
    if (tx.certificatesTaken !== certificates) {
      throw new CommitmentError(
        `transaction ${tx.anchor.tx_hash} carries ${certificates} certificates and ${tx.certificatesTaken} ` +
          "PqChanged events: each certificate emits one",
      );
    }
  }

  const history = {
    schema: DESCRIPTOR_SCHEMA,
    protocol_version: deployment.init_hash === V040_CANDIDATE_INIT_HASH
      ? "0.4.0" : deployment.init_hash === V050_CANDIDATE_INIT_HASH ? "0.5.0" : DEFAULT_PROTOCOL_VERSION,
    account,
    deployment,
    birth: { commitment: birthCommitment, segment_bytes: birth.bytes, anchor: birth.anchor },
    updates,
    pq_changes: pqChanges,
  } as const;
  const validation = scan.trustedManifest === undefined ? {} : { trustedManifest: scan.trustedManifest };
  const derived: DerivedHistoryState = validateRecoveryDescriptor({ ...history, snapshots: [] }, validation);
  const [k0, k1, k2, k3] = derived.keyIds;
  // Under MODE_PQ a PQ certificate or a migration moves the PQ root and leaves the commitment of the state word
  // as it was: the prefix is compared only outside MODE_PQ, the PQ root always.
  if (
    !liveState.anchored ||
    (!liveState.modePq &&
      derived.commitment.slice(0, 50).toLowerCase() !== liveState.commitmentPrefix192.toLowerCase()) ||
    derived.updateNonce !== liveState.updateNonce ||
    liveState.pqRoot !== derived.pqRoot ||
    derived.keyIds.length !== 4 || k0 === undefined || k1 === undefined || k2 === undefined || k3 === undefined
  ) {
    throw new CommitmentError("the history in the logs does not end in the state the account holds");
  }
  const upgrade = liveState.publicationKey === undefined ? null : {
    epoch: liveState.moduleEpoch,
    target: liveState.moduleAddress,
    code_hash: liveState.moduleCodeHash,
    scheme: liveState.schemeAddress,
    scheme_epoch: liveState.schemeEpoch,
    scheme_code_hash: liveState.schemeCodeHash,
    publication_key: liveState.publicationKey,
  };
  const snapshot = {
    chain_id: pinned.chainId,
    block_number: pinned.blockNumber,
    block_hash: pinned.blockHash,
    update_nonce: derived.updateNonce,
    pq_epoch: derived.pqEpoch,
    commitment: derived.commitment,
    pq_root: derived.pqRoot,
    mode_pq: liveState.modePq,
    ...(history.protocol_version === "0.4.0" ? {} : { upgrade }),
  };
  const descriptor: RecoveryDescriptor = { ...history, snapshots: [snapshot] };
  validateRecoveryDescriptor(descriptor, { ...validation, verifySignatures: false });
  const view = { ...at, state: liveState, keyIds: [k0, k1, k2, k3] as const, pqEpoch: derived.pqEpoch };
  return {
    view: { ...view, commitment: derived.commitment, birth, updates, pqChanges, descriptor },
    slotHashes: derived.slotHashes.slice(0, derived.n),
  };
}

/** Rebuild the history of `options.account` from its logs and check it against the clone at the pinned block. */
export async function reconstructChainState(options: ReconstructChainOptions): Promise<ChainAccountView> {
  const record = requireRecord(options, "options");
  requireKnownFields(record, RECONSTRUCT_KEYS, "options", "ReconstructChainOptions");
  return reconstruct(record);
}

/** `reconstructChainState`, then the merge of the chain history with a descriptor the caller holds. */
export async function reconstructWithDescriptor(
  options: ReconstructChainOptions & { readonly descriptor: RecoveryDescriptor },
): Promise<ChainAccountView> {
  const record = requireRecord(options, "options");
  requireKnownFields(record, [...RECONSTRUCT_KEYS, "descriptor"], "options", "the options");
  const account = address(record.account, "options.account");
  const scan = await openScan(record, "options");
  const { view } = await readHistory(scan, account);
  if (view.descriptor === undefined) {
    throw new GlauxError("the chain shows no birth of the account: there is nothing to merge the descriptor with");
  }
  const incoming = readRecoveryDescriptor(record.descriptor, "descriptor");
  const validation = scan.trustedManifest === undefined ? undefined : { trustedManifest: scan.trustedManifest };
  validateRecoveryDescriptor(incoming, validation);
  for (const snapshot of incoming.snapshots) {
    if (snapshot.chain_id !== view.chainId) {
      continue;
    }
    if (snapshot.block_number === view.blockNumber && !sameWord(snapshot.block_hash, view.blockHash)) {
      throw new EquivocationError("the descriptor holds another hash for the pinned block");
    }
    // The nonce, the PQ epoch and MODE_PQ never go back, and the latest block never precedes a block already seen.
    if (
      (view.blockNumber >= snapshot.block_number &&
        (snapshot.update_nonce > view.state.updateNonce ||
          snapshot.pq_epoch > view.pqEpoch ||
          (snapshot.upgrade && (!view.state.upgraded || snapshot.upgrade.epoch > view.state.moduleEpoch)) ||
          (snapshot.mode_pq && !view.state.modePq))) ||
      (scan.toBlock === undefined && snapshot.block_number > view.blockNumber)
    ) {
      throw new CommitmentError("the descriptor holds a snapshot ahead of the chain: the provider rolled back");
    }
    if (view.blockNumber > snapshot.block_number) {
      const block = await rpcRead(scan.provider, "eth_getBlockByNumber", [toQuantity(snapshot.block_number), false]);
      const fields = block == null ? undefined : requireRecord(block, "snapshot block");
      const hash = fields === undefined ? undefined : own(fields, "hash");
      if (typeof hash !== "string" || !sameWord(hash, snapshot.block_hash)) {
        throw new EquivocationError("the descriptor holds an orphaned block hash for an earlier block");
      }
      if (fields !== undefined && rpcQuantity(own(fields, "number"), "snapshot block number") !== snapshot.block_number) {
        throw new EquivocationError("the provider answered with another block number for an earlier snapshot");
      }
    }
  }
  await confirmPinned(scan);
  return { ...view, descriptor: mergeRecoveryDescriptors(view.descriptor, incoming, validation) };
}

// ---------------------------------------------------------------------------------------------------------------
// Authenticated discovery.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Count a candidate that failed a check as rejected. Only a verdict on the candidate counts: its event or code is
 * malformed (`CodecError`) or does not authenticate (`CommitmentError`). Anything else, a provider that failed or
 * did not answer above all, is rethrown.
 */
function rejected(error: unknown): 1 {
  if (!(error instanceof CommitmentError || error instanceof CodecError)) {
    throw error;
  }
  return 1;
}

async function openDiscovery(options: unknown): Promise<{ scan: Scan; record: Fields; max: number }> {
  const record = requireRecord(options, "options");
  requireKnownFields(record, DISCOVER_KEYS, "options", "DiscoverOptions");
  const max =
    record.maxCandidates === undefined ? Infinity : positiveInteger(record.maxCandidates, "options.maxCandidates");
  const scan = await openScan(record, "options");
  // A deployment the caller got wrong would fail every candidate: it is refused once, before it can count as one.
  validateDeployment(scan.deployment, scan.trustedManifest);
  return { scan, record, max };
}

/**
 * Every verified clone that emitted a `Configured` event opening its own address. A spoofer is only counted.
 *
 * `rejectedCount` counts emitters, not events: an address that emitted several `Configured` events that do not
 * authenticate it, such as the `publishConfig` events of an account whose configuration moved since its birth,
 * counts once, and not at all when another of its events authenticates it.
 */
export async function discoverAccountsByTopic0(options: DiscoverOptions): Promise<DiscoveryResult> {
  const { scan, max } = await openDiscovery(options);
  const candidates: DiscoveryCandidate[] = [];
  const settled = new Set<Address>();
  const rejectedEmitters = new Set<Address>();
  let logsMatched = 0;
  const { chunks, blocks } = await forEachLogChunk(scan, undefined, [TOPIC_CONFIGURED], async (logs) => {
    logsMatched += logs.length;
    for (const log of logs) {
      if (candidates.length >= max) {
        break;
      }
      if (settled.has(log.address)) {
        continue;
      }
      try {
        const configured = decodeConfiguredLog(log);
        const x = commitX(pqRoot(configured.pqEpoch, configured.keyIds), configured.salt);
        const c = commitC(configured.n, configured.slotHashes, x);
        if (log.removed === true || address(create2Address(c, scan.deployment.init_hash), "address") !== log.address) {
          throw new CommitmentError("the event does not open the address of its emitter");
        }
        // Once the event opens the address, verify the account and its history once at the scan's pinned block.
        settled.add(log.address);
        await readHistory(scan, log.address, true);
        candidates.push({ account: log.address, configured });
      } catch (error) {
        rejected(error);
        rejectedEmitters.add(log.address);
      }
    }
    // Enough candidates: no further request.
    return candidates.length < max;
  });
  await confirmPinned(scan);
  const authenticated = new Set(candidates.map((candidate) => candidate.account));
  const rejectedCount = [...rejectedEmitters].filter((emitter) => !authenticated.has(emitter)).length;
  const metrics: DiscoveryMetrics = {
    blocksScanned: blocks,
    chunksQueried: chunks,
    logsMatched,
    authenticatedCount: candidates.length,
    rejectedCount,
  };
  const { chainId, blockNumber, blockHash } = scan.pinned;
  return { chainId, blockNumber, blockHash, candidates, metrics };
}

/** Every verified classical clone that emitted `Discover` for a requested slot hash it still holds. */
export async function discoverAccountsBySlotHash(options: DiscoverOptions): Promise<SlotHashDiscoveryResult> {
  const { scan, record, max } = await openDiscovery(options);
  if (!Array.isArray(record.slotHashes) || record.slotHashes.length === 0) {
    throw new CodecError("options.slotHashes must be a non-empty array");
  }
  const given = record.slotHashes.map((value: unknown, index: number) => word(value, `options.slotHashes[${index}]`));
  const wanted = [...new Set(given)];
  const candidates: SlotHashCandidate[] = [];
  const verdicts = new Map<Address, ReadonlySet<Hex32> | null>();
  const pairs = new Set<string>();
  let logsMatched = 0;
  let rejectedCount = 0;
  const { chunks, blocks } = await forEachLogChunk(scan, undefined, [TOPIC_DISCOVER, wanted], async (logs) => {
    logsMatched += logs.length;
    for (const log of logs) {
      if (candidates.length >= max) {
        break;
      }
      // Only an exact `Discover(bytes32 indexed slotHash)` of a wanted slot hash points to an account to check.
      const slotHash = log.topics[1];
      if (
        log.removed === true ||
        log.topics.length !== 2 ||
        log.topics[0] !== TOPIC_DISCOVER ||
        log.data !== "0x" ||
        slotHash === undefined ||
        !wanted.includes(slotHash)
      ) {
        rejectedCount += 1;
        continue;
      }
      let verdict = verdicts.get(log.address);
      if (verdict === undefined) {
        try {
          const { slotHashes } = await readHistory(scan, log.address, true);
          verdict = new Set(slotHashes);
        } catch (error) {
          rejected(error);
          verdict = null;
        }
        verdicts.set(log.address, verdict);
      }
      if (!verdict?.has(slotHash)) {
        rejectedCount += 1;
      } else if (!pairs.has(`${log.address}:${slotHash}`)) {
        pairs.add(`${log.address}:${slotHash}`);
        const { txHash, blockNumber, logIndex } = log;
        candidates.push({ account: log.address, slotHash, txHash, blockNumber, logIndex });
      }
    }
    // Enough candidates: no further request.
    return candidates.length < max;
  });
  await confirmPinned(scan);
  const metrics: SlotHashDiscoveryMetrics = {
    blocksScanned: blocks,
    chunksQueried: chunks,
    logsMatched,
    authenticatedCount: candidates.length,
    rejectedCount,
  };
  const { chainId, blockNumber, blockHash } = scan.pinned;
  return { chainId, blockNumber, blockHash, candidates, metrics };
}

/**
 * The view of one account: `options.account` when given, else the verified clone that matches the most of
 * `options.slotHashes`. Refuses a tie or a search with more authenticated matches than `maxCandidates`.
 */
export async function discoverAccount(
  options: Omit<DiscoverOptions, "slotHashes"> & { readonly account?: Address; readonly slotHashes?: readonly BytesLike[] },
): Promise<ChainAccountView> {
  const record = requireRecord(options, "options");
  requireKnownFields(record, [...DISCOVER_KEYS, "account"], "options", "the options");
  const { account, slotHashes, maxCandidates, ...shared } = record;
  if (account !== undefined) {
    return reconstruct({ ...shared, account });
  }
  if (slotHashes === undefined) {
    throw new CodecError("options must name an account or the slot hashes to look for");
  }
  const limit = maxCandidates === undefined ? Number.MAX_SAFE_INTEGER : positiveInteger(maxCandidates, "options.maxCandidates");
  // Probe one match past the limit so an exactly full, complete result can still be ranked.
  const probeLimit = limit === Number.MAX_SAFE_INTEGER ? undefined : limit + 1;
  const found = await discoverAccountsBySlotHash({ ...shared, slotHashes, maxCandidates: probeLimit } as unknown as DiscoverOptions);
  if (found.candidates.length > limit) {
    throw new GlauxError("incomplete account search: raise maxCandidates or name the account");
  }
  const matches = new Map<Address, number>();
  for (const candidate of found.candidates) {
    matches.set(candidate.account, (matches.get(candidate.account) ?? 0) + 1);
  }
  const ranked = [...matches].sort((a, b) => b[1] - a[1]);
  const best = ranked[0];
  if (best === undefined) {
    throw new GlauxError("no account of the deployment published the slot hashes");
  }
  if (ranked[1] !== undefined && ranked[1][1] === best[1]) {
    throw new GlauxError("more than one account matches the slot hashes equally: name the account");
  }
  // The second run reads the block the discovery was pinned to.
  return reconstruct({ ...shared, account: best[0], toBlock: found.blockNumber, blockHash: found.blockHash });
}
