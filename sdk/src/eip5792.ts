// SPDX-License-Identifier: MIT

/**
 * EIP-5792 wallet call interface of the account, version 2.0.0: `wallet_getCapabilities`, `wallet_sendCalls` and
 * `wallet_getCallsStatus`.
 *
 * The adapter advertises atomic batches for the base execution path or a qualified core. After migration,
 * ERC validation also requires a qualified live PQ scheme. Both queries and submissions check the pinned state.
 *
 * A batch reaches the account through one of two lanes, and the adapter records which one paid for gas:
 *
 *     native    a transaction to the account or to the entry contract, carrying SEL_SPEND, or SEL_UPDATE_SPEND when
 *               the network is behind the configuration the keys sign with. An external submitter sends it and pays
 *               its gas. The account pays nothing but what a call of the batch itself transfers.
 *     erc4337   a user operation run by the EntryPoint through SEL_EXEC4337. The account pays its prefund, or the
 *               paymaster configured for the network does.
 *
 * The adapter holds no key and sends nothing itself. It validates a request, resolves the gas budget of every call,
 * chooses the lane and hands the batch to a callback of the integrator, which signs and submits it. It then tracks
 * the batch in memory and reads its outcome from the chain: the anonymous `Executed(digest)` log of the account for
 * the native lane, the `UserOperationEvent` of the EntryPoint for the ERC-4337 lane, which emits no `Executed`.
 *
 * The registry of batches lives in memory and is lost with the adapter: an id it did not issue is unknown to it.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  isBytes,
  toBytes,
  toHex,
  toUint,
  uintToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { type DecodedCall, CALLS_MAX, CALL_DATA_LEN_MAX, encodeCalls } from "./codec/primitives.js";
import { cloneRuntime, decodeStateWord } from "./commitment.js";
import { readModuleRouting } from "./recovery/events.js";
import { ABI_IS_PQ_MODE, ABI_STATE, ABI_SUPPORTS_INTERFACE, IID_PQ_RESERVE, ENTRYPOINT, PQ_SLOTS, SEL_EXEC4337, SEL_SPEND, SEL_UPDATE_SPEND, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { type DeploymentManifest, checksumAddress, loadDeploymentManifest } from "./deployments.js";
import { callsHash, spendDigest } from "./digests.js";
import { CodecError, Eip5792Error, GlauxError } from "./errors.js";
import { type EstimateSignedCallGasOptions, batchCallGasFloor, estimateSignedCallGas } from "./gas.js";
import type { Eip1193Provider } from "./signers/types.js";
import {
  type Fields,
  type Mutable,
  abiAddressWord,
  pinBlockTag,
  rpcData,
  readCode,
  requireBlockTag,
  requireChainId,
  requireKnownFields,
  requireProvider,
  requireRecord,
  requireValidUntil,
  rpcQuantity,
  rpcRead,
  toQuantity,
} from "./support.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants.
// ---------------------------------------------------------------------------------------------------------------

/** The only version of the interface this adapter speaks. */
export const EIP5792_VERSION = "2.0.0";

/** The batch is not on the chain yet. */
export const EIP5792_STATUS_PENDING = 100;
/** The batch is on the chain and every call ran. */
export const EIP5792_STATUS_CONFIRMED = 200;
/** The batch is not on the chain and can no longer be. */
export const EIP5792_STATUS_OFFCHAIN_FAILURE = 400;
/** The batch is on the chain and reverted as a whole. */
export const EIP5792_STATUS_REVERTED = 500;

/** A capability that is not supported was asked for and was not optional. */
export const EIP5792_ERR_UNSUPPORTED_CAPABILITY = 5700;
/** The network is not one the adapter serves. */
export const EIP5792_ERR_UNSUPPORTED_CHAIN = 5710;
/** The id of the batch is already taken. */
export const EIP5792_ERR_DUPLICATE_ID = 5720;
/** No batch has this id. */
export const EIP5792_ERR_UNKNOWN_BUNDLE = 5730;
/** The batch has more calls, or a call has more calldata, than the account encodes. */
export const EIP5792_ERR_BUNDLE_TOO_LARGE = 5740;
/** The account is not one the adapter acts for. */
export const EIP5792_ERR_UNAUTHORIZED = 4100;
/** A parameter is missing or malformed. */
export const EIP5792_ERR_INVALID_PARAMS = -32602;
/** The request is well formed and the adapter could not serve it. */
export const EIP5792_ERR_INTERNAL = -32603;

/** A status of `wallet_getCallsStatus`. The account has no partial outcome: a batch runs whole or not at all. */
export type Eip5792Status =
  | typeof EIP5792_STATUS_PENDING
  | typeof EIP5792_STATUS_CONFIRMED
  | typeof EIP5792_STATUS_OFFCHAIN_FAILURE
  | typeof EIP5792_STATUS_REVERTED;

/** The JSON-RPC error codes the adapter answers with. The code of an atomicity upgrade is not one of them. */
export type Eip5792RpcCode =
  | typeof EIP5792_ERR_UNSUPPORTED_CAPABILITY
  | typeof EIP5792_ERR_UNSUPPORTED_CHAIN
  | typeof EIP5792_ERR_DUPLICATE_ID
  | typeof EIP5792_ERR_UNKNOWN_BUNDLE
  | typeof EIP5792_ERR_BUNDLE_TOO_LARGE
  | typeof EIP5792_ERR_UNAUTHORIZED
  | typeof EIP5792_ERR_INVALID_PARAMS
  | typeof EIP5792_ERR_INTERNAL;

/** `UserOperationEvent` of the EntryPoint v0.7: the topic0 of the log that reports the outcome of a user operation. */
export const TOPIC_USER_OPERATION_EVENT: Hex32 = bytesToHex(
  keccak_256(utf8ToBytes("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")),
);
/** `BeforeExecution()` of the EntryPoint v0.7: the log between the validations and the executions of a bundle. */
const TOPIC_BEFORE_EXECUTION: Hex32 = bytesToHex(keccak_256(utf8ToBytes("BeforeExecution()")));
/** Words of the data of `UserOperationEvent`: nonce, success, actualGasCost, actualGasUsed. */
const USER_OPERATION_EVENT_WORDS = 4;
/**
 * Blocks kept before the block read when a batch is sent, on either lane. The search for its log starts that far
 * back, so that a provider that answered a block ahead of another one, or a short reorganization, hides no inclusion.
 */
const LOG_LOOKBACK_BLOCKS = 16n;

// ---------------------------------------------------------------------------------------------------------------
// Errors.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A failure of the EIP-5792 interface with the JSON-RPC error code to answer the application with.
 *
 * It is an `Eip5792Error`: its `code` is `"EIP5792"` and `rpcCode` is the numeric code of the interface.
 */
export class Eip5792RpcError extends Eip5792Error {
  readonly rpcCode: Eip5792RpcCode;

  constructor(rpcCode: Eip5792RpcCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "Eip5792RpcError";
    this.rpcCode = rpcCode;
  }
}

/** Read the expected clone family and its routing at one block. Module hashes opt in to qualified behavior. */
export async function readAccountCapabilities(
  provider: Eip1193Provider, account: Address, implementation: Address, qualifications: ModuleQualifications = {},
) {
  const block = await pinBlockTag(provider, "latest");
  const code = await readCode(provider, account, block);
  // A counterfactual clone can be created with the base core. Birth constraints are checked by the adapter.
  if (code === "0x") return { anchored: false, atomic: true, erc1271: false, erc4337: true };
  if (code !== bytesToHex(cloneRuntime(implementation))) throw new CodecError("account is outside the expected clone family");
  const callWord = async (data: Hex): Promise<Hex32> => {
    const reply = await rpcRead(provider, "eth_call", [{ to: account, data }, block]);
    return toHex(rpcData(reply, "eth_call"), "account ABI word", WORD_LENGTH);
  };
  const state = decodeStateWord(await callWord(ABI_STATE));
  const unsupported = { anchored: state.anchored, atomic: false, erc1271: false, erc4337: false };
  if (state.lock || state.reserved !== 0) return unsupported;
  const supports = BigInt(await callWord(`${ABI_SUPPORTS_INTERFACE}${IID_PQ_RESERVE.slice(2).padEnd(64, "0")}`));
  if (supports === 1n) {
    if (BigInt(await callWord(ABI_IS_PQ_MODE)) !== BigInt(state.modePq)) throw new CodecError("isPqMode() disagrees with state()");
  } else if (supports !== 0n || state.upgraded) {
    throw new CodecError("invalid PQ reserve interface response");
  }
  if (!state.modePq && !state.upgraded) {
    return { anchored: state.anchored, atomic: true, erc1271: state.anchored, erc4337: true };
  }
  if (!state.anchored) return unsupported;
  const routing = await readModuleRouting(provider, account, block, state.upgraded);
  const core = !state.upgraded || (routing.moduleAvailable && routing.moduleCodeHash === qualifications.qualifiedCoreHash?.toLowerCase());
  const scheme = !state.modePq || (routing.schemeAvailable && routing.schemeCodeHash === qualifications.qualifiedSchemeHash?.toLowerCase());
  const validates = core && scheme;
  // The unupgraded migrated account requires a scheme-specific execution selector for user operations.
  return { anchored: true, atomic: state.upgraded && validates, erc1271: validates, erc4337: validates };
}

function invalidParams(message: string): Eip5792RpcError {
  return new Eip5792RpcError(EIP5792_ERR_INVALID_PARAMS, message);
}

function unsupportedCapability(message: string): Eip5792RpcError {
  return new Eip5792RpcError(EIP5792_ERR_UNSUPPORTED_CAPABILITY, message);
}

/** Read a parameter of a request: a `CodecError` becomes the invalid-parameters error of the interface. */
function param<T>(read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (error instanceof CodecError) {
      throw new Eip5792RpcError(EIP5792_ERR_INVALID_PARAMS, error.message, { cause: error });
    }
    throw error;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Types of the interface.
// ---------------------------------------------------------------------------------------------------------------

/** A gas payment lane of the account. */
export type Eip5792Lane = "native" | "erc4337";

/** The capabilities of the account on one network. Nothing is listed that the account does not do. */
export interface Eip5792ChainCapabilities {
  /** The adapter lists networks where it can submit atomic batches. */
  readonly atomic: { readonly status: "supported" };
  /** Present only when a paymaster is configured for the network and the account can be served by ERC-4337. */
  readonly paymasterService?: { readonly supported: true };
}

/** The answer of `wallet_getCapabilities`: capabilities by chain id, as a hex quantity. */
export type Eip5792CapabilitiesResponse = Readonly<Record<string, Eip5792ChainCapabilities>>;

/** A capability asked for with a batch or with a call. One that is not `optional` must be supported. */
export interface Eip5792CapabilityRequest {
  readonly optional?: boolean;
  readonly [key: string]: unknown;
}

/** Capabilities asked for, by name. */
export type Eip5792Capabilities = Readonly<Record<string, Eip5792CapabilityRequest>>;

/**
 * One call of a batch. It is a plain call: `to` is required, and the account neither creates a contract nor makes a
 * delegate call.
 */
export interface Eip5792Call {
  /** The target, in lowercase or with a valid EIP-55 checksum. */
  readonly to: string | Uint8Array;
  /** The calldata. It defaults to none. */
  readonly data?: string | Uint8Array;
  /** Wei sent with the call, as a hex quantity or an integer. It defaults to zero. */
  readonly value?: string | UintLike;
  readonly capabilities?: Eip5792Capabilities;
  /**
   * The gas the call must receive, from 1 to `2 ** 32 - 1`: the budget the keys sign. It is not a field of the
   * interface. Without it the budget is estimated with `estimateSignedCallGas`, which simulates the call alone: a
   * call that depends on an earlier call of its batch needs it.
   */
  readonly minCallGas?: string | UintLike;
}

/** The parameter of `wallet_sendCalls`. */
export interface WalletSendCallsParams {
  readonly version: string;
  /** An id chosen by the application. Without it the adapter derives one from the network, the lane and the hash. */
  readonly id?: string;
  /** The account. */
  readonly from: string | Uint8Array;
  /** The network, as a hex quantity or an integer. */
  readonly chainId: string | UintLike;
  /** Either value is served the same way: the batch is always atomic. */
  readonly atomicRequired?: boolean;
  readonly calls: readonly Eip5792Call[];
  readonly capabilities?: Eip5792Capabilities;
}

/** The answer of `wallet_sendCalls`. */
export interface WalletSendCallsResult {
  readonly id: Hex;
}

/** One log of a receipt. */
export interface Eip5792Log {
  readonly address: Address;
  readonly topics: readonly Hex32[];
  readonly data: Hex;
}

/** The receipt of a batch. */
export interface Eip5792Receipt {
  readonly logs: readonly Eip5792Log[];
  /** The outcome of the batch, not of the transaction around it: `0x1` when every call ran, `0x0` otherwise. */
  readonly status: "0x1" | "0x0";
  readonly blockHash: Hex32;
  /** A hex quantity. */
  readonly blockNumber: string;
  /** Gas used by the whole transaction, as a hex quantity. */
  readonly gasUsed: string;
  readonly transactionHash: Hex32;
}

/** The answer of `wallet_getCallsStatus`. */
export interface WalletGetCallsStatusResult {
  readonly version: typeof EIP5792_VERSION;
  readonly id: Hex;
  /** A hex quantity. */
  readonly chainId: string;
  readonly atomic: true;
  readonly status: Eip5792Status;
  /** The one receipt of the batch, once it is on the chain. */
  readonly receipts?: readonly Eip5792Receipt[];
}

// ---------------------------------------------------------------------------------------------------------------
// Types of the adapter.
// ---------------------------------------------------------------------------------------------------------------

/** One network the adapter serves. */
export interface GlauxEip5792ChainConfig {
  readonly chainId: string | UintLike;
  /** A provider of that network, held by the integrator: the chain id it answers is checked before every use. */
  readonly provider: Eip1193Provider;
  /** The deployment the accounts of this network belong to. It must record a deployment on `chainId`. */
  readonly manifest: DeploymentManifest;
  /** Accept a manifest that is not canonical. Without it such a manifest is refused. */
  readonly allowNonCanonical?: boolean;
  /** The paymaster service of the integrator for this network. Giving it configures a paymaster. */
  readonly paymasterUrl?: string;
  /** Whether a paymaster is configured. It defaults to whether `paymasterUrl` is given. */
  readonly paymasterConfigured?: boolean;
}

/** Runtime hashes whose adapter entry points the integrator has qualified on this network. */
export interface ModuleQualifications {
  /** The core implements the adapter's atomic compact batch and both ERC signature/validation ports. */
  readonly qualifiedCoreHash?: Hex32;
  /** The PQ scheme supports the ERC signature and validation ports. */
  readonly qualifiedSchemeHash?: Hex32;
}

/** What the integrator knows of an account on one network. */
export interface GlauxEip5792AccountStatus extends ModuleQualifications {
  /** True once the account is initialized on the network. */
  readonly anchored: boolean;
  /**
   * Number of post-quantum fingerprints of the birth of the account, 0 to 4. An account that is not anchored and
   * has one or more cannot be created by a user operation: its lane is the native one.
   */
  readonly birthPqFingerprints: number;
  /**
   * True when the network is behind the configuration the keys sign with. The batch is then delivered with the
   * missing configuration changes, by SEL_UPDATE_SPEND, on the native lane.
   */
  readonly lagsUpdateNonce?: boolean;
}

/**
 * Look an account up on a network. `undefined` says the adapter does not act for the account there: one it does
 * not hold, or one its lanes cannot serve, such as an account in post-quantum mode.
 */
export type GlauxEip5792AccountLookup = (
  account: Address,
  chainId: bigint,
) => GlauxEip5792AccountStatus | undefined | Promise<GlauxEip5792AccountStatus | undefined>;

interface GlauxEip5792RequestBase {
  readonly chainId: bigint;
  readonly account: Address;
  /** The calls in their canonical form, each with its resolved `minCallGas`. */
  readonly calls: readonly DecodedCall[];
  /** `callsHash(calls)`: what the spend digest commits to. */
  readonly callsHash: Hex32;
  /** `batchCallGasFloor(calls)`: the least gas the calls are signed to receive, without the account overhead. */
  readonly callGasFloor: bigint;
  /** Call with the signed transaction or user operation hash before broadcasting to reserve its derived bundle id. */
  readonly reserveBundleId?: (hash: BytesLike) => void;
}

/** A batch to sign as a spend and to submit in a transaction that an external submitter pays for. */
export interface GlauxEip5792NativeRequest extends GlauxEip5792RequestBase {
  readonly lane: "native";
  /** `SEL_SPEND`, or `SEL_UPDATE_SPEND` when the network is behind the configuration. */
  readonly selector: Hex;
  readonly submitterPaysGas: true;
}

/** What a native submission answers. */
export interface GlauxEip5792NativeSubmission {
  readonly txHash: BytesLike;
  /** The sender of the transaction: it pays the gas. */
  readonly submitterAddress: string | Uint8Array;
  /** The spend nonce that was signed. */
  readonly nonce: UintLike;
  /** The expiry that was signed, a `uint40` that is not zero. */
  readonly validUntil: UintLike;
}

/** The paymaster of a user operation. */
export interface GlauxEip5792PaymasterRequest {
  /** `paymasterUrl` of the network. */
  readonly configuredUrl?: string;
  /** The `url` of the `paymasterService` capability the application asked for. */
  readonly requestedUrl?: string;
  /** The `context` of that capability. */
  readonly requestedContext?: Readonly<Record<string, unknown>>;
}

/** A batch to sign as a user operation and to submit to a bundler. */
export interface GlauxEip5792UserOpRequest extends GlauxEip5792RequestBase {
  readonly lane: "erc4337";
  /** `SEL_EXEC4337`. */
  readonly selector: Hex;
  readonly entryPoint: Address;
  /** Paymaster configuration available to the sender. */
  readonly paymaster?: GlauxEip5792PaymasterRequest;
}

/** What the submission of a user operation answers. */
export interface GlauxEip5792UserOpSubmission {
  readonly userOpHash: BytesLike;
  /** The expiry that was signed, a `uint40` that is not zero. */
  readonly validUntil: UintLike;
  /** True when a paymaster was attached to the submitted operation. Defaults to false until reported by a receipt. */
  readonly paymasterSponsored?: boolean;
}

/** Sign a spend and submit it. A failure must throw: an answer means the transaction was sent. */
export type GlauxEip5792NativeSender = (
  request: GlauxEip5792NativeRequest,
) => GlauxEip5792NativeSubmission | Promise<GlauxEip5792NativeSubmission>;

/** Sign a user operation and submit it. A failure must throw: an answer means the operation was sent. */
export type GlauxEip5792UserOpSender = (
  request: GlauxEip5792UserOpRequest,
) => GlauxEip5792UserOpSubmission | Promise<GlauxEip5792UserOpSubmission>;

/** The options of the adapter. Every one is explicit: no network, account or lane is assumed. */
export interface GlauxEip5792AdapterOptions {
  /** The networks, as a list, as a `Map` or as an object whose values are the networks. */
  readonly chains:
    | readonly GlauxEip5792ChainConfig[]
    | ReadonlyMap<unknown, GlauxEip5792ChainConfig>
    | Readonly<Record<string, GlauxEip5792ChainConfig>>;
  readonly getAccountStatus: GlauxEip5792AccountLookup;
  /** Submits a SEL_SPEND. */
  readonly sendNativeSpend?: GlauxEip5792NativeSender;
  /** Submits a SEL_UPDATE_SPEND, for a network that is behind the configuration. */
  readonly sendUpdateAndSpend?: GlauxEip5792NativeSender;
  /** Submits a user operation. Without it no network offers a paymaster. */
  readonly sendUserOperation?: GlauxEip5792UserOpSender;
  /** The lane to use when both can serve a batch. It defaults to `native` when a native sender is given. */
  readonly preferredLane?: Eip5792Lane;
  /**
   * The bounds of the gas estimate of a call that carries no `minCallGas`. They are checked and copied when the
   * adapter is built: an unknown option, a malformed one and a `minGas` above `maxGas` are refused with
   * `CodecError`, and a later change of the object has no effect.
   */
  readonly estimateGasOptions?: EstimateSignedCallGasOptions;
}

interface GlauxEip5792BundleBase {
  readonly id: Hex;
  readonly chainId: bigint;
  readonly account: Address;
  readonly atomic: true;
  readonly callCount: number;
  readonly callsHash: Hex32;
  /** The expiry that was signed. Past it, a batch that is not on the chain can no longer run. */
  readonly validUntil: bigint;
}

/** A batch submitted on the native lane. */
export interface GlauxEip5792NativeBundle extends GlauxEip5792BundleBase {
  readonly lane: "native";
  /** `SEL_SPEND` or `SEL_UPDATE_SPEND`. */
  readonly selector: Hex;
  readonly txHash: Hex32;
  /** The external sender of the transaction. */
  readonly submitterAddress: Address;
  /** The submitter pays the gas: the account pays only what a call of the batch transfers. */
  readonly submitterPaysGas: true;
  /** The spend nonce that was signed. */
  readonly nonce: bigint;
  /** The spend digest: the topic of the `Executed` log that confirms the batch. */
  readonly digest: Hex32;
  /**
   * The block from which the `Executed` log is looked for when `txHash` does not carry it, as after a replacement
   * of the transaction or when another sender ran the signed spend first: 16 blocks before the latest block read
   * when the batch was sent, or the first block of the chain. A record made without it is searched from the first
   * block of the chain.
   */
  readonly fromBlock?: bigint;
}

/** A batch submitted on the ERC-4337 lane. */
export interface GlauxEip5792UserOpBundle extends GlauxEip5792BundleBase {
  readonly lane: "erc4337";
  /** `SEL_EXEC4337`. */
  readonly selector: Hex;
  readonly entryPoint: Address;
  readonly userOpHash: Hex32;
  /** True when the paymaster of the network pays, false when the account pays its prefund. */
  readonly paymasterSponsored: boolean;
  /**
   * The block from which the log of the operation is looked for: 16 blocks before the latest block read when the
   * operation was sent, or the first block of the chain.
   */
  readonly fromBlock: bigint;
}

/** What the adapter remembers of a batch it submitted. */
export type GlauxEip5792Bundle = GlauxEip5792NativeBundle | GlauxEip5792UserOpBundle;

// ---------------------------------------------------------------------------------------------------------------
// Values of a request.
// ---------------------------------------------------------------------------------------------------------------

const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const DATA_PATTERN = /^0x(?:[0-9a-fA-F]{2})*$/;
const QUANTITY_PATTERN = /^0x[0-9a-fA-F]{1,64}$/;
const WORD_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const BUNDLE_ID_PATTERN = /^0x(?:[0-9a-fA-F]{2})+$/;
/** Maximum length in bytes of the id of a batch. */
const BUNDLE_ID_LEN_MAX = 4096;

/** An address given as bytes, in lowercase or with a valid EIP-55 checksum. It is returned in lowercase. */
function rpcAddress(value: unknown, name: string): Address {
  if (isBytes(value)) {
    return toHex(value, name, ADDRESS_LENGTH);
  }
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value)) {
    throw new CodecError(`${name} must be a 20-byte address`);
  }
  const lower = value.toLowerCase() as Address;
  if (value !== lower && value !== checksumAddress(lower)) {
    throw new CodecError(`${name} has an invalid EIP-55 checksum`);
  }
  return lower;
}

/** A 32-byte word given as bytes or as hex text of either case. */
function rpcWord(value: unknown, name: string): Hex32 {
  if (isBytes(value)) {
    return toHex(value, name, WORD_LENGTH);
  }
  if (typeof value !== "string" || !WORD_PATTERN.test(value)) {
    throw new CodecError(`${name} must be a 32-byte word`);
  }
  return value.toLowerCase() as Hex32;
}

/** Bytes given as hex text of either case. */
function rpcBytes(value: unknown, name: string): Hex {
  if (typeof value !== "string" || !DATA_PATTERN.test(value)) {
    throw new CodecError(`${name} must be hex data`);
  }
  return value.toLowerCase() as Hex;
}

/** An unsigned integer below `2 ** bits`, given as a hex quantity or as an integer. */
function rpcUint(value: unknown, bits: number, name: string): bigint {
  if (typeof value === "string") {
    if (!QUANTITY_PATTERN.test(value)) {
      throw new CodecError(`${name} must be a hex quantity or an integer`);
    }
    return toUint(BigInt(value), bits, name);
  }
  return toUint(value, bits, name);
}

function rpcChainId(value: unknown, name: string): bigint {
  return requireChainId(rpcUint(value, 256, name), name);
}

function bundleIdOf(value: unknown, name: string): Hex {
  if (typeof value !== "string" || !BUNDLE_ID_PATTERN.test(value) || value.length > 2 + 2 * BUNDLE_ID_LEN_MAX) {
    throw new CodecError(`${name} must be hex text of 1 to ${BUNDLE_ID_LEN_MAX} bytes`);
  }
  return value.toLowerCase() as Hex;
}

function optionalFunction<T>(value: unknown, name: string): T | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "function") {
    throw new CodecError(`${name} must be a function`);
  }
  return value as unknown as T;
}

// ---------------------------------------------------------------------------------------------------------------
// The id of a batch.
// ---------------------------------------------------------------------------------------------------------------

const BUNDLE_ID_VERSION = 1;
const LANE_CODE_NATIVE = 1;
const LANE_CODE_ERC4337 = 2;
/** Length of an id the adapter derives: version(1) || lane(1) || chainId(32) || hash(32). */
const BUNDLE_ID_LENGTH = 2 + 2 * WORD_LENGTH;

/** The network, the lane and the hash that an id derived by the adapter encodes. */
export interface Eip5792BundleIdParts {
  readonly chainId: bigint;
  readonly lane: Eip5792Lane;
  /** The transaction hash on the native lane, the hash of the user operation on the ERC-4337 lane. */
  readonly hash: Hex32;
}

/**
 * The id the adapter gives a batch: `version(1) || lane(1) || chainId(32) || hash(32)`, 66 bytes.
 *
 * The version is 1. The lane is 1 for the native lane, with the transaction hash, and 2 for the ERC-4337 lane, with
 * the hash of the user operation. One batch has one id, whoever computes it.
 */
export function encodeEip5792BundleId(chainId: UintLike, lane: Eip5792Lane, hash: BytesLike): Hex {
  if (lane !== "native" && lane !== "erc4337") {
    throw new CodecError(`lane must be "native" or "erc4337", got ${String(lane)}`);
  }
  return bytesToHex(
    concatBytes(
      Uint8Array.of(BUNDLE_ID_VERSION, lane === "native" ? LANE_CODE_NATIVE : LANE_CODE_ERC4337),
      uintToBytes(requireChainId(chainId, "chainId"), WORD_LENGTH, "chainId"),
      toBytes(hash, "hash", WORD_LENGTH),
    ),
  );
}

/** Decode an id derived by the adapter, exactly. An id chosen by an application is refused with `CodecError`. */
export function decodeEip5792BundleId(id: BytesLike): Eip5792BundleIdParts {
  const bytes = toBytes(id, "id", BUNDLE_ID_LENGTH);
  if (bytes[0] !== BUNDLE_ID_VERSION) {
    throw new CodecError(`id.version must be ${BUNDLE_ID_VERSION}, got ${String(bytes[0])}`);
  }
  const laneCode = bytes[1];
  if (laneCode !== LANE_CODE_NATIVE && laneCode !== LANE_CODE_ERC4337) {
    throw new CodecError(`id.lane must be ${LANE_CODE_NATIVE} or ${LANE_CODE_ERC4337}, got ${String(laneCode)}`);
  }
  return {
    chainId: requireChainId(bytesToUint(bytes.subarray(2, 2 + WORD_LENGTH)), "id.chainId"),
    lane: laneCode === LANE_CODE_NATIVE ? "native" : "erc4337",
    hash: bytesToHex(bytes.subarray(2 + WORD_LENGTH)),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Networks and accounts.
// ---------------------------------------------------------------------------------------------------------------

interface ChainEntry {
  readonly chainId: bigint;
  /** The chain id as a hex quantity: the key of the capabilities and the `chainId` of a status. */
  readonly chainIdHex: string;
  readonly provider: Eip1193Provider;
  readonly manifest: DeploymentManifest;
  readonly paymaster: boolean;
  readonly paymasterUrl: string | undefined;
}

interface AccountStatus {
  readonly anchored: boolean;
  readonly fingerprints: number;
  readonly atomic: boolean;
  readonly erc4337: boolean;
  readonly lags: boolean;
}

const OPTION_FIELDS = [
  "chains",
  "getAccountStatus",
  "sendNativeSpend",
  "sendUpdateAndSpend",
  "sendUserOperation",
  "preferredLane",
  "estimateGasOptions",
] as const;
const CHAIN_FIELDS = [
  "chainId",
  "provider",
  "manifest",
  "allowNonCanonical",
  "paymasterUrl",
  "paymasterConfigured",
] as const;
const STATUS_FIELDS = ["anchored", "birthPqFingerprints", "lagsUpdateNonce", "qualifiedCoreHash", "qualifiedSchemeHash"] as const;
const SEND_FIELDS = ["version", "id", "from", "chainId", "atomicRequired", "calls", "capabilities"] as const;
const CALL_FIELDS = ["to", "data", "value", "capabilities", "minCallGas", "type", "operation"] as const;
const NATIVE_SUBMISSION_FIELDS = ["txHash", "submitterAddress", "nonce", "validUntil"] as const;
const USER_OP_SUBMISSION_FIELDS = ["userOpHash", "validUntil", "paymasterSponsored"] as const;
const ESTIMATE_GAS_OPTION_FIELDS = ["minGas", "maxGas", "safetyMarginGas", "blockTag"] as const;

const CAPABILITY_ATOMIC = "atomic";
const CAPABILITY_PAYMASTER = "paymasterService";
/** The capabilities a batch may require. Whether the paymaster can serve it is decided once the account is known. */
const BATCH_CAPABILITIES: readonly string[] = [CAPABILITY_ATOMIC, CAPABILITY_PAYMASTER];
/** No capability applies to a single call. */
const CALL_CAPABILITIES: readonly string[] = [];

function chainValues(value: unknown): readonly unknown[] {
  if (Array.isArray(value)) {
    return value as readonly unknown[];
  }
  if (value instanceof Map) {
    return [...(value as ReadonlyMap<unknown, unknown>).values()];
  }
  return Object.values(requireRecord(value, "options.chains"));
}

/**
 * Validate one network. A manifest that is not canonical is refused with `NonCanonicalManifestError` unless the
 * network sets `allowNonCanonical: true`, and a manifest that records no deployment on the network is refused: the
 * adapter advertises nothing for a network whose deployment is not established.
 */
function readChain(value: unknown, name: string): ChainEntry {
  const fields = requireRecord(value, name);
  requireKnownFields(fields, CHAIN_FIELDS, name, "a network of the adapter");
  const chainId = rpcChainId(fields["chainId"], `${name}.chainId`);
  const provider = requireProvider(fields["provider"]);

  const allow = fields["allowNonCanonical"];
  if (allow !== undefined && typeof allow !== "boolean") {
    throw new CodecError(`${name}.allowNonCanonical must be a boolean`);
  }
  const manifest = loadDeploymentManifest(fields["manifest"], { allowNonCanonical: allow === true });
  if (!Object.values(manifest.chains).some((deployment) => BigInt(deployment.chain_id) === chainId)) {
    throw new CodecError(`${name}.manifest records no deployment on the network ${chainId}`);
  }

  const paymasterUrl = fields["paymasterUrl"];
  if (paymasterUrl !== undefined && (typeof paymasterUrl !== "string" || paymasterUrl.length === 0)) {
    throw new CodecError(`${name}.paymasterUrl must be a non-empty string`);
  }
  const configured = fields["paymasterConfigured"];
  if (configured !== undefined && typeof configured !== "boolean") {
    throw new CodecError(`${name}.paymasterConfigured must be a boolean`);
  }
  return {
    chainId,
    chainIdHex: toQuantity(chainId),
    provider,
    manifest,
    paymaster: configured === undefined ? paymasterUrl !== undefined : configured,
    paymasterUrl,
  };
}

/** A bound of the gas search: an integer from 1 to `2 ** 32 - 1`. */
function gasBound(value: unknown, name: string): bigint {
  const gas = toUint(value, 32, name);
  if (gas === 0n) {
    throw new CodecError(`${name} must be at least 1`);
  }
  return gas;
}

/**
 * The gas estimate options of the adapter, checked as `estimateSignedCallGas` checks them and copied.
 *
 * An option that `EstimateSignedCallGasOptions` does not have, a bound that is not an integer from 1 to
 * `2 ** 32 - 1`, a margin that is not a `uint32`, a malformed block tag and a `minGas` above `maxGas` are refused
 * with `CodecError`. The answer is a frozen copy that holds integers and text only: the object of the caller is not
 * kept, so changing it later changes nothing. An option that is absent stays absent and takes its default.
 */
function readEstimateGasOptions(value: unknown, name: string): EstimateSignedCallGasOptions | undefined {
  if (value === undefined) {
    return undefined;
  }
  const fields = requireRecord(value, name);
  requireKnownFields(fields, ESTIMATE_GAS_OPTION_FIELDS, name, "the gas estimate options");
  // Each option is read once: what is checked is what is kept.
  const rawMinGas = fields["minGas"];
  const rawMaxGas = fields["maxGas"];
  const rawMargin = fields["safetyMarginGas"];
  const rawBlockTag = fields["blockTag"];

  const minGas = rawMinGas === undefined ? undefined : gasBound(rawMinGas, `${name}.minGas`);
  const maxGas = rawMaxGas === undefined ? undefined : gasBound(rawMaxGas, `${name}.maxGas`);
  if (minGas !== undefined && maxGas !== undefined && minGas > maxGas) {
    throw new CodecError(`${name}.minGas (${minGas}) must be at most ${name}.maxGas (${maxGas})`);
  }

  const options: Mutable<EstimateSignedCallGasOptions> = {};
  if (minGas !== undefined) {
    options.minGas = minGas;
  }
  if (maxGas !== undefined) {
    options.maxGas = maxGas;
  }
  if (rawMargin !== undefined) {
    options.safetyMarginGas = toUint(rawMargin, 32, `${name}.safetyMarginGas`);
  }
  if (rawBlockTag !== undefined) {
    options.blockTag = requireBlockTag(rawBlockTag, `${name}.blockTag`);
  }
  return Object.freeze(options);
}

/** True when the provider of a network answers the chain id of that network. It never throws. */
async function servesChain(chain: ChainEntry): Promise<boolean> {
  try {
    return rpcQuantity(await rpcRead(chain.provider, "eth_chainId", []), "eth_chainId") === chain.chainId;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The calls and the capabilities of a request.
// ---------------------------------------------------------------------------------------------------------------

interface ParsedCall {
  readonly to: Address;
  readonly value: bigint;
  readonly data: Hex;
  readonly minCallGas: bigint | undefined;
}

/**
 * Check the capabilities asked for: each one is an object, and one that is not marked `optional: true` must be in
 * `supported`, or the request is refused with the unsupported-capability error.
 */
function requireCapabilities(value: unknown, name: string, supported: readonly string[]): Fields | undefined {
  if (value === undefined) {
    return undefined;
  }
  const record = param(() => requireRecord(value, name));
  for (const key of Object.keys(record)) {
    const entry = record[key];
    if (entry === undefined) {
      continue;
    }
    const request = param(() => requireRecord(entry, `${name}.${key}`));
    const optional = request["optional"];
    if (optional !== undefined && typeof optional !== "boolean") {
      throw invalidParams(`${name}.${key}.optional must be a boolean`);
    }
    if (optional !== true && !supported.includes(key)) {
      throw unsupportedCapability(`${name}.${key} is not supported and is not optional`);
    }
  }
  return record;
}

/** The calldata of a call. More than the account encodes is refused with the bundle-too-large error. */
function callData(value: unknown, name: string): Hex {
  if (value === undefined) {
    return "0x";
  }
  if (isBytes(value)) {
    if (value.length > CALL_DATA_LEN_MAX) {
      throw new Eip5792RpcError(
        EIP5792_ERR_BUNDLE_TOO_LARGE,
        `${name} must be at most ${CALL_DATA_LEN_MAX} bytes, got ${value.length}`,
      );
    }
    // The bytes of the caller are copied before anything is awaited.
    return bytesToHex(new Uint8Array(value));
  }
  if (typeof value === "string" && value.length > 2 + 2 * CALL_DATA_LEN_MAX) {
    throw new Eip5792RpcError(EIP5792_ERR_BUNDLE_TOO_LARGE, `${name} must be at most ${CALL_DATA_LEN_MAX} bytes`);
  }
  return param(() => rpcBytes(value, name));
}

/**
 * One call of a request. A call without a target, which would create a contract, and a call marked as anything but
 * a plain call are refused with the unsupported-capability error: the account makes plain calls only.
 */
function parseCall(value: unknown, name: string): ParsedCall {
  const fields = param(() => {
    const record = requireRecord(value, name);
    requireKnownFields(record, CALL_FIELDS, name, "a call of wallet_sendCalls");
    return record;
  });
  const type = fields["type"];
  if (type !== undefined && type !== "call") {
    throw unsupportedCapability(`${name}.type must be "call": the account makes plain calls only`);
  }
  const operation = fields["operation"];
  if (operation !== undefined && operation !== 0 && operation !== 0n && operation !== "0x0") {
    throw unsupportedCapability(`${name}.operation must be 0: the account makes no delegate call`);
  }
  const to = fields["to"];
  if (to === undefined || to === null) {
    throw unsupportedCapability(`${name}.to is required: the account creates no contract`);
  }
  requireCapabilities(fields["capabilities"], `${name}.capabilities`, CALL_CAPABILITIES);

  let minCallGas: bigint | undefined;
  if (fields["minCallGas"] !== undefined) {
    minCallGas = param(() => rpcUint(fields["minCallGas"], 32, `${name}.minCallGas`));
    if (minCallGas === 0n) {
      throw invalidParams(`${name}.minCallGas must be at least 1`);
    }
  }
  return {
    to: param(() => rpcAddress(to, `${name}.to`)),
    value: fields["value"] === undefined ? 0n : param(() => rpcUint(fields["value"], 256, `${name}.value`)),
    data: callData(fields["data"], `${name}.data`),
    minCallGas,
  };
}

interface PaymasterAsk {
  readonly url: string | undefined;
  readonly context: Readonly<Record<string, unknown>> | undefined;
  readonly optional: boolean;
}

/**
 * The `paymasterService` capability of a request, or `undefined` when it asks for none. Only a property of the
 * request itself is one it asks for: a property found on a prototype is not a capability that was checked.
 */
function paymasterAsk(capabilities: Fields | undefined): PaymasterAsk | undefined {
  if (capabilities === undefined || !Object.hasOwn(capabilities, CAPABILITY_PAYMASTER)) {
    return undefined;
  }
  const entry = capabilities[CAPABILITY_PAYMASTER];
  if (entry === undefined) {
    return undefined;
  }
  const name = `params.capabilities.${CAPABILITY_PAYMASTER}`;
  const request = param(() => requireRecord(entry, name));
  const url = request["url"];
  if (url !== undefined && (typeof url !== "string" || url.length === 0)) {
    throw invalidParams(`${name}.url must be a non-empty string`);
  }
  const context = request["context"];
  return {
    url,
    context: context === undefined ? undefined : param(() => requireRecord(context, `${name}.context`)),
    optional: request["optional"] === true,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Receipts.
// ---------------------------------------------------------------------------------------------------------------

/** A receipt of a mined transaction, as the provider answered it. */
interface ChainReceipt {
  readonly succeeded: boolean;
  readonly logs: readonly Eip5792Log[];
  readonly blockHash: Hex32;
  readonly blockNumber: string;
  readonly gasUsed: string;
  readonly transactionHash: Hex32;
}

interface Outcome {
  readonly status: Eip5792Status;
  readonly receipt?: Eip5792Receipt;
  readonly paymasterSponsored?: boolean;
}

/** A user operation found in a mined transaction. */
interface UserOpInclusion {
  readonly receipt: ChainReceipt;
  /** Position of the `UserOperationEvent` of the operation among the logs of the transaction. */
  readonly index: number;
  readonly success: boolean;
  readonly paymasterSponsored: boolean;
}

function readLog(value: unknown, name: string): Eip5792Log {
  const fields = requireRecord(value, name);
  const rawTopics = fields["topics"];
  if (!Array.isArray(rawTopics)) {
    throw new CodecError(`${name}.topics must be an array`);
  }
  const address = rpcBytes(fields["address"], `${name}.address`);
  if (address.length !== 2 + 2 * ADDRESS_LENGTH) {
    throw new CodecError(`${name}.address must be a 20-byte address`);
  }
  return {
    address,
    topics: rawTopics.map((topic: unknown, index) => rpcWord(topic, `${name}.topics[${index}]`)),
    data: rpcBytes(fields["data"], `${name}.data`),
  };
}

/** The receipt of a transaction, or `undefined` while the provider knows no block that holds it. */
async function readReceipt(provider: Eip1193Provider, txHash: Hex32): Promise<ChainReceipt | undefined> {
  const name = "eth_getTransactionReceipt";
  const answer = await rpcRead(provider, name, [txHash]);
  if (answer === null || answer === undefined) {
    return undefined;
  }
  const fields = requireRecord(answer, name);
  const blockHash = fields["blockHash"];
  const blockNumber = fields["blockNumber"];
  if (blockHash === null || blockHash === undefined || blockNumber === null || blockNumber === undefined) {
    return undefined;
  }
  const transactionHash = rpcWord(fields["transactionHash"], `${name}.transactionHash`);
  if (transactionHash !== txHash) {
    throw new GlauxError(`${name} answered the receipt of another transaction`);
  }
  const status = rpcQuantity(fields["status"], `${name}.status`);
  if (status !== 0n && status !== 1n) {
    throw new CodecError(`${name}.status must be 0x0 or 0x1`);
  }
  const rawLogs = fields["logs"];
  if (!Array.isArray(rawLogs)) {
    throw new CodecError(`${name}.logs must be an array`);
  }
  return {
    succeeded: status === 1n,
    logs: rawLogs.map((log: unknown, index) => readLog(log, `${name}.logs[${index}]`)),
    blockHash: rpcWord(blockHash, `${name}.blockHash`),
    blockNumber: toQuantity(rpcQuantity(blockNumber, `${name}.blockNumber`)),
    gasUsed: toQuantity(rpcQuantity(fields["gasUsed"], `${name}.gasUsed`)),
    transactionHash,
  };
}

/** True when the latest block the provider knows is past an expiry: the account refuses the batch from then on. */
async function chainTimePassed(provider: Eip1193Provider, validUntil: bigint): Promise<boolean> {
  const name = "eth_getBlockByNumber";
  const block = requireRecord(await rpcRead(provider, name, ["latest", false]), name);
  return rpcQuantity(block["timestamp"], `${name}.timestamp`) > validUntil;
}

/** The first block a search for the log of a batch sent now covers: `LOG_LOOKBACK_BLOCKS` before the latest one. */
async function lookbackStart(provider: Eip1193Provider): Promise<bigint> {
  const sentAtBlock = rpcQuantity(await rpcRead(provider, "eth_blockNumber", []), "eth_blockNumber");
  return sentAtBlock > LOG_LOOKBACK_BLOCKS ? sentAtBlock - LOG_LOOKBACK_BLOCKS : 0n;
}

/**
 * True for the anonymous `Executed(bytes32 indexed digest)` log of a native batch: emitted by the account, with the
 * spend digest as its only topic and no data.
 */
function isExecutedLog(log: Eip5792Log, bundle: GlauxEip5792NativeBundle): boolean {
  return (
    log.address === bundle.account &&
    log.topics.length === 1 &&
    log.topics[0] === bundle.digest &&
    log.data === "0x"
  );
}

/** True when `receipt` succeeded and holds the `Executed` log of `bundle`. */
function executedIn(receipt: ChainReceipt, bundle: GlauxEip5792NativeBundle): boolean {
  return receipt.succeeded && receipt.logs.some((log) => isExecutedLog(log, bundle));
}

/**
 * The receipt of a transaction that ran the signed spend of `bundle`, found by its `Executed` log: `bundle.txHash`,
 * a replacement of it with a higher fee, or a copy of the signed calldata that another sender got mined first. A
 * log only points to a transaction: it counts only when its own receipt succeeded and holds the `Executed` log.
 */
async function findExecuted(
  provider: Eip1193Provider,
  bundle: GlauxEip5792NativeBundle,
): Promise<ChainReceipt | undefined> {
  let fromBlock = "earliest";
  if (bundle.fromBlock !== undefined) {
    // As for a user operation, the search never starts past the latest block the provider knows now.
    const latestBlock = rpcQuantity(await rpcRead(provider, "eth_blockNumber", []), "eth_blockNumber");
    fromBlock = toQuantity(bundle.fromBlock < latestBlock ? bundle.fromBlock : latestBlock);
  }
  const name = "eth_getLogs";
  const filter = { address: bundle.account, topics: [bundle.digest], fromBlock, toBlock: "latest" };
  const logs = await rpcRead(provider, name, [filter]);
  if (!Array.isArray(logs)) {
    throw new CodecError(`${name} did not answer an array`);
  }
  // `bundle.txHash` is not skipped: its receipt may have arrived since it was last read.
  const seen = new Set<Hex32>();
  for (const [index, entry] of (logs as readonly unknown[]).entries()) {
    const fields = requireRecord(entry, `${name}[${index}]`);
    if (fields["removed"] === true || !isExecutedLog(readLog(fields, `${name}[${index}]`), bundle)) {
      continue;
    }
    const txHash = rpcWord(fields["transactionHash"], `${name}[${index}].transactionHash`);
    if (seen.has(txHash)) {
      continue;
    }
    seen.add(txHash);
    const receipt = await readReceipt(provider, txHash);
    if (receipt !== undefined && executedIn(receipt, bundle)) {
      return receipt;
    }
  }
  return undefined;
}

/**
 * The outcome of a native batch as the chain shows it now, or `undefined` while no transaction of it is mined.
 *
 * Confirmed when `bundle.txHash` succeeded with the `Executed(digest)` log, or else when another transaction did:
 * the spend nonce runs once, so the signed batch ran exactly there. Reverted when `bundle.txHash` is mined without
 * that log and no other transaction holds it.
 *
 * `transactions` holds, by batch id, the other transaction a log search last found the batch executed in. Its
 * receipt is read first, so later polls do not search the logs again; an entry whose receipt is gone or no longer
 * holds the `Executed` log, as after a reorganization, is dropped and the search runs again.
 */
async function nativeOutcomeOnChain(
  provider: Eip1193Provider,
  bundle: GlauxEip5792NativeBundle,
  transactions: Map<Hex, Hex32>,
): Promise<Outcome | undefined> {
  const known = transactions.get(bundle.id);
  if (known !== undefined) {
    const cached = await readReceipt(provider, known);
    if (cached !== undefined && executedIn(cached, bundle)) {
      return { status: EIP5792_STATUS_CONFIRMED, receipt: bundleReceipt(cached, true, cached.logs) };
    }
    transactions.delete(bundle.id);
  }
  const own = await readReceipt(provider, bundle.txHash);
  if (own !== undefined && executedIn(own, bundle)) {
    return { status: EIP5792_STATUS_CONFIRMED, receipt: bundleReceipt(own, true, own.logs) };
  }
  const other = await findExecuted(provider, bundle);
  if (other !== undefined) {
    // `bundle.txHash` is read on every poll anyway: only another transaction is kept.
    if (other.transactionHash !== bundle.txHash) {
      transactions.set(bundle.id, other.transactionHash);
    }
    return { status: EIP5792_STATUS_CONFIRMED, receipt: bundleReceipt(other, true, other.logs) };
  }
  if (own !== undefined) {
    return { status: EIP5792_STATUS_REVERTED, receipt: bundleReceipt(own, false, own.logs) };
  }
  return undefined;
}

function bundleReceipt(receipt: ChainReceipt, succeeded: boolean, logs: readonly Eip5792Log[]): Eip5792Receipt {
  return {
    logs,
    status: succeeded ? "0x1" : "0x0",
    blockHash: receipt.blockHash,
    blockNumber: receipt.blockNumber,
    gasUsed: receipt.gasUsed,
    transactionHash: receipt.transactionHash,
  };
}

/** Find the `UserOperationEvent` of a user operation of `account` in a mined transaction. */
async function userOpInclusion(
  provider: Eip1193Provider,
  txHash: Hex32,
  bundle: GlauxEip5792UserOpBundle,
): Promise<UserOpInclusion | undefined> {
  const receipt = await readReceipt(provider, txHash);
  if (receipt === undefined || !receipt.succeeded) {
    return undefined;
  }
  const sender = bytesToHex(abiAddressWord(bundle.account, "account"));
  const index = receipt.logs.findIndex(
    (log) =>
      log.address === bundle.entryPoint &&
      log.topics.length === 4 &&
      log.topics[0] === TOPIC_USER_OPERATION_EVENT &&
      log.topics[1] === bundle.userOpHash &&
      log.topics[2] === sender,
  );
  const event = receipt.logs[index];
  if (event === undefined) {
    return undefined;
  }
  const data = hexToBytes(event.data, "UserOperationEvent.data");
  if (data.length !== USER_OPERATION_EVENT_WORDS * WORD_LENGTH) {
    throw new CodecError("UserOperationEvent.data must be four words");
  }
  const success = bytesToUint(data.subarray(WORD_LENGTH, 2 * WORD_LENGTH));
  if (success !== 0n && success !== 1n) {
    throw new CodecError("UserOperationEvent.success must be a boolean");
  }
  const paymaster = event.topics[3];
  if (paymaster === undefined || !paymaster.startsWith(`0x${"00".repeat(12)}`)) {
    throw new CodecError("UserOperationEvent.paymaster must be an address word");
  }
  return { receipt, index, success: success === 1n, paymasterSponsored: paymaster !== ZERO_WORD };
}

/**
 * The logs of one user operation among those of its transaction: the logs after the `UserOperationEvent` of the
 * operation before it, or after `BeforeExecution` for the first one, up to its own `UserOperationEvent`.
 */
function userOpLogs(inclusion: UserOpInclusion, entryPoint: Address): readonly Eip5792Log[] {
  const logs = inclusion.receipt.logs;
  let start = 0;
  for (let position = 0; position < inclusion.index; position++) {
    const log = logs[position];
    if (
      log !== undefined &&
      log.address === entryPoint &&
      (log.topics[0] === TOPIC_USER_OPERATION_EVENT || log.topics[0] === TOPIC_BEFORE_EXECUTION)
    ) {
      start = position + 1;
    }
  }
  return logs.filter((_, position) => position >= start && position <= inclusion.index);
}

// ---------------------------------------------------------------------------------------------------------------
// The adapter.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The EIP-5792 interface of the accounts of an integrator.
 *
 * `options` must be an object and every option one of `GlauxEip5792AdapterOptions`: `null`, an array and an unknown
 * option are refused with `CodecError`. Each network is validated when the adapter is built: a manifest that is not
 * canonical is refused with `NonCanonicalManifestError` unless that network sets `allowNonCanonical: true`, and so
 * is a manifest that records no deployment on the network. At least one sender is required.
 *
 * The three methods take the parameters of the JSON-RPC methods of the same name and answer their results. A
 * request that the interface refuses throws an `Eip5792RpcError`, whose `rpcCode` is the error code to answer.
 */
export class GlauxEip5792Adapter {
  readonly #chains: ReadonlyMap<bigint, ChainEntry>;
  readonly #getAccountStatus: GlauxEip5792AccountLookup;
  readonly #sendNativeSpend: GlauxEip5792NativeSender | undefined;
  readonly #sendUpdateAndSpend: GlauxEip5792NativeSender | undefined;
  readonly #sendUserOperation: GlauxEip5792UserOpSender | undefined;
  readonly #preferredLane: Eip5792Lane;
  readonly #estimateOptions: EstimateSignedCallGasOptions | undefined;
  /** The batches that were submitted, by id. */
  readonly #bundles = new Map<Hex, GlauxEip5792Bundle>();
  /** The ids of the batches that are being submitted. */
  readonly #reserved = new Set<Hex>();
  /** The transaction in which a user operation was last found, by batch id. */
  readonly #userOpTransactions = new Map<Hex, Hex32>();
  /** Sponsorship observed in the last receipt, by batch id. */
  readonly #receiptSponsorship = new Map<Hex, boolean>();
  /** The transaction other than its own in which a native batch was last found executed, by batch id. */
  readonly #nativeTransactions = new Map<Hex, Hex32>();

  constructor(options: GlauxEip5792AdapterOptions) {
    const fields = requireRecord(options, "options");
    requireKnownFields(fields, OPTION_FIELDS, "options", "the options of the adapter");

    const chains = new Map<bigint, ChainEntry>();
    chainValues(fields["chains"]).forEach((value, index) => {
      const chain = readChain(value, `options.chains[${index}]`);
      if (chains.has(chain.chainId)) {
        throw new CodecError(`options.chains[${index}].chainId repeats the chain id of another network`);
      }
      chains.set(chain.chainId, chain);
    });
    if (chains.size === 0) {
      throw new CodecError("options.chains must configure at least one network");
    }
    this.#chains = chains;

    const lookup = optionalFunction<GlauxEip5792AccountLookup>(fields["getAccountStatus"], "options.getAccountStatus");
    if (lookup === undefined) {
      throw new CodecError("options.getAccountStatus is required");
    }
    this.#getAccountStatus = lookup;
    this.#sendNativeSpend = optionalFunction<GlauxEip5792NativeSender>(
      fields["sendNativeSpend"],
      "options.sendNativeSpend",
    );
    this.#sendUpdateAndSpend = optionalFunction<GlauxEip5792NativeSender>(
      fields["sendUpdateAndSpend"],
      "options.sendUpdateAndSpend",
    );
    this.#sendUserOperation = optionalFunction<GlauxEip5792UserOpSender>(
      fields["sendUserOperation"],
      "options.sendUserOperation",
    );
    const hasNative = this.#sendNativeSpend !== undefined || this.#sendUpdateAndSpend !== undefined;
    if (!hasNative && this.#sendUserOperation === undefined) {
      throw new CodecError(
        "options must give at least one of sendNativeSpend, sendUpdateAndSpend and sendUserOperation",
      );
    }

    const preferred = fields["preferredLane"];
    if (preferred !== undefined && preferred !== "native" && preferred !== "erc4337") {
      throw new CodecError('options.preferredLane must be "native" or "erc4337"');
    }
    this.#preferredLane = preferred === undefined ? (hasNative ? "native" : "erc4337") : preferred;

    this.#estimateOptions = readEstimateGasOptions(fields["estimateGasOptions"], "options.estimateGasOptions");
  }

  /**
   * `wallet_getCapabilities`: the capabilities of `address` on the networks of the adapter, by chain id.
   *
   * `address` is 20 bytes, in lowercase or with a valid EIP-55 checksum. `chainIds`, when given, keeps only the
   * networks it lists. A network appears in the answer only when it is configured, when its provider answers its
   * chain id, when the adapter acts for the account there and when a configured lane can serve the account.
   *
   * Each network answers `atomic: { status: "supported" }`, and `paymasterService: { supported: true }` only when a
   * paymaster is configured for it and the account can be served by a user operation: an account that is not
   * anchored and was born with a post-quantum fingerprint cannot. No other capability is ever listed.
   */
  async wallet_getCapabilities(
    address: string | Uint8Array,
    chainIds?: readonly (string | UintLike)[],
  ): Promise<Eip5792CapabilitiesResponse> {
    const account = param(() => rpcAddress(address, "address"));
    let wanted: Set<bigint> | undefined;
    if (chainIds !== undefined) {
      const list: unknown = chainIds;
      if (!Array.isArray(list)) {
        throw invalidParams("chainIds must be an array of chain ids");
      }
      wanted = new Set(list.map((id: unknown, index) => param(() => rpcChainId(id, `chainIds[${index}]`))));
    }

    const capabilities: Record<string, Eip5792ChainCapabilities> = {};
    for (const chain of this.#chains.values()) {
      if (wanted !== undefined && !wanted.has(chain.chainId)) {
        continue;
      }
      if (!(await servesChain(chain))) {
        continue;
      }
      const status = await this.#accountStatus(account, chain);
      if (status === undefined) {
        continue;
      }
      const userOp = this.#canUserOp(status);
      if (!userOp && !this.#canNative(status)) {
        continue;
      }
      capabilities[chain.chainIdHex] =
        chain.paymaster && userOp
          ? { atomic: { status: "supported" }, paymasterService: { supported: true } }
          : { atomic: { status: "supported" } };
    }
    return capabilities;
  }

  /**
   * `wallet_sendCalls`: validate a batch, have it signed and submitted, and answer its id.
   *
   * Refused before anything is signed, with the `rpcCode` given:
   *
   *   - a `version` other than `"2.0.0"`, a missing or malformed `from`, `chainId` or call, an `atomicRequired` that
   *     is not a boolean, an unknown field and a batch with no call (invalid parameters);
   *   - a network that is not configured, or whose provider does not answer its chain id (unsupported chain);
   *   - an account the adapter does not act for on that network (unauthorized);
   *   - a call without `to`, which would create a contract, a call whose `type` is not `"call"` or whose `operation`
   *     is not 0, and a capability that is not `optional: true` and is neither `atomic` nor a `paymasterService`
   *     the network and the account support (unsupported capability);
   *   - more than 255 calls, or a call with `2 ** 24` bytes of calldata or more (bundle too large);
   *   - an `id` that a batch already has (duplicate id).
   *
   * The gas budget of every call is resolved before the batch is handed over: the `minCallGas` of the call, or the
   * answer of `estimateSignedCallGas` for a call from the account. A batch is sent on the ERC-4337 lane when it asks
   * for a paymaster that is supported, and otherwise on the preferred lane that can serve the account. On the native
   * lane the sender is `sendUpdateAndSpend` when the network is behind the configuration, `sendNativeSpend`
   * otherwise. An error thrown by a sender is rethrown as it is.
   *
   * The answer is `{ id }`. Without `params.id` the id is `encodeEip5792BundleId(chainId, lane, hash)`, with the
   * transaction hash or the hash of the user operation. Senders can reserve that id with `reserveBundleId` as
   * soon as the signed hash is known and before broadcasting. Senders that only return a hash are checked on return.
   */
  async wallet_sendCalls(params: WalletSendCallsParams): Promise<WalletSendCallsResult> {
    const fields = param(() => {
      const record = requireRecord(params, "params");
      requireKnownFields(record, SEND_FIELDS, "params", "the parameters of wallet_sendCalls");
      return record;
    });
    if (fields["version"] !== EIP5792_VERSION) {
      throw invalidParams(`params.version must be "${EIP5792_VERSION}"`);
    }
    const account = param(() => rpcAddress(fields["from"], "params.from"));
    const chainId = param(() => rpcChainId(fields["chainId"], "params.chainId"));
    const atomicRequired = fields["atomicRequired"];
    if (atomicRequired !== undefined && typeof atomicRequired !== "boolean") {
      throw invalidParams("params.atomicRequired must be a boolean");
    }
    const requestedId = fields["id"] === undefined ? undefined : param(() => bundleIdOf(fields["id"], "params.id"));

    const capabilities = requireCapabilities(fields["capabilities"], "params.capabilities", BATCH_CAPABILITIES);
    const paymaster = paymasterAsk(capabilities);

    const rawCalls = fields["calls"];
    if (!Array.isArray(rawCalls)) {
      throw invalidParams("params.calls must be an array");
    }
    if (rawCalls.length === 0) {
      throw invalidParams("params.calls must hold at least one call");
    }
    if (rawCalls.length > CALLS_MAX) {
      throw new Eip5792RpcError(
        EIP5792_ERR_BUNDLE_TOO_LARGE,
        `params.calls must have at most ${CALLS_MAX} entries, got ${rawCalls.length}`,
      );
    }
    const parsed = rawCalls.map((call: unknown, index) => parseCall(call, `params.calls[${index}]`));

    const chain = this.#chains.get(chainId);
    if (chain === undefined) {
      throw new Eip5792RpcError(EIP5792_ERR_UNSUPPORTED_CHAIN, `the network ${chainId} is not configured`);
    }
    if (requestedId !== undefined) {
      this.#reserveId(requestedId);
    }
    let reservedId = requestedId;
    let submissionOpen = true;

    try {
      if (!(await servesChain(chain))) {
        throw new Eip5792RpcError(
          EIP5792_ERR_UNSUPPORTED_CHAIN,
          `the provider of the network ${chainId} does not answer that chain id`,
        );
      }
      const status = await this.#accountStatus(account, chain);
      if (status === undefined) {
        throw new Eip5792RpcError(
          EIP5792_ERR_UNAUTHORIZED,
          `the adapter does not act for ${account} on the network ${chainId}`,
        );
      }

      const userOp = this.#canUserOp(status);
      if (!status.atomic) throw unsupportedCapability("atomic execution is unavailable for this account");
      const sponsorable = chain.paymaster && userOp;
      if (paymaster !== undefined && !paymaster.optional && !sponsorable) {
        throw unsupportedCapability(
          `params.capabilities.${CAPABILITY_PAYMASTER} is not supported for ${account} on the network ${chainId}`,
        );
      }
      const lane = this.#selectLane(status, paymaster !== undefined && sponsorable);
      if (lane === undefined) {
        throw new Eip5792RpcError(EIP5792_ERR_INTERNAL, `no configured lane can serve ${account} on ${chainId}`);
      }

      const calls: DecodedCall[] = [];
      const newAccounts: boolean[] = [];
      for (const [index, call] of parsed.entries()) {
        const minCallGas = call.minCallGas ?? (await this.#estimateCallGas(chain, account, call, index));
        calls.push(Object.freeze({ to: call.to, value: call.value, minCallGas: Number(minCallGas), data: call.data }));
        let isNew = false;
        if (call.value > 0n) {
          const [balance, code] = await Promise.all([
            rpcRead(chain.provider, "eth_getBalance", [call.to, "latest"]),
            readCode(chain.provider, call.to, "latest"),
          ]);
          isNew = rpcQuantity(balance, "eth_getBalance") === 0n && code === "0x";
        }
        newAccounts.push(isNew);
      }
      // The calls must be ones the account encodes: the senders sign these and no others.
      encodeCalls(calls);
      const base: GlauxEip5792RequestBase = {
        chainId,
        account,
        calls: Object.freeze(calls),
        callsHash: callsHash(calls),
        callGasFloor: batchCallGasFloor(calls, 0n, 0n, { newAccounts }),
        reserveBundleId: (hash) => {
          if (!submissionOpen) {
            throw new CodecError("the batch submission has already finished");
          }
          if (requestedId !== undefined) {
            return;
          }
          const id = encodeEip5792BundleId(chainId, lane, hash);
          if (reservedId === id) {
            return;
          }
          if (reservedId !== undefined) {
            throw new CodecError("the sender already reserved another bundle id");
          }
          this.#reserveId(id);
          reservedId = id;
        },
      };

      const bundle =
        lane === "native"
          ? await this.#submitNative(chain, status, base, requestedId)
          : await this.#submitUserOp(chain, base, sponsorable ? paymaster : undefined, sponsorable, requestedId);
      if (reservedId === undefined) {
        this.#reserveId(bundle.id);
        reservedId = bundle.id;
      } else if (bundle.id !== reservedId) {
        throw new CodecError("the submitted hash does not match the reserved bundle id");
      }
      this.#bundles.set(bundle.id, bundle);
      return { id: bundle.id };
    } finally {
      submissionOpen = false;
      if (reservedId !== undefined) {
        this.#reserved.delete(reservedId);
      }
    }
  }

  /**
   * `wallet_getCallsStatus`: the outcome of a batch the adapter submitted.
   *
   * An id the adapter did not issue is refused with the unknown-bundle error, and a network whose provider no longer
   * answers its chain id with the unsupported-chain error. The answer has `atomic: true` and one of four statuses:
   *
   *   - 100, pending: the batch is not on the chain and its signed expiry has not passed.
   *   - 400, off-chain failure: the batch is not on the chain and the latest block is past its signed expiry, so
   *     the account refuses it from now on.
   *   - 200, confirmed. On the native lane a transaction succeeded and the account emitted the anonymous
   *     `Executed(digest)` log of the spend that was signed for exactly these calls: the submitted transaction, or
   *     another one that ran the same signed spend, such as a replacement with a higher fee or a copy sent first by
   *     another sender, found by its `Executed` log. On the ERC-4337 lane, which emits no `Executed`, the
   *     EntryPoint emitted the `UserOperationEvent` of the operation with `success` true.
   *   - 500, reverted. On the native lane the submitted transaction failed, or succeeded without that `Executed`
   *     log, and no other transaction holds it. On the ERC-4337 lane the `UserOperationEvent` has `success` false.
   *
   * With a status of 200 or 500 the answer carries the receipt of the batch: on the native lane that of the
   * transaction that ran it, if any. Its `status` is the outcome of the batch. Its logs are those of the whole
   * transaction on the native lane, and those of the user operation alone on the ERC-4337 lane. The chain is read
   * again at every call, so an answer follows a reorganization.
   */
  async wallet_getCallsStatus(id: string): Promise<WalletGetCallsStatusResult> {
    const key = param(() => bundleIdOf(id, "id"));
    const bundle = this.#bundles.get(key);
    if (bundle === undefined) {
      throw new Eip5792RpcError(EIP5792_ERR_UNKNOWN_BUNDLE, `no batch has the id ${key}`);
    }
    const chain = this.#chains.get(bundle.chainId);
    if (chain === undefined || !(await servesChain(chain))) {
      throw new Eip5792RpcError(
        EIP5792_ERR_UNSUPPORTED_CHAIN,
        `the provider of the network ${bundle.chainId} does not answer that chain id`,
      );
    }
    const outcome =
      bundle.lane === "native" ? await this.#nativeOutcome(chain, bundle) : await this.#userOpOutcome(chain, bundle);
    if (bundle.lane === "erc4337") {
      if (outcome.paymasterSponsored === undefined) {
        this.#receiptSponsorship.delete(bundle.id);
      } else {
        this.#receiptSponsorship.set(bundle.id, outcome.paymasterSponsored);
      }
    }
    const result: Mutable<WalletGetCallsStatusResult> = {
      version: EIP5792_VERSION,
      id: bundle.id,
      chainId: chain.chainIdHex,
      atomic: true,
      status: outcome.status,
    };
    if (outcome.receipt !== undefined) {
      result.receipts = [outcome.receipt];
    }
    return result;
  }

  /** What the adapter recorded of a batch it submitted: its lane, who pays its gas and what confirms it. */
  getBundle(id: string): GlauxEip5792Bundle | undefined {
    const key = bundleIdOf(id, "id");
    const bundle = this.#bundles.get(key);
    const observed = this.#receiptSponsorship.get(key);
    return bundle?.lane === "erc4337" && observed !== undefined
      ? Object.freeze({ ...bundle, paymasterSponsored: observed })
      : bundle;
  }

  #reserveId(id: Hex): void {
    if (this.#bundles.has(id) || this.#reserved.has(id)) {
      throw new Eip5792RpcError(EIP5792_ERR_DUPLICATE_ID, `the batch ${id} is already tracked or reserved`);
    }
    this.#reserved.add(id);
  }

  // -------------------------------------------------------------------------------------------------------------
  // Accounts and lanes.
  // -------------------------------------------------------------------------------------------------------------

  async #accountStatus(account: Address, chain: ChainEntry): Promise<AccountStatus | undefined> {
    const lookup = this.#getAccountStatus;
    const answer: unknown = await lookup(account, chain.chainId);
    if (answer === undefined) {
      return undefined;
    }
    const name = "the account status";
    const fields = requireRecord(answer, name);
    requireKnownFields(fields, STATUS_FIELDS, name, "an account status");
    const anchored = fields["anchored"];
    if (typeof anchored !== "boolean") {
      throw new CodecError(`${name}.anchored must be a boolean`);
    }
    const lags = fields["lagsUpdateNonce"];
    if (lags !== undefined && typeof lags !== "boolean") {
      throw new CodecError(`${name}.lagsUpdateNonce must be a boolean`);
    }
    const fingerprints = Number(toUint(fields["birthPqFingerprints"], 8, `${name}.birthPqFingerprints`));
    if (fingerprints > PQ_SLOTS) {
      throw new CodecError(`${name}.birthPqFingerprints must be at most ${PQ_SLOTS}, got ${fingerprints}`);
    }
    const routing = await readAccountCapabilities(chain.provider, account, chain.manifest.addresses.I, {
      ...(fields.qualifiedCoreHash === undefined ? {} : { qualifiedCoreHash: rpcWord(fields.qualifiedCoreHash, "qualifiedCoreHash") }),
      ...(fields.qualifiedSchemeHash === undefined ? {} : { qualifiedSchemeHash: rpcWord(fields.qualifiedSchemeHash, "qualifiedSchemeHash") }),
    });
    if (routing.anchored !== anchored) return undefined;
    return { ...routing, fingerprints, lags: lags === true };
  }

  /**
   * True when a user operation can serve the account: a sender is configured, the network holds the configuration
   * the keys sign with, and the account is anchored or can be created by a user operation, which a birth with a
   * post-quantum fingerprint cannot.
   */
  #canUserOp(status: AccountStatus): boolean {
    return status.atomic && status.erc4337 && this.#sendUserOperation !== undefined && !status.lags && (status.anchored || status.fingerprints === 0);
  }

  #canNative(status: AccountStatus): boolean {
    return status.atomic && (status.lags ? this.#sendUpdateAndSpend : this.#sendNativeSpend) !== undefined;
  }

  #selectLane(status: AccountStatus, sponsored: boolean): Eip5792Lane | undefined {
    const userOp = this.#canUserOp(status);
    const native = this.#canNative(status);
    if (sponsored && userOp) {
      return "erc4337";
    }
    const order: readonly Eip5792Lane[] =
      this.#preferredLane === "native" ? ["native", "erc4337"] : ["erc4337", "native"];
    return order.find((lane) => (lane === "native" ? native : userOp));
  }

  async #estimateCallGas(chain: ChainEntry, account: Address, call: ParsedCall, index: number): Promise<bigint> {
    try {
      return await estimateSignedCallGas(
        chain.provider,
        { from: account, to: call.to, value: call.value, data: call.data },
        this.#estimateOptions,
      );
    } catch (cause) {
      throw new Eip5792RpcError(
        EIP5792_ERR_INTERNAL,
        `the gas of params.calls[${index}] could not be estimated: give its minCallGas`,
        { cause },
      );
    }
  }

  // -------------------------------------------------------------------------------------------------------------
  // Submission.
  // -------------------------------------------------------------------------------------------------------------

  async #submitNative(
    chain: ChainEntry,
    status: AccountStatus,
    base: GlauxEip5792RequestBase,
    requestedId: Hex | undefined,
  ): Promise<GlauxEip5792NativeBundle> {
    const send = status.lags ? this.#sendUpdateAndSpend : this.#sendNativeSpend;
    if (send === undefined) {
      throw new Eip5792RpcError(EIP5792_ERR_INTERNAL, "no native sender is configured for this batch");
    }
    const selector = status.lags ? SEL_UPDATE_SPEND : SEL_SPEND;
    // As for a user operation: the block is read before the batch is sent, and the search for its `Executed` log
    // starts some blocks before it.
    const fromBlock = await lookbackStart(chain.provider);
    const request: GlauxEip5792NativeRequest = Object.freeze({
      ...base,
      lane: "native",
      selector,
      submitterPaysGas: true,
    });
    const submitted: unknown = await send(request);

    const name = "the native submission";
    const answer = requireRecord(submitted, name);
    requireKnownFields(answer, NATIVE_SUBMISSION_FIELDS, name, "a native submission");
    const txHash = rpcWord(answer["txHash"], `${name}.txHash`);
    const submitterAddress = rpcAddress(answer["submitterAddress"], `${name}.submitterAddress`);
    if (submitterAddress === ZERO_ADDRESS || submitterAddress === base.account) {
      throw new CodecError(`${name}.submitterAddress must be the external sender of the transaction`);
    }
    const nonce = toUint(answer["nonce"], 40, `${name}.nonce`);
    const validUntil = requireValidUntil(answer["validUntil"], `${name}.validUntil`);
    return Object.freeze({
      id: requestedId ?? encodeEip5792BundleId(chain.chainId, "native", txHash),
      chainId: chain.chainId,
      account: base.account,
      atomic: true,
      callCount: base.calls.length,
      callsHash: base.callsHash,
      validUntil,
      lane: "native",
      selector,
      txHash,
      submitterAddress,
      submitterPaysGas: true,
      nonce,
      digest: spendDigest(base.account, chain.chainId, nonce, validUntil, base.callsHash),
      fromBlock,
    });
  }

  async #submitUserOp(
    chain: ChainEntry,
    base: GlauxEip5792RequestBase,
    asked: PaymasterAsk | undefined,
    sponsorable: boolean,
    requestedId: Hex | undefined,
  ): Promise<GlauxEip5792UserOpBundle> {
    const send = this.#sendUserOperation;
    if (send === undefined) {
      throw new Eip5792RpcError(EIP5792_ERR_INTERNAL, "no user operation sender is configured for this batch");
    }
    // The block is read before the operation is sent, and the search starts some blocks before it: after a short
    // reorganization, or on a provider behind the one that answers here, the log can be in a block below this one.
    const fromBlock = await lookbackStart(chain.provider);

    const request: Mutable<GlauxEip5792UserOpRequest> = {
      ...base,
      lane: "erc4337",
      selector: SEL_EXEC4337,
      entryPoint: ENTRYPOINT,
    };
    if (sponsorable) {
      const paymaster: Mutable<GlauxEip5792PaymasterRequest> = {};
      if (chain.paymasterUrl !== undefined) {
        paymaster.configuredUrl = chain.paymasterUrl;
      }
      if (asked?.url !== undefined) {
        paymaster.requestedUrl = asked.url;
      }
      if (asked?.context !== undefined) {
        paymaster.requestedContext = asked.context;
      }
      request.paymaster = Object.freeze(paymaster);
    }
    const submitted: unknown = await send(Object.freeze(request));

    const name = "the user operation submission";
    const answer = requireRecord(submitted, name);
    requireKnownFields(answer, USER_OP_SUBMISSION_FIELDS, name, "a user operation submission");
    const userOpHash = rpcWord(answer["userOpHash"], `${name}.userOpHash`);
    const validUntil = requireValidUntil(answer["validUntil"], `${name}.validUntil`);
    const sponsored = answer["paymasterSponsored"];
    if (sponsored !== undefined && typeof sponsored !== "boolean") {
      throw new CodecError(`${name}.paymasterSponsored must be a boolean`);
    }
    return Object.freeze({
      id: requestedId ?? encodeEip5792BundleId(chain.chainId, "erc4337", userOpHash),
      chainId: chain.chainId,
      account: base.account,
      atomic: true,
      callCount: base.calls.length,
      callsHash: base.callsHash,
      validUntil,
      lane: "erc4337",
      selector: SEL_EXEC4337,
      entryPoint: ENTRYPOINT,
      userOpHash,
      paymasterSponsored: sponsored === true,
      fromBlock,
    });
  }

  // -------------------------------------------------------------------------------------------------------------
  // Outcomes.
  // -------------------------------------------------------------------------------------------------------------

  async #nativeOutcome(chain: ChainEntry, bundle: GlauxEip5792NativeBundle): Promise<Outcome> {
    const outcome = await nativeOutcomeOnChain(chain.provider, bundle, this.#nativeTransactions);
    if (outcome !== undefined) {
      return outcome;
    }
    if (!(await chainTimePassed(chain.provider, bundle.validUntil))) {
      return { status: EIP5792_STATUS_PENDING };
    }
    // The chain is read once more after the expiry is seen, so a block that arrived in between is not missed.
    return (
      (await nativeOutcomeOnChain(chain.provider, bundle, this.#nativeTransactions)) ?? {
        status: EIP5792_STATUS_OFFCHAIN_FAILURE,
      }
    );
  }

  async #userOpOutcome(chain: ChainEntry, bundle: GlauxEip5792UserOpBundle): Promise<Outcome> {
    let inclusion = await this.#findUserOp(chain, bundle);
    if (inclusion === undefined) {
      if (!(await chainTimePassed(chain.provider, bundle.validUntil))) {
        return { status: EIP5792_STATUS_PENDING };
      }
      inclusion = await this.#findUserOp(chain, bundle);
      if (inclusion === undefined) {
        return { status: EIP5792_STATUS_OFFCHAIN_FAILURE };
      }
    }
    return {
      status: inclusion.success ? EIP5792_STATUS_CONFIRMED : EIP5792_STATUS_REVERTED,
      receipt: bundleReceipt(inclusion.receipt, inclusion.success, userOpLogs(inclusion, bundle.entryPoint)),
      paymasterSponsored: inclusion.paymasterSponsored,
    };
  }

  /**
   * Find the transaction that holds a user operation: the one it was last found in, or else one that the logs of
   * the EntryPoint name. The outcome is always read from the receipt of that transaction.
   */
  async #findUserOp(chain: ChainEntry, bundle: GlauxEip5792UserOpBundle): Promise<UserOpInclusion | undefined> {
    const known = this.#userOpTransactions.get(bundle.id);
    if (known !== undefined) {
      const inclusion = await userOpInclusion(chain.provider, known, bundle);
      if (inclusion !== undefined) {
        return inclusion;
      }
      this.#userOpTransactions.delete(bundle.id);
    }
    // The search never starts past the latest block the provider knows now. A provider that is behind the one read
    // when the operation was sent, or a chain that lost blocks, would refuse such a range or answer nothing for it.
    const latestBlock = rpcQuantity(await rpcRead(chain.provider, "eth_blockNumber", []), "eth_blockNumber");
    const fromBlock = bundle.fromBlock < latestBlock ? bundle.fromBlock : latestBlock;
    const name = "eth_getLogs";
    const filter = {
      address: bundle.entryPoint,
      topics: [TOPIC_USER_OPERATION_EVENT, bundle.userOpHash],
      fromBlock: toQuantity(fromBlock),
      toBlock: "latest",
    };
    const logs = await rpcRead(chain.provider, name, [filter]);
    if (!Array.isArray(logs)) {
      throw new CodecError(`${name} did not answer an array`);
    }
    for (const [index, log] of (logs as readonly unknown[]).entries()) {
      const fields = requireRecord(log, `${name}[${index}]`);
      if (fields["removed"] === true) {
        continue;
      }
      const txHash = rpcWord(fields["transactionHash"], `${name}[${index}].transactionHash`);
      const inclusion = await userOpInclusion(chain.provider, txHash, bundle);
      if (inclusion !== undefined) {
        this.#userOpTransactions.set(bundle.id, txHash);
        return inclusion;
      }
    }
    return undefined;
  }
}
