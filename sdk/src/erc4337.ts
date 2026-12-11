// SPDX-License-Identifier: MIT

/**
 * ERC-4337 user operations of the account, for the EntryPoint v0.7.
 *
 *     callData   SEL_EXEC4337 || expectedConfig(32) || expectedUpdateNonce(2) || Calls
 *     signature  validUntil(5) || CurveOpening || CurveSig || CurveSig || optional BirthSegment
 *     initCode   entry(20) || c(32) || birthLen(2) || BirthSegment, or nothing for an account that exists
 *
 * Two current curve keys vote on `GlauxUserOp(userOpHash, validUntil)`. The hash covers `initCode` and `callData`
 * and does not cover `signature`: changing `initCode` asks for new signatures, changing the birth segment that ends
 * the signature does not.
 *
 * Only an account with no post-quantum fingerprint (`m = 0`) can be created by a user operation: the proofs of a
 * fingerprint fit neither the size nor the verification gas a bundler admits. Any other birth is refused here with
 * `CommitmentError`, and such an account is created through the entry contract in a native transaction.
 *
 * Nothing in this module sends a transaction or a user operation.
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
  toBytes,
  toHex,
  toUint,
  uintToBytes,
} from "./bytes.js";
import {
  birthCommitment,
  type BirthSegment,
  type UserOpSig,
  decodeExecute4337Calldata,
  decodeGlauxEntryCalldata,
  decodeUserOpSignature,
  encodeExecute4337Calldata,
  encodeGlauxEntryCalldata,
  encodeUserOpSignature,
} from "./codec/operations.js";
import {
  CALLS_MAX,
  type CurveOpening,
  type Encodable,
  curveOpeningCommitment,
  requireArray,
} from "./codec/primitives.js";
import { type StateWord, create2Address, decodeStateWord } from "./commitment.js";
import { ABI_STATE, ENTRYPOINT, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import { type Call, type Eip712Request, useropBallot } from "./digests.js";
import { CodecError, CommitmentError } from "./errors.js";
import { type CallGasThresholdOptions, batchCallGasFloor } from "./gas.js";
import type { CurveSigner, Eip1193Provider } from "./signers/types.js";
import {
  type Mutable,
  abiAddressWord,
  abiUintWord,
  birthRejection,
  optionalRecord,
  matchesClone,
  pinBlockTag,
  readCode,
  requireBlockTag,
  requireChainId,
  requireKnownFields,
  requireProvider,
  requireQuorum,
  requireRecord,
  requireValidUntil,
  resolveInitHash,
  signSeat,
  toQuantity,
  tryEthCall,
  zeroFingerprintBirth,
} from "./support.js";

/** Width of each half of `accountGasLimits` and of `gasFees`. */
const HALF_BITS = 128;
const HALF_LENGTH = 16;
/** Length of the hex text of one word. */
const WORD_HEX_LENGTH = 2 + 2 * WORD_LENGTH;

// ---------------------------------------------------------------------------------------------------------------
// The packed user operation.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The `PackedUserOperation` of the EntryPoint v0.7, in its canonical form: lowercase hex text and `bigint`.
 *
 * The functions of this module take the same structure with `Uint8Array` and safe integers as well
 * (`Encodable<PackedUserOperation>`) and return this form.
 */
export interface PackedUserOperation {
  readonly sender: Address;
  readonly nonce: bigint;
  /** `factory(20) || factoryData`, or `0x` for an account that exists. */
  readonly initCode: Hex;
  readonly callData: Hex;
  /** `uint128 verificationGasLimit << 128 | uint128 callGasLimit`. */
  readonly accountGasLimits: Hex32;
  readonly preVerificationGas: bigint;
  /** `uint128 maxPriorityFeePerGas << 128 | uint128 maxFeePerGas`. */
  readonly gasFees: Hex32;
  readonly paymasterAndData: Hex;
  readonly signature: Hex;
}

/** A packed user operation as JSON-RPC carries it: bytes as hex data, integers as hex quantities. */
export interface PackedUserOperationRpc {
  readonly sender: Address;
  /** A hex quantity, with no leading zero. */
  readonly nonce: string;
  readonly initCode: Hex;
  readonly callData: Hex;
  readonly accountGasLimits: Hex32;
  /** A hex quantity, with no leading zero. */
  readonly preVerificationGas: string;
  readonly gasFees: Hex32;
  readonly paymasterAndData: Hex;
  readonly signature: Hex;
}

/** The two halves of `accountGasLimits`. */
export interface AccountGasLimits {
  readonly verificationGasLimit: bigint;
  readonly callGasLimit: bigint;
}

/** The two halves of `gasFees`. */
export interface GasFees {
  readonly maxPriorityFeePerGas: bigint;
  readonly maxFeePerGas: bigint;
}

const USER_OP_FIELDS = [
  "sender",
  "nonce",
  "initCode",
  "callData",
  "accountGasLimits",
  "preVerificationGas",
  "gasFees",
  "paymasterAndData",
  "signature",
] as const;

/** The canonical form of a packed user operation. Every field is required, and no other field is accepted. */
function canonicalUserOp(op: unknown, name: string): PackedUserOperation {
  const fields = requireRecord(op, name);
  requireKnownFields(fields, USER_OP_FIELDS, name, "a packed user operation");
  return {
    sender: toHex(fields["sender"], `${name}.sender`, ADDRESS_LENGTH),
    nonce: toUint(fields["nonce"], 256, `${name}.nonce`),
    initCode: toHex(fields["initCode"], `${name}.initCode`),
    callData: toHex(fields["callData"], `${name}.callData`),
    accountGasLimits: toHex(fields["accountGasLimits"], `${name}.accountGasLimits`, WORD_LENGTH),
    preVerificationGas: toUint(fields["preVerificationGas"], 256, `${name}.preVerificationGas`),
    gasFees: toHex(fields["gasFees"], `${name}.gasFees`, WORD_LENGTH),
    paymasterAndData: toHex(fields["paymasterAndData"], `${name}.paymasterAndData`),
    signature: toHex(fields["signature"], `${name}.signature`),
  };
}

function packHalves(high: unknown, low: unknown, highName: string, lowName: string): Hex32 {
  return bytesToHex(
    concatBytes(
      uintToBytes(toUint(high, HALF_BITS, highName), HALF_LENGTH, highName),
      uintToBytes(toUint(low, HALF_BITS, lowName), HALF_LENGTH, lowName),
    ),
  );
}

function unpackHalves(packed: BytesLike, name: string): readonly [bigint, bigint] {
  const bytes = toBytes(packed, name, WORD_LENGTH);
  return [bytesToUint(bytes.subarray(0, HALF_LENGTH)), bytesToUint(bytes.subarray(HALF_LENGTH))];
}

/**
 * `uint128 verificationGasLimit << 128 | uint128 callGasLimit`, as a 32-byte word.
 *
 * A limit that is negative, not an integer or at least `2 ** 128` is refused with `CodecError`, never truncated.
 */
export function packAccountGasLimits(verificationGasLimit: UintLike, callGasLimit: UintLike): Hex32 {
  return packHalves(verificationGasLimit, callGasLimit, "verificationGasLimit", "callGasLimit");
}

/** The two limits of an `accountGasLimits` word of exactly 32 bytes. */
export function unpackAccountGasLimits(packed: BytesLike): AccountGasLimits {
  const [verificationGasLimit, callGasLimit] = unpackHalves(packed, "accountGasLimits");
  return { verificationGasLimit, callGasLimit };
}

/**
 * `uint128 maxPriorityFeePerGas << 128 | uint128 maxFeePerGas`, as a 32-byte word.
 *
 * A fee that is negative, not an integer or at least `2 ** 128` is refused with `CodecError`, never truncated.
 */
export function packGasFees(maxPriorityFeePerGas: UintLike, maxFeePerGas: UintLike): Hex32 {
  return packHalves(maxPriorityFeePerGas, maxFeePerGas, "maxPriorityFeePerGas", "maxFeePerGas");
}

/** The two fees of a `gasFees` word of exactly 32 bytes. */
export function unpackGasFees(packed: BytesLike): GasFees {
  const [maxPriorityFeePerGas, maxFeePerGas] = unpackHalves(packed, "gasFees");
  return { maxPriorityFeePerGas, maxFeePerGas };
}

function hashOfCanonical(op: PackedUserOperation): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(
        abiAddressWord(op.sender, "op.sender"),
        abiUintWord(op.nonce, "op.nonce"),
        keccak_256(hexToBytes(op.initCode, "op.initCode")),
        keccak_256(hexToBytes(op.callData, "op.callData")),
        hexToBytes(op.accountGasLimits, "op.accountGasLimits", WORD_LENGTH),
        abiUintWord(op.preVerificationGas, "op.preVerificationGas"),
        hexToBytes(op.gasFees, "op.gasFees", WORD_LENGTH),
        keccak_256(hexToBytes(op.paymasterAndData, "op.paymasterAndData")),
      ),
    ),
  );
}

function requireEntryPoint(value: unknown, name: string): Address {
  const entryPoint = toHex(value, name, ADDRESS_LENGTH);
  if (entryPoint === ZERO_ADDRESS) {
    throw new CodecError(`${name} must not be the zero address`);
  }
  return entryPoint;
}

function userOpHashOf(op: PackedUserOperation, chainId: bigint, entryPoint: Address): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(
        hexToBytes(hashOfCanonical(op), "structHash", WORD_LENGTH),
        abiAddressWord(entryPoint, "entryPoint"),
        abiUintWord(chainId, "chainId"),
      ),
    ),
  );
}

/**
 * The hash of a packed user operation without its signature:
 *
 *     keccak256(abi.encode(sender, nonce, keccak256(initCode), keccak256(callData), accountGasLimits,
 *                          preVerificationGas, gasFees, keccak256(paymasterAndData)))
 *
 * This is the hash the EntryPoint v0.7 computes before it binds the operation to itself and to the chain. The
 * `signature` field must be present and is not hashed.
 */
export function hashPackedUserOperation(op: Encodable<PackedUserOperation>): Hex32 {
  return hashOfCanonical(canonicalUserOp(op, "op"));
}

/**
 * `getUserOpHash` of the EntryPoint v0.7: `keccak256(abi.encode(hashPackedUserOperation(op), entryPoint, chainId))`.
 *
 * `entryPoint` defaults to `ENTRYPOINT`, the only EntryPoint the account answers to: a hash for another one is a
 * hash no account validates. A `chainId` of zero and the zero address as `entryPoint` are refused with `CodecError`.
 */
export function computeUserOpHash(
  op: Encodable<PackedUserOperation>,
  chainId: UintLike,
  entryPoint: BytesLike = ENTRYPOINT,
): Hex32 {
  const canonical = canonicalUserOp(op, "op");
  return userOpHashOf(canonical, requireChainId(chainId, "chainId"), requireEntryPoint(entryPoint, "entryPoint"));
}

/** A packed user operation in its JSON-RPC form: the two integers become hex quantities with no leading zero. */
export function encodePackedUserOpForRpc(op: Encodable<PackedUserOperation>): PackedUserOperationRpc {
  const canonical = canonicalUserOp(op, "op");
  return {
    sender: canonical.sender,
    nonce: toQuantity(canonical.nonce),
    initCode: canonical.initCode,
    callData: canonical.callData,
    accountGasLimits: canonical.accountGasLimits,
    preVerificationGas: toQuantity(canonical.preVerificationGas),
    gasFees: canonical.gasFees,
    paymasterAndData: canonical.paymasterAndData,
    signature: canonical.signature,
  };
}

/**
 * A user operation as an EntryPoint v0.7 bundler receives it through `eth_sendUserOperation` and
 * `eth_estimateUserOperationGas`: the packed fields are unpacked, and `factory`, `factoryData` and the paymaster
 * fields are present only when the operation has them.
 */
export interface UserOperationV07Rpc {
  readonly sender: Address;
  readonly nonce: Hex;
  readonly factory?: Address;
  readonly factoryData?: Hex;
  readonly callData: Hex;
  readonly callGasLimit: Hex;
  readonly verificationGasLimit: Hex;
  readonly preVerificationGas: Hex;
  readonly maxFeePerGas: Hex;
  readonly maxPriorityFeePerGas: Hex;
  readonly paymaster?: Address;
  readonly paymasterVerificationGasLimit?: Hex;
  readonly paymasterPostOpGasLimit?: Hex;
  readonly paymasterData?: Hex;
  readonly signature: Hex;
}

/** Length of the paymaster address, of its two gas limits and of the shortest `paymasterAndData`. */
const PAYMASTER_HEAD_LENGTH = ADDRESS_LENGTH + 2 * HALF_LENGTH;

/**
 * A packed user operation in the unpacked form of the v0.7 bundler JSON-RPC: `accountGasLimits` and `gasFees` become
 * four hex quantities, `initCode` becomes `factory` and `factoryData`, and `paymasterAndData` becomes `paymaster`,
 * its two gas limits and `paymasterData`. An empty `initCode` or `paymasterAndData` leaves its fields out.
 *
 * A non-empty `initCode` shorter than 20 bytes and a non-empty `paymasterAndData` shorter than 52 bytes are refused
 * with `CodecError`.
 */
export function encodeUserOpForBundlerRpc(op: Encodable<PackedUserOperation>): UserOperationV07Rpc {
  const canonical = canonicalUserOp(op, "op");
  const { verificationGasLimit, callGasLimit } = unpackAccountGasLimits(canonical.accountGasLimits);
  const { maxPriorityFeePerGas, maxFeePerGas } = unpackGasFees(canonical.gasFees);
  const rpc: Mutable<UserOperationV07Rpc> = {
    sender: canonical.sender,
    nonce: toQuantity(canonical.nonce) as Hex,
    callData: canonical.callData,
    callGasLimit: toQuantity(callGasLimit) as Hex,
    verificationGasLimit: toQuantity(verificationGasLimit) as Hex,
    preVerificationGas: toQuantity(canonical.preVerificationGas) as Hex,
    maxFeePerGas: toQuantity(maxFeePerGas) as Hex,
    maxPriorityFeePerGas: toQuantity(maxPriorityFeePerGas) as Hex,
    signature: canonical.signature,
  };
  if (canonical.initCode !== "0x") {
    const initBytes = hexToBytes(canonical.initCode, "op.initCode");
    if (initBytes.length < ADDRESS_LENGTH) {
      throw new CodecError("op.initCode must be empty or at least 20 bytes");
    }
    rpc.factory = bytesToHex(initBytes.subarray(0, ADDRESS_LENGTH)) as Address;
    rpc.factoryData = bytesToHex(initBytes.subarray(ADDRESS_LENGTH));
  }
  if (canonical.paymasterAndData !== "0x") {
    const pmBytes = hexToBytes(canonical.paymasterAndData, "op.paymasterAndData");
    if (pmBytes.length < PAYMASTER_HEAD_LENGTH) {
      throw new CodecError("op.paymasterAndData must be empty or at least 52 bytes");
    }
    rpc.paymaster = bytesToHex(pmBytes.subarray(0, ADDRESS_LENGTH)) as Address;
    rpc.paymasterVerificationGasLimit = toQuantity(
      bytesToUint(pmBytes.subarray(ADDRESS_LENGTH, ADDRESS_LENGTH + HALF_LENGTH)),
    ) as Hex;
    rpc.paymasterPostOpGasLimit = toQuantity(bytesToUint(pmBytes.subarray(ADDRESS_LENGTH + HALF_LENGTH, PAYMASTER_HEAD_LENGTH))) as Hex;
    rpc.paymasterData = bytesToHex(pmBytes.subarray(PAYMASTER_HEAD_LENGTH));
  }
  return rpc;
}

// ---------------------------------------------------------------------------------------------------------------
// The birth of an account inside a user operation.
// ---------------------------------------------------------------------------------------------------------------

function requireZeroSalt(birth: BirthSegment, name: string): void {
  if (birth.opening.salt !== ZERO_WORD) {
    throw new CommitmentError(`${name}.opening.salt must be zero: the account accepts no other birth`);
  }
}

/** Refuse a canonical birth with no fingerprint that the account at `account` would not accept. */
function requireAcceptedBirth(account: Address, birth: BirthSegment, name: string): void {
  requireZeroSalt(birth, name);
  const refused = birthRejection(account, birth);
  if (refused !== undefined) {
    throw new CommitmentError(`the account ${account} refuses ${name}: ${refused}`);
  }
}

/** Refuse a birth commitment that does not give `account` under a known creation hash. */
function requireBirthAddress(c: Hex32, initHashValue: Hex32 | undefined, account: Address, name: string): void {
  if (initHashValue !== undefined && create2Address(c, initHashValue) !== account) {
    throw new CommitmentError(`the commitment of ${name} does not give the address ${account}`);
  }
}

function glauxInitCode(factory: Address, birth: BirthSegment, account: Address | undefined, name: string): Hex {
  if (account === undefined) {
    requireZeroSalt(birth, name);
  } else {
    requireAcceptedBirth(account, birth, name);
  }
  const calldata = encodeGlauxEntryCalldata({
    c: birthCommitment(birth),
    birth,
    accountCallData: new Uint8Array(0),
  });
  return bytesToHex(concatBytes(hexToBytes(factory, "entry", ADDRESS_LENGTH), calldata));
}

/**
 * The `initCode` that creates an account through the entry contract:
 * `entry(20) || c(32) || birthLen(2) || BirthSegment`, with no account calldata after the birth. Only then does the
 * entry contract return the address of the account, which the EntryPoint compares with `sender`.
 *
 * The birth must have no post-quantum fingerprint (`m = 0`) and a zero salt; a fingerprint, a nonzero PQ epoch, a
 * PQ proof or a nonzero salt is refused with `CommitmentError`. With `accountAddress`, the birth must also be one
 * that account accepts: one proof per slot, each key seated at its own slot, no zero address, no key material at
 * two slots and every proof of possession valid for that address. Any failure is a `CommitmentError`.
 *
 * The address that the commitment gives is not checked here: it needs the creation hash of the clones, which
 * `buildUserOperation` takes as `initHash` or `impl`.
 */
export function buildGlauxInitCode(
  entry: BytesLike,
  birth: Encodable<BirthSegment>,
  accountAddress?: BytesLike,
): Hex {
  const factory = toHex(entry, "entry", ADDRESS_LENGTH);
  const account = accountAddress === undefined ? undefined : toHex(accountAddress, "accountAddress", ADDRESS_LENGTH);
  return glauxInitCode(factory, zeroFingerprintBirth(birth, "birth"), account, "birth");
}

// ---------------------------------------------------------------------------------------------------------------
// Building.
// ---------------------------------------------------------------------------------------------------------------

/** What `buildUserOperation` assembles. */
export interface BuildUserOperationParams {
  /** The account. */
  readonly sender: BytesLike;
  /** The nonce of the EntryPoint for the account, key and sequence together. */
  readonly nonce: UintLike;
  /** The commitment of the configuration whose keys will sign. */
  readonly expectedConfig: BytesLike;
  /** The configuration nonce of the account, a `uint16`. */
  readonly expectedUpdateNonce: UintLike;
  /** The calls. A `newAccount` flag on a call counts toward the gas floor as its entry in `newAccounts` does. */
  readonly calls: readonly (Call & CallGasThresholdOptions)[];
  /** One flag per call, true for a positive-value call to an account with no balance or code. */
  readonly newAccounts?: readonly boolean[];
  readonly verificationGasLimit: UintLike;
  readonly preVerificationGas: UintLike;
  readonly maxPriorityFeePerGas: UintLike;
  readonly maxFeePerGas: UintLike;
  /** The gas of the execution. When given it must be at least the gas floor of the calls. */
  readonly callGasLimit?: UintLike;
  /** Gas added to the gas floor when `callGasLimit` is omitted. It defaults to 0 and is not used otherwise. */
  readonly callGasBuffer?: UintLike;
  /** Measured gas the account spends around each call, on top of `CALL_OVERHEAD`. It defaults to 0. */
  readonly perCallAccountOverhead?: UintLike;
  /** Measured gas the account spends before the first call. It defaults to 0. */
  readonly baseAccountOverhead?: UintLike;
  /** The entry contract. Required with `birth`. */
  readonly entry?: BytesLike;
  /** The birth of the account, when the operation creates it. It must have no post-quantum fingerprint. */
  readonly birth?: Encodable<BirthSegment>;
  /** An `initCode` built elsewhere. It cannot be given together with `birth`. */
  readonly initCode?: BytesLike;
  /** It defaults to `0x`: the account pays. */
  readonly paymasterAndData?: BytesLike;
  /** The network. When given, the hash of the operation is computed. */
  readonly chainId?: UintLike;
  /** It defaults to `ENTRYPOINT`. */
  readonly entryPoint?: BytesLike;
  /** The creation hash of the clones of the account implementation: it ties `birth` to `sender`. */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
}

/** An unsigned user operation and what was computed to build it. */
export interface BuiltUserOperation {
  /** The operation, with an empty signature. */
  readonly userOp: PackedUserOperation;
  /** `computeUserOpHash(userOp, chainId, entryPoint)`, when `chainId` was given. */
  readonly userOpHash?: Hex32;
  readonly expectedConfig: Hex32;
  /** `batchCallGasFloor` of the calls with the two overheads: the least `callGasLimit` this function accepts. */
  readonly callGasFloor: bigint;
}

const BUILD_FIELDS = [
  "sender",
  "nonce",
  "expectedConfig",
  "expectedUpdateNonce",
  "calls",
  "newAccounts",
  "verificationGasLimit",
  "preVerificationGas",
  "maxPriorityFeePerGas",
  "maxFeePerGas",
  "callGasLimit",
  "callGasBuffer",
  "perCallAccountOverhead",
  "baseAccountOverhead",
  "entry",
  "birth",
  "initCode",
  "paymasterAndData",
  "chainId",
  "entryPoint",
  "initHash",
  "impl",
] as const;

/**
 * Assemble an unsigned user operation whose `callData` runs `calls` through the ERC-4337 port of the account.
 *
 * The gas of the execution is never below what the calls are signed to receive. `callGasFloor` is
 * `batchCallGasFloor(calls, perCallAccountOverhead, baseAccountOverhead, { newAccounts })`. Before each call whose
 * signed budget is `m`, the account requires `m + floor((m - 1) / 63)` gas plus `CALL_OVERHEAD` (39,456).
 * Mark positive-value calls to empty accounts in `newAccounts` to use `CALL_OVERHEAD_NEW_ACCOUNT` (250,000).
 * A `callGasLimit` below
 * the floor is refused with `CommitmentError`; when it is omitted, it is the floor plus `callGasBuffer`. With both
 * overheads at their default of zero the floor covers the calls only, not what the account spends around them:
 * pass measured overheads, a buffer or an estimated `callGasLimit` to cover that. A `callGasLimit` of zero, given or
 * computed, is refused with `CommitmentError`: even an empty batch needs positive gas.
 *
 * With `birth`, the operation creates the account: `initCode` is `buildGlauxInitCode(entry, birth, sender)`. The
 * birth must have no post-quantum fingerprint, its commitment must be `expectedConfig`, `expectedUpdateNonce` must
 * be 0 and, when `initHash` or `impl` is given, the commitment must give the address `sender`. Each of these is a
 * `CommitmentError`. Without `initHash` and `impl` nothing ties the birth to `sender` but its proofs of possession.
 *
 * `params` must be an object and every field one of `BuildUserOperationParams`: `null`, an array and an unknown
 * field are refused with `CodecError`.
 */
export function buildUserOperation(params: BuildUserOperationParams): BuiltUserOperation {
  const fields = requireRecord(params, "params");
  requireKnownFields(fields, BUILD_FIELDS, "params", "the parameters of buildUserOperation");

  const sender = toHex(fields["sender"], "params.sender", ADDRESS_LENGTH);
  const nonce = toUint(fields["nonce"], 256, "params.nonce");
  const expectedConfig = toHex(fields["expectedConfig"], "params.expectedConfig", WORD_LENGTH);
  const expectedUpdateNonce = toUint(fields["expectedUpdateNonce"], 16, "params.expectedUpdateNonce");
  const preVerificationGas = toUint(fields["preVerificationGas"], 256, "params.preVerificationGas");
  const paymasterAndData =
    fields["paymasterAndData"] === undefined ? "0x" : toHex(fields["paymasterAndData"], "params.paymasterAndData");
  const entry = fields["entry"] === undefined ? undefined : toHex(fields["entry"], "params.entry", ADDRESS_LENGTH);
  const entryPoint =
    fields["entryPoint"] === undefined ? ENTRYPOINT : requireEntryPoint(fields["entryPoint"], "params.entryPoint");
  const chainId = fields["chainId"] === undefined ? undefined : requireChainId(fields["chainId"], "params.chainId");
  const initHashValue = resolveInitHash(fields["initHash"], fields["impl"], "params");

  const calls = fields["calls"] as readonly (Call & CallGasThresholdOptions)[];
  requireArray(calls, "execute4337.calls");
  const callCount = calls.length;
  if (callCount > CALLS_MAX) {
    throw new CodecError(`execute4337.calls must have at most ${CALLS_MAX} entries, got ${callCount}`);
  }
  // Capture the call objects once so encoding and gas calculation use the same entries even with accessors.
  const givenCalls = Array.from({ length: callCount }, (_, index) => calls[index]!);
  const callData = bytesToHex(
    encodeExecute4337Calldata({
      expectedConfig,
      expectedUpdateNonce,
      calls: givenCalls,
    }),
  );
  // The encoding drops a per-call `newAccount` flag: it is carried over to the decoded call, index for index, so
  // the floor never falls back to `CALL_OVERHEAD` for a call the caller marked as creating an account.
  const callGasFloor = batchCallGasFloor(
    decodeExecute4337Calldata(callData).calls.map((call, index) => {
      const given = givenCalls[index];
      return given !== undefined && "newAccount" in given ? { ...call, newAccount: given.newAccount } : call;
    }),
    fields["perCallAccountOverhead"] as UintLike | undefined,
    fields["baseAccountOverhead"] as UintLike | undefined,
    fields["newAccounts"] === undefined ? undefined : { newAccounts: fields["newAccounts"] as readonly boolean[] },
  );
  const callGasBuffer =
    fields["callGasBuffer"] === undefined ? 0n : toUint(fields["callGasBuffer"], HALF_BITS, "params.callGasBuffer");
  let callGasLimit: bigint;
  if (fields["callGasLimit"] === undefined) {
    callGasLimit = callGasFloor + callGasBuffer;
  } else {
    callGasLimit = toUint(fields["callGasLimit"], HALF_BITS, "params.callGasLimit");
    if (callGasLimit < callGasFloor) {
      throw new CommitmentError(
        `params.callGasLimit (${callGasLimit}) is below the gas floor of the calls (${callGasFloor})`,
      );
    }
  }
  if (callGasLimit === 0n) {
    throw new CommitmentError(
      "callGasLimit must be positive: even an empty execute4337 batch requires dispatch and state-check gas",
    );
  }

  let initCode: Hex;
  if (fields["birth"] === undefined) {
    initCode = fields["initCode"] === undefined ? "0x" : toHex(fields["initCode"], "params.initCode");
  } else {
    if (fields["initCode"] !== undefined) {
      throw new CodecError("params.initCode and params.birth are two forms of one field: give one of them");
    }
    if (entry === undefined) {
      throw new CodecError("params.entry is required with params.birth");
    }
    const birth = zeroFingerprintBirth(fields["birth"], "params.birth");
    if (birthCommitment(birth) !== expectedConfig) {
      throw new CommitmentError("params.expectedConfig is not the commitment of params.birth");
    }
    if (expectedUpdateNonce !== 0n) {
      throw new CommitmentError("params.expectedUpdateNonce must be 0 for an account the operation creates");
    }
    requireBirthAddress(expectedConfig, initHashValue, sender, "params.birth");
    initCode = glauxInitCode(entry, birth, sender, "params.birth");
  }

  const userOp: PackedUserOperation = {
    sender,
    nonce,
    initCode,
    callData,
    accountGasLimits: packHalves(
      fields["verificationGasLimit"],
      callGasLimit,
      "params.verificationGasLimit",
      "params.callGasLimit",
    ),
    preVerificationGas,
    gasFees: packHalves(
      fields["maxPriorityFeePerGas"],
      fields["maxFeePerGas"],
      "params.maxPriorityFeePerGas",
      "params.maxFeePerGas",
    ),
    paymasterAndData,
    signature: "0x",
  };
  const result: Mutable<BuiltUserOperation> = { userOp, expectedConfig, callGasFloor };
  if (chainId !== undefined) {
    result.userOpHash = userOpHashOf(userOp, chainId, entryPoint);
  }
  return result;
}

// ---------------------------------------------------------------------------------------------------------------
// Signing.
// ---------------------------------------------------------------------------------------------------------------

/** What two current curve keys sign for a user operation. */
export interface SignUserOperationParams {
  /** The operation. Its `signature` field is replaced. */
  readonly userOp: Encodable<PackedUserOperation>;
  /** The network the operation is for, at least 1. */
  readonly chainId: UintLike;
  /** It defaults to `ENTRYPOINT`. */
  readonly entryPoint?: BytesLike;
  /** Expiry in seconds, a `uint40` that is not zero. */
  readonly validUntil: UintLike;
  /** The opening of the current configuration on the two voting seats. */
  readonly opening: Encodable<CurveOpening>;
  /** The signer of the key revealed at `opening.i0`. */
  readonly signer0: CurveSigner;
  /** The signer of the key revealed at `opening.i1`. */
  readonly signer1: CurveSigner;
  /**
   * The birth of the account, appended to the signature: the account initializes itself from it during validation
   * when it is deployed and untouched. It must have no post-quantum fingerprint.
   */
  readonly birth?: Encodable<BirthSegment>;
  /** The creation hash of the clones of the account implementation: it ties `birth` to the sender. */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
}

/** A signed user operation. */
export interface SignedUserOperation {
  /** The operation with its signature. */
  readonly userOp: PackedUserOperation;
  /** The hash the two keys voted on. */
  readonly userOpHash: Hex32;
  /** `validUntil(5) || CurveOpening || CurveSig || CurveSig`, then the birth segment when one was given. */
  readonly signature: Hex;
}

const SIGN_FIELDS = [
  "userOp",
  "chainId",
  "entryPoint",
  "validUntil",
  "opening",
  "signer0",
  "signer1",
  "birth",
  "initHash",
  "impl",
] as const;

/**
 * Sign a user operation with two current curve keys of its sender.
 *
 * Kinds 1 to 3 sign the vote digest of `useropBallot(sender, userOpHash, validUntil)`. A kind 4 signer signs the
 * readable `GlauxUserOpVote` of its seat, in the EIP-712 domain of the account. Each signature is verified before
 * it is used.
 *
 * Refused before any key is used:
 *
 *   - `params` that is not an object or has an unknown field, a `chainId` of zero, a `validUntil` out of range and
 *     a `callData` that is not the ERC-4337 execution of the account (`CodecError`);
 *   - a `validUntil` of zero, two seats with the same key material and a signer that does not hold the key of its
 *     seat (`SignerError`);
 *   - a `callData` whose `expectedConfig` is not the commitment of `opening`: the account would refuse the
 *     operation, and the keys would have signed for a configuration they do not open (`CommitmentError`);
 *   - a `birth` with a post-quantum fingerprint, one whose commitment is not that of `opening`, one given with a
 *     `callData` whose `expectedUpdateNonce` is not 0, one that does not give the sender under `initHash` or `impl`,
 *     and one the sender would refuse (`CommitmentError`).
 *
 * The birth segment is not part of what is signed: `userOpHash` does not cover the signature.
 */
export async function signUserOperation(params: SignUserOperationParams): Promise<SignedUserOperation> {
  const fields = requireRecord(params, "params");
  requireKnownFields(fields, SIGN_FIELDS, "params", "the parameters of signUserOperation");

  const op = canonicalUserOp(fields["userOp"], "params.userOp");
  const chainId = requireChainId(fields["chainId"], "params.chainId");
  const entryPoint =
    fields["entryPoint"] === undefined ? ENTRYPOINT : requireEntryPoint(fields["entryPoint"], "params.entryPoint");
  const validUntil = requireValidUntil(fields["validUntil"], "params.validUntil");
  const quorum = requireQuorum(fields["opening"], fields["signer0"], fields["signer1"], "params");
  const initHashValue = resolveInitHash(fields["initHash"], fields["impl"], "params");

  const c = curveOpeningCommitment(quorum.opening);
  const decodedCallData = decodeExecute4337Calldata(op.callData);
  if (decodedCallData.expectedConfig !== c) {
    throw new CommitmentError("params.userOp.callData expects another configuration than the one params.opening opens");
  }

  let birth: BirthSegment | undefined;
  if (fields["birth"] !== undefined) {
    birth = zeroFingerprintBirth(fields["birth"], "params.birth");
    if (birthCommitment(birth) !== c) {
      throw new CommitmentError("params.opening does not open the commitment of params.birth");
    }
    // An account initialized by this birth has a configuration nonce of 0, and the account compares it.
    if (decodedCallData.expectedUpdateNonce !== 0) {
      throw new CommitmentError("params.userOp.callData.expectedUpdateNonce must be 0 when signing with params.birth");
    }
    requireBirthAddress(c, initHashValue, op.sender, "params.birth");
    requireAcceptedBirth(op.sender, birth, "params.birth");
  }

  const userOpHash = userOpHashOf(op, chainId, entryPoint);
  const ballot = useropBallot(op.sender, userOpHash, validUntil);
  const requestOf = (voterIndex: number, voterSlotHash: Hex32): Eip712Request => ({
    primaryType: "GlauxUserOpVote",
    message: { userOpHash, validUntil, voterIndex, voterSlotHash },
  });
  const { opening } = quorum;
  const sig0 = await signSeat(ballot, quorum.signer0, opening.key0, opening.i0, requestOf, "params.signer0");
  const sig1 = await signSeat(ballot, quorum.signer1, opening.key1, opening.i1, requestOf, "params.signer1");

  const authorization = { validUntil, opening, sig0, sig1 };
  const signature = bytesToHex(
    encodeUserOpSignature(birth === undefined ? authorization : { ...authorization, birth }),
  );
  return { userOp: { ...op, signature }, userOpHash, signature };
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery from AA10.
// ---------------------------------------------------------------------------------------------------------------

/**
 * What `recoverFromAA10` found at the address of the sender.
 *
 *   - `undeployed`: no code. The `initCode` of the operation is still usable.
 *   - `deployed_unanchored`: a clone with a zero state word, created by someone else and never initialized.
 *   - `anchored`: an initialized account that serves ERC-4337 with its curve keys.
 *   - `blocked_state`: code whose state does not serve ERC-4337 with the curve keys, or that does not answer
 *     `state()` with one word.
 */
export type Aa10Status = "undeployed" | "deployed_unanchored" | "anchored" | "blocked_state";

/** How `recoverFromAA10` reads the chain and where it may find the birth of the account. */
export interface RecoverFromAa10Options {
  /** The birth of the account, used when neither the signature nor the `initCode` of the operation carries one. */
  readonly birth?: Encodable<BirthSegment>;
  /** The creation hash of the clones of the account implementation: it ties the birth to the account. */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
  /** The block that is read. It defaults to `latest`. */
  readonly blockTag?: string;
}

/** What to do with a user operation the EntryPoint refused with `AA10`. */
export interface Aa10Recovery {
  readonly status: Aa10Status;
  /** The operation to continue with. Its signature is stale when `requiresResign` is true. */
  readonly userOp: PackedUserOperation;
  /** True when `userOp` differs from the operation that was given and must be signed again before it is sent. */
  readonly requiresResign: boolean;
  /** True: the entry contract in a native transaction remains a way to complete what the operation was for. */
  readonly fallbackToNativeEntry: boolean;
  /** `MODE_PQ` of the state word. */
  readonly modePq: boolean;
  /** `LOCK` of the state word. */
  readonly locked: boolean;
  /** `UPGRADED` of the state word. */
  readonly upgraded: boolean;
  /** What the caller should do next, in words. */
  readonly recommendation: string;
  /** The birth to end the signature with, for a clone that is deployed and not initialized. */
  readonly birth?: BirthSegment;
  /** The state word, when `state()` returned one. */
  readonly state?: StateWord;
  /** Why the status is `blocked_state`, or why a clone that is not initialized has no birth to recover with. */
  readonly reason?: string;
}

const RECOVER_OPTIONS = ["birth", "initHash", "impl", "blockTag"] as const;

const RECOMMEND_UNDEPLOYED =
  "The account has no code at this block: resubmit the operation with its initCode when it creates an account " +
  "with no post-quantum fingerprint, or create the account through the entry contract in a native transaction.";
const RECOMMEND_UNANCHORED =
  "The clone is deployed and not initialized: submit the operation with an empty initCode and a signature that " +
  "ends with the birth segment, or complete the creation through the entry contract in a native transaction.";
const RECOMMEND_UNANCHORED_NO_BIRTH =
  "The clone is deployed and not initialized, and no birth is known: pass the birth of the account as " +
  "options.birth, or complete the creation through the entry contract in a native transaction.";
const RECOMMEND_ANCHORED =
  "The account is initialized: check that the operation expects its current configuration, then submit it with " +
  "an empty initCode and a signature without birth segment.";
const RECOMMEND_BLOCKED =
  "The state of the account does not serve ERC-4337 with its curve keys: do not resubmit the operation, and " +
  "reach the account through the entry contract or directly in a native transaction.";

function recovery(
  status: Aa10Status,
  userOp: PackedUserOperation,
  requiresResign: boolean,
  recommendation: string,
  state?: StateWord,
  birth?: BirthSegment,
  reason?: string,
): Aa10Recovery {
  const result: Mutable<Aa10Recovery> = {
    status,
    userOp,
    requiresResign,
    fallbackToNativeEntry: true,
    modePq: state?.modePq === true,
    locked: state?.lock === true,
    upgraded: state?.upgraded === true,
    recommendation,
  };
  if (state !== undefined) {
    result.state = state;
  }
  if (birth !== undefined) {
    result.birth = birth;
  }
  if (reason !== undefined) {
    result.reason = reason;
  }
  return result;
}

/** The signature of a user operation, or `undefined` when the bytes are not one. */
function decodedSignature(signature: Hex): UserOpSig | undefined {
  try {
    return decodeUserOpSignature(signature);
  } catch {
    return undefined;
  }
}

/** The birth inside an `initCode` of the entry contract, or `undefined` when the bytes carry none. */
function birthOfInitCode(initCode: Hex): BirthSegment | undefined {
  const bytes = hexToBytes(initCode, "initCode");
  if (bytes.length <= ADDRESS_LENGTH) {
    return undefined;
  }
  try {
    return decodeGlauxEntryCalldata(bytes.subarray(ADDRESS_LENGTH)).birth;
  } catch {
    return undefined;
  }
}

/**
 * Work out how to continue after the EntryPoint refused a user operation with `AA10`: the sender already has code,
 * so its `initCode` can no longer run. Creation is permissionless, so anyone can deploy the clone first.
 *
 * It reads the code of `account` and its state word by `eth_call`; no transaction is sent. `account` must be the
 * sender of `op`. The answer depends on what is found:
 *
 *   - `undeployed`: the operation is returned as it is.
 *   - `deployed_unanchored`: `initCode` is emptied and the birth of the account is looked for in the signature of
 *     the operation, then in its `initCode`, then in `options.birth`. The first one found is used; it must have no
 *     post-quantum fingerprint and be a birth the account accepts, or it is refused with `CommitmentError`. When
 *     the signature decodes and has no birth segment, the birth is appended to it. Without any birth the result
 *     has none and its `reason` is `BIRTH_REQUIRED`.
 *   - `anchored`: `initCode` is emptied and a birth segment that ends the signature is removed.
 *   - `blocked_state`: the operation is returned as it is, with the `MODE_PQ`, `LOCK` and `UPGRADED` flags that
 *     were read. A state word with a reserved bit, a nonzero word without `ANCHORED`, an `ANCHORED` word without
 *     `ROTATED`, whose commitment the account refuses, and a `state()` that does not answer one word are blocked as
 *     well; the last one has the `reason` `STATE_CALL_FAILED`.
 *
 * `requiresResign` is true when `initCode` was emptied, which changes the hash of the operation, and when a birth
 * segment was added to or removed from what the signature carries. Sign the returned operation again with
 * `signUserOperation`, passing `birth` when the result has one.
 *
 * `options` must be an object when given: `null`, an array and an unknown option are refused with `CodecError`.
 * With `options.initHash` or `options.impl`, a birth whose commitment does not give `account` is refused.
 */
export async function recoverFromAA10(
  provider: Eip1193Provider,
  account: BytesLike,
  op: Encodable<PackedUserOperation>,
  options?: RecoverFromAa10Options,
): Promise<Aa10Recovery> {
  const rpc = requireProvider(provider);
  const settings = optionalRecord(options, "options", RECOVER_OPTIONS);
  const tag = requireBlockTag(settings["blockTag"]);
  const initHashValue = resolveInitHash(settings["initHash"], settings["impl"], "options");
  const target = toHex(account, "account", ADDRESS_LENGTH);
  const userOp = canonicalUserOp(op, "op");
  if (userOp.sender !== target) {
    throw new CodecError(`account must be the sender of the user operation, ${userOp.sender}`);
  }
  const givenBirth =
    settings["birth"] === undefined ? undefined : zeroFingerprintBirth(settings["birth"], "options.birth");

  const blockTag = await pinBlockTag(rpc, tag);
  const code = await readCode(rpc, target, blockTag);
  if (code === "0x") {
    return recovery("undeployed", userOp, false, RECOMMEND_UNDEPLOYED);
  }

  if (!matchesClone(code, initHashValue)) {
    return recovery("blocked_state", userOp, false, RECOMMEND_BLOCKED, undefined, undefined, "WRONG_CLONE");
  }

  const answer = await tryEthCall(rpc, { to: target, data: ABI_STATE }, blockTag);
  if (!answer.ok || answer.data.length !== WORD_HEX_LENGTH) {
    return recovery("blocked_state", userOp, false, RECOMMEND_BLOCKED, undefined, undefined, "STATE_CALL_FAILED");
  }
  const state = decodeStateWord(answer.data);
  const initCodeEmptied = userOp.initCode !== "0x";
  const signed = decodedSignature(userOp.signature);

  if (answer.data === ZERO_WORD) {
    let found: BirthSegment | undefined;
    let source = "op.signature.birth";
    let added = false;
    if (signed?.birth !== undefined) {
      found = signed.birth;
    } else {
      const fromInitCode = birthOfInitCode(userOp.initCode);
      found = fromInitCode === undefined ? givenBirth : fromInitCode;
      source = fromInitCode === undefined ? "options.birth" : "op.initCode.birth";
      added = found !== undefined;
    }
    if (found === undefined) {
      const stripped: PackedUserOperation = { ...userOp, initCode: "0x" };
      return recovery(
        "deployed_unanchored",
        stripped,
        initCodeEmptied,
        RECOMMEND_UNANCHORED_NO_BIRTH,
        state,
        undefined,
        "BIRTH_REQUIRED",
      );
    }
    const birth = zeroFingerprintBirth(found, source);
    requireBirthAddress(birthCommitment(birth), initHashValue, target, source);
    requireAcceptedBirth(target, birth, source);
    const signature =
      signed !== undefined && signed.birth === undefined
        ? bytesToHex(encodeUserOpSignature({ ...signed, birth }))
        : userOp.signature;
    const rebuilt: PackedUserOperation = { ...userOp, initCode: "0x", signature };
    return recovery("deployed_unanchored", rebuilt, initCodeEmptied || added, RECOMMEND_UNANCHORED, state, birth);
  }

  // The account checks a commitment only under ROTATED, which the initialization sets together with ANCHORED.
  if (state.anchored && state.rotated && !state.modePq && !state.lock && !state.upgraded && state.reserved === 0) {
    const suffixRemoved = signed?.birth !== undefined;
    const signature =
      signed !== undefined && signed.birth !== undefined
        ? bytesToHex(
            encodeUserOpSignature({
              validUntil: signed.validUntil,
              opening: signed.opening,
              sig0: signed.sig0,
              sig1: signed.sig1,
            }),
          )
        : userOp.signature;
    const rebuilt: PackedUserOperation = { ...userOp, initCode: "0x", signature };
    return recovery("anchored", rebuilt, initCodeEmptied || suffixRemoved, RECOMMEND_ANCHORED, state);
  }

  return recovery("blocked_state", userOp, false, RECOMMEND_BLOCKED, state);
}
