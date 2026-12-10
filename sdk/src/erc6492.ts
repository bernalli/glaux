// SPDX-License-Identifier: MIT

/**
 * ERC-6492 signatures of an account that is not deployed yet.
 *
 *     wrapped = abi.encode(address factory, bytes factoryCalldata, bytes innerSignature) || ERC6492_MAGIC
 *
 * For a Glaux account the factory is the entry contract and the factory calldata is
 * `c(32) || birthLen(2) || BirthSegment` with no account calldata after it: only then does the entry contract
 * return the address of the account. The inner signature is the ERC-1271 signature of the account.
 *
 * Only an account with no post-quantum fingerprint (`m = 0`) can be signed for before its creation: the proofs of
 * a fingerprint do not fit the simulation of a verifier. `buildGlauxErc6492Signature` refuses any other birth.
 *
 * The ABI codec is written here and is strict: it accepts the one canonical encoding of the tuple and nothing else.
 * A verifier written with a lenient decoder accepts more encodings than this module does; this module never accepts
 * one such a verifier refuses.
 */

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  concatBytes,
  hexToBytes,
  toBytes,
  toHex,
  utf8ToBytes,
} from "./bytes.js";
import {
  type BirthSegment,
  type Erc1271Sig,
  type GlauxEntryCalldata,
  decodeErc1271Signature,
  decodeGlauxEntryCalldata,
  encodeGlauxEntryCalldata,
} from "./codec/operations.js";
import { type Encodable, curveOpeningCommitment, hashOpeningCommitment } from "./codec/primitives.js";
import { CLONE_RUNTIME_LENGTH, cloneRuntime, create2Address, initHash } from "./commitment.js";
import { ZERO_WORD } from "./constants.js";
import { messageBallot } from "./digests.js";
import { type Erc1271Verification, verifyErc1271Onchain } from "./erc1271.js";
import { CodecError, CommitmentError, GlauxError, SignerError } from "./errors.js";
import type { Eip1193Provider } from "./signers/types.js";
import {
  type Mutable,
  abiAddressWord,
  abiBytesTail,
  abiPaddedLength,
  abiUintWord,
  birthRejection,
  optionalRecord,
  readCode,
  requireBlockTag,
  requireProvider,
  requireRecord,
  resolveInitHash,
  rpcQuantity,
  rpcRead,
  sameKeyMaterial,
  tryEthCall,
  verifySeatVote,
  zeroFingerprintBirth,
} from "./support.js";

/** The 32 bytes that end an ERC-6492 signature. */
export const ERC6492_MAGIC: Hex32 = "0x6492649264926492649264926492649264926492649264926492649264926492";

/**
 * Selector of `isValidSigWithSideEffects(address,bytes32,bytes)`, the entry point of an ERC-6492 validator: the
 * first four bytes of the keccak256 of that signature.
 */
export const ABI_IS_VALID_SIG_WITH_SIDE_EFFECTS: Hex = bytesToHex(
  keccak_256(utf8ToBytes("isValidSigWithSideEffects(address,bytes32,bytes)")).subarray(0, 4),
);

const MAGIC_BYTES = hexToBytes(ERC6492_MAGIC);
/** Length of the head of `(address, bytes, bytes)`: the address word and the two offsets. */
const TUPLE_HEAD_LENGTH = 3 * WORD_LENGTH;
/** Length of the hex text of one word. */
const WORD_HEX_LENGTH = 2 + 2 * WORD_LENGTH;

// ---------------------------------------------------------------------------------------------------------------
// The wrapper.
// ---------------------------------------------------------------------------------------------------------------

function endsWithMagic(bytes: Uint8Array): boolean {
  if (bytes.length < WORD_LENGTH) {
    return false;
  }
  const start = bytes.length - WORD_LENGTH;
  let difference = 0;
  for (let index = 0; index < WORD_LENGTH; index++) {
    difference |= (bytes[start + index] as number) ^ (MAGIC_BYTES[index] as number);
  }
  return difference === 0;
}

/** True when a signature is at least 32 bytes long and ends with `ERC6492_MAGIC`. */
export function isErc6492Signature(signature: BytesLike): boolean {
  return endsWithMagic(toBytes(signature, "signature"));
}

/** `abi.encode(factory, factoryCalldata, innerSignature) || ERC6492_MAGIC`. */
export function wrapErc6492Signature(factory: BytesLike, factoryCalldata: BytesLike, innerSignature: BytesLike): Hex {
  const calldataTail = abiBytesTail(toBytes(factoryCalldata, "factoryCalldata"), "factoryCalldata");
  const signatureTail = abiBytesTail(toBytes(innerSignature, "innerSignature"), "innerSignature");
  return bytesToHex(
    concatBytes(
      abiAddressWord(factory, "factory"),
      abiUintWord(TUPLE_HEAD_LENGTH, "factoryCalldata.offset"),
      abiUintWord(TUPLE_HEAD_LENGTH + calldataTail.length, "innerSignature.offset"),
      calldataTail,
      signatureTail,
      MAGIC_BYTES,
    ),
  );
}

/** A signature without its ERC-6492 wrapper. `factory` and `factoryCalldata` are present when it had one. */
export type Erc6492Unwrapped =
  | {
      readonly wrapped: false;
      readonly factory?: never;
      readonly factoryCalldata?: never;
      readonly innerSignature: Hex;
    }
  | {
      readonly wrapped: true;
      readonly factory: Address;
      readonly factoryCalldata: Hex;
      readonly innerSignature: Hex;
    };

function requireZeroBytes(bytes: Uint8Array, start: number, end: number, name: string): void {
  let any = 0;
  for (let index = start; index < end; index++) {
    any |= bytes[index] as number;
  }
  if (any !== 0) {
    throw new CodecError(`${name} must be zero`);
  }
}

/** The length word at `offset`, which must not exceed the bytes that hold it. */
function readTailLength(body: Uint8Array, offset: number, name: string): number {
  const length = bytesToUint(body.subarray(offset, offset + WORD_LENGTH));
  if (length > BigInt(body.length)) {
    throw new CodecError(`${name} is longer than the signature that holds it`);
  }
  return Number(length);
}

interface WrapperFields {
  readonly factory: Address;
  readonly factoryCalldata: Hex;
  readonly innerSignature: Hex;
}

/**
 * Decode `abi.encode(address, bytes, bytes)`, in its canonical form only: the upper twelve bytes of the address are
 * zero, the first tail starts right after the head, the second right after the first, every padding byte is zero
 * and the second tail ends the encoding.
 */
function decodeWrapperBody(body: Uint8Array): WrapperFields {
  if (body.length < TUPLE_HEAD_LENGTH + 2 * WORD_LENGTH || body.length % WORD_LENGTH !== 0) {
    throw new CodecError("the ERC-6492 wrapper is truncated or is not a whole number of words");
  }
  requireZeroBytes(body, 0, WORD_LENGTH - ADDRESS_LENGTH, "the upper twelve bytes of the factory word");
  const factory = bytesToHex(body.subarray(WORD_LENGTH - ADDRESS_LENGTH, WORD_LENGTH));

  const calldataOffset = bytesToUint(body.subarray(WORD_LENGTH, 2 * WORD_LENGTH));
  if (calldataOffset !== BigInt(TUPLE_HEAD_LENGTH)) {
    throw new CodecError(`the offset of factoryCalldata must be ${TUPLE_HEAD_LENGTH}, got ${calldataOffset}`);
  }
  const calldataStart = TUPLE_HEAD_LENGTH + WORD_LENGTH;
  const calldataLength = readTailLength(body, TUPLE_HEAD_LENGTH, "factoryCalldata");
  const signatureAt = calldataStart + abiPaddedLength(calldataLength);
  if (signatureAt + WORD_LENGTH > body.length) {
    throw new CodecError("the ERC-6492 wrapper is truncated inside factoryCalldata");
  }
  requireZeroBytes(body, calldataStart + calldataLength, signatureAt, "the padding of factoryCalldata");

  const signatureOffset = bytesToUint(body.subarray(2 * WORD_LENGTH, TUPLE_HEAD_LENGTH));
  if (signatureOffset !== BigInt(signatureAt)) {
    throw new CodecError(`the offset of innerSignature must be ${signatureAt}, got ${signatureOffset}`);
  }
  const signatureStart = signatureAt + WORD_LENGTH;
  const signatureLength = readTailLength(body, signatureAt, "innerSignature");
  const end = signatureStart + abiPaddedLength(signatureLength);
  if (end > body.length) {
    throw new CodecError("the ERC-6492 wrapper is truncated inside innerSignature");
  }
  if (end < body.length) {
    throw new CodecError(`the ERC-6492 wrapper has ${body.length - end} trailing bytes`);
  }
  requireZeroBytes(body, signatureStart + signatureLength, end, "the padding of innerSignature");

  return {
    factory,
    factoryCalldata: bytesToHex(body.subarray(calldataStart, calldataStart + calldataLength)),
    innerSignature: bytesToHex(body.subarray(signatureStart, signatureStart + signatureLength)),
  };
}

/**
 * Remove the ERC-6492 wrapper of a signature.
 *
 * A signature that does not end with `ERC6492_MAGIC` is returned as it is, with `wrapped: false`. One that does is
 * decoded strictly: a wrapper that is not the canonical ABI encoding of `(address, bytes, bytes)` is refused with
 * `CodecError`.
 */
export function unwrapErc6492Signature(signature: BytesLike): Erc6492Unwrapped {
  const bytes = toBytes(signature, "signature");
  if (!endsWithMagic(bytes)) {
    return { wrapped: false, innerSignature: bytesToHex(bytes) };
  }
  const fields = decodeWrapperBody(bytes.subarray(0, bytes.length - WORD_LENGTH));
  return {
    wrapped: true,
    factory: fields.factory,
    factoryCalldata: fields.factoryCalldata,
    innerSignature: fields.innerSignature,
  };
}

/**
 * The ERC-6492 signature of an account that is not deployed: the entry contract as factory, the birth of the
 * account as factory calldata, and its ERC-1271 signature.
 *
 * The birth must have no post-quantum fingerprint (`m = 0`) and a zero salt; any other birth is refused with
 * `CommitmentError`, since the account accepts no other. The factory calldata carries no account calldata. The
 * inner signature must decode as an ERC-1271 signature of the account, or it is refused with `CodecError`, and its
 * `validUntil` must not be zero, or it is refused with `SignerError`: the account refuses an authorization with no
 * expiry.
 */
export function buildGlauxErc6492Signature(
  entry: BytesLike,
  birth: Encodable<BirthSegment>,
  innerSignature: BytesLike,
): Hex {
  const factory = toHex(entry, "entry", ADDRESS_LENGTH);
  const canonical = zeroFingerprintBirth(birth, "birth");
  if (canonical.opening.salt !== ZERO_WORD) {
    throw new CommitmentError("birth.opening.salt must be zero: the account accepts no other birth");
  }
  const inner = toHex(innerSignature, "innerSignature");
  const decodedInner = decodeErc1271Signature(inner);
  if (decodedInner.validUntil === 0n) {
    throw new SignerError(
      "innerSignature.validUntil must not be zero: the account refuses an authorization with no expiry",
    );
  }
  const factoryCalldata = encodeGlauxEntryCalldata({
    c: hashOpeningCommitment(canonical.opening),
    birth: canonical,
    accountCallData: new Uint8Array(0),
  });
  return wrapErc6492Signature(factory, factoryCalldata, inner);
}

// ---------------------------------------------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------------------------------------------

/** How `verifyErc6492Offchain` verifies a signature for an account that has no code. */
export interface VerifyErc6492Options {
  /**
   * An ERC-6492 validator contract. When given, a counterfactual signature is verified by a read-only call of its
   * `isValidSigWithSideEffects(address,bytes32,bytes)`, which simulates the creation and asks the account. It
   * cannot be given together with `initHash` or `impl`, which only the local verification reads.
   */
  readonly validatorAddress?: BytesLike;
  /**
   * The creation hash of the clones of the account implementation. The local verification needs it, or `impl`: it
   * is what ties the birth inside the signature to the address of the signer.
   */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
  /**
   * The trusted entry contract, required for local verification. When given, both paths refuse other factories.
   */
  readonly entry?: BytesLike;
  /** The block that is read. It defaults to `latest`. */
  readonly blockTag?: string;
}

/** The path a verification took. */
export type Erc6492Method = "erc1271" | "validator" | "local" | "none";

/** The verdict of `verifyErc6492Offchain`. */
export interface Erc6492Verification {
  readonly valid: boolean;
  /** True when the signer has code. */
  readonly deployed: boolean;
  /** True when the signature ends with `ERC6492_MAGIC`. */
  readonly wrapped: boolean;
  /** `erc1271`: asked the deployed account. `validator`: asked the validator. `local`: verified here. */
  readonly method: Erc6492Method;
  /** Why the signature is not valid. */
  readonly reason?: string;
  /** The answer of the account, when it was asked. */
  readonly erc1271?: Erc1271Verification;
}

const VERIFY_OPTIONS = ["validatorAddress", "initHash", "impl", "entry", "blockTag"] as const;

function verdict(
  valid: boolean,
  deployed: boolean,
  wrapped: boolean,
  method: Erc6492Method,
  reason?: string,
  erc1271?: Erc1271Verification,
): Erc6492Verification {
  const result: Mutable<Erc6492Verification> = { valid, deployed, wrapped, method };
  if (reason !== undefined) {
    result.reason = reason;
  }
  if (erc1271 !== undefined) {
    result.erc1271 = erc1271;
  }
  return result;
}

/** What the local verification reads from the chain. */
interface ChainView {
  readonly chainId: bigint;
  readonly timestamp: bigint;
}

/**
 * Why a counterfactual signature does not verify against the birth it carries, or `undefined` when it does.
 *
 * The checks are those of the account once the entry contract has created it from this birth: the creation of
 * `signer` from the birth commitment, the initialization, then the ERC-1271 validation of the inner signature.
 */
function localRejection(
  signer: Address,
  hash: Hex32,
  fields: WrapperFields,
  initHashValue: Hex32,
  chain: ChainView,
): string | undefined {
  let entry: GlauxEntryCalldata;
  try {
    entry = decodeGlauxEntryCalldata(fields.factoryCalldata);
  } catch {
    return "MALFORMED_FACTORY_CALLDATA";
  }
  if (entry.accountCallData !== "0x") {
    return "FACTORY_ACCOUNT_CALLDATA_NOT_EMPTY";
  }
  if (entry.birth === undefined) {
    return "FACTORY_CALLDATA_WITHOUT_BIRTH";
  }
  let birth: BirthSegment;
  try {
    birth = zeroFingerprintBirth(entry.birth, "birth");
  } catch {
    return "PQ_FINGERPRINTS_NOT_SUPPORTED";
  }
  const c = hashOpeningCommitment(birth.opening);
  if (entry.c !== c) {
    return "BIRTH_COMMITMENT_MISMATCH";
  }
  if (create2Address(c, initHashValue) !== signer) {
    return "SIGNER_ADDRESS_MISMATCH";
  }
  const refusedBirth = birthRejection(signer, birth);
  if (refusedBirth !== undefined) {
    return refusedBirth;
  }

  let inner: Erc1271Sig;
  try {
    inner = decodeErc1271Signature(fields.innerSignature);
  } catch {
    return "MALFORMED_INNER_SIGNATURE";
  }
  if (inner.validUntil === 0n || inner.validUntil <= chain.timestamp) {
    return "EXPIRED";
  }
  if (curveOpeningCommitment(inner.opening) !== c) {
    return "OPENING_COMMITMENT_MISMATCH";
  }
  if (sameKeyMaterial(inner.opening.key0, inner.opening.key1)) {
    return "SAME_KEY";
  }
  const ballot = messageBallot(signer, chain.chainId, hash, inner.validUntil);
  if (
    !verifySeatVote(ballot, inner.opening.key0, inner.opening.i0, inner.sig0) ||
    !verifySeatVote(ballot, inner.opening.key1, inner.opening.i1, inner.sig1)
  ) {
    return "BAD_SIGNATURE";
  }
  return undefined;
}

/** `isValidSigWithSideEffects(signer, hash, signature)`, in the canonical ABI encoding. */
function encodeValidatorCalldata(signer: Address, hash: Hex32, signature: Hex): Hex {
  return bytesToHex(
    concatBytes(
      hexToBytes(ABI_IS_VALID_SIG_WITH_SIDE_EFFECTS),
      abiAddressWord(signer, "signer"),
      hexToBytes(hash, "hash", WORD_LENGTH),
      abiUintWord(TUPLE_HEAD_LENGTH, "signature.offset"),
      abiBytesTail(hexToBytes(signature, "signature"), "signature"),
    ),
  );
}

/** Match the Glaux clone runtime and, when available, bind its implementation to the trusted creation hash. */
function matchesClone(code: Hex, initHashValue: Hex32 | undefined): boolean {
  const runtime = hexToBytes(code);
  if (runtime.length !== CLONE_RUNTIME_LENGTH) {
    return false;
  }
  const implementationOffset = 15; // Immediately after the clone's PUSH20 opcode.
  const implementation = runtime.subarray(implementationOffset, implementationOffset + ADDRESS_LENGTH);
  return code === bytesToHex(cloneRuntime(implementation)) &&
    (initHashValue === undefined || initHash(implementation) === initHashValue);
}

/**
 * Verify a signature of `hash` by the account `signer`, deployed or not, without sending a transaction.
 *
 * When `signer` has code, the account is first asked through `verifyErc1271Onchain` with the inner signature.
 * An uninitialized Glaux clone that rejects a wrapped signature can use the validator or local birth path.
 *
 * When `signer` has no code, the signature must carry an ERC-6492 wrapper. With `options.entry`, its factory must
 * be that entry contract, or the answer is `FACTORY_MISMATCH` on either path below. Then:
 *
 *   - with `options.validatorAddress`, the validator is asked by a zero-value `eth_call` of
 *     `isValidSigWithSideEffects(signer, hash, signature)`, and the signature is valid only when the answer is one
 *     word equal to 1;
 *   - otherwise the signature is verified here. The factory must have code. The factory calldata must be the entry
 *     calldata of a birth with no fingerprint and no account calldata, whose commitment gives the address `signer`
 *     under `options.initHash` or `options.impl`. Every proof of the birth must verify, and the inner signature
 *     must be two votes of two distinct keys of that birth on `GlauxMessage(chainId, hash, validUntil)`, for the
 *     chain id the provider reports and a `validUntil` later than the timestamp of the block that is read.
 *
 * Local verification requires `options.entry` and either `options.initHash` or `options.impl`. The creation
 * hash is what binds the keys of the birth to the address: without it, anyone could present a birth of their own
 * keys as the birth of any address. The account itself accepts a `validUntil` equal to the block timestamp; the
 * local verification does not, since such a signature expires with that block.
 *
 * A signature that does not verify is reported with `valid: false` and a `reason`, never thrown. What is thrown is
 * an argument that is not what it must be (`null`, an array or an unknown option for `options`, bytes of a wrong
 * length, `options.validatorAddress` together with `options.initHash` or `options.impl`) and a read of the chain
 * that fails.
 */
export async function verifyErc6492Offchain(
  provider: Eip1193Provider,
  signer: BytesLike,
  hash: BytesLike,
  signature: BytesLike,
  options?: VerifyErc6492Options,
): Promise<Erc6492Verification> {
  const rpc = requireProvider(provider);
  const settings = optionalRecord(options, "options", VERIFY_OPTIONS);
  const blockTag = requireBlockTag(settings["blockTag"]);
  const validator =
    settings["validatorAddress"] === undefined
      ? undefined
      : toHex(settings["validatorAddress"], "options.validatorAddress", ADDRESS_LENGTH);
  const pinnedEntry =
    settings["entry"] === undefined ? undefined : toHex(settings["entry"], "options.entry", ADDRESS_LENGTH);
  const initHashValue = resolveInitHash(settings["initHash"], settings["impl"], "options");
  // The validator path reads no creation hash: given both, one of the two would be ignored without a word.
  if (validator !== undefined && initHashValue !== undefined) {
    throw new CodecError("options.validatorAddress cannot be combined with options.initHash or options.impl");
  }
  // The three inputs are held as hex text from here on: what the caller does to its buffers later changes nothing.
  const account = toHex(signer, "signer", ADDRESS_LENGTH);
  const message = toHex(hash, "hash", WORD_LENGTH);
  const full = toHex(signature, "signature");
  const wrapped = isErc6492Signature(full);

  let fields: WrapperFields | undefined;
  let malformed = false;
  if (wrapped) {
    try {
      const unwrapped = unwrapErc6492Signature(full);
      if (unwrapped.wrapped) {
        fields = unwrapped;
      }
    } catch {
      malformed = true;
    }
  }

  const code = await readCode(rpc, account, blockTag);
  const deployed = code !== "0x";
  if (deployed) {
    if (malformed) {
      return verdict(false, true, wrapped, "none", "MALFORMED_ERC6492_WRAPPER");
    }
    const inner = fields === undefined ? full : fields.innerSignature;
    const answer = await verifyErc1271Onchain(rpc, account, message, inner, { blockTag });
    const state = answer.state;
    const zeroState = state !== undefined && Object.values(state).every((value) => value === 0n || value === 0 || value === false);
    if (answer.valid || fields === undefined || !zeroState || !matchesClone(code, initHashValue)) {
      return verdict(answer.valid, true, wrapped, "erc1271", answer.valid ? undefined : answer.reason, answer);
    }
  }

  if (!wrapped) {
    return verdict(false, false, false, "none", "MISSING_ERC6492_WRAPPER");
  }
  if (malformed || fields === undefined) {
    return verdict(false, false, true, "none", "MALFORMED_ERC6492_WRAPPER");
  }

  // The pinned entry contract holds on both paths: a validator would run whatever factory the signature names.
  if (pinnedEntry !== undefined && fields.factory !== pinnedEntry) {
    return verdict(false, deployed, true, validator !== undefined ? "validator" : "local", "FACTORY_MISMATCH");
  }

  if (validator !== undefined) {
    const data = encodeValidatorCalldata(account, message, full);
    const answer = await tryEthCall(rpc, { to: validator, value: "0x0", data }, blockTag);
    if (!answer.ok) {
      return verdict(false, deployed, true, "validator", "VALIDATOR_CALL_FAILED");
    }
    if (answer.data.length !== WORD_HEX_LENGTH) {
      return verdict(false, deployed, true, "validator", "VALIDATOR_BAD_RETURN");
    }
    const word = bytesToUint(hexToBytes(answer.data));
    if (word === 1n) {
      return verdict(true, deployed, true, "validator");
    }
    return verdict(false, deployed, true, "validator", word === 0n ? "VALIDATOR_REJECTED" : "VALIDATOR_BAD_RETURN");
  }

  if (pinnedEntry === undefined) {
    return verdict(false, deployed, true, "local", "ENTRY_REQUIRED");
  }
  if (initHashValue === undefined) {
    return verdict(false, deployed, true, "local", "INIT_HASH_REQUIRED");
  }
  if ((await readCode(rpc, fields.factory, blockTag)) === "0x") {
    return verdict(false, deployed, true, "local", "FACTORY_NOT_DEPLOYED");
  }
  const chainId = rpcQuantity(await rpcRead(rpc, "eth_chainId", []), "eth_chainId");
  const block = await rpcRead(rpc, "eth_getBlockByNumber", [blockTag, false]);
  if (typeof block !== "object" || block === null) {
    throw new GlauxError(`eth_getBlockByNumber answered no block for ${blockTag}`);
  }
  const timestamp = rpcQuantity(requireRecord(block, "block")["timestamp"], "eth_getBlockByNumber timestamp");

  const reason = localRejection(account, message, fields, initHashValue, { chainId, timestamp });
  return verdict(reason === undefined, deployed, true, "local", reason);
}
