// SPDX-License-Identifier: MIT

/**
 * Checks shared by the gas, ERC-4337, ERC-6492, ERC-1271 and journal modules: the shape of an argument, read-only
 * EIP-1193 requests, ABI words, the rules of a birth and the vote of one seat.
 *
 * Nothing here is part of the public interface.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  hexToBytes,
  isBytes,
  toBytes,
  toHex,
  toUint,
  uintToBytes,
} from "./bytes.js";
import {
  type BirthCurveProof,
  type BirthSegment,
  birthCommitment,
  decodeBirthSegment,
  encodeBirthSegment,
} from "./codec/operations.js";
import {
  type CurveKey,
  type CurveOpening,
  type CurveSig,
  type Encodable,
  curveKeySlotHash,
  decodeCurveOpening,
  encodeCurveOpening,
  nonzeroMask,
  pqOpeningRoot,
} from "./codec/primitives.js";
import { CLONE_RUNTIME_LENGTH, cloneRuntime, initHash as cloneInitHash } from "./commitment.js";
import { CANDIDATE_INIT_HASH, V040_CANDIDATE_INIT_HASH, V050_CANDIDATE_INIT_HASH } from "./deployments.js";
import { KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW, ZERO_ADDRESS, ZERO_WORD } from "./constants.js";
import {
  type Ballot,
  type Eip712Request,
  ballotVoteStructHash,
  birthStructHash,
  buildEip712TypedData,
  voterSigningHash,
  wrap,
} from "./digests.js";
import { CodecError, CommitmentError, GlauxError, SignerError } from "./errors.js";
import { verifyCurveSig } from "./signers/index.js";
import type { CurveSigner, Eip1193Provider } from "./signers/types.js";

// ---------------------------------------------------------------------------------------------------------------
// Argument shapes.
// ---------------------------------------------------------------------------------------------------------------

/** An object read field by field, before any field is trusted. */
export type Fields = Readonly<Record<string, unknown>>;

/** A result under construction: the fields of `T`, writable. Optional fields stay optional. */
export type Mutable<T> = { -readonly [Key in keyof T]: T[Key] };

const NO_FIELDS: Fields = Object.freeze({});

/** Return `value` when it is an object that is neither `null`, an array nor a byte string. */
export function requireRecord(value: unknown, name: string): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value) || isBytes(value)) {
    throw new CodecError(`${name} must be an object`);
  }
  return value as Fields;
}

/** Refuse a field that `owner` does not have. A field set to `undefined` is absent. */
export function requireKnownFields(record: Fields, allowed: readonly string[], name: string, owner: string): void {
  for (const field of Object.keys(record)) {
    if (!allowed.includes(field) && record[field] !== undefined) {
      throw new CodecError(`${name}.${field} is not a field of ${owner}`);
    }
  }
}

/**
 * The fields of an options object: none when `value` is `undefined`.
 *
 * `null`, an array and any other non-object are refused, and so is an option that is not in `allowed`: a misspelt
 * guard is an error, never a guard that silently takes its default.
 */
export function optionalRecord(value: unknown, name: string, allowed: readonly string[]): Fields {
  if (value === undefined) {
    return NO_FIELDS;
  }
  const record = requireRecord(value, name);
  requireKnownFields(record, allowed, name, "the options");
  return record;
}

/** A chain id: an unsigned 256-bit integer of at least 1. */
export function requireChainId(value: unknown, name: string): bigint {
  const chainId = toUint(value, 256, name);
  if (chainId === 0n) {
    throw new CodecError(`${name} must be at least 1`);
  }
  return chainId;
}

/**
 * An expiry: a `uint40` that is not zero.
 *
 * A value out of range is a `CodecError`. Zero is a `SignerError`: it is grammatical and the account refuses it.
 */
export function requireValidUntil(value: unknown, name: string): bigint {
  const validUntil = toUint(value, 40, name);
  if (validUntil === 0n) {
    throw new SignerError(`${name} must not be zero: the account refuses an authorization with no expiry`);
  }
  return validUntil;
}

/**
 * The creation hash of the clones of an implementation, from `initHash`, from `impl`, or from both when they agree.
 * `undefined` when neither is given.
 */
export function resolveInitHash(initHash: unknown, impl: unknown, name: string): Hex32 | undefined {
  const given = initHash === undefined ? undefined : toHex(initHash, `${name}.initHash`, WORD_LENGTH);
  const derived = impl === undefined ? undefined : cloneInitHash(toHex(impl, `${name}.impl`, ADDRESS_LENGTH));
  if (given !== undefined && derived !== undefined && given !== derived) {
    throw new CommitmentError(`${name}.initHash is not the creation hash of the clones of ${name}.impl`);
  }
  return given === undefined ? derived : given;
}

// ---------------------------------------------------------------------------------------------------------------
// Read-only EIP-1193 requests.
// ---------------------------------------------------------------------------------------------------------------

const BLOCK_TAG_PATTERN = /^(?:latest|pending|safe|finalized|earliest|0x(?:0|[1-9a-f][0-9a-f]*))$/;
const RPC_DATA_PATTERN = /^0x(?:[0-9a-fA-F]{2})*$/;
const RPC_QUANTITY_PATTERN = /^0x[0-9a-fA-F]{1,64}$/;

/** Return `provider` when it has a `request` function. */
export function requireProvider(provider: unknown): Eip1193Provider {
  if (
    typeof provider !== "object" ||
    provider === null ||
    Array.isArray(provider) ||
    typeof (provider as { readonly request?: unknown }).request !== "function"
  ) {
    throw new GlauxError("provider must be an EIP-1193 provider");
  }
  return provider as Eip1193Provider;
}

/** A block tag or a block number as a hex quantity: `latest` when `value` is `undefined`. */
export function requireBlockTag(value: unknown, name = "options.blockTag"): string {
  if (value === undefined) {
    return "latest";
  }
  if (typeof value !== "string" || !BLOCK_TAG_PATTERN.test(value)) {
    throw new CodecError(`${name} must be a block tag or a block number as a hex quantity`);
  }
  return value;
}

/** Resolve a moving RPC tag once for all reads that contribute to one decision. */
export async function pinBlockTag(provider: Eip1193Provider, tag: string): Promise<string> {
  if (tag.startsWith("0x")) return tag;
  if (tag === "pending") throw new CodecError("pending state cannot be pinned");
  const block = requireRecord(await rpcRead(provider, "eth_getBlockByNumber", [tag, false]), "block");
  return toQuantity(rpcQuantity(block.number, "block.number"));
}

/** Check the complete clone runtime against an explicit family pin or the embedded candidate families. */
export function matchesClone(code: Hex, expectedInitHash?: Hex32): boolean {
  const runtime = hexToBytes(code);
  if (runtime.length !== CLONE_RUNTIME_LENGTH) return false;
  const implementation = runtime.subarray(15, 15 + ADDRESS_LENGTH);
  if (code !== bytesToHex(cloneRuntime(implementation))) return false;
  const family = cloneInitHash(implementation);
  return expectedInitHash === undefined
    ? family === CANDIDATE_INIT_HASH || family === V050_CANDIDATE_INIT_HASH || family === V040_CANDIDATE_INIT_HASH
    : family === expectedInitHash;
}

/** The hex quantity of an unsigned integer, with no leading zero. */
export function toQuantity(value: bigint): string {
  return `0x${value.toString(16)}`;
}

/** The integer of a hex quantity answered by a provider, at most 256 bits wide. */
export function rpcQuantity(value: unknown, name: string): bigint {
  if (typeof value !== "string" || !RPC_QUANTITY_PATTERN.test(value)) {
    throw new CodecError(`${name} did not answer a hex quantity`);
  }
  return BigInt(value);
}

/** The bytes answered by a provider, as canonical hex text. A provider may answer hex digits of either case. */
export function rpcData(value: unknown, name: string): Hex {
  if (typeof value !== "string" || !RPC_DATA_PATTERN.test(value)) {
    throw new CodecError(`${name} did not answer hex data`);
  }
  return value.toLowerCase() as Hex;
}

/** A request whose failure is an error of the caller: it is rethrown as a `GlauxError` that names the method. */
export async function rpcRead(provider: Eip1193Provider, method: string, params: readonly unknown[]): Promise<unknown> {
  try {
    return await provider.request({ method, params });
  } catch (cause) {
    throw new GlauxError(`${method} failed`, { cause });
  }
}

/** The runtime code of `address`, `0x` when it has none. */
export async function readCode(provider: Eip1193Provider, address: Address, blockTag: string): Promise<Hex> {
  return rpcData(await rpcRead(provider, "eth_getCode", [address, blockTag]), "eth_getCode");
}

/** The outcome of an `eth_call`: its return data, or the reason why it gave none. */
export type CallOutcome =
  | { readonly ok: true; readonly data: Hex }
  | { readonly ok: false; readonly cause: unknown };

/**
 * Run an `eth_call` and report a revert, an out-of-gas, a failed request and a malformed answer alike as a call
 * that did not succeed. It never sends a transaction.
 */
export async function tryEthCall(
  provider: Eip1193Provider,
  transaction: Readonly<Record<string, string>>,
  blockTag: string,
): Promise<CallOutcome> {
  try {
    const answer = await provider.request({ method: "eth_call", params: [transaction, blockTag] });
    return { ok: true, data: rpcData(answer, "eth_call") };
  } catch (cause) {
    return { ok: false, cause };
  }
}

// ---------------------------------------------------------------------------------------------------------------
// ABI words.
// ---------------------------------------------------------------------------------------------------------------

/** ABI word of an `address`: twelve zero bytes, then the twenty address bytes. */
export function abiAddressWord(address: BytesLike, name: string): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH);
  out.set(toBytes(address, name, ADDRESS_LENGTH), WORD_LENGTH - ADDRESS_LENGTH);
  return out;
}

/** ABI word of a `uint256`. */
export function abiUintWord(value: bigint | number, name: string): Uint8Array {
  return uintToBytes(toUint(value, 256, name), WORD_LENGTH, name);
}

/** `length` rounded up to a whole number of words. */
export function abiPaddedLength(length: number): number {
  return Math.ceil(length / WORD_LENGTH) * WORD_LENGTH;
}

/** The tail of an ABI `bytes` value: its length word, then its bytes, zero-padded to a whole number of words. */
export function abiBytesTail(bytes: Uint8Array, name: string): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH + abiPaddedLength(bytes.length));
  out.set(uintToBytes(bytes.length, WORD_LENGTH, `${name}.length`));
  out.set(bytes, WORD_LENGTH);
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Births.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The canonical form of a birth with no post-quantum fingerprint (`m = 0`).
 *
 * A birth with a nonzero fingerprint, a nonzero PQ epoch or a PQ proof is refused with `CommitmentError`: ERC-4337
 * and ERC-6492 cannot carry its proofs, and such an account is created through the entry contract in a native
 * transaction. The check comes before the encoding, so a birth with fingerprints is refused as such even when its
 * proofs are missing.
 */
export function zeroFingerprintBirth(birth: unknown, name: string): BirthSegment {
  const record = requireRecord(birth, name);
  const opening = requireRecord(record["opening"], `${name}.opening`);
  const fingerprints = nonzeroMask(opening["keyIds"] as readonly BytesLike[]);
  const epoch = toUint(opening["pqEpoch"], 32, `${name}.opening.pqEpoch`);
  const proofs = record["pqProofs"];
  if (!Array.isArray(proofs)) {
    throw new CodecError(`${name}.pqProofs must be an array`);
  }
  if (fingerprints !== 0 || epoch !== 0n || proofs.length !== 0) {
    throw new CommitmentError(
      `${name} carries post-quantum fingerprints (m >= 1): create the account through the entry contract in a native transaction`,
    );
  }
  const canonical = decodeBirthSegment(encodeBirthSegment(record as unknown as Encodable<BirthSegment>));
  if (pqOpeningRoot(canonical.opening) !== ZERO_WORD) {
    throw new CommitmentError(`${name} must have a zero PQ root`);
  }
  return canonical;
}

/**
 * Why the account at `account` would refuse a canonical birth with no fingerprint, or `undefined` when it would
 * accept it.
 *
 * These are the checks of the initialization that need no chain state: a zero salt, one proof per slot, each key
 * seated at its own slot, no zero address, no key material at two slots, and every proof of possession. The address
 * that the commitment gives is checked by the caller, which knows the creation hash.
 */
export function birthRejection(account: Address, birth: BirthSegment): string | undefined {
  const opening = birth.opening;
  if (opening.salt !== ZERO_WORD) {
    return "BIRTH_SALT_NOT_ZERO";
  }
  const proofs = birth.curveProofs;
  if (proofs.length !== opening.n) {
    return "BIRTH_PROOF_COUNT";
  }
  for (const [index, proof] of proofs.entries()) {
    if (proof.key.kind >= KIND_SECP256K1_RAW && proof.key.key === ZERO_ADDRESS) {
      return "BIRTH_ZERO_ADDRESS_KEY";
    }
    if (curveKeySlotHash(proof.key) !== opening.slotHashes[index]) {
      return "BIRTH_SLOT_MISMATCH";
    }
  }
  for (let first = 0; first < proofs.length; first++) {
    for (let second = first + 1; second < proofs.length; second++) {
      if (sameKeyMaterial((proofs[first] as BirthCurveProof).key, (proofs[second] as BirthCurveProof).key)) {
        return "BIRTH_DUPLICATE_KEY";
      }
    }
  }
  const c = birthCommitment(birth);
  for (const [index, proof] of proofs.entries()) {
    // A kind 4 seat signs the readable GlauxBirth struct; the other kinds sign its wrapped digest.
    const structHash = birthStructHash(c, index, curveKeySlotHash(proof.key));
    const signed = proof.key.kind === KIND_SECP256K1_EIP712 ? structHash : wrap(account, structHash);
    if (!verifyCurveSig(account, proof.key, signed, proof.sig)) {
      return "BIRTH_BAD_PROOF";
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// The curve quorum and the vote of one seat.
// ---------------------------------------------------------------------------------------------------------------

/**
 * True when two curve keys hold the same key material, whatever their kinds.
 *
 * This is the identity rule of the account: one P-256 point under kinds 1 and 2, or one address under kinds 3 and
 * 4, is one key, although its two slot hashes differ. A point and an address never match.
 */
export function sameKeyMaterial(first: Encodable<CurveKey>, second: Encodable<CurveKey>): boolean {
  return toHex(first.key, "key") === toHex(second.key, "key");
}

/** A canonical opening and the signers of its two revealed seats. */
export interface Quorum {
  readonly opening: CurveOpening;
  readonly signer0: CurveSigner;
  readonly signer1: CurveSigner;
}

function requireSeatSigner(signer: unknown, key: CurveKey, name: string): CurveSigner {
  if (
    typeof signer !== "object" ||
    signer === null ||
    Array.isArray(signer) ||
    typeof (signer as { readonly signVote?: unknown }).signVote !== "function"
  ) {
    throw new SignerError(`${name} must be a curve signer`);
  }
  const candidate = signer as CurveSigner;
  if (candidate.kind !== key.kind || toHex(candidate.key, `${name}.key`) !== key.key) {
    throw new SignerError(`${name} does not hold the key that the opening reveals at its seat`);
  }
  return candidate;
}

/**
 * Check the two voters of an opening before either is asked to sign.
 *
 * The opening is taken in its canonical form, so its seats are two distinct positions `i0 < i1 < n`. The two keys
 * must not hold the same key material, and `signer0` and `signer1` must hold the keys revealed at `i0` and `i1`.
 * Anything else is refused with `SignerError`, or with `CodecError` for an opening outside the grammar.
 */
export function requireQuorum(opening: unknown, signer0: unknown, signer1: unknown, name: string): Quorum {
  requireRecord(opening, `${name}.opening`);
  const canonical = decodeCurveOpening(encodeCurveOpening(opening as Encodable<CurveOpening>));
  if (!(canonical.i0 < canonical.i1 && canonical.i1 < canonical.n)) {
    throw new SignerError(`${name}.opening must reveal two distinct seats i0 < i1 < n`);
  }
  if (sameKeyMaterial(canonical.key0, canonical.key1)) {
    throw new SignerError(`${name}.opening reveals the same key material at both seats: the account refuses the pair`);
  }
  return {
    opening: canonical,
    signer0: requireSeatSigner(signer0, canonical.key0, `${name}.signer0`),
    signer1: requireSeatSigner(signer1, canonical.key1, `${name}.signer1`),
  };
}

/** True when `sig` is the vote of the key seated at `voterIndex` on a ballot. It never throws. */
export function verifySeatVote(ballot: Ballot, key: CurveKey, voterIndex: number, sig: Encodable<CurveSig>): boolean {
  try {
    const voterSlotHash = curveKeySlotHash(key);
    const signed =
      key.kind === KIND_SECP256K1_EIP712
        ? ballotVoteStructHash(ballot, voterIndex, voterSlotHash)
        : voterSigningHash(ballot, key.kind, voterIndex, voterSlotHash);
    return verifyCurveSig(ballot.account, key, signed, sig);
  } catch {
    return false;
  }
}

/**
 * Ask the signer of one seat for its vote on a ballot and check the answer.
 *
 * A kind 4 signer receives the readable vote request that `requestOf` builds for its seat, after the request has
 * been turned into typed data for the account of the ballot: its domain is that account and carries no `chainId`.
 * The other kinds sign the vote digest and receive no request. A signature that does not verify for the seat is
 * refused with `SignerError`.
 */
export async function signSeat(
  ballot: Ballot,
  signer: CurveSigner,
  key: CurveKey,
  voterIndex: number,
  requestOf: (voterIndex: number, voterSlotHash: Hex32) => Eip712Request,
  name: string,
): Promise<CurveSig> {
  let request: Eip712Request | undefined;
  if (key.kind === KIND_SECP256K1_EIP712) {
    request = requestOf(voterIndex, curveKeySlotHash(key));
    buildEip712TypedData(ballot.account, request);
  }
  const sig = await signer.signVote(ballot, voterIndex, curveKeySlotHash(key), request);
  if (!verifySeatVote(ballot, key, voterIndex, sig)) {
    throw new SignerError(`${name} answered a signature that does not verify for its seat`);
  }
  return sig;
}
