// SPDX-License-Identifier: MIT

/**
 * Signing digests of the account.
 *
 *     structHash = keccak256(abi.encode(TYPEHASH, field, ...))        one 32-byte word per field
 *     d          = keccak256(0x19 || 0x00 || account || structHash)   EIP-191 version 0, bound to the account
 *     typed      = keccak256(0x19 || 0x01 || domainSeparator(account) || structHash)
 *
 * Unsigned integers are big-endian words and addresses are left-padded with twelve zero bytes. The only packed
 * encoding is the `bytes32[4]` member of `GlauxReserveConfigVote`, which EIP-712 encodes as the keccak256 of its
 * four words.
 *
 * What each signer signs:
 *
 *     current voter, kinds 1 to 3        wrap(account, GlauxVote(d, voterIndex, voterSlotHash))
 *                                        d is already wrapped, so the operation is wrapped twice
 *     current voter, kind 4              typed digest of the readable vote struct: no wrap
 *     birth seat or candidate, 1 to 3    d = wrap(account, structHash): one wrap, no vote struct
 *     birth seat or candidate, kind 4    typed digest of GlauxBirth or GlauxConfig: no wrap
 *     PQ key                             d of its family
 *
 * The EIP-712 domain has no `chainId`: the structs that must not travel between networks carry `chainId` as a
 * member. Every function returns exactly what the contracts compute for the same input.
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
  concatBytes,
  hexToBytes,
  toBytes,
  toHex,
  toUint,
  uintToBytes,
  utf8ToBytes,
} from "./bytes.js";
import { type ModuleTriple, assertModuleTriple, moduleConfigSubject, checkPqVector, pqRoot } from "./commitment.js";
import {
  BIRTHPQ_TYPEHASH,
  BIRTH_TYPEHASH,
  CALL_TYPEHASH,
  CF_LEN_MAX,
  CONFIG_TYPEHASH,
  CONFIG_VOTE_TYPEHASH,
  DOMAIN_NAME,
  DOMAIN_NAME_HASH,
  DOMAIN_TYPEHASH,
  DOMAIN_VERSION,
  DOMAIN_VERSION_HASH,
  KIND_P256_RAW,
  KIND_P256_WEBAUTHN,
  KIND_SECP256K1_EIP712,
  KIND_SECP256K1_RAW,
  MESSAGE_TYPEHASH,
  MESSAGE_VOTE_TYPEHASH,
  MIGRA_TYPEHASH,
  OP_SET_MODULE,
  MODULE_CONFIG_VOTE_TYPEHASH,
  OP_ADD,
  OP_INIT_RESERVE,
  OP_REMOVE,
  OP_REPLACE,
  PQCERTKEY_TYPEHASH,
  PQCERT_TYPEHASH,
  PQMODULE_TYPEHASH,
  PQRESERVEKEY_TYPEHASH,
  PQSPEND_TYPEHASH,
  PQ_SLOTS,
  RESERVE_CONFIG_VOTE_TYPEHASH,
  SPEND_TYPEHASH,
  SPEND_VOTE_TYPEHASH,
  UPGRADE_TYPEHASH,
  USEROP_TYPEHASH,
  USEROP_VOTE_TYPEHASH,
  VOTE_TYPEHASH,
  ZERO_WORD,
} from "./constants.js";
import { CodecError, CommitmentError, SignerError } from "./errors.js";

const EIP191_VERSION_0 = Uint8Array.of(0x19, 0x00);
const EIP712_PREFIX = Uint8Array.of(0x19, 0x01);

// ---------------------------------------------------------------------------------------------------------------
// ABI words.
// ---------------------------------------------------------------------------------------------------------------

/** ABI word of a `bytes32`. */
function word(value: BytesLike, name: string): Uint8Array {
  return toBytes(value, name, WORD_LENGTH);
}

/** ABI word of a `uintN`: a value out of range for N bits is refused, not truncated. */
function uintWord(value: UintLike, bits: number, name: string): Uint8Array {
  return uintToBytes(toUint(value, bits, name), WORD_LENGTH, name);
}

/** ABI word of an `address`: twelve zero bytes, then the twenty address bytes. */
function addressWord(value: BytesLike, name: string): Uint8Array {
  const out = new Uint8Array(WORD_LENGTH);
  out.set(toBytes(value, name, ADDRESS_LENGTH), WORD_LENGTH - ADDRESS_LENGTH);
  return out;
}

/** `keccak256(abi.encode(typehash, word, ...))`. */
function structOf(typehash: Hex32, words: readonly Uint8Array[]): Hex32 {
  return bytesToHex(keccak_256(concatBytes(hexToBytes(typehash, "typehash", WORD_LENGTH), ...words)));
}

/** The last two members of every vote struct: `uint8 voterIndex`, `bytes32 voterSlotHash`. */
function voterWords(voterIndex: UintLike, voterSlotHash: BytesLike): Uint8Array[] {
  return [uintWord(voterIndex, 8, "voterIndex"), word(voterSlotHash, "voterSlotHash")];
}

// ---------------------------------------------------------------------------------------------------------------
// The two envelopes.
// ---------------------------------------------------------------------------------------------------------------

/**
 * `keccak256(0x19 || 0x00 || account || structHash)`: the EIP-191 version 0 envelope that binds a struct hash to
 * one account.
 *
 * This is not the personal-message envelope `"\x19Ethereum Signed Message:\n32"`. The account accepts no signature
 * over that envelope, and a wallet method that adds it produces a signature that verifies nowhere.
 */
export function wrap(account: BytesLike, structHash: BytesLike): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(EIP191_VERSION_0, toBytes(account, "account", ADDRESS_LENGTH), word(structHash, "structHash")),
    ),
  );
}

/**
 * The EIP-712 domain separator of an account:
 * `keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Glaux"), keccak256("1"), verifyingContract))`.
 *
 * The domain has no `chainId`.
 */
export function domainSeparator(verifyingContract: BytesLike): Hex32 {
  return structOf(DOMAIN_TYPEHASH, [
    word(DOMAIN_NAME_HASH, "DOMAIN_NAME_HASH"),
    word(DOMAIN_VERSION_HASH, "DOMAIN_VERSION_HASH"),
    addressWord(verifyingContract, "verifyingContract"),
  ]);
}

/**
 * `keccak256(0x19 || 0x01 || domainSeparator(account) || structHash)`: what a kind 4 key signs.
 *
 * `structHash` is the hash of one of the eight readable structs of `buildEip712TypedData`. It is never a digest
 * that hides the operation.
 */
export function eip712TypedDigest(account: BytesLike, structHash: BytesLike): Hex32 {
  const separator = hexToBytes(domainSeparator(account), "domainSeparator", WORD_LENGTH);
  return bytesToHex(keccak_256(concatBytes(EIP712_PREFIX, separator, word(structHash, "structHash"))));
}

// ---------------------------------------------------------------------------------------------------------------
// The vote of a current curve key.
// ---------------------------------------------------------------------------------------------------------------

/** `keccak256(abi.encode(VOTE_TYPEHASH, operationDigest, uint8 voterIndex, voterSlotHash))`. */
export function voteStructHash(operationDigest: BytesLike, voterIndex: UintLike, voterSlotHash: BytesLike): Hex32 {
  return structOf(VOTE_TYPEHASH, [word(operationDigest, "operationDigest"), ...voterWords(voterIndex, voterSlotHash)]);
}

/**
 * The vote of the current key of kinds 1 to 3 at `voterIndex` on an operation:
 * `wrap(account, voteStructHash(operationDigest, voterIndex, voterSlotHash))`.
 *
 * `operationDigest` is the account digest of the operation, itself `wrap(account, structHash)`: the operation is
 * wrapped twice. The vote binds the signature to one seat of the opening, so it cannot be moved to another seat or
 * to another operation. A kind 4 key does not sign this digest: see `voterSigningHash`.
 */
export function voteDigest(
  account: BytesLike,
  operationDigest: BytesLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return wrap(account, voteStructHash(operationDigest, voterIndex, voterSlotHash));
}

/** Throw unless `value` is an object that is neither `null` nor an array. */
function requireRecord(value: unknown, name: string): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new CodecError(`${name} must be an object`);
  }
}

function checkKind(kind: number): number {
  if (
    kind !== KIND_P256_RAW &&
    kind !== KIND_P256_WEBAUTHN &&
    kind !== KIND_SECP256K1_RAW &&
    kind !== KIND_SECP256K1_EIP712
  ) {
    throw new SignerError(`kind must be 1, 2, 3 or 4, got ${String(kind)}`);
  }
  return kind;
}

/**
 * An operation put to the curve quorum, in the two forms its voters sign.
 *
 * `account` is the account the operation belongs to: both forms are bound to it. `digest` is the account digest of
 * the operation: the subject of the `GlauxVote` of kinds 1 to 3. `voteTypehash` and `voteFields` are the readable
 * vote struct of a kind 4 voter without its last two members: the ABI words of the operation fields, to which each
 * voter appends its own `voterIndex` and `voterSlotHash`.
 */
export interface Ballot {
  readonly account: Address;
  readonly digest: Hex32;
  readonly voteTypehash: Hex32;
  readonly voteFields: Hex;
}

function ballotOf(account: BytesLike, digest: Hex32, voteTypehash: Hex32, fields: readonly Uint8Array[]): Ballot {
  return Object.freeze({
    account: toHex(account, "account", ADDRESS_LENGTH),
    digest,
    voteTypehash,
    voteFields: bytesToHex(concatBytes(...fields)),
  });
}

/** Hash of the readable vote struct of the voter at `voterIndex`. */
export function ballotVoteStructHash(ballot: Ballot, voterIndex: UintLike, voterSlotHash: BytesLike): Hex32 {
  requireRecord(ballot, "ballot");
  const fields = toBytes(ballot.voteFields, "ballot.voteFields");
  if (fields.length === 0 || fields.length % WORD_LENGTH !== 0) {
    throw new CodecError("ballot.voteFields must be a positive number of 32-byte words");
  }
  const typehash = toHex(ballot.voteTypehash, "ballot.voteTypehash", WORD_LENGTH);
  return structOf(typehash, [fields, ...voterWords(voterIndex, voterSlotHash)]);
}

/**
 * The 32-byte hash that the current key of `kind` at `voterIndex` signs to vote on a ballot.
 *
 * The account is `ballot.account`. Kinds 1 to 3 sign
 * `voteDigest(ballot.account, ballot.digest, voterIndex, voterSlotHash)`: the wrapped `GlauxVote` of the wrapped
 * operation. Kind 4 signs the typed digest of the readable vote struct, which a wallet derives from the payload of
 * `buildEip712TypedData`. For kind 2 the result is the WebAuthn challenge and not the message the authenticator
 * signs: see `buildWebAuthnClientDataJson`.
 */
export function voterSigningHash(ballot: Ballot, kind: number, voterIndex: UintLike, voterSlotHash: BytesLike): Hex32 {
  requireRecord(ballot, "ballot");
  const account = toHex(ballot.account, "ballot.account", ADDRESS_LENGTH);
  if (checkKind(kind) === KIND_SECP256K1_EIP712) {
    return eip712TypedDigest(account, ballotVoteStructHash(ballot, voterIndex, voterSlotHash));
  }
  return voteDigest(account, toHex(ballot.digest, "ballot.digest", WORD_LENGTH), voterIndex, voterSlotHash);
}

/**
 * The 32-byte hash that a birth seat or a candidate key of `kind` signs as its proof of possession.
 *
 * `structHash` is `birthStructHash(...)` for a birth seat and `configStructHash(...)` for the candidate of REPLACE
 * or ADD. Kinds 1 to 3 sign `wrap(account, structHash)`: one wrap and no vote struct. Kind 4 signs the typed digest
 * of the struct itself. For kind 2 the result is the WebAuthn challenge.
 */
export function proofSigningHash(account: BytesLike, kind: number, structHash: BytesLike): Hex32 {
  if (checkKind(kind) === KIND_SECP256K1_EIP712) {
    return eip712TypedDigest(account, structHash);
  }
  return wrap(account, structHash);
}

// ---------------------------------------------------------------------------------------------------------------
// Calls.
// ---------------------------------------------------------------------------------------------------------------

/** One call of a spend. */
export interface Call {
  readonly to: BytesLike;
  readonly value: UintLike;
  /** Gas the call must receive, a `uint32`. */
  readonly minCallGas: UintLike;
  readonly data: BytesLike;
}

/** `keccak256(abi.encode(CALL_TYPEHASH, to, value, uint32 minCallGas, keccak256(data)))`. */
export function callHash(call: Call): Hex32 {
  requireRecord(call, "call");
  return structOf(CALL_TYPEHASH, [
    addressWord(call.to, "to"),
    uintWord(call.value, 256, "value"),
    uintWord(call.minCallGas, 32, "minCallGas"),
    keccak_256(toBytes(call.data, "data")),
  ]);
}

/** `keccak256(callHash[0] || ... || callHash[count - 1])`, the keccak256 of no bytes for no calls. */
export function callsHash(calls: readonly Call[]): Hex32 {
  if (!Array.isArray(calls)) {
    throw new CodecError("calls must be an array");
  }
  return bytesToHex(keccak_256(concatBytes(...calls.map((call) => hexToBytes(callHash(call), "callHash")))));
}

// ---------------------------------------------------------------------------------------------------------------
// Spend.
// ---------------------------------------------------------------------------------------------------------------

function spendWords(chainId: UintLike, nonce: UintLike, validUntil: UintLike, callsHashValue: BytesLike): Uint8Array[] {
  return [
    uintWord(chainId, 256, "chainId"),
    uintWord(nonce, 64, "nonce"),
    uintWord(validUntil, 40, "validUntil"),
    word(callsHashValue, "callsHash"),
  ];
}

/** `keccak256(abi.encode(SPEND_TYPEHASH, chainId, uint64 nonce, uint40 validUntil, callsHash))`. */
export function spendStructHash(
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
): Hex32 {
  return structOf(SPEND_TYPEHASH, spendWords(chainId, nonce, validUntil, callsHashValue));
}

/** Account digest of a spend: the subject of the votes of kinds 1 to 3. */
export function spendDigest(
  account: BytesLike,
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
): Hex32 {
  return wrap(account, spendStructHash(chainId, nonce, validUntil, callsHashValue));
}

/** Struct hash of `GlauxSpendVote`: the fields of the spend, then the seat of the kind 4 voter. */
export function spendVoteStructHash(
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return structOf(SPEND_VOTE_TYPEHASH, [
    ...spendWords(chainId, nonce, validUntil, callsHashValue),
    ...voterWords(voterIndex, voterSlotHash),
  ]);
}

/** A spend put to the curve quorum. */
export function spendBallot(
  account: BytesLike,
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
): Ballot {
  return ballotOf(
    account,
    spendDigest(account, chainId, nonce, validUntil, callsHashValue),
    SPEND_VOTE_TYPEHASH,
    spendWords(chainId, nonce, validUntil, callsHashValue),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// ERC-4337 user operation.
// ---------------------------------------------------------------------------------------------------------------

function useropWords(userOpHash: BytesLike, validUntil: UintLike): Uint8Array[] {
  return [word(userOpHash, "userOpHash"), uintWord(validUntil, 40, "validUntil")];
}

/** `keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, uint40 validUntil))`. */
export function useropStructHash(userOpHash: BytesLike, validUntil: UintLike): Hex32 {
  return structOf(USEROP_TYPEHASH, useropWords(userOpHash, validUntil));
}

/** Account digest of a user operation: the subject of the votes of kinds 1 to 3. */
export function useropDigest(account: BytesLike, userOpHash: BytesLike, validUntil: UintLike): Hex32 {
  return wrap(account, useropStructHash(userOpHash, validUntil));
}

/** Struct hash of `GlauxUserOpVote`: the fields of the user operation, then the seat of the kind 4 voter. */
export function useropVoteStructHash(
  userOpHash: BytesLike,
  validUntil: UintLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return structOf(USEROP_VOTE_TYPEHASH, [
    ...useropWords(userOpHash, validUntil),
    ...voterWords(voterIndex, voterSlotHash),
  ]);
}

/** A user operation put to the curve quorum. */
export function useropBallot(account: BytesLike, userOpHash: BytesLike, validUntil: UintLike): Ballot {
  return ballotOf(
    account,
    useropDigest(account, userOpHash, validUntil),
    USEROP_VOTE_TYPEHASH,
    useropWords(userOpHash, validUntil),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// ERC-1271 message.
// ---------------------------------------------------------------------------------------------------------------

function messageWords(chainId: UintLike, hash: BytesLike, validUntil: UintLike): Uint8Array[] {
  return [uintWord(chainId, 256, "chainId"), word(hash, "hash"), uintWord(validUntil, 40, "validUntil")];
}

/** `keccak256(abi.encode(MESSAGE_TYPEHASH, chainId, hash, uint40 validUntil))`. */
export function messageStructHash(chainId: UintLike, hash: BytesLike, validUntil: UintLike): Hex32 {
  return structOf(MESSAGE_TYPEHASH, messageWords(chainId, hash, validUntil));
}

/** Account digest of a message: the subject of the votes of kinds 1 to 3. */
export function messageDigest(account: BytesLike, chainId: UintLike, hash: BytesLike, validUntil: UintLike): Hex32 {
  return wrap(account, messageStructHash(chainId, hash, validUntil));
}

/** Struct hash of `GlauxMessageVote`: the fields of the message, then the seat of the kind 4 voter. */
export function messageVoteStructHash(
  chainId: UintLike,
  hash: BytesLike,
  validUntil: UintLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return structOf(MESSAGE_VOTE_TYPEHASH, [
    ...messageWords(chainId, hash, validUntil),
    ...voterWords(voterIndex, voterSlotHash),
  ]);
}

/** A message put to the curve quorum. */
export function messageBallot(account: BytesLike, chainId: UintLike, hash: BytesLike, validUntil: UintLike): Ballot {
  return ballotOf(
    account,
    messageDigest(account, chainId, hash, validUntil),
    MESSAGE_VOTE_TYPEHASH,
    messageWords(chainId, hash, validUntil),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Configuration change.
// ---------------------------------------------------------------------------------------------------------------

function configWords(
  updateNonce: UintLike,
  op: UintLike,
  index: UintLike,
  subject: BytesLike,
  newSalt: BytesLike,
): Uint8Array[] {
  return [
    uintWord(updateNonce, 16, "updateNonce"),
    uintWord(op, 8, "op"),
    uintWord(index, 8, "index"),
    word(subject, "subject"),
    word(newSalt, "newSalt"),
  ];
}

/**
 * `keccak256(abi.encode(CONFIG_TYPEHASH, uint16 updateNonce, uint8 op, uint8 index, subject, newSalt))`.
 *
 * It is also the readable struct that a kind 4 candidate signs as its proof of possession on REPLACE and ADD.
 */
export function configStructHash(
  updateNonce: UintLike,
  op: UintLike,
  index: UintLike,
  subject: BytesLike,
  newSalt: BytesLike,
): Hex32 {
  return structOf(CONFIG_TYPEHASH, configWords(updateNonce, op, index, subject, newSalt));
}

/** Account digest of a configuration change: the subject of the votes of kinds 1 to 3 and of their possession. */
export function configDigest(
  account: BytesLike,
  updateNonce: UintLike,
  op: UintLike,
  index: UintLike,
  subject: BytesLike,
  newSalt: BytesLike,
): Hex32 {
  return wrap(account, configStructHash(updateNonce, op, index, subject, newSalt));
}

/** Struct hash of `GlauxConfigVote` (REPLACE, ADD, REMOVE): the fields of the change, then the seat of the voter. */
export function configVoteStructHash(
  updateNonce: UintLike,
  op: UintLike,
  index: UintLike,
  subject: BytesLike,
  newSalt: BytesLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return structOf(CONFIG_VOTE_TYPEHASH, [
    ...configWords(updateNonce, op, index, subject, newSalt),
    ...voterWords(voterIndex, voterSlotHash),
  ]);
}

function moduleConfigWords(updateNonce: UintLike, triple: ModuleTriple, newSalt: BytesLike): Uint8Array[] {
  assertModuleTriple(triple);
  return [uintWord(updateNonce, 16, "updateNonce"), addressWord(triple.module, "module"),
    word(triple.moduleCodeHash, "moduleCodeHash"), word(triple.initPolicyHash, "initPolicyHash"), word(newSalt, "newSalt")];
}

export function moduleConfigVoteStructHash(updateNonce: UintLike, triple: ModuleTriple, newSalt: BytesLike,
  voterIndex: UintLike, voterSlotHash: BytesLike): Hex32 {
  return structOf(MODULE_CONFIG_VOTE_TYPEHASH, [
    ...moduleConfigWords(updateNonce, triple, newSalt), ...voterWords(voterIndex, voterSlotHash),
  ]);
}

export function moduleConfigBallot(account: BytesLike, updateNonce: UintLike, triple: ModuleTriple, newSalt: BytesLike): Ballot {
  const digest = configDigest(account, updateNonce, OP_SET_MODULE, 0, moduleConfigSubject(triple), newSalt);
  return ballotOf(account, digest, MODULE_CONFIG_VOTE_TYPEHASH, moduleConfigWords(updateNonce, triple, newSalt));
}

function isOp(op: UintLike, ...allowed: readonly number[]): boolean {
  const value = toUint(op, 8, "op");
  return allowed.some((candidate) => value === BigInt(candidate));
}

/** A REPLACE, ADD or REMOVE put to the curve quorum. INIT_RESERVE has its own ballot: `reserveConfigBallot`. */
export function configBallot(
  account: BytesLike,
  updateNonce: UintLike,
  op: UintLike,
  index: UintLike,
  subject: BytesLike,
  newSalt: BytesLike,
): Ballot {
  if (!isOp(op, OP_REPLACE, OP_ADD, OP_REMOVE)) {
    throw new SignerError(
      "a configuration ballot is REPLACE, ADD or REMOVE: INIT_RESERVE is voted with reserveConfigBallot",
    );
  }
  return ballotOf(
    account,
    configDigest(account, updateNonce, op, index, subject, newSalt),
    CONFIG_VOTE_TYPEHASH,
    configWords(updateNonce, op, index, subject, newSalt),
  );
}

/** EIP-712 encoding of a `bytes32[4]`: the keccak256 of its four words, concatenated. */
export function keyIdsHash(keyIds: readonly BytesLike[]): Hex32 {
  if (!Array.isArray(keyIds) || keyIds.length !== PQ_SLOTS) {
    throw new CodecError(`keyIds must be an array of ${PQ_SLOTS} 32-byte words`);
  }
  return bytesToHex(keccak_256(concatBytes(...keyIds.map((id, index) => word(id, `keyIds[${index}]`)))));
}

function reserveConfigWords(
  updateNonce: UintLike,
  oldPqRoot: BytesLike,
  newPqEpoch: UintLike,
  newKeyIds: readonly BytesLike[],
  newSalt: BytesLike,
): Uint8Array[] {
  return [
    uintWord(updateNonce, 16, "updateNonce"),
    word(oldPqRoot, "oldPqRoot"),
    uintWord(newPqEpoch, 32, "newPqEpoch"),
    hexToBytes(keyIdsHash(newKeyIds), "newKeyIds"),
    word(newSalt, "newSalt"),
  ];
}

/**
 * Struct hash of `GlauxReserveConfigVote` (INIT_RESERVE): the reserve that a kind 4 voter installs, then its seat.
 *
 * `oldPqRoot` is the root the account holds before the change. The epoch and the four fingerprints are the new
 * vector itself, so a wallet displays what the root alone would only commit to.
 */
export function reserveConfigVoteStructHash(
  updateNonce: UintLike,
  oldPqRoot: BytesLike,
  newPqEpoch: UintLike,
  newKeyIds: readonly BytesLike[],
  newSalt: BytesLike,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
): Hex32 {
  return structOf(RESERVE_CONFIG_VOTE_TYPEHASH, [
    ...reserveConfigWords(updateNonce, oldPqRoot, newPqEpoch, newKeyIds, newSalt),
    ...voterWords(voterIndex, voterSlotHash),
  ]);
}

/**
 * The rules of the vector that INIT_RESERVE installs: the epoch rule of `checkPqVector`, an epoch of at least 1 and
 * no nonzero fingerprint at two positions.
 *
 * The account installs the epoch that follows the one it holds, which is never 0, and refuses a repeated
 * fingerprint: no vote on a vector outside these rules can be executed.
 */
function checkReserveInitVector(newPqEpoch: UintLike, newKeyIds: readonly BytesLike[]): void {
  checkPqVector(newPqEpoch, newKeyIds);
  if (toUint(newPqEpoch, 32, "newPqEpoch") === 0n) {
    throw new CommitmentError("INIT_RESERVE requires newPqEpoch >= 1");
  }
  const seen = new Set<Hex32>();
  for (let index = 0; index < newKeyIds.length; index++) {
    const id = toHex(newKeyIds[index], `newKeyIds[${index}]`, WORD_LENGTH);
    if (id === ZERO_WORD) {
      continue;
    }
    if (seen.has(id)) {
      throw new CommitmentError("INIT_RESERVE forbids duplicate nonzero PQ keyIds");
    }
    seen.add(id);
  }
}

/**
 * An INIT_RESERVE put to the curve quorum.
 *
 * Kinds 1 to 3 vote on the configuration digest of op 4 and index 0 whose subject is the root of
 * `(newPqEpoch, newKeyIds)`; the reserve proofs bind that same digest. A kind 4 voter signs the vector. The vector
 * must satisfy the epoch rule of `checkPqVector`, have an epoch of at least 1 and hold no nonzero fingerprint
 * twice: the account executes no other vector, so a ballot on it is refused with `CommitmentError`.
 */
export function reserveConfigBallot(
  account: BytesLike,
  updateNonce: UintLike,
  oldPqRoot: BytesLike,
  newPqEpoch: UintLike,
  newKeyIds: readonly BytesLike[],
  newSalt: BytesLike,
): Ballot {
  checkReserveInitVector(newPqEpoch, newKeyIds);
  return ballotOf(
    account,
    configDigest(account, updateNonce, OP_INIT_RESERVE, 0, pqRoot(newPqEpoch, newKeyIds), newSalt),
    RESERVE_CONFIG_VOTE_TYPEHASH,
    reserveConfigWords(updateNonce, oldPqRoot, newPqEpoch, newKeyIds, newSalt),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// PQ families. Each digest is signed by SLH-DSA keys; none has a readable kind 4 form.
// ---------------------------------------------------------------------------------------------------------------

/** `keccak256(abi.encode(PQCERT_TYPEHASH, oldPqRoot, newPqRoot))`. */
export function pqcertStructHash(oldPqRoot: BytesLike, newPqRoot: BytesLike): Hex32 {
  return structOf(PQCERT_TYPEHASH, [word(oldPqRoot, "oldPqRoot"), word(newPqRoot, "newPqRoot")]);
}

/** Digest signed by two PQ keys for a certificate. */
export function pqcertDigest(account: BytesLike, oldPqRoot: BytesLike, newPqRoot: BytesLike): Hex32 {
  return wrap(account, pqcertStructHash(oldPqRoot, newPqRoot));
}

/** `keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldPqRoot, newPqRoot, uint8 index, subject))`. */
export function pqcertkeyStructHash(
  oldPqRoot: BytesLike,
  newPqRoot: BytesLike,
  index: UintLike,
  subject: BytesLike,
): Hex32 {
  return structOf(PQCERTKEY_TYPEHASH, [
    word(oldPqRoot, "oldPqRoot"),
    word(newPqRoot, "newPqRoot"),
    uintWord(index, 8, "index"),
    word(subject, "subject"),
  ]);
}

/** Possession proof of a key that a certificate introduces at `index`: `subject` is its fingerprint. */
export function pqcertkeyDigest(
  account: BytesLike,
  oldPqRoot: BytesLike,
  newPqRoot: BytesLike,
  index: UintLike,
  subject: BytesLike,
): Hex32 {
  return wrap(account, pqcertkeyStructHash(oldPqRoot, newPqRoot, index, subject));
}

/** `keccak256(abi.encode(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash))`. */
export function migraStructHash(pqRootValue: BytesLike, module: BytesLike, moduleCodeHash: BytesLike, initPolicyHash: BytesLike): Hex32 {
  return structOf(MIGRA_TYPEHASH, [
    word(pqRootValue, "pqRoot"),
    addressWord(module, "module"),
    word(moduleCodeHash, "moduleCodeHash"),
    word(initPolicyHash, "initPolicyHash"),
  ]);
}

const LEGACY_MIGRA_TYPEHASH = bytesToHex(keccak_256(utf8ToBytes("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)")));

/** @internal Digest stored in recovery descriptors from before policy-bound migrations. */
export function legacyMigraDigest(account: BytesLike, root: BytesLike, module: BytesLike, codeHash: BytesLike): Hex32 {
  return wrap(account, structOf(LEGACY_MIGRA_TYPEHASH, [
    word(root, "pqRoot"), addressWord(module, "module"), word(codeHash, "moduleCodeHash"),
  ]));
}

/** Digest signed by two PQ keys for MIGRA. */
export function migraDigest(
  account: BytesLike,
  pqRootValue: BytesLike,
  module: BytesLike,
  moduleCodeHash: BytesLike,
  initPolicyHash: BytesLike,
): Hex32 {
  return wrap(account, migraStructHash(pqRootValue, module, moduleCodeHash, initPolicyHash));
}

/** `keccak256(abi.encode(PQSPEND_TYPEHASH, pqRoot, chainId, uint64 nonce, uint40 validUntil, callsHash))`. */
export function pqspendStructHash(
  pqRootValue: BytesLike,
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
): Hex32 {
  return structOf(PQSPEND_TYPEHASH, [
    word(pqRootValue, "pqRoot"),
    ...spendWords(chainId, nonce, validUntil, callsHashValue),
  ]);
}

/** Digest signed by two PQ keys for a PQ spend. `pqRootValue` is the root the account holds. */
export function pqspendDigest(
  account: BytesLike,
  pqRootValue: BytesLike,
  chainId: UintLike,
  nonce: UintLike,
  validUntil: UintLike,
  callsHashValue: BytesLike,
): Hex32 {
  return wrap(account, pqspendStructHash(pqRootValue, chainId, nonce, validUntil, callsHashValue));
}

/** Chain-independent authorization signed by the PQ reserve for a core upgrade of `account`. */
export function upgradeDigestFor(
  account: BytesLike,
  target: BytesLike,
  codeHash: BytesLike,
  epoch: UintLike,
  expiry: UintLike,
  pqRootValue: BytesLike,
): Hex32 {
  const structHash = structOf(UPGRADE_TYPEHASH, [
    addressWord(target, "target"),
    word(codeHash, "codeHash"),
    uintWord(epoch, 32, "epoch"),
    uintWord(expiry, 40, "expiry"),
    word(pqRootValue, "pqRoot"),
    word(ZERO_WORD, "curveConfig"),
  ]);
  return wrap(account, structHash);
}

/** Chain-independent core upgrade digest. The account address is explicit in the SDK. */
export const upgradeDigest = upgradeDigestFor;

/** `keccak256(abi.encode(PQMODULE_TYPEHASH, pqRoot, uint32 moduleEpoch, module, moduleCodeHash, initPolicyHash))`. */
export function pqmoduleStructHash(
  pqRootValue: BytesLike,
  moduleEpoch: UintLike,
  module: BytesLike,
  moduleCodeHash: BytesLike,
  initPolicyHash: BytesLike,
): Hex32 {
  return structOf(PQMODULE_TYPEHASH, [
    word(pqRootValue, "pqRoot"),
    uintWord(moduleEpoch, 32, "moduleEpoch"),
    addressWord(module, "module"),
    word(moduleCodeHash, "moduleCodeHash"),
    word(initPolicyHash, "initPolicyHash"),
  ]);
}

/** Digest signed by two PQ keys for a module change. */
export function pqmoduleDigest(
  account: BytesLike,
  pqRootValue: BytesLike,
  moduleEpoch: UintLike,
  module: BytesLike,
  moduleCodeHash: BytesLike,
  initPolicyHash: BytesLike,
): Hex32 {
  return wrap(account, pqmoduleStructHash(pqRootValue, moduleEpoch, module, moduleCodeHash, initPolicyHash));
}

/** `keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot, newPqRoot, uint8 index, keyId))`. */
export function pqreservekeyStructHash(
  configDigestValue: BytesLike,
  oldPqRoot: BytesLike,
  newPqRoot: BytesLike,
  index: UintLike,
  keyIdValue: BytesLike,
): Hex32 {
  return structOf(PQRESERVEKEY_TYPEHASH, [
    word(configDigestValue, "configDigest"),
    word(oldPqRoot, "oldPqRoot"),
    word(newPqRoot, "newPqRoot"),
    uintWord(index, 8, "index"),
    word(keyIdValue, "keyId"),
  ]);
}

/**
 * Possession proof of the reserve key that INIT_RESERVE installs at `index`.
 *
 * `configDigestValue` is the complete configuration digest of the change, already wrapped: the digest that its
 * curve voters vote on.
 */
export function pqreservekeyDigest(
  account: BytesLike,
  configDigestValue: BytesLike,
  oldPqRoot: BytesLike,
  newPqRoot: BytesLike,
  index: UintLike,
  keyIdValue: BytesLike,
): Hex32 {
  return wrap(account, pqreservekeyStructHash(configDigestValue, oldPqRoot, newPqRoot, index, keyIdValue));
}

// ---------------------------------------------------------------------------------------------------------------
// Birth.
// ---------------------------------------------------------------------------------------------------------------

/**
 * `keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, subject))`: no chain id and no expiry.
 *
 * It is also the readable struct that a kind 4 birth seat signs.
 */
export function birthStructHash(c: BytesLike, index: UintLike, subject: BytesLike): Hex32 {
  return structOf(BIRTH_TYPEHASH, [word(c, "c"), uintWord(index, 8, "index"), word(subject, "subject")]);
}

/** Digest that the birth seat of kinds 1 to 3 at `index` signs: one wrap, no vote struct. */
export function birthDigest(account: BytesLike, c: BytesLike, index: UintLike, subject: BytesLike): Hex32 {
  return wrap(account, birthStructHash(c, index, subject));
}

/** `keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, uint8 index, subject))`: `subject` is the fingerprint of the key. */
export function birthpqStructHash(c: BytesLike, index: UintLike, subject: BytesLike): Hex32 {
  return structOf(BIRTHPQ_TYPEHASH, [word(c, "c"), uintWord(index, 8, "index"), word(subject, "subject")]);
}

/** Possession proof of the reserve key at `index` of the birth configuration. */
export function birthpqDigest(account: BytesLike, c: BytesLike, index: UintLike, subject: BytesLike): Hex32 {
  return wrap(account, birthpqStructHash(c, index, subject));
}

// ---------------------------------------------------------------------------------------------------------------
// Readable EIP-712 typed data of kind 4.
// ---------------------------------------------------------------------------------------------------------------

/** One member of an EIP-712 struct type. */
export interface Eip712Field {
  readonly name: string;
  readonly type: string;
}

/** The EIP-712 domain of an account. It has no `chainId`. */
export interface Eip712Domain {
  readonly name: typeof DOMAIN_NAME;
  readonly version: typeof DOMAIN_VERSION;
  readonly verifyingContract: Address;
}

/** Fields of `GlauxBirth`: what a kind 4 birth seat signs. */
export interface BirthMessage {
  /** The birth commitment `c`. */
  readonly config: BytesLike;
  readonly index: UintLike;
  /** The slot hash of the seat. */
  readonly subject: BytesLike;
}

/** Fields of `GlauxConfig`: what the kind 4 candidate of REPLACE or ADD signs. */
export interface ConfigMessage {
  readonly updateNonce: UintLike;
  readonly op: UintLike;
  readonly index: UintLike;
  readonly subject: BytesLike;
  readonly newSalt: BytesLike;
}

/** The seat of a voter: the last two members of every vote struct. */
export interface VoterSeat {
  readonly voterIndex: UintLike;
  readonly voterSlotHash: BytesLike;
}

/** Fields of `GlauxConfigVote`: the vote of a kind 4 key on REPLACE, ADD or REMOVE. */
export interface ConfigVoteMessage extends ConfigMessage, VoterSeat {}

/** Fields signed by a kind 4 voter for SET_MODULE. */
export interface ModuleConfigVoteMessage extends ModuleTriple, VoterSeat {
  readonly updateNonce: UintLike;
  readonly newSalt: BytesLike;
}

/** Fields of the readable INIT_RESERVE vote. */
export interface ReserveConfigVoteMessage extends VoterSeat {
  readonly updateNonce: UintLike;
  readonly oldPqRoot: BytesLike;
  readonly newPqEpoch: UintLike;
  readonly newKeyIds: readonly BytesLike[];
  readonly newSalt: BytesLike;
}

/** Fields of `GlauxSpendVote`: the vote of a kind 4 key on a spend. */
export interface SpendVoteMessage extends VoterSeat {
  readonly chainId: UintLike;
  readonly nonce: UintLike;
  readonly validUntil: UintLike;
  readonly callsHash: BytesLike;
}

/** Fields of `GlauxUserOpVote`: the vote of a kind 4 key on a user operation. */
export interface UserOpVoteMessage extends VoterSeat {
  readonly userOpHash: BytesLike;
  readonly validUntil: UintLike;
}

/** Fields of `GlauxMessageVote`: the vote of a kind 4 key on a message. */
export interface MessageVoteMessage extends VoterSeat {
  readonly chainId: UintLike;
  readonly hash: BytesLike;
  readonly validUntil: UintLike;
}

/** One of the eight readable structs that a kind 4 key signs. */
export type Eip712Request =
  | { readonly primaryType: "GlauxBirth"; readonly message: BirthMessage }
  | { readonly primaryType: "GlauxConfig"; readonly message: ConfigMessage }
  | { readonly primaryType: "GlauxConfigVote"; readonly message: ConfigVoteMessage }
  | { readonly primaryType: "GlauxModuleConfigVote"; readonly message: ModuleConfigVoteMessage }
  | { readonly primaryType: "GlauxReserveConfigVote"; readonly message: ReserveConfigVoteMessage }
  | { readonly primaryType: "GlauxSpendVote"; readonly message: SpendVoteMessage }
  | { readonly primaryType: "GlauxUserOpVote"; readonly message: UserOpVoteMessage }
  | { readonly primaryType: "GlauxMessageVote"; readonly message: MessageVoteMessage };

/** Name of one of the eight readable structs. */
export type Eip712PrimaryType = Eip712Request["primaryType"];

/** A member value in the JSON form wallets accept: hex text for bytes, decimal text for integers. */
export type Eip712Value = string | readonly string[];

/** The payload of `eth_signTypedData_v4` for one readable struct. */
export interface Eip712TypedData<P extends Eip712PrimaryType = Eip712PrimaryType> {
  readonly domain: Eip712Domain;
  readonly types: Readonly<Record<string, readonly Eip712Field[]>>;
  readonly primaryType: P;
  readonly message: Readonly<Record<string, Eip712Value>>;
}

function fieldsOf(members: string): readonly Eip712Field[] {
  return Object.freeze(
    members.split(",").map((entry) => {
      const [type, name] = entry.split(" ");
      return Object.freeze({ name: name as string, type: type as string });
    }),
  );
}

/** Members of the EIP-712 domain type, in order. */
export const EIP712_DOMAIN_FIELDS: readonly Eip712Field[] = fieldsOf(
  "string name,string version,address verifyingContract",
);

const VOTER_MEMBERS = "uint8 voterIndex,bytes32 voterSlotHash";
const CONFIG_MEMBERS = "uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt";

/** Members of the eight readable struct types, in order. Each list hashes to the typehash of its struct. */
export const EIP712_TYPES: Readonly<Record<Eip712PrimaryType, readonly Eip712Field[]>> = Object.freeze({
  GlauxBirth: fieldsOf("bytes32 config,uint8 index,bytes32 subject"),
  GlauxConfig: fieldsOf(CONFIG_MEMBERS),
  GlauxModuleConfigVote: fieldsOf(`uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,${VOTER_MEMBERS}`),
  GlauxConfigVote: fieldsOf(`${CONFIG_MEMBERS},${VOTER_MEMBERS}`),
  GlauxReserveConfigVote: fieldsOf(
    `uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,${VOTER_MEMBERS}`,
  ),
  GlauxSpendVote: fieldsOf(`uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,${VOTER_MEMBERS}`),
  GlauxUserOpVote: fieldsOf(`bytes32 userOpHash,uint40 validUntil,${VOTER_MEMBERS}`),
  GlauxMessageVote: fieldsOf(`uint256 chainId,bytes32 hash,uint40 validUntil,${VOTER_MEMBERS}`),
});

const RETIRED_PRIMARY_TYPE = "GlauxAuthorize";
const UINT_TYPE_PATTERN = /^uint([0-9]+)$/;
const KEY_IDS_TYPE = `bytes32[${PQ_SLOTS}]`;

/** Refuse a request that no kind 4 key may sign. */
function checkRequest(request: Eip712Request): void {
  const candidate = request as { readonly primaryType?: unknown; readonly message?: unknown } | null | undefined;
  const primaryType = candidate?.primaryType;
  if (primaryType === RETIRED_PRIMARY_TYPE) {
    throw new SignerError(
      "GlauxAuthorize(bytes32 digest) is retired: a kind 4 key signs a readable struct, never an opaque digest",
    );
  }
  if (typeof primaryType !== "string" || !Object.hasOwn(EIP712_TYPES, primaryType)) {
    throw new SignerError(`not a readable struct of the account: ${String(primaryType)}`);
  }
  const message = candidate?.message;
  if (typeof message !== "object" || message === null) {
    throw new SignerError("message must be an object");
  }
  switch (request.primaryType) {
    case "GlauxConfig":
      if (!isOp(request.message.op, OP_REPLACE, OP_ADD)) {
        throw new SignerError("GlauxConfig is signed by the candidate key of REPLACE or ADD only");
      }
      break;
    case "GlauxConfigVote":
      if (!isOp(request.message.op, OP_REPLACE, OP_ADD, OP_REMOVE)) {
        throw new SignerError(
          "GlauxConfigVote is REPLACE, ADD or REMOVE: INIT_RESERVE is voted with GlauxReserveConfigVote",
        );
      }
      break;
    case "GlauxModuleConfigVote":
      assertModuleTriple(request.message);
      break;
    case "GlauxReserveConfigVote":
      checkReserveInitVector(request.message.newPqEpoch, request.message.newKeyIds);
      break;
    default:
      break;
  }
}

/**
 * The struct hash of a readable struct, computed as the contracts compute it.
 *
 * It refuses what `buildEip712TypedData` refuses.
 */
export function eip712StructHash(request: Eip712Request): Hex32 {
  checkRequest(request);
  switch (request.primaryType) {
    case "GlauxBirth": {
      const m = request.message;
      return birthStructHash(m.config, m.index, m.subject);
    }
    case "GlauxConfig": {
      const m = request.message;
      return configStructHash(m.updateNonce, m.op, m.index, m.subject, m.newSalt);
    }
    case "GlauxConfigVote": {
      const m = request.message;
      return configVoteStructHash(m.updateNonce, m.op, m.index, m.subject, m.newSalt, m.voterIndex, m.voterSlotHash);
    }
    case "GlauxModuleConfigVote": {
      const m = request.message;
      return moduleConfigVoteStructHash(m.updateNonce, m, m.newSalt, m.voterIndex, m.voterSlotHash);
    }
    case "GlauxReserveConfigVote": {
      const m = request.message;
      return reserveConfigVoteStructHash(
        m.updateNonce,
        m.oldPqRoot,
        m.newPqEpoch,
        m.newKeyIds,
        m.newSalt,
        m.voterIndex,
        m.voterSlotHash,
      );
    }
    case "GlauxSpendVote": {
      const m = request.message;
      return spendVoteStructHash(m.chainId, m.nonce, m.validUntil, m.callsHash, m.voterIndex, m.voterSlotHash);
    }
    case "GlauxUserOpVote": {
      const m = request.message;
      return useropVoteStructHash(m.userOpHash, m.validUntil, m.voterIndex, m.voterSlotHash);
    }
    case "GlauxMessageVote": {
      const m = request.message;
      return messageVoteStructHash(m.chainId, m.hash, m.validUntil, m.voterIndex, m.voterSlotHash);
    }
    default:
      throw new SignerError("not a readable struct of the account");
  }
}

/** The digest a kind 4 key signs for a readable struct: `eip712TypedDigest(account, eip712StructHash(request))`. */
export function eip712SigningDigest(account: BytesLike, request: Eip712Request): Hex32 {
  return eip712TypedDigest(account, eip712StructHash(request));
}

function memberValue(type: string, value: unknown, name: string): Eip712Value {
  if (type === "address") return toHex(value, name, ADDRESS_LENGTH);
  if (type === "bytes32") {
    return toHex(value, name, WORD_LENGTH);
  }
  if (type === KEY_IDS_TYPE) {
    if (!Array.isArray(value) || value.length !== PQ_SLOTS) {
      throw new CodecError(`${name} must be an array of ${PQ_SLOTS} 32-byte words`);
    }
    return Object.freeze(value.map((item: unknown, index) => toHex(item, `${name}[${index}]`, WORD_LENGTH)));
  }
  const bits = UINT_TYPE_PATTERN.exec(type)?.[1];
  if (bits !== undefined) {
    return toUint(value, Number(bits), name).toString(10);
  }
  throw new SignerError(`unsupported member type ${type}`);
}

/**
 * Build the `eth_signTypedData_v4` payload of one of the eight readable structs of kind 4.
 *
 * The domain is `{ name: "Glaux", version: "1", verifyingContract: account }`, with no `chainId`. Byte members are
 * lowercase hex text and integer members are decimal text. A wallet that signs the payload signs
 * `eip712SigningDigest(account, request)`.
 *
 * Refused with `SignerError`: the retired `GlauxAuthorize(bytes32 digest)` envelope, any other struct name,
 * `GlauxConfig` outside REPLACE and ADD, and `GlauxConfigVote` for INIT_RESERVE. A `GlauxReserveConfigVote` whose
 * vector breaks the epoch rule, has epoch 0 or repeats a nonzero fingerprint is refused with `CommitmentError`.
 */
export function buildEip712TypedData<R extends Eip712Request>(
  account: BytesLike,
  request: R,
): Eip712TypedData<R["primaryType"]> {
  const verifyingContract = toHex(account, "account", ADDRESS_LENGTH);
  checkRequest(request);
  const primaryType: R["primaryType"] = request.primaryType;
  const fields: readonly Eip712Field[] = EIP712_TYPES[primaryType];
  const source = request.message as unknown as Readonly<Record<string, unknown>>;
  const message: Record<string, Eip712Value> = {};
  for (const field of fields) {
    message[field.name] = memberValue(field.type, source[field.name], field.name);
  }
  const types: Record<string, readonly Eip712Field[]> = { EIP712Domain: EIP712_DOMAIN_FIELDS };
  types[primaryType] = fields;
  return Object.freeze({
    domain: Object.freeze({ name: DOMAIN_NAME, version: DOMAIN_VERSION, verifyingContract }),
    types: Object.freeze(types),
    primaryType,
    message: Object.freeze(message),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// WebAuthn (kind 2).
// ---------------------------------------------------------------------------------------------------------------

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';
const CLIENT_DATA_SEPARATOR = '",';
const CLIENT_DATA_SUFFIX = "}";

/**
 * The WebAuthn challenge of a digest: its 32 bytes as exactly 43 base64url characters, with no padding.
 *
 * The digest is the hash a kind 2 key is asked to sign: `voterSigningHash` or `proofSigningHash`.
 */
export function webAuthnChallengeBase64Url(digest: BytesLike): string {
  const bytes = toBytes(digest, "digest", WORD_LENGTH);
  let out = "";
  for (let index = 0; index < 30; index += 3) {
    const chunk =
      ((bytes[index] as number) << 16) | ((bytes[index + 1] as number) << 8) | (bytes[index + 2] as number);
    out +=
      BASE64URL_ALPHABET.charAt(chunk >> 18) +
      BASE64URL_ALPHABET.charAt((chunk >> 12) & 63) +
      BASE64URL_ALPHABET.charAt((chunk >> 6) & 63) +
      BASE64URL_ALPHABET.charAt(chunk & 63);
  }
  const tail = ((bytes[30] as number) << 8) | (bytes[31] as number);
  out +=
    BASE64URL_ALPHABET.charAt(tail >> 10) +
    BASE64URL_ALPHABET.charAt((tail >> 4) & 63) +
    BASE64URL_ALPHABET.charAt((tail << 2) & 63);
  return out;
}

/**
 * The clientDataJSON that the account reconstructs for a kind 2 signature:
 *
 *     {"type":"webauthn.get","challenge":"<43 characters>",<fields>}
 *
 * `fields` are the bytes that follow the challenge member in the clientDataJSON the authenticator produced, without
 * the leading comma and the closing brace, at most 1966 bytes. They are opaque: the account copies them and checks
 * nothing inside. The authenticator signs `sha256(authenticatorData || sha256(clientDataJSON))`, so a signature
 * verifies only when the authenticator serialized exactly these bytes.
 */
export function buildWebAuthnClientDataJson(digest: BytesLike, fields: BytesLike): Uint8Array {
  const challenge = webAuthnChallengeBase64Url(digest);
  const opaque = toBytes(fields, "fields");
  if (opaque.length > CF_LEN_MAX) {
    throw new CodecError(`fields must be at most ${CF_LEN_MAX} bytes, got ${opaque.length}`);
  }
  return concatBytes(
    utf8ToBytes(CLIENT_DATA_PREFIX + challenge + CLIENT_DATA_SEPARATOR),
    opaque,
    utf8ToBytes(CLIENT_DATA_SUFFIX),
  );
}
