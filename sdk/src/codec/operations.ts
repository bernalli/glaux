// SPDX-License-Identifier: MIT

/**
 * Operations of the account, built from the elements of `primitives.ts`.
 *
 *     BirthSegment    HashOpening || (CurveKey || CurveSig) x n || one PqSig per nonzero keyId, ascending, no count
 *     Entry calldata  c(32) || birthLen(2) || BirthSegment(birthLen) || accountCallData
 *     Initialize      SEL_INIT || BirthSegment                    no length field: the segment ends the calldata
 *     PublishConfig   SEL_PUBLISH || HashOpening
 *     UpdateBlock    CurveOpening || CurveSig || CurveSig || op(1) || index(1) || pqRoot(32) || oldSalt(32)
 *                     || newSalt(32) || tail
 *                       REPLACE (1), ADD (2)    tail = CurveKey || CurveSig
 *                       REMOVE (3)              tail is empty
 *                       INIT_RESERVE (4)        index = 0, tail = PqOpening(132) || newKeyId(32) x 4 || proof list
 *     Spend           SEL_SPEND || validUntil(5) || CurveOpening || CurveSig || CurveSig || Calls
 *     UpdateAndSpend  SEL_UPDATE_SPEND || k(1), 1 to 255 || UpdateBlock x k || the body of a Spend
 *     Config          SEL_CONFIG || UpdateBlock
 *     Execute4337     SEL_EXEC4337 || expectedConfig(32) || expectedUpdateNonce(2) || Calls
 *     UserOpSig       validUntil(5) || CurveOpening || CurveSig || CurveSig || optional BirthSegment
 *     Erc1271Sig      validUntil(5) || CurveOpening || CurveSig || CurveSig
 *     Certificate     HashOpening or PqOpening || newKeyId(32) x 4 || PqPair || proof list
 *     PqCert          SEL_PQ_CERT || k(1), 1 to 4 || Certificate x k
 *     Migra           SEL_MIGRA || k(1), 0 to 4 || Certificate x k || PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32)
 *                     || PqPair
 *     PqSpend         SEL_PQ_SPEND || validUntil(5) || PqOpening || PqPair || Calls
 *     PqSetModule     SEL_PQ_MODULE || PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair       15,998 bytes
 *     Upgrade         SEL_UPGRADE || 0(1) || epoch(4) || expiry(5) || target(20) || codeHash(32) || PqOpening || PqPair
 *     SchemeCall      SEL_UPGRADE || 1(1) || nonempty scheme calldata
 *
 * Every decoder requires its input to be consumed exactly: a byte more or less is a `CodecError`. The only segment
 * that is followed by other bytes is the birth segment of the entry calldata, which is bounded by its own length.
 * The signature of a slot is read with the kind of its key, and an encoder refuses a signature of another kind.
 *
 * The checks are those of the grammar. What needs the account state stays with the account: the commitment, the
 * nonces, expiry, the index rule of REPLACE, ADD and REMOVE, and every signature.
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
  toBytes,
  utf8ToBytes,
} from "../bytes.js";
import {
  ZERO_WORD,
  OP_SET_MODULE,
  OP_ADD,
  OP_INIT_RESERVE,
  OP_REMOVE,
  OP_REPLACE,
  PQ_SLOTS,
  SEL_CONFIG,
  SEL_EXEC4337,
  SEL_INIT,
  SEL_MIGRA,
  SEL_PQ_CERT,
  SEL_PQ_MODULE,
  SEL_PQ_SPEND,
  SEL_PUBLISH,
  SEL_SPEND,
  SEL_UPDATE_SPEND,
  SEL_UPGRADE,
} from "../constants.js";
import { assertPqBirthKeyIds, assertModuleTriple, computePqBirthCommitment, keyId } from "../commitment.js";
import { CodecError } from "../errors.js";
import { ByteReader, ByteWriter } from "./cursor.js";
import {
  type CurveKey,
  type CurveOpening,
  type CurveSig,
  type DecodedCall,
  type Encodable,
  type HashOpening,
  hashOpeningCommitment,
  type PqOpening,
  type PqPair,
  type PqSig,
  PQ_OPENING_LEN,
  PQ_PAIR_LEN,
  SELECTOR_LENGTH,
  VALID_UNTIL_LENGTH,
  decodeExact,
  encodeWith,
  forbidFields,
  newKeyMask,
  nonzeroMask,
  readCalls,
  readCurveKey,
  readCurveOpening,
  readCurveSig,
  readHashOpening,
  readPqOpening,
  readPqPair,
  readPqProofs,
  readWords,
  requireArray,
  requireObject,
  reserveMask,
  smallUint,
  wordList,
  writeCalls,
  writeCurveKey,
  writeCurveOpening,
  writeCurveSig,
  writeHashOpening,
  writePqOpening,
  writePqPair,
  writePqProofs,
  writeWords,
} from "./primitives.js";

// ---------------------------------------------------------------------------------------------------------------
// Lengths, bounds and selectors.
// ---------------------------------------------------------------------------------------------------------------

/** Length of the head of the entry calldata: `c(32) || birthLen(2)`. */
export const ENTRY_HEAD_LEN = 34;
/** Maximum length of a birth segment: its length field is two bytes wide. */
export const BIRTH_LEN_MAX = 0xffff;
/** Maximum number of update blocks of an `UpdateAndSpend`. */
export const UPDATE_BLOCKS_MAX = 255;
/** Maximum number of certificates of a `PqCert` or a `Migra`. */
export const CERTIFICATES_MAX = 4;
/** Offset of the calls in the calldata of a `PqSpend`: 15,919. */
export const PQ_CALLS_AT = SELECTOR_LENGTH + VALID_UNTIL_LENGTH + PQ_OPENING_LEN + PQ_PAIR_LEN;
/** Exact length of the calldata of a `PqSetModule`: 15,998. */
export const PQ_SET_MODULE_LEN = SELECTOR_LENGTH + PQ_OPENING_LEN + ADDRESS_LENGTH + 2 * WORD_LENGTH + PQ_PAIR_LEN;
/** Exact length of a tag-0 core upgrade, including the selector and tag. */
export const UPGRADE_LEN =
  SELECTOR_LENGTH + 1 + 4 + VALID_UNTIL_LENGTH + ADDRESS_LENGTH + WORD_LENGTH + PQ_OPENING_LEN + PQ_PAIR_LEN;

/**
 * The retired selector `bytes4(keccak256("glaux.execute4337"))`.
 *
 * The account does not serve it: `SEL_EXEC4337` is `bytes4(keccak256("glaux.execute4337WithCallGas"))`. The decoder
 * of `Execute4337` names it in its refusal, so calldata built for the retired form is not mistaken for a foreign
 * operation.
 */
export const OBSOLETE_SEL_EXEC4337: Hex = bytesToHex(keccak_256(utf8ToBytes("glaux.execute4337")).subarray(0, 4));

/** Message of the `CodecError` thrown for calldata that starts with `OBSOLETE_SEL_EXEC4337`. */
export const OBSOLETE_SELECTOR_EXECUTE4337 = "OBSOLETE_SELECTOR_EXECUTE4337";

// ---------------------------------------------------------------------------------------------------------------
// Shared helpers.
// ---------------------------------------------------------------------------------------------------------------

function operationWriter(selector: Hex): ByteWriter {
  return new ByteWriter().bytes(selector, "selector", SELECTOR_LENGTH);
}

function operationReader(data: BytesLike, selector: Hex, name: string): ByteReader {
  const reader = new ByteReader(data, name);
  const found = reader.hex(SELECTOR_LENGTH, `${name}.selector`);
  if (found !== selector) {
    throw new CodecError(`${name}.selector must be ${selector}, got ${found}`);
  }
  return reader;
}

function requireCount(count: number, low: number, high: number, name: string): number {
  if (count < low || count > high) {
    throw new CodecError(`${name} must be ${low} to ${high}, got ${count}`);
  }
  return count;
}

// ---------------------------------------------------------------------------------------------------------------
// The curve quorum: an opening and the signatures of its two voters.
// ---------------------------------------------------------------------------------------------------------------

/** `CurveOpening || CurveSig || CurveSig`: an opening, then the signatures of the voters at `i0` and `i1`. */
export interface CurveQuorum {
  readonly opening: CurveOpening;
  /** Signature of `opening.key0`, of its kind. */
  readonly sig0: CurveSig;
  /** Signature of `opening.key1`, of its kind. */
  readonly sig1: CurveSig;
}

/** `validUntil(5) || CurveOpening || CurveSig || CurveSig`: a curve quorum with its expiry. */
export interface CurveAuthorization extends CurveQuorum {
  /** Expiry in seconds, a `uint40`. Zero is grammatical and the account refuses it. */
  readonly validUntil: bigint;
}

/** Write the signature of the slot that holds `key`, named `keyName`, and refuse a signature of another kind. */
function writeSlotSig(
  writer: ByteWriter,
  sig: Encodable<CurveSig>,
  key: Encodable<CurveKey>,
  name: string,
  keyName: string,
): void {
  requireObject(sig, name);
  const sigKind = smallUint(sig.kind, 8, `${name}.kind`);
  const keyKind = smallUint(key.kind, 8, `${keyName}.kind`);
  if (sigKind !== keyKind) {
    throw new CodecError(`${name}.kind is ${sigKind}, the kind of its key is ${keyKind}`);
  }
  writeCurveSig(writer, sig, name);
}

function writeQuorum(writer: ByteWriter, quorum: Encodable<CurveQuorum>, name: string): void {
  writeCurveOpening(writer, quorum.opening, `${name}.opening`);
  writeSlotSig(writer, quorum.sig0, quorum.opening.key0, `${name}.sig0`, `${name}.opening.key0`);
  writeSlotSig(writer, quorum.sig1, quorum.opening.key1, `${name}.sig1`, `${name}.opening.key1`);
}

function readQuorum(reader: ByteReader, name: string): CurveQuorum {
  const opening = readCurveOpening(reader, `${name}.opening`);
  const sig0 = readCurveSig(reader, opening.key0.kind, `${name}.sig0`);
  const sig1 = readCurveSig(reader, opening.key1.kind, `${name}.sig1`);
  return { opening, sig0, sig1 };
}

function writeAuthorization(writer: ByteWriter, authorization: Encodable<CurveAuthorization>, name: string): void {
  requireObject(authorization, name);
  writer.uint40(authorization.validUntil, `${name}.validUntil`);
  writeQuorum(writer, authorization, name);
}

function readAuthorization(reader: ByteReader, name: string): CurveAuthorization {
  const validUntil = reader.uint40(`${name}.validUntil`);
  const quorum = readQuorum(reader, name);
  return { validUntil, opening: quorum.opening, sig0: quorum.sig0, sig1: quorum.sig1 };
}

// ---------------------------------------------------------------------------------------------------------------
// BirthSegment.
// ---------------------------------------------------------------------------------------------------------------

/** One curve slot of a birth: its key and the signature of that key over the birth of the account. */
export interface BirthCurveProof {
  readonly key: CurveKey;
  readonly sig: CurveSig;
}

/**
 * The birth of an account: its whole configuration and one proof of possession per key.
 *
 * `curveProofs` has one entry per slot, in slot order. `pqProofs` has one entry per nonzero fingerprint of
 * `opening.keyIds`, in increasing position, each with the index of its position. The proof list has no count.
 */
export interface PqBirthOpening extends HashOpening {
  readonly n: 0;
  readonly initialModule: Address;
  readonly initialModuleCodeHash: Hex32;
  readonly initPolicyHash: Hex32;
}

export interface BirthSegment {
  readonly opening: HashOpening | PqBirthOpening;
  readonly curveProofs: readonly BirthCurveProof[];
  readonly pqProofs: readonly PqSig[];
}

export interface PqBirthSegment extends BirthSegment {
  readonly opening: PqBirthOpening;
}

export function birthCommitment(segment: Encodable<BirthSegment>): Hex32 {
  return "initialModule" in segment.opening
    ? computePqBirthCommitment(segment.opening)
    : hashOpeningCommitment(segment.opening);
}

function checkPqBirth(opening: Encodable<PqBirthOpening>, proofs: readonly Encodable<PqSig>[]): void {
  requireArray(opening.slotHashes, "slotHashes");
  if (opening.n !== 0 || smallUint(opening.pqEpoch, 32, "pqEpoch") !== 1 ||
      bytesToHex(toBytes(opening.salt, "salt", WORD_LENGTH)) !== ZERO_WORD || opening.slotHashes.length !== 0) {
    throw new CodecError("PQ birth requires zero classical slots, epoch one and zero salt");
  }
  assertPqBirthKeyIds(opening.keyIds);
  requireArray(proofs, "pqProofs");
  for (const proof of proofs) {
    requireObject(proof, "proof");
    const index = smallUint(proof.index, 8, "proof.index");
    const id = opening.keyIds[index];
    if (id === undefined || keyId(proof.pk) !== bytesToHex(toBytes(id, "keyId"))) {
      throw new CodecError(`PQ birth proof at index ${index} has a different key fingerprint`);
    }
  }
}

export function encodePqBirthSegment(segment: Encodable<PqBirthSegment>): Uint8Array {
  if (!("initialModule" in segment.opening)) throw new CodecError("missing PQ birth module triple");
  return encodeBirthSegment(segment);
}

export function writeBirthSegment(writer: ByteWriter, segment: Encodable<BirthSegment>, name = "birth"): void {
  requireObject(segment, name);
  const opening = requireObject(segment.opening, `${name}.opening`);
  if ("initialModule" in opening) {
    checkPqBirth(opening, segment.pqProofs);
    writer.uint8(0);
    writePqOpening(writer, { pqEpoch: opening.pqEpoch, keyIds: opening.keyIds }, name);
    writer.hex32(opening.salt);
    writeTriple(writer, { module: opening.initialModule, moduleCodeHash: opening.initialModuleCodeHash,
      initPolicyHash: opening.initPolicyHash }, name);
  } else {
    forbidFields(opening, ["initialModuleCodeHash", "initPolicyHash"], name, "a hybrid birth");
    writeHashOpening(writer, opening, `${name}.opening`);
  }
  const n = smallUint(opening.n, 8, `${name}.opening.n`);
  requireArray(segment.curveProofs, `${name}.curveProofs`);
  if (segment.curveProofs.length !== n) {
    throw new CodecError(`${name}.curveProofs must have ${n} entries, got ${segment.curveProofs.length}`);
  }
  segment.curveProofs.forEach((proof, position) => {
    const prefix = `${name}.curveProofs[${position}]`;
    requireObject(proof, prefix);
    writeCurveKey(writer, proof.key, `${prefix}.key`);
    writeSlotSig(writer, proof.sig, proof.key, `${prefix}.sig`, `${prefix}.key`);
  });
  writePqProofs(writer, segment.pqProofs, nonzeroMask(opening.keyIds), `${name}.pqProofs`);
}

export function readBirthSegment(reader: ByteReader, name = "birth"): BirthSegment {
  if (reader.peekUint8(name) === 0) {
    reader.uint8();
    const vector = readPqOpening(reader, name);
    const salt = reader.hex32(`${name}.salt`);
    const triple = readTriple(reader, name);
    const opening: PqBirthOpening = { n: 0, slotHashes: [], ...vector, salt, initialModule: triple.module,
      initialModuleCodeHash: triple.moduleCodeHash, initPolicyHash: triple.initPolicyHash };
    const pqProofs = readPqProofs(reader, nonzeroMask(vector.keyIds), `${name}.pqProofs`);
    assertModuleTriple(triple);
    checkPqBirth(opening, pqProofs);
    return { opening, curveProofs: [], pqProofs };
  }
  const opening = readHashOpening(reader, `${name}.opening`);
  const curveProofs: BirthCurveProof[] = [];
  for (let position = 0; position < opening.n; position++) {
    const prefix = `${name}.curveProofs[${position}]`;
    const key = readCurveKey(reader, `${prefix}.key`);
    const sig = readCurveSig(reader, key.kind, `${prefix}.sig`);
    curveProofs.push({ key, sig });
  }
  const pqProofs = readPqProofs(reader, nonzeroMask(opening.keyIds), `${name}.pqProofs`);
  return { opening, curveProofs, pqProofs };
}

/** Encode a birth segment. */
export function encodeBirthSegment(segment: Encodable<BirthSegment>): Uint8Array {
  return encodeWith((writer) => writeBirthSegment(writer, segment));
}

/** Decode a birth segment, exactly. */
export function decodeBirthSegment(data: BytesLike): BirthSegment {
  return decodeExact(data, "birth", (reader) => readBirthSegment(reader));
}

// ---------------------------------------------------------------------------------------------------------------
// Entry calldata.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The calldata of the entry contract: `c(32) || birthLen(2) || BirthSegment(birthLen) || accountCallData`.
 *
 * `c` is the birth commitment, which gives the address of the account. `birth` is present when the account must be
 * created or initialized. `accountCallData` is the operation delivered to the account, `0x` for none.
 *
 * For the `initCode` of an ERC-4337 user operation and for the factory calldata of an ERC-6492 signature,
 * `accountCallData` must be empty: only then does the entry contract return `abi.encode(account)`.
 */
export interface GlauxEntryCalldata {
  readonly c: Hex32;
  readonly birth?: BirthSegment;
  readonly accountCallData: Hex;
}

/** Encode the calldata of the entry contract. Without `birth`, `birthLen` is zero. */
export function encodeGlauxEntryCalldata(entry: Encodable<GlauxEntryCalldata>): Uint8Array {
  requireObject(entry, "entry");
  const segment = entry.birth;
  const birth =
    segment === undefined
      ? new Uint8Array(0)
      : encodeWith((writer) => writeBirthSegment(writer, segment, "entry.birth"));
  if (birth.length > BIRTH_LEN_MAX) {
    throw new CodecError(`entry.birth must be at most ${BIRTH_LEN_MAX} bytes, got ${birth.length}`);
  }
  const writer = new ByteWriter();
  writer.hex32(entry.c, "entry.c");
  writer.uint16(birth.length, "entry.birthLen");
  writer.bytes(birth, "entry.birth");
  writer.bytes(entry.accountCallData, "entry.accountCallData");
  return writer.toBytes();
}

/**
 * Decode the calldata of the entry contract.
 *
 * The birth segment is read inside its declared length and must fill it exactly. Whatever follows is returned as
 * `accountCallData` and is not parsed here: decode it with the decoder of its operation.
 */
export function decodeGlauxEntryCalldata(data: BytesLike): GlauxEntryCalldata {
  const reader = new ByteReader(data, "entry");
  const c = reader.hex32("entry.c");
  const birthLength = reader.uint16("entry.birthLen");
  const segment = reader.sub(birthLength, "entry.birth");
  if (birthLength === 0) {
    return { c, accountCallData: reader.hex(reader.remaining, "entry.accountCallData") };
  }
  const birth = readBirthSegment(segment, "entry.birth");
  segment.assertEof("entry.birth");
  return { c, birth, accountCallData: reader.hex(reader.remaining, "entry.accountCallData") };
}

// ---------------------------------------------------------------------------------------------------------------
// Initialize and PublishConfig.
// ---------------------------------------------------------------------------------------------------------------

/**
 * `SEL_INIT || BirthSegment`: the public initialization of an account, called on the account itself.
 *
 * The birth segment has no length field here, unlike in the entry calldata: it runs to the end of the calldata.
 * The rules of a birth that the grammar does not carry stay with the account: a zero salt, the first PQ epoch,
 * distinct fingerprints and the address that the commitment gives.
 */
export interface Initialize {
  readonly birth: BirthSegment;
}

/** `SEL_PUBLISH || HashOpening`: the account emits its whole configuration, opened by the hash opening. */
export interface PublishConfig {
  readonly opening: HashOpening;
}

/** Encode the calldata of an initialization: the selector, then the birth segment with no length field. */
export function encodeInitializeCalldata(init: Encodable<Initialize>): Uint8Array {
  requireObject(init, "initialize");
  const writer = operationWriter(SEL_INIT);
  writeBirthSegment(writer, init.birth, "initialize.birth");
  return writer.toBytes();
}

/** Decode the calldata of an initialization, exactly: the birth segment ends at the last byte. */
export function decodeInitializeCalldata(data: BytesLike): Initialize {
  const reader = operationReader(data, SEL_INIT, "initialize");
  const birth = readBirthSegment(reader, "initialize.birth");
  reader.assertEof("initialize");
  return { birth };
}

/** Encode the calldata of a configuration publication: the selector, then one hash opening. */
export function encodePublishConfigCalldata(config: Encodable<PublishConfig>): Uint8Array {
  requireObject(config, "publishConfig");
  const writer = operationWriter(SEL_PUBLISH);
  writeHashOpening(writer, config.opening, "publishConfig.opening");
  return writer.toBytes();
}

/** Decode the calldata of a configuration publication, exactly. */
export function decodePublishConfigCalldata(data: BytesLike): PublishConfig {
  const reader = operationReader(data, SEL_PUBLISH, "publishConfig");
  const opening = readHashOpening(reader, "publishConfig.opening");
  reader.assertEof("publishConfig");
  return { opening };
}

// ---------------------------------------------------------------------------------------------------------------
// UpdateBlock.
// ---------------------------------------------------------------------------------------------------------------

/** The fields of every update block before its tail. */
export interface UpdateBlockHead extends CurveQuorum {
  /** The slot the block changes. It is 0 for INIT_RESERVE. */
  readonly index: number;
  /** The PQ root of the configuration the block applies to. */
  readonly pqRoot: Hex32;
  /** The salt of the configuration the block applies to: `opening.x` is `commitX(pqRoot, oldSalt)`. */
  readonly oldSalt: Hex32;
  /** The salt of the configuration the block produces. */
  readonly newSalt: Hex32;
}

/** REPLACE: put `newKey` in the slot `index`. `newSig` is the proof of possession of `newKey`. */
export interface ReplaceBlock extends UpdateBlockHead {
  readonly op: typeof OP_REPLACE;
  readonly newKey: CurveKey;
  readonly newSig: CurveSig;
}

/** ADD: put `newKey` in the fourth slot. `newSig` is the proof of possession of `newKey`. */
export interface AddBlock extends UpdateBlockHead {
  readonly op: typeof OP_ADD;
  readonly newKey: CurveKey;
  readonly newSig: CurveSig;
}

/** REMOVE: drop the fourth slot. The block has no tail. */
export interface RemoveBlock extends UpdateBlockHead {
  readonly op: typeof OP_REMOVE;
}

/**
 * INIT_RESERVE: install fingerprints in empty positions of the PQ reserve.
 *
 * `oldPqOpening` opens the reserve before the change and `newKeyIds` is the reserve after it. `reserveProofs` has
 * one proof per position that is zero in `oldPqOpening.keyIds` and nonzero in `newKeyIds`, in increasing position.
 */
export interface InitReserveBlock extends UpdateBlockHead {
  readonly op: typeof OP_INIT_RESERVE;
  readonly oldPqOpening: PqOpening;
  readonly newKeyIds: readonly Hex32[];
  readonly reserveProofs: readonly PqSig[];
}

export interface SetModuleBlock extends UpdateBlockHead, ModuleFields {
  readonly op: typeof OP_SET_MODULE;
}

/** One configuration change, discriminated by `op`. */
export type UpdateBlock = ReplaceBlock | AddBlock | RemoveBlock | InitReserveBlock | SetModuleBlock;

const CURVE_TAIL_FIELDS = ["newKey", "newSig"] as const;
const RESERVE_TAIL_FIELDS = ["oldPqOpening", "newKeyIds", "reserveProofs"] as const;

export function writeUpdateBlock(writer: ByteWriter, block: Encodable<UpdateBlock>, name = "block"): void {
  requireObject(block, name);
  const op = block.op;
  if (op !== OP_REPLACE && op !== OP_ADD && op !== OP_REMOVE && op !== OP_INIT_RESERVE && op !== OP_SET_MODULE) {
    throw new CodecError(`${name}.op must be 1, 2, 3, 4 or 5, got ${String(op)}`);
  }
  if (op !== OP_SET_MODULE) forbidFields(block, ["module", "moduleCodeHash", "initPolicyHash"], name, "a key or reserve update");
  const index = smallUint(block.index, 8, `${name}.index`);
  if ((op === OP_INIT_RESERVE || op === OP_SET_MODULE) && index !== 0) {
    throw new CodecError(`${name}.index must be 0 for op ${op}, got ${index}`);
  }
  writeQuorum(writer, block, name);
  writer.uint8(op, `${name}.op`);
  writer.uint8(index, `${name}.index`);
  writer.hex32(block.pqRoot, `${name}.pqRoot`);
  writer.hex32(block.oldSalt, `${name}.oldSalt`);
  writer.hex32(block.newSalt, `${name}.newSalt`);
  if (block.op === OP_REPLACE || block.op === OP_ADD) {
    forbidFields(block, RESERVE_TAIL_FIELDS, name, "REPLACE or ADD");
    writeCurveKey(writer, block.newKey, `${name}.newKey`);
    writeSlotSig(writer, block.newSig, block.newKey, `${name}.newSig`, `${name}.newKey`);
  } else if (block.op === OP_SET_MODULE) {
    forbidFields(block, [...CURVE_TAIL_FIELDS, ...RESERVE_TAIL_FIELDS], name, "SET_MODULE");
    writeTriple(writer, block, name);
  } else if (block.op === OP_REMOVE) {
    forbidFields(block, CURVE_TAIL_FIELDS, name, "REMOVE");
    forbidFields(block, RESERVE_TAIL_FIELDS, name, "REMOVE");
  } else {
    forbidFields(block, CURVE_TAIL_FIELDS, name, "INIT_RESERVE");
    writePqOpening(writer, block.oldPqOpening, `${name}.oldPqOpening`);
    const newKeyIds = wordList(block.newKeyIds, `${name}.newKeyIds`, PQ_SLOTS);
    writeWords(writer, newKeyIds, `${name}.newKeyIds`);
    const mask = reserveMask(block.oldPqOpening.keyIds, newKeyIds);
    writePqProofs(writer, block.reserveProofs, mask, `${name}.reserveProofs`);
  }
}

export function readUpdateBlock(reader: ByteReader, name = "block", allowSetModule = true): UpdateBlock {
  const quorum = readQuorum(reader, name);
  const op = reader.uint8(`${name}.op`);
  if (op === OP_SET_MODULE && !allowSetModule) throw new CodecError("SET_MODULE requires SEL_CONFIG");
  if (op !== OP_REPLACE && op !== OP_ADD && op !== OP_REMOVE && op !== OP_INIT_RESERVE && op !== OP_SET_MODULE) {
    throw new CodecError(`${name}.op must be 1, 2, 3, 4 or 5, got ${op}`);
  }
  const index = reader.uint8(`${name}.index`);
  if ((op === OP_INIT_RESERVE || op === OP_SET_MODULE) && index !== 0) {
    throw new CodecError(`${name}.index must be 0 for op ${op}, got ${index}`);
  }
  const head: UpdateBlockHead = {
    opening: quorum.opening,
    sig0: quorum.sig0,
    sig1: quorum.sig1,
    index,
    pqRoot: reader.hex32(`${name}.pqRoot`),
    oldSalt: reader.hex32(`${name}.oldSalt`),
    newSalt: reader.hex32(`${name}.newSalt`),
  };
  if (op === OP_REPLACE || op === OP_ADD) {
    const newKey = readCurveKey(reader, `${name}.newKey`);
    const newSig = readCurveSig(reader, newKey.kind, `${name}.newSig`);
    return op === OP_REPLACE ? { ...head, op, newKey, newSig } : { ...head, op, newKey, newSig };
  }
  if (op === OP_SET_MODULE) return { ...head, op, ...readTriple(reader, name) };
  if (op === OP_REMOVE) {
    return { ...head, op };
  }
  const oldPqOpening = readPqOpening(reader, `${name}.oldPqOpening`);
  const newKeyIds = readWords(reader, PQ_SLOTS, `${name}.newKeyIds`);
  const mask = reserveMask(oldPqOpening.keyIds, newKeyIds);
  const reserveProofs = readPqProofs(reader, mask, `${name}.reserveProofs`);
  return { ...head, op: OP_INIT_RESERVE, oldPqOpening, newKeyIds, reserveProofs };
}

/** Encode one update block. */
export function encodeUpdateBlock(block: Encodable<UpdateBlock>): Uint8Array {
  return encodeWith((writer) => writeUpdateBlock(writer, block));
}

/** Decode one update block, exactly. */
export function decodeUpdateBlock(data: BytesLike): UpdateBlock {
  const block = decodeExact(data, "block", (reader) => readUpdateBlock(reader));
  if (block.op === OP_SET_MODULE) assertModuleTriple(block);
  return block;
}

// ---------------------------------------------------------------------------------------------------------------
// Spend, UpdateAndSpend and Config.
// ---------------------------------------------------------------------------------------------------------------

/** `SEL_SPEND || validUntil(5) || CurveOpening || CurveSig || CurveSig || Calls`. */
export interface Spend extends CurveAuthorization {
  readonly calls: readonly DecodedCall[];
}

/** `SEL_UPDATE_SPEND || k(1) || UpdateBlock x k || the body of a Spend`, with 1 to 255 blocks. */
export interface UpdateAndSpend {
  readonly blocks: readonly UpdateBlock[];
  /** The spend, signed by the quorum of the configuration that the last block produces. */
  readonly spend: Spend;
}

/** `SEL_CONFIG || UpdateBlock`. */
export interface Config {
  readonly block: UpdateBlock;
}

function writeSpendBody(writer: ByteWriter, spend: Encodable<Spend>, name: string): void {
  writeAuthorization(writer, spend, name);
  writeCalls(writer, spend.calls, `${name}.calls`);
}

function readSpendBody(reader: ByteReader, name: string): Spend {
  const authorization = readAuthorization(reader, name);
  const calls = readCalls(reader, `${name}.calls`);
  return { ...authorization, calls };
}

/** Encode the calldata of a spend. */
export function encodeSpendCalldata(spend: Encodable<Spend>): Uint8Array {
  const writer = operationWriter(SEL_SPEND);
  writeSpendBody(writer, spend, "spend");
  return writer.toBytes();
}

/** Decode the calldata of a spend, exactly. */
export function decodeSpendCalldata(data: BytesLike): Spend {
  const reader = operationReader(data, SEL_SPEND, "spend");
  const spend = readSpendBody(reader, "spend");
  reader.assertEof("spend");
  return spend;
}

/** Encode the calldata of an update-and-spend: 1 to 255 blocks, then the spend. */
export function encodeUpdateAndSpendCalldata(operation: Encodable<UpdateAndSpend>): Uint8Array {
  requireObject(operation, "updateAndSpend");
  requireArray(operation.blocks, "updateAndSpend.blocks");
  const writer = operationWriter(SEL_UPDATE_SPEND);
  writer.uint8(requireCount(operation.blocks.length, 1, UPDATE_BLOCKS_MAX, "updateAndSpend.k"), "updateAndSpend.k");
  operation.blocks.forEach((block, index) => {
    if (block.op === OP_SET_MODULE) throw new CodecError("SET_MODULE requires SEL_CONFIG");
    writeUpdateBlock(writer, block, `updateAndSpend.blocks[${index}]`);
  });
  writeSpendBody(writer, operation.spend, "updateAndSpend.spend");
  return writer.toBytes();
}

/** Decode the calldata of an update-and-spend, exactly. */
export function decodeUpdateAndSpendCalldata(data: BytesLike): UpdateAndSpend {
  const reader = operationReader(data, SEL_UPDATE_SPEND, "updateAndSpend");
  const k = requireCount(reader.uint8("updateAndSpend.k"), 1, UPDATE_BLOCKS_MAX, "updateAndSpend.k");
  const blocks: UpdateBlock[] = [];
  for (let index = 0; index < k; index++) {
    blocks.push(readUpdateBlock(reader, `updateAndSpend.blocks[${index}]`, false));
  }
  const spend = readSpendBody(reader, "updateAndSpend.spend");
  reader.assertEof("updateAndSpend");
  return { blocks, spend };
}

/** Encode the calldata of a configuration change: one update block. */
export function encodeConfigCalldata(config: Encodable<Config>): Uint8Array {
  requireObject(config, "config");
  const writer = operationWriter(SEL_CONFIG);
  writeUpdateBlock(writer, config.block, "config.block");
  return writer.toBytes();
}

/** Decode the calldata of a configuration change, exactly. */
export function decodeConfigCalldata(data: BytesLike): Config {
  const reader = operationReader(data, SEL_CONFIG, "config");
  const block = readUpdateBlock(reader, "config.block");
  reader.assertEof("config");
  if (block.op === OP_SET_MODULE) assertModuleTriple(block);
  return { block };
}

// ---------------------------------------------------------------------------------------------------------------
// ERC-4337 and ERC-1271.
// ---------------------------------------------------------------------------------------------------------------

/**
 * `SEL_EXEC4337 || expectedConfig(32) || expectedUpdateNonce(2) || Calls`: the `callData` of a user operation.
 *
 * `expectedConfig` is the commitment that the signature of the user operation opens, and `expectedUpdateNonce` is
 * the configuration nonce of the account. The account compares both with its state before the first call.
 */
export interface Execute4337 {
  readonly expectedConfig: Hex32;
  readonly expectedUpdateNonce: number;
  readonly calls: readonly DecodedCall[];
}

/**
 * The `signature` of a user operation: `validUntil(5) || CurveOpening || CurveSig || CurveSig`, then nothing or one
 * birth segment that ends exactly at the end. The account initializes itself from the birth segment when it is
 * untouched.
 */
export interface UserOpSig extends CurveAuthorization {
  readonly birth?: BirthSegment;
}

/** An ERC-1271 signature: `validUntil(5) || CurveOpening || CurveSig || CurveSig`, and nothing after it. */
export interface Erc1271Sig extends CurveAuthorization {
  readonly birth?: never;
}

/** Encode the `callData` of a user operation. */
export function encodeExecute4337Calldata(execution: Encodable<Execute4337>): Uint8Array {
  requireObject(execution, "execute4337");
  const writer = operationWriter(SEL_EXEC4337);
  writer.hex32(execution.expectedConfig, "execute4337.expectedConfig");
  writer.uint16(execution.expectedUpdateNonce, "execute4337.expectedUpdateNonce");
  writeCalls(writer, execution.calls, "execute4337.calls");
  return writer.toBytes();
}

/**
 * Decode the `callData` of a user operation, exactly.
 *
 * Calldata that starts with the retired selector `OBSOLETE_SEL_EXEC4337` is refused with the `CodecError` message
 * `OBSOLETE_SELECTOR_EXECUTE4337`.
 */
export function decodeExecute4337Calldata(data: BytesLike): Execute4337 {
  const bytes = toBytes(data, "execute4337");
  if (bytes.length >= SELECTOR_LENGTH && bytesToHex(bytes.subarray(0, SELECTOR_LENGTH)) === OBSOLETE_SEL_EXEC4337) {
    throw new CodecError(OBSOLETE_SELECTOR_EXECUTE4337);
  }
  const reader = operationReader(bytes, SEL_EXEC4337, "execute4337");
  const expectedConfig = reader.hex32("execute4337.expectedConfig");
  const expectedUpdateNonce = reader.uint16("execute4337.expectedUpdateNonce");
  const calls = readCalls(reader, "execute4337.calls");
  reader.assertEof("execute4337");
  return { expectedConfig, expectedUpdateNonce, calls };
}

/** Encode the `signature` of a user operation, with its birth segment when present. */
export function encodeUserOpSignature(signature: Encodable<UserOpSig>): Uint8Array {
  return encodeWith((writer) => {
    writeAuthorization(writer, signature, "userOpSig");
    if (signature.birth !== undefined) {
      writeBirthSegment(writer, signature.birth, "userOpSig.birth");
    }
  });
}

/** Decode the `signature` of a user operation: the curve quorum, then nothing or exactly one birth segment. */
export function decodeUserOpSignature(data: BytesLike): UserOpSig {
  const reader = new ByteReader(data, "userOpSig");
  const authorization = readAuthorization(reader, "userOpSig");
  if (reader.isEof()) {
    return authorization;
  }
  const birth = readBirthSegment(reader, "userOpSig.birth");
  reader.assertEof("userOpSig");
  return { ...authorization, birth };
}

/** Encode an ERC-1271 signature. A birth segment is refused: this signature has no suffix. */
export function encodeErc1271Signature(signature: Encodable<Erc1271Sig>): Uint8Array {
  requireObject(signature, "erc1271Sig");
  forbidFields(signature, ["birth"], "erc1271Sig", "an ERC-1271 signature");
  return encodeWith((writer) => writeAuthorization(writer, signature, "erc1271Sig"));
}

/** Decode an ERC-1271 signature, exactly: any byte after the second signature is refused. */
export function decodeErc1271Signature(data: BytesLike): Erc1271Sig {
  return decodeExact(data, "erc1271Sig", (reader) => readAuthorization(reader, "erc1271Sig"));
}

// ---------------------------------------------------------------------------------------------------------------
// PQ certificates.
// ---------------------------------------------------------------------------------------------------------------

/** The fields of a certificate after its opening: `newKeyId(32) x 4 || PqPair || proof list`. */
export interface CertificateBody {
  /** The PQ reserve after the certificate. */
  readonly newKeyIds: readonly Hex32[];
  /** Signatures of two keys of the reserve before the certificate. */
  readonly pair: PqPair;
  /**
   * One proof per position of `newKeyIds` whose fingerprint is nonzero and is no fingerprint of the reserve before
   * the certificate, in increasing position.
   */
  readonly proofs: readonly PqSig[];
}

/** A certificate that opens the whole configuration: the only form outside PQ mode. */
export interface HashCertificate extends CertificateBody {
  readonly opening: HashOpening;
}

/** A certificate that opens the PQ reserve only: the form of PQ mode and of MIGRA. */
export interface PqCertificate extends CertificateBody {
  readonly opening: PqOpening;
}

export type Certificate = HashCertificate | PqCertificate;

/**
 * `SEL_PQ_CERT || k(1) || Certificate x k`, with 1 to 4 certificates.
 *
 * `modePq` is the PQ mode of the account, which the calldata does not carry: outside PQ mode every certificate
 * opens a `HashOpening`, in PQ mode every certificate opens a `PqOpening`.
 */
export type PqCert =
  | { readonly modePq: false; readonly certificates: readonly HashCertificate[] }
  | { readonly modePq: true; readonly certificates: readonly PqCertificate[] };

/** `module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair`: a module, the hash of its code and the pair that signs both. */
export interface ModuleFields {
  /** The module, or the zero address for none. */
  readonly module: Address;
  readonly moduleCodeHash: Hex32;
  readonly initPolicyHash: Hex32;
}

export interface ModuleChange extends ModuleFields {
  readonly pair: PqPair;
}

/**
 * `SEL_MIGRA || k(1) || Certificate x k || PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair`, with 0 to 4
 * certificates. Every certificate opens a `PqOpening`, whatever the mode of the account.
 */
export interface Migra extends ModuleChange {
  readonly certificates: readonly PqCertificate[];
  /** The opening of the PQ reserve after the certificates. */
  readonly opening: PqOpening;
}

/** `SEL_PQ_SPEND || validUntil(5) || PqOpening || PqPair || Calls`. The calls start at offset `PQ_CALLS_AT`. */
export interface PqSpend {
  /** Expiry in seconds, a `uint40`. */
  readonly validUntil: bigint;
  readonly opening: PqOpening;
  readonly pair: PqPair;
  readonly calls: readonly DecodedCall[];
}

/** `SEL_PQ_MODULE || PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair`: exactly 15,998 bytes. */
export interface PqSetModule extends ModuleChange {
  readonly opening: PqOpening;
}

/** Tag 0 activates a PQ-authorized core replacement. */
export interface Upgrade {
  readonly tag: 0;
  /** Upgrade epoch as a uint32. */
  readonly epoch: number;
  /** Expiry in seconds as a uint40. */
  readonly expiry: bigint;
  readonly target: Address;
  readonly codeHash: Hex32;
  readonly opening: PqOpening;
  readonly pair: PqPair;
}

/** Tag 1 carries opaque calldata for the preserved PQ scheme. */
export interface SchemeCall {
  readonly tag: 1;
  readonly payload: Hex;
}

export type UpgradeEnvelope = Upgrade | SchemeCall;

function writeCertificate(
  writer: ByteWriter,
  certificate: Encodable<Certificate>,
  modePq: boolean,
  name: string,
): void {
  requireObject(certificate, name);
  const opening = requireObject(certificate.opening, `${name}.opening`);
  if (modePq) {
    writePqOpening(writer, opening as Encodable<PqOpening>, `${name}.opening`);
  } else {
    writeHashOpening(writer, opening as Encodable<HashOpening>, `${name}.opening`);
  }
  const newKeyIds = wordList(certificate.newKeyIds, `${name}.newKeyIds`, PQ_SLOTS);
  writeWords(writer, newKeyIds, `${name}.newKeyIds`);
  writePqPair(writer, certificate.pair, `${name}.pair`);
  writePqProofs(writer, certificate.proofs, newKeyMask(opening.keyIds, newKeyIds), `${name}.proofs`);
}

function readCertificateBody(reader: ByteReader, oldKeyIds: readonly Hex32[], name: string): CertificateBody {
  const newKeyIds = readWords(reader, PQ_SLOTS, `${name}.newKeyIds`);
  const pair = readPqPair(reader, `${name}.pair`);
  const proofs = readPqProofs(reader, newKeyMask(oldKeyIds, newKeyIds), `${name}.proofs`);
  return { newKeyIds, pair, proofs };
}

function readHashCertificate(reader: ByteReader, name: string): HashCertificate {
  const opening = readHashOpening(reader, `${name}.opening`);
  return { opening, ...readCertificateBody(reader, opening.keyIds, name) };
}

function readPqCertificate(reader: ByteReader, name: string): PqCertificate {
  const opening = readPqOpening(reader, `${name}.opening`);
  return { opening, ...readCertificateBody(reader, opening.keyIds, name) };
}

/**
 * Encode one certificate under a `PqOpening`, alone: `PqOpening || newKeyId(32) x 4 || PqPair || proof list`. This
 * is the form a Recovery Descriptor records, since the opening a certificate travels with is transport. A
 * certificate that carries a field of a hash opening is refused.
 */
export function encodePqCertificate(certificate: Encodable<PqCertificate>): Uint8Array {
  return encodeWith((writer) => writeCertificate(writer, certificate, true, "certificate"));
}

/** Decode one certificate under a `PqOpening`, exactly: any byte after its last proof is refused. */
export function decodePqCertificate(data: BytesLike): PqCertificate {
  return decodeExact(data, "certificate", (reader) => readPqCertificate(reader, "certificate"));
}

function writeTriple(writer: ByteWriter, change: Encodable<ModuleFields>, name: string): void {
  assertModuleTriple(change);
  writer.address(change.module, `${name}.module`);
  writer.hex32(change.moduleCodeHash, `${name}.moduleCodeHash`);
  writer.hex32(change.initPolicyHash, `${name}.initPolicyHash`);
}

function readTriple(reader: ByteReader, name: string): ModuleFields {
  return {
    module: reader.address(`${name}.module`),
    moduleCodeHash: reader.hex32(`${name}.moduleCodeHash`),
    initPolicyHash: reader.hex32(`${name}.initPolicyHash`),
  };
}

function writeModuleChange(writer: ByteWriter, change: Encodable<ModuleChange>, name: string): void {
  writeTriple(writer, change, name);
  writePqPair(writer, change.pair, `${name}.pair`);
}

function readModuleChange(reader: ByteReader, name: string): ModuleChange {
  return { ...readTriple(reader, name), pair: readPqPair(reader, `${name}.pair`) };
}

/** Encode the calldata of a certificate batch. The opening of every certificate must be the one `modePq` selects. */
export function encodePqCertCalldata(batch: Encodable<PqCert>): Uint8Array {
  requireObject(batch, "pqCert");
  const modePq: unknown = batch.modePq;
  if (typeof modePq !== "boolean") {
    throw new CodecError("pqCert.modePq must be a boolean");
  }
  requireArray(batch.certificates, "pqCert.certificates");
  const certificates: readonly Encodable<Certificate>[] = batch.certificates;
  const writer = operationWriter(SEL_PQ_CERT);
  writer.uint8(requireCount(certificates.length, 1, CERTIFICATES_MAX, "pqCert.k"), "pqCert.k");
  certificates.forEach((certificate, index) => {
    writeCertificate(writer, certificate, modePq, `pqCert.certificates[${index}]`);
  });
  return writer.toBytes();
}

/**
 * Decode the calldata of a certificate batch, exactly.
 *
 * `modePq` is the PQ mode of the account the batch is for. It selects the opening of every certificate, which the
 * calldata alone does not tell.
 */
export function decodePqCertCalldata(data: BytesLike, modePq: boolean): PqCert {
  if (typeof modePq !== "boolean") {
    throw new CodecError("modePq must be a boolean");
  }
  const reader = operationReader(data, SEL_PQ_CERT, "pqCert");
  const k = requireCount(reader.uint8("pqCert.k"), 1, CERTIFICATES_MAX, "pqCert.k");
  let batch: PqCert;
  if (modePq) {
    const certificates: PqCertificate[] = [];
    for (let index = 0; index < k; index++) {
      certificates.push(readPqCertificate(reader, `pqCert.certificates[${index}]`));
    }
    batch = { modePq: true, certificates };
  } else {
    const certificates: HashCertificate[] = [];
    for (let index = 0; index < k; index++) {
      certificates.push(readHashCertificate(reader, `pqCert.certificates[${index}]`));
    }
    batch = { modePq: false, certificates };
  }
  reader.assertEof("pqCert");
  return batch;
}

/** Encode the calldata of MIGRA: 0 to 4 certificates that open a `PqOpening`, then the opening and the module. */
export function encodeMigraCalldata(migra: Encodable<Migra>): Uint8Array {
  requireObject(migra, "migra");
  requireArray(migra.certificates, "migra.certificates");
  const writer = operationWriter(SEL_MIGRA);
  writer.uint8(requireCount(migra.certificates.length, 0, CERTIFICATES_MAX, "migra.k"), "migra.k");
  migra.certificates.forEach((certificate, index) => {
    writeCertificate(writer, certificate, true, `migra.certificates[${index}]`);
  });
  writePqOpening(writer, migra.opening, "migra.opening");
  writeModuleChange(writer, migra, "migra");
  return writer.toBytes();
}

function readMigraHead(data: BytesLike) {
  const reader = operationReader(data, SEL_MIGRA, "migra");
  const count = requireCount(reader.uint8("migra.k"), 0, CERTIFICATES_MAX, "migra.k");
  const certificates: PqCertificate[] = [];
  for (let i = 0; i < count; i++) certificates.push(readPqCertificate(reader, `migra.certificates[${i}]`));
  return { reader, certificates, opening: readPqOpening(reader, "migra.opening") };
}

/** @internal Recovery of archived migrations predating the policy word. */
export function decodeLegacyMigra(data: BytesLike): Migra {
  const { reader, certificates, opening } = readMigraHead(data);
  const fields = { module: reader.address(), moduleCodeHash: reader.hex32(), initPolicyHash: ZERO_WORD };
  const pair = readPqPair(reader, "migra.pair");
  reader.assertEof("migra");
  assertModuleTriple(fields);
  return { certificates, opening, ...fields, pair };
}

/** Decode the calldata of MIGRA, exactly. */
export function decodeMigraCalldata(data: BytesLike): Migra {
  const { reader, certificates, opening } = readMigraHead(data);
  const change = readModuleChange(reader, "migra");
  reader.assertEof("migra");
  assertModuleTriple(change);
  return { certificates, opening, ...change };
}

/** Encode the calldata of a PQ spend. */
export function encodePqSpendCalldata(spend: Encodable<PqSpend>): Uint8Array {
  requireObject(spend, "pqSpend");
  const writer = operationWriter(SEL_PQ_SPEND);
  writer.uint40(spend.validUntil, "pqSpend.validUntil");
  writePqOpening(writer, spend.opening, "pqSpend.opening");
  writePqPair(writer, spend.pair, "pqSpend.pair");
  writeCalls(writer, spend.calls, "pqSpend.calls");
  return writer.toBytes();
}

/** Decode the calldata of a PQ spend, exactly. */
export function decodePqSpendCalldata(data: BytesLike): PqSpend {
  const reader = operationReader(data, SEL_PQ_SPEND, "pqSpend");
  const validUntil = reader.uint40("pqSpend.validUntil");
  const opening = readPqOpening(reader, "pqSpend.opening");
  const pair = readPqPair(reader, "pqSpend.pair");
  const calls = readCalls(reader, "pqSpend.calls");
  reader.assertEof("pqSpend");
  return { validUntil, opening, pair, calls };
}

/** Encode the calldata of a module change: exactly 15,998 bytes. */
export function encodePqSetModuleCalldata(change: Encodable<PqSetModule>): Uint8Array {
  requireObject(change, "pqSetModule");
  const writer = operationWriter(SEL_PQ_MODULE);
  writePqOpening(writer, change.opening, "pqSetModule.opening");
  writeModuleChange(writer, change, "pqSetModule");
  return writer.toBytes();
}

/** Decode the calldata of a module change: exactly 15,998 bytes. */
export function decodePqSetModuleCalldata(data: BytesLike): PqSetModule {
  const reader = operationReader(data, SEL_PQ_MODULE, "pqSetModule");
  if (reader.length !== PQ_SET_MODULE_LEN) {
    throw new CodecError(`pqSetModule must be ${PQ_SET_MODULE_LEN} bytes, got ${reader.length}`);
  }
  const opening = readPqOpening(reader, "pqSetModule.opening");
  const change = readModuleChange(reader, "pqSetModule");
  reader.assertEof("pqSetModule");
  assertModuleTriple(change);
  return { opening, ...change };
}

/** Encode an upgrade activation or a call to the preserved PQ scheme. */
export function encodeUpgradeCalldata(envelope: Encodable<UpgradeEnvelope>): Uint8Array {
  requireObject(envelope, "upgrade");
  const writer = operationWriter(SEL_UPGRADE);
  if (envelope.tag === 0) {
    writer.uint8(0, "upgrade.tag");
    writer.uint32(envelope.epoch, "upgrade.epoch");
    writer.uint40(envelope.expiry, "upgrade.expiry");
    writer.address(envelope.target, "upgrade.target");
    writer.hex32(envelope.codeHash, "upgrade.codeHash");
    writePqOpening(writer, envelope.opening, "upgrade.opening");
    writePqPair(writer, envelope.pair, "upgrade.pair");
  } else if (envelope.tag === 1) {
    const payload = toBytes(envelope.payload, "upgrade.payload");
    if (payload.length === 0) throw new CodecError("upgrade.payload must be nonempty");
    writer.uint8(1, "upgrade.tag").bytes(payload, "upgrade.payload");
  } else {
    throw new CodecError("unknown upgrade tag");
  }
  return writer.toBytes();
}

/** Decode the upgrade envelope. The account classifies the inner selector for tag 1. */
export function decodeUpgradeCalldata(data: BytesLike): UpgradeEnvelope {
  const reader = operationReader(data, SEL_UPGRADE, "upgrade");
  const tag = reader.uint8("upgrade.tag");
  if (tag === 1) {
    if (reader.remaining === 0) throw new CodecError("upgrade.payload must be nonempty");
    return { tag, payload: reader.hex(reader.remaining, "upgrade.payload") };
  }
  if (tag !== 0) throw new CodecError("unknown upgrade tag");
  if (reader.length !== UPGRADE_LEN) {
    throw new CodecError(`upgrade activation must be ${UPGRADE_LEN} bytes, got ${reader.length}`);
  }
  const epoch = reader.uint32("upgrade.epoch");
  const expiry = reader.uint40("upgrade.expiry");
  const target = reader.address("upgrade.target");
  const codeHash = reader.hex32("upgrade.codeHash");
  const opening = readPqOpening(reader, "upgrade.opening");
  const pair = readPqPair(reader, "upgrade.pair");
  reader.assertEof("upgrade");
  return { tag, epoch, expiry, target, codeHash, opening, pair };
}
