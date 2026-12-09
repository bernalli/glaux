// SPDX-License-Identifier: MIT

/**
 * Elements of the compact calldata grammar of the account.
 *
 *     hdr           bits 0-1: i0 | bits 2-3: i1 | bit 4: n is 4, else 3 | bits 5-7: zero        i0 < i1 < n
 *     CurveKey      kind(1) || key              64 bytes for kinds 1 and 2, 20 bytes for kinds 3 and 4
 *     CurveOpening  hdr(1) || slot x n || X(32)       a slot is a CurveKey at i0 and i1, a slot hash(32) elsewhere
 *     CurveSig      r(32) || s(32)                                                             kinds 1, 3 and 4
 *                   adLen(1) || authenticatorData || cfLen(2) || clientDataFields || r || s    kind 2
 *     Calls         count(1) || (to(20) || vlen(1) || value(vlen) || minCallGas(4) || dlen(3) || data) x count
 *     HashOpening   n(1) || slotHash(32) x n || pqEpoch(4) || keyId(32) x 4 || salt(32)
 *     PqOpening     pqEpoch(4) || keyId(32) x 4                                                132 bytes
 *     PqSig         index(1) || pk(32) || sig(7856)                                            7,889 bytes
 *     PqPair        PqSig || PqSig                                                             15,778 bytes
 *     proof list    one PqSig per set bit of a position mask, in ascending position, with no count
 *
 * Each element has a type, a writer `write<Element>(writer, value)`, a reader `read<Element>(reader)`, an encoder
 * `encode<Element>(value)` and a decoder `decode<Element>(bytes)`. A decoder requires its input to be consumed
 * exactly. Decoded values hold canonical hex text and plain integers; an encoder accepts the same structure with
 * `Uint8Array` and `bigint` values as well (`Encodable`), refuses whatever its decoder would refuse, and
 * `decode(encode(value))` gives the canonical form of `value` back.
 *
 * The rules are the grammar of the contracts and nothing more: whatever the contracts parse, the codec encodes and
 * decodes. Two rules that the account applies to a parsed operation are separate, opt-in checks:
 * `assertWebAuthnFlags` requires the user-present and user-verified flags of the authenticator data of a kind 2
 * signature, and `assertPqPairOrder` requires the two signatures of a PQ pair in increasing position. Rules that
 * need the account state or the key material stay with the account: expiry, distinct keys, nonzero addresses,
 * key-to-slot agreement at birth and PQ authority.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  toBytes,
  toUint,
  uintToBytes,
} from "../bytes.js";
import { commitC, commitX, pqRoot, slotHash } from "../commitment.js";
import {
  CF_LEN_MAX,
  KIND_P256_RAW,
  KIND_P256_WEBAUTHN,
  KIND_SECP256K1_EIP712,
  KIND_SECP256K1_RAW,
  P256_POINT_LENGTH,
  PQ_SLOTS,
  SLH_PK_LEN,
  ZERO_WORD,
} from "../constants.js";
import type { Call } from "../digests.js";
import { CodecError, SignerError } from "../errors.js";
import { ByteReader, ByteWriter } from "./cursor.js";

// ---------------------------------------------------------------------------------------------------------------
// Lengths and bounds.
// ---------------------------------------------------------------------------------------------------------------

/** Length of a compact selector. */
export const SELECTOR_LENGTH = 4;
/** Length of the `validUntil` field. */
export const VALID_UNTIL_LENGTH = 5;
/** Minimum length of the authenticator data of a kind 2 signature. */
export const AD_LEN_MIN = 37;
/** Maximum length of the authenticator data of a kind 2 signature. */
export const AD_LEN_MAX = 255;
/** Offset of the flags byte in the authenticator data. */
export const AD_FLAGS_OFFSET = 32;
/** The user-present and user-verified flags, both required. */
export const AD_FLAGS_UP_UV = 0x05;
/** Length of an SLH-DSA-SHA2-128s signature. */
export const SLH_SIG_LEN = 7856;
/** Length of a `PqOpening`. */
export const PQ_OPENING_LEN = 132;
/** Length of a `PqSig`. */
export const PQ_SIG_LEN = 7889;
/** Length of a `PqPair`. */
export const PQ_PAIR_LEN = 15778;
/** Length of one proof of a proof list. */
export const PQ_PROOF_LEN = 7889;
/** Largest position mask: one bit per position of the PQ reserve. */
export const PQ_MASK_MAX = 15;
/** Maximum number of calls of a spend. */
export const CALLS_MAX = 255;
/** Maximum length of the calldata of one call: its length field is three bytes wide. */
export const CALL_DATA_LEN_MAX = 0xffffff;

const HDR_INDEX_MASK = 0x03;
const HDR_N4_BIT = 0x10;
const HDR_RESERVED_BITS = 0xe0;

// ---------------------------------------------------------------------------------------------------------------
// Shared helpers.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The input form of a decoded structure: every byte field is a `BytesLike` and every integer a `UintLike`.
 *
 * Integer literal types such as the `op` of an update block are kept as they are, so a union of structures stays
 * discriminated. A decoded structure is always a valid input.
 */
export type Encodable<T> = T extends Hex
  ? BytesLike
  : T extends bigint
    ? UintLike
    : T extends number
      ? number extends T
        ? UintLike
        : T
      : T extends readonly (infer Item)[]
        ? readonly Encodable<Item>[]
        : T extends object
          ? { readonly [Key in keyof T]: Encodable<T[Key]> }
          : T;

/** Return `value` when it is an object. Not part of the public interface. */
export function requireObject<T>(value: T, name: string): T {
  if (typeof value !== "object" || value === null) {
    throw new CodecError(`${name} must be an object`);
  }
  return value;
}

/** Refuse a structure that carries a field its encoding has no place for. Not part of the public interface. */
export function forbidFields(value: object, fields: readonly string[], name: string, owner: string): void {
  const record = value as Readonly<Record<string, unknown>>;
  for (const field of fields) {
    if (record[field] !== undefined) {
      throw new CodecError(`${name}.${field} is not a field of ${owner}`);
    }
  }
}

/** Throw unless `value` is an array. Not part of the public interface. */
export function requireArray(value: unknown, name: string): void {
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
}

/** An unsigned integer below `2 ** bits`, at most 32 bits, as a number. Not part of the public interface. */
export function smallUint(value: unknown, bits: number, name: string): number {
  return Number(toUint(value, bits, name));
}

/** The bytes of an array of exactly `count` 32-byte words. Not part of the public interface. */
export function wordList(values: unknown, name: string, count: number): Uint8Array[] {
  if (!Array.isArray(values)) {
    throw new CodecError(`${name} must be an array of 32-byte words`);
  }
  if (values.length !== count) {
    throw new CodecError(`${name} must have ${count} entries, got ${values.length}`);
  }
  return values.map((value: unknown, index) => toBytes(value, `${name}[${index}]`, WORD_LENGTH));
}

/** Run an element writer on a new writer and return its bytes. Not part of the public interface. */
export function encodeWith(write: (writer: ByteWriter) => void): Uint8Array {
  const writer = new ByteWriter();
  write(writer);
  return writer.toBytes();
}

/** Run an element reader on `data` and require exact consumption. Not part of the public interface. */
export function decodeExact<T>(data: BytesLike, name: string, read: (reader: ByteReader) => T): T {
  const reader = new ByteReader(data, name);
  const value = read(reader);
  reader.assertEof(name);
  return value;
}

/** Append 32-byte words. Not part of the public interface. */
export function writeWords(writer: ByteWriter, words: readonly Uint8Array[], name: string): void {
  words.forEach((word, index) => writer.hex32(word, `${name}[${index}]`));
}

/** Read `count` consecutive 32-byte words. Not part of the public interface. */
export function readWords(reader: ByteReader, count: number, name: string): Hex32[] {
  const words: Hex32[] = [];
  for (let index = 0; index < count; index++) {
    words.push(reader.hex32(`${name}[${index}]`));
  }
  return words;
}

function isZero(bytes: Uint8Array): boolean {
  let any = 0;
  for (const byte of bytes) {
    any |= byte;
  }
  return any === 0;
}

// ---------------------------------------------------------------------------------------------------------------
// hdr.
// ---------------------------------------------------------------------------------------------------------------

/** The header of a curve opening: `n` slots, 3 or 4, and the two revealed positions `i0 < i1 < n`. */
export interface Hdr {
  readonly n: number;
  /** Position of the first voter. */
  readonly i0: number;
  /** Position of the second voter. */
  readonly i1: number;
}

function requireHdrBounds(n: number, i0: number, i1: number, name: string): void {
  if (n !== 3 && n !== 4) {
    throw new CodecError(`${name}: n must be 3 or 4, got ${n}`);
  }
  if (!(i0 < i1 && i1 < n)) {
    throw new CodecError(`${name}: requires i0 < i1 < n, got i0=${i0} i1=${i1} n=${n}`);
  }
}

function checkedHdr(n: unknown, i0: unknown, i1: unknown, name: string): Hdr {
  const hdr: Hdr = {
    n: smallUint(n, 8, `${name}.n`),
    i0: smallUint(i0, 8, `${name}.i0`),
    i1: smallUint(i1, 8, `${name}.i1`),
  };
  requireHdrBounds(hdr.n, hdr.i0, hdr.i1, name);
  return hdr;
}

function hdrByte(hdr: Hdr): number {
  return hdr.i0 | (hdr.i1 << 2) | (hdr.n === 4 ? HDR_N4_BIT : 0);
}

export function writeHdr(writer: ByteWriter, hdr: Encodable<Hdr>, name = "hdr"): void {
  requireObject(hdr, name);
  writer.uint8(hdrByte(checkedHdr(hdr.n, hdr.i0, hdr.i1, name)), name);
}

export function readHdr(reader: ByteReader, name = "hdr"): Hdr {
  const raw = reader.uint8(name);
  if ((raw & HDR_RESERVED_BITS) !== 0) {
    throw new CodecError(`${name}: bits 5 to 7 must be zero, got 0x${raw.toString(16).padStart(2, "0")}`);
  }
  const n = (raw & HDR_N4_BIT) !== 0 ? 4 : 3;
  const i0 = raw & HDR_INDEX_MASK;
  const i1 = (raw >> 2) & HDR_INDEX_MASK;
  requireHdrBounds(n, i0, i1, name);
  return { n, i0, i1 };
}

/** Encode an opening header (1 byte). */
export function encodeHdr(hdr: Encodable<Hdr>): Uint8Array {
  return encodeWith((writer) => writeHdr(writer, hdr));
}

/** Decode an opening header: exactly 1 byte. */
export function decodeHdr(data: BytesLike): Hdr {
  return decodeExact(data, "hdr", (reader) => readHdr(reader));
}

// ---------------------------------------------------------------------------------------------------------------
// CurveKey.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A curve key: its kind and its material.
 *
 * Kinds 1 (`P256_RAW`) and 2 (`WEBAUTHN_P256`) carry the 64-byte point `x || y`. Kinds 3 (`SECP256K1_RAW`) and 4
 * (`SECP256K1_EIP712`) carry the 20-byte address of the key.
 */
export interface CurveKey {
  readonly kind: number;
  readonly key: Hex;
}

/** Length of the material of a key of `kind`: 64 for kinds 1 and 2, 20 for kinds 3 and 4. */
export function curveKeyLength(kind: number, name = "kind"): number {
  if (kind === KIND_P256_RAW || kind === KIND_P256_WEBAUTHN) {
    return P256_POINT_LENGTH;
  }
  if (kind === KIND_SECP256K1_RAW || kind === KIND_SECP256K1_EIP712) {
    return ADDRESS_LENGTH;
  }
  throw new CodecError(`${name} must be 1, 2, 3 or 4, got ${String(kind)}`);
}

interface CheckedKey {
  readonly kind: number;
  readonly material: Uint8Array;
}

function checkedCurveKey(key: Encodable<CurveKey>, name: string): CheckedKey {
  requireObject(key, name);
  const kind = smallUint(key.kind, 8, `${name}.kind`);
  return { kind, material: toBytes(key.key, `${name}.key`, curveKeyLength(kind, `${name}.kind`)) };
}

function writeCheckedKey(writer: ByteWriter, key: CheckedKey, name: string): void {
  writer.uint8(key.kind, `${name}.kind`);
  writer.bytes(key.material, `${name}.key`);
}

export function writeCurveKey(writer: ByteWriter, key: Encodable<CurveKey>, name = "key"): void {
  writeCheckedKey(writer, checkedCurveKey(key, name), name);
}

export function readCurveKey(reader: ByteReader, name = "key"): CurveKey {
  const kind = reader.uint8(`${name}.kind`);
  const key = reader.hex(curveKeyLength(kind, `${name}.kind`), `${name}.key`);
  return { kind, key };
}

/** Encode `kind(1) || key`: 65 bytes for kinds 1 and 2, 21 bytes for kinds 3 and 4. */
export function encodeCurveKey(key: Encodable<CurveKey>): Uint8Array {
  return encodeWith((writer) => writeCurveKey(writer, key));
}

/** Decode `kind(1) || key`, exactly. */
export function decodeCurveKey(data: BytesLike): CurveKey {
  return decodeExact(data, "key", (reader) => readCurveKey(reader));
}

/** `keccak256(kind || key)`: the slot hash that commits a curve key. */
export function curveKeySlotHash(key: Encodable<CurveKey>, name = "key"): Hex32 {
  const checked = checkedCurveKey(key, name);
  return slotHash(checked.kind, checked.material);
}

// ---------------------------------------------------------------------------------------------------------------
// CurveOpening.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A curve opening: the commitment opened on the two voting slots.
 *
 * `slotHashes` holds the `n` slot hashes of the configuration. The entries at `i0` and `i1` are the slot hashes of
 * `key0` and `key1`: on the wire those two slots carry the keys and the other slots carry their hashes. `x` is
 * `commitX(pqRoot, salt)`: the opening does not reveal the PQ root nor the salt.
 */
export interface CurveOpening {
  /** Number of slots, 3 or 4. */
  readonly n: number;
  readonly i0: number;
  readonly i1: number;
  /** The key of the voter at `i0`. */
  readonly key0: CurveKey;
  /** The key of the voter at `i1`. */
  readonly key1: CurveKey;
  readonly slotHashes: readonly Hex32[];
  readonly x: Hex32;
}

interface CheckedCurveOpening {
  readonly hdr: Hdr;
  readonly key0: CheckedKey;
  readonly key1: CheckedKey;
  readonly hashes: readonly Uint8Array[];
  readonly x: Uint8Array;
}

function requireSeat(
  hashes: readonly Uint8Array[],
  position: number,
  key: CheckedKey,
  name: string,
  keyName: string,
): void {
  const expected = slotHash(key.kind, key.material);
  const found = bytesToHex(hashes[position] as Uint8Array);
  if (found !== expected) {
    throw new CodecError(`${name}[${position}] must be the slot hash of ${keyName}, ${expected}, got ${found}`);
  }
}

function checkedCurveOpening(opening: Encodable<CurveOpening>, name: string): CheckedCurveOpening {
  requireObject(opening, name);
  const hdr = checkedHdr(opening.n, opening.i0, opening.i1, name);
  const hashes = wordList(opening.slotHashes, `${name}.slotHashes`, hdr.n);
  const key0 = checkedCurveKey(opening.key0, `${name}.key0`);
  const key1 = checkedCurveKey(opening.key1, `${name}.key1`);
  requireSeat(hashes, hdr.i0, key0, `${name}.slotHashes`, `${name}.key0`);
  requireSeat(hashes, hdr.i1, key1, `${name}.slotHashes`, `${name}.key1`);
  return { hdr, key0, key1, hashes, x: toBytes(opening.x, `${name}.x`, WORD_LENGTH) };
}

export function writeCurveOpening(writer: ByteWriter, opening: Encodable<CurveOpening>, name = "opening"): void {
  const checked = checkedCurveOpening(opening, name);
  writer.uint8(hdrByte(checked.hdr), `${name}.hdr`);
  checked.hashes.forEach((hash, position) => {
    if (position === checked.hdr.i0) {
      writeCheckedKey(writer, checked.key0, `${name}.key0`);
    } else if (position === checked.hdr.i1) {
      writeCheckedKey(writer, checked.key1, `${name}.key1`);
    } else {
      writer.hex32(hash, `${name}.slotHashes[${position}]`);
    }
  });
  writer.hex32(checked.x, `${name}.x`);
}

export function readCurveOpening(reader: ByteReader, name = "opening"): CurveOpening {
  const hdr = readHdr(reader, `${name}.hdr`);
  const slotHashes: Hex32[] = [];
  let key0: CurveKey | undefined;
  let key1: CurveKey | undefined;
  for (let position = 0; position < hdr.n; position++) {
    if (position === hdr.i0) {
      key0 = readCurveKey(reader, `${name}.key0`);
      slotHashes.push(slotHash(key0.kind, key0.key));
    } else if (position === hdr.i1) {
      key1 = readCurveKey(reader, `${name}.key1`);
      slotHashes.push(slotHash(key1.kind, key1.key));
    } else {
      slotHashes.push(reader.hex32(`${name}.slotHashes[${position}]`));
    }
  }
  const x = reader.hex32(`${name}.x`);
  if (key0 === undefined || key1 === undefined) {
    throw new CodecError(`${name}: the header reveals no two slots`);
  }
  return { n: hdr.n, i0: hdr.i0, i1: hdr.i1, key0, key1, slotHashes, x };
}

/** Encode a curve opening. The entries of `slotHashes` at `i0` and `i1` must be the slot hashes of the two keys. */
export function encodeCurveOpening(opening: Encodable<CurveOpening>): Uint8Array {
  return encodeWith((writer) => writeCurveOpening(writer, opening));
}

/** Decode a curve opening, exactly. The slot hashes of the two revealed keys are computed. */
export function decodeCurveOpening(data: BytesLike): CurveOpening {
  return decodeExact(data, "opening", (reader) => readCurveOpening(reader));
}

/** `commitC(n, slotHashes, x)`: the commitment that a curve opening opens. */
export function curveOpeningCommitment(opening: Encodable<CurveOpening>): Hex32 {
  const checked = checkedCurveOpening(opening, "opening");
  return commitC(checked.hdr.n, checked.hashes, checked.x);
}

/** A configuration as its commitment sees it: `c = commitC(n, slotHashes, commitX(pqRoot, salt))`. */
export interface ConfigState {
  /** Number of slots, 3 or 4. */
  readonly n: number;
  readonly slotHashes: readonly Hex32[];
  readonly pqRoot: Hex32;
  readonly salt: Hex32;
}

/**
 * The curve opening of a configuration for the voters `key0` at `i0` and `key1` at `i1`.
 *
 * `x` is computed as `commitX(state.pqRoot, state.salt)`. Each key must be the one seated at its position: the slot
 * hash of the configuration there must be the slot hash of the key.
 */
export function buildCurveOpening(
  state: Encodable<ConfigState>,
  i0: UintLike,
  key0: Encodable<CurveKey>,
  i1: UintLike,
  key1: Encodable<CurveKey>,
): CurveOpening {
  requireObject(state, "state");
  const root = toBytes(state.pqRoot, "state.pqRoot", WORD_LENGTH);
  const salt = toBytes(state.salt, "state.salt", WORD_LENGTH);
  const x = commitX(root, salt);
  return decodeCurveOpening(encodeCurveOpening({ n: state.n, i0, i1, key0, key1, slotHashes: state.slotHashes, x }));
}

// ---------------------------------------------------------------------------------------------------------------
// CurveSig.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A curve signature of kind 1, 3 or 4: the two words `r` and `s`, and no WebAuthn field.
 *
 * For kind 1 they are the P-256 scalars. For kinds 3 and 4 the second word is the compact form
 * `yParity << 255 | s` of a secp256k1 signature.
 */
export interface RawCurveSig {
  readonly kind: typeof KIND_P256_RAW | typeof KIND_SECP256K1_RAW | typeof KIND_SECP256K1_EIP712;
  readonly authenticatorData?: never;
  readonly clientDataFields?: never;
  readonly r: Hex32;
  readonly s: Hex32;
}

/**
 * A curve signature of kind 2: the WebAuthn fields, then the P-256 scalars `r` and `s`.
 *
 * The authenticator data is 37 to 255 bytes and the client data fields are at most 1966 bytes. The account also
 * requires the user-present and user-verified flags of the authenticator data: see `assertWebAuthnFlags`.
 */
export interface WebAuthnCurveSig {
  readonly kind: typeof KIND_P256_WEBAUTHN;
  readonly authenticatorData: Hex;
  readonly clientDataFields: Hex;
  readonly r: Hex32;
  readonly s: Hex32;
}

/** A curve signature of the kind of its key. `authenticatorData` and `clientDataFields` belong to kind 2 only. */
export type CurveSig = RawCurveSig | WebAuthnCurveSig;

function isRawKind(kind: number): kind is RawCurveSig["kind"] {
  return kind === KIND_P256_RAW || kind === KIND_SECP256K1_RAW || kind === KIND_SECP256K1_EIP712;
}

function requireAuthenticatorData(data: Uint8Array, name: string): void {
  if (data.length < AD_LEN_MIN || data.length > AD_LEN_MAX) {
    throw new CodecError(`${name} must be ${AD_LEN_MIN} to ${AD_LEN_MAX} bytes, got ${data.length}`);
  }
}

/**
 * Require the user-present and user-verified flags in the authenticator data of a kind 2 signature.
 *
 * This is a rule of the account and not of the grammar: the codec encodes and decodes authenticator data whatever
 * its flags, and the account refuses a kind 2 signature without both. Call it on a signature before submitting it.
 * Data outside 37 to 255 bytes is refused with `CodecError`, a missing flag with `SignerError`.
 */
export function assertWebAuthnFlags(authenticatorData: BytesLike, name = "authenticatorData"): void {
  const data = toBytes(authenticatorData, name);
  requireAuthenticatorData(data, name);
  const flags = data[AD_FLAGS_OFFSET] as number;
  if ((flags & AD_FLAGS_UP_UV) !== AD_FLAGS_UP_UV) {
    const found = flags.toString(16).padStart(2, "0");
    throw new SignerError(`${name}: the user-present and user-verified flags must be set, got flags 0x${found}`);
  }
}

function requireClientDataFieldsLength(length: number, name: string): void {
  if (length > CF_LEN_MAX) {
    throw new CodecError(`${name} must be at most ${CF_LEN_MAX} bytes, got ${length}`);
  }
}

export function writeCurveSig(writer: ByteWriter, sig: Encodable<CurveSig>, name = "sig"): void {
  requireObject(sig, name);
  const kind = smallUint(sig.kind, 8, `${name}.kind`);
  curveKeyLength(kind, `${name}.kind`);
  const r = toBytes(sig.r, `${name}.r`, WORD_LENGTH);
  const s = toBytes(sig.s, `${name}.s`, WORD_LENGTH);
  if (kind === KIND_P256_WEBAUTHN) {
    if (sig.authenticatorData === undefined || sig.clientDataFields === undefined) {
      throw new CodecError(`${name}: a kind 2 signature carries authenticatorData and clientDataFields`);
    }
    const authenticatorData = toBytes(sig.authenticatorData, `${name}.authenticatorData`);
    requireAuthenticatorData(authenticatorData, `${name}.authenticatorData`);
    const fields = toBytes(sig.clientDataFields, `${name}.clientDataFields`);
    requireClientDataFieldsLength(fields.length, `${name}.clientDataFields`);
    writer.uint8(authenticatorData.length, `${name}.adLen`);
    writer.bytes(authenticatorData, `${name}.authenticatorData`);
    writer.uint16(fields.length, `${name}.cfLen`);
    writer.bytes(fields, `${name}.clientDataFields`);
  } else if (sig.authenticatorData !== undefined || sig.clientDataFields !== undefined) {
    throw new CodecError(`${name}: only a kind 2 signature carries authenticatorData and clientDataFields`);
  }
  writer.hex32(r, `${name}.r`);
  writer.hex32(s, `${name}.s`);
}

/** Read the signature of a key of `kind`: the kind is not on the wire, it is the kind of the key. */
export function readCurveSig(reader: ByteReader, kind: number, name = "sig"): CurveSig {
  if (kind === KIND_P256_WEBAUTHN) {
    const adLength = reader.uint8(`${name}.adLen`);
    if (adLength < AD_LEN_MIN || adLength > AD_LEN_MAX) {
      throw new CodecError(`${name}.adLen must be ${AD_LEN_MIN} to ${AD_LEN_MAX}, got ${adLength}`);
    }
    const authenticatorData = reader.hex(adLength, `${name}.authenticatorData`);
    const cfLength = reader.uint16(`${name}.cfLen`);
    requireClientDataFieldsLength(cfLength, `${name}.cfLen`);
    const clientDataFields = reader.hex(cfLength, `${name}.clientDataFields`);
    const r = reader.hex32(`${name}.r`);
    const s = reader.hex32(`${name}.s`);
    return { kind: KIND_P256_WEBAUTHN, authenticatorData, clientDataFields, r, s };
  }
  if (!isRawKind(kind)) {
    throw new CodecError(`${name}.kind must be 1, 2, 3 or 4, got ${String(kind)}`);
  }
  const r = reader.hex32(`${name}.r`);
  const s = reader.hex32(`${name}.s`);
  return { kind, r, s };
}

/** Encode a curve signature of its own kind: 64 bytes, preceded by the WebAuthn fields for kind 2. */
export function encodeCurveSig(sig: Encodable<CurveSig>): Uint8Array {
  return encodeWith((writer) => writeCurveSig(writer, sig));
}

/** Decode the signature of a key of `kind`, exactly. */
export function decodeCurveSig(data: BytesLike, kind: number): CurveSig {
  return decodeExact(data, "sig", (reader) => readCurveSig(reader, kind));
}

// ---------------------------------------------------------------------------------------------------------------
// Calls.
// ---------------------------------------------------------------------------------------------------------------

/** One decoded call: the canonical form of the `Call` that the digests hash. */
export interface DecodedCall {
  readonly to: Address;
  /** Value in wei. On the wire it has no leading zero byte, and zero takes no byte. */
  readonly value: bigint;
  /** Gas the call must receive: a positive `uint32`. */
  readonly minCallGas: number;
  readonly data: Hex;
}

function minimalUintBytes(value: bigint, name: string): Uint8Array {
  if (value === 0n) {
    return new Uint8Array(0);
  }
  let length = 0;
  for (let rest = value; rest > 0n; rest >>= 8n) {
    length++;
  }
  return uintToBytes(value, length, name);
}

/** Write `count(1)`, then each call as `to(20) || vlen(1) || value || minCallGas(4) || dlen(3) || data`. */
export function writeCalls(writer: ByteWriter, calls: readonly Call[], name = "calls"): void {
  requireArray(calls, name);
  if (calls.length > CALLS_MAX) {
    throw new CodecError(`${name} must have at most ${CALLS_MAX} entries, got ${calls.length}`);
  }
  writer.uint8(calls.length, `${name}.count`);
  calls.forEach((call, index) => {
    const prefix = `${name}[${index}]`;
    requireObject(call, prefix);
    const to = toBytes(call.to, `${prefix}.to`, ADDRESS_LENGTH);
    const value = minimalUintBytes(toUint(call.value, 256, `${prefix}.value`), `${prefix}.value`);
    const minCallGas = toUint(call.minCallGas, 32, `${prefix}.minCallGas`);
    if (minCallGas === 0n) {
      throw new CodecError(`${prefix}.minCallGas must not be zero`);
    }
    const data = toBytes(call.data, `${prefix}.data`);
    if (data.length > CALL_DATA_LEN_MAX) {
      throw new CodecError(`${prefix}.data must be at most ${CALL_DATA_LEN_MAX} bytes, got ${data.length}`);
    }
    writer.address(to, `${prefix}.to`);
    writer.uint8(value.length, `${prefix}.vlen`);
    writer.bytes(value, `${prefix}.value`);
    writer.uint32(minCallGas, `${prefix}.minCallGas`);
    writer.uint24(data.length, `${prefix}.dlen`);
    writer.bytes(data, `${prefix}.data`);
  });
}

export function readCalls(reader: ByteReader, name = "calls"): DecodedCall[] {
  const count = reader.uint8(`${name}.count`);
  const calls: DecodedCall[] = [];
  for (let index = 0; index < count; index++) {
    const prefix = `${name}[${index}]`;
    const to = reader.address(`${prefix}.to`);
    const valueLength = reader.uint8(`${prefix}.vlen`);
    if (valueLength > WORD_LENGTH) {
      throw new CodecError(`${prefix}.vlen must be at most ${WORD_LENGTH}, got ${valueLength}`);
    }
    const valueBytes = reader.bytes(valueLength, `${prefix}.value`);
    if (valueLength !== 0 && valueBytes[0] === 0) {
      throw new CodecError(`${prefix}.value must have no leading zero byte`);
    }
    let value = 0n;
    for (const byte of valueBytes) {
      value = (value << 8n) | BigInt(byte);
    }
    const minCallGas = reader.uint32(`${prefix}.minCallGas`);
    if (minCallGas === 0) {
      throw new CodecError(`${prefix}.minCallGas must not be zero`);
    }
    const dataLength = reader.uint24(`${prefix}.dlen`);
    const data = reader.hex(dataLength, `${prefix}.data`);
    calls.push({ to, value, minCallGas, data });
  }
  return calls;
}

/** Encode the calls of a spend: at most 255, each with a positive `minCallGas`. */
export function encodeCalls(calls: readonly Call[]): Uint8Array {
  return encodeWith((writer) => writeCalls(writer, calls));
}

/** Decode the calls of a spend, exactly. */
export function decodeCalls(data: BytesLike): DecodedCall[] {
  return decodeExact(data, "calls", (reader) => readCalls(reader));
}

// ---------------------------------------------------------------------------------------------------------------
// PQ vector, HashOpening and PqOpening.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A PQ vector: the epoch and the four fingerprints of the PQ reserve.
 *
 * The four fingerprints are all zero exactly when the epoch is zero.
 */
export interface PqVector {
  readonly pqEpoch: number;
  readonly keyIds: readonly Hex32[];
}

/**
 * A PQ opening (132 bytes): a PQ vector and nothing else.
 *
 * The fields of a hash opening are refused, by the type and by the encoder, so a hash opening is not encoded as a
 * PQ opening by mistake.
 */
export interface PqOpening extends PqVector {
  readonly n?: never;
  readonly slotHashes?: never;
  readonly salt?: never;
}

/** A hash opening: the whole configuration, with every slot as its hash. It is `33 + 32 n + 132` bytes long. */
export interface HashOpening extends PqVector {
  /** Number of slots, 3 or 4. */
  readonly n: number;
  readonly slotHashes: readonly Hex32[];
  readonly salt: Hex32;
}

const HASH_OPENING_FIELDS = ["n", "slotHashes", "salt"] as const;

function requireEpochRule(pqEpoch: number, empty: boolean, name: string): void {
  if (empty && pqEpoch !== 0) {
    throw new CodecError(`${name}: pqEpoch ${pqEpoch} requires at least one nonzero fingerprint`);
  }
  if (!empty && pqEpoch === 0) {
    throw new CodecError(`${name}: pqEpoch 0 requires four zero fingerprints`);
  }
}

interface CheckedPqVector {
  readonly pqEpoch: number;
  readonly ids: readonly Uint8Array[];
}

function checkedPqVector(opening: Encodable<PqVector>, name: string): CheckedPqVector {
  requireObject(opening, name);
  const pqEpoch = smallUint(opening.pqEpoch, 32, `${name}.pqEpoch`);
  const ids = wordList(opening.keyIds, `${name}.keyIds`, PQ_SLOTS);
  requireEpochRule(pqEpoch, ids.every(isZero), name);
  return { pqEpoch, ids };
}

function writePqVector(writer: ByteWriter, vector: CheckedPqVector, name: string): void {
  writer.uint32(vector.pqEpoch, `${name}.pqEpoch`);
  writeWords(writer, vector.ids, `${name}.keyIds`);
}

function readPqVector(reader: ByteReader, name: string): PqVector {
  const pqEpoch = reader.uint32(`${name}.pqEpoch`);
  const keyIds = readWords(reader, PQ_SLOTS, `${name}.keyIds`);
  requireEpochRule(
    pqEpoch,
    keyIds.every((id) => id === ZERO_WORD),
    name,
  );
  return { pqEpoch, keyIds };
}

/** Write a PQ opening. A structure that carries a field of a hash opening is refused. */
export function writePqOpening(writer: ByteWriter, opening: Encodable<PqOpening>, name = "opening"): void {
  forbidFields(requireObject(opening, name), HASH_OPENING_FIELDS, name, "a PqOpening");
  writePqVector(writer, checkedPqVector(opening, name), name);
}

export function readPqOpening(reader: ByteReader, name = "opening"): PqOpening {
  return readPqVector(reader, name);
}

/** Encode a PQ opening: exactly 132 bytes. A hash opening is refused. */
export function encodePqOpening(opening: Encodable<PqOpening>): Uint8Array {
  return encodeWith((writer) => writePqOpening(writer, opening));
}

/** Decode a PQ opening: exactly 132 bytes. */
export function decodePqOpening(data: BytesLike): PqOpening {
  return decodeExact(data, "opening", (reader) => readPqOpening(reader));
}

/** The PQ root that a PQ opening, or the PQ vector of a hash opening, opens. */
export function pqOpeningRoot(opening: Encodable<PqOpening | HashOpening>): Hex32 {
  const vector = checkedPqVector(opening, "opening");
  return pqRoot(vector.pqEpoch, vector.ids);
}

interface CheckedHashOpening {
  readonly n: number;
  readonly hashes: readonly Uint8Array[];
  readonly vector: CheckedPqVector;
  readonly salt: Uint8Array;
}

function checkedHashOpening(opening: Encodable<HashOpening>, name: string): CheckedHashOpening {
  requireObject(opening, name);
  const n = smallUint(opening.n, 8, `${name}.n`);
  if (n !== 3 && n !== 4) {
    throw new CodecError(`${name}.n must be 3 or 4, got ${n}`);
  }
  return {
    n,
    hashes: wordList(opening.slotHashes, `${name}.slotHashes`, n),
    vector: checkedPqVector(opening, name),
    salt: toBytes(opening.salt, `${name}.salt`, WORD_LENGTH),
  };
}

export function writeHashOpening(writer: ByteWriter, opening: Encodable<HashOpening>, name = "opening"): void {
  const checked = checkedHashOpening(opening, name);
  writer.uint8(checked.n, `${name}.n`);
  writeWords(writer, checked.hashes, `${name}.slotHashes`);
  writePqVector(writer, checked.vector, name);
  writer.hex32(checked.salt, `${name}.salt`);
}

export function readHashOpening(reader: ByteReader, name = "opening"): HashOpening {
  const n = reader.uint8(`${name}.n`);
  if (n !== 3 && n !== 4) {
    throw new CodecError(`${name}.n must be 3 or 4, got ${n}`);
  }
  const slotHashes = readWords(reader, n, `${name}.slotHashes`);
  const vector = readPqVector(reader, name);
  const salt = reader.hex32(`${name}.salt`);
  return { n, slotHashes, pqEpoch: vector.pqEpoch, keyIds: vector.keyIds, salt };
}

/** Encode a hash opening. */
export function encodeHashOpening(opening: Encodable<HashOpening>): Uint8Array {
  return encodeWith((writer) => writeHashOpening(writer, opening));
}

/** Decode a hash opening, exactly. */
export function decodeHashOpening(data: BytesLike): HashOpening {
  return decodeExact(data, "opening", (reader) => readHashOpening(reader));
}

/** `commitX(pqRoot, salt)` of a hash opening. */
export function hashOpeningX(opening: Encodable<HashOpening>): Hex32 {
  const checked = checkedHashOpening(opening, "opening");
  return commitX(pqRoot(checked.vector.pqEpoch, checked.vector.ids), checked.salt);
}

/** The commitment `c` that a hash opening opens. */
export function hashOpeningCommitment(opening: Encodable<HashOpening>): Hex32 {
  const checked = checkedHashOpening(opening, "opening");
  const x = commitX(pqRoot(checked.vector.pqEpoch, checked.vector.ids), checked.salt);
  return commitC(checked.n, checked.hashes, x);
}

// ---------------------------------------------------------------------------------------------------------------
// PqSig and PqPair.
// ---------------------------------------------------------------------------------------------------------------

/** One SLH-DSA signature (7,889 bytes): the position of its key in the reserve, the public value, the signature. */
export interface PqSig {
  /** Position in the PQ reserve, 0 to 3. */
  readonly index: number;
  readonly pk: Hex32;
  /** The 7,856-byte signature. */
  readonly sig: Hex;
}

/**
 * Two PQ signatures (15,778 bytes) by two keys of the reserve.
 *
 * The grammar gives each signature a position from 0 to 3 and no order. The account requires increasing position,
 * `a.index < b.index`: see `assertPqPairOrder`.
 */
export interface PqPair {
  readonly a: PqSig;
  readonly b: PqSig;
}

interface CheckedPqSig {
  readonly index: number;
  readonly pk: Uint8Array;
  readonly signature: Uint8Array;
}

function requirePqIndex(index: number, name: string): void {
  if (index >= PQ_SLOTS) {
    throw new CodecError(`${name} must be at most ${PQ_SLOTS - 1}, got ${index}`);
  }
}

function checkedPqIndex(sig: Encodable<PqSig>, name: string): number {
  requireObject(sig, name);
  const index = smallUint(sig.index, 8, `${name}.index`);
  requirePqIndex(index, `${name}.index`);
  return index;
}

function checkedPqSig(sig: Encodable<PqSig>, name: string): CheckedPqSig {
  return {
    index: checkedPqIndex(sig, name),
    pk: toBytes(sig.pk, `${name}.pk`, SLH_PK_LEN),
    signature: toBytes(sig.sig, `${name}.sig`, SLH_SIG_LEN),
  };
}

function writeCheckedPqSig(writer: ByteWriter, sig: CheckedPqSig, name: string): void {
  writer.uint8(sig.index, `${name}.index`);
  writer.bytes(sig.pk, `${name}.pk`);
  writer.bytes(sig.signature, `${name}.sig`);
}

export function writePqSig(writer: ByteWriter, sig: Encodable<PqSig>, name = "pqSig"): void {
  writeCheckedPqSig(writer, checkedPqSig(sig, name), name);
}

export function readPqSig(reader: ByteReader, name = "pqSig"): PqSig {
  const index = reader.uint8(`${name}.index`);
  requirePqIndex(index, `${name}.index`);
  const pk = reader.hex32(`${name}.pk`);
  const sig = reader.hex(SLH_SIG_LEN, `${name}.sig`);
  return { index, pk, sig };
}

/** Encode a PQ signature: exactly 7,889 bytes. */
export function encodePqSig(sig: Encodable<PqSig>): Uint8Array {
  return encodeWith((writer) => writePqSig(writer, sig));
}

/** Decode a PQ signature: exactly 7,889 bytes. */
export function decodePqSig(data: BytesLike): PqSig {
  return decodeExact(data, "pqSig", (reader) => readPqSig(reader));
}

export function writePqPair(writer: ByteWriter, pair: Encodable<PqPair>, name = "pair"): void {
  requireObject(pair, name);
  const a = checkedPqSig(pair.a, `${name}.a`);
  const b = checkedPqSig(pair.b, `${name}.b`);
  writeCheckedPqSig(writer, a, `${name}.a`);
  writeCheckedPqSig(writer, b, `${name}.b`);
}

export function readPqPair(reader: ByteReader, name = "pair"): PqPair {
  const a = readPqSig(reader, `${name}.a`);
  const b = readPqSig(reader, `${name}.b`);
  return { a, b };
}

/**
 * Require the two signatures of a PQ pair in increasing position: `a.index < b.index`.
 *
 * This is a rule of the account and not of the grammar: the codec encodes and decodes a pair in any order, and the
 * account refuses one that is not increasing. Call it on a pair before submitting it. A position outside 0 to 3 is
 * refused with `CodecError`, a pair out of order with `SignerError`.
 */
export function assertPqPairOrder(pair: Encodable<PqPair>, name = "pair"): void {
  requireObject(pair, name);
  const a = checkedPqIndex(pair.a, `${name}.a`);
  const b = checkedPqIndex(pair.b, `${name}.b`);
  if (a >= b) {
    throw new SignerError(`${name}: requires a.index < b.index, got a.index=${a} b.index=${b}`);
  }
}

/** Encode a PQ pair: exactly 15,778 bytes. */
export function encodePqPair(pair: Encodable<PqPair>): Uint8Array {
  return encodeWith((writer) => writePqPair(writer, pair));
}

/** Decode a PQ pair: exactly 15,778 bytes. */
export function decodePqPair(data: BytesLike): PqPair {
  return decodeExact(data, "pair", (reader) => readPqPair(reader));
}

// ---------------------------------------------------------------------------------------------------------------
// Position masks and proof lists. Bit i of a mask stands for position i of the PQ reserve.
// ---------------------------------------------------------------------------------------------------------------

function idList(ids: unknown, name: string): Hex32[] {
  return wordList(ids, name, PQ_SLOTS).map((id) => bytesToHex(id));
}

/** Bit i is set when `oldKeyIds[i]` is zero and `newKeyIds[i]` is not: the additions of INIT_RESERVE. */
export function reserveMask(oldKeyIds: readonly BytesLike[], newKeyIds: readonly BytesLike[]): number {
  const oldIds = idList(oldKeyIds, "oldKeyIds");
  const newIds = idList(newKeyIds, "newKeyIds");
  let mask = 0;
  for (let position = 0; position < PQ_SLOTS; position++) {
    if (oldIds[position] === ZERO_WORD && newIds[position] !== ZERO_WORD) {
      mask |= 1 << position;
    }
  }
  return mask;
}

/** Bit j is set when `newKeyIds[j]` is nonzero and is no entry of `oldKeyIds`: the new keys of a certificate. */
export function newKeyMask(oldKeyIds: readonly BytesLike[], newKeyIds: readonly BytesLike[]): number {
  const oldIds = idList(oldKeyIds, "oldKeyIds");
  const newIds = idList(newKeyIds, "newKeyIds");
  let mask = 0;
  newIds.forEach((id, position) => {
    if (id !== ZERO_WORD && !oldIds.includes(id)) {
      mask |= 1 << position;
    }
  });
  return mask;
}

/** Bit j is set when `keyIds[j]` is nonzero: the reserve keys of a birth. */
export function nonzeroMask(keyIds: readonly BytesLike[]): number {
  let mask = 0;
  idList(keyIds, "keyIds").forEach((id, position) => {
    if (id !== ZERO_WORD) {
      mask |= 1 << position;
    }
  });
  return mask;
}

/** The positions of the set bits of a mask from 0 to 15, in increasing order. */
export function maskPositions(mask: number, name = "mask"): number[] {
  if (!Number.isInteger(mask) || mask < 0 || mask > PQ_MASK_MAX) {
    throw new CodecError(`${name} must be an integer from 0 to ${PQ_MASK_MAX}, got ${String(mask)}`);
  }
  const positions: number[] = [];
  for (let position = 0; position < PQ_SLOTS; position++) {
    if (((mask >> position) & 1) === 1) {
      positions.push(position);
    }
  }
  return positions;
}

function requireProofPosition(index: number, position: number, name: string): void {
  if (index !== position) {
    throw new CodecError(`${name}.index must be ${position}, got ${index}`);
  }
}

/** Write a proof list: one proof per set bit of `mask`, in increasing position, with no count. */
export function writePqProofs(
  writer: ByteWriter,
  proofs: readonly Encodable<PqSig>[],
  mask: number,
  name = "proofs",
): void {
  const positions = maskPositions(mask, `${name}.mask`);
  requireArray(proofs, name);
  if (proofs.length !== positions.length) {
    throw new CodecError(
      `${name} must hold one proof per position [${positions.join(", ")}], got ${proofs.length} proofs`,
    );
  }
  const checked = positions.map((position, order) => {
    const proof = checkedPqSig(proofs[order] as Encodable<PqSig>, `${name}[${order}]`);
    requireProofPosition(proof.index, position, `${name}[${order}]`);
    return proof;
  });
  checked.forEach((proof, order) => writeCheckedPqSig(writer, proof, `${name}[${order}]`));
}

/** Read a proof list: one proof per set bit of `mask`, each at its own position. */
export function readPqProofs(reader: ByteReader, mask: number, name = "proofs"): PqSig[] {
  return maskPositions(mask, `${name}.mask`).map((position, order) => {
    const proof = readPqSig(reader, `${name}[${order}]`);
    requireProofPosition(proof.index, position, `${name}[${order}]`);
    return proof;
  });
}

/** Encode a proof list for `mask`: 7,889 bytes per proof. */
export function encodePqProofs(proofs: readonly Encodable<PqSig>[], mask: number): Uint8Array {
  return encodeWith((writer) => writePqProofs(writer, proofs, mask));
}

/** Decode a proof list for `mask`, exactly. */
export function decodePqProofs(data: BytesLike, mask: number): PqSig[] {
  return decodeExact(data, "proofs", (reader) => readPqProofs(reader, mask));
}
