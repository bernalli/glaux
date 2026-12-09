// SPDX-License-Identifier: MIT

/**
 * Strict byte and hex helpers.
 *
 * Hex text is canonical only: a `0x` prefix followed by an even number of lowercase hex digits. Nothing here
 * coerces: a value that is not a `Uint8Array` or canonical hex text is rejected with a `CodecError`.
 */

import { CodecError } from "./errors.js";

/** Canonical hex text: `0x` followed by an even number of lowercase hex digits. */
export type Hex = `0x${string}`;
/** Canonical hex text of exactly 32 bytes. The length is checked at run time. */
export type Hex32 = Hex;
/** Canonical hex text of exactly 20 bytes, all lowercase. The length is checked at run time. */
export type Address = Hex;
/** A byte string given either as canonical hex text or as a `Uint8Array`. */
export type BytesLike = Hex | Uint8Array;
/** An unsigned integer given either as a `bigint` or as a safe JavaScript integer. */
export type UintLike = number | bigint;

/** Length in bytes of an EVM word. */
export const WORD_LENGTH = 32;
/** Length in bytes of an address. */
export const ADDRESS_LENGTH = 20;

const HEX_PATTERN = /^0x(?:[0-9a-f]{2})*$/;
const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, value) => value.toString(16).padStart(2, "0"));

/** True for a `Uint8Array`, including one created in another realm. */
export function isBytes(value: unknown): value is Uint8Array {
  return (
    value instanceof Uint8Array ||
    (ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === "[object Uint8Array]")
  );
}

/** Return `value` when it is a `Uint8Array` of `length` bytes (any length when omitted). */
export function assertBytes(value: unknown, name: string, length?: number): Uint8Array {
  if (!isBytes(value)) {
    throw new CodecError(`${name} must be a Uint8Array`);
  }
  if (length !== undefined && value.length !== length) {
    throw new CodecError(`${name} must be ${length} bytes, got ${value.length}`);
  }
  return value;
}

/** True for canonical hex text of `byteLength` bytes (any length when omitted). */
export function isHex(value: unknown, byteLength?: number): value is Hex {
  if (typeof value !== "string" || !HEX_PATTERN.test(value)) {
    return false;
  }
  return byteLength === undefined || value.length === 2 + 2 * byteLength;
}

/** Return `value` when it is canonical hex text of `byteLength` bytes (any length when omitted). */
export function assertHex(value: unknown, name: string, byteLength?: number): Hex {
  if (typeof value !== "string") {
    throw new CodecError(`${name} must be hex text`);
  }
  if (!HEX_PATTERN.test(value)) {
    throw new CodecError(`${name} must be 0x followed by an even number of lowercase hex digits`);
  }
  const length = (value.length - 2) / 2;
  if (byteLength !== undefined && length !== byteLength) {
    throw new CodecError(`${name} must be ${byteLength} bytes, got ${length}`);
  }
  return value as Hex;
}

/** Decode canonical hex text into a new `Uint8Array`. */
export function hexToBytes(value: unknown, name = "hex", byteLength?: number): Uint8Array {
  const hex = assertHex(value, name, byteLength);
  const out = new Uint8Array((hex.length - 2) / 2);
  for (let index = 0; index < out.length; index++) {
    out[index] = Number.parseInt(hex.slice(2 + 2 * index, 4 + 2 * index), 16);
  }
  return out;
}

/** Encode bytes as canonical hex text (`0x` when empty). */
export function bytesToHex(bytes: Uint8Array): Hex {
  assertBytes(bytes, "bytes");
  let out = "0x";
  for (const byte of bytes) {
    out += HEX_TABLE[byte] as string;
  }
  return out as Hex;
}

/** The bytes of a `BytesLike`, of `length` bytes when given. A `Uint8Array` is returned as is, not copied. */
export function toBytes(value: unknown, name: string, length?: number): Uint8Array {
  if (typeof value === "string") {
    return hexToBytes(value, name, length);
  }
  return assertBytes(value, name, length);
}

/** The canonical hex text of a `BytesLike`, of `length` bytes when given. */
export function toHex(value: unknown, name: string, length?: number): Hex {
  if (typeof value === "string") {
    return assertHex(value, name, length);
  }
  return bytesToHex(assertBytes(value, name, length));
}

/** Compare two byte strings without an early exit on the first difference. Lengths are not hidden. */
export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  assertBytes(left, "left");
  assertBytes(right, "right");
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index++) {
    difference |= (left[index] as number) ^ (right[index] as number);
  }
  return difference === 0;
}

/** Concatenate byte strings into a new `Uint8Array`. */
export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += assertBytes(part, "part").length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Encode text as UTF-8. A lone surrogate is rejected instead of being replaced. */
export function utf8ToBytes(text: string): Uint8Array {
  if (typeof text !== "string") {
    throw new CodecError("text must be a string");
  }
  const out: number[] = [];
  for (let index = 0; index < text.length; index++) {
    let code = text.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const low = text.charCodeAt(index + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) {
        throw new CodecError("text contains a lone surrogate");
      }
      code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
      index++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CodecError("text contains a lone surrogate");
    }
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return Uint8Array.from(out);
}

/** Return `value` as a `bigint` when it is an unsigned integer below `2 ** bits`. `bits` is at least 1. */
export function toUint(value: unknown, bits: number, name: string): bigint {
  if (typeof bits !== "number" || !Number.isSafeInteger(bits) || bits < 1) {
    throw new CodecError(`${name}: bits must be a positive safe integer, got ${String(bits)}`);
  }
  let result: bigint;
  if (typeof value === "bigint") {
    result = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value)) {
    result = BigInt(value);
  } else {
    throw new CodecError(`${name} must be a bigint or a safe integer`);
  }
  if (result < 0n || result >> BigInt(bits) !== 0n) {
    throw new CodecError(`${name} is out of range for uint${bits}`);
  }
  return result;
}

/** Encode an unsigned integer as exactly `byteLength` big-endian bytes. `byteLength` is at least 1. */
export function uintToBytes(value: UintLike, byteLength: number, name = "value"): Uint8Array {
  if (typeof byteLength !== "number" || !Number.isSafeInteger(byteLength) || byteLength < 1) {
    throw new CodecError(`${name}: byteLength must be a positive safe integer, got ${String(byteLength)}`);
  }
  let rest = toUint(value, 8 * byteLength, name);
  const out = new Uint8Array(byteLength);
  for (let index = byteLength - 1; index >= 0; index--) {
    out[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

/** Decode big-endian bytes as an unsigned integer (zero when empty). */
export function bytesToUint(bytes: Uint8Array): bigint {
  assertBytes(bytes, "bytes");
  let result = 0n;
  for (const byte of bytes) {
    result = (result << 8n) | BigInt(byte);
  }
  return result;
}
