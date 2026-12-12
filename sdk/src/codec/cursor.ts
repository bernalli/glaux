// SPDX-License-Identifier: MIT

/**
 * Strict cursors over bytes: a bounds-checked reader and an appending writer.
 *
 * Integers are big-endian and of fixed width. The reader checks that a field lies inside its bytes before it reads
 * the field, and `assertEof` refuses any byte left over, so a decoder built on it accepts neither a truncated nor an
 * over-long input. The writer refuses a value that does not fit the width of its field. Every failure is a
 * `CodecError`.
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
  bytesToUint,
  toBytes,
  toUint,
  uintToBytes,
} from "../bytes.js";
import { CodecError } from "../errors.js";

/** Widest length prefix of `varBytes`, in bytes. */
const LENGTH_PREFIX_MAX = 4;

function checkLength(length: number, name: string): number {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new CodecError(`${name}: a length must be a non-negative integer, got ${String(length)}`);
  }
  return length;
}

function checkUintWidth(byteLength: number, name: string): number {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0 || byteLength > WORD_LENGTH) {
    throw new CodecError(`${name}: an integer is 0 to ${WORD_LENGTH} bytes wide, got ${String(byteLength)}`);
  }
  return byteLength;
}

function checkPrefixWidth(prefixLength: number, name: string): number {
  if (!Number.isSafeInteger(prefixLength) || prefixLength < 1 || prefixLength > LENGTH_PREFIX_MAX) {
    throw new CodecError(
      `${name}: a length prefix is 1 to ${LENGTH_PREFIX_MAX} bytes wide, got ${String(prefixLength)}`,
    );
  }
  return prefixLength;
}

/**
 * A forward reader over a byte string.
 *
 * Every read first checks that the field lies inside the bytes and throws a `CodecError` when the input is
 * truncated. Call `assertEof` once the last field is read: it throws when any byte is left.
 */
export class ByteReader {
  private readonly data: Uint8Array;
  private readonly label: string;
  private position = 0;

  /** Read `data` from its first byte. A `Uint8Array` is read in place, not copied. */
  constructor(data: BytesLike, name = "data") {
    this.data = toBytes(data, name);
    this.label = name;
  }

  /** Number of bytes read so far. */
  get offset(): number {
    return this.position;
  }

  /** Total number of bytes. */
  get length(): number {
    return this.data.length;
  }

  /** Number of bytes not read yet. */
  get remaining(): number {
    return this.data.length - this.position;
  }

  /** True once every byte is read. */
  isEof(): boolean {
    return this.position === this.data.length;
  }

  /** Throw unless every byte is read: a decoder that ends here accepts no trailing byte. */
  assertEof(name: string = this.label): void {
    if (this.position !== this.data.length) {
      throw new CodecError(`${name}: ${this.remaining} trailing bytes after offset ${this.position}`);
    }
  }

  /** A view of the next `length` bytes, after the bounds check. */
  private take(length: number, name: string): Uint8Array {
    checkLength(length, name);
    if (length > this.remaining) {
      throw new CodecError(
        `${name}: truncated at offset ${this.position}: ${length} bytes needed, ${this.remaining} left`,
      );
    }
    const view = this.data.subarray(this.position, this.position + length);
    this.position += length;
    return view;
  }

  /** The next `length` bytes, as a new `Uint8Array`. */
  bytes(length: number, name = "bytes"): Uint8Array {
    // `new Uint8Array(view)` copies, whatever the class of the view: `slice` of a Node `Buffer` returns a view.
    return new Uint8Array(this.take(length, name));
  }

  /** The next `length` bytes, as canonical hex text. */
  hex(length: number, name = "bytes"): Hex {
    return bytesToHex(this.take(length, name));
  }

  /** A big-endian unsigned integer of `byteLength` bytes, 0 to 32. */
  uint(byteLength: number, name = "uint"): bigint {
    return bytesToUint(this.take(checkUintWidth(byteLength, name), name));
  }

  peekUint8(name = "uint8"): number {
    if (this.remaining === 0) throw new CodecError(`${name}: truncated at offset ${this.position}`);
    return this.data[this.position]!;
  }

  uint8(name = "uint8"): number {
    return this.take(1, name)[0] as number;
  }

  uint16(name = "uint16"): number {
    const bytes = this.take(2, name);
    return ((bytes[0] as number) << 8) | (bytes[1] as number);
  }

  uint24(name = "uint24"): number {
    const bytes = this.take(3, name);
    return ((bytes[0] as number) << 16) | ((bytes[1] as number) << 8) | (bytes[2] as number);
  }

  uint32(name = "uint32"): number {
    const bytes = this.take(4, name);
    const high = ((bytes[0] as number) << 8) | (bytes[1] as number);
    const low = ((bytes[2] as number) << 8) | (bytes[3] as number);
    return high * 0x10000 + low;
  }

  uint40(name = "uint40"): bigint {
    return this.uint(5, name);
  }

  uint256(name = "uint256"): bigint {
    return this.uint(WORD_LENGTH, name);
  }

  /** The next 20 bytes, as a lowercase address. */
  address(name = "address"): Address {
    return this.hex(ADDRESS_LENGTH, name);
  }

  /** The next 32 bytes, as a hex word. */
  hex32(name = "word"): Hex32 {
    return this.hex(WORD_LENGTH, name);
  }

  /** A big-endian length of `prefixLength` bytes (1 to 4), then that many bytes. */
  varBytes(prefixLength: number, name = "bytes"): Uint8Array {
    const length = Number(this.uint(checkPrefixWidth(prefixLength, name), `${name}.length`));
    return this.bytes(length, name);
  }

  /**
   * A reader over the next `length` bytes only. This reader moves past them at once.
   *
   * Use it for a length-delimited segment: the segment cannot read beyond its own end, and `assertEof` on the
   * returned reader checks that the segment is consumed exactly.
   */
  sub(length: number, name = "segment"): ByteReader {
    return new ByteReader(this.take(length, name), name);
  }
}

/**
 * An appending writer of bytes.
 *
 * Every write checks its value: a byte string of the wrong length or an integer out of range for its width throws a
 * `CodecError`. An encoder that throws may have written part of its element: discard the writer in that case.
 */
export class ByteWriter {
  private readonly chunks: Uint8Array[] = [];
  private size = 0;

  /** Number of bytes written so far. */
  get length(): number {
    return this.size;
  }

  private push(chunk: Uint8Array): this {
    this.chunks.push(chunk);
    this.size += chunk.length;
    return this;
  }

  /** Append a byte string, of exactly `length` bytes when given. A `Uint8Array` is copied. */
  bytes(value: BytesLike, name = "bytes", length?: number): this {
    const bytes = toBytes(value, name, length);
    // `new Uint8Array(bytes)` copies, whatever the class of the value: `slice` of a Node `Buffer` returns a view.
    return this.push(typeof value === "string" ? bytes : new Uint8Array(bytes));
  }

  /** Append an unsigned integer as exactly `byteLength` big-endian bytes, 0 to 32. A width of 0 takes zero only. */
  uint(value: UintLike, byteLength: number, name = "uint"): this {
    if (checkUintWidth(byteLength, name) === 0) {
      if (toUint(value, 8 * WORD_LENGTH, name) !== 0n) {
        throw new CodecError(`${name} is out of range for uint0`);
      }
      return this.push(new Uint8Array(0));
    }
    return this.push(uintToBytes(value, byteLength, name));
  }

  uint8(value: UintLike, name = "uint8"): this {
    return this.uint(value, 1, name);
  }

  uint16(value: UintLike, name = "uint16"): this {
    return this.uint(value, 2, name);
  }

  uint24(value: UintLike, name = "uint24"): this {
    return this.uint(value, 3, name);
  }

  uint32(value: UintLike, name = "uint32"): this {
    return this.uint(value, 4, name);
  }

  uint40(value: UintLike, name = "uint40"): this {
    return this.uint(value, 5, name);
  }

  uint256(value: UintLike, name = "uint256"): this {
    return this.uint(value, WORD_LENGTH, name);
  }

  /** Append a 20-byte address. */
  address(value: BytesLike, name = "address"): this {
    return this.bytes(value, name, ADDRESS_LENGTH);
  }

  /** Append a 32-byte word. */
  hex32(value: BytesLike, name = "word"): this {
    return this.bytes(value, name, WORD_LENGTH);
  }

  /** Append the length of a byte string as `prefixLength` big-endian bytes (1 to 4), then the bytes. */
  varBytes(value: BytesLike, prefixLength: number, name = "bytes"): this {
    const bytes = toBytes(value, name);
    if (bytes.length >= 2 ** (8 * checkPrefixWidth(prefixLength, name))) {
      throw new CodecError(`${name}: ${bytes.length} bytes do not fit a length of ${prefixLength} bytes`);
    }
    this.uint(bytes.length, prefixLength, `${name}.length`);
    return this.bytes(bytes, name);
  }

  /** Everything written so far, as a new `Uint8Array`. */
  toBytes(): Uint8Array {
    const out = new Uint8Array(this.size);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }

  /** Everything written so far, as canonical hex text. */
  toHex(): Hex {
    return bytesToHex(this.toBytes());
  }
}
