// SPDX-License-Identifier: MIT

/**
 * Kind 3, `SECP256K1_RAW`: a secp256k1 key that signs the 32-byte digest itself.
 *
 * The key is the 20-byte address of the public key. The signature is in the compact form of EIP-2098: the word `r`
 * and the word `yParity << 255 | s`, with `s` at most half the group order. The verifier is the predicate of the
 * account: it answers `false` for every input the account rejects and never throws.
 */

import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesEqual,
  bytesToHex,
  bytesToUint,
  isBytes,
  toBytes,
  toUint,
  uintToBytes,
} from "../bytes.js";
import type { RawCurveSig } from "../codec/primitives.js";
import { slotHash } from "../commitment.js";
import { KIND_SECP256K1_RAW, ZERO_ADDRESS } from "../constants.js";
import { type Ballot, type Eip712Request, proofSigningHash, voterSigningHash } from "../digests.js";
import { SignerError } from "../errors.js";
import type { CurveSigner } from "./types.js";

/** Order of the secp256k1 group. */
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
/** Half the order of the secp256k1 group, rounded down: the largest `s` the account accepts. */
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;

const PARITY_SHIFT = 255n;
const S_MASK = (1n << PARITY_SHIFT) - 1n;

/**
 * A copy of a 32-byte private key whose scalar lies in `[1, SECP256K1_N - 1]`.
 *
 * The copy is made with `new Uint8Array`: `slice` of a Node `Buffer` is a view of the same memory, not a copy.
 */
function checkedPrivateKey(privateKey: BytesLike): Uint8Array {
  const bytes = toBytes(privateKey, "privateKey", WORD_LENGTH);
  const scalar = bytesToUint(bytes);
  if (scalar === 0n || scalar >= SECP256K1_N) {
    throw new SignerError("privateKey is not a secp256k1 scalar: it must be in [1, n - 1]");
  }
  return new Uint8Array(bytes);
}

/** The last 20 bytes of the keccak256 of an uncompressed public key without its `0x04` prefix. */
function addressOf(publicKey: Uint8Array): Uint8Array {
  return keccak_256(publicKey.subarray(1)).subarray(WORD_LENGTH - ADDRESS_LENGTH);
}

/** The address of a secp256k1 private key. */
export function secp256k1AddressFromPrivate(privateKey: BytesLike): Address {
  return bytesToHex(addressOf(secp256k1.getPublicKey(checkedPrivateKey(privateKey), false)));
}

/** A scalar given as a 32-byte word or as an unsigned integer. */
function scalarOf(value: BytesLike | UintLike, name: string): bigint {
  if (typeof value === "string" || isBytes(value)) {
    return bytesToUint(toBytes(value, name, WORD_LENGTH));
  }
  return toUint(value, 256, name);
}

function requireCompactRange(r: bigint, s: bigint): void {
  if (r === 0n || r >= SECP256K1_N) {
    throw new SignerError("r is outside [1, n - 1]");
  }
  if (s === 0n || s > SECP256K1_HALF_N) {
    throw new SignerError("s is outside [1, n / 2]: the account accepts the low s only");
  }
}

/**
 * The compact form of a secp256k1 signature: the word `r` and the word `yParity << 255 | s`.
 *
 * `r` is in `[1, n - 1]`, `s` in `[1, n / 2]` and `yParity` is 0 or 1; anything else is refused with `SignerError`.
 * A high `s` is not folded here: see `parseEthSignatureToCompact`.
 */
export function encodeCompactSecp256k1(
  r: BytesLike | UintLike,
  s: BytesLike | UintLike,
  yParity: number,
): { readonly r: Hex32; readonly s: Hex32 } {
  const rValue = scalarOf(r, "r");
  const sValue = scalarOf(s, "s");
  requireCompactRange(rValue, sValue);
  if (yParity !== 0 && yParity !== 1) {
    throw new SignerError(`yParity must be 0 or 1, got ${String(yParity)}`);
  }
  return {
    r: bytesToHex(uintToBytes(rValue, WORD_LENGTH)),
    s: bytesToHex(uintToBytes((BigInt(yParity) << PARITY_SHIFT) | sValue, WORD_LENGTH)),
  };
}

/**
 * The scalars and the parity of a compact secp256k1 signature.
 *
 * `r` outside `[1, n - 1]` and `s` outside `[1, n / 2]` are refused with `SignerError`.
 */
export function decodeCompactSecp256k1(
  r: BytesLike,
  vs: BytesLike,
): { readonly r: bigint; readonly s: bigint; readonly yParity: 0 | 1 } {
  const rValue = bytesToUint(toBytes(r, "r", WORD_LENGTH));
  const word = bytesToUint(toBytes(vs, "vs", WORD_LENGTH));
  const sValue = word & S_MASK;
  requireCompactRange(rValue, sValue);
  return { r: rValue, s: sValue, yParity: word >> PARITY_SHIFT === 1n ? 1 : 0 };
}

/**
 * Sign a 32-byte digest with a secp256k1 private key, in the compact form.
 *
 * The digest is signed as it is, with no further hashing and no message prefix, and `s` is the low one of its two
 * values. A digest congruent to zero modulo the group order is refused with `SignerError`: anyone can forge a
 * signature over it from the public key alone, so the account rejects it.
 */
export function signSecp256k1Raw(digest: BytesLike, privateKey: BytesLike): RawCurveSig {
  const message = toBytes(digest, "digest", WORD_LENGTH);
  const h = bytesToUint(message);
  if (h === 0n || h === SECP256K1_N) {
    throw new SignerError("digest is congruent to zero modulo the secp256k1 order: the account rejects it");
  }
  const signature = secp256k1.sign(message, checkedPrivateKey(privateKey), { lowS: true, prehash: false });
  return { kind: KIND_SECP256K1_RAW, ...encodeCompactSecp256k1(signature.r, signature.s, signature.recovery) };
}

/**
 * True when the compact signature `(r, vs)` over the 32-byte `digest` recovers the 20-byte address `key`.
 *
 * This is the predicate of the account and it never throws: a wrong length, malformed hex text, the zero address,
 * a digest congruent to zero modulo the group order, `r` outside `[1, n - 1]`, `s` outside `[1, n / 2]` and a
 * signature that recovers no key or another key all answer `false`. A high `s` is rejected, as the account rejects
 * it.
 */
export function verifySecp256k1Raw(key: BytesLike, digest: BytesLike, r: BytesLike, vs: BytesLike): boolean {
  try {
    const signer = toBytes(key, "key", ADDRESS_LENGTH);
    const message = toBytes(digest, "digest", WORD_LENGTH);
    if (bytesToHex(signer) === ZERO_ADDRESS) {
      return false;
    }
    const h = bytesToUint(message);
    if (h === 0n || h === SECP256K1_N) {
      return false;
    }
    const compact = decodeCompactSecp256k1(r, vs);
    const recovered = new secp256k1.Signature(compact.r, compact.s)
      .addRecoveryBit(compact.yParity)
      .recoverPublicKey(message)
      .toBytes(false);
    return bytesEqual(addressOf(recovered), signer);
  } catch {
    return false;
  }
}

/** A kind 3 signer that holds a secp256k1 private key in memory. */
export class Secp256k1RawSigner implements CurveSigner {
  readonly kind = KIND_SECP256K1_RAW;
  readonly key: Address;
  readonly slotHash: Hex32;
  readonly #privateKey: Uint8Array;

  constructor(privateKey: BytesLike) {
    this.#privateKey = checkedPrivateKey(privateKey);
    this.key = secp256k1AddressFromPrivate(this.#privateKey);
    this.slotHash = slotHash(KIND_SECP256K1_RAW, this.key);
  }

  async signDigest(digest: BytesLike): Promise<RawCurveSig> {
    return signSecp256k1Raw(digest, this.#privateKey);
  }

  async signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    _readableRequest?: Eip712Request,
  ): Promise<RawCurveSig> {
    return this.signDigest(voterSigningHash(ballot, this.kind, voterIndex, voterSlotHash));
  }

  async signProof(account: BytesLike, structHash: BytesLike, _readableRequest?: Eip712Request): Promise<RawCurveSig> {
    return this.signDigest(proofSigningHash(account, this.kind, structHash));
  }
}
