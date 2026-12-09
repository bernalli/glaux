// SPDX-License-Identifier: MIT

/**
 * Kind 1, `P256_RAW`: a P-256 key that signs the 32-byte digest itself.
 *
 * The key is the 64-byte point `x || y` and the signature the two scalars `r` and `s`. The verifier is the
 * predicate of the account: it answers `false` for every input the account rejects and never throws.
 */

import { p256 } from "@noble/curves/nist";

import {
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  WORD_LENGTH,
  bytesToHex,
  bytesToUint,
  concatBytes,
  toBytes,
  uintToBytes,
} from "../bytes.js";
import type { RawCurveSig } from "../codec/primitives.js";
import { slotHash } from "../commitment.js";
import { KIND_P256_RAW, P256_POINT_LENGTH } from "../constants.js";
import { type Ballot, type Eip712Request, proofSigningHash, voterSigningHash } from "../digests.js";
import { SignerError } from "../errors.js";
import type { CurveSigner } from "./types.js";

/** Order of the P-256 group. */
export const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
/** Half the order of the P-256 group, rounded down: the largest low `s`. */
export const P256_HALF_N = P256_N >> 1n;

/** Prime of the P-256 base field: a coordinate is below it. Not part of the public interface. */
export const P256_P =0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const SEC1_UNCOMPRESSED = Uint8Array.of(0x04);

/**
 * A copy of a 32-byte private key whose scalar lies in `[1, P256_N - 1]`.
 *
 * The copy is made with `new Uint8Array`: `slice` of a Node `Buffer` is a view of the same memory, not a copy.
 */
function checkedPrivateKey(privateKey: BytesLike): Uint8Array {
  const bytes = toBytes(privateKey, "privateKey", WORD_LENGTH);
  const scalar = bytesToUint(bytes);
  if (scalar === 0n || scalar >= P256_N) {
    throw new SignerError("privateKey is not a P-256 scalar: it must be in [1, n - 1]");
  }
  return new Uint8Array(bytes);
}

/** The 64-byte public point `x || y` of a P-256 private key. */
export function p256PublicKeyFromPrivate(privateKey: BytesLike): Hex {
  return bytesToHex(p256.getPublicKey(checkedPrivateKey(privateKey), false).subarray(1));
}

/**
 * Sign a 32-byte digest with a P-256 private key.
 *
 * The digest is signed as it is, with no further hashing, and `s` is the low one of its two values. A digest
 * congruent to zero modulo the group order is refused with `SignerError`: anyone can forge a signature over it from
 * the public key alone, so the account rejects it.
 */
export function signP256Raw(digest: BytesLike, privateKey: BytesLike): RawCurveSig {
  const message = toBytes(digest, "digest", WORD_LENGTH);
  const h = bytesToUint(message);
  if (h === 0n || h === P256_N) {
    throw new SignerError("digest is congruent to zero modulo the P-256 order: the account rejects it");
  }
  const signature = p256.sign(message, checkedPrivateKey(privateKey), { lowS: true, prehash: false });
  return {
    kind: KIND_P256_RAW,
    r: bytesToHex(uintToBytes(signature.r, WORD_LENGTH)),
    s: bytesToHex(uintToBytes(signature.s, WORD_LENGTH)),
  };
}

/**
 * True when `(r, s)` is a P-256 signature of the 64-byte point `key` over the 32-byte `digest`.
 *
 * This is the predicate of the account and it never throws: a wrong length, malformed hex text, a digest congruent
 * to zero modulo the group order, a scalar outside `[1, n - 1]`, a coordinate that is not reduced and a point that
 * is not on the curve all answer `false`. A high `s` is accepted, as the account accepts it: no signature byte is
 * an identifier and replay is closed by nonces.
 */
export function verifyP256Raw(key: BytesLike, digest: BytesLike, r: BytesLike, s: BytesLike): boolean {
  try {
    const point = toBytes(key, "key", P256_POINT_LENGTH);
    const message = toBytes(digest, "digest", WORD_LENGTH);
    const rBytes = toBytes(r, "r", WORD_LENGTH);
    const sBytes = toBytes(s, "s", WORD_LENGTH);
    const rValue = bytesToUint(rBytes);
    const sValue = bytesToUint(sBytes);
    const h = bytesToUint(message);
    if (h === 0n || h === P256_N) {
      return false;
    }
    if (rValue === 0n || rValue >= P256_N || sValue === 0n || sValue >= P256_N) {
      return false;
    }
    const x = bytesToUint(point.subarray(0, WORD_LENGTH));
    const y = bytesToUint(point.subarray(WORD_LENGTH));
    if (x >= P256_P || y >= P256_P) {
      return false;
    }
    // The format is named so that a compact signature whose first byte is 0x30 is never tried as DER.
    return p256.verify(concatBytes(rBytes, sBytes), message, concatBytes(SEC1_UNCOMPRESSED, point), {
      lowS: false,
      prehash: false,
      format: "compact",
    });
  } catch {
    return false;
  }
}

/** A kind 1 signer that holds a P-256 private key in memory. */
export class P256RawSigner implements CurveSigner {
  readonly kind = KIND_P256_RAW;
  readonly key: Hex;
  readonly slotHash: Hex32;
  readonly #privateKey: Uint8Array;

  constructor(privateKey: BytesLike) {
    this.#privateKey = checkedPrivateKey(privateKey);
    this.key = p256PublicKeyFromPrivate(this.#privateKey);
    this.slotHash = slotHash(KIND_P256_RAW, this.key);
  }

  async signDigest(digest: BytesLike): Promise<RawCurveSig> {
    return signP256Raw(digest, this.#privateKey);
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
