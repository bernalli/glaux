// SPDX-License-Identifier: MIT

/**
 * Interfaces of the signers: the curve signer of kinds 1 to 4, the two transports a signer can sit behind (an
 * EIP-1193 wallet and a WebAuthn authenticator) and the SLH-DSA signer with its signature counter.
 */

import { type Address, type BytesLike, type Hex, type Hex32, type UintLike, WORD_LENGTH, toHex } from "../bytes.js";
import type { CurveSig } from "../codec/primitives.js";
import type { KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW } from "../constants.js";
import type { Ballot, Eip712Request } from "../digests.js";

/** The request interface of an EIP-1193 wallet provider. */
export interface Eip1193Provider {
  request(args: { readonly method: string; readonly params?: readonly unknown[] }): Promise<unknown>;
}

/**
 * The three fields of a WebAuthn assertion response, as the authenticator produced them.
 *
 * `signature` is the ASN.1 DER form of the P-256 signature.
 */
export interface WebAuthnAssertion {
  readonly authenticatorData: Uint8Array | ArrayBuffer;
  readonly clientDataJSON: Uint8Array | ArrayBuffer;
  readonly signature: Uint8Array | ArrayBuffer;
}

/**
 * Ask an authenticator for an assertion over a digest.
 *
 * `challengeBytes` are the 32 bytes of the digest: the value of the `challenge` member of the WebAuthn request
 * options. `request.challenge` is their base64url form, as the authenticator writes it in the clientDataJSON.
 * `request.account` is the account the digest belongs to, or the zero address when the digest was given to
 * `signDigest` directly and no account is known.
 */
export type WebAuthnGetFn = (
  challengeBytes: Uint8Array,
  request: { readonly challenge: string; readonly account: Address; readonly digest: Hex32 },
) => Promise<WebAuthnAssertion>;

/**
 * A signer for one curve key of the account.
 *
 * `key` is the material of the key (the 64-byte P-256 point for kinds 1 and 2, the 20-byte address for kinds 3 and
 * 4) and `slotHash` the hash that commits it in a configuration.
 *
 * Kinds 1 to 3 sign a 32-byte digest. `signVote` signs `voterSigningHash(ballot, kind, voterIndex, voterSlotHash)`
 * and `signProof` signs `proofSigningHash(account, kind, structHash)`; `readableRequest` is ignored.
 *
 * Kind 4 signs one of the seven readable EIP-712 structs and never a raw digest. `signDigest` is refused with
 * `SignerError`. `signVote` requires `readableRequest` to be the vote struct of the seat on the ballot, and
 * `signProof` requires it to be the `GlauxBirth` or `GlauxConfig` struct whose hash is `structHash`: a request that
 * is missing or that hashes to anything else is refused with `SignerError` before the key is used.
 */
export interface CurveSigner {
  readonly kind:
    | typeof KIND_P256_RAW
    | typeof KIND_P256_WEBAUTHN
    | typeof KIND_SECP256K1_RAW
    | typeof KIND_SECP256K1_EIP712;
  readonly key: Hex;
  readonly slotHash: Hex32;
  signDigest(digest: BytesLike): Promise<CurveSig>;
  signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    readableRequest?: Eip712Request,
  ): Promise<CurveSig>;
  signProof(account: BytesLike, structHash: BytesLike, readableRequest?: Eip712Request): Promise<CurveSig>;
}

/**
 * The count of the signatures made with each SLH-DSA key, by key fingerprint.
 *
 * `incrementAndPersist` adds one to the count of `keyId` and returns the new count: 1 for the first signature. An
 * implementation must make the new count durable before it returns, so that a count is never handed out twice,
 * even across a crash. `current` returns the count without changing it: 0 for a key that has not signed.
 */
export interface SlhCounterStore {
  incrementAndPersist(keyId: Hex32): Promise<bigint> | bigint;
  current?(keyId: Hex32): Promise<bigint> | bigint;
}

/**
 * A counter store that lives in memory.
 *
 * The counts are lost with the process: use it for tests and for keys that sign within one process only.
 */
export class InMemorySlhCounterStore implements SlhCounterStore {
  readonly #counts = new Map<Hex32, bigint>();

  incrementAndPersist(keyId: Hex32): bigint {
    const id = toHex(keyId, "keyId", WORD_LENGTH);
    const next = (this.#counts.get(id) ?? 0n) + 1n;
    this.#counts.set(id, next);
    return next;
  }

  current(keyId: Hex32): bigint {
    return this.#counts.get(toHex(keyId, "keyId", WORD_LENGTH)) ?? 0n;
  }
}

/**
 * A signer for one SLH-DSA-SHA2-128s key of the PQ reserve.
 *
 * `pk` is the 32-byte public value and `keyId` its fingerprint, `keyId(pk)`. `signDigest` signs the 32-byte digest
 * of a PQ family and returns the 7,856-byte signature.
 */
export interface SlhSigner {
  readonly pk: Hex32;
  readonly keyId: Hex32;
  signDigest(digest: BytesLike): Promise<Hex>;
}
