// SPDX-License-Identifier: MIT

/**
 * Kind 2, `P256_WEBAUTHN`: a P-256 key held by a WebAuthn authenticator.
 *
 * The digest is the challenge of the assertion. The authenticator signs
 *
 *     sha256(authenticatorData || sha256(clientDataJSON))
 *     clientDataJSON = {"type":"webauthn.get","challenge":"<43 base64url characters>",<fields>}
 *
 * and the account rebuilds the clientDataJSON from the digest and the opaque `fields`, so a signature verifies
 * only when the authenticator serialized the type and the challenge first, in exactly this form. The account also
 * requires the user-present and user-verified flags of the authenticator data.
 */

import { p256 } from "@noble/curves/nist";
import { sha256 } from "@noble/hashes/sha2";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesEqual,
  bytesToHex,
  bytesToUint,
  concatBytes,
  isBytes,
  toBytes,
  toHex,
  uintToBytes,
  utf8ToBytes,
} from "../bytes.js";
import {
  type Encodable,
  type WebAuthnCurveSig,
  AD_FLAGS_OFFSET,
  AD_FLAGS_UP_UV,
  AD_LEN_MAX,
  AD_LEN_MIN,
  assertWebAuthnFlags,
} from "../codec/primitives.js";
import { slotHash } from "../commitment.js";
import { CF_LEN_MAX, KIND_P256_WEBAUTHN, P256_POINT_LENGTH, ZERO_ADDRESS } from "../constants.js";
import {
  type Ballot,
  type Eip712Request,
  buildWebAuthnClientDataJson,
  proofSigningHash,
  voterSigningHash,
  webAuthnChallengeBase64Url,
} from "../digests.js";
import { CodecError, SignerError } from "../errors.js";
import { P256_N, P256_P, p256PublicKeyFromPrivate, signP256Raw, verifyP256Raw } from "./p256Raw.js";
import type { CurveSigner, WebAuthnAssertion, WebAuthnGetFn } from "./types.js";

// ---------------------------------------------------------------------------------------------------------------
// DER.
// ---------------------------------------------------------------------------------------------------------------

const DER_SEQUENCE = 0x30;
const DER_INTEGER = 0x02;
const DER_LONG_FORM = 0x80;

function derError(reason: string): CodecError {
  return new CodecError(`signature is not a DER P-256 signature: ${reason}`);
}

/**
 * The length byte at `offset`. Only the short form is accepted: the body of a P-256 signature is at most 70 bytes,
 * so a long form is either not minimal or longer than two scalars, and the indefinite form is not DER.
 */
function derLength(bytes: Uint8Array, offset: number, name: string): number {
  const length = bytes[offset];
  if (length === undefined) {
    throw derError(`${name} is truncated`);
  }
  if (length >= DER_LONG_FORM) {
    throw derError(`the length of ${name} is not in the short form`);
  }
  return length;
}

/** The positive INTEGER at `offset`, in `[1, P256_N - 1]` and minimally encoded, and the offset that follows it. */
function derScalar(bytes: Uint8Array, offset: number, end: number, name: string): [value: bigint, next: number] {
  if (offset >= end) {
    throw derError(`${name} is missing`);
  }
  if (bytes[offset] !== DER_INTEGER) {
    throw derError(`${name} is not an INTEGER`);
  }
  const length = derLength(bytes, offset + 1, name);
  const start = offset + 2;
  const next = start + length;
  if (length === 0) {
    throw derError(`${name} is empty`);
  }
  if (next > end) {
    throw derError(`${name} is truncated`);
  }
  const first = bytes[start] as number;
  if ((first & 0x80) !== 0) {
    throw derError(`${name} is negative`);
  }
  if (first === 0 && length > 1 && ((bytes[start + 1] as number) & 0x80) === 0) {
    throw derError(`${name} has a leading zero byte it does not need`);
  }
  const value = bytesToUint(bytes.subarray(start, next));
  if (value === 0n || value >= P256_N) {
    throw derError(`${name} is outside [1, n - 1]`);
  }
  return [value, next];
}

/**
 * Parse the ASN.1 DER form of a P-256 signature, `SEQUENCE { INTEGER r, INTEGER s }`, into its two 32-byte words.
 *
 * The parser is strict: one SEQUENCE that spans the whole input, two positive INTEGERs that fill it exactly, each
 * minimally encoded and in `[1, n - 1]`, and every length in the short form. Anything else is refused with
 * `CodecError`. `s` is returned as the authenticator produced it, high or low: the account accepts both.
 */
export function parseDerEcdsaSignature(der: BytesLike): { readonly r: Hex32; readonly s: Hex32 } {
  const bytes = toBytes(der, "signature");
  if (bytes[0] !== DER_SEQUENCE) {
    throw derError("it does not start with a SEQUENCE");
  }
  const end = 2 + derLength(bytes, 1, "the SEQUENCE");
  if (end > bytes.length) {
    throw derError("the SEQUENCE is truncated");
  }
  if (end < bytes.length) {
    throw derError("bytes follow the SEQUENCE");
  }
  const [r, afterR] = derScalar(bytes, 2, end, "r");
  const [s, afterS] = derScalar(bytes, afterR, end, "s");
  if (afterS !== end) {
    throw derError("bytes follow s inside the SEQUENCE");
  }
  return { r: bytesToHex(uintToBytes(r, WORD_LENGTH)), s: bytesToHex(uintToBytes(s, WORD_LENGTH)) };
}

// ---------------------------------------------------------------------------------------------------------------
// The signed message and the client data fields.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The 32-byte message a kind 2 key signs for a digest:
 * `sha256(authenticatorData || sha256(buildWebAuthnClientDataJson(digest, clientDataFields)))`.
 *
 * The authenticator data is 37 to 255 bytes and the fields are at most 1966 bytes; anything else is refused with
 * `CodecError`. The flags of the authenticator data are not checked here: see `assertWebAuthnFlags`.
 */
export function webAuthnMessageHash(
  digest: BytesLike,
  authenticatorData: BytesLike,
  clientDataFields: BytesLike,
): Hex32 {
  const data = toBytes(authenticatorData, "authenticatorData");
  if (data.length < AD_LEN_MIN || data.length > AD_LEN_MAX) {
    throw new CodecError(`authenticatorData must be ${AD_LEN_MIN} to ${AD_LEN_MAX} bytes, got ${data.length}`);
  }
  const clientDataJson = buildWebAuthnClientDataJson(digest, clientDataFields);
  return bytesToHex(sha256(concatBytes(data, sha256(clientDataJson))));
}

/**
 * The opaque fields of a clientDataJSON that an authenticator produced for a digest: the bytes between the comma
 * that follows the challenge member and the closing brace.
 *
 * The clientDataJSON must start with `{"type":"webauthn.get","challenge":"<challenge of the digest>",` byte for
 * byte and end with `}`. One that names another type or another challenge, or that places either member elsewhere,
 * is refused with `SignerError`: the account would rebuild different bytes and reject the signature. Fields longer
 * than 1966 bytes are refused with `CodecError`.
 */
export function extractClientDataFields(digest: BytesLike, clientDataJson: BytesLike): Hex {
  const prefix = utf8ToBytes(`{"type":"webauthn.get","challenge":"${webAuthnChallengeBase64Url(digest)}",`);
  const json = toBytes(clientDataJson, "clientDataJSON");
  if (json.length < prefix.length + 1 || !bytesEqual(json.subarray(0, prefix.length), prefix)) {
    throw new SignerError(
      "clientDataJSON does not start with the webauthn.get type and the challenge of the digest, in this order",
    );
  }
  if (json[json.length - 1] !== 0x7d) {
    throw new SignerError("clientDataJSON does not end with a closing brace");
  }
  const fields = json.subarray(prefix.length, json.length - 1);
  if (fields.length > CF_LEN_MAX) {
    throw new CodecError(`the client data fields must be at most ${CF_LEN_MAX} bytes, got ${fields.length}`);
  }
  return bytesToHex(fields);
}

/**
 * True when `sig` is a kind 2 signature of the 64-byte point `key` over the 32-byte `digest`.
 *
 * This is the predicate of the account and it never throws. It answers `false` for authenticator data outside 37
 * to 255 bytes, fields longer than 1966 bytes, a missing user-present or user-verified flag, and whatever
 * `verifyP256Raw` rejects for the message `webAuthnMessageHash(digest, authenticatorData, clientDataFields)`.
 */
export function verifyWebAuthnP256(key: BytesLike, digest: BytesLike, sig: Encodable<WebAuthnCurveSig>): boolean {
  try {
    if (typeof sig !== "object" || sig === null || sig.kind !== KIND_P256_WEBAUTHN) {
      return false;
    }
    const data = toBytes(sig.authenticatorData, "authenticatorData");
    const fields = toBytes(sig.clientDataFields, "clientDataFields");
    if (data.length < AD_LEN_MIN || data.length > AD_LEN_MAX || fields.length > CF_LEN_MAX) {
      return false;
    }
    if (((data[AD_FLAGS_OFFSET] as number) & AD_FLAGS_UP_UV) !== AD_FLAGS_UP_UV) {
      return false;
    }
    return verifyP256Raw(key, webAuthnMessageHash(digest, data, fields), sig.r, sig.s);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Software signer.
// ---------------------------------------------------------------------------------------------------------------

const DEFAULT_RP_ID = "glaux.invalid";
const DEFAULT_CLIENT_DATA_FIELDS = '"origin":"https://glaux.invalid"';

/** The RP ID hash, the user-present and user-verified flags and a zero signature counter: 37 bytes. */
function defaultAuthenticatorData(): Uint8Array {
  const data = new Uint8Array(AD_LEN_MIN);
  data.set(sha256(utf8ToBytes(DEFAULT_RP_ID)));
  data[AD_FLAGS_OFFSET] = AD_FLAGS_UP_UV;
  return data;
}

/** The fixed WebAuthn fields that a `WebAuthnP256Signer` signs with. */
export interface WebAuthnP256SignerOptions {
  /** 37 to 255 bytes with the user-present and user-verified flags set. */
  readonly authenticatorData?: BytesLike;
  /** At most 1966 bytes: what follows the challenge member in the clientDataJSON, without the closing brace. */
  readonly clientDataFields?: BytesLike;
}

/**
 * A kind 2 signer that holds a P-256 private key in memory and plays the authenticator itself.
 *
 * It signs with fixed authenticator data and client data fields. By default the authenticator data is the hash of
 * the RP ID `glaux.invalid`, the user-present and user-verified flags and a zero counter, and the fields are
 * `"origin":"https://glaux.invalid"`. It is meant for tests and for keys that no authenticator holds.
 */
export class WebAuthnP256Signer implements CurveSigner {
  readonly kind = KIND_P256_WEBAUTHN;
  readonly key: Hex;
  readonly slotHash: Hex32;
  readonly authenticatorData: Hex;
  readonly clientDataFields: Hex;
  readonly #privateKey: Uint8Array;

  constructor(privateKey: BytesLike, options: WebAuthnP256SignerOptions = {}) {
    this.key = p256PublicKeyFromPrivate(privateKey);
    // A copy that the caller cannot reach: `slice` of a Node `Buffer` is a view of the same memory.
    this.#privateKey = new Uint8Array(toBytes(privateKey, "privateKey", WORD_LENGTH));
    this.slotHash = slotHash(KIND_P256_WEBAUTHN, this.key);
    const data = options.authenticatorData ?? defaultAuthenticatorData();
    assertWebAuthnFlags(data);
    const fields = toBytes(options.clientDataFields ?? utf8ToBytes(DEFAULT_CLIENT_DATA_FIELDS), "clientDataFields");
    if (fields.length > CF_LEN_MAX) {
      throw new CodecError(`clientDataFields must be at most ${CF_LEN_MAX} bytes, got ${fields.length}`);
    }
    this.authenticatorData = toHex(data, "authenticatorData");
    this.clientDataFields = bytesToHex(fields);
  }

  async signDigest(digest: BytesLike): Promise<WebAuthnCurveSig> {
    const message = webAuthnMessageHash(digest, this.authenticatorData, this.clientDataFields);
    const { r, s } = signP256Raw(message, this.#privateKey);
    return {
      kind: KIND_P256_WEBAUTHN,
      authenticatorData: this.authenticatorData,
      clientDataFields: this.clientDataFields,
      r,
      s,
    };
  }

  async signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    _readableRequest?: Eip712Request,
  ): Promise<WebAuthnCurveSig> {
    return this.signDigest(voterSigningHash(ballot, this.kind, voterIndex, voterSlotHash));
  }

  async signProof(
    account: BytesLike,
    structHash: BytesLike,
    _readableRequest?: Eip712Request,
  ): Promise<WebAuthnCurveSig> {
    return this.signDigest(proofSigningHash(account, this.kind, structHash));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Browser signer.
// ---------------------------------------------------------------------------------------------------------------

/** How a `BrowserWebAuthnSigner` reaches its authenticator. */
export interface BrowserWebAuthnSignerOptions {
  /** The RP ID of the default browser request. Ignored when `get` is given. */
  readonly rpId?: string;
  /** The credential the default browser request allows. Ignored when `get` is given. */
  readonly credentialId?: BytesLike;
  /** Replaces the default request, `navigator.credentials.get`. */
  readonly get?: WebAuthnGetFn;
}

/** The part of the browser environment the default request uses. */
interface BrowserGlobal {
  readonly navigator?: {
    readonly credentials?: { get(options: unknown): Promise<unknown> };
  };
}

/** A request through `navigator.credentials.get`, with user verification required. */
function browserGet(rpId: string | undefined, credentialId: Uint8Array | undefined): WebAuthnGetFn {
  return async (challengeBytes) => {
    const credentials = (globalThis as unknown as BrowserGlobal).navigator?.credentials;
    if (credentials === undefined || typeof credentials.get !== "function") {
      throw new SignerError("navigator.credentials is not available: pass options.get");
    }
    // Each request gets its own copy of the credential id: what one request does to it does not reach the next.
    const allowCredentials =
      credentialId === undefined ? undefined : [{ type: "public-key", id: new Uint8Array(credentialId) }];
    const publicKey = {
      challenge: challengeBytes,
      userVerification: "required",
      ...(rpId === undefined ? {} : { rpId }),
      ...(allowCredentials === undefined ? {} : { allowCredentials }),
    };
    const credential = (await credentials.get({ publicKey })) as { readonly response?: unknown } | null;
    const response = credential?.response;
    if (typeof response !== "object" || response === null) {
      throw new SignerError("the browser returned no assertion");
    }
    return response as WebAuthnAssertion;
  };
}

/** The bytes of one field of an assertion. */
function assertionBytes(value: unknown, name: string): Uint8Array {
  if (isBytes(value)) {
    return value;
  }
  if (value instanceof ArrayBuffer || Object.prototype.toString.call(value) === "[object ArrayBuffer]") {
    return new Uint8Array(value as ArrayBuffer);
  }
  throw new SignerError(`the assertion has no ${name}`);
}

/**
 * A copy of the 64-byte point `x || y` of a P-256 public key.
 *
 * Both coordinates are reduced and the point is on the curve; anything else is refused with `SignerError`. The
 * all-zero key is refused as a point that is not on the curve.
 */
function checkedPublicKey(key: BytesLike): Uint8Array {
  const point = new Uint8Array(toBytes(key, "key", P256_POINT_LENGTH));
  const x = bytesToUint(point.subarray(0, WORD_LENGTH));
  const y = bytesToUint(point.subarray(WORD_LENGTH));
  if (x >= P256_P || y >= P256_P) {
    throw new SignerError("key is not a P-256 point: a coordinate is not reduced");
  }
  try {
    p256.Point.fromBytes(concatBytes(new Uint8Array([0x04]), point)).assertValidity();
  } catch (cause) {
    throw new SignerError("key is not a P-256 point: it is not on the curve", { cause });
  }
  return point;
}

/**
 * A kind 2 signer whose key lives in a WebAuthn authenticator.
 *
 * `key` is the 64-byte point of the credential. Each signature asks the authenticator for an assertion whose
 * challenge is the digest, through `options.get` or else `navigator.credentials.get`, then turns the assertion
 * into the signature the account reads: the authenticator data, the opaque fields of the clientDataJSON and the two
 * scalars of the DER signature.
 *
 * The result is verified before it is returned. An assertion without the user-present and user-verified flags,
 * with a clientDataJSON the account would not rebuild, or signed by another key or over another challenge is
 * refused with `SignerError`.
 */
export class BrowserWebAuthnSigner implements CurveSigner {
  readonly kind = KIND_P256_WEBAUTHN;
  readonly key: Hex;
  readonly slotHash: Hex32;
  readonly #get: WebAuthnGetFn;

  constructor(key: BytesLike, options: BrowserWebAuthnSignerOptions = {}) {
    this.key = bytesToHex(checkedPublicKey(key));
    this.slotHash = slotHash(KIND_P256_WEBAUTHN, this.key);
    if (options.get !== undefined && typeof options.get !== "function") {
      throw new SignerError("options.get must be a function");
    }
    const credentialId =
      options.credentialId === undefined ? undefined : new Uint8Array(toBytes(options.credentialId, "credentialId"));
    this.#get = options.get ?? browserGet(options.rpId, credentialId);
  }

  async signDigest(digest: BytesLike): Promise<WebAuthnCurveSig> {
    return this.#assert(digest, ZERO_ADDRESS);
  }

  async signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    _readableRequest?: Eip712Request,
  ): Promise<WebAuthnCurveSig> {
    const digest = voterSigningHash(ballot, this.kind, voterIndex, voterSlotHash);
    return this.#assert(digest, toHex(ballot.account, "ballot.account", ADDRESS_LENGTH));
  }

  async signProof(
    account: BytesLike,
    structHash: BytesLike,
    _readableRequest?: Eip712Request,
  ): Promise<WebAuthnCurveSig> {
    const digest = proofSigningHash(account, this.kind, structHash);
    return this.#assert(digest, toHex(account, "account", ADDRESS_LENGTH));
  }

  async #assert(digest: BytesLike, account: Address): Promise<WebAuthnCurveSig> {
    // The request works on a copy of this copy: the assertion is checked against bytes it could not change.
    const challengeBytes = new Uint8Array(toBytes(digest, "digest", WORD_LENGTH));
    const request = {
      challenge: webAuthnChallengeBase64Url(challengeBytes),
      account,
      digest: bytesToHex(challengeBytes),
    };
    let assertion: WebAuthnAssertion;
    try {
      assertion = await this.#get(new Uint8Array(challengeBytes), request);
    } catch (cause) {
      if (cause instanceof SignerError) {
        throw cause;
      }
      throw new SignerError("the WebAuthn request failed", { cause });
    }
    if (typeof assertion !== "object" || assertion === null) {
      throw new SignerError("the WebAuthn request returned no assertion");
    }
    const authenticatorData = assertionBytes(assertion.authenticatorData, "authenticatorData");
    assertWebAuthnFlags(authenticatorData);
    const clientDataFields = extractClientDataFields(
      challengeBytes,
      assertionBytes(assertion.clientDataJSON, "clientDataJSON"),
    );
    const { r, s } = parseDerEcdsaSignature(assertionBytes(assertion.signature, "signature"));
    const sig: WebAuthnCurveSig = {
      kind: KIND_P256_WEBAUTHN,
      authenticatorData: bytesToHex(authenticatorData),
      clientDataFields,
      r,
      s,
    };
    if (!verifyWebAuthnP256(this.key, challengeBytes, sig)) {
      throw new SignerError("the assertion does not verify for this key and this digest");
    }
    return sig;
  }
}
