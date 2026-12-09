// SPDX-License-Identifier: MIT

/**
 * Kind 4, `SECP256K1_EIP712`: a secp256k1 key that signs readable EIP-712 typed data.
 *
 * The key signs `eip712TypedDigest(account, structHash)` for one of the seven readable structs of the account, in
 * the domain `{ name: "Glaux", version: "1", verifyingContract: account }`, and the signature is in the compact
 * form of kind 3. A kind 4 key never signs a raw digest: every signer here refuses `signDigest`, and signs a vote
 * or a proof only through the readable request whose struct hash is the one being signed.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToUint,
  toBytes,
  toHex,
} from "../bytes.js";
import type { RawCurveSig } from "../codec/primitives.js";
import { slotHash } from "../commitment.js";
import { KIND_SECP256K1_EIP712, ZERO_ADDRESS } from "../constants.js";
import { checksumAddress } from "../deployments.js";
import {
  type Ballot,
  type Eip712Request,
  ballotVoteStructHash,
  buildEip712TypedData,
  eip712SigningDigest,
  eip712StructHash,
  eip712TypedDigest,
} from "../digests.js";
import { SignerError } from "../errors.js";
import {
  SECP256K1_HALF_N,
  SECP256K1_N,
  encodeCompactSecp256k1,
  secp256k1AddressFromPrivate,
  signSecp256k1Raw,
  verifySecp256k1Raw,
} from "./secp256k1Raw.js";
import type { CurveSigner, Eip1193Provider } from "./types.js";

const ETH_SIGNATURE_LENGTH = 65;
const V_OFFSET = 27;

/**
 * The compact form of a 65-byte wallet signature `r(32) || s(32) || v(1)`.
 *
 * `v` is 27 or 28, or the bare parity 0 or 1. `r` and `s` are in `[1, n - 1]`. A high `s` is folded to `n - s` and
 * the parity flipped, which is the same signature in the form the account accepts. Anything else is refused with
 * `SignerError`.
 */
export function parseEthSignatureToCompact(sig65: BytesLike): { readonly r: Hex32; readonly s: Hex32 } {
  const bytes = toBytes(sig65, "signature");
  if (bytes.length !== ETH_SIGNATURE_LENGTH) {
    throw new SignerError(`signature must be ${ETH_SIGNATURE_LENGTH} bytes, got ${bytes.length}`);
  }
  const v = bytes[2 * WORD_LENGTH] as number;
  if (v !== 0 && v !== 1 && v !== V_OFFSET && v !== V_OFFSET + 1) {
    throw new SignerError(`signature has v ${v}: it must be 27, 28, 0 or 1`);
  }
  const r = bytesToUint(bytes.subarray(0, WORD_LENGTH));
  let s = bytesToUint(bytes.subarray(WORD_LENGTH, 2 * WORD_LENGTH));
  if (r === 0n || r >= SECP256K1_N || s === 0n || s >= SECP256K1_N) {
    throw new SignerError("signature has r or s outside [1, n - 1]");
  }
  let yParity = v >= V_OFFSET ? v - V_OFFSET : v;
  if (s > SECP256K1_HALF_N) {
    s = SECP256K1_N - s;
    yParity ^= 1;
  }
  return encodeCompactSecp256k1(r, s, yParity);
}

/**
 * True when the compact signature `(r, vs)` over the readable struct hashed as `structHash`, in the EIP-712 domain
 * of `account`, recovers the 20-byte address `key`.
 *
 * This is the predicate of the account and it never throws: it answers `false` for a malformed account or struct
 * hash and for whatever `verifySecp256k1Raw` rejects over `eip712TypedDigest(account, structHash)`.
 */
export function verifySecp256k1Eip712(
  account: BytesLike,
  key: BytesLike,
  structHash: BytesLike,
  r: BytesLike,
  vs: BytesLike,
): boolean {
  try {
    return verifySecp256k1Raw(key, eip712TypedDigest(account, structHash), r, vs);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// What a kind 4 key agrees to sign.
// ---------------------------------------------------------------------------------------------------------------

function refuseRawDigest(): never {
  throw new SignerError("kind 4 keys only sign readable EIP-712 requests, never raw digests");
}

/** Return the readable vote request of a seat on a ballot, or refuse it. */
function checkedVoteRequest(
  ballot: Ballot,
  voterIndex: UintLike,
  voterSlotHash: BytesLike,
  readableRequest: Eip712Request | undefined,
): Eip712Request {
  if (readableRequest === undefined || readableRequest === null) {
    throw new SignerError("a kind 4 key votes through the readable vote request of the ballot: none was given");
  }
  const structHash = eip712StructHash(readableRequest);
  if (!readableRequest.primaryType.endsWith("Vote")) {
    throw new SignerError(`${readableRequest.primaryType} is not a vote struct`);
  }
  if (structHash !== ballotVoteStructHash(ballot, voterIndex, voterSlotHash)) {
    throw new SignerError("the readable request is not the vote of this seat on this ballot");
  }
  return readableRequest;
}

/** Return the readable `GlauxBirth` or `GlauxConfig` request of a proof, or refuse it. */
function checkedProofRequest(structHash: BytesLike, readableRequest: Eip712Request | undefined): Eip712Request {
  if (readableRequest === undefined || readableRequest === null) {
    throw new SignerError("a kind 4 key proves possession through a readable request: none was given");
  }
  const readableHash = eip712StructHash(readableRequest);
  if (readableRequest.primaryType !== "GlauxBirth" && readableRequest.primaryType !== "GlauxConfig") {
    throw new SignerError(`${readableRequest.primaryType} is not a proof struct: expected GlauxBirth or GlauxConfig`);
  }
  if (readableHash !== toHex(structHash, "structHash", WORD_LENGTH)) {
    throw new SignerError("the readable request does not hash to the struct hash of the proof");
  }
  return readableRequest;
}

// ---------------------------------------------------------------------------------------------------------------
// Software signer.
// ---------------------------------------------------------------------------------------------------------------

/** A kind 4 signer that holds a secp256k1 private key in memory. */
export class Secp256k1Eip712Signer implements CurveSigner {
  readonly kind = KIND_SECP256K1_EIP712;
  readonly key: Address;
  readonly slotHash: Hex32;
  readonly #privateKey: Uint8Array;

  constructor(privateKey: BytesLike) {
    this.key = secp256k1AddressFromPrivate(privateKey);
    // A copy that the caller cannot reach: `slice` of a Node `Buffer` is a view of the same memory.
    this.#privateKey = new Uint8Array(toBytes(privateKey, "privateKey", WORD_LENGTH));
    this.slotHash = slotHash(KIND_SECP256K1_EIP712, this.key);
  }

  /** Always refused with `SignerError`: a kind 4 key signs a readable struct, never a raw digest. */
  async signDigest(): Promise<never> {
    return refuseRawDigest();
  }

  /**
   * Sign one of the seven readable structs in the domain of `account`.
   *
   * It refuses what `buildEip712TypedData` refuses, the retired `GlauxAuthorize` envelope first of all.
   */
  async signTypedData(account: BytesLike, request: Eip712Request): Promise<RawCurveSig> {
    const { r, s } = signSecp256k1Raw(eip712SigningDigest(account, request), this.#privateKey);
    return { kind: KIND_SECP256K1_EIP712, r, s };
  }

  async signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    readableRequest?: Eip712Request,
  ): Promise<RawCurveSig> {
    const request = checkedVoteRequest(ballot, voterIndex, voterSlotHash, readableRequest);
    return this.signTypedData(ballot.account, request);
  }

  async signProof(account: BytesLike, structHash: BytesLike, readableRequest?: Eip712Request): Promise<RawCurveSig> {
    return this.signTypedData(account, checkedProofRequest(structHash, readableRequest));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Wallet signer.
// ---------------------------------------------------------------------------------------------------------------

/**
 * A kind 4 signer whose key lives in an EIP-1193 wallet.
 *
 * `key` is the address of the wallet account. Each signature sends the readable typed data to the wallet with
 * `eth_signTypedData_v4`, so the wallet displays the operation, and turns the 65-byte answer into the compact form.
 *
 * The result is verified before it is returned: an answer signed by another address or over another payload is
 * refused with `SignerError`.
 */
export class Eip1193TypedDataSigner implements CurveSigner {
  readonly kind = KIND_SECP256K1_EIP712;
  readonly key: Address;
  readonly slotHash: Hex32;
  readonly #provider: Eip1193Provider;

  constructor(key: BytesLike, provider: Eip1193Provider) {
    this.key = toHex(key, "key", ADDRESS_LENGTH);
    if (this.key === ZERO_ADDRESS) {
      throw new SignerError("key must not be the zero address");
    }
    if (typeof provider !== "object" || provider === null || typeof provider.request !== "function") {
      throw new SignerError("provider must be an EIP-1193 provider");
    }
    this.slotHash = slotHash(KIND_SECP256K1_EIP712, this.key);
    this.#provider = provider;
  }

  /** Always refused with `SignerError`: a kind 4 key signs a readable struct, never a raw digest. */
  async signDigest(): Promise<never> {
    return refuseRawDigest();
  }

  /**
   * Ask the wallet to sign one of the seven readable structs in the domain of `account`.
   *
   * It refuses what `buildEip712TypedData` refuses, before the wallet is asked.
   */
  async signTypedData(account: BytesLike, request: Eip712Request): Promise<RawCurveSig> {
    const typedData = buildEip712TypedData(account, request);
    const structHash = eip712StructHash(request);
    let answer: unknown;
    try {
      answer = await this.#provider.request({
        method: "eth_signTypedData_v4",
        params: [checksumAddress(this.key), JSON.stringify(typedData)],
      });
    } catch (cause) {
      throw new SignerError("the wallet did not sign the typed data", { cause });
    }
    if (typeof answer !== "string") {
      throw new SignerError("the wallet did not return a signature");
    }
    const { r, s } = parseEthSignatureToCompact(answer.toLowerCase() as Hex);
    if (!verifySecp256k1Eip712(account, this.key, structHash, r, s)) {
      throw new SignerError("the wallet signature does not verify for this key and this request");
    }
    return { kind: KIND_SECP256K1_EIP712, r, s };
  }

  async signVote(
    ballot: Ballot,
    voterIndex: UintLike,
    voterSlotHash: BytesLike,
    readableRequest?: Eip712Request,
  ): Promise<RawCurveSig> {
    const request = checkedVoteRequest(ballot, voterIndex, voterSlotHash, readableRequest);
    return this.signTypedData(ballot.account, request);
  }

  async signProof(account: BytesLike, structHash: BytesLike, readableRequest?: Eip712Request): Promise<RawCurveSig> {
    return this.signTypedData(account, checkedProofRequest(structHash, readableRequest));
  }
}
