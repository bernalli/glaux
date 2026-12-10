// SPDX-License-Identifier: MIT

/**
 * Public interface of the signers: the curve signers of kinds 1 to 4, their verifiers, the dispatcher over the four
 * kinds, and SLH-DSA-SHA2-128s with its signer, its verifiers and the PQ authority of the account.
 */

import { type BytesLike, ADDRESS_LENGTH, toBytes, toUint } from "../bytes.js";
import type { CurveKey, CurveSig, Encodable, WebAuthnCurveSig } from "../codec/primitives.js";
import { KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW } from "../constants.js";
import { verifyP256Raw } from "./p256Raw.js";
import { verifySecp256k1Eip712 } from "./secp256k1Eip712.js";
import { verifySecp256k1Raw } from "./secp256k1Raw.js";
import { verifyWebAuthnP256 } from "./webauthn.js";

export {
  type CurveSigner,
  type Eip1193Provider,
  type SlhCounterStore,
  type SlhSigner,
  type WebAuthnAssertion,
  type WebAuthnGetFn,
  InMemorySlhCounterStore,
} from "./types.js";

export {
  P256RawSigner,
  P256_HALF_N,
  P256_N,
  p256PublicKeyFromPrivate,
  signP256Raw,
  verifyP256Raw,
} from "./p256Raw.js";

export {
  type BrowserWebAuthnSignerOptions,
  type WebAuthnP256SignerOptions,
  BrowserWebAuthnSigner,
  WebAuthnP256Signer,
  extractClientDataFields,
  parseDerEcdsaSignature,
  verifyWebAuthnP256,
  webAuthnMessageHash,
} from "./webauthn.js";

export {
  SECP256K1_HALF_N,
  SECP256K1_N,
  Secp256k1RawSigner,
  decodeCompactSecp256k1,
  encodeCompactSecp256k1,
  secp256k1AddressFromPrivate,
  signSecp256k1Raw,
  verifySecp256k1Raw,
} from "./secp256k1Raw.js";

export {
  Eip1193TypedDataSigner,
  Secp256k1Eip712Signer,
  parseEthSignatureToCompact,
  verifySecp256k1Eip712,
} from "./secp256k1Eip712.js";

export {
  type LocalSlhSignerOptions,
  type SlhSignOptions,
  LocalSlhSigner,
  SLH_MAX_CONTEXT_LEN,
  SLH_N,
  SLH_OPTRAND_LEN,
  SLH_SEED_LEN,
  SLH_SK_LEN,
  signSlhDsaSha2_128s,
  signSlhDsaSha2_128sInternal,
  slhKeygen,
  slhPublicKeyFromSecret,
  verifyPqPair,
  verifyPqSig,
  verifySlhDsaSha2_128s,
  verifySlhDsaSha2_128sInternal,
} from "./slhDsa.js";

/**
 * True when `sig` is a valid signature of the revealed curve key `key` over a 32-byte word of `account`.
 *
 * `digestOrStructHash` is the account digest for kinds 1 to 3 (`voterSigningHash` or `proofSigningHash`) and the
 * hash of the readable EIP-712 struct for kind 4: the domain of `account` is applied here, never by the caller.
 *
 * This is the dispatcher of the account and it never throws. It answers `false` when the kinds of the key and of
 * the signature differ or are not 1 to 4, when a signature of kind 1, 3 or 4 carries a WebAuthn field, when the
 * account is not 20 bytes, and for whatever the verifier of the kind rejects.
 */
export function verifyCurveSig(
  account: BytesLike,
  key: Encodable<CurveKey>,
  digestOrStructHash: BytesLike,
  sig: Encodable<CurveSig>,
): boolean {
  try {
    if (typeof key !== "object" || key === null || typeof sig !== "object" || sig === null) {
      return false;
    }
    // Both kinds are read as numbers, so that a kind given as a bigint is the kind given as a number.
    const keyKind = Number(toUint(key.kind, 8, "key.kind"));
    const sigKind = Number(toUint(sig.kind, 8, "sig.kind"));
    if (keyKind !== sigKind) {
      return false;
    }
    toBytes(account, "account", ADDRESS_LENGTH);
    const fields = sig as { readonly authenticatorData?: unknown; readonly clientDataFields?: unknown };
    const raw = fields.authenticatorData === undefined && fields.clientDataFields === undefined;
    switch (sigKind) {
      case KIND_P256_RAW:
        return raw && verifyP256Raw(key.key, digestOrStructHash, sig.r, sig.s);
      case KIND_P256_WEBAUTHN: {
        const webAuthn = sig as Encodable<WebAuthnCurveSig>;
        return verifyWebAuthnP256(key.key, digestOrStructHash, {
          kind: KIND_P256_WEBAUTHN,
          authenticatorData: webAuthn.authenticatorData,
          clientDataFields: webAuthn.clientDataFields,
          r: webAuthn.r,
          s: webAuthn.s,
        });
      }
      case KIND_SECP256K1_RAW:
        return raw && verifySecp256k1Raw(key.key, digestOrStructHash, sig.r, sig.s);
      case KIND_SECP256K1_EIP712:
        return raw && verifySecp256k1Eip712(account, key.key, digestOrStructHash, sig.r, sig.s);
      default:
        return false;
    }
  } catch {
    return false;
  }
}

export {
  type PqCustodyBinding,
  type PqFactorKind,
  type PqReserveCustodySlot,
  type PqSeedEnvelope,
  type PqWrappingKey,
  PQ_HEALTHCHECK_CONTEXT,
  createPqHealthcheckChallenge,
  openCustodiedSlhSigner,
  rekeyPqSeedEnvelope,
  sealPqSeed,
  signPqHealthcheck,
  unsealPqSeed,
  validatePqReserveCustody,
  validatePqSeedEnvelope,
  verifyPqHealthcheck,
} from "./pqCustody.js";
