// SPDX-License-Identifier: MIT

/**
 * Error classes of the SDK.
 *
 * Every error extends `GlauxError` and carries a stable `code` string. The package ships both an ES module and a
 * CommonJS build, so two copies of a class can be loaded in one process: compare `code` when `instanceof` may cross
 * that boundary.
 */

/** Stable identifiers of the error classes. */
export type GlauxErrorCode =
  | "GLAUX"
  | "CODEC"
  | "COMMITMENT"
  | "SIGNER"
  | "EQUIVOCATION"
  | "NON_CANONICAL_MANIFEST"
  | "EIP5792";

/** Base class of every error thrown by the SDK. */
export class GlauxError extends Error {
  readonly code: GlauxErrorCode;

  constructor(message: string, options?: ErrorOptions, code: GlauxErrorCode = "GLAUX") {
    super(message, options);
    this.name = "GlauxError";
    this.code = code;
  }
}

const GLAUX_ERROR_CODES: readonly string[] = [
  "GLAUX",
  "CODEC",
  "COMMITMENT",
  "SIGNER",
  "EQUIVOCATION",
  "NON_CANONICAL_MANIFEST",
  "EIP5792",
] satisfies readonly GlauxErrorCode[];

/**
 * True when `value` is an `Error` that carries one of the `code` strings of the SDK.
 *
 * It recognizes an error of the other build of the package, the CommonJS one seen from the ES module or the reverse,
 * which is not an instance of the `GlauxError` of this build.
 */
export function isGlauxErrorLike(value: unknown): value is Error & { readonly code: GlauxErrorCode } {
  if (!(value instanceof Error)) {
    return false;
  }
  const code: unknown = (value as { readonly code?: unknown }).code;
  return typeof code === "string" && GLAUX_ERROR_CODES.includes(code);
}

/** Malformed bytes, hex text, lengths or integers out of range for their encoded width. */
export class CodecError extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "CODEC");
    this.name = "CodecError";
  }
}

/** A configuration that the account commitment rules reject. */
export class CommitmentError extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "COMMITMENT");
    this.name = "CommitmentError";
  }
}

/** A signing request that a signer must refuse, or a signer that failed. */
export class SignerError extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "SIGNER");
    this.name = "SignerError";
  }
}

/** Two different payloads were presented for one signing position. */
export class EquivocationError extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "EQUIVOCATION");
    this.name = "EquivocationError";
  }
}

/** A deployment manifest that is not marked canonical was used without an explicit opt-in. */
export class NonCanonicalManifestError extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "NON_CANONICAL_MANIFEST");
    this.name = "NonCanonicalManifestError";
  }
}

/** A failure of the EIP-5792 wallet call interface. */
export class Eip5792Error extends GlauxError {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options, "EIP5792");
    this.name = "Eip5792Error";
  }
}
