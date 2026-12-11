// SPDX-License-Identifier: MIT

/**
 * Recovery Descriptor, schema `glaux.recovery-descriptor.v1`: the non-secret record from which an account is found
 * and rebuilt on any network.
 *
 * A descriptor holds the deployment the account belongs to, its birth, the ordered configuration updates it signed,
 * the reserve changes of its certificates and one pinned state per network copy. It holds no key and no secret.
 *
 *     parseRecoveryDescriptor        JSON text to a descriptor: the text is scanned strictly, never with JSON.parse
 *     serializeRecoveryDescriptor    a descriptor to its deterministic JSON text
 *     validateDeployment             the deployment alone, optionally pinned to a trusted manifest
 *     validateRecoveryDescriptor     the whole history, replayed from the birth, with every signature verified
 *     mergeRecoveryDescriptors       two descriptors of one account into one, refusing equivocation
 *     parseChangeCertificate         the signed certificate a reserve change carries, decoded exactly
 *
 * In a descriptor every byte string is canonical hex text and every integer is exact: `chain_id` and `block_number`
 * are `bigint`, the counters are plain numbers. The JSON text writes all of them as unquoted integers, so the parser
 * reads them digit by digit: a value above `Number.MAX_SAFE_INTEGER` is never rounded.
 *
 * Errors:
 *
 *     CodecError           malformed JSON text, a malformed descriptor shape, malformed options, bytes that do not
 *                          decode as a birth segment or an update block
 *     CommitmentError      a history that the rules of the account reject: deployment, address, commitment chain,
 *                          signature, reserve change or network copy
 *     EquivocationError    two different records for one position: two updates at one `update_nonce`, two reserve
 *                          changes at one `pq_epoch`, two block hashes at one `(chain_id, block_number)`
 */

import {
  type Address,
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  assertHex,
  isBytes,
  toUint,
} from "../bytes.js";
import {
  type PqCertificate,
  type UpdateBlock,
  birthCommitment,
  decodeBirthSegment,
  decodeLegacyMigra,
  decodeMigraCalldata,
  decodePqCertificate,
  decodeUpdateBlock,
} from "../codec/operations.js";
import {
  type CurveKey,
  type CurveSig,
  type PqSig,
  curveOpeningCommitment,
} from "../codec/primitives.js";
import { moduleConfigSubject, commitC, commitX, create2Address, initHash, keyId, pqRoot, slotHash } from "../commitment.js";
import {
  EPOCH_MAX,
  EMPTY_CODE_HASH,
  KIND_P256_RAW,
  KIND_P256_WEBAUTHN,
  KIND_SECP256K1_EIP712,
  KIND_SECP256K1_RAW,
  NICK,
  OP_SET_MODULE,
  OP_ADD,
  OP_INIT_RESERVE,
  OP_REMOVE,
  OP_REPLACE,
  PQ_SLOTS,
  ZERO_ADDRESS,
  ZERO_WORD,
} from "../constants.js";
import { type DeploymentManifest, type DeploymentRole, DEPLOYMENT_MANIFEST_SCHEMA } from "../deployments.js";
import {
  birthStructHash,
  birthpqDigest,
  configDigest,
  configStructHash,
  configVoteStructHash,
  moduleConfigVoteStructHash,
  legacyMigraDigest,
  migraDigest,
  pqcertDigest,
  pqcertkeyDigest,
  pqreservekeyDigest,
  reserveConfigVoteStructHash,
  voteDigest,
  wrap,
} from "../digests.js";
import { CodecError, CommitmentError, EquivocationError, GlauxError } from "../errors.js";
import { verifyCurveSig, verifyPqSig } from "../signers/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Schema.
// ---------------------------------------------------------------------------------------------------------------

/** The only descriptor schema this module reads and writes. */
export const DESCRIPTOR_SCHEMA = "glaux.recovery-descriptor.v1";
/** Protocol version written into a descriptor that is built without an explicit one. */
export const DEFAULT_PROTOCOL_VERSION = "0.6.0";

/** Name of the operation of an update block, as a descriptor writes it. */
export type UpdateOpName = "REPLACE" | "ADD" | "REMOVE" | "INIT_RESERVE" | "SET_MODULE";

/** The contracts of the deployment an account belongs to and the creation hash of its clones. */
export interface DeploymentRef {
  /** The deterministic deployment proxy: every account is created by it with CREATE2. */
  readonly deployer: Address;
  readonly implementation: Address;
  readonly entry: Address;
  readonly p256_soft: Address;
  readonly slh_verifier: Address;
  readonly checks: Address;
  readonly cold: Address;
  /** `initHash(implementation)`. */
  readonly init_hash: Hex32;
}

/** Where a transaction was included. It is a pointer for a reader and proves nothing by itself. */
export interface TxAnchor {
  /** A `uint256`, at least 1. */
  readonly chain_id: bigint;
  /** A `uint64`. */
  readonly block_number: bigint;
  readonly tx_hash: Hex32;
}

/** The birth of the account: its first commitment and the birth segment that opens and signs it. */
export interface BirthRecord {
  readonly commitment: Hex32;
  /** The encoded `BirthSegment`. */
  readonly segment_bytes: Hex;
  readonly anchor: TxAnchor | null;
}

/** One signed configuration update. Updates are ordered by `update_nonce`, from 1, without a gap. */
export interface UpdateRecord {
  /** A `uint16`, at least 1. */
  readonly update_nonce: number;
  /** The operation of `block_bytes`. */
  readonly op: UpdateOpName;
  /** The encoded `UpdateBlock`. */
  readonly block_bytes: Hex;
  /** Where the update was applied: at most one anchor per network. */
  readonly published_on: readonly TxAnchor[];
}

/**
 * The reserve change of one certificate, placed between the signed updates of the history.
 *
 * A certificate moves `pqEpoch`, the reserve fingerprints and `pqRoot` without incrementing `updateNonce`, and
 * outside PQ mode it commits the current slots and salt again under the new root. `after_update_nonce` is the
 * `update_nonce` of the last update applied before the certificate, 0 when it follows the birth directly.
 *
 * Two keys of the current reserve sign a certificate, so a history accepts one only where the reserve already holds
 * two keys.
 */
export interface PqChangeRecord {
  /** A `uint16`. */
  readonly after_update_nonce: number;
  /** A `uint32`, at least 1. */
  readonly pq_epoch: number;
  /** The four fingerprints of the reserve after the certificate. */
  readonly key_ids: readonly Hex32[];
  /**
   * The signed certificate behind the change: one encoded `PqCertificate` under the `PqOpening` of the reserve it is
   * applied to (`encodePqCertificate`). This is the form that does not depend on the network, since the opening a
   * certificate travels with is transport. Its pair signs `GlauxPqCert(oldPqRoot, newPqRoot)` and every key it adds
   * signs `GlauxPqCertKey`, so the change is verified offline like an update.
   *
   * A record written before certificates were recorded omits it: such a record replays only with
   * `verifySignatures: false`.
   */
  readonly certificate?: Hex;
}

/** The state of the account on one network at one block. */
export interface NetworkSnapshot {
  /** A `uint256`, at least 1. */
  readonly chain_id: bigint;
  /** A `uint64`. */
  readonly block_number: bigint;
  readonly block_hash: Hex32;
  /** A `uint16`. */
  readonly update_nonce: number;
  /** A `uint32`. */
  readonly pq_epoch: number;
  readonly commitment: Hex32;
  readonly pq_root: Hex32;
  readonly mode_pq: boolean;
  /** Present after activation. All fields describe records at this snapshot's block. */
  readonly upgrade?: {
    readonly epoch: number;
    readonly target: Address;
    readonly code_hash: Hex32;
    readonly scheme: Address;
    readonly scheme_epoch: number;
    readonly scheme_code_hash: Hex32;
    readonly publication_key: Hex32;
  } | null;
  /** Optional signed MIGRA calldata preserved with this network copy. */
  readonly migra?: Hex;
}

/** A complete v1 Recovery Descriptor. */
export interface RecoveryDescriptor {
  readonly schema: typeof DESCRIPTOR_SCHEMA;
  readonly protocol_version: string;
  readonly account: Address;
  readonly deployment: DeploymentRef;
  readonly birth: BirthRecord;
  readonly updates: readonly UpdateRecord[];
  /** The certificates of the history in order. Empty for an account that never ran one. */
  readonly pq_changes: readonly PqChangeRecord[];
  readonly snapshots: readonly NetworkSnapshot[];
  /** Optional signed MIGRA calldata for offline recovery. */
  readonly migra?: Hex;
}

/**
 * The configuration that the history of a descriptor ends in: the birth, then every update and every reserve change
 * in order. It has the fields of a `ConfigState`, so it opens the next operation of the account.
 */
export interface DerivedHistoryState {
  readonly account: Address;
  /** Number of classical slots, zero for native PQ accounts. */
  readonly n: number;
  readonly slotHashes: readonly Hex32[];
  readonly pqEpoch: number;
  readonly keyIds: readonly Hex32[];
  readonly pqRoot: Hex32;
  readonly salt: Hex32;
  readonly commitment: Hex32;
  /** The `update_nonce` of the last update, 0 for a history without one. */
  readonly updateNonce: number;
}

/** Options of `validateRecoveryDescriptor`. An unknown key is refused. */
export interface ValidateDescriptorOptions {
  /**
   * A manifest the caller trusts. The six contracts and the creation hash of the descriptor must be the ones of the
   * manifest. Without it the deployment is only checked against itself.
   */
  readonly trustedManifest?: DeploymentManifest;
  /**
   * Verify every signature the descriptor carries, the certificate of every reserve change included: a reserve
   * change without its certificate is then refused. `true` when omitted. `false` checks structure and commitments
   * only, and binds a certificate that is present without verifying its signatures: use it for records whose
   * signatures were verified already.
   */
  readonly verifySignatures?: boolean;
}

/** Options of `mergeRecoveryDescriptors`: the merged descriptor is validated with them. An unknown key is refused. */
export interface MergeDescriptorOptions {
  /** See `ValidateDescriptorOptions.trustedManifest`. */
  readonly trustedManifest?: DeploymentManifest;
  /** See `ValidateDescriptorOptions.verifySignatures`. */
  readonly verifySignatures?: boolean;
}

const TOP_KEYS = ["schema", "protocol_version", "account", "deployment", "birth", "updates", "snapshots"] as const;
// A descriptor without certificates omits `pq_changes`: documents written before the field existed stay valid.
const OPTIONAL_TOP_KEYS = ["pq_changes", "migra"] as const;
const DEPLOYMENT_ADDRESS_KEYS = [
  "deployer",
  "implementation",
  "entry",
  "p256_soft",
  "slh_verifier",
  "checks",
  "cold",
] as const;
const DEPLOYMENT_KEYS = [...DEPLOYMENT_ADDRESS_KEYS, "init_hash"] as const;
const ANCHOR_KEYS = ["chain_id", "block_number", "tx_hash"] as const;
const BIRTH_KEYS = ["commitment", "segment_bytes", "anchor"] as const;
const UPDATE_KEYS = ["update_nonce", "op", "block_bytes", "published_on"] as const;
const PQ_CHANGE_KEYS = ["after_update_nonce", "pq_epoch", "key_ids"] as const;
// A change written before certificates were recorded omits `certificate`: it replays without signature checks only.
const OPTIONAL_PQ_CHANGE_KEYS = ["certificate"] as const;
const SNAPSHOT_KEYS = [
  "chain_id",
  "block_number",
  "block_hash",
  "update_nonce",
  "pq_epoch",
  "commitment",
  "pq_root",
  "mode_pq",
] as const;
const OPTION_KEYS = ["trustedManifest", "verifySignatures"] as const;

const OP_NAMES: Readonly<Record<UpdateBlock["op"], UpdateOpName>> = {
  [OP_REPLACE]: "REPLACE",
  [OP_ADD]: "ADD",
  [OP_REMOVE]: "REMOVE",
  [OP_SET_MODULE]: "SET_MODULE",
  [OP_INIT_RESERVE]: "INIT_RESERVE",
};
const OP_NAME_LIST: readonly string[] = Object.values(OP_NAMES);

/** The component contracts of a deployment and the role each one has in a deployment manifest. */
const COMPONENT_ROLES: readonly (readonly [(typeof DEPLOYMENT_ADDRESS_KEYS)[number], DeploymentRole])[] = [
  ["implementation", "I"],
  ["entry", "Entry"],
  ["p256_soft", "F"],
  ["slh_verifier", "V"],
  ["checks", "C"],
  ["cold", "R"],
];

type JsonRecord = Readonly<Record<string, unknown>>;

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) {
      deepFreeze(item);
    }
    Object.freeze(value);
  }
  return value;
}

// ---------------------------------------------------------------------------------------------------------------
// Strict JSON text.
// ---------------------------------------------------------------------------------------------------------------

/** Deepest nesting of a descriptor is five containers: this bound leaves room and stops a hostile text early. */
const JSON_DEPTH_MAX = 8;
/** Digits of `2 ** 256 - 1`: no integer of a descriptor is longer. */
const JSON_INTEGER_DIGITS_MAX = 78;
const UNICODE_ESCAPE_PATTERN = /^[0-9a-fA-F]{4}$/;
const SIMPLE_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '"'],
  ["\\", "\\"],
  ["/", "/"],
  ["b", "\b"],
  ["f", "\f"],
  ["n", "\n"],
  ["r", "\r"],
  ["t", "\t"],
]);

function isDigitCode(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

/**
 * A scanner of JSON text that keeps what `JSON.parse` loses.
 *
 * An object becomes a record without prototype and a key written twice is refused, at every depth. A number must be
 * an unsigned integer written with digits only and becomes a `bigint`: a sign, a fraction, an exponent and a leading
 * zero are refused. Strings, `true`, `false` and `null` are read as JSON defines them.
 */
export class JsonScanner {
  readonly #text: string;
  #position = 0;

  constructor(text: string) {
    this.#text = text;
  }

  /** The single value of the text. Anything but whitespace after it is refused. */
  document(): unknown {
    this.#skipWhitespace();
    const value = this.#value(1);
    this.#skipWhitespace();
    if (this.#position !== this.#text.length) {
      throw this.#fail("unexpected characters after the JSON value");
    }
    return value;
  }

  #fail(message: string): CodecError {
    return new CodecError(`descriptor JSON: ${message} at offset ${this.#position}`);
  }

  #skipWhitespace(): void {
    for (;;) {
      const code = this.#text.charCodeAt(this.#position);
      if (code !== 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) {
        return;
      }
      this.#position++;
    }
  }

  #value(depth: number): unknown {
    if (depth > JSON_DEPTH_MAX) {
      throw this.#fail("nesting is too deep");
    }
    const char = this.#text.charAt(this.#position);
    switch (char) {
      case "{":
        return this.#object(depth);
      case "[":
        return this.#array(depth);
      case '"':
        return this.#string();
      case "t":
        return this.#literal("true", true);
      case "f":
        return this.#literal("false", false);
      case "n":
        return this.#literal("null", null);
      case "-":
        throw this.#fail("a negative number is not allowed");
      case "":
        throw this.#fail("unexpected end of text");
      default:
        if (isDigitCode(char.charCodeAt(0))) {
          return this.#integer();
        }
        throw this.#fail(`unexpected character ${JSON.stringify(char)}`);
    }
  }

  #literal<T>(word: string, value: T): T {
    if (!this.#text.startsWith(word, this.#position)) {
      throw this.#fail("unknown literal");
    }
    this.#position += word.length;
    return value;
  }

  #integer(): bigint {
    const start = this.#position;
    while (isDigitCode(this.#text.charCodeAt(this.#position))) {
      this.#position++;
    }
    const digits = this.#text.substring(start, this.#position);
    const next = this.#text.charAt(this.#position);
    if (next === "." || next === "e" || next === "E") {
      throw this.#fail("a fraction or an exponent is not allowed: an integer is written with digits only");
    }
    if (digits.length > 1 && digits.startsWith("0")) {
      throw this.#fail("an integer has no leading zero");
    }
    if (digits.length > JSON_INTEGER_DIGITS_MAX) {
      throw this.#fail(`an integer has at most ${JSON_INTEGER_DIGITS_MAX} digits`);
    }
    return BigInt(digits);
  }

  #string(): string {
    const text = this.#text;
    this.#position++;
    let out = "";
    let chunkStart = this.#position;
    for (;;) {
      if (this.#position >= text.length) {
        throw this.#fail("unterminated string");
      }
      const code = text.charCodeAt(this.#position);
      if (code === 0x22) {
        out += text.substring(chunkStart, this.#position);
        this.#position++;
        return out;
      }
      if (code < 0x20) {
        throw this.#fail("unescaped control character in a string");
      }
      if (code !== 0x5c) {
        this.#position++;
        continue;
      }
      out += text.substring(chunkStart, this.#position);
      const escape = text.charAt(this.#position + 1);
      if (escape === "u") {
        const hex = text.substring(this.#position + 2, this.#position + 6);
        if (!UNICODE_ESCAPE_PATTERN.test(hex)) {
          throw this.#fail("malformed \\u escape");
        }
        out += String.fromCharCode(Number.parseInt(hex, 16));
        this.#position += 6;
      } else {
        const simple = SIMPLE_ESCAPES.get(escape);
        if (simple === undefined) {
          throw this.#fail("unknown escape sequence");
        }
        out += simple;
        this.#position += 2;
      }
      chunkStart = this.#position;
    }
  }

  #array(depth: number): unknown[] {
    this.#position++;
    const items: unknown[] = [];
    this.#skipWhitespace();
    if (this.#text.charAt(this.#position) === "]") {
      this.#position++;
      return items;
    }
    for (;;) {
      this.#skipWhitespace();
      items.push(this.#value(depth + 1));
      this.#skipWhitespace();
      const separator = this.#text.charAt(this.#position);
      if (separator === ",") {
        this.#position++;
        continue;
      }
      if (separator === "]") {
        this.#position++;
        return items;
      }
      throw this.#fail("expected , or ] in an array");
    }
  }

  #object(depth: number): Record<string, unknown> {
    this.#position++;
    const members = Object.create(null) as Record<string, unknown>;
    this.#skipWhitespace();
    if (this.#text.charAt(this.#position) === "}") {
      this.#position++;
      return members;
    }
    for (;;) {
      this.#skipWhitespace();
      if (this.#text.charAt(this.#position) !== '"') {
        throw this.#fail("expected a string key in an object");
      }
      const key = this.#string();
      if (Object.hasOwn(members, key)) {
        throw this.#fail(`duplicate key ${JSON.stringify(key)}`);
      }
      this.#skipWhitespace();
      if (this.#text.charAt(this.#position) !== ":") {
        throw this.#fail("expected : after a key");
      }
      this.#position++;
      this.#skipWhitespace();
      members[key] = this.#value(depth + 1);
      this.#skipWhitespace();
      const separator = this.#text.charAt(this.#position);
      if (separator === ",") {
        this.#position++;
        continue;
      }
      if (separator === "}") {
        this.#position++;
        return members;
      }
      throw this.#fail("expected , or } in an object");
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Strict shape. One reader serves the scanned text and a descriptor given as a value.
// ---------------------------------------------------------------------------------------------------------------

/** Return `value` when it is an object whose own keys are all known and that has every required key. */
function readRecord(
  value: unknown,
  name: string,
  required: readonly string[],
  optional: readonly string[] = [],
): JsonRecord {
  if (typeof value !== "object" || value === null || Array.isArray(value) || isBytes(value)) {
    throw new CodecError(`${name} must be an object`);
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string" || (!required.includes(key) && !optional.includes(key))) {
      throw new CodecError(`${name} has an unknown field: ${String(key)}`);
    }
  }
  for (const key of required) {
    if (!Object.hasOwn(value, key)) {
      throw new CodecError(`${name} is missing the required field ${key}`);
    }
  }
  return value as JsonRecord;
}

/** An own member of a record, `undefined` when absent. Inherited members are never read. */
function member(source: JsonRecord, key: string): unknown {
  return Object.hasOwn(source, key) ? source[key] : undefined;
}

function readList(value: unknown, name: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
  return value as readonly unknown[];
}

function readText(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new CodecError(`${name} must be a non-empty string`);
  }
  return value;
}

function readBoolean(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") {
    throw new CodecError(`${name} must be a boolean`);
  }
  return value;
}

/** An unsigned integer below `2 ** bits` and at least `minimum`. A boolean, a float and text are refused. */
function readUint(value: unknown, name: string, bits: number, minimum = 0n): bigint {
  const result = toUint(value, bits, name);
  if (result < minimum) {
    throw new CodecError(`${name} must be at least ${minimum}, got ${result}`);
  }
  return result;
}

function readSmallUint(value: unknown, name: string, bits: number, minimum = 0n): number {
  return Number(readUint(value, name, bits, minimum));
}

function readAddress(value: unknown, name: string): Address {
  return assertHex(value, name, ADDRESS_LENGTH);
}

function readWord(value: unknown, name: string): Hex32 {
  return assertHex(value, name, WORD_LENGTH);
}

/** Canonical hex text of at least one byte. */
function readPayload(value: unknown, name: string): Hex {
  const hex = assertHex(value, name);
  if (hex.length === 2) {
    throw new CodecError(`${name} must be at least 1 byte`);
  }
  return hex;
}

function readAnchor(value: unknown, name: string): TxAnchor {
  const source = readRecord(value, name, ANCHOR_KEYS);
  return {
    chain_id: readUint(member(source, "chain_id"), `${name}.chain_id`, 256, 1n),
    block_number: readUint(member(source, "block_number"), `${name}.block_number`, 64),
    tx_hash: readWord(member(source, "tx_hash"), `${name}.tx_hash`),
  };
}

function readDeployment(value: unknown, name: string): DeploymentRef {
  const source = readRecord(value, name, DEPLOYMENT_KEYS);
  return {
    deployer: readAddress(member(source, "deployer"), `${name}.deployer`),
    implementation: readAddress(member(source, "implementation"), `${name}.implementation`),
    entry: readAddress(member(source, "entry"), `${name}.entry`),
    p256_soft: readAddress(member(source, "p256_soft"), `${name}.p256_soft`),
    slh_verifier: readAddress(member(source, "slh_verifier"), `${name}.slh_verifier`),
    checks: readAddress(member(source, "checks"), `${name}.checks`),
    cold: readAddress(member(source, "cold"), `${name}.cold`),
    init_hash: readWord(member(source, "init_hash"), `${name}.init_hash`),
  };
}

function readBirth(value: unknown, name: string): BirthRecord {
  const source = readRecord(value, name, BIRTH_KEYS);
  const anchor = member(source, "anchor");
  return {
    commitment: readWord(member(source, "commitment"), `${name}.commitment`),
    segment_bytes: readPayload(member(source, "segment_bytes"), `${name}.segment_bytes`),
    anchor: anchor === null ? null : readAnchor(anchor, `${name}.anchor`),
  };
}

function readUpdate(value: unknown, name: string): UpdateRecord {
  const source = readRecord(value, name, UPDATE_KEYS);
  const op = readText(member(source, "op"), `${name}.op`);
  if (!OP_NAME_LIST.includes(op)) {
    throw new CodecError(`${name}.op must be REPLACE, ADD, REMOVE or INIT_RESERVE`);
  }
  const published = readList(member(source, "published_on"), `${name}.published_on`);
  const anchors: TxAnchor[] = [];
  for (let index = 0; index < published.length; index++) {
    anchors.push(readAnchor(published[index], `${name}.published_on[${index}]`));
  }
  return {
    update_nonce: readSmallUint(member(source, "update_nonce"), `${name}.update_nonce`, 16, 1n),
    op: op as UpdateOpName,
    block_bytes: readPayload(member(source, "block_bytes"), `${name}.block_bytes`),
    published_on: anchors,
  };
}

function readPqChange(value: unknown, name: string): PqChangeRecord {
  const source = readRecord(value, name, PQ_CHANGE_KEYS, OPTIONAL_PQ_CHANGE_KEYS);
  const ids = readList(member(source, "key_ids"), `${name}.key_ids`);
  if (ids.length !== PQ_SLOTS) {
    throw new CodecError(`${name}.key_ids must have ${PQ_SLOTS} entries, got ${ids.length}`);
  }
  const keyIds: Hex32[] = [];
  for (let index = 0; index < PQ_SLOTS; index++) {
    keyIds.push(readWord(ids[index], `${name}.key_ids[${index}]`));
  }
  const change: PqChangeRecord = {
    after_update_nonce: readSmallUint(member(source, "after_update_nonce"), `${name}.after_update_nonce`, 16),
    pq_epoch: readSmallUint(member(source, "pq_epoch"), `${name}.pq_epoch`, 32, 1n),
    key_ids: keyIds,
  };
  const certificate = member(source, "certificate");
  if (certificate === undefined) {
    return change;
  }
  return { ...change, certificate: readPayload(certificate, `${name}.certificate`) };
}

function readSnapshot(value: unknown, name: string): NetworkSnapshot {
  const source = readRecord(value, name, SNAPSHOT_KEYS, ["migra", "upgrade"]);
  const raw = member(source, "upgrade");
  let upgrade: NetworkSnapshot["upgrade"];
  if (raw === null) upgrade = null;
  else if (raw !== undefined) {
    const record = readRecord(raw, `${name}.upgrade`, ["epoch", "target", "code_hash", "scheme", "scheme_epoch", "scheme_code_hash", "publication_key"]);
    upgrade = {
      epoch: readSmallUint(record.epoch, "upgrade.epoch", 32),
      target: readAddress(record.target, "upgrade.target"),
      code_hash: readWord(record.code_hash, "upgrade.code_hash"),
      scheme: readAddress(record.scheme, "upgrade.scheme"),
      scheme_epoch: readSmallUint(record.scheme_epoch, "upgrade.scheme_epoch", 32),
      scheme_code_hash: readWord(record.scheme_code_hash, "upgrade.scheme_code_hash"),
      publication_key: readWord(record.publication_key, "upgrade.publication_key"),
    };
    // Admissible module pairs only, as the account and the Python reader require: the core carries a runtime code
    // hash, and the scheme is absent (zero address and hash) or carries one too. `keccak256("")` is no runtime.
    if (!upgrade.epoch || upgrade.target === ZERO_ADDRESS || upgrade.code_hash === ZERO_WORD ||
      upgrade.code_hash === EMPTY_CODE_HASH || upgrade.scheme_code_hash === EMPTY_CODE_HASH ||
      (upgrade.scheme === ZERO_ADDRESS) !== (upgrade.scheme_code_hash === ZERO_WORD)) {
      throw new CodecError("invalid snapshot upgrade record");
    }
  }
  return {
    chain_id: readUint(member(source, "chain_id"), `${name}.chain_id`, 256, 1n),
    block_number: readUint(member(source, "block_number"), `${name}.block_number`, 64),
    block_hash: readWord(member(source, "block_hash"), `${name}.block_hash`),
    update_nonce: readSmallUint(member(source, "update_nonce"), `${name}.update_nonce`, 16),
    pq_epoch: readSmallUint(member(source, "pq_epoch"), `${name}.pq_epoch`, 32),
    commitment: readWord(member(source, "commitment"), `${name}.commitment`),
    pq_root: readWord(member(source, "pq_root"), `${name}.pq_root`),
    ...(upgrade === undefined ? {} : { upgrade }),
    mode_pq: readBoolean(member(source, "mode_pq"), `${name}.mode_pq`),
    ...readOptionalMigra(source, name),
  };
}

function readOptionalMigra(source: JsonRecord, name: string): { migra?: Hex } {
  const value = member(source, "migra");
  return value === undefined ? {} : { migra: readPayload(value, `${name}.migra`) };
}

function readEach<T>(value: unknown, name: string, read: (item: unknown, itemName: string) => T): T[] {
  const list = readList(value, name);
  const out: T[] = [];
  for (let index = 0; index < list.length; index++) {
    out.push(read(list[index], `${name}[${index}]`));
  }
  return out;
}

/**
 * The strict, frozen form of a descriptor: every field present, of its type, of its length and in its range.
 *
 * Nothing is coerced. Hex text is lowercase with an even number of digits, an integer is a `bigint` or a safe
 * integer, and an unknown or a missing required field is refused. Absent `pq_changes` denotes an empty list.
 * Signed certificate and migration payloads are optional fields.
 */
export function readRecoveryDescriptor(value: unknown, name: string): RecoveryDescriptor {
  const source = readRecord(value, name, TOP_KEYS, OPTIONAL_TOP_KEYS);
  const schema = readText(member(source, "schema"), `${name}.schema`);
  if (schema !== DESCRIPTOR_SCHEMA) {
    throw new CodecError(`${name}.schema must be "${DESCRIPTOR_SCHEMA}"`);
  }
  const changes = member(source, "pq_changes");
  const descriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA,
    protocol_version: readText(member(source, "protocol_version"), `${name}.protocol_version`),
    account: readAddress(member(source, "account"), `${name}.account`),
    deployment: readDeployment(member(source, "deployment"), `${name}.deployment`),
    birth: readBirth(member(source, "birth"), `${name}.birth`),
    updates: readEach(member(source, "updates"), `${name}.updates`, readUpdate),
    pq_changes: changes === undefined ? [] : readEach(changes, `${name}.pq_changes`, readPqChange),
    snapshots: readEach(member(source, "snapshots"), `${name}.snapshots`, readSnapshot),
    ...readOptionalMigra(source, name),
  };
  return deepFreeze(descriptor);
}

/**
 * Parse the JSON text of a Recovery Descriptor into its typed, frozen form. No chain state is evaluated: see
 * `validateRecoveryDescriptor`.
 *
 * The text is scanned here and never given to `JSON.parse`, so that nothing is lost before it is checked:
 *
 * - a key written twice in one object is refused, at every depth;
 * - an integer keeps every digit: `chain_id` and `block_number` are returned as `bigint`;
 * - a number must be an unsigned integer written with digits only: a boolean, a sign, a fraction, an exponent and
 *   a leading zero are refused, and so is `-0`;
 * - anything after the document but whitespace is refused.
 *
 * Optional fields are `pq_changes` (empty when absent), `certificate` on a change and `migra` on the descriptor
 * or a snapshot. Hex text is `0x` followed by an even number of
 * lowercase digits, of exactly 20 bytes for an address and 32 bytes for a hash, a root or a fingerprint, and of at
 * least one byte for a certificate. Every failure is a `CodecError`.
 */
export function parseRecoveryDescriptor(text: string): RecoveryDescriptor {
  if (typeof text !== "string") {
    throw new CodecError("the descriptor text must be a string");
  }
  return readRecoveryDescriptor(new JsonScanner(text).document(), "descriptor");
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic JSON text.
// ---------------------------------------------------------------------------------------------------------------

type Emit = string | bigint | boolean | null | EmitList | EmitObject;

interface EmitList {
  readonly kind: "list";
  readonly items: readonly Emit[];
}

interface EmitObject {
  readonly kind: "object";
  readonly members: readonly (readonly [string, Emit])[];
}

const INDENT = "  ";
/** Printable ASCII without the quote and the backslash: text that is written as it is. */
const PLAIN_TEXT_PATTERN = /^[ !#-[\]-~]*$/;

function list(items: readonly Emit[]): EmitList {
  return { kind: "list", items };
}

function object(members: readonly (readonly [string, Emit])[]): EmitObject {
  return { kind: "object", members };
}

/** A JSON string in ASCII: every character outside printable ASCII is written as a `\u` escape of its code unit. */
function quote(text: string): string {
  if (PLAIN_TEXT_PATTERN.test(text)) {
    return `"${text}"`;
  }
  let out = '"';
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    switch (code) {
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += "\\\\";
        break;
      case 0x08:
        out += "\\b";
        break;
      case 0x09:
        out += "\\t";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0d:
        out += "\\r";
        break;
      default:
        out += code >= 0x20 && code <= 0x7e ? text.charAt(index) : `\\u${code.toString(16).padStart(4, "0")}`;
    }
  }
  return `${out}"`;
}

/** Two spaces per level, `": "` after a key, one member per line, `[]` and `{}` when empty. */
function emit(value: Emit, indent: string): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "string") {
    return quote(value);
  }
  if (typeof value === "bigint") {
    return value.toString(10);
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  const inner = indent + INDENT;
  if (value.kind === "list") {
    if (value.items.length === 0) {
      return "[]";
    }
    return `[\n${value.items.map((item) => inner + emit(item, inner)).join(",\n")}\n${indent}]`;
  }
  if (value.members.length === 0) {
    return "{}";
  }
  const lines = value.members.map(([key, item]) => `${inner}${quote(key)}: ${emit(item, inner)}`);
  return `{\n${lines.join(",\n")}\n${indent}}`;
}

function emitAnchor(anchor: TxAnchor): EmitObject {
  return object([
    ["chain_id", anchor.chain_id],
    ["block_number", anchor.block_number],
    ["tx_hash", anchor.tx_hash],
  ]);
}

/**
 * Serialize a descriptor to its deterministic JSON text.
 *
 * The text is ASCII, indented by two spaces, and ends with one newline. Its keys are in the order of the schema and
 * every integer is an unquoted JSON integer, whatever its size. `pq_changes` is written only when the descriptor
 * holds at least one certificate, so a descriptor without any serializes as it did before the field existed, and
 * the `certificate` of a change only when the change carries one. Optional MIGRA calldata is the last field
 * on its descriptor or snapshot.
 *
 * The descriptor is checked first as `parseRecoveryDescriptor` checks a text, and a malformed one is refused with
 * `CodecError`: nothing is coerced. The history is not validated here: see `validateRecoveryDescriptor`.
 */
export function serializeRecoveryDescriptor(descriptor: RecoveryDescriptor): string {
  const source = readRecoveryDescriptor(descriptor, "descriptor");
  const members: (readonly [string, Emit])[] = [
    ["schema", source.schema],
    ["protocol_version", source.protocol_version],
    ["account", source.account],
    [
      "deployment",
      object([
        ["deployer", source.deployment.deployer],
        ["implementation", source.deployment.implementation],
        ["entry", source.deployment.entry],
        ["p256_soft", source.deployment.p256_soft],
        ["slh_verifier", source.deployment.slh_verifier],
        ["checks", source.deployment.checks],
        ["cold", source.deployment.cold],
        ["init_hash", source.deployment.init_hash],
      ]),
    ],
    [
      "birth",
      object([
        ["commitment", source.birth.commitment],
        ["segment_bytes", source.birth.segment_bytes],
        ["anchor", source.birth.anchor === null ? null : emitAnchor(source.birth.anchor)],
      ]),
    ],
    [
      "updates",
      list(
        source.updates.map((update) =>
          object([
            ["update_nonce", BigInt(update.update_nonce)],
            ["op", update.op],
            ["block_bytes", update.block_bytes],
            ["published_on", list(update.published_on.map(emitAnchor))],
          ]),
        ),
      ),
    ],
  ];
  if (source.pq_changes.length > 0) {
    members.push([
      "pq_changes",
      list(
        source.pq_changes.map((change) => {
          const fields: (readonly [string, Emit])[] = [
            ["after_update_nonce", BigInt(change.after_update_nonce)],
            ["pq_epoch", BigInt(change.pq_epoch)],
            ["key_ids", list(change.key_ids)],
          ];
          // `certificate` is written only when the change carries one, right after `key_ids`.
          if (change.certificate !== undefined) {
            fields.push(["certificate", change.certificate]);
          }
          return object(fields);
        }),
      ),
    ]);
  }
  members.push([
    "snapshots",
    list(
      source.snapshots.map((snapshot) =>
        object([
          ["chain_id", snapshot.chain_id],
          ["block_number", snapshot.block_number],
          ["block_hash", snapshot.block_hash],
          ["update_nonce", BigInt(snapshot.update_nonce)],
          ["pq_epoch", BigInt(snapshot.pq_epoch)],
          ["commitment", snapshot.commitment],
          ["pq_root", snapshot.pq_root],
          ["mode_pq", snapshot.mode_pq],
          ...(snapshot.upgrade === undefined ? [] : [["upgrade", snapshot.upgrade === null ? null : object([
            ["epoch", BigInt(snapshot.upgrade.epoch)],
            ["target", snapshot.upgrade.target],
            ["code_hash", snapshot.upgrade.code_hash],
            ["scheme", snapshot.upgrade.scheme],
            ["scheme_epoch", BigInt(snapshot.upgrade.scheme_epoch)],
            ["scheme_code_hash", snapshot.upgrade.scheme_code_hash],
            ["publication_key", snapshot.upgrade.publication_key],
          ])] as const]),
          ...(snapshot.migra === undefined ? [] : [["migra", snapshot.migra] as const]),
        ]),
      ),
    ),
  ]);
  if (source.migra !== undefined) members.push(["migra", source.migra]);
  return `${emit(object(members), "")}\n`;
}

// ---------------------------------------------------------------------------------------------------------------
// Options.
// ---------------------------------------------------------------------------------------------------------------

interface CheckedOptions {
  readonly trustedManifest: unknown;
  readonly pinned: boolean;
  readonly verifySignatures: boolean;
}

/**
 * The options of a validation, read strictly. Only `undefined` stands for no options: `null`, an array, a value
 * that is not an object, an unknown key and a known key with a value of the wrong type are all refused, so that a
 * misspelled or an empty option never weakens a validation silently.
 */
function readOptions(options: unknown, name: string): CheckedOptions {
  if (options === undefined) {
    return { trustedManifest: undefined, pinned: false, verifySignatures: true };
  }
  const source = readRecord(options, name, [], OPTION_KEYS);
  const pinned = Object.hasOwn(source, "trustedManifest");
  const trustedManifest = member(source, "trustedManifest");
  if (pinned) {
    requireManifest(trustedManifest, `${name}.trustedManifest`);
  }
  let verifySignatures = true;
  if (Object.hasOwn(source, "verifySignatures")) {
    verifySignatures = readBoolean(member(source, "verifySignatures"), `${name}.verifySignatures`);
  }
  return { trustedManifest, pinned, verifySignatures };
}

// ---------------------------------------------------------------------------------------------------------------
// Deployment.
// ---------------------------------------------------------------------------------------------------------------

function requireManifest(manifest: unknown, name: string): JsonRecord {
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest) || isBytes(manifest)) {
    throw new CodecError(`${name} must be a deployment manifest`);
  }
  const source = manifest as JsonRecord;
  if (member(source, "schema") !== DEPLOYMENT_MANIFEST_SCHEMA) {
    throw new CodecError(`${name}.schema must be "${DEPLOYMENT_MANIFEST_SCHEMA}"`);
  }
  return source;
}

/** Require the six contracts, the deployer and the creation hash of `deployment` to be the ones of `manifest`. */
function pinDeployment(deployment: DeploymentRef, manifest: unknown): void {
  const source = requireManifest(manifest, "trustedManifest");
  const rawAddresses = member(source, "addresses");
  if (typeof rawAddresses !== "object" || rawAddresses === null || Array.isArray(rawAddresses)) {
    throw new CodecError("trustedManifest.addresses must be an object");
  }
  const addresses = rawAddresses as JsonRecord;
  const deployer = readAddress(member(source, "deployer"), "trustedManifest.deployer");
  if (deployment.deployer !== deployer) {
    throw new CommitmentError("deployment.deployer is not the deployer of the trusted manifest");
  }
  for (const [field, role] of COMPONENT_ROLES) {
    const pinned = readAddress(member(addresses, role), `trustedManifest.addresses.${role}`);
    if (deployment[field] !== pinned) {
      throw new CommitmentError(
        `deployment.${field} is not the address of ${role} in the trusted manifest: expected ${pinned}, got ${deployment[field]}`,
      );
    }
  }
  const implementation = readAddress(member(addresses, "I"), "trustedManifest.addresses.I");
  if (deployment.init_hash !== initHash(implementation)) {
    throw new CommitmentError("deployment.init_hash is not the clone creation hash of the trusted manifest");
  }
}

function checkDeployment(deployment: DeploymentRef, manifest: unknown, pinned: boolean): void {
  // The address of an account is CREATE2 from the deterministic deployment proxy only.
  if (deployment.deployer !== NICK) {
    throw new CommitmentError("deployment.deployer must be the deterministic deployment proxy");
  }
  const seen = new Set<Address>();
  for (const [field] of COMPONENT_ROLES) {
    const address = deployment[field];
    if (address === ZERO_ADDRESS || address === NICK) {
      throw new CommitmentError(`deployment.${field} must be a nonzero contract address other than the deployer`);
    }
    if (seen.has(address)) {
      throw new CommitmentError(`deployment.${field} repeats the address of another contract of the deployment`);
    }
    seen.add(address);
  }
  if (initHash(deployment.implementation) !== deployment.init_hash) {
    throw new CommitmentError("deployment.init_hash is not the clone creation hash of deployment.implementation");
  }
  if (pinned) {
    pinDeployment(deployment, manifest);
  }
}

/**
 * Validate the deployment of a descriptor.
 *
 * The deployer must be the deterministic deployment proxy, the six contracts must be nonzero, different from the
 * deployer and pairwise distinct, and `init_hash` must be `initHash(implementation)`.
 *
 * With `trustedManifest`, the deployment is also pinned to it: `implementation`, `entry`, `p256_soft`,
 * `slh_verifier`, `checks` and `cold` must be the addresses of `I`, `Entry`, `F`, `V`, `C` and `R` in the manifest,
 * and `init_hash` its clone creation hash. Without it a descriptor is only consistent with itself, and a forged one
 * can name contracts of its own.
 *
 * A malformed deployment or manifest is refused with `CodecError`, a rule that fails with `CommitmentError`.
 */
export function validateDeployment(deployment: DeploymentRef, trustedManifest?: DeploymentManifest): void {
  checkDeployment(readDeployment(deployment, "deployment"), trustedManifest, trustedManifest !== undefined);
}

// ---------------------------------------------------------------------------------------------------------------
// Replay of the history.
// ---------------------------------------------------------------------------------------------------------------

function isSecp256k1Kind(kind: number): boolean {
  return kind === KIND_SECP256K1_RAW || kind === KIND_SECP256K1_EIP712;
}

/** The other kind of the same curve: a key seated under one kind is the same key under the other. */
function siblingKind(kind: number): number {
  switch (kind) {
    case KIND_P256_RAW:
      return KIND_P256_WEBAUTHN;
    case KIND_P256_WEBAUTHN:
      return KIND_P256_RAW;
    case KIND_SECP256K1_RAW:
      return KIND_SECP256K1_EIP712;
    case KIND_SECP256K1_EIP712:
      return KIND_SECP256K1_RAW;
    default:
      throw new CommitmentError(`kind must be 1, 2, 3 or 4, got ${String(kind)}`);
  }
}

/**
 * True when two curve keys hold the same key material, whatever their kinds. Decoded keys are canonical hex text of
 * the length of their curve, so the material is the same exactly when the text is.
 */
function sameKey(left: CurveKey, right: CurveKey): boolean {
  return left.key === right.key;
}

function sameWords(left: readonly Hex32[], right: readonly Hex32[]): boolean {
  return left.length === right.length && left.every((word, index) => word === right[index]);
}

function countNonzero(ids: readonly Hex32[]): number {
  let count = 0;
  for (const id of ids) {
    if (id !== ZERO_WORD) {
      count++;
    }
  }
  return count;
}

function requireDistinctFingerprints(ids: readonly Hex32[], label: string): void {
  const seen = new Set<Hex32>();
  for (const id of ids) {
    if (id === ZERO_WORD) {
      continue;
    }
    if (seen.has(id)) {
      throw new CommitmentError(`${label}: the nonzero PQ fingerprints must be distinct`);
    }
    seen.add(id);
  }
}

/** Run a decoder and name the field of the descriptor in the `CodecError` of malformed bytes. */
function decodeField<T>(name: string, decode: () => T): T {
  try {
    return decode();
  } catch (error) {
    if (error instanceof CodecError) {
      throw new CodecError(`${name}: ${error.message}`, { cause: error });
    }
    throw error;
  }
}

function decodeRecordBlock(record: UpdateRecord): UpdateBlock {
  return decodeField(`block_bytes of update_nonce=${record.update_nonce}`, () =>
    decodeUpdateBlock(record.block_bytes),
  );
}

/** Refuse `sig` unless `key` signed the readable struct (kind 4) or the account digest (kinds 1 to 3). */
function requireCurveSig(
  account: Address,
  key: CurveKey,
  digest: Hex32,
  structHash: Hex32,
  sig: CurveSig,
  label: string,
): void {
  const signed = key.kind === KIND_SECP256K1_EIP712 ? structHash : digest;
  if (!verifyCurveSig(account, key, signed, sig)) {
    throw new CommitmentError(`${label} is not a valid kind ${key.kind} signature`);
  }
}

function requirePqSig(digest: Hex32, expectedKeyId: Hex32, proof: PqSig, label: string): void {
  if (!verifyPqSig(digest, expectedKeyId, proof)) {
    throw new CommitmentError(`${label} is not a valid SLH-DSA signature`);
  }
}

/** The state the birth of a descriptor creates, once every rule of a birth holds. */
function replayBirth(descriptor: RecoveryDescriptor, verifySignatures: boolean): DerivedHistoryState {
  const { account, birth, deployment } = descriptor;
  const segment = decodeField("birth.segment_bytes", () => decodeBirthSegment(birth.segment_bytes));
  const opening = segment.opening;
  const commitment = birthCommitment(segment);
  if (commitment !== birth.commitment) {
    throw new CommitmentError("birth.commitment is not the commitment that the birth segment opens");
  }
  if (create2Address(commitment, deployment.init_hash, deployment.deployer) !== account) {
    throw new CommitmentError("account is not the CREATE2 address of birth.commitment and deployment.init_hash");
  }
  if (opening.salt !== ZERO_WORD) {
    throw new CommitmentError("the birth salt must be zero");
  }
  if (opening.pqEpoch !== (countNonzero(opening.keyIds) === 0 ? 0 : 1)) {
    throw new CommitmentError("the birth pqEpoch must be 1 with a PQ reserve and 0 without one");
  }
  requireDistinctFingerprints(opening.keyIds, "birth");
  for (const proof of segment.pqProofs) {
    if (keyId(proof.pk) !== opening.keyIds[proof.index]) {
      throw new CommitmentError(`birth proof of PQ key ${proof.index}: the public value has another fingerprint`);
    }
  }
  if (segment.curveProofs.length !== opening.n) {
    throw new CommitmentError("the birth segment must prove every classical slot");
  }
  for (let index = 0; index < segment.curveProofs.length; index++) {
    const key = (segment.curveProofs[index] as (typeof segment.curveProofs)[number]).key;
    if (isSecp256k1Kind(key.kind) && key.key === ZERO_ADDRESS) {
      throw new CommitmentError(`birth classical slot ${index} holds the zero address`);
    }
    if (slotHash(key.kind, key.key) !== opening.slotHashes[index]) {
      throw new CommitmentError(`birth classical slot ${index}: the key is not the one the opening commits`);
    }
    for (let earlier = 0; earlier < index; earlier++) {
      const other = (segment.curveProofs[earlier] as (typeof segment.curveProofs)[number]).key;
      if (sameKey(other, key)) {
        throw new CommitmentError(`birth classical slots ${earlier} and ${index} hold the same key material`);
      }
    }
  }
  if (verifySignatures) {
    segment.curveProofs.forEach((proof, index) => {
      const structHash = birthStructHash(commitment, index, opening.slotHashes[index] as Hex32);
      requireCurveSig(
        account,
        proof.key,
        wrap(account, structHash),
        structHash,
        proof.sig,
        `birth proof of classical slot ${index}`,
      );
    });
    for (const proof of segment.pqProofs) {
      const id = opening.keyIds[proof.index] as Hex32;
      requirePqSig(
        birthpqDigest(account, commitment, proof.index, id),
        id,
        proof,
        `birth proof of PQ key ${proof.index}`,
      );
    }
  }
  return deepFreeze({
    account,
    n: opening.n,
    slotHashes: [...opening.slotHashes],
    pqEpoch: opening.pqEpoch,
    keyIds: [...opening.keyIds],
    pqRoot: pqRoot(opening.pqEpoch, opening.keyIds),
    salt: opening.salt,
    commitment,
    updateNonce: 0,
  });
}

/** Refuse a candidate key that is the zero address or that another slot already holds, under either kind. */
function requireFreshCandidate(
  candidate: CurveKey,
  slotHashes: readonly Hex32[],
  targetIndex: number,
  label: string,
): void {
  if (isSecp256k1Kind(candidate.kind) && candidate.key === ZERO_ADDRESS) {
    throw new CommitmentError(`${label}: the incoming key is the zero address`);
  }
  const own = slotHash(candidate.kind, candidate.key);
  const twin = slotHash(siblingKind(candidate.kind), candidate.key);
  for (let position = 0; position < slotHashes.length; position++) {
    if (position !== targetIndex && (slotHashes[position] === own || slotHashes[position] === twin)) {
      throw new CommitmentError(`${label}: the incoming key is already the key of slot ${position}`);
    }
  }
}

/**
 * Verify both votes of an update block, then the possession proof of its incoming key or of its reserve keys.
 *
 * `state` is the configuration the block opens. A voter of kinds 1 to 3 signs the `GlauxVote` of the configuration
 * digest; a kind 4 voter signs the readable `GlauxConfigVote`, or `GlauxReserveConfigVote` for INIT_RESERVE.
 */
function verifyUpdateSignatures(
  state: DerivedHistoryState,
  block: UpdateBlock,
  updateNonce: number,
  subject: Hex32,
  newPqEpoch: number,
  newPqRoot: Hex32,
): void {
  const { account } = state;
  const opening = block.opening;
  const label = `update_nonce=${updateNonce}`;
  const operationDigest = configDigest(account, updateNonce, block.op, block.index, subject, block.newSalt);
  const voters = [
    [opening.i0, opening.key0, block.sig0],
    [opening.i1, opening.key1, block.sig1],
  ] as const;
  for (const [voterIndex, key, sig] of voters) {
    const voterSlotHash = opening.slotHashes[voterIndex] as Hex32;
    const voteStruct =
      block.op === OP_INIT_RESERVE
        ? reserveConfigVoteStructHash(
            updateNonce,
            state.pqRoot,
            newPqEpoch,
            block.newKeyIds,
            block.newSalt,
            voterIndex,
            voterSlotHash,
          )
        : block.op === OP_SET_MODULE
          ? moduleConfigVoteStructHash(updateNonce, block, block.newSalt, voterIndex, voterSlotHash)
          : configVoteStructHash(
            updateNonce,
            block.op,
            block.index,
            subject,
            block.newSalt,
            voterIndex,
            voterSlotHash,
          );
    requireCurveSig(
      account,
      key,
      voteDigest(account, operationDigest, voterIndex, voterSlotHash),
      voteStruct,
      sig,
      `${label} vote of slot ${voterIndex}`,
    );
  }
  if (block.op === OP_REPLACE || block.op === OP_ADD) {
    // The candidate signs the change itself: the configuration digest, or `GlauxConfig` as typed data for kind 4.
    requireCurveSig(
      account,
      block.newKey,
      operationDigest,
      configStructHash(updateNonce, block.op, block.index, subject, block.newSalt),
      block.newSig,
      `${label} possession proof of the incoming key`,
    );
  } else if (block.op === OP_INIT_RESERVE) {
    for (const proof of block.reserveProofs) {
      const id = block.newKeyIds[proof.index] as Hex32;
      requirePqSig(
        pqreservekeyDigest(account, operationDigest, state.pqRoot, newPqRoot, proof.index, id),
        id,
        proof,
        `${label} possession proof of PQ key ${proof.index}`,
      );
    }
  }
}

/** The state after one update block, once the block opens `state` and every rule of its operation holds. */
function applyUpdate(
  state: DerivedHistoryState,
  record: UpdateRecord,
  verifySignatures: boolean,
): DerivedHistoryState {
  const label = `update_nonce=${record.update_nonce}`;
  const block = decodeRecordBlock(record);
  if (OP_NAMES[block.op] !== record.op) {
    throw new CommitmentError(
      `${label}: op ${record.op} disagrees with block_bytes, which hold ${OP_NAMES[block.op]}`,
    );
  }
  const opening = block.opening;
  if (curveOpeningCommitment(opening) !== state.commitment) {
    throw new CommitmentError(`${label}: the block does not open the commitment of the history`);
  }
  if (opening.n !== state.n || !sameWords(opening.slotHashes, state.slotHashes)) {
    throw new CommitmentError(`${label}: the block opens other slots than the history holds`);
  }
  if (block.pqRoot !== state.pqRoot || block.oldSalt !== state.salt) {
    throw new CommitmentError(`${label}: pqRoot or oldSalt disagrees with the history`);
  }
  if (sameKey(opening.key0, opening.key1)) {
    throw new CommitmentError(`${label}: the two voters hold the same key material`);
  }

  let n = state.n;
  const slotHashes = [...state.slotHashes];
  let pqEpoch = state.pqEpoch;
  let keyIds = state.keyIds;
  let root = state.pqRoot;
  let subject: Hex32;

  if (block.op === OP_REPLACE) {
    if (block.index >= state.n) {
      throw new CommitmentError(`${label}: REPLACE of slot ${block.index} in a configuration of ${state.n} slots`);
    }
    requireFreshCandidate(block.newKey, state.slotHashes, block.index, label);
    subject = slotHash(block.newKey.kind, block.newKey.key);
    slotHashes[block.index] = subject;
  } else if (block.op === OP_ADD) {
    if (state.n !== 3 || block.index !== 3) {
      throw new CommitmentError(`${label}: ADD requires 3 slots and index 3`);
    }
    requireFreshCandidate(block.newKey, state.slotHashes, block.index, label);
    subject = slotHash(block.newKey.kind, block.newKey.key);
    slotHashes.push(subject);
    n = 4;
  } else if (block.op === OP_REMOVE) {
    if (state.n !== 4 || block.index !== 3) {
      throw new CommitmentError(`${label}: REMOVE requires 4 slots and index 3`);
    }
    subject = ZERO_WORD;
    slotHashes.pop();
    n = 3;
  } else if (block.op === OP_SET_MODULE) {
    subject = moduleConfigSubject(block);
  } else {
    const newKeyIds = block.newKeyIds;
    const old = block.oldPqOpening;
    if (old.pqEpoch !== state.pqEpoch || !sameWords(old.keyIds, state.keyIds)) {
      throw new CommitmentError(`${label}: oldPqOpening disagrees with the reserve of the history`);
    }
    if (countNonzero(state.keyIds) >= 2) {
      throw new CommitmentError(`${label}: INIT_RESERVE is closed once the reserve holds two keys`);
    }
    let additions = 0;
    for (let position = 0; position < PQ_SLOTS; position++) {
      const oldId = state.keyIds[position] as Hex32;
      const newId = newKeyIds[position] as Hex32;
      if (oldId !== ZERO_WORD && newId !== oldId) {
        throw new CommitmentError(`${label}: INIT_RESERVE changes the installed fingerprint at position ${position}`);
      }
      if (oldId === ZERO_WORD && newId !== ZERO_WORD) {
        additions++;
      }
    }
    requireDistinctFingerprints(newKeyIds, label);
    if (additions === 0) {
      throw new CommitmentError(`${label}: INIT_RESERVE installs no fingerprint`);
    }
    if (block.reserveProofs.length !== additions) {
      throw new CommitmentError(`${label}: INIT_RESERVE needs one proof per installed fingerprint`);
    }
    for (const proof of block.reserveProofs) {
      if (keyId(proof.pk) !== newKeyIds[proof.index]) {
        throw new CommitmentError(
          `${label} possession proof of PQ key ${proof.index}: the public value has another fingerprint`,
        );
      }
    }
    if (BigInt(state.pqEpoch) >= EPOCH_MAX) {
      throw new CommitmentError(`${label}: pqEpoch overflow`);
    }
    pqEpoch = state.pqEpoch + 1;
    keyIds = [...newKeyIds];
    root = pqRoot(pqEpoch, newKeyIds);
    subject = root;
  }

  if (verifySignatures) {
    verifyUpdateSignatures(state, block, record.update_nonce, subject, pqEpoch, root);
  }

  return deepFreeze({
    account: state.account,
    n,
    slotHashes,
    pqEpoch,
    keyIds,
    pqRoot: root,
    salt: block.newSalt,
    commitment: commitC(n, slotHashes, commitX(root, block.newSalt)),
    updateNonce: record.update_nonce,
  });
}

/** Decode the certificate of a change, exactly. A change without one is refused with `CommitmentError`. */
function decodeChangeCertificate(change: PqChangeRecord, label: string): PqCertificate {
  const certificate = change.certificate;
  if (certificate === undefined) {
    throw new CommitmentError(`${label} carries no signed certificate`);
  }
  return decodeField(`${label} certificate`, () => decodePqCertificate(certificate));
}

/**
 * Parse the signed certificate a reserve change carries: one `PqCertificate` under a `PqOpening`, to exact length.
 *
 * A change that is malformed, or whose certificate bytes are not exactly one certificate (a byte more or less), is
 * refused with `CodecError`. A change without certificate bytes is refused with `CommitmentError`. Nothing is
 * checked against a history here: `validateRecoveryDescriptor` binds the certificate to the state it is applied to.
 */
export function parseChangeCertificate(change: PqChangeRecord): PqCertificate {
  const record = readPqChange(change, "change");
  return decodeChangeCertificate(record, `pq_change at pq_epoch=${record.pq_epoch}`);
}

/**
 * Check that `certificate` moves the reserve of `state` to `keyIds` and names keys that can sign it.
 *
 * The opening must open the current reserve and the certificate must install exactly `keyIds`. The pair lists two
 * distinct keys of the current reserve in increasing position, and every key the certificate adds proves possession
 * with the public value its fingerprint names.
 */
function checkCertificateBinding(
  state: DerivedHistoryState,
  certificate: PqCertificate,
  keyIds: readonly Hex32[],
  label: string,
): void {
  const opening = certificate.opening;
  if (
    opening.pqEpoch !== state.pqEpoch ||
    !sameWords(opening.keyIds, state.keyIds) ||
    pqRoot(opening.pqEpoch, opening.keyIds) !== state.pqRoot
  ) {
    throw new CommitmentError(`${label}: the certificate opens another reserve than the state it is applied to`);
  }
  if (!sameWords(certificate.newKeyIds, keyIds)) {
    throw new CommitmentError(`${label}: the certificate installs other key_ids than the record`);
  }
  const { a, b } = certificate.pair;
  if (a.index >= b.index) {
    throw new CommitmentError(`${label}: the certificate pair must name two reserve keys in increasing position`);
  }
  for (const leg of [a, b]) {
    const held = state.keyIds[leg.index];
    if (held === undefined || held === ZERO_WORD || keyId(leg.pk) !== held) {
      throw new CommitmentError(`${label}: certificate pair key ${leg.index} is not a key of the current reserve`);
    }
  }
  for (const proof of certificate.proofs) {
    if (keyId(proof.pk) !== keyIds[proof.index]) {
      throw new CommitmentError(
        `${label}: certificate possession proof ${proof.index}: the public value has another fingerprint`,
      );
    }
  }
}

/** Verify every possession proof (`GlauxPqCertKey`), then both legs of the pair (`GlauxPqCert`), with SLH-DSA. */
function verifyCertificateSignatures(
  account: Address,
  oldPqRoot: Hex32,
  newPqRoot: Hex32,
  certificate: PqCertificate,
  label: string,
): void {
  for (const proof of certificate.proofs) {
    const id = certificate.newKeyIds[proof.index] as Hex32;
    requirePqSig(
      pqcertkeyDigest(account, oldPqRoot, newPqRoot, proof.index, id),
      id,
      proof,
      `${label} possession proof of PQ key ${proof.index}`,
    );
  }
  const pairDigest = pqcertDigest(account, oldPqRoot, newPqRoot);
  for (const leg of [certificate.pair.a, certificate.pair.b]) {
    requirePqSig(pairDigest, keyId(leg.pk), leg, `${label} certificate signature of PQ key ${leg.index}`);
  }
}

/**
 * The state after one certificate: the next epoch, the new fingerprints, the new root and the commitment of the
 * same slots and salt under that root. Slots, salt and `updateNonce` are untouched.
 *
 * The rules of the account are applied to what the record claims. Two keys of the current reserve sign a
 * certificate: an empty reserve signs none, so no record takes an account from epoch 0 to epoch 1, and neither does
 * a reserve of one key move. The epoch moves by exactly one and the new reserve holds at least two fingerprints,
 * pairwise distinct.
 *
 * With `verifySignatures` the record must carry its signed certificate, bound to the state and to the record, and
 * both legs of its pair and every possession proof of a key it adds are verified against the old and the new root.
 * Without it a certificate that is present is still bound to the state and to the record, its signatures left
 * unchecked, and a record without one is accepted.
 */
function applyPqChange(
  state: DerivedHistoryState,
  change: PqChangeRecord,
  label: string,
  verifySignatures: boolean,
): DerivedHistoryState {
  if (change.pq_epoch !== state.pqEpoch + 1) {
    throw new CommitmentError(
      `${label}: pq_epoch must follow the history: expected ${state.pqEpoch + 1}, got ${change.pq_epoch}`,
    );
  }
  const held = countNonzero(state.keyIds);
  if (held === 0) {
    throw new CommitmentError(
      `${label}: an empty reserve signs no certificate: no reserve change takes the account from pq_epoch 0 to 1`,
    );
  }
  if (held === 1) {
    throw new CommitmentError(`${label}: a reserve of one key signs no certificate: two keys are needed`);
  }
  requireDistinctFingerprints(change.key_ids, label);
  if (countNonzero(change.key_ids) < 2) {
    throw new CommitmentError(`${label}: a certificate leaves at least two PQ fingerprints`);
  }
  const root = pqRoot(change.pq_epoch, change.key_ids);
  if (verifySignatures || change.certificate !== undefined) {
    const certificate = decodeChangeCertificate(change, label);
    checkCertificateBinding(state, certificate, change.key_ids, label);
    if (verifySignatures) {
      verifyCertificateSignatures(state.account, state.pqRoot, root, certificate, label);
    }
  }
  return deepFreeze({
    account: state.account,
    n: state.n,
    slotHashes: state.slotHashes,
    pqEpoch: change.pq_epoch,
    keyIds: [...change.key_ids],
    pqRoot: root,
    salt: state.salt,
    commitment: state.n === 0 ? state.commitment : commitC(state.n, state.slotHashes, commitX(root, state.salt)),
    updateNonce: state.updateNonce,
  });
}

/** Every certificate names an update of the history, and the list follows the order of the history. */
function checkPqChangePositions(changes: readonly PqChangeRecord[], updatesCount: number): void {
  let previous = 0;
  changes.forEach((change, index) => {
    const position = change.after_update_nonce;
    if (position > updatesCount) {
      throw new CommitmentError(
        `pq_changes[${index}].after_update_nonce must be at most ${updatesCount}, the last update_nonce, got ${position}`,
      );
    }
    if (position < previous) {
      throw new CommitmentError(`pq_changes[${index}].after_update_nonce=${position} is out of order`);
    }
    previous = position;
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Equivocation.
// ---------------------------------------------------------------------------------------------------------------

function signatureCore(sig: CurveSig): readonly unknown[] {
  return [sig.kind, sig.authenticatorData ?? null, sig.clientDataFields ?? null, sig.r, sig.s];
}

/**
 * The signed identity of an update block: what its voters and its incoming keys signed, and their signatures.
 *
 * Three fields of a REPLACE, ADD or REMOVE block are signed by no one and only open the configuration the block is
 * delivered to: the slot hashes, the number of slots and `x` of the opening, `pqRoot` and `oldSalt`. A block
 * delivered to a network that lags is the same update with those fields written for the state of that network, so
 * they take no part in the identity. The seats of the two voters do: each vote signs its index and its slot hash.
 * An INIT_RESERVE block signs the root it replaces, so its `pqRoot`, the reserve it opens, the reserve it installs
 * and its proofs are part of its identity.
 */
function signedCore(record: UpdateRecord): string {
  const block = decodeRecordBlock(record);
  const opening = block.opening;
  const core: unknown[] = [
    block.op,
    block.index,
    block.newSalt,
    opening.i0,
    opening.key0.kind,
    opening.key0.key,
    opening.i1,
    opening.key1.kind,
    opening.key1.key,
    signatureCore(block.sig0),
    signatureCore(block.sig1),
  ];
  if (block.op === OP_REPLACE || block.op === OP_ADD) {
    core.push(block.newKey.kind, block.newKey.key, signatureCore(block.newSig));
  } else if (block.op === OP_SET_MODULE) {
    core.push(block.module, block.moduleCodeHash, block.initPolicyHash);
  } else if (block.op === OP_INIT_RESERVE) {
    core.push(
      block.pqRoot,
      block.oldPqOpening.pqEpoch,
      block.oldPqOpening.keyIds,
      block.newKeyIds,
      block.reserveProofs.map((proof) => [proof.index, proof.pk, proof.sig]),
    );
  }
  return JSON.stringify(core);
}

/** True when two records of one `update_nonce` are the same signed update, whatever their transport fields. */
function sameSignedUpdate(left: UpdateRecord, right: UpdateRecord): boolean {
  if (left.op !== right.op) {
    return false;
  }
  return left.block_bytes === right.block_bytes || signedCore(left) === signedCore(right);
}

function equivocation(updateNonce: number, left: UpdateRecord, right: UpdateRecord): EquivocationError {
  return new EquivocationError(
    `conflicting updates at update_nonce=${updateNonce}: one is ${left.op}, the other ${right.op}, and they are not the same signed update`,
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Network copies.
// ---------------------------------------------------------------------------------------------------------------

function sameAnchor(left: TxAnchor, right: TxAnchor): boolean {
  return (
    left.chain_id === right.chain_id && left.block_number === right.block_number && left.tx_hash === right.tx_hash
  );
}

function snapshotLabel(snapshot: NetworkSnapshot): string {
  return `snapshot chain_id=${snapshot.chain_id} block_number=${snapshot.block_number}`;
}

/**
 * Compare two snapshots of one network. One block has one hash and one state, and along the blocks of a copy
 * neither counter decreases and PQ mode never clears.
 */
function checkSnapshotPair(left: NetworkSnapshot, right: NetworkSnapshot): void {
  if (left.block_number === right.block_number) {
    if (left.block_hash !== right.block_hash) {
      throw new EquivocationError(
        `${snapshotLabel(left)}: two block hashes for one block: ${left.block_hash} and ${right.block_hash}`,
      );
    }
    if (
      left.update_nonce !== right.update_nonce ||
      left.pq_epoch !== right.pq_epoch ||
      left.commitment !== right.commitment ||
      left.pq_root !== right.pq_root ||
      (left.upgrade !== undefined && right.upgrade !== undefined && Boolean(left.upgrade) !== Boolean(right.upgrade)) ||
      (left.upgrade && right.upgrade &&
        (left.upgrade.publication_key !== right.upgrade.publication_key || left.upgrade.epoch !== right.upgrade.epoch || left.upgrade.target !== right.upgrade.target ||
         left.upgrade.code_hash !== right.upgrade.code_hash || left.upgrade.scheme !== right.upgrade.scheme ||
         left.upgrade.scheme_epoch !== right.upgrade.scheme_epoch || left.upgrade.scheme_code_hash !== right.upgrade.scheme_code_hash)) ||
      left.mode_pq !== right.mode_pq
    ) {
      throw new CommitmentError(`${snapshotLabel(left)}: two different states for one block`);
    }
    return;
  }
  const leftIsOlder = left.block_number < right.block_number;
  const older = leftIsOlder ? left : right;
  const newer = leftIsOlder ? right : left;
  if (older.upgrade && newer.upgrade && older.upgrade.scheme_epoch === newer.upgrade.scheme_epoch &&
    (older.upgrade.scheme !== newer.upgrade.scheme || older.upgrade.scheme_code_hash !== newer.upgrade.scheme_code_hash)) {
    throw new CommitmentError(`${snapshotLabel(newer)}: contradictory scheme records at one scheme epoch`);
  }
  if (
    (older.upgrade && newer.upgrade === null) ||
    (older.upgrade && newer.upgrade && (newer.upgrade.epoch < older.upgrade.epoch ||
      (newer.upgrade.epoch === older.upgrade.epoch && (newer.upgrade.target !== older.upgrade.target ||
        newer.upgrade.code_hash !== older.upgrade.code_hash)))) ||
    newer.update_nonce < older.update_nonce ||
    newer.pq_epoch < older.pq_epoch ||
    (older.mode_pq && !newer.mode_pq)
  ) {
    throw new CommitmentError(
      `${snapshotLabel(newer)} is behind the snapshot of the same network at block_number=${older.block_number}`,
    );
  }
}

/** The states the account went through at one `update_nonce`, by `pq_epoch`: a certificate moves the epoch alone. */
type StateHistory = Map<number, Map<number, DerivedHistoryState>>;

/** A preserved migration can start at any signed reserve in the history. Check its certificate prefix and tail. */
function checkMigrations(descriptor: RecoveryDescriptor, history: StateHistory, signatures: boolean): void {
  const payloads = new Set<Hex>();
  if (descriptor.migra !== undefined) payloads.add(descriptor.migra);
  for (const snapshot of descriptor.snapshots) {
    if (snapshot.migra !== undefined) payloads.add(snapshot.migra);
  }
  if (payloads.size === 0) return;
  if (history.get(0)?.get(1)?.n === 0) throw new CommitmentError("a native PQ birth cannot migrate");
  const reserves = new Map<number, DerivedHistoryState>();
  for (const states of history.values()) {
    for (const [epoch, state] of states) reserves.set(epoch, state);
  }
  const legacy = ["0.3.0", "0.4.0", "0.5.0"].includes(descriptor.protocol_version);
  for (const payload of payloads) {
    const migration = legacy ? decodeLegacyMigra(payload) : decodeMigraCalldata(payload);
    let epoch = migration.opening.pqEpoch - migration.certificates.length;
    for (const certificate of migration.certificates) {
      const current = reserves.get(epoch);
      const next = reserves.get(++epoch);
      if (!current || !next) throw new CommitmentError("MIGRA certificate is outside the descriptor history");
      checkCertificateBinding(current, certificate, next.keyIds, "MIGRA");
      if (signatures) verifyCertificateSignatures(descriptor.account, current.pqRoot, next.pqRoot, certificate, "MIGRA");
    }
    const state = reserves.get(epoch);
    if (!state || !sameWords(state.keyIds, migration.opening.keyIds)) {
      throw new CommitmentError("MIGRA opens an unknown reserve");
    }
    const { module, moduleCodeHash, pair } = migration;
    if ((module === ZERO_ADDRESS) !== (moduleCodeHash === ZERO_WORD) || moduleCodeHash === EMPTY_CODE_HASH) {
      throw new CommitmentError("MIGRA module and code hash disagree");
    }
    if (pair.a.index >= pair.b.index) throw new CommitmentError("MIGRA requires two ordered reserve keys");
    const digest = legacy
      ? legacyMigraDigest(descriptor.account, state.pqRoot, module, moduleCodeHash)
      : migraDigest(descriptor.account, state.pqRoot, module, moduleCodeHash, migration.initPolicyHash);
    for (const leg of [pair.a, pair.b]) {
      const held = state.keyIds[leg.index];
      if (held === undefined || held === ZERO_WORD || keyId(leg.pk) !== held) {
        throw new CommitmentError("MIGRA key is outside the reserve");
      }
      if (signatures) requirePqSig(digest, held, leg, "MIGRA signature");
    }
  }
}

function checkSnapshots(
  snapshots: readonly NetworkSnapshot[],
  history: StateHistory,
  last: DerivedHistoryState,
): void {
  const byChain = new Map<bigint, NetworkSnapshot[]>();
  for (const snapshot of snapshots) {
    const label = snapshotLabel(snapshot);
    const states = history.get(snapshot.update_nonce);
    if (states === undefined) {
      // The copy is ahead of the signed history held here: the derived state is not current.
      throw new CommitmentError(
        `${label}: update_nonce=${snapshot.update_nonce} is ahead of the history, which ends at update_nonce=${last.updateNonce}`,
      );
    }
    const reference = states.get(snapshot.pq_epoch);
    if (reference === undefined) {
      // No state of the history has this epoch at this update_nonce. The copy is never accepted unchecked: an
      // epoch above the history means a certificate the descriptor does not hold, an epoch below it a state the
      // account never had.
      const epochs = [...states.keys()];
      const latest = Math.max(...epochs);
      const direction = snapshot.pq_epoch > latest ? "ahead of" : "behind";
      throw new CommitmentError(
        `${label}: pq_epoch=${snapshot.pq_epoch} is ${direction} the history, which holds pq_epoch ${Math.min(...epochs)} to ${latest} at update_nonce=${snapshot.update_nonce}`,
      );
    }
    if (snapshot.pq_root !== reference.pqRoot) {
      throw new CommitmentError(`${label}: pq_root disagrees with the history`);
    }
    // Under PQ mode the account no longer maintains the classical commitment, so it is compared outside it only.
    if (reference.n === 0 && !snapshot.mode_pq) throw new CommitmentError(`${label}: native PQ birth requires PQ mode`);
    if (!snapshot.mode_pq && snapshot.commitment !== reference.commitment) {
      throw new CommitmentError(`${label}: commitment disagrees with the history`);
    }
    const others = byChain.get(snapshot.chain_id);
    if (others === undefined) {
      byChain.set(snapshot.chain_id, [snapshot]);
    } else {
      for (const other of others) {
        checkSnapshotPair(other, snapshot);
      }
      others.push(snapshot);
    }
  }
}

/** Replay a strict descriptor from its birth and check every network copy against the states of the history. */
function replayDescriptor(
  descriptor: RecoveryDescriptor,
  options: CheckedOptions,
  visit?: (state: DerivedHistoryState, record: UpdateRecord | PqChangeRecord | null) => void,
): DerivedHistoryState {
  checkDeployment(descriptor.deployment, options.trustedManifest, options.pinned);
  const changes = descriptor.pq_changes;
  checkPqChangePositions(changes, descriptor.updates.length);

  let state = replayBirth(descriptor, options.verifySignatures);
  visit?.(state, null);
  const history: StateHistory = new Map();
  let nextChange = 0;
  const settle = (updateNonce: number): void => {
    const states = new Map<number, DerivedHistoryState>([[state.pqEpoch, state]]);
    history.set(updateNonce, states);
    for (;;) {
      const change = changes[nextChange];
      if (change === undefined || change.after_update_nonce !== updateNonce) {
        return;
      }
      state = applyPqChange(
        state,
        change,
        `pq_changes[${nextChange}] after update_nonce=${updateNonce}`,
        options.verifySignatures,
      );
      states.set(state.pqEpoch, state);
      visit?.(state, change);
      nextChange++;
    }
  };
  settle(0);

  const seen = new Map<number, UpdateRecord>();
  descriptor.updates.forEach((record, position) => {
    const expected = position + 1;
    const earlier = seen.get(record.update_nonce);
    if (earlier !== undefined && !sameSignedUpdate(earlier, record)) {
      throw equivocation(record.update_nonce, earlier, record);
    }
    if (record.update_nonce !== expected) {
      throw new CommitmentError(
        `updates[${position}]: update_nonce must be ${expected}, got ${record.update_nonce}: updates are contiguous from 1`,
      );
    }
    seen.set(record.update_nonce, record);
    const chains = new Set<bigint>();
    for (const anchor of record.published_on) {
      if (chains.has(anchor.chain_id)) {
        throw new CommitmentError(
          `update_nonce=${record.update_nonce}: published_on lists chain_id=${anchor.chain_id} twice`,
        );
      }
      chains.add(anchor.chain_id);
    }
    state = applyUpdate(state, record, options.verifySignatures);
    visit?.(state, record);
    settle(expected);
  });

  checkSnapshots(descriptor.snapshots, history, state);
  checkMigrations(descriptor, history, options.verifySignatures);
  return state;
}

/** @internal Collect each signed transition and its resulting state in replay order for fan-out. */
export function validatedRecoveryTimeline(descriptor: RecoveryDescriptor, trustedManifest?: DeploymentManifest) {
  const checked = readRecoveryDescriptor(descriptor, "descriptor");
  const timeline: { state: DerivedHistoryState; record: UpdateRecord | PqChangeRecord | null }[] = [];
  replayDescriptor(checked, { trustedManifest, pinned: trustedManifest !== undefined, verifySignatures: true },
    (state, record) => timeline.push({ state, record }));
  return { descriptor: checked, timeline };
}

/**
 * Validate a Recovery Descriptor offline and return the state its history ends in.
 *
 * - **Deployment.** As `validateDeployment`, pinned to `options.trustedManifest` when given.
 * - **Birth.** `birth.commitment` is the commitment of the opening of the birth segment, `account` is its CREATE2
 *   address, the salt is zero, `pqEpoch` is 1 with a reserve and 0 without, no two slots hold the same key, and
 *   the birth proof of every classical slot and of every reserve key verifies.
 * - **Updates.** `update_nonce` runs from 1 without a gap, `op` names the operation of `block_bytes`, every block
 *   opens the commitment the history holds before it, and both votes, the possession proof of an incoming key and
 *   the proofs of the reserve keys of an INIT_RESERVE verify.
 * - **Reserve changes.** Each record of `pq_changes` is applied after the update it names, only where a certificate
 *   can exist: the reserve already holds two keys, the epoch moves by one and the new reserve holds at least two
 *   distinct fingerprints. A record that takes an empty reserve to epoch 1 is refused. Its signed `certificate` must
 *   open the reserve of the history, install the fingerprints of the record, name two keys of that reserve in
 *   increasing position, and prove possession of every key it adds; both legs of its pair and every possession
 *   proof must verify. A record without a certificate is refused, unless `verifySignatures` is `false`: a
 *   certificate that is present is then still bound to the history, its signatures left unchecked.
 * - **Network copies.** Every snapshot must be a state of the history: an `update_nonce` or a `pq_epoch` ahead of
 *   it is refused, never skipped. Its `pq_root` must be the root of that state and, outside PQ mode, its
 *   `commitment` the commitment of that state. Two snapshots of one network must agree: one hash and one state
 *   per block, no counter that decreases with the block number and no PQ mode that clears.
 *
 * `options` is read strictly: `null`, an array and an unknown key are refused with `CodecError`. A malformed
 * descriptor is refused with `CodecError`, a rule that fails with `CommitmentError`, and two different updates at
 * one `update_nonce` or two block hashes at one block with `EquivocationError`.
 */
export function validateRecoveryDescriptor(
  descriptor: RecoveryDescriptor,
  options?: ValidateDescriptorOptions,
): DerivedHistoryState {
  const checked = readOptions(options, "options");
  return replayDescriptor(readRecoveryDescriptor(descriptor, "descriptor"), checked);
}

// ---------------------------------------------------------------------------------------------------------------
// Merge.
// ---------------------------------------------------------------------------------------------------------------

interface MergedUpdate {
  /** The records of one `update_nonce` that differ in their transport fields only, in the order they were met. */
  readonly variants: UpdateRecord[];
  readonly anchors: Map<bigint, TxAnchor>;
}

function compareBigint(left: bigint, right: bigint): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function collectUpdates(source: readonly UpdateRecord[], name: string, merged: Map<number, MergedUpdate>): void {
  const own = new Set<number>();
  for (const record of source) {
    const nonce = record.update_nonce;
    let entry = merged.get(nonce);
    if (entry === undefined) {
      entry = { variants: [record], anchors: new Map<bigint, TxAnchor>() };
      merged.set(nonce, entry);
    } else {
      const first = entry.variants[0] as UpdateRecord;
      if (!sameSignedUpdate(first, record)) {
        throw equivocation(nonce, first, record);
      }
      if (own.has(nonce)) {
        throw new CommitmentError(`${name} lists update_nonce=${nonce} twice`);
      }
      if (!entry.variants.some((variant) => variant.block_bytes === record.block_bytes)) {
        entry.variants.push(record);
      }
    }
    own.add(nonce);
    for (const anchor of record.published_on) {
      const known = entry.anchors.get(anchor.chain_id);
      if (known !== undefined && !sameAnchor(known, anchor)) {
        throw new CommitmentError(
          `conflicting published_on anchors at update_nonce=${nonce} chain_id=${anchor.chain_id}`,
        );
      }
      entry.anchors.set(anchor.chain_id, anchor);
    }
  }
}

/**
 * Join the reserve changes of two histories by epoch, the same way whatever the order of the two sides.
 *
 * One epoch names one reserve change: two records of it must install the same fingerprints, else they are an
 * `EquivocationError`. Two copies may have run it at different places between the updates (a certificate signs
 * roots, not an update nonce, and an update signs no root), so the earliest place is kept. A record carrying the
 * signed certificate wins over one without; of two certificates, the smaller encoding is kept. Lowercase hex text
 * compares as its bytes do, so the smaller text is the smaller encoding.
 */
function mergePqChanges(changes: readonly PqChangeRecord[]): PqChangeRecord[] {
  const byEpoch = new Map<number, PqChangeRecord>();
  for (const change of changes) {
    const known = byEpoch.get(change.pq_epoch);
    if (known === undefined) {
      byEpoch.set(change.pq_epoch, change);
      continue;
    }
    if (!sameWords(known.key_ids, change.key_ids)) {
      throw new EquivocationError(`conflicting pq_changes at pq_epoch=${change.pq_epoch}`);
    }
    const certificates = [known.certificate, change.certificate].filter(
      (certificate): certificate is Hex => certificate !== undefined,
    );
    const joined: PqChangeRecord = {
      after_update_nonce: Math.min(known.after_update_nonce, change.after_update_nonce),
      pq_epoch: change.pq_epoch,
      key_ids: change.key_ids,
    };
    const [first, second] = certificates;
    if (first === undefined) {
      byEpoch.set(change.pq_epoch, joined);
    } else {
      byEpoch.set(change.pq_epoch, {
        ...joined,
        certificate: second !== undefined && second < first ? second : first,
      });
    }
  }
  return [...byEpoch.keys()]
    .sort((left, right) => left - right)
    .map((epoch) => byEpoch.get(epoch) as PqChangeRecord);
}

/**
 * Choose, for each `update_nonce`, the variant that opens the state of the merged history.
 *
 * A variant written for a network that lags opens the state of that network and not the one the history derives.
 * The replay here checks structure and commitments only. It stops at the first position where nothing applies and
 * keeps the first variant from there on: the validation of the merged descriptor then reports what is wrong.
 */
function chooseVariants(
  skeleton: RecoveryDescriptor,
  merged: ReadonlyMap<number, MergedUpdate>,
  nonces: readonly number[],
): Map<number, UpdateRecord> {
  const chosen = new Map<number, UpdateRecord>();
  for (const nonce of nonces) {
    chosen.set(nonce, (merged.get(nonce) as MergedUpdate).variants[0] as UpdateRecord);
  }
  try {
    const changes = skeleton.pq_changes;
    let nextChange = 0;
    let state = replayBirth(skeleton, false);
    const settle = (updateNonce: number): void => {
      for (;;) {
        const change = changes[nextChange];
        if (change === undefined || change.after_update_nonce !== updateNonce) {
          return;
        }
        state = applyPqChange(state, change, `pq_changes[${nextChange}]`, false);
        nextChange++;
      }
    };
    settle(0);
    for (const nonce of nonces) {
      let next: DerivedHistoryState | undefined;
      for (const variant of (merged.get(nonce) as MergedUpdate).variants) {
        try {
          next = applyUpdate(state, variant, false);
        } catch (error) {
          if (!(error instanceof GlauxError)) {
            throw error;
          }
          continue;
        }
        chosen.set(nonce, variant);
        break;
      }
      if (next === undefined) {
        break;
      }
      state = next;
      settle(nonce);
    }
  } catch (error) {
    if (!(error instanceof GlauxError)) {
      throw error;
    }
  }
  return chosen;
}

/**
 * Merge two descriptors of one account into one, and validate the result.
 *
 * `account`, `deployment` and the birth commitment and segment must be identical. The birth anchor is the one of
 * `base` when it has one, else the one of `incoming`; two different anchors on one network are refused. The schema
 * and the protocol version are those of `base`.
 *
 * - **Updates.** Two records of one `update_nonce` are the same update when what was signed is the same: the
 *   operation, the index, the new salt, the two voter seats, the incoming key, the reserve of an INIT_RESERVE and
 *   every signature. The fields no one signs (the opening apart from the voter seats, `oldSalt`, and `pqRoot`
 *   outside INIT_RESERVE) are ignored, so a block rewritten for a network that lags merges with its original. Any
 *   other difference is an `EquivocationError`. The merged record keeps the block that opens the merged history
 *   and the anchors of both, one per network, sorted by `chain_id`.
 * - **Reserve changes.** One record per `pq_epoch`, sorted by `pq_epoch`. Two records of one epoch that install
 *   different fingerprints are an `EquivocationError`. Otherwise the merged record keeps the earlier
 *   `after_update_nonce` of the two, and the certificate of the one that carries it; of two certificates, the
 *   smaller encoding is kept. The certificate of the merged record is bound and verified with the history.
 * - **Network copies.** One snapshot per `(chain_id, block_number)`, sorted by both. Two block hashes at one block
 *   are an `EquivocationError`.
 *
 * Neither input needs to validate alone: a descriptor that carries a rewritten block does not. The merged
 * descriptor is validated with `options` before it is returned, as `validateRecoveryDescriptor` does, and is
 * frozen.
 */
export function mergeRecoveryDescriptors(
  base: RecoveryDescriptor,
  incoming: RecoveryDescriptor,
  options?: MergeDescriptorOptions,
): RecoveryDescriptor {
  const checked = readOptions(options, "options");
  const left = readRecoveryDescriptor(base, "base");
  const right = readRecoveryDescriptor(incoming, "incoming");

  if (left.account !== right.account) {
    throw new CommitmentError("cannot merge descriptors of different accounts");
  }
  for (const field of DEPLOYMENT_KEYS) {
    if (left.deployment[field] !== right.deployment[field]) {
      throw new CommitmentError(`cannot merge descriptors of different deployments: ${field} differs`);
    }
  }
  if (
    left.birth.commitment !== right.birth.commitment ||
    left.birth.segment_bytes !== right.birth.segment_bytes
  ) {
    throw new CommitmentError("cannot merge descriptors with different birth records");
  }
  const leftAnchor = left.birth.anchor;
  const rightAnchor = right.birth.anchor;
  if (
    leftAnchor !== null &&
    rightAnchor !== null &&
    leftAnchor.chain_id === rightAnchor.chain_id &&
    !sameAnchor(leftAnchor, rightAnchor)
  ) {
    throw new CommitmentError(`conflicting birth anchors on chain_id=${leftAnchor.chain_id}`);
  }

  const mergedUpdates = new Map<number, MergedUpdate>();
  collectUpdates(left.updates, "base", mergedUpdates);
  collectUpdates(right.updates, "incoming", mergedUpdates);
  const nonces = [...mergedUpdates.keys()].sort((first, second) => first - second);

  const pqChanges = mergePqChanges([...left.pq_changes, ...right.pq_changes]);

  const snapshotsByChain = new Map<bigint, Map<bigint, NetworkSnapshot>>();
  for (const snapshot of [...left.snapshots, ...right.snapshots]) {
    let blocks = snapshotsByChain.get(snapshot.chain_id);
    if (blocks === undefined) {
      blocks = new Map<bigint, NetworkSnapshot>();
      snapshotsByChain.set(snapshot.chain_id, blocks);
    }
    const known = blocks.get(snapshot.block_number);
    if (known === undefined) {
      blocks.set(snapshot.block_number, snapshot);
    } else {
      checkSnapshotPair(known, snapshot);
      if (known.migra !== undefined && snapshot.migra !== undefined && known.migra !== snapshot.migra) {
        throw new CommitmentError("conflicting MIGRA payloads at the same snapshot");
      }
      blocks.set(snapshot.block_number, { ...known, ...snapshot });
    }
  }
  const snapshots: NetworkSnapshot[] = [];
  for (const chainId of [...snapshotsByChain.keys()].sort(compareBigint)) {
    const blocks = snapshotsByChain.get(chainId) as Map<bigint, NetworkSnapshot>;
    for (const blockNumber of [...blocks.keys()].sort(compareBigint)) {
      snapshots.push(blocks.get(blockNumber) as NetworkSnapshot);
    }
  }

  if (left.migra !== undefined && right.migra !== undefined && left.migra !== right.migra) {
    throw new CommitmentError("conflicting descriptor MIGRA payloads");
  }
  const migra = left.migra ?? right.migra;
  const skeleton: RecoveryDescriptor = {
    schema: left.schema,
    protocol_version: left.protocol_version,
    account: left.account,
    deployment: left.deployment,
    birth: {
      commitment: left.birth.commitment,
      segment_bytes: left.birth.segment_bytes,
      anchor: leftAnchor !== null ? leftAnchor : rightAnchor,
    },
    updates: [],
    pq_changes: pqChanges,
    snapshots,
    ...(migra === undefined ? {} : { migra }),
  };
  const chosen = chooseVariants(skeleton, mergedUpdates, nonces);
  const updates = nonces.map((nonce): UpdateRecord => {
    const entry = mergedUpdates.get(nonce) as MergedUpdate;
    const record = chosen.get(nonce) as UpdateRecord;
    const chainIds = [...entry.anchors.keys()].sort(compareBigint);
    return {
      update_nonce: nonce,
      op: record.op,
      block_bytes: record.block_bytes,
      published_on: chainIds.map((chainId) => entry.anchors.get(chainId) as TxAnchor),
    };
  });

  const merged: RecoveryDescriptor = deepFreeze({ ...skeleton, updates });
  replayDescriptor(merged, checked);
  return merged;
}
