// SPDX-License-Identifier: MIT

/**
 * The journal that is written before a signature.
 *
 * Four operations of the account carry no chain id and no expiry: they are signed once and delivered to every
 * network. Each one occupies a position, and two different payloads signed for one position fork the account
 * between networks in a way no contract can merge:
 *
 * A core upgrade is also cross-chain and includes an expiry.
 *
 *     upgrade       account, n                       a core upgrade activation
 *     update        account, updateNonce             REPLACE, ADD, REMOVE and INIT_RESERVE
 *     pqCert        account, oldPqRoot               a post-quantum certificate
 *     migra         account, pqRoot                  MIGRA
 *     pqSetModule   account, pqRoot, moduleEpoch     a module change
 *
 * A journal store holds one payload hash per position. `guardBeforeSign` reserves the position before the signing
 * function runs: the same payload may be signed again, another payload for the same position is refused with
 * `EquivocationError` and nothing is signed.
 *
 * The payload hash is any 32-byte hash that identifies exactly what is signed. The digest of the operation is one:
 * `configDigest`, `pqcertDigest`, `migraDigest` or `pqmoduleDigest`. A spend is not journaled here: it carries a
 * chain id and its own nonce.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  toHex,
  toUint,
} from "./bytes.js";
import { upgradeDigest } from "./digests.js";
import { CodecError, EquivocationError, GlauxError, isGlauxErrorLike } from "./errors.js";
import type { SlhSigner } from "./signers/types.js";
import { type Fields, requireKnownFields, requireRecord } from "./support.js";

/** Width of `updateNonce`: it is at most `UPDATE_NONCE_MAX`. */
const UPDATE_NONCE_BITS = 16;
/** Width of `moduleEpoch`: it is at most `EPOCH_MAX`. */
const MODULE_EPOCH_BITS = 32;
/** Leading text of every position key. It changes if the form of the keys ever does. */
const KEY_PREFIX = "glaux-journal-v1";

/** A configuration change at `updateNonce`, from 0 to `UPDATE_NONCE_MAX`. */
export interface UpdateJournalRecord {
  readonly kind: "update";
  readonly account: BytesLike;
  readonly updateNonce: UintLike;
  readonly payloadHash: BytesLike;
}

/** A post-quantum certificate signed by the keys of `oldPqRoot`. */
export interface PqCertJournalRecord {
  readonly kind: "pqCert";
  readonly account: BytesLike;
  readonly oldPqRoot: BytesLike;
  readonly payloadHash: BytesLike;
}

/** A MIGRA signed by the keys of `pqRoot`. */
export interface MigraJournalRecord {
  readonly kind: "migra";
  readonly account: BytesLike;
  readonly pqRoot: BytesLike;
  readonly payloadHash: BytesLike;
}

/** A module change signed by the keys of `pqRoot` for `moduleEpoch`, from 0 to `EPOCH_MAX`. */
export interface PqSetModuleJournalRecord {
  readonly kind: "pqSetModule";
  readonly account: BytesLike;
  readonly pqRoot: BytesLike;
  readonly moduleEpoch: UintLike;
  readonly payloadHash: BytesLike;
}

/** Core upgrade authorizations share one epoch across all chains of an account. */
export interface UpgradeJournalRecord {
  readonly kind: "upgrade";
  readonly account: BytesLike;
  readonly n: UintLike;
  /** Core epoch the account holds before activation, zero before the first upgrade. Bounds `n` before signing. */
  readonly currentEpoch: UintLike;
  readonly target: BytesLike;
  readonly codeHash: BytesLike;
  readonly validUntil: UintLike;
  readonly pqRoot: BytesLike;
}

/** Validate the proposed uint32 epoch before reserving or signing an upgrade. */
export function checkUpgradeEpoch(n: UintLike, currentEpoch?: UintLike): bigint {
  const proposed = toUint(n, 32, "n");
  if (proposed === 0n) throw new CodecError("upgrade epoch must be positive");
  if (currentEpoch !== undefined) {
    const current = toUint(currentEpoch, 32, "currentEpoch");
    if (proposed <= current || proposed > current + 65536n) {
      throw new CodecError("upgrade epoch must be greater than currentEpoch and at most currentEpoch + 65536");
    }
  }
  return proposed;
}

/** What is about to be signed for one position, discriminated by `kind`. */
export type JournalEntryRecord =
  | UpgradeJournalRecord
  | UpdateJournalRecord
  | PqCertJournalRecord
  | MigraJournalRecord
  | PqSetModuleJournalRecord;

/** The kind of a journal record. */
export type JournalEntryKind = JournalEntryRecord["kind"];

/** The position of a record and the payload presented for it, both in canonical form. */
export interface JournalPosition {
  /** The same text for every record of one position, whatever the form its fields were given in. */
  readonly key: string;
  readonly payloadHash: Hex32;
}

/**
 * The answer of a journal store: `reserved` when the position was free and now holds the payload, `existing` when
 * it already held the same payload.
 */
export interface JournalReservationResult {
  /** Required for an upgrade reservation. The account maximum written atomically with the payload. */
  readonly highestUpgradeEpoch?: bigint;
  readonly status: "reserved" | "existing";
  readonly key: string;
  readonly payloadHash: Hex32;
}

/**
 * Where the payload of each position is kept.
 *
 * `reserveOrVerify` stores the payload hash of a free position and answers `reserved`; it answers `existing` for a
 * position that holds the same payload hash, and throws `EquivocationError` for one that holds another. The check
 * and the write must be one atomic step, and the write must be durable before the answer: a position that is lost
 * can be signed twice. The key of a position is `journalPositionKey(record).key`, and the answer carries that key
 * and the payload hash the position holds.
 *
 * For upgrades the same reservation must persist the maximum reserved epoch per account, including when
 * signing subsequently fails. Reservations at earlier epochs cannot lower this maximum.
 * `get` returns the payload hash a position holds, or `undefined` for a free one.
 */
export interface JournalStore {
  reserveOrVerify(record: JournalEntryRecord): Promise<JournalReservationResult> | JournalReservationResult;
  highestUpgradeEpoch?(account: BytesLike): Promise<bigint | undefined> | bigint | undefined;
  get?(key: string): Promise<Hex32 | undefined> | Hex32 | undefined;
}

const COMMON_FIELDS = ["kind", "account", "payloadHash"] as const;
const RECORD_FIELDS: Readonly<Record<JournalEntryKind, readonly string[]>> = Object.freeze({
  upgrade: ["kind", "account", "n", "currentEpoch", "target", "codeHash", "validUntil", "pqRoot"],
  update: [...COMMON_FIELDS, "updateNonce"],
  pqCert: [...COMMON_FIELDS, "oldPqRoot"],
  migra: [...COMMON_FIELDS, "pqRoot"],
  pqSetModule: [...COMMON_FIELDS, "pqRoot", "moduleEpoch"],
});

function requireKind(value: unknown): JournalEntryKind {
  if (typeof value !== "string" || !Object.hasOwn(RECORD_FIELDS, value)) {
    throw new CodecError(`record.kind must be "upgrade", "update", "pqCert", "migra" or "pqSetModule", got ${String(value)}`);
  }
  return value as JournalEntryKind;
}

interface CanonicalRecord {
  readonly position: JournalPosition;
  /** The record with canonical fields: what a store is given. */
  readonly record: JournalEntryRecord;
}

function canonicalRecord(value: unknown): CanonicalRecord {
  const fields: Fields = requireRecord(value, "record");
  const kind = requireKind(fields["kind"]);
  requireKnownFields(fields, RECORD_FIELDS[kind], "record", `a journal record of kind ${kind}`);
  const account: Address = toHex(fields["account"], "record.account", ADDRESS_LENGTH);
  const scope = `${KEY_PREFIX}:${kind}:${account}`;
  if (kind === "upgrade") {
    // The epoch window is enforced on every upgrade reservation: without the current epoch it cannot be.
    if (fields.currentEpoch === undefined) throw new CodecError("an upgrade record requires currentEpoch");
    const currentEpoch = toUint(fields.currentEpoch, 32, "currentEpoch");
    const n = checkUpgradeEpoch(toUint(fields.n, 32, "n"), currentEpoch);
    const target = toHex(fields.target, "target", ADDRESS_LENGTH);
    const codeHash = toHex(fields.codeHash, "codeHash", WORD_LENGTH);
    const validUntil = toUint(fields.validUntil, 40, "validUntil");
    if (!validUntil) throw new CodecError("upgrade validUntil must be positive");
    const pqRoot = toHex(fields.pqRoot, "pqRoot", WORD_LENGTH);
    const payloadHash = upgradeDigest(account, target, codeHash, n, validUntil, pqRoot);
    return {
      position: Object.freeze({ key: `${scope}:${n}`, payloadHash }),
      record: Object.freeze({ kind, account, n, currentEpoch, target, codeHash, validUntil, pqRoot }),
    };
  }
  const payloadHash = toHex(fields.payloadHash, "record.payloadHash", WORD_LENGTH);

  let key: string;
  let record: JournalEntryRecord;
  switch (kind) {
    case "update": {
      const updateNonce = toUint(fields["updateNonce"], UPDATE_NONCE_BITS, "record.updateNonce");
      key = `${scope}:${updateNonce.toString(10)}`;
      record = { kind, account, updateNonce, payloadHash };
      break;
    }
    case "pqCert": {
      const oldPqRoot = toHex(fields["oldPqRoot"], "record.oldPqRoot", WORD_LENGTH);
      key = `${scope}:${oldPqRoot}`;
      record = { kind, account, oldPqRoot, payloadHash };
      break;
    }
    case "migra": {
      const pqRoot = toHex(fields["pqRoot"], "record.pqRoot", WORD_LENGTH);
      key = `${scope}:${pqRoot}`;
      record = { kind, account, pqRoot, payloadHash };
      break;
    }
    default: {
      const pqRoot = toHex(fields["pqRoot"], "record.pqRoot", WORD_LENGTH);
      const moduleEpoch = toUint(fields["moduleEpoch"], MODULE_EPOCH_BITS, "record.moduleEpoch");
      key = `${scope}:${pqRoot}:${moduleEpoch.toString(10)}`;
      record = { kind, account, pqRoot, moduleEpoch, payloadHash };
      break;
    }
  }
  return { position: Object.freeze({ key, payloadHash }), record: Object.freeze(record) };
}

/**
 * The position of a journal record and its payload hash, in canonical form.
 *
 * The key is the kind, the account and the fields that name the position, as text: the same position gives the
 * same key whether its fields are hex text or bytes, numbers or `bigint`. The payload hash is not part of the key.
 *
 * Refused with `CodecError`: a record that is not an object, an unknown `kind`, a field that the kind does not
 * have, an `account` that is not 20 bytes, a root or a payload hash that is not 32 bytes, an `updateNonce` outside
 * 0 to `UPDATE_NONCE_MAX` and a `moduleEpoch` outside 0 to `EPOCH_MAX`. An upgrade record is also refused without
 * `currentEpoch`, with `n` outside `currentEpoch < n <= currentEpoch + 65536`, or with a zero `validUntil`.
 */
export function journalPositionKey(record: JournalEntryRecord): JournalPosition {
  return canonicalRecord(record).position;
}

/**
 * A journal store that lives in memory.
 *
 * Its positions are lost with the process: use it for tests and for a signer that lives within one process only.
 * A wallet needs a store that outlives it and that every device signing for the account shares.
 */
export class InMemoryJournalStore implements JournalStore {
  readonly #upgradeEpochs = new Map<Address, bigint>();

  highestUpgradeEpoch(account: BytesLike): bigint | undefined {
    return this.#upgradeEpochs.get(toHex(account, "account", ADDRESS_LENGTH));
  }

  readonly #entries = new Map<string, Hex32>();

  /** Number of positions held. */
  get size(): number {
    return this.#entries.size;
  }

  reserveOrVerify(record: JournalEntryRecord): JournalReservationResult {
    const canonical = canonicalRecord(record);
    const { key, payloadHash } = canonical.position;
    const held = this.#entries.get(key);
    if (held !== undefined && held !== payloadHash) {
      throw new EquivocationError(
        `the journal holds the payload ${held} for ${key}: signing ${payloadHash} as well would fork the account`,
      );
    }
    const status = held === undefined ? "reserved" : "existing";
    this.#entries.set(key, payloadHash);
    if (canonical.record.kind === "upgrade") {
      const account = toHex(canonical.record.account, "account", ADDRESS_LENGTH);
      const n = BigInt(canonical.record.n);
      const previous = this.#upgradeEpochs.get(account) ?? 0n;
      const highestUpgradeEpoch = n > previous ? n : previous;
      this.#upgradeEpochs.set(account, highestUpgradeEpoch);
      return { status, key, payloadHash, highestUpgradeEpoch };
    }
    return { status, key, payloadHash };
  }

  get(key: string): Hex32 | undefined {
    if (typeof key !== "string") {
      throw new CodecError("key must be a string");
    }
    return this.#entries.get(key);
  }
}

function requireStore(store: unknown): JournalStore {
  if (
    typeof store !== "object" ||
    store === null ||
    Array.isArray(store) ||
    typeof (store as { readonly reserveOrVerify?: unknown }).reserveOrVerify !== "function"
  ) {
    throw new GlauxError("store must be a journal store with a reserveOrVerify function");
  }
  return store as JournalStore;
}

/** Refuse the answer of a store that did not reserve exactly the position and the payload it was asked for. */
function checkReservation(answer: unknown, { position: expected, record }: CanonicalRecord): void {
  if (typeof answer !== "object" || answer === null || Array.isArray(answer)) {
    throw new GlauxError("the journal store did not answer a reservation: nothing was signed");
  }
  const reservation = answer as Fields;
  if (reservation["status"] !== "reserved" && reservation["status"] !== "existing") {
    throw new GlauxError("the journal store answered an unknown status: nothing was signed");
  }
  if (record.kind === "upgrade") {
    const highest = toUint(reservation.highestUpgradeEpoch, 32, "reservation.highestUpgradeEpoch");
    if (highest < BigInt(record.n)) throw new GlauxError("the journal did not persist the reserved upgrade epoch");
  }
  if (reservation["key"] !== expected.key) {
    throw new GlauxError(
      `the journal store answered for the position ${String(reservation["key"])}, not ${expected.key}: nothing was signed`,
    );
  }
  let held: Hex32;
  try {
    held = toHex(reservation["payloadHash"], "payloadHash", WORD_LENGTH);
  } catch (cause) {
    throw new GlauxError("the journal store answered no payload hash: nothing was signed", { cause });
  }
  if (held !== expected.payloadHash) {
    throw new EquivocationError(
      `the journal holds the payload ${held} for ${expected.key}, not ${expected.payloadHash}: nothing was signed`,
    );
  }
}

/**
 * Reserve the position of a record in the journal, then sign.
 *
 * `signFn` is called only after `store.reserveOrVerify` has answered for exactly this position and this payload
 * hash, and its result is returned. It is not called when the position holds another payload
 * (`EquivocationError`), when the store throws, or when the store answers anything but a reservation of this
 * position with this payload hash: a store that reports another payload hash is refused with `EquivocationError`
 * and any other malformed answer with `GlauxError`. An error of the SDK that the store throws is rethrown as it is,
 * including one of the other build of the package, which is recognized by its `code`: an `EquivocationError` keeps
 * the code `EQUIVOCATION`. Any other error of the store is wrapped in a `GlauxError` that carries it as its cause.
 *
 * The store is given the record in canonical form. Signing the same payload again is allowed: the position stays
 * reserved whether or not `signFn` succeeds, so a failed signature is retried with the same payload and never
 * replaced by another one.
 *
 * A `store` that is not an object with a `reserveOrVerify` function and a `signFn` that is not a function are
 * refused with `GlauxError`, and a malformed record with `CodecError`, before the store is asked anything.
 */
export async function guardBeforeSign<T>(
  store: JournalStore,
  record: JournalEntryRecord,
  signFn: () => Promise<T> | T,
): Promise<T> {
  const journal = requireStore(store);
  if (typeof signFn !== "function") {
    throw new GlauxError("signFn must be a function");
  }
  const canonical = canonicalRecord(record);

  let answer: unknown;
  try {
    answer = await journal.reserveOrVerify(canonical.record);
  } catch (cause) {
    // A store loaded from the other build of the package throws another copy of the error classes: its errors are
    // told by their `code`, so an `EquivocationError` reaches the caller as one.
    if (cause instanceof GlauxError || isGlauxErrorLike(cause)) {
      throw cause;
    }
    throw new GlauxError("the journal store failed: nothing was signed", { cause });
  }
  checkReservation(answer, canonical);
  return await signFn();
}

/** Sign the exact digest reserved for an operational journal position. */
export class SlhAuthorizationJournal {
  readonly #store: JournalStore;

  constructor(store: JournalStore) {
    this.#store = requireStore(store);
  }

  sign(record: JournalEntryRecord, signer: SlhSigner): Promise<Hex> {
    const canonical = canonicalRecord(record);
    return guardBeforeSign(this.#store, canonical.record, () => signer.signDigest(canonical.position.payloadHash));
  }
}
