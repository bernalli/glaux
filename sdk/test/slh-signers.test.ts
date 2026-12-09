// SPDX-License-Identifier: MIT

/**
 * SLH-DSA-SHA2-128s: key generation, signing, verification, the PQ authority and the local signer.
 *
 * The algorithm is checked against every committed vector it can run:
 *
 * - `test/vectors/acvp`: the NIST ACVP sample cases of key generation (10), of signing in the pure and internal
 *   interfaces, deterministic and hedged (28), and of verification in the same two interfaces (28). The pre-hash
 *   groups (`siggen-tg20`, `siggen-tg56`, `sigver-tg20`) belong to an interface the SDK does not implement.
 * - `test/vectors/slh-diff`: the differential tree of the reference oracle, every case and every one-field mutation
 *   of a positive case.
 *
 * A signature of this parameter set costs about two million SHA-256 compressions, so the signing tests take
 * seconds each.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { before, describe, it } from "node:test";

import { sha256 } from "@noble/hashes/sha2";

import {
  type Encodable,
  type Hex,
  type Hex32,
  type LocalSlhSignerOptions,
  type PqPair,
  type PqSig,
  type SlhCounterStore,
  type SlhSignOptions,
  type SlhSigner,
  CodecError,
  InMemorySlhCounterStore,
  LocalSlhSigner,
  PQ_SIG_LEN,
  PQ_SLOTS,
  SLH_MAX_CONTEXT_LEN,
  SLH_N,
  SLH_OPTRAND_LEN,
  SLH_PK_LEN,
  SLH_SEED_LEN,
  SLH_SIG_LEN,
  SLH_SK_LEN,
  SignerError,
  ZERO_WORD,
  assertPqPairOrder,
  bytesToHex,
  bytesToUint,
  concatBytes,
  decodePqPair,
  decodePqSig,
  encodePqPair,
  encodePqSig,
  hexToBytes,
  keyId,
  signSlhDsaSha2_128s,
  signSlhDsaSha2_128sInternal,
  slhKeygen,
  slhPublicKeyFromSecret,
  verifyPqPair,
  verifyPqSig,
  verifySlhDsaSha2_128s,
  verifySlhDsaSha2_128sInternal,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Committed vectors.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const VECTOR_ROOT = path.resolve(HERE, "..", "..", "test", "vectors");

function loadJson<T>(relative: string): T {
  return JSON.parse(readFileSync(path.join(VECTOR_ROOT, relative), "utf8")) as T;
}

/** The entry of a list that the test requires to exist. */
function nth<T>(list: readonly T[], index: number): T {
  const item = list[index];
  assert.ok(item !== undefined, `entry ${index} exists`);
  return item;
}

/** Lengths of the three parts of a signature: R, the FORS signature and one XMSS layer of the hypertree. */
const FORS_TREE_BYTES = 13 * SLH_N;
const SIG_FORS_BYTES = 14 * FORS_TREE_BYTES;
const XMSS_SIG_BYTES = 44 * SLH_N;

/** The part of a signature that holds the byte at `offset`. */
function signatureSegment(offset: number): string {
  if (offset < SLH_N) {
    return "R";
  }
  if (offset < SLH_N + SIG_FORS_BYTES) {
    return `FORS tree ${Math.floor((offset - SLH_N) / FORS_TREE_BYTES)}`;
  }
  return `hypertree layer ${Math.floor((offset - SLH_N - SIG_FORS_BYTES) / XMSS_SIG_BYTES)}`;
}

/** Require a signature to be the expected one, and name the part of it that differs first. */
function assertSignature(actual: Uint8Array, expected: Hex, label: string): void {
  const wanted = hexToBytes(expected);
  assert.equal(actual.length, wanted.length, `${label}: signature length`);
  for (let offset = 0; offset < wanted.length; offset++) {
    if (actual[offset] !== wanted[offset]) {
      assert.fail(`${label}: the signature differs first at byte ${offset}, in ${signatureSegment(offset)}`);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// NIST ACVP.
// ---------------------------------------------------------------------------------------------------------------

interface AcvpGroup {
  readonly tgId: string;
  readonly testType: string;
  readonly parameterSet: string;
  readonly deterministic?: boolean;
  readonly signatureInterface?: string;
  readonly preHash?: string;
}

interface AcvpFile<Vector> {
  readonly format: string;
  readonly mode: string;
  readonly group: AcvpGroup;
  readonly count: string;
  readonly vectors: readonly Vector[];
}

interface AcvpManifest {
  readonly files: readonly { readonly path: string; readonly mode: string; readonly count: string }[];
}

interface KeygenVector {
  readonly id: string;
  readonly skSeed: Hex;
  readonly skPrf: Hex;
  readonly pkSeed: Hex;
  readonly sk: Hex;
  readonly pk: Hex32;
}

interface SigGenVector {
  readonly id: string;
  readonly interface: string;
  readonly hashAlg: string;
  readonly sk: Hex;
  readonly pk: Hex32;
  readonly context: Hex;
  readonly message: Hex;
  readonly additionalRandomness: Hex;
  readonly signature: Hex;
  readonly mPrime: Hex;
  readonly expectedPure: boolean;
  readonly expectedInternal: boolean;
}

interface SigVerVector {
  readonly id: string;
  readonly interface: string;
  readonly hashAlg: string;
  readonly reason: string;
  readonly testPassed: boolean;
  readonly pk: Hex;
  readonly context: Hex;
  readonly message: Hex;
  readonly signature: Hex;
  readonly mPrime: Hex;
  readonly expectedPure: boolean;
  readonly expectedInternal: boolean;
  readonly prefixVerdict: boolean;
}

const ACVP_FORMAT = "glaux.slh-acvp/1";
const PARAMETER_SET = "SLH-DSA-SHA2-128s";
const KEYGEN_COUNT = 10;
const SIGGEN_COUNT = 28;
const SIGVER_COUNT = 28;

const ACVP_MANIFEST = loadJson<AcvpManifest>("acvp/MANIFEST.json");
const KEYGEN = loadJson<AcvpFile<KeygenVector>>("acvp/keygen-tg01.json");

/** A signing or verification group the SDK implements: the pure interface or the internal one. */
interface InterfaceGroup<Vector> {
  readonly name: string;
  readonly pure: boolean;
  readonly deterministic: boolean;
  readonly file: AcvpFile<Vector>;
}

function interfaceGroup<Vector>(name: string, pure: boolean, deterministic: boolean): InterfaceGroup<Vector> {
  return { name, pure, deterministic, file: loadJson<AcvpFile<Vector>>(`acvp/${name}`) };
}

const SIGGEN_GROUPS: readonly InterfaceGroup<SigGenVector>[] = [
  interfaceGroup<SigGenVector>("siggen-tg19.json", true, true),
  interfaceGroup<SigGenVector>("siggen-tg55.json", true, false),
  interfaceGroup<SigGenVector>("siggen-tg31.json", false, true),
  interfaceGroup<SigGenVector>("siggen-tg67.json", false, false),
];

/** Verification has no randomness: `deterministic` is not a field of these groups. */
const SIGVER_GROUPS: readonly InterfaceGroup<SigVerVector>[] = [
  interfaceGroup<SigVerVector>("sigver-tg19.json", true, false),
  interfaceGroup<SigVerVector>("sigver-tg31.json", false, false),
];

/** Require a file to be the group the manifest lists, of the interface the test runs it with. */
function assertAcvpFile<Vector extends { readonly id: string }>(
  name: string,
  file: AcvpFile<Vector>,
  mode: string,
  pure?: boolean,
): void {
  const entry = ACVP_MANIFEST.files.find((row) => row.path === name);
  assert.ok(entry, `${name} is listed in the ACVP manifest`);
  assert.equal(file.format, ACVP_FORMAT);
  assert.equal(file.mode, mode);
  assert.equal(entry.mode, mode);
  assert.equal(file.group.parameterSet, PARAMETER_SET);
  assert.equal(Number(file.count), file.vectors.length);
  assert.equal(Number(entry.count), file.vectors.length);
  assert.equal(new Set(file.vectors.map((vector) => vector.id)).size, file.vectors.length);
  if (pure !== undefined) {
    assert.equal(file.group.signatureInterface, pure ? "external" : "internal");
    assert.equal(file.group.preHash, pure ? "pure" : "none");
  }
}

describe("ACVP keyGen", () => {
  it(`holds the ${KEYGEN_COUNT} cases of the manifest`, () => {
    assertAcvpFile("keygen-tg01.json", KEYGEN, "keyGen");
    assert.equal(KEYGEN.vectors.length, KEYGEN_COUNT);
  });

  for (const [position, vector] of KEYGEN.vectors.entries()) {
    it(vector.id, () => {
      const seed = concatBytes(hexToBytes(vector.skSeed), hexToBytes(vector.skPrf), hexToBytes(vector.pkSeed));
      assert.equal(seed.length, SLH_SEED_LEN);
      // The seed is given as bytes for one case and as hex text for the next.
      const pair = slhKeygen(position % 2 === 0 ? seed : bytesToHex(seed));
      assert.equal(pair.sk, vector.sk);
      assert.equal(pair.pk, vector.pk);
      assert.equal(pair.keyId, keyId(vector.pk));
      assert.equal(slhPublicKeyFromSecret(vector.sk), vector.pk);
      assert.equal(slhPublicKeyFromSecret(hexToBytes(vector.sk)), vector.pk);
    });
  }
});

describe("ACVP sigGen", () => {
  it(`holds the ${SIGGEN_COUNT} cases of the pure and internal groups`, () => {
    let total = 0;
    for (const group of SIGGEN_GROUPS) {
      assertAcvpFile(group.name, group.file, "sigGen", group.pure);
      assert.equal(group.file.group.deterministic, group.deterministic);
      total += group.file.vectors.length;
    }
    assert.equal(total, SIGGEN_COUNT);
  });

  for (const group of SIGGEN_GROUPS) {
    for (const vector of group.file.vectors) {
      it(vector.id, () => {
        assert.equal(vector.interface, group.pure ? "pure" : "internal");
        assert.equal(vector.hashAlg, "none");
        assert.equal(hexToBytes(vector.additionalRandomness).length, group.deterministic ? 0 : SLH_OPTRAND_LEN);
        const randomness: Omit<SlhSignOptions, "context"> = group.deterministic
          ? { deterministic: true }
          : { optRand: vector.additionalRandomness };
        const signature = group.pure
          ? signSlhDsaSha2_128s(vector.sk, vector.message, { ...randomness, context: vector.context })
          : signSlhDsaSha2_128sInternal(vector.sk, vector.message, randomness);
        assertSignature(signature, vector.signature, vector.id);
        assert.equal(slhPublicKeyFromSecret(vector.sk), vector.pk);
        assert.equal(verifySlhDsaSha2_128s(vector.pk, vector.message, signature, vector.context), vector.expectedPure);
        assert.equal(verifySlhDsaSha2_128sInternal(vector.pk, vector.mPrime, signature), vector.expectedInternal);
        assert.equal(vector.expectedInternal, true);
      });
    }
  }
});

describe("ACVP sigVer", () => {
  it(`holds the ${SIGVER_COUNT} cases of the pure and internal groups, accepted and rejected`, () => {
    let total = 0;
    for (const group of SIGVER_GROUPS) {
      assertAcvpFile(group.name, group.file, "sigVer", group.pure);
      assert.ok(group.file.vectors.some((vector) => vector.testPassed));
      assert.ok(group.file.vectors.some((vector) => !vector.testPassed));
      total += group.file.vectors.length;
    }
    assert.equal(total, SIGVER_COUNT);
  });

  for (const group of SIGVER_GROUPS) {
    for (const vector of group.file.vectors) {
      it(`${vector.id}: ${vector.reason}`, () => {
        assert.equal(vector.interface, group.pure ? "pure" : "internal");
        assert.equal(vector.hashAlg, "none");
        const pure = verifySlhDsaSha2_128s(vector.pk, vector.message, vector.signature, vector.context);
        const internal = verifySlhDsaSha2_128sInternal(vector.pk, vector.mPrime, vector.signature);
        assert.equal(pure, vector.expectedPure);
        assert.equal(internal, vector.expectedInternal);
        assert.equal(group.pure ? pure : internal, vector.testPassed);

        // A signature one byte too long is rejected whole, whatever its first 7,856 bytes are worth.
        const signature = hexToBytes(vector.signature);
        if (signature.length === SLH_SIG_LEN + 1) {
          const prefix = signature.subarray(0, SLH_SIG_LEN);
          assert.equal(internal, false);
          assert.equal(verifySlhDsaSha2_128sInternal(vector.pk, vector.mPrime, prefix), vector.prefixVerdict);
        } else {
          assert.equal(vector.prefixVerdict, false);
        }
      });
    }
  }
});

// ---------------------------------------------------------------------------------------------------------------
// The differential tree of the oracle.
// ---------------------------------------------------------------------------------------------------------------

type DiffField = "pk" | "ctx" | "m" | "sig";

interface DiffCase {
  readonly id: string;
  readonly category: string;
  readonly api: string;
  readonly pk: Hex;
  readonly ctx: Hex;
  readonly m: Hex;
  readonly sig: Hex;
  readonly expected: boolean;
  readonly anchor: string;
}

interface DiffMutation {
  readonly id: string;
  readonly parent: string;
  readonly category: string;
  readonly field: DiffField;
  readonly op: string;
  readonly offset: string;
  readonly bit: string;
  readonly value: Hex;
  readonly expected: boolean;
}

interface DiffFile {
  readonly format: string;
  readonly group: string;
  readonly caseCount: string;
  readonly mutationCount: string;
  readonly cases: readonly DiffCase[];
  readonly mutations: readonly DiffMutation[];
}

interface DiffManifest {
  readonly files: readonly {
    readonly path: string;
    readonly group: string;
    readonly caseCount: string;
    readonly mutationCount: string;
  }[];
}

const DIFF_FORMAT = "glaux.slh-diff/1";
const DIFF_GROUPS = [
  "boundary",
  "context",
  "internal",
  "message",
  "mode",
  "pk",
  "positive",
  "sig-fors",
  "sig-ht",
  "sig-other",
] as const;
const DIFF_CASE_COUNT = 108;
const DIFF_MUTATION_COUNT = 1232;

const DIFF_MANIFEST = loadJson<DiffManifest>("slh-diff/MANIFEST.json");
const DIFF_FILES: readonly DiffFile[] = DIFF_GROUPS.map((group) => loadJson<DiffFile>(`slh-diff/${group}.json`));

type DiffInputs = Record<DiffField, Uint8Array>;

function diffInputs(item: DiffCase): DiffInputs {
  return { pk: hexToBytes(item.pk), ctx: hexToBytes(item.ctx), m: hexToBytes(item.m), sig: hexToBytes(item.sig) };
}

/** The four inputs of a mutated case: one field of its parent replaced, or one bit of it flipped. */
function applyMutation(parent: DiffCase, mutation: DiffMutation): DiffInputs {
  const inputs = diffInputs(parent);
  if (mutation.op === "replace") {
    inputs[mutation.field] = hexToBytes(mutation.value);
    return inputs;
  }
  assert.equal(mutation.op, "flip", `${mutation.id}: operation`);
  const bytes = inputs[mutation.field];
  const offset = Number(mutation.offset);
  const bit = Number(mutation.bit);
  assert.ok(Number.isInteger(offset) && offset >= 0 && offset < bytes.length, `${mutation.id}: offset`);
  assert.ok(Number.isInteger(bit) && bit >= 0 && bit <= 7, `${mutation.id}: bit`);
  bytes[offset] = (bytes[offset] as number) ^ (1 << bit);
  return inputs;
}

/** The verdict of the interface of a case on its four inputs. */
function diffVerdict(api: string, inputs: DiffInputs, label: string): boolean {
  if (api === "pure") {
    return verifySlhDsaSha2_128s(inputs.pk, inputs.m, inputs.sig, inputs.ctx);
  }
  assert.equal(api, "internal", `${label}: interface`);
  assert.equal(inputs.ctx.length, 0, `${label}: the internal interface takes no context`);
  return verifySlhDsaSha2_128sInternal(inputs.pk, inputs.m, inputs.sig);
}

describe("slh-diff vectors", () => {
  it(`holds the ${DIFF_CASE_COUNT} cases and the ${DIFF_MUTATION_COUNT} mutations of the manifest`, () => {
    const listed = DIFF_MANIFEST.files.map((row) => row.path).sort();
    assert.deepEqual(listed, DIFF_GROUPS.map((group) => `${group}.json`).sort());
    let cases = 0;
    let mutations = 0;
    const ids = new Set<string>();
    for (const [position, file] of DIFF_FILES.entries()) {
      const group = nth(DIFF_GROUPS, position);
      const entry = DIFF_MANIFEST.files.find((row) => row.path === `${group}.json`);
      assert.ok(entry, `${group}.json is listed in the manifest`);
      assert.equal(file.format, DIFF_FORMAT);
      assert.equal(file.group, group);
      assert.equal(entry.group, group);
      assert.equal(Number(entry.caseCount), file.cases.length);
      assert.equal(Number(entry.mutationCount), file.mutations.length);
      assert.equal(Number(file.caseCount), file.cases.length);
      assert.equal(Number(file.mutationCount), file.mutations.length);
      assert.ok(file.cases.length > 0, `${group}.json holds cases`);
      for (const item of [...file.cases, ...file.mutations]) {
        assert.ok(!ids.has(item.id), `${item.id} is unique`);
        ids.add(item.id);
      }
      cases += file.cases.length;
      mutations += file.mutations.length;
    }
    assert.equal(cases, DIFF_CASE_COUNT);
    assert.equal(mutations, DIFF_MUTATION_COUNT);
    assert.equal(ids.size, DIFF_CASE_COUNT + DIFF_MUTATION_COUNT);
  });

  it("holds accepted and rejected cases of both interfaces", () => {
    const all = DIFF_FILES.flatMap((file) => file.cases);
    for (const api of ["pure", "internal"]) {
      assert.ok(all.some((item) => item.api === api && item.expected), `${api} has an accepted case`);
      assert.ok(all.some((item) => item.api === api && !item.expected), `${api} has a rejected case`);
    }
    assert.equal(all.filter((item) => item.api !== "pure" && item.api !== "internal").length, 0);
  });

  for (const file of DIFF_FILES) {
    it(`${file.group}: ${file.cases.length} cases and ${file.mutations.length} mutations`, () => {
      const byId = new Map<string, DiffCase>(file.cases.map((item) => [item.id, item]));
      let cases = 0;
      for (const item of file.cases) {
        assert.equal(diffVerdict(item.api, diffInputs(item), item.id), item.expected, item.id);
        // The verdict is the same for hex text as for bytes.
        if (item.api === "pure") {
          assert.equal(verifySlhDsaSha2_128s(item.pk, item.m, item.sig, item.ctx), item.expected, item.id);
        } else {
          assert.equal(verifySlhDsaSha2_128sInternal(item.pk, item.m, item.sig), item.expected, item.id);
        }
        cases++;
      }
      let mutations = 0;
      for (const mutation of file.mutations) {
        const parent = byId.get(mutation.parent);
        assert.ok(parent, `${mutation.id}: the parent ${mutation.parent} is a case of the file`);
        assert.equal(parent.expected, true, `${mutation.id}: the parent is a positive case`);
        assert.equal(mutation.expected, false, `${mutation.id}: a mutation is a negative`);
        const verdict = diffVerdict(parent.api, applyMutation(parent, mutation), mutation.id);
        assert.equal(verdict, mutation.expected, `${mutation.id} (${mutation.category})`);
        mutations++;
      }
      assert.ok(cases > 0);
      assert.equal(cases, Number(file.caseCount));
      assert.equal(mutations, Number(file.mutationCount));
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------------------------

function word(byte: string): Hex32 {
  return `0x${byte.repeat(32)}`;
}

const KEY_A = nth(KEYGEN.vectors, 0);
const KEY_B = nth(KEYGEN.vectors, 1);
const SK_A = KEY_A.sk;
const PK_A = KEY_A.pk;
const SK_B = KEY_B.sk;
const PK_B = KEY_B.pk;
const DIGEST = word("5a");
const OTHER_DIGEST = word("5b");

/** A valid pure signature with a context, from the ACVP verification group. */
const VALID = (() => {
  const vector = nth(SIGVER_GROUPS, 0).file.vectors.find((item) => item.testPassed);
  assert.ok(vector, "the pure verification group holds a valid signature");
  return vector;
})();

/** The bytes of `value` with one bit flipped at `offset`. */
function flipped(value: Hex, offset: number): Uint8Array {
  const bytes = hexToBytes(value);
  assert.ok(offset < bytes.length);
  bytes[offset] = (bytes[offset] as number) ^ 0x01;
  return bytes;
}

type RandomFill = (array: Uint8Array) => Uint8Array;

/**
 * Run `body` with `crypto.getRandomValues` replaced by `make(original)`, or removed when that is `undefined`.
 *
 * The replacement is an own property that hides the method of the prototype; it is taken away afterwards.
 */
async function withRandomSource<T>(
  make: (original: RandomFill) => RandomFill | undefined,
  body: () => Promise<T> | T,
): Promise<T> {
  const source = globalThis.crypto;
  const own = Object.getOwnPropertyDescriptor(source, "getRandomValues");
  const original = source.getRandomValues.bind(source) as unknown as RandomFill;
  Object.defineProperty(source, "getRandomValues", { configurable: true, writable: true, value: make(original) });
  try {
    return await body();
  } finally {
    if (own === undefined) {
      delete (source as unknown as { getRandomValues?: unknown }).getRandomValues;
    } else {
      Object.defineProperty(source, "getRandomValues", own);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The functions.
// ---------------------------------------------------------------------------------------------------------------

describe("SLH-DSA-SHA2-128s interface", () => {
  it("has the sizes of the parameter set", () => {
    assert.equal(SLH_N, 16);
    assert.equal(SLH_PK_LEN, 2 * SLH_N);
    assert.equal(SLH_SEED_LEN, 3 * SLH_N);
    assert.equal(SLH_SK_LEN, 4 * SLH_N);
    assert.equal(SLH_OPTRAND_LEN, SLH_N);
    assert.equal(SLH_MAX_CONTEXT_LEN, 255);
    assert.equal(SLH_SIG_LEN, 7856);
    assert.equal(SLH_SIG_LEN, SLH_N + SIG_FORS_BYTES + 7 * XMSS_SIG_BYTES);
    assert.equal(PQ_SIG_LEN, 1 + SLH_PK_LEN + SLH_SIG_LEN);
  });

  it("generates a key pair from the system randomness", async () => {
    const seed = hexToBytes(SK_A).subarray(0, SLH_SEED_LEN);
    const requested: number[] = [];
    const pair = await withRandomSource(
      () => (array) => {
        requested.push(array.length);
        array.set(seed);
        return array;
      },
      () => slhKeygen(),
    );
    assert.deepEqual(requested, [SLH_SEED_LEN]);
    assert.deepEqual(pair, { sk: SK_A, pk: PK_A, keyId: keyId(PK_A) });
  });

  it("refuses to generate a key or to hedge a signature without randomness", async () => {
    await withRandomSource(
      () => undefined,
      () => {
        assert.throws(() => slhKeygen(), SignerError);
        assert.throws(() => signSlhDsaSha2_128s(SK_A, DIGEST), SignerError);
        assert.throws(() => signSlhDsaSha2_128sInternal(SK_A, DIGEST), SignerError);
        assert.throws(() => signSlhDsaSha2_128sInternal(SK_A, DIGEST, { deterministic: false }), SignerError);
      },
    );
  });

  it("refuses malformed keys, seeds, randomness and contexts before it signs", () => {
    const optRand = new Uint8Array(SLH_OPTRAND_LEN);
    assert.throws(() => slhKeygen(new Uint8Array(SLH_SEED_LEN - 1)), CodecError);
    assert.throws(() => slhKeygen(new Uint8Array(SLH_SEED_LEN + 1)), CodecError);
    assert.throws(() => slhKeygen(`0x${"AB".repeat(SLH_SEED_LEN)}` as Hex), CodecError);
    assert.throws(() => slhPublicKeyFromSecret(new Uint8Array(SLH_SK_LEN - 1)), CodecError);
    assert.throws(() => slhPublicKeyFromSecret(PK_A), CodecError);

    assert.throws(() => signSlhDsaSha2_128s(SK_A, DIGEST, { deterministic: true, optRand }), SignerError);
    assert.throws(() => signSlhDsaSha2_128sInternal(SK_A, DIGEST, { deterministic: true, optRand }), SignerError);
    for (const length of [0, SLH_OPTRAND_LEN - 1, SLH_OPTRAND_LEN + 1]) {
      const bad = new Uint8Array(length);
      assert.throws(() => signSlhDsaSha2_128s(SK_A, DIGEST, { optRand: bad }), CodecError);
      assert.throws(() => signSlhDsaSha2_128sInternal(SK_A, DIGEST, { optRand: bad }), CodecError);
    }
    const tooLong = new Uint8Array(SLH_MAX_CONTEXT_LEN + 1);
    assert.throws(() => signSlhDsaSha2_128s(SK_A, DIGEST, { deterministic: true, context: tooLong }), CodecError);
    for (const sk of [PK_A, `0x${"11".repeat(SLH_SK_LEN + 1)}`, undefined, null, 7]) {
      assert.throws(() => signSlhDsaSha2_128s(sk as unknown as Hex, DIGEST, { deterministic: true }), CodecError);
      assert.throws(() => signSlhDsaSha2_128sInternal(sk as unknown as Hex, DIGEST, { optRand }), CodecError);
    }
    for (const message of ["0x0", "5a5a", undefined, null, 7]) {
      assert.throws(() => signSlhDsaSha2_128s(SK_A, message as unknown as Hex, { deterministic: true }), CodecError);
      assert.throws(() => signSlhDsaSha2_128sInternal(SK_A, message as unknown as Hex, { optRand }), CodecError);
    }
  });

  it("verifies bytes and hex text alike, and binds the context", () => {
    const { pk, message, signature, context } = VALID;
    assert.equal(verifySlhDsaSha2_128s(pk, message, signature, context), true);
    assert.equal(
      verifySlhDsaSha2_128s(hexToBytes(pk), hexToBytes(message), hexToBytes(signature), hexToBytes(context)),
      true,
    );
    assert.equal(verifySlhDsaSha2_128sInternal(pk, VALID.mPrime, signature), true);
    assert.equal(verifySlhDsaSha2_128sInternal(pk, message, signature), false);
    assert.equal(verifySlhDsaSha2_128s(pk, VALID.mPrime, signature, context), false);
    if (hexToBytes(context).length !== 0) {
      assert.equal(verifySlhDsaSha2_128s(pk, message, signature), false);
      assert.equal(verifySlhDsaSha2_128s(pk, message, signature, "0x"), false);
    }
    const longerContext = concatBytes(hexToBytes(context), Uint8Array.of(0));
    assert.equal(verifySlhDsaSha2_128s(pk, message, signature, longerContext), false);
    assert.equal(verifySlhDsaSha2_128s(pk, flipped(message, 0), signature, context), false);
    assert.equal(verifySlhDsaSha2_128s(flipped(pk, 0), message, signature, context), false);
    assert.equal(verifySlhDsaSha2_128s(flipped(pk, SLH_PK_LEN - 1), message, signature, context), false);
    for (const offset of [0, SLH_N, SLH_N + SIG_FORS_BYTES, SLH_SIG_LEN - 1]) {
      assert.equal(verifySlhDsaSha2_128s(pk, message, flipped(signature, offset), context), false);
    }
  });

  it("answers false, without throwing, for malformed input", () => {
    const { pk, message, signature, context } = VALID;
    const sig = hexToBytes(signature);
    const bad = [undefined, null, 7, {}, [], "0x0", "0xZZ", "5a", pk.toUpperCase()] as unknown as Hex[];
    for (const value of bad) {
      // An omitted context is the empty context: `undefined` is malformed for the three other arguments only.
      if (value !== undefined) {
        assert.equal(verifySlhDsaSha2_128s(pk, message, signature, value), false);
      }
      assert.equal(verifySlhDsaSha2_128s(value, message, signature, context), false);
      assert.equal(verifySlhDsaSha2_128s(pk, value, signature, context), false);
      assert.equal(verifySlhDsaSha2_128s(pk, message, value, context), false);
      assert.equal(verifySlhDsaSha2_128sInternal(value, VALID.mPrime, signature), false);
      assert.equal(verifySlhDsaSha2_128sInternal(pk, value, signature), false);
      assert.equal(verifySlhDsaSha2_128sInternal(pk, VALID.mPrime, value), false);
    }
    for (const length of [0, SLH_PK_LEN - 1, SLH_PK_LEN + 1, SLH_SK_LEN]) {
      assert.equal(verifySlhDsaSha2_128s(new Uint8Array(length), message, signature, context), false);
      assert.equal(verifySlhDsaSha2_128sInternal(new Uint8Array(length), VALID.mPrime, signature), false);
    }
    for (const candidate of [
      new Uint8Array(0),
      sig.subarray(0, SLH_SIG_LEN - 1),
      concatBytes(sig, Uint8Array.of(0)),
      new Uint8Array(SLH_SIG_LEN),
    ]) {
      assert.equal(verifySlhDsaSha2_128s(pk, message, candidate, context), false);
      assert.equal(verifySlhDsaSha2_128sInternal(pk, VALID.mPrime, candidate), false);
    }
    assert.equal(verifySlhDsaSha2_128s(pk, message, signature, new Uint8Array(SLH_MAX_CONTEXT_LEN + 1)), false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The local signer.
// ---------------------------------------------------------------------------------------------------------------

describe("LocalSlhSigner", () => {
  it("exposes the public value and the fingerprint of its key", () => {
    const signer: SlhSigner = new LocalSlhSigner(SK_A);
    assert.equal(signer.pk, PK_A);
    assert.equal(signer.pk, slhPublicKeyFromSecret(SK_A));
    assert.equal(signer.keyId, keyId(PK_A));
    assert.notEqual(new LocalSlhSigner(hexToBytes(SK_B)).keyId, signer.keyId);
  });

  it("refuses a secret key whose root disagrees with its seed", () => {
    const mismatch = (error: unknown): boolean =>
      error instanceof SignerError && /pkRoot disagrees with seed/.test(error.message);
    const badRoot = flipped(SK_A, SLH_SK_LEN - 1);
    const badSeed = flipped(SK_A, 0);
    const badPkSeed = flipped(SK_A, 2 * SLH_N);
    assert.throws(() => new LocalSlhSigner(badRoot), mismatch);
    assert.throws(() => new LocalSlhSigner(badSeed), mismatch);
    assert.throws(() => new LocalSlhSigner(badPkSeed), mismatch);
    assert.throws(() => new LocalSlhSigner(badRoot, { verifySecretKey: true }), mismatch);

    // Without the check the key is taken as it is, altered root included.
    const unchecked = new LocalSlhSigner(badRoot, { verifySecretKey: false });
    assert.equal(unchecked.pk, bytesToHex(badRoot.subarray(SLH_SK_LEN - SLH_PK_LEN)));
    assert.notEqual(unchecked.pk, PK_A);
    assert.equal(unchecked.keyId, keyId(unchecked.pk));
  });

  it("refuses a key that is not 64 bytes and a store that cannot count", () => {
    const unchecked = { verifySecretKey: false } as const;
    for (const sk of [PK_A, `0x${"11".repeat(SLH_SK_LEN + 1)}`, new Uint8Array(SLH_SEED_LEN), undefined, null, 7]) {
      assert.throws(() => new LocalSlhSigner(sk as unknown as Hex, unchecked), CodecError);
    }
    // `null` is a store that cannot count: it is refused, never replaced by the default store.
    for (const counterStore of [null, [], {}, { incrementAndPersist: 1 }, 7, "store"]) {
      const options = { ...unchecked, counterStore: counterStore as unknown as SlhCounterStore };
      assert.throws(
        () => new LocalSlhSigner(SK_A, options),
        (error: unknown) => error instanceof SignerError && /counterStore must implement/.test(error.message),
      );
    }
    // Only an omitted store is replaced by the default one.
    const omitted = { ...unchecked, counterStore: undefined as unknown as SlhCounterStore };
    assert.equal(new LocalSlhSigner(SK_A, omitted).pk, PK_A);
  });

  it("refuses options that are not an object with a SignerError, not a raw TypeError", () => {
    for (const options of [null, [], 7, "options"]) {
      assert.throws(
        () => new LocalSlhSigner(SK_A, options as unknown as LocalSlhSignerOptions),
        (error: unknown) =>
          error instanceof SignerError &&
          !(error instanceof TypeError) &&
          /options must be an object/.test(error.message),
      );
    }
    // Options left out are the default ones.
    assert.equal(new LocalSlhSigner(SK_A, undefined).pk, PK_A);
  });

  it("keeps its own copy of a secret key given as a Node Buffer, and signs deterministically on request", async () => {
    // `slice` of a Buffer is a view of the same memory: a signer that kept one would lose its key here.
    const buffer = Buffer.from(hexToBytes(SK_A));
    const signer = new LocalSlhSigner(buffer, { deterministic: true });
    const whileHeld = await signer.signDigest(DIGEST);
    buffer.fill(0);
    assert.equal(bytesToUint(buffer), 0n);
    const onceCleared = await signer.signDigest(DIGEST);
    assert.equal(onceCleared, whileHeld);
    assert.equal(signer.pk, PK_A);
    const reference = signSlhDsaSha2_128s(SK_A, DIGEST, { deterministic: true });
    assertSignature(reference, onceCleared, "deterministic signature");
    assert.equal(hexToBytes(onceCleared).length, SLH_SIG_LEN);
    assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, onceCleared), true);
    assert.equal(verifySlhDsaSha2_128s(PK_A, OTHER_DIGEST, onceCleared), false);
    assert.equal(verifySlhDsaSha2_128s(PK_B, DIGEST, onceCleared), false);
  });

  it("hedges by default: two signatures of one digest differ and both verify", async () => {
    const signer = new LocalSlhSigner(SK_A, { verifySecretKey: false });
    const first = await signer.signDigest(DIGEST);
    const second = await signer.signDigest(hexToBytes(DIGEST));
    assert.notEqual(first, second);
    assert.notDeepEqual(hexToBytes(first).subarray(0, SLH_N), hexToBytes(second).subarray(0, SLH_N));
    for (const signature of [first, second]) {
      assert.equal(hexToBytes(signature).length, SLH_SIG_LEN);
      assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, signature), true);
      assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, signature, "0x"), true);
      assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, signature, "0x00"), false);
      assert.equal(verifyPqSig(DIGEST, signer.keyId, { index: 1, pk: signer.pk, sig: signature }), true);
    }
  });

  it("persists the count before it draws randomness and signs", async () => {
    const log: string[] = [];
    const expectedId = keyId(PK_A);
    let release: () => void = () => undefined;
    const durable = new Promise<void>((resolve) => {
      release = resolve;
    });
    const counterStore: SlhCounterStore = {
      async incrementAndPersist(id) {
        assert.equal(id, expectedId);
        log.push("increment:start");
        await durable;
        log.push("increment:durable");
        return 1n;
      },
    };
    const signer = new LocalSlhSigner(SK_A, { counterStore, verifySecretKey: false });
    const signature = await withRandomSource(
      (original) => (array) => {
        log.push("randomness");
        return original(array);
      },
      async () => {
        const pending = signer.signDigest(DIGEST).then((result) => {
          log.push("signed");
          return result;
        });
        // While the store has not answered, the signer has neither drawn randomness nor signed.
        await new Promise<void>((resolve) => {
          setImmediate(resolve);
        });
        assert.deepEqual(log, ["increment:start"]);
        release();
        return pending;
      },
    );
    assert.deepEqual(log, ["increment:start", "increment:durable", "randomness", "signed"]);
    assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, signature), true);
  });

  it("signs nothing when the count cannot be persisted", async () => {
    const failure = new Error("disk full");
    const refusal = new SignerError("the counter is locked");
    const malformed = new CodecError("the counter file is malformed");
    const draws: number[] = [];
    const withStore = (incrementAndPersist: SlhCounterStore["incrementAndPersist"]): LocalSlhSigner =>
      new LocalSlhSigner(SK_A, { counterStore: { incrementAndPersist }, verifySecretKey: false });
    const wrapped = (error: unknown): boolean => error instanceof SignerError && error.cause === failure;

    await withRandomSource(
      (original) => (array) => {
        draws.push(array.length);
        return original(array);
      },
      async () => {
        const thrown = withStore(() => {
          throw failure;
        });
        await assert.rejects(thrown.signDigest(DIGEST), wrapped);
        await assert.rejects(thrown.signPqLeg(0, DIGEST), wrapped);
        await assert.rejects(withStore(() => Promise.reject(failure)).signDigest(DIGEST), wrapped);
        // An error of the SDK is thrown again as it is.
        const refused = withStore(() => {
          throw refusal;
        });
        await assert.rejects(refused.signDigest(DIGEST), (error: unknown) => error === refusal);
        const rejected = withStore(() => Promise.reject(malformed));
        await assert.rejects(rejected.signDigest(DIGEST), (error: unknown) => error === malformed);
        // A store that answers without a count has not counted.
        for (const count of [0n, -1n, 1, "1", undefined, null]) {
          const uncounted = withStore(() => count as unknown as bigint);
          await assert.rejects(uncounted.signDigest(DIGEST), SignerError);
        }
      },
    );
    assert.deepEqual(draws, []);
  });

  it("refuses a digest that is not 32 bytes and a position outside 0 to 3 before it counts", async () => {
    const counterStore = new InMemorySlhCounterStore();
    const signer = new LocalSlhSigner(SK_A, { counterStore, deterministic: true, verifySecretKey: false });
    const digests = [
      "0x",
      `0x${"5a".repeat(31)}`,
      `0x${"5a".repeat(33)}`,
      `0x${"5A".repeat(32)}`,
      "5a".repeat(32),
      new Uint8Array(31),
      new Uint8Array(33),
      undefined,
      null,
      7,
    ];
    for (const digest of digests) {
      await assert.rejects(signer.signDigest(digest as unknown as Hex32), CodecError);
      await assert.rejects(signer.signPqLeg(0, digest as unknown as Hex32), CodecError);
    }
    for (const index of [PQ_SLOTS, 255, 256, -1, 1.5, Number.NaN, 4n, -1n, 1n << 64n, "1", undefined, null]) {
      await assert.rejects(signer.signPqLeg(index as unknown as number, DIGEST), SignerError);
    }
    assert.equal(counterStore.current(signer.keyId), 0n);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// PQ authority.
// ---------------------------------------------------------------------------------------------------------------

describe("PQ authority", () => {
  const counterStore = new InMemorySlhCounterStore();
  const signerA = new LocalSlhSigner(SK_A, { counterStore, deterministic: true, verifySecretKey: false });
  const signerB = new LocalSlhSigner(SK_B, { counterStore, deterministic: true, verifySecretKey: false });
  const idA = signerA.keyId;
  const idB = signerB.keyId;
  const keyIds: readonly Hex32[] = [idA, ZERO_WORD, idB, ZERO_WORD];
  let legA: PqSig;
  let legB: PqSig;

  before(async () => {
    legA = await signerA.signPqLeg(0, DIGEST);
    // A position given as a bigint is the position given as a number.
    legB = await signerB.signPqLeg(2n, DIGEST);
  });

  /**
   * Second legs at the position of `legB` that fail before any signature is verified: a malformed public value, a
   * malformed signature, and a public value whose fingerprint is not the one at that position.
   */
  function unverifiableSecondLegs(): Encodable<PqSig>[] {
    const malformed = [undefined, null, 7, {}, "0x", "0x00", "0xZZ"] as unknown as Hex[];
    const pk = hexToBytes(legB.pk);
    const sig = hexToBytes(legB.sig);
    return [
      ...malformed.map((value) => ({ ...legB, pk: value })),
      { ...legB, pk: pk.subarray(0, SLH_PK_LEN - 1) },
      { ...legB, pk: concatBytes(pk, Uint8Array.of(0)) },
      ...malformed.map((value) => ({ ...legB, sig: value })),
      { ...legB, sig: sig.subarray(0, SLH_SIG_LEN - 1) },
      { ...legB, sig: concatBytes(sig, Uint8Array.of(0)) },
      { ...legB, pk: legA.pk },
      { ...legB, pk: legA.pk, sig: legA.sig },
      { ...legB, pk: flipped(legB.pk, 0) },
      { ...legB, pk: word("c3") },
    ];
  }

  it("signs the leg of a position and counts each key once per signature", () => {
    assert.deepEqual(Object.keys(legA).sort(), ["index", "pk", "sig"]);
    assert.equal(legA.index, 0);
    assert.equal(legA.pk, PK_A);
    assert.equal(hexToBytes(legA.sig).length, SLH_SIG_LEN);
    assert.equal(legB.index, 2);
    assert.equal(legB.pk, PK_B);
    assert.notEqual(idA, idB);
    assert.equal(counterStore.current(idA), 1n);
    assert.equal(counterStore.current(idB), 1n);
    assert.deepEqual(decodePqSig(encodePqSig(legA)), legA);
    assert.equal(verifySlhDsaSha2_128s(PK_A, DIGEST, legA.sig), true);
  });

  it("verifyPqSig accepts a leg of the expected key", () => {
    assert.equal(verifyPqSig(DIGEST, idA, legA), true);
    assert.equal(verifyPqSig(DIGEST, idB, legB), true);
    assert.equal(verifyPqSig(hexToBytes(DIGEST), hexToBytes(idA), legA), true);
    const asBytes = { index: 0n, pk: hexToBytes(legA.pk), sig: hexToBytes(legA.sig) };
    assert.equal(verifyPqSig(DIGEST, idA, asBytes), true);
    // The position of a leg is bound by the PQ vector of a pair, not by the leg itself.
    for (const index of [0, 1, 2, 3, 0n, 3n]) {
      assert.equal(verifyPqSig(DIGEST, idA, { ...legA, index }), true);
    }
  });

  it("verifyPqSig rejects another key, another digest, an altered signature and a position outside 0 to 3", () => {
    assert.equal(verifyPqSig(DIGEST, idB, legA), false);
    assert.equal(verifyPqSig(DIGEST, ZERO_WORD, legA), false);
    assert.equal(verifyPqSig(DIGEST, keyId(ZERO_WORD), { ...legA, pk: ZERO_WORD }), false);
    assert.equal(verifyPqSig(OTHER_DIGEST, idA, legA), false);
    assert.equal(verifyPqSig(DIGEST, idA, { ...legA, pk: legB.pk }), false);
    assert.equal(verifyPqSig(DIGEST, idB, { ...legA, pk: legB.pk }), false);
    assert.equal(verifyPqSig(DIGEST, idA, { ...legA, sig: legB.sig }), false);
    for (const offset of [0, SLH_N, SLH_N + SIG_FORS_BYTES, SLH_SIG_LEN - 1]) {
      assert.equal(verifyPqSig(DIGEST, idA, { ...legA, sig: flipped(legA.sig, offset) }), false);
    }
    for (const index of [PQ_SLOTS, 255, 256, -1, 1.5, 4n, -1n, "0", undefined, null]) {
      const leg = { ...legA, index } as unknown as Encodable<PqSig>;
      assert.equal(verifyPqSig(DIGEST, idA, leg), false);
    }
  });

  it("verifyPqSig answers false, without throwing, for malformed input", () => {
    const bad = [undefined, null, 7, {}, "0x00", "0xZZ", idA.toUpperCase(), new Uint8Array(31)] as unknown as Hex[];
    for (const value of bad) {
      assert.equal(verifyPqSig(value, idA, legA), false);
      assert.equal(verifyPqSig(DIGEST, value, legA), false);
      assert.equal(verifyPqSig(DIGEST, idA, { ...legA, pk: value }), false);
      assert.equal(verifyPqSig(DIGEST, idA, { ...legA, sig: value }), false);
    }
    for (const leg of [undefined, null, 7, "0x", [], {}, { index: 0 }, { index: 0, pk: legA.pk }]) {
      assert.equal(verifyPqSig(DIGEST, idA, leg as unknown as PqSig), false);
    }
    const sig = hexToBytes(legA.sig);
    assert.equal(verifyPqSig(DIGEST, idA, { ...legA, sig: sig.subarray(0, SLH_SIG_LEN - 1) }), false);
    assert.equal(verifyPqSig(DIGEST, idA, { ...legA, sig: concatBytes(sig, Uint8Array.of(0)) }), false);
    assert.equal(verifyPqSig(concatBytes(hexToBytes(DIGEST), Uint8Array.of(0)), idA, legA), false);
  });

  it("verifyPqPair accepts two keys of the vector in increasing position", () => {
    const pair: PqPair = { a: legA, b: legB };
    assert.equal(verifyPqPair(DIGEST, keyIds, pair), true);
    assert.equal(verifyPqPair(hexToBytes(DIGEST), keyIds.map((id) => hexToBytes(id)), pair), true);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, index: 0n }, b: { ...legB, index: 2n } }), true);
    assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, idB, word("c3")], pair), true);

    // The pair as the account receives it.
    const decoded = decodePqPair(encodePqPair(pair));
    assert.doesNotThrow(() => assertPqPairOrder(decoded));
    assert.deepEqual(decoded, pair);
    assert.equal(verifyPqPair(DIGEST, keyIds, decoded), true);

    // A signature is over the digest alone: the same two legs stand at any two increasing positions of their keys.
    const moved = { a: { ...legA, index: 1 }, b: { ...legB, index: 3 } };
    assert.equal(verifyPqPair(DIGEST, [ZERO_WORD, idA, ZERO_WORD, idB], moved), true);
    assert.equal(verifyPqPair(DIGEST, keyIds, moved), false);
  });

  it("verifyPqPair rejects positions that do not increase or leave the reserve", () => {
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: legB, b: legA }), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: legA }), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: legB, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, [idA, idB, ZERO_WORD, ZERO_WORD], { a: legA, b: { ...legB, index: 0 } }), false);
    assert.equal(verifyPqPair(DIGEST, [idB, ZERO_WORD, idA, ZERO_WORD], { a: legA, b: legB }), false);
    for (const index of [PQ_SLOTS, 255, 256, -1, 1.5, 4n, undefined, null]) {
      const b = { ...legB, index } as unknown as Encodable<PqSig>;
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b }), false);
      const a = { ...legA, index } as unknown as Encodable<PqSig>;
      assert.equal(verifyPqPair(DIGEST, keyIds, { a, b: legB }), false);
    }
  });

  it("verifyPqPair rejects a zero fingerprint and one key that signs twice", () => {
    assert.equal(verifyPqPair(DIGEST, [ZERO_WORD, ZERO_WORD, idB, ZERO_WORD], { a: legA, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, ZERO_WORD, ZERO_WORD], { a: legA, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], { a: legA, b: legB }), false);

    // Each leg is a valid signature of the key at its position, and the two positions hold one key.
    const twice = { a: legA, b: { ...legA, index: 2 } };
    assert.equal(verifyPqSig(DIGEST, idA, twice.a), true);
    assert.equal(verifyPqSig(DIGEST, idA, twice.b), true);
    assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, idA, ZERO_WORD], twice), false);
    assert.equal(verifyPqPair(DIGEST, [idA, idA, idA, idA], twice), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, twice), false);
  });

  it("verifyPqPair rejects a public value of another key, another digest and an altered signature", () => {
    assert.equal(verifyPqPair(OTHER_DIGEST, keyIds, { a: legA, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, word("c3"), ZERO_WORD], { a: legA, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, [word("c3"), ZERO_WORD, idB, ZERO_WORD], { a: legA, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, pk: legB.pk }, b: legB }), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: { ...legB, pk: legA.pk } }), false);
    assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, sig: legB.sig }, b: { ...legB, sig: legA.sig } }), false);
    for (const offset of [0, SLH_N, SLH_N + SIG_FORS_BYTES, SLH_SIG_LEN - 1]) {
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, sig: flipped(legA.sig, offset) }, b: legB }), false);
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: { ...legB, sig: flipped(legB.sig, offset) } }), false);
    }
  });

  it("verifyPqPair answers false for a malformed or foreign second leg beside a valid first leg", () => {
    assert.equal(verifyPqSig(DIGEST, idA, legA), true);
    for (const b of unverifiableSecondLegs()) {
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b }), false);
    }
    // The fingerprint at the position of the second leg is another one.
    assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, word("c3"), ZERO_WORD], { a: legA, b: legB }), false);
  });

  it("verifyPqPair verifies no signature while either leg is malformed or of another key", (t) => {
    // Every SLH-DSA verification starts a SHA-256 through `sha256.create`, and nothing else in a pair does: the
    // fingerprints are Keccak-256. Counting those starts counts the verifications that were attempted.
    const descriptor = Object.getOwnPropertyDescriptor(sha256, "create");
    if (descriptor === undefined || descriptor.configurable !== true || typeof descriptor.value !== "function") {
      t.skip("sha256.create of @noble/hashes cannot be instrumented");
      return;
    }
    const create = descriptor.value as typeof sha256.create;
    let started = 0;
    Object.defineProperty(sha256, "create", {
      ...descriptor,
      value: (...args: Parameters<typeof sha256.create>) => {
        started += 1;
        return create(...args);
      },
    });
    try {
      // The count is live: a pair that verifies starts hashes.
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: legB }), true);
      assert.ok(started > 0, "a verification is counted");

      // The first leg is valid and the second one is refused by its shape or its fingerprint: nothing is verified.
      started = 0;
      for (const b of unverifiableSecondLegs()) {
        assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b }), false);
      }
      assert.equal(verifyPqPair(DIGEST, [idA, ZERO_WORD, word("c3"), ZERO_WORD], { a: legA, b: legB }), false);
      assert.equal(started, 0, "no signature is verified beside a second leg that cannot stand");

      // The same holds for a first leg that cannot stand beside a valid second one.
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, pk: legB.pk }, b: legB }), false);
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, sig: "0x00" }, b: legB }), false);
      assert.equal(started, 0, "no signature is verified beside a first leg that cannot stand");

      // A second leg that is well formed and of the right key is only refused by verifying.
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: { ...legB, sig: flipped(legB.sig, 0) } }), false);
      assert.ok(started > 0, "an altered signature is refused by verification");
    } finally {
      Object.defineProperty(sha256, "create", descriptor);
    }
  });

  it("verifyPqPair answers false, without throwing, for malformed input", () => {
    const pair: PqPair = { a: legA, b: legB };
    const bad = [undefined, null, 7, {}, "0x00", "0xZZ", idA.toUpperCase(), new Uint8Array(31)] as unknown as Hex32[];
    for (const value of bad) {
      assert.equal(verifyPqPair(value, keyIds, pair), false);
      // A malformed fingerprint fails the pair at a position a leg uses and at one no leg uses.
      for (let position = 0; position < PQ_SLOTS; position++) {
        const ids = keyIds.map((id, at) => (at === position ? value : id));
        assert.equal(verifyPqPair(DIGEST, ids, pair), false);
      }
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: { ...legA, pk: value }, b: legB }), false);
      assert.equal(verifyPqPair(DIGEST, keyIds, { a: legA, b: { ...legB, sig: value } }), false);
    }
    const vectors = [
      undefined,
      null,
      7,
      idA,
      {},
      { length: PQ_SLOTS, 0: idA, 1: ZERO_WORD, 2: idB, 3: ZERO_WORD },
      [],
      keyIds.slice(0, 3),
      [...keyIds, ZERO_WORD],
      new Array<Hex32>(PQ_SLOTS),
    ];
    for (const vector of vectors) {
      assert.equal(verifyPqPair(DIGEST, vector as unknown as Hex32[], pair), false);
    }
    const pairs = [undefined, null, 7, "0x", [], {}, { a: legA }, { b: legB }, { a: legA, b: null }, { a: 7, b: legB }];
    for (const candidate of pairs) {
      assert.equal(verifyPqPair(DIGEST, keyIds, candidate as unknown as PqPair), false);
    }
  });
});
