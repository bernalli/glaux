// SPDX-License-Identifier: MIT

/**
 * The curve signers and their verifiers.
 *
 * The verifiers are checked against every committed vector of `test/vectors/sig/sig-verify.json`, the verdicts of
 * the reference oracle. The signers are checked against the verifiers, and the two adapters (a WebAuthn
 * authenticator and an EIP-1193 wallet) against stand-ins written for this test with the curve library directly.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { p256 } from "@noble/curves/nist";
import { secp256k1 } from "@noble/curves/secp256k1";

import {
  type Address,
  type Ballot,
  type CurveSig,
  type CurveSigner,
  type Eip1193Provider,
  type Eip712Request,
  type Encodable,
  type Hex,
  type Hex32,
  type WebAuthnAssertion,
  type WebAuthnGetFn,
  AD_FLAGS_OFFSET,
  AD_FLAGS_UP_UV,
  AD_LEN_MAX,
  AD_LEN_MIN,
  BrowserWebAuthnSigner,
  CF_LEN_MAX,
  CodecError,
  Eip1193TypedDataSigner,
  InMemorySlhCounterStore,
  KIND_P256_RAW,
  KIND_P256_WEBAUTHN,
  KIND_SECP256K1_EIP712,
  KIND_SECP256K1_RAW,
  OP_ADD,
  OP_REPLACE,
  P256RawSigner,
  P256_HALF_N,
  P256_N,
  SECP256K1_HALF_N,
  SECP256K1_N,
  Secp256k1Eip712Signer,
  Secp256k1RawSigner,
  SignerError,
  WebAuthnP256Signer,
  ZERO_ADDRESS,
  ZERO_WORD,
  ballotVoteStructHash,
  birthStructHash,
  buildEip712TypedData,
  buildWebAuthnClientDataJson,
  bytesToHex,
  bytesToUint,
  callsHash,
  checksumAddress,
  concatBytes,
  configBallot,
  configStructHash,
  curveKeySlotHash,
  decodeCompactSecp256k1,
  decodeCurveSig,
  eip712SigningDigest,
  encodeCompactSecp256k1,
  encodeCurveSig,
  extractClientDataFields,
  hexToBytes,
  messageBallot,
  p256PublicKeyFromPrivate,
  parseDerEcdsaSignature,
  parseEthSignatureToCompact,
  reserveConfigBallot,
  secp256k1AddressFromPrivate,
  signP256Raw,
  signSecp256k1Raw,
  spendBallot,
  uintToBytes,
  useropBallot,
  utf8ToBytes,
  verifyCurveSig,
  verifyP256Raw,
  verifySecp256k1Eip712,
  verifySecp256k1Raw,
  verifyWebAuthnP256,
  voteDigest,
  webAuthnChallengeBase64Url,
  webAuthnMessageHash,
  wrap,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Committed vectors.
// ---------------------------------------------------------------------------------------------------------------

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const VECTOR_ROOT = path.resolve(HERE, "..", "..", "test", "vectors");
const VECTOR_FILE = "sig/sig-verify.json";
const VECTOR_COUNT = 125;

interface VectorSig {
  readonly kind: string;
  readonly word0: Hex32;
  readonly word1: Hex32;
  readonly authenticatorData: Hex;
  readonly clientDataFields: Hex;
}

interface SigVector {
  readonly id: string;
  readonly op: string;
  readonly pre: {
    readonly kind: string;
    readonly key: Hex;
    readonly digest: Hex32;
    readonly sig: VectorSig;
    readonly account: Address;
  };
  readonly expected: { readonly valid: boolean };
}

const VECTORS = (
  JSON.parse(readFileSync(path.join(VECTOR_ROOT, VECTOR_FILE), "utf8")) as { readonly vectors: readonly SigVector[] }
).vectors;

/**
 * The signature of a vector as the SDK types it. A vector always writes the two WebAuthn fields, empty for kinds 1,
 * 3 and 4: an empty field of those kinds is absent here, and a non-empty one is kept so that it is rejected.
 */
function vectorSig(raw: VectorSig): Encodable<CurveSig> {
  const kind = Number(raw.kind);
  const sig: Record<string, unknown> = { kind, r: raw.word0, s: raw.word1 };
  if (kind === KIND_P256_WEBAUTHN || raw.authenticatorData !== "0x") {
    sig["authenticatorData"] = raw.authenticatorData;
  }
  if (kind === KIND_P256_WEBAUTHN || raw.clientDataFields !== "0x") {
    sig["clientDataFields"] = raw.clientDataFields;
  }
  return sig as unknown as Encodable<CurveSig>;
}

/** The verdict of the verifier of the kind of a vector, called without the dispatcher. */
function verifyDirectly(vector: SigVector): boolean {
  const { key, digest, sig, account } = vector.pre;
  switch (Number(vector.pre.kind)) {
    case KIND_P256_RAW:
      return verifyP256Raw(key, digest, sig.word0, sig.word1);
    case KIND_P256_WEBAUTHN:
      return verifyWebAuthnP256(key, digest, {
        kind: KIND_P256_WEBAUTHN,
        authenticatorData: sig.authenticatorData,
        clientDataFields: sig.clientDataFields,
        r: sig.word0,
        s: sig.word1,
      });
    case KIND_SECP256K1_RAW:
      return verifySecp256k1Raw(key, digest, sig.word0, sig.word1);
    case KIND_SECP256K1_EIP712:
      return verifySecp256k1Eip712(account, key, digest, sig.word0, sig.word1);
    default:
      return false;
  }
}

/** True when the vector is one the verifier of its kind sees whole: one kind, and no stray WebAuthn field. */
function isPlain(vector: SigVector): boolean {
  const { kind, sig } = vector.pre;
  const webAuthn = Number(kind) === KIND_P256_WEBAUTHN;
  return kind === sig.kind && (webAuthn || (sig.authenticatorData === "0x" && sig.clientDataFields === "0x"));
}

describe("sig.verify vectors", () => {
  it(`holds the ${VECTOR_COUNT} vectors of the manifest`, () => {
    const manifest = JSON.parse(readFileSync(path.join(VECTOR_ROOT, "MANIFEST.json"), "utf8")) as {
      readonly files: readonly { readonly path: string; readonly op: string; readonly count: string }[];
    };
    const entry = manifest.files.find((file) => file.path === VECTOR_FILE);
    assert.ok(entry, `${VECTOR_FILE} is listed in the vector manifest`);
    assert.equal(entry.op, "sig.verify");
    assert.equal(Number(entry.count), VECTOR_COUNT);
    assert.equal(VECTORS.length, VECTOR_COUNT);
    assert.equal(new Set(VECTORS.map((vector) => vector.id)).size, VECTOR_COUNT);
  });

  it("holds accepted and rejected vectors of every kind", () => {
    for (const kind of [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712]) {
      const ofKind = VECTORS.filter((vector) => Number(vector.pre.kind) === kind);
      assert.ok(
        ofKind.some((vector) => vector.expected.valid),
        `kind ${kind} has an accepted vector`,
      );
      assert.ok(
        ofKind.some((vector) => !vector.expected.valid),
        `kind ${kind} has a rejected vector`,
      );
    }
  });

  for (const vector of VECTORS) {
    it(vector.id, () => {
      assert.equal(vector.op, "sig.verify");
      const key = { kind: Number(vector.pre.kind), key: vector.pre.key };
      const verdict = verifyCurveSig(vector.pre.account, key, vector.pre.digest, vectorSig(vector.pre.sig));
      assert.equal(verdict, vector.expected.valid);
      if (isPlain(vector)) {
        assert.equal(verifyDirectly(vector), vector.expected.valid);
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------------------------

function word(byte: string): Hex32 {
  return `0x${byte.repeat(32)}`;
}

function wordOf(value: bigint): Hex32 {
  return bytesToHex(uintToBytes(value, 32));
}

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

const ACCOUNT: Address = `0x${"a1".repeat(20)}`;
const OTHER_ACCOUNT: Address = `0x${"b2".repeat(20)}`;
const P256_KEY = word("11");
const OTHER_P256_KEY = word("44");
const K1_KEY = word("22");
const OTHER_K1_KEY = word("33");
const DIGEST = word("5a");
/** Prime of the P-256 base field. */
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;

const CHAIN_ID = 11155111n;
const VALID_UNTIL = 1_900_000_000n;
const CALLS_HASH = callsHash([{ to: OTHER_ACCOUNT, value: 1n, minCallGas: 21_000, data: "0x" }]);
const KEY_IDS: readonly Hex32[] = [word("c1"), word("c2"), ZERO_WORD, ZERO_WORD];

/** A ballot and the readable vote request of one of its seats. */
interface VoteCase {
  readonly name: string;
  readonly ballot: Ballot;
  readonly request: (voterIndex: number, voterSlotHash: Hex32) => Eip712Request;
}

const VOTE_CASES: readonly VoteCase[] = [
  {
    name: "spend",
    ballot: spendBallot(ACCOUNT, CHAIN_ID, 7n, VALID_UNTIL, CALLS_HASH),
    request: (voterIndex, voterSlotHash) => ({
      primaryType: "GlauxSpendVote",
      message: {
        chainId: CHAIN_ID,
        nonce: 7n,
        validUntil: VALID_UNTIL,
        callsHash: CALLS_HASH,
        voterIndex,
        voterSlotHash,
      },
    }),
  },
  {
    name: "user operation",
    ballot: useropBallot(ACCOUNT, word("d1"), VALID_UNTIL),
    request: (voterIndex, voterSlotHash) => ({
      primaryType: "GlauxUserOpVote",
      message: { userOpHash: word("d1"), validUntil: VALID_UNTIL, voterIndex, voterSlotHash },
    }),
  },
  {
    name: "message",
    ballot: messageBallot(ACCOUNT, CHAIN_ID, word("d2"), VALID_UNTIL),
    request: (voterIndex, voterSlotHash) => ({
      primaryType: "GlauxMessageVote",
      message: { chainId: CHAIN_ID, hash: word("d2"), validUntil: VALID_UNTIL, voterIndex, voterSlotHash },
    }),
  },
  {
    name: "configuration change",
    ballot: configBallot(ACCOUNT, 3, OP_REPLACE, 1, word("d3"), word("d4")),
    request: (voterIndex, voterSlotHash) => ({
      primaryType: "GlauxConfigVote",
      message: {
        updateNonce: 3,
        op: OP_REPLACE,
        index: 1,
        subject: word("d3"),
        newSalt: word("d4"),
        voterIndex,
        voterSlotHash,
      },
    }),
  },
  {
    name: "reserve initialization",
    ballot: reserveConfigBallot(ACCOUNT, 4, ZERO_WORD, 1, KEY_IDS, word("d5")),
    request: (voterIndex, voterSlotHash) => ({
      primaryType: "GlauxReserveConfigVote",
      message: {
        updateNonce: 4,
        oldPqRoot: ZERO_WORD,
        newPqEpoch: 1,
        newKeyIds: KEY_IDS,
        newSalt: word("d5"),
        voterIndex,
        voterSlotHash,
      },
    }),
  },
];

const SPEND_CASE = VOTE_CASES[0] as VoteCase;
const MESSAGE_CASE = VOTE_CASES[2] as VoteCase;

/** A proof of possession: its struct hash and its readable request, for the key committed as `subject`. */
interface ProofCase {
  readonly name: string;
  readonly structHash: (subject: Hex32) => Hex32;
  readonly request: (subject: Hex32) => Eip712Request;
}

const PROOF_CASES: readonly ProofCase[] = [
  {
    name: "birth seat",
    structHash: (subject) => birthStructHash(word("e1"), 2, subject),
    request: (subject) => ({ primaryType: "GlauxBirth", message: { config: word("e1"), index: 2, subject } }),
  },
  {
    name: "configuration candidate",
    structHash: (subject) => configStructHash(5, OP_ADD, 3, subject, word("e2")),
    request: (subject) => ({
      primaryType: "GlauxConfig",
      message: { updateNonce: 5, op: OP_ADD, index: 3, subject, newSalt: word("e2") },
    }),
  },
];

const BIRTH_CASE = PROOF_CASES[0] as ProofCase;

/** The word the account verifies for a vote: the wrapped vote for kinds 1 to 3, the vote struct hash for kind 4. */
function voteWord(signer: CurveSigner, ballot: Ballot, voterIndex: number): Hex32 {
  return signer.kind === KIND_SECP256K1_EIP712
    ? ballotVoteStructHash(ballot, voterIndex, signer.slotHash)
    : voteDigest(ballot.account, ballot.digest, voterIndex, signer.slotHash);
}

/** The word the account verifies for a proof: the wrapped struct hash for kinds 1 to 3, the struct hash for kind 4. */
function proofWord(signer: CurveSigner, account: Address, structHash: Hex32): Hex32 {
  return signer.kind === KIND_SECP256K1_EIP712 ? structHash : wrap(account, structHash);
}

function keyOf(signer: CurveSigner): { readonly kind: number; readonly key: Hex } {
  return { kind: signer.kind, key: signer.key };
}

// ---------------------------------------------------------------------------------------------------------------
// Software signers.
// ---------------------------------------------------------------------------------------------------------------

describe("software signers", () => {
  const signers: readonly CurveSigner[] = [
    new P256RawSigner(P256_KEY),
    new WebAuthnP256Signer(P256_KEY),
    new Secp256k1RawSigner(K1_KEY),
    new Secp256k1Eip712Signer(K1_KEY),
  ];

  it("derive the known public keys", () => {
    assert.equal(
      p256PublicKeyFromPrivate(wordOf(1n)),
      "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    );
    assert.equal(secp256k1AddressFromPrivate(wordOf(1n)), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    assert.equal(new P256RawSigner(P256_KEY).key, p256PublicKeyFromPrivate(hexToBytes(P256_KEY)));
    assert.equal(new Secp256k1RawSigner(K1_KEY).key, secp256k1AddressFromPrivate(hexToBytes(K1_KEY)));
  });

  it("expose the kind, the key and the slot hash of their seat", () => {
    assert.deepEqual(
      signers.map((signer) => signer.kind),
      [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712],
    );
    for (const signer of signers) {
      assert.equal(signer.slotHash, curveKeySlotHash(keyOf(signer)));
    }
    assert.notEqual(signers[0]?.slotHash, signers[1]?.slotHash);
    assert.notEqual(signers[2]?.slotHash, signers[3]?.slotHash);
  });

  it("refuse a private key that is not a scalar of the curve", () => {
    assert.throws(() => new P256RawSigner(ZERO_WORD), SignerError);
    assert.throws(() => new P256RawSigner(wordOf(P256_N)), SignerError);
    assert.throws(() => new WebAuthnP256Signer(wordOf(P256_N)), SignerError);
    assert.throws(() => new Secp256k1RawSigner(ZERO_WORD), SignerError);
    assert.throws(() => new Secp256k1RawSigner(wordOf(SECP256K1_N)), SignerError);
    assert.throws(() => new Secp256k1Eip712Signer(wordOf(SECP256K1_N)), SignerError);
    assert.throws(() => new P256RawSigner(`0x${"11".repeat(31)}`), CodecError);
    assert.throws(() => new Secp256k1RawSigner(`0x${"22".repeat(33)}`), CodecError);
    assert.doesNotThrow(() => new P256RawSigner(wordOf(P256_N - 1n)));
    assert.doesNotThrow(() => new Secp256k1RawSigner(wordOf(SECP256K1_N - 1n)));
  });

  it("keep their own copy of the private key", async () => {
    const privateKey = hexToBytes(K1_KEY);
    const signer = new Secp256k1RawSigner(privateKey);
    const before = await signer.signDigest(DIGEST);
    privateKey.fill(0);
    assert.deepEqual(await signer.signDigest(DIGEST), before);
  });

  it("keep their own copy of a private key given as a Node Buffer", async () => {
    // `slice` of a Buffer is a view of the same memory: a signer that kept one would lose its key here.
    const p256Bytes = hexToBytes(P256_KEY);
    const k1Bytes = hexToBytes(K1_KEY);
    const forP256Raw = Buffer.from(p256Bytes);
    const forWebAuthn = Buffer.from(p256Bytes);
    const forK1Raw = Buffer.from(k1Bytes);
    const forK1Typed = Buffer.from(k1Bytes);
    const fromBuffers: readonly CurveSigner[] = [
      new P256RawSigner(forP256Raw),
      new WebAuthnP256Signer(forWebAuthn),
      new Secp256k1RawSigner(forK1Raw),
      new Secp256k1Eip712Signer(forK1Typed),
    ];
    for (const buffer of [forP256Raw, forWebAuthn, forK1Raw, forK1Typed]) {
      buffer.fill(0);
      assert.equal(bytesToUint(buffer), 0n);
    }

    const p256Key = p256PublicKeyFromPrivate(p256Bytes);
    const address = secp256k1AddressFromPrivate(k1Bytes);
    const keys: readonly Hex[] = [p256Key, p256Key, address, address];
    for (const [index, signer] of fromBuffers.entries()) {
      const key = { kind: signer.kind, key: keys[index] as Hex };
      assert.equal(signer.key, key.key);
      const structHash = BIRTH_CASE.structHash(signer.slotHash);
      const request = BIRTH_CASE.request(signer.slotHash);
      const sig = await signer.signProof(ACCOUNT, structHash, request);
      assert.equal(verifyCurveSig(ACCOUNT, key, proofWord(signer, ACCOUNT, structHash), sig), true);
      assert.deepEqual(sig, await (signers[index] as CurveSigner).signProof(ACCOUNT, structHash, request));
    }
  });

  for (const signer of signers) {
    for (const voteCase of VOTE_CASES) {
      it(`kind ${signer.kind} votes on a ${voteCase.name}`, async () => {
        const voterIndex = 1;
        const key = keyOf(signer);
        const request = voteCase.request(voterIndex, signer.slotHash);
        const sig = await signer.signVote(voteCase.ballot, voterIndex, signer.slotHash, request);
        const signed = voteWord(signer, voteCase.ballot, voterIndex);
        assert.equal(sig.kind, signer.kind);
        assert.equal(verifyCurveSig(ACCOUNT, key, signed, sig), true);
        assert.equal(verifyCurveSig(ACCOUNT, key, voteWord(signer, voteCase.ballot, 2), sig), false);
        assert.deepEqual(decodeCurveSig(encodeCurveSig(sig), signer.kind), sig);
        if (signer.kind === KIND_SECP256K1_EIP712) {
          assert.equal(verifyCurveSig(OTHER_ACCOUNT, key, signed, sig), false);
        } else {
          assert.deepEqual(await signer.signVote(voteCase.ballot, voterIndex, signer.slotHash), sig);
        }
      });
    }

    for (const proofCase of PROOF_CASES) {
      it(`kind ${signer.kind} proves possession as a ${proofCase.name}`, async () => {
        const key = keyOf(signer);
        const structHash = proofCase.structHash(signer.slotHash);
        const sig = await signer.signProof(ACCOUNT, structHash, proofCase.request(signer.slotHash));
        assert.equal(sig.kind, signer.kind);
        assert.equal(verifyCurveSig(ACCOUNT, key, proofWord(signer, ACCOUNT, structHash), sig), true);
        assert.equal(verifyCurveSig(ACCOUNT, key, proofWord(signer, ACCOUNT, word("ee")), sig), false);
        assert.deepEqual(decodeCurveSig(encodeCurveSig(sig), signer.kind), sig);
        if (signer.kind === KIND_SECP256K1_EIP712) {
          assert.equal(verifyCurveSig(OTHER_ACCOUNT, key, structHash, sig), false);
        } else {
          assert.equal(verifyCurveSig(ACCOUNT, key, proofWord(signer, OTHER_ACCOUNT, structHash), sig), false);
          assert.deepEqual(await signer.signProof(ACCOUNT, structHash), sig);
        }
      });
    }
  }

  it("kind 4 never signs a raw digest", async () => {
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    await assert.rejects(
      (signer as CurveSigner).signDigest(DIGEST),
      (error: unknown) => error instanceof SignerError && /never raw digests/.test(error.message),
    );
  });

  it("kind 4 votes only through the readable request of the seat and the ballot", async () => {
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    const { ballot, request } = SPEND_CASE;
    await assert.rejects(signer.signVote(ballot, 1, signer.slotHash), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, signer.slotHash, request(2, signer.slotHash)), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, signer.slotHash, request(1, word("f0"))), SignerError);
    await assert.rejects(
      signer.signVote(ballot, 1, signer.slotHash, MESSAGE_CASE.request(1, signer.slotHash)),
      SignerError,
    );
    await assert.rejects(
      signer.signVote(ballot, 1, signer.slotHash, BIRTH_CASE.request(signer.slotHash)),
      SignerError,
    );
    const authorize = { primaryType: "GlauxAuthorize", message: { digest: ballot.digest } };
    await assert.rejects(
      signer.signVote(ballot, 1, signer.slotHash, authorize as unknown as Eip712Request),
      SignerError,
    );
  });

  it("kind 4 proves possession only through the readable request of the struct hash", async () => {
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    const structHash = BIRTH_CASE.structHash(signer.slotHash);
    await assert.rejects(signer.signProof(ACCOUNT, structHash), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, structHash, BIRTH_CASE.request(word("f0"))), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, word("f1"), BIRTH_CASE.request(signer.slotHash)), SignerError);
    const vote = SPEND_CASE.request(1, signer.slotHash);
    const voteHash = ballotVoteStructHash(SPEND_CASE.ballot, 1, signer.slotHash);
    await assert.rejects(signer.signProof(ACCOUNT, voteHash, vote), SignerError);
  });

  it("kind 4 refuses the retired GlauxAuthorize envelope", async () => {
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    const authorize = { primaryType: "GlauxAuthorize", message: { digest: DIGEST } } as unknown as Eip712Request;
    await assert.rejects(signer.signTypedData(ACCOUNT, authorize), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, DIGEST, authorize), SignerError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The rules of the two curves.
// ---------------------------------------------------------------------------------------------------------------

describe("P-256", () => {
  const key = p256PublicKeyFromPrivate(P256_KEY);

  it("signs the low s and verifies the high s as well", () => {
    const sig = signP256Raw(DIGEST, P256_KEY);
    const s = bytesToUint(hexToBytes(sig.s));
    assert.ok(s >= 1n && s <= P256_HALF_N);
    const highS = wordOf(P256_N - s);
    assert.equal(verifyP256Raw(key, DIGEST, sig.r, sig.s), true);
    assert.equal(verifyP256Raw(key, DIGEST, sig.r, highS), true);
    assert.equal(
      verifyCurveSig(ACCOUNT, { kind: KIND_P256_RAW, key }, DIGEST, { kind: KIND_P256_RAW, r: sig.r, s: highS }),
      true,
    );
    assert.equal(verifyP256Raw(key, DIGEST, sig.s, sig.r), false);
    assert.equal(verifyP256Raw(p256PublicKeyFromPrivate(OTHER_P256_KEY), DIGEST, sig.r, sig.s), false);
  });

  it("refuses a digest congruent to zero modulo the order", () => {
    const sig = signP256Raw(DIGEST, P256_KEY);
    for (const digest of [ZERO_WORD, wordOf(P256_N)]) {
      assert.throws(() => signP256Raw(digest, P256_KEY), SignerError);
      assert.equal(verifyP256Raw(key, digest, sig.r, sig.s), false);
    }
    assert.doesNotThrow(() => signP256Raw(wordOf(P256_N + 1n), P256_KEY));
  });

  it("answers false, without throwing, for malformed input", () => {
    const sig = signP256Raw(DIGEST, P256_KEY);
    const bad = [undefined, null, 7, "0x00", "0xZZ", key.toUpperCase(), new Uint8Array(3)] as unknown as Hex[];
    for (const value of bad) {
      assert.equal(verifyP256Raw(value, DIGEST, sig.r, sig.s), false);
      assert.equal(verifyP256Raw(key, value, sig.r, sig.s), false);
      assert.equal(verifyP256Raw(key, DIGEST, value, sig.s), false);
      assert.equal(verifyP256Raw(key, DIGEST, sig.r, value), false);
    }
    assert.equal(verifyP256Raw(key, DIGEST, ZERO_WORD, sig.s), false);
    assert.equal(verifyP256Raw(key, DIGEST, sig.r, wordOf(P256_N)), false);
    assert.equal(verifyP256Raw(`0x${"00".repeat(64)}`, DIGEST, sig.r, sig.s), false);
  });
});

describe("secp256k1", () => {
  const address = secp256k1AddressFromPrivate(K1_KEY);

  it("signs the low s in the compact form", () => {
    const sig = signSecp256k1Raw(DIGEST, K1_KEY);
    const compact = decodeCompactSecp256k1(sig.r, sig.s);
    assert.ok(compact.s >= 1n && compact.s <= SECP256K1_HALF_N);
    assert.deepEqual(encodeCompactSecp256k1(compact.r, compact.s, compact.yParity), { r: sig.r, s: sig.s });
    assert.deepEqual(encodeCompactSecp256k1(sig.r, wordOf(compact.s), compact.yParity), { r: sig.r, s: sig.s });
    assert.equal(verifySecp256k1Raw(address, DIGEST, sig.r, sig.s), true);
    assert.equal(verifySecp256k1Raw(secp256k1AddressFromPrivate(OTHER_K1_KEY), DIGEST, sig.r, sig.s), false);
    assert.equal(verifySecp256k1Raw(address, word("5b"), sig.r, sig.s), false);
  });

  it("rejects the high s that plain ECDSA accepts", () => {
    const sig = signSecp256k1Raw(DIGEST, K1_KEY);
    const { r, s, yParity } = decodeCompactSecp256k1(sig.r, sig.s);
    const highS = SECP256K1_N - s;
    const publicKey = secp256k1.getPublicKey(hexToBytes(K1_KEY), false);
    const plain = { lowS: false, prehash: false, format: "compact" } as const;
    const highSig = concatBytes(uintToBytes(r, 32), uintToBytes(highS, 32));
    assert.equal(secp256k1.verify(highSig, hexToBytes(DIGEST), publicKey, plain), true);

    assert.throws(() => encodeCompactSecp256k1(r, highS, yParity ^ 1), SignerError);
    assert.equal(verifySecp256k1Raw(address, DIGEST, sig.r, wordOf(highS)), false);
    const flipped = encodeCompactSecp256k1(r, s, yParity ^ 1);
    assert.equal(verifySecp256k1Raw(address, DIGEST, flipped.r, flipped.s), false);

    assert.equal(decodeCompactSecp256k1(sig.r, wordOf(SECP256K1_HALF_N)).s, SECP256K1_HALF_N);
    assert.throws(() => decodeCompactSecp256k1(sig.r, wordOf(SECP256K1_HALF_N + 1n)), SignerError);
    assert.equal(verifySecp256k1Raw(address, DIGEST, sig.r, wordOf(SECP256K1_HALF_N + 1n)), false);
    assert.equal(verifySecp256k1Raw(address, DIGEST, sig.r, wordOf((1n << 255n) | (SECP256K1_HALF_N + 1n))), false);
  });

  it("bounds the compact form", () => {
    assert.throws(() => encodeCompactSecp256k1(0n, 1n, 0), SignerError);
    assert.throws(() => encodeCompactSecp256k1(SECP256K1_N, 1n, 0), SignerError);
    assert.throws(() => encodeCompactSecp256k1(1n, 0n, 0), SignerError);
    assert.throws(() => encodeCompactSecp256k1(1n, 1n, 2), SignerError);
    assert.throws(() => encodeCompactSecp256k1(1n, 1n, -1), SignerError);
    assert.throws(() => decodeCompactSecp256k1(ZERO_WORD, wordOf(1n)), SignerError);
    assert.throws(() => decodeCompactSecp256k1(wordOf(1n), wordOf(1n << 255n)), SignerError);
    assert.throws(() => decodeCompactSecp256k1("0x01", wordOf(1n)), CodecError);
    assert.deepEqual(encodeCompactSecp256k1(1n, SECP256K1_HALF_N, 1), {
      r: wordOf(1n),
      s: wordOf((1n << 255n) | SECP256K1_HALF_N),
    });
    assert.deepEqual(decodeCompactSecp256k1(wordOf(SECP256K1_N - 1n), wordOf((1n << 255n) | 1n)), {
      r: SECP256K1_N - 1n,
      s: 1n,
      yParity: 1,
    });
  });

  it("refuses a digest congruent to zero modulo the order", () => {
    const sig = signSecp256k1Raw(DIGEST, K1_KEY);
    for (const digest of [ZERO_WORD, wordOf(SECP256K1_N)]) {
      assert.throws(() => signSecp256k1Raw(digest, K1_KEY), SignerError);
      assert.equal(verifySecp256k1Raw(address, digest, sig.r, sig.s), false);
    }
    assert.doesNotThrow(() => signSecp256k1Raw(wordOf(SECP256K1_N + 1n), K1_KEY));
  });

  it("answers false, without throwing, for malformed input", () => {
    const sig = signSecp256k1Raw(DIGEST, K1_KEY);
    const bad = [undefined, null, 7, "0x00", "0xZZ", address.toUpperCase(), new Uint8Array(3)] as unknown as Hex[];
    for (const value of bad) {
      assert.equal(verifySecp256k1Raw(value, DIGEST, sig.r, sig.s), false);
      assert.equal(verifySecp256k1Raw(address, value, sig.r, sig.s), false);
      assert.equal(verifySecp256k1Raw(address, DIGEST, value, sig.s), false);
      assert.equal(verifySecp256k1Raw(address, DIGEST, sig.r, value), false);
      assert.equal(verifySecp256k1Eip712(value, address, DIGEST, sig.r, sig.s), false);
    }
    assert.equal(verifySecp256k1Raw(ZERO_ADDRESS, DIGEST, sig.r, sig.s), false);
  });

  it("folds a 65-byte wallet signature into the compact form", () => {
    const sig = signSecp256k1Raw(DIGEST, K1_KEY);
    const { r, s, yParity } = decodeCompactSecp256k1(sig.r, sig.s);
    const sig65 = (sValue: bigint, v: number): Uint8Array =>
      concatBytes(uintToBytes(r, 32), uintToBytes(sValue, 32), Uint8Array.of(v));
    const expected = { r: sig.r, s: sig.s };
    assert.deepEqual(parseEthSignatureToCompact(sig65(s, 27 + yParity)), expected);
    assert.deepEqual(parseEthSignatureToCompact(sig65(s, yParity)), expected);
    assert.deepEqual(parseEthSignatureToCompact(sig65(SECP256K1_N - s, 27 + (yParity ^ 1))), expected);
    assert.deepEqual(parseEthSignatureToCompact(sig65(SECP256K1_N - s, yParity ^ 1)), expected);
    assert.deepEqual(parseEthSignatureToCompact(bytesToHex(sig65(s, 27 + yParity))), expected);

    for (const v of [2, 26, 29, 35, 255]) {
      assert.throws(() => parseEthSignatureToCompact(sig65(s, v)), SignerError);
    }
    assert.throws(() => parseEthSignatureToCompact(sig65(s, 27).subarray(0, 64)), SignerError);
    assert.throws(() => parseEthSignatureToCompact(concatBytes(sig65(s, 27), Uint8Array.of(0))), SignerError);
    assert.throws(() => parseEthSignatureToCompact(sig65(0n, 27)), SignerError);
    assert.throws(() => parseEthSignatureToCompact(sig65(SECP256K1_N, 27)), SignerError);
    const zeroR = concatBytes(new Uint8Array(32), uintToBytes(s, 32), Uint8Array.of(27));
    assert.throws(() => parseEthSignatureToCompact(zeroR), SignerError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The dispatcher.
// ---------------------------------------------------------------------------------------------------------------

describe("verifyCurveSig", () => {
  const p256Key = p256PublicKeyFromPrivate(P256_KEY);
  const address = secp256k1AddressFromPrivate(K1_KEY);
  const p256Sig = signP256Raw(DIGEST, P256_KEY);
  const k1Sig = signSecp256k1Raw(DIGEST, K1_KEY);

  /** A kind 4 proof of possession of the secp256k1 key, and the struct hash it verifies with. */
  async function typedProof(): Promise<{ readonly structHash: Hex32; readonly sig: CurveSig }> {
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    const structHash = BIRTH_CASE.structHash(signer.slotHash);
    return { structHash, sig: await signer.signProof(ACCOUNT, structHash, BIRTH_CASE.request(signer.slotHash)) };
  }

  it("requires the kind of the key and of the signature to agree", () => {
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_SECP256K1_RAW, key: address }, DIGEST, k1Sig), true);
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_SECP256K1_EIP712, key: address }, DIGEST, k1Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_P256_WEBAUTHN, key: p256Key }, DIGEST, p256Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, { kind: 3n, key: address }, DIGEST, k1Sig), true);
  });

  it("keeps the kinds apart: a raw signature is not a typed one, nor the reverse", async () => {
    const typed = { ...k1Sig, kind: KIND_SECP256K1_EIP712 } as const;
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_SECP256K1_EIP712, key: address }, DIGEST, typed), false);
    const signer = new Secp256k1Eip712Signer(K1_KEY);
    const structHash = BIRTH_CASE.structHash(signer.slotHash);
    const sig = await signer.signProof(ACCOUNT, structHash, BIRTH_CASE.request(signer.slotHash));
    const raw = { ...sig, kind: KIND_SECP256K1_RAW } as const;
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_SECP256K1_RAW, key: address }, structHash, raw), false);
    const typedDigest = eip712SigningDigest(ACCOUNT, BIRTH_CASE.request(signer.slotHash));
    assert.equal(verifySecp256k1Raw(address, typedDigest, sig.r, sig.s), true);
  });

  it("reads a kind given as a bigint as the kind given as a number", async () => {
    const typed = await typedProof();
    const cases: readonly { readonly key: Hex; readonly signed: Hex32; readonly sig: CurveSig }[] = [
      { key: p256Key, signed: DIGEST, sig: p256Sig },
      { key: p256Key, signed: DIGEST, sig: await new WebAuthnP256Signer(P256_KEY).signDigest(DIGEST) },
      { key: address, signed: DIGEST, sig: k1Sig },
      { key: address, signed: typed.structHash, sig: typed.sig },
    ];
    assert.deepEqual(
      cases.map(({ sig }) => BigInt(sig.kind)),
      [1n, 2n, 3n, 4n],
    );
    for (const { key, signed, sig } of cases) {
      const kind = BigInt(sig.kind);
      const bigSig = { ...sig, kind } as unknown as Encodable<CurveSig>;
      assert.equal(verifyCurveSig(ACCOUNT, { kind, key }, signed, bigSig), true);
      assert.equal(verifyCurveSig(ACCOUNT, { kind: sig.kind, key }, signed, bigSig), true);
      assert.equal(verifyCurveSig(ACCOUNT, { kind, key }, signed, sig), true);
      assert.equal(verifyCurveSig(ACCOUNT, { kind, key }, word("5b"), bigSig), false);
      assert.equal(verifyCurveSig(ACCOUNT, { kind: (kind % 4n) + 1n, key }, signed, bigSig), false);
    }
  });

  it("rejects a WebAuthn field on a signature of kind 1, 3 or 4", async () => {
    const typed = await typedProof();
    const typedKey = { kind: KIND_SECP256K1_EIP712, key: address };
    assert.equal(verifyCurveSig(ACCOUNT, typedKey, typed.structHash, typed.sig), true);
    for (const field of ["authenticatorData", "clientDataFields"]) {
      for (const value of ["0x", "0x00", "0x01"]) {
        const strayP256 = { ...p256Sig, [field]: value } as unknown as Encodable<CurveSig>;
        const strayK1 = { ...k1Sig, [field]: value } as unknown as Encodable<CurveSig>;
        const strayTyped = { ...typed.sig, [field]: value } as unknown as Encodable<CurveSig>;
        const strayBigTyped = { ...typed.sig, kind: 4n, [field]: value } as unknown as Encodable<CurveSig>;
        assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_P256_RAW, key: p256Key }, DIGEST, strayP256), false);
        assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_SECP256K1_RAW, key: address }, DIGEST, strayK1), false);
        assert.equal(verifyCurveSig(ACCOUNT, typedKey, typed.structHash, strayTyped), false);
        assert.equal(verifyCurveSig(ACCOUNT, typedKey, typed.structHash, strayBigTyped), false);
      }
    }
    const both = { ...typed.sig, authenticatorData: "0x01", clientDataFields: "0x01" } as unknown as CurveSig;
    assert.equal(verifyCurveSig(ACCOUNT, typedKey, typed.structHash, both), false);
  });

  it("answers false, without throwing, for a kind outside 1 to 4 and for malformed input", () => {
    for (const kind of [0, 5, 255, 256, -1, 1.5]) {
      const sig = { ...p256Sig, kind } as unknown as Encodable<CurveSig>;
      assert.equal(verifyCurveSig(ACCOUNT, { kind, key: p256Key }, DIGEST, sig), false);
    }
    const key = { kind: KIND_P256_RAW, key: p256Key };
    assert.equal(verifyCurveSig(ACCOUNT, key, DIGEST, p256Sig), true);
    assert.equal(verifyCurveSig("0x00", key, DIGEST, p256Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, key, "0x00", p256Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, { kind: KIND_P256_RAW, key: address }, DIGEST, p256Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, null as unknown as typeof key, DIGEST, p256Sig), false);
    assert.equal(verifyCurveSig(ACCOUNT, key, DIGEST, null as unknown as CurveSig), false);
    assert.equal(verifyCurveSig(ACCOUNT, key, DIGEST, undefined as unknown as CurveSig), false);
    assert.equal(verifyCurveSig(ACCOUNT, key, DIGEST, { kind: KIND_P256_RAW } as unknown as CurveSig), false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// DER.
// ---------------------------------------------------------------------------------------------------------------

/** A positive DER INTEGER, minimally encoded. */
function derInteger(value: bigint): Uint8Array {
  let body = uintToBytes(value, 33);
  while (body.length > 1 && body[0] === 0 && ((body[1] as number) & 0x80) === 0) {
    body = body.subarray(1);
  }
  return concatBytes(Uint8Array.of(0x02, body.length), body);
}

function derSequence(...parts: readonly Uint8Array[]): Uint8Array {
  const body = concatBytes(...parts);
  return concatBytes(Uint8Array.of(0x30, body.length), body);
}

function derSignature(r: bigint, s: bigint): Uint8Array {
  return derSequence(derInteger(r), derInteger(s));
}

describe("parseDerEcdsaSignature", () => {
  const sig = signP256Raw(DIGEST, P256_KEY);
  const r = bytesToUint(hexToBytes(sig.r));
  const s = bytesToUint(hexToBytes(sig.s));
  const highBit = (1n << 255n) + 1n;

  it("round-trips a signature", () => {
    const der = derSignature(r, s);
    assert.deepEqual(parseDerEcdsaSignature(der), { r: sig.r, s: sig.s });
    assert.deepEqual(parseDerEcdsaSignature(bytesToHex(der)), { r: sig.r, s: sig.s });
    assert.deepEqual(parseDerEcdsaSignature(derSignature(r, P256_N - s)), { r: sig.r, s: wordOf(P256_N - s) });
  });

  it("pads a short scalar and strips the sign byte of a long one", () => {
    const der = derSignature(highBit, 1n);
    assert.equal(der.length, 2 + 35 + 3);
    assert.equal(der[4], 0x00);
    assert.deepEqual(parseDerEcdsaSignature(der), { r: wordOf(highBit), s: wordOf(1n) });
    assert.deepEqual(parseDerEcdsaSignature(derSignature(P256_N - 1n, P256_N - 1n)), {
      r: wordOf(P256_N - 1n),
      s: wordOf(P256_N - 1n),
    });
  });

  function refuses(der: Uint8Array): void {
    assert.throws(() => parseDerEcdsaSignature(der), CodecError);
  }

  it("rejects a leading zero byte the integer does not need", () => {
    refuses(derSequence(derInteger(r), Uint8Array.of(0x02, 0x02, 0x00, 0x01)));
    const padded = concatBytes(Uint8Array.of(0x02, 34, 0x00, 0x00), uintToBytes(highBit, 32));
    refuses(derSequence(padded, derInteger(s)));
  });

  it("rejects a negative integer", () => {
    const negative = concatBytes(Uint8Array.of(0x02, 32), uintToBytes(highBit, 32));
    refuses(derSequence(negative, derInteger(s)));
    refuses(derSequence(derInteger(r), negative));
  });

  it("rejects bytes after the signature", () => {
    refuses(concatBytes(derSignature(r, s), Uint8Array.of(0x00)));
    refuses(derSequence(derInteger(r), derInteger(s), Uint8Array.of(0x00)));
    refuses(derSequence(derInteger(r), derInteger(s), derInteger(1n)));
  });

  it("rejects a length that is not in the short form", () => {
    const body = concatBytes(derInteger(r), derInteger(s));
    refuses(concatBytes(Uint8Array.of(0x30, 0x81, body.length), body));
    refuses(concatBytes(Uint8Array.of(0x30, 0x80), body, Uint8Array.of(0x00, 0x00)));
    refuses(derSequence(derInteger(r), Uint8Array.of(0x02, 0x81, 0x01, 0x01)));
  });

  it("rejects a scalar outside [1, n - 1]", () => {
    refuses(derSignature(0n, s));
    refuses(derSignature(r, 0n));
    refuses(derSignature(P256_N, s));
    refuses(derSignature(r, P256_N));
    refuses(derSignature(r, 1n << 256n));
  });

  it("rejects a truncated or mistagged signature", () => {
    const der = derSignature(r, s);
    refuses(new Uint8Array(0));
    refuses(Uint8Array.of(0x30));
    refuses(der.subarray(0, der.length - 1));
    refuses(derSequence(derInteger(r)));
    refuses(derSequence());
    refuses(derSequence(Uint8Array.of(0x02, 0x00), derInteger(s)));
    refuses(derSequence(derInteger(r), Uint8Array.of(0x02, 0x05, 0x01)));
    const otherTag = der.slice();
    otherTag[0] = 0x31;
    refuses(otherTag);
    const otherInteger = der.slice();
    otherInteger[2] = 0x03;
    refuses(otherInteger);
    refuses(concatBytes(hexToBytes(sig.r), hexToBytes(sig.s)));
  });
});

// ---------------------------------------------------------------------------------------------------------------
// WebAuthn.
// ---------------------------------------------------------------------------------------------------------------

const CLIENT_DATA_TAIL = '"origin":"https://wallet.example","crossOrigin":false';

function base64Url(digest: Hex32): string {
  return Buffer.from(hexToBytes(digest)).toString("base64url");
}

/** A clientDataJSON as a browser serializes it: the type, the challenge, then the rest. */
function clientDataJson(challenge: string, tail: string = CLIENT_DATA_TAIL): Uint8Array {
  return utf8ToBytes(`{"type":"webauthn.get","challenge":"${challenge}",${tail}}`);
}

describe("WebAuthn client data", () => {
  it("derives the challenge of a digest", () => {
    assert.equal(webAuthnChallengeBase64Url(DIGEST), base64Url(DIGEST));
  });

  it("extracts the fields the account needs to rebuild the clientDataJSON", () => {
    const json = clientDataJson(base64Url(DIGEST));
    const fields = extractClientDataFields(DIGEST, json);
    assert.equal(fields, bytesToHex(utf8ToBytes(CLIENT_DATA_TAIL)));
    assert.deepEqual(buildWebAuthnClientDataJson(DIGEST, fields), json);
    assert.equal(extractClientDataFields(hexToBytes(DIGEST), bytesToHex(json)), fields);
    assert.equal(extractClientDataFields(DIGEST, clientDataJson(base64Url(DIGEST), "")), "0x");
  });

  it("rejects a clientDataJSON of another challenge or another type", () => {
    assert.throws(() => extractClientDataFields(DIGEST, clientDataJson(base64Url(word("5b")))), SignerError);
    const create = utf8ToBytes(`{"type":"webauthn.create","challenge":"${base64Url(DIGEST)}",${CLIENT_DATA_TAIL}}`);
    assert.throws(() => extractClientDataFields(DIGEST, create), SignerError);
  });

  it("rejects a challenge injected after another member", () => {
    const challenge = base64Url(DIGEST);
    const moved = utf8ToBytes(`{"type":"webauthn.get","origin":"https://evil.example","challenge":"${challenge}"}`);
    assert.throws(() => extractClientDataFields(DIGEST, moved), SignerError);
    const nested = clientDataJson(base64Url(word("5b")), `"extra":"\\",\\"challenge\\":\\"${challenge}\\""`);
    assert.throws(() => extractClientDataFields(DIGEST, nested), SignerError);
    const reordered = utf8ToBytes(`{"challenge":"${challenge}","type":"webauthn.get",${CLIENT_DATA_TAIL}}`);
    assert.throws(() => extractClientDataFields(DIGEST, reordered), SignerError);
  });

  it("rejects a clientDataJSON that is cut short or too long", () => {
    const json = clientDataJson(base64Url(DIGEST));
    assert.throws(() => extractClientDataFields(DIGEST, json.subarray(0, json.length - 1)), SignerError);
    assert.throws(() => extractClientDataFields(DIGEST, json.subarray(0, 81)), SignerError);
    assert.throws(() => extractClientDataFields(DIGEST, new Uint8Array(0)), SignerError);
    assert.throws(() => extractClientDataFields("0x00", json), CodecError);
    const longest = clientDataJson(base64Url(DIGEST), "x".repeat(CF_LEN_MAX));
    assert.equal(hexToBytes(extractClientDataFields(DIGEST, longest)).length, CF_LEN_MAX);
    const tooLong = clientDataJson(base64Url(DIGEST), "x".repeat(CF_LEN_MAX + 1));
    assert.throws(() => extractClientDataFields(DIGEST, tooLong), CodecError);
  });
});

describe("WebAuthnP256Signer", () => {
  const defaultData = concatBytes(sha256(utf8ToBytes("glaux.invalid")), Uint8Array.of(0x05, 0, 0, 0, 0));
  const defaultFields = utf8ToBytes('"origin":"https://glaux.invalid"');

  it("signs with the default authenticator data and fields", async () => {
    const signer = new WebAuthnP256Signer(P256_KEY);
    assert.equal(signer.authenticatorData, bytesToHex(defaultData));
    assert.equal(signer.clientDataFields, bytesToHex(defaultFields));
    const sig = await signer.signDigest(DIGEST);
    assert.equal(sig.authenticatorData, bytesToHex(defaultData));
    assert.equal(sig.clientDataFields, bytesToHex(defaultFields));

    const json = clientDataJson(base64Url(DIGEST), '"origin":"https://glaux.invalid"');
    const message = bytesToHex(sha256(concatBytes(defaultData, sha256(json))));
    assert.equal(webAuthnMessageHash(DIGEST, defaultData, defaultFields), message);
    assert.equal(verifyP256Raw(signer.key, message, sig.r, sig.s), true);
    assert.equal(verifyWebAuthnP256(signer.key, DIGEST, sig), true);
    assert.equal(verifyP256Raw(signer.key, DIGEST, sig.r, sig.s), false);
  });

  it("signs with the authenticator data and fields it is given", async () => {
    const authenticatorData = new Uint8Array(AD_LEN_MAX).fill(0xab);
    authenticatorData[AD_FLAGS_OFFSET] = 0xff;
    const signer = new WebAuthnP256Signer(P256_KEY, { authenticatorData, clientDataFields: "0x" });
    authenticatorData.fill(0);
    const sig = await signer.signDigest(DIGEST);
    assert.equal(hexToBytes(sig.authenticatorData).length, AD_LEN_MAX);
    assert.equal(sig.clientDataFields, "0x");
    assert.equal(verifyWebAuthnP256(signer.key, DIGEST, sig), true);
    assert.equal(verifyWebAuthnP256(signer.key, word("5b"), sig), false);
  });

  it("refuses fields the account rejects", () => {
    const withFlags = (length: number, flags: number): Uint8Array => {
      const data = new Uint8Array(length);
      data[AD_FLAGS_OFFSET] = flags;
      return data;
    };
    const withData = (authenticatorData: Uint8Array) => () => new WebAuthnP256Signer(P256_KEY, { authenticatorData });
    const withFields = (clientDataFields: Uint8Array) => () => new WebAuthnP256Signer(P256_KEY, { clientDataFields });
    assert.doesNotThrow(withData(withFlags(AD_LEN_MIN, 0x05)));
    assert.throws(withData(withFlags(AD_LEN_MIN, 0x01)), SignerError);
    assert.throws(withData(withFlags(AD_LEN_MIN, 0x04)), SignerError);
    assert.throws(withData(withFlags(AD_LEN_MIN - 1, 0x05)), CodecError);
    assert.throws(withData(withFlags(AD_LEN_MAX + 1, 0x05)), CodecError);
    assert.doesNotThrow(withFields(new Uint8Array(CF_LEN_MAX)));
    assert.throws(withFields(new Uint8Array(CF_LEN_MAX + 1)), CodecError);
  });

  it("verifies only with both flags, whatever the signature", async () => {
    const sig = await new WebAuthnP256Signer(P256_KEY).signDigest(DIGEST);
    const key = p256PublicKeyFromPrivate(P256_KEY);
    for (const flags of [0x00, 0x01, 0x04]) {
      const data = hexToBytes(sig.authenticatorData);
      data[AD_FLAGS_OFFSET] = flags;
      const message = webAuthnMessageHash(DIGEST, data, sig.clientDataFields);
      const resigned = signP256Raw(message, P256_KEY);
      const forged = { ...sig, authenticatorData: bytesToHex(data), r: resigned.r, s: resigned.s };
      assert.equal(verifyP256Raw(key, message, resigned.r, resigned.s), true);
      assert.equal(verifyWebAuthnP256(key, DIGEST, forged), false);
    }
    assert.equal(verifyWebAuthnP256(key, DIGEST, { ...sig, kind: KIND_P256_RAW } as unknown as typeof sig), false);
    assert.equal(verifyWebAuthnP256(key, DIGEST, null as unknown as typeof sig), false);
    assert.equal(verifyWebAuthnP256(key, DIGEST, { ...sig, authenticatorData: "0x" }), false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// Browser WebAuthn adapter, against a stand-in authenticator.
// ---------------------------------------------------------------------------------------------------------------

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(bytes.length);
  new Uint8Array(out).set(bytes);
  return out;
}

interface AuthenticatorOptions {
  readonly privateKey?: Hex32;
  readonly flags?: number;
  /** The challenge written in the clientDataJSON, instead of the requested one. */
  readonly challenge?: string;
  readonly arrayBuffers?: boolean;
  /** The signature bytes, instead of the DER signature. */
  readonly signature?: Uint8Array;
}

interface AuthenticatorCall {
  readonly challengeBytes: Uint8Array;
  readonly request: Parameters<WebAuthnGetFn>[1];
}

/** An authenticator that signs as a browser does, with the curve library and the hash of the platform. */
function authenticator(options: AuthenticatorOptions = {}): { get: WebAuthnGetFn; calls: AuthenticatorCall[] } {
  const calls: AuthenticatorCall[] = [];
  const get: WebAuthnGetFn = async (challengeBytes, request) => {
    calls.push({ challengeBytes, request });
    const authenticatorData = new Uint8Array(AD_LEN_MIN);
    authenticatorData.set(sha256(utf8ToBytes("wallet.example")));
    authenticatorData[AD_FLAGS_OFFSET] = options.flags ?? AD_FLAGS_UP_UV;
    const clientDataJSON = clientDataJson(options.challenge ?? request.challenge);
    const message = sha256(concatBytes(authenticatorData, sha256(clientDataJSON)));
    const signed = p256.sign(message, hexToBytes(options.privateKey ?? P256_KEY), { lowS: false, prehash: false });
    const signature = options.signature ?? derSignature(signed.r, signed.s);
    const assertion: WebAuthnAssertion = options.arrayBuffers
      ? {
          authenticatorData: toArrayBuffer(authenticatorData),
          clientDataJSON: toArrayBuffer(clientDataJSON),
          signature: toArrayBuffer(signature),
        }
      : { authenticatorData, clientDataJSON, signature };
    return assertion;
  };
  return { get, calls };
}

describe("BrowserWebAuthnSigner", () => {
  const key = p256PublicKeyFromPrivate(P256_KEY);

  it("turns an assertion into the signature of a vote", async () => {
    const { get, calls } = authenticator();
    const signer = new BrowserWebAuthnSigner(key, { get });
    assert.equal(signer.kind, KIND_P256_WEBAUTHN);
    assert.equal(signer.key, key);
    assert.equal(signer.slotHash, curveKeySlotHash({ kind: KIND_P256_WEBAUTHN, key }));

    const { ballot } = SPEND_CASE;
    const digest = voteDigest(ACCOUNT, ballot.digest, 0, signer.slotHash);
    const sig = await signer.signVote(ballot, 0, signer.slotHash);
    assert.equal(verifyCurveSig(ACCOUNT, keyOf(signer), digest, sig), true);
    assert.deepEqual(decodeCurveSig(encodeCurveSig(sig), KIND_P256_WEBAUTHN), sig);

    assert.equal(calls.length, 1);
    const call = calls[0] as AuthenticatorCall;
    assert.equal(bytesToHex(call.challengeBytes), digest);
    assert.deepEqual(call.request, { challenge: base64Url(digest), account: ACCOUNT, digest });
  });

  it("turns an assertion into the signature of a proof and of a digest", async () => {
    const { get, calls } = authenticator({ arrayBuffers: true });
    const signer = new BrowserWebAuthnSigner(hexToBytes(key), { get });
    const structHash = BIRTH_CASE.structHash(signer.slotHash);
    const proof = await signer.signProof(OTHER_ACCOUNT, structHash);
    assert.equal(verifyCurveSig(OTHER_ACCOUNT, keyOf(signer), wrap(OTHER_ACCOUNT, structHash), proof), true);
    assert.equal(calls[0]?.request.account, OTHER_ACCOUNT);

    const sig = await signer.signDigest(DIGEST);
    assert.equal(verifyWebAuthnP256(key, DIGEST, sig), true);
    assert.equal(sig.clientDataFields, bytesToHex(utf8ToBytes(CLIENT_DATA_TAIL)));
    assert.equal(hexToBytes(sig.authenticatorData)[AD_FLAGS_OFFSET], AD_FLAGS_UP_UV);
    assert.equal(calls[1]?.request.account, ZERO_ADDRESS);
    assert.equal(calls[1]?.request.digest, DIGEST);
  });

  it("accepts a high s, as the account does", async () => {
    const low = await new BrowserWebAuthnSigner(key, authenticator()).signDigest(DIGEST);
    const highS = P256_N - bytesToUint(hexToBytes(low.s));
    const signature = derSignature(bytesToUint(hexToBytes(low.r)), highS);
    const high = await new BrowserWebAuthnSigner(key, authenticator({ signature })).signDigest(DIGEST);
    assert.equal(high.s, wordOf(highS));
    assert.equal(verifyWebAuthnP256(key, DIGEST, high), true);
  });

  it("refuses an assertion without the user-present and user-verified flags", async () => {
    for (const flags of [0x00, 0x01, 0x04, 0xfa]) {
      const signer = new BrowserWebAuthnSigner(key, authenticator({ flags }));
      await assert.rejects(signer.signDigest(DIGEST), SignerError);
    }
    const signer = new BrowserWebAuthnSigner(key, authenticator({ flags: 0xff }));
    assert.equal(verifyWebAuthnP256(key, DIGEST, await signer.signDigest(DIGEST)), true);
  });

  it("refuses an assertion of another key or another challenge", async () => {
    const otherKey = new BrowserWebAuthnSigner(key, authenticator({ privateKey: OTHER_P256_KEY }));
    await assert.rejects(
      otherKey.signDigest(DIGEST),
      (error: unknown) => error instanceof SignerError && /does not verify/.test(error.message),
    );
    const otherChallenge = new BrowserWebAuthnSigner(key, authenticator({ challenge: base64Url(word("5b")) }));
    await assert.rejects(otherChallenge.signDigest(DIGEST), SignerError);
  });

  it("refuses a signature that is not strict DER", async () => {
    const compact = new Uint8Array(64).fill(0x01);
    const trailing = concatBytes(derSignature(1n, 1n), Uint8Array.of(0x00));
    for (const signature of [compact, trailing]) {
      const signer = new BrowserWebAuthnSigner(key, authenticator({ signature }));
      await assert.rejects(signer.signDigest(DIGEST), CodecError);
    }
  });

  it("reports a failed or empty request as a signer error", async () => {
    const cancelled = new Error("the user cancelled");
    const failing = new BrowserWebAuthnSigner(key, { get: () => Promise.reject(cancelled) });
    await assert.rejects(
      failing.signDigest(DIGEST),
      (error: unknown) => error instanceof SignerError && error.cause === cancelled,
    );
    const empty = new BrowserWebAuthnSigner(key, { get: async () => null as unknown as WebAuthnAssertion });
    await assert.rejects(empty.signDigest(DIGEST), SignerError);
    const partial = new BrowserWebAuthnSigner(key, { get: async () => ({}) as unknown as WebAuthnAssertion });
    await assert.rejects(partial.signDigest(DIGEST), SignerError);
    await assert.rejects(new BrowserWebAuthnSigner(key).signDigest(DIGEST), SignerError);
  });

  it("refuses a digest or a key of the wrong length", async () => {
    const { get, calls } = authenticator();
    await assert.rejects(new BrowserWebAuthnSigner(key, { get }).signDigest("0x00"), CodecError);
    assert.equal(calls.length, 0);
    assert.throws(() => new BrowserWebAuthnSigner(`0x${"11".repeat(63)}`, { get }), CodecError);
    assert.throws(() => new BrowserWebAuthnSigner(secp256k1AddressFromPrivate(K1_KEY), { get }), CodecError);
  });

  it("refuses a key that is not a point of the curve, before any request", () => {
    const { get, calls } = authenticator();
    const point = hexToBytes(key);
    const x = point.subarray(0, 32);
    const y = point.subarray(32);
    const offCurve = point.slice();
    offCurve[63] = (offCurve[63] as number) ^ 0x01;
    const bad: readonly Uint8Array[] = [
      new Uint8Array(64),
      concatBytes(uintToBytes(P256_P, 32), y),
      concatBytes(x, uintToBytes(P256_P, 32)),
      offCurve,
    ];
    for (const badKey of bad) {
      assert.throws(() => new BrowserWebAuthnSigner(badKey, { get }), SignerError);
      assert.throws(() => new BrowserWebAuthnSigner(bytesToHex(badKey), { get }), SignerError);
      assert.throws(() => new BrowserWebAuthnSigner(badKey), SignerError);
    }
    assert.doesNotThrow(() => new BrowserWebAuthnSigner(Buffer.from(point), { get }));
    assert.equal(calls.length, 0);
  });

  it("checks the assertion against its own copy of the digest", async () => {
    const { get, calls } = authenticator();

    // The request wipes the challenge it was given.
    const wiping: WebAuthnGetFn = async (challengeBytes, request) => {
      const assertion = await get(challengeBytes, request);
      challengeBytes.fill(0);
      return assertion;
    };
    const digest = Buffer.from(hexToBytes(DIGEST));
    const sig = await new BrowserWebAuthnSigner(key, { get: wiping }).signDigest(digest);
    assert.equal(verifyWebAuthnP256(key, DIGEST, sig), true);
    assert.equal(bytesToUint(calls[0]?.challengeBytes as Uint8Array), 0n);
    assert.equal(bytesToHex(digest), DIGEST);

    // The caller wipes its digest while the request is pending.
    const racing: WebAuthnGetFn = async (challengeBytes, request) => {
      digest.fill(0);
      return get(challengeBytes, request);
    };
    const late = await new BrowserWebAuthnSigner(key, { get: racing }).signDigest(digest);
    assert.equal(bytesToUint(digest), 0n);
    assert.equal(bytesToHex(calls[1]?.challengeBytes as Uint8Array), DIGEST);
    assert.equal(verifyWebAuthnP256(key, DIGEST, late), true);
    assert.deepEqual(late, sig);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// EIP-1193 adapter, against a stand-in wallet.
// ---------------------------------------------------------------------------------------------------------------

interface WalletOptions {
  readonly privateKey?: Hex32;
  /** Answer with the high `s` of the signature and the flipped parity. */
  readonly highS?: boolean;
  /** Answer with `v` as the bare parity, 0 or 1, instead of 27 or 28. */
  readonly bareParity?: boolean;
  /** The `v` byte, instead of the one of the signature. */
  readonly v?: number;
  readonly upperCase?: boolean;
  /** Sign this digest, instead of the one of the request. */
  readonly digest?: Hex32;
  /** Answer with this value, instead of a signature. */
  readonly answer?: { readonly value: unknown };
  readonly failure?: Error;
}

interface WalletCall {
  readonly method: string;
  readonly params: readonly unknown[] | undefined;
}

/**
 * A wallet that signs the typed digest of `request` for `account` with the curve library.
 *
 * It records each call and the `v` byte of each answer.
 */
function wallet(
  account: Address,
  request: Eip712Request,
  options: WalletOptions = {},
): { provider: Eip1193Provider; calls: WalletCall[]; vs: number[] } {
  const calls: WalletCall[] = [];
  const vs: number[] = [];
  const provider: Eip1193Provider = {
    async request(args) {
      calls.push({ method: args.method, params: args.params });
      if (options.failure !== undefined) {
        throw options.failure;
      }
      if (options.answer !== undefined) {
        return options.answer.value;
      }
      const digest = options.digest ?? eip712SigningDigest(account, request);
      const privateKey = hexToBytes(options.privateKey ?? K1_KEY);
      const signed = secp256k1.sign(hexToBytes(digest), privateKey, { lowS: true, prehash: false });
      const s = options.highS ? SECP256K1_N - signed.s : signed.s;
      const parity = options.highS ? signed.recovery ^ 1 : signed.recovery;
      const v = options.v ?? (options.bareParity ? parity : 27 + parity);
      vs.push(v);
      const answer = bytesToHex(concatBytes(uintToBytes(signed.r, 32), uintToBytes(s, 32), Uint8Array.of(v)));
      return options.upperCase ? `0x${answer.slice(2).toUpperCase()}` : answer;
    },
  };
  return { provider, calls, vs };
}

describe("Eip1193TypedDataSigner", () => {
  const address = secp256k1AddressFromPrivate(K1_KEY);
  const slot = curveKeySlotHash({ kind: KIND_SECP256K1_EIP712, key: address });
  const software = new Secp256k1Eip712Signer(K1_KEY);
  const spendRequest = SPEND_CASE.request(1, slot);

  it("sends the readable typed data to eth_signTypedData_v4", async () => {
    const { provider, calls } = wallet(ACCOUNT, spendRequest);
    const signer = new Eip1193TypedDataSigner(address, provider);
    assert.equal(signer.kind, KIND_SECP256K1_EIP712);
    assert.equal(signer.key, address);
    assert.equal(signer.slotHash, slot);

    const sig = await signer.signTypedData(ACCOUNT, spendRequest);
    assert.deepEqual(sig, await software.signTypedData(ACCOUNT, spendRequest));
    assert.equal(calls.length, 1);
    const call = calls[0] as WalletCall;
    assert.equal(call.method, "eth_signTypedData_v4");
    assert.equal(call.params?.length, 2);
    assert.equal(call.params?.[0], checksumAddress(address));
    const sent = JSON.parse(call.params?.[1] as string) as { readonly domain: unknown; readonly primaryType: unknown };
    assert.deepEqual(sent, JSON.parse(JSON.stringify(buildEip712TypedData(ACCOUNT, spendRequest))));
    assert.deepEqual(sent.domain, { name: "Glaux", version: "1", verifyingContract: ACCOUNT });
    assert.equal(sent.primaryType, "GlauxSpendVote");
  });

  it("accepts v as 27, 28, 0 or 1 and folds a high s", async () => {
    const expected = await software.signTypedData(ACCOUNT, spendRequest);
    const seen = new Set<number>();
    for (const bareParity of [false, true]) {
      for (const highS of [false, true]) {
        for (const upperCase of [false, true]) {
          const { provider, vs } = wallet(ACCOUNT, spendRequest, { bareParity, highS, upperCase });
          const sig = await new Eip1193TypedDataSigner(address, provider).signTypedData(ACCOUNT, spendRequest);
          assert.deepEqual(sig, expected);
          vs.forEach((v) => seen.add(v));
        }
      }
    }
    assert.deepEqual([...seen].sort((a, b) => a - b), [0, 1, 27, 28]);
    const key = { kind: KIND_SECP256K1_EIP712, key: address };
    assert.equal(verifyCurveSig(ACCOUNT, key, ballotVoteStructHash(SPEND_CASE.ballot, 1, slot), expected), true);
  });

  for (const voteCase of VOTE_CASES) {
    it(`votes on a ${voteCase.name} through the wallet`, async () => {
      const request = voteCase.request(2, slot);
      const { provider, calls } = wallet(ACCOUNT, request);
      const signer = new Eip1193TypedDataSigner(address, provider);
      const sig = await signer.signVote(voteCase.ballot, 2, slot, request);
      assert.equal(sig.kind, KIND_SECP256K1_EIP712);
      assert.equal(verifyCurveSig(ACCOUNT, keyOf(signer), ballotVoteStructHash(voteCase.ballot, 2, slot), sig), true);
      assert.deepEqual(sig, await software.signVote(voteCase.ballot, 2, slot, request));
      assert.equal(calls.length, 1);
    });
  }

  for (const proofCase of PROOF_CASES) {
    it(`proves possession as a ${proofCase.name} through the wallet`, async () => {
      const request = proofCase.request(slot);
      const structHash = proofCase.structHash(slot);
      const { provider } = wallet(OTHER_ACCOUNT, request);
      const signer = new Eip1193TypedDataSigner(address, provider);
      const sig = await signer.signProof(OTHER_ACCOUNT, structHash, request);
      assert.equal(verifyCurveSig(OTHER_ACCOUNT, keyOf(signer), structHash, sig), true);
      assert.equal(verifyCurveSig(ACCOUNT, keyOf(signer), structHash, sig), false);
    });
  }

  it("refuses the signature of another address or of another payload", async () => {
    const otherSigner = wallet(ACCOUNT, spendRequest, { privateKey: OTHER_K1_KEY });
    await assert.rejects(
      new Eip1193TypedDataSigner(address, otherSigner.provider).signTypedData(ACCOUNT, spendRequest),
      (error: unknown) => error instanceof SignerError && /does not verify/.test(error.message),
    );
    const otherPayload = wallet(ACCOUNT, SPEND_CASE.request(2, slot));
    await assert.rejects(
      new Eip1193TypedDataSigner(address, otherPayload.provider).signTypedData(ACCOUNT, spendRequest),
      SignerError,
    );
    const otherDomain = wallet(OTHER_ACCOUNT, spendRequest);
    await assert.rejects(
      new Eip1193TypedDataSigner(address, otherDomain.provider).signTypedData(ACCOUNT, spendRequest),
      SignerError,
    );
    const personal = wallet(ACCOUNT, spendRequest, { digest: SPEND_CASE.ballot.digest });
    await assert.rejects(
      new Eip1193TypedDataSigner(address, personal.provider).signTypedData(ACCOUNT, spendRequest),
      SignerError,
    );
  });

  it("refuses an answer that is not a 65-byte signature", async () => {
    const sign = (options: WalletOptions): Promise<CurveSig> =>
      new Eip1193TypedDataSigner(address, wallet(ACCOUNT, spendRequest, options).provider).signTypedData(
        ACCOUNT,
        spendRequest,
      );
    await assert.rejects(sign({ v: 29 }), SignerError);
    await assert.rejects(sign({ v: 2 }), SignerError);
    await assert.rejects(sign({ answer: { value: `0x${"11".repeat(64)}` } }), SignerError);
    await assert.rejects(sign({ answer: { value: `0x${"11".repeat(66)}` } }), SignerError);
    await assert.rejects(sign({ answer: { value: `0x${"00".repeat(64)}1b` } }), SignerError);
    await assert.rejects(sign({ answer: { value: null } }), SignerError);
    await assert.rejects(sign({ answer: { value: new Uint8Array(65) } }), SignerError);
    await assert.rejects(sign({ answer: { value: "not a signature" } }), CodecError);
    const refused = new Error("the user rejected the request");
    await assert.rejects(
      sign({ failure: refused }),
      (error: unknown) => error instanceof SignerError && error.cause === refused,
    );
  });

  it("refuses a raw digest, the retired envelope and a mismatched request before asking the wallet", async () => {
    const { provider, calls } = wallet(ACCOUNT, spendRequest);
    const signer = new Eip1193TypedDataSigner(address, provider);
    const { ballot } = SPEND_CASE;
    await assert.rejects((signer as CurveSigner).signDigest(DIGEST), SignerError);
    const authorize = { primaryType: "GlauxAuthorize", message: { digest: ballot.digest } } as unknown as Eip712Request;
    await assert.rejects(signer.signTypedData(ACCOUNT, authorize), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, slot, authorize), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, slot), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, slot, SPEND_CASE.request(2, slot)), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, slot, MESSAGE_CASE.request(1, slot)), SignerError);
    await assert.rejects(signer.signVote(MESSAGE_CASE.ballot, 1, slot, spendRequest), SignerError);
    await assert.rejects(signer.signVote(ballot, 1, slot, BIRTH_CASE.request(slot)), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, BIRTH_CASE.structHash(slot)), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, word("f1"), BIRTH_CASE.request(slot)), SignerError);
    await assert.rejects(signer.signProof(ACCOUNT, ballotVoteStructHash(ballot, 1, slot), spendRequest), SignerError);
    assert.equal(calls.length, 0);
  });

  it("refuses a key or a provider it cannot use", () => {
    const { provider } = wallet(ACCOUNT, spendRequest);
    assert.throws(() => new Eip1193TypedDataSigner(ZERO_ADDRESS, provider), SignerError);
    assert.throws(() => new Eip1193TypedDataSigner(`0x${"11".repeat(19)}`, provider), CodecError);
    assert.throws(() => new Eip1193TypedDataSigner(`0x${"AB".repeat(20)}`, provider), CodecError);
    assert.throws(() => new Eip1193TypedDataSigner(address, {} as unknown as Eip1193Provider), SignerError);
    assert.throws(() => new Eip1193TypedDataSigner(address, null as unknown as Eip1193Provider), SignerError);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// SLH-DSA signature counter.
// ---------------------------------------------------------------------------------------------------------------

describe("InMemorySlhCounterStore", () => {
  it("counts each key from one, without a gap or a repeat", () => {
    const store = new InMemorySlhCounterStore();
    const first = word("a0");
    const second = word("b0");
    assert.equal(store.current(first), 0n);
    assert.equal(store.incrementAndPersist(first), 1n);
    assert.equal(store.incrementAndPersist(first), 2n);
    assert.equal(store.incrementAndPersist(second), 1n);
    assert.equal(store.incrementAndPersist(first), 3n);
    assert.equal(store.current(first), 3n);
    assert.equal(store.current(second), 1n);
    assert.equal(store.current(word("c0")), 0n);

    let last = store.current(second);
    for (let round = 0; round < 100; round++) {
      const next = store.incrementAndPersist(second);
      assert.equal(next, last + 1n);
      last = next;
    }
    assert.equal(store.current(first), 3n);
    assert.equal(new InMemorySlhCounterStore().current(first), 0n);
  });

  it("refuses a key id that is not 32 bytes of lowercase hex", () => {
    const store = new InMemorySlhCounterStore();
    const bad = [
      "0x",
      "0x1234",
      `0x${"a0".repeat(31)}`,
      `0x${"a0".repeat(33)}`,
      `0x${"A0".repeat(32)}`,
      "a0".repeat(32),
    ];
    for (const keyId of bad) {
      assert.throws(() => store.incrementAndPersist(keyId as Hex32), CodecError);
      assert.throws(() => store.current(keyId as Hex32), CodecError);
    }
    assert.throws(() => store.incrementAndPersist(undefined as unknown as Hex32), CodecError);
    assert.equal(store.current(word("a0")), 0n);
  });
});
