// SPDX-License-Identifier: MIT

/**
 * Vector parity for `commitment`, `bytes`, `constants`, and built ESM/CJS outputs against `test/vectors/`.
 */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Hex,
  type Hex32,
  ADDRESS_LENGTH,
  ANCHORED,
  CALL_OVERHEAD,
  CLONE_RUNTIME_LENGTH,
  COMMITMENT_SHIFT,
  CodecError,
  CommitmentError,
  EMPTY_CODE_HASH,
  ERROR_SELECTORS,
  EVENT_TOPICS,
  EVENT_UPGRADED,
  LOCK,
  MODE_PQ,
  NONCE_MAX,
  PQ_SCHEME_HASH_SLOT,
  PQ_SCHEME_SLOT,
  RESERVED_BITS,
  RESERVED_SHIFT,
  ROTATED,
  STATE_SLOT,
  UPDATE_NONCE_MAX,
  UPDATE_NONCE_SHIFT,
  UPGRADED,
  WORD_LENGTH,
  ZERO_WORD,
  bytesEqual,
  bytesToHex,
  bytesToUint,
  cloneRuntime,
  commitC,
  commitX,
  concatBytes,
  create2Address,
  decodeStateWord,
  hexToBytes,
  initHash,
  isBytes,
  isHex,
  keyId,
  pqRoot,
  slotHash,
  toBytes,
  uintToBytes,
  utf8ToBytes,
} from "../src/index.js";

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const SDK_ROOT = path.resolve(HERE, "..");
const VECTOR_ROOT = path.resolve(SDK_ROOT, "..", "test", "vectors");
const requireCjs = createRequire(import.meta.url);

interface VectorEntry {
  readonly id: string;
  readonly op: string;
  readonly pre: Record<string, any>;
  readonly expected: Record<string, any>;
}

function loadVectors(relative: string): readonly VectorEntry[] {
  const doc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, relative), "utf8")) as {
    readonly op: string;
    readonly vectors: readonly VectorEntry[];
  };
  assert.ok(doc.vectors.length > 0, `${relative} is non-empty`);
  return doc.vectors;
}

function keccakHex(text: string): Hex32 {
  return bytesToHex(keccak_256(utf8ToBytes(text)));
}

describe("commit and state vector parity", () => {
  it("matches all 60 commit.slotHash vectors", () => {
    const vectors = loadVectors("commit/commit-slotHash.json");
    assert.equal(vectors.length, 60);
    for (const v of vectors) {
      assert.equal(slotHash(Number(BigInt(v.pre.kind)), v.pre.key as Hex), v.expected.value, v.id);
    }
  });

  it("matches all 14 commit.keyId vectors", () => {
    const vectors = loadVectors("commit/commit-keyId.json");
    assert.equal(vectors.length, 14);
    for (const v of vectors) {
      assert.equal(keyId(v.pre.pk as Hex32), v.expected.value, v.id);
    }
  });

  it("matches all 63 commit.pqRoot vectors", () => {
    const vectors = loadVectors("commit/commit-pqRoot.json");
    assert.equal(vectors.length, 63);
    for (const v of vectors) {
      assert.equal(pqRoot(BigInt(v.pre.pqEpoch), v.pre.keyIds as Hex32[]), v.expected.value, v.id);
    }
  });

  it("matches all 21 commit.x vectors", () => {
    const vectors = loadVectors("commit/commit-x.json");
    assert.equal(vectors.length, 21);
    for (const v of vectors) {
      assert.equal(commitX(v.pre.pqRoot as Hex32, v.pre.salt as Hex32), v.expected.value, v.id);
    }
  });

  it("matches all 30 commit.c vectors and refuses n outside {3, 4}", () => {
    const vectors = loadVectors("commit/commit-c.json");
    assert.equal(vectors.length, 30);
    for (const v of vectors) {
      assert.equal(
        commitC(Number(BigInt(v.pre.n)), v.pre.slotHashes as Hex32[], v.pre.x as Hex32),
        v.expected.value,
        v.id,
      );
    }
    assert.throws(() => commitC(2, [ZERO_WORD, ZERO_WORD], ZERO_WORD), CommitmentError);
    assert.throws(() => commitC(5, [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], ZERO_WORD), CommitmentError);
  });

  it("matches commit.initHash and commit.create2Address vectors", () => {
    const initVectors = loadVectors("commit/commit-initHash.json");
    assert.equal(initVectors.length, 12);
    for (const v of initVectors) {
      assert.equal(initHash(v.pre.impl as Hex), v.expected.value, v.id);
    }
    const addrVectors = loadVectors("commit/commit-create2Address.json");
    assert.equal(addrVectors.length, 21);
    for (const v of addrVectors) {
      const args: [Hex32, Hex32, ...Hex[]] = v.pre.deployer
        ? [v.pre.salt as Hex32, v.pre.initHash as Hex32, v.pre.deployer as Hex]
        : [v.pre.salt as Hex32, v.pre.initHash as Hex32];
      assert.equal(create2Address(...args), v.expected.value, v.id);
    }
  });

  it("matches all 44 state.decode vectors", () => {
    const vectors = loadVectors("state/state-decode.json");
    assert.equal(vectors.length, 44);
    for (const v of vectors) {
      const decoded = decodeStateWord(BigInt(v.pre.st));
      assert.equal(decoded.nonce, BigInt(v.expected.nonce), v.id);
      assert.equal(decoded.updateNonce, Number(BigInt(v.expected.updateNonce)), v.id);
      assert.equal(decoded.modePq, v.expected.modePq, v.id);
      assert.equal(decoded.lock, v.expected.lock, v.id);
      assert.equal(decoded.rotated, v.expected.rotated, v.id);
      assert.equal(decoded.upgraded, v.expected.upgraded, v.id);
      assert.equal(decoded.anchored, v.expected.anchored, v.id);
      assert.equal(decoded.reserved, Number(BigInt(v.expected.reserved)), v.id);
      assert.equal(decoded.commitmentHigh, BigInt(v.expected.commitmentHigh), v.id);
    }
    const stateBytes = uintToBytes((1n << 64n) | (1n << 60n) | (1n << 56n) | 7n, WORD_LENGTH);
    const word = bytesToHex(stateBytes);
    const fromHex = decodeStateWord(word);
    const fromBytes = decodeStateWord(stateBytes);
    assert.equal(fromHex.commitmentHigh, 1n);
    assert.equal(fromHex.anchored, true);
    assert.equal(fromHex.modePq, true);
    assert.equal(fromHex.nonce, 7n);
    assert.deepEqual(fromBytes, fromHex);
    assert.throws(() => decodeStateWord(new Uint8Array(31)), CodecError);
    assert.throws(() => decodeStateWord(-1n), CodecError);
  });
});

describe("constants, cloneRuntime, and byte utilities", () => {
  it("exposes exact EVENT_TOPICS, ERROR_SELECTORS, STATE_SLOT masks, CALL_OVERHEAD, and EMPTY_CODE_HASH", () => {
    assert.equal(CALL_OVERHEAD, 39_456);
    assert.equal(EMPTY_CODE_HASH, keccakHex(""));
    assert.notEqual(STATE_SLOT, ZERO_WORD);

    assert.equal(EVENT_TOPICS.TOPIC_DISCOVER, keccakHex("Discover(bytes32)"));
    assert.equal(EVENT_TOPICS.TOPIC_CONFIGURED, keccakHex("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"));
    assert.equal(EVENT_TOPICS.TOPIC_KEY_CHANGED, keccakHex("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"));
    assert.equal(EVENT_TOPICS.TOPIC_PQ_CHANGED, keccakHex("PqChanged(uint32,bytes32[4])"));
    assert.equal(EVENT_TOPICS.TOPIC_MIGRATED, keccakHex("Migrated(address,bytes32,bytes32)"));
    assert.equal(EVENT_TOPICS.TOPIC_MODULE_CHANGED, keccakHex("ModuleChanged(uint32,address,bytes32,bytes32)"));
    assert.equal(EVENT_TOPICS.EVENT_UPGRADED, keccakHex("Upgraded(uint32,address,bytes32)"));
    assert.equal(EVENT_UPGRADED, EVENT_TOPICS.EVENT_UPGRADED);
    for (const [slot, preimage] of [
      [PQ_SCHEME_SLOT, "glaux.account.pqScheme"],
      [PQ_SCHEME_HASH_SLOT, "glaux.account.pqSchemeHash"],
    ] as const) {
      assert.equal(slot, bytesToHex(uintToBytes(BigInt(keccakHex(preimage)) - 1n, WORD_LENGTH)));
    }

    const expectedErrors = [
      ["ERR_BAD_ENCODING", "BadEncoding()"],
      ["ERR_BAD_CONFIG", "BadConfig()"],
      ["ERR_BAD_STATE", "BadState()"],
      ["ERR_BAD_AUTH", "BadAuth()"],
      ["ERR_EXPIRED", "Expired()"],
      ["ERR_OVERFLOW", "Overflow()"],
      ["ERR_DUPLICATE", "Duplicate()"],
      ["ERR_NO_MODULE", "NoModule()"],
    ] as const;
    for (const [key, sig] of expectedErrors) {
      assert.equal(ERROR_SELECTORS[key], keccakHex(sig).slice(0, 10), key);
    }

    assert.equal(NONCE_MAX, (1n << 40n) - 1n);
    assert.equal(UPDATE_NONCE_SHIFT, 40n);
    assert.equal(UPDATE_NONCE_MAX, 0xffffn);
    assert.equal(MODE_PQ, 1n << 56n);
    assert.equal(LOCK, 1n << 57n);
    assert.equal(ROTATED, 1n << 58n);
    assert.equal(UPGRADED, 1n << 59n);
    assert.equal(ANCHORED, 1n << 60n);
    assert.equal(RESERVED_SHIFT, 61n);
    assert.equal(RESERVED_BITS, 7n << 61n);
    assert.equal(COMMITMENT_SHIFT, 64n);
  });

  it("builds valid 52-byte clone runtime and validates byte helpers", () => {
    const impl = `0x${"ab".repeat(ADDRESS_LENGTH)}` as Hex;
    const rt = cloneRuntime(impl);
    assert.equal(rt.length, CLONE_RUNTIME_LENGTH);
    assert.equal(bytesToHex(rt.subarray(15, 35)), impl);

    assert.equal(isBytes(rt), true);
    assert.equal(isBytes([1, 2, 3]), false);
    assert.equal(isHex("0x00ff"), true);
    assert.equal(isHex("0x00FF"), false);
    assert.equal(isHex("0x00ff", 2), true);
    assert.equal(isHex("0x00ff", 3), false);

    assert.equal(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
    assert.equal(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
    assert.equal(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1])), false);
    assert.deepEqual(concatBytes(new Uint8Array([1]), new Uint8Array([2, 3])), new Uint8Array([1, 2, 3]));
    assert.deepEqual(toBytes("0x0a0b", "pair", 2), new Uint8Array([0x0a, 0x0b]));

    // Valid UTF-8 including surrogate pair (emoji) and lone surrogate rejection.
    assert.deepEqual(utf8ToBytes("glaux-\u{1f989}"), new Uint8Array(Buffer.from("glaux-\u{1f989}", "utf8")));
    assert.throws(() => utf8ToBytes("\ud800"), CodecError);
    assert.throws(() => utf8ToBytes("\udc00"), CodecError);
    assert.throws(() => utf8ToBytes("\ud800a"), CodecError);

    assert.equal(bytesToUint(hexToBytes("0x0102")), 0x0102n);
    assert.equal(bytesToUint(new Uint8Array(0)), 0n);
    assert.deepEqual(uintToBytes(0x0102n, 4), new Uint8Array([0, 0, 1, 2]));
  });
});

describe("built ESM and CJS artifacts", () => {
  it("loads identical functional exports from dist/esm and dist/cjs when built", async () => {
    const esmPath = path.join(SDK_ROOT, "dist", "esm", "index.js");
    const cjsPath = path.join(SDK_ROOT, "dist", "cjs", "index.js");
    assert.ok(existsSync(esmPath), "dist/esm/index.js exists (run npm run build first)");
    assert.ok(existsSync(cjsPath), "dist/cjs/index.js exists (run npm run build first)");

    const esmMod = (await import(pathToFileURL(esmPath).href)) as Record<string, unknown>;
    const cjsMod = requireCjs(cjsPath) as Record<string, unknown>;
    assert.deepEqual(Object.keys(esmMod).sort(), Object.keys(cjsMod).sort());
    for (const built of [esmMod, cjsMod]) {
      assert.equal(built.SEL_UPGRADE, "0x0a802238");
      assert.equal(typeof built.upgradeDigestFor, "function");
      assert.equal(typeof built.upgradeDigest, "function");
      assert.equal(typeof built.encodeUpgradeCalldata, "function");
      assert.equal(typeof built.decodeUpgradeCalldata, "function");
    }
    assert.equal((esmMod.TESTNET_CANDIDATE_K1_MANIFEST as { canonical: boolean }).canonical, false);
    assert.equal((cjsMod.TESTNET_CANDIDATE_K1_MANIFEST as { canonical: boolean }).canonical, false);
  });
});
