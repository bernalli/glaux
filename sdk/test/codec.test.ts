// SPDX-License-Identifier: MIT

/**
 * Exhaustive parity tests for `@glaux-eth/sdk` binary codecs against all `test/vectors/codec/*.json` files.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import {
  type CurveSig,
  type Encodable,
  type Erc1271Sig,
  type HashOpening,
  type Hex,
  type Hex32,
  type PqOpening,
  AD_FLAGS_OFFSET,
  AD_FLAGS_UP_UV,
  KIND_P256_WEBAUTHN,
  OBSOLETE_SELECTOR_EXECUTE4337,
  OBSOLETE_SEL_EXEC4337,
  SEL_CONFIG,
  SEL_EXEC4337,
  SEL_INIT,
  SEL_MIGRA,
  SEL_PQ_CERT,
  SEL_PQ_MODULE,
  SEL_PQ_SPEND,
  SEL_PUBLISH,
  SEL_SPEND,
  SEL_UPDATE_SPEND,
  SEL_UPGRADE,
  ByteReader,
  ByteWriter,
  CodecError,
  CommitmentError,
  SignerError,
  ZERO_WORD,
  assertPqPairOrder,
  assertWebAuthnFlags,
  buildCurveOpening,
  bytesToHex,
  commitC,
  commitX,
  concatBytes,
  curveKeySlotHash,
  decodeBirthSegment,
  decodeCalls,
  decodeConfigCalldata,
  decodeCurveOpening,
  decodeCurveSig,
  decodeErc1271Signature,
  decodeExecute4337Calldata,
  decodeGlauxEntryCalldata,
  decodeHashOpening,
  decodeHdr,
  decodeInitializeCalldata,
  decodeMigraCalldata,
  decodePqCertCalldata,
  decodePqOpening,
  decodePqPair,
  decodePqSetModuleCalldata,
  decodePqSig,
  decodePqSpendCalldata,
  decodePublishConfigCalldata,
  decodeSpendCalldata,
  decodeUpdateAndSpendCalldata,
  decodeUpdateBlock,
  decodeUpgradeCalldata,
  decodeUserOpSignature,
  encodeBirthSegment,
  encodeCalls,
  encodeConfigCalldata,
  encodeCurveOpening,
  encodeCurveSig,
  encodeErc1271Signature,
  encodeExecute4337Calldata,
  encodeGlauxEntryCalldata,
  encodeHashOpening,
  encodeHdr,
  encodeInitializeCalldata,
  encodeMigraCalldata,
  encodePqCertCalldata,
  encodePqOpening,
  encodePqPair,
  encodePqSetModuleCalldata,
  encodePqSig,
  encodePqSpendCalldata,
  encodePublishConfigCalldata,
  encodeSpendCalldata,
  encodeUpdateAndSpendCalldata,
  encodeUpdateBlock,
  encodeUpgradeCalldata,
  encodeUserOpSignature,
  hexToBytes,
  pqRoot,
  readPqProofs,
  rebuildUpdateBlockTransport,
} from "../src/index.js";

import { withInitialPolicy } from "./fixtures/module-wire.js";

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const VECTOR_ROOT = path.resolve(HERE, "..", "..", "test", "vectors", "codec");

interface CodecVector {
  readonly id: string;
  readonly op: string;
  readonly calldata: Hex;
  readonly pre: Record<string, any>;
  readonly expected: Record<string, any>;
}

function loadCodec(file: string): readonly CodecVector[] {
  const doc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, file), "utf8")) as {
    readonly vectors: readonly CodecVector[];
  };
  assert.ok(doc.vectors.length > 0, `${file} non-empty`);
  return doc.vectors;
}

function exactSlice(vector: CodecVector): Uint8Array {
  const all = hexToBytes(vector.calldata);
  const start = Number(BigInt(vector.pre.offset ?? "0x0"));
  const end = Number(BigInt(vector.expected.end));
  return all.subarray(start, end);
}

describe("element-level codec vectors", () => {
  it("matches codec-hdr (ok, error, truncation, trailing bytes)", () => {
    for (const v of loadCodec("codec-hdr.json")) {
      const start = Number(BigInt(v.pre.offset));
      const slice = hexToBytes(v.calldata).subarray(start);
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeHdr(span);
        assert.equal(decoded.n, Number(BigInt(v.expected.value.n)), v.id);
        assert.equal(decoded.i0, Number(BigInt(v.expected.value.i0)), v.id);
        assert.equal(decoded.i1, Number(BigInt(v.expected.value.i1)), v.id);
        assert.deepEqual(encodeHdr(decoded), span, v.id);
        assert.throws(() => decodeHdr(concatBytes(span, Uint8Array.of(0))), CodecError, v.id);
      } else {
        assert.throws(() => decodeHdr(slice.subarray(0, 1)), CodecError, v.id);
      }
    }
  });

  it("matches codec-calls, codec-curveOpening, codec-hashOpening, and codec-pqOpening", () => {
    for (const v of loadCodec("codec-calls.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeCalls(span);
        assert.equal(decoded.length, v.expected.value.calls.length, v.id);
        assert.deepEqual(encodeCalls(decoded), span, v.id);
        if (span.length > 0) {
          assert.throws(() => decodeCalls(span.subarray(0, -1)), CodecError, v.id);
        }
        assert.throws(() => decodeCalls(concatBytes(span, Uint8Array.of(0))), CodecError, v.id);
      } else {
        assert.throws(() => decodeCalls(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }

    for (const v of loadCodec("codec-curveOpening.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeCurveOpening(span);
        assert.deepEqual(encodeCurveOpening(decoded), span, v.id);
        assert.throws(() => decodeCurveOpening(span.subarray(0, -1)), CodecError, v.id);
        assert.throws(() => decodeCurveOpening(concatBytes(span, Uint8Array.of(0))), CodecError, v.id);
      } else {
        assert.throws(() => decodeCurveOpening(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }

    for (const v of loadCodec("codec-hashOpening.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeHashOpening(span);
        assert.equal(decoded.n, Number(BigInt(v.expected.value.n)), v.id);
        assert.equal(decoded.pqEpoch, Number(BigInt(v.expected.value.pqEpoch)), v.id);
        assert.deepEqual(decoded.slotHashes, v.expected.value.slotHashes, v.id);
        assert.deepEqual(decoded.keyIds, v.expected.value.keyIds, v.id);
        assert.equal(decoded.salt, v.expected.value.salt, v.id);
        assert.deepEqual(encodeHashOpening(decoded), span, v.id);
      } else {
        assert.throws(() => decodeHashOpening(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }

    for (const v of loadCodec("codec-pqOpening.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodePqOpening(span);
        assert.equal(decoded.pqEpoch, Number(BigInt(v.expected.value.pqEpoch)), v.id);
        assert.deepEqual(decoded.keyIds, v.expected.value.keyIds, v.id);
        assert.deepEqual(encodePqOpening(decoded), span, v.id);
      } else {
        assert.throws(() => decodePqOpening(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }
  });

  it("matches codec-curveSig, codec-pqSig, codec-pqPair, and codec-pqProofs-1..5", () => {
    let sawMissingFlags = 0;
    for (const v of loadCodec("codec-curveSig.json")) {
      const kind = Number(BigInt(v.pre.kind));
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeCurveSig(span, kind);
        assert.deepEqual(encodeCurveSig(decoded), span, v.id);
        if (decoded.kind === KIND_P256_WEBAUTHN) {
          const flagsByte = span[1 + AD_FLAGS_OFFSET] as number;
          if ((flagsByte & AD_FLAGS_UP_UV) === AD_FLAGS_UP_UV) {
            assert.doesNotThrow(() => assertWebAuthnFlags(decoded.authenticatorData), v.id);
          } else {
            assert.throws(() => assertWebAuthnFlags(decoded.authenticatorData), SignerError, v.id);
            sawMissingFlags++;
          }
        }
      } else {
        assert.throws(() => decodeCurveSig(hexToBytes(v.calldata).subarray(start), kind), CodecError, v.id);
      }
    }
    assert.ok(sawMissingFlags >= 1, "expected UP+UV test coverage in codec-curveSig");

    for (const v of loadCodec("codec-pqSig.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodePqSig(span);
        assert.equal(decoded.index, Number(BigInt(v.expected.value.index)), v.id);
        assert.deepEqual(encodePqSig(decoded), span, v.id);
      } else {
        assert.throws(() => decodePqSig(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }

    let sawUnorderedPair = 0;
    for (const v of loadCodec("codec-pqPair.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodePqPair(span);
        assert.deepEqual(encodePqPair(decoded), span, v.id);
        if (decoded.a.index < decoded.b.index) {
          assert.doesNotThrow(() => assertPqPairOrder(decoded), v.id);
        } else {
          assert.throws(() => assertPqPairOrder(decoded), SignerError, v.id);
          sawUnorderedPair++;
        }
      } else {
        assert.throws(() => decodePqPair(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }
    assert.ok(sawUnorderedPair >= 1, "expected unordered PqPair test coverage in codec-pqPair");

    for (let i = 1; i <= 5; i++) {
      for (const v of loadCodec(`codec-pqProofs-${i}.json`)) {
        const start = Number(BigInt(v.pre.offset));
        const mask = Number(BigInt(v.pre.mask));
        if (v.expected.status === "ok") {
          const span = exactSlice(v);
          const reader = new ByteReader(span);
          const proofs = readPqProofs(reader, mask);
          reader.assertEof();
          assert.equal(proofs.length, v.expected.value.proofs.length, v.id);
        } else {
          const reader = new ByteReader(hexToBytes(v.calldata).subarray(start));
          assert.throws(() => {
            readPqProofs(reader, mask);
            reader.assertEof();
          }, CodecError, v.id);
        }
      }
    }
  });

  it("matches codec-entryPrefix, codec-birthSegment-1..2, and codec-updateBlock", () => {
    for (const v of loadCodec("codec-entryPrefix.json")) {
      const start = Number(BigInt(v.pre.offset));
      const raw = hexToBytes(v.calldata).subarray(start);
      if (v.expected.status === "ok") {
        const decoded = decodeGlauxEntryCalldata(raw);
        assert.equal(decoded.c, v.expected.value.c, v.id);
        if (v.expected.value.birth === null) {
          assert.equal(decoded.birth, undefined, v.id);
        } else {
          assert.ok(decoded.birth !== undefined, v.id);
        }
        assert.deepEqual(encodeGlauxEntryCalldata(decoded), raw, v.id);
      } else {
        assert.throws(() => decodeGlauxEntryCalldata(raw), CodecError, v.id);
      }
    }

    for (const file of ["codec-birthSegment-1.json", "codec-birthSegment-2.json"]) {
      for (const v of loadCodec(file)) {
        const start = Number(BigInt(v.pre.offset));
        if (v.expected.status === "ok") {
          const span = exactSlice(v);
          const decoded = decodeBirthSegment(span);
          assert.deepEqual(encodeBirthSegment(decoded), span, v.id);
        } else {
          assert.throws(() => decodeBirthSegment(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
        }
      }
    }

    for (const v of loadCodec("codec-updateBlock.json")) {
      const start = Number(BigInt(v.pre.offset));
      if (v.expected.status === "ok") {
        const span = exactSlice(v);
        const decoded = decodeUpdateBlock(span);
        assert.deepEqual(encodeUpdateBlock(decoded), span, v.id);
      } else {
        assert.throws(() => decodeUpdateBlock(hexToBytes(v.calldata).subarray(start)), CodecError, v.id);
      }
    }
  });
});

describe("top-level operation vectors across codec-operation-1..11", () => {
  it("round-trips every valid operation calldata and rejects malformed or obsolete forms", () => {
    let checkedOk = 0;
    let checkedErr = 0;

    for (let i = 1; i <= 11; i++) {
      for (const v of loadCodec(`codec-operation-${i}.json`)) {
        const isModuleFixture = v.expected.status === "ok"
          && (v.expected.selector === "SEL_MIGRA" || v.expected.selector === "SEL_PQ_MODULE");
        const data = hexToBytes(isModuleFixture ? withInitialPolicy(v.calldata) : v.calldata);
        const form = v.pre.form as string;
        const modePq = Boolean(v.pre.modePq);

        const runDecodeAndRoundTrip = (): void => {
          if (form === "userOpSignature") {
            const dec = decodeUserOpSignature(data);
            assert.deepEqual(encodeUserOpSignature(dec), data, v.id);
            return;
          }
          if (form === "wrapperSignature") {
            const dec = decodeErc1271Signature(data);
            assert.deepEqual(encodeErc1271Signature(dec), data, v.id);
            return;
          }
          const prefix = data.length >= 4 ? bytesToHex(data.subarray(0, 4)) : undefined;
          if (prefix === SEL_SPEND) {
            assert.deepEqual(encodeSpendCalldata(decodeSpendCalldata(data)), data, v.id);
          } else if (prefix === SEL_UPDATE_SPEND) {
            assert.deepEqual(encodeUpdateAndSpendCalldata(decodeUpdateAndSpendCalldata(data)), data, v.id);
          } else if (prefix === SEL_CONFIG) {
            assert.deepEqual(encodeConfigCalldata(decodeConfigCalldata(data)), data, v.id);
          } else if (prefix === SEL_EXEC4337) {
            assert.deepEqual(encodeExecute4337Calldata(decodeExecute4337Calldata(data)), data, v.id);
          } else if (prefix === SEL_PQ_CERT) {
            assert.deepEqual(encodePqCertCalldata(decodePqCertCalldata(data, modePq)), data, v.id);
          } else if (prefix === SEL_MIGRA) {
            assert.deepEqual(encodeMigraCalldata(decodeMigraCalldata(data)), data, v.id);
          } else if (prefix === SEL_PQ_SPEND) {
            assert.deepEqual(encodePqSpendCalldata(decodePqSpendCalldata(data)), data, v.id);
          } else if (prefix === SEL_PQ_MODULE) {
            assert.deepEqual(encodePqSetModuleCalldata(decodePqSetModuleCalldata(data)), data, v.id);
          } else if (prefix === SEL_INIT) {
            assert.deepEqual(encodeInitializeCalldata(decodeInitializeCalldata(data)), data, v.id);
          } else if (prefix === SEL_PUBLISH) {
            assert.deepEqual(encodePublishConfigCalldata(decodePublishConfigCalldata(data)), data, v.id);
          } else if (prefix === SEL_UPGRADE) {
            assert.deepEqual(encodeUpgradeCalldata(decodeUpgradeCalldata(data)), data, v.id);
          } else {
            throw new CodecError(`unknown selector ${String(prefix)}`);
          }
        };

        if (isModuleFixture) {
          const decode = v.expected.selector === "SEL_MIGRA" ? decodeMigraCalldata : decodePqSetModuleCalldata;
          assert.throws(() => decode(v.calldata), `${v.id} lacks the v0.6 policy word`);
        }
        if (v.id === "codec-operation/pq-module/zero-root/00012") {
          // The v0.5 syntax vector detaches the module with a nonzero code hash.
          assert.throws(runDecodeAndRoundTrip, CommitmentError, v.id);
          checkedErr++;
        } else if (v.expected.status === "ok") {
          runDecodeAndRoundTrip();
          checkedOk++;
        } else {
          assert.throws(runDecodeAndRoundTrip, CodecError, v.id);
          checkedErr++;
        }
      }
    }

    assert.ok(checkedOk > 3000, `expected >3000 ok operation vectors, got ${checkedOk}`);
    assert.ok(checkedErr > 4000, `expected >4000 error operation vectors, got ${checkedErr}`);
  });

  it("refuses obsolete glaux.execute4337 selector with OBSOLETE_SELECTOR_EXECUTE4337", () => {
    const legacy = concatBytes(hexToBytes(OBSOLETE_SEL_EXEC4337), new Uint8Array(70));
    assert.throws(
      () => decodeExecute4337Calldata(legacy),
      (err: unknown) => err instanceof CodecError && err.message === OBSOLETE_SELECTOR_EXECUTE4337,
    );
  });

  it("enforces HashOpening vs PqOpening separation, ByteWriter scale, and WebAuthn/ERC-1271 boundaries", () => {
    const publishHex = loadCodec("codec-operation-1.json")
      .concat(loadCodec("codec-operation-2.json"))
      .concat(loadCodec("codec-operation-3.json"))
      .concat(loadCodec("codec-operation-4.json"))
      .find((v) => v.expected.status === "ok" && v.expected.selector === "SEL_PUBLISH")?.calldata;
    assert.ok(publishHex, "found SEL_PUBLISH vector");
    const hashOpening: HashOpening = decodePublishConfigCalldata(publishHex).opening;
    assert.throws(() => encodePqOpening(hashOpening as unknown as Encodable<PqOpening>), CodecError);

    const pqSpendHex = loadCodec("codec-operation-2.json").find(
      (v) => v.expected.status === "ok" && v.expected.selector === "SEL_PQ_SPEND",
    )?.calldata;
    assert.ok(pqSpendHex, "found SEL_PQ_SPEND vector");
    const pqSpend = decodePqSpendCalldata(pqSpendHex);
    assert.throws(
      () => encodePqSpendCalldata({ ...pqSpend, opening: hashOpening as unknown as Encodable<PqOpening> }),
      CodecError,
    );

    const migraHex = loadCodec("codec-operation-2.json").find(
      (v) => v.expected.status === "ok" && v.expected.selector === "SEL_MIGRA",
    )?.calldata;
    assert.ok(migraHex, "found SEL_MIGRA vector");
    const migra = decodeMigraCalldata(withInitialPolicy(migraHex));
    assert.throws(
      () => encodeMigraCalldata({ ...migra, opening: hashOpening as unknown as Encodable<PqOpening> }),
      CodecError,
    );

    const pqModHex = loadCodec("codec-operation-3.json").find(
      (v) => v.expected.status === "ok" && v.expected.selector === "SEL_PQ_MODULE",
    )?.calldata;
    assert.ok(pqModHex, "found SEL_PQ_MODULE vector");
    const pqMod = decodePqSetModuleCalldata(withInitialPolicy(pqModHex));
    assert.throws(
      () => encodePqSetModuleCalldata({ ...pqMod, opening: hashOpening as unknown as Encodable<PqOpening> }),
      CodecError,
    );

    const wrapperHex = loadCodec("codec-operation-4.json").find(
      (v) => v.expected.status === "ok" && v.pre.form === "wrapperSignature",
    )?.calldata;
    assert.ok(wrapperHex, "found wrapperSignature vector");
    const sig1271: Erc1271Sig = decodeErc1271Signature(wrapperHex);
    const sig: CurveSig = sig1271.sig0;
    if (sig.kind === KIND_P256_WEBAUTHN) {
      assert.equal(typeof sig.authenticatorData, "string");
    } else {
      assert.equal(sig.authenticatorData, undefined);
    }

    const writer = new ByteWriter();
    for (let i = 0; i < 150_000; i++) {
      writer.uint8(i & 0xff);
    }
    const big = writer.toBytes();
    assert.equal(big.length, 150_000);
    assert.equal(big[149_999], 149_999 & 0xff);
    assert.throws(() => assertWebAuthnFlags("0x00"), CodecError);
  });

  it("rewrites REPLACE/ADD/REMOVE update blocks for lagging networks and refuses INIT_RESERVE", () => {
    const configFile = loadCodec("codec-operation-4.json").find((v) => {
      if (v.expected.status !== "ok" || v.expected.selector !== "SEL_CONFIG") return false;
      const b = decodeConfigCalldata(hexToBytes(v.calldata)).block;
      return b.op === 1 && b.index < b.opening.slotHashes.length;
    });
    assert.ok(configFile, "found valid SEL_CONFIG REPLACE vector");
    const decoded = decodeConfigCalldata(hexToBytes(configFile.calldata));
    const block = decoded.block;
    assert.ok(block.op !== 4);

    // Build a lagging target configuration where voters keep their keys at i0/i1, but non-voter slot & pqRoot/salt differ.
    const n = block.opening.slotHashes.length;
    const targetSlots: Hex32[] = [...block.opening.slotHashes];
    targetSlots[block.opening.i0] = curveKeySlotHash(block.opening.key0);
    targetSlots[block.opening.i1] = curveKeySlotHash(block.opening.key1);
    const otherIndex = [0, 1, 2, 3].slice(0, n).find((idx) => idx !== block.opening.i0 && idx !== block.opening.i1);
    assert.ok(otherIndex !== undefined);
    targetSlots[otherIndex] = `0x${"ab".repeat(32)}` as Hex32;

    const targetPqRoot = ZERO_WORD;
    const targetSalt = `0x${"cd".repeat(32)}` as Hex32;
    const rebuilt = rebuildUpdateBlockTransport(block, {
      n,
      slotHashes: targetSlots,
      pqRoot: targetPqRoot,
      salt: targetSalt,
    });
    assert.deepEqual(rebuilt.sig0, block.sig0);
    assert.deepEqual(rebuilt.sig1, block.sig1);
    assert.equal(rebuilt.op, block.op);
    assert.equal(rebuilt.index, block.index);
    assert.equal(rebuilt.newSalt, block.newSalt);
    assert.equal(rebuilt.pqRoot, targetPqRoot);
    assert.equal(rebuilt.oldSalt, targetSalt);
    assert.equal(rebuilt.opening.x, commitX(targetPqRoot, targetSalt));
    assert.notEqual(rebuilt.opening.x, block.opening.x);
    assert.equal(
      commitC(n, targetSlots, rebuilt.opening.x),
      commitC(
        rebuilt.opening.slotHashes.length,
        rebuilt.opening.slotHashes,
        commitX(targetPqRoot, targetSalt),
      ),
    );

    // INIT_RESERVE block must always be refused by rebuildUpdateBlockTransport.
    const initReserveVec = loadCodec("codec-updateBlock.json").find(
      (v) => v.expected.status === "ok" && decodeUpdateBlock(exactSlice(v)).op === 4,
    );
    assert.ok(initReserveVec, "found valid INIT_RESERVE updateBlock vector");
    const initBlock = decodeUpdateBlock(exactSlice(initReserveVec));
    assert.throws(
      () => rebuildUpdateBlockTransport(initBlock, { n, slotHashes: targetSlots, pqRoot: pqRoot(0, [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD]), salt: targetSalt }),
      CodecError,
    );
  });
});

describe("core upgrade envelope", () => {
  it("encodes the activation head before the exact opening and pair", () => {
    const vector = loadCodec("codec-operation-2.json").find((v) =>
      v.expected.status === "ok" && v.expected.selector === "SEL_PQ_SPEND" && !v.id.includes("/mut/"),
    );
    assert.ok(vector);
    const { opening, pair } = decodePqSpendCalldata(vector.calldata);
    const envelope = {
      tag: 0,
      epoch: 0x01020304,
      expiry: 0x0506070809n,
      target: `0x${"ab".repeat(20)}`,
      codeHash: `0x${"cd".repeat(32)}`,
      opening,
      pair,
    } as const;
    const expected = concatBytes(
      hexToBytes(`0x0a80223800010203040506070809${"ab".repeat(20)}${"cd".repeat(32)}`),
      hexToBytes(vector.calldata).subarray(9, 15_919),
    );
    assert.equal(expected.length, 15_976);
    assert.deepEqual(encodeUpgradeCalldata(envelope), expected);
    assert.deepEqual(decodeUpgradeCalldata(expected), envelope);
    assert.throws(() => decodeUpgradeCalldata(expected.subarray(0, -1)), CodecError);
    assert.throws(() => decodeUpgradeCalldata(concatBytes(expected, Uint8Array.of(0))), CodecError);
    assert.throws(() => encodeUpgradeCalldata({ ...envelope, epoch: 2 ** 32 }), CodecError);
    assert.throws(() => encodeUpgradeCalldata({ ...envelope, expiry: 1n << 40n }), CodecError);
  });

  it("preserves opaque scheme payloads and rejects missing or unknown tags and empty payloads", () => {
    const envelope = { tag: 1, payload: "0xabcdef" } as const;
    assert.equal(bytesToHex(encodeUpgradeCalldata(envelope)), "0x0a80223801abcdef");
    assert.deepEqual(decodeUpgradeCalldata("0x0a80223801abcdef"), envelope);
    for (const data of ["0x0a802238", "0x0a80223802aa", "0x0a80223801", "0x0000000001aa"] as const) {
      assert.throws(() => decodeUpgradeCalldata(data), CodecError);
    }
    assert.throws(() => encodeUpgradeCalldata({ tag: 1, payload: "0x" }), CodecError);
  });
});
