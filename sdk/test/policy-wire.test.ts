// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type Hex, type PqBirthSegment, type SetModuleBlock,
  NICK, OP_SET_MODULE, ZERO_ADDRESS, ZERO_WORD, EMPTY_CODE_HASH,
  KIND_SECP256K1_RAW, TOPIC_MIGRATED, TOPIC_MODULE_CHANGED, SEL_UPDATE_SPEND,
  birthCommitment, buildCurveOpening, buildEip712TypedData, bytesToHex, computePqBirthCommitment,
  configDigest, curveKeySlotHash, decodeBirthSegment, decodeConfigCalldata, decodeGlauxEntryCalldata,
  decodeInitializeCalldata, decodeMigratedLog, decodeMigraCalldata, decodeModuleChangedLog,
  decodePqSetModuleCalldata, decodeUpdateAndSpendCalldata, eip712StructHash,
  encodeConfigCalldata, encodeGlauxEntryCalldata, encodeInitializeCalldata, encodeMigraCalldata,
  encodePqBirthSegment, encodePqSetModuleCalldata, encodeUpdateAndSpendCalldata,
  keyId, migraDigest, moduleConfigBallot, moduleConfigSubject, pqmoduleDigest, predictPqBirthAddress,
  voteDigest, voterSigningHash, wrap,
} from "../src/index.js";

const bytes = (hex: Hex) => Buffer.from(hex.slice(2), "hex");
const hash = (...parts: Uint8Array[]) => bytesToHex(keccak_256(Buffer.concat(parts)));
const uint = (n: number) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
const address = (byte: number) => bytesToHex(Buffer.alloc(20, byte));
const word = (byte: number) => bytesToHex(Buffer.alloc(32, byte));
const triple = { module: address(9), moduleCodeHash: word(6), initPolicyHash: word(3) };
const revoked = { module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };
const packed = (fields: typeof triple) => Buffer.concat([bytes(fields.module), bytes(fields.moduleCodeHash), bytes(fields.initPolicyHash)]);
const slot = (address: Hex) => ({ kind: KIND_SECP256K1_RAW, key: address } as const);
const slots = [slot(address(1)), slot(address(2)), slot(address(3))] as const;
const sig = { kind: KIND_SECP256K1_RAW, r: word(4), s: word(5) } as const;
const opening = buildCurveOpening({ n: 3, slotHashes: slots.map(s => curveKeySlotHash(s)), salt: ZERO_WORD, pqRoot: ZERO_WORD },
  0, slots[0], 1, slots[1]);
const block: SetModuleBlock = { opening, sig0: sig, sig1: sig, op: OP_SET_MODULE, index: 0,
  oldSalt: ZERO_WORD, newSalt: word(2), pqRoot: ZERO_WORD, ...triple };

function nativeBirth(positions: number[]): PqBirthSegment {
  const pqProofs = positions.map(index => ({
    index, pk: word(index + 1), sig: bytesToHex(Buffer.alloc(7856, index + 10)),
  }));
  const keyIds = Array<Hex>(4).fill(ZERO_WORD);
  for (const proof of pqProofs) keyIds[proof.index] = keyId(proof.pk);
  return { opening: { n: 0, slotHashes: [], pqEpoch: 1, keyIds, salt: ZERO_WORD,
    initialModule: triple.module, initialModuleCodeHash: triple.moduleCodeHash, initPolicyHash: triple.initPolicyHash },
    curveProofs: [], pqProofs };
}

test("native PQ births have canonical offsets, proof order, commitment and CREATE2 address", () => {
  for (const [positions, length] of [[[0, 3], 16027], [[0, 2, 3], 23916], [[0, 1, 2, 3], 31805]] as const) {
    const birth = nativeBirth([...positions]);
    const raw = encodePqBirthSegment(birth);
    const ids = birth.opening.keyIds.map(bytes);
    const root = hash(Buffer.from([0x12, 0, 0, 0, 1]), ...ids);
    const x = hash(Buffer.from([0x11]), bytes(root), bytes(ZERO_WORD));
    const preimage = Buffer.concat([Buffer.from([0x10, 0]), packed(triple), bytes(x)]);
    assert.equal(preimage.length, 118);
    const c = hash(preimage);
    assert.equal(computePqBirthCommitment(birth.opening), c);
    assert.equal(birthCommitment(birth), c);
    assert.equal(predictPqBirthAddress(birth.opening, word(1)),
      "0x" + hash(Buffer.from([255]), bytes(NICK), bytes(c), bytes(word(1))).slice(-40));
    assert.equal(raw.length, length);
    const expected = Buffer.concat([Buffer.from([0, 0, 0, 0, 1]), ...ids, bytes(ZERO_WORD), packed(triple),
      ...birth.pqProofs.flatMap(p => [Buffer.from([p.index]), bytes(p.pk), bytes(p.sig)])]);
    assert.deepEqual(Buffer.from(raw), expected);
    assert.deepEqual(decodeBirthSegment(raw), birth);
    assert.deepEqual(decodeInitializeCalldata(encodeInitializeCalldata({ birth })).birth, birth);
    assert.deepEqual(decodeGlauxEntryCalldata(encodeGlauxEntryCalldata({ c, birth, accountCallData: "0xfe" })).birth, birth);
    assert.throws(() => decodeBirthSegment(raw.subarray(0, -1)));
    assert.throws(() => decodeBirthSegment(Buffer.concat([raw, Buffer.alloc(1)])));
  }
});

test("native PQ wire rejects mismatched fingerprints, header fields, sparse proof indices and invalid module pins", () => {
  const birth = nativeBirth([0, 3]);
  const raw = encodePqBirthSegment(birth);
  for (const offset of [4, 5, 133, 249, 250, 249 + 7889]) {
    const altered = raw.slice();
    altered[offset] = altered[offset]! ^ 1;
    assert.throws(() => decodeBirthSegment(altered), `byte ${offset}`);
  }
  for (const positions of [[], [3], [3, 0]]) assert.throws(() => encodePqBirthSegment(nativeBirth(positions)));
  const duplicate = raw.slice();
  duplicate.set(raw.subarray(5, 37), 101);
  assert.throws(() => decodeBirthSegment(duplicate));
  for (const bad of [{ ...triple, module: ZERO_ADDRESS }, { ...revoked, initPolicyHash: word(1) },
    { ...triple, moduleCodeHash: ZERO_WORD }, { ...triple, moduleCodeHash: EMPTY_CODE_HASH }]) {
    const changed = raw.slice();
    changed.set(packed(bad), 165);
    assert.throws(() => decodeBirthSegment(changed));
  }
});

test("SET_MODULE carries precisely the packed module triple and is restricted to standalone config", () => {
  for (const fields of [triple, revoked]) {
    const encoded = encodeConfigCalldata({ block: { ...block, ...fields } });
    assert.deepEqual(Buffer.from(encoded.subarray(-84)), packed(fields));
    assert.deepEqual(decodeConfigCalldata(encoded).block, { ...block, ...fields });
    assert.equal(moduleConfigSubject(fields), hash(packed(fields)));
    assert.throws(() => decodeConfigCalldata(encoded.subarray(0, -1)));
    const header = encoded.length - 84 - 98;
    assert.deepEqual([...encoded.slice(header, header + 2)], [5, 0]);
    const wrongIndex = encoded.slice();
    wrongIndex[header + 1] = 1;
    assert.throws(() => decodeConfigCalldata(wrongIndex));
  }
  const ordinary = { ...opening };
  const spend = { opening: ordinary, sig0: sig, sig1: sig, validUntil: 5n,
    calls: [{ to: address(3), value: 0n, minCallGas: 1000, data: "0x" as Hex }] };
  const remove = { opening, sig0: sig, sig1: sig, index: 3, op: 3 as const, oldSalt: ZERO_WORD, newSalt: word(1), pqRoot: ZERO_WORD };
  const valid = encodeUpdateAndSpendCalldata({ blocks: [remove], spend });
  const first = encodeConfigCalldata({ block: remove }).subarray(4);
  const second = encodeConfigCalldata({ block }).subarray(4);
  for (const list of [[first, second], [second, first]]) {
    assert.throws(() => decodeUpdateAndSpendCalldata(Buffer.concat([bytes(SEL_UPDATE_SPEND), Buffer.from([2]),
      ...list, valid.subarray(5 + first.length)])), /SET_MODULE/);
  }
  assert.throws(() => encodeUpdateAndSpendCalldata({ blocks: [remove, block], spend }), /SET_MODULE/);
});

test("module config voters bind the full readable EIP-712 struct and the classical subject", () => {
  const message = { updateNonce: 0xabcd, ...triple, newSalt: word(8), voterIndex: 2, voterSlotHash: word(7) };
  const request = { primaryType: "GlauxModuleConfigVote", message } as const;
  const type = "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)";
  const struct = hash(bytes(hash(Buffer.from(type))), uint(message.updateNonce), Buffer.alloc(12), bytes(triple.module),
    bytes(triple.moduleCodeHash), bytes(triple.initPolicyHash), bytes(message.newSalt), uint(2), bytes(message.voterSlotHash));
  assert.equal(eip712StructHash(request), struct);
  const payload = buildEip712TypedData(address(1), request);
  assert.equal(payload.message.module, triple.module);
  const ballot = moduleConfigBallot(address(1), message.updateNonce, triple, message.newSalt);
  const domain = hash(bytes(hash(Buffer.from("EIP712Domain(string name,string version,address verifyingContract)"))),
    bytes(hash(Buffer.from("Glaux"))), bytes(hash(Buffer.from("1"))), Buffer.alloc(12), bytes(address(1)));
  assert.equal(voterSigningHash(ballot, 4, 2, message.voterSlotHash), hash(Buffer.from([25, 1]), bytes(domain), bytes(struct)));
  const operation = configDigest(address(1), message.updateNonce, 5, 0, hash(packed(triple)), message.newSalt);
  for (const kind of [1, 2, 3]) assert.equal(voterSigningHash(ballot, kind, 2, message.voterSlotHash),
    voteDigest(address(1), operation, 2, message.voterSlotHash));
});

test("both PQ module operations put the policy word directly before the pair and sign it", () => {
  const birth = nativeBirth([0, 1]);
  const pq = { pqEpoch: 1, keyIds: birth.opening.keyIds };
  const pair = { a: birth.pqProofs[0]!, b: birth.pqProofs[1]! };
  const change = { opening: pq, pair, ...triple };
  const migra = encodeMigraCalldata({ ...change, certificates: [] });
  const set = encodePqSetModuleCalldata(change);
  for (const [wire, offset] of [[migra, 137], [set, 136]] as const) {
    assert.deepEqual(Buffer.from(wire.subarray(offset, offset + 84)), packed(triple));
    assert.equal(wire.length, offset + 84 + 15778);
    const legacy = Buffer.concat([wire.subarray(0, offset + 52), wire.subarray(offset + 84)]);
    assert.throws(() => wire === migra ? decodeMigraCalldata(legacy) : decodePqSetModuleCalldata(legacy));
  }
  assert.deepEqual(decodeMigraCalldata(migra), { ...change, certificates: [] });
  assert.deepEqual(decodePqSetModuleCalldata(set), change);
  const root = word(4);
  const account = address(1);
  const suffix = [Buffer.alloc(12), bytes(triple.module), bytes(triple.moduleCodeHash), bytes(triple.initPolicyHash)];
  assert.equal(migraDigest(account, root, triple.module, triple.moduleCodeHash, triple.initPolicyHash), wrap(account,
    hash(bytes(hash(Buffer.from("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"))),
      bytes(root), ...suffix)));
  assert.equal(pqmoduleDigest(account, root, 5, triple.module, triple.moduleCodeHash, triple.initPolicyHash), wrap(account,
    hash(bytes(hash(Buffer.from("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"))),
      bytes(root), uint(5), ...suffix)));
});

test("recovery decodes module events with exact arity, address padding and epoch width", () => {
  const data = Buffer.concat([Buffer.alloc(12), packed(triple)]);
  const pos = { blockNumber: 8n, txHash: word(9), logIndex: 2 };
  const migrated = { ...pos, address: address(1), topics: [TOPIC_MIGRATED], data: bytesToHex(data) };
  assert.deepEqual(decodeMigratedLog(migrated), { ...pos, ...triple });
  assert.throws(() => decodeMigratedLog({ ...migrated, data: bytesToHex(data.subarray(0, 64)) }));
  const changed = { ...migrated, topics: [TOPIC_MODULE_CHANGED], data: bytesToHex(Buffer.concat([uint(4), data])) };
  assert.deepEqual(decodeModuleChangedLog(changed), { ...pos, moduleEpoch: 4, ...triple });
  assert.throws(() => decodeModuleChangedLog({ ...changed, data: bytesToHex(Buffer.concat([uint(2 ** 32), data])) }));
  assert.throws(() => decodeModuleChangedLog(migrated));
});
