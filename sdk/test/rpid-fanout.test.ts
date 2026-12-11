// SPDX-License-Identifier: MIT

import { sha256 } from "@noble/hashes/sha2";
import assert from "node:assert/strict";
import { describe, it, test } from "node:test";
import {
  KIND_P256_RAW, KIND_P256_WEBAUTHN, ZERO_ADDRESS,
  assertNoCorrelatedRpIds, auditPasskeyRpIds, normalizeRpId,
  concatBytes, hexToBytes, utf8ToBytes, decodePqCertificate, encodeMigraCalldata, migraDigest,
  parseRecoveryDescriptor, serializeRecoveryDescriptor, validateRecoveryDescriptor,
  type Ballot, type Hex, type PqChangeRecord, type RecoveryDescriptor,
  CodecError, CommitmentError, DEFAULT_PROTOCOL_VERSION, DESCRIPTOR_SCHEMA,
  InMemorySlhCounterStore, LocalSlhSigner, NonCanonicalManifestError, OP_INIT_RESERVE,
  OP_REMOVE, Secp256k1RawSigner, TESTNET_CANDIDATE_K1_MANIFEST, ZERO_WORD,
  birthDigest, birthpqDigest, bytesToHex, commitX, computePqBirthCommitment, configBallot, create2Address, decodeConfigCalldata,
  decodeInitializeCalldata, decodePqCertCalldata, deploymentInitHash, encodeBirthSegment,
  encodePqBirthSegment, encodePqCertificate, encodeUpdateBlock, hashOpeningCommitment, pqRoot, pqcertDigest,
  pqreservekeyDigest, reserveConfigBallot, slhKeygen,
} from "../src/index.js";
import { type MultichainCopyStatus, planMultichainFanout } from "../src/recovery/fanout.js";
import { verifyEip4444Completeness } from "../src/recovery/backup.js";

const manifest = TESTNET_CANDIDATE_K1_MANIFEST;
const deployment = {
  deployer: manifest.deployer, implementation: manifest.addresses.I, entry: manifest.addresses.Entry,
  p256_soft: manifest.addresses.F, slh_verifier: manifest.addresses.V, checks: manifest.addresses.C,
  cold: manifest.addresses.R, init_hash: deploymentInitHash(manifest),
};
const anchored: MultichainCopyStatus = {
  chainId: 1n, anchored: true, updateNonce: 0, pqEpoch: 0, modePq: false, currentRoot: ZERO_WORD,
};

async function signedBirth() {
  const signers = [1, 2, 3, 4].map(tag => new Secp256k1RawSigner(new Uint8Array(32).fill(tag)));
  const slotHashes = signers.map(s => s.slotHash);
  const opening = { n: 4, slotHashes, pqEpoch: 0, keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], salt: ZERO_WORD };
  const commitment = hashOpeningCommitment(opening);
  const account = create2Address(commitment, deployment.init_hash);
  const curveProofs = await Promise.all(signers.map(async (s, i) => ({
    key: { kind: s.kind, key: s.key }, sig: await s.signDigest(birthDigest(account, commitment, i, s.slotHash)),
  })));
  const segment = { opening, curveProofs, pqProofs: [] };
  const descriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA, protocol_version: DEFAULT_PROTOCOL_VERSION, account, deployment,
    birth: { commitment, segment_bytes: bytesToHex(encodeBirthSegment(segment)), anchor: null },
    updates: [], pq_changes: [], snapshots: [],
  };
  return { signers, segment, descriptor };
}

test("unanchored copies initialize with the signed birth, anchored copies at birth are synced", async () => {
  const { descriptor, segment } = await signedBirth();
  const { targets } = planMultichainFanout(descriptor, [{ ...anchored, anchored: false }, { ...anchored, chainId: 2n }]);
  assert.equal(targets[0]!.actions.length, 1);
  const initialize = targets[0]!.actions[0]!;
  assert.equal(initialize.kind, "initialize");
  assert.equal(initialize.to, descriptor.account);
  assert.deepEqual(decodeInitializeCalldata(initialize.calldata).birth, segment);
  assert.equal(targets[1]!.status, "synced");
  assert.deepEqual(targets[1]!.actions, []);
});

test("fanout validates signatures and enforces a supplied deployment manifest before planning", async () => {
  const { descriptor, segment } = await signedBirth();
  const curveProofs = [...segment.curveProofs].reverse();
  const invalid = { ...descriptor, birth: {
    ...descriptor.birth, segment_bytes: bytesToHex(encodeBirthSegment({ ...segment, curveProofs })),
  } };
  assert.throws(() => planMultichainFanout(invalid, []), CommitmentError);
  assert.throws(() => planMultichainFanout(descriptor, [], { trustedManifest: manifest }), NonCanonicalManifestError);
  assert.doesNotThrow(() => planMultichainFanout(descriptor, [], { trustedManifest: manifest, allowNonCanonical: true }));
  assert.throws(() => planMultichainFanout(descriptor, [], { verifySignatures: false } as never), CodecError);
});

test("fanout replays INIT_RESERVE, an intervening certificate, REMOVE, then batches five certificates", async () => {
  const { descriptor, segment, signers } = await signedBirth();
  const { account } = descriptor;
  const [voter0, voter1] = [signers[0]!, signers[1]!] as const;
  const reserve = [0x51, 0x52].map(tag => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(tag)).sk, {
    counterStore: new InMemorySlhCounterStore(), deterministic: true,
  }));
  const ids = [reserve[0]!.keyId, reserve[1]!.keyId, ZERO_WORD, ZERO_WORD];
  const root = (epoch: number) => pqRoot(epoch, ids);
  const salt1 = bytesToHex(new Uint8Array(32).fill(0x31));
  const salt2 = bytesToHex(new Uint8Array(32).fill(0x32));
  const reserveBallot = reserveConfigBallot(account, 1, ZERO_WORD, 1, ids, salt1);
  const votes = async (ballot: Ballot) => ({
    sig0: await voter0.signVote(ballot, 0, voter0.slotHash),
    sig1: await voter1.signVote(ballot, 1, voter1.slotHash),
  });
  const voters = { n: 4, slotHashes: segment.opening.slotHashes, i0: 0, i1: 1,
    key0: segment.curveProofs[0]!.key, key1: segment.curveProofs[1]!.key };
  const install = bytesToHex(encodeUpdateBlock({
    op: OP_INIT_RESERVE, index: 0, pqRoot: ZERO_WORD, oldSalt: ZERO_WORD, newSalt: salt1,
    opening: { ...voters, x: commitX(ZERO_WORD, ZERO_WORD) }, ...await votes(reserveBallot),
    oldPqOpening: { pqEpoch: 0, keyIds: segment.opening.keyIds }, newKeyIds: ids,
    reserveProofs: await Promise.all(reserve.map((s, i) =>
      s.signPqLeg(i, pqreservekeyDigest(account, reserveBallot.digest, ZERO_WORD, root(1), i, s.keyId)))),
  }));
  const remove = bytesToHex(encodeUpdateBlock({
    op: OP_REMOVE, index: 3, pqRoot: root(2), oldSalt: salt1, newSalt: salt2,
    opening: { ...voters, x: commitX(root(2), salt1) },
    ...await votes(configBallot(account, 2, OP_REMOVE, 3, ZERO_WORD, salt2)),
  }));
  const changes: PqChangeRecord[] = [];
  for (let epoch = 2; epoch <= 7; epoch++) {
    const digest = pqcertDigest(account, root(epoch - 1), root(epoch));
    const cert = { opening: { pqEpoch: epoch - 1, keyIds: ids }, newKeyIds: ids, proofs: [],
      pair: { a: await reserve[0]!.signPqLeg(0, digest), b: await reserve[1]!.signPqLeg(1, digest) } };
    changes.push({ pq_epoch: epoch, after_update_nonce: epoch === 2 ? 1 : 2,
      key_ids: ids, certificate: bytesToHex(encodePqCertificate(cert)) });
  }
  const history: RecoveryDescriptor = {
    ...descriptor, pq_changes: changes, updates: [
      { update_nonce: 1, op: "INIT_RESERVE", block_bytes: install, published_on: [] },
      { update_nonce: 2, op: "REMOVE", block_bytes: remove, published_on: [] },
    ],
  };
  assert.deepEqual(verifyEip4444Completeness(history), {
    complete: true, missingUpdateNonces: [], missingPqEpochs: [], hasBirthSegment: true,
    headUpdateNonce: 2, headPqEpoch: 7, headPqRoot: root(7),
  });
  const incomplete = verifyEip4444Completeness({
    ...history, updates: history.updates.slice(1), pq_changes: changes.filter(c => c.pq_epoch !== 4),
  });
  assert.deepEqual(incomplete.missingUpdateNonces, [1]);
  assert.deepEqual(incomplete.missingPqEpochs, [1, 4]);
  const digest = migraDigest(account, root(2), ZERO_ADDRESS, ZERO_WORD, ZERO_WORD);
  const migration = {
    certificates: [decodePqCertificate(changes[0]!.certificate!)], opening: { pqEpoch: 2, keyIds: ids },
    module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
    pair: { a: await reserve[0]!.signPqLeg(0, digest), b: await reserve[1]!.signPqLeg(1, digest) },
  };
  const migra = bytesToHex(encodeMigraCalldata(migration));
  const archived = parseRecoveryDescriptor(serializeRecoveryDescriptor({ ...history, migra }));
  assert.equal(archived.migra, migra);
  assert.equal(validateRecoveryDescriptor(archived).pqRoot, root(7));
  const modified = encodeMigraCalldata({ ...migration, opening: { pqEpoch: 3, keyIds: ids } });
  assert.throws(() => validateRecoveryDescriptor({ ...archived, migra: bytesToHex(modified) }), CommitmentError);
  const { targets } = planMultichainFanout(history, [
    { ...anchored, anchored: false },
    { ...anchored, chainId: 2n, updateNonce: 2, pqEpoch: 2, currentRoot: root(2), modePq: true },
    { ...anchored, chainId: 3n, updateNonce: 2, pqEpoch: 7, currentRoot: root(7) },
    { ...anchored, chainId: 4n, updateNonce: 3 },
    { ...anchored, chainId: 5n, updateNonce: 2, pqEpoch: 8 },
    { ...anchored, chainId: 6n, updateNonce: 2, pqEpoch: 2, currentRoot: root(7) },
    { ...anchored, chainId: 7n, updateNonce: 2, pqEpoch: 1, currentRoot: root(1) },
    { ...anchored, chainId: 8n, updateNonce: 1, pqEpoch: 1, currentRoot: root(1), modePq: true },
    { ...anchored, chainId: 9n, modePq: true },
    { ...anchored, chainId: 10n, anchored: false, updateNonce: 2 },
    { ...anchored, chainId: 11n, updateNonce: 2, pqEpoch: 5, currentRoot: root(5) },
    { ...anchored, chainId: 12n, updateNonce: 1, pqEpoch: 7, currentRoot: root(7) },
    { ...anchored, chainId: 13n, updateNonce: 0, pqEpoch: 1, currentRoot: root(1) },
    { ...anchored, chainId: 14n, updateNonce: 1, pqEpoch: 7, currentRoot: root(7), modePq: true },
  ]);
  const classical = targets[0]!.actions;
  assert.deepEqual(classical.map(a => a.kind), ["initialize", "config", "pq_cert", "config", "pq_cert", "pq_cert"]);
  assert.equal(bytesToHex(encodeUpdateBlock(decodeConfigCalldata(classical[1]!.calldata).block)), install);
  assert.equal(bytesToHex(encodeUpdateBlock(decodeConfigCalldata(classical[3]!.calldata).block)), remove);
  for (const [actionIndex, epochs, n, salt] of [[2, [1], 4, salt1], [4, [2,3,4,5], 3, salt2], [5, [6], 3, salt2]] as const) {
    const batch = decodePqCertCalldata(classical[actionIndex]!.calldata, false);
    assert.ok(!batch.modePq);
    assert.deepEqual(batch.certificates.map(c => c.opening.pqEpoch), epochs);
    for (const { opening } of batch.certificates) {
      assert.equal(opening.n, n);
      assert.equal(opening.salt, salt);
      assert.deepEqual(opening.slotHashes, voters.slotHashes.slice(0, n));
    }
  }
  assert.deepEqual(targets[1]!.actions.map(a => a.kind), ["pq_cert", "pq_cert"]);
  const pqBytes = targets[1]!.actions.flatMap(a => {
    const batch = decodePqCertCalldata(a.calldata, true);
    assert.ok(batch.modePq);
    return batch.certificates.map(c => bytesToHex(encodePqCertificate(c)));
  });
  assert.deepEqual(pqBytes, changes.slice(1).map(c => c.certificate));
  assert.equal(targets[2]!.status, "synced");
  assert.deepEqual(targets[2]!.actions, []);
  for (const plan of [targets[3]!, targets[4]!, targets[5]!, targets[8]!, targets[9]!, targets[12]!]) {
    assert.equal(plan.status, "diverged");
    assert.ok(plan.reason);
    assert.deepEqual(plan.actions, []);
  }
  // The target removed its fourth slot before receiving the first certificate.
  const earlyUpdate = targets[6]!.actions;
  assert.deepEqual(earlyUpdate.map(a => a.kind), ["pq_cert", "pq_cert"]);
  const firstBatch = decodePqCertCalldata(earlyUpdate[0]!.calldata, false);
  assert.ok(!firstBatch.modePq);
  assert.equal(firstBatch.certificates[0]!.opening.n, 3);
  assert.equal(firstBatch.certificates[0]!.opening.salt, salt2);
  // A migrated copy only advances its reserve, retaining its earlier update nonce.
  assert.deepEqual(targets[7]!.actions.map(a => a.kind), ["pq_cert", "pq_cert"]);
  assert.equal(targets[13]!.status, "synced");
  // This copy received every certificate before the final curve update.
  assert.deepEqual(targets[11]!.actions.map(a => a.kind), ["config"]);
  const rebuilt = decodeConfigCalldata(targets[11]!.actions[0]!.calldata).block;
  assert.equal(rebuilt.pqRoot, root(7));
  assert.deepEqual(rebuilt.sig0, decodeConfigCalldata(classical[3]!.calldata).block.sig0);
  assert.deepEqual(targets[10]!.actions.map(a => a.kind), ["pq_cert"]);
  assert.deepEqual(decodePqCertCalldata(targets[10]!.actions[0]!.calldata, false).certificates.map(c => c.opening.pqEpoch), [5, 6]);
});

async function signedNativePqHistory() {
  const reserve = [0x61, 0x62].map(tag => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(tag)).sk, {
    counterStore: new InMemorySlhCounterStore(), deterministic: true,
  }));
  const ids = [reserve[0]!.keyId, reserve[1]!.keyId, ZERO_WORD, ZERO_WORD];
  const opening = { n: 0 as const, slotHashes: [] as Hex[], pqEpoch: 1, keyIds: ids, salt: ZERO_WORD,
    initialModule: ZERO_ADDRESS, initialModuleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };
  const commitment = computePqBirthCommitment(opening);
  const account = create2Address(commitment, deployment.init_hash);
  const pqProofs = await Promise.all(reserve.map((s, i) => s.signPqLeg(i, birthpqDigest(account, commitment, i, s.keyId))));
  const birth = encodePqBirthSegment({ opening, curveProofs: [], pqProofs });
  const digest = pqcertDigest(account, pqRoot(1, ids), pqRoot(2, ids));
  const certificate = { opening: { pqEpoch: 1, keyIds: ids }, newKeyIds: ids, proofs: [],
    pair: { a: await reserve[0]!.signPqLeg(0, digest), b: await reserve[1]!.signPqLeg(1, digest) } };
  const descriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA, protocol_version: DEFAULT_PROTOCOL_VERSION, account, deployment,
    birth: { commitment, segment_bytes: bytesToHex(birth), anchor: null },
    updates: [], snapshots: [],
    pq_changes: [{ pq_epoch: 2, after_update_nonce: 0, key_ids: ids, certificate: bytesToHex(encodePqCertificate(certificate)) }],
  };
  return { descriptor, certificate, birthRoot: pqRoot(1, ids) };
}

test("an unanchored native PQ copy initializes and replays pending certificates in PQ mode", async () => {
  const { descriptor, certificate } = await signedNativePqHistory();
  const { targets } = planMultichainFanout(descriptor, [{ ...anchored, anchored: false }]);
  const plan = targets[0]!;
  assert.equal(plan.status, "catch_up");
  assert.deepEqual(plan.actions.map(a => a.kind), ["initialize", "pq_cert"]);
  const initialized = decodeInitializeCalldata(plan.actions[0]!.calldata).birth;
  assert.equal(initialized.opening.n, 0);
  assert.ok("initialModule" in initialized.opening);
  const batch = decodePqCertCalldata(plan.actions[1]!.calldata, true);
  assert.ok(batch.modePq);
  assert.deepEqual(batch.certificates.map(c => bytesToHex(encodePqCertificate(c))), [bytesToHex(encodePqCertificate(certificate))]);
});

test("an anchored classical-mode target is divergent for a native PQ descriptor", async () => {
  const { descriptor, birthRoot } = await signedNativePqHistory();
  const copy = { ...anchored, updateNonce: 0, pqEpoch: 1, currentRoot: birthRoot };
  const { targets } = planMultichainFanout(descriptor, [
    { ...copy, modePq: false },
    { ...copy, chainId: 2n, modePq: true },
  ]);
  assert.equal(targets[0]!.status, "diverged");
  assert.ok(targets[0]!.status === "diverged" && targets[0]!.reason.includes("native PQ"));
  assert.deepEqual(targets[0]!.actions, []);
  assert.equal(targets[1]!.status, "catch_up");
  assert.deepEqual(targets[1]!.actions.map(a => a.kind), ["pq_cert"]);
});

describe("passkey relying-party correlation", () => {
  const hash = bytesToHex(sha256(utf8ToBytes("wallet.example")));
  const evidence = concatBytes(hexToBytes(hash), new Uint8Array(5));
  const kind = KIND_P256_WEBAUTHN;

  it("normalizes DNS case and one absolute-name suffix", () => {
    assert.equal(normalizeRpId("WALLET.Example."), "wallet.example");
    assert.equal(normalizeRpId("localhost"), "localhost");
    assert.equal(normalizeRpId("xn--bcher-kva.example"), "xn--bcher-kva.example");
    for (const invalid of ["", ".", "a..", ".a", "a..b", " a", "a ", "a\n", "https://a",
      "a.example:443", "a/path", "a?b", "a#b", "*.example", "a@b", "a_b", "-a", "a-",
      "K.example", "a".repeat(64), Array(5).fill("a".repeat(63)).join("."),
      "127.0.0.1", "10.0.0.1.", "example.123"]) {
      assert.throws(() => normalizeRpId(invalid), CodecError);
    }
  });

  it("matches normalized names with raw authenticator hashes across distinct slots", () => {
    const slots = [
      { index: 2, kind, authenticatorData: bytesToHex(evidence) },
      { index: 0, kind, rpId: "Wallet.EXAMPLE.", authenticatorData: evidence },
      { index: 1, kind, rpId: "another.example" },
    ];
    const audit = auditPasskeyRpIds(slots);
    assert.equal(audit.ok, false);
    assert.deepEqual(audit.correlatedGroups, [{ rpIdHash: hash, rpId: "wallet.example", slotIndices: [0, 2] }]);
    assert.equal(audit.slotHashes.find(slot => slot.index === 2)?.rpIdHash, hash);
    assert.throws(() => assertNoCorrelatedRpIds(slots), /\[0, 2\]/);
    assert.throws(() => assertNoCorrelatedRpIds([
      { index: 0, kind, authenticatorData: evidence }, { index: 1, kind, authenticatorData: evidence },
    ]), CommitmentError);
    assert.throws(() => assertNoCorrelatedRpIds([
      { index: 0, kind, rpId: "wallet.example" }, { index: 1, kind, rpId: "Wallet.Example." },
    ]), CommitmentError);
  });

  it("accepts independent names and counts repeated evidence for one slot once", () => {
    const slots = [
      { index: 0, kind, rpId: "wallet.example" }, { index: 0, kind, authenticatorData: evidence },
      { index: 1, kind, rpId: "second.example" }, { index: 2, kind: KIND_P256_RAW },
    ];
    assertNoCorrelatedRpIds(slots);
    assert.equal(auditPasskeyRpIds(slots).slotHashes.length, 2);
  });

  it("rejects short evidence and inconsistent commitments", () => {
    assert.throws(() => auditPasskeyRpIds([{ index: 0, kind, authenticatorData: evidence.slice(0, 36) }]), CodecError);
    const altered = evidence.slice();
    altered[0] = (altered[0] ?? 0) ^ 1;
    assert.throws(() => auditPasskeyRpIds([
      { index: 1, kind, rpId: "wallet.example", authenticatorData: altered },
    ]), CommitmentError);
    assert.throws(() => auditPasskeyRpIds([
      { index: 1, kind, rpId: "wallet.example" }, { index: 1, kind, authenticatorData: altered },
    ]), CommitmentError);
  });
});
