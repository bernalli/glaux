// SPDX-License-Identifier: MIT

/**
 * Unit and cross-language parity tests for `sdk/src/recovery/descriptor.ts` (`glaux.recovery-descriptor.v1`).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BirthSegment,
  type CurveKey,
  type CurveSigner,
  type Hex,
  type Hex32,
  type PqCertificate,
  type PqSig,
  CodecError,
  CommitmentError,
  EMPTY_CODE_HASH,
  EquivocationError,
  InMemorySlhCounterStore,
  KIND_SECP256K1_EIP712,
  LocalSlhSigner,
  NICK,
  OP_ADD,
  OP_INIT_RESERVE,
  OP_REMOVE,
  OP_REPLACE,
  P256RawSigner,
  Secp256k1Eip712Signer,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  WebAuthnP256Signer,
  ZERO_ADDRESS,
  ZERO_WORD,
  birthDigest,
  birthStructHash,
  birthpqDigest,
  bytesToHex,
  commitC,
  commitX,
  configBallot,
  configDigest,
  configStructHash,
  create2Address,
  decodePqCertificate,
  deploymentInitHash,
  encodeBirthSegment,
  encodeMigraCalldata,
  encodePqCertificate,
  encodeUpdateBlock,
  hashOpeningCommitment,
  hexToBytes,
  initHash,
  keyId,
  loadDeploymentManifest,
  migraDigest,
  pqRoot,
  pqcertDigest,
  pqcertkeyDigest,
  pqreservekeyDigest,
  proofSigningHash,
  reserveConfigBallot,
  slhKeygen,
  voterSigningHash,
  wrap,
} from "../src/index.js";
import {
  type DeploymentRef,
  type PqChangeRecord,
  type RecoveryDescriptor,
  type UpdateRecord,
  DEFAULT_PROTOCOL_VERSION,
  DESCRIPTOR_SCHEMA,
  mergeRecoveryDescriptors,
  parseChangeCertificate,
  parseRecoveryDescriptor,
  serializeRecoveryDescriptor,
  validateDeployment,
  validateRecoveryDescriptor,
} from "../src/recovery/descriptor.js";

import { PQ_PAIR_HEX_LENGTH } from "./fixtures/module-wire.js";

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");

function findPython(): string {
  const fromEnv = process.env.GLAUX_PYTHON;
  if (fromEnv && existsSync(fromEnv)) {
    return path.resolve(fromEnv);
  }
  const venv = path.join(REPO_ROOT, ".venv", "bin", "python");
  if (existsSync(venv)) {
    return venv;
  }
  return "python3";
}

function runPythonDescriptor(jsonText: string, mode: "roundtrip" | "validated-roundtrip" | "validate"): { status: number; stdout: string; stderr: string } {
  const py = findPython();
  const script =
    mode !== "validate"
      ? [
          "import sys",
          "from scripts.recovery import descriptor as rd",
          "parsed = rd.load_descriptor_json(sys.stdin.read())",
          ...(mode === "validated-roundtrip" ? ["rd.validate_descriptor(parsed)"] : []),
          "sys.stdout.write(rd.dump_descriptor_json(parsed))",
        ].join("\n")
      : [
          "import json, sys",
          "from scripts.recovery import descriptor as rd",
          "parsed = rd.load_descriptor_json(sys.stdin.read())",
          "state = rd.validate_descriptor(parsed)",
          "print(json.dumps({'update_nonce': state.update_nonce, 'pq_epoch': state.pq_epoch, 'commitment': '0x' + state.commitment.hex()}))",
        ].join("\n");
  const res = spawnSync(py, ["-c", script], {
    cwd: REPO_ROOT,
    input: jsonText,
    encoding: "utf8",
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic keys, deployment reference, and full signed history builders.
// ---------------------------------------------------------------------------------------------------------------

function seed(tag: number): Uint8Array {
  return new Uint8Array(32).fill(tag);
}

function slhSeed48(tag: number): Uint8Array {
  return new Uint8Array(48).fill(tag);
}

const TRUSTED_MANIFEST = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });

function manifestDeployment(): DeploymentRef {
  return {
    deployer: TRUSTED_MANIFEST.nick_dag.deployer,
    implementation: TRUSTED_MANIFEST.addresses.I,
    entry: TRUSTED_MANIFEST.addresses.Entry,
    p256_soft: TRUSTED_MANIFEST.addresses.F,
    slh_verifier: TRUSTED_MANIFEST.addresses.V,
    checks: TRUSTED_MANIFEST.addresses.C,
    cold: TRUSTED_MANIFEST.addresses.R,
    init_hash: deploymentInitHash(TRUSTED_MANIFEST),
  };
}

async function signSeatVote(
  ballot: ReturnType<typeof configBallot> | ReturnType<typeof reserveConfigBallot>,
  signer: CurveSigner,
  voterIndex: number,
  updateNonce: number,
  op: number,
  blockIndex: number,
  subject: Hex32,
  newSalt: Hex32,
  newKeyIds?: readonly [Hex32, Hex32, Hex32, Hex32],
  newPqEpoch?: number,
  oldPqRoot?: Hex32,
) {
  if (signer.kind === KIND_SECP256K1_EIP712) {
    if (op === OP_INIT_RESERVE) {
      return await signer.signVote(ballot, voterIndex, signer.slotHash, {
        primaryType: "GlauxReserveConfigVote",
        message: {
          updateNonce,
          oldPqRoot: oldPqRoot ?? ZERO_WORD,
          newPqEpoch: newPqEpoch ?? 0,
          newKeyIds: [...(newKeyIds ?? [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD])],
          newSalt,
          voterIndex,
          voterSlotHash: signer.slotHash,
        },
      });
    }
    return await signer.signVote(ballot, voterIndex, signer.slotHash, {
      primaryType: "GlauxConfigVote",
      message: {
        updateNonce,
        op,
        index: blockIndex,
        subject,
        newSalt,
        voterIndex,
        voterSlotHash: signer.slotHash,
      },
    });
  }
  return await signer.signDigest(voterSigningHash(ballot, signer.kind, voterIndex, signer.slotHash));
}

interface BuiltHistory {
  readonly deployment: DeploymentRef;
  readonly account: Address;
  readonly classicalDescriptor: RecoveryDescriptor;
  readonly pqReserveDescriptor: RecoveryDescriptor;
  readonly migration: Hex;
  readonly legacyMigration: Hex;
  readonly replaceRewrittenBlock: Hex;
  /** The certificate of `pqReserveDescriptor.pq_changes[0]`, decoded. */
  readonly certificate: PqCertificate;
}

async function buildSignedHistories(): Promise<BuiltHistory> {
  const deployment = manifestDeployment();
  const s0 = new P256RawSigner(seed(1));
  const s1 = new WebAuthnP256Signer(seed(2));
  const s2 = new Secp256k1RawSigner(seed(3));
  const s3 = new Secp256k1Eip712Signer(seed(4));
  const candRep = new Secp256k1RawSigner(seed(5));
  const candAdd = new P256RawSigner(seed(6));

  const slots3 = [s0.slotHash, s1.slotHash, s2.slotHash] as const;
  const zeroKeys: readonly [Hex32, Hex32, Hex32, Hex32] = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD];
  const birthOpening = {
    n: 3,
    slotHashes: slots3,
    pqEpoch: 0,
    keyIds: zeroKeys,
    salt: ZERO_WORD,
  };
  const c0 = hashOpeningCommitment(birthOpening);
  const account = create2Address(c0, deployment.init_hash);
  const birthSigners = [s0, s1, s2] as const;
  const birthProofs = await Promise.all(
    birthSigners.map(async (signer, index) => ({
      key: { kind: signer.kind, key: signer.key } satisfies CurveKey,
      sig: await signer.signDigest(birthDigest(account, c0, index, signer.slotHash)),
    })),
  );
  const birthSegment: BirthSegment = {
    opening: birthOpening,
    curveProofs: birthProofs,
    pqProofs: [],
  };
  const birthBytes = bytesToHex(encodeBirthSegment(birthSegment));

  // Update 1: REPLACE slot 0 with candRep, salt1 = 0x11..11
  const salt1 = bytesToHex(seed(0x11));
  const candRepSubject = candRep.slotHash;
  const ballot1 = configBallot(account, 1, OP_REPLACE, 0, candRepSubject, salt1);
  const open0 = {
    n: 3,
    i0: 1,
    i1: 2,
    key0: { kind: s1.kind, key: s1.key },
    key1: { kind: s2.kind, key: s2.key },
    slotHashes: slots3,
    x: commitX(ZERO_WORD, ZERO_WORD),
  };
  const upd1Bytes = bytesToHex(
    encodeUpdateBlock({
      op: OP_REPLACE,
      index: 0,
      pqRoot: ZERO_WORD,
      oldSalt: ZERO_WORD,
      newSalt: salt1,
      opening: open0,
      sig0: await signSeatVote(ballot1, s1, 1, 1, OP_REPLACE, 0, candRepSubject, salt1),
      sig1: await signSeatVote(ballot1, s2, 2, 1, OP_REPLACE, 0, candRepSubject, salt1),
      newKey: { kind: candRep.kind, key: candRep.key },
      newSig: await candRep.signDigest(
        proofSigningHash(account, candRep.kind, configStructHash(1, OP_REPLACE, 0, candRepSubject, salt1)),
      ),
    }),
  );

  // Build transport-rewritten copy of Update 1 (different opening slot hashes/x, different pqRoot, different oldSalt,
  // same signed votes and core — simulates delivery on a network at a different intermediate reserve/salt).
  const altSlots = [s0.slotHash, s1.slotHash, s2.slotHash, s3.slotHash] as const;
  const altPqRoot = bytesToHex(seed(0x77));
  const altOldSalt = bytesToHex(seed(0x88));
  const upd1Rewritten = bytesToHex(
    encodeUpdateBlock({
      op: OP_REPLACE,
      index: 0,
      pqRoot: altPqRoot,
      oldSalt: altOldSalt,
      newSalt: salt1,
      opening: {
        n: 4,
        i0: 1,
        i1: 2,
        key0: { kind: s1.kind, key: s1.key },
        key1: { kind: s2.kind, key: s2.key },
        slotHashes: altSlots,
        x: commitX(altPqRoot, altOldSalt),
      },
      sig0: await signSeatVote(ballot1, s1, 1, 1, OP_REPLACE, 0, candRepSubject, salt1),
      sig1: await signSeatVote(ballot1, s2, 2, 1, OP_REPLACE, 0, candRepSubject, salt1),
      newKey: { kind: candRep.kind, key: candRep.key },
      newSig: await candRep.signDigest(
        proofSigningHash(account, candRep.kind, configStructHash(1, OP_REPLACE, 0, candRepSubject, salt1)),
      ),
    }),
  );

  // State after update 1: [candRep, s1, s2], salt1
  const slotsAfter1 = [candRep.slotHash, s1.slotHash, s2.slotHash] as const;
  const c1 = commitC(3, slotsAfter1, commitX(ZERO_WORD, salt1));

  // Update 2: ADD slot 3 (candAdd), salt2 = 0x22..22
  const salt2 = bytesToHex(seed(0x22));
  const ballot2 = configBallot(account, 2, OP_ADD, 3, candAdd.slotHash, salt2);
  const open1 = {
    n: 3,
    i0: 0,
    i1: 2,
    key0: { kind: candRep.kind, key: candRep.key },
    key1: { kind: s2.kind, key: s2.key },
    slotHashes: slotsAfter1,
    x: commitX(ZERO_WORD, salt1),
  };
  const upd2Bytes = bytesToHex(
    encodeUpdateBlock({
      op: OP_ADD,
      index: 3,
      pqRoot: ZERO_WORD,
      oldSalt: salt1,
      newSalt: salt2,
      opening: open1,
      sig0: await signSeatVote(ballot2, candRep, 0, 2, OP_ADD, 3, candAdd.slotHash, salt2),
      sig1: await signSeatVote(ballot2, s2, 2, 2, OP_ADD, 3, candAdd.slotHash, salt2),
      newKey: { kind: candAdd.kind, key: candAdd.key },
      newSig: await candAdd.signDigest(
        proofSigningHash(account, candAdd.kind, configStructHash(2, OP_ADD, 3, candAdd.slotHash, salt2)),
      ),
    }),
  );

  const slotsAfter2 = [candRep.slotHash, s1.slotHash, s2.slotHash, candAdd.slotHash] as const;
  const c2 = commitC(4, slotsAfter2, commitX(ZERO_WORD, salt2));

  // Update 3: REMOVE slot 3, salt3 = 0x33..33
  const salt3 = bytesToHex(seed(0x33));
  const ballot3 = configBallot(account, 3, OP_REMOVE, 3, ZERO_WORD, salt3);
  const open2 = {
    n: 4,
    i0: 1,
    i1: 2,
    key0: { kind: s1.kind, key: s1.key },
    key1: { kind: s2.kind, key: s2.key },
    slotHashes: slotsAfter2,
    x: commitX(ZERO_WORD, salt2),
  };
  const upd3Bytes = bytesToHex(
    encodeUpdateBlock({
      op: OP_REMOVE,
      index: 3,
      pqRoot: ZERO_WORD,
      oldSalt: salt2,
      newSalt: salt3,
      opening: open2,
      sig0: await signSeatVote(ballot3, s1, 1, 3, OP_REMOVE, 3, ZERO_WORD, salt3),
      sig1: await signSeatVote(ballot3, s2, 2, 3, OP_REMOVE, 3, ZERO_WORD, salt3),
    }),
  );

  const c3 = commitC(3, slotsAfter1, commitX(ZERO_WORD, salt3));

  // Build big-int chain_id / block_number snapshot above MAX_SAFE_INTEGER to exercise precision retention.
  const hugeChainId = (1n << 80n) + 1234567890123456789n;
  const hugeBlockNumber = (1n << 62n) + 9999999999999n;
  const blockHash = bytesToHex(keccak_256(new Uint8Array([1, 2, 3, 4])));
  const txHash1 = bytesToHex(keccak_256(new Uint8Array([5, 6, 7])));

  const classicalDescriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA,
    protocol_version: DEFAULT_PROTOCOL_VERSION,
    account,
    deployment,
    birth: {
      commitment: c0,
      segment_bytes: birthBytes,
      anchor: { chain_id: 84532n, block_number: 100n, tx_hash: txHash1 },
    },
    updates: [
      {
        update_nonce: 1,
        op: "REPLACE",
        block_bytes: upd1Bytes,
        published_on: [{ chain_id: hugeChainId, block_number: hugeBlockNumber, tx_hash: txHash1 }],
      },
      { update_nonce: 2, op: "ADD", block_bytes: upd2Bytes, published_on: [] },
      { update_nonce: 3, op: "REMOVE", block_bytes: upd3Bytes, published_on: [] },
    ],
    pq_changes: [],
    snapshots: [
      {
        chain_id: hugeChainId,
        block_number: hugeBlockNumber + 5n,
        block_hash: blockHash,
        update_nonce: 3,
        pq_epoch: 0,
        commitment: c3,
        pq_root: ZERO_WORD,
        mode_pq: false,
      },
    ],
  };

  // Second descriptor: PQ birth (m=2) + INIT_RESERVE forbidden (already 2) OR empty birth -> INIT_RESERVE -> pqCert!
  const kp0 = slhKeygen(slhSeed48(0xa1));
  const kp1 = slhKeygen(slhSeed48(0xa2));
  const kp2 = slhKeygen(slhSeed48(0xa3));
  const slhStore = new InMemorySlhCounterStore();
  const pq0 = new LocalSlhSigner(kp0.sk, { counterStore: slhStore });
  const pq1 = new LocalSlhSigner(kp1.sk, { counterStore: slhStore });
  const pq2 = new LocalSlhSigner(kp2.sk, { counterStore: slhStore });

  // Build empty-reserve account and install kp0 + kp1 via INIT_RESERVE, then rotate kp2 via pq_changes!
  const saltInitRes = bytesToHex(seed(0x44));
  const newKeyIds: readonly [Hex32, Hex32, Hex32, Hex32] = [pq0.keyId, pq1.keyId, ZERO_WORD, ZERO_WORD];
  const newPqRoot = pqRoot(1, newKeyIds);
  const resBallot = reserveConfigBallot(account, 4, ZERO_WORD, 1, newKeyIds, saltInitRes);
  const resDigest = configDigest(account, 4, OP_INIT_RESERVE, 0, newPqRoot, saltInitRes);
  const open3 = {
    n: 3,
    i0: 0,
    i1: 1,
    key0: { kind: candRep.kind, key: candRep.key },
    key1: { kind: s1.kind, key: s1.key },
    slotHashes: slotsAfter1,
    x: commitX(ZERO_WORD, salt3),
  };
  const dPq0 = pqreservekeyDigest(account, resDigest, ZERO_WORD, newPqRoot, 0, pq0.keyId);
  const dPq1 = pqreservekeyDigest(account, resDigest, ZERO_WORD, newPqRoot, 1, pq1.keyId);
  const upd4InitRes = bytesToHex(
    encodeUpdateBlock({
      op: OP_INIT_RESERVE,
      index: 0,
      pqRoot: ZERO_WORD,
      oldSalt: salt3,
      newSalt: saltInitRes,
      opening: open3,
      sig0: await signSeatVote(resBallot, candRep, 0, 4, OP_INIT_RESERVE, 0, newPqRoot, saltInitRes, newKeyIds, 1, ZERO_WORD),
      sig1: await signSeatVote(resBallot, s1, 1, 4, OP_INIT_RESERVE, 0, newPqRoot, saltInitRes, newKeyIds, 1, ZERO_WORD),
      oldPqOpening: { pqEpoch: 0, keyIds: zeroKeys },
      newKeyIds,
      reserveProofs: [
        { index: 0, pk: pq0.pk, sig: await pq0.signDigest(dPq0) } satisfies PqSig,
        { index: 1, pk: pq1.pk, sig: await pq1.signDigest(dPq1) } satisfies PqSig,
      ],
    }),
  );

  // Also test PQ birth proof verification directly in a separate descriptor using birthpqDigest.
  const c4AfterInitRes = commitC(3, slotsAfter1, commitX(newPqRoot, saltInitRes));
  const certKeyIds: readonly [Hex32, Hex32, Hex32, Hex32] = [pq0.keyId, pq2.keyId, ZERO_WORD, ZERO_WORD];
  const pqRootCert2 = pqRoot(2, certKeyIds);
  const c5AfterCert = commitC(3, slotsAfter1, commitX(pqRootCert2, saltInitRes));

  // The certificate of the reserve change at pq_epoch=2: pq0 and pq1, the two keys of the reserve INIT_RESERVE
  // installed, sign GlauxPqCert(oldPqRoot, newPqRoot), and pq2, the key it adds at position 1, proves possession
  // with GlauxPqCertKey. It travels under the PqOpening of the reserve it opens, the form a descriptor records.
  const certDigest = pqcertDigest(account, newPqRoot, pqRootCert2);
  const certificate: PqCertificate = {
    opening: { pqEpoch: 1, keyIds: newKeyIds },
    newKeyIds: certKeyIds,
    pair: {
      a: { index: 0, pk: pq0.pk, sig: await pq0.signDigest(certDigest) },
      b: { index: 1, pk: pq1.pk, sig: await pq1.signDigest(certDigest) },
    },
    proofs: [
      {
        index: 1,
        pk: pq2.pk,
        sig: await pq2.signDigest(pqcertkeyDigest(account, newPqRoot, pqRootCert2, 1, pq2.keyId)),
      },
    ],
  };

  const migrationDigest = migraDigest(account, pqRootCert2, ZERO_ADDRESS, ZERO_WORD, ZERO_WORD);
  async function signedMigration(digest: Hex): Promise<Hex> {
    return bytesToHex(encodeMigraCalldata({
      certificates: [certificate],
      opening: { pqEpoch: 2, keyIds: certKeyIds },
      module: ZERO_ADDRESS,
      moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
      pair: {
        a: { index: 0, pk: pq0.pk, sig: await pq0.signDigest(digest) },
        b: { index: 1, pk: pq2.pk, sig: await pq2.signDigest(digest) },
      },
    }));
  }
  // Archived v0.5 migrations sign the three-field type and omit the 32-byte initial policy.
  const legacyType = keccak_256(Buffer.from("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)"));
  const legacyHash = keccak_256(Buffer.concat([legacyType, hexToBytes(pqRootCert2), Buffer.alloc(64)]));
  const legacy = await signedMigration(wrap(account, bytesToHex(legacyHash)));
  const pqReserveDescriptor: RecoveryDescriptor = {
    ...classicalDescriptor,
    updates: [
      ...classicalDescriptor.updates,
      { update_nonce: 4, op: "INIT_RESERVE", block_bytes: upd4InitRes, published_on: [] },
    ],
    pq_changes: [
      {
        after_update_nonce: 4,
        pq_epoch: 2,
        key_ids: certKeyIds,
        certificate: bytesToHex(encodePqCertificate(certificate)),
      },
    ],
    snapshots: [
      {
        chain_id: hugeChainId,
        block_number: hugeBlockNumber + 5n,
        block_hash: blockHash,
        update_nonce: 4,
        pq_epoch: 1,
        commitment: c4AfterInitRes,
        pq_root: newPqRoot,
        mode_pq: false,
      },
      {
        chain_id: 421614n,
        block_number: 555_555n,
        block_hash: bytesToHex(keccak_256(new Uint8Array([9, 9]))),
        update_nonce: 4,
        pq_epoch: 2,
        commitment: c5AfterCert,
        pq_root: pqRootCert2,
        mode_pq: false,
      },
    ],
  };

  return {
    deployment,
    account,
    classicalDescriptor,
    pqReserveDescriptor,
    migration: await signedMigration(migrationDigest),
    legacyMigration: `${legacy.slice(0, -PQ_PAIR_HEX_LENGTH - 64)}${legacy.slice(-PQ_PAIR_HEX_LENGTH)}` as Hex,
    replaceRewrittenBlock: upd1Rewritten,
    certificate,
  };
}

let cachedPromise: Promise<BuiltHistory> | undefined;
function getHistory(): Promise<BuiltHistory> {
  if (cachedPromise === undefined) {
    cachedPromise = buildSignedHistories();
  }
  return cachedPromise;
}

/** `change` without its certificate. */
function withoutCertificate(change: PqChangeRecord): PqChangeRecord {
  return { after_update_nonce: change.after_update_nonce, pq_epoch: change.pq_epoch, key_ids: change.key_ids };
}

/** `change` carrying `certificate`, encoded. */
function withCertificate(change: PqChangeRecord, certificate: PqCertificate): PqChangeRecord {
  return { ...withoutCertificate(change), certificate: bytesToHex(encodePqCertificate(certificate)) };
}

/** `descriptor` with `change` as its only reserve change. */
function withChange(descriptor: RecoveryDescriptor, change: PqChangeRecord): RecoveryDescriptor {
  return { ...descriptor, pq_changes: [change] };
}

/** `certificate` with the signatures of its two pair legs exchanged: bound as before, signed by the wrong keys. */
function swapPairSignatures(certificate: PqCertificate): PqCertificate {
  const { a, b } = certificate.pair;
  return { ...certificate, pair: { a: { ...a, sig: b.sig }, b: { ...b, sig: a.sig } } };
}

function refusedWith(kind: typeof CodecError | typeof CommitmentError, pattern: RegExp) {
  return (error: unknown): boolean => error instanceof kind && pattern.test(error.message);
}

describe("Recovery Descriptor (v1) parse, serialize, validate, merge", () => {
  it("matches Python scripts/recovery/descriptor.py byte-for-byte with uint256/uint64 precision", async () => {
    const { classicalDescriptor, pqReserveDescriptor } = await getHistory();

    for (const desc of [classicalDescriptor, pqReserveDescriptor]) {
      const jsonTs = serializeRecoveryDescriptor(desc);
      const reparsed = parseRecoveryDescriptor(jsonTs);
      assert.equal(serializeRecoveryDescriptor(reparsed), jsonTs);
      assert.equal(reparsed.updates[0]?.published_on[0]?.chain_id ?? desc.snapshots[0]?.chain_id, desc.snapshots[0]?.chain_id);

      const pyRoundtrip = runPythonDescriptor(jsonTs, "roundtrip");
      assert.equal(pyRoundtrip.status, 0, `python roundtrip failed: ${pyRoundtrip.stderr}`);
      assert.equal(pyRoundtrip.stdout, jsonTs);

      const pyVal = runPythonDescriptor(jsonTs, "validate");
      assert.equal(pyVal.status, 0, `python validate failed: ${pyVal.stderr}`);
      const pySummary = JSON.parse(pyVal.stdout) as { update_nonce: number; pq_epoch: number; commitment: string };
      const tsState = validateRecoveryDescriptor(reparsed, { trustedManifest: TRUSTED_MANIFEST });
      assert.equal(tsState.updateNonce, pySummary.update_nonce);
      assert.equal(tsState.pqEpoch, pySummary.pq_epoch);
      assert.equal(tsState.commitment, pySummary.commitment);
    }
  });

  it("round-trips historical, base, migrated, upgraded and accumulated SDK snapshots through Python", async () => {
    const { classicalDescriptor, pqReserveDescriptor, migration, legacyMigration } = await getHistory();
    const base = { ...pqReserveDescriptor.snapshots[1]!, upgrade: null };
    const migrated = { ...base, block_number: base.block_number + 1n, mode_pq: true, migra: legacyMigration };
    const upgraded = {
      ...migrated, block_number: migrated.block_number + 1n,
      upgrade: { epoch: 1, target: pqReserveDescriptor.deployment.cold, code_hash: base.block_hash,
        scheme: ZERO_ADDRESS, scheme_epoch: 0, scheme_code_hash: ZERO_WORD, publication_key: base.pq_root },
    };
    const historical = { ...pqReserveDescriptor, protocol_version: "0.5.0" };
    for (const desc of [
      { ...classicalDescriptor, protocol_version: "0.4.0" },
      { ...historical, snapshots: [base] },
      { ...historical, snapshots: [migrated], migra: legacyMigration },
      { ...historical, snapshots: [upgraded] },
      { ...historical, snapshots: [upgraded, base, migrated] },
    ]) {
      const encoded = serializeRecoveryDescriptor(desc);
      const result = runPythonDescriptor(encoded, "validated-roundtrip");
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, encoded);
      const imported = parseRecoveryDescriptor(result.stdout);
      assert.equal(validateRecoveryDescriptor(imported).updateNonce, desc.updates.length);
    }

    const current = { ...pqReserveDescriptor, protocol_version: "0.6.0", migra: migration,
      snapshots: [{ ...migrated, migra: migration }] };
    const encoded = serializeRecoveryDescriptor(current);
    const roundtrip = runPythonDescriptor(encoded, "roundtrip");
    assert.equal(roundtrip.status, 0, roundtrip.stderr);
    assert.equal(roundtrip.stdout, encoded);
    assert.equal(validateRecoveryDescriptor(parseRecoveryDescriptor(roundtrip.stdout)).updateNonce, current.updates.length);
    assert.throws(() => validateRecoveryDescriptor({ ...current, migra: legacyMigration }));
    assert.throws(() => validateRecoveryDescriptor({ ...historical, migra: migration }));

    for (const [descriptor, payload] of [[historical, legacyMigration], [current, migration]] as const) {
      const lastByte = payload.endsWith("00") ? "01" : "00";
      const corrupted = { ...descriptor, migra: (payload.slice(0, -2) + lastByte) as Hex };
      assert.throws(() => validateRecoveryDescriptor(corrupted), /MIGRA signature/);
      if (descriptor === historical) {
        const validation = runPythonDescriptor(serializeRecoveryDescriptor(corrupted), "validate");
        assert.notEqual(validation.status, 0);
        assert.match(validation.stderr, /MIGRA signature/);
      }
    }
  });

  it("strictly rejects duplicate JSON keys, malformed hex, floats, unknown fields, and bad options", async () => {
    const { classicalDescriptor } = await getHistory();
    const validJson = serializeRecoveryDescriptor(classicalDescriptor);

    // Duplicate top-level key
    const dupTop = validJson.replace(`"schema":`, `"account": "${classicalDescriptor.account}",\n  "schema":`);
    assert.throws(() => parseRecoveryDescriptor(dupTop), CodecError);

    // Duplicate nested key
    const dupNested = validJson.replace(`"tx_hash":`, `"chain_id": 1,\n      "tx_hash":`);
    assert.throws(() => parseRecoveryDescriptor(dupNested), CodecError);

    // Uppercase hex rejected
    const upperHex = validJson.replace(classicalDescriptor.account, classicalDescriptor.account.toUpperCase());
    assert.throws(() => parseRecoveryDescriptor(upperHex), CodecError);

    // Odd-length hex rejected
    const oddHex = validJson.replace(`"block_bytes": "0x`, `"block_bytes": "0x1`);
    assert.throws(() => parseRecoveryDescriptor(oddHex), CodecError);

    // Exponential/float number rejected
    const expNum = validJson.replace(`"update_nonce": 1,`, `"update_nonce": 1e0,`);
    assert.throws(() => parseRecoveryDescriptor(expNum), CodecError);

    // Unknown key rejected
    const unknownKey = validJson.replace(`"snapshots":`, `"extra": true,\n  "snapshots":`);
    assert.throws(() => parseRecoveryDescriptor(unknownKey), CodecError);

    // Invalid options rejected
    assert.throws(() => validateRecoveryDescriptor(classicalDescriptor, null as never), CodecError);
    assert.throws(() => validateRecoveryDescriptor(classicalDescriptor, [] as never), CodecError);
    assert.throws(() => validateRecoveryDescriptor(classicalDescriptor, { extra: 1 } as never), CodecError);
  });

  it("validates deployment and pins against trusted manifest", async () => {
    const dep = manifestDeployment();
    validateDeployment(dep);
    validateDeployment(dep, TRUSTED_MANIFEST);

    assert.throws(() => validateDeployment({ ...dep, deployer: ZERO_ADDRESS }), CommitmentError);
    assert.throws(() => validateDeployment({ ...dep, init_hash: ZERO_WORD }), CommitmentError);
    assert.throws(() => validateDeployment({ ...dep, checks: dep.cold }), CommitmentError);

    const wrongManifest = {
      ...TRUSTED_MANIFEST,
      addresses: {
        ...TRUSTED_MANIFEST.addresses,
        I: "0x4444444444444444444444444444444444444444" as Address,
      },
    };
    assert.throws(() => validateDeployment(dep, wrongManifest), CommitmentError);
  });

  it("verifies PQ birth proofs offline and rejects tampered signatures", async () => {
    const dep = manifestDeployment();
    const s0 = new P256RawSigner(seed(21));
    const s1 = new Secp256k1RawSigner(seed(22));
    const s2 = new Secp256k1Eip712Signer(seed(23));
    const kp0 = slhKeygen(slhSeed48(0xb1));
    const kp1 = slhKeygen(slhSeed48(0xb2));
    const pqStore = new InMemorySlhCounterStore();
    const pq0 = new LocalSlhSigner(kp0.sk, { counterStore: pqStore });
    const pq1 = new LocalSlhSigner(kp1.sk, { counterStore: pqStore });
    const keyIds: readonly [Hex32, Hex32, Hex32, Hex32] = [pq0.keyId, pq1.keyId, ZERO_WORD, ZERO_WORD];

    const opening = {
      n: 3,
      slotHashes: [s0.slotHash, s1.slotHash, s2.slotHash] as const,
      pqEpoch: 1,
      keyIds,
      salt: ZERO_WORD,
    };
    const c0 = hashOpeningCommitment(opening);
    const account = create2Address(c0, dep.init_hash);
    const segment: BirthSegment = {
      opening,
      curveProofs: [
        { key: { kind: s0.kind, key: s0.key }, sig: await s0.signDigest(birthDigest(account, c0, 0, s0.slotHash)) },
        { key: { kind: s1.kind, key: s1.key }, sig: await s1.signDigest(birthDigest(account, c0, 1, s1.slotHash)) },
        {
          key: { kind: s2.kind, key: s2.key },
          sig: await s2.signProof(account, birthStructHash(c0, 2, s2.slotHash), {
            primaryType: "GlauxBirth",
            message: { config: c0, index: 2, subject: s2.slotHash },
          }),
        },
      ],
      pqProofs: [
        { index: 0, pk: pq0.pk, sig: await pq0.signDigest(birthpqDigest(account, c0, 0, pq0.keyId)) },
        { index: 1, pk: pq1.pk, sig: await pq1.signDigest(birthpqDigest(account, c0, 1, pq1.keyId)) },
      ],
    };

    const pqBirthDesc: RecoveryDescriptor = {
      schema: DESCRIPTOR_SCHEMA,
      protocol_version: DEFAULT_PROTOCOL_VERSION,
      account,
      deployment: dep,
      birth: { commitment: c0, segment_bytes: bytesToHex(encodeBirthSegment(segment)), anchor: null },
      updates: [],
      pq_changes: [],
      snapshots: [],
    };
    const derived = validateRecoveryDescriptor(pqBirthDesc, { trustedManifest: TRUSTED_MANIFEST });
    assert.equal(derived.pqEpoch, 1);

    // Tamper one byte of PQ birth signature -> CommitmentError
    const badPqBytes = new Uint8Array(hexToBytes(pqBirthDesc.birth.segment_bytes));
    const tailIndex = badPqBytes.length - 1;
    badPqBytes[tailIndex] = (badPqBytes[tailIndex] as number) ^ 0xff;
    assert.throws(
      () =>
        validateRecoveryDescriptor({
          ...pqBirthDesc,
          birth: { ...pqBirthDesc.birth, segment_bytes: bytesToHex(badPqBytes) },
        }),
      CommitmentError,
    );
  });

  it("enforces pq_changes 0->1 rejection, ahead-of-history snapshot checks, MODE_PQ, and rollback blocks", async () => {
    const { classicalDescriptor, pqReserveDescriptor } = await getHistory();
    const snap = classicalDescriptor.snapshots[0]!;

    // 1. Forbidden 0 -> 1 unauthenticated pq_change from empty reserve
    const bad0to1: RecoveryDescriptor = {
      ...classicalDescriptor,
      pq_changes: [
        {
          after_update_nonce: 3,
          pq_epoch: 1,
          key_ids: [bytesToHex(seed(1)), bytesToHex(seed(2)), ZERO_WORD, ZERO_WORD],
        },
      ],
    };
    assert.throws(() => validateRecoveryDescriptor(bad0to1), CommitmentError);

    // 2. snap.pq_epoch ahead of derived history must throw CommitmentError (never silently skipped!)
    const badSnapEpoch: RecoveryDescriptor = {
      ...pqReserveDescriptor,
      snapshots: [{ ...pqReserveDescriptor.snapshots[0]!, pq_epoch: 99 }],
    };
    assert.throws(() => validateRecoveryDescriptor(badSnapEpoch), CommitmentError);

    // 3. snap.update_nonce ahead of derived history throws CommitmentError
    const badSnapNonce: RecoveryDescriptor = {
      ...classicalDescriptor,
      snapshots: [{ ...snap, update_nonce: 99 }],
    };
    assert.throws(() => validateRecoveryDescriptor(badSnapNonce), CommitmentError);

    // 4. In MODE_PQ a snapshot checks pq_root even though commitment covers a module/state
    const pqSnap = pqReserveDescriptor.snapshots[1]!;
    const modePqOk: RecoveryDescriptor = {
      ...pqReserveDescriptor,
      snapshots: [
        pqReserveDescriptor.snapshots[0]!,
        { ...pqSnap, mode_pq: true, commitment: bytesToHex(seed(0x99)) },
      ],
    };
    validateRecoveryDescriptor(modePqOk);

    // 5. Clearing MODE_PQ at a later block or conflicting block_hash at same block fails
    const modePqCleared: RecoveryDescriptor = {
      ...pqReserveDescriptor,
      snapshots: [
        { ...pqSnap, block_number: snap.block_number + 10n, mode_pq: true },
        { ...pqSnap, block_number: snap.block_number + 11n, mode_pq: false },
      ],
    };
    assert.throws(() => validateRecoveryDescriptor(modePqCleared), CommitmentError);
  });

  it("merges §6.3 transport-rewritten updates without false equivocation, and catches true conflicts", async () => {
    const { classicalDescriptor, replaceRewrittenBlock } = await getHistory();

    // Rewritten Update 1 merges cleanly with original Update 1 + extra anchor
    const otherAnchor = { chain_id: 421614n, block_number: 555n, tx_hash: bytesToHex(seed(0x55)) };
    const rewrittenVariant: RecoveryDescriptor = {
      ...classicalDescriptor,
      updates: [
        {
          update_nonce: 1,
          op: "REPLACE",
          block_bytes: replaceRewrittenBlock,
          published_on: [otherAnchor],
        },
      ],
      snapshots: [],
    };
    const merged = mergeRecoveryDescriptors(rewrittenVariant, classicalDescriptor, {
      trustedManifest: TRUSTED_MANIFEST,
    });
    assert.equal(merged.updates.length, 3);
    assert.equal(merged.updates[0]?.published_on.length, 2);

    // Genuine conflicting UpdateRecord (flipped salt byte) throws EquivocationError
    const orig1 = classicalDescriptor.updates[0] as UpdateRecord;
    const tamperedBytes = new Uint8Array(hexToBytes(orig1.block_bytes));
    // Flip a byte inside newSalt (earlier than sig0/sig1/newKey) -> signed identity differs
    const saltByteIndex = tamperedBytes.length - 200;
    tamperedBytes[saltByteIndex] = (tamperedBytes[saltByteIndex] as number) ^ 0x01;
    const equivocating: RecoveryDescriptor = {
      ...classicalDescriptor,
      updates: [{ ...orig1, block_bytes: bytesToHex(tamperedBytes), published_on: [] }],
      snapshots: [],
    };
    assert.throws(() => mergeRecoveryDescriptors(classicalDescriptor, equivocating), EquivocationError);

    // Conflicting block_hash at same (chain_id, block_number) throws EquivocationError
    const conflictingSnapshot: RecoveryDescriptor = {
      ...classicalDescriptor,
      snapshots: [
        {
          ...classicalDescriptor.snapshots[0]!,
          block_hash: ZERO_WORD,
        },
      ],
    };
    assert.throws(() => mergeRecoveryDescriptors(classicalDescriptor, conflictingSnapshot), EquivocationError);
  });

  it("verifies the signed certificate of a reserve change offline and binds it to the history", async () => {
    const { pqReserveDescriptor, certificate } = await getHistory();
    const change = pqReserveDescriptor.pq_changes[0] as PqChangeRecord;
    assert.ok(change.certificate !== undefined);
    const recorded = change.certificate;

    // The recorded bytes are exactly one certificate under a PqOpening.
    assert.deepEqual(parseChangeCertificate(change), certificate);
    assert.deepEqual(decodePqCertificate(recorded), certificate);
    assert.equal(bytesToHex(encodePqCertificate(parseChangeCertificate(change))), recorded);

    // Verified by default and with verifySignatures: true; the history ends in the reserve the certificate installs.
    const state = validateRecoveryDescriptor(pqReserveDescriptor, { trustedManifest: TRUSTED_MANIFEST });
    assert.equal(state.pqEpoch, 2);
    assert.deepEqual(state.keyIds, change.key_ids);
    assert.equal(state.pqRoot, pqRoot(2, change.key_ids));
    assert.equal(validateRecoveryDescriptor(pqReserveDescriptor, { verifySignatures: true }).pqEpoch, 2);
    assert.equal(validateRecoveryDescriptor(pqReserveDescriptor, { verifySignatures: false }).pqEpoch, 2);

    // A change without its certificate replays without signature checks only.
    const bare = withoutCertificate(change);
    const uncertified = withChange(pqReserveDescriptor, bare);
    const missing = refusedWith(CommitmentError, /carries no signed certificate/);
    assert.throws(() => validateRecoveryDescriptor(uncertified), missing);
    assert.throws(() => validateRecoveryDescriptor(uncertified, { verifySignatures: true }), missing);
    assert.equal(validateRecoveryDescriptor(uncertified, { verifySignatures: false }).pqEpoch, 2);
    assert.throws(() => parseChangeCertificate(bare), missing);

    // Bytes that are not exactly one certificate are malformed, with or without signature checks.
    const trailing = `${recorded}00` as Hex;
    const truncated = recorded.slice(0, -2) as Hex;
    for (const bytes of [trailing, truncated]) {
      const malformed = withChange(pqReserveDescriptor, { ...bare, certificate: bytes });
      assert.throws(() => parseChangeCertificate({ ...bare, certificate: bytes }), CodecError);
      assert.throws(() => validateRecoveryDescriptor(malformed), CodecError);
      assert.throws(() => validateRecoveryDescriptor(malformed, { verifySignatures: false }), CodecError);
    }
    const emptyText = serializeRecoveryDescriptor(pqReserveDescriptor).replace(recorded, "0x");
    assert.throws(() => parseRecoveryDescriptor(emptyText), CodecError);

    // A certificate bound to another state or record is refused, with or without signature checks.
    const [proof] = certificate.proofs;
    assert.ok(proof !== undefined);
    const unbound: readonly (readonly [PqCertificate, RegExp])[] = [
      [{ ...certificate, opening: { pqEpoch: 2, keyIds: certificate.opening.keyIds } }, /opens another reserve/],
      [{ ...certificate, pair: { a: certificate.pair.b, b: certificate.pair.a } }, /increasing position/],
      [{ ...certificate, pair: { a: certificate.pair.a, b: proof } }, /not a key of the current reserve/],
      [{ ...certificate, proofs: [{ ...proof, pk: certificate.pair.b.pk }] }, /another fingerprint/],
    ];
    for (const [forged, pattern] of unbound) {
      const descriptor = withChange(pqReserveDescriptor, withCertificate(change, forged));
      assert.throws(() => validateRecoveryDescriptor(descriptor), refusedWith(CommitmentError, pattern));
      assert.throws(
        () => validateRecoveryDescriptor(descriptor, { verifySignatures: false }),
        refusedWith(CommitmentError, pattern),
      );
    }
    const otherIds: PqChangeRecord = {
      ...change,
      key_ids: [change.key_ids[0] as Hex32, bytesToHex(seed(0x5a)), ZERO_WORD, ZERO_WORD],
    };
    assert.throws(
      () => validateRecoveryDescriptor(withChange(pqReserveDescriptor, otherIds), { verifySignatures: false }),
      refusedWith(CommitmentError, /installs other key_ids/),
    );

    // A certificate signed by the wrong keys is bound, and refused once its signatures are verified.
    const wrongSigners: readonly PqCertificate[] = [
      swapPairSignatures(certificate),
      { ...certificate, proofs: [{ ...proof, sig: certificate.pair.a.sig }] },
    ];
    for (const forged of wrongSigners) {
      const descriptor = withChange(pqReserveDescriptor, withCertificate(change, forged));
      assert.throws(
        () => validateRecoveryDescriptor(descriptor),
        refusedWith(CommitmentError, /not a valid SLH-DSA signature/),
      );
      assert.equal(validateRecoveryDescriptor(descriptor, { verifySignatures: false }).pqEpoch, 2);
    }
  });

  it("writes the certificate after key_ids and only when present, as the Python reference does", async () => {
    const { pqReserveDescriptor } = await getHistory();
    const change = pqReserveDescriptor.pq_changes[0] as PqChangeRecord;
    const recorded = change.certificate as Hex;

    const text = serializeRecoveryDescriptor(pqReserveDescriptor);
    const ids = change.key_ids.map((id) => `        "${id}"`).join(",\n");
    assert.ok(text.includes(`"key_ids": [\n${ids}\n      ],\n      "certificate": "${recorded}"\n    }`));
    const reparsed = parseRecoveryDescriptor(text);
    assert.equal(reparsed.pq_changes[0]?.certificate, recorded);
    assert.equal(serializeRecoveryDescriptor(reparsed), text);

    const bareDescriptor = withChange(pqReserveDescriptor, withoutCertificate(change));
    const bareText = serializeRecoveryDescriptor(bareDescriptor);
    assert.ok(!bareText.includes('"certificate"'));
    assert.ok(bareText.includes(`"key_ids": [\n${ids}\n      ]\n    }`));
    const bareParsed = parseRecoveryDescriptor(bareText);
    assert.ok(!Object.hasOwn(bareParsed.pq_changes[0] as PqChangeRecord, "certificate"));
    assert.equal(serializeRecoveryDescriptor(bareParsed), bareText);

    // The reference client writes both texts back byte for byte, and refuses to verify the change without its
    // certificate.
    for (const source of [text, bareText]) {
      const roundtrip = runPythonDescriptor(source, "roundtrip");
      assert.equal(roundtrip.status, 0, `python roundtrip failed: ${roundtrip.stderr}`);
      assert.equal(roundtrip.stdout, source);
    }
    assert.notEqual(runPythonDescriptor(bareText, "validate").status, 0);
  });

  it("merges the certificates of one reserve change as the Python reference does", async () => {
    const { pqReserveDescriptor, certificate } = await getHistory();
    const change = pqReserveDescriptor.pq_changes[0] as PqChangeRecord;
    const recorded = change.certificate as Hex;
    const uncertified = withChange(pqReserveDescriptor, withoutCertificate(change));

    // A record carrying the certificate wins over one without, whatever the order of the two sides.
    for (const [base, incoming] of [
      [pqReserveDescriptor, uncertified],
      [uncertified, pqReserveDescriptor],
    ] as const) {
      const merged = mergeRecoveryDescriptors(base, incoming, { trustedManifest: TRUSTED_MANIFEST });
      assert.equal(merged.pq_changes.length, 1);
      assert.equal(merged.pq_changes[0]?.certificate, recorded);
      assert.equal(merged.pq_changes[0]?.after_update_nonce, change.after_update_nonce);
    }

    // Neither side carries it: the merged change carries none and replays without signature checks only.
    assert.throws(
      () => mergeRecoveryDescriptors(uncertified, uncertified),
      refusedWith(CommitmentError, /carries no signed certificate/),
    );
    const mergedBare = mergeRecoveryDescriptors(uncertified, uncertified, { verifySignatures: false });
    assert.ok(!Object.hasOwn(mergedBare.pq_changes[0] as PqChangeRecord, "certificate"));

    // Two certificates of one change: the smaller encoding is kept, whatever the order of the two sides.
    const other = withCertificate(change, swapPairSignatures(certificate));
    const otherBytes = other.certificate as Hex;
    assert.notEqual(otherBytes, recorded);
    const smaller = otherBytes < recorded ? otherBytes : recorded;
    const otherSide = withChange(pqReserveDescriptor, other);
    for (const [base, incoming] of [
      [pqReserveDescriptor, otherSide],
      [otherSide, pqReserveDescriptor],
    ] as const) {
      const merged = mergeRecoveryDescriptors(base, incoming, { verifySignatures: false });
      assert.equal(merged.pq_changes[0]?.certificate, smaller);
    }

    // Two records of one epoch that install different fingerprints are an equivocation.
    const conflicting = withChange(pqReserveDescriptor, {
      ...change,
      key_ids: [change.key_ids[0] as Hex32, bytesToHex(seed(0x5a)), ZERO_WORD, ZERO_WORD],
    });
    assert.throws(
      () => mergeRecoveryDescriptors(pqReserveDescriptor, conflicting, { verifySignatures: false }),
      EquivocationError,
    );
  });
});

it("binds a scheme epoch to its address and code hash within each chain", async () => {
  const { pqReserveDescriptor } = await getHistory();
  const base = pqReserveDescriptor.snapshots[1]!;
  const upgrade = {
    epoch: 1, target: TRUSTED_MANIFEST.addresses.I, code_hash: bytesToHex(seed(1)),
    scheme_epoch: 3, scheme: TRUSTED_MANIFEST.addresses.C, scheme_code_hash: bytesToHex(seed(2)),
    publication_key: ZERO_WORD,
  };
  const earlier = { ...base, mode_pq: true, upgrade };
  const later = { ...earlier, block_number: earlier.block_number + 1n, block_hash: bytesToHex(seed(3)) };
  const validate = (next: typeof later) => validateRecoveryDescriptor({
    ...pqReserveDescriptor, snapshots: [next, earlier],
  }, { verifySignatures: false });
  validate(later);
  for (const change of [{ scheme: TRUSTED_MANIFEST.addresses.R }, { scheme_code_hash: bytesToHex(seed(4)) }]) {
    const changed = { ...later, upgrade: { ...upgrade, ...change } };
    assert.throws(() => validate(changed), CommitmentError);
    validate({ ...changed, chain_id: changed.chain_id + 1n });
    validate({ ...changed, upgrade: { ...changed.upgrade, scheme_epoch: upgrade.scheme_epoch + 1 } });
  }
  // keccak256("") names no runtime: refused for the core and the scheme, as the Python reader refuses it.
  for (const change of [{ code_hash: EMPTY_CODE_HASH }, { scheme_code_hash: EMPTY_CODE_HASH }]) {
    assert.throws(() => validate({ ...later, upgrade: { ...upgrade, ...change } }), CodecError);
  }
});
