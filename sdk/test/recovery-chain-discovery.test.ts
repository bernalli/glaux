// SPDX-License-Identifier: MIT

/**
 * Unit tests for `sdk/src/recovery/events.ts` and `sdk/src/recovery/chain.ts`: pinned block resolution, clone
 * verification, ABI event decoders, Multicall3 unwrapping, chain state reconstruction, descriptor merging, and
 * authenticated account discovery.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BirthSegment,
  type CurveKey,
  type CurveSigner,
  type Eip1193Provider,
  type HashCertificate,
  type Hex,
  type Hex32,
  type PqCertificate,
  type PqSig,
  ABI_MODULE,
  ABI_PQ_ROOT,
  ABI_STATE,
  ANCHORED,
  CodecError,
  CommitmentError,
  EMPTY_CODE_HASH,
  ENTRYPOINT,
  Eip5792Error,
  EquivocationError,
  GlauxError,
  InMemorySlhCounterStore,
  LocalSlhSigner,
  MODE_PQ,
  EVENT_UPGRADED,
  PQ_SCHEME_SLOT,
  PUBLISHED_SLOT,
  PQ_SCHEME_HASH_SLOT,
  UPGRADED,
  MULTICALL3,
  OP_INIT_RESERVE,
  OP_REPLACE,
  P256RawSigner,
  ROTATED,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  TOPIC_CONFIGURED,
  TOPIC_DISCOVER,
  TOPIC_KEY_CHANGED,
  TOPIC_PQ_CHANGED,
  WebAuthnP256Signer,
  ZERO_ADDRESS,
  ZERO_WORD,
  birthDigest,
  bytesToHex,
  cloneRuntime,
  commitC,
  commitX,
  concatBytes,
  configBallot,
  configDigest,
  configStructHash,
  create2Address,
  deploymentInitHash,
  encodeBirthSegment,
  encodeConfigCalldata,
  encodeExecute4337Calldata,
  encodeGlauxEntryCalldata,
  encodeInitializeCalldata,
  encodeMigraCalldata,
  encodePqCertCalldata,
  encodePqCertificate,
  encodePublishConfigCalldata,
  encodeUpdateBlock,
  encodeUserOpSignature,
  hashOpeningCommitment,
  hexToBytes,
  isGlauxErrorLike,
  loadDeploymentManifest,
  pqRoot,
  pqcertDigest,
  pqcertkeyDigest,
  pqreservekeyDigest,
  proofSigningHash,
  reserveConfigBallot,
  slhKeygen,
  uintToBytes,
  utf8ToBytes,
  voterSigningHash,
} from "../src/index.js";
import {
  DEFAULT_PROTOCOL_VERSION,
  DESCRIPTOR_SCHEMA,
  type DeploymentRef,
  type RecoveryDescriptor,
  parseRecoveryDescriptor,
  serializeRecoveryDescriptor,
  validateRecoveryDescriptor,
} from "../src/recovery/descriptor.js";
import {
  type RpcLog,
  decodeConfiguredLog,
  decodeUpgradedLog,
  decodeKeyChangedLog,
  decodePqChangedLog,
  decodeUserOpEventSuccess,
  extractMulticallInnerCalls,
  extractTxArtifacts,
  resolvePinnedBlock,
  verifyCloneAtBlock,
} from "../src/recovery/events.js";
import {
  discoverAccount,
  discoverAccountsBySlotHash,
  discoverAccountsByTopic0,
  reconstructChainState,
  reconstructWithDescriptor,
} from "../src/recovery/chain.js";

const IMPLEMENTATION_CODE = "0x6001";
const TEST_MANIFEST = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });
const TRUSTED_MANIFEST = {
  ...TEST_MANIFEST,
  nick_dag: {
    ...TEST_MANIFEST.nick_dag,
    nodes: TEST_MANIFEST.nick_dag.nodes.map((node) => node.role === "I"
      ? { ...node, runtime_codehash: bytesToHex(keccak_256(hexToBytes(IMPLEMENTATION_CODE))) }
      : node),
  },
};
const CHAIN_ID = 84532n;

function seed(tag: number): Uint8Array {
  return new Uint8Array(32).fill(tag);
}

function slhSeed48(tag: number): Uint8Array {
  return new Uint8Array(48).fill(tag);
}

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

function wordAddress(address: Address): Uint8Array {
  return concatBytes(new Uint8Array(12), hexToBytes(address));
}

function selectorOf(sig: string): Hex {
  return bytesToHex(keccak_256(utf8ToBytes(sig)).subarray(0, 4));
}

function pad32(bytes: Uint8Array): Uint8Array {
  const rem = bytes.length % 32;
  if (rem === 0) {
    return bytes;
  }
  return concatBytes(bytes, new Uint8Array(32 - rem));
}

/** Build ABI calldata for Multicall3 `aggregate((address,bytes)[])` or `aggregate3((address,bool,bytes)[])`. */
function encodeAggregate3(calls: readonly { to: Address; allowFailure: boolean; data: Uint8Array }[]): Uint8Array {
  const selector = hexToBytes(selectorOf("aggregate3((address,bool,bytes)[])"));
  const heads: Uint8Array[] = [];
  const tails: Uint8Array[] = [];
  const tuplesStart = 32;
  let relOffset = calls.length * 32;
  const encodedTuples: Uint8Array[] = [];
  for (const call of calls) {
    const dataPadded = pad32(call.data);
    const tuple = concatBytes(
      wordAddress(call.to),
      uintToBytes(call.allowFailure ? 1n : 0n, 32),
      uintToBytes(96n, 32),
      uintToBytes(BigInt(call.data.length), 32),
      dataPadded,
    );
    encodedTuples.push(tuple);
    heads.push(uintToBytes(BigInt(relOffset), 32));
    relOffset += tuple.length;
  }
  tails.push(...encodedTuples);
  return concatBytes(selector, uintToBytes(BigInt(tuplesStart), 32), uintToBytes(BigInt(calls.length), 32), ...heads, ...tails);
}

/** Build ABI calldata for `tryAggregate(bool,(address,bytes)[])`, or `tryBlockAndAggregate` of the same layout. */
function encodeTryAggregate(
  requireSuccess: boolean,
  calls: readonly { to: Address; data: Uint8Array }[],
  signature = "tryAggregate(bool,(address,bytes)[])",
): Uint8Array {
  const selector = hexToBytes(selectorOf(signature));
  let relOffset = calls.length * 32;
  const heads: Uint8Array[] = [];
  const tuples: Uint8Array[] = [];
  for (const call of calls) {
    const tuple = concatBytes(
      wordAddress(call.to),
      uintToBytes(64n, 32),
      uintToBytes(BigInt(call.data.length), 32),
      pad32(call.data),
    );
    tuples.push(tuple);
    heads.push(uintToBytes(BigInt(relOffset), 32));
    relOffset += tuple.length;
  }
  return concatBytes(
    selector,
    uintToBytes(requireSuccess ? 1n : 0n, 32),
    uintToBytes(64n, 32),
    uintToBytes(BigInt(calls.length), 32),
    ...heads,
    ...tuples,
  );
}

/** Build ABI calldata for `aggregate((address,bytes)[])`, or `blockAndAggregate` of the same layout. */
function encodeAggregate(
  calls: readonly { to: Address; data: Uint8Array }[],
  signature = "aggregate((address,bytes)[])",
): Uint8Array {
  const selector = hexToBytes(selectorOf(signature));
  let relOffset = calls.length * 32;
  const heads: Uint8Array[] = [];
  const tuples: Uint8Array[] = [];
  for (const call of calls) {
    const tuple = concatBytes(
      wordAddress(call.to),
      uintToBytes(64n, 32),
      uintToBytes(BigInt(call.data.length), 32),
      pad32(call.data),
    );
    tuples.push(tuple);
    heads.push(uintToBytes(BigInt(relOffset), 32));
    relOffset += tuple.length;
  }
  return concatBytes(selector, uintToBytes(32n, 32), uintToBytes(BigInt(calls.length), 32), ...heads, ...tuples);
}

function encodeAggregate3Value(
  calls: readonly { to: Address; allowFailure: boolean; value: bigint; data: Uint8Array }[],
): Uint8Array {
  const selector = hexToBytes(selectorOf("aggregate3Value((address,bool,uint256,bytes)[])"));
  let relOffset = calls.length * 32;
  const heads: Uint8Array[] = [];
  const tuples: Uint8Array[] = [];
  for (const call of calls) {
    const tuple = concatBytes(
      wordAddress(call.to),
      uintToBytes(call.allowFailure ? 1n : 0n, 32),
      uintToBytes(call.value, 32),
      uintToBytes(128n, 32),
      uintToBytes(BigInt(call.data.length), 32),
      pad32(call.data),
    );
    tuples.push(tuple);
    heads.push(uintToBytes(BigInt(relOffset), 32));
    relOffset += tuple.length;
  }
  return concatBytes(selector, uintToBytes(32n, 32), uintToBytes(BigInt(calls.length), 32), ...heads, ...tuples);
}

/** Build ABI calldata for EntryPoint `handleOps(PackedUserOperation[], address)`. */
function encodePackedUserOps(
  ops: readonly { sender: Address; initCode: Uint8Array; callData: Uint8Array; signature: Uint8Array }[],
  beneficiary: Address,
): Uint8Array {
  const sel = hexToBytes(
    selectorOf("handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"),
  );
  let relOffset = ops.length * 32;
  const heads: Uint8Array[] = [];
  const tuples: Uint8Array[] = [];
  for (const op of ops) {
    const initPad = pad32(op.initCode);
    const callPad = pad32(op.callData);
    const sigPad = pad32(op.signature);
    const headSize = 9 * 32;
    const initOff = headSize;
    const callOff = initOff + 32 + initPad.length;
    const payOff = callOff + 32 + callPad.length;
    const sigOff = payOff + 32;
    const tuple = concatBytes(
      wordAddress(op.sender),
      uintToBytes(0n, 32),
      uintToBytes(BigInt(initOff), 32),
      uintToBytes(BigInt(callOff), 32),
      new Uint8Array(32),
      uintToBytes(0n, 32),
      new Uint8Array(32),
      uintToBytes(BigInt(payOff), 32),
      uintToBytes(BigInt(sigOff), 32),
      uintToBytes(BigInt(op.initCode.length), 32),
      initPad,
      uintToBytes(BigInt(op.callData.length), 32),
      callPad,
      uintToBytes(0n, 32),
      uintToBytes(BigInt(op.signature.length), 32),
      sigPad,
    );
    tuples.push(tuple);
    heads.push(uintToBytes(BigInt(relOffset), 32));
    relOffset += tuple.length;
  }
  return concatBytes(
    sel,
    uintToBytes(64n, 32),
    wordAddress(beneficiary),
    uintToBytes(BigInt(ops.length), 32),
    ...heads,
    ...tuples,
  );
}

/** The data of `Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt)`. */
function configuredData(
  slotHashes: readonly Hex32[],
  pqEpoch: bigint,
  keyIds: readonly Hex32[],
  salt: Hex32,
): Hex {
  const fourWords = (words: readonly Hex32[]): Uint8Array[] =>
    [0, 1, 2, 3].map((index) => {
      const value = words[index];
      return value === undefined ? new Uint8Array(32) : hexToBytes(value);
    });
  return bytesToHex(
    concatBytes(
      uintToBytes(BigInt(slotHashes.length), 32),
      ...fourWords(slotHashes),
      uintToBytes(pqEpoch, 32),
      ...fourWords(keyIds),
      hexToBytes(salt),
    ),
  );
}

async function buildSignedChainFixture() {
  const deployment = manifestDeployment();
  const s0 = new P256RawSigner(seed(1));
  const s1 = new WebAuthnP256Signer(seed(2));
  const s2 = new Secp256k1RawSigner(seed(3));
  const candRep = new Secp256k1RawSigner(seed(4));
  const slots0 = [s0.slotHash, s1.slotHash, s2.slotHash] as const;
  const zeroKeys: readonly [Hex32, Hex32, Hex32, Hex32] = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD];
  const birthOpening = { n: 3, slotHashes: slots0, pqEpoch: 0, keyIds: zeroKeys, salt: ZERO_WORD };
  const c0 = hashOpeningCommitment(birthOpening);
  const account = create2Address(c0, deployment.init_hash);
  const birthProofs = await Promise.all(
    [s0, s1, s2].map(async (signer: CurveSigner, index) => ({
      key: { kind: signer.kind, key: signer.key } satisfies CurveKey,
      sig: await signer.signDigest(birthDigest(account, c0, index, signer.slotHash)),
    })),
  );
  const birthSegment: BirthSegment = { opening: birthOpening, curveProofs: birthProofs, pqProofs: [] };

  // Update 1: REPLACE slot 0 -> candRep
  const salt1 = bytesToHex(seed(0x11));
  const ballot1 = configBallot(account, 1, OP_REPLACE, 0, candRep.slotHash, salt1);
  const block1 = {
    op: OP_REPLACE,
    index: 0,
    pqRoot: ZERO_WORD,
    oldSalt: ZERO_WORD,
    newSalt: salt1,
    opening: {
      n: 3,
      i0: 1,
      i1: 2,
      key0: { kind: s1.kind, key: s1.key },
      key1: { kind: s2.kind, key: s2.key },
      slotHashes: slots0,
      x: commitX(ZERO_WORD, ZERO_WORD),
    },
    sig0: await s1.signDigest(voterSigningHash(ballot1, s1.kind, 1, s1.slotHash)),
    sig1: await s2.signDigest(voterSigningHash(ballot1, s2.kind, 2, s2.slotHash)),
    newKey: { kind: candRep.kind, key: candRep.key },
    newSig: await candRep.signDigest(
      proofSigningHash(account, candRep.kind, configStructHash(1, OP_REPLACE, 0, candRep.slotHash, salt1)),
    ),
  } as const;
  const upd1BlockBytes = bytesToHex(encodeUpdateBlock(block1));
  const slots1 = [candRep.slotHash, s1.slotHash, s2.slotHash] as const;
  const c1 = commitC(3, slots1, commitX(ZERO_WORD, salt1));

  // Update 2: INIT_RESERVE -> pqEpoch=1, 2 keys [pq0, pq1]
  const kp0 = slhKeygen(slhSeed48(0xe1));
  const kp1 = slhKeygen(slhSeed48(0xe2));
  const kp2 = slhKeygen(slhSeed48(0xe3));
  const pqStore = new InMemorySlhCounterStore();
  const pq0 = new LocalSlhSigner(kp0.sk, { counterStore: pqStore });
  const pq1 = new LocalSlhSigner(kp1.sk, { counterStore: pqStore });
  const pq2 = new LocalSlhSigner(kp2.sk, { counterStore: pqStore });
  const keyIds1: readonly [Hex32, Hex32, Hex32, Hex32] = [pq0.keyId, pq1.keyId, ZERO_WORD, ZERO_WORD];
  const pqRoot1 = pqRoot(1, keyIds1);
  const salt2 = bytesToHex(seed(0x22));
  const resBallot = reserveConfigBallot(account, 2, ZERO_WORD, 1, keyIds1, salt2);
  const resDigest = configDigest(account, 2, OP_INIT_RESERVE, 0, pqRoot1, salt2);
  const block2 = {
    op: OP_INIT_RESERVE,
    index: 0,
    pqRoot: ZERO_WORD,
    oldSalt: salt1,
    newSalt: salt2,
    opening: {
      n: 3,
      i0: 0,
      i1: 2,
      key0: { kind: candRep.kind, key: candRep.key },
      key1: { kind: s2.kind, key: s2.key },
      slotHashes: slots1,
      x: commitX(ZERO_WORD, salt1),
    },
    sig0: await candRep.signDigest(voterSigningHash(resBallot, candRep.kind, 0, candRep.slotHash)),
    sig1: await s2.signDigest(voterSigningHash(resBallot, s2.kind, 2, s2.slotHash)),
    oldPqOpening: { pqEpoch: 0, keyIds: zeroKeys },
    newKeyIds: keyIds1,
    reserveProofs: [
      { index: 0, pk: pq0.pk, sig: await pq0.signDigest(pqreservekeyDigest(account, resDigest, ZERO_WORD, pqRoot1, 0, pq0.keyId)) } satisfies PqSig,
      { index: 1, pk: pq1.pk, sig: await pq1.signDigest(pqreservekeyDigest(account, resDigest, ZERO_WORD, pqRoot1, 1, pq1.keyId)) } satisfies PqSig,
    ],
  } as const;
  const c2 = commitC(3, slots1, commitX(pqRoot1, salt2));

  // Subsequent standalone PqChanged event -> pqEpoch=2
  const keyIds2: readonly [Hex32, Hex32, Hex32, Hex32] = [pq0.keyId, pq2.keyId, ZERO_WORD, ZERO_WORD];
  const pqRoot2 = pqRoot(2, keyIds2);
  const c3 = commitC(3, slots1, commitX(pqRoot2, salt2));

  // The glaux.pqCert behind it: pq0 and pq1 sign GlauxPqCert(pqRoot1, pqRoot2), pq2 proves possession at position 1.
  // Outside MODE_PQ the certificate travels under a HashOpening; the descriptor records its PqOpening form.
  const certDigest = pqcertDigest(account, pqRoot1, pqRoot2);
  const certPair = {
    a: { index: 0, pk: pq0.pk, sig: await pq0.signDigest(certDigest) },
    b: { index: 1, pk: pq1.pk, sig: await pq1.signDigest(certDigest) },
  } as const;
  const certProofs = [
    { index: 1, pk: pq2.pk, sig: await pq2.signDigest(pqcertkeyDigest(account, pqRoot1, pqRoot2, 1, pq2.keyId)) },
  ] as const;
  const hashCertificate: HashCertificate = {
    opening: { n: 3, slotHashes: slots1, pqEpoch: 1, keyIds: keyIds1, salt: salt2 },
    newKeyIds: keyIds2,
    pair: certPair,
    proofs: certProofs,
  };
  const pqCertificate: PqCertificate = {
    opening: { pqEpoch: 1, keyIds: keyIds1 },
    newKeyIds: keyIds2,
    pair: certPair,
    proofs: certProofs,
  };
  const pqCertCalldata = encodePqCertCalldata({ modePq: false, certificates: [hashCertificate] });
  const certificateHex = bytesToHex(encodePqCertificate(pqCertificate));

  return {
    deployment,
    account,
    s0,
    s1,
    s2,
    candRep,
    slots0,
    slots1,
    birthSegment,
    c0,
    c1,
    c2,
    c3,
    salt1,
    salt2,
    block1,
    upd1BlockBytes,
    block2,
    keyIds1,
    pqRoot1,
    keyIds2,
    pqRoot2,
    hashCertificate,
    pqCertificate,
    pqCertCalldata,
    certificateHex,
  };
}

describe("Recovery events and Multicall3 extraction", () => {
  it("resolves pinned blocks, rejects pruned/equivocating blocks, and verifies clone runtime/7702", async () => {
    const { deployment, account, c2, pqRoot1 } = await buildSignedChainFixture();
    const blockHash = bytesToHex(seed(0xaa));
    const cloneCode = bytesToHex(cloneRuntime(deployment.implementation));
    const stateWord = bytesToHex(uintToBytes((BigInt(c2) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (2n << 40n), 32)) as Hex32;

    const makeProvider = (overrides?: Partial<Record<string, unknown>>): Eip1193Provider => ({
      async request({ method, params }) {
        if (method === "eth_chainId") {
          return `0x${CHAIN_ID.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          if ("block" in (overrides ?? {})) {
            return overrides!["block"];
          }
          return { number: "0x64", hash: blockHash, timestamp: "0x6553f100" };
        }
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (overrides && addr in overrides) {
            return overrides[addr];
          }
          if (addr.toLowerCase() === account.toLowerCase()) {
            return cloneCode;
          }
          if (addr.toLowerCase() === deployment.implementation.toLowerCase()) {
            return IMPLEMENTATION_CODE;
          }
          return "0x";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) {
            return overrides?.["stateWord"] ?? stateWord;
          }
          if (tx.data === ABI_PQ_ROOT) {
            return overrides?.["pqRootWord"] ?? pqRoot1;
          }
          if (tx.data === ABI_MODULE) {
            return overrides?.["moduleWord"] ?? bytesToHex(new Uint8Array(96));
          }
        }
        throw new Error(`unexpected ${method}`);
      },
    });

    const pinned = await resolvePinnedBlock(makeProvider(), 100n, blockHash);
    assert.equal(pinned.chainId, CHAIN_ID);
    assert.equal(pinned.blockNumber, 100n);
    assert.equal(pinned.blockHash, blockHash);

    await assert.rejects(() => resolvePinnedBlock(makeProvider(), 100n, ZERO_WORD), EquivocationError);
    await assert.rejects(() => resolvePinnedBlock(makeProvider({ block: null }), 100n), GlauxError);

    const onChain = await verifyCloneAtBlock(makeProvider(), account, deployment, TRUSTED_MANIFEST, "0x64");
    assert.equal(onChain.anchored, true);
    assert.equal(onChain.rotated, true);
    assert.equal(onChain.updateNonce, 2);
    assert.equal(onChain.pqRoot, pqRoot1);
    assert.equal(onChain.moduleAddress, ZERO_ADDRESS);

    // Reject 0xef0100 on account, implementation, and nonzero module; reject spoofer runtime and bad manifest
    const eip7702Code = "0xef01001111111111111111111111111111111111111111";
    await assert.rejects(
      () => verifyCloneAtBlock(makeProvider({ [account]: eip7702Code }), account, deployment, TRUSTED_MANIFEST),
      CommitmentError,
    );
    await assert.rejects(
      () =>
        verifyCloneAtBlock(
          makeProvider({ [deployment.implementation]: eip7702Code }),
          account,
          deployment,
          TRUSTED_MANIFEST,
        ),
      CommitmentError,
    );
    const modAddr: Address = "0x3333333333333333333333333333333333333333";
    await assert.rejects(
      () =>
        verifyCloneAtBlock(
          makeProvider({
            moduleWord: bytesToHex(concatBytes(wordAddress(modAddr), uintToBytes(1n, 32), seed(9))),
            [modAddr]: eip7702Code,
          }),
          account,
          deployment,
          TRUSTED_MANIFEST,
        ),
      CommitmentError,
    );
    await assert.rejects(
      () => verifyCloneAtBlock(makeProvider({ [account]: "0x60016002" }), account, deployment, TRUSTED_MANIFEST),
      CommitmentError,
    );
    const mismatchedManifest = {
      ...TRUSTED_MANIFEST,
      addresses: { ...TRUSTED_MANIFEST.addresses, I: modAddr },
    };
    await assert.rejects(
      () => verifyCloneAtBlock(makeProvider(), account, deployment, mismatchedManifest),
      CommitmentError,
    );
    const corruptedManifest = {
      ...TRUSTED_MANIFEST,
      schema: "bad-schema" as unknown as typeof TRUSTED_MANIFEST.schema,
    };
    await assert.rejects(
      () => verifyCloneAtBlock(makeProvider(), account, deployment, corruptedManifest),
      CodecError,
    );
  });

  it("decodes Configured, KeyChanged, PqChanged, and UserOperationEvent strictly and unwraps Multicall3 with DoS bounds", async () => {
    const { account, deployment, slots0, keyIds1, salt1, birthSegment, block1, pqCertificate, pqCertCalldata } =
      await buildSignedChainFixture();
    const txHash = bytesToHex(seed(0x77));

    const cfgData = bytesToHex(
      concatBytes(
        uintToBytes(3n, 32),
        hexToBytes(slots0[0]),
        hexToBytes(slots0[1]),
        hexToBytes(slots0[2]),
        new Uint8Array(32),
        uintToBytes(1n, 32),
        hexToBytes(keyIds1[0]),
        hexToBytes(keyIds1[1]),
        hexToBytes(keyIds1[2]),
        hexToBytes(keyIds1[3]),
        hexToBytes(salt1),
      ),
    );
    const cfg = decodeConfiguredLog({
      address: account,
      topics: [TOPIC_CONFIGURED],
      data: cfgData,
      blockNumber: 10n,
      txHash,
      logIndex: 0,
    });
    assert.equal(cfg.n, 3);
    assert.equal(cfg.slotHashes.length, 3);
    assert.equal(cfg.salt, salt1);

    await assert.rejects(
      async () =>
        decodeConfiguredLog({
          address: account,
          topics: [TOPIC_CONFIGURED],
          data: cfgData,
          blockNumber: 10n,
          txHash,
          logIndex: 0,
          removed: true,
        }),
      CodecError,
    );

    const kc = decodeKeyChangedLog({
      address: account,
      topics: [TOPIC_KEY_CHANGED],
      data: bytesToHex(concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(0n, 32), seed(5), hexToBytes(salt1))),
      blockNumber: 11n,
      txHash,
      logIndex: 1,
    });
    assert.equal(kc.updateNonce, 1);
    assert.equal(kc.op, 1);

    const pc = decodePqChangedLog({
      address: account,
      topics: [TOPIC_PQ_CHANGED],
      data: bytesToHex(
        concatBytes(
          uintToBytes(2n, 32),
          hexToBytes(keyIds1[0]),
          hexToBytes(keyIds1[1]),
          hexToBytes(keyIds1[2]),
          hexToBytes(keyIds1[3]),
        ),
      ),
      blockNumber: 12n,
      txHash,
      logIndex: 2,
    });
    assert.equal(pc.pqEpoch, 2);
    assert.equal(pc.keyIds[0], keyIds1[0]);

    const userOpTopic = bytesToHex(keccak_256(utf8ToBytes("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")));
    const okUserOp = decodeUserOpEventSuccess(
      {
        address: ENTRYPOINT,
        topics: [userOpTopic, ZERO_WORD, bytesToHex(wordAddress(account)) as Hex32, ZERO_WORD],
        data: bytesToHex(concatBytes(uintToBytes(0n, 32), uintToBytes(1n, 32), uintToBytes(10n, 32), uintToBytes(20n, 32))),
        blockNumber: 13n,
        txHash,
        logIndex: 0,
      },
      account,
    );
    assert.equal(okUserOp, true);

    // Multicall3 unwrapping across aggregate, tryAggregate, aggregate3, aggregate3Value + bounds + GlauxEntry with/without birth
    const pubData = encodePublishConfigCalldata({
      opening: {
        n: 3,
        slotHashes: slots0,
        pqEpoch: 0,
        keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD],
        salt: ZERO_WORD,
      },
    });
    const updData = encodeConfigCalldata({ block: block1 });
    const nested = encodeAggregate3([
      { to: account, allowFailure: false, data: pubData },
      { to: account, allowFailure: false, data: updData },
    ]);
    assert.equal(extractMulticallInnerCalls(encodeAggregate([{ to: account, data: pubData }])).length, 1);
    assert.equal(extractMulticallInnerCalls(encodeTryAggregate(true, [{ to: account, data: pubData }])).length, 1);
    assert.equal(
      extractMulticallInnerCalls(encodeAggregate3Value([{ to: account, allowFailure: false, value: 0n, data: pubData }])).length,
      1,
    );
    // Only a nested call to Multicall3 itself is unwrapped.
    const outer = encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: nested }]);
    const unwrapped = extractMulticallInnerCalls(outer);
    assert.equal(unwrapped.length, 2);
    assert.throws(() => extractMulticallInnerCalls(outer, 1, 64), CodecError);
    assert.throws(() => extractMulticallInnerCalls(outer, 3, 1), CodecError);
    const opaque = extractMulticallInnerCalls(encodeAggregate3([{ to: deployment.entry, allowFailure: false, data: nested }]));
    assert.equal(opaque.length, 1);
    assert.equal(opaque[0]?.to, deployment.entry.toLowerCase());

    // extractTxArtifacts on GlauxEntry WITHOUT birth AND Multicall3 wrapper
    const entryWithoutBirth = encodeGlauxEntryCalldata({ c: hashOpeningCommitment(birthSegment.opening), accountCallData: updData });
    const entryWithBirth = encodeGlauxEntryCalldata({
      c: hashOpeningCommitment(birthSegment.opening),
      birth: birthSegment,
      accountCallData: "0x",
    });
    const entryNoBirthArtifacts = extractTxArtifacts(
      { to: deployment.entry, input: bytesToHex(entryWithoutBirth), txHash },
      account,
      deployment,
    );
    assert.equal(entryNoBirthArtifacts.birth, undefined);
    assert.equal(entryNoBirthArtifacts.updates.length, 1);

    const mcBirthArtifacts = extractTxArtifacts(
      {
        to: "0xcA11bde05977b3631167028862bE2a173976CA11",
        input: bytesToHex(encodeAggregate3([{ to: deployment.entry, allowFailure: false, data: entryWithBirth }])),
        txHash,
      },
      account,
      deployment,
    );
    assert.ok(mcBirthArtifacts.birth !== undefined);

    const initArtifacts = extractTxArtifacts(
      { to: account, input: bytesToHex(encodeInitializeCalldata({ birth: birthSegment })), txHash },
      account,
      deployment,
    );
    assert.ok(initArtifacts.birth !== undefined);
    // A transaction without a certificate has no `certificates` member.
    assert.ok(!Object.hasOwn(initArtifacts, "certificates"));
    assert.ok(!Object.hasOwn(entryNoBirthArtifacts, "certificates"));

    // glaux.pqCert under a HashOpening, directly and through Multicall3: the certificate is kept under its PqOpening.
    const pqCertArtifacts = extractTxArtifacts({ to: account, input: bytesToHex(pqCertCalldata), txHash }, account, deployment);
    assert.deepEqual(pqCertArtifacts.certificates, [pqCertificate]);
    const mcPqCertArtifacts = extractTxArtifacts(
      {
        to: "0xcA11bde05977b3631167028862bE2a173976CA11",
        input: bytesToHex(encodeAggregate3([{ to: account, allowFailure: false, data: pqCertCalldata }])),
        txHash,
      },
      account,
      deployment,
    );
    assert.deepEqual(mcPqCertArtifacts.certificates, [pqCertificate]);
    // glaux.migra carries its certificates under a PqOpening.
    const migraArtifacts = extractTxArtifacts(
      {
        to: account,
        input: bytesToHex(
          encodeMigraCalldata({
            certificates: [pqCertificate],
            opening: { pqEpoch: 2, keyIds: pqCertificate.newKeyIds },
            module: ZERO_ADDRESS,
            moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
            pair: pqCertificate.pair,
          }),
        ),
        txHash,
      },
      account,
      deployment,
    );
    assert.deepEqual(migraArtifacts.certificates, [pqCertificate]);
    // A certificate sent to another address, or calldata that does not decode, carries nothing.
    const foreign = extractTxArtifacts({ to: ZERO_ADDRESS, input: bytesToHex(pqCertCalldata), txHash }, account, deployment);
    assert.ok(!Object.hasOwn(foreign, "certificates"));
    const truncated = extractTxArtifacts(
      { to: account, input: bytesToHex(pqCertCalldata.subarray(0, pqCertCalldata.length - 1)), txHash },
      account,
      deployment,
    );
    assert.ok(!Object.hasOwn(truncated, "certificates"));
  });

  it("unwraps only atomic batches sent to the canonical Multicall3 and never swallows a refused batch", async () => {
    const f = await buildSignedChainFixture();
    const { account, deployment } = f;
    const txHash = bytesToHex(seed(0x78));
    const other: Address = "0x5151515151515151515151515151515151515151";
    const checksummedMulticall3 = "0xcA11bde05977b3631167028862bE2a173976CA11" as Address;
    const updData = encodeConfigCalldata({ block: f.block1 });
    const notAtomic = (err: unknown): boolean => err instanceof CodecError && /not atomic/.test(err.message);
    const nestingLimit = (err: unknown): boolean => err instanceof CodecError && /nesting exceeds/.test(err.message);
    const countLimit = (err: unknown): boolean => err instanceof CodecError && /allowed number of calls/.test(err.message);
    const artifactsOf = (to: Address | null, input: Uint8Array) =>
      extractTxArtifacts({ to, input: bytesToHex(input), txHash }, account, deployment);

    assert.equal(MULTICALL3, "0xca11bde05977b3631167028862be2a173976ca11");

    // Non-atomic batches: tryAggregate(false, ...), and aggregate3 / aggregate3Value with allowFailure set on any call.
    assert.throws(() => extractMulticallInnerCalls(encodeTryAggregate(false, [{ to: account, data: updData }])), notAtomic);
    assert.throws(
      () => extractMulticallInnerCalls(encodeAggregate3([{ to: account, allowFailure: true, data: updData }])),
      notAtomic,
    );
    assert.throws(
      () =>
        extractMulticallInnerCalls(
          encodeAggregate3([
            { to: account, allowFailure: false, data: updData },
            { to: other, allowFailure: true, data: new Uint8Array(0) },
          ]),
        ),
      notAtomic,
    );
    assert.throws(
      () =>
        extractMulticallInnerCalls(
          encodeAggregate3Value([{ to: account, allowFailure: true, value: 0n, data: updData }]),
        ),
      notAtomic,
    );
    // The atomic forms are read.
    assert.equal(extractMulticallInnerCalls(encodeTryAggregate(true, [{ to: account, data: updData }])).length, 1);
    assert.equal(
      extractMulticallInnerCalls(encodeAggregate3([{ to: account, allowFailure: false, data: updData }])).length,
      1,
    );

    // blockAndAggregate and tryBlockAndAggregate share the layouts of aggregate and tryAggregate.
    const BLOCK_AND_AGGREGATE = "blockAndAggregate((address,bytes)[])";
    const TRY_BLOCK_AND_AGGREGATE = "tryBlockAndAggregate(bool,(address,bytes)[])";
    assert.equal(selectorOf(BLOCK_AND_AGGREGATE), "0xc3077fa9");
    assert.equal(selectorOf(TRY_BLOCK_AND_AGGREGATE), "0x399542e9");
    const blockAtomic = encodeAggregate([{ to: account, data: updData }], BLOCK_AND_AGGREGATE);
    const tryBlockAtomic = encodeTryAggregate(true, [{ to: account, data: updData }], TRY_BLOCK_AND_AGGREGATE);
    const tryBlockLoose = encodeTryAggregate(false, [{ to: account, data: updData }], TRY_BLOCK_AND_AGGREGATE);
    for (const batch of [blockAtomic, tryBlockAtomic]) {
      const calls = extractMulticallInnerCalls(batch);
      assert.equal(calls.length, 1);
      assert.equal(calls[0]?.to, account.toLowerCase());
      assert.deepEqual(calls[0]?.data, updData);
      assert.equal(artifactsOf(MULTICALL3, batch).updates.length, 1);
    }
    assert.throws(() => extractMulticallInnerCalls(tryBlockLoose), notAtomic);
    assert.throws(() => artifactsOf(MULTICALL3, tryBlockLoose), notAtomic);
    // Nested through Multicall3, both are unwrapped, and tryBlockAndAggregate(false, ...) is refused.
    for (const batch of [blockAtomic, tryBlockAtomic]) {
      const calls = extractMulticallInnerCalls(encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: batch }]));
      assert.equal(calls.length, 1);
      assert.equal(calls[0]?.to, account.toLowerCase());
      assert.deepEqual(calls[0]?.data, updData);
    }
    const nestedBlock = extractMulticallInnerCalls(
      encodeTryAggregate(true, [{ to: MULTICALL3, data: blockAtomic }], TRY_BLOCK_AND_AGGREGATE),
    );
    assert.equal(nestedBlock.length, 1);
    assert.equal(nestedBlock[0]?.to, account.toLowerCase());
    assert.throws(
      () => extractMulticallInnerCalls(encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: tryBlockLoose }])),
      notAtomic,
    );
    assert.throws(
      () => extractMulticallInnerCalls(encodeAggregate([{ to: MULTICALL3, data: tryBlockLoose }], BLOCK_AND_AGGREGATE)),
      notAtomic,
    );
    // Sent to another address, the same calldata is an opaque call.
    const opaqueBlock = extractMulticallInnerCalls(
      encodeAggregate3([{ to: other, allowFailure: false, data: tryBlockLoose }]),
    );
    assert.equal(opaqueBlock.length, 1);
    assert.deepEqual(opaqueBlock[0]?.data, tryBlockLoose);

    // A non-atomic batch nested in an atomic one through Multicall3 is refused, never read as an opaque call.
    const looseInner = encodeTryAggregate(false, [{ to: account, data: updData }]);
    assert.throws(
      () => extractMulticallInnerCalls(encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: looseInner }])),
      notAtomic,
    );

    // A nested call to another address is opaque, whatever its selector: it is neither unwrapped nor refused.
    const atomicInner = encodeAggregate3([{ to: account, allowFailure: false, data: updData }]);
    for (const data of [atomicInner, looseInner]) {
      const calls = extractMulticallInnerCalls(encodeAggregate3([{ to: other, allowFailure: false, data }]));
      assert.equal(calls.length, 1);
      assert.equal(calls[0]?.to, other);
      assert.deepEqual(calls[0]?.data, data);
    }
    const throughMulticall3 = extractMulticallInnerCalls(
      encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: atomicInner }]),
    );
    assert.equal(throughMulticall3.length, 1);
    assert.equal(throughMulticall3[0]?.to, account.toLowerCase());

    // extractTxArtifacts reads a batch only when the transaction is sent to Multicall3, in any letter case.
    assert.equal(artifactsOf(MULTICALL3, atomicInner).updates.length, 1);
    assert.equal(artifactsOf(checksummedMulticall3, atomicInner).updates.length, 1);
    assert.equal(artifactsOf(other, atomicInner).updates.length, 0);
    assert.equal(artifactsOf(deployment.entry, atomicInner).updates.length, 0);
    assert.equal(artifactsOf(null, atomicInner).updates.length, 0);
    assert.equal(artifactsOf(other, looseInner).updates.length, 0);
    // A call to the account itself is still read directly.
    assert.equal(artifactsOf(account, updData).updates.length, 1);

    // A non-atomic batch sent to Multicall3 fails the read: which of its calls took effect cannot be told.
    assert.throws(() => artifactsOf(MULTICALL3, looseInner), notAtomic);
    assert.throws(
      () => artifactsOf(MULTICALL3, encodeAggregate3([{ to: account, allowFailure: true, data: updData }])),
      notAtomic,
    );
    assert.throws(
      () => artifactsOf(MULTICALL3, encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: looseInner }])),
      notAtomic,
    );

    // A batch past the depth or call limits is never dropped as if it carried nothing.
    let deep = atomicInner;
    for (let level = 0; level < 3; level++) {
      deep = encodeAggregate3([{ to: MULTICALL3, allowFailure: false, data: deep }]);
    }
    assert.throws(() => extractMulticallInnerCalls(deep), nestingLimit);
    assert.throws(() => artifactsOf(MULTICALL3, deep), nestingLimit);
    const wide = encodeAggregate(Array.from({ length: 65 }, () => ({ to: other, data: new Uint8Array(0) })));
    assert.throws(() => artifactsOf(MULTICALL3, wide), countLimit);
    assert.equal(artifactsOf(other, wide).updates.length, 0);

    // Malformed calldata reverts in Multicall3: it carries nothing and does not fail the read.
    assert.equal(artifactsOf(MULTICALL3, atomicInner.subarray(0, atomicInner.length - 40)).updates.length, 0);

    // Inside a user operation the same rules hold for each call of the ERC-4337 port.
    const handleOps = (to: Address, data: Uint8Array): Uint8Array =>
      encodePackedUserOps(
        [
          {
            sender: account,
            initCode: new Uint8Array(0),
            callData: encodeExecute4337Calldata({
              expectedConfig: f.c0,
              expectedUpdateNonce: 0,
              calls: [{ to, value: 0n, minCallGas: 50_000, data: bytesToHex(data) }],
            }),
            signature: new Uint8Array(0),
          },
        ],
        other,
      );
    const viaPort = artifactsOf(ENTRYPOINT, handleOps(MULTICALL3, atomicInner));
    assert.equal(viaPort.userOps?.[0]?.execution.updates.length, 1);
    assert.equal(artifactsOf(ENTRYPOINT, handleOps(other, atomicInner)).userOps?.[0]?.execution.updates.length, 0);
    assert.throws(() => artifactsOf(ENTRYPOINT, handleOps(MULTICALL3, looseInner)), notAtomic);
    assert.throws(() => artifactsOf(ENTRYPOINT, handleOps(MULTICALL3, deep)), nestingLimit);
  });

  it("exports isGlauxErrorLike, which recognizes the errors of either build by their code", () => {
    assert.equal(typeof isGlauxErrorLike, "function");
    for (const error of [
      new GlauxError("x"),
      new CodecError("x"),
      new CommitmentError("x"),
      new EquivocationError("x"),
      new Eip5792Error("x"),
    ]) {
      assert.equal(isGlauxErrorLike(error), true);
    }
    // An error of the other build is not an instance of this one, yet carries a code of the SDK.
    const foreign = Object.assign(new Error("other build"), { code: "CODEC" });
    assert.equal(foreign instanceof GlauxError, false);
    assert.equal(isGlauxErrorLike(foreign), true);
    assert.equal(isGlauxErrorLike(Object.assign(new Error("x"), { code: "ENOENT" })), false);
    assert.equal(isGlauxErrorLike(Object.assign(new Error("x"), { code: 1 })), false);
    assert.equal(isGlauxErrorLike(new Error("x")), false);
    assert.equal(isGlauxErrorLike({ name: "CodecError", message: "x", code: "CODEC" }), false);
    assert.equal(isGlauxErrorLike(undefined), false);
  });
});

describe("Recovery chain reconstruction and authenticated discovery", () => {
  it("reconstructs full birth -> updates -> pq_changes, merges with descriptor, and enforces discovery authentication", async () => {
    const f = await buildSignedChainFixture();
    const { deployment, account } = f;
    const pinnedHash = bytesToHex(seed(0xcc));
    const cloneCode = bytesToHex(cloneRuntime(deployment.implementation));
    const spooferAddr: Address = "0x9999999999999999999999999999999999999999";
    const tieAddr: Address = "0x8888888888888888888888888888888888888888";

    const txBirth = bytesToHex(seed(0x01));
    const txUpd1 = bytesToHex(seed(0x02));
    const txUpd2 = bytesToHex(seed(0x03));
    const txPq2 = bytesToHex(seed(0x04));
    const txSpoof = bytesToHex(seed(0x05));

    const txs = new Map<Hex32, Record<string, unknown>>([
      [
        txBirth,
        {
          to: deployment.entry,
          input: bytesToHex(
            encodeGlauxEntryCalldata({
              c: f.c0,
              birth: f.birthSegment,
              accountCallData: "0x",
            }),
          ),
        },
      ],
      [txUpd1, { to: account, input: bytesToHex(encodeConfigCalldata({ block: f.block1 })) }],
      [txUpd2, { to: account, input: bytesToHex(encodeConfigCalldata({ block: f.block2 })) }],
      [txPq2, { to: account, input: bytesToHex(f.pqCertCalldata) }],
      [txSpoof, { to: spooferAddr, input: "0x" }],
    ]);

    const configuredBirthLog = {
      address: account,
      topics: [TOPIC_CONFIGURED],
      data: bytesToHex(
        concatBytes(
          uintToBytes(3n, 32),
          hexToBytes(f.slots0[0]),
          hexToBytes(f.slots0[1]),
          hexToBytes(f.slots0[2]),
          new Uint8Array(32),
          uintToBytes(0n, 32),
          new Uint8Array(128),
          new Uint8Array(32),
        ),
      ),
      blockNumber: "0xa",
      transactionHash: txBirth,
      logIndex: "0x0",
    };
    const key1Log = {
      address: account,
      topics: [TOPIC_KEY_CHANGED],
      data: bytesToHex(concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(0n, 32), hexToBytes(f.candRep.slotHash), hexToBytes(f.salt1))),
      blockNumber: "0xb",
      transactionHash: txUpd1,
      logIndex: "0x0",
    };
    const pq1FromInitResLog = {
      address: account,
      topics: [TOPIC_PQ_CHANGED],
      data: bytesToHex(concatBytes(uintToBytes(1n, 32), ...f.keyIds1.map((k) => hexToBytes(k)))),
      blockNumber: "0xc",
      transactionHash: txUpd2,
      logIndex: "0x0",
    };
    const key2Log = {
      address: account,
      topics: [TOPIC_KEY_CHANGED],
      data: bytesToHex(concatBytes(uintToBytes(2n, 32), uintToBytes(4n, 32), uintToBytes(0n, 32), hexToBytes(f.pqRoot1), hexToBytes(f.salt2))),
      blockNumber: "0xc",
      transactionHash: txUpd2,
      logIndex: "0x1",
    };
    const pq2Log = {
      address: account,
      topics: [TOPIC_PQ_CHANGED],
      data: bytesToHex(concatBytes(uintToBytes(2n, 32), ...f.keyIds2.map((k) => hexToBytes(k)))),
      blockNumber: "0xd",
      transactionHash: txPq2,
      logIndex: "0x0",
    };
    const discoverMineLog = {
      address: account,
      topics: [TOPIC_DISCOVER, f.s0.slotHash],
      data: "0x",
      blockNumber: "0xa",
      transactionHash: txBirth,
      logIndex: "0x1",
    };
    const discoverReplacementLog = {
      ...discoverMineLog,
      topics: [TOPIC_DISCOVER, f.candRep.slotHash],
      blockNumber: "0xb",
      transactionHash: txUpd1,
      logIndex: "0x1",
    };
    const discoverSpoofLog = {
      address: spooferAddr,
      topics: [TOPIC_DISCOVER, f.s0.slotHash],
      data: "0x",
      blockNumber: "0xe",
      transactionHash: txSpoof,
      logIndex: "0x0",
    };
    const spoofConfiguredLog = {
      address: spooferAddr,
      topics: [TOPIC_CONFIGURED],
      data: configuredBirthLog.data,
      blockNumber: "0xe",
      transactionHash: txSpoof,
      logIndex: "0x1",
    };

    const liveStateWord = bytesToHex(uintToBytes((BigInt(f.c3) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (2n << 40n), 32)) as Hex32;
    const historicalState = bytesToHex(uintToBytes((BigInt(f.c1) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (1n << 40n), 32));
    const historicalHash = bytesToHex(seed(0xaa));
    let failRpcOnAccount = false;
    let historyScans = 0;

    const provider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") {
          return `0x${CHAIN_ID.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          if (params?.[0] === "0xb") return { number: "0xb", hash: historicalHash, timestamp: "0x6553f100" };
          return { number: "0x14", hash: pinnedHash, timestamp: "0x6553f100" };
        }
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (addr.toLowerCase() === account.toLowerCase()) {
            if (failRpcOnAccount) {
              throw new Error("rpc down");
            }
            return cloneCode;
          }
          if (addr.toLowerCase() === deployment.implementation.toLowerCase()) {
            return IMPLEMENTATION_CODE;
          }
          if (addr.toLowerCase() === spooferAddr.toLowerCase()) {
            return "0x60006000";
          }
          if (addr.toLowerCase() === tieAddr.toLowerCase()) {
            return cloneCode;
          }
          return "0x";
        }
        if (method === "eth_call") {
          const [tx, block] = params as readonly [{ to: Address; data: Hex }, string];
          if (tx.data === ABI_STATE) {
            return block === "0xb" ? historicalState : liveStateWord;
          }
          if (tx.data === ABI_PQ_ROOT) {
            return block === "0xb" ? ZERO_WORD : f.pqRoot2;
          }
          if (tx.data === ABI_MODULE) {
            return bytesToHex(new Uint8Array(96));
          }
        }
        if (method === "eth_getLogs") {
          const [filter] = params as readonly [{ address?: Address; topics?: readonly unknown[]; toBlock: string }];
          const topic0 = filter.topics?.[0];
          if (topic0 === TOPIC_DISCOVER) {
            const wanted = filter.topics?.[1] as readonly Hex32[];
            const secondSlot = { ...discoverMineLog, topics: [TOPIC_DISCOVER, f.s1.slotHash], logIndex: "0x2" };
            return [discoverMineLog, discoverSpoofLog, discoverReplacementLog, secondSlot]
              .filter((log) => wanted.includes(log.topics[1]!));
          }
          if (topic0 === TOPIC_CONFIGURED && filter.address === undefined) {
            return [configuredBirthLog, spoofConfiguredLog];
          }
          historyScans += 1;
          return [configuredBirthLog, key1Log, key2Log, pq1FromInitResLog, pq2Log]
            .filter((log) => BigInt(log.blockNumber) <= BigInt(filter.toBlock));
        }
        if (method === "eth_getTransactionByHash") {
          const [h] = params as readonly [Hex32];
          return txs.get(h) ?? null;
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    // 1. reconstructChainState
    const view = await reconstructChainState({
      provider,
      account,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
      blockHash: pinnedHash,
    });
    assert.equal(view.updates.length, 2);
    assert.equal(view.pqChanges.length, 1);
    assert.equal(view.pqChanges[0]?.pq_epoch, 2);
    assert.equal(view.pqEpoch, 2);
    assert.equal(view.commitment, f.c3);
    assert.ok(view.descriptor !== undefined);
    // The change carries the certificate of the glaux.pqCert calldata, under its PqOpening: the replay verified it.
    assert.equal(view.pqChanges[0]?.certificate, f.certificateHex);
    assert.equal(view.descriptor.pq_changes[0]?.certificate, f.certificateHex);
    assert.equal(validateRecoveryDescriptor(view.descriptor, { trustedManifest: TRUSTED_MANIFEST }).pqEpoch, 2);

    // Distinct core and scheme records after upgrade; the last event must match the pinned core record.
    const target = "0x1212121212121212121212121212121212121212";
    const scheme = "0x3434343434343434343434343434343434343434";
    const hash = bytesToHex(keccak_256(hexToBytes(IMPLEMENTATION_CODE)));
    const coreRecord = bytesToHex(concatBytes(wordAddress(target), uintToBytes(12n, 32), hexToBytes(hash)));
    const eventData = bytesToHex(concatBytes(uintToBytes(12n, 32), wordAddress(target), hexToBytes(hash)));
    let claimed = eventData;
    let targetCode = IMPLEMENTATION_CODE;
    let packedScheme = bytesToHex(uintToBytes((9n << 160n) | BigInt(scheme), 32));
    const upgraded: Eip1193Provider = { async request(req) {
      if (req.method === "eth_getLogs") return [...await provider.request(req) as unknown[], {
        address: account, topics: [EVENT_UPGRADED], data: claimed, blockNumber: "0x14", transactionHash: txSpoof, logIndex: "0x3",
      }];
      if (req.method === "eth_getCode" && req.params?.[0] === target) return targetCode;
      if (req.method === "eth_getCode" && req.params?.[0] === scheme) return IMPLEMENTATION_CODE;
      if (req.method === "eth_getStorageAt") {
        assert.equal(req.params?.[0], account);
        assert.equal(req.params?.[2], "0x14");
        if (req.params?.[1] === PUBLISHED_SLOT) return bytesToHex(uintToBytes((1n << 48n) | 2n, 32));
        if (req.params?.[1] === PQ_SCHEME_SLOT) return packedScheme;
        assert.equal(req.params?.[1], PQ_SCHEME_HASH_SLOT);
        return hash;
      }
      if (req.method === "eth_call") {
        const [tx] = req.params as readonly [{ data: Hex }];
        if (tx.data === ABI_STATE) return bytesToHex(uintToBytes(BigInt(liveStateWord) | MODE_PQ | UPGRADED, 32));
        if (tx.data === ABI_MODULE) return coreRecord;
      }
      return provider.request(req);
    } };
    const options = { provider: upgraded, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n };
    const recovered = await reconstructChainState(options);
    assert.ok(recovered.descriptor);
    assert.equal(recovered.state.moduleAddress, target);
    assert.equal(recovered.state.schemeAddress, scheme);
    assert.equal(recovered.state.schemeEpoch, 9);
    assert.equal(recovered.state.schemeAvailable, true);
    assert.deepEqual(parseRecoveryDescriptor(serializeRecoveryDescriptor(recovered.descriptor)).snapshots[0]?.upgrade,
      { epoch: 12, target, code_hash: hash, scheme, scheme_epoch: 9, scheme_code_hash: hash,
        publication_key: bytesToHex(uintToBytes((1n << 48n) | 2n, 32)) });
    targetCode = "0x";
    const unavailable = await verifyCloneAtBlock(upgraded, account, deployment, TRUSTED_MANIFEST, "0x14");
    assert.equal(unavailable.moduleAvailable, false);
    assert.equal(unavailable.schemeAvailable, true);
    claimed = bytesToHex(concatBytes(uintToBytes(13n, 32), wordAddress(target), hexToBytes(hash)));
    await assert.rejects(reconstructChainState(options), /disagrees with the pinned core/);
    packedScheme = bytesToHex(uintToBytes(1n << 192n, 32));
    await assert.rejects(reconstructChainState(options), /reserved bits/);
    packedScheme = "0x00";
    await assert.rejects(reconstructChainState(options), /32 bytes/);

    // A glaux.migra call carries its certificates under a PqOpening already: the change is bound the same way.
    const migraCalldata = encodeMigraCalldata({
      certificates: [f.pqCertificate],
      opening: { pqEpoch: 2, keyIds: f.keyIds2 },
      module: ZERO_ADDRESS,
      moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD,
      pair: f.pqCertificate.pair,
    });
    const pqCertTx = txs.get(txPq2);
    txs.set(txPq2, { to: account, input: bytesToHex(migraCalldata) });
    const migraView = await reconstructChainState({
      provider,
      account,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
    });
    assert.equal(migraView.pqChanges[0]?.certificate, f.certificateHex);

    // A PqChanged whose transaction carries no certificate cannot be bound: the certificate must come from a
    // descriptor. A certificate that disagrees with its log, or one that no log accounts for, is refused.
    const reconstructAgain = () =>
      reconstructChainState({ provider, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n });
    txs.set(txPq2, { to: account, input: "0x" });
    await assert.rejects(
      reconstructAgain,
      (err: unknown) =>
        err instanceof GlauxError && !(err instanceof CommitmentError) && /has no certificate/.test(err.message),
    );
    const laterCertificate: PqCertificate = { ...f.pqCertificate, opening: { pqEpoch: 2, keyIds: f.keyIds1 } };
    txs.set(txPq2, {
      to: account,
      input: bytesToHex(encodePqCertCalldata({ modePq: true, certificates: [laterCertificate] })),
    });
    await assert.rejects(reconstructAgain, (err: unknown) => err instanceof CommitmentError && /disagrees/.test(err.message));
    txs.set(txPq2, {
      to: account,
      input: bytesToHex(encodePqCertCalldata({ modePq: false, certificates: [f.hashCertificate, f.hashCertificate] })),
    });
    await assert.rejects(
      reconstructAgain,
      (err: unknown) => err instanceof CommitmentError && /each certificate emits one/.test(err.message),
    );
    assert.ok(pqCertTx !== undefined);
    txs.set(txPq2, pqCertTx);

    // 2. reconstructWithDescriptor detects rollback/ahead pq_epoch & conflicting blockHash, merges cleanly otherwise
    const mergedView = await reconstructWithDescriptor({
      provider,
      account,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
      descriptor: view.descriptor,
    });
    assert.equal(mergedView.descriptor?.snapshots[0]?.pq_epoch, 2);
    assert.equal(view.descriptor.protocol_version, "0.5.0");
    const legacy = { ...view.descriptor, protocol_version: "0.3.0" };
    assert.equal(parseRecoveryDescriptor(serializeRecoveryDescriptor(legacy)).protocol_version, "0.3.0");
    const historicalOptions = { provider, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 11n };
    const historicalView = await reconstructWithDescriptor({ ...historicalOptions, descriptor: view.descriptor });
    assert.equal(historicalView.blockHash, historicalHash);
    assert.equal(historicalView.state.updateNonce, 1);
    assert.equal(historicalView.pqEpoch, 0);
    const mutableHistoricalOptions = { ...historicalOptions, descriptor: view.descriptor };
    mutableHistoricalOptions.provider = {
      async request(req) {
        if (req.method === "eth_chainId") {
          Reflect.deleteProperty(mutableHistoricalOptions, "toBlock");
        }
        return provider.request(req);
      },
    };
    assert.equal((await reconstructWithDescriptor(mutableHistoricalOptions)).blockNumber, 11n);
    const earlierSnapshot = historicalView.descriptor?.snapshots.find((snapshot) => snapshot.block_number === 11n);
    assert.ok(earlierSnapshot);
    for (const chainId of [earlierSnapshot.chain_id, Number(earlierSnapshot.chain_id)]) {
      // The descriptor reader accepts safe JavaScript integers as well as bigint.
      const orphaned = { ...earlierSnapshot, chain_id: chainId, block_hash: ZERO_WORD } as typeof earlierSnapshot;
      await assert.rejects(
        () => reconstructWithDescriptor({
          provider, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n,
          descriptor: { ...view.descriptor!, snapshots: [orphaned] },
        }),
        EquivocationError,
      );
    }

    const mutableSnapshot = { ...earlierSnapshot };
    let mutableSnapshotChecked = false;
    const changingProvider: Eip1193Provider = {
      async request(req) {
        if (req.method === "eth_getBlockByNumber" && req.params?.[0] === "0x14" && mutableSnapshotChecked) {
          mutableSnapshot.block_hash = ZERO_WORD;
        }
        if (req.method === "eth_getBlockByNumber" && req.params?.[0] === "0xb") {
          mutableSnapshotChecked = true;
        }
        return provider.request(req);
      },
    };
    const stableView = await reconstructWithDescriptor({
      provider: changingProvider, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n,
      descriptor: { ...view.descriptor, snapshots: [mutableSnapshot] },
    });
    assert.equal(mutableSnapshot.block_hash, ZERO_WORD);
    assert.equal(stableView.descriptor?.snapshots[0]?.block_hash, historicalHash);

    const aheadDescriptor: RecoveryDescriptor = {
      schema: DESCRIPTOR_SCHEMA,
      protocol_version: DEFAULT_PROTOCOL_VERSION,
      account,
      deployment,
      birth: view.descriptor.birth,
      updates: view.descriptor.updates,
      pq_changes: [
        ...view.descriptor.pq_changes,
        { after_update_nonce: 2, pq_epoch: 3, key_ids: f.keyIds1 },
      ],
      snapshots: [
        {
          ...view.descriptor.snapshots[0]!,
          pq_epoch: 3,
          commitment: commitC(3, f.slots1, commitX(pqRoot(3, f.keyIds1), f.salt2)),
          pq_root: pqRoot(3, f.keyIds1),
        },
      ],
    };
    await assert.rejects(
      () =>
        reconstructWithDescriptor({
          provider,
          account,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 20n,
          descriptor: aheadDescriptor,
        }),
      CommitmentError,
    );

    // 3. Discovery excludes spoofer and increments rejectedCount, and propagates transport failures
    const byTopic = await discoverAccountsByTopic0({
      provider,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
    });
    assert.equal(byTopic.candidates.length, 1);
    assert.equal(byTopic.candidates[0]?.account, account);
    assert.equal(byTopic.metrics.rejectedCount, 1);

    const discoveryOptions = { provider, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n };
    const retired = await discoverAccountsBySlotHash({ ...discoveryOptions, slotHashes: [f.s0.slotHash] });
    assert.equal(retired.candidates.length, 0);
    assert.equal(retired.metrics.rejectedCount, 2);
    await assert.rejects(() => discoverAccount({ ...discoveryOptions, slotHashes: [f.s0.slotHash] }), /no account/);
    historyScans = 0;
    const bySlot = await discoverAccountsBySlotHash({
      provider,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
      slotHashes: [f.s0.slotHash, f.candRep.slotHash],
    });
    assert.equal(bySlot.candidates.length, 1);
    assert.equal(bySlot.candidates[0]?.account, account);
    assert.equal(bySlot.candidates[0]?.slotHash, f.candRep.slotHash);
    assert.equal(bySlot.metrics.rejectedCount, 2);
    assert.equal(historyScans, 1);

    // High-level discovery returns the pinned view for the replacement key.
    const discovered = await discoverAccount({
      provider,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
      slotHashes: [f.candRep.slotHash],
    });
    assert.equal(discovered.account, account);
    assert.equal(discovered.pqEpoch, 2);
    const bounded = { ...discoveryOptions, maxCandidates: 1 };
    assert.equal((await discoverAccount({ ...bounded, slotHashes: [f.candRep.slotHash] })).account, account);
    await assert.rejects(discoverAccount({ ...bounded, slotHashes: [f.candRep.slotHash, f.s1.slotHash] }), /incomplete/i);

    // RPC error must propagate as GlauxError instead of counting as rejected spoofer
    failRpcOnAccount = true;
    await assert.rejects(
      () =>
        discoverAccountsBySlotHash({
          provider,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 20n,
          slotHashes: [f.s0.slotHash],
        }),
      (err: unknown) => err instanceof GlauxError && !(err instanceof CommitmentError) && !(err instanceof CodecError),
    );
    failRpcOnAccount = false;

    // MODE_PQ on-chain state succeeds when commitment stays at pre-MIGRA c2 while pqRoot moves to pqRoot2,
    // and rejects when live pqRoot diverges from derived history.
    const modePqWord = bytesToHex(
      uintToBytes((BigInt(f.c2) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | MODE_PQ | (2n << 40n), 32),
    ) as Hex32;
    let overridePqRoot: Hex32 | undefined;
    const pqProvider: Eip1193Provider = {
      async request(req) {
        if (req.method === "eth_call") {
          const [tx] = req.params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) {
            return modePqWord;
          }
          if (tx.data === ABI_PQ_ROOT && overridePqRoot !== undefined) {
            return overridePqRoot;
          }
        }
        return provider.request(req);
      },
    };
    const pqView = await reconstructChainState({
      provider: pqProvider,
      account,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 20n,
    });
    assert.equal(pqView.state.modePq, true);
    assert.equal(pqView.pqEpoch, 2);
    assert.equal(pqView.descriptor?.snapshots[0]?.pq_root, f.pqRoot2);

    overridePqRoot = f.pqRoot1;
    await assert.rejects(
      () =>
        reconstructChainState({
          provider: pqProvider,
          account,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 20n,
        }),
      CommitmentError,
    );
    overridePqRoot = undefined;

    // A migrated clone is ineligible for classical discovery even when both addresses report matching logs.
    const tieProvider: Eip1193Provider = {
      async request(req) {
        if (req.method === "eth_call") {
          const [tx] = req.params as readonly [{ to: Address; data: Hex }];
          if (tx.to === tieAddr && tx.data === ABI_STATE) return modePqWord;
        }
        if (req.method === "eth_getLogs") {
          const [filter] = req.params as readonly [{ address?: Address; topics?: readonly unknown[] }];
          if (filter.topics?.[0] === TOPIC_DISCOVER) {
            return [
              discoverReplacementLog,
              {
                ...discoverReplacementLog,
                address: tieAddr,
                transactionHash: txUpd1,
                logIndex: "0x2",
              },
            ];
          }
        }
        return provider.request(req);
      },
    };
    const slotOptions = { ...discoveryOptions, provider: tieProvider, slotHashes: [f.candRep.slotHash] };
    const competing = await discoverAccountsBySlotHash(slotOptions);
    assert.deepEqual(competing.candidates.map((candidate) => candidate.account), [account]);
    assert.equal(competing.metrics.rejectedCount, 1);
    assert.equal((await discoverAccount(slotOptions)).account, account);
    const migratedTopic = await discoverAccountsByTopic0({ ...discoveryOptions, provider: pqProvider });
    assert.equal(migratedTopic.candidates.length, 0);
    assert.equal(migratedTopic.metrics.rejectedCount, 2);
    const inconsistentTopic = await discoverAccountsByTopic0({
      ...discoveryOptions,
      provider: {
        async request(req) {
          const tx = req.params?.[0] as { data?: Hex } | undefined;
          if (req.method === "eth_call" && tx?.data === ABI_PQ_ROOT) return f.pqRoot1;
          return provider.request(req);
        },
      },
    });
    assert.equal(inconsistentTopic.candidates.length, 0);
    assert.equal(inconsistentTopic.metrics.rejectedCount, 2);

    const untrustedBytecode = await discoverAccountsBySlotHash({
      ...discoveryOptions, trustedManifest: TEST_MANIFEST, slotHashes: [f.candRep.slotHash],
    });
    assert.equal(untrustedBytecode.candidates.length, 0);
    assert.equal(untrustedBytecode.metrics.rejectedCount, 1);
    await assert.rejects(
      () => verifyCloneAtBlock(provider, account, deployment, TEST_MANIFEST, "0x14"),
      { name: "CommitmentError", message: "the implementation code hash does not match the trusted manifest" },
    );
  });

  it("extracts handleOps initCode/signature births, settles reverted UserOps, and filters foreign SEL_INIT", async () => {
    const f = await buildSignedChainFixture();
    const { deployment, account } = f;
    const pinnedHash = bytesToHex(seed(0xdd));
    const cloneCode = bytesToHex(cloneRuntime(deployment.implementation));
    const foreignAccount: Address = "0x4444444444444444444444444444444444444444";
    const userOpTopic = bytesToHex(keccak_256(utf8ToBytes("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")));

    const initCode = concatBytes(
      hexToBytes(deployment.entry),
      encodeGlauxEntryCalldata({ c: f.c0, birth: f.birthSegment, accountCallData: "0x" }),
    );
    const dummySig0 = await f.s1.signDigest(seed(0x55));
    const dummySig1 = await f.s2.signDigest(seed(0x55));
    const dummySigBytes = encodeUserOpSignature({
      validUntil: 1000n,
      opening: { n: 3, i0: 1, i1: 2, key0: { kind: f.s1.kind, key: f.s1.key }, key1: { kind: f.s2.kind, key: f.s2.key }, slotHashes: f.slots0, x: commitX(ZERO_WORD, ZERO_WORD) },
      sig0: dummySig0,
      sig1: dummySig1,
    });
    const sigWithBirthBytes = encodeUserOpSignature({
      validUntil: 1000n,
      opening: { n: 3, i0: 1, i1: 2, key0: { kind: f.s1.kind, key: f.s1.key }, key1: { kind: f.s2.kind, key: f.s2.key }, slotHashes: f.slots0, x: commitX(ZERO_WORD, ZERO_WORD) },
      sig0: dummySig0,
      sig1: dummySig1,
      birth: f.birthSegment,
    });
    const upd1Cd = encodeConfigCalldata({ block: f.block1 });
    const execOk = encodeExecute4337Calldata({
      expectedConfig: f.c0,
      expectedUpdateNonce: 0,
      calls: [{ to: account, value: 0n, minCallGas: 50_000, data: bytesToHex(upd1Cd) }],
    });
    const execRev = encodeExecute4337Calldata({
      expectedConfig: f.c0,
      expectedUpdateNonce: 0,
      calls: [{ to: account, value: 0n, minCallGas: 50_000, data: bytesToHex(encodeConfigCalldata({ block: f.block2 })) }],
    });

    const handleOpsCd = encodePackedUserOps(
      [
        { sender: account, initCode, callData: execOk, signature: dummySigBytes },
        { sender: account, initCode: new Uint8Array(0), callData: execRev, signature: dummySigBytes },
      ],
      foreignAccount,
    );
    const txBundle = bytesToHex(seed(0x31));
    const artifacts = extractTxArtifacts({ to: ENTRYPOINT, input: bytesToHex(handleOpsCd), txHash: txBundle }, account, deployment);
    assert.ok(artifacts.birth !== undefined);
    assert.equal(artifacts.userOps?.length, 2);

    // Signature-suffix birth via AA10 + bogus foreign SEL_INIT ignored
    const sigBirthArt = extractTxArtifacts(
      {
        to: ENTRYPOINT,
        input: bytesToHex(encodePackedUserOps([{ sender: account, initCode: new Uint8Array(0), callData: new Uint8Array(0), signature: sigWithBirthBytes }], foreignAccount)),
        txHash: txBundle,
      },
      account,
      deployment,
    );
    assert.ok(sigBirthArt.birth !== undefined);
    const bogusSelInit = extractTxArtifacts(
      { to: foreignAccount, input: bytesToHex(encodeInitializeCalldata({ birth: f.birthSegment })), txHash: txBundle },
      foreignAccount,
      deployment,
    );
    assert.equal(bogusSelInit.birth, undefined);

    // Full chain reconstruction over EntryPoint receipt where op0 succeeds and op1 reverts
    const liveState1 = bytesToHex(uintToBytes((BigInt(f.c1) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (1n << 40n), 32)) as Hex32;
    const epProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") return `0x${CHAIN_ID.toString(16)}`;
        if (method === "eth_getBlockByNumber") return { number: "0xa", hash: pinnedHash, timestamp: "0x6553f100" };
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (addr.toLowerCase() === account.toLowerCase()) return cloneCode;
          if (addr.toLowerCase() === deployment.implementation.toLowerCase()) return "0x6001";
          return "0x";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) return liveState1;
          if (tx.data === ABI_PQ_ROOT) return ZERO_WORD;
          if (tx.data === ABI_MODULE) return bytesToHex(new Uint8Array(96));
        }
        if (method === "eth_getLogs") {
          return [
            {
              address: account.toUpperCase().replace(/^0X/, "0x") as Address,
              topics: [TOPIC_CONFIGURED.toUpperCase().replace(/^0X/, "0x") as Hex32],
              data: bytesToHex(concatBytes(uintToBytes(3n, 32), hexToBytes(f.slots0[0]), hexToBytes(f.slots0[1]), hexToBytes(f.slots0[2]), new Uint8Array(32), uintToBytes(0n, 32), new Uint8Array(128), new Uint8Array(32))).toUpperCase().replace(/^0X/, "0x") as Hex,
              blockNumber: "0xa",
              blockHash: pinnedHash.toUpperCase().replace(/^0X/, "0x") as Hex32,
              transactionHash: txBundle,
              logIndex: "0x0",
            },
            {
              address: account,
              topics: [TOPIC_KEY_CHANGED],
              data: bytesToHex(concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(0n, 32), hexToBytes(f.candRep.slotHash), hexToBytes(f.salt1))),
              blockNumber: "0xa",
              blockHash: pinnedHash,
              transactionHash: txBundle,
              logIndex: "0x1",
            },
          ];
        }
        if (method === "eth_getTransactionByHash") {
          return {
            hash: txBundle,
            blockNumber: "0xa",
            blockHash: pinnedHash,
            to: ENTRYPOINT.toUpperCase().replace(/^0X/, "0x"),
            input: bytesToHex(handleOpsCd).toUpperCase().replace(/^0X/, "0x"),
          };
        }
        if (method === "eth_getTransactionReceipt") {
          const mkLog = (idx: string, okVal: bigint) => ({
            address: ENTRYPOINT,
            topics: [userOpTopic, ZERO_WORD, bytesToHex(wordAddress(account)) as Hex32, ZERO_WORD],
            data: bytesToHex(concatBytes(uintToBytes(0n, 32), uintToBytes(okVal, 32), uintToBytes(10n, 32), uintToBytes(20n, 32))),
            blockNumber: "0xa",
            blockHash: pinnedHash,
            transactionHash: txBundle,
            logIndex: idx,
          });
          return {
            transactionHash: txBundle,
            blockNumber: "0xa",
            blockHash: pinnedHash,
            status: "0x1",
            logs: [mkLog("0x2", 1n), mkLog("0x3", 0n)],
          };
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const epView = await reconstructChainState({
      provider: epProvider,
      account,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      toBlock: 10n,
      blockHash: pinnedHash,
    });
    assert.equal(epView.updates.length, 1);
    assert.equal(epView.commitment, f.c1);
  });

  it("enforces fail-closed log/tx equivocation, rollback checks, unanchored checks, 0xef01, and maxCandidates early stop", async () => {
    const f = await buildSignedChainFixture();
    const { deployment, account } = f;
    const pinnedHash = bytesToHex(seed(0xee));
    const altHash = bytesToHex(seed(0xef));
    const cloneCode = bytesToHex(cloneRuntime(deployment.implementation));
    const txBirth = bytesToHex(seed(0x41));
    const txUpd1 = bytesToHex(seed(0x42));

    // chainId 0 & 2-byte 0xef01 rejection
    await assert.rejects(
      () =>
        resolvePinnedBlock({
          async request({ method }) {
            if (method === "eth_chainId") return "0x0";
            throw new Error("unexpected");
          },
        }),
      CodecError,
    );
    await assert.rejects(
      () =>
        verifyCloneAtBlock(
          {
            async request({ method }) {
              if (method === "eth_getBlockByNumber") return { number: "0x14" };
              if (method === "eth_getCode") return "0xef01";
              throw new Error("unexpected");
            },
          },
          account,
          deployment,
          TRUSTED_MANIFEST,
        ),
      CommitmentError,
    );

    // PqChanged(pqEpoch=0) & all-zero keyIds
    await assert.rejects(
      async () =>
        decodePqChangedLog({
          address: account,
          topics: [TOPIC_PQ_CHANGED],
          data: bytesToHex(concatBytes(uintToBytes(0n, 32), ...f.keyIds1.map((k) => hexToBytes(k)))),
          blockNumber: 1n,
          txHash: txBirth,
          logIndex: 0,
        }),
      CodecError,
    );
    await assert.rejects(
      async () =>
        decodePqChangedLog({
          address: account,
          topics: [TOPIC_PQ_CHANGED],
          data: bytesToHex(concatBytes(uintToBytes(1n, 32), new Uint8Array(128))),
          blockNumber: 1n,
          txHash: txBirth,
          logIndex: 0,
        }),
      CodecError,
    );

    // Unanchored account with nonzero history fails CommitmentError
    const forgedUnanchored: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") return `0x${CHAIN_ID.toString(16)}`;
        if (method === "eth_getBlockByNumber") return { number: "0x10", hash: pinnedHash, timestamp: "0x1" };
        if (method === "eth_getCode") {
          const [a] = params as readonly [Address];
          return a.toLowerCase() === account.toLowerCase() ? cloneCode : "0x6001";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) return bytesToHex(uintToBytes(1n << 40n, 32));
          if (tx.data === ABI_PQ_ROOT) return ZERO_WORD;
          if (tx.data === ABI_MODULE) return bytesToHex(new Uint8Array(96));
        }
        if (method === "eth_getLogs") return [];
        throw new Error(`unexpected ${method}`);
      },
    };
    await assert.rejects(
      () => reconstructChainState({ provider: forgedUnanchored, account, deployment, trustedManifest: TRUSTED_MANIFEST }),
      CommitmentError,
    );

    // Discovery skips malformed logs and stops scanning candidates at maxCandidates after verifying the birth.
    let txCalls = 0;
    let logChunks = 0;
    const chunkedDiscoveryProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") return `0x${CHAIN_ID.toString(16)}`;
        if (method === "eth_getBlockByNumber") return { number: "0x19", hash: pinnedHash, timestamp: "0x1" };
        if (method === "eth_getCode") {
          const [a] = params as readonly [Address];
          return a.toLowerCase() === account.toLowerCase() ? cloneCode : "0x6001";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) return bytesToHex(uintToBytes((BigInt(f.c0) & ~((1n << 64n) - 1n)) | ANCHORED, 32));
          if (tx.data === ABI_PQ_ROOT) return ZERO_WORD;
          if (tx.data === ABI_MODULE) return bytesToHex(new Uint8Array(96));
        }
        if (method === "eth_getLogs") {
          const [filter] = params as readonly [{ address?: Address; fromBlock: string }];
          if (filter.address !== undefined) {
            if (filter.fromBlock !== "0x0") return [];
            return [{
              address: account, topics: [TOPIC_CONFIGURED],
              data: configuredData(f.slots0, 0n, [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], ZERO_WORD),
              blockNumber: "0x2", transactionHash: txBirth, logIndex: "0x1",
            }];
          }
          logChunks += 1;
          return [
            // Malformed Discover log (non-empty data): skipped without RPC tx call
            { address: "0x9999999999999999999999999999999999999999", topics: [TOPIC_DISCOVER, f.s0.slotHash], data: "0x01", blockNumber: "0x1", transactionHash: txUpd1, logIndex: "0x0" },
            { address: account, topics: [TOPIC_DISCOVER, f.s0.slotHash], data: "0x", blockNumber: "0x2", transactionHash: txBirth, logIndex: "0x0" },
          ];
        }
        if (method === "eth_getTransactionByHash") {
          txCalls += 1;
          assert.deepEqual(params, [txBirth]);
          return {
            to: deployment.entry,
            input: bytesToHex(encodeGlauxEntryCalldata({ c: f.c0, birth: f.birthSegment, accountCallData: "0x" })),
          };
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const slotRes = await discoverAccountsBySlotHash({
      provider: chunkedDiscoveryProvider,
      deployment,
      trustedManifest: TRUSTED_MANIFEST,
      fromBlock: 0n,
      toBlock: 25n,
      chunkSize: 10,
      maxCandidates: 1,
      slotHashes: [f.s0.slotHash],
    });
    assert.equal(slotRes.candidates.length, 1);
    assert.equal(slotRes.metrics.rejectedCount, 1);
    assert.equal(slotRes.metrics.chunksQueried, 1);
    assert.equal(slotRes.metrics.blocksScanned, 10);
    assert.equal(txCalls, 1);
    assert.equal(logChunks, 1);

    // Equivocation on blockHash across logs and conflicting snapshot block_hash / update_nonce rollback
    const live1 = bytesToHex(uintToBytes((BigInt(f.c1) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (1n << 40n), 32)) as Hex32;
    let injectEquivHash = false;
    let injectPendingTx = false;
    const baseReconstructProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") return `0x${CHAIN_ID.toString(16)}`;
        if (method === "eth_getBlockByNumber") return { number: "0xc", hash: pinnedHash, timestamp: "0x1" };
        if (method === "eth_getCode") {
          const [a] = params as readonly [Address];
          return a.toLowerCase() === account.toLowerCase() ? cloneCode : "0x6001";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) return live1;
          if (tx.data === ABI_PQ_ROOT) return ZERO_WORD;
          if (tx.data === ABI_MODULE) return bytesToHex(new Uint8Array(96));
        }
        if (method === "eth_getLogs") {
          return [
            {
              address: account,
              topics: [TOPIC_CONFIGURED],
              data: bytesToHex(concatBytes(uintToBytes(3n, 32), hexToBytes(f.slots0[0]), hexToBytes(f.slots0[1]), hexToBytes(f.slots0[2]), new Uint8Array(32), uintToBytes(0n, 32), new Uint8Array(128), new Uint8Array(32))),
              blockNumber: "0xa",
              blockHash: altHash,
              transactionHash: txBirth,
              logIndex: "0x0",
            },
            {
              address: account,
              topics: [TOPIC_KEY_CHANGED],
              data: bytesToHex(concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(0n, 32), hexToBytes(f.candRep.slotHash), hexToBytes(f.salt1))),
              blockNumber: "0xa",
              blockHash: injectEquivHash ? pinnedHash : altHash,
              transactionHash: txUpd1,
              logIndex: "0x1",
            },
          ];
        }
        if (method === "eth_getTransactionByHash") {
          const [h] = params as readonly [Hex32];
          if (injectPendingTx) return { hash: h, blockNumber: null, to: deployment.entry, input: "0x" };
          if (h === txBirth) {
            return { hash: txBirth, blockNumber: "0xa", blockHash: altHash, to: deployment.entry, input: bytesToHex(encodeGlauxEntryCalldata({ c: f.c0, birth: f.birthSegment, accountCallData: "0x" })) };
          }
          return { hash: txUpd1, blockNumber: "0xa", blockHash: altHash, to: account, input: bytesToHex(encodeConfigCalldata({ block: f.block1 })) };
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const v1 = await reconstructChainState({ provider: baseReconstructProvider, account, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 12n, blockHash: pinnedHash });

    // Conflicting blockHash in descriptor -> EquivocationError
    await assert.rejects(
      () =>
        reconstructWithDescriptor({
          provider: baseReconstructProvider,
          account,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 12n,
          blockHash: pinnedHash,
          descriptor: { ...v1.descriptor!, snapshots: [{ ...v1.descriptor!.snapshots[0]!, block_hash: altHash }] },
        }),
      EquivocationError,
    );

    // mode_pq rollback: a valid descriptor whose snapshot of the pinned block is in PQ mode while the clone is not
    // -> CommitmentError from the rollback check, past validateRecoveryDescriptor
    await assert.rejects(
      () =>
        reconstructWithDescriptor({
          provider: baseReconstructProvider,
          account,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 12n,
          blockHash: pinnedHash,
          descriptor: {
            ...v1.descriptor!,
            snapshots: [{ ...v1.descriptor!.snapshots[0]!, mode_pq: true }],
          },
        }),
      (err: unknown) => err instanceof CommitmentError && /ahead of the chain/.test(err.message),
    );

    const reconstructPinned = () =>
      reconstructChainState({
        provider: baseReconstructProvider,
        account,
        deployment,
        trustedManifest: TRUSTED_MANIFEST,
        toBlock: 12n,
        blockHash: pinnedHash,
      });

    // Equivocating log blockHash: block 0xa reported with two hashes -> EquivocationError
    injectEquivHash = true;
    await assert.rejects(
      reconstructPinned,
      (err: unknown) => err instanceof EquivocationError && /reported with two hashes/.test(err.message),
    );
    injectEquivHash = false;

    // Pending tx (blockNumber null) although it emitted logs -> GlauxError, not an equivocation
    injectPendingTx = true;
    await assert.rejects(
      reconstructPinned,
      (err: unknown) => err instanceof GlauxError && !(err instanceof EquivocationError) && /is pending/.test(err.message),
    );
    injectPendingTx = false;

    // With both faults cleared, the same provider reconstructs the same history again.
    const again = await reconstructPinned();
    assert.equal(again.updates.length, 1);
    assert.deepEqual(again.descriptor, v1.descriptor);
  });

  it("cross-checks KeyChanged and INIT_RESERVE PqChanged against their blocks, refuses non-atomic batches, and detects a reorganization", async () => {
    const f = await buildSignedChainFixture();
    const { deployment, account } = f;
    const pinnedHash = bytesToHex(seed(0xc1)) as Hex32;
    const reorgHash = bytesToHex(seed(0xc2)) as Hex32;
    const cloneCode = bytesToHex(cloneRuntime(deployment.implementation));
    const txBirth = bytesToHex(seed(0x61)) as Hex32;
    const txUpd1 = bytesToHex(seed(0x62)) as Hex32;
    const txUpd2 = bytesToHex(seed(0x63)) as Hex32;
    const zeroKeys = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD] as const;

    // History: birth, REPLACE slot 0 (update 1), INIT_RESERVE to pqEpoch 1 (update 2). The clone holds c2.
    const keyChangedData = (nonce: bigint, op: bigint, index: bigint, subject: Hex32, newSalt: Hex32): Hex =>
      bytesToHex(
        concatBytes(uintToBytes(nonce, 32), uintToBytes(op, 32), uintToBytes(index, 32), hexToBytes(subject), hexToBytes(newSalt)),
      );
    const pqChangedData = (pqEpoch: bigint, keyIds: readonly Hex32[]): Hex =>
      bytesToHex(concatBytes(uintToBytes(pqEpoch, 32), ...keyIds.map((id) => hexToBytes(id))));
    const defaults = {
      key1: keyChangedData(1n, 1n, 0n, f.candRep.slotHash, f.salt1),
      pq1: pqChangedData(1n, f.keyIds1),
      key2: keyChangedData(2n, 4n, 0n, f.pqRoot1, f.salt2),
    };
    let key1Data = defaults.key1;
    let pq1Data = defaults.pq1;
    let key2Data = defaults.key2;
    const upd1Direct = { to: account, input: bytesToHex(encodeConfigCalldata({ block: f.block1 })) };
    let upd1Tx: Record<string, unknown> = upd1Direct;
    const liveState = bytesToHex(
      uintToBytes((BigInt(f.c2) & ~((1n << 64n) - 1n)) | ANCHORED | ROTATED | (2n << 40n), 32),
    ) as Hex32;

    // The pinned block may be answered with another hash, or on another chain, after the first read.
    let reorgAfterFirstRead = false;
    let switchChainAfterFirstRead = false;
    let blockReads = 0;
    let chainReads = 0;
    let discoveryLogs: Record<string, unknown>[] = [];

    const provider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") {
          chainReads += 1;
          return `0x${(switchChainAfterFirstRead && chainReads > 1 ? CHAIN_ID + 1n : CHAIN_ID).toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          blockReads += 1;
          const hash = reorgAfterFirstRead && blockReads > 1 ? reorgHash : pinnedHash;
          return { number: "0x14", hash, timestamp: "0x6553f100" };
        }
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (addr.toLowerCase() === account.toLowerCase()) {
            return cloneCode;
          }
          return addr.toLowerCase() === deployment.implementation.toLowerCase() ? "0x6001" : "0x";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === ABI_STATE) return liveState;
          if (tx.data === ABI_PQ_ROOT) return f.pqRoot1;
          if (tx.data === ABI_MODULE) return bytesToHex(new Uint8Array(96));
        }
        if (method === "eth_getLogs") {
          const [filter] = params as readonly [{ address?: Address }];
          if (filter.address === undefined) {
            return discoveryLogs;
          }
          return [
            {
              address: account,
              topics: [TOPIC_CONFIGURED],
              data: configuredData(f.slots0, 0n, zeroKeys, ZERO_WORD),
              blockNumber: "0xa",
              transactionHash: txBirth,
              logIndex: "0x0",
            },
            { address: account, topics: [TOPIC_KEY_CHANGED], data: key1Data, blockNumber: "0xb", transactionHash: txUpd1, logIndex: "0x0" },
            { address: account, topics: [TOPIC_PQ_CHANGED], data: pq1Data, blockNumber: "0xc", transactionHash: txUpd2, logIndex: "0x0" },
            { address: account, topics: [TOPIC_KEY_CHANGED], data: key2Data, blockNumber: "0xc", transactionHash: txUpd2, logIndex: "0x1" },
          ];
        }
        if (method === "eth_getTransactionByHash") {
          const [h] = params as readonly [Hex32];
          if (h === txBirth) {
            return {
              to: deployment.entry,
              input: bytesToHex(encodeGlauxEntryCalldata({ c: f.c0, birth: f.birthSegment, accountCallData: "0x" })),
            };
          }
          if (h === txUpd1) {
            return upd1Tx;
          }
          if (h === txUpd2) {
            return { to: account, input: bytesToHex(encodeConfigCalldata({ block: f.block2 })) };
          }
          return null;
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const reconstruct = () => {
      blockReads = 0;
      chainReads = 0;
      return reconstructChainState({
        provider,
        account,
        deployment,
        trustedManifest: TRUSTED_MANIFEST,
        toBlock: 20n,
        blockHash: pinnedHash,
      });
    };
    const refused = async (pattern: RegExp) =>
      assert.rejects(reconstruct, (err: unknown) => err instanceof CommitmentError && pattern.test(err.message));

    // The consistent history reconstructs: the INIT_RESERVE PqChanged is owned by its update, not a pq_change.
    const view = await reconstruct();
    assert.equal(view.updates.length, 2);
    assert.equal(view.pqChanges.length, 0);
    assert.equal(view.pqEpoch, 1);
    assert.equal(view.commitment, f.c2);
    assert.equal(view.blockHash, pinnedHash);
    // The pinned block was read once to pin it and once more after every other read.
    assert.equal(blockReads, 2);

    // KeyChanged must name the slot, the subject and the new salt of the update block it claims.
    key1Data = keyChangedData(1n, 1n, 1n, f.candRep.slotHash, f.salt1);
    await refused(/changes slot 1, its update block changes slot 0/);
    key1Data = keyChangedData(1n, 1n, 0n, f.s0.slotHash, f.salt1);
    await refused(/KeyChanged subject disagrees/);
    key1Data = keyChangedData(1n, 1n, 0n, f.candRep.slotHash, f.salt2);
    await refused(/KeyChanged newSalt disagrees/);
    key1Data = defaults.key1;
    // The subject of INIT_RESERVE is the new PQ root.
    key2Data = keyChangedData(2n, 4n, 0n, f.pqRoot2, f.salt2);
    await refused(/KeyChanged subject disagrees/);
    key2Data = defaults.key2;

    // The PqChanged of INIT_RESERVE must carry the epoch after the reserve it opens and the fingerprints it installs.
    pq1Data = pqChangedData(1n, [f.keyIds1[1], f.keyIds1[0], ZERO_WORD, ZERO_WORD]);
    await refused(/disagrees with the INIT_RESERVE update of its transaction/);
    pq1Data = pqChangedData(2n, f.keyIds1);
    await refused(/disagrees with the INIT_RESERVE update of its transaction/);
    pq1Data = defaults.pq1;
    assert.equal((await reconstruct()).updates.length, 2);

    // Update 1 delivered through an atomic Multicall3 batch is read; a non-atomic one fails the read cleanly.
    upd1Tx = {
      to: MULTICALL3,
      input: bytesToHex(encodeAggregate3([{ to: account, allowFailure: false, data: encodeConfigCalldata({ block: f.block1 }) }])),
    };
    assert.equal((await reconstruct()).updates.length, 2);
    upd1Tx = {
      to: MULTICALL3,
      input: bytesToHex(encodeTryAggregate(false, [{ to: account, data: encodeConfigCalldata({ block: f.block1 }) }])),
    };
    await assert.rejects(reconstruct, (err: unknown) => err instanceof CodecError && /not atomic/.test(err.message));
    // The same batch sent to another address is no batch: the update has no block in its transaction.
    upd1Tx = {
      to: "0x5151515151515151515151515151515151515151",
      input: bytesToHex(encodeAggregate3([{ to: account, allowFailure: false, data: encodeConfigCalldata({ block: f.block1 }) }])),
    };
    await refused(/update 1 has no update block in its transaction/);
    upd1Tx = upd1Direct;

    // The pinned block answered with another hash after the reads: the run is refused as a reorganization.
    reorgAfterFirstRead = true;
    await assert.rejects(
      reconstruct,
      (err: unknown) => err instanceof EquivocationError && /reorganized/.test(err.message) && err.message.includes(reorgHash),
    );
    await assert.rejects(
      () => {
        blockReads = 0;
        chainReads = 0;
        return reconstructWithDescriptor({
          provider,
          account,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 20n,
          descriptor: view.descriptor!,
        });
      },
      (err: unknown) => err instanceof EquivocationError && /reorganized/.test(err.message),
    );
    reorgAfterFirstRead = false;
    switchChainAfterFirstRead = true;
    await assert.rejects(reconstruct, (err: unknown) => err instanceof EquivocationError && /moved from chain/.test(err.message));
    switchChainAfterFirstRead = false;
    assert.equal((await reconstruct()).commitment, f.c2);

    // Discovery by topic counts each rejected emitter once: a spoofer that emitted several Configured events in one
    // transaction counts once, and an account authenticated by one of its events does not count at all, whatever
    // publishConfig events of a later configuration it emitted.
    const spoofer: Address = "0x9999999999999999999999999999999999999999";
    const birthData = configuredData(f.slots0, 0n, zeroKeys, ZERO_WORD);
    const movedData = configuredData(f.slots1, 0n, zeroKeys, f.salt1);
    const discoveryLog = (address: Address, data: Hex, block: string, tx: Hex32, logIndex: string) => ({
      address,
      topics: [TOPIC_CONFIGURED],
      data,
      blockNumber: block,
      transactionHash: tx,
      logIndex,
    });
    discoveryLogs = [
      discoveryLog(spoofer, birthData, "0x5", bytesToHex(seed(0x71)) as Hex32, "0x0"),
      discoveryLog(spoofer, birthData, "0x5", bytesToHex(seed(0x71)) as Hex32, "0x1"),
      discoveryLog(spoofer, movedData, "0x6", bytesToHex(seed(0x72)) as Hex32, "0x0"),
      discoveryLog(account, movedData, "0x7", bytesToHex(seed(0x73)) as Hex32, "0x0"),
      discoveryLog(account, birthData, "0x8", txBirth, "0x0"),
      discoveryLog(account, movedData, "0x9", bytesToHex(seed(0x74)) as Hex32, "0x0"),
      discoveryLog(account, movedData, "0x9", bytesToHex(seed(0x74)) as Hex32, "0x1"),
    ];
    const discover = () => {
      blockReads = 0;
      chainReads = 0;
      return discoverAccountsByTopic0({ provider, deployment, trustedManifest: TRUSTED_MANIFEST, toBlock: 20n });
    };
    const found = await discover();
    assert.deepEqual(
      found.candidates.map((candidate) => candidate.account),
      [account],
    );
    assert.equal(found.metrics.logsMatched, 7);
    assert.equal(found.metrics.authenticatedCount, 1);
    assert.equal(found.metrics.rejectedCount, 1);
    assert.equal(blockReads, 2);

    // Discovery re-reads the pinned block as well.
    reorgAfterFirstRead = true;
    await assert.rejects(discover, (err: unknown) => err instanceof EquivocationError && /reorganized/.test(err.message));
    await assert.rejects(
      () => {
        blockReads = 0;
        chainReads = 0;
        return discoverAccountsBySlotHash({
          provider,
          deployment,
          trustedManifest: TRUSTED_MANIFEST,
          toBlock: 20n,
          slotHashes: [f.s0.slotHash],
        });
      },
      (err: unknown) => err instanceof EquivocationError && /reorganized/.test(err.message),
    );
    reorgAfterFirstRead = false;
  });
});

describe("Upgraded log", () => {
  it("accepts exactly topic0 and three canonical data words", () => {
    const target = TEST_MANIFEST.addresses.I;
    const hash = TEST_MANIFEST.pins.COLD_HASH.value;
    const word = (value: bigint) => bytesToHex(uintToBytes(value, 32));
    const event = { address: TEST_MANIFEST.addresses.C, blockNumber: 8n, txHash: hash, logIndex: 2, topics: [EVENT_UPGRADED],
      data: bytesToHex(concatBytes(uintToBytes(4n, 32), wordAddress(target), hexToBytes(hash))) };
    assert.deepEqual(decodeUpgradedLog(event), { epoch: 4, target, codeHash: hash, blockNumber: 8n, txHash: hash, logIndex: 2 });
    for (const invalid of [{ topics: [ZERO_WORD] }, { topics: [EVENT_UPGRADED, word(4n), word(BigInt(target))], data: hash },
      { removed: true }, { data: hash }, { data: `${event.data}00` as Hex },
      { data: `${word(1n << 32n)}${event.data.slice(66)}` as Hex },
      { data: `${word(4n)}${word(1n << 160n).slice(2)}${hash.slice(2)}` as Hex }]) {
      assert.throws(() => decodeUpgradedLog({ ...event, ...invalid }), CodecError);
    }
    for (const [epoch, destination, codeHash] of [
      [0n, target, hash], [4n, ZERO_ADDRESS, hash], [4n, event.address, hash],
      [4n, target, ZERO_WORD], [4n, target, EMPTY_CODE_HASH],
    ] as const) {
      const data = bytesToHex(concatBytes(uintToBytes(epoch, 32), wordAddress(destination), hexToBytes(codeHash)));
      assert.throws(() => decodeUpgradedLog({ ...event, data }), CodecError);
    }
  });
});
