// SPDX-License-Identifier: MIT

/**
 * Unit tests for `sdk/src/eip5792.ts` (EIP-5792 atomic batching adapter) and `sdk/src/migration.ts`
 * (assisted EOA-to-clone sweep and EIP-7702 delegation refusal).
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BirthSegment,
  type CurveKey,
  type Eip1193Provider,
  type Hex,
  type Hex32,
  ANCHORED,
  ABI_STATE,
  ABI_IS_PQ_MODE,
  ABI_MODULE,
  IID_PQ_RESERVE,
  MODE_PQ,
  PQ_SCHEME_SLOT,
  PQ_SCHEME_HASH_SLOT,
  readAccountCapabilities,
  ABI_SUPPORTS_INTERFACE,
  CALL_DATA_LEN_MAX,
  CodecError,
  CommitmentError,
  EIP5792_ERR_BUNDLE_TOO_LARGE,
  EIP5792_ERR_DUPLICATE_ID,
  EIP5792_ERR_INVALID_PARAMS,
  EIP5792_ERR_UNAUTHORIZED,
  EIP5792_ERR_UNKNOWN_BUNDLE,
  EIP5792_ERR_UNSUPPORTED_CAPABILITY,
  EIP5792_ERR_UNSUPPORTED_CHAIN,
  EIP5792_STATUS_CONFIRMED,
  EIP5792_STATUS_OFFCHAIN_FAILURE,
  EIP5792_STATUS_PENDING,
  EIP5792_STATUS_REVERTED,
  EIP5792_VERSION,
  EIP7702_DELEGATION_PREFIX,
  ENTRYPOINT,
  ERC1155_SAFE_TRANSFER_FROM_SELECTOR,
  ERC20_TRANSFER_SELECTOR,
  ERC721_SAFE_TRANSFER_FROM_SELECTOR,
  Eip5792RpcError,
  GlauxEip5792Adapter,
  InMemorySlhCounterStore,
  KIND_SECP256K1_EIP712,
  LOCK,
  LocalSlhSigner,
  NonCanonicalManifestError,
  P256RawSigner,
  SEL_EXEC4337,
  SEL_SPEND,
  SEL_UPDATE_SPEND,
  Secp256k1Eip712Signer,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  TOPIC_USER_OPERATION_EVENT,
  UPGRADED,
  ZERO_ADDRESS,
  ZERO_WORD,
  assertNotEip7702Delegated,
  birthDigest,
  birthStructHash,
  birthpqDigest,
  bytesToHex,
  callGasThreshold,
  callsHash,
  cloneRuntime,
  concatBytes,
  create2Address,
  decodeEip5792BundleId,
  encodeEip5792BundleId,
  hashOpeningCommitment,
  hexToBytes,
  initHash,
  isEip7702DelegationCode,
  loadDeploymentManifest,
  planEoaSweep,
  pqRoot,
  slhKeygen,
  spendDigest,
  uintToBytes,
} from "../src/index.js";

const CHAIN_BASE_SEPOLIA = 84532n;
const CHAIN_ARB_SEPOLIA = 421614n;
const CHAIN_ETH_SEPOLIA = 11155111n;
const CANDIDATE = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });
const IMPL_ADDR = CANDIDATE.addresses.I;
const IMPL_INIT_HASH = initHash(IMPL_ADDR);
// Synthetic deployment records for the adapter's mocked networks.
const MANIFEST = {
  ...CANDIDATE,
  chains: Object.fromEntries(
    [
      ["base-sepolia", CHAIN_BASE_SEPOLIA],
      ["arbitrum-sepolia", CHAIN_ARB_SEPOLIA],
      ["ethereum-sepolia", CHAIN_ETH_SEPOLIA],
    ].map(([name, chainId]) => [name, {
      chain_id: Number(chainId),
      date: "2026-12-10",
      init_hash: IMPL_INIT_HASH,
      nick: CANDIDATE.deployer,
    }]),
  ),
};
const EOA_ADDR: Address = "0x9999999999999999999999999999999999999999";
const SUBMITTER_ADDR: Address = "0x8888888888888888888888888888888888888888";
const TOKEN_20: Address = "0x5555555555555555555555555555555555555555";
const TOKEN_721: Address = "0x6666666666666666666666666666666666666666";
const TOKEN_1155: Address = "0x7777777777777777777777777777777777777777";
const TARGET_ADDR: Address = "0x4444444444444444444444444444444444444444";

function seed(tag: number): Uint8Array {
  return new Uint8Array(32).fill(tag);
}

async function makeCloneBirth(): Promise<{ account: Address; birth: BirthSegment; commitment: Hex32 }> {
  const s0 = new P256RawSigner(seed(1));
  const s1 = new Secp256k1RawSigner(seed(2));
  const s2 = new Secp256k1Eip712Signer(seed(3));
  const slotHashes = [s0.slotHash, s1.slotHash, s2.slotHash] as const;
  const keyIds: readonly [Hex32, Hex32, Hex32, Hex32] = [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD];
  const opening = { n: 3, slotHashes, pqEpoch: 0, keyIds, salt: ZERO_WORD };
  const c = hashOpeningCommitment(opening);
  const account = create2Address(c, IMPL_INIT_HASH);
  const curveProofs = await Promise.all(
    [s0, s1, s2].map(async (signer, index) => ({
      key: { kind: signer.kind, key: signer.key } satisfies CurveKey,
      sig:
        signer.kind === KIND_SECP256K1_EIP712
          ? await signer.signProof(account, birthStructHash(c, index, signer.slotHash), {
              primaryType: "GlauxBirth",
              message: { config: c, index, subject: signer.slotHash },
            })
          : await signer.signDigest(birthDigest(account, c, index, signer.slotHash)),
    })),
  );
  return { account, birth: { opening, curveProofs, pqProofs: [] }, commitment: c };
}

/** Add the pinned account views used by routing to the submission/receipt RPC fixture. */
function classicalRouting(provider: Eip1193Provider, anchored = () => true): Eip1193Provider {
  return { async request(req) {
    if (req.method === "eth_getCode" && req.params?.[1] !== "latest") {
      return anchored() ? bytesToHex(cloneRuntime(IMPL_ADDR)) : "0x";
    }
    if (req.method === "eth_call") {
      const [tx] = req.params as readonly [{ data: Hex }];
      if (tx.data === ABI_STATE) return bytesToHex(uintToBytes(ANCHORED, 32));
      if (tx.data?.startsWith(ABI_SUPPORTS_INTERFACE)) return ZERO_WORD;
    }
    return provider.request(req);
  } };
}

function makeChainProvider(
  chainId: bigint,
  opts?: {
    anchored?: boolean;
    blockNumber?: bigint;
    timestamp?: bigint;
    receipts?: Map<Hex32, Record<string, unknown>>;
    userOpLogs?: readonly Record<string, unknown>[];
  },
): Eip1193Provider {
  const blockNumber = opts?.blockNumber ?? 100n;
  const timestamp = opts?.timestamp ?? 1_700_000_000n;
  const receipts = opts?.receipts ?? new Map();
  return classicalRouting({
    async request({ method, params }) {
      if (method === "eth_chainId") {
        return `0x${chainId.toString(16)}`;
      }
      if (method === "eth_blockNumber") {
        return `0x${blockNumber.toString(16)}`;
      }
      if (method === "eth_getBlockByNumber") {
        return { number: `0x${blockNumber.toString(16)}`, timestamp: `0x${timestamp.toString(16)}` };
      }
      if (method === "eth_estimateGas") {
        return "0x10000";
      }
      if (method === "eth_call") {
        const [tx] = params as readonly [{ gas?: string }];
        if (tx.gas !== undefined && BigInt(tx.gas) < 25_000n) {
          throw new Error("out of gas");
        }
        return "0x";
      }
      if (method === "eth_getTransactionReceipt") {
        const [txHash] = params as readonly [Hex32];
        return receipts.get(txHash.toLowerCase() as Hex32) ?? null;
      }
      if (method === "eth_getLogs") {
        return opts?.userOpLogs ?? [];
      }
      throw new Error(`unexpected RPC method ${method}`);
    },
  }, () => opts?.anchored ?? true);
}

// ---------------------------------------------------------------------------------------------------------------
// 1. eip5792.ts
// ---------------------------------------------------------------------------------------------------------------

describe("EIP-5792 adapter", () => {
  it("refuses non-canonical manifests without explicit allowNonCanonical opt-in", () => {
    assert.throws(
      () =>
        new GlauxEip5792Adapter({
          chains: [
            {
              chainId: CHAIN_BASE_SEPOLIA,
              provider: makeChainProvider(CHAIN_BASE_SEPOLIA),
              manifest: MANIFEST,
            },
          ],
          getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
          sendNativeSpend: async () => {
            throw new Error("unused");
          },
        }),
      NonCanonicalManifestError,
    );
  });

  it("refuses a manifest that records no deployment on the network", () => {
    const build = (chainId: bigint, manifest: typeof MANIFEST): GlauxEip5792Adapter =>
      new GlauxEip5792Adapter({
        chains: [
          {
            chainId,
            provider: makeChainProvider(chainId),
            manifest,
            allowNonCanonical: true,
          },
        ],
        getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
        sendNativeSpend: async () => {
          throw new Error("unused");
        },
      });
    for (const chainId of [CHAIN_BASE_SEPOLIA, CHAIN_ARB_SEPOLIA, CHAIN_ETH_SEPOLIA, 1n, 10n]) {
      assert.throws(() => build(chainId, CANDIDATE), (error: unknown) => {
        assert.ok(error instanceof CodecError);
        assert.match(error.message, /records no deployment on the network/);
        return true;
      });
    }
    // A manifest with networks is refused on a chain id it does not record, and accepted on one it records.
    assert.throws(() => build(10n, MANIFEST), /records no deployment on the network 10/);
    for (const chainId of [CHAIN_BASE_SEPOLIA, CHAIN_ARB_SEPOLIA, CHAIN_ETH_SEPOLIA]) {
      assert.ok(build(chainId, MANIFEST) instanceof GlauxEip5792Adapter);
    }
  });

  it("reports only genuine capabilities and gates paymasterService cleanly", async () => {
    const pqUnanchored: Address = "0x1212121212121212121212121212121212121212";
    const m0Account: Address = "0x3434343434343434343434343434343434343434";

    const adapter = new GlauxEip5792Adapter({
      chains: [
        {
          chainId: CHAIN_BASE_SEPOLIA,
          provider: makeChainProvider(CHAIN_BASE_SEPOLIA, { anchored: false }),
          manifest: MANIFEST,
          allowNonCanonical: true,
          paymasterUrl: "https://paymaster.example.invalid",
        },
        {
          chainId: CHAIN_ARB_SEPOLIA,
          provider: makeChainProvider(CHAIN_ARB_SEPOLIA),
          manifest: MANIFEST,
          allowNonCanonical: true,
        },
      ],
      getAccountStatus: (addr, cid) => {
        if (addr === pqUnanchored) {
          return { anchored: false, birthPqFingerprints: 2 };
        }
        return { anchored: cid === CHAIN_ARB_SEPOLIA, birthPqFingerprints: 0 };
      },
      sendNativeSpend: async () => {
        throw new Error("unused");
      },
      sendUserOperation: async () => {
        throw new Error("unused");
      },
    });

    const capsM0 = await adapter.wallet_getCapabilities(m0Account);
    assert.deepEqual(capsM0[`0x${CHAIN_BASE_SEPOLIA.toString(16)}`], {
      atomic: { status: "supported" },
      paymasterService: { supported: true },
    });
    assert.deepEqual(capsM0[`0x${CHAIN_ARB_SEPOLIA.toString(16)}`], {
      atomic: { status: "supported" },
    });

    // Unanchored account with m>=1 cannot create via ERC-4337 -> paymasterService omitted.
    const capsPq = await adapter.wallet_getCapabilities(pqUnanchored, [CHAIN_BASE_SEPOLIA]);
    assert.deepEqual(capsPq[`0x${CHAIN_BASE_SEPOLIA.toString(16)}`], {
      atomic: { status: "supported" },
    });
    assert.equal(Object.keys(capsPq).length, 1);
  });

  it("validates pure CALLs, estimates minCallGas, enforces EIP-5792 error codes, and tracks native & 4337 status", async () => {
    const receipts = new Map<Hex32, Record<string, unknown>>();
    let blockTs = 1_700_000_000n;
    const txHashNative = bytesToHex(keccak_256(new Uint8Array([1, 2, 3])));
    const userOpHash = bytesToHex(keccak_256(new Uint8Array([4, 5, 6])));
    const txHash4337 = bytesToHex(keccak_256(new Uint8Array([7, 8, 9])));
    let userOpLogs: Record<string, unknown>[] = [];

    const baseProvider = makeChainProvider(CHAIN_BASE_SEPOLIA, { receipts });
    const dynamicProvider: Eip1193Provider = {
      async request(req) {
        if (req.method === "eth_getBalance" || req.method === "eth_getCode") {
          assert.deepEqual(req.params, [TARGET_ADDR, "latest"]);
          return req.method === "eth_getBalance" ? "0x0" : "0x";
        }
        if (req.method === "eth_getBlockByNumber") {
          return { number: "0x64", timestamp: `0x${blockTs.toString(16)}` };
        }
        if (req.method === "eth_getLogs") {
          return userOpLogs;
        }
        return await baseProvider.request(req);
      },
    };

    const seenNativeSelectors: Hex[] = [];
    let lagFlag = false;
    const validUntil = blockTs + 600n;

    const adapter = new GlauxEip5792Adapter({
      chains: [
        {
          chainId: CHAIN_BASE_SEPOLIA,
          provider: classicalRouting(dynamicProvider),
          manifest: MANIFEST,
          allowNonCanonical: true,
          paymasterUrl: "https://paymaster.example.invalid",
        },
      ],
      getAccountStatus: (addr) =>
        addr === EOA_ADDR ? { anchored: true, birthPqFingerprints: 0, lagsUpdateNonce: lagFlag } : undefined,
      sendNativeSpend: async (req) => {
        seenNativeSelectors.push(req.selector);
        assert.equal(req.submitterPaysGas, true);
        assert.equal(req.calls[0]?.minCallGas, 25_000);
        assert.equal(req.callGasFloor, callGasThreshold(25_000n) + 210_544n);
        return { txHash: txHashNative, submitterAddress: SUBMITTER_ADDR, nonce: 5n, validUntil };
      },
      sendUpdateAndSpend: async (req) => {
        seenNativeSelectors.push(req.selector);
        return { txHash: bytesToHex(seed(0xab)), submitterAddress: SUBMITTER_ADDR, nonce: 6n, validUntil };
      },
      sendUserOperation: async (req) => {
        assert.equal(req.selector, SEL_EXEC4337);
        assert.equal(req.entryPoint, ENTRYPOINT);
        assert.equal(req.paymaster?.configuredUrl, "https://paymaster.example.invalid");
        return { userOpHash, validUntil };
      },
    });

    // Round-trip bundle id encoder/decoder.
    const encodedId = encodeEip5792BundleId(CHAIN_BASE_SEPOLIA, "native", txHashNative);
    assert.deepEqual(decodeEip5792BundleId(encodedId), {
      chainId: CHAIN_BASE_SEPOLIA,
      lane: "native",
      hash: txHashNative,
    });

    // Rejection checks: missing `to` -> 5700, unsupported required cap -> 5700 (NEVER 5750), >255 calls -> 5740,
    // unauthorized -> 4100, unconfigured chain -> 5710.
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: undefined as never, data: "0x" }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, data: "0x", minCallGas: 1000 }],
          capabilities: { customCap: {} },
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: Array.from({ length: 256 }, () => ({ to: TARGET_ADDR, minCallGas: 1000 })),
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_BUNDLE_TOO_LARGE,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: TARGET_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 1000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNAUTHORIZED,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: 1n,
          calls: [{ to: TARGET_ADDR, minCallGas: 1000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CHAIN,
    );

    // 1. Native spend (calls estimateSignedCallGas since minCallGas omitted -> converges to 25_000).
    const nativeSent = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      atomicRequired: true,
      calls: [{ to: TARGET_ADDR, value: 1n, data: "0xdeadbeef" }],
    });
    assert.deepEqual(seenNativeSelectors, [SEL_SPEND]);

    // Pending before expiry
    const sPending = await adapter.wallet_getCallsStatus(nativeSent.id);
    assert.equal(sPending.status, EIP5792_STATUS_PENDING);

    // Receipt with matching anonymous Executed(digest) log -> 200 Confirmed
    const bundle = adapter.getBundle(nativeSent.id);
    assert.ok(bundle !== undefined && bundle.lane === "native");
    const expectedDigest = spendDigest(EOA_ADDR, CHAIN_BASE_SEPOLIA, 5n, validUntil, bundle.callsHash);
    assert.equal(bundle.digest, expectedDigest);
    receipts.set(txHashNative, {
      status: "0x1",
      transactionHash: txHashNative,
      blockHash: ZERO_WORD,
      blockNumber: "0x65",
      gasUsed: "0x5208",
      logs: [{ address: EOA_ADDR, topics: [expectedDigest], data: "0x" }],
    });
    const sConfirmed = await adapter.wallet_getCallsStatus(nativeSent.id);
    assert.equal(sConfirmed.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(sConfirmed.receipts?.[0]?.status, "0x1");

    // 2. Lagging update nonce selects SEL_UPDATE_SPEND and expired without receipt -> 400
    lagFlag = true;
    const laggingSent = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
    });
    assert.equal(seenNativeSelectors[1], SEL_UPDATE_SPEND);
    blockTs = validUntil + 1n;
    const sExpired = await adapter.wallet_getCallsStatus(laggingSent.id);
    assert.equal(sExpired.status, EIP5792_STATUS_OFFCHAIN_FAILURE);
    blockTs = validUntil - 100n;
    lagFlag = false;

    // 3. ERC-4337 paymaster lane checks UserOperationEvent(success=false -> 500, success=true -> 200)
    const opSent = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
      capabilities: { paymasterService: { url: "https://paymaster.example.invalid" } },
    });
    const falseData = bytesToHex(
      concatBytes(uintToBytes(1n, 32), uintToBytes(0n, 32), uintToBytes(1000n, 32), uintToBytes(2000n, 32)),
    );
    const trueData = bytesToHex(
      concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(1000n, 32), uintToBytes(2000n, 32)),
    );
    const senderTopic = bytesToHex(concatBytes(new Uint8Array(12), hexToBytes(EOA_ADDR)));
    const paymasterTopic = bytesToHex(concatBytes(new Uint8Array(12), hexToBytes(SUBMITTER_ADDR)));
    const sponsored = () => {
      const current = adapter.getBundle(opSent.id);
      assert.equal(current?.lane, "erc4337");
      return current?.lane === "erc4337" && current.paymasterSponsored;
    };
    assert.equal(sponsored(), false);
    userOpLogs = [{ transactionHash: txHash4337 }];
    receipts.set(txHash4337, {
      status: "0x1",
      transactionHash: txHash4337,
      blockHash: ZERO_WORD,
      blockNumber: "0x66",
      gasUsed: "0x10000",
      logs: [
        {
          address: ENTRYPOINT,
          topics: [TOPIC_USER_OPERATION_EVENT, userOpHash, senderTopic, paymasterTopic],
          data: falseData,
        },
      ],
    });
    const opFailed = await adapter.wallet_getCallsStatus(opSent.id);
    assert.equal(opFailed.status, EIP5792_STATUS_REVERTED);
    assert.equal(sponsored(), true);

    receipts.set(txHash4337, {
      status: "0x1",
      transactionHash: txHash4337,
      blockHash: ZERO_WORD,
      blockNumber: "0x67",
      gasUsed: "0x10000",
      logs: [
        {
          address: ENTRYPOINT,
          topics: [TOPIC_USER_OPERATION_EVENT, userOpHash, senderTopic, ZERO_WORD],
          data: trueData,
        },
      ],
    });
    const opSucceeded = await adapter.wallet_getCallsStatus(opSent.id);
    assert.equal(opSucceeded.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(opSucceeded.receipts?.[0]?.status, "0x1");
    assert.equal(sponsored(), false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// 2. migration.ts
// ---------------------------------------------------------------------------------------------------------------

describe("EOA migration sweep and EIP-7702 refusal", () => {
  it("detects and refuses EIP-7702 0xef0100 delegation code", async () => {
    const delegation23B = `${EIP7702_DELEGATION_PREFIX}1111111111111111111111111111111111111111` as Hex;
    assert.equal(isEip7702DelegationCode(delegation23B), true);
    assert.equal(isEip7702DelegationCode("0x"), false);
    assert.equal(isEip7702DelegationCode("0xef0100"), true);

    const provider7702: Eip1193Provider = {
      async request({ method }) {
        if (method === "eth_getCode") {
          return delegation23B;
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    await assert.rejects(() => assertNotEip7702Delegated(provider7702, EOA_ADDR), CommitmentError);
  });

  it("plans deterministic EOA-to-clone asset sweep and enforces birth persistence & anti-7702 guards", async () => {
    const { account, birth, commitment } = await makeCloneBirth();
    const delegation23B = `${EIP7702_DELEGATION_PREFIX}1111111111111111111111111111111111111111` as Hex;

    // Must refuse without explicit birthConfirmedPersisted === true.
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          initHash: IMPL_INIT_HASH,
          nativeValueWei: 1_000n,
        }),
      CommitmentError,
    );

    // Must refuse wrong targetClone address.
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: TARGET_ADDR,
          birth,
          initHash: IMPL_INIT_HASH,
          birthConfirmedPersisted: true,
          nativeValueWei: 1_000n,
        }),
      CommitmentError,
    );

    // With provider checking EOA is clean, clone undeployed, and all token contracts have code:
    const cleanProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (addr === EOA_ADDR || addr === account) {
            return "0x";
          }
          return "0x6000";
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    const plan = await planEoaSweep({
      eoa: EOA_ADDR,
      targetClone: account,
      birth,
      impl: IMPL_ADDR,
      birthConfirmedPersisted: true,
      nativeValueWei: 5_000n,
      erc20Transfers: [{ token: TOKEN_20, amount: 250n }],
      erc721Transfers: [{ token: TOKEN_721, tokenId: 7n }],
      erc1155Transfers: [{ token: TOKEN_1155, id: 9n, amount: 3n, data: "0xabcd" }],
      provider: cleanProvider,
    });
    assert.equal(plan.commitment, commitment);
    assert.equal(plan.cloneStatus, "undeployed");
    assert.equal(plan.transactions.length, 4);
    assert.equal(plan.transactions[0]?.data.slice(0, 10), ERC20_TRANSFER_SELECTOR);
    const padAddress = (addr: Address): string => `000000000000000000000000${addr.slice(2).toLowerCase()}`;
    const wordHex = (n: bigint): string => bytesToHex(uintToBytes(n, 32)).slice(2);
    assert.equal(
      plan.transactions[0]?.data,
      `${ERC20_TRANSFER_SELECTOR}${padAddress(account)}${wordHex(250n)}`,
    );
    assert.equal(plan.transactions[1]?.data.slice(0, 10), ERC721_SAFE_TRANSFER_FROM_SELECTOR);
    assert.equal(
      plan.transactions[1]?.data,
      `${ERC721_SAFE_TRANSFER_FROM_SELECTOR}${padAddress(EOA_ADDR)}${padAddress(account)}${wordHex(7n)}`,
    );
    assert.equal(plan.transactions[2]?.data.slice(0, 10), ERC1155_SAFE_TRANSFER_FROM_SELECTOR);
    assert.equal(
      plan.transactions[2]?.data,
      `${ERC1155_SAFE_TRANSFER_FROM_SELECTOR}${padAddress(EOA_ADDR)}${padAddress(account)}${wordHex(9n)}${wordHex(3n)}${wordHex(0xa0n)}${wordHex(2n)}abcd${"0".repeat(60)}`,
    );
    assert.equal(plan.transactions[3]?.to, account);
    assert.equal(plan.transactions[3]?.value, 5_000n);

    // Reject if EOA is EIP-7702 delegated.
    const delegatedEoaProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          return addr === EOA_ADDR ? delegation23B : "0x6000";
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          initHash: IMPL_INIT_HASH,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: delegatedEoaProvider,
        }),
      CommitmentError,
    );

    // Reject unknown field cleanly.
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          initHash: IMPL_INIT_HASH,
          birthConfirmedPersisted: true,
          extra: true,
        } as never),
      CodecError,
    );
  });

  it("enforces clone state, lock flag, token checks, caller buffer copies, and PQ birth proofs", async () => {
    const { account, birth } = await makeCloneBirth();
    const delegation23B = `${EIP7702_DELEGATION_PREFIX}1111111111111111111111111111111111111111` as Hex;
    const expectedClone = bytesToHex(cloneRuntime(IMPL_ADDR));
    const abiStateSel = bytesToHex(keccak_256(new TextEncoder().encode("state()")).subarray(0, 4));
    const abiModuleSel = bytesToHex(keccak_256(new TextEncoder().encode("module()")).subarray(0, 4));
    const moduleAddr: Address = "0x3333333333333333333333333333333333333333";

    assert.equal(isEip7702DelegationCode("0xef01"), true);
    assert.equal(isEip7702DelegationCode("0xef0101"), false);

    // Reject 0xef0100 on targetClone, token contract, and module of anchored clone.
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: {
            async request({ method, params }) {
              if (method === "eth_getBlockByNumber") return { number: "0x42" };
              const [addr] = params as readonly [Address];
              return addr === account ? delegation23B : "0x";
            },
          },
        }),
      CommitmentError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc20Transfers: [{ token: TOKEN_20, amount: 1n }],
          provider: {
            async request({ method, params }) {
              if (method === "eth_getBlockByNumber") return { number: "0x42" };
              const [addr] = params as readonly [Address];
              return addr === TOKEN_20 ? delegation23B : "0x";
            },
          },
        }),
      CommitmentError,
    );

    const makeCloneStateProvider = (opts: {
      cloneCode: Hex;
      stateWord: Hex32;
      moduleCode?: Hex;
    }): Eip1193Provider => ({
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        if (method === "eth_getCode") {
          const [addr] = params as readonly [Address];
          if (addr === account) {
            return opts.cloneCode;
          }
          if (addr === moduleAddr) {
            return opts.moduleCode ?? "0x6000";
          }
          return addr === EOA_ADDR ? "0x" : "0x6000";
        }
        if (method === "eth_call") {
          const [tx] = params as readonly [{ data: Hex }];
          if (tx.data === abiStateSel) {
            return opts.stateWord;
          }
          if (tx.data === abiModuleSel) {
            return bytesToHex(
              concatBytes(
                new Uint8Array(12),
                hexToBytes(moduleAddr),
                new Uint8Array(64),
              ),
            );
          }
        }
        throw new Error(`unexpected ${method}`);
      },
    });

    // deployed_unanchored when clone code matches and state() == 0
    const unanchoredPlan = await planEoaSweep({
      eoa: EOA_ADDR,
      targetClone: account,
      birth,
      impl: IMPL_ADDR,
      birthConfirmedPersisted: true,
      nativeValueWei: 1n,
      provider: makeCloneStateProvider({ cloneCode: expectedClone, stateWord: ZERO_WORD }),
    });
    assert.equal(unanchoredPlan.cloneStatus, "deployed_unanchored");

    // anchored when ANCHORED (bit 60) is set and lock=0/upgraded=0/reserved=0
    const anchoredWord = bytesToHex(uintToBytes(ANCHORED, 32)) as Hex32;
    const anchoredPlan = await planEoaSweep({
      eoa: EOA_ADDR,
      targetClone: account,
      birth,
      impl: IMPL_ADDR,
      birthConfirmedPersisted: true,
      nativeValueWei: 1n,
      provider: makeCloneStateProvider({ cloneCode: expectedClone, stateWord: anchoredWord }),
    });
    assert.equal(anchoredPlan.cloneStatus, "anchored");

    // state.lock === true (LOCK = bit 57) must be rejected on anchored clone
    const lockedWord = bytesToHex(uintToBytes(ANCHORED | LOCK, 32)) as Hex32;
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: makeCloneStateProvider({ cloneCode: expectedClone, stateWord: lockedWord }),
        }),
      CommitmentError,
    );

    // state.upgraded === true (UPGRADED = bit 59) must also be rejected on anchored clone
    const upgradedWord = bytesToHex(uintToBytes(ANCHORED | UPGRADED, 32)) as Hex32;
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: makeCloneStateProvider({ cloneCode: expectedClone, stateWord: upgradedWord }),
        }),
      CommitmentError,
    );

    // 0xef0100 module on anchored clone must be rejected
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: makeCloneStateProvider({
            cloneCode: expectedClone,
            stateWord: anchoredWord,
            moduleCode: delegation23B,
          }),
        }),
      CommitmentError,
    );

    // Altered clone bytecode rejected
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
          provider: makeCloneStateProvider({ cloneCode: "0x6000", stateWord: anchoredWord }),
        }),
      CommitmentError,
    );

    // Token zero code, zero address, self address, duplicate ERC-721, zero amount, birthConfirmedPersisted invalid
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc20Transfers: [{ token: TOKEN_20, amount: 1n }],
          provider: {
            async request({ method }) {
              if (method === "eth_getBlockByNumber") return { number: "0x42" };
              return "0x";
            },
          },
        }),
      CommitmentError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc20Transfers: [{ token: ZERO_ADDRESS, amount: 1n }],
        }),
      CodecError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc20Transfers: [{ token: EOA_ADDR, amount: 1n }],
        }),
      CommitmentError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc721Transfers: [
            { token: TOKEN_721, tokenId: 1n },
            { token: TOKEN_721, tokenId: 1n },
          ],
        }),
      CodecError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          erc1155Transfers: [{ token: TOKEN_1155, id: 1n, amount: 0n }],
        }),
      CodecError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: false as never,
          nativeValueWei: 1n,
        }),
      CommitmentError,
    );
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: account,
          birth,
          impl: IMPL_ADDR,
          birthConfirmedPersisted: "yes" as never,
          nativeValueWei: 1n,
        }),
      CodecError,
    );

    // Defensive copy of caller ERC-1155 Uint8Array data before async suspension resolves
    const mutBuf = new Uint8Array([0x12, 0x34]);
    const mutatingProvider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_getBlockByNumber") return { number: "0x42" };
        mutBuf[0] = 0xff;
        const [addr] = params as readonly [Address];
        return addr === EOA_ADDR || addr === account ? "0x" : "0x6000";
      },
    };
    const bufPlan = await planEoaSweep({
      eoa: EOA_ADDR,
      targetClone: account,
      birth,
      impl: IMPL_ADDR,
      birthConfirmedPersisted: true,
      erc1155Transfers: [{ token: TOKEN_1155, id: 1n, amount: 2n, data: mutBuf }],
      provider: mutatingProvider,
    });
    const padAddr = (addr: Address): string => `000000000000000000000000${addr.slice(2).toLowerCase()}`;
    const word32 = (n: bigint): string => bytesToHex(uintToBytes(n, 32)).slice(2);
    assert.equal(
      bufPlan.transactions[0]?.data,
      `${ERC1155_SAFE_TRANSFER_FROM_SELECTOR}${padAddr(EOA_ADDR)}${padAddr(account)}${word32(1n)}${word32(2n)}${word32(0xa0n)}${word32(2n)}1234${"0".repeat(60)}`,
    );

    // Birth with m >= 1 (valid PQ proof vs corrupted PQ proof)
    const keys = slhKeygen(new Uint8Array(48).fill(11));
    const kid = keys.keyId;
    const s0 = new P256RawSigner(seed(1));
    const s1 = new Secp256k1RawSigner(seed(2));
    const s2 = new Secp256k1Eip712Signer(seed(3));
    const pqKeyIds: readonly [Hex32, Hex32, Hex32, Hex32] = [kid, ZERO_WORD, ZERO_WORD, ZERO_WORD];
    const pqOpening = {
      n: 3,
      slotHashes: [s0.slotHash, s1.slotHash, s2.slotHash] as const,
      pqEpoch: 1,
      keyIds: pqKeyIds,
      salt: ZERO_WORD,
    };
    const pqCommitment = hashOpeningCommitment(pqOpening);
    const pqAccount = create2Address(pqCommitment, IMPL_INIT_HASH);
    assert.ok(pqRoot(1, pqKeyIds) !== ZERO_WORD);
    const slhSigner = new LocalSlhSigner(keys.sk, { counterStore: new InMemorySlhCounterStore() });
    const pqCurveProofs = await Promise.all(
      [s0, s1, s2].map(async (signer, index) => ({
        key: { kind: signer.kind, key: signer.key } satisfies CurveKey,
        sig:
          signer.kind === KIND_SECP256K1_EIP712
            ? await signer.signProof(pqAccount, birthStructHash(pqCommitment, index, signer.slotHash), {
                primaryType: "GlauxBirth",
                message: { config: pqCommitment, index, subject: signer.slotHash },
              })
            : await signer.signDigest(birthDigest(pqAccount, pqCommitment, index, signer.slotHash)),
      })),
    );
    const pqProofSig = await slhSigner.signDigest(birthpqDigest(pqAccount, pqCommitment, 0, kid));
    const pqBirth: BirthSegment = {
      opening: pqOpening,
      curveProofs: pqCurveProofs,
      pqProofs: [{ index: 0, pk: slhSigner.pk, sig: pqProofSig }],
    };
    const pqPlan = await planEoaSweep({
      eoa: EOA_ADDR,
      targetClone: pqAccount,
      birth: pqBirth,
      impl: IMPL_ADDR,
      birthConfirmedPersisted: true,
      nativeValueWei: 1n,
    });
    assert.equal(pqPlan.commitment, pqCommitment);

    const badSig = new Uint8Array(hexToBytes(pqProofSig));
    badSig[0] = (badSig[0] as number) ^ 0xff;
    await assert.rejects(
      () =>
        planEoaSweep({
          eoa: EOA_ADDR,
          targetClone: pqAccount,
          birth: { ...pqBirth, pqProofs: [{ index: 0, pk: slhSigner.pk, sig: badSig }] },
          impl: IMPL_ADDR,
          birthConfirmedPersisted: true,
          nativeValueWei: 1n,
        }),
      CommitmentError,
    );
  });
});

describe("EIP-5792 adapter edge cases, race handling, and estimateGasOptions guard", () => {
  it("reserves a signed hash before the sender broadcasts when the bundle id is derived", async () => {
    const txHash = bytesToHex(seed(0xab));
    const id = encodeEip5792BundleId(CHAIN_BASE_SEPOLIA, "native", txHash);
    let markEntered!: () => void;
    const entered = new Promise<void>((resolve) => { markEntered = resolve; });
    let finish!: () => void;
    const release = new Promise<void>((resolve) => { finish = resolve; });
    let broadcasts = 0;
    const adapter = new GlauxEip5792Adapter({
      chains: [{
        chainId: CHAIN_BASE_SEPOLIA, provider: makeChainProvider(CHAIN_BASE_SEPOLIA),
        manifest: MANIFEST, allowNonCanonical: true,
      }],
      getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
      sendNativeSpend: async (request) => {
        request.reserveBundleId?.(txHash);
        broadcasts += 1;
        if (broadcasts === 1) {
          markEntered();
          await release;
        }
        return { txHash, submitterAddress: SUBMITTER_ADDR, nonce: 0n, validUntil: 1_800_000_000n };
      },
    });
    const params = {
      version: EIP5792_VERSION, from: EOA_ADDR, chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
    } as const;
    const first = adapter.wallet_sendCalls(params);
    await entered;
    const conflicting = await Promise.allSettled([
      adapter.wallet_sendCalls({ ...params, id }),
      adapter.wallet_sendCalls(params),
    ]);
    finish();
    assert.deepEqual(await first, { id });
    for (const result of conflicting) {
      assert.equal(result.status, "rejected");
      assert.equal(result.reason.rpcCode, EIP5792_ERR_DUPLICATE_ID);
    }
    assert.equal(broadcasts, 1);
  });
  it("validates and freezes options.estimateGasOptions at construction", async () => {
    const baseOpts = {
      chains: [
        {
          chainId: CHAIN_BASE_SEPOLIA,
          provider: makeChainProvider(CHAIN_BASE_SEPOLIA),
          manifest: MANIFEST,
          allowNonCanonical: true,
        },
      ],
      getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
      sendNativeSpend: async () => ({
        txHash: ZERO_WORD,
        submitterAddress: SUBMITTER_ADDR,
        nonce: 1n,
        validUntil: 2_000_000_000n,
      }),
    };

    assert.throws(
      () =>
        new GlauxEip5792Adapter({
          ...baseOpts,
          estimateGasOptions: { safetyMargin: 1000n } as never,
        }),
      CodecError,
    );
    assert.throws(
      () =>
        new GlauxEip5792Adapter({
          ...baseOpts,
          estimateGasOptions: { minGas: 50_000n, maxGas: 10_000n },
        }),
      CodecError,
    );
    assert.throws(
      () =>
        new GlauxEip5792Adapter({
          ...baseOpts,
          estimateGasOptions: { minGas: 0n },
        }),
      CodecError,
    );

    const mutableEstimate = { minGas: 25_000n, maxGas: 25_000n };
    let capturedMinGas = 0;
    const adapter = new GlauxEip5792Adapter({
      ...baseOpts,
      estimateGasOptions: mutableEstimate,
      sendNativeSpend: async (req) => {
        capturedMinGas = req.calls[0]?.minCallGas ?? 0;
        return {
          txHash: bytesToHex(keccak_256(new Uint8Array([99]))),
          submitterAddress: SUBMITTER_ADDR,
          nonce: 1n,
          validUntil: 2_000_000_000n,
        };
      },
    });
    // Mutating caller's object after construction must not affect estimation.
    mutableEstimate.minGas = 900_000n;
    mutableEstimate.maxGas = 900_000n;
    await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR }],
    });
    assert.equal(capturedMinGas, 25_000);
  });

  it("handles eth_chainId mismatches, capability/size rejections, native 500, validUntil race, and log lookback/reorg", async () => {
    const receipts = new Map<Hex32, Record<string, unknown>>();
    const beforeExecTopic = bytesToHex(keccak_256(new TextEncoder().encode("BeforeExecution()")));
    const txNativeFail = bytesToHex(keccak_256(new Uint8Array([10])));
    const txNativeNoLog = bytesToHex(keccak_256(new Uint8Array([11])));
    const txRace = bytesToHex(keccak_256(new Uint8Array([12])));
    const userOpHash = bytesToHex(keccak_256(new Uint8Array([13])));
    const txBundle = bytesToHex(keccak_256(new Uint8Array([14])));
    const seenGetLogsFromBlocks: bigint[] = [];

    let liveChainId = CHAIN_BASE_SEPOLIA;
    let blockNumber = 100n;
    let blockTs = 1_700_000_000n;
    let lag = false;
    let pqUnanchored = false;
    let getReceiptCalls = 0;
    let userOpLogs: Record<string, unknown>[] = [];
    const validUntil = blockTs + 600n;

    const provider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") {
          return `0x${liveChainId.toString(16)}`;
        }
        if (method === "eth_blockNumber") {
          return `0x${blockNumber.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          return { number: `0x${blockNumber.toString(16)}`, timestamp: `0x${blockTs.toString(16)}` };
        }
        if (method === "eth_getTransactionReceipt") {
          const [txHash] = params as readonly [Hex32];
          if (txHash === txRace) {
            getReceiptCalls += 1;
            if (getReceiptCalls === 1) {
              return null;
            }
          }
          return receipts.get(txHash.toLowerCase() as Hex32) ?? null;
        }
        if (method === "eth_getLogs") {
          const [filter] = params as readonly [{ address: Address; fromBlock: string }];
          // Native status queries search the account for its Executed log: only the EntryPoint searches are tracked.
          if (filter.address.toLowerCase() !== ENTRYPOINT.toLowerCase()) {
            return [];
          }
          seenGetLogsFromBlocks.push(BigInt(filter.fromBlock));
          return userOpLogs;
        }
        throw new Error(`unexpected ${method}`);
      },
    };

    const nativeHashes = [txNativeFail, txNativeNoLog, txRace];
    let nativeIdx = 0;
    const seenSentCallData: Hex[] = [];
    let onSendNativeMutate: (() => void) | undefined;

    const adapter = new GlauxEip5792Adapter({
      chains: [
        {
          chainId: CHAIN_BASE_SEPOLIA,
          provider: classicalRouting(provider, () => !pqUnanchored),
          manifest: MANIFEST,
          allowNonCanonical: true,
          paymasterUrl: "https://pm.example.invalid",
        },
      ],
      getAccountStatus: () => ({
        anchored: !pqUnanchored,
        birthPqFingerprints: pqUnanchored ? 2 : 0,
        lagsUpdateNonce: lag,
      }),
      sendNativeSpend: async (req) => {
        onSendNativeMutate?.();
        const rawData = req.calls[0]?.data ?? "0x";
        seenSentCallData.push(typeof rawData === "string" ? rawData : bytesToHex(rawData));
        return {
          txHash: nativeHashes[nativeIdx++]!,
          submitterAddress: SUBMITTER_ADDR,
          nonce: 1n,
          validUntil,
        };
      },
      sendUpdateAndSpend: async () => ({
        txHash: nativeHashes[nativeIdx++]!,
        submitterAddress: SUBMITTER_ADDR,
        nonce: 1n,
        validUntil,
      }),
      sendUserOperation: async () => ({ userOpHash, validUntil, paymasterSponsored: true }),
    });

    // lagsUpdateNonce omits paymasterService and refuses required paymasterService with 5700
    lag = true;
    const lagCaps = await adapter.wallet_getCapabilities(EOA_ADDR);
    assert.deepEqual(lagCaps[`0x${CHAIN_BASE_SEPOLIA.toString(16)}`], { atomic: { status: "supported" } });
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
          capabilities: { paymasterService: {} },
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    lag = false;

    // unanchored m >= 1 refuses required paymasterService with 5700
    pqUnanchored = true;
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
          capabilities: { paymasterService: {} },
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    pqUnanchored = false;

    // Invalid version (-32602), non-call type / operation != 0 / call cap (5700), >= 2^24 data (5740)
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: "1.0.0",
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_INVALID_PARAMS,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, type: "delegatecall", minCallGas: 25_000 } as never],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, operation: 1, minCallGas: 25_000 } as never],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000, capabilities: { callCap: {} } }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CAPABILITY,
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, data: new Uint8Array(CALL_DATA_LEN_MAX + 1), minCallGas: 25_000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_BUNDLE_TOO_LARGE,
    );

    // Caller Uint8Array mutation isolation (mutated inside async sender before resolve) & duplicate/unknown ids
    const callDataBuf = new Uint8Array([0xaa, 0xbb]);
    const customId = "0x1234";
    onSendNativeMutate = () => {
      callDataBuf[0] = 0x00;
    };
    await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      id: customId,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, data: callDataBuf, minCallGas: 25_000 }],
    });
    onSendNativeMutate = undefined;
    assert.equal(seenSentCallData[0], "0xaabb");
    const storedFail = adapter.getBundle(customId);
    assert.ok(storedFail !== undefined && storedFail.lane === "native");
    assert.equal(
      storedFail.callsHash,
      callsHash([{ to: TARGET_ADDR, value: 0n, minCallGas: 25_000, data: "0xaabb" }]),
    );
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          id: customId,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_DUPLICATE_ID,
    );
    await assert.rejects(
      () => adapter.wallet_getCallsStatus("0x9999"),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNKNOWN_BUNDLE,
    );

    // Native 500 on status 0x0 and on status 0x1 without Executed(digest)
    receipts.set(txNativeFail, {
      status: "0x0",
      transactionHash: txNativeFail,
      blockHash: ZERO_WORD,
      blockNumber: "0x65",
      gasUsed: "0x5208",
      logs: [{ address: EOA_ADDR, topics: [storedFail.digest], data: "0x" }],
    });
    assert.equal((await adapter.wallet_getCallsStatus(customId)).status, EIP5792_STATUS_REVERTED);

    const noLogRes = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
    });
    receipts.set(txNativeNoLog, {
      status: "0x1",
      transactionHash: txNativeNoLog,
      blockHash: ZERO_WORD,
      blockNumber: "0x66",
      gasUsed: "0x5208",
      logs: [],
    });
    assert.equal((await adapter.wallet_getCallsStatus(noLogRes.id)).status, EIP5792_STATUS_REVERTED);

    // validUntil expiry race: 1st receipt lookup null, chainTimePassed true, 2nd lookup finds receipt -> 200
    const raceRes = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
    });
    const raceBundle = adapter.getBundle(raceRes.id);
    assert.ok(raceBundle !== undefined && raceBundle.lane === "native");
    blockTs = validUntil + 1n;
    receipts.set(txRace, {
      status: "0x1",
      transactionHash: txRace,
      blockHash: ZERO_WORD,
      blockNumber: "0x67",
      gasUsed: "0x5208",
      logs: [{ address: EOA_ADDR, topics: [raceBundle.digest], data: "0x" }],
    });
    assert.equal((await adapter.wallet_getCallsStatus(raceRes.id)).status, EIP5792_STATUS_CONFIRMED);
    blockTs = validUntil - 100n;

    // 4337 16-block lookback (100 -> 84), clamp on lagging RPC (84 -> 70), BeforeExecution slicing, multi-op slicing, re-org reset
    const opRes = await adapter.wallet_sendCalls({
      version: EIP5792_VERSION,
      from: EOA_ADDR,
      chainId: CHAIN_BASE_SEPOLIA,
      calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
      capabilities: { paymasterService: {} },
    });
    const opBundle = adapter.getBundle(opRes.id);
    assert.ok(opBundle !== undefined && opBundle.lane === "erc4337");
    assert.equal(opBundle.fromBlock, 84n);
    assert.equal(opBundle.paymasterSponsored, true);

    // First status query at block 100 asserts raw 16-block lookback (fromBlock === 84n)
    assert.equal((await adapter.wallet_getCallsStatus(opRes.id)).status, EIP5792_STATUS_PENDING);
    assert.equal(seenGetLogsFromBlocks[0], 84n);

    // Lower blockNumber to 70n to assert clamp min(84n, 70n) === 70n, and prove BeforeExecution strips validation logs
    blockNumber = 70n;
    const senderTopic = bytesToHex(concatBytes(new Uint8Array(12), hexToBytes(EOA_ADDR)));
    const otherOpHash = bytesToHex(keccak_256(new Uint8Array([77])));
    const trueData = bytesToHex(
      concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(1000n, 32), uintToBytes(2000n, 32)),
    );
    const appLogPreValidation = { address: TARGET_ADDR, topics: [ZERO_WORD], data: "0x0001" };
    const appLogOther = { address: TARGET_ADDR, topics: [ZERO_WORD], data: "0x1111" };
    const appLogMine = { address: TARGET_ADDR, topics: [ZERO_WORD], data: "0x2222" };
    userOpLogs = [{ transactionHash: txBundle, removed: false }];

    // Case A: our UserOp is first in bundle directly after BeforeExecution (no prior UserOperationEvent)
    receipts.set(txBundle, {
      status: "0x1",
      transactionHash: txBundle,
      blockHash: ZERO_WORD,
      blockNumber: "0x46",
      gasUsed: "0x10000",
      logs: [
        appLogPreValidation,
        { address: ENTRYPOINT, topics: [beforeExecTopic], data: "0x" },
        appLogMine,
        {
          address: ENTRYPOINT,
          topics: [TOPIC_USER_OPERATION_EVENT, userOpHash, senderTopic, ZERO_WORD],
          data: trueData,
        },
      ],
    });
    const firstInBundleStatus = await adapter.wallet_getCallsStatus(opRes.id);
    assert.equal(seenGetLogsFromBlocks[1], 70n);
    assert.equal(firstInBundleStatus.status, EIP5792_STATUS_CONFIRMED);
    const minedBundle = adapter.getBundle(opRes.id);
    assert.ok(minedBundle?.lane === "erc4337");
    assert.equal(minedBundle.paymasterSponsored, false);
    assert.equal(firstInBundleStatus.receipts?.[0]?.logs.length, 2);
    assert.equal(firstInBundleStatus.receipts?.[0]?.logs[0]?.data, "0x2222");

    // Case B: multi-op bundle where otherOpHash precedes our op after BeforeExecution
    receipts.set(txBundle, {
      status: "0x1",
      transactionHash: txBundle,
      blockHash: ZERO_WORD,
      blockNumber: "0x46",
      gasUsed: "0x10000",
      logs: [
        appLogPreValidation,
        { address: ENTRYPOINT, topics: [beforeExecTopic], data: "0x" },
        appLogOther,
        {
          address: ENTRYPOINT,
          topics: [TOPIC_USER_OPERATION_EVENT, otherOpHash, senderTopic, ZERO_WORD],
          data: trueData,
        },
        appLogMine,
        {
          address: ENTRYPOINT,
          topics: [TOPIC_USER_OPERATION_EVENT, userOpHash, senderTopic, ZERO_WORD],
          data: trueData,
        },
      ],
    });
    const opStatus = await adapter.wallet_getCallsStatus(opRes.id);
    assert.equal(opStatus.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(opStatus.receipts?.[0]?.logs.length, 2);
    assert.equal(opStatus.receipts?.[0]?.logs[0]?.data, "0x2222");

    // Re-org: cached tx disappears -> drops back to search (returns PENDING while unexpired)
    receipts.delete(txBundle);
    userOpLogs = [];
    assert.equal((await adapter.wallet_getCallsStatus(opRes.id)).status, EIP5792_STATUS_PENDING);
    const pendingBundle = adapter.getBundle(opRes.id);
    assert.ok(pendingBundle?.lane === "erc4337");
    assert.equal(pendingBundle.paymasterSponsored, true);

    // eth_chainId mismatch across all 3 methods
    liveChainId = CHAIN_ARB_SEPOLIA;
    assert.deepEqual(await adapter.wallet_getCapabilities(EOA_ADDR), {});
    await assert.rejects(
      () =>
        adapter.wallet_sendCalls({
          version: EIP5792_VERSION,
          from: EOA_ADDR,
          chainId: CHAIN_BASE_SEPOLIA,
          calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
        }),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CHAIN,
    );
    await assert.rejects(
      () => adapter.wallet_getCallsStatus(opRes.id),
      (err: unknown) => err instanceof Eip5792RpcError && err.rpcCode === EIP5792_ERR_UNSUPPORTED_CHAIN,
    );
  });
});

describe("EIP-5792 native lane: Executed(digest) lookup after a replacement or a front-run", () => {
  it("records fromBlock at submission and confirms a batch that another transaction executed", async () => {
    const receipts = new Map<Hex32, Record<string, unknown>>();
    const getLogsFilters: { address: Address; topics: readonly Hex32[]; fromBlock: string; toBlock: string }[] = [];
    let executedLogs: Record<string, unknown>[] = [];
    let blockNumber = 200n;
    let blockTs = 1_700_000_000n;
    const validUntil = blockTs + 600n;
    const hashOf = (tag: number): Hex32 => bytesToHex(keccak_256(new Uint8Array([0x5c, tag]))) as Hex32;
    const submitted = [hashOf(1), hashOf(2), hashOf(3), hashOf(4)];
    const speedUp = hashOf(11);
    const frontRun = hashOf(12);
    const decoy = hashOf(13);
    const lateRun = hashOf(14);
    let sent = 0;

    const provider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") {
          return `0x${CHAIN_BASE_SEPOLIA.toString(16)}`;
        }
        if (method === "eth_blockNumber") {
          return `0x${blockNumber.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          return { number: `0x${blockNumber.toString(16)}`, timestamp: `0x${blockTs.toString(16)}` };
        }
        if (method === "eth_getTransactionReceipt") {
          const [txHash] = params as readonly [Hex32];
          return receipts.get(txHash.toLowerCase() as Hex32) ?? null;
        }
        if (method === "eth_getLogs") {
          const [filter] = params as readonly [(typeof getLogsFilters)[number]];
          getLogsFilters.push(filter);
          return executedLogs;
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const adapter = new GlauxEip5792Adapter({
      chains: [{ chainId: CHAIN_BASE_SEPOLIA, provider: classicalRouting(provider), manifest: MANIFEST, allowNonCanonical: true }],
      getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
      sendNativeSpend: async () => {
        const txHash = submitted[sent]!;
        sent += 1;
        return { txHash, submitterAddress: SUBMITTER_ADDR, nonce: BigInt(sent), validUntil };
      },
    });
    const sendBatch = async () => {
      const { id } = await adapter.wallet_sendCalls({
        version: EIP5792_VERSION,
        from: EOA_ADDR,
        chainId: CHAIN_BASE_SEPOLIA,
        calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
      });
      const bundle = adapter.getBundle(id);
      assert.ok(bundle !== undefined && bundle.lane === "native");
      return { id, bundle };
    };
    const executedLog = (digest: Hex32, txHash: Hex32, extra?: Record<string, unknown>) => ({
      address: EOA_ADDR,
      topics: [digest],
      data: "0x",
      transactionHash: txHash,
      blockNumber: "0xc9",
      logIndex: "0x0",
      ...extra,
    });
    const minedReceipt = (txHash: Hex32, status: "0x0" | "0x1", logs: readonly Record<string, unknown>[]) => ({
      status,
      transactionHash: txHash,
      blockHash: ZERO_WORD,
      blockNumber: "0xc9",
      gasUsed: "0x5208",
      logs,
    });

    // 1. The native bundle records the block it searches from: 16 blocks before the block read when it was sent.
    const speedUpCase = await sendBatch();
    assert.equal(speedUpCase.bundle.fromBlock, 184n);
    assert.equal(speedUpCase.bundle.txHash, submitted[0]);

    // Nothing mined yet: pending, after an eth_getLogs search of the account for its anonymous Executed(digest).
    assert.equal((await adapter.wallet_getCallsStatus(speedUpCase.id)).status, EIP5792_STATUS_PENDING);
    const search = getLogsFilters.at(-1);
    assert.ok(search !== undefined);
    assert.equal(search.address.toLowerCase(), EOA_ADDR);
    assert.deepEqual(search.topics, [speedUpCase.bundle.digest]);
    assert.equal(BigInt(search.fromBlock), 184n);
    assert.equal(search.toBlock, "latest");

    // 2. Speed-up: the submitted transaction is never mined, a replacement of it is, with Executed(digest).
    const speedUpLog = executedLog(speedUpCase.bundle.digest, speedUp);
    executedLogs = [speedUpLog];
    receipts.set(speedUp, minedReceipt(speedUp, "0x1", [speedUpLog]));
    const confirmedBySpeedUp = await adapter.wallet_getCallsStatus(speedUpCase.id);
    assert.equal(confirmedBySpeedUp.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(confirmedBySpeedUp.receipts?.[0]?.transactionHash, speedUp);
    assert.equal(confirmedBySpeedUp.receipts?.[0]?.status, "0x1");
    assert.equal(confirmedBySpeedUp.receipts?.[0]?.logs.length, 1);

    // 3. Front-run: the submitted transaction reverts because another sender ran the same signed spend first.
    const frontRunCase = await sendBatch();
    receipts.set(submitted[1]!, minedReceipt(submitted[1]!, "0x0", []));
    executedLogs = [];
    const reverted = await adapter.wallet_getCallsStatus(frontRunCase.id);
    assert.equal(reverted.status, EIP5792_STATUS_REVERTED);
    assert.equal(reverted.receipts?.[0]?.transactionHash, submitted[1]);
    assert.equal(reverted.receipts?.[0]?.status, "0x0");

    const frontRunLog = executedLog(frontRunCase.bundle.digest, frontRun);
    // A removed log, a log with data, a log of another digest, and a log whose transaction does not hold it are
    // not evidence: only the receipt of the transaction a log points to decides.
    executedLogs = [
      executedLog(frontRunCase.bundle.digest, frontRun, { removed: true }),
      executedLog(frontRunCase.bundle.digest, decoy, { data: "0x01" }),
      executedLog(speedUpCase.bundle.digest, speedUp),
      executedLog(frontRunCase.bundle.digest, decoy),
    ];
    receipts.set(decoy, minedReceipt(decoy, "0x1", []));
    assert.equal((await adapter.wallet_getCallsStatus(frontRunCase.id)).status, EIP5792_STATUS_REVERTED);
    receipts.set(frontRun, minedReceipt(frontRun, "0x0", [frontRunLog]));
    executedLogs = [frontRunLog];
    // A failed receipt does not confirm, even when the provider reports the log.
    assert.equal((await adapter.wallet_getCallsStatus(frontRunCase.id)).status, EIP5792_STATUS_REVERTED);
    receipts.set(frontRun, minedReceipt(frontRun, "0x1", [frontRunLog]));
    const confirmedByFrontRun = await adapter.wallet_getCallsStatus(frontRunCase.id);
    assert.equal(confirmedByFrontRun.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(confirmedByFrontRun.receipts?.[0]?.transactionHash, frontRun);
    assert.equal(confirmedByFrontRun.receipts?.[0]?.status, "0x1");

    // 4. The submitted transaction succeeded without the log, while the spend ran elsewhere: confirmed there.
    const noLogCase = await sendBatch();
    receipts.set(submitted[2]!, minedReceipt(submitted[2]!, "0x1", []));
    const lateLog = executedLog(noLogCase.bundle.digest, lateRun);
    executedLogs = [lateLog];
    receipts.set(lateRun, minedReceipt(lateRun, "0x1", [lateLog]));
    const confirmedElsewhere = await adapter.wallet_getCallsStatus(noLogCase.id);
    assert.equal(confirmedElsewhere.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(confirmedElsewhere.receipts?.[0]?.transactionHash, lateRun);

    // 5. Past the expiry: a batch the logs show executed is confirmed, one with no trace is an off-chain failure.
    // The search never starts past the latest block the provider knows.
    const expiredCase = await sendBatch();
    assert.equal(expiredCase.bundle.fromBlock, 184n);
    blockNumber = 150n;
    blockTs = validUntil + 1n;
    executedLogs = [];
    assert.equal((await adapter.wallet_getCallsStatus(expiredCase.id)).status, EIP5792_STATUS_OFFCHAIN_FAILURE);
    assert.equal(BigInt(getLogsFilters.at(-1)!.fromBlock), 150n);
    const expiredLog = executedLog(expiredCase.bundle.digest, speedUp);
    executedLogs = [expiredLog];
    receipts.set(speedUp, minedReceipt(speedUp, "0x1", [expiredLog]));
    assert.equal((await adapter.wallet_getCallsStatus(expiredCase.id)).status, EIP5792_STATUS_CONFIRMED);

    // A provider that does not answer an array to eth_getLogs fails the query instead of reporting pending. The
    // receipt of the transaction found above is dropped first, so the query searches the logs again.
    receipts.delete(speedUp);
    executedLogs = { unexpected: true } as unknown as Record<string, unknown>[];
    await assert.rejects(() => adapter.wallet_getCallsStatus(expiredCase.id), CodecError);
  });

  it("reads the cached executing transaction on later polls and searches again once it no longer holds the log", async () => {
    const receipts = new Map<Hex32, Record<string, unknown>>();
    const calls: { method: string; txHash?: Hex32 }[] = [];
    let executedLogs: Record<string, unknown>[] = [];
    const blockNumber = 200n;
    const blockTs = 1_700_000_000n;
    const validUntil = blockTs + 600n;
    const hashOf = (tag: number): Hex32 => bytesToHex(keccak_256(new Uint8Array([0x5d, tag]))) as Hex32;
    const submitted = [hashOf(1), hashOf(2)];
    const speedUp = hashOf(11);
    const frontRun = hashOf(12);
    let sent = 0;

    const provider: Eip1193Provider = {
      async request({ method, params }) {
        if (method === "eth_chainId") {
          return `0x${CHAIN_BASE_SEPOLIA.toString(16)}`;
        }
        if (method === "eth_blockNumber") {
          return `0x${blockNumber.toString(16)}`;
        }
        if (method === "eth_getBlockByNumber") {
          return { number: `0x${blockNumber.toString(16)}`, timestamp: `0x${blockTs.toString(16)}` };
        }
        if (method === "eth_getTransactionReceipt") {
          const [txHash] = params as readonly [Hex32];
          calls.push({ method, txHash: txHash.toLowerCase() as Hex32 });
          return receipts.get(txHash.toLowerCase() as Hex32) ?? null;
        }
        if (method === "eth_getLogs") {
          calls.push({ method });
          return executedLogs;
        }
        throw new Error(`unexpected ${method}`);
      },
    };
    const adapter = new GlauxEip5792Adapter({
      chains: [{ chainId: CHAIN_BASE_SEPOLIA, provider: classicalRouting(provider), manifest: MANIFEST, allowNonCanonical: true }],
      getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
      sendNativeSpend: async () => {
        const txHash = submitted[sent]!;
        sent += 1;
        return { txHash, submitterAddress: SUBMITTER_ADDR, nonce: BigInt(sent), validUntil };
      },
    });
    const sendBatch = async () => {
      const { id } = await adapter.wallet_sendCalls({
        version: EIP5792_VERSION,
        from: EOA_ADDR,
        chainId: CHAIN_BASE_SEPOLIA,
        calls: [{ to: TARGET_ADDR, minCallGas: 25_000 }],
      });
      const bundle = adapter.getBundle(id);
      assert.ok(bundle !== undefined && bundle.lane === "native");
      return { id, bundle };
    };
    const executedLog = (digest: Hex32, txHash: Hex32) => ({
      address: EOA_ADDR,
      topics: [digest],
      data: "0x",
      transactionHash: txHash,
      blockNumber: "0xc9",
      logIndex: "0x0",
    });
    const minedReceipt = (txHash: Hex32, status: "0x0" | "0x1", logs: readonly Record<string, unknown>[]) => ({
      status,
      transactionHash: txHash,
      blockHash: ZERO_WORD,
      blockNumber: "0xc9",
      gasUsed: "0x5208",
      logs,
    });
    const poll = async (id: Hex) => {
      calls.length = 0;
      return adapter.wallet_getCallsStatus(id);
    };
    const searches = () => calls.filter((call) => call.method === "eth_getLogs").length;
    const receiptReads = () =>
      calls.filter((call) => call.method === "eth_getTransactionReceipt").map((call) => call.txHash);

    // Speed-up: the replacement is found by the log search, then read directly on the next poll.
    const speedUpCase = await sendBatch();
    const speedUpLog = executedLog(speedUpCase.bundle.digest, speedUp);
    executedLogs = [speedUpLog];
    receipts.set(speedUp, minedReceipt(speedUp, "0x1", [speedUpLog]));
    const first = await poll(speedUpCase.id);
    assert.equal(first.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(first.receipts?.[0]?.transactionHash, speedUp);
    assert.equal(searches(), 1);
    const second = await poll(speedUpCase.id);
    assert.equal(second.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(second.receipts?.[0]?.transactionHash, speedUp);
    assert.equal(searches(), 0);
    assert.deepEqual(receiptReads(), [speedUp]);

    // The replacement leaves the chain in a reorganization: the stale entry is dropped and the logs searched again.
    receipts.delete(speedUp);
    executedLogs = [];
    const reorged = await poll(speedUpCase.id);
    assert.equal(reorged.status, EIP5792_STATUS_PENDING);
    assert.equal(searches(), 1);
    assert.deepEqual(receiptReads(), [speedUp, submitted[0]]);
    // Once dropped, the entry is not read again: the next poll goes straight to the submitted transaction.
    await poll(speedUpCase.id);
    assert.deepEqual(receiptReads(), [submitted[0]]);
    assert.equal(searches(), 1);

    // Front-run: the submitted transaction reverts, another one holds the log; it is cached the same way.
    const frontRunCase = await sendBatch();
    receipts.set(submitted[1]!, minedReceipt(submitted[1]!, "0x0", []));
    const frontRunLog = executedLog(frontRunCase.bundle.digest, frontRun);
    executedLogs = [frontRunLog];
    receipts.set(frontRun, minedReceipt(frontRun, "0x1", [frontRunLog]));
    const found = await poll(frontRunCase.id);
    assert.equal(found.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(found.receipts?.[0]?.transactionHash, frontRun);
    assert.equal(searches(), 1);
    const cached = await poll(frontRunCase.id);
    assert.equal(cached.status, EIP5792_STATUS_CONFIRMED);
    assert.equal(cached.receipts?.[0]?.transactionHash, frontRun);
    assert.equal(searches(), 0);
    assert.deepEqual(receiptReads(), [frontRun]);

    // The cached transaction is mined again without the log: dropped, and the batch reads as reverted.
    receipts.set(frontRun, minedReceipt(frontRun, "0x1", []));
    executedLogs = [];
    const revertedAfterReorg = await poll(frontRunCase.id);
    assert.equal(revertedAfterReorg.status, EIP5792_STATUS_REVERTED);
    assert.equal(revertedAfterReorg.receipts?.[0]?.transactionHash, submitted[1]);
    assert.equal(searches(), 1);
    assert.deepEqual(receiptReads(), [frontRun, submitted[1]]);
  });
});

describe("module-dependent capabilities", () => {
  it("uses the ERC-165 guard and the pinned active core and scheme for claims and submission", async () => {
    const coreCode = "0x6020";
    const schemeCode = "0x6030";
    const hash = (code: Hex) => bytesToHex(keccak_256(hexToBytes(code)));
    const coreHash = hash(coreCode);
    const schemeHash = hash(schemeCode);
    const word = (n: bigint) => bytesToHex(uintToBytes(n, 32));
    let upgraded = false;
    let migrated = false;
    let installed = false;
    let supports = false;
    let modeCalls = 0;
    let reads = 0;
    let reportedMode: bigint | undefined;
    let servedCore = coreCode;
    const provider: Eip1193Provider = { async request({ method, params }) {
      if (method === "eth_chainId") return "0x14a34";
      if (method === "eth_getBlockByNumber") return { number: "0x64" };
      assert.equal(params?.at(-1), "0x64");
      if (method === "eth_getCode") {
        if (params?.[0] === EOA_ADDR) return bytesToHex(cloneRuntime(IMPL_ADDR));
        if (params?.[0] === TOKEN_20) return servedCore;
        if (params?.[0] === TOKEN_721) return schemeCode;
      }
      if (method === "eth_getStorageAt") {
        assert.ok(upgraded);
        reads++;
        if (params?.[1] === PQ_SCHEME_SLOT) return word((3n << 160n) | BigInt(installed ? TOKEN_721 : ZERO_ADDRESS));
        assert.equal(params?.[1], PQ_SCHEME_HASH_SLOT);
        return installed ? schemeHash : ZERO_WORD;
      }
      if (method === "eth_call") {
        const [tx] = params as readonly [{ data: Hex }];
        if (tx.data === ABI_STATE) return word(ANCHORED | (migrated ? MODE_PQ : 0n) | (upgraded ? UPGRADED : 0n));
        if (tx.data === ABI_SUPPORTS_INTERFACE + IID_PQ_RESERVE.slice(2).padEnd(64, "0")) return word(BigInt(supports));
        if (tx.data === ABI_IS_PQ_MODE) {
          assert.ok(supports);
          modeCalls++;
          return word(reportedMode ?? BigInt(migrated));
        }
        if (tx.data === ABI_MODULE) return bytesToHex(concatBytes(
          uintToBytes(BigInt(upgraded ? TOKEN_20 : installed ? TOKEN_721 : ZERO_ADDRESS), 32), uintToBytes(7n, 32),
          hexToBytes(upgraded ? coreHash : installed ? schemeHash : ZERO_WORD)));
      }
      throw new Error(`unexpected ${method}`);
    } };
    const qualified = { qualifiedCoreHash: coreHash, qualifiedSchemeHash: schemeHash };
    const capabilities = () => readAccountCapabilities(provider, EOA_ADDR, IMPL_ADDR, qualified);
    const expected = (atomic: boolean, validates: boolean) => ({ anchored: true, atomic, erc1271: validates, erc4337: validates });
    assert.deepEqual(await capabilities(), expected(true, true));
    assert.equal(modeCalls, 0);
    migrated = true;
    assert.deepEqual(await capabilities(), expected(false, false));
    installed = true;
    assert.deepEqual(await capabilities(), expected(false, true));
    assert.equal(reads, 0);
    supports = true;
    upgraded = true;
    assert.deepEqual(await capabilities(), expected(true, true));
    assert.equal(modeCalls, 1);
    assert.equal(reads, 2);
    assert.deepEqual(await readAccountCapabilities(provider, EOA_ADDR, IMPL_ADDR), expected(false, false));
    const adapter = new GlauxEip5792Adapter({
      chains: [{ chainId: CHAIN_BASE_SEPOLIA, provider, manifest: MANIFEST, allowNonCanonical: true, paymasterConfigured: true }],
      getAccountStatus: () => ({ ...qualified, anchored: true, birthPqFingerprints: 2 }),
      sendUserOperation: async () => { throw new Error("unexpected submission"); },
    });
    assert.deepEqual(await adapter.wallet_getCapabilities(EOA_ADDR), {
      "0x14a34": { atomic: { status: "supported" }, paymasterService: { supported: true } },
    });
    installed = false;
    assert.deepEqual(await capabilities(), expected(false, false));
    assert.deepEqual(await adapter.wallet_getCapabilities(EOA_ADDR), {});
    await assert.rejects(adapter.wallet_sendCalls({ version: EIP5792_VERSION, from: EOA_ADDR, chainId: CHAIN_BASE_SEPOLIA,
      atomicRequired: true, calls: [{ to: TOKEN_20, minCallGas: 25000 }] }), /atomic execution is unavailable/);
    migrated = false;
    assert.deepEqual(await capabilities(), expected(true, true));
    servedCore = "0x00";
    assert.deepEqual(await capabilities(), expected(false, false));
    reportedMode = 2n;
    await assert.rejects(capabilities(), /disagrees with state/);
  });
});
