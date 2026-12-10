// SPDX-License-Identifier: MIT

/**
 * Multi-testnet, read-only walkthrough of `@glaux-eth/sdk` against the testnet candidate deployment
 * `TESTNET_CANDIDATE_K1_MANIFEST` (`canonical: false`): Arbitrum Sepolia (421614), Base Sepolia (84532) and
 * Ethereum Sepolia (11155111).
 *
 * The candidate is deployed on the three networks above, and `manifest.chains` records them: the demo runs its
 * offline steps on the recorded networks. Should a manifest record no network (`chains` empty), the demo previews
 * the three public test networks offline only: the EIP-5792 adapter refuses a manifest that records no deployment
 * on its network, so the preview hands it an in-memory copy of the manifest that names the three networks; the copy
 * is never written anywhere and says nothing about what is deployed. Live inspection is skipped in that case.
 *
 * Offline by default. The demo makes three throwaway curve keys in memory (fresh random bytes on every run, never
 * printed, never written to disk), derives the counterfactual account address, which is the same on every network
 * with the same deployer and contracts, and then, for each network:
 *
 *   - signs a message with two of the keys (ERC-1271) and wraps it as an ERC-6492 signature;
 *   - decodes the wrapper, the entry calldata and the inner signature with the strict codecs;
 *   - verifies the signature locally against a simulated provider, and shows that it does not verify on another
 *     network.
 *
 * It also builds the ERC-4337 `initCode` of the account, plans an EOA sweep without a provider and asks the
 * EIP-5792 adapter for its capabilities through simulated providers. Nothing is sent and no transaction is signed.
 *
 * Live inspection is opt-in, and only for a network the manifest records. When an RPC endpoint is configured for
 * such a network, the demo also reads that network, with no transaction and no signing request: the runtime code
 * hash of every contract of the manifest, the clone inspection of the EOA sweep planner, ERC-6492 verification
 * against the deployed entry contract, and `wallet_getCapabilities` of the EIP-5792 adapter.
 *
 *     GLAUX_RPC_421614=https://...   GLAUX_RPC_84532=https://...   GLAUX_RPC_11155111=https://...
 *     GLAUX_TESTNET_RPCS="421614=https://...,84532=https://..."     (a per-network variable wins)
 *
 * Run from the `sdk/` directory:
 *
 *     node --import tsx examples/multi-testnet-demo.ts
 *
 * The example imports the sources of the package so that it runs without a build. An application imports the same
 * names from "@glaux-eth/sdk". The throwaway keys are discarded when the process exits: do not send funds to the
 * printed address.
 */

import { randomBytes } from "node:crypto";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BirthSegment,
  type CurveSigner,
  type DeploymentManifest,
  type Eip1193Provider,
  type Hex,
  type Hex32,
  GlauxEip5792Adapter,
  P256RawSigner,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  WebAuthnP256Signer,
  ZERO_WORD,
  birthDigest,
  buildGlauxErc6492Signature,
  buildGlauxInitCode,
  bytesToHex,
  commitX,
  create2Address,
  curveOpeningCommitment,
  decodeBirthSegment,
  decodeErc1271Signature,
  decodeGlauxEntryCalldata,
  deploymentInitHash,
  encodeBirthSegment,
  hashOpeningCommitment,
  hexToBytes,
  loadDeploymentManifest,
  planEoaSweep,
  signErc1271Message,
  unwrapErc6492Signature,
  utf8ToBytes,
  verifyErc6492Offchain,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Settings.
// ---------------------------------------------------------------------------------------------------------------

/** The 32-byte hash the throwaway keys sign: a fixed demo message, not a transaction. */
const MESSAGE_HASH: Hex32 = bytesToHex(keccak_256(utf8ToBytes("@glaux-eth/sdk multi-testnet demo message")));
/** Lifetime of a message signature, in seconds. */
const VALIDITY_SECONDS = 3_600n;
/** Native value of the sample sweep plan: 0.01 ether. The plan is printed, never signed or sent. */
const SAMPLE_SWEEP_WEI = 10n ** 16n;
/** The PQ root of a birth with no post-quantum fingerprint. */
const EMPTY_PQ_ROOT: Hex32 = ZERO_WORD;
/** Code the simulated provider reports for a deployed contract: any non-empty code will do. */
const SIMULATED_CODE: Hex = "0xfe";
const RPC_TIMEOUT_MS = 15_000;
const HEX_DATA = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_QUANTITY = /^0x[0-9a-fA-F]{1,64}$/;
/** The networks previewed offline when the manifest records none. */
const PREVIEW_NETWORKS: readonly ChainTarget[] = [
  { name: "arbitrum-sepolia", chainId: 421614n },
  { name: "base-sepolia", chainId: 84532n },
  { name: "ethereum-sepolia", chainId: 11155111n },
];

// ---------------------------------------------------------------------------------------------------------------
// Output.
// ---------------------------------------------------------------------------------------------------------------

function heading(title: string): void {
  console.log(`\n== ${title}`);
}

function line(text: string): void {
  console.log(`   ${text}`);
}

function byteLength(hex: Hex): number {
  return (hex.length - 2) / 2;
}

function redactUrls(message: string): string {
  return message.replace(/https?:(?:\\?\/){2}\S+|(?:[a-z][a-z\d+.-]*:\/\/|\/\/)?[^\s/@]+@[^\s/@]+\S*/gi, "[redacted URL]");
}

function errorText(error: unknown): string {
  return redactUrls(error instanceof Error ? error.message : String(error));
}

function nowSeconds(): bigint {
  return BigInt(Math.floor(Date.now() / 1000));
}

function quantity(value: bigint): string {
  return `0x${value.toString(16)}`;
}

// ---------------------------------------------------------------------------------------------------------------
// The throwaway account.
// ---------------------------------------------------------------------------------------------------------------

interface ChainTarget {
  readonly name: string;
  readonly chainId: bigint;
}

interface DemoAccount {
  /** Slot 0: raw P-256. Slot 1: raw secp256k1. Slot 2: WebAuthn P-256 (software authenticator). */
  readonly signers: readonly [CurveSigner, CurveSigner, CurveSigner];
  /** The address of the secp256k1 key, used as the externally owned account of the sweep plan. */
  readonly eoa: Address;
  readonly commitment: Hex32;
  readonly address: Address;
  readonly birth: BirthSegment;
}

/** 32 fresh random bytes. They stay in this process and are never printed. */
function throwawayKey(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

/**
 * A 2-of-3 account with no post-quantum fingerprint and a zero salt: the only birth that ERC-6492 and ERC-4337
 * creation accept. Every key signs its proof of possession for the counterfactual address.
 */
async function createDemoAccount(initHashValue: Hex32): Promise<DemoAccount> {
  const secp256k1 = new Secp256k1RawSigner(throwawayKey());
  const signers: readonly [CurveSigner, CurveSigner, CurveSigner] = [
    new P256RawSigner(throwawayKey()),
    secp256k1,
    new WebAuthnP256Signer(throwawayKey()),
  ];
  const opening = {
    n: signers.length,
    slotHashes: signers.map((signer) => signer.slotHash),
    pqEpoch: 0,
    keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD],
    salt: ZERO_WORD,
  };
  const commitment = hashOpeningCommitment(opening);
  const address = create2Address(commitment, initHashValue);
  const curveProofs = await Promise.all(
    signers.map(async (signer, index) => ({
      key: { kind: signer.kind, key: signer.key },
      sig: await signer.signDigest(birthDigest(address, commitment, index, signer.slotHash)),
    })),
  );
  return { signers, eoa: secp256k1.key, commitment, address, birth: { opening, curveProofs, pqProofs: [] } };
}

/**
 * The ERC-6492 signature of `MESSAGE_HASH` by the account on one network: slots 0 and 1 vote on
 * `GlauxMessage(chainId, hash, validUntil)`, and the birth rides along as the factory calldata of the entry contract.
 */
async function counterfactualSignature(demo: DemoAccount, entry: Address, chainId: bigint): Promise<Hex> {
  const [signer0, signer1] = demo.signers;
  const opening = {
    n: demo.birth.opening.n,
    i0: 0,
    i1: 1,
    key0: { kind: signer0.kind, key: signer0.key },
    key1: { kind: signer1.kind, key: signer1.key },
    slotHashes: demo.birth.opening.slotHashes,
    x: commitX(EMPTY_PQ_ROOT, demo.birth.opening.salt),
  };
  if (curveOpeningCommitment(opening) !== demo.commitment) {
    throw new Error("the voting opening does not open the commitment of the account");
  }
  const signed = await signErc1271Message({
    account: demo.address,
    chainId,
    hash: MESSAGE_HASH,
    validUntil: nowSeconds() + VALIDITY_SECONDS,
    opening,
    signer0,
    signer1,
  });
  return buildGlauxErc6492Signature(entry, demo.birth, signed.signature);
}

// ---------------------------------------------------------------------------------------------------------------
// Providers.
// ---------------------------------------------------------------------------------------------------------------

/**
 * An in-memory EIP-1193 provider for one network: it reports `deployed` as having code, every other address as
 * empty, and the current time as the latest block. It never touches the network.
 */
function simulatedProvider(chainId: bigint, deployed: readonly Address[]): Eip1193Provider {
  const withCode = new Set(deployed.map((address) => address.toLowerCase()));
  return {
    async request({ method, params }) {
      const args = params ?? [];
      switch (method) {
        case "eth_chainId":
          return quantity(chainId);
        case "eth_getCode": {
          const [address] = args;
          return typeof address === "string" && withCode.has(address.toLowerCase()) ? SIMULATED_CODE : "0x";
        }
        case "eth_getBlockByNumber":
          return { number: "0x1", timestamp: quantity(nowSeconds()) };
        default:
          throw new Error(`the simulated provider does not answer ${method}`);
      }
    },
  };
}

/** A minimal JSON-RPC provider over HTTP(S). It sends read requests only: this demo never asks it to sign or send. */
function jsonRpcProvider(url: string): Eip1193Provider {
  let nextId = 1;
  return {
    async request({ method, params }) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
      try {
        const response = await fetch(url, {
          method: "POST",
          redirect: "error",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params: params ?? [] }),
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error(`${method}: HTTP ${response.status}`);
        }
        const body: unknown = await response.json();
        if (typeof body !== "object" || body === null) {
          throw new Error(`${method}: the endpoint answered no JSON-RPC object`);
        }
        const answer = body as { readonly result?: unknown; readonly error?: unknown };
        if (answer.error !== undefined && answer.error !== null) {
          const detail = answer.error as { readonly code?: unknown; readonly message?: unknown };
          throw Object.assign(new Error(`${method}: ${redactUrls(String(detail.message ?? "JSON-RPC error"))}`), {
            code: detail.code,
          });
        }
        return answer.result;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

function parseEndpoint(url: string, source: string): URL {
  let parsed: URL | undefined;
  try {
    parsed = new URL(url);
  } catch {
    parsed = undefined;
  }
  // The value is never echoed: an endpoint URL often carries an API key.
  if (parsed === undefined) {
    throw new Error(`${source}: the endpoint is not a valid URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${source}: the endpoint must be an http(s) URL`);
  }
  return parsed;
}

/** The configured endpoints, by chain id. `GLAUX_RPC_<chainId>` takes precedence over `GLAUX_TESTNET_RPCS`. */
function rpcEndpoints(targets: readonly ChainTarget[]): Map<bigint, URL> {
  const known = new Set(targets.map((target) => target.chainId));
  const endpoints = new Map<bigint, URL>();
  const add = (chainText: string, url: string, source: string): void => {
    if (!/^[0-9]+$/.test(chainText)) {
      throw new Error(`${source}: expected a numeric chain id before "="`);
    }
    const chainId = BigInt(chainText);
    if (!known.has(chainId)) {
      throw new Error(`${source}: chain ${chainText} is not a network of the testnet candidate manifest`);
    }
    endpoints.set(chainId, parseEndpoint(url, source));
  };

  const list = process.env["GLAUX_TESTNET_RPCS"]?.trim();
  if (list) {
    for (const item of list.split(",")) {
      const entry = item.trim();
      if (entry === "") {
        continue;
      }
      const at = entry.indexOf("=");
      if (at <= 0) {
        throw new Error('GLAUX_TESTNET_RPCS: expected a comma-separated list of "chainId=url" entries');
      }
      add(entry.slice(0, at).trim(), entry.slice(at + 1).trim(), "GLAUX_TESTNET_RPCS");
    }
  }
  for (const target of targets) {
    const name = `GLAUX_RPC_${target.chainId}`;
    const url = process.env[name]?.trim();
    if (url) {
      add(String(target.chainId), url, name);
    }
  }
  return endpoints;
}

// ---------------------------------------------------------------------------------------------------------------
// The EIP-5792 adapter.
// ---------------------------------------------------------------------------------------------------------------

/**
 * An in-memory copy of `manifest` that names `targets` as its networks, re-validated by the loader. It serves the
 * offline EIP-5792 preview only, which refuses a manifest without the network: it is never written anywhere, never
 * used for a live read, and does not mean that the contracts are deployed on these networks.
 */
function offlinePreviewManifest(
  manifest: DeploymentManifest,
  targets: readonly ChainTarget[],
  initHashValue: Hex32,
): DeploymentManifest {
  const date = new Date().toISOString().slice(0, 10);
  const chains = Object.fromEntries(
    targets.map((target) => [
      target.name,
      { chain_id: Number(target.chainId), date, init_hash: initHashValue, nick: manifest.deployer },
    ]),
  );
  return loadDeploymentManifest({ ...manifest, chains }, { allowNonCanonical: true });
}

/**
 * An adapter that acts for the demo account only. Both senders refuse: the adapter needs at least one to know which
 * lanes exist, and this demo never signs or submits a batch.
 */
function createAdapter(
  manifest: DeploymentManifest,
  providers: ReadonlyMap<bigint, Eip1193Provider>,
  account: Address,
  anchoredOn: ReadonlySet<bigint>,
): GlauxEip5792Adapter {
  const refuse = async (): Promise<never> => {
    throw new Error("dry run: this demo never signs or submits a batch");
  };
  return new GlauxEip5792Adapter({
    chains: [...providers].map(([chainId, provider]) => ({ chainId, provider, manifest, allowNonCanonical: true })),
    getAccountStatus: (candidate, chainId) =>
      candidate === account ? { anchored: anchoredOn.has(chainId), birthPqFingerprints: 0 } : undefined,
    sendNativeSpend: refuse,
    sendUserOperation: refuse,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Live inspection.
// ---------------------------------------------------------------------------------------------------------------

interface LiveResult {
  readonly failures: number;
  readonly chainMatches: boolean;
  readonly anchored: boolean;
}

async function readCodeHex(provider: Eip1193Provider, address: Address): Promise<Hex> {
  const answer = await provider.request({ method: "eth_getCode", params: [address, "latest"] });
  if (typeof answer !== "string" || !HEX_DATA.test(answer)) {
    throw new Error(`eth_getCode answered malformed code for ${address}`);
  }
  return answer.toLowerCase() as Hex;
}

async function inspectLive(
  target: ChainTarget,
  provider: Eip1193Provider,
  manifest: DeploymentManifest,
  initHashValue: Hex32,
  demo: DemoAccount,
  signature: Hex,
): Promise<LiveResult> {
  const answered = await provider.request({ method: "eth_chainId" });
  if (typeof answered !== "string" || !HEX_QUANTITY.test(answered)) {
    throw new Error("eth_chainId answered no hex quantity");
  }
  if (BigInt(answered) !== target.chainId) {
    line(`endpoint answers chain id ${BigInt(answered)}, expected ${target.chainId}: skipped`);
    return { failures: 1, chainMatches: false, anchored: false };
  }

  let failures = 0;
  const deployerCode = await readCodeHex(provider, manifest.deployer);
  line(`deployer ${manifest.deployer}  ${deployerCode === "0x" ? "MISSING" : "present"}`);
  if (deployerCode === "0x") {
    failures++;
  }
  for (const node of manifest.nick_dag.nodes) {
    const code = await readCodeHex(provider, node.address);
    const actual = bytesToHex(keccak_256(hexToBytes(code)));
    const verdict = code === "0x" ? "MISSING" : actual === node.runtime_codehash ? "code hash ok" : "CODE HASH MISMATCH";
    if (verdict !== "code hash ok") {
      failures++;
    }
    line(`${node.role.padEnd(2)} ${node.contract.padEnd(17)} ${node.address}  ${verdict}`);
  }

  // The sweep planner reads the EOA, the clone and its state: nothing is planned, so nothing could be sent.
  const plan = await planEoaSweep({
    eoa: demo.eoa,
    targetClone: demo.address,
    birth: demo.birth,
    initHash: initHashValue,
    birthConfirmedPersisted: true,
    provider,
  });
  line(`account clone status: ${plan.cloneStatus ?? "not read"} (onchainChecked: ${plan.onchainChecked})`);

  const check = await verifyErc6492Offchain(provider, demo.address, MESSAGE_HASH, signature, {
    initHash: initHashValue,
    entry: manifest.addresses.Entry,
  });
  line(`ERC-6492 against the live entry contract: ${check.valid ? "valid" : `INVALID (${check.reason ?? "?"})`}`);
  if (!check.valid) {
    failures++;
  }
  return { failures, chainMatches: true, anchored: plan.cloneStatus === "anchored" };
}

// ---------------------------------------------------------------------------------------------------------------
// Main.
// ---------------------------------------------------------------------------------------------------------------

async function main(): Promise<void> {
  // 1. The manifest: re-validated by the loader, and refused unless the caller opts in to a test deployment.
  const manifest = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });
  if (manifest.canonical) {
    throw new Error("expected the non-canonical testnet candidate manifest");
  }
  const initHashValue = deploymentInitHash(manifest);
  const entry = manifest.addresses.Entry;
  const recorded: ChainTarget[] = Object.entries(manifest.chains).map(([name, chain]) => ({
    name,
    chainId: BigInt(chain.chain_id),
  }));
  // The offline steps run on the recorded networks; a manifest that records none previews the public test networks.
  const broadcast = recorded.length > 0;
  const targets: readonly ChainTarget[] = broadcast ? recorded : PREVIEW_NETWORKS;

  heading("Testnet candidate manifest (canonical: false, testing only)");
  line(`deployer         ${manifest.deployer}`);
  for (const node of manifest.nick_dag.nodes) {
    line(`${node.role.padEnd(2)} ${node.contract.padEnd(17)} ${node.address}`);
  }
  line(`clone init hash  ${initHashValue}`);
  for (const target of recorded) {
    line(`network          ${target.name} (${target.chainId})`);
  }
  if (!broadcast) {
    line("note: the candidate is not broadcast yet and the manifest records no network (chains is empty).");
    line("      The steps below preview these networks offline only; nothing on them is read or assumed:");
    for (const target of targets) {
      line(`      preview ${target.name} (${target.chainId})`);
    }
  }

  // 2. The throwaway account and its creation data.
  const demo = await createDemoAccount(initHashValue);
  const encodedBirth = encodeBirthSegment(demo.birth);
  if (bytesToHex(encodeBirthSegment(decodeBirthSegment(encodedBirth))) !== bytesToHex(encodedBirth)) {
    throw new Error("the birth segment does not round-trip through the codec");
  }
  const initCode = buildGlauxInitCode(entry, demo.birth, demo.address);

  heading("Throwaway 2-of-3 account (offline, keys discarded at exit)");
  demo.signers.forEach((signer, index) => {
    line(`slot ${index}: kind ${signer.kind}, slot hash ${signer.slotHash}`);
  });
  line(`commitment       ${demo.commitment}`);
  line(`address          ${demo.address}  (identical on every network: same deployer and init hash)`);
  line(`BirthSegment     ${encodedBirth.length} bytes, round-trips through the strict codec`);
  line(`ERC-4337 initCode ${byteLength(initCode)} bytes: entry || c || birthLen || BirthSegment`);

  // 3. One ERC-6492 signature per network, decoded and verified offline.
  heading("Per-network ERC-6492 message signatures (offline, simulated providers)");
  const signatures = new Map<bigint, Hex>();
  for (const target of targets) {
    const signature = await counterfactualSignature(demo, entry, target.chainId);
    signatures.set(target.chainId, signature);

    const unwrapped = unwrapErc6492Signature(signature);
    if (!unwrapped.wrapped) {
      throw new Error("expected an ERC-6492 wrapper");
    }
    const factoryCall = decodeGlauxEntryCalldata(unwrapped.factoryCalldata);
    const inner = decodeErc1271Signature(unwrapped.innerSignature);
    const check = await verifyErc6492Offchain(
      simulatedProvider(target.chainId, [entry]),
      demo.address,
      MESSAGE_HASH,
      signature,
      { initHash: initHashValue, entry },
    );
    line(
      `${target.name} (${target.chainId}): ${byteLength(signature)} bytes, factory ${unwrapped.factory}, ` +
        `commitment ${factoryCall.c === demo.commitment ? "matches" : "DIFFERS"}, ` +
        `voters ${inner.opening.i0}+${inner.opening.i1}, validUntil ${inner.validUntil}, ` +
        `local verification: ${check.valid ? "valid" : `INVALID (${check.reason ?? "?"})`}`,
    );
    if (!check.valid) {
      throw new Error(`the ${target.name} signature does not verify offline`);
    }
  }

  // A message signature names its network: replaying it on another one fails.
  const [first, second] = targets;
  const firstSignature = first === undefined ? undefined : signatures.get(first.chainId);
  if (first !== undefined && second !== undefined && firstSignature !== undefined) {
    const replay = await verifyErc6492Offchain(
      simulatedProvider(second.chainId, [entry]),
      demo.address,
      MESSAGE_HASH,
      firstSignature,
      { initHash: initHashValue, entry },
    );
    line(
      `replay of the ${first.name} signature on ${second.name}: ` +
        `${replay.valid ? "VALID (unexpected)" : `refused (${replay.reason ?? "?"})`}`,
    );
    if (replay.valid) {
      throw new Error("a signature for one network verified on another");
    }
  }

  // 4. An EOA sweep plan, without a provider: nothing is read, signed or sent.
  //    A wallet sets birthConfirmedPersisted only after writing the birth to durable storage. This demo keeps the
  //    birth in memory only, so the plan is printed and then discarded.
  const plan = await planEoaSweep({
    eoa: demo.eoa,
    targetClone: demo.address,
    birth: demo.birth,
    initHash: initHashValue,
    birthConfirmedPersisted: true,
    nativeValueWei: SAMPLE_SWEEP_WEI,
  });
  heading("EOA sweep plan (offline, never signed or sent)");
  line(`onchainChecked ${plan.onchainChecked}, pqFingerprints ${plan.pqFingerprints}`);
  for (const tx of plan.transactions) {
    line(`${tx.from} -> ${tx.to}  value ${tx.value} wei  data ${tx.data}`);
  }

  // 5. EIP-5792 capabilities through simulated providers.
  const offlineProviders = new Map<bigint, Eip1193Provider>(
    targets.map((target): [bigint, Eip1193Provider] => [target.chainId, simulatedProvider(target.chainId, [entry])]),
  );
  // The adapter refuses a manifest that records no deployment on its network: without a recorded network, the
  // preview runs on an in-memory copy that names the previewed networks.
  const adapterManifest = broadcast ? manifest : offlinePreviewManifest(manifest, targets, initHashValue);
  const offlineAdapter = createAdapter(adapterManifest, offlineProviders, demo.address, new Set<bigint>());
  heading(
    broadcast
      ? "EIP-5792 wallet_getCapabilities (offline, simulated providers)"
      : "EIP-5792 wallet_getCapabilities (offline preview, simulated providers, in-memory manifest copy)",
  );
  line(JSON.stringify(await offlineAdapter.wallet_getCapabilities(demo.address)));

  // 6. Optional live, read-only inspection, only on the networks the manifest records.
  if (!broadcast) {
    heading("Live inspection skipped");
    line("The manifest records no network yet (chains is empty): there is no deployment to read.");
    line("GLAUX_RPC_<chainId> and GLAUX_TESTNET_RPCS are ignored until a broadcast is recorded.");
    return;
  }
  const endpoints = rpcEndpoints(recorded);
  if (endpoints.size === 0) {
    heading("Live inspection skipped");
    line("Set GLAUX_RPC_421614, GLAUX_RPC_84532 or GLAUX_RPC_11155111 (or GLAUX_TESTNET_RPCS) to read the networks.");
    return;
  }

  const liveProviders = new Map<bigint, Eip1193Provider>();
  const anchoredOn = new Set<bigint>();
  let failures = 0;
  for (const target of recorded) {
    const endpoint = endpoints.get(target.chainId);
    const signature = signatures.get(target.chainId);
    if (endpoint === undefined || signature === undefined) {
      continue;
    }
    heading(`Live read-only inspection: ${target.name} (${target.chainId}) via ${endpoint.host}`);
    const provider = jsonRpcProvider(endpoint.href);
    try {
      const result = await inspectLive(target, provider, manifest, initHashValue, demo, signature);
      failures += result.failures;
      if (result.chainMatches) {
        liveProviders.set(target.chainId, provider);
      }
      if (result.anchored) {
        anchoredOn.add(target.chainId);
      }
    } catch (error) {
      failures++;
      line(`FAILED: ${errorText(error)}`);
    }
  }

  if (liveProviders.size > 0) {
    const liveAdapter = createAdapter(manifest, liveProviders, demo.address, anchoredOn);
    heading("EIP-5792 wallet_getCapabilities (live providers)");
    line(JSON.stringify(await liveAdapter.wallet_getCapabilities(demo.address, [...liveProviders.keys()])));
  }
  if (failures > 0) {
    line(`${failures} live check(s) failed`);
    process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  console.error(`multi-testnet demo failed: ${errorText(error)}`);
  process.exitCode = 1;
});
