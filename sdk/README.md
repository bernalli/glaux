# `@glaux-eth/sdk`

> **Unaudited, non-production alpha (`0.1.0-alpha.0`).** Do not use it to hold real funds. The only deployment the SDK ships, `TESTNET_CANDIDATE_K1_MANIFEST`, is an unbroadcast testnet candidate with `canonical: false`: it records no deployed network yet, so its `chains` is empty. No canonical deployment exists yet, and `loadDeploymentManifest` refuses a non-canonical manifest unless you opt in with `{ allowNonCanonical: true }`.

TypeScript client SDK for [glaux](../README.md), a 2-of-3 / 2-of-4 EVM smart account with a dormant post-quantum reserve. The SDK computes everything a wallet needs off chain: the account address, the signing digests, the compact calldata and the ERC-4337, ERC-1271, ERC-6492 and EIP-5792 wire formats. It holds no keys of its own and sends nothing unless you hand it a provider and a sender.

The full technical reference is in [docs/sdk.md](../docs/sdk.md).

## Installation

> Not yet published on npm (`@glaux-eth/sdk` `0.1.0-alpha.0`). Build and test directly from the `sdk/` directory in this repository until registry publication:

```bash
cd sdk
npm ci --ignore-scripts
npm run build
```

Node.js 20 or later. The package is dual ESM + CommonJS with TypeScript declarations, has no side effects on import, and depends only on `@noble/hashes` and `@noble/curves`.

## Capabilities

| Area | What the SDK provides |
| --- | --- |
| Commitments and addresses | Configuration commitments (`hashOpeningCommitment`, `commitC`, `commitX`), EIP-1167 clone code and `initHash`, `create2Address`, `STATE_SLOT` decoding (`decodeStateWord`). |
| Deployment manifests | `loadDeploymentManifest` re-derives every CREATE2 address, pin and init hash, and refuses self-inconsistent or non-canonical manifests. `TESTNET_CANDIDATE_K1_MANIFEST` is embedded: `I = 0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689`, `Entry = 0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6`, clone init hash `initHash(I)` = `0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952` (`deploymentInitHash(manifest)`), and an empty `chains` until a broadcast is recorded. |
| Signing digests | Vote digests for key kinds 1 to 3, readable EIP-712 typed data for kind 4, and the creation-proof, configuration, spend, user-operation, message and post-quantum digests. |
| Binary codecs | Strict readers and writers with exact end-of-input checks for every entry point (`GlauxEntry`, spend, `updateAndSpend`, configuration, ERC-4337, ERC-1271, post-quantum certificate, MIGRA, post-quantum spend and module change) and lagging-network transport rebuilding. |
| Signers | Raw P-256, WebAuthn P-256 (software and browser), raw secp256k1, readable EIP-712 secp256k1 (local or through an EIP-1193 wallet), and SLH-DSA-SHA2-128s with a persisted signature counter. |
| ERC-4337 | EntryPoint v0.7 `PackedUserOperation` packing, `userOpHash`, account `initCode`, signing, and AA10 ("sender already constructed") recovery. |
| ERC-1271 and ERC-6492 | Runtime message signatures (`signErc1271Message`, `verifyErc1271Onchain`) and counterfactual signatures for accounts not yet deployed (`buildGlauxErc6492Signature`, `verifyErc6492Offchain`). |
| EIP-5792 | `GlauxEip5792Adapter` serves `wallet_getCapabilities`, `wallet_sendCalls` and `wallet_getCallsStatus` over a native lane and an ERC-4337 lane. It never signs: your callbacks do. |
| Migration from an EOA | `planEoaSweep` plans the ERC-20, ERC-721, ERC-1155 and native transfers from an externally owned account to its new account, and refuses EIP-7702-delegated code. |
| Safety rails | Per-call gas budgets (`estimateSignedCallGas`, and `callGasThreshold(minCallGas, { newAccount })`, which takes `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD` for a value transfer to an account with no balance and no code) and a write-before-sign anti-equivocation journal (`guardBeforeSign`). |
| Recovery | Recovery Descriptors (`parseRecoveryDescriptor`, `serializeRecoveryDescriptor`, `validateRecoveryDescriptor`, `mergeRecoveryDescriptors`) whose reserve changes (`PqChangeRecord`) carry their signed `certificate`, checked on replay (`parseChangeCertificate`, `encodePqCertificate`, `decodePqCertificate`), strict account event decoders, history reconstruction from the chain at one pinned block (`reconstructChainState`, `reconstructWithDescriptor`), and authenticated account discovery (`discoverAccountsByTopic0`, `discoverAccountsBySlotHash`, `discoverAccount`). |

Not in this release: a recovery planner is in progress. Until it ships, the Python reference tooling in [scripts/recovery](../scripts/recovery/) covers that ground.

## Quickstart

Derive the counterfactual address of a fresh 2-of-3 account on the testnet candidate. It is the same on every network the graph is deployed to. The current implementation and entry contract are unbroadcast, so the account address in this example is offline only.

```ts
import {
  P256RawSigner,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  WebAuthnP256Signer,
  ZERO_WORD,
  birthDigest,
  buildGlauxInitCode,
  create2Address,
  deploymentInitHash,
  hashOpeningCommitment,
  loadDeploymentManifest,
} from "@glaux-eth/sdk";

// Testing only: the candidate is not canonical, so loading it requires an explicit opt-in.
const manifest = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });

// Three keys held on independent devices. Use real device-backed keys in a wallet, never hard-coded bytes.
const signers = [new P256RawSigner(p256Key), new Secp256k1RawSigner(secpKey), new WebAuthnP256Signer(passkeyKey)];

const opening = {
  n: 3,
  slotHashes: signers.map((signer) => signer.slotHash),
  pqEpoch: 0,
  keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], // no post-quantum fingerprint in this example
  salt: ZERO_WORD,
};
const c = hashOpeningCommitment(opening);
const account = create2Address(c, deploymentInitHash(manifest));

// Every key proves possession for this address before the address is shown to anyone.
const curveProofs = await Promise.all(
  signers.map(async (signer, index) => ({
    key: { kind: signer.kind, key: signer.key },
    sig: await signer.signDigest(birthDigest(account, c, index, signer.slotHash)),
  })),
);
const birth = { opening, curveProofs, pqProofs: [] };

// ERC-4337 initCode for the first user operation: entry || c || birthLen || BirthSegment.
const initCode = buildGlauxInitCode(manifest.addresses.Entry, birth, account);
```

With CommonJS, use `const { loadDeploymentManifest } = require("@glaux-eth/sdk");`.

A complete offline walkthrough covers ERC-6492 signatures on each network, codec inspection, an EOA sweep plan and EIP-5792 capabilities. It also has optional read-only checks against live testnet RPC endpoints, for the networks the manifest records. While `chains` is empty, it previews Arbitrum Sepolia (`421614`), Base Sepolia (`84532`) and Ethereum Sepolia (`11155111`) offline only, through an in-memory manifest copy for the EIP-5792 adapter, and skips live inspection. See [examples/multi-testnet-demo.ts](examples/multi-testnet-demo.ts):

```bash
node --import tsx examples/multi-testnet-demo.ts                          # offline, no network access
GLAUX_RPC_84532=https://<endpoint> node --import tsx examples/multi-testnet-demo.ts   # plus read-only checks once recorded
```

## Security and status

- **Not for production.** The contracts and this SDK are unaudited. The testnet candidate exists for qualification testing and is not broadcast yet. Never present its addresses as canonical, and do not fund accounts you need to keep.
- **SLH-DSA counter uniqueness.** `LocalSlhSigner` counts every signature in a `SlhCounterStore` and persists the new count before it uses the key. Never copy an SLH-DSA secret key or its counter state to a second device, process or backup that can sign on its own. Never restore an older copy of the counter store. Treat the key and its count like one-time-signature (OTS/WOTS+) state: two copies that sign independently lose track of the key's cumulative use. `InMemorySlhCounterStore` is for tests only.
- **Journal before signing.** Route every configuration change, post-quantum certificate, MIGRA and post-quantum module change through `guardBeforeSign` with a durable `JournalStore`. Two different authorizations for the same counter or root fork the account across networks.
- **Message signatures are authorizations.** An ERC-1271 or ERC-6492 signature leaves no nonce on chain and stays valid until its `validUntil`. Keep expiries short and show the user what they sign.
- **Untrusted inputs.** Decoders and the manifest loader are strict and fail closed. Providers are treated as untrusted: read state from independent endpoints before signing.

See the [client guidance](../docs/client-guidance.md) for the full list of client obligations, and [SECURITY.md](../SECURITY.md) to report a vulnerability.

## Development

```bash
npm ci --ignore-scripts
npm run typecheck   # library, tests
npm run build       # dist/esm, dist/cjs, dist/types
npm test            # needs the build, and Python with scripts/requirements.lock for the cross-language test
```

The cross-language parity test runs the Python reference codecs. It looks for `GLAUX_PYTHON`, then `../.venv/bin/python`, then `python3`. Set up the virtual environment from the repository root with the locked packages in `scripts/requirements.lock`.

## License

MIT. See [LICENSE](LICENSE).
