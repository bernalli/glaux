# `@glaux-eth/sdk`

> **Unaudited, non-production alpha (`0.1.0-alpha.0`). Do not use it to hold real funds.** The embedded `TESTNET_CANDIDATE_K1_MANIFEST` describes the unbroadcast Glaux v0.5.0 candidate. Loading it with `loadDeploymentManifest` requires `{ allowNonCanonical: true }`.

TypeScript client SDK for [glaux](https://github.com/glaux-eth/glaux), a 2-of-3 / 2-of-4 EVM smart account with a dormant post-quantum reserve. The SDK computes everything a wallet needs off chain: the account address, the signing digests, the compact calldata and the ERC-4337, ERC-1271, ERC-6492 and EIP-5792 wire formats. It holds no keys of its own and sends nothing unless you hand it a provider and a sender.

The full technical reference is in [docs/sdk.md](https://github.com/glaux-eth/glaux/blob/main/docs/sdk.md).

## Installation

Build the SDK from the matching repository checkout for the Glaux v0.5.0 interfaces and candidate pins. The MIT-licensed npm alpha was originally published for Glaux v0.4.0.

```bash
npm install @glaux-eth/sdk@0.1.0-alpha.0
```

Node.js 20 or later. The package is dual ESM + CommonJS with TypeScript declarations, has no side effects on import, and depends only on `@noble/hashes` and `@noble/curves`.

## Capabilities

| Area | What the SDK provides |
| --- | --- |
| Commitments and addresses | Configuration commitments (`hashOpeningCommitment`, `commitC`, `commitX`), EIP-1167 clone code and `initHash`, `create2Address`, `STATE_SLOT` decoding (`decodeStateWord`). |
| Account constants | `COMPACT_SELECTORS` includes all 11 compact selectors, and `ABI_SELECTORS` includes all 13 account ABI selectors. The SDK also exports the PQ reserve interface ID, the upgrade layout identifier, the preserved scheme slots and the `Upgraded` event topic. |
| Deployment manifests | `loadDeploymentManifest` checks CREATE2 addresses, pins and recorded init hashes. Omitted or empty chain records load as `chains: {}`. |
| Signing digests | Vote digests for key kinds 1 to 3, readable EIP-712 typed data for kind 4, and the creation-proof, configuration, spend, user-operation, message and post-quantum digests, including `upgradeDigest` and `upgradeDigestFor`. |
| Binary codecs | Strict readers and writers with exact end-of-input checks for compact calldata, `GlauxEntry`, ERC-4337 and ERC-1271 signatures, and lagging-network transport rebuilding. |
| Signers | Raw P-256, WebAuthn P-256 (software and browser), raw secp256k1, readable EIP-712 secp256k1 (local or through an EIP-1193 wallet), and SLH-DSA-SHA2-128s with a persisted signature counter. |
| ERC-4337 | EntryPoint v0.7 `PackedUserOperation` packing, `userOpHash`, account `initCode`, signing, and AA10 ("sender already constructed") recovery. |
| ERC-1271 and ERC-6492 | Runtime message signatures (`signErc1271Message`, `verifyErc1271Onchain`) and counterfactual signatures for accounts not yet deployed (`buildGlauxErc6492Signature`, `verifyErc6492Offchain`). |
| EIP-5792 | `GlauxEip5792Adapter` serves `wallet_getCapabilities`, `wallet_sendCalls` and `wallet_getCallsStatus` over a native lane and an ERC-4337 lane. It never signs: your callbacks do. |
| Migration from an EOA | `planEoaSweep` plans the ERC-20, ERC-721, ERC-1155 and native transfers from an externally owned account to its new account, and refuses EIP-7702-delegated code. |
| Safety rails | Per-call gas budgets (`estimateSignedCallGas`, and `callGasThreshold(minCallGas, { newAccount })`, which takes `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD` for a value transfer to an account with no balance and no code) and a write-before-sign anti-equivocation journal (`guardBeforeSign`). |
| Recovery | Recovery Descriptors (`parseRecoveryDescriptor`, `serializeRecoveryDescriptor`, `validateRecoveryDescriptor`, `mergeRecoveryDescriptors`) whose reserve changes (`PqChangeRecord`) carry their signed `certificate`, checked on replay (`parseChangeCertificate`, `encodePqCertificate`, `decodePqCertificate`), strict account event decoders, history reconstruction from the chain at one pinned block (`reconstructChainState`, `reconstructWithDescriptor`), and authenticated account discovery (`discoverAccountsByTopic0`, `discoverAccountsBySlotHash`, `discoverAccount`). |
| Encrypted recovery | `verifyEip4444Completeness` checks signed history offline. `encryptRecoveryBackup` and `decryptRecoveryBackup` protect a descriptor with AES-256-GCM using a raw key or passphrase. |
| Multichain catch-up | `planMultichainFanout` derives ordered initialization, configuration and certificate calldata for each reported copy. Divergent copies receive a reason and an empty action list. |
| Passkey independence | `auditPasskeyRpIds` groups slots sharing a relying-party hash from a hostname or WebAuthn authenticator data. `assertNoCorrelatedRpIds` enforces the result. |
| Independent clear signing | `inspectAccountCalldata` displays operation details, amounts, spenders and risks. `verifyClearSigningIntent` compares the selector and digest against independent expectations using the signing context supplied by the caller. |

## Core upgrades

`upgradeDigest(account, target, codeHash, epoch, expiry, pqRoot)` produces the chain-independent digest signed by the PQ reserve. `upgradeDigestFor` takes the same arguments. The digest includes the account address and uses the zero word for `curveConfig`.

`encodeUpgradeCalldata` and `decodeUpgradeCalldata` handle both forms of `SEL_UPGRADE`.

- Tag `0` carries a uint32 epoch, uint40 expiry, target address, runtime code hash, PQ opening and PQ signature pair. The complete calldata is 15,976 bytes.
- Tag `1` carries nonempty, opaque calldata for the preserved PQ scheme. The account rejects inner selectors reserved for compact operations or its ABI.

Pass `currentEpoch` and `currentPqRoot` from the account to `verifyClearSigningIntent`. The activation summary includes the full root, target, code hash, PQ seats, epoch, expiry and cross-chain scope. Signing accepts only `currentEpoch < n <= currentEpoch + 65536`. Without `currentEpoch` or `currentPqRoot` the summary lists the value under `missingContext` and returns no digest. For a scheme call, supply `expectedSchemePayload` to compare the exact inner bytes.

Reserve an `upgrade` journal record with `account`, `n`, `currentEpoch`, `target`, `codeHash`, `validUntil` and `pqRoot` before signing. The journal refuses an upgrade record without `currentEpoch`. A durable store atomically allocates a new release at one above the greater of the current chain epoch and its highest reservation. Only the highest reservation can renew its expiry, with the same account, target, code hash and PQ root. For a new release or renewal, return `status: "reserved"`, the new `highestUpgradeEpoch`, and `previousUpgrade` from that same transaction. Use `null` for the first reservation, otherwise return the previous maximum’s `{ n, validUntil, payloadHash }`. Exact retries return `status: "existing"` and the current maximum.

Recovery exposes `moduleAddress` and `moduleEpoch` for the active core after upgrade. The separate `schemeAddress`, `schemeEpoch` and `schemeCodeHash` come from the preserved storage slots. Use `TESTNET_CANDIDATE_MANIFESTS["0.4.0"]` for the historical deployment records.

The EIP-5792 adapter checks the clone at a pinned block on discovery and submission. Supply `qualifiedCoreHash` in the account lookup for a replacement core known to implement the adapter’s atomic batch and ERC ports. A migrated account also needs a live scheme matching `qualifiedSchemeHash` for ERC-1271 or ERC-4337. The unupgraded migrated core uses scheme-specific execution calldata.

## Quickstart

Derive the counterfactual address of a fresh 2-of-3 account offline. The candidate implementation is `0x00f477c6169b84121a27a1e79c17ba127f370576` and its entry contract is `0xf383e8d0c2ecef63454f75f27b69086c3fc8de0b`. Both `CANDIDATE_INIT_HASH` and `deploymentInitHash(manifest)` give `0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a` for this candidate.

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

From the repository’s `sdk/` directory, install the development dependencies and build the package to run the multichain demo. The v0.5.0 candidate has empty `manifest.chains`, so the demo uses simulated network records to exercise ERC-6492 signatures, codecs, sweep planning and EIP-5792 capabilities offline. [Demo source](https://github.com/glaux-eth/glaux/blob/main/sdk/examples/multi-testnet-demo.ts)

```bash
npm ci --ignore-scripts
npm run build
node --import tsx examples/multi-testnet-demo.ts
```

## Post-quantum reserve custody

A wallet can encrypt each 48-byte SLH-DSA seed on the client and persist the returned JSON envelope. Supply a 32-byte wrapping key from the device, encrypted cloud service or recovery factor, or supply a passphrase. The wallet controls factor access and when to run a health check.

```ts
import {
  createPqHealthcheckChallenge, openCustodiedSlhSigner, sealPqSeed,
  signPqHealthcheck, verifyPqHealthcheck,
} from "@glaux-eth/sdk";

const envelope = await sealPqSeed(seed, { account, slotIndex: 0, factorKind: "device-enclave" }, kek);
const signer = await openCustodiedSlhSigner(envelope, kek, counterStore);
const challenge = createPqHealthcheckChallenge();
const signature = await signPqHealthcheck(signer, challenge);
const healthy = verifyPqHealthcheck(signer.pk, challenge, signature);
```

Use `validatePqSeedEnvelope` to parse a stored envelope, `unsealPqSeed` to recover a caller-owned seed, and `rekeyPqSeedEnvelope` to rotate its wrapping factor. Before activating a reserve, call `validatePqReserveCustody(slots, 2)` with a stable provider or location identifier for each active slot. At least two independent providers must be accessible in everyday use.

## Security and status

- **Unbroadcast candidate.** The v0.5.0 manifest records zero deployments, including on Sepolia. EIP-5792 requires a manifest with a deployment record for the configured network.
- **SLH-DSA counter uniqueness.** `LocalSlhSigner` counts every signature in a `SlhCounterStore` and persists the new count before it uses the key. Never copy an SLH-DSA secret key or its counter state to a second device, process or backup that can sign on its own. Never restore an older copy of the counter store. Treat the key and its count like one-time-signature (OTS/WOTS+) state: two copies that sign independently lose track of the key's cumulative use. `InMemorySlhCounterStore` is for tests only.
- **Journal before signing.** Route every configuration change, post-quantum certificate, MIGRA, post-quantum module change and core upgrade through `guardBeforeSign` with a durable `JournalStore`. Two different authorizations for the same counter or root fork the account across networks.
- **Message signatures are authorizations.** An ERC-1271 or ERC-6492 signature leaves no nonce on chain and stays valid until its `validUntil`. Keep expiries short and show the user what they sign.
- **Untrusted inputs.** Decoders and the manifest loader are strict and fail closed. Providers are treated as untrusted: read state from independent endpoints before signing.

See the [client guidance](https://github.com/glaux-eth/glaux/blob/main/docs/client-guidance.md) for the full list of client obligations, and [SECURITY.md](https://github.com/glaux-eth/glaux/blob/main/SECURITY.md) to report a vulnerability.

## Development

```bash
npm ci --ignore-scripts
npm run typecheck   # library, tests
npm run build       # dist/esm, dist/cjs, dist/types
npm test            # needs the build, and Python with scripts/requirements.lock for the cross-language test
```

The cross-language parity test runs the Python reference codecs. It looks for `GLAUX_PYTHON`, then `../.venv/bin/python`, then `python3`. Set up the virtual environment from the repository root with the locked packages in `scripts/requirements.lock`.

## License

MIT. See [LICENSE](https://github.com/glaux-eth/glaux/blob/main/sdk/LICENSE).
