# TypeScript SDK

> **Status.** glaux is an unaudited reference implementation. Release `v0.6.0` is an unbroadcast candidate for the local test bench only. The computed manifest in `deploy/glaux-k1-testnet-candidate.json` and the pins in `codehash.lock` are marked `canonical: false`. There are no chain deployment records (`chains: {}`). The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds. No network is qualified yet.

This page is the technical reference for `@glaux-eth/sdk`, the TypeScript client library in [sdk/](../sdk/README.md). It covers the public interface exported from `sdk/src/index.ts`, the embedded testnet candidate manifest, the runnable multi-network example, and the CI job that guards the package. For the operational rules every wallet must follow, read [client guidance](client-guidance.md) first. This page describes the tools, and that page defines how to use them safely.

## Package

The MIT-licensed `@glaux-eth/sdk` package in this checkout is version `0.6.0` (an earlier alpha was published to npm under the `alpha` tag for `v0.4.0`). The examples and addresses on this page describe the `v0.6.0` SDK interface. See the [v0.6.0 specification](spec/README.md) for the candidate wire formats. See [Development](#development).

```bash
npm --prefix sdk run build
```

| Property | Value |
| --- | --- |
| Name and version | `@glaux-eth/sdk` `0.6.0` (MIT) |
| Runtime | Node.js 20 or later, or any modern bundler. ESM (`dist/esm`), CommonJS (`dist/cjs`), and declarations (`dist/types`). `sideEffects: false`. |
| Runtime dependencies | `@noble/hashes` and `@noble/curves` only |
| Compiler settings | `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, target ES2022, `NodeNext` modules |

Byte values cross the interface as lowercase `0x` hex text (`Hex`, `Hex32`, `Address`) or as `Uint8Array` (`BytesLike`). Integers are `number` or `bigint` (`UintLike`). Every decoded value comes back in canonical lowercase hex. Inputs given as buffers are copied before any asynchronous step, so a caller that mutates its buffer later cannot change what was checked or signed.

### Errors

Every error the SDK throws on purpose is a `GlauxError` with a stable string `code`, so it can be recognized across the ESM and CommonJS builds:

| Class | `code` | Raised for |
| --- | --- | --- |
| `CodecError` | `CODEC` | Malformed bytes, wrong lengths, unknown fields, non-canonical encodings |
| `CommitmentError` | `COMMITMENT` | A birth, opening, or address that does not match its commitment or that the account would refuse |
| `SignerError` | `SIGNER` | A signer that does not hold the key of its seat, a zero expiry, or a refused signing request |
| `EquivocationError` | `EQUIVOCATION` | A journal position that already holds a different payload |
| `NonCanonicalManifestError` | `NON_CANONICAL_MANIFEST` | A manifest with `canonical: false` loaded without `allowNonCanonical: true` |
| `Eip5792Error` / `Eip5792RpcError` | `EIP5792` | A refused EIP-5792 request. `rpcCode` carries the JSON-RPC error code. |

Verification helpers do not throw on invalid signatures: `verifyErc1271Onchain` and `verifyErc6492Offchain` return a result with `valid` and an optional `reason`, while signature predicates (`verifyCurveSig`, `verifyPqSig`, `verifyPqPair`, and the per-kind `verify*` functions) return `false`.

## Deployment manifests

A manifest is a JSON document of schema `create2-dag-manifest/1` (`DEPLOYMENT_MANIFEST_SCHEMA`) that lists the six contracts of one deployment, created in order by the deterministic deployment proxy `NICK`:

| Role | Contract | v0.6.0 candidate address |
| --- | --- | --- |
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` |
| `I` | `GlauxAccount` | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` |
| `Entry` | `GlauxEntry` | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` |

`loadDeploymentManifest(raw, options)` accepts JSON text or a parsed value. It does not trust the document. It re-derives each node address from its salt and creation-code hash under `NICK`, checks constructor arguments against earlier nodes, checks the four code-hash pins (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`) against the runtime code hashes, checks every per-network `init_hash` against `initHash(addresses.I)`, and checks any creation calldata it carries. The `chains` member is optional: a manifest without it, or with an empty object, records no deployed network. `nick_dag.salt_scheme` is optional and kept only when present. Addresses are accepted in lowercase or valid EIP-55 form and returned in lowercase. The result is deeply frozen.

The two outcomes have distinct static types. A call without options returns `CanonicalDeploymentManifest` and throws `NonCanonicalManifestError` for a test deployment. A call with `{ allowNonCanonical: true }` returns `DeploymentManifest`, whose `canonical` member must be checked before its addresses are treated as canonical.

The [v0.6.0 deployment manifest](../deploy/glaux-k1-testnet-candidate.json) is pre-canonical and has no `chains` entries. Load it explicitly with `loadDeploymentManifest(raw, { allowNonCanonical: true })`. Its pins are `CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351`, `COLD_HASH = 0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`.

`TESTNET_CANDIDATE_K1_MANIFEST` has type `NonCanonicalDeploymentManifest` and contains the v0.6.0 pins with `canonical: false` and `chains: {}`. Use `TESTNET_CANDIDATE_MANIFESTS["0.5.0"]` for the historical v0.5.0 candidate DAG and `TESTNET_CANDIDATE_MANIFESTS["0.4.0"]` for the historical v0.4.0 DAG and the 2026-12-10 deployments on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. [Historical receipts and checks](evidence.md#public-testnet-candidate-deployment-canonical-false)

`deploymentInitHash(manifest)` derives the clone creation hash for the supplied manifest. For v0.6.0, `I` is `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` and `initHash(I)` is `0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6`.

## Account identity and commitments

An account is an EIP-1167 clone of `GlauxAccount` created with CREATE2 by `NICK`. Its salt is the configuration commitment `c`, so its address depends only on the configuration and the deployment, never on the network ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

```ts
const c = hashOpeningCommitment({ n, slotHashes, pqEpoch, keyIds, salt });
const account = create2Address(c, deploymentInitHash(manifest)); // deployer defaults to NICK
```

- `slotHashes` are the per-slot key commitments that every signer exposes as `signer.slotHash` (`slotHash(kind, key)`).
- `keyIds` are the four post-quantum reserve positions. `keyId(pk)` fingerprints an SLH-DSA public key, and `ZERO_WORD` marks an empty position. `pqEpoch` must be `0` exactly when all four are empty.
- `commitX`, `commitC`, `pqRoot`, `cloneInitCode`, `cloneRuntime`, and `initHash` expose the individual steps. `decodeStateWord` splits the 32-byte `STATE_SLOT` word into `nonce`, `updateNonce`, the flags `modePq`, `lock`, `rotated`, `upgraded`, and `anchored`, the `reserved` bits, and `commitmentHigh`.
- `checkPqVector` enforces the epoch rule of a reserve vector. `checkModuleCode` refuses empty or EIP-7702-designator module code and returns the code hash that MIGRA and `pqSetModule` sign.

The `BirthSegment` of an account is its opening plus one proof of possession per curve key (`birthDigest`, or the readable `GlauxBirth` struct for kind 4) and one SLH-DSA proof per non-empty reserve position (`birthpqDigest`). Do not show the address for receiving until every proof exists ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

## Signing digests and typed data

`digests.ts` reproduces every digest the contracts verify ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

- **Ballots and votes.** `spendBallot`, `configBallot`, `useropBallot`, `messageBallot`, `reserveConfigBallot`, then `voteDigest` / `voterSigningHash` for one seat. Kinds 1 to 3 sign these 32-byte digests.
- **Readable typed data (kind 4).** `buildEip712TypedData`, `eip712TypedDigest`, `EIP712_TYPES` and `domainSeparator` build the eight readable structs (`GlauxSpendVote`, `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxUserOpVote`, `GlauxMessageVote`, `GlauxReserveConfigVote`, `GlauxBirth`, `GlauxConfig`). The domain carries no `chainId`. The network is a field of the struct where it applies.
- **Proofs and post-quantum families.** `birthDigest`, `birthpqDigest`, `configDigest`, `pqcertDigest`, `pqcertkeyDigest`, `pqreservekeyDigest`, `migraDigest`, `pqspendDigest`, `pqmoduleDigest`, `upgradeDigest`, plus the matching `*StructHash` functions.
- **WebAuthn.** `webAuthnChallengeBase64Url` and `buildWebAuthnClientDataJson` produce the challenge and `clientDataJSON` an authenticator must sign.

## Binary codec

The account uses a compact, closed calldata format ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). For every entry point the SDK exports an `encode*Calldata` / `decode*Calldata` pair: `Initialize`, `Spend`, `UpdateAndSpend`, `Config`, `PublishConfig`, `Execute4337`, `Migra`, `PqCert`, `PqSpend`, `PqSetModule`, `Upgrade`, and `GlauxEntry`. It also exports pairs for the embedded structures (`Hdr`, `CurveKey`, `CurveSig`, `CurveOpening`, `HashOpening`, `PqOpening`, `PqSig`, `PqPair`, `PqProofs`, `Calls`, `UpdateBlock`, `BirthSegment`, `UserOpSignature`, `Erc1271Signature`). `ByteReader` / `ByteWriter` and the `read*` / `write*` functions compose them. `encodePqCertificate` / `decodePqCertificate` handle a post-quantum certificate on its own, in the form whose opening is a `PqOpening`, as a Recovery Descriptor stores it.

Decoders are strict. They require the exact length (no trailing bytes), canonical encodings, ordered and distinct positions, and WebAuthn flags with user presence and verification (`assertWebAuthnFlags`). They also reject the obsolete ERC-4337 selector (`OBSOLETE_SEL_EXEC4337`). `rebuildUpdateBlockTransport` re-encodes a signed configuration change for a lagging network without touching what the keys signed.

## Core upgrade calldata

`encodeUpgradeCalldata` and `decodeUpgradeCalldata` handle `SEL_UPGRADE` (`0x0a802238`). Tag `0x00` carries the proposed epoch, expiry (`validUntil`), target, runtime code hash, PQ opening and PQ signature pair. Two distinct current SLH-DSA reserve keys sign the chain-independent `upgradeDigest` or `upgradeDigestFor`, which also binds the account and full PQ root. Tag `0x01` carries nonempty inner calldata for delegation to the preserved PQ scheme. The account rejects reserved inner selectors. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

## Signers

All curve signers implement `CurveSigner`: `kind`, `key`, `slotHash`, `signDigest`, `signVote`, and `signProof`.

| Kind | Constant | Signer classes | Key material |
| --- | --- | --- | --- |
| 1 | `KIND_P256_RAW` | `P256RawSigner` | 64-byte P-256 point |
| 2 | `KIND_P256_WEBAUTHN` | `WebAuthnP256Signer` (software), `BrowserWebAuthnSigner` (`navigator.credentials.get`) | 64-byte P-256 point |
| 3 | `KIND_SECP256K1_RAW` | `Secp256k1RawSigner` | 20-byte address |
| 4 | `KIND_SECP256K1_EIP712` | `Secp256k1Eip712Signer` (local), `Eip1193TypedDataSigner` (`eth_signTypedData_v4` through a wallet) | 20-byte address |

Kind 4 signs only readable typed data and refuses raw digests. Low-S normalization, DER parsing (`parseDerEcdsaSignature`), compact secp256k1 encoding, and the matching `verify*` functions are exported for independent checks.

### SLH-DSA-SHA2-128s

`slhKeygen`, `signSlhDsaSha2_128s` / `verifySlhDsaSha2_128s` (pure mode, empty context, 32-byte digest), `verifyPqSig`, `verifyPqPair`, and `LocalSlhSigner` cover the post-quantum reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Signatures are hedged with fresh `opt_rand` unless `deterministic` is set.

`LocalSlhSigner` counts each signature in a `SlhCounterStore` and waits for `incrementAndPersist` to make the new count durable before it uses the key. A failing store stops the signature. **Counter uniqueness is a hard requirement.** Never copy an SLH-DSA secret key or its counter state to a second device, process, or backup that can sign independently, and never restore an older counter store. Treat the key and its count as one-time-signature (OTS/WOTS+) state: independent copies lose track of the key's cumulative use, which the contract cannot detect on chain ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). `InMemorySlhCounterStore` loses its counts with the process and is for tests only.

### Encrypted reserve seeds

The SDK exports its seed custody functions from [`pqCustody.ts`](../sdk/src/signers/pqCustody.ts).

`sealPqSeed(seed, { account, slotIndex, factorKind }, key)` returns a JSON-serializable version 1 envelope. The seed is a 48-byte `Uint8Array`. The account is 20 bytes, the slot index is 0 through 3, and the factor kind is `device-enclave`, `cloud-e2e`, `recovery-factor`, or `passphrase`. The envelope exposes the public key, its fingerprint and binding metadata. Keep it separate from the wrapping credential.

WebCrypto encrypts the seed with AES-256-GCM, a fresh 12-byte IV and a 16-byte tag appended to the ciphertext. The additional authenticated data is the UTF-8 encoding of the compact JSON array `["glaux.pq-custody", version, account, slotIndex, fingerprint, factorKind]` in that order. The account and fingerprint use canonical lowercase hex with the `0x` prefix. A 32-byte `Uint8Array` supplies the AES key directly. A nonempty string derives the AES key using PBKDF2-SHA256 with a fresh 16-byte salt and 600,000 iterations. The passphrase factor requires the string form. Other factors support both forms.

| Operation | Result |
| --- | --- |
| `validatePqSeedEnvelope(value)` | Checks the version, fields, sizes, wrapping parameters and public-key fingerprint. Returns a detached envelope. |
| `unsealPqSeed(envelope, key)` | Authenticates the envelope, derives the public key from the decrypted seed and checks both the key and its fingerprint. Returns a fresh seed buffer. Clear it with `fill(0)` after use. |
| `rekeyPqSeedEnvelope(envelope, oldKey, newFactor, newKey)` | Opens the envelope and seals the same seed under the replacement factor with fresh randomness. An unusable replacement credential is refused before decryption, and the new envelope must keep the same public key and fingerprint. Persist the returned envelope. Previously saved copies still open with their original credentials. |
| `openCustodiedSlhSigner(envelope, key, counterStore)` | Returns a verified `LocalSlhSigner` using the supplied `SlhCounterStore`. Match the authenticated account, slot and fingerprint against the wallet's expected reserve before using the signer. |

For a periodic integrity check, generate a fresh 32-byte challenge with `createPqHealthcheckChallenge()`, call `await signPqHealthcheck(signer, challenge)`, and check `verifyPqHealthcheck(pk, challenge, signature)` against the expected public key. The wallet schedules the check. The signer persists its signature count and uses the fixed FIPS 205 context `PQ_HEALTHCHECK_CONTEXT` (`glaux.healthcheck.v1`). The context changes the signed message prefix, so the account's empty-context verifier rejects the signature even for the same digest. Health checks reserve no operational journal positions. For operational authorizations, `new SlhAuthorizationJournal(journalStore).sign(record, signer)` reserves the position through `guardBeforeSign` and signs the record's payload hash. Supply the actual operation digest and a durable shared journal store.

`validatePqReserveCustody(slots, 2)` accepts two to four active slots and throws for an invalid policy. Each entry supplies `slotIndex`, a nonzero 32-byte `fingerprint`, `factorKind`, `provider` and a boolean `everyday`. Use a stable lowercase ASCII provider or location identifier (letters, digits, dots, underscores or hyphens, beginning with a letter or digit). Assign the same identifier to factors that depend on the same recovery account or storage location, including across factor kinds. Positions, fingerprints and providers must each be unique. At least two slots must be accessible in everyday use. The wallet supplies these custody facts.

## Gas budgets

Every call in a signed batch carries a `minCallGas` budget that the keys sign. `callGasThreshold(minCallGas, options?)` returns the gas the account must hold before the call: `overhead + m + floor((m - 1) / 63)`, the EIP-150 bound plus `CALL_OVERHEAD` (`39_456`). A call that transfers value to an account with no balance and no code may create it, and the account then requires `CALL_OVERHEAD_NEW_ACCOUNT` (`250_000`) in place of `CALL_OVERHEAD`; pass `{ newAccount: true }` (type `CallGasThresholdOptions`) for such a call. A call with zero value never takes the larger overhead. `options` must be an object with a boolean `newAccount` when given: `null`, an array, an unknown option, or a non-boolean `newAccount` is refused with `CodecError`. `batchCallGasFloor(calls)` returns the floor for a whole batch with the default overhead. `estimateSignedCallGas(provider, call, options)` binary-searches the least budget under which a simulated call succeeds, bounded by `minGas`, `maxGas` (at most `MIN_CALL_GAS_MAX`), and `safetyMarginGas`. A call that depends on an earlier call in its batch needs an explicit budget, because the simulation runs it alone.

## ERC-4337

The SDK targets EntryPoint v0.7 (`ENTRYPOINT`) ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)):

| Function | Purpose |
| --- | --- |
| `buildUserOperation` | Assemble a `PackedUserOperation` with `callData = SEL_EXEC4337 ‖ expectedConfig ‖ expectedUpdateNonce ‖ Calls` |
| `signUserOperation` | Collect two curve votes on `GlauxUserOp(userOpHash, validUntil)` and encode the signature |
| `computeUserOpHash`, `hashPackedUserOperation` | The EntryPoint v0.7 `userOpHash` |
| `packAccountGasLimits` / `unpackAccountGasLimits`, `packGasFees` / `unpackGasFees` | The packed 32-byte gas words |
| `encodePackedUserOpForRpc` | The on-chain packed JSON-RPC form (`nonce` and `preVerificationGas` as hex quantities) |
| `encodeUserOpForBundlerRpc` | The ERC-4337 v0.7 bundler JSON-RPC form with split `factory`/`factoryData`, gas, fee, and `paymaster*` fields |
| `buildGlauxInitCode` | `entry ‖ c ‖ birthLen ‖ BirthSegment` for an undeployed account |
| `recoverFromAA10` | After an `AA10` ("sender already constructed") rejection, classify the account as `undeployed`, `deployed_unanchored`, `anchored`, or `blocked_state` and rebuild the operation accordingly |

Only an account with no post-quantum fingerprint (`m = 0`) can be created by a user operation. Any other birth is refused with `CommitmentError` and must be created through the entry contract in a native transaction.

## ERC-1271 and ERC-6492

A message signature is `validUntil ‖ CurveOpening ‖ CurveSig ‖ CurveSig`: two current keys vote on `GlauxMessage(chainId, hash, validUntil)` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). It is bound to one network and leaves no nonce on chain, so it remains an authorization until it expires.

- `signErc1271Message` produces it. `verifyErc1271Onchain` asks a deployed account through a zero-value `eth_call` (with optional `options.from` for sender-aware `isValidSignatureWithSender` modules) and accepts only the exact `ERC1271_MAGIC` word. `encodeIsValidSignatureCalldata` exposes the calldata.
- `buildGlauxErc6492Signature(entry, birth, innerSignature)` wraps it for an account that does not exist yet: the factory is the entry contract and the factory calldata is `c ‖ birthLen ‖ BirthSegment`. Only `m = 0` births with a zero salt are accepted, and the inner signature must carry a non-zero `validUntil`.
- `verifyErc6492Offchain(provider, signer, hash, signature, options)` takes one of three paths. For a deployed account, a malformed ERC-6492 wrapper fails with `MALFORMED_ERC6492_WRAPPER`, while a valid wrapper is unwrapped and its factory ignored before passing `innerSignature` to `verifyErc1271Onchain`. With `validatorAddress`, an ERC-6492 validator contract is asked. Otherwise, the signature is verified locally, which requires `initHash` or `impl`, because the creation hash is what binds the keys of the birth to the address. Pin `entry` to refuse foreign factories.
- `wrapErc6492Signature`, `unwrapErc6492Signature`, and `isErc6492Signature` handle the canonical `abi.encode(address, bytes, bytes) ‖ ERC6492_MAGIC` wrapper strictly.

## Anti-equivocation journal

Two different authorizations for the same `updateNonce`, post-quantum root, module epoch, or core upgrade epoch can fork the account across networks ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). `guardBeforeSign(store, record, signFn)` reserves the record's position in a `JournalStore` and calls `signFn` only once the store has durably recorded this exact payload. A position that holds another payload raises `EquivocationError`, and nothing is signed. Re-signing the same payload is allowed. `journalPositionKey` names a position, and `InMemoryJournalStore` is a test store. A production store must make the check and the write one atomic, durable step. See [journal before signing](client-guidance.md#1-journal-before-signing-and-prevent-equivocation).

An `UpgradeJournalRecord` uses `kind: "upgrade"` and records `account`, proposed epoch `n`, mandatory `currentEpoch`, `target`, `codeHash`, `validUntil`, and `pqRoot`. The journal requires `currentEpoch < n <= currentEpoch + 2^16`. A durable store reserves the position and updates the account's highest reserved upgrade epoch atomically, returning `highestUpgradeEpoch`.

## EIP-5792 wallet calls

`GlauxEip5792Adapter` implements `wallet_getCapabilities`, `wallet_sendCalls`, and `wallet_getCallsStatus` at `EIP5792_VERSION` `2.0.0` for the accounts of one integrator. Every option is explicit:

- `chains`: per network, a `chainId`, an EIP-1193 `provider` (its `eth_chainId` is checked before each use), a `manifest` that records a deployment on that network (`allowNonCanonical: true` is required for a non-canonical manifest), and optionally a paymaster. A manifest whose `chains` does not name the `chainId` is refused with `CodecError`. The v0.6.0 candidate has `chains: {}`, so it cannot configure a live adapter. The historical v0.4.0 manifest records chain IDs `421614`, `84532`, and `11155111`.
- `getAccountStatus(account, chainId)`: whether the account is anchored, how many post-quantum fingerprints its birth holds, and whether the network lags the signing configuration. It also supplies `qualifiedCoreHash` and `qualifiedSchemeHash` for supported replacement cores and PQ schemes. It returns `undefined` for accounts the adapter does not act for.
- `sendNativeSpend`, `sendUpdateAndSpend`, `sendUserOperation`: integrator callbacks that sign and submit. At least one is required. The adapter itself holds no key and sends nothing.

Discovery and submission check clone state and live code at a pinned block. An upgraded clone needs an admissible replacement core matching `qualifiedCoreHash`. An upgraded clone in PQ mode also needs an admissible scheme matching `qualifiedSchemeHash`. An unupgraded migrated clone uses scheme-specific execution calldata, so the adapter does not offer atomic `wallet_sendCalls` for that clone.

For eligible accounts the adapter reports `atomic: { status: "supported" }`. It reports `paymasterService` only where a paymaster is configured and the account can use the ERC-4337 lane. A batch goes through the native lane (`SEL_SPEND`, or `SEL_UPDATE_SPEND` on a lagging network, with gas paid by an external submitter) or through the ERC-4337 lane (`SEL_EXEC4337`, with gas paid by the account's prefund or a paymaster). Status is read from the account's `Executed(digest)` log or the EntryPoint `UserOperationEvent`. Refusals throw `Eip5792RpcError` with the standard codes (`EIP5792_ERR_*`). Bundle ids derived by the adapter encode the network, the lane, and the transaction or user-operation hash (`encodeEip5792BundleId` / `decodeEip5792BundleId`). The registry of submitted batches lives in memory.

## Migration from an externally owned account

`planEoaSweep(params)` plans, but never signs or sends, the transactions that move assets from an EOA to its new account. The order is ERC-20 `transfer`, ERC-721 `safeTransferFrom`, ERC-1155 `safeTransferFrom`, and finally the native transfer. Before it plans anything, it requires the following:

- `birthConfirmedPersisted: true`: the birth must already be stored durably, so the account remains creatable.
- `targetClone` must equal the address the birth commits to under `initHash` or `impl`, and every proof in the birth must be valid for that address.
- With a `provider`, the EOA must have no code. The clone must be absent, or be an untouched or initialized, unlocked, non-upgraded clone of the implementation. Every token must have code, and no address involved may carry an EIP-7702 delegation designator (`isEip7702DelegationCode`, `assertNotEip7702Delegated`).

Without a provider, the plan reports `onchainChecked: false`, and the caller answers for chain state.

## Recovery

The recovery modules rebuild an account from non-secret records and public chain data. Every value a provider returns is untrusted and parsed strictly, and every read of one run is pinned to one block. See the [recovery walkthrough](recovery-walkthrough.md) for the procedure.

**Recovery Descriptor.** A descriptor of schema `glaux.recovery-descriptor.v1` (`DESCRIPTOR_SCHEMA`) is a `RecoveryDescriptor`: the deployment (`DeploymentRef`), the birth (`BirthRecord`), the ordered signed updates (`UpdateRecord`), the reserve changes of certificates (`PqChangeRecord`), and one pinned state per network (`NetworkSnapshot`). It holds no key or secret. In a descriptor, `chain_id` and `block_number` are `bigint`.

A `PqChangeRecord` holds `after_update_nonce`, `pq_epoch`, `key_ids`, and an optional `certificate`: the signed certificate behind the change, as hex of one `PqCertificate` under the `PqOpening` of the reserve it replaces. The JSON text writes `certificate` right after `key_ids`, and only when the change carries one. Replay binds it to the history: the opening must open the current reserve, the certificate must install exactly `key_ids`, the pair must name two distinct keys of the current reserve in increasing position, and every possession proof must carry the public value of the fingerprint it adds. With signature checks, the pair signatures over `GlauxPqCert(oldPqRoot, newPqRoot)` and every possession proof must verify, and a change without a certificate is refused with `CommitmentError`. A record written before certificates were recorded omits the member and replays only with `verifySignatures: false`.

| Function | Purpose |
| --- | --- |
| `parseRecoveryDescriptor(text)` | Scan JSON text strictly (never with `JSON.parse`) into a `RecoveryDescriptor` |
| `serializeRecoveryDescriptor(descriptor)` | The deterministic JSON text of a descriptor |
| `validateDeployment(deployment, trustedManifest?)` | Check the deployment alone, optionally pinned to a trusted manifest |
| `validateRecoveryDescriptor(descriptor, options?)` | Replay the history from the birth, verifying every signature unless `verifySignatures: false`, and return the `DerivedHistoryState`. Without signature checks, a certificate that is present is still bound to the history. |
| `parseChangeCertificate(change)` | Decode the certificate of one `PqChangeRecord` to exact length: `CodecError` for malformed bytes, `CommitmentError` for a change without one. It checks nothing against a history. |
| `mergeRecoveryDescriptors(base, incoming, options?)` | Merge two descriptors of one account into one validated, frozen descriptor, refusing equivocation. Two records of one `pq_epoch` must install the same `key_ids` (otherwise `EquivocationError`); the merge keeps the lower `after_update_nonce`, a signed certificate wins over none, and of two certificates the smaller encoding is kept. |

**Chain evidence.** `resolvePinnedBlock(provider, toBlock?, expectedHash?)` returns the `PinnedBlock`. `verifyCloneAtBlock(provider, account, deployment, trustedManifest?, blockTag?)` checks that the account is a clone of the deployment and returns its `OnChainState`. `decodeConfiguredLog`, `decodeKeyChangedLog`, `decodePqChangedLog`, and `decodeUpgradedLog` decode the account events of an `RpcLog`. `decodeUpgradedLog` reads the epoch, target and runtime code hash from `Upgraded(uint32,address,bytes32)`. On an upgraded account, the pinned storage read reports the active core through `moduleAddress`, `moduleEpoch`, and `moduleCodeHash` and reads the separate scheme record from `Q,H` (`PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT`) as `schemeAddress`, `schemeEpoch`, and `schemeCodeHash`. `extractTxArtifacts(tx, account, deployment)` returns what an `RpcTx` carries for one account (`TxArtifacts`), the certificates of its post-quantum certificate (`SEL_PQ_CERT`) and MIGRA (`SEL_MIGRA`) calls included (`certificates`, each in the `PqOpening` form a descriptor stores), from direct calls, entry calls, Multicall3 batches (`extractMulticallInnerCalls`), and EntryPoint `handleOps` / `handleAggregatedOps`. For an EntryPoint transaction, `userOpOutcomes(logs, sender)` and `settleUserOps(artifacts, outcomes)` keep only the execution artifacts of user operations that succeeded (`decodeUserOpEventSuccess`).

**Reconstruction and discovery.**

| Function | Purpose |
| --- | --- |
| `reconstructChainState(options)` | Rebuild the history of `options.account` from its logs (`ReconstructChainOptions`), and check that it validates as a descriptor and ends in the state the clone holds at the pinned block. Returns a `ChainAccountView`. Each reserve change takes its certificate from the calldata of the transaction that emitted its `PqChanged`; a transaction whose certificates and `PqChanged` events disagree is refused with `CommitmentError`, and a `PqChanged` with no certificate in its calldata raises `GlauxError` (that certificate has to come from a descriptor). |
| `reconstructWithDescriptor(options)` | `reconstructChainState`, then merge with the caller's `options.descriptor`. A snapshot of the same network ahead of the chain (`update_nonce`, `pq_epoch`, `mode_pq`, or, without `toBlock`, a later block) is refused with `CommitmentError` as a provider rollback. Another hash for the pinned block is refused with `EquivocationError`. |
| `discoverAccountsByTopic0(options)` | Every verified clone whose `Configured` event opens its own address (`DiscoveryResult`) |
| `discoverAccountsBySlotHash(options)` | Every verified clone that emitted `Discover` for one of `options.slotHashes` (`SlotHashDiscoveryResult`) |
| `discoverAccount(options)` | The `ChainAccountView` of `options.account`, or else of the single verified clone that matches the most `options.slotHashes`. A tie is refused. |

The discovery functions take `DiscoverOptions`, and every options object refuses unknown keys. A candidate whose event or code does not authenticate is only counted in `metrics.rejectedCount`, while a provider failure is rethrown. Malformed input raises `CodecError`, a history the account rules reject raises `CommitmentError`, and two records for one position raise `EquivocationError`. The following raise the base `GlauxError`: an inconsistent or incomplete provider answer (a pending transaction that emitted logs, a missing transaction or receipt, a log outside the request), an anchored account whose birth is outside the scanned blocks, `reconstructWithDescriptor` on a chain that shows no birth, and a `discoverAccount` search that finds no account or a tie.

## Encrypted recovery after history pruning

`verifyEip4444Completeness(descriptor)` checks the birth segment, signed update blocks and signed reserve changes through the highest counters evidenced by the descriptor or its snapshots. Birth and `INIT_RESERVE` can establish a reserve epoch without a certificate. An optional `migra` member on the descriptor or a snapshot preserves full migration calldata, including any certificate prefix and the signatures authorizing the module. Validation binds these authorizations to the account and its historical reserve.

The report contains `hasBirthSegment`, `missingUpdateNonces`, `missingPqEpochs`, `headUpdateNonce`, `headPqEpoch` and `headPqRoot`. A `complete` result requires successful offline signature verification. An incomplete report gives the claimed head and identifies gaps. More than one million missing positions in either list raises `CodecError`. A newer update absent from both history and snapshots requires independent evidence to discover.

`encryptRecoveryBackup(descriptor, secret)` serializes and validates the descriptor and returns a JSON-safe `glaux.encrypted-backup.v1` envelope. Its account is public and bound to the AES-256-GCM authentication tag. Each encryption uses a fresh 12-byte IV. Supply a 32-byte `Uint8Array` for a raw key or a nonempty string for a passphrase. Passphrases use PBKDF2-SHA256 with a fresh 16-byte salt and 600,000 iterations by default. The `kdfIterations` option accepts integers from 100,000 through 10,000,000. The upper bound limits work requested by an unauthenticated envelope.

`decryptRecoveryBackup(envelopeOrJson, secret, options?)` authenticates, strictly parses and validates the descriptor. A wrong secret or modified ciphertext fails authentication. Supply `trustedManifest` to pin the deployment and `allowNonCanonical: true` to opt into a test manifest. On either operation, `validate: false` skips signed-history replay. The envelope uses built-in WebCrypto in Node.js 20+ or a browser secure context.

## Multichain catch-up

`planMultichainFanout(descriptor, targets, options?)` verifies the signed descriptor once and returns a plan for each target in input order. Supply the observed `chainId`, `anchored`, `updateNonce`, `pqEpoch`, `modePq`, and optionally `currentRoot` (the PQ root at that epoch). The planner accepts the same manifest pinning options as backup decryption.

| Target status | Meaning |
| --- | --- |
| `catch_up` | Send the listed actions in order. Each has a `kind`, an account address in `to` and compact `calldata`. An unanchored copy starts with `initialize`; the caller supplies the clone on that chain. |
| `synced` | The copy has all applicable updates and certificates. A migrated copy retains its classical update nonce. |
| `diverged` | The reported root, counters or mode conflict with the history. The plan includes a reason and zero actions. |

Each ordinary configuration update retains its signed fields. Its transport opening changes when the target received certificates in a different order. `INIT_RESERVE` advances the update nonce and reserve epoch together. Each `pq_cert` action carries at most four consecutive certificates. Classical copies need current slot hashes and salt in the opening, while migrated copies use the reserve opening stored in the descriptor. The planner performs no RPC reads, sends no transactions and never schedules a migration.

## Passkey relying-party audit

Pass one record per classical slot to `auditPasskeyRpIds`. A slot may supply an ASCII DNS hostname in `rpId`, WebAuthn `authenticatorData`, or both. `normalizeRpId` lowercases the name and strips one trailing dot. Schemes, ports, paths, wildcards, IP address literals (an all-numeric final label), invalid labels and surrounding whitespace raise `CodecError`. Authenticator data must contain at least 37 bytes. Its first 32 bytes must match SHA-256 of the normalized hostname when both are supplied.

`slotHashes` lists the observed hashes by slot index. `correlatedGroups` identifies distinct indices sharing one hash. `assertNoCorrelatedRpIds` throws `CommitmentError` on a collision. Slots without evidence contribute no hash. The audit measures relying-party reuse only.

## Independent clear signing

`inspectAccountCalldata(calldata, options?)` decodes the account selector and consumes the complete compact payload. Its `calls` expose the target, value in wei, minimum call gas and raw data. Recognized ABI methods expose their arguments. The display includes the amount in base units and, when `tokenLabels` supplies the contract's symbol and decimals, a formatted token amount. Labels come from the caller. A familiar selector describes a call's encoding and carries no guarantee about the target's implementation.

The display recognizes native transfers, ERC-20 transfers and allowances, NFT operator approval and Permit2 approval. For ERC-20 approval and allowance increases, an amount of at least `2^255` triggers `UNLIMITED_APPROVAL`, as does a Permit2 amount of `2^160 - 1`. Unknown selectors and malformed ABI arguments produce `BLIND_CALLDATA`. Self-calls, configuration changes, migration and module changes carry explicit risk flags.

`verifyClearSigningIntent({ calldata, account, chainId, expectedSelector, expectedDigest, ...context })` recomputes digests with the SDK's signing primitives. Supply trusted current state from the independent signing device. A spend needs its current `nonce`, a configuration block needs the pre-update `updateNonce`, and a module change needs the pre-change `moduleEpoch`. ERC-4337 signing needs the full `userOperation` and its signed expiry (or `validUntil` for an unsigned operation). For a certificate batch, `modePq` selects the expected opening grammar.

For tag `0x00` activation, pass both `currentEpoch` and `currentPqRoot` read from the same account state. The verifier checks the opening against the full root and enforces `currentEpoch < n <= currentEpoch + 2^16`. If either value is missing, it reports that field in `missingContext` and produces no activation digest. A supplied `expectedDigest` then fails verification. For tag `0x01`, use `expectedSchemePayload` to compare the exact inner bytes.

The result includes `displayLines`, `risks`, the ordered `digests`, and `callsHash` for operations carrying calls. `missingContext` identifies inputs needed for digest reconstruction. A supplied `expectedDigest` requires a matching primary digest. For an update-and-spend or a migration carrying certificates, that primary digest covers the final spend or migration. Review each preceding authorization separately. A multi-certificate batch has one digest per certificate. As on chain, each certificate must open the PQ root left by the previous one (outside PQ mode, also the same slots and salt), and a migration's opening must open the root left by its certificates; otherwise `CommitmentError` is raised.

## Multi-testnet example

[sdk/examples/multi-testnet-demo.ts](../sdk/examples/multi-testnet-demo.ts) runs from `sdk/` with `node --import tsx examples/multi-testnet-demo.ts`. By default it is fully offline and read-only:

1. It loads `TESTNET_CANDIDATE_K1_MANIFEST` with an explicit non-canonical opt-in and prints the six contracts, the init hash, and the networks the manifest records. With empty chain records, the offline steps simulate the three Sepolia networks.
2. It creates three throwaway keys from fresh random bytes (raw P-256, raw secp256k1, software WebAuthn). The keys are never printed or stored. It builds a 2-of-3 birth with proofs of possession and derives the counterfactual address, which is identical on `421614`, `84532`, and `11155111`. It round-trips the `BirthSegment` through the codec and builds the ERC-4337 `initCode`.
3. For each network, it signs a fixed message hash with two keys, wraps it as ERC-6492, decodes the wrapper, entry calldata, and inner signature, and verifies it locally against a simulated provider. It then shows that the signature for one network is refused on another.
4. It prints an EOA sweep plan without a provider, and it prints `wallet_getCapabilities` from an adapter whose senders always refuse. The adapter uses an in-memory copy of the manifest with simulated network records.

The unbroadcast v0.6.0 manifest skips live mode. With deployment records present, setting `GLAUX_RPC_421614`, `GLAUX_RPC_84532`, or `GLAUX_RPC_11155111` (or `GLAUX_TESTNET_RPCS="421614=https://…,84532=https://…"`, where a per-network variable wins) adds read-only checks for the recorded networks. The checks confirm the endpoint's chain id, compare the runtime code hash of every manifest contract with its pin, run the sweep planner's on-chain clone inspection, check the live entry contract's deployed code, chain id, and block timestamp over RPC before running the local ERC-6492 cryptographic check (`{ initHash, entry }`), and query `wallet_getCapabilities` through live providers. The example uses throwaway keys and sends no transactions. Endpoint URLs are never echoed, only their host. A failed live check sets a non-zero exit code.

## Continuous integration

The `sdk` job in `.github/workflows/ci.yml` runs on Node.js 22 from `sdk/`, with the npm cache keyed on `sdk/package-lock.json`:

1. It creates `.venv` at the repository root from `scripts/requirements.lock` with `--require-hashes`, as the Python jobs do, and checks that `cryptography`, `eth_abi`, `eth_keys`, and `eth_utils` import.
2. `npm ci --ignore-scripts`, then `npm run typecheck`, which runs `tsc` on the library and on the library plus tests.
3. It type-checks the example with the compiler settings of `sdk/tsconfig.json`.
4. `npm run build` produces the ESM, CommonJS, and declaration outputs.
5. `npm test` runs `node --import tsx --test` over every file in `sdk/test/`. The v0.6.0 release check recorded 531/531 tests across 53 suites. This covers the codecs against `test/vectors/codec/`, constants and deployment parity against the Solidity sources and the candidate manifest, the ESM and CommonJS builds (hence the build first), signers and SLH-DSA vectors, ERC-4337, ERC-1271, ERC-6492, the journal, EIP-5792, and recovery (descriptors, chain reconstruction, and discovery). `sdk/test/cross-language.test.ts` pipes TypeScript encodings through the Python oracle and recovery codecs. It finds the interpreter through `GLAUX_PYTHON`, which the job points at `.venv`. A missing package fails the test instead of skipping it.
6. It runs the multi-testnet example offline with simulated providers.
7. It checks the files in the npm tarball and loads the package from an external consumer directory.

The aggregate `checks` job requires the `sdk` job to pass.

## Development

```bash
cd sdk
npm ci --ignore-scripts
npm run typecheck
npm run build
npm test
node --import tsx examples/multi-testnet-demo.ts
```

The package README is [sdk/README.md](../sdk/README.md). Contract-level behavior is specified in the [specification](spec/README.md), and the client obligations the SDK supports are in [client guidance](client-guidance.md).
