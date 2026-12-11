# Changelog

All notable changes to glaux are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] - 2026-12-11

**Unaudited reference release.** The deterministic testnet candidate is for the local test bench only. The lock and manifest are marked `canonical: false`, and the raw candidate manifest omits `chains` (which `@glaux-eth/sdk` normalizes to an empty chain map `chains: {}`). The `v0.6.0` candidate is unbroadcast. The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds.

### Added

- **Opt-in ERC-7579 modularity (OFF by default) with 8-slot core frame guard and `O(1)` kill-switch.**
  - Classical accounts can now opt into an external code-hash-pinned module before `MIGRA` via `OP_SET_MODULE = 5` (authorized by two distinct classical keys). The post-quantum quorum can authorize a module through `MIGRA`, `SEL_PQ_MODULE`, or the native `n = 0` birth commitment. With ERC-7579 OFF (default), accounts execute zero third-party `DELEGATECALL`s and contain zero roles, delays, or single-key authority.
  - Added the optional external singleton `Glaux7579Adapter` for ERC-7579 validators, executors, and hooks for spending limits, timelocks, or role-based execution. Compatibility with specific third-party ERC-7579 modules is not yet verified.
  - Every delegated module frame is checked on return by the **8-slot core frame guard** (`_moduleFrameFault`). Any change to the eight core-guarded storage slots (state word, post-quantum root, module and scheme records, published-configuration key, and initialization policy) outside the transitions allowed by [Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces) reverts the whole call.
  - The holder retains an **`O(1)` kill-switch**. A quorum-signed epoch rotation or module revocation cuts off module authority on each network where it is delivered. Lagging networks keep the old module until delivery. A fresh `initPolicyHash` for the new activation orphans adapter state pre-written for a future epoch. On a copy whose core has been replaced (`UPGRADED`), the replacement core preserves `INIT_POLICY_SLOT`, so only the epoch rotation applies there.
- **Native `100% PQ-only` birth (`n = 0`) and `CompactModule v2`.**
  - Accounts can now initialize directly in `MODE_PQ` from block 0 with `n = 0` classical slots and `2 <= m <= 4` `SLH-DSA-SHA2-128s` reserve fingerprints, eliminating all classical elliptic-curve paths (`ecrecover` and `P-256`) from creation with the option to commit an initial daily post-quantum module triple in the `CREATE2` address.
  - Added support for `CompactModule v2`, an external Falcon-512 daily post-quantum singleton supporting ERC-4337 v0.7 `validateUserOp` and optional paymasters, usable from block 0 on `n = 0` accounts or installed through `MIGRA` or `SEL_PQ_MODULE` alongside built-in two-key `SLH-DSA` fallback spending (`pqSpend`).
- **Zero-dependency offline counterfactual address and birth-proof verifier (`scripts/tools/verify_address.py`).**
  - Verifies the deterministic `CREATE2` clone address and every classical and `SLH-DSA` birth proof offline (`python3 -I -S scripts/tools/verify_address.py --proofs all`) with zero third-party packages or network calls.

### Changed

- **Public documentation overhaul.** Updated [`README.md`](README.md), [docs/overview.md](docs/overview.md), [docs/comparison.md](docs/comparison.md), and [docs/client-guidance.md](docs/client-guidance.md) for `v0.6.0`, covering opt-in ERC-7579 (`Glaux7579Adapter`, 8-slot `_moduleFrameFault` guard, `O(1)` `INIT_POLICY_SLOT`-bound kill-switch), coexistence of hybrid birth + `MIGRA` and native `n = 0` `100% PQ-only` birth with optional `CompactModule v2`, single-device everyday UX without a mandatory second daily hardware device (`A+B` everyday vs disjoint `C+D` exit), principled rejection of EIP-7702 as a root authority, offline counterfactual verification (`verify_address.py --proofs all`), and updated comparisons against Safe, ZeroDev Kernel, Coinbase Smart Wallet, Biconomy Nexus, and EIP-7702.
- **Frozen bytecode, candidate deployment, and verification.** [`codehash.lock`](codehash.lock) locks the compiled `src/` artifacts (`14` contracts, identical under Prague and Osaka). The [computed deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the six-node NICK CREATE2 DAG with salts `keccak256("glaux/deploy/v1/" || role)` (`Glaux7579Adapter` 20,567 B runtime / 20,785 B initcode and `FalconSessionValidator` 10,699 B runtime / 11,006 B initcode are optional modules outside the six-node core DAG). Initcode sizes below exclude constructor arguments.

| Role | Contract | Runtime | Initcode | Candidate address |
|---|---|---:|---:|---|
| `F` | `P256Verifier` | 3,470 B | 3,497 B | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | 2,058 B | 2,086 B | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | 21,687 B | 21,994 B | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | 20,794 B | 21,128 B | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` |
| `I` | `GlauxAccount` | 22,956 B | 23,552 B | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` |
| `Entry` | `GlauxEntry` | 6,250 B | 6,595 B | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` |

The candidate constructors bind the following runtime hashes: `CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351`, `COLD_HASH = 0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. `GlauxEntry` verifies the clone creation hash `GlauxAccount.initHash() = 0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6`. See [candidate evidence](docs/evidence.md#v060-pre-canonical-candidate).
- **Module wire and relay changes.** Module configuration commits `initPolicyHash`. Native PQ birth, `MIGRA`, and `pqSetModule` encode the module triple. The static ERC-1271 relay preserves the original sender for sender-aware validators. The cold runtime handles `publishConfig`.
- **Verification.** The release coverage run passed 3,582 of 3,582 tests and recorded 485/485 (100%) LCOV branches across 13 executable `src/` files (including `Glaux7579Adapter` and `FalconSessionValidator`). The committed parity manifest lists 76 vector files, with 15,057 vectors in 64 parity files exercised under Prague and Osaka, plus 12 machine files. The SDK release check recorded 532/532 tests across 53 suites, plus an offline packed tarball consumer check and a live two-chain Osaka Anvil demonstration.

## [0.5.0] - 2026-12-11

**Unaudited reference release.** The deterministic testnet candidate is for the local test bench only. The lock and manifest are marked `canonical: false`, and the SDK loads the manifest with `chains: {}`. The v0.5.0 candidate is unbroadcast. The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds.

### Added

- **Wallet display and independent clear signing (#35).** `inspectAccountCalldata` decodes calls and presents signing risks. `verifyClearSigningIntent` decodes the operation and checks its digest against an independently supplied expectation before per-seat `Glaux*Vote` wrapping, displaying chain-agnostic scope for chain-independent operations (`SEL_CONFIG`, `SEL_PQ_CERT`, `SEL_MIGRA`, `SEL_PQ_MODULE`, `SEL_UPGRADE`) and, for ERC-4337 user operations, displaying nonce, `initCode` presence, payer (`Self-funded` or paymaster address), and maximum authorized fee computed from the signed gas and paymaster fields. The SDK also adds encrypted recovery backups, passkey relying-party audits, and multichain catch-up planning.
- **Cross-language recovery descriptor interoperability.** `@glaux-eth/sdk` and the Python CLI in [`scripts/recovery/`](scripts/recovery/) round-trip `glaux.recovery-descriptor.v1` descriptors across historical `v0.4.0` and `v0.5.0` accounts—including base, migrated (`migra`), upgraded (`upgrade`), and multi-snapshot same-chain histories—enforced by cross-language CI round-trip tests.
- **Encrypted post-quantum seed custody (#36).** `pqCustody.ts` adds encrypted reserve seed envelopes. Integrity checks sign fresh challenges in the `glaux.healthcheck.v1` FIPS 205 context, separate from the empty context used for operational signatures. The SDK also checks declared reserve key-source diversity.
- **User-controlled core upgrades.** [Specification §8](docs/spec/spec-part-03.md#8-code-upgrades) defines `SEL_UPGRADE = 0x0a802238`. Tag `0x00` activates a core replacement at the same account address and emits `Upgraded(uint32,address,bytes32)`. Two distinct current SLH-DSA reserve keys sign the account, target, runtime code hash, increasing epoch, `validUntil`, and full PQ root. Activation checks the target layout, sets `UPGRADED`, and preserves `MODE_PQ`. Tag `0x01` transports calldata to the optional PQ scheme pinned in `PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT`. Execution of that transport requires `MODE_PQ | UPGRADED`. The return guards prevent a delegated frame from clearing those set flags or changing the active core record. A scheme frame also preserves its own routing record and the PQ root. `isPqMode()` and `pqRoot()` form ERC-165 interface `0xc73bddda`. Forwarded ERC-1271 verification runs in a static frame through `GlauxChecks.relaySignature`.

### Changed

- **Repository and package metadata (#34).** Updated public repository links and added npm metadata.
- **Brand assets (#37).** Refreshed the owl and wordmark and enlarged the README hero.
- **SDK alignment with protocol v0.5.0.** The `@glaux-eth/sdk` package metadata remains `0.1.0-alpha.0`. This checkout embeds the new candidate pins and adds upgrade codecs and digests, mandatory `currentEpoch` and `currentPqRoot` for activation digest verification, and mandatory `currentEpoch` for `UpgradeJournalRecord`. Activation verification enforces `u < n <= u + 2^16` (where `u` is the current core epoch); the signing journal enforces `n = max(u, highestSigned) + 1` for new releases while permitting `validUntil` expiry renewal for the current undelivered release with identical target, code hash, and PQ root. Recovery adds `decodeUpgradedLog` and reads the preserved scheme slots `Q,H`. EIP-5792 gates upgraded or migrated accounts on pinned live code and the relevant qualified core and scheme hashes. The SDK CI job checks the packed npm artifact.
- **Solidity and oracle parity.** Aligned the upgrade dispatch, replay and coverage suites, the Python oracle and its vectors, and the comparative harness with the new core and deployment pins.
- **Verification.** The release coverage run passed 3,498 of 3,498 tests and recorded 356/356 (100%) LCOV branches across 11 executable `src/` files. The committed parity manifest lists 76 vector files, with 15,005 vectors in 64 parity files exercised under Prague and Osaka, plus 12 machine files. The SDK release check recorded 501/501 tests across 53 suites. The docs gate rejects obsolete upgrade-channel claims outside this changelog.
- **Frozen bytecode and candidate deployment.** [`codehash.lock`](codehash.lock) pins the compiler output. The [computed deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the NICK CREATE2 DAG with salts `keccak256("glaux/deploy/v1/" || role)`. Initcode sizes below exclude constructor arguments.

| Role | Contract | Runtime | Initcode | Candidate address |
|---|---|---:|---:|---|
| `F` | `P256Verifier` | 3,470 B | 3,497 B | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | 2,058 B | 2,086 B | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | 20,378 B | 20,685 B | `0x7eeb55A568A267465A1744B24c2B7C78c388bE7C` |
| `R` | `GlauxCold` | 17,796 B | 18,130 B | `0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80` |
| `I` | `GlauxAccount` | 22,464 B | 23,060 B | `0x00f477C6169B84121A27A1E79c17Ba127f370576` |
| `Entry` | `GlauxEntry` | 5,428 B | 5,773 B | `0xf383e8D0C2ECEF63454F75f27b69086c3fC8DE0B` |

The candidate constructors bind the following runtime hashes.

- `CHECKS_HASH = 0x67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2`
- `COLD_HASH = 0x091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00`
- `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`
- `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`

`GlauxEntry` verifies the clone creation hash `GlauxAccount.initHash() = 0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a`.

## [0.4.0] - 2026-12-10

Core contract hardening, TypeScript client SDK, and recovery tooling pre-release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). **Unaudited. At the tag, `codehash.lock` recorded literals for the local test bench only and the candidate manifest had no recorded deployments. Do not use with real funds.**

### Added

- **`SLH_VERIFIER_HASH` constructor pin and initial `v0.4.0` testnet-candidate manifest.** The `GlauxChecks` constructor requires `EXTCODEHASH(V) == SLH_VERIFIER_HASH` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). The constructor pins `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` bind the deterministic NICK CREATE2 candidate DAG in `deploy/glaux-k1-testnet-candidate.json` (`canonical: false`, `salt = keccak256("glaux/deploy/v1/" || role)`), with `I = 0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689`, `Entry = 0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6`, and `GlauxAccount.initHash() = 0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952`; the tagged manifest had no `chains` entries. The `2026-12-08` broadcast on Arbitrum Sepolia (`421614`), Base Sepolia (`84532`), and Ethereum Sepolia (`11155111`) recorded an earlier pre-`v0.4.0` testnet-qualification candidate DAG: the same `F`, `V`, `C`, and `R` nodes as the `v0.4.0` candidate, with an earlier `I` / `Entry` (`0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` / `0x8075ec877039BA54ae3931C98c6f2014E0E18edE`, [evidence](docs/evidence.md#public-testnet-candidate-deployment-canonical-false)). It is not the `v0.3.0` tag build (its `GlauxChecks` initcode is `18,428 B`, the tag's `18,403 B`), and the `v0.4.0` `I` / `Entry` above had yet to be broadcast at the tag; neither candidate qualifies any network.
- **TypeScript client SDK (`@glaux-eth/sdk` `0.1.0-alpha.0`).** Added the standalone TypeScript package documented in [`sdk/README.md`](sdk/README.md) and [docs/sdk.md](docs/sdk.md), covering `TESTNET_CANDIDATE_K1_MANIFEST`, counterfactual commitments and digests, closed binary codecs, classical and FIPS 205 SLH-DSA signers, `CALL_OVERHEAD_NEW_ACCOUNT`, ERC-4337/ERC-1271/ERC-6492 helpers, anti-equivocation journaling, an EIP-5792 adapter, EOA sweep planning, recovery descriptors, chain reconstruction, and authenticated discovery, guarded by the `sdk` job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Manifest-to-build and on-chain verification.** [`.github/tools/check_checks_hash.py`](.github/tools/check_checks_hash.py) verifies the saved manifest against a fresh Forge build, [`test/deploy/NickDag.t.sol`](test/deploy/NickDag.t.sol) asserts the `GlauxAccount` and `GlauxEntry` runtime code hashes, [`test/entry/GlauxEntryConstructor.t.sol`](test/entry/GlauxEntryConstructor.t.sol) tests the `GlauxEntry` `initHash()` constructor check, and [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) `--manifest` verifies all six deployed nodes and `GlauxAccount.initHash()` against the manifest. `CALL_OVERHEAD_NEW_ACCOUNT` and `CALL_OVERHEAD` are checked by the `call_overhead` gate below on every qualification pass, with or without `--manifest`.
- **Write-before-sign journal for `sign-update`.** [`scripts/recovery/journal.py`](scripts/recovery/journal.py) and the `sign-update --journal` option of [`scripts/recovery/cli.py`](scripts/recovery/cli.py) record each update intent before any signer runs. An intent is keyed by account and `updateNonce` because the configuration digest carries no chain id. By default the journal is `<descriptor stem>.sign-journal.json`, beside the descriptor. The record is written atomically (temporary file in the same directory, `fsync`, `os.replace`) under an advisory lock. An identical intent re-signs idempotently, and a different intent at the same account and `updateNonce` is refused before signing, leaving the journal unchanged.
- **`call_overhead` qualification gate.** [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) (report schema `testnet-qualification/2`) holds the projected overhead of a value call to an empty account against `CALL_OVERHEAD_NEW_ACCOUNT` (`250,000`) and a call to an existing account against `CALL_OVERHEAD` (`39,456`). A network fails qualification when either projection exceeds its bound or the probe is unavailable.
- **Osaka return-guard trace step in CI.** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the two `UpgradedDispatchMatrixTest.test_returnGuard_*` trace tests at `-vvv` under the Osaka profile as well as Prague, matching [`BUILDING.md`](BUILDING.md#run-the-tests).
- **`UNRELEASED_CURRENT_VERSION` and stale-status docs gates.** [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) rejects stale `What vX.Y.Z contains`, `What is not in vX.Y.Z`, `Status at vX.Y.Z`, and `inactive`/`off`/`not implemented`/`reserved-zero in vX.Y.Z` statements for any version other than the latest release, any non-changelog page that calls the latest release unreleased, and, once `sdk/package.json` exists, retired claims that no public client kit ships.

### Changed

- On 2026-12-10, `deploy/glaux-k1-testnet-candidate.json` and `TESTNET_CANDIDATE_K1_MANIFEST` in `@glaux-eth/sdk` recorded the live `v0.4.0` candidate on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. The candidate remains `canonical: false` and for testing only. The MIT-licensed SDK is available on npm as `@glaux-eth/sdk@0.1.0-alpha.0` under the `alpha` tag.
- **`v0.4.0` core contract hardening and bytecode sizes.** [`src/GlauxAccount.sol`](src/GlauxAccount.sol) and [`src/GlauxEntry.sol`](src/GlauxEntry.sol) enforce `CALL_OVERHEAD_NEW_ACCOUNT` (`250,000` gas for value transfers to empty accounts), harden `MODE_PQ` execution and module-frame state-word guards, apply the same module-forwarding guards to unknown selectors at every call value, and verify `GlauxAccount.initHash()` in the `GlauxEntry` constructor. `GlauxAccount` is now `20,876 B` runtime (`+510 B` vs `v0.3.0`; unlinked initcode `21,458 B`) and `GlauxEntry` is `5,428 B` runtime (unlinked initcode `5,773 B`, `+63 B` vs `v0.3.0`), `GlauxChecks` retains its `18,121 B` runtime (`18,428 B` initcode, `+25 B` vs `v0.3.0` for the `SLH_VERIFIER_HASH` constructor pin), while `GlauxCold` (`15,276 B` / `15,596 B`), `GlauxSlhVerifier` (`2,058 B` / `2,086 B`), and `P256Verifier` (`3,470 B` / `3,497 B`) retain their sizes.
- **Recovery, oracle, `E8`/`E9`, and tooling alignment.** [`scripts/recovery/`](scripts/recovery/) authenticates `pqCert`/`MIGRA` certificates, handles indirect and Multicall3-wrapped deliveries, and hardens reorg-safe anchoring; [`scripts/oracle/`](scripts/oracle/) models `CALL_OVERHEAD_NEW_ACCOUNT` and missing verifiers, removes dead `SEL_UPGRADE`, splits `SPEC`/`V04` profiles, and regenerates machine and parity vectors; [`scripts/e8/`](scripts/e8/) and [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) align with the `v0.4.0` NICK CREATE2 DAG (`glaux.e8-manifest.v2`, `glaux.e8-report.v2`); [docs/replay-cost-curve.md](docs/replay-cost-curve.md) updates the `E9` replay curves on `v0.4.0`; [`scripts/bundler/probe_bundler.py`](scripts/bundler/probe_bundler.py) hardens error classification and RPC URL redaction.
- **Coverage, expected-reds, local `PqbProps`, and status banners.** `100%` `src/` Solidity branch coverage now covers `307/307` branches across `11` files (`3,472/3,472` coverage tests); [`test/tools/glaux_expected_reds.txt`](test/tools/glaux_expected_reds.txt) tracks `65` closed keys; `SignedCallGas` is calibrated for Osaka isolation; all `136/136` `PqbProps` tests (`3,262` VS-9 mutation cases) pass locally once the untracked PQB corpus is generated (CI still excludes `PqbPropsTest` because the corpus is untracked); documentation status banners and supported-version notices at the tag described the `v0.4.0` `canonical: false` candidate in `deploy/glaux-k1-testnet-candidate.json`, and [docs/evidence.md](docs/evidence.md#public-testnet-candidate-deployment-canonical-false) labels the `2026-12-08` Sepolia broadcast as an earlier pre-`v0.4.0` candidate DAG, distinct from both the `v0.3.0` tag build and the `v0.4.0` candidate.
- **Fail-closed checks.** [`scripts/recovery/chain.py`](scripts/recovery/chain.py) re-reads the pinned block after reconstructing a chain view and raises `ReorgError` when its hash changed during the read; `--accept-reorg` does not lift this check. [`.github/tools/check_checks_hash.py`](.github/tools/check_checks_hash.py) `--manifest` rejects a manifest without a boolean `canonical` field or without root `steps`, instead of skipping the DAG checks.
- **Build and test documentation.** [`BUILDING.md`](BUILDING.md) documents the live Anvil recovery run in the Solidity CI job, limits `test/tools/glaux_gas_margin.py` to unfiltered default-profile bench logs, and documents the local-only `pqb-modlock`, `pqb-migra`, and `pqb-pqspend` sweeps and their per-directory expected reds ([PQB test instructions](test/pq/README.md#local-pqb-directory-sweeps)). [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md#call-gas-of-signed-operations-existing-vs-empty-recipients) and [docs/replay-cost-curve.md](docs/replay-cost-curve.md#warm-and-cold-state-and-the-eip-7623-floor) separate existing and empty recipients, warm and cold state, and the EIP-7623 floor on Osaka.

## [0.3.0] - 2026-12-08

Pre-canonical hardening, dead-branch elimination, constant-memory update replay, recovery/ERC-4337 fixes, and qualification tooling pre-release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). Constructor code-hash literals change to `COLD_HASH = 0xeabe28433b7f6a04faee88e08c0e90d04fcdeaf4103f3739f5f20d699b52510a` and `CHECKS_HASH = 0x60ef903a26a28727c15789c267ffe6e1895f26f80d47aca201b25750d476dec6`, while `P256_SOFT_HASH` stays `0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- **Gas-linearity CI gate (`MemoryLinearityGate.t.sol`).** [`test/gas/MemoryLinearityGate.t.sol`](test/gas/MemoryLinearityGate.t.sol) enforces `<= 3%` marginal execution-gas drift across `k = 5..100` sequential `updateAndSpend` rotations on Prague and Osaka so quadratic memory expansion cannot silently return.
- **100% Solidity branch coverage CI gate across `src/`.** [`.github/tools/run_branch_coverage.py`](.github/tools/run_branch_coverage.py) and [`.github/tools/check_branch_coverage.py`](.github/tools/check_branch_coverage.py), wired into [`.github/workflows/ci.yml`](.github/workflows/ci.yml) alongside [`test/unit/SrcBranchCoverage.t.sol`](test/unit/SrcBranchCoverage.t.sol), enforce `100%` LCOV Solidity branch coverage (`304/304` branches outside inline `assembly` blocks, zero file exclusions) across all `11` executable Solidity files under `src/` on the Prague profile.
- **ERC-4337 runtime bundler probe and local ERC-6492 E2E suite.** [`scripts/bundler/probe_bundler.py`](scripts/bundler/probe_bundler.py) probes EntryPoint v0.7 bundler reachability and error classification with built-in unsigned profiles and accepts custom signed `PackedUserOperation` payloads (`--ops-json`) for runtime `0x100` P-256 validation checks; [`test/entry/GlauxErc6492E2E.t.sol`](test/entry/GlauxErc6492E2E.t.sol) tests counterfactual, key-rotation, and post-MIGRA ERC-6492 flows locally against `GlauxEntry`; [`test/erc4337/BundlerValidationMatrix.t.sol`](test/erc4337/BundlerValidationMatrix.t.sol) and [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md) record the local validation matrix.
- **Deterministic deployment manifest generator, RPC qualifier, and clean-room comparator.** [`scripts/testnet/manifest.py`](scripts/testnet/manifest.py) derives deterministic NICK proxy component addresses offline (reporting `deployable: False` whenever any constructor hash pin is not embedded in creation bytecode), [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) qualifies RPC endpoints against protocol and P-256 requirements, and [`test/comparison/Safe2of3Comparator.t.sol`](test/comparison/Safe2of3Comparator.t.sol) provides an MIT clean-room 2-of-3 multisig gas and state comparator.
- **Pre-audit security assurance suite.** [`test/assurance/PreAuditSecurityAssurance.t.sol`](test/assurance/PreAuditSecurityAssurance.t.sol) pins regressions for equal revealed P-256 material (`0` verifier calls), out-of-range scalars, high-`s` secp256k1 rejection, zero-digest forgeries, out-of-order `updateNonce` replay, and truncated `spend` calldata.
- **Repo-wide documentation and CI-sync gates.** [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) now auto-discovers every top-level `docs/*.md` status banner, verifies every backticked repository file path exists on disk, and enforces exact equality between `BUILDING.md` and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) `--no-match-*` filters.

### Changed

- **Constant `O(1)` memory in `GlauxCold._updateBlocks` and `GlauxChecksBridge`.** Releasing per-block scratch memory after each iteration eliminates quadratic memory expansion across long `updateAndSpend` histories, cutting `k = 255` (the grammar maximum, which exceeds the EIP-7825 `2^24` single-transaction cap and requires multi-transaction chunking on Osaka) execution gas by `56.1%`–`58.6%` (`22.21M` / `20.15M` / `17.54M` on Osaka) and bringing single-transaction `k = 100` WebAuthn replay down to `9.80M` gas (well within `2^24`); [docs/replay-cost-curve.md](docs/replay-cost-curve.md) is updated with the new Prague and Osaka measurements.
- **Runtime sizes.** `GlauxAccount` 20,366 B (`-674 B` vs `v0.2.0`; initcode 20,948 B), `GlauxChecks` 18,121 B (initcode 18,403 B), `GlauxCold` 15,276 B (`-403 B`; initcode 15,596 B), `GlauxEntry` 5,428 B (initcode 5,710 B), `GlauxSlhVerifier` 2,058 B (initcode 2,086 B), `P256Verifier` 3,470 B (initcode 3,497 B).
- **Documentation clarity.** Clarified the mobile-first contract-vs-client boundary, hardware-backed OS keystore / offline dormant SLH-DSA reserve custody before consumer FIPS 205 hardware, correlated-key quorum boundaries, and measured architectural strengths across [`README.md`](README.md), [docs/overview.md](docs/overview.md), [docs/comparison.md](docs/comparison.md), [docs/post-quantum.md](docs/post-quantum.md), [docs/threat-model.md](docs/threat-model.md), and [docs/client-guidance.md](docs/client-guidance.md). Status banners and supported-version notices now reference `v0.3.0`.

### Removed

- **Unreachable `ROTATED == 0`, `UPGRADED` forwarding, and `p > limit` dead branches.** `GlauxCommit.checkCommitment` and `checkCommitmentFor` now require `ROTATED` unconditionally without the unreachable pre-birth `CREATE2` branch; `GlauxAccount` removes the four unreachable `UPGRADED` forwarding branches (`UPGRADED` stays reserved-zero and fails closed across all ports until [Specification §8](docs/spec/spec-part-03.md#8-code-upgrades) ships); `GlauxCold._checkChange` removes the unreachable `p > limit` guard. The independent Python oracle and all `75` committed parity vector files are regenerated to match.

### Fixed

- **ERC-4337 unwrapping and offline signature verification in [`scripts/recovery/`](scripts/recovery/).** [`scripts/recovery/chain.py`](scripts/recovery/chain.py) unwraps EntryPoint v0.7 `handleOps` and `handleAggregatedOps` transactions, filters out inner user operations whose `UserOperationEvent.success` is `false`, and isolates malformed calldata (`MalformedCalldataError`) during candidate discovery; [`scripts/recovery/crypto.py`](scripts/recovery/crypto.py), [`scripts/recovery/signatures.py`](scripts/recovery/signatures.py), and [`scripts/recovery/slh.py`](scripts/recovery/slh.py) verify classical and `GlauxBirthPq` / `kind = 4` signatures offline in `validate_descriptor`, support interleaved `BIRTH -> SEL_PQ_CERT -> REPLACE` reserve rotations (`pq_changes`), and align `check_commitment` with `v0.3.0` (`73/73` unit tests + `1/1` live two-chain Anvil E2E).
- **PQB kit `Discover` event parity.** [`test/pq/PqbKit.sol`](test/pq/PqbKit.sol) now accumulates 2-topic `Discover(bytes32 indexed slotHash)` logs on birth and `REPLACE`/`ADD` transitions in `_birthReplay`, `_finishUpdate`, and `_declaredEvents`, matching on-chain emission and the Python oracle.
- **Build documentation sync.** [`BUILDING.md`](BUILDING.md) aligns its test exclusion commands with [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and documents `.github/tools/run_branch_coverage.py`.

## [0.2.0] - 2026-12-07

Pre-canonical hardening release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). Constructor code-hash literals change to `COLD_HASH = 0x3276a531791a6d70ec3fcc6d6f95d32509fa4983b24b3a621f974936ae07e274` and `CHECKS_HASH = 0xe639bc5ded00cf56afc60607944d503cab7afe177ee2b85fff55dc3986ea1d8a`, and constructors pin `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- **Indexed account discovery.** `event Discover(bytes32 indexed slotHash)` (`LOG2`) is emitted `n` times at birth, after `Configured`, and once after `KeyChanged` for each curve key installation (`REPLACE` or `ADD`; never for `REMOVE` or reserve fingerprints) ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery), [§7.10](docs/spec/spec-part-03.md#710-errors-and-events)). [`scripts/recovery/`](scripts/recovery/) adds authenticated single-key discovery: every `Discover` emitter is an untrusted candidate, accepted only if, at one fixed block `B`, its code equals the 52-byte clone runtime of the canonical `GlauxAccount`, its state word has `ANCHORED` set and `MODE_PQ` clear, and the slot hash occupies a seat of the active configuration reconstructed from the account's own events. This rejects spoofed emitters, module-emitted logs after `MIGRA`, and keys that were later replaced or removed.
- **Readable EIP-712 typed data for `kind = 4`.** `SECP256K1_EIP712` signers sign flat, role-specific structs (`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, `GlauxMessageVote`) under the chainless `Glaux` / `1` domain ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§5.7](docs/spec/spec-part-02.md#57-signature-domains)).
- **Osaka gas-cap grid and vectors.** The full 45-cell `(k, q)` grid under the Osaka `2^24` EIP-7825 transaction gas cap in `test/migra/MigraCapGrid2p24.t.sol`, backed by 61 deterministic SLH-DSA vector files.
- **CI gates.** `check_checks_hash.py --pre-canonical` (hardened), Prague/Osaka bytecode identity of the 11 locked contracts in `codehash.lock`, strict Osaka EIP-170 size checks in `test/size/GlauxSize.t.sol`, a dedicated `-vvv` step for the two return-guard trace tests, and a `tree_scan.py` scan of the tracked tree in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

### Changed

- **`MODE_PQ` selective forwarding.** After `MIGRA`, ERC-4337 (`validateUserOp`, `execute4337`) and ERC-1271 (`isValidSignature`) delegate to the pinned post-quantum module when it is admissible; without one they return `1`, revert with `NoModule()`, and return `0xffffffff` respectively ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](docs/spec/spec-part-02.md#65-spending-after-migra)).
- **Software P-256 verifier pin and precompile probe.** The `GlauxAccount` and `GlauxCold` constructors (and `GlauxChecks`) require `EXTCODEHASH(P256SoftVerifier) == P256_SOFT_HASH`. After a rejection by `0x100`, a known valid vector must be accepted and its bit-flipped digest (`PV_H ^ 1`) refused before `0x100` counts as present ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)).
- **Runtime sizes.** `GlauxAccount` 21,040 B (initcode 21,622 B), `GlauxChecks` 18,019 B (initcode 18,301 B), `GlauxCold` 15,679 B (initcode 15,999 B), `GlauxEntry` 5,428 B, `GlauxSlhVerifier` 2,058 B, `P256Verifier` 3,470 B.
- **Specification and guides.** Typehash count is now 19 operational typehashes plus `DOMAIN_TYPEHASH` in bytecode. SDK guidance recommends atomic one-transaction birth plus `SEL_MIGRA` through `GlauxEntry` when migrating an untouched copy, and at least `m >= 2` post-quantum fingerprints at birth ([docs/client-guidance.md](docs/client-guidance.md)). Status banners and supported-version notices now reference `v0.2.0`.

### Removed

- The blind `GlauxAuthorize(bytes32 digest)` wrapper (`AUTHORIZE_TYPEHASH`) for `kind = 4`; a signature over it now fails with `BadAuth()`.

### Security

- **EIP-7702 module guard.** `GlauxAccount._forwardIfAdmissible` never delegates to a module whose code starts with the EIP-7702 delegation designator `0xef0100`, whose code hash does not identify the code a `DELEGATECALL` would run ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

## [0.1.2] - 2026-12-06

Documentation, independent recovery tooling, comparative evidence, and CI maintenance pre-release (`src/` bytecode tree and `codehash.lock` identical to `v0.1.0` and `v0.1.1`). **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- Added [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) (chronological creation, phone/cloud loss, independent recovery via two sequential `REPLACE` transitions, untouched-network recovery, and failure boundaries) and [docs/evidence.md](docs/evidence.md) (public verification matrix `E1`–`E12`, CI exclusions, and open empirical questions) (#13).
- Added the optional Independent Exit Profile and versioned recovery descriptor guidance in [docs/client-guidance.md](docs/client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor), the untouched-network comparative scenario (Sequence v3, standard Safe, Coinbase Smart Wallet) in [docs/comparison.md](docs/comparison.md#common-untouched-network-recovery-scenario), and expanded recovery/ownership answers in [docs/faq.md](docs/faq.md) (#13).
- Added an independent recovery CLI prototype (`E2`–`E4`) and v1 recovery descriptor tooling in [`scripts/recovery/`](scripts/recovery/) (#15).
- Added theme-aware flared vector GLAUX wordmark and hero assets in [`docs/assets/`](docs/assets/) (#16, #18).
- Added long-history replay cost curve benchmarks (`E9`) in [`test/E9ReplayCurve.t.sol`](test/E9ReplayCurve.t.sol) and [docs/replay-cost-curve.md](docs/replay-cost-curve.md) (#17).
- Added reproducible out-of-tree comparative untouched-network recovery fixtures (`E8`, [Issue #14](https://github.com/glaux-eth/glaux/issues/14)) in [`scripts/e8/`](scripts/e8/) and live two-chain local Anvil results in [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) across pinned Glaux `v0.1.1`, Sequence v3 (`e20df65d`), Safe `v1.5.0`, and Coinbase Smart Wallet `v1.1.0` (#19).
- Added [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) and its unit/negative test suite in [`.github/tools/test_check_docs_consistency.py`](.github/tools/test_check_docs_consistency.py), wired into [`.github/workflows/ci.yml`](.github/workflows/ci.yml), to enforce single-source status versions (`CHANGELOG.md`), local test-bench disclosures, markdown link and anchor integrity, hyperlinked specification references, zero internal leaks, and factual regression guards (#13).
- Extended [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) and [`.github/tools/test_check_docs_consistency.py`](.github/tools/test_check_docs_consistency.py) with impersonal third-person documentation voice enforcement (`AUTHOR_VOICE`) and dynamic stale-version detection across body and table status disclosures (`STATUS_PHRASE_VERSION_RE`).

### Changed

- Reordered [`README.md`](README.md) and [docs/overview.md](docs/overview.md) around personal independent ownership (`A+B` everyday vs `C+D` disjoint exit pair, single-device correlation caveat, immediate vs deferred delivery, and recovery preconditions including address/`BirthSegment`), clarified 3-or-4 seat registration at creation vs post-creation `ADD` in [Specification §1.2](docs/spec/spec-part-01.md#12-requirements), and added glossary terms in [docs/glossary.md](docs/glossary.md) (#13).
- Hyperlinked all specification section references (`§...`) across root and `docs/` markdown documents directly to their target sections in [docs/spec/](docs/spec/README.md) (#12).
- Standardized impersonal third-person voice across [docs/whitepaper.md](docs/whitepaper.md) and [docs/comparison.md](docs/comparison.md).
- Updated current pre-release status banners and supported-version notices to `v0.1.2` across public documentation (`src/` and `codehash.lock` unchanged).

### Fixed

- Excluded the Osaka EIP-7951 `P256VERIFY` precompile address (`0x0100`) in `PqbWorldCollisionTest.testFuzz_freeAddressesRecordNoCollision` (`> 0x100` instead of `> 0xff`) so isolated Osaka fuzz runs do not fail on `vm.etch` (#12).

## [0.1.1] - 2026-12-03

Documentation, specification errata, and CI maintenance pre-release (`src/` bytecode tree identical to `v0.1.0`). **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### CI

- Pinned OpenSSL `3.5.10` source verification and parallelized Solidity and sharded Python test jobs in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (#1).

### Changed

- Clarified configurable eager vs lazy delivery policy, the `updateAndSpend` `255`-update cap, and the four-certificate `MIGRA` limit across docs and normative [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery) / [Issue #5](https://github.com/glaux-eth/glaux/issues/5) (#9).
- Hyperlinked all specification references in [`README.md`](README.md) directly to their normative sections in [docs/spec/](docs/spec/README.md) (#10).

### Fixed

- Aligned specification and public documentation with `v0.1.0` bytecode (`src/` unchanged): corrected the `pqSpend` signing domain (`chainId` and expiry bound), ERC-4337 `execute4337` single entry configuration check, partial ERC-1271 revocation semantics on slot changes, `pqSpend` `BadConfig` vs `BadAuth` error precedence, released selector/port/Cold-entry counts (`10` / `8` / `6`, with [§8](docs/spec/spec-part-03.md#8-code-upgrades) `SEL_UPGRADE` marked as future design), local test-bench boundary (`COLD_HASH`/`CHECKS_HASH` test-world literals, no published deployment salts or `script/Deploy.s.sol`), EIP-7702 designator module boundary, SLH-DSA software/paper custody note, and CI test-exclusion disclosures (#10).

## [0.1.0] - 2026-12-03

First pre-release of the glaux reference implementation. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.** Release `v0.1.0` includes account creation with post-quantum fingerprints, MIGRA, post-quantum spending, and integrated verification; see [docs/milestones.md](docs/milestones.md) for what remains open.

### Added

- **Immutable core contracts:** `GlauxAccount` (account implementation), `GlauxCold` (cold-path core runtime), `GlauxChecks` (pure verification core contract), `GlauxEntry` (entry contract for creation inside the first operation, ERC-4337 factory, and ERC-6492 factory design), and 52-byte EIP-1167 minimal proxy clones deployed deterministically with CREATE2 ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **2-of-3 and 2-of-4 threshold model:** Equal classical keys with no seed phrase, no key roles, no waiting periods, and no administrator or owner functions; optional fourth key activation and removal requiring two current signatures and a possession proof from the incoming key ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§5.2](docs/spec/spec-part-02.md#52-key-types), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)–[§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Four classical key types:** Raw P-256, WebAuthn P-256 (requiring user presence and user verification), raw secp256k1 (EIP-2098 compact), and secp256k1 with a chain-agnostic EIP-712 envelope (`Glaux` / `1`), combinable in any mix ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)).
- **P-256 verification:** Network P-256 precompile at `0x100` (EIP-7951 / RIP-7212) with deterministic fallback to the vendored MIT-licensed software P-256 verifier (`P256SoftVerifier`) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)).
- **Multi-network addressing and lazy delivery:** Network-independent constructors (no constructor reads the chain ID), deterministic zero-salt creation commitment, compact canonical calldata grammar with 12 public ABI functions, chain-agnostic configuration changes ordered by change counter, combined key change and spend in one transaction, and permissionless on-chain configuration publication (`publishConfig`) for server-free recovery ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.9](docs/spec/spec-part-03.md#79-recovery)).
- **Spending, receiving, and standard interfaces:** Signed call batches (plain `CALL` only, atomic revert, re-entrancy lock, signed per-call minimum call gas), receive-all handling (2,300-gas native transfers, ERC-721 and ERC-1155 hooks, ERC-777 `tokensReceived` without ERC-1820 registration), ERC-4337 support through EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), ERC-1271 off-chain message signatures, and ERC-6492 simulation design ([Specification §5.9](docs/spec/spec-part-02.md#59-receiving-assets), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.3](docs/spec/spec-part-03.md#73-message-signatures)).
- **Post-quantum reserve and MIGRA:** Pure SLH-DSA-SHA2-128s (FIPS 205, empty context) verifier (`GlauxSlhVerifier`), up to four fingerprints committed at creation into the address and a separate 256-bit post-quantum root, conservative reserve additions below quorum, chain-agnostic post-quantum certificates, user-authorized MIGRA migration to post-quantum-only authorization at the same address, built-in post-quantum spending, and an optional post-quantum module slot ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)–[§6.7](docs/spec/spec-part-02.md#67-consequences-of-broken-curves), [§7.7](docs/spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)–[§7.8](docs/spec/spec-part-03.md#78-migra-spending-and-module-replacement)).
- **Offline verification baseline and public documentation:** Vendored dependencies, pinned toolchain (Foundry `1.7.1`, `solc 0.8.28` / `0.8.21`, Python `3.12`), reproducible bytecode code-hash lock, independent Python oracle and parity test vectors, CI workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), English specification ([`docs/spec/`](docs/spec/README.md)), technical guides, threat model ([`docs/threat-model.md`](docs/threat-model.md)), licences overview ([`docs/licences.md`](docs/licences.md)), and public roadmap ([`docs/milestones.md`](docs/milestones.md)).

### Notes and declared limits

- Unaudited reference implementation; runs in the local test bench only; no canonical deployments, published salts, or qualified networks yet.
- The code-update channel is specified but remains inactive in `v0.1.0`.
- The public client kit is outside the first release and remains planned on the public roadmap.
- Specific device compatibility, runtime ERC-4337 bundler acceptance of P-256 validation, and end-to-end ERC-6492 checks are not yet verified.
- Formal post-quantum proofs and quorum-independence proof obligations for correlated or third-party keys remain declared work in [docs/milestones.md](docs/milestones.md).

[Unreleased]: https://github.com/glaux-eth/glaux/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/glaux-eth/glaux/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/glaux-eth/glaux/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/glaux-eth/glaux/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/glaux-eth/glaux/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/glaux-eth/glaux/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/glaux-eth/glaux/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/glaux-eth/glaux/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/glaux-eth/glaux/releases/tag/v0.1.0
