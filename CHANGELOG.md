# Changelog

All notable changes to glaux are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Unaudited; release `v0.3.0` still runs in the local test bench only, and the testnet-qualification candidate below is not a canonical deployment; do not use with real funds.

### Added

- **`SLH_VERIFIER_HASH` constructor pin and testnet-candidate pins.** The `GlauxChecks` constructor requires `EXTCODEHASH(V) == SLH_VERIFIER_HASH` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). The constructor pins `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` bind the deterministic NICK CREATE2 candidate DAG in `deploy/glaux-k1-testnet-candidate.json` (`canonical: false`, `salt = keccak256("glaux/deploy/v1/" || role)`); they are testnet-qualification pins, not canonical literals.
- **Multi-testnet candidate deployment records.** The `chains` section of `deploy/glaux-k1-testnet-candidate.json` records the verified deterministic broadcast of the unaudited `canonical: false` candidate on Arbitrum Sepolia (`421614`), Base Sepolia (`84532`), and Ethereum Sepolia (`11155111`), with byte-identical addresses, runtime code hashes, and `GlauxAccount.initHash()` across all three ([evidence](docs/evidence.md#public-testnet-candidate-deployment-canonical-false)). These records do not qualify any network.
- **Manifest-to-build and on-chain verification.** [`.github/tools/check_checks_hash.py`](.github/tools/check_checks_hash.py) verifies the saved manifest against a fresh Forge build, [`test/deploy/NickDag.t.sol`](test/deploy/NickDag.t.sol) asserts the `GlauxAccount` and `GlauxEntry` runtime code hashes, and [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) `--manifest` verifies all six deployed nodes and `GlauxAccount.initHash()` against the manifest.

### Changed

- **Local `PqbProps` fixture-address collision resolved.** With `GlauxChecks` and `GlauxCold` at their deterministic testnet-candidate addresses, the `0xa005`/`0xa006` fixture collision no longer occurs; all `136/136` `PqbProps` tests (`3,262` VS-9 mutation cases) pass locally on Prague and Osaka once the untracked PQB corpus is generated. CI still excludes `PqbPropsTest` because the corpus is untracked.
- **Status banners.** Documentation status banners now describe the deployed `canonical: false` testnet-qualification candidate instead of local test-world addresses, and [docs/evidence.md](docs/evidence.md#public-testnet-candidate-deployment-canonical-false) records the public testnet-candidate deployment.

### Planned (public roadmap)

- See the [cost comparison](docs/comparison.md#cost-comparison) for comparable-operation measurements (pending publication) and the [public roadmap](docs/milestones.md#open-items-after-v010) for planned work.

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
- Added reproducible out-of-tree comparative untouched-network recovery fixtures (`E8`, [Issue #14](https://github.com/bernalli/glaux/issues/14)) in [`scripts/e8/`](scripts/e8/) and live two-chain local Anvil results in [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) across pinned Glaux `v0.1.1`, Sequence v3 (`e20df65d`), Safe `v1.5.0`, and Coinbase Smart Wallet `v1.1.0` (#19).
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

- Clarified configurable eager vs lazy delivery policy, the `updateAndSpend` `255`-update cap, and the four-certificate `MIGRA` limit across docs and normative [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery) / [Issue #5](https://github.com/bernalli/glaux/issues/5) (#9).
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

[Unreleased]: https://github.com/bernalli/glaux/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/bernalli/glaux/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/bernalli/glaux/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/bernalli/glaux/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/bernalli/glaux/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bernalli/glaux/releases/tag/v0.1.0
