# glaux Specification — Part 1: Scope, Assumptions, and Cost Measurement

> **Scope note:** This document is Part 1 of the public `glaux` specification, covering [`§0`](#0-qualification-requirements), [`§0.1`](#01-creation-and-qualification-requirements), [`§1`](#1-intent-and-non-goals) ([`§1.1`](#11-intent)–[`§1.3`](#13-non-goals)), [`§3`](#3-assumptions), and [`§4`](#4-cost-measurement) ([`§4.1`](#41-measurement-method)–[`§4.6`](#46-derived-design-deltas)). Section 2 is intentionally omitted from the public specification.
>
> **Normative language:** `MUST` denotes a mandatory requirement verified by a test or qualification check, and `MUST NOT` denotes a prohibition verified by a negative test.

---

## 0 Qualification requirements

The `glaux` smart account architecture binds together the following core structural and qualification requirements, each detailed in the referenced normative sections:

- **Deployment and compilation:** Each account is an EIP-1167 minimal proxy clone with an immediate-return fallback (52 B) deployed deterministically via `CREATE2` through the deterministic deployment factory (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), with no EIP-7702 delegation ([§5.1](spec-part-02.md#51-components-and-addresses), [§5.9](spec-part-02.md#59-receiving-assets)). All core contracts compile against a single immutable implementation with `solc =0.8.28`, optimizer `10000` runs, `bytecode_hash = "none"`, `evm_version = "prague"`, and the legacy pipeline by default ([§5.1](spec-part-02.md#51-components-and-addresses), [§4.5](#45-cost-optimisations-considered)).
- **Key validation and uniqueness:** Key encodings, curve points, and scalars undergo explicit canonical validation across a closed set of four key types: `P256_RAW = 1`, `P256_WEBAUTHN = 2`, `SECP256K1_RAW = 3`, and `SECP256K1_EIP712 = 4` ([§5.2](spec-part-02.md#52-key-types)). All seats at creation and after any `REPLACE` or `ADD` MUST hold distinct key materials (comparing a candidate under both its declared kind and its sibling kind `1↔2` or `3↔4` against every other seat), voters in any operation MUST be distinct, and post-quantum fingerprints MUST be mutually distinct ([§3](#3-assumptions), [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- **State separation and commitments:** Ordinary spending operates on a single packed state word with checked overflow increments (`spendNonce`, `updateNonce`, and `moduleEpoch` in [§5.4](spec-part-02.md#54-state-word)–[§5.5](spec-part-02.md#55-write-invariants), [§6.5](spec-part-02.md#65-spending-after-migra)). The configuration commitment `c` uses a zero birth salt and transitions at initialization to a 192-bit curve configuration commitment alongside an independent 256-bit post-quantum anchor (`pqRoot` and `pqEpoch`) ([§5.3](spec-part-02.md#53-configuration-commitment), [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)). The 192-bit curve binding does not authorize reserve modifications ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch)).
- **Canonical calldata and signature domains:** Calldata uses a closed canonical encoding; every non-canonical byte MUST be rejected ([§5.6](spec-part-02.md#56-compact-calldata-format)). Kinds `1`–`3` and post-quantum keys sign an EIP-191 `0x00` envelope bound to the account address, while `SECP256K1_EIP712` (`kind = 4`) signs readable flat EIP-712 (`0x19 0x01`) structs under the chainless account domain ([§5.2](spec-part-02.md#52-key-types), [§5.7](spec-part-02.md#57-signature-domains)); spend and message authorizations—classical spends, `GlauxSpendVote`, `GlauxMessageVote`, `GlauxUserOpVote` (via `userOpHash`), and built-in post-quantum spends (`pqSpend`)—bind `chainId` and a non-zero `validUntil` expiry (without guaranteeing isolation across chains or forks sharing the same `chainId`), whereas key-change and post-quantum management operations (`CONFIG`, `PQCERT`, `MIGRA`, `PQMODULE`, `BIRTH`, `BIRTHPQ`, `PQCERTKEY`, `PQRESERVEKEY`, and the `kind = 4` birth/config structs) omit `chainId` and expiry ([§5.7](spec-part-02.md#57-signature-domains), [§10.2](spec-part-04.md#102-guarantees)). Current curve votes bind each voter's own slot (`vote_A` for kinds `1`–`3`, or the family's readable `*Vote` struct carrying `voterIndex` and `voterSlotHash` in pre-state for `kind = 4`), while candidate curve keys sign the base `CONFIG` domain (`d_CONFIG` or `GlauxConfig`) and added reserve keys sign `PQRESERVEKEY` ([§5.7](spec-part-02.md#57-signature-domains), [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- **Atomic creation and forwarding:** Account creation and public `initialize` execute atomically inside the first asset-sending transaction, verified by one signature per registered ordinary key, full proofs for every non-zero post-quantum fingerprint, and designed for a single user confirmation (actual wallet prompt count unverified on real devices) across native, ERC-4337, and ERC-6492 entry paths ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.2](spec-part-03.md#72-erc-4337-spending)). When `accountCallData` is provided to `GlauxEntry`, after any required `initialize`, `GlauxEntry` performs a single forwarding `CALL` with `value = msg.value` and `data = accountCallData`, returning or propagating raw returndata without a separate funding `CALL`.
- **Execution safety and dispatch:** Every `Calls` element includes a positive signed `minCallGas`, and the execution frame enforces that budget before each `CALL` or reverts atomically ([§5.6](spec-part-02.md#56-compact-calldata-format), [§7.1](spec-part-03.md#71-native-spending)). ERC-4337 v0.7 calls bind `expectedConfig` and `expectedUpdateNonce` and check them once at `execute4337` batch entry before `_runCalls` (a deliberate key change inside the batch leaves later calls in that same signed batch executable, while invalidating other `UserOperation`s validated against the prior configuration; the per-`CALL` guard inside the loop checks `minCallGas`) ([§7.2](spec-part-03.md#72-erc-4337-spending)). ERC-1271 binds `chainId`, account, and expiry and does not revert for well-formed ABI calls with zero value except on out-of-gas of its own frame ([§7.3](spec-part-03.md#73-message-signatures)). Asset reception admits all standard transfers including ERC-777 compatibility, and payable entry points admit value, while the nonpayable ABI functions (`isValidSignature`, the closed `view` set including `decodeValidation`, and `pure` `tokensReceived`, listed in [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)) reject calls carrying value at dispatch ([§5.9](spec-part-02.md#59-receiving-assets), [§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). Dispatch places `SEL_SPEND` first across a closed 12-function ABI ending with `decodeValidation(uint8,bytes,bytes,bytes32) view` ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)). Error codes are a closed list ([§7.10](spec-part-03.md#710-errors-and-events)), and ordinary spending emits `Executed(bytes32 indexed digest) anonymous` (`LOG1`).
- **Post-quantum reserve, recovery, and upgrades:** No quantum canary and no curve-plus-delay-veto path exist ([§6.1](spec-part-02.md#61-reserve-at-creation), [§6.3](spec-part-02.md#63-deferred-post-quantum-certificate)). The four post-quantum fingerprint positions are independent of the curve seats and the PQ anchor is authoritative; `REPLACE`, `ADD`, and `REMOVE` preserve `pqRoot`. Conservative reserve addition (`INIT_RESERVE`) is permitted only from `m < 2` and is forbidden from `m >= 2` ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch)). Fourth-key management (`ADD`/`REMOVE`) applies strictly to slot 3 ([§7.6](spec-part-03.md#76-fourth-key-addition-and-removal)). Post-quantum certificates require two current post-quantum signatures and `PQCERTKEY` proofs for every new fingerprint, with transport openings reconstructible without re-signing ([§6.3](spec-part-02.md#63-deferred-post-quantum-certificate), [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). Post-quantum operations open strictly against the PQ anchor via `PqOpening`, and `pqRoot` is the first field of the PQ spend digest ([§5.7](spec-part-02.md#57-signature-domains), [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement)). `MIGRA` authorizes an optional execution module with non-empty codehash, presence check at forwarding, monotonic `moduleEpoch`, and Pure SLH-DSA-SHA2-128s verification with an empty context over a 32-byte digest ([§6.4](spec-part-02.md#64-migra)–[§6.5](spec-part-02.md#65-spending-after-migra)). Permissionless `publishConfig` writes only `PUBLISHED_SLOT` once per `(updateNonce, pqEpoch)` on each chain copy, enabling serverless on-chain recovery from `pqRoot()` and `PqChanged` ([§7.9](spec-part-03.md#79-recovery)). Upgrade authority rests with the post-quantum quorum when `m >= 2` and with the curve quorum when `m < 2`. The upgrade channel replaces the full execution path with exactly one additional forwarding hop regardless of upgrade count, and any cost changes on upgrades or urgent security fixes MUST be measured and declared per network and operation ([§8.1](spec-part-03.md#81-upgrade-requirements)).

### 0.1 Creation and qualification requirements

Account creation MUST verify all registered ordinary curve keys and every non-zero post-quantum fingerprint using the full proofs specified in [§5.6](spec-part-02.md#56-compact-calldata-format) before enabling any operational authority ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)). Creation admits from 0 to 4 non-zero post-quantum fingerprints, all mutually distinct; the initial post-quantum epoch is 0 when all four fingerprints are zero and 1 otherwise. No operational path from the uninitialized zero state bypasses or replaces these verification checks.

Client-side protections MUST NOT be assumed as on-chain guarantees of the account ([§10.5](spec-part-04.md#105-client-and-contract-obligations)). The specification retains and explicitly declares the protocol limits documented in [§10.4](spec-part-04.md#104-limits-and-qualification-gates): asynchronous cross-network revocation across isolated networks (no remote revocation propagation), unrecoverable unpublished post-creation authorizations when lost alongside the signing secret needed to reproduce them, inability of on-chain signatures to attest human intent, offline signing counters, entropy, or future key availability, missing canonical network dependencies or conformant precompiles halting operation on a network until published and qualified (without implying perpetual loss), shared `chainId` exposure across chains or forks, and the 160-bit `CREATE2` birth-salt binding on an uninitialized clone copy before `initialize`.

This specification defines the normative model for the account core, reserve initialization, post-quantum spending, and upgrade channel, including the definitive Pure `SLH-DSA-SHA2-128s` proof format, without certifying any specific unverified implementation code. Release readiness remains contingent on completing the required cryptographic analysis (covering birth binding, domain separation, verifier backends, and adaptive vote non-transferability under [§10.2](spec-part-04.md#102-guarantees)), property-based tests ([§11](spec-part-04.md#11-property-tests)), and full transaction cost measurements ([§4](#4-cost-measurement)). The full cost of account creation—including all ordinary and post-quantum proof verifications at birth—MUST be measured and declared alongside its comparators ([§4.2](#42-operation-cost-comparison)–[§4.4](#44-network-and-release-qualification)) and is borne by the user transaction.

Any negative proof or limitation established under explicit assumptions MUST remain declared. Previously accepted protocol limits apply and MUST be cited as part of the specification; only newly identified risks or unresolved trade-offs reopen architectural decisions. Unverified `initialize` calls, duplicate post-quantum fingerprints, and operational zero-state execution are strictly prohibited. A zero-fingerprint (`m = 0`) or single-fingerprint (`m = 1`) initial reserve remains permitted; adding fingerprints afterward via `INIT_RESERVE` MUST follow the conservative addition-only reserve-initialization rule specified in [§6.2](spec-part-02.md#62-reserve-vector-and-epoch) and [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery).

---

## 1 Intent and non-goals

### 1.1 Intent

`glaux` is a generic 2-of-3/4 smart account with the same address on every EVM network and no seed phrase. Ordinary execution and annual usage costs are to be measured and published (release-build comparison pending publication) against a seed-phrase EOA as the primary comparator and against Safe 1.4.1 (matching key count and WebAuthn configuration on networks with the P-256 precompile at `0x100`) as a technical comparator ([§4](#4-cost-measurement), [§8](spec-part-03.md#8-code-upgrades)). Post-quantum protection is a dormant reserve: `SLH-DSA-SHA2-128s` fingerprints bound to the account address from creation, paired with an emergency migration (`MIGRA`) authorized by the user's post-quantum keys. The contract does not depend on any application, specific device, or server.

### 1.2 Requirements

1. Two distinct valid keys out of 3 or 4 registered seats; no single key moves funds or changes keys; no privileged roles or waiting delays.
2. 3 or 4 seats, each registered at creation with its own creation proof; after creation, adding a fourth seat (`ADD`) requires two valid current signatures and an incoming possession proof.
3. Same address on every EVM network by construction; a key change applies across every network, present and future.
4. Creation: a single transaction inside the first asset-sending operation, with one signature per registered ordinary key, full proofs for every non-zero post-quantum fingerprint (designed for a single user confirmation; actual wallet prompt count unverified on real devices).
5. Designed for a single user confirmation per operation regardless of the number of underlying signatures (actual wallet prompt count unverified on real devices).
6. Benchmark transparency: operation and annual usage costs are measured and declared against a seed-phrase EOA (primary comparator) and Safe 1.4.1 with matching key count and WebAuthn parity on networks supporting `0x100` (technical comparator); fee optimisation remains an explicit item in the public milestones ([§4](#4-cost-measurement)).
7. Post-quantum fingerprints MUST NOT be changed or removed using curve keys alone.
8. `MIGRA`: the user signs with their post-quantum keys, from any client, without any server.
9. No quantum canary. A post-quantum reserve is mandatory (a client obligation) for every device that supports it and absent otherwise (`m = 0` or `m = 1` carries declared reduced post-quantum protection; at least 2 fingerprints are required for post-quantum quorum, and 3 are recommended where hardware allows). Ordinary spending uses curve keys; post-quantum fingerprints bound from creation cannot be altered by curves alone; `MIGRA` authorizes migration via two post-quantum signatures to the most economical daily scheme available.
10. Reception of anything (ETH and any token), with ERC-777 callback compatibility matching Safe.
11. Gasless authentication with the account via ERC-1271 (`isValidSignature`).
12. `src/` licensing: MIT; dependencies restricted to MIT, Apache-2.0, BSD, or ISC licenses.

### 1.3 Non-goals

- Spending limits, biometrics, and device-level protections: client responsibility.
- ML-DSA, WebAuthn ML-DSA, STARK proof aggregation, and SLH-DSA-128-24: future evolutions reached via upgrade (`MIGRA`, [§6.1](spec-part-02.md#61-reserve-at-creation)), outside the base account contract. Post-quantum proofs at creation are required here in the definitive format of [§5.6](spec-part-02.md#56-compact-calldata-format).
- Single-key recovery: does not exist.
- On-chain Ethereum L1 registry, remote locking, timelock delays, or vetoes: rejected.
- Transaction privacy.
- MPC threshold signatures.
- Protocol-sponsored gas payment.

---

## 3 Assumptions

An `unverified` assumption affecting security or custody blocks the indicated qualification or deployment stage until verified or explicitly resolved. Assumptions marked **disproved (excluded)** are false and MUST NOT be relied upon as valid assumptions.

| # | Data and protocol assumption | Status | Blocks |
|---:|---|---|---|
| 1 | Historical prototype gas frames and bytecode hashes cited as baseline context in [§4](#4-cost-measurement) match the archived prototype source and frame tables (not a measurement of the final integrated build). | `historical-measurement` | — |
| 2 | P-256 precompile at `0x100` costs 6,900 gas on Ethereum, Base, Optimism, and Arbitrum (sampled at fixed historical blocks; not re-executed live). | `historical-measurement` (unverified live) | Network and release qualification ([§4.4](#44-network-and-release-qualification)) |
| 3 | Safe comparator baselines reflect Safe 1.4.1 chain bytecode (sampled in historical runs; not re-executed live). | `historical-measurement` | — |
| 4 | OP Stack operator fee equaled 0 on Base and Optimism at the historical blocks sampled; subject to change by chain operators. | `historical-measurement` (can change) | Network and release qualification ([§4.4](#44-network-and-release-qualification)) |
| 5 | Historical prototype measurements including an inline quantum canary form an upper bound on ordinary operations without the canary, as removing the canary eliminates instructions and an external storage read on the first operation; derived deltas ([§4.6](#46-derived-design-deltas)) remain unmeasured. | `derived` (deltas unmeasured) | None (reference only) |
| 6 | Account address is `keccak256(0xff \|\| NICK \|\| c \|\| INIT_HASH)[12:]` (EIP-1014), and a `CREATE2` address has no underlying ECDSA private key. | Verified on prototype source | — |
| 7 | The deterministic deployment factory `0x4e59b44847b379578588920cA78FbF26c0B4956C` exists with identical bytecode on every supported network. | `unverified` per network | Network admission prior to deployment |
| 8 | The immediate-return EIP-1167 clone succeeds when receiving ETH via `transfer()` (2,300 gas). | `historical-measurement` on prototype | — |
| 9 | Vote independence after `BIRTH` and rotations: at creation, each initial curve key signs `BIRTH` binding `c`, slot index, and `slotHash`; on `REPLACE`/`ADD`, the candidate signs `CONFIG` binding index and `subject`. While these authenticate registration messages, secret-key knowledge for adversarially chosen keys and independence of subsequent votes remain unproven in the adaptive non-transferability game. Current votes bind each voter's own slot ([§5.7](spec-part-02.md#57-signature-domains)), yet the second `s` and also `r'` may depend on the transcript. Prior registration, rotations, and zero birth salt do not supply the missing bound; QROM security is unverified; zero-state operation is excluded. | `unverified` | Pre-audit criterion of [§10.2](spec-part-04.md#102-guarantees); the non-transferability proof itself is tracked in the public milestones |
| 10 | Every new post-quantum fingerprint proves registration in the signature family of [§5.7](spec-part-02.md#57-signature-domains): field layout, account domain, and preimage separation hold structurally for the specified fixed encodings and distinct typehashes under the single-random-oracle Keccak-256 model and the core-execution and verifier-conformance assumptions of [§10.2](spec-part-04.md#102-guarantees), but concrete domain/backend qualification and reduction from honest EUF-CMA to quorum non-transferability for adversarial keys remain unverified; no proof guarantees future availability. | `unverified` (domains, backend, adversarial reduction) | Domain and backend qualification: cryptographic analysis; adversarial-key reduction: tracked in the public milestones, not blocking implementation |
| 11 | `GlauxSlhVerifier` verifies Pure `SLH-DSA-SHA2-128s` (FIPS 205, empty context, 32-byte digest) in the integrated `v0.3.0` build and matches NIST ACVP test vectors plus `MIGRA`/`pqSpend` suites; formal QROM proofs and canonical public-network qualification remain open. | Verified against NIST ACVP vectors on integrated `v0.3.0` build (`QROM` / canonical network qualification open) | Canonical release and formal PQ proofs |
| 12 | `CREATE2` birth binding is 160 bits on an uninitialized copy; post-initialization curve configuration binding is 192 bits (~2^96 classical / ~2^64 BHT collision with memory); the post-quantum anchor is an independent 256-bit binding under an adversary controlling curve quorum without post-quantum quorum. Requires formal cryptographic analysis of binding, hash, and signatures across the separated anchor. | `unverified` | Format freeze, post-quantum qualification, release |
| 13 | Material uniqueness: at creation, all key materials are checked pairwise and the two voters MUST be distinct. After `REPLACE`/`ADD` from a valid state, all slots remain distinct by comparing both typed hashes of the revealed candidate (under declared and sibling kind) against every other slot except `j`. Retaining a replaced slot's key is permitted; adaptive non-transferability remains open. | Structural invariant specified; adaptive game open | Creation, key change, and vote-independence proofs |
| 14 | Four post-quantum positions, distinct non-zero entries, and distinct authority threshold: creation allows `m = 0..4` (`epoch` 0 or 1); conservative `INIT_RESERVE` from `m < 2` only adds fingerprints (`m >= 1`); certificates yield `m >= 2`; post-quantum quorum requires two distinct fingerprints. Proofs do not imply future key availability. | Structural invariant specified | Reserve and certificate state-transition tests |
| 15 | `updateNonce` accepts strictly `current + 1`. | Verified on prototype source | — |
| 16 | Key-change digests omit `chainId`; spend digests include `chainId`. | Verified on prototype source | — |
| 17 | ERC-7562 admits the `P-256` precompile at `0x100` during validation (`OP-062`). | Reported in threat model (not re-executed) | ERC-4337 qualification |
| 18 | EIP-7623/7976 calldata floor does not trigger on ordinary spends or `MIGRA`. | `derived` | — |
| 19 | Per-transaction gas cap is `2^24` (EIP-7825); historical `MIGRA` measurement was `3,007,773` gas (`<< 2^24`). | `historical-measurement`; superseded on `v0.2.0` by the measured Osaka grid of [§4.3](#43-continuous-integration-measurements) (`MIGRA (0, 0)` `2,043,765` gas; boundary at `2 + 2k + q <= 16` verifications) | — |
| 20 | `SLH-DSA-SHA2-128s` parameters: 32 B public key, 7,856 B signature (FIPS 205 `n = 16`). | Verified on prototype constants | — |
| 21 | Browsers and authenticators emit `clientDataJSON` starting with `{"type":"webauthn.get","challenge":"<43 chars>",`. Prototype uses synthetic data; fails closed (signature rejected) without compromising funds. | `unverified` on real hardware (security keys, passkey managers) | Device compatibility declaration ([§9](spec-part-03.md#9-device-compatibility)) |
| 22 | Hardware and software wallets (MetaMask, Ledger, Trezor) sign EIP-712 typed data with a domain omitting `chainId`. | `unverified` live | Device compatibility declaration ([§9](spec-part-03.md#9-device-compatibility)) |
| 23 | `evm_version = "prague"` produces identical bytecode to `"cancun"` for this source (requiring at least Cancun on target networks). | `unverified` | Minimum network requirements |
| 24 | L2 cost model `frame + (getL1Fee + getOperatorFee) / gasPrice` matches real on-chain transactions. | `derived` (equivalence `unverified`) | Network and release qualification ([§4.4](#44-network-and-release-qualification)) |
| 25 | Safe comparator baselines remain valid only while toolchain and target EVM fork remain unchanged. | `derived` | Re-measurement on toolchain or fork change ([§4.4](#44-network-and-release-qualification)) |
| 26 | An uncreated `CREATE2` address has no storage (EIP-6780 forbids same-transaction destroy-and-recreate). | `derived` from EVM semantics | — |
| 27 | 40-bit spend nonce (`10^12` spends) and 16-bit `updateNonce` (`65,535` updates) suffice, with explicit overflow revert enforced ([§5.4](spec-part-02.md#54-state-word)). | `derived` | — |
| 28 | Network isolation for spend signatures requires distinct `chainId` values; networks or forks sharing the same `chainId` can share the spend domain. | `unverified` across present/future networks; not assumed | Network qualification and client disclosures |

#### Assumptions from stress testing and later protocol updates

| # | Tested or added assumption | Status and treatment | Blocks |
|---:|---|---|---|
| 29 | Authority remains unchanged between ERC-4337 validation and execution. | `unverified` and not assumed; `expectedConfig` and `expectedUpdateNonce` are bound and checked once at `execute4337` batch entry before `_runCalls` ([§7.2](spec-part-03.md#72-erc-4337-spending)). | ERC-4337 integration tests |
| 30 | Multi-operation ordering, openings, and intermediate root during bundled `INIT_RESERVE`. | Conservative addition-only reserve initialization rules explicit ([§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)): `0→1→2` valid, `0→2→3` with two reserve-init steps invalid. Final implementation `unverified`. | State-transition tests |
| 31 | Relayer can reconstruct stale commitment openings without re-signing. | `unverified` on client tooling; explicit transport contract specified ([§6.3](spec-part-02.md#63-deferred-post-quantum-certificate)). | Client tooling parity |
| 32 | Latest salt remains honest even after curve compromise. | `unverified` and rejected by the threat model (not assumed). Adversary chooses salts and curve configurations; independent PQ anchor mandatory ([§5.3](spec-part-02.md#53-configuration-commitment)). | Cryptographic qualification |
| 33 | Five prototype signer pairs represent all permitted pairs. | **Disproved (excluded).** Enumeration produces 10 unordered pairs over 4 key types, whereas the prototype measured 5. Full 10-pair coverage required ([§4.2](#42-operation-cost-comparison), [§4.4](#44-network-and-release-qualification)). | Full cost comparison matrix |
| 34 | Varying digests/signatures preserves zero-byte count and `REPLACE` delta is 96 B. | **Disproved (excluded).** Grammar yields `1 + 3 × 32 = 97 B`; worst-case non-zero bytes and total byte lengths MUST be measured ([§4.3](#43-continuous-integration-measurements)). | Calldata measurement checks |
| 35 | Equal codehash implies existing code; `moduleEpoch` never overflows. | `unverified` and not assumed; explicit `code.length > 0` check and overflow guard mandatory ([§6.5](spec-part-02.md#65-spending-after-migra)). | Module upgrade tests |
| 36 | Signature backends agree on malformed keys/scalars and SLH domain. | `unverified`; explicit canonical validation contracts required ([§5.2](spec-part-02.md#52-key-types), [§6.1](spec-part-02.md#61-reserve-at-creation)) with negative tests ([§11.2](spec-part-04.md#112-signature-validators)). | Validation and PQ integration |
| 37 | Readers apply implicit exceptions to closed lists. | **Disproved (excluded).** Contradicted by explicit text; all exceptions (asset reception, nonces, commitments) are stated explicitly ([§7.10](spec-part-03.md#710-errors-and-events)). | Property test suite ([§11](spec-part-04.md#11-property-tests)) |
| 38 | Verifiable definition exists for an urgent security fix. | Verified: criteria defined in [§8.1](spec-part-03.md#81-upgrade-requirements) with explicit bounds. One open operational note on the first contract upgrade does not block base code or initial release, but blocks publishing a module upgrade until resolved. | Module upgrade publication ([§8.1](spec-part-03.md#81-upgrade-requirements), [§8.6](spec-part-03.md#86-qualification-tests-and-evidence)) |
| 39 | Canonical usage profile for annual cost disclosure. | `unverified` choice of single profile; all four profiles (minimum, light, medium, heavy) are published ([§4.4](#44-network-and-release-qualification)). | Cost disclosure |
| 40 | Annual post-quantum authorization cadence vs annual cost. | `unverified` / in tension for frequent upgrades ([§8.5](spec-part-03.md#85-first-and-subsequent-upgrade-costs)); does not block upgrade-channel code. | Upgrade release disclosure |
| 41 | Gas-guard constant `B` bounds pre-dispatch child-call costs across all served networks and forks (cold accesses, delegation, value, new account). | `unverified` per network and per fork. | Gas-guard code, network admission, release qualification ([§4.4](#44-network-and-release-qualification)) |
| 42 | Per-seat vote framing fits within `GlauxAccount` bytecode margin alongside post-quantum modules. | Verified: integrated `GlauxAccount` runtime is `20,366 B` (initcode `20,948 B`) on the frozen `v0.3.0` build, identical on Prague and Osaka, below the `23,500 B` target with a `4,210 B` EIP-170 margin ([§4.1](#41-measurement-method)); on the current unreleased `v0.4.0` tree it is `20,876 B` (unlinked initcode `21,458 B`) with a `3,700 B` margin. Earlier builds measured `21,040 B` (`v0.2.0`) and `20,135 B` (`v0.1.0`). | Release `v0.3.0` (verified) |
| 43 | All 20 protocol typehashes of [§5.7](spec-part-02.md#57-signature-domains) are mutually distinct. | Verified live with two independent Keccak-256 implementations (`VOTE = 0x4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc`, `UPGRADE = 0xf091746748441496ee9ea2c96649f55ac4872bbc7bb4148a401ad0b5889dc3fc`); distinctness from enumerated third-party typehashes is verified in `V-14`. | Domain-separation tests |
| 44 | Gas cost of `publishConfig` (`0xe8fc1398`) on a clone. | `unverified` for full transactions (execution trace frames measured on the frozen build: first publish `59,171` clone / `33,170` delegatecall, `Duplicate` revert `34,546` / `8,543`, subsequent lazy-delivery write `48,455` `n=3` / `50,331` `n=4`; intrinsic/calldata rules and standalone post-`REPLACE` rewrite case still `pending`); MUST be measured via isolated transaction traces distinguishing first write, rewrite after `REPLACE`, and `Duplicate` revert, applying fork intrinsic and calldata rules (excluding test harness totals and `gasleft()` deltas). | `publishConfig` cost declaration ([§4.4](#44-network-and-release-qualification), [§7.9](spec-part-03.md#79-recovery)) |

A formal cryptographic analysis MUST qualify `BIRTH`, all signature domains, and the verification backends of the final build, as well as zero-salt initialization resistance. For adaptive vote non-transferability, the security game requirements in [§10.2](spec-part-04.md#102-guarantees) apply. For `BIRTHPQ`, `PQCERTKEY`, and `PQRESERVEKEY`, the structural domain-separation argument in [§5.7](spec-part-02.md#57-signature-domains) relies on the specified fixed encodings, distinct typehashes, and the Keccak-256 and execution-conformance assumptions of [§10.2](spec-part-04.md#102-guarantees), which does not substitute for a rogue-key reduction or an availability proof. Cryptographic qualification MUST model the adversary choosing salts and curve configurations after curve compromise, covering 160-bit `CREATE2` initial binding, 256-bit key identifiers and PQ roots, and initialization before use; the analysis MUST NOT declare the salt-honesty assumption closed through the salt rule alone; forced-collision tests verify authority-independence logic rather than cryptographic Keccak-256 resistance.

Earlier design iterations are superseded by this specification: ordinary spending uses curve signatures, post-quantum fingerprints are bound from birth and cannot be changed by curve keys alone, and emergency migration uses two post-quantum signatures. Future post-quantum algorithms (such as ML-DSA or STARK aggregation) remain outside the base contract and are addressed via upgrades. Two open protocol limits documented in [§10.6](spec-part-04.md#106-additional-protocol-obligations) (persistent hostile branch state and epoch-counter mitigation) remain open and are not closed by this specification.

---

## 4 Cost measurement

All cost figures, comparators, and measurements follow the empirical classification in [§4.1](#41-measurement-method). Every contract or module upgrade MUST undergo the full measurement and comparison suite ([§4.2](#42-operation-cost-comparison)–[§4.4](#44-network-and-release-qualification) and [§8.2](spec-part-03.md#82-cost-method-and-comparators)), with gas and USD differences per network and per operation publicly declared alongside fee-optimisation items in the public milestones. Urgent security updates (defined by the criteria in [§8.1](spec-part-03.md#81-upgrade-requirements)) that increase execution costs MUST declare the USD cost difference per network and operation and track recovery through subsequent fee optimisation.

### 4.1 Measurement method

#### Core bytecode size limits and component split

The core architecture splits into three contracts: `GlauxAccount`, `GlauxCold`, and `GlauxChecks` ([§5.1](spec-part-02.md#51-components-and-addresses)).

- **Normative runtime target for `GlauxAccount`:** at most `23,500 B`.
- **EIP-170 runtime size limit (separate per contract):** `24,576 B` each for `GlauxAccount`, `GlauxCold`, and `GlauxChecks`. Initcode sizes MUST also be measured against EIP-3860 ([§11.5](spec-part-04.md#115-gas)).
- **Action threshold (`GlauxAccount` and `GlauxCold`):** `24,064 B` (`512 B` below EIP-170).

Projected size budget (`historical-measurement` components combined with `estimate` projections for unintegrated paths; every figure not explicitly labeled measured is an `estimate` pending `forge build --sizes` verification per [§11.5](spec-part-04.md#115-gas)):

- With cold paths in `GlauxCold` and `SEL_PQ_SPEND` in `GlauxAccount`: baseline measured `21,860 B` (with hash constructor), moving `3,291 B` (measured) of inline cold bodies and `351 B` (measured) of key-change skeleton to `GlauxCold`, retaining a `994 B` (measured) bridge helper in `GlauxAccount`, plus estimated integration additions (`227–852 B` for cold helper, dispatch, final spend resumption, PQ spend hook, birth skip, and standard interfaces; `347–450 B` for PQ spend site, guard, recalculation, and digest comparison; `110–200 B` with `+132 B` prototype-measured for per-seat voting; up to `1,760 B` estimated upgrade-channel overhead), projecting `GlauxAccount` runtime to `19,499–20,514 B` before per-seat voting and the upgrade channel, and `<= 22,474 B` estimated after both. Without `GlauxCold`, projected `GlauxAccount` size reaches `24,740–26,150 B`, exceeding EIP-170.
- `GlauxCold` is estimated at `14,528–16,630 B` based on measured cold functions.
- `GlauxChecks` measured `12,601 B` on initial gates and is estimated at `16,300–20,600 B` after full integration.

Measured sizes on the current unreleased `v0.4.0` tree (`measured`; Foundry `1.7.1`, `solc 0.8.28` legacy pipeline, identical on Prague and Osaka; strict Osaka `GlauxSize.t.sol` without `--code-size-limit`, read from the `out-osaka` artifacts; runtime / unlinked initcode): `GlauxAccount` `20,876 B` / `21,458 B` (`20,366 B` / `20,948 B` on the frozen `v0.3.0` build); `GlauxChecks` `18,121 B` / `18,428 B` (`18,403 B` initcode at the `v0.3.0` tag, before the `SLH_VERIFIER_HASH` constructor pin was embedded; runtime unchanged); `GlauxCold` `15,276 B` / `15,596 B`; `GlauxEntry` `5,428 B` / `5,773 B` (`5,710 B` initcode on the frozen `v0.3.0` build; runtime unchanged); `GlauxSlhVerifier` `2,058 B` / `2,086 B`; `P256Verifier` (`solc 0.8.21`) `3,470 B` / `3,497 B`. `GlauxAccount` is below the `23,500 B` target and the `24,064 B` action threshold, with `3,700 B` of EIP-170 margin (`4,210 B` on the frozen `v0.3.0` build); every initcode is at least `27,694 B` below EIP-3860 (`49,152 B`).

If measured runtime size exceeds `24,064 B`, size-reduction levers are applied sequentially while preserving the compiler settings of [§5.1](spec-part-02.md#51-components-and-addresses), measuring after each step: (1) code-only compaction preserving ABI and semantics (estimated `100–300 B`); (2) moving `publishConfig` into `GlauxCold` (`239 B` measured saving in `GlauxAccount`; moving to `GlauxChecks` does not save because custody verification shifts reading back into `GlauxAccount`, ~`217 B` per site); (3) moving the curve-signature pair verification of `INIT_RESERVE` into `GlauxChecks` (estimated `350–600 B` in `GlauxCold`). No lever is applied by default. Between the runtime target and the action threshold, any intervention requires an explicit decision based on measured size. Above the action threshold, further implementation MUST stop until the measured size has been reported and a decision has been made on how to proceed. Levers (2) and (3) each require a separate published amendment to this specification. Note that `via-IR` compilation ([§4.5](#45-cost-optimisations-considered)) is an execution-gas option, not a bytecode-size lever.

#### Path isolation and execution gas rules

- **Hot paths (without `GlauxChecks` and without `GlauxCold`) — closed list:** `SEL_SPEND`; final spend path of `SEL_UPDATE_SPEND` upon return from `GlauxCold`; `validateUserOp` (except birth with `m >= 1` completed in validation); `SEL_EXEC4337`; `isValidSignature` and `decodeValidation`; `SEL_PUBLISH`; `SEL_INIT` with `m = 0`; asset reception, hooks, view functions, and unknown fallback branch. On these paths, the core MUST NOT access the address of `GlauxChecks` or `GlauxCold` (no calls, no `EXTCODESIZE`, `EXTCODEHASH`, `EXTCODECOPY`, or `BALANCE`). Any call to `GlauxChecks` or `GlauxCold` on ordinary spending is a defect. On an upgraded copy, the core forwards directly without accessing `GlauxChecks` or `GlauxCold`.
- **Curve-spending containment:** `SEL_SPEND`, final spend of `SEL_UPDATE_SPEND`, ERC-4337 validation/execution, and ERC-1271 perform state opening, digest hashing, signature verification, guards, `LOCK`, `Calls` execution, and event emission inside `GlauxAccount`. In `GlauxAccount` runtime bytecode, immutable `CHECKS` is read at one site only (its bridge helper, reachable solely from `SEL_PQ_SPEND` in [§5.6](spec-part-02.md#56-compact-calldata-format)), and immutable `COLD` is read at one site only (the cold helper in [§5.1](spec-part-02.md#51-components-and-addresses)). In `GlauxCold`, `CHECKS` is read at one site only (its bridge helper). No other core code pushes those addresses onto the stack, and no hot path reaches those two helpers. A user-signed `Call` targeting `GlauxChecks` or `GlauxCold` is permitted as a caller-chosen target (neither exposes a path that moves funds out; `GlauxChecks` return data is discarded and calling `GlauxCold` directly reverts). Verified on traces ([§11.4](spec-part-04.md#114-independent-oracle-and-parity)).
- **Ordinary spending gas overhead:** Measured cumulatively against the anchor commit (the most recent commit changing hot-path semantics). Delta across subsequent commits MUST NOT exceed `10 gas/frame` per benchmark cell, permitted only for code layout with a named cause (target remains zero). A delta exceeding `10 gas/frame`, lacking a named cause, or scaling with the number of `Calls` elements is a defect ([§11.5](spec-part-04.md#115-gas)). On the successful spending path, no error selector constant may be materialized onto the stack: the `BadState()` selector in the gas guard ([§7.1](spec-part-03.md#71-native-spending)) MUST be materialized only inside the reverting branch (preventing `+6 gas` per `Calls` element from compiler constant-encoding shifts).
- **Post-quantum spending (`SEL_PQ_SPEND`):** Runs inside `GlauxAccount` with `GlauxChecks` and without `GlauxCold`, remaining available after `MIGRA` ([§6.5](spec-part-02.md#65-spending-after-migra)) without cold-jump or extra `DELEGATECALL` overhead. `GlauxAccount` calls `GlauxChecks` once via `STATICCALL` through its bridge helper after the state guard and before `LOCK`, recomputes and compares `d`, acquires `LOCK`, executes `Calls`, and emits the event. Cost MUST be declared in two components: bridge call to `GlauxChecks` and custody recalculation. The `10 gas/frame` rule applies to curve spending and does not cover `SEL_PQ_SPEND`.
- **Cold paths (with `GlauxCold` and `GlauxChecks`):** `PQCERT`, `MIGRA`, `PQMODULE`, `SEL_UPGRADE` (tags `0x00` and `0x01`), all blocks of `SEL_CONFIG` and `SEL_UPDATE_SPEND` (`REPLACE`, `ADD`, `REMOVE`, `INIT_RESERVE`), and birth with `m >= 1`. `GlauxAccount` performs a single cold jump to `GlauxCold`, which calls `GlauxChecks`; a bundled `SEL_UPDATE_SPEND` call pays one cold jump across all its blocks. Costs MUST be measured and declared per family in gas and USD per network across three components: cold jump, bridge call to `GlauxChecks`, and custody recalculation. The code-upgrade entry point ([§8.1](spec-part-03.md#81-upgrade-requirements)) with `m < 2` incurs one `STATICCALL`, and each `REPLACE`, `ADD`, or `REMOVE` block incurs one `STATICCALL` plus post-return custody recalculation (excluded from the raw gas figures in [§6.6](spec-part-02.md#66-post-quantum-cost-references), rows 6, 11, and 15 of [§4.6](#46-derived-design-deltas), and [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery)/[§7.6](spec-part-03.md#76-fourth-key-addition-and-removal)).

#### Frame setup and economic convention

The measurement unit is the full transaction frame measured with `forge test --isolate` under Foundry `1.7.1` on EVM `Osaka`, with the `P-256` precompile present at `0x100`. L2 columns are `derived` using L1 data and operator fee formulas. Because `P-256` verification at `0x100` costs 6,900 gas on Ethereum, Base, Optimism, and Arbitrum, the `glaux` execution frame is identical across all four networks. `SafeL2` (singleton with events) has a higher execution frame than Safe L1 on every operation, making Ethereum L1 the tightest execution-only frame comparison, while Base and Optimism add L1 data fees ([§4.4](#44-network-and-release-qualification)).

Evidence labels used throughout [§4](#4-cost-measurement):
- `historical-measurement`: frame or RPC reading from the archived prototype benchmark, not a fresh measurement of the final integrated build.
- `measured`: local test-bench measurement of a frozen release build with stated toolchain, fork, and commit provenance (not a public-network measurement).
- `derived`: deterministic arithmetic over measured inputs.
- `estimate`: analytical projection without a compiled build measurement.
- `pending`: unmeasured or unverified on the final build.

Historical economic snapshot (2026-11-04 10:17 UTC): ETH/USD `$2,321.62` (Chainlink block `26340960`); fork blocks: Ethereum `26340955`, Base `53500022`, Arbitrum `521152218`; historical gas prices (2026-10-28 to 2026-11-04): Ethereum p50 `0.079188946 gwei`, p90 `0.648780869 gwei`; Base p50 `0.00605815825 gwei`; Arbitrum p50 `0.020012 gwei`. Execution-only USD delta at fixed calldata: `Δ$ = g × gasPrice × 10^-18 × ETH_USD`, reported in vector order **Ethereum p50 / Ethereum p90 / Base p50 / Arbitrum p50**. Delta conversions are `derived` (not verified total costs, since calldata differences alter Base L1 data fees and correlated p50 components cannot be summed directly). Arbitrum scenario estimates hold current L1 fees constant at zero; Arbitrum withdrawal remains `pending` gas-only without USD conversion.

### 4.2 Operation cost comparison

The table below reports gas frames (`historical-measurement`) from an earlier prototype that included an inline quantum canary (`B` variants) and an omit-reserve variant without the 32-byte tail (`DC0`). Safe creation + first ETH send is a `derived` sum of proxy deployment plus first send. Signer pair shorthand: `D` = `P256_RAW`, `C` = `SECP256K1_RAW` (3 seats, or `DC4` for 4 seats), `E` = `SECP256K1_EIP712`, `K` = `SECP256K1_RAW`, `W` = `P256_WEBAUTHN`.

> **Qualification warning:** These historical prototype frames do NOT include `BIRTH`/`BIRTHPQ` creation proofs, `validUntil`, the EIP-191 `0x00` envelope, or the mandatory 32 B configuration tail `X` ([§5.3](spec-part-02.md#53-configuration-commitment)). They are retained purely as baseline prototype data and do NOT qualify the final architecture.

| # | Operation | Safe ECDSA | Safe PK WK | Safe PK WW | DC B | DC4 B | DC3 B | DC0 | EE B | KK B | WK B | WW B |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | Creation + first ETH send | 388,549 | 517,086 | 643,138 | 132,743 | 133,521 | 132,743 | 129,233 | 129,519 | 128,277 | 139,870 | 151,483 |
| 2 | ETH send | 65,578 | 84,680 | 101,237 | 64,419 | 65,239 | 64,431 | 63,704 | 61,213 | 59,971 | 71,552 | 83,125 |
| 3 | ERC-20 send | 72,230 | 91,294 | 107,886 | 70,364 | 71,172 | 70,364 | 69,637 | 67,122 | 65,904 | 77,485 | 89,046 |
| 4 | Approve + swap (bundled) | 103,295 | 122,335 | 138,901 | 97,944 | 98,763 | 97,956 | 97,241 | 94,738 | 93,507 | 105,077 | 116,639 |
| 5 | Key change #1 | 87,726 | 104,787 | 230,874 | 59,596 | 60,466 | 59,620 | 58,917 | 57,030 | 55,183 | 66,753 | 89,882 |
| 6 | ETH send after 1 change | 65,602 | 84,671 | 101,237 | 64,230 | 65,025 | 64,230 | 63,515 | 60,987 | 59,757 | 71,350 | 82,923 |
| 7 | ERC-20 send after 1 change | 72,242 | 91,309 | 107,874 | 70,151 | 70,970 | 70,163 | 69,436 | 66,920 | 65,714 | 77,283 | 88,856 |
| 8 | Approve + swap after 1 change | 103,307 | 122,335 | 138,877 | 97,742 | 98,549 | 97,754 | 97,039 | 94,536 | 93,305 | 104,875 | 116,449 |
| 9 | Key change #2 | 87,738 | 104,778 | 230,874 | 59,430 | 60,252 | 59,430 | 58,715 | 56,816 | 54,970 | 66,515 | 89,692 |
| 10 | ETH send after 2 changes | 65,590 | 84,683 | 101,249 | 64,230 | 65,037 | 64,206 | 63,515 | 61,011 | 59,781 | 71,350 | 82,923 |
| 11 | ERC-20 send after 2 changes | 72,242 | 91,321 | 107,886 | 70,151 | 70,970 | 70,163 | 69,448 | 66,932 | 65,714 | 77,283 | 88,856 |
| 12 | Approve + swap after 2 changes | 103,307 | 122,335 | 138,889 | 97,718 | 98,561 | 97,754 | 97,039 | 94,536 | 93,305 | 104,863 | 116,425 |

Observed minimum `Safe − glaux` differences on the worst-case prototype operation (`ETH send`): `1,159` (`DC B`), `339` (`DC4 B`), `1,147` (`DC3 B`), `1,874` (`DC0`), `4,365` (`EE B`), `5,607` (`KK B`) against Safe ECDSA; `13,128` (`WK B`) and `18,112` (`WW B`) against Safe passkey with matching WebAuthn count (note: prototype `WK` and `WW` frames exceeded Safe ECDSA on Ethereum). `DC0` is retired as a reference because every account creation now carries the 32 B tail `X` ([§5.3](spec-part-02.md#53-configuration-commitment)) and full proofs ([§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)).

#### Full 10-pair benchmark matrix

Because enumerating unordered pairs over 4 key types yields 10 combinations (disproving the earlier 5-pair assumption in [§3](#3-assumptions)), full measurement coverage MUST include all 10 pairs across `n = 3` and `n = 4`, all non-signer seat vectors (`4^3` and `4^4`), all valid voter pairs `i0 < i1`, candidate key types on rotations, and `m = 0..4` distinct non-zero fingerprints across all 4 mask positions (`m >= 2` required for PQ quorum). Unmeasured combinations MUST remain marked `pending` and MUST NOT be substituted with `DC` figures.

| Signer pair | Historical prototype reference (that case only) | Safe technical comparator | EOA primary comparator |
|---|---|---|---|
| `(1,1)` | `pending` | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table (gas and `$ p50` per operation and network) |
| `(1,2)` | `pending` | Safe passkey (1 WebAuthn + 1 P-256 raw; P-256 component `pending` qualification, no equivalence assumed with `WK`) | [§4.4](#44-network-and-release-qualification) EOA table |
| `(1,3)` | `DC`, `DC3`, `DC0`; `DC4` (`n=4`) | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table |
| `(1,4)` | `pending` | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table |
| `(2,2)` | `WW` (measured case only) | Safe passkey (2 WebAuthn) | [§4.4](#44-network-and-release-qualification) EOA table |
| `(2,3)` | `WK` (measured case only) | Safe passkey (1 WebAuthn) | [§4.4](#44-network-and-release-qualification) EOA table |
| `(2,4)` | `pending` | Safe passkey (1 WebAuthn) | [§4.4](#44-network-and-release-qualification) EOA table |
| `(3,3)` | `KK` (measured case only) | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table |
| `(3,4)` | `pending` | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table |
| `(4,4)` | `EE` (measured case only) | Safe ECDSA | [§4.4](#44-network-and-release-qualification) EOA table |

#### Benchmark fixture and reporting rules

- **Worst-case calldata fixtures:** Measurements MUST use fixture keys and signatures (`r`, `s`, `vs`, and key encodings) containing no `0x00` bytes (the historical prototype contained `22–23` zero bytes per spend; each omitted zero byte adds 12 gas).
- **Side-by-side reporting:** Every benchmark cell MUST report the measured `glaux` frame, historical baseline where applicable, Safe comparator (matching key count `n = 3` or `n = 4` and WebAuthn count, with Safe ECDSA also reported alongside WebAuthn pairs), and EOA comparator ([§4.4](#44-network-and-release-qualification)). Pairs with two `P256_RAW` keys MUST measure two `P-256` verifications.
- **Creation and annual profiles:** Creation costs MUST be measured and reported separately ([§4.4](#44-network-and-release-qualification), [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs)). Annual usage profiles are non-negative weighted sums of the 12 core operations evaluated in [§4.4](#44-network-and-release-qualification).

### 4.3 Continuous integration measurements

Continuous integration suites verify calldata conformance, ERC-4337/deferred-delivery frames, reception invariants, and the `2^24` EVM per-transaction gas cap across the 10-pair matrix (`n = 3/4`) without omitting cases lacking historical references.

#### Deferred delivery replay

Measure spending frames that replay `k = 1` and `k = 2` key changes on a lagging chain, covering distinct key types and indices across replayed blocks. Historical prototype upper bounds: `98,165` gas (`k = 1`) and `128,914` gas (`k = 2`). Derived Safe comparator sums: `153,328` gas (`k = 1`: `87,726 + 65,602`) and `241,054` gas (`k = 2`: `87,726 + 87,738 + 65,590`); Safe additionally requires a signature per network, whereas `glaux` does not.

#### ERC-4337 execution (`EntryPoint v0.7`)

Measure full `handleOps` transaction frames for a single `UserOperation` across creation + first send, ETH send, ERC-20 send, approve + swap, post-rotation spends, and bundled key-change calls, including the self-call validation path ([§7.2](spec-part-03.md#72-erc-4337-spending)). Historical `Safe + Safe4337Module` comparator values (`historical-measurement`): `491,397` / `126,695` / `133,725` / `166,253` gas; earlier prototype `glaux` reference (`DC`): `221,432` / `112,511` / `118,763` / `145,208` gas (`pending` on final build). Measurements MUST distinguish EVM execution frame, validation phase rules (`OP-020`), and mempool limits; creation with `m >= 1` uses the native path ([§7.2](spec-part-03.md#72-erc-4337-spending)), while `m = 0` ERC-4337 admission remains `pending`.

#### Calldata byte accounting

CI MUST measure and report total calldata bytes and actual non-zero bytes per operation and key-type configuration against the canonical grammar of [§5.6](spec-part-02.md#56-compact-calldata-format), without assuming digests or signatures preserve zero bytes ([§3](#3-assumptions)):

- `REPLACE` of a signing seat adds `+97 B` (`op` + 3 words); `REPLACE` of a non-signing seat also accounts for removing legacy key material from the earlier format; `publishConfig` is counted in full when present; `ADD`, `REMOVE`, and conservative `INIT_RESERVE` ([§6.2](spec-part-02.md#62-reserve-vector-and-epoch)) use their respective exact layouts.
- Every spend adds `+5 B` (`validUntil`), plus `+4 B` per `Calls` element (`minCallGas` `uint32`).
- Creation via `GlauxEntry` adds `2 B` (`birthLen`) and `261/293 B` opening prefix compared to the earlier `32 B` commitment, plus `BirthCurveProofs` (`85 B` per seat of kind 3/4, `129 B` of kind 1, `169–2,353 B` of kind 2) and `7,889m B` for `BirthPqProofs` (`m = 0..4`), in addition to the `+5 B` spend and `+4 B` per `Calls` element without double-counting.
- `SEL_EXEC4337` adds `34 B` (`expectedConfig` + `expectedUpdateNonce`) in the body, `+4 B` per `Calls` element, and `+5 B` `validUntil` in the signature.
- Historical prototype `(zero, non-zero)` byte counts (`DC B`, `historical-measurement`): `(22, 325)`, `(23, 292)`, `(58, 318)`, `(121, 411)`, `(3, 366)`, `(22, 293)`, `(59, 317)`, `(121, 411)`, `(0, 369)`, `(22, 293)`, `(59, 317)`, `(123, 409)`.

#### Post-quantum operations and the `2^24` transaction gas cap

EIP-7825 imposes a `2^24` (`16,777,216`) gas cap per transaction. Post-quantum certificate and `MIGRA` sizing MUST enumerate `k` in `[0, 4]` and `q` in `[0, 4k]`, where `q` counts new fingerprints in each certificate absent from the entire predecessor vector (re-introductions count again). A `MIGRA` with `k` certificates and `q` new fingerprints performs `2 + 2k + q` SLH-DSA verifications (`verifyPure` calls).

**Historical analytical model (superseded by measurement).** Before integration, sizing used `G(k, q) = 3,007,773 + 3,150,121k + 1,493,387q − (2 + 2k + q) × 538,307` (`derived` + unknown `U`, with historical per-fingerprint proxy `1,493,387` and delta `538,307 = 1,355,439 - 817,132`). The model placed `(3, 9)` at `16,747,400` gas and `(4, 6)` at `15,955,667` gas, both above 95% of `2^24`. The measured grid below replaces these analytical qualifications.

**Measured grid on `v0.2.0` (`measured`, Osaka).** Provenance: Foundry `1.7.1`; `solc 0.8.28+commit.7893614a`, legacy pipeline (`via_ir = false`), with `solc 0.8.21` for `P256Verifier`; `foundry.osaka.toml` (EVM Osaka, `isolate = true`); real `GlauxSlhVerifier`; `src/` bytecode frozen at commits `fa5b476` / `ef0267e`; `test/migra/MigraCapGrid2p24.t.sol` (`9/9` pass). Each cell reports `gasUsed`. `WITHIN_95_PCT` means `gasUsed <= 15,938,355` (95% of `2^24`), `OVER_95_PCT` means above that line but at most `2^24`, and `OVER_2P24` means above `2^24`. `capLimit` records whether the same transaction succeeds when sent with a gas limit of exactly `2^24` (`{gas: 16_777_216}`). `zeroFreeBound` is the cell's bound for signatures and keys without zero bytes ([§4.2](#42-operation-cost-comparison)).

Measured boundary: every one of the `31` cells with `2 + 2k + q <= 16` is `WITHIN_95_PCT` and succeeds under a `2^24` gas limit (`capLimit = ok`). Every one of the `14` cells with `2 + 2k + q >= 17` fails under a `2^24` gas limit (`capLimit = fail`). This includes `(4, 7)`, whose `gasUsed` is below `2^24` but which fails because the 63/64 call-gas forwarding rule leaves the inner frame short of gas.

| `k` | Max `q` under `2^24` in model | Max `q` within 95% in model | Measured max `q` (`WITHIN_95_PCT`, `capLimit = ok`) |
|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 |
| 1 | 4 | 4 | 4 |
| 2 | 8 | 8 | 8 |
| 3 | 9 | 8 | 8 |
| 4 | 6 | 5 | 6 |

| `MIGRA (k, q)` | Verifications | `gasUsed` | Class | `capLimit` | Notes |
|---|---:|---:|---|---|---|
| `(0, 0)` | 2 | 2,043,765 | `WITHIN_95_PCT` | ok | `execGas` 1,768,025; `zeroFreeBound` 2,044,497 |
| `(1, 0)` | 4 | 3,987,529 | `WITHIN_95_PCT` | ok | |
| `(1, 4)` | 8 | 7,912,940 | `WITHIN_95_PCT` | ok | |
| `(2, 0)` | 6 | 6,029,523 | `WITHIN_95_PCT` | ok | |
| `(2, 8)` | 14 | 13,865,285 | `WITHIN_95_PCT` | ok | |
| `(3, 0)` | 8 | 7,905,764 | `WITHIN_95_PCT` | ok | |
| `(3, 8)` | 16 | 15,836,348 | `WITHIN_95_PCT` | ok | `zeroFreeBound` 15,842,732 |
| `(3, 9)` | 17 | 16,831,512 | `OVER_2P24` | fail | |
| `(3, 12)` | 20 | 19,782,969 | `OVER_2P24` | fail | |
| `(4, 0)` | 10 | 9,961,990 | `WITHIN_95_PCT` | ok | |
| `(4, 6)` | 16 | 15,749,596 | `WITHIN_95_PCT` | ok | `zeroFreeBound` 15,755,536 |
| `(4, 7)` | 17 | 16,637,264 | `OVER_95_PCT` | fail | Fails under `2^24` due to 63/64 forwarding |
| `(4, 8)` | 18 | 17,871,053 | `OVER_2P24` | fail | |
| `(4, 16)` | 26 | 25,699,646 | `OVER_2P24` | fail | |

Standalone `SEL_PQ_CERT` with `q = 4k` (`6k` verifications), on a copy with `MODE_PQ` clear (`MODE_PQ = 0`) and set (`MODE_PQ = 1`):

| `k` | Verifications | `gasUsed` (`MODE_PQ = 0`) | `gasUsed` (`MODE_PQ = 1`) | Class | `capLimit` |
|---:|---:|---:|---:|---|---|
| 1 | 6 | 5,901,026 | 5,884,779 | `WITHIN_95_PCT` | ok |
| 2 | 12 | 11,873,244 | 11,843,695 | `WITHIN_95_PCT` | ok |
| 3 | 18 | 17,806,897 | 17,763,139 | `OVER_2P24` | fail |
| 4 | 24 | 23,740,565 | 23,681,798 | `OVER_2P24` | fail |

Conservative `INIT_RESERVE` (`n = 4`, worst-case WebAuthn voters with `adLen = 255` and `cfLen = 1,966`): all `8` transitions are `WITHIN_95_PCT` with `capLimit = ok`: `0→1` `1,221,773`; `0→2` `2,227,531`; `0→3` `3,142,030`; `0→4` `4,127,212`; `1→2` `1,197,592`; `1→3` `2,164,154`; `1→4` `3,297,800`; batched `0→1→2` `2,544,644`.

Worst-case WebAuthn creation (`initialize` through `GlauxEntry`, `adLen = 255`, `cfLen = 1,966`, curve signatures without zero bytes): all `10` `(n, m)` cells are `WITHIN_95_PCT` with `capLimit = ok`.

| `n` | `m = 0` | `m = 1` | `m = 2` | `m = 3` | `m = 4` |
|---:|---:|---:|---:|---:|---:|
| 3 | 339,286 | 1,376,406 | 2,303,867 | 3,306,536 | 4,346,280 |
| 4 | 413,306 | 1,459,141 | 2,446,085 | 3,396,118 | 4,357,715 |

**SLH-DSA verification variance.** Real `GlauxSlhVerifier.verifyPure` cost varies with the signature (`MigraCapGrid2p24.t.sol`, `test/slh/SlhGas.t.sol`). Across `39` account-shape signatures: minimum `763,405`, maximum `899,985`, spread `136,580` gas. Across `14` NIST ACVP pure-mode signatures: minimum `783,519`, maximum `892,309`, spread `108,790` gas. `SlhGas.t.sol` (`41/41` pass) asserts exact thresholds: account shape `807,410`; boundary vectors `fors4095` `831,765`, `fors0` `836,560`, `leaf0` `836,710`, and `leaf511` `846,350`. The grid uses fixed signature vectors. The two `16`-verification boundary cells sit `95,623` gas (`(3, 8)`) and `182,819` gas (`(4, 6)`) below the 95% line by `zeroFreeBound` (`derived`). The `(3, 8)` margin is smaller than the measured spread of a single account-shape signature, so other signatures may move these cells across the 95% line.

Cells with `2 + 2k + q >= 17` are inadmissible as a single transaction under `2^24`, and the `2^24` cap is never raised. Cells near the boundary need a `gasLimit` margin for signature-dependent variance. Still `pending`: the grid on networks and forks other than local Osaka and on real network inclusion, `REPLACE + op=4 + spend` bundles, and `m = 0..4` creation combinations for key types other than worst-case WebAuthn.

#### Asset reception

Receiving ETH from an EOA with empty calldata measured `23,740` gas on the historical prototype vs `27,329` gas on Safe (`historical-measurement`). Receiving ETH from a contract via `transfer()` with a `2,300`-gas stipend MUST succeed (measured on historical prototype; MUST be re-verified on the final build).

#### Creation cost scenario (`derived` + unknown `U`, user-borne)

The table below gives an analytical creation + first ETH send scenario for `n = 3`, `m = 0..4` (`derived` + unknown `U`, where `U` has unknown sign and value and is neither a bound nor a measured frame). Ethereum Safe baseline for the same operation is `388,549` gas (`$0.071–$0.585`), Base Safe is `396,760` gas (`$0.0056–$0.0060`), and Arbitrum Safe is `396,772` gas (`$0.0184–$0.0186`); a seed-phrase EOA first ETH send (`21,000` gas, `derived`) is `$0.0039–$0.0316` (Ethereum), `$0.0003–$0.0003` (Base), and `$0.0010–$0.0010` (Arbitrum) at 2026-11-04 p50–p90 prices excluding L1 data fees, operator fees, and relayer compensation.

| `m` | Gas `Lean128s` (`×Safe` Ethereum) | Ethereum USD | Base USD | Arbitrum USD | Optimism |
|---:|---|---:|---:|---:|---|
| 0 | 183,413 (0.47) | 0.034–0.276 | 0.0026–0.0028 | 0.0085–0.0086 | `pending` |
| 1 | 1,131,824 (2.91) | 0.208–1.705 | 0.0159–0.0170 | 0.0526–0.0530 | `pending` |
| 2 | 2,080,235 (5.35) | 0.382–3.133 | 0.0293–0.0313 | 0.0966–0.0973 | `pending` |
| 3 | 3,028,646 (7.79) | 0.557–4.562 | 0.0426–0.0456 | 0.1407–0.1417 | `pending` |
| 4 | 3,977,057 (10.24) | 0.731–5.990 | 0.0559–0.0599 | 0.1848–0.1861 | `pending` |

With `m = 0` no reserve exists; with `m = 1` post-quantum quorum is absent; with `m = 2/3/4` the reserve tolerates `0/1/2` lost post-quantum keys. Creation and first send execute together without protocol subsidies, and creation can proceed on first send on any supported network. For `n = 4, m = 4`, the scenario yields `3,994,487 + U` gas on Ethereum and `3,994,511 + U` gas on Base and Arbitrum (below `2^24` only when `U = 0`). Transaction gas-limit compliance for worst-case WebAuthn creation is measured on `v0.2.0` (all `10` `(n, m)` cells within 95% of `2^24`, [§4.3](#43-continuous-integration-measurements) grid above). Full fee totals, Optimism, and gas-limit compliance for other key types remain `pending`.

### 4.4 Network and release qualification

Before each release and upon any toolchain or EVM fork change, the following qualification procedures MUST be executed:

1. **Full L2 fee qualification:** Repeat fixed-block RPC reads per network (`getL1Fee`, `getOperatorFee`, `getPricesInWei`) using public endpoints without credentials and recompute full L2 costs on Base, Optimism, and Arbitrum. The expected ETH-send ratios relative to Safe are `0.873` on Base, `0.882` on Optimism, and `0.872` on Arbitrum (`derived` from historical prototype frames and fixed-block fee reads; pending remeasurement).
2. **Future fork projection (EIP-7976 / EIP-8037):** Recompute derived cost projections under proposed fork gas schedules. Storage stability invariant: `REPLACE`, `ADD`, `REMOVE`, and ordinary spends write only `STATE_SLOT` after `initialize`; conservative `INIT_RESERVE` (`0→1/2/3/4` or `1→2/3/4`) and added-fingerprint proofs MUST be recalculated separately; birth initializes the PQ anchor; certificates and modules follow [§5.5](spec-part-02.md#55-write-invariants); `publishConfig` transitions `PUBLISHED_SLOT` from zero to non-zero on first call, and subsequent rewrites or bundled calls MUST be included. Derived projections do not replace measurement on the reference fork.
3. **Safe comparator re-measurement:** Re-measure Safe 1.4.1 chain-bytecode baselines whenever Foundry or the reference fork changes, attaching exact measurement provenance.
4. **Networks without P-256 precompile `0x100`:** Measure P-256 key pairs using the software verifier (historical prototype observed `4–11×` Safe overall, `5.373×` on ETH send). On networks lacking `0x100`, support is provided with explicitly declared software-verification costs; pure `secp256k1` pairs (`(3,3)`, `(3,4)`, `(4,4)`) do not invoke the P-256 verifier.
5. **Gas-guard overhead proof:** For every supported network and EVM fork, prove on the published bytecode that the constant `B` in the gas guard upper-bounds all costs between reading remaining gas and assigning gas to the child `CALL` (cold accesses, delegation, value transfer, new account creation, instructions) at the entry threshold specified in [§7.1](spec-part-03.md#71-native-spending) ([§11.1](spec-part-04.md#111-calldata-parser)). Until proven, a network is NOT qualified for spending.
6. **Full `glaux` / Safe / EOA comparison matrix:** Produce complete gas and USD comparisons across `glaux`, Safe 1.4.1 (2-of-3 and 2-of-4, ECDSA and passkey parity), and a seed-phrase EOA (primary comparator) on Ethereum, Base, and Arbitrum across all 10 signer pairs ([§4.2](#42-operation-cost-comparison)), `n = 3/4`, all valid indices and reserves, and operations before, after one, and after two key changes (`REPLACE` of signer and non-signer, `ADD`, `REMOVE`, `INIT_RESERVE`, creation, ETH send, ERC-20 send, `approve`, `swap`, bridge, and `approve + swap`, counting both EOA transactions for `approve + swap`). Scenarios, assets, recipients, calldata, and protocols MUST match across comparators without double-counting or zero-denominator ratios; all reports record execution, intrinsic/calldata, L1 fee, operator fee, transaction count, formula, dated USD prices, `glaux/Safe2of3`, `glaux/Safe2of4` (for `n = 4`), and `glaux/EOA`. Explain explicitly that an EOA has no in-place key rotation or fourth-seat activation (replacing an EOA changes address and requires sweeping assets). The same measurements apply after any contract upgrade ([§8.2](spec-part-03.md#82-cost-method-and-comparators)).

#### Delivered EOA baseline table (2026-11-04 snapshot)

All EOA cells below are identical across all `glaux` signer pairs (`historical-measurement` gas frames, `derived` USD p50 at 2026-11-04 prices; `pending` where noted; `—` denotes not applicable because an EOA has no in-place rotation or fourth-key activation, NOT a zero migration cost).

| Network | Operation | Description | EOA gas | EOA USD p50 | Status (gas; USD) |
|---|---|---|---:|---:|---|
| ethereum | `open` | Creation + first ETH | 21,000 | 0.003860779 | `historical-measurement` (creation = 0); `derived` |
| ethereum | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| ethereum | `eth` | ETH send | 21,000 | 0.003860779 | `historical-measurement`; `derived` |
| ethereum | `erc20` | USDC send | 44,944 | 0.008262803 | `historical-measurement`; `derived` |
| ethereum | `approve` | Approve USDC | 55,558 | 0.010214152 | `historical-measurement`; `derived` |
| ethereum | `swap` | Swap after approve | 118,219 | 0.021734166 | `historical-measurement`; `derived` |
| ethereum | `apswap` | Approve + swap (2 EOA txs) | 173,777 | 0.031948318 | `derived` (sum of 2 txs); `derived` |
| ethereum | `dep_base` | Deposit L1→Base | 620,555 | 0.114086952 | `historical-measurement`; `derived` |
| ethereum | `dep_arb` | Deposit L1→Arbitrum | 91,101 | 0.016748613 | `historical-measurement`; `derived` |
| ethereum | `kc` | Key change | — | — | Not applicable |
| ethereum | `act4` | Fourth key activation | — | — | Not applicable |
| ethereum | `eth1` | ETH after 1 change | 21,000 | 0.003860779 | `historical-measurement`; `derived` |
| ethereum | `erc20_1` | USDC after 1 change | 44,944 | 0.008262803 | `historical-measurement`; `derived` |
| ethereum | `apswap1` | Approve + swap after 1 change | 173,777 | 0.031948318 | `derived` (sum of 2 txs); `derived` |
| ethereum | `kc2` | Second key change | — | — | Not applicable |
| base | `open` | Creation + first ETH | 21,000 | 0.000299372 | `historical-measurement` (creation = 0); `derived` |
| base | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| base | `eth` | ETH send | 21,000 | 0.000299372 | `historical-measurement`; `derived` |
| base | `erc20` | USDC send | 44,855 | 0.000637850 | `historical-measurement`; `derived` |
| base | `approve` | Approve USDC | 55,437 | 0.000786726 | `historical-measurement`; `derived` |
| base | `swap` | Swap after approve | 116,995 | 0.001652607 | `historical-measurement`; `derived` |
| base | `apswap` | Approve + swap (2 EOA txs) | 172,432 | 0.002439333 | `derived` (sum of 2 txs); `derived` |
| base | `wd_base` | Base→L1 withdrawal initiated | 116,353 | 0.001640455 | `historical-measurement`; `derived` |
| base | `kc` | Key change | — | — | Not applicable |
| base | `act4` | Fourth key activation | — | — | Not applicable |
| base | `eth1` | ETH after 1 change | 21,000 | 0.000299372 | `historical-measurement`; `derived` |
| base | `erc20_1` | USDC after 1 change | 44,855 | 0.000637850 | `historical-measurement`; `derived` |
| base | `apswap1` | Approve + swap after 1 change | 172,432 | 0.002439333 | `derived` (sum of 2 txs); `derived` |
| base | `kc2` | Second key change | — | — | Not applicable |
| arbitrum | `open` | Creation + first ETH | 21,000 | 0.000975665 | `historical-measurement` (creation = 0); `derived` |
| arbitrum | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| arbitrum | `eth` | ETH send | 21,000 | 0.000975665 | `historical-measurement`; `derived` |
| arbitrum | `erc20` | USDC send | 44,855 | 0.002083975 | `historical-measurement`; `derived` |
| arbitrum | `approve` | Approve USDC | 55,437 | 0.002575617 | `historical-measurement`; `derived` |
| arbitrum | `swap` | Swap after approve | 124,910 | 0.005803351 | `historical-measurement`; `derived` |
| arbitrum | `apswap` | Approve + swap (2 EOA txs) | 180,347 | 0.008378968 | `derived` (sum of 2 txs); `derived` |
| arbitrum | `wd_arb` | Arbitrum→L1 withdrawal scenario | 77,583 | — | `pending` (gas RPC scenario estimate); no USD |
| arbitrum | `kc` | Key change | — | — | Not applicable |
| arbitrum | `act4` | Fourth key activation | — | — | Not applicable |
| arbitrum | `eth1` | ETH after 1 change | 21,000 | 0.000975665 | `historical-measurement`; `derived` |
| arbitrum | `erc20_1` | USDC after 1 change | 44,855 | 0.002083975 | `historical-measurement`; `derived` |
| arbitrum | `apswap1` | Approve + swap after 1 change | 180,347 | 0.008378968 | `derived` (sum of 2 txs); `derived` |
| arbitrum | `kc2` | Second key change | — | — | Not applicable |

`REMOVE`, `INIT_RESERVE`, other key-type combinations, and final integrated paths remain `pending` (gas and USD).

#### Same-key-count Safe comparator example (ETH send before key changes)

`historical-measurement` gas and `derived` USD p50 (2026-11-04 snapshot) for `DC` (3 seats) and `DC4` (4 seats) vs Safe ECDSA 2-of-3 and 2-of-4 (`WK`/`WW` require Safe passkey parity rather than Safe ECDSA):

| Network | DC gas / USD p50 | DC4 gas / USD p50 | Safe 2/3 gas / USD p50 | Safe 2/4 gas / USD p50 |
|---|---:|---:|---:|---:|
| ethereum | 64,331 / 0.011827038 | 65,151 / 0.011977792 | 65,602 / 0.012060707 | 65,578 / 0.012056295 |
| base | 64,343 / 0.000917389 | 65,163 / 0.000929411 | 73,837 / 0.001050596 | 73,849 / 0.001050767 |
| arbitrum | 64,343 / 0.002989392 | 65,163 / 0.003027490 | 73,849 / 0.003431044 | 73,837 / 0.003430486 |

#### Annual usage profiles (Year 1 and Year 2)

Annual profiles aggregate full transaction costs (including L1 and operator fees, without subsidies) over explicit usage weights across four activity levels (`minimum`, `light`, `medium` — 24 ETH sends, 24 ERC-20 sends, 12 approve+swap, 1 key change — and `heavy`) without modifying weights across comparators. Year 1 includes creation with full birth proofs (and fourth-key activation for `DC4`); Year 2 uses post-rotation execution costs. Sample p50 totals below reflect the 2026-11-04 historical snapshot (`derived` sums of `historical-measurement` frames; gas / USD p50 / `×EOA` USD ratio) and do not guarantee future gas prices or replace re-measurement on the final integrated design.

| Network | Year | Profile | EOA gas / USD | DC gas / USD / ×EOA | DC4 gas / USD / ×EOA | WK gas / USD / ×EOA | WW gas / USD / ×EOA |
|---|---:|---|---:|---:|---:|---:|---:|
| ethereum | 1 | minimum | 21,000 / 0.003860779 | 129,902 / 0.023882046 / 6.185810 | 191,874 / 0.035275390 / 9.136857 | 137,029 / 0.025192321 / 6.525190 | 148,642 / 0.027327332 / 7.078190 |
| ethereum | 1 | light | 743,218 / 0.136638133 | 1,324,229 / 0.243455053 / 1.781750 | 1,397,585 / 0.256941307 / 1.880451 | 1,431,232 / 0.263127195 / 1.925723 | 1,616,321 / 0.297155186 / 2.174760 |
| ethereum | 1 | medium | 3,667,980 / 0.674345802 | 5,573,307 / 1.024633770 / 1.519449 | 5,684,037 / 1.044991109 / 1.549637 | 6,008,534 / 1.104648792 / 1.638104 | 6,725,519 / 1.236464076 / 1.833576 |
| ethereum | 1 | heavy | 18,339,900 / 3.371729008 | 27,366,027 / 5.031152136 / 1.492158 | 27,671,781 / 5.087363982 / 1.508829 | 29,513,798 / 5.426012620 / 1.609267 | 33,005,855 / 6.068015569 / 1.799675 |
| ethereum | 2 | minimum | 21,000 / 0.003860779 | 64,154 / 0.011794497 / 3.054952 | 64,937 / 0.011938449 / 3.092238 | 71,274 / 0.013103485 / 3.394000 | 82,847 / 0.015231143 / 3.945095 |
| ethereum | 2 | light | 743,218 / 0.136638133 | 1,255,772 / 0.230869464 / 1.689642 | 1,267,772 / 0.233075624 / 1.705788 | 1,362,613 / 0.250511823 / 1.833396 | 1,547,818 / 0.284561140 / 2.082589 |
| ethereum | 2 | medium | 3,667,980 / 0.674345802 | 5,496,026 / 1.010425918 / 1.498379 | 5,544,716 / 1.019377411 / 1.511654 | 5,930,503 / 1.090303055 / 1.616831 | 6,648,156 / 1.222241148 / 1.812484 |
| ethereum | 2 | heavy | 18,339,900 / 3.371729008 | 27,242,762 / 5.008490280 / 1.485437 | 27,482,828 / 5.052625608 / 1.498527 | 29,386,711 / 5.402648102 / 1.602338 | 32,882,316 / 6.045303339 / 1.792939 |
| base | 1 | minimum | 21,000 / 0.000299372 | 129,902 / 0.001847992 / 6.172892 | 191,898 / 0.002733911 / 9.132148 | 137,029 / 0.001950185 / 6.514250 | 148,642 / 0.002115549 / 7.066619 |
| base | 1 | light | 739,994 / 0.010523124 | 1,321,137 / 0.018817811 / 1.788234 | 1,394,397 / 0.019868932 / 1.888121 | 1,428,008 / 0.020349981 / 1.933835 | 1,613,025 / 0.022984624 / 2.184201 |
| base | 1 | medium | 3,649,704 / 0.051892075 | 5,555,595 / 0.079123162 / 1.524764 | 5,665,773 / 0.080715699 / 1.555453 | 5,990,258 / 0.085354621 / 1.644849 | 6,706,955 / 0.095560500 / 1.841524 |
| base | 1 | heavy | 18,248,520 / 0.259460376 | 27,277,515 / 0.388492340 / 1.497309 | 27,580,413 / 0.392911234 / 1.514340 | 29,422,418 / 0.419242268 / 1.615824 | 32,913,035 / 0.468949266 / 1.807402 |
| base | 2 | minimum | 21,000 / 0.000299372 | 64,154 / 0.000914707 / 3.055418 | 64,937 / 0.000926205 / 3.093824 | 71,274 / 0.001016801 / 3.396445 | 82,847 / 0.001181597 / 3.946918 |
| base | 2 | light | 739,994 / 0.010523124 | 1,252,596 / 0.017844897 / 1.695779 | 1,264,620 / 0.018021270 / 1.712540 | 1,359,413 / 0.019376300 / 1.841307 | 1,544,522 / 0.022012248 / 2.091798 |
| base | 2 | medium | 3,649,704 / 0.051892075 | 5,477,894 / 0.078020276 / 1.503510 | 5,526,728 / 0.078736533 / 1.517313 | 5,912,371 / 0.084249096 / 1.623545 | 6,629,592 / 0.094462410 / 1.820363 |
| base | 2 | heavy | 18,248,520 / 0.259460376 | 27,152,102 / 0.386712469 / 1.490449 | 27,392,888 / 0.390244186 / 1.504061 | 29,296,051 / 0.417448861 / 1.608912 | 32,789,496 / 0.467195986 / 1.800645 |
| arbitrum | 1 | minimum | 21,000 / 0.000975665 | 129,890 / 0.006034723 / 6.185238 | 191,898 / 0.008915631 / 9.138000 | 137,041 / 0.006366960 / 6.525762 | 148,642 / 0.006905946 / 7.078190 |
| arbitrum | 1 | light | 755,824 / 0.035115779 | 1,336,931 / 0.062114161 / 1.768839 | 1,410,323 / 0.065523972 / 1.865941 | 1,443,706 / 0.067074955 / 1.910109 | 1,628,867 / 0.075677583 / 2.155088 |
| arbitrum | 1 | medium | 3,744,684 / 0.173978990 | 5,650,419 / 0.262519933 / 1.508917 | 5,761,185 / 0.267666150 / 1.538497 | 6,084,554 / 0.282689957 / 1.624851 | 6,801,923 / 0.316019107 / 1.816421 |
| arbitrum | 1 | heavy | 18,723,420 / 0.869894951 | 27,751,683 / 1.289350392 / 1.482191 | 28,057,473 / 1.303557475 / 1.498523 | 29,893,754 / 1.388871566 / 1.596597 | 33,387,923 / 1.551211565 / 1.783217 |
| arbitrum | 2 | minimum | 21,000 / 0.000975665 | 64,154 / 0.002980611 / 3.054952 | 64,937 / 0.003016990 / 3.092238 | 71,262 / 0.003310851 / 3.393429 | 82,823 / 0.003847978 / 3.943952 |
| arbitrum | 2 | light | 755,824 / 0.035115779 | 1,268,282 / 0.058924711 / 1.678012 | 1,280,426 / 0.059488924 / 1.694080 | 1,375,075 / 0.063886341 / 1.819306 | 1,559,968 / 0.072476518 / 2.063930 |
| arbitrum | 2 | medium | 3,744,684 / 0.173978990 | 5,572,298 / 0.258890411 / 1.488056 | 5,621,564 / 0.261179322 / 1.501212 | 6,006,631 / 0.279069635 / 1.604042 | 6,722,988 / 0.312351767 / 1.795342 |
| arbitrum | 2 | heavy | 18,723,420 / 0.869894951 | 27,624,122 / 1.283423875 / 1.475378 | 27,867,068 / 1.294711209 / 1.488354 | 29,767,351 / 1.382998850 / 1.589846 | 33,256,476 / 1.545104503 / 1.776197 |

Fee optimisation remains an explicit objective tracked in the public milestones without substituting for empirical measurement.

### 4.5 Cost optimisations considered

The following gas optimisations were evaluated on the earlier prototype (`historical-measurement` deltas; savings on the final build are `derived` estimates until re-measured):

1. **Lightweight spend event — ADOPTED by default:** `Executed(bytes32 indexed digest) anonymous` (`LOG1` of the digest with no data payload). Measured `-680` gas on `DC`; on `DC4` with canary the frame moved `63,559 → 62,855`. Indexers read the spend nonce from `state()` instead of the event; Safe emits a `LOG2`.
2. **Assembly dispatch with `SEL_SPEND` first — CONSIDERED:** checking `SEL_SPEND` first is normative ([§5.10](spec-part-02.md#510-dispatch-and-standard-interfaces)); implementing dispatch in assembly is an optimisation considered. Saving: `derived` estimate of tens of gas, `pending` measurement.
3. **`via-IR` compilation — OPTIONAL (not enabled by default on `src/`):** Legacy compilation (`viaIR = false`) is canonical for `src/`, whereas the vendored `P256SoftVerifier` (`lib/p256-verifier`) compiles separately with `solc 0.8.21` and `viaIR = true`. Prototype measurements showed `-596` gas on `DC4` ETH send (`65,239 → 64,643`) and `-629` gas on `DC` (`64,419 → 63,790`), trading off compiler-pipeline trust. If enabled on `src/`, the differential parity test suite ([§11.4](spec-part-04.md#114-independent-oracle-and-parity)) MUST pass identically on both legacy and `via-IR` pipelines, with the `via-IR` bytecode designated canonical.
4. **Compact tail encoding — NOT ADOPTED:** Supporting two opening formats increases calldata parsing surface without property-test coverage and is excluded from this specification.

### 4.6 Derived design deltas

All entries below summarize design deltas relative to the historical prototype upper-bound baseline (which included an inline quantum canary); every delta is `derived` or `estimate` (`pending` final integrated measurement):

| # | Design delta | Section | Estimated spend delta (gas) | Estimation basis |
|---:|---|---|---:|---|
| 1 | Canary removal | [§6.1](spec-part-02.md#61-reserve-at-creation) | `<= 0` (removes instructions and first-spend external read) | Prototype source comparison |
| 2 | `validUntil` (`5 B`) in calldata and digest | [§5.6](spec-part-02.md#56-compact-calldata-format), [§5.7](spec-part-02.md#57-signature-domains) | `~+110` (`80` calldata + hash + check) | `16 gas` per non-zero byte (`estimate`) |
| 3 | EIP-191 `0x00` envelope | [§5.7](spec-part-02.md#57-signature-domains) | `~+60` (`54 B` Keccak-256) | `30 + 6/word` Keccak cost (`estimate`) |
| 4 | Lightweight `Executed` event | [§4.5](#45-cost-optimisations-considered) | `-680` | Prototype differential measurement |
| 5 | Overflow checks, reserved bits, canonical value encoding | [§5.4](spec-part-02.md#54-state-word), [§5.6](spec-part-02.md#56-compact-calldata-format) | `~+50–80` | Instruction `estimate` |
| 6 | Signer `REPLACE`: `+97 B` (`op` + 3 words), event, PQ anchor read; one `Discover` `LOG2` per `REPLACE`/`ADD` block ([§7.10](spec-part-03.md#710-errors-and-events)) | [§7.4](spec-part-03.md#74-key-replacement-and-deferred-delivery) | `pending` (prior `~+2,000` estimate excluded anchor `SLOAD`); `Discover`: `+1,125` per `REPLACE`/`ADD` block, `0` on `REMOVE`, `INIT_RESERVE`, and curve spend | Full-frame measurement required; `LOG2` = `375 + 2 × 375` gas with zero data bytes, before stack ops (`derived`) |
| 7 | `32 B` tail `X` always present (even without reserve) | [§5.3](spec-part-02.md#53-configuration-commitment) | `+715` without reserve (`DC B − DC0`); `0` with reserve | Prototype `DC B` vs `DC0` frames |
| 8 | `initialize` + `Configured` + `n` `Discover` logs in first op, extended `GlauxEntry` prefix, two storage slots, single forwarding `CALL` with full `msg.value` when `accountCallData` is given | [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.10](spec-part-03.md#710-errors-and-events) | `pending` (no separate `publishConfig` or separate funding `CALL`); `Discover`: `+3,375` at `n = 3`, `+4,500` at `n = 4` on birth; `0` on curve spend | Full-frame birth measurement required; `n × 1,125` gas for `n` zero-data `LOG2`s, before stack ops (`derived`) |
| 9 | Renamed typehashes; account moved to EIP-191 envelope | [§5.7](spec-part-02.md#57-signature-domains) | `~0` | Structural equivalence (`estimate`) |
| 10 | ERC-4337 `expectedConfig` + `expectedUpdateNonce` (`+34 B`) parsed/checked in both phases | [§7.2](spec-part-03.md#72-erc-4337-spending) | `pending` (`0` on native path) | ERC-4337 measurement required |
| 11 | `INIT_RESERVE`/certificate also write PQ anchor; modules check `code.length` and `moduleEpoch` | [§5.5](spec-part-02.md#55-write-invariants), [§6.5](spec-part-02.md#65-spending-after-migra) | `pending` | Cold-path measurement required |
| 12 | `pqRoot` as first field of PQ spend digest | [§5.7](spec-part-02.md#57-signature-domains), [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement) | `0` on curve spend; PQ spend: `0 B` extra calldata, struct `160 B → 192 B` (`+6` gas Keccak list cost) | Keccak `30 + 6/word` (`derived`), [§6.6](spec-part-02.md#66-post-quantum-cost-references) |
| 13 | PQ openings against PQ anchor only | [§5.6](spec-part-02.md#56-compact-calldata-format), [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition), [§7.8](spec-part-03.md#78-migra-spending-and-module-replacement) | `0` on curve spend; PQ ops: `-(33 + 32n) B` per opening and fewer Keccak calls | Grammar [§5.6](spec-part-02.md#56-compact-calldata-format), [§6.6](spec-part-02.md#66-post-quantum-cost-references) |
| 14 | Ordinary key possession proofs at creation | [§5.6](spec-part-02.md#56-compact-calldata-format), [§5.7](spec-part-02.md#57-signature-domains), [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs) | `pending` full frame; analytical per-seat model: `4,905` (kind 3), `5,526` (kind 4), `9,471` (kind 1), `16,486` (kind 2, `37 B` `authenticatorData` + `64 B` fields), up to `51,384` (kind 2 max lengths, `estimate`), `+25` per seat pair + `GlauxEntry` forwarding; `0` on already-created accounts | Calldata `16/B`, `P-256` `6,900`, `ecrecover` `3,000`, Keccak `30 + 6/word` |
| 15 | Post-quantum proofs at creation, conservative additions, and certificates | [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.2](spec-part-02.md#62-reserve-vector-and-epoch), [§7.7](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition) | Final format: `7,889 B` per fingerprint; birth scenario (`derived + U`) in [§4.3](#43-continuous-integration-measurements); additions/certificates in [§6.6](spec-part-02.md#66-post-quantum-cost-references); `pending` full frame | Format size and [§4.3](#43-continuous-integration-measurements) model |
| 16 | `ROTATED` and `commitmentHigh` from `initialize`, decoder/self-call, and birth in 4337 validation | [§5.4](spec-part-02.md#54-state-word), [§5.8](spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.2](spec-part-03.md#72-erc-4337-spending)–[§7.3](spec-part-03.md#73-message-signatures) | `pending` | Full-frame measurement required |
| 17 | Signed `minCallGas` (`uint32`) per `Calls` element and gas guard before each `CALL` | [§5.6](spec-part-02.md#56-compact-calldata-format), [§5.7](spec-part-02.md#57-signature-domains), [§7.1](spec-part-03.md#71-native-spending) | `+4 B` per `Calls` element; gas `pending` | Calldata layout and full-frame measurement |
| 18 | Per-seat voting | [§5.7](spec-part-02.md#57-signature-domains) | `0 B` calldata; `+108` gas for two `128 B` Keccak hashes + `+84` gas for two `54 B` wraps (Keccak list cost only); full transaction delta `pending`; `+132 B` bytecode in prototype (integrated bytecode `pending`) | Keccak list cost and prototype bytecode delta |

For the `DC4` ETH-send operation (`derived` estimate combining rows 1–5): `65,239 + 110 + 60 − 680 + 80 ≈ 64,810` gas (vs `65,578` gas for Safe ECDSA 2-of-4). With worst-case signatures containing no `0x00` bytes ([§4.2](#42-operation-cost-comparison)), the derived estimate rises by ~276 gas. Only full measurement on the final integrated build is authoritative, and this estimate excludes creation, configuration changes, and ERC-4337 flows.
