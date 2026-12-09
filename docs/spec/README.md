# glaux specification

Normative English specification for the **glaux** smart account (`v0.3.0`).

## Scope and conventions

- **RFC 2119 keywords:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this specification are to be interpreted as described in RFC 2119.
- **Numbered sections:** Public sections are numbered [`§0`](spec-part-01.md#0-qualification-requirements), [`§0.1`](spec-part-01.md#01-creation-and-qualification-requirements), [`§1`](spec-part-01.md#1-intent-and-non-goals), [`§3`](spec-part-01.md#3-assumptions)–[`§11`](spec-part-04.md#11-property-tests) (including standalone [`§11.3-bis`](spec-part-04.md#113-bis-reserve-and-wrapper-qualification)), and [`§14`](spec-part-04.md#14-specification-boundaries). Sections `2`, `12`, and `13` are intentionally omitted from the public specification; all normative requirements needed by implementers and reviewers reside in the published parts below.
- **Network boundary (`v0.3.0`):** Release `v0.3.0` (pre-canonical hardening with a new `src/` tree) runs in the local test bench only (on the current unreleased `v0.4.0` tree, constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unbroadcast, unaudited testnet-qualification candidate in `deploy/glaux-k1-testnet-candidate.json` with `canonical: false` in `codehash.lock` and `chains` empty until broadcast, superseding the earlier pre-`v0.4.0` Sepolia candidate DAG of `2026-12-08`, which shares the `F`, `V`, `C`, and `R` nodes but carries an earlier `I` and `Entry`; canonical deployment salts and addresses are produced only by the post-audit canonical ceremony). No mainnet use with real funds is authorised until the release and qualification conditions in [`§0.1`](spec-part-01.md#01-creation-and-qualification-requirements), [`§4.4`](spec-part-01.md#44-network-and-release-qualification), [`§10`](spec-part-04.md#10-threat-model), and [`§14`](spec-part-04.md#14-specification-boundaries) are satisfied. Creation is planned for Ethereum, Base, and Arbitrum, with the final network set subject to deployment and funding.
- **Implemented in `v0.3.0` vs future design:** The compiled contracts in `src/` implement **10 compact selectors**, **12 public ABI functions** on `GlauxAccount` (`22` selectors total), **8 `GlauxChecks` ports**, **6 `GlauxCold` dispatch paths**, and **19 operational EIP-712 typehashes plus `DOMAIN_TYPEHASH`** (`20` typehash constants total; the five `kind = 4` vote typehashes are included and the former `GlauxAuthorize` wrapper is removed, see [§5.7](spec-part-02.md#57-signature-domains)). Accounts emit seven events; apart from the anonymous `Executed(bytes32 indexed digest)`, only `Discover(bytes32 indexed slotHash)` has an indexed field ([§7.10](spec-part-03.md#710-errors-and-events)). Bit 59 (`UPGRADED`) stays `0` and fails closed across all ports; [Specification §8](spec-part-03.md#8-code-upgrades) (`SEL_UPGRADE`, `checkUpgrade`, `classify`) is future design not implemented in `v0.3.0` bytecode.

## Parts

| Part | Scope | File |
|---|---|---|
| Part 01 | Scope, Assumptions, and Cost Measurement ([§0](spec-part-01.md#0-qualification-requirements), [§0.1](spec-part-01.md#01-creation-and-qualification-requirements), [§1](spec-part-01.md#1-intent-and-non-goals), [§3](spec-part-01.md#3-assumptions)–[§4.6](spec-part-01.md#46-derived-design-deltas)) | [`docs/spec/spec-part-01.md`](spec-part-01.md) |
| Part 02 | Account Model and Post-Quantum Reserve ([§5](spec-part-02.md#5-account-model)–[§6.7](spec-part-02.md#67-consequences-of-broken-curves)) | [`docs/spec/spec-part-02.md`](spec-part-02.md) |
| Part 03 | Operations, Code Upgrades, and Device Compatibility ([§7](spec-part-03.md#7-operations)–[§9](spec-part-03.md#9-device-compatibility)) | [`docs/spec/spec-part-03.md`](spec-part-03.md) |
| Part 04 | Threat Model, Property Tests, and Boundaries ([§10](spec-part-04.md#10-threat-model)–[§11.5](spec-part-04.md#115-gas), [§14](spec-part-04.md#14-specification-boundaries)) | [`docs/spec/spec-part-04.md`](spec-part-04.md) |

## Section index

### Part 01 — Scope, Assumptions, and Cost Measurement (`§0, §0.1, §1, §3–§4.6`)

- [`§0` Qualification requirements](spec-part-01.md#0-qualification-requirements)
  - [`§0.1` Creation and qualification requirements](spec-part-01.md#01-creation-and-qualification-requirements)
- [`§1` Intent and non-goals](spec-part-01.md#1-intent-and-non-goals)
  - [`§1.1` Intent](spec-part-01.md#11-intent)
  - [`§1.2` Requirements](spec-part-01.md#12-requirements)
  - [`§1.3` Non-goals](spec-part-01.md#13-non-goals)
- [`§3` Assumptions](spec-part-01.md#3-assumptions)
- [`§4` Cost measurement](spec-part-01.md#4-cost-measurement)
  - [`§4.1` Measurement method](spec-part-01.md#41-measurement-method)
  - [`§4.2` Operation cost comparison](spec-part-01.md#42-operation-cost-comparison)
  - [`§4.3` Continuous integration measurements](spec-part-01.md#43-continuous-integration-measurements)
  - [`§4.4` Network and release qualification](spec-part-01.md#44-network-and-release-qualification)
  - [`§4.5` Cost optimisations considered](spec-part-01.md#45-cost-optimisations-considered)
  - [`§4.6` Derived design deltas](spec-part-01.md#46-derived-design-deltas)

### Part 02 — Account Model and Post-Quantum Reserve (`§5–§6.7`)

- [`§5` Account model](spec-part-02.md#5-account-model)
  - [`§5.1` Components and addresses](spec-part-02.md#51-components-and-addresses)
  - [`§5.2` Key types](spec-part-02.md#52-key-types)
  - [`§5.3` Configuration commitment](spec-part-02.md#53-configuration-commitment)
  - [`§5.4` State word](spec-part-02.md#54-state-word)
  - [`§5.5` Write invariants](spec-part-02.md#55-write-invariants)
  - [`§5.6` Compact calldata format](spec-part-02.md#56-compact-calldata-format)
  - [`§5.7` Signature domains](spec-part-02.md#57-signature-domains)
  - [`§5.8` Atomic creation with full proofs](spec-part-02.md#58-atomic-creation-with-full-proofs)
  - [`§5.9` Receiving assets](spec-part-02.md#59-receiving-assets)
  - [`§5.10` Dispatch and standard interfaces](spec-part-02.md#510-dispatch-and-standard-interfaces)
- [`§6` Post-quantum reserve](spec-part-02.md#6-post-quantum-reserve)
  - [`§6.1` Reserve at creation](spec-part-02.md#61-reserve-at-creation)
  - [`§6.2` Reserve vector and epoch](spec-part-02.md#62-reserve-vector-and-epoch)
  - [`§6.3` Deferred post-quantum certificate](spec-part-02.md#63-deferred-post-quantum-certificate)
  - [`§6.4` MIGRA](spec-part-02.md#64-migra)
  - [`§6.5` Spending after MIGRA](spec-part-02.md#65-spending-after-migra)
  - [`§6.6` Post-quantum cost references](spec-part-02.md#66-post-quantum-cost-references)
  - [`§6.7` Consequences of broken curves](spec-part-02.md#67-consequences-of-broken-curves)

### Part 03 — Operations, Code Upgrades, and Device Compatibility (`§7–§9`)

- [`§7` Operations](spec-part-03.md#7-operations)
  - [`§7.1` Native spending](spec-part-03.md#71-native-spending)
  - [`§7.2` ERC-4337 spending](spec-part-03.md#72-erc-4337-spending)
  - [`§7.3` Message signatures](spec-part-03.md#73-message-signatures)
  - [`§7.4` Key replacement and deferred delivery](spec-part-03.md#74-key-replacement-and-deferred-delivery)
  - [`§7.5` Device replacement](spec-part-03.md#75-device-replacement)
  - [`§7.6` Fourth key addition and removal](spec-part-03.md#76-fourth-key-addition-and-removal)
  - [`§7.7` Post-quantum certificate and conservative addition](spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)
  - [`§7.8` MIGRA spending and module replacement](spec-part-03.md#78-migra-spending-and-module-replacement)
  - [`§7.9` Recovery](spec-part-03.md#79-recovery)
  - [`§7.10` Errors and events](spec-part-03.md#710-errors-and-events)
- [`§8` Code upgrades](spec-part-03.md#8-code-upgrades)
  - [`§8.1` Upgrade requirements](spec-part-03.md#81-upgrade-requirements)
  - [`§8.2` Cost method and comparators](spec-part-03.md#82-cost-method-and-comparators)
  - [`§8.3` Alternatives and estimated margins](spec-part-03.md#83-alternatives-and-estimated-margins)
  - [`§8.4` Required design and cost model](spec-part-03.md#84-required-design-and-cost-model)
  - [`§8.5` First and subsequent upgrade costs](spec-part-03.md#85-first-and-subsequent-upgrade-costs)
  - [`§8.6` Qualification tests and evidence](spec-part-03.md#86-qualification-tests-and-evidence)
  - [`§8.7` Upgrade cost interpretation](spec-part-03.md#87-upgrade-cost-interpretation)
- [`§9` Device compatibility](spec-part-03.md#9-device-compatibility)

### Part 04 — Threat Model, Property Tests, and Boundaries (`§10–§11.5, §14`)

- [`§10` Threat model](spec-part-04.md#10-threat-model)
  - [`§10.1` Assets and adversaries](spec-part-04.md#101-assets-and-adversaries)
  - [`§10.2` Guarantees](spec-part-04.md#102-guarantees)
  - [`§10.3` Changes from earlier versions](spec-part-04.md#103-changes-from-earlier-versions)
  - [`§10.4` Limits and qualification gates](spec-part-04.md#104-limits-and-qualification-gates)
  - [`§10.5` Client and contract obligations](spec-part-04.md#105-client-and-contract-obligations)
  - [`§10.6` Additional protocol obligations](spec-part-04.md#106-additional-protocol-obligations)
- [`§11` Property tests](spec-part-04.md#11-property-tests)
  - [`§11.1` Calldata parser](spec-part-04.md#111-calldata-parser)
  - [`§11.2` Signature validators](spec-part-04.md#112-signature-validators)
  - [`§11.3` State transitions](spec-part-04.md#113-state-transitions)
  - [`§11.3-bis` Reserve and wrapper qualification](spec-part-04.md#113-bis-reserve-and-wrapper-qualification)
  - [`§11.4` Independent oracle and parity](spec-part-04.md#114-independent-oracle-and-parity)
  - [`§11.5` Gas](spec-part-04.md#115-gas)
- [`§14` Specification boundaries](spec-part-04.md#14-specification-boundaries)
