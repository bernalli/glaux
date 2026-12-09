# Comparative untouched-network recovery fixtures (`E8`)

This page records live two-chain local Anvil comparative measurements for four pinned smart-account stacks executing two untouched-network recovery scenarios: three-key sequential key retirement and four-key simultaneous loss of two initial keys ([comparison](comparison.md#common-untouched-network-recovery-scenario), [evidence](evidence.md)). Two single-chain sub-scenarios complete the harness: WebAuthn P-256 accounts on both P-256 backends, and an ERC-4337 value transfer to an empty recipient.

> **Status:** glaux is an unaudited reference implementation. Release `v0.3.0` runs in the local test bench only (on the current unreleased `v0.4.0` tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unbroadcast, unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false` and `chains` empty until broadcast; this is not a canonical deployment, and no canonical salts or qualified networks exist yet); do not use it to hold real funds. The `E8` harness pins the `v0.4.0` bytecode tree of `codehash.lock` (its changes are still listed under *Unreleased* in the [changelog](../CHANGELOG.md)) and deploys it through Nick's CREATE2 factory at the candidate addresses. The comparative tables below were measured on `v0.1.1` bytecode on local Anvil chains, have not been re-measured on `v0.4.0`, and do not include live rollup L1 data fees, public-network inclusion tests, or third-party Safe cross-chain modules.

## Pinned configurations and out-of-tree build boundary

All third-party upstream repositories are cloned and compiled strictly outside the glaux repository tree by [`scripts/e8/fetch_and_build.py`](../scripts/e8/fetch_and_build.py) and checked against SHA-256 bytecode digests in [`scripts/e8/manifest.json`](../scripts/e8/manifest.json). None of the external contract trees (including LGPL-3.0 Safe contracts) are vendored into this repository.

| Stack | Repository / source | Pinned ref / commit | Compiler | Upstream licence | Key setup in `E8` |
|---|---|---|---|---|---|
| **Glaux (`v0.4.0`)** | This repository's `src/`, built with `forge build` | `v0.4.0` `codehash.lock` keccak256 pins and six-node Nick CREATE2 DAG (`scripts/e8/manifest.json`) | `solc 0.8.28` (`P256Verifier`: `0.8.21`) | MIT | `2-of-3` / `2-of-4` (`SECP256K1_RAW`); WebAuthn `2-of-3` / `2-of-4` (`P256_WEBAUTHN`) sub-scenario |
| **Sequence v3** | `0xsequence/wallet-contracts-v3` | `e20df65d993ddf4b12346a99a845fce8ff7b7c53` | `solc 0.8.28` (`via-ir`, `paris`) | Apache-2.0 | `2-of-3` / `2-of-4` equal-weight tree, local state (no Key Machine) |
| **Safe Smart Account** | `safe-global/safe-smart-account` | `v1.5.0` (`dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`) | `solc 0.7.6` | LGPL-3.0 (out-of-tree only) | `2-of-3` / `2-of-4` base `Safe` + `SafeProxyFactory`, no custom module ([version alignment](#safe-version-alignment)) |
| **Coinbase Smart Wallet** | `coinbase/smart-wallet` | `v1.1.0` (`a8c6456f3a6d5d2dea08d6336b3be13395cacd42`) | `solc 0.8.23` (`via-ir`, `prague`) | MIT | `1-of-3` / `1-of-4` (`MultiOwnable`, fixed threshold `1`) + canonical EntryPoint v0.6; passkey `1-of-3` / `1-of-4` sub-scenario |

`scripts/e8/manifest.json` (schema `glaux.e8-manifest.v2`) pins all six Glaux contracts by keccak256: for each node of the deployment DAG it records the `runtime_keccak` / `initcode_keccak` of [`codehash.lock`](../codehash.lock), the salt `keccak256("glaux/deploy/v1/" || role)`, the roles passed to the constructor, the CREATE2 address, the keccak256 of the initcode with its constructor arguments, and the runtime code hash once immutables are materialized. The loader recomputes every salt and CREATE2 address, and requires `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` to equal the runtime code hash of nodes `F`, `V`, `C`, and `R`. [`scripts/e8/tests/test_manifest_fetch.py`](../scripts/e8/tests/test_manifest_fetch.py) cross-checks every value against `codehash.lock` and the `nick_dag` section of the [deployment manifest](../deploy/glaux-k1-testnet-candidate.json). For the upstream stacks the manifest pins creation and deployed bytecode SHA-256 digests of the three contract sets and of the EntryPoint v0.6 bytecode blob (`0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789`) extracted from upstream `Static.sol`.

Since `v0.4.0` no Glaux contract is loaded unpinned: the former `pins.glaux_unpinned_support` report section (SHA-256 digests of `GlauxChecks`, `P256Verifier`, and `GlauxSlhVerifier` read from the build directory) is removed, and the JSON report (schema `glaux.e8-report.v2`) lists the six pinned nodes under `pins.glaux.dag`.

### Glaux Nick CREATE2 deployment DAG

Glaux is deployed on every Anvil chain by six real transactions to Nick's deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), each carrying `salt || initcode`, in the order `F -> V -> C -> R -> I -> E`. Each constructor checks the code hash of the nodes it receives, so the pins run exactly as on a public network; a reverted step aborts the run.

| Role | Contract | Constructor arguments | Address |
|---|---|---|---|
| `F` | `P256Verifier` | — | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | — | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `F`, `V` | `0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4` |
| `R` | `GlauxCold` | `F`, `C` | `0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997` |
| `I` | `GlauxAccount` | `F`, `R`, `C` | `0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689` |
| `E` | `GlauxEntry` | `I` | `0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6` |

Before any Anvil process starts, the runner hashes every compiled artifact against its pin and rebuilds each constructor-argument initcode and CREATE2 address. After each deployment it compares the runtime code hash at the address with the manifest, and after the last one it checks `GlauxAccount.initHash()` against the clone init hash of the implementation. The DAG gas is one-time infrastructure and is reported in the result notes, not in the Chain B totals.

## How to reproduce

Run from a clean checkout after building the local Glaux contracts (`forge build`). The WebAuthn sub-scenario launches Anvil with `--hardfork prague` and `--hardfork osaka`, so the installed Anvil must support both forks.

```bash
# 1. Clone, checkout exact commits, compile out-of-tree, and verify SHA-256 and keccak256 pins
python -m scripts.e8.fetch_and_build --cache-dir /tmp/e8-upstream --glaux-out out

# 2. Run both live two-chain scenarios across all four stacks, then both single-chain sub-scenarios
python -m scripts.e8.run_e8 --cache-dir /tmp/e8-upstream --glaux-out out \
  --json-out /tmp/e8-report.json --md-out /tmp/e8-report.md

# Optional selection (a blank value is refused; 'none' selects nothing):
#   --scenarios none|three_key_sequential_retirement,four_key_simultaneous_ab_loss
#   --stacks glaux,sequence,safe,coinbase
#   --sub-scenarios none|webauthn_p256_backends,erc4337_empty_recipient

# 3. Run the full E8 unit + live Anvil test suite
E8_UPSTREAM_DIR=/tmp/e8-upstream GLAUX_OUT_DIR=out pytest scripts/e8/tests -v -rs
```

`scripts/e8/fetch_and_build.py` refuses any `--cache-dir` inside the repository tree (including symlinks and case-insensitive path aliases). Without `E8_UPSTREAM_DIR` and `GLAUX_OUT_DIR`, [`scripts/e8/tests/test_e8_live.py`](../scripts/e8/tests/test_e8_live.py) runs its offline checks only and skips the live run.

## Measurement setup and accounting boundary

- **Two isolated live chains:** each stack runs on a fresh pair of local Anvil instances — Chain A (`chainId = 31337`, active) and Chain B (`chainId = 31338`, untouched) — launched with a fixed genesis timestamp (`--timestamp 1700000000`) so block-time-dependent fields (such as Glaux `validUntil`) start from a fixed base.
- **Identical keys and amounts:** all four stacks use the same deterministic `secp256k1` private keys (`A`–`F`), fund `1.0 ETH` on Chain A, spend `0.25 ETH` on Chain A, send a `2.0 ETH` receive-only deposit to the undeployed counterfactual address on Chain B (verified `eth_getCode == 0x`), and attempt a `0.5 ETH` recovery spend on Chain B.
- **Counterfactual address parity:** shared infrastructure is placed identically on both chains, and every fixture asserts `address_chain_a == address_chain_b`. Glaux is deployed through the [Nick CREATE2 DAG](#glaux-nick-create2-deployment-dag) at the manifest addresses. Sequence v3, Safe, and Coinbase factories, singletons, and implementations are deployed by the same deterministic deployer account. Only code that already exists at a fixed address on public chains is placed with `anvil_setCode`: Nick's factory and EntryPoint v0.7 with its SenderCreator (runtimes from `test/base/ChainCode.sol`, checked by keccak256), and the EntryPoint v0.6 runtime (Coinbase, checked by SHA-256).
- **Relayer-funded transactions and gas accounting:** a neutral funder account submits every account-level transaction (deployments, spends, rotations, deposits) on Chain A and Chain B; signing keys only sign off-chain. Reported `Chain B Gas` is the exact sum of Anvil `receipt["gasUsed"]` across every Chain B account deploy, catch-up, and recovery spend transaction (intrinsic transaction gas and calldata gas are already included); shared infrastructure setup and the `2.0 ETH` pre-fund deposit are excluded for every stack.
- **Symmetric pre-sync window:** every adapter executes a live `eth_call` probe on Chain B *before* recovery to confirm that the birth key set (`A+B` on Glaux, Sequence v3, and Safe; `A` alone on Coinbase) is still accepted on an untouched network before history is delivered. This pre-sync window exists on every stack, not only Safe.
- **Authority-model difference:** Glaux, Sequence v3, and Safe enforce a `2-of-3` (Scenario 1) or `2-of-4` (Scenario 2) quorum. Coinbase Smart Wallet `MultiOwnable` enforces a fixed `1-of-n` threshold (`1`), meaning any single owner can rotate keys or spend unilaterally.
- **Mandatory archive vs portable artifact bytes:** the tables separate *mandatory off-chain archive* bytes (data that cannot be reconstructed from Chain A public data in the tested flow) from *portable artifact* bytes (the full serialized bundle carried to Chain B, such as Glaux's optional pretty-printed JSON descriptor or Coinbase's ABI-encoded `UserOperation` pair).

> **Measurement provenance:** the Scenario 1 and Scenario 2 tables below are the published `v0.1.1` run, in which the Glaux support contracts were still placed with `anvil_setCode` at fixed test-world addresses. They have not been regenerated on `v0.4.0` with the Nick CREATE2 DAG; the Glaux rows in particular are expected to change. The upstream Sequence v3, Safe, and Coinbase pins are unchanged since that run. Step 2 of [How to reproduce](#how-to-reproduce) regenerates every table.

## Scenario 1: Three-key sequential retirement (`three_key_sequential_retirement`)

Birth with keys `A, B, C`. On Chain A: deploy, spend `0.25 ETH` with `A+B` (or `A` on Coinbase), rotate `A -> D` (signed by `B+C`, or `B` on Coinbase), then rotate `B -> E` (signed by `C+D`, or `C` on Coinbase). Retire private keys `A` and `B`. Pre-fund the untouched counterfactual address on Chain B with `2.0 ETH`, then attempt to spend `0.5 ETH` on Chain B without `A` or `B`.

| Stack | Authority | Chain B Recovered | Recovery Mode | Chain B Txs | Chain B Gas | Chain B Calldata (B) | Mandatory Off-Chain Archive (B) | Portable Artifact (B) | Cross-Chain Replay Revert |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| **Glaux (`v0.1.1`)** | `2-of-3` (`secp256k1`) | Yes | `atomic_chain_a_log_replay` | 1 | 410,997 | 1,668 | 0 | 4,692 | `n/a` |
| **Sequence v3** (local state) | `2-of-3` (no Key Machine) | Yes | `chained_nochainid_local_archive` | 2 | 274,064 | 776 | 307 | 307 | `n/a` |
| **Safe (`v1.5.0`)** | `2-of-3` (base, no module) | No (locked) | `locked_below_threshold` | 1 | 273,498 | 580 | 0 | 0 | `GS026` |
| **Coinbase (`v1.1.0`)** | `1-of-3` (fixed threshold `1`) | Yes | `chainless_userop_replay_1_of_n` | 3 | 799,992 | 3,852 | 0 | 2,432 | `n/a` |

Per-step Chain B breakdown (Scenario 1):

| Stack | Chain B Step 1 | Chain B Step 2 | Chain B Step 3 | Post-recovery retired-key check (with positive control) |
|---|---|---|---|---|
| **Glaux** | `GlauxEntry` deploy + init + 2 updates + spend (`410,997` gas, `1,668 B`) | — | — | `D+E` control accepted; stale `A+B` -> `BadConfig()` (`0x07cc321c`), forged `A` -> `BadAuth()` (`0xd386ef3e`) |
| **Sequence v3** | `Factory.deploy` (`83,458` gas, `68 B`) | `execute([updateImageHash, spend], chained_sig)` (`190,606` gas, `708 B`) | — | `D+E` control accepted; stale `A+B` under `cfg0` -> `InvalidSignature` (`0xa2b6d61b`) |
| **Safe** | `createProxyWithNonce` (`273,498` gas, `580 B`) | No transaction possible: `eth_call` replay of Chain A `swapOwner` reverts `GS026`; solo `C` reverts `GS020` | — | `2.0 ETH` remains locked; retired `A+B` still passes `eth_call` on Chain B |
| **Coinbase** | `createAccount` (`339,891` gas, `388 B`) | `handleOps([rot1_op, rot2_op])` (`336,341` gas, `2,468 B`) | `handleOps([spend_b_op(D)])` (`123,760` gas, `996 B`) | Live `D` control accepted; retired `A` at removed slot -> `AA23 reverted (or OOG)`, at live slot -> `AA24 signature error` |

## Scenario 2: Four-key simultaneous `A+B` loss (`four_key_simultaneous_ab_loss`)

Birth with keys `A, B, C, D`. On Chain A: deploy and spend `0.25 ETH` with `A+B` (or `A` on Coinbase). Lose `A` and `B` simultaneously. Surviving keys `C+D` replace `A -> E` and `B -> F` on Chain A (on Coinbase, `C` replaces `A -> E` and `D` replaces `B -> F`). Pre-fund the untouched counterfactual address on Chain B with `2.0 ETH`, then attempt to spend `0.5 ETH` with `E+F` (or `E` on Coinbase) on Chain B without `A` or `B`.

| Stack | Authority | Chain B Recovered | Recovery Mode | Chain B Txs | Chain B Gas | Chain B Calldata (B) | Mandatory Off-Chain Archive (B) | Portable Artifact (B) | Cross-Chain Replay Revert |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| **Glaux (`v0.1.1`)** | `2-of-4` (`secp256k1`) | Yes | `atomic_chain_a_log_replay` | 1 | 439,100 | 1,881 | 0 | 5,054 | `n/a` |
| **Sequence v3** (local state) | `2-of-4` (no Key Machine) | Yes | `chained_nochainid_local_archive` | 2 | 277,055 | 840 | 349 | 349 | `n/a` |
| **Safe (`v1.5.0`)** | `2-of-4` (base, no module) | Yes (manual `C+D` re-sign) | `manual_resign_by_surviving_cd_only` | 4 | 582,533 | 2,512 | 0 | 0 | `GS026` |
| **Coinbase (`v1.1.0`)** | `1-of-4` (fixed threshold `1`) | Yes | `chainless_userop_replay_1_of_n` | 3 | 877,311 | 3,948 | 0 | 2,432 | `n/a` |

Per-step Chain B breakdown (Scenario 2):

| Stack | Chain B Steps | Post-recovery retired-key check (with positive control) |
|---|---|---|
| **Glaux** | 1 tx: `GlauxEntry` deploy + init + 2 updates + spend (`439,100` gas, `1,881 B`) | `E+F` control accepted; stale `A+B` -> `BadConfig()`, forged `A` -> `BadAuth()` |
| **Sequence v3** | 2 txs: `Factory.deploy` (`83,458` gas, `68 B`) + `execute([updateImageHash, spend], chained_sig)` (`193,597` gas, `772 B`) | `E+F` control accepted; stale `A+B` under `cfg0` -> `InvalidSignature` (`0xa2b6d61b`) |
| **Safe** | 4 txs: `createProxyWithNonce` (`296,945` gas, `612 B`) + fresh `swapOwner(A->E)` (`106,073` gas, `676 B`) + fresh `swapOwner(B->F)` (`89,201` gas, `676 B`) + spend (`90,314` gas, `548 B`); Chain A replay reverts `GS026` | `E+F` spend accepted; after fresh `C+D` swaps on Chain B, `A+B` reverts `GS026`; recovery works only while both `C` and `D` stay available to re-sign |
| **Coinbase** | 3 txs: `createAccount` (`413,198` gas, `484 B`) + `handleOps([rot1_op, rot2_op])` (`340,353` gas, `2,468 B`) + `handleOps([spend_b_op(E)])` (`123,760` gas, `996 B`) | Live `E` control accepted; retired `A` -> `AA23` (removed slot) / `AA24 signature error` (live slot) |

## Sub-scenario: WebAuthn P-256 backends (`webauthn_p256_backends`)

Each run uses one isolated Anvil chain (`chainId = 31337`) launched with `--hardfork prague` (no P-256 precompile: Glaux verifies with the software `P256Verifier` of node `F`, and Coinbase's webauthn-sol falls back to FreshCryptoLib) or `--hardfork osaka` (EIP-7951 `P256VERIFY` at `0x100`). Before measuring, the run probes `0x100` with a known-valid vector and refuses to continue if Prague answers it or Osaka does not. Both stacks sign with the same deterministic passkeys: the P-256 scalars of keys `A`–`E`, `authenticatorData = sha256("glaux.local") || UP|UV || signCount 1`, and identical `clientDataJSON` fields. The matrix covers `n = 3` and `n = 4` on both forks for both stacks.

| Stack | Authority | Measured steps | Reported metrics |
|---|---|---|---|
| **Glaux (`v0.4.0`)** | `2-of-3` / `2-of-4` WebAuthn (`P256_WEBAUTHN`) | `GlauxEntry` birth with `n` WebAuthn creation proofs + spend with two WebAuthn votes; steady-state spend; `REPLACE` of slot `0` with two votes and an incoming WebAuthn possession proof | `birth_and_spend_gas`, `spend_gas`, `replace_gas` |
| **Coinbase (`v1.1.0`)** | `1-of-3` / `1-of-4` passkey owners (`MultiOwnable` threshold `1`) | `createAccount` with `n` passkey owners; two EntryPoint v0.6 `handleOps` spends, each signed by one passkey | `deploy_gas`, `first_spend_gas`, `spend_gas` |

The live test requires the expected backend on each fork, every step to succeed, and the Osaka steady-state `spend_gas` to be lower than the Prague one for each stack and `n`. Per-operation gas is not a like-for-like security comparison: one passkey signature authorizes a Coinbase spend, while Glaux requires two votes. Results are not yet published; step 2 of [How to reproduce](#how-to-reproduce) prints them in the `webauthn_p256_backends` table of the Markdown summary.

## Sub-scenario: ERC-4337 value transfer to an empty recipient (`erc4337_empty_recipient`)

`GlauxAccount` guards each call with a base of `CALL_OVERHEAD = 39_456` gas, raised to `CALL_OVERHEAD_NEW_ACCOUNT = 250_000` when the call carries value to an account with `balance == 0 && code.length == 0` ([`src/GlauxAccount.sol`](../src/GlauxAccount.sol)). The sub-scenario measures that headroom against a funded recipient on one Prague chain, with a `2-of-3` `secp256k1` account born through `GlauxEntry` and funded with `1.0 ETH`:

1. **Least gas, funded vs empty recipient.** The least transaction gas limit of `execute4337WithCallGas` sending `1 wei` is bisected for a funded EOA and for an empty address, with `eth_call` from the EntryPoint v0.7 address before its code is placed. The difference must lie between `213,885` and `213,917` gas: the `210,544` base delta plus its 1/63 share through the clone's `DELEGATECALL` hop, with up to 32 gas of rounding. The empty transfer at the funded limit (plus a `10,000` margin) must revert with `BadState()`.
2. **Real bundles.** With EntryPoint v0.7 and its SenderCreator in place, three `handleOps` bundles are submitted: the funded transfer at the funded `callGasLimit` succeeds; the empty transfer at the same `callGasLimit` lands but its `UserOperationEvent` reports `success = false` and the recipient stays at `0`; the empty transfer at its own `callGasLimit` succeeds.

A `callGasLimit` sized for a recipient that may be empty therefore carries about `213,900` gas of headroom over the funded case, and because EntryPoint v0.7 charges 10% of unused execution gas, roughly a tenth of that headroom is paid when the recipient turns out to be funded. A gas estimate taken against a funded recipient underfunds a transfer to an empty one. The report lists `call_overhead`, `call_overhead_new_account`, both least transaction gas limits, the shift, both `callGasLimit` values, and the `actualGasUsed` of the three bundles; these results are not yet published. This is a local Prague measurement of the guard's effect on ERC-4337 gas sizing, not the per-network gas-guard overhead proof of [Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification) item 5.

## Safe version alignment

`E8` builds base Safe `v1.5.0` (`dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`) out of tree to compare cross-chain replay and recovery behaviour against the current upstream release. The cost comparator of the specification names Safe `1.4.1` instead ([Specification §1.1](spec/spec-part-01.md#11-intent), [§1.2](spec/spec-part-01.md#12-requirements) item 6, [assumption 3 of §3](spec/spec-part-01.md#3-assumptions), and the re-measurement and comparison-matrix items 3 and 6 of [§4.4](spec/spec-part-01.md#44-network-and-release-qualification)), and [`scripts/testnet/qualify_network.py`](../scripts/testnet/qualify_network.py) checks that the Safe `v1.4.1` singleton and proxy factory carry code on each candidate network.

The two versions serve different purposes and are not interchangeable: `E8` gas figures are local `v1.5.0` recovery-flow measurements and must not stand in for the `1.4.1` operation-cost baselines, and those baselines say nothing about `v1.5.0` replay behaviour. The `GS026` / `GS020` outcomes above were observed on `v1.5.0` only; the `E8` scenarios have not been run against `v1.4.1`.

## What the measurements establish

The figures in this section come from the `v0.1.1` run ([measurement provenance](#measurement-setup-and-accounting-boundary)).

1. **Sequence v3 is the closest classical peer and is cheaper on Chain B gas and calldata.** Even without a hosted Key Machine, Sequence v3 recovers both scenarios in `2` transactions using `274,064` gas (`776 B`) in Scenario 1 and `277,055` gas (`840 B`) in Scenario 2 — substantially lower than Glaux's `410,997` gas (`1,668 B`) and `439,100` gas (`1,881 B`).
2. **Where Glaux differs from Sequence v3 in practice:**
   - *Chain A public reconstructibility:* in this standard Chain A flow, Sequence v3's `ImageHashUpdated(bytes32)` logs carry only 32-byte hashes, so Chain B recovery requires retaining the off-chain `noChainId` `ConfigUpdate` links (`307 B` / `349 B` locally or via Key Machine; a Chain A flow that embeds those links in chained calldata would publish them in Chain A transaction input instead). Given the known account address and the public deployment manifest (or a full-chain `topic0` discovery scan when the address is unknown), Glaux reconstructed the entire Chain B recovery from Chain A public `Configured` logs and transaction calldata (queried from block `0`) with `0 B` of mandatory private archive (the optional `glaux.recovery-descriptor.v1` JSON is `4,692 B` / `5,054 B`). Logs alone are not sufficient: the signed `BirthSegment` and update blocks come from transaction input, so recovery depends on an RPC endpoint that still serves that history.
   - *Single-transaction atomicity on untouched networks:* `GlauxEntry` combines CREATE2 deployment, initialization, ordered update replay, and the first spend in `1` transaction rather than `2`.
   - *Fixed governance invariants and dormant post-quantum reserve:* Glaux enforces equal-weight `2-of-3` / `2-of-4` rules with incoming possession proofs in an immutable core and commits an optional dormant SLH-DSA-SHA2-128s reserve with two-key `MIGRA` ([post-quantum design](post-quantum.md), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)); Sequence v3 is a flexible classical framework without a built-in post-quantum reserve.
3. **Standard Safe `v1.5.0` does not replay cross-chain rotations (`GS026`), with different consequences in `2-of-3` vs `2-of-4`.** Both literal Chain A `swapOwner` calldata and a nonce-isolated Chain A-domain re-sign revert on Chain B with `GS026` (while the Chain B-domain control succeeds). In Scenario 1 (`2-of-3`), losing `A` and `B` leaves only `C` against threshold `2` (`GS020`), locking the `2.0 ETH` on Chain B. In Scenario 2 (`2-of-4`), Safe does *not* lock immediately: surviving owners `C` and `D` can still recover Chain B by signing two fresh Chain-B-specific `swapOwner` transactions (`4` txs, `582,533` gas), though if `C` or `D` is later retired before touching Chain B, funds lock as in Scenario 1.
4. **Coinbase Smart Wallet `v1.1.0` replays chainless rotations (`REPLAYABLE_NONCE_KEY = 8453`), but under a `1-of-n` authority model.** The fixture reconstructs both chainless `UserOperation`s from Chain A (`UserOperationEvent` logs locate the transactions; the signed operations come from `EntryPoint.handleOps` calldata) and replays them on Chain B. Because EntryPoint v0.6 validates every `UserOperation` in a batch before executing any of them, the spend by a newly added owner must run in a separate `handleOps` transaction (`3` txs total, `799,992` / `877,311` gas). Most importantly, `MultiOwnable` enforces threshold `1` (`1-of-n`), not a `2-of-n` quorum: any single compromised key can spend or rotate owners unilaterally.
5. **Pre-sync risk is universal.** On all four stacks, live `eth_call` probes confirmed that retired birth keys remain valid on an untouched Chain B until the rotated state is delivered there ([multichain lagging-network risks](multichain.md#lagging-networks-and-their-risks)).

## What remains open under `E8`

- Regenerating the Scenario 1 and Scenario 2 tables on `v0.4.0` (Nick CREATE2 DAG) and publishing the WebAuthn and empty-recipient sub-scenario results.
- Public multi-testnet runs (non-local RPCs and live rollup L1 data-fee accounting).
- WebAuthn comparators for Sequence v3 and Safe, and WebAuthn keys in the two-chain recovery scenarios (the WebAuthn sub-scenario covers Glaux and Coinbase on a single chain).
- Running the `E8` scenarios against Safe `v1.4.1`, the version of the specification's cost comparator ([Safe version alignment](#safe-version-alignment)).
- Third-party Safe cross-chain recovery modules (explicitly outside base `Safe v1.5.0` because custom privileged modules change the trust and audit boundary).
