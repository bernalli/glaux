# Comparative untouched-network recovery fixtures (`E8`)

This page records live two-chain local Anvil comparative measurements for four pinned smart-account stacks executing two untouched-network recovery scenarios: three-key sequential key retirement and four-key simultaneous loss of two initial keys ([comparison](comparison.md#common-untouched-network-recovery-scenario), [evidence](evidence.md)).

> **Status:** glaux is an unaudited reference implementation. Release `v0.3.0` runs in the local test bench only (on the current tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false`, deployed for qualification testing on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia; this is not a canonical deployment, and no canonical salts or qualified networks exist yet); do not use it to hold real funds. The comparative table below was measured on `v0.1.1` bytecode on local Anvil chains and does not include live rollup L1 data fees, public-network inclusion tests, passkey/hardware comparators, or third-party Safe cross-chain modules.

## Pinned configurations and out-of-tree build boundary

All third-party upstream repositories are cloned and compiled strictly outside the glaux repository tree by [`scripts/e8/fetch_and_build.py`](../scripts/e8/fetch_and_build.py) and checked against SHA-256 bytecode digests in [`scripts/e8/manifest.json`](../scripts/e8/manifest.json). None of the external contract trees (including LGPL-3.0 Safe contracts) are vendored into this repository.

| Stack | Repository / source | Pinned ref / commit | Compiler | Upstream licence | Key setup in `E8` |
|---|---|---|---|---|---|
| **Glaux (`v0.1.1`)** | Historical `v0.1.1` `src/` (pre-`v0.2.0` `codehash.lock`) | `v0.1.1` (pinned in `scripts/e8/manifest.json`) | `solc 0.8.28` (`P256Verifier`: `0.8.21`) | MIT | `2-of-3` / `2-of-4` (`SECP256K1_RAW`) |
| **Sequence v3** | `0xsequence/wallet-contracts-v3` | `e20df65d993ddf4b12346a99a845fce8ff7b7c53` | `solc 0.8.28` (`via-ir`, `paris`) | Apache-2.0 | `2-of-3` / `2-of-4` equal-weight tree, local state (no Key Machine) |
| **Safe Smart Account** | `safe-global/safe-smart-account` | `v1.5.0` (`dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be`) | `solc 0.7.6` | LGPL-3.0 (out-of-tree only) | `2-of-3` / `2-of-4` base `Safe` + `SafeProxyFactory`, no custom module |
| **Coinbase Smart Wallet** | `coinbase/smart-wallet` | `v1.1.0` (`a8c6456f3a6d5d2dea08d6336b3be13395cacd42`) | `solc 0.8.23` (`via-ir`, `prague`) | MIT | `1-of-3` / `1-of-4` (`MultiOwnable`, fixed threshold `1`) + canonical EntryPoint v0.6 |

`scripts/e8/manifest.json` pins creation and deployed bytecode SHA-256 digests for `GlauxCold`, `GlauxEntry`, `GlauxAccount`, all three upstream contract sets, and the EntryPoint v0.6 bytecode blob (`0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789`) extracted from upstream `Static.sol`. The three local Glaux support contracts (`GlauxChecks`, `P256Verifier`, `GlauxSlhVerifier`) are loaded fail-closed from the same build directory and have their deployed SHA-256 digests emitted under `pins.glaux_unpinned_support` in the JSON report.

## How to reproduce

Run from a clean checkout after building the local Glaux contracts (`forge build`):

```bash
# 1. Clone, checkout exact commits, compile out-of-tree, and verify SHA-256 pins
python -m scripts.e8.fetch_and_build --cache-dir /tmp/e8-upstream --glaux-out out

# 2. Run both live two-chain comparative scenarios across all four stacks
python -m scripts.e8.run_e8 --cache-dir /tmp/e8-upstream --glaux-out out \
  --json-out /tmp/e8-report.json --md-out /tmp/e8-report.md

# 3. Run the full E8 unit + live Anvil test suite
E8_UPSTREAM_DIR=/tmp/e8-upstream GLAUX_OUT_DIR=out pytest scripts/e8/tests -v -rs
```

`scripts/e8/fetch_and_build.py` refuses any `--cache-dir` inside the repository tree (including symlinks and case-insensitive path aliases).

## Measurement setup and accounting boundary

- **Two isolated live chains:** each stack runs on a fresh pair of local Anvil instances — Chain A (`chainId = 31337`, active) and Chain B (`chainId = 31338`, untouched) — launched with a fixed genesis timestamp (`--timestamp 1700000000`) so block-time-dependent fields (such as Glaux `validUntil`) start from a fixed base.
- **Identical keys and amounts:** all four stacks use the same deterministic `secp256k1` private keys (`A`–`F`), fund `1.0 ETH` on Chain A, spend `0.25 ETH` on Chain A, send a `2.0 ETH` receive-only deposit to the undeployed counterfactual address on Chain B (verified `eth_getCode == 0x`), and attempt a `0.5 ETH` recovery spend on Chain B.
- **Counterfactual address parity:** shared infrastructure is placed identically on both chains, and every fixture asserts `address_chain_a == address_chain_b`. Factories, singletons, and implementations are deployed by the same deterministic deployer account; the EntryPoint v0.6 runtime (Coinbase) and the Glaux deterministic deployment proxy, `GlauxSlhVerifier`, `P256Verifier`, `GlauxChecks`, and `GlauxCold` are placed at fixed test-world addresses with `anvil_setCode`.
- **Relayer-funded transactions and gas accounting:** a neutral funder account submits every account-level transaction (deployments, spends, rotations, deposits) on Chain A and Chain B; signing keys only sign off-chain. Reported `Chain B Gas` is the exact sum of Anvil `receipt["gasUsed"]` across every Chain B account deploy, catch-up, and recovery spend transaction (intrinsic transaction gas and calldata gas are already included); shared infrastructure setup and the `2.0 ETH` pre-fund deposit are excluded for every stack.
- **Symmetric pre-sync window:** every adapter executes a live `eth_call` probe on Chain B *before* recovery to confirm that the birth key set (`A+B` on Glaux, Sequence v3, and Safe; `A` alone on Coinbase) is still accepted on an untouched network before history is delivered. This pre-sync window exists on every stack, not only Safe.
- **Authority-model difference:** Glaux, Sequence v3, and Safe enforce a `2-of-3` (Scenario 1) or `2-of-4` (Scenario 2) quorum. Coinbase Smart Wallet `MultiOwnable` enforces a fixed `1-of-n` threshold (`1`), meaning any single owner can rotate keys or spend unilaterally.
- **Mandatory archive vs portable artifact bytes:** the tables separate *mandatory off-chain archive* bytes (data that cannot be reconstructed from Chain A public data in the tested flow) from *portable artifact* bytes (the full serialized bundle carried to Chain B, such as Glaux's optional pretty-printed JSON descriptor or Coinbase's ABI-encoded `UserOperation` pair).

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

## What the measurements establish

1. **Sequence v3 is the closest classical peer and is cheaper on Chain B gas and calldata.** Even without a hosted Key Machine, Sequence v3 recovers both scenarios in `2` transactions using `274,064` gas (`776 B`) in Scenario 1 and `277,055` gas (`840 B`) in Scenario 2 — substantially lower than Glaux's `410,997` gas (`1,668 B`) and `439,100` gas (`1,881 B`).
2. **Where Glaux differs from Sequence v3 in practice:**
   - *Chain A public reconstructibility:* in this standard Chain A flow, Sequence v3's `ImageHashUpdated(bytes32)` logs carry only 32-byte hashes, so Chain B recovery requires retaining the off-chain `noChainId` `ConfigUpdate` links (`307 B` / `349 B` locally or via Key Machine; a Chain A flow that embeds those links in chained calldata would publish them in Chain A transaction input instead). Given the known account address and the public deployment manifest (or a full-chain `topic0` discovery scan when the address is unknown), Glaux reconstructed the entire Chain B recovery from Chain A public `Configured` logs and transaction calldata (queried from block `0`) with `0 B` of mandatory private archive (the optional `glaux.recovery-descriptor.v1` JSON is `4,692 B` / `5,054 B`). Logs alone are not sufficient: the signed `BirthSegment` and update blocks come from transaction input, so recovery depends on an RPC endpoint that still serves that history.
   - *Single-transaction atomicity on untouched networks:* `GlauxEntry` combines CREATE2 deployment, initialization, ordered update replay, and the first spend in `1` transaction rather than `2`.
   - *Fixed governance invariants and dormant post-quantum reserve:* Glaux enforces equal-weight `2-of-3` / `2-of-4` rules with incoming possession proofs in an immutable core and commits an optional dormant SLH-DSA-SHA2-128s reserve with two-key `MIGRA` ([post-quantum design](post-quantum.md), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)); Sequence v3 is a flexible classical framework without a built-in post-quantum reserve.
3. **Standard Safe `v1.5.0` does not replay cross-chain rotations (`GS026`), with different consequences in `2-of-3` vs `2-of-4`.** Both literal Chain A `swapOwner` calldata and a nonce-isolated Chain A-domain re-sign revert on Chain B with `GS026` (while the Chain B-domain control succeeds). In Scenario 1 (`2-of-3`), losing `A` and `B` leaves only `C` against threshold `2` (`GS020`), locking the `2.0 ETH` on Chain B. In Scenario 2 (`2-of-4`), Safe does *not* lock immediately: surviving owners `C` and `D` can still recover Chain B by signing two fresh Chain-B-specific `swapOwner` transactions (`4` txs, `582,533` gas), though if `C` or `D` is later retired before touching Chain B, funds lock as in Scenario 1.
4. **Coinbase Smart Wallet `v1.1.0` replays chainless rotations (`REPLAYABLE_NONCE_KEY = 8453`), but under a `1-of-n` authority model.** The fixture reconstructs both chainless `UserOperation`s from Chain A (`UserOperationEvent` logs locate the transactions; the signed operations come from `EntryPoint.handleOps` calldata) and replays them on Chain B. Because EntryPoint v0.6 validates every `UserOperation` in a batch before executing any of them, the spend by a newly added owner must run in a separate `handleOps` transaction (`3` txs total, `799,992` / `877,311` gas). Most importantly, `MultiOwnable` enforces threshold `1` (`1-of-n`), not a `2-of-n` quorum: any single compromised key can spend or rotate owners unilaterally.
5. **Pre-sync risk is universal.** On all four stacks, live `eth_call` probes confirmed that retired birth keys remain valid on an untouched Chain B until the rotated state is delivered there ([multichain lagging-network risks](multichain.md#lagging-networks-and-their-risks)).

## What remains open under `E8`

- Public multi-testnet runs (non-local RPCs and live rollup L1 data-fee accounting).
- Non-`secp256k1` comparators (passkey / P-256 / WebAuthn configurations across stacks that support them).
- Third-party Safe cross-chain recovery modules (explicitly outside base `Safe v1.5.0` because custom privileged modules change the trust and audit boundary).
