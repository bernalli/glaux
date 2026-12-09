# Long-history replay cost curve (`E9`)

This page records local Foundry measurements for replaying `1`, `10`, `50`, `100`, and `255` sequential classical `REPLACE` transitions followed by a final ETH spend (`glaux.updateAndSpend`) on a four-key glaux account, both with the `0x100` P-256 precompile (Osaka profile) and with the software P-256 fallback (Prague profile), together with rotations in the longest WebAuthn change blocks of the grammar and multi-transaction catch-up splitting ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [evidence](evidence.md)).

> **Status:** glaux is an unaudited reference implementation. Release `v0.3.0` runs in the local test bench only; do not use it to hold real funds. On the current tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false`; that manifest holds an unbroadcast candidate and records no `chains` deployment until a broadcast is recorded. This is not a canonical deployment, and no canonical salts or qualified networks exist yet. These numbers come from local Foundry execution and do not include live rollup L1 data fees or public-network inclusion tests.

## Measurement setup and accounting boundary

All figures below were produced by [`test/E9ReplayCurve.t.sol`](../test/E9ReplayCurve.t.sol) on the unreleased `v0.4.0` development tree, against the current contract bytecode (`src/` and `codehash.lock`, with constant-memory `O(1)` staging in `GlauxCold._updateBlocks`):

- **Prague profile (`P256SoftVerifier` fallback, `isolate = false`):** `forge test --offline --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`
- **Osaka profile (`0x100` P-256 precompile active, `isolate = true`):** `FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`

Each scenario creates a four-key clone through the deterministic deployment proxy and injects its `ANCHORED | ROTATED` state word and post-quantum root directly into storage (Foundry `vm.store`), pre-funds both the clone and the recipient (`1 ETH` each, avoiding one-off empty-account creation gas on the transfer), builds `k` sequential `OP_REPLACE` blocks (alternating slots `2` and `3`, signed by slots `0` and `1`), and appends a `1 wei` ETH spend, all delivered as one `glaux.updateAndSpend` call (or one call per chunk in section 4).

- **Already-anchored clone, creation excluded:** every figure measures `updateAndSpend` on a clone that is already anchored. Creating and initializing the account on an untouched network copy (atomic creation with `BirthSegment`, [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)) is a separate cost that is not included anywhere on this page.
- **Execution gas (`Exec Gas`):** gas consumed by the top-level call `liveAcct.addr.call(payload)`, excluding the transaction intrinsic cost (`21,000 + 4 * zeros + 16 * nonzeros`). On Prague (`isolate = false`) this is the `gasleft()` difference across the call. On Osaka (`isolate = true`) Foundry runs the call as its own transaction and charges the caller the full transaction gas, intrinsic cost included; the test detects isolation with a probe call to an empty account and subtracts the intrinsic cost. The small remaining Osaka/Prague difference for `secp256k1` (`+9,300` gas at `k = 1`, `+16,800` at larger `k`) is consistent with cold EIP-2929 account and storage accesses in each isolated transaction. Where the EIP-7623 floor binds on Osaka (section 5), the isolated measurement already holds the floor, so the execution gas derived from it is an upper bound.
- **Total transaction gas (`Total Tx Gas`):** on Osaka, the gas of the isolated transaction as measured; on Prague, the estimate `Exec Gas + 21,000 + 4 * zeros + 16 * nonzeros`. Both are raised to the EIP-7623 floor `21,000 + 10 * zeros + 40 * nonzeros` when it is higher. The floor stays below the transaction gas for every payload of sections 1 to 3 and for the default-envelope chunks of section 4; it binds on Osaka for the longest WebAuthn blocks from `k = 8` on (section 5) and in the last table of section 4.
- **Required transaction gas limit (`requiredTxGasLimit`):** an upper bound of the least transaction gas limit under which the replay succeeds. The final transaction carries the signed `1 wei` call, whose budget is `1,000,000` gas: `GlauxAccount` refuses it unless the frame holds the call guard `39,456 + 1,000,000 + floor(999,999 / 63) = 1,055,329` gas, which the call does not consume, so no gas measurement contains it. The bound adds that guard to the execution gas (intermediate chunks carry no call and omit it), applies the EIP-150 hop `x + floor((x - 1) / 63) + 5,000` five times, once per frame below the clone on the deepest path (`GlauxAccount`, `GlauxCold`, `GlauxChecks`, the P-256 backend or `GlauxSlhVerifier`, and the precompile it calls; `5,000` is the gas `GlauxChecksBridge` keeps back on each call), adds the intrinsic gas once, and is raised to the EIP-7623 floor when that is higher. `test_e9_requiredTxGasLimit_chain` checks this arithmetic.
- **Capped run:** every replay transaction also runs once on a snapshot under a transaction gas limit of exactly `16,777,216`. The test requires that run to succeed whenever `requiredTxGasLimit` fits the cap and to fail whenever the transaction gas exceeds it; between the two bounds the capped run alone decides.
- **Single-transaction cap check (`Osaka Fits 16.77M?`):** Osaka total transaction gas compared against the EIP-7825 per-transaction gas cap (`16,777,216`).
- **Not measured here (open under `E9`):** live rollup L1 data fees (blob/calldata pricing on Optimism, Base, Arbitrum) and recovery against pruned public-network RPC nodes without archive history.

### Warm and cold state, and the EIP-7623 floor

The two profiles do not measure the same thing, and only some columns are measurements:

| Column | Prague (`isolate = false`) | Osaka (`isolate = true`) |
|---|---|---|
| `Exec Gas` | Measured as the `gasleft()` difference inside the test transaction. Accounts and slots the test touched before the call can already be warm, so cold EIP-2929 surcharges of a real transaction may be missing. | Derived: the gas of the isolated transaction less its intrinsic cost. The transaction starts cold, as a real one does. Where the EIP-7623 floor binds, the figure is an upper bound. |
| `Total Tx Gas` | Estimate: `Exec Gas` plus the intrinsic cost, raised to the EIP-7623 floor when that is higher. | Measured: the isolated transaction as charged, cold accesses and floor included. |
| `EIP-7623 Floor` | Computed from the calldata alone (`21,000 + 10 * zeros + 40 * nonzeros`), identical on both profiles. | Same. |

- **Cold-access gap.** The Osaka/Prague `secp256k1` difference (`+9,300` gas at `k = 1`, `+16,800` at larger `k`) is the best available estimate of the cold-access gas the Prague figures leave out; for the P-256 profiles it is hidden by the software verifier.
- **Where the floor binds on Osaka.** Only the longest WebAuthn blocks from `k = 8` on (section 5) and the `24`-rotation chunked run of section 4; every other Osaka row is execution-bound, and its `Exec Gas` is exact.
- **Warm recipient.** The `1 wei` transfer goes to a pre-funded recipient: no row includes the account-creation charge of a value transfer to an empty account, and every `requiredTxGasLimit` uses the call guard base `CALL_OVERHEAD = 39,456`. A final transfer to an account with no balance and no code takes the base `CALL_OVERHEAD_NEW_ACCOUNT = 250,000` instead, which raises its `requiredTxGasLimit` above the figures here ([bundler and ERC-6492 notes](bundler-and-erc6492.md#call-gas-of-signed-operations-existing-vs-empty-recipients)).

## 1. Mixed passkey and hardware P-256 (`P256_RAW` + `P256_WEBAUTHN`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka `requiredTxGasLimit` | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est | Prague `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|
| 1 | 1,125 | 37 / 1,088 | 64,890 | 166,241 | 204,797 | 1,386,006 | Yes | 1,790,767 | 1,829,323 | 3,143,622 |
| 10 | 7,029 | 90 / 6,939 | 299,460 | 941,120 | 1,073,504 | 2,318,196 | Yes | 11,364,798 | 11,497,182 | 13,595,833 |
| 50 | 33,269 | 362 / 32,907 | 1,340,900 | 4,400,716 | 4,949,676 | 6,477,793 | Yes | 54,130,493 | 54,679,453 | 60,281,679 |
| 100 | 66,069 | 798 / 65,271 | 2,639,820 | 8,732,564 | 9,801,092 | 11,684,097 | Yes | 107,473,319 | 108,541,847 | 118,514,181 |
| 255 | 167,749 | 1,761 / 165,988 | 6,678,130 | 22,213,482 | 24,897,334 | 27,884,763 | No | 273,161,632 | 275,845,484 | 299,391,819 |

## 2. Raw P-256 (`P256_RAW` across all four slots)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka `requiredTxGasLimit` | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est | Prague `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|
| 1 | 977 | 26 / 951 | 59,300 | 149,338 | 185,658 | 1,365,483 | Yes | 1,780,175 | 1,816,495 | 3,129,926 |
| 10 | 6,215 | 40 / 6,175 | 268,400 | 852,124 | 972,084 | 2,209,484 | Yes | 11,291,465 | 11,411,425 | 13,504,068 |
| 50 | 29,495 | 167 / 29,328 | 1,195,790 | 3,992,910 | 4,483,826 | 5,978,535 | Yes | 53,654,124 | 54,145,040 | 59,708,241 |
| 100 | 58,595 | 207 / 58,388 | 2,358,590 | 7,924,634 | 8,880,670 | 10,697,486 | Yes | 106,575,673 | 107,531,709 | 117,430,502 |
| 255 | 148,805 | 719 / 148,086 | 5,951,630 | 20,153,995 | 22,547,247 | 25,365,952 | No | 271,061,129 | 273,454,381 | 296,828,631 |

## 3. Baseline `secp256k1` (`SECP256K1_RAW` + `SECP256K1_EIP712`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka Exec Gas | Osaka Total Tx Gas | Osaka `requiredTxGasLimit` | Osaka Fits 16.77M? | Prague Exec Gas | Prague Total Tx Gas Est | Prague `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|
| 1 | 757 | 25 / 732 | 50,530 | 132,309 | 165,121 | 1,343,551 | Yes | 123,009 | 155,821 | 1,333,489 |
| 10 | 4,807 | 35 / 4,772 | 212,230 | 743,644 | 841,136 | 2,069,649 | Yes | 726,844 | 824,336 | 2,051,472 |
| 50 | 22,807 | 93 / 22,714 | 930,490 | 3,479,782 | 3,864,578 | 5,317,249 | Yes | 3,462,982 | 3,847,778 | 5,299,073 |
| 100 | 45,307 | 160 / 45,147 | 1,828,480 | 6,903,976 | 7,647,968 | 9,381,166 | Yes | 6,887,176 | 7,631,168 | 9,362,989 |
| 255 | 115,057 | 643 / 114,414 | 4,603,990 | 17,543,540 | 19,397,736 | 22,002,580 | No | 17,526,740 | 19,380,936 | 21,984,403 |

## 4. Multi-transaction chunking

Intermediate catch-up transactions use `glaux.updateAndSpend` with an empty call batch (valid under [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format) and [§7.1](spec/spec-part-03.md#71-native-spending), incrementing the spend nonce by `1` per chunk), and the final chunk executes the `1 wei` ETH transfer.

`255` rotations (`P256_RAW` + `P256_WEBAUTHN`, default envelope):

| Chunk Size | Tx Count | Total Calldata (B) | Total EIP-7623 Floor | Osaka `0x100` Sum Exec Gas | Osaka Sum Tx Gas | Osaka Max Tx Gas | Osaka Max `requiredTxGasLimit` | Prague `P256Soft` Sum Exec Gas | Prague Sum Tx Gas Est | Prague Max Tx Gas Est | Prague Max `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 19 | 175,669 | 7,344,640 | 23,185,741 | 26,362,997 | 1,442,639 | 1,592,474 | 285,533,234 | 288,710,490 | 15,881,219 | 17,193,899 |
| 15 | 17 | 174,789 | 7,284,270 | 23,065,617 | 26,193,525 | 1,557,445 | 2,837,544 | 284,019,730 | 287,147,638 | 16,956,320 | 19,455,469 |
| 64 | 4 | 169,069 | 6,786,700 | 22,311,980 | 25,077,060 | 6,289,194 | 7,830,174 | 275,119,855 | 277,884,935 † | 69,795,710 | 75,482,683 |

† Derived, not logged: the Prague `Sum Exec Gas` plus the summed intrinsic gas of the four chunks (`2,765,080`, the Osaka `Sum Tx Gas` less `Sum Exec Gas` for the same calldata). The same derivation reproduces the logged Prague `Sum Tx Gas` of chunks `14` and `15` exactly.

`24` rotations in the longest WebAuthn change blocks ([section 5](#5-maximum-size-webauthn-change-blocks), `CHUNKED_24_WA_MAX_STEP8`):

| Chunk Size | Tx Count | Total Calldata (B) | Total EIP-7623 Floor | Osaka `0x100` Sum Exec Gas | Osaka Sum Tx Gas | Osaka Max Tx Gas | Osaka Max `requiredTxGasLimit` | Prague `P256Soft` Sum Exec Gas | Prague Sum Tx Gas Est | Prague Max Tx Gas Est | Prague Max `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 3 | 175,667 | 6,607,070 | 3,934,356 | 6,614,984 | 2,205,328 | 3,480,376 | 28,248,432 | 30,929,060 | 10,323,866 | 12,258,791 |

`Sum Exec Gas` excludes the intrinsic cost of every chunk transaction; `Sum Tx Gas` includes it once per transaction. `Max Tx Gas` is the heaviest single chunk transaction, and `Max requiredTxGasLimit` the largest bound over the chunks. With chunk `14` (both profiles), chunk `15` and `64` (Osaka only), and the `24`-rotation run at chunk `8` (both profiles, `0` chunks failed at the cap), every chunk ran under a transaction gas limit of exactly `16,777,216`.

## 5. Maximum-size WebAuthn change blocks

Every rotation is a `REPLACE` on four WebAuthn slots, with both voters and the new key WebAuthn and every signature at `adLen = 255` and `cfLen = 1966`: each block is `7,254` B (`CHANGE_BODY_MAX`, the longest `UpdateBlock` of the grammar; label `WEBAUTHN_CHANGE_BODY_MAX` in the test log).

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka `requiredTxGasLimit` | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est | Prague `requiredTxGasLimit` |
|---:|---:|---:|---:|---:|---:|---:|:---:|---:|---:|---:|
| 1 | 7,797 | 706 / 7,091 | 311,700 | 194,646 | 331,926 | 1,515,462 | Yes | 1,822,427 | 1,959,707 | 3,276,600 |
| 8 | 58,575 | 5,369 / 53,206 | 2,202,930 | 1,311,796 | 2,205,568 | 3,480,628 | Yes | 9,472,486 | 10,366,258 | 12,309,882 |
| 16 | 116,607 | 10,733 / 105,874 | 4,363,290 | 2,608,012 | 4,365,928 | 5,747,180 | Yes | 18,225,124 | 19,983,040 | 22,643,722 |
| 72 | 522,831 | 48,109 / 474,722 | 19,490,970 | 11,684,620 | 19,493,608 | 21,618,460 | No | 80,241,111 | 88,050,099 | 95,791,435 |

On Osaka the EIP-7623 floor binds over execution gas from `k = 8` on: the measured transaction gas sits exactly `2,638` above the floor at `k = 8`, `16`, and `72` (and `3 * 2,638` above the summed floor of the three chunks in section 4), whereas intrinsic gas plus execution gas would grow with `k`. This is consistent with each isolated transaction being charged the floor, plus a fixed amount spent by the calling frame that the measurement includes; the Osaka `Exec Gas` of those rows, derived as the measured gas less the intrinsic cost, is an upper bound. At `k = 1` the floor does not bind on either profile, and on Prague the software verifier keeps execution gas far above the floor.

## Key observations

- **Linear `O(k)` gas scaling (`O(1)` memory in `GlauxCold._updateBlocks`):** `GlauxCold._updateBlocks` releases per-block scratch memory after each iteration, keeping peak memory constant across `k = 1..255` (enforced by [`test/gas/MemoryLinearityGate.t.sol`](../test/gas/MemoryLinearityGate.t.sol)). On Osaka, marginal execution gas stays flat across `k = 10..100` (`~86.6k` per block for `P256_RAW + P256_WEBAUTHN`, `~78.6k` for `P256_RAW`, `~68.4k` for `secp256k1`, under `1%` drift). At `k = 255`, single-transaction execution gas falls from the earlier quadratic `50.61M` / `46.99M` / `42.35M` to `22.21M` / `20.15M` / `17.54M` (`-56.1%` to `-58.6%`).
- **Single-transaction limit under EIP-7825 (`16,777,216` gas):** With `0x100` active (Osaka), `100` rotations replay comfortably in one transaction (`9.80M` for `P256_RAW + P256_WEBAUTHN`, `8.88M` for `P256_RAW`, `7.65M` for `secp256k1`; `requiredTxGasLimit` `11.68M` / `10.70M` / `9.38M`). At `255` rotations, a single transaction still exceeds the `16.77M` EIP-7825 cap (`24.90M` / `22.55M` / `19.40M`), so splitting into `4` chunks of `64` blocks brings peak transaction gas down to `6.29M` (largest `requiredTxGasLimit` `7.83M`; `25.08M` total transaction gas across all `4` chunks, only `+0.7%` over a single uncapped transaction, for `+0.8%` extra calldata).
- **Software P-256 fallback threshold (`<= 14` blocks per transaction):** Without `0x100`, each `OP_REPLACE` verifies three P-256 signatures in software (`~1.06M`–`1.07M` marginal execution gas per block). A single transaction fits `10` blocks (`11.50M`, `requiredTxGasLimit` `13.60M`), whereas `15` blocks (`16.96M`) exceeds `16.77M`. Splitting at `14` blocks (`19` transactions for `255` rotations) keeps the peak transaction at `15.88M`, within the EIP-7825 cap; the conservative `requiredTxGasLimit` of that chunk (`17.19M`) exceeds the cap, but every chunk ran under a gas limit of exactly `16,777,216`.
- **Longest WebAuthn blocks are calldata-bound on `0x100`:** At `7,254` B per block, the EIP-7623 floor sets the Osaka transaction gas from `k = 8` on. With `0x100`, one transaction fits `16` such rotations (`4.37M`); on the software verifier `k = 8` fits (`10.37M`) and `k = 16` does not (`19.98M`). At `k = 72` the floor alone (`19.49M`) exceeds the cap on both profiles. Splitting `24` rotations into chunks of `8` keeps every transaction under the cap on both profiles (peak `2.21M` on Osaka, `10.32M` on Prague; largest `requiredTxGasLimit` `3.48M` / `12.26M`).
