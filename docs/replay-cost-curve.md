# Long-history replay cost curve (`E9`)

This page records local Foundry measurements for replaying `1`, `10`, `50`, `100`, and `255` sequential classical `REPLACE` transitions followed by a final ETH spend (`glaux.updateAndSpend`) on a four-key glaux account, both with the `0x100` P-256 precompile (Osaka profile) and with the software P-256 fallback (Prague profile), together with multi-transaction catch-up splitting for `255` rotations ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [evidence](evidence.md)).

> **Status:** glaux is an unaudited reference implementation. Release `v0.3.0` runs in the local test bench only (on the current tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false`, deployed for qualification testing on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia; this is not a canonical deployment, and no canonical salts or qualified networks exist yet); do not use it to hold real funds. These numbers come from local Foundry execution and do not include live rollup L1 data fees or public-network inclusion tests.

## Measurement setup and accounting boundary

All figures below were produced by [`test/E9ReplayCurve.t.sol`](../test/E9ReplayCurve.t.sol) against the current contract bytecode (`src/` and `codehash.lock`, with constant-memory `O(1)` staging in `GlauxCold._updateBlocks`):

- **Prague profile (`P256SoftVerifier` fallback, `isolate = false`):** `forge test --offline --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`
- **Osaka profile (`0x100` P-256 precompile active, `isolate = true`):** `FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`

Each scenario creates a four-key clone through the deterministic deployment proxy and injects its `ANCHORED | ROTATED` state word and post-quantum root directly into storage (Foundry `vm.store`), pre-funds both the clone and the recipient (`1 ETH` each, avoiding one-off empty-account creation gas on the transfer), builds `k` sequential `OP_REPLACE` blocks (alternating slots `2` and `3`, signed by slots `0` and `1`), and appends a `1 wei` ETH spend, all delivered as one `glaux.updateAndSpend` call (or one call per chunk in section 4).

- **Already-anchored clone, creation excluded:** every figure measures `updateAndSpend` on a clone that is already anchored. Creating and initializing the account on an untouched network copy (atomic creation with `BirthSegment`, [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)) is a separate cost that is not included anywhere on this page.
- **Execution gas (`Exec Gas`):** gas consumed by the top-level call `liveAcct.addr.call(payload)`, excluding the transaction intrinsic cost (`21,000 + 4 * zeros + 16 * nonzeros`). On Prague (`isolate = false`) this is the `gasleft()` difference across the call. On Osaka (`isolate = true`) Foundry runs the call as its own transaction and charges the caller the full transaction gas, intrinsic cost included; the test detects isolation with a probe call to an empty account and subtracts the intrinsic cost. The small remaining Osaka/Prague difference for `secp256k1` (`+9,300` gas at `k = 1`, `+16,800` at larger `k`) is consistent with cold EIP-2929 account and storage accesses in each isolated transaction.
- **Total transaction gas (`Total Tx Gas`):** on Osaka, the gas of the isolated transaction as measured; on Prague, the estimate `Exec Gas + 21,000 + 4 * zeros + 16 * nonzeros`. Both are raised to the EIP-7623 floor `21,000 + 10 * zeros + 40 * nonzeros` when it is higher (it is not for any payload here).
- **Single-transaction cap check (`Osaka Fits 16.77M?`):** Osaka total transaction gas compared against the EIP-7825 per-transaction gas cap (`16,777,216`).
- **Not measured here (open under `E9`):** live rollup L1 data fees (blob/calldata pricing on Optimism, Base, Arbitrum) and recovery against pruned public-network RPC nodes without archive history.

## 1. Mixed passkey and hardware P-256 (`P256_RAW` + `P256_WEBAUTHN`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 1,125 | 37 / 1,088 | 64,890 | 165,913 | 204,469 | Yes | 1,790,439 | 1,828,995 |
| 10 | 7,029 | 90 / 6,939 | 299,460 | 940,792 | 1,073,176 | Yes | 11,364,470 | 11,496,854 |
| 50 | 33,269 | 362 / 32,907 | 1,340,900 | 4,400,388 | 4,949,348 | Yes | 54,130,165 | 54,679,125 |
| 100 | 66,069 | 798 / 65,271 | 2,639,820 | 8,732,236 | 9,800,764 | Yes | 107,472,991 | 108,541,519 |
| 255 | 167,749 | 1,761 / 165,988 | 6,678,130 | 22,213,154 | 24,897,006 | No | 273,161,304 | 275,845,156 |

## 2. Raw P-256 (`P256_RAW` across all four slots)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 977 | 26 / 951 | 59,300 | 149,010 | 185,330 | Yes | 1,779,847 | 1,816,167 |
| 10 | 6,215 | 40 / 6,175 | 268,400 | 851,796 | 971,756 | Yes | 11,291,137 | 11,411,097 |
| 50 | 29,495 | 167 / 29,328 | 1,195,790 | 3,992,582 | 4,483,498 | Yes | 53,653,796 | 54,144,712 |
| 100 | 58,595 | 207 / 58,388 | 2,358,590 | 7,924,306 | 8,880,342 | Yes | 106,575,345 | 107,531,381 |
| 255 | 148,805 | 719 / 148,086 | 5,951,630 | 20,153,667 | 22,546,919 | No | 271,060,801 | 273,454,053 |

## 3. Baseline `secp256k1` (`SECP256K1_RAW` + `SECP256K1_EIP712`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 757 | 25 / 732 | 50,530 | 131,981 | 164,793 | Yes | 122,681 | 155,493 |
| 10 | 4,807 | 35 / 4,772 | 212,230 | 743,316 | 840,808 | Yes | 726,516 | 824,008 |
| 50 | 22,807 | 93 / 22,714 | 930,490 | 3,479,454 | 3,864,250 | Yes | 3,462,654 | 3,847,450 |
| 100 | 45,307 | 160 / 45,147 | 1,828,480 | 6,903,648 | 7,647,640 | Yes | 6,886,848 | 7,630,840 |
| 255 | 115,057 | 643 / 114,414 | 4,603,990 | 17,543,212 | 19,397,408 | No | 17,526,412 | 19,380,608 |

## 4. Multi-transaction chunking for `k = 255` (`P256_RAW` + `P256_WEBAUTHN`)

Intermediate catch-up transactions use `glaux.updateAndSpend` with an empty call batch (valid under [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format) and [§7.1](spec/spec-part-03.md#71-native-spending), incrementing the spend nonce by `1` per chunk), and the final chunk executes the `1 wei` ETH transfer.

| Chunk Size | Tx Count | Total Calldata (B) | Total EIP-7623 Floor | Osaka `0x100` Sum Exec Gas | Osaka Sum Tx Gas | Osaka Max Tx Gas | Prague `P256Soft` Sum Exec Gas | Prague Max Tx Gas Est |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 19 | 175,669 | 7,344,640 | 23,184,983 | 26,362,239 | 1,442,615 | 285,532,476 | 15,881,195 |
| 15 | 17 | 174,789 | 7,284,270 | 23,064,907 | 26,192,815 | 1,557,119 | 284,019,020 | 16,956,296 |
| 64 | 4 | 169,069 | 6,786,700 | 22,311,582 | 25,076,662 | 6,289,170 | 275,119,457 | 69,795,686 |

`Sum Exec Gas` excludes the intrinsic cost of every chunk transaction; `Sum Tx Gas` includes it once per transaction. `Osaka Max Tx Gas` is the heaviest single chunk transaction.

## Key observations

- **Linear `O(k)` gas scaling (`O(1)` memory in `GlauxCold._updateBlocks`):** `GlauxCold._updateBlocks` releases per-block scratch memory after each iteration, keeping peak memory constant across `k = 1..255` (enforced by [`test/gas/MemoryLinearityGate.t.sol`](../test/gas/MemoryLinearityGate.t.sol)). On Osaka, marginal execution gas stays flat across `k = 5..100` (`~86.6k` per block for `P256_RAW + P256_WEBAUTHN`, `~78.6k` for `P256_RAW`, `~68.5k` for `secp256k1`, under `1%` drift). At `k = 255`, single-transaction execution gas falls from the earlier quadratic `50.61M` / `46.99M` / `42.35M` to `22.21M` / `20.15M` / `17.54M` (`-56.1%` to `-58.6%`).
- **Single-transaction limit under EIP-7825 (`16,777,216` gas):** With `0x100` active (Osaka), `100` rotations replay comfortably in one transaction (`9.80M` for `P256_RAW + P256_WEBAUTHN`, `8.88M` for `P256_RAW`, `7.65M` for `secp256k1`). At `255` rotations, a single transaction still exceeds the `16.77M` EIP-7825 cap (`24.90M` / `22.55M` / `19.40M`), so splitting into `4` chunks of `64` blocks brings peak transaction gas down to `6.29M` (`25.08M` total transaction gas across all `4` chunks, only `+0.7%` over a single uncapped transaction, for `+0.8%` extra calldata).
- **Software P-256 fallback threshold (`<= 14` blocks per transaction):** Without `0x100`, each `OP_REPLACE` verifies three P-256 signatures in software (`~1.06M`–`1.07M` marginal execution gas per block). A single transaction fits `10` blocks (`11.50M`), whereas `15` blocks (`16.96M`) exceeds `16.77M`. Splitting at `14` blocks (`19` transactions for `255` rotations) keeps the peak transaction at `15.88M`, within the EIP-7825 cap.
