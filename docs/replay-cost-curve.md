# Long-history replay cost curve (`E9`)

This page records local Foundry measurements for replaying `1`, `10`, `50`, `100`, and `255` sequential classical `REPLACE` transitions followed by a final ETH spend (`glaux.updateAndSpend`) on a four-key glaux account, both with the `0x100` P-256 precompile (Osaka profile) and with the software P-256 fallback (Prague profile), together with multi-transaction catch-up splitting for `255` rotations ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [evidence](evidence.md)).

> **Status:** glaux is an unaudited reference implementation. Release `v0.1.1` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind local test-world addresses; `codehash.lock` records `canonical: false`); do not use it to hold real funds. These numbers come from local Foundry execution and do not include live rollup L1 data fees or public-network inclusion tests.

## Measurement setup and accounting boundary

All figures below were produced by [`test/E9ReplayCurve.t.sol`](../test/E9ReplayCurve.t.sol) against the locked `v0.1.1` contract bytecode (`src/` and `codehash.lock` unchanged):

- **Prague profile (`P256SoftVerifier` fallback, `isolate = false`):** `forge test --offline --match-path test/E9ReplayCurve.t.sol -vv`
- **Osaka profile (`0x100` P-256 precompile active, `isolate = true`):** `FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --out out-osaka --cache-path cache/osaka --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`

Each scenario creates a four-key clone through the deterministic deployment proxy and injects its `ANCHORED` state word and post-quantum root directly into storage (Foundry `vm.store`), pre-funds both the clone and the recipient (`1 ETH` each, avoiding one-off empty-account creation gas on the transfer), builds `k` sequential `OP_REPLACE` blocks (alternating slots `2` and `3`, signed by slots `0` and `1`), and appends a `1 wei` ETH spend, all delivered as one `glaux.updateAndSpend` call (or one call per chunk in section 4).

- **Already-anchored clone, creation excluded:** every figure measures `updateAndSpend` on a clone that is already anchored. Creating and initializing the account on an untouched network copy (atomic creation with `BirthSegment`, [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)) is a separate cost that is not included anywhere on this page.
- **Execution gas (`Exec Gas`):** gas consumed by the top-level call `liveAcct.addr.call(payload)`, excluding the transaction intrinsic cost (`21,000 + 4 * zeros + 16 * nonzeros`). On Prague (`isolate = false`) this is the `gasleft()` difference across the call. On Osaka (`isolate = true`) Foundry runs the call as its own transaction and charges the caller the full transaction gas, intrinsic cost included; the test detects isolation with a probe call to an empty account and subtracts the intrinsic cost. The small remaining Osaka/Prague difference for `secp256k1` (`+9,300` gas at `k = 1`, `+16,800` at larger `k`) is consistent with cold EIP-2929 account and storage accesses in each isolated transaction.
- **Total transaction gas (`Total Tx Gas`):** on Osaka, the gas of the isolated transaction as measured; on Prague, the estimate `Exec Gas + 21,000 + 4 * zeros + 16 * nonzeros`. Both are raised to the EIP-7623 floor `21,000 + 10 * zeros + 40 * nonzeros` when it is higher (it is not for any payload here).
- **Single-transaction cap check (`Osaka Fits 16.77M?`):** Osaka total transaction gas compared against the EIP-7825 per-transaction gas cap (`16,777,216`).
- **Not measured here (open under `E9`):** live rollup L1 data fees (blob/calldata pricing on Optimism, Base, Arbitrum) and recovery against pruned public-network RPC nodes without archive history.

## 1. Mixed passkey and hardware P-256 (`P256_RAW` + `P256_WEBAUTHN`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 1,125 | 37 / 1,088 | 64,890 | 165,791 | 204,347 | Yes | 1,790,217 | 1,828,773 |
| 10 | 7,029 | 90 / 6,939 | 299,460 | 968,390 | 1,100,774 | Yes | 11,391,427 | 11,523,811 |
| 50 | 33,269 | 362 / 32,907 | 1,340,900 | 5,380,627 | 5,929,587 | Yes | 55,107,356 | 55,656,316 |
| 100 | 66,069 | 798 / 65,271 | 2,639,820 | 13,018,830 | 14,087,358 | Yes | 111,753,529 | 112,822,057 |
| 255 | 167,749 | 1,761 / 165,988 | 6,678,130 | 50,614,387 | 53,298,239 | No | 301,547,115 | 304,230,967 |

## 2. Raw P-256 (`P256_RAW` across all four slots)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 977 | 26 / 951 | 59,300 | 148,813 | 185,133 | Yes | 1,779,550 | 1,815,870 |
| 10 | 6,215 | 40 / 6,175 | 268,400 | 875,090 | 995,050 | Yes | 11,313,789 | 11,433,749 |
| 50 | 29,495 | 167 / 29,328 | 1,195,790 | 4,910,660 | 5,401,576 | Yes | 54,568,827 | 55,059,743 |
| 100 | 58,595 | 207 / 58,388 | 2,358,590 | 11,953,074 | 12,909,110 | Yes | 110,598,058 | 111,554,094 |
| 255 | 148,805 | 719 / 148,086 | 5,951,630 | 46,986,344 | 49,379,596 | No | 297,878,065 | 300,271,317 |

## 3. Baseline `secp256k1` (`SECP256K1_RAW` + `SECP256K1_EIP712`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka Exec Gas | Osaka Total Tx Gas | Osaka Fits 16.77M? | Prague Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 757 | 25 / 732 | 50,530 | 132,121 | 164,933 | Yes | 122,821 | 155,633 |
| 10 | 4,807 | 38 / 4,769 | 212,140 | 762,562 | 860,018 | Yes | 745,762 | 843,218 |
| 50 | 22,807 | 92 / 22,715 | 930,520 | 4,313,534 | 4,698,342 | Yes | 4,296,734 | 4,681,542 |
| 100 | 45,307 | 160 / 45,147 | 1,828,480 | 10,591,498 | 11,335,490 | Yes | 10,574,698 | 11,318,690 |
| 255 | 115,057 | 640 / 114,417 | 4,604,080 | 42,345,902 | 44,200,134 | No | 42,329,102 | 44,183,334 |

## 4. Multi-transaction chunking for `k = 255` (`P256_RAW` + `P256_WEBAUTHN`)

Intermediate catch-up transactions use `glaux.updateAndSpend` with an empty call batch (valid under [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format) and [§7.1](spec/spec-part-03.md#71-native-spending), incrementing the spend nonce by `1` per chunk), and the final chunk executes the `1 wei` ETH transfer.

| Chunk Size | Tx Count | Total Calldata (B) | Total EIP-7623 Floor | Osaka `0x100` Sum Exec Gas | Osaka Sum Tx Gas | Osaka Max Tx Gas | Prague `P256Soft` Sum Exec Gas | Prague Max Tx Gas Est |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 19 | 175,669 | 7,344,640 | 26,338,172 | 29,515,428 | 1,725,682 | 288,669,605 | 16,163,478 |
| 15 | 17 | 174,789 | 7,284,270 | 26,304,525 | 29,432,433 | 1,868,800 | 287,242,615 | 17,227,449 |
| 64 | 4 | 169,069 | 6,786,700 | 30,057,101 | 32,822,181 | 8,488,877 | 282,849,474 | 71,872,866 |

`Sum Exec Gas` excludes the intrinsic cost of every chunk transaction; `Sum Tx Gas` includes it once per transaction. `Osaka Max Tx Gas` is the heaviest single chunk transaction.

## Key observations

- **Single-transaction limit under EIP-7825 (`16,777,216` gas):** With `0x100` active (Osaka), up to `100` rotations replay in one transaction (`14.09M` for `P256_RAW + P256_WEBAUTHN`, `12.91M` for `P256_RAW`, `11.34M` for `secp256k1`). At `255` rotations, a single transaction exceeds both `16.77M` and `30M` gas even for `secp256k1` (`44.20M`). The cost per rotation rises with `k` (for `secp256k1` on Prague, about `74.6k` execution gas per rotation at `k = 10` and about `166k` at `k = 255`). This is consistent with memory growth in the cold runtime, which allocates fresh memory for every block, including a copy of up to `7,254` calldata bytes forwarded to the checks contract, so memory-expansion cost grows quadratically with `k`.
- **Chunking lowers total gas when `0x100` is active:** Replaying `255` WebAuthn + P-256 rotations in `17` transactions of `15` blocks uses `29.43M` total transaction gas, intrinsic cost included (`1.87M` peak per transaction), compared to `53.30M` for the same `255` rotations in one transaction that would exceed the cap (`44.8%` less gas; execution gas alone falls from `50.61M` to `26.30M`, `48.0%` less), for `4.2%` more calldata (`174.8 KB` vs `167.7 KB`). At `64` blocks per transaction, all `255` rotations land in `4` transactions (`8.49M` peak per transaction) with `38.4%` less total transaction gas (`32.82M`) and `0.8%` calldata overhead.
- **Software P-256 fallback threshold (`<= 14` blocks per transaction):** Without `0x100`, each `OP_REPLACE` verifies three P-256 signatures in software (on average `~1.09M`–`1.18M` gas per block across `k = 10`–`255`). A single transaction fits `10` blocks (`11.52M`), whereas `15` blocks (`17.23M`) exceeds `16.77M`. Splitting at `14` blocks (`19` transactions for `255` rotations) keeps the peak transaction at `16.16M`, within the EIP-7825 cap.
