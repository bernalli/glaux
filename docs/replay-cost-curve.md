# Long-history replay cost curve (`E9`)

This page records local Foundry measurements for replaying `1`, `10`, `50`, `100`, and `255` sequential classical `REPLACE` transitions followed by a final ETH spend (`glaux.updateAndSpend`) on a four-key glaux account, both with the `0x100` P-256 precompile (Osaka profile) and with the software P-256 fallback (Prague profile), together with multi-transaction catch-up splitting for `255` rotations ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [evidence](evidence.md)).

> **Status:** glaux is an unaudited reference implementation. Release `v0.1.1` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind local test-world addresses; `codehash.lock` records `canonical: false`); do not use it to hold real funds. These numbers come from local Foundry execution and do not include live rollup L1 data fees or public-network inclusion tests.

## Measurement setup and accounting boundary

All figures below were produced by [`test/E9ReplayCurve.t.sol`](../test/E9ReplayCurve.t.sol) against the locked `v0.1.1` contract bytecode (`src/` and `codehash.lock` unchanged):

- **Prague profile (`P256SoftVerifier` fallback, `isolate = false`):** `forge test --offline --match-path test/E9ReplayCurve.t.sol -vv`
- **Osaka profile (`0x100` P-256 precompile active, `isolate = true`):** `FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --code-size-limit 300000 --match-path test/E9ReplayCurve.t.sol -vv`

Each scenario anchors a four-key clone, pre-funds both the clone and the recipient (`1 ETH` each, avoiding one-off empty-account creation gas on `k = 1`), builds `k` sequential `OP_REPLACE` blocks (alternating slots `2` and `3`, signed by slots `0` and `1`), and appends a `1 wei` ETH spend.

- **Execution gas (`Exec Gas`):** `gasleft()` difference across `liveAcct.addr.call(payload)`. Because `foundry.osaka.toml` runs with `isolate = true`, each external call starts in an isolated transaction context (cold EIP-2929 accesses), whereas `foundry.toml` uses `isolate = false`. This explains why `secp256k1` execution gas is slightly higher on the Osaka profile than on Prague.
- **Total transaction gas estimate (`Total Tx Gas Est`):** `max(Exec Gas + 21,000 + 4 * zeros + 16 * nonzeros, EIP-7623 floor)`, where `EIP-7623 floor = 21,000 + 10 * zeros + 40 * nonzeros`.
- **Single-transaction cap check (`Fits 16.77M?`):** compared against the EIP-7825 per-transaction gas cap (`16,777,216`).
- **Not measured here (open under `E9`):** live rollup L1 data fees (blob/calldata pricing on Optimism, Base, Arbitrum) and recovery against pruned public-network RPC nodes without archive history.

## 1. Mixed passkey and hardware P-256 (`P256_RAW` + `P256_WEBAUTHN`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas Est | Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 1,125 | 37 / 1,088 | 64,890 | 204,347 | 242,903 | Yes | 1,790,217 | 1,828,773 |
| 10 | 7,029 | 90 / 6,939 | 299,460 | 1,100,773 | 1,233,157 | Yes | 11,391,425 | 11,523,809 |
| 50 | 33,269 | 362 / 32,907 | 1,340,900 | 5,929,571 | 6,478,531 | Yes | 55,107,340 | 55,656,300 |
| 100 | 66,069 | 798 / 65,271 | 2,639,820 | 14,087,310 | 15,155,838 | Yes | 111,753,481 | 112,822,009 |
| 255 | 167,749 | 1,761 / 165,988 | 6,678,130 | 53,298,075 | 55,981,927 | No | 301,546,951 | 304,230,803 |

## 2. Raw P-256 (`P256_RAW` across all four slots)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka `0x100` Exec Gas | Osaka Total Tx Gas Est | Fits 16.77M? | Prague `P256Soft` Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 977 | 26 / 951 | 59,300 | 185,133 | 221,453 | Yes | 1,779,550 | 1,815,870 |
| 10 | 6,215 | 40 / 6,175 | 268,400 | 995,048 | 1,115,008 | Yes | 11,313,789 | 11,433,749 |
| 50 | 29,495 | 167 / 29,328 | 1,195,790 | 5,401,561 | 5,892,477 | Yes | 54,568,812 | 55,059,728 |
| 100 | 58,595 | 207 / 58,388 | 2,358,590 | 12,909,067 | 13,865,103 | Yes | 110,598,015 | 111,554,051 |
| 255 | 148,805 | 719 / 148,086 | 5,951,630 | 49,379,451 | 51,772,703 | No | 297,877,920 | 300,271,172 |

## 3. Baseline `secp256k1` (`SECP256K1_RAW` + `SECP256K1_EIP712`)

| `k` | Calldata (B) | Zeros / Nonzeros | EIP-7623 Floor | Osaka Exec Gas | Osaka Total Tx Gas Est | Fits 16.77M? | Prague Exec Gas | Prague Total Tx Gas Est |
|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| 1 | 757 | 25 / 732 | 50,530 | 164,933 | 197,745 | Yes | 122,821 | 155,633 |
| 10 | 4,807 | 38 / 4,769 | 212,140 | 860,017 | 957,473 | Yes | 745,761 | 843,217 |
| 50 | 22,807 | 92 / 22,715 | 930,520 | 4,698,331 | 5,083,139 | Yes | 4,296,723 | 4,681,531 |
| 100 | 45,307 | 160 / 45,147 | 1,828,480 | 11,335,458 | 12,079,450 | Yes | 10,574,666 | 11,318,658 |
| 255 | 115,057 | 640 / 114,417 | 4,604,080 | 44,200,022 | 46,054,254 | No | 42,328,990 | 44,183,222 |

## 4. Multi-transaction chunking for `k = 255` (`P256_RAW` + `P256_WEBAUTHN`)

Intermediate catch-up transactions use `glaux.updateAndSpend` with an empty call batch (valid under [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format) and [§7.1](spec/spec-part-03.md#71-native-spending), incrementing the spend nonce by `1` per chunk), and the final chunk executes the `1 wei` ETH transfer.

| Chunk Size | Tx Count | Total Calldata (B) | Total EIP-7623 Floor | Osaka `0x100` Sum Exec Gas | Osaka Max Tx Gas Est | Prague `P256Soft` Sum Exec Gas | Prague Max Tx Gas Est |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 19 | 175,669 | 7,344,640 | 29,515,032 | 1,898,861 | 288,669,209 | 16,163,437 |
| 15 | 17 | 174,789 | 7,284,270 | 29,432,071 | 2,052,890 | 287,242,252 | 17,227,408 |
| 64 | 4 | 169,069 | 6,786,700 | 32,822,099 | 9,172,473 | 282,849,394 | 71,872,840 |

## Key observations

- **Single-transaction limit under EIP-7825 (`16,777,216` gas):** With `0x100` active (Osaka), up to `100` rotations replay in one transaction (`15.16M` for `P256_RAW + P256_WEBAUTHN`, `13.87M` for `P256_RAW`, `12.08M` for `secp256k1`). At `255` rotations, a single transaction exceeds both `16.77M` and `30M` gas even for `secp256k1` (`46.05M`), driven by quadratic EVM memory expansion across large calldata buffers.
- **Chunking lowers total execution gas when `0x100` is active:** Replaying `255` WebAuthn + P-256 rotations in `17` transactions of `15` blocks uses `29.43M` total execution gas (`2.05M` peak per transaction) compared to `53.30M` in a single hypothetical transaction (a `44.8%` execution-gas reduction) for `4.2%` more calldata (`174.8 KB` vs `167.7 KB`). At `64` blocks per transaction, all `255` rotations land in `4` transactions (`9.17M` peak per transaction) with `38.4%` less execution gas (`32.82M`) and `0.8%` calldata overhead.
- **Software P-256 fallback threshold (`<= 14` blocks per transaction):** Without `0x100`, each `OP_REPLACE` verifies three P-256 signatures in software (`~1.1M`–`1.14M` gas per block). A single transaction fits `10` blocks (`11.52M`), whereas `15` blocks (`17.23M`) exceeds `16.77M`. Splitting at `14` blocks (`19` transactions for `255` rotations) keeps the peak transaction at `16.16M`, within the EIP-7825 cap.
