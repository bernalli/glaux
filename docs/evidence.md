# Evidence and qualification status

This page tracks what is specified, what has been exercised in the local test bench, and which real-world demonstrations and measurements are still required before claiming production readiness.

> **Status:** glaux is an unaudited reference implementation. Release `v0.1.1` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind local test-world addresses; `codehash.lock` records `canonical: false`); do not use it to hold real funds. A green CI check on the local test bench is not proof of real-device compatibility, independent recovery, or mainnet security.

## Evidence levels

| Level | Meaning |
|---|---|
| **Specified** | Defined in the normative [Specification](spec/README.md) (`v0.1.x`). |
| **Exercised in local test bench** | Compiled and tested in Foundry/Python on local test-world addresses (`COLD_HASH`/`CHECKS_HASH`), subject to documented CI exclusions. |
| **Reproduced independently** | Demonstrated end to end from a clean environment by a separately implemented client or external comparison fixture with pinned commit and inputs. |
| **Qualified on real devices/networks** | Measured and verified on real commercial signing hardware, public networks, and bundlers under `v0.1.x` release criteria ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§9](spec/spec-part-03.md#9-device-compatibility)). |

## Verification matrix

Every acceptance item below states a core protocol or ownership claim, the test required to prove it, and its status at `v0.1.1`. Failed or partial configurations will be recorded openly alongside passing ones.

| ID | Claim to establish | Required test protocol and preconditions | Status at `v0.1.1` |
|---|---|---|---|
| `E1` | Daily mobile convenience and real prompts | Enroll a device-bound P-256 key and a synchronized passkey; record actual OS prompts, confirmation counts, supported OS versions, and observed failure modes. | Open (unverified on real devices) |
| `E2` | Reversible dependency (`A+B` to `C+D` exit) | Create a 4-key account, spend with `A+B`, lose access to `A`, `B`, and the original app, recover with `C+D` in a separately written client, execute two sequential `REPLACE` transitions, and spend from the same address. | Local multi-world fixtures only; independent-client exit pending ([Issue #5](https://github.com/bernalli/glaux/issues/5)) |
| `E3` | Future-network continuity | Retire initial keys after two valid rotations; initialize and operate an untouched eligible network (including receive-only deposits) using `BirthSegment` and signed history without retired private keys. | Local multi-world fixtures only; multi-testnet demo pending ([Issue #3](https://github.com/bernalli/glaux/issues/3)) |
| `E4` | Recovery without app backup (known vs unknown address) | For known-address recovery, delete app-local storage and keep the [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) and chain data. For unknown-address discovery, also withhold the descriptor, address and creation data, then measure the full-chain log scan and validate candidate clones. | Specified ([Specification §7.9](spec/spec-part-03.md#79-recovery)); unverified end to end ([Issue #5](https://github.com/bernalli/glaux/issues/5)) |
| `E5` | Credential and RP ID portability | Test platform passkeys and roaming FIDO2 keys (via CTAP with the original RP ID) after removing the original app and domain; publish passing and failing authenticator profiles separately. | Open (unverified on real authenticators; [Issue #5](https://github.com/bernalli/glaux/issues/5)) |
| `E6` | Immediate vs deferred delivery | Test immediate delivery and delayed catch-up of classical blocks (`config`, `updateAndSpend`) and reserve certificates (`pqCert`, or leading `MIGRA` certificates) across multiple networks, including interrupted delivery and resume; verify exact per-network cutoff of old keys. | Contract behavior tested locally; multi-testnet delivery pending ([Issue #3](https://github.com/bernalli/glaux/issues/3)) |
| `E7` | Submitter and RPC independence | Execute native and recovery transactions through alternative RPC endpoints and submitters (no project backend), including native batch gas reimbursement and token-only recovery funding. | Contract path tested locally; live endpoint tests pending ([Issue #4](https://github.com/bernalli/glaux/issues/4)) |
| `E8` | Honest comparative fixtures | Run the identical birth, two-rotation, key-retirement, and untouched-network recovery scenario on pinned configurations of glaux, Sequence v3, standard Safe, and Coinbase Smart Wallet; publish setups, services required, costs, and equivalent or negative results. | Pending reproducible fixtures |
| `E9` | Long-history replay cost curve | Measure calldata size, gas, rollup L1 data fees, and transaction splitting for `1`, `10`, `50`, `100`, and `255` rotations on an untouched copy (both with `0x100` and `P256SoftVerifier`), plus recovery without archive nodes. | Local Foundry calldata, execution-gas, EIP-7623 floor, and multi-tx split curves (`k` = `1`–`255`) measured on Prague (`P256SoftVerifier`) and Osaka (`0x100`) on an already-anchored clone in [`replay-cost-curve.md`](replay-cost-curve.md); birth cost on an untouched copy (`BirthSegment`), live rollup L1 data fees, and public-network archive-free recovery remain open ([Issue #8](https://github.com/bernalli/glaux/issues/8)) |
| `E10` | Per-network `MIGRA` and post-quantum continuity | On a reserve with two or more tested SLH-DSA signers, deliver `MIGRA` on one copy while leaving another classical, verify classical rejection (`ecrecover`/`0x100`/ERC-4337/ERC-1271) on the migrated copy, and execute `pqSpend`. | Tested in local test bench; real signer and multi-testnet qualification pending ([Issue #7](https://github.com/bernalli/glaux/issues/7)) |
| `E11` | External assurance and pre-mainnet gates | Resolve excluded mutation coverage (`132` `PqbProps` / `3,262` cases), correlated-key quorum assurance, red-team review, canonical deployment literals, and independent external security audit. | Open pre-mainnet work ([Issue #6](https://github.com/bernalli/glaux/issues/6)) |
| `E12` | Unassisted user recovery drill | Observe independent users completing setup, backup export, and recovery drills without developer help; measure completion, errors, and abandonment. | Open |

## Current CI scope and exclusions

The current [CI workflow](../.github/workflows/ci.yml) verifies reproducible `src/` bytecode (`codehash_lock.py`, identical across Prague and Osaka), runs the Python oracle and tool tests across four shards, checks documentation separately, and runs the offline Foundry test suite with explicit exclusions documented in [`test/pq/README.md`](../test/pq/README.md#expected-failures):

- **Excluded Solidity tests:** `543` test methods on Prague and `618` on Osaka, including `132` `PqbProps` negative mutation tests (`3,262` VS-9 cases blocked by a local fixture-address collision tied to test-world `COLD_HASH`/`CHECKS_HASH` literals), `13` `-vvv` trace tests, and the Solidity-to-oracle parity writer (`ParityRead` runs in full).
- **Leak scan coverage:** CI runs `gitleaks` and `tree_scan.py` on test fixtures; `check_docs_consistency.py` checks root and `docs/` Markdown files for stale status banners, broken links/anchors, unlinked specification references, factual regressions, and forbidden internal tokens.

## Open empirical and architectural questions

Several design questions remain open until measured under `E1`–`E12` or decided prior to canonical deployment:

- **Unknown-address discovery vs event indexing (`E4`).** `Configured`, `KeyChanged`, and `PqChanged` currently carry no `indexed` fields ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). Whether to index a field before canonical deployment literals are locked or rely strictly on the non-secret [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) remains open.
- **Sequence v3 equivalence (`E8`).** Sequence v3 chained configuration signatures with local state storage cover much of the classical portability goal; reproducible comparison fixtures must establish whether glaux's fixed equal quorum, permissionless `publishConfig`, and dormant post-quantum reserve justify a separate contract stack in practice ([comparison](comparison.md)).
- **Long-history compaction and archive dependency (`E9`).** Without a trusted checkpoint, an untouched network copy must replay every historical classical block in `updateNonce` order; local Foundry curves measured on an already-anchored clone ([`replay-cost-curve.md`](replay-cost-curve.md)) show that `k = 100` fits EIP-7825 (`16.77M`) on `0x100` while `k = 255` requires multi-transaction chunking (`4` txs at chunk `64` on `0x100`; `19` txs at chunk `14` on `P256SoftVerifier`). Birth cost on an untouched copy, live rollup L1 data fees, and archive-free public recovery remain open.
- **Consumer hardware for SLH-DSA and correlated reserve placement (`E10`).** Until consumer hardware wallets hold FIPS 205 SLH-DSA keys, reserve custody on paper or isolated software reintroduces secret backup trade-offs, and placing reserve keys alongside daily phone/cloud credentials correlates their loss ([post-quantum design](post-quantum.md)).
