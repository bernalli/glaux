# Evidence and qualification status

This page tracks what is specified, what has been exercised in the local test bench, and which real-world demonstrations and measurements are still required before claiming production readiness.

> **Status:** glaux is an unaudited reference implementation. For release `v0.4.0`, `codehash.lock` marks its literals `canonical: false` for the local test bench only. The `chains` entries in `deploy/glaux-k1-testnet-candidate.json` (`canonical: false`) record the 2026-12-10 testnet candidate broadcast on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. Do not use the candidate to hold real funds. No network is qualified yet. See the [deployment record](#public-testnet-candidate-deployment-canonical-false) for the live checks and open qualification work.

## Evidence levels

| Level | Meaning |
|---|---|
| **Specified** | Defined in the normative [Specification](spec/README.md) (`v0.4.0`). |
| **Exercised in local test bench** | Compiled and tested in Foundry/Python with constructor pins that bind the deterministic NICK CREATE2 addresses of a testnet-qualification candidate (`deploy/glaux-k1-testnet-candidate.json`; `codehash.lock` records `canonical: false`; this is not a canonical deployment), subject to documented CI exclusions. |
| **Reproduced independently** | Demonstrated end to end from a clean environment by a separately implemented client or external comparison fixture with pinned commit and inputs. |
| **Qualified on real devices/networks** | Measured and verified on real commercial signing hardware, public networks, and bundlers under the release qualification criteria ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§9](spec/spec-part-03.md#9-device-compatibility)). |

## Verification matrix

Every acceptance item below states a core protocol or ownership claim, the test required to prove it, and its status at `v0.4.0`. Failed or partial configurations are recorded openly alongside passing ones.

| ID | Claim to establish | Required test protocol and preconditions | Status at `v0.4.0` |
|---|---|---|---|
| `E1` | Daily mobile convenience and real prompts | Enroll a device-bound P-256 key and a synchronized passkey; record actual OS prompts, confirmation counts, supported OS versions, and observed failure modes. | Open (unverified on real devices) |
| `E2` | Reversible dependency (`A+B` to `C+D` exit) | Create a 4-key account, spend with `A+B`, lose access to `A`, `B`, and the original app, recover with `C+D` in a separately written client, execute two sequential `REPLACE` transitions, and spend from the same address. | Independent local CLI prototype (`scripts/recovery/`, zero oracle imports) with EntryPoint v0.7 unwrapping and offline signature verification exercised on two local Anvil instances (`v0.3.0`: `73/73` unit tests and `1/1` live two-chain Anvil E2E pass); real-device and multi-testnet exit pending ([Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| `E3` | Future-network continuity | Retire initial keys after two valid rotations; initialize and operate an untouched eligible network (including receive-only deposits) using `BirthSegment` and signed history without retired private keys. | Local two-chain Anvil E2E test (including pre-creation receive-only deposit via `scripts/recovery/`) passes; multi-testnet demo pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3)) |
| `E4` | Recovery without app backup (known vs unknown address) | For known-address recovery, delete app-local storage and keep the [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) and chain data. For unknown-address discovery, also withhold the descriptor, address and creation data, then measure the full-chain log scan and validate candidate clones. | Event-indexing decision closed in `v0.2.0`: the account emits indexed `Discover(slotHash)` once per birth seat and once per `REPLACE`/`ADD` installation ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). The local CLI prototype (`glaux.recovery-descriptor.v1`, descriptor recovery through an RPC proxy that simulates pruned `eth_getLogs`, and curve-key discovery by `[DISCOVER_TOPIC, slotHash]`) enforces the authenticated client procedure of [Specification §7.9](spec/spec-part-03.md#79-recovery): exact clone runtime, `ANCHORED` set and `MODE_PQ` clear, and a reconstructed configuration holding the queried key in a current seat, all read at one pinned block. The live two-chain Anvil E2E (`E2`/`E3`/`E4`, `1/1` pass) includes a contract that emits forged `Discover` logs and is rejected. Live public-network scan measurements and pruned-RPC historical mainnet probes remain pending ([Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| `E5` | Credential and RP ID portability | Test platform passkeys and roaming FIDO2 keys (via CTAP with the original RP ID) after removing the original app and domain; publish passing and failing authenticator profiles separately. | Open (unverified on real authenticators; [Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| `E6` | Immediate vs deferred delivery | Test immediate delivery and delayed catch-up of classical blocks (`config`, `updateAndSpend`) and reserve certificates (`pqCert`, or leading `MIGRA` certificates) across multiple networks, including interrupted delivery and resume; verify exact per-network cutoff of old keys. | Contract behavior tested locally; multi-testnet delivery pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3)) |
| `E7` | Submitter and RPC independence | Execute native and recovery transactions through alternative RPC endpoints and submitters (no project backend), including native batch gas reimbursement and token-only recovery funding. | Contract path tested locally; live endpoint tests pending ([Issue #4](https://github.com/glaux-eth/glaux/issues/4)) |
| `E8` | Honest comparative fixtures | Run the identical birth, two-rotation, key-retirement, and untouched-network recovery scenario on pinned configurations of glaux, Sequence v3, standard Safe, and Coinbase Smart Wallet; publish setups, services required, costs, and equivalent or negative results. | Local two-chain Anvil fixtures (`scripts/e8/`, out-of-tree pinned builds) reproduced across Glaux `v0.1.1`, Sequence v3 (`e20df65d`), Safe `v1.5.0`, and Coinbase Smart Wallet `v1.1.0` for 3-key sequential retirement and 4-key simultaneous `A+B` loss in [`e8-comparative-fixtures.md`](e8-comparative-fixtures.md). Closed in `v0.2.0` for the ERC-4337/ERC-1271 gap tracked under [Issue #14](https://github.com/glaux-eth/glaux/issues/14): after MIGRA (`MODE_PQ`), ERC-4337 validation/execution and ERC-1271 forward to the admissible post-quantum module (`ModePqForward4337And1271` passes). Comparative fixture figures are from `v0.1.1` bytecode and are not re-measured on `v0.2.0` through `v0.4.0` (the `v0.4.0` harness deploys the pinned NICK CREATE2 DAG); public multi-testnet runs, rollup L1 data fees, non-`secp256k1` comparators, and external Safe fork cells remain pending |
| `E9` | Long-history replay cost curve | Measure calldata size, gas, rollup L1 data fees, and transaction splitting for `1`, `10`, `50`, `100`, and `255` rotations on an untouched copy (both with `0x100` and `P256SoftVerifier`), plus recovery without archive nodes. | Local Foundry calldata, execution-gas, EIP-7623 floor, and multi-tx split curves (`k` = `1`–`255`) measured on Prague (`P256SoftVerifier`) and Osaka (`0x100`) on an already-anchored clone in [`replay-cost-curve.md`](replay-cost-curve.md); birth cost on an untouched copy (`BirthSegment`), live rollup L1 data fees, and public-network archive-free recovery remain open ([Issue #8](https://github.com/glaux-eth/glaux/issues/8)) |
| `E10` | Per-network `MIGRA` and post-quantum continuity | On a reserve with two or more tested SLH-DSA signers, deliver `MIGRA` on one copy while leaving another classical, verify classical rejection (`ecrecover`/`0x100`/ERC-4337/ERC-1271) on the migrated copy, and execute `pqSpend`. | Tested in local test bench; real signer and multi-testnet qualification pending ([Issue #7](https://github.com/glaux-eth/glaux/issues/7)) |
| `E11` | External assurance and pre-mainnet gates | Resolve excluded mutation coverage (`132` `PqbProps` / `3,262` cases), correlated-key quorum assurance, red-team review, independent external security audit, and the post-audit canonical ceremony (canonical salts, literals, and addresses). | Open pre-mainnet work. The `132` `PqbProps` (`3,262` VS-9 mutation cases) address-collision blocker is resolved locally against the testnet-candidate pins: all `136` `PqbProps` tests pass locally once the untracked PQB corpus is generated, while CI still excludes `PqbPropsTest` ([CI scope](#current-ci-scope-and-exclusions)). Correlated-key quorum assurance, red-team review, the external security audit, and the post-audit canonical ceremony remain open ([Issue #6](https://github.com/glaux-eth/glaux/issues/6)) |
| `E12` | Unassisted user recovery drill | Observe independent users completing setup, backup export, and recovery drills without developer help; measure completion, errors, and abandonment. | Open |

## Release `v0.4.0` local measurements

Provenance for every figure in this section: Foundry `1.7.1`; `solc 0.8.28+commit.7893614a` with the legacy pipeline (`via_ir = false`) for account contracts and `solc 0.8.21` for `P256Verifier`; `foundry.toml` (Prague) and `foundry.osaka.toml` (Osaka), with `isolate = true` in the Osaka profile; `src/` bytecode locked in `codehash.lock` (`canonical: false`). These are local test-bench results on the `v0.4.0` tree with constructor pins bound to the deterministic NICK CREATE2 addresses of the testnet-qualification candidate (`canonical: false`), not results from a canonical deployment or a public network. Compared to `v0.3.0`, `GlauxAccount` increases by `510 B` to `20,876 B` runtime (`21,458 B` unlinked initcode), `GlauxEntry` unlinked initcode increases by `63 B` to `5,773 B` (`5,428 B` runtime unchanged), and `GlauxChecks` initcode is `18,428 B` (`+25 B` vs the `v0.3.0` tag to embed `SLH_VERIFIER_HASH`; runtime `18,121 B` unchanged) (see [contract sizes](#contract-sizes-n28)). Items that need physical devices, external RPC history, or external forks stay `pending` until measured; no figure below is extrapolated.

| ID | Item | Live result at `v0.4.0` | Status |
|---|---|---|---|
| `N12` | SLH-DSA ACVP vectors, post-quantum acceptance suites, and `ReplayInitReserveSlhNegatives` | All active suites pass | Passed (local) |
| `N13` | Signing on physical devices (Ledger, platform and roaming passkeys) | Not measured | `pending` (hardware required) |
| `N14` | `0x100` P-256 precompile probe (`Precompile100Probe.t.sol`), including the negative `PV_H ^ 1` probe | `5/5` pass on Prague (`native=0`, software `P256Verifier` pinned by `P256_SOFT_HASH`) and `5/5` pass on Osaka (`native=1`) | Passed (local) |
| `N15` | Signed-call gas overhead (`SignedCallGas.t.sol`, `CALL_OVERHEAD = 39_456`) | `4/4` pass on Prague and on Osaka (`isolate = true`) | Passed (local) |
| `N16`, `N19`, `N21`, `N26`, `N27` (local) | Post-MIGRA ERC-4337/ERC-1271 forwarding (`ModePqForward4337And1271`), `GlauxErc6492E2E`, `BundlerValidationMatrix`, `Safe2of3Comparator`, `PreAuditSecurityAssurance`, `MemoryLinearityGate`, `SrcBranchCoverage`; `scripts/recovery/tests`, `scripts/bundler/tests`, `scripts/testnet/tests` | All listed suites pass (`3,529/3,529` Prague default + `2/2` `-vvv` return-guard; `3,454/3,454` Osaka default + `2/2` `-vvv` return-guard; recovery tooling unit tests and `1/1` live two-chain Anvil E2E pass); `100%` (`307/307`) LCOV Solidity branch coverage (outside inline `assembly` blocks) across all `11` executable `src/` files on Prague (`3,472/3,472` coverage tests) | Passed (local) |
| `N21` (external) | Historical mainnet probes through pruned public RPC endpoints | Not measured | `pending` (external RPC required) |
| `N27` (external) | Safe comparator cells on an external fork | Not measured | `pending` (external fork required) |
| `N28` | Contract sizes against EIP-170 and EIP-3860 | Identical on Prague and Osaka (`profile_bytecode_identity.py`: `OK 11 contracts`); strict Osaka `GlauxSize.t.sol` `18/18` pass without `--code-size-limit` (table below) | Passed (local) |
| `2^24` grid | Full `45`-cell `(k, q)` EIP-7825 gas-cap grid, `SEL_PQ_CERT`, `INIT_RESERVE`, and worst-case WebAuthn creation (`test/migra/MigraCapGrid2p24.t.sol`, Osaka) | `9/9` pass; every cell with `2 + 2k + q <= 16` SLH-DSA verifications fits a `2^24` gas limit and every cell with `>= 17` fails under it ([Specification §4.3](spec/spec-part-01.md#43-continuous-integration-measurements)) | Passed (local) |

### Contract sizes (`N28`)

| Contract | Runtime | Margin below EIP-170 (`24,576 B`) | Initcode before constructor arguments | Candidate margin below EIP-3860 (`49,152 B`, arguments included) |
|---|---:|---:|---:|---:|
| `GlauxAccount` | `20,876 B` | `3,700 B` | `21,458 B` | `27,598 B` |
| `GlauxChecks` | `18,121 B` | `6,455 B` | `18,428 B` | `30,660 B` |
| `GlauxCold` | `15,276 B` | `9,300 B` | `15,596 B` | `33,492 B` |
| `GlauxEntry` | `5,428 B` | `19,148 B` | `5,773 B` | `43,347 B` |
| `GlauxSlhVerifier` | `2,058 B` | `22,518 B` | `2,086 B` | `47,066 B` |
| `P256Verifier` | `3,470 B` | `21,106 B` | `3,497 B` | `45,655 B` |

`GlauxAccount` runtime is also `1,652 B` below `22,528 B` (EIP-170 minus `2,048 B`). Compared to `v0.3.0`, `GlauxAccount` runtime grows by `510 B` (`20,366 B` -> `20,876 B`; unlinked initcode `20,948 B` -> `21,458 B`) and `GlauxEntry` unlinked initcode grows by `63 B` (`5,710 B` -> `5,773 B`; runtime `5,428 B` unchanged), while `GlauxChecks` initcode is `18,428 B` (`+25 B` vs the `v0.3.0` tag `18,403 B` to embed the `SLH_VERIFIER_HASH` constructor pin; runtime `18,121 B` unchanged).

Testnet-candidate constructor pins (`canonical: false`): `COLD_HASH = 0xe0ebef9d923004d78916b34db712c86f331fd6ba08d011dd73beb104024ba36d`, `CHECKS_HASH = 0x429d0a301bce2e1fb56a79a0f4e7f4f43694ba066136867cae52eaba40bf806b`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`. Canonical deployment literals do not exist yet.

The pins bind the deterministic NICK CREATE2 addresses recorded in `deploy/glaux-k1-testnet-candidate.json` (`canonical: false`), with `NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C` and `SALT_X = keccak256("glaux/deploy/v1/" || X)` for each role `X`. The three Sepolia entries record the same `GlauxAccount.initHash()` and the candidate addresses below. These addresses are for testing only.

| Role | Contract | Testnet-candidate address |
|---|---|---|
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4` |
| `R` | `GlauxCold` | `0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997` |
| `I` | `GlauxAccount` | `0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689` |
| `E` | `GlauxEntry` | `0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6` |

### Public testnet-candidate deployment (`canonical: false`)

On 2026-12-08 an **earlier pre-`v0.4.0` testnet-candidate** six-node DAG (`F..E`, with `I = 0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` and `E = 0x8075ec877039BA54ae3931C98c6f2014E0E18edE`) was broadcast deterministically through `NICK` on three public testnets and verified on-chain. Its `F`, `V`, `C`, and `R` nodes are the ones of the current candidate (same addresses, so same initcode); only `I` and `E` differ, since the `GlauxAccount` of that DAG predates the `v0.4.0` changes (`20,366 B` runtime). It is not the `v0.3.0` tag build either: its `GlauxChecks` at `C` already embeds `SLH_VERIFIER_HASH` (`18,428 B` initcode, against `18,403 B` at the `v0.3.0` tag). The two candidates compare as follows:

| | Earlier pre-`v0.4.0` DAG (`2026-12-08`) | `v0.4.0` candidate (`2026-12-10`) |
|---|---|---|
| `F`, `V`, `C`, `R` | addresses in the table above | addresses in the table above |
| `I` (`GlauxAccount`) | `0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` (`20,366 B`) | `0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689` (`20,876 B`) |
| `E` (`GlauxEntry`) | `0x8075ec877039BA54ae3931C98c6f2014E0E18edE` | `0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6` |
| `GlauxAccount.initHash()` | `0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9` | `0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952` |
| Broadcast | Arbitrum Sepolia, Base Sepolia, Ethereum Sepolia | Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia |

#### Current candidate receipts and checks (2026-12-10)

The [deployment manifest](../deploy/glaux-k1-testnet-candidate.json) records the six transactions that completed the `v0.4.0` DAG on the three testnets. Each network reused its `F`, `V`, `C`, and `R` deployments from 2026-12-08.

| Network (chain ID) | Role | Block | Gas used | Transaction hash |
|---|---|---:|---:|---|
| Arbitrum Sepolia (`421614`) | `I` | `336555367` | 4,559,121 | `0xc56acd4610aae4eb359e1e6e3a3c1727fc29d4459e01b1fa75cdedfb117bab30` |
| Arbitrum Sepolia (`421614`) | `Entry` | `336555380` | 1,230,381 | `0xa30ab8c4693096c6bae77a771f67b208029d852f4c526f72eb3fb31decdb1f33` |
| Base Sepolia (`84532`) | `I` | `69874641` | 4,559,121 | `0x4f17e629614afbf1f26a862e64ad74ddf025e5a63a5c1533cdb2ddcd85706a2a` |
| Base Sepolia (`84532`) | `Entry` | `69874649` | 1,230,381 | `0x520131b743aa9679e79450d5f146fd5e9c478c69e55945303c7f0b73bbfe5e9c` |
| Ethereum Sepolia (`11155111`) | `I` | `12308255` | 32,486,919 | `0xd0e1b31c3766e0421f096f279607ee30e330d1e1da663d69a4d32d21c4433e03` |
| Ethereum Sepolia (`11155111`) | `Entry` | `12308277` | 8,608,641 | `0x6a0937dcc518d0e45350e45b41835cd207b0eb7dbe35d128e19f811b0ade7d04` |

On 2026-12-10, the manifest check reported `6/6` DAG nodes `deployed` on each network. Each live `GlauxAccount.initHash()` matched `0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952`. Both `call_overhead` and `p256_precompile` passed on all three networks.

This read-only command verifies all six deployed DAG nodes and `GlauxAccount.initHash()` against the live networks without sending transactions.

```sh
python3 -m scripts.testnet.qualify_network --networks arbitrum-sepolia,base-sepolia,ethereum-sepolia --manifest deploy/glaux-k1-testnet-candidate.json
```

With live RPCs, the [SDK multi-testnet demo](../sdk/examples/multi-testnet-demo.ts) matched `18/18` runtime code hashes. Its read-only ERC-6492 counterfactual signature probe returned `valid` on `3/3` networks using the deployed `GlauxEntry` address, live chain data, and local signature verification. The SDK adapter reported `supported` for EIP-5792 `wallet_getCapabilities` on `3/3` networks.

The candidate is unaudited, `canonical: false`, and for testing only. Do not use it to hold real funds. No network is declared qualified. Per-network qualification (`E2`–`E10`), live ERC-4337 bundler acceptance, real-device tests, and an external security audit remain open.

#### Earlier candidate measurements (2026-12-08)

The following costs and probes apply to the earlier six-node DAG.

- **Arbitrum Sepolia (`421614`):** blocks `336075610..336075669`; `14,302,904` gas total across `F..E` (`GlauxAccount` `4,449,459` gas); `0.000286 ETH` total cost.
- **Base Sepolia (`84532`):** blocks `69138390..69138427`; `14,302,904` gas total across `F..E` (`GlauxAccount` `4,449,459` gas); `0.000086 ETH` total cost.
- **Ethereum Sepolia (`11155111`):** blocks `12296720..12296725`; `101,339,730` gas total across `F..E` (`GlauxAccount` `31,698,861` gas and `GlauxChecks` `28,238,190` gas under the live Sepolia code-deposit gas repricing); `0.000038 ETH` total cost.

On all three networks for that earlier pre-`v0.4.0` DAG, the six deployed addresses (`F` `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3`, `V` `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`, `C` `0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4`, `R` `0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997`, `I` `0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7`, `E` `0x8075ec877039BA54ae3931C98c6f2014E0E18edE`), the six runtime byte lengths (`F` `3,470 B`, `V` `2,058 B`, `C` `18,121 B`, `R` `15,276 B`, `I` `20,366 B`, `E` `5,428 B`), the six `runtime_codehash` values, and `GlauxAccount.initHash()` (`0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9`) matched byte-for-byte.

Read-only ERC-6492 counterfactual `eth_call` probes against the earlier pre-`v0.4.0` DAG's `GlauxEntry` (`0x8075ec877039BA54ae3931C98c6f2014E0E18edE`) and `GlauxAccount` (`0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7`) on all three networks (`Arbitrum Sepolia` head `336079979`, `Base Sepolia` head `69144394`, `Ethereum Sepolia` head `12296803`) passed 12/12 across all four classical key types (`P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, `SECP256K1_EIP712`: valid signature `0x01`, 1-bit-flipped digest `0x00`, and post-probe `eth_getCode == 0x`); external third-party public-network ERC-6492 verifiers remain unverified.

## Current CI scope and exclusions

The current [CI workflow](../.github/workflows/ci.yml) verifies reproducible `src/` bytecode (`codehash_lock.py`, identical across Prague and Osaka), runs the Python oracle and tool tests across four shards, checks documentation separately, and runs the offline Foundry test suite with explicit exclusions documented in [`test/pq/README.md`](../test/pq/README.md#expected-failures):

- **Excluded Solidity tests:** `543` test methods on Prague and `618` on Osaka, including `132` `PqbProps` negative mutation tests (`3,262` VS-9 cases), `13` `-vvv` trace tests (the `2` return-guard tests pass separately at `-vvv`), `CorpusReplayTest` and `2` `PqaWorldsTest` cases listed in [`test/tools/glaux_expected_reds.txt`](../test/tools/glaux_expected_reds.txt) (`65` closed keys), and the Solidity-to-oracle parity writer (`ParityRead` runs in full). The former `PqbProps` fixture-address collision on `0xa005`/`0xa006` is resolved now that `GlauxChecks` and `GlauxCold` sit at their deterministic NICK CREATE2 testnet-candidate addresses: locally, `PqbProps` runs `136/136` tests and all `3,262` VS-9 cases once the untracked PQB corpus is generated, while CI still excludes `PqbPropsTest` because the 7,585-file PQB corpus is untracked.
- **Live Anvil recovery and comparative tests:** CI runs `scripts/recovery/tests/test_e2e_anvil.py` (`E2`–`E4` prototype evidence) live in the Solidity job after the full build, with `GLAUX_OUT_DIR=out`. In that run a missing `anvil` binary or missing artifacts fail the test instead of skipping it ([build instructions](../BUILDING.md#run-the-live-anvil-recovery-test)). The same file skips in the Python job, which has neither `anvil` nor compiled artifacts. The live test cases in `scripts/e8/tests/` (`E8` comparative fixtures) skip in CI because they also need out-of-tree upstream clones. The offline `scripts/e8/tests/` unit tests run in CI, and the live `E8` suite runs locally when `GLAUX_OUT_DIR` and `E8_UPSTREAM_DIR` are provided.
- **Leak scan coverage:** CI runs `gitleaks` and `tree_scan.py` on test fixtures; `check_docs_consistency.py` checks root and `docs/` Markdown files for stale status banners, broken links/anchors, unlinked specification references, factual regressions, and forbidden internal tokens.

## Open empirical and architectural questions

Several design questions remain open until measured under `E1`–`E12` or decided prior to canonical deployment:

- **Unknown-address discovery cost (`E4`).** The indexing decision is settled in `v0.2.0`: `Configured`, `KeyChanged`, and `PqChanged` stay unindexed, and a separate `Discover(bytes32 indexed slotHash)` log lets a client holding one curve key filter `eth_getLogs` by `[DISCOVER_TOPIC, slotHash]` ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). Because any contract can emit that topic, every log emitter stays an untrusted candidate until the pinned-block checks of [Specification §7.9](spec/spec-part-03.md#79-recovery) pass. The cost and completeness of that scan on public networks with pruned log history, and when to fall back to the non-secret [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor), remain unmeasured.
- **Sequence v3 equivalence (`E8`).** Local two-chain fixtures ([`e8-comparative-fixtures.md`](e8-comparative-fixtures.md)) confirm that Sequence v3 with local off-chain state (no Key Machine) recovers both untouched-network scenarios at lower Chain B gas (`274,064` vs `410,997` for 3-key; `277,055` vs `439,100` for 4-key) and smaller calldata (`776 B` / `840 B` vs `1,668 B` / `1,881 B`) while requiring `307 B` / `349 B` of locally archived `noChainId` `ConfigUpdate` links in the tested flow, where Chain A rotates with chain-bound `updateImageHash` transactions and `ImageHashUpdated` emits 32-byte hashes only (a Chain A flow that embeds those links in a chained signature would publish them in Chain A calldata, so the archive requirement is flow-dependent). Whether glaux's Chain A public reconstructibility (`0 B` mandatory private archive, given the account address or a full-chain `topic0` scan and an RPC endpoint serving Chain A logs and transaction input), single-tx `GlauxEntry` atomicity, fixed equal-weight `2-of-3`/`2-of-4` core, and dormant SLH-DSA-SHA2-128s post-quantum reserve justify a separate stack in deployment remains an open architectural evaluation ([comparison](comparison.md)).
- **Long-history compaction and archive dependency (`E9`).** Without a trusted checkpoint, an untouched network copy must replay every historical classical block in `updateNonce` order; local Foundry curves measured on an already-anchored clone ([`replay-cost-curve.md`](replay-cost-curve.md)) show that `k = 100` fits EIP-7825 (`16.77M`) on `0x100` while `k = 255` requires multi-transaction chunking (`4` txs at chunk `64` on `0x100`; `19` txs at chunk `14` on `P256SoftVerifier`). Birth cost on an untouched copy, live rollup L1 data fees, and archive-free public recovery remain open.
- **Consumer hardware for SLH-DSA and correlated reserve placement (`E10`).** Until consumer hardware wallets hold FIPS 205 SLH-DSA keys, reserve custody on paper or isolated software reintroduces secret backup trade-offs, and placing reserve keys alongside daily phone/cloud credentials correlates their loss ([post-quantum design](post-quantum.md)).
