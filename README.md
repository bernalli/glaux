# glaux

[![ci](https://github.com/bernalli/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/bernalli/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

glaux is a two-of-three multisig account for people who want to hold their own funds without a seed phrase. You choose keys for your own devices. Any two can sign a payment or replace a lost key. You keep the same account address on every eligible EVM network, without depending on a particular wallet app, device vendor, or project server (Specification §1.1, §1.2, §5.1–§5.3, §7.4).

You can prepare for a future change in how you sign. At creation, you can bind fingerprints of post-quantum keys to your address. With two usable keys in that reserve, you can later switch to post-quantum spending at the same address. Until the migration (MIGRA) reaches a network, classical signatures can still authorize spending there (Specification §5.3, §6.1–§6.4, §10.4). No proven quantum resistance is claimed.

Any wallet can integrate the account. Its name, *glaux* (γλαύξ), comes from the little owl on the Athenian silver tetradrachm.

## Status

**Unaudited reference implementation. Release `v0.1.0` targets test networks only. Do not use real funds.**

- **What `v0.1.0` contains:** the immutable core contracts (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), `GlauxEntry`, `P256SoftVerifier`, and `GlauxSlhVerifier`, providing network-independent deterministic deployment (no constructor reads the chain ID, Specification §5.1), two-of-three and two-of-four classical spending and key changes with per-slot vote binding, chain-agnostic lazy delivery, ERC-4337 (EntryPoint v0.7), ERC-1271, account creation with post-quantum fingerprints, post-quantum reserve certificates, MIGRA, and built-in post-quantum spending, together with the independent Python oracle, independent-client fixtures, and English specification ([docs/spec/](docs/spec/README.md)).
- **What is not in `v0.1.0`:** no canonical deployments and no qualified networks yet (account creation is planned on Ethereum, Base, and Arbitrum; the final set depends on deployment and support); no public client kit; no active code-update channel (specified in Specification §8.1 and off in `v0.1.0`); no qualified everyday post-quantum module; no bug bounty; and no verification yet of specific commercial device and wallet compatibility, runtime ERC-4337 bundler acceptance of P-256 validation through `0x100`, end-to-end ERC-6492 checks, or formal post-quantum proofs.
- **Next steps:** external security audit and a public demonstration on several test networks are planned, seeking funding (no dates). Open post-release items — including network qualification, client kit, fee reduction, and formal proofs — are tracked in [docs/milestones.md](docs/milestones.md#open-items-after-v010).

## Core properties

- **Two keys to sign, with room for a spare.** Any two distinct classical keys can spend or replace a classical key. If you want to keep access even if two devices are lost together, you can add a fourth key as a spare after creation. Keep it away from your everyday devices so the two surviving keys can replace the lost ones. The spare has the same authority as every other key. Adding it requires signatures from two current keys and an on-chain proof of possession from the incoming key. Removing it requires two current signatures and leaves three keys. There is no root key or waiting period (Specification §1.2, §5.2, §5.6, §7.4, §7.6).
- **Free choice of hardware across four closed classical key types.** Each slot holds one of four key types — raw P-256, WebAuthn P-256 (requiring user presence and user verification), raw secp256k1 (EIP-2098), or secp256k1 with a chain-agnostic EIP-712 envelope — in any combination, including all keys of one type (Specification §5.2). These cover device secure elements, passkeys, FIDO2 security keys, software keys, and software or hardware wallets, with P-256 verified through precompile `0x100` (EIP-7951 / RIP-7212) and a deterministic software fallback; compatibility of specific commercial devices and wallets is not yet verified, and no specification path adds a new classical key type to an existing account (Specification §5.2, §9).
- **One address and signed-once key changes across EVM networks.** Each account is a 52-byte EIP-1167 minimal proxy clone whose CREATE2 address derives from the creation configuration commitment with a zero creation salt, independent of who sends or pays for creation and recomputable from public key data alone (Specification §5.1, §5.3, §5.8). Classical key changes carry no chain ID and no expiry: signed once, they apply in strict counter order via lazy delivery inside the next spend on any network, including networks reached later; old keys remain valid on a lagging network until undelivered changes arrive there (Specification §5.7, §7.4).
- **No administrator, no server, and on-chain recovery.** No contract has an owner, administrator function, or global pause switch (Specification §5.1). Any submitter — relayer, ERC-4337 bundler, or another account of the holder — can send transactions, and the account itself can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment (Specification §7.1, §7.2). Recovery rebuilds published configuration and post-quantum state from on-chain events and transaction calldata with two usable keys, without the original wallet app or a project server (Specification §7.9).
- **Post-quantum readiness from creation at classical everyday cost.** Up to four SLH-DSA-SHA2-128s fingerprints (FIPS 205) commit into the address at creation with on-chain possession proofs, while everyday spending verifies only classical signatures (Specification §5.3, §5.8, §6.1). Once two or more fingerprints exist, classical keys can never alter the reserve; only two reserve keys can rotate it via monotonic-epoch certificates or authorize chain-agnostic MIGRA, which permanently disables classical paths on each receiving network without `ecrecover` or P-256 and leaves built-in two-key SLH-DSA spending plus an optional code-hash-checked post-quantum module for future everyday schemes (Specification §6.2–§6.5). Until MIGRA reaches a network, spending uses classical signatures and whoever breaks them first can spend (Specification §6.1, §10.4).

## Architecture at a glance

Every shared component deploys via CREATE2 through the deterministic deployment proxy with fixed published salts, reproducible bytecode, and constructor code-hash checks (Specification §5.1).

| Contract | Role |
|---|---|
| `GlauxAccount` | Shared immutable account implementation reached by clones via `DELEGATECALL`. Exposes 12 public ABI functions plus a closed-grammar fallback for ordinary classical spending, atomic `CALL`-only batches with signed per-call minimum gas and a reentrancy lock, ERC-4337 (EntryPoint v0.7), ERC-1271, initialization, `publishConfig`, receive hooks, and built-in post-quantum spending (Specification §5.1, §5.6, §5.10, §7.1–§7.3, §7.8). |
| `GlauxCold` | Immutable cold runtime reached by `GlauxAccount` via fixed `DELEGATECALL`. Executes classical configuration changes, post-quantum certificates, MIGRA, post-quantum module changes, initialization post-quantum proofs, and specified upgrade-channel entry points (off in `v0.1.0`). Contains no `CALL` or `DELEGATECALL` opcode and cannot move funds (Specification §5.1, §8.1). |
| `GlauxChecks` | Stateless pure verification contract reached via `STATICCALL`. Evaluates grammar, digests, hash openings, quorum predicates, and signatures for cold and post-quantum paths, with no storage or logs. Callers recompute and cross-check returned values before writing state (Specification §5.1, §5.6). |
| Account clone | 52-byte EIP-1167 minimal proxy deployed at the user's `CREATE2` address. Returns immediately on empty calldata so 2,300-gas transfers succeed, and delegates all other calls to `GlauxAccount` (Specification §5.1, §5.9). |
| `GlauxEntry` | Stateless, permissionless entry contract. Deploys the clone if absent, initializes it with creation proofs, and forwards the first outgoing operation atomically in one transaction. Serves as the ERC-4337 factory and is designed for ERC-6492 verifiers (not yet tested end to end) (Specification §5.1, §5.8, §7.3). |
| `P256SoftVerifier` | Vendored MIT software P-256 verifier called only when precompile `0x100` fails a known-vector check (Specification §5.1, §5.2). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205, empty context, 32-byte digest), relying only on the SHA-256 precompile (Specification §5.1, §6.1). |

For the full 22-mechanism catalogue, guarantees, limits, and prior-art classification, see [docs/primitives.md](docs/primitives.md). For the architectural walkthrough, see [docs/overview.md](docs/overview.md).

## Use cases

- **Individual without a seed phrase.** A holder pairs a phone passkey, a second-device key, and a FIDO2 security key — plus an optional fourth spare key and SLH-DSA fingerprints on capable devices — keeping one address across networks and replacing a lost device with one signed change; compatibility of specific commercial devices and passkey managers is not yet verified (Specification §5.2, §7.4, §7.6).
- **Hardware-wallet multisig across networks.** A holder combines two hardware wallets and a passkey, or three hardware wallets, signing through the chain-agnostic EIP-712 envelope at one address without per-network owner setup; hardware-wallet compatibility is not yet verified, and post-quantum hardware protection depends on devices capable of holding FIPS 205 SLH-DSA keys (Specification §5.2, §6.1, §9).
- **Wallet integration.** A wallet uses glaux as an independent MIT-licensed account layer with atomic `CALL`-only batches, gas-free ERC-1271 sign-in (and ERC-6492 simulation for undeployed accounts, not yet tested end to end), and ERC-4337 where bundlers accept it, keeping spending limits, biometrics, and client safeguards ([docs/client-guidance.md](docs/client-guidance.md)) in the client (Specification §1.3, §7.1–§7.3, §10.5).
- **Long-term holdings.** A holder keeps signing devices in separate locations and saves the public creation data and signed changes away from those devices. Registering three post-quantum fingerprints leaves two reserve keys available for MIGRA if one reserve key is lost. The security analysis assumes one holder controls the keys (Specification §6.1, §6.4, §7.9, §10.1–§10.2).

## Design boundaries and threat model

The following boundaries are permanent design choices of the contract layer. Full adversary analysis and operational rules live in [docs/threat-model.md](docs/threat-model.md) and [docs/client-guidance.md](docs/client-guidance.md).

**No single-key recovery.** With a single key, nothing can be recovered. Every operation needs two keys of the same group: before MIGRA, two classical keys spend and replace classical keys, while two keys of the post-quantum reserve authorize MIGRA and spend after MIGRA, so one key alone, of any group, recovers nothing (Specification §1.3, §6.2, §6.4–§6.5, §7.9); see [keys left and what can be recovered](docs/client-guidance.md#keys-left-and-what-can-be-recovered).

| Keys still usable | Recovery | How |
|---|---|---|
| Two or more classical keys | yes | Before MIGRA, replace lost classical keys with `REPLACE` and deliver the signed change on each network using the published history and gas on that network (Specification §7.9). |
| One classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); after MIGRA takes effect on a network, the account there spends only with post-quantum keys (Specification §6.2, §6.4–§6.5). |
| One classical key and fewer than two reserve keys | no | Neither group has two usable keys; a classical key and a reserve key cannot combine, so neither replacement nor MIGRA can be authorized (Specification §1.3, §6.2, §7.9). |
| No classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); MIGRA opens only the post-quantum anchor, and after it takes effect on a network the account there spends only with post-quantum keys (Specification §6.2, §6.4–§6.5). |
| Any single key alone | no | Every operation needs two keys of the same group; one key alone, of any group, recovers nothing (Specification §1.3, §6.2, §7.9). |

**Permanent operational trade-offs and non-goals:**

- **Lagging networks and equivocation.** Because key changes deliver lazily, old keys stay valid on any lagging network until undelivered changes arrive, and signing two conflicting changes for the same change counter forks the account across networks (Specification §5.7, §7.4, §10.4).
- **MIGRA races per network.** Before MIGRA, classical signatures authorize spending and whoever breaks them first can spend; MIGRA is a per-network race with no automatic alarm, accounts with fewer than two fingerprints have no post-quantum authority, and creation with fingerprints uses the native path only because SLH-DSA signatures exceed standard ERC-4337 mempool limits (Specification §5.8, §6.1, §6.4, §7.2, §10.4).
- **No on-chain roles, spending limits, or waiting periods.** Spending limits, biometrics, and device locks stay in client software; the contract has no Ethereum L1 registry, remote lock, waiting periods, vetoes, transaction privacy, MPC threshold signatures, or project-paid gas (Specification §1.3).
- **Submitters and network gas.** Someone must send each transaction on the network where the account acts. The account can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment (Specification §7.1, §7.2, §10.4).
- **Recovery requires chain history.** Rebuilding state without a project server requires accessible on-chain events and calldata (or independently preserved off-chain copies); pruned RPC logs can block recovery, unpublished authorizations cannot be rebuilt from chain data, and pre-creation deposits become inaccessible if creation proofs can no longer be produced (Specification §5.8, §7.9, §10.4).
- **Single-holder threat model and correlated or third-party keys.** The security analysis assumes you control all three or four keys. You and your wallet client choose them. If one unlocked device or one sync account can use two keys, someone who gains access to it can sign with both. The specification binds each vote to its key slot. Whether two signatures establish independent control when keys are related or supplied by someone else remains open (Specification §3, §5.7, §10.1–§10.2).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace and stay valid until expiry or configuration change (Specification §7.3).

## Build and verify

With the toolchain installed, `src/` builds offline using only sources under `src/`. A full checkout setup also fetches and verifies the pinned `account-abstraction` dependency for tests and installs the locked Python packages. The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` for the glaux contracts (`solc 0.8.21` for the vendored software P-256 verifier), and Python `3.12`, with canonical contract settings using the legacy compiler pipeline, EVM target `prague`, optimizer enabled with `10,000` runs, and `bytecode_hash = "none"` (Specification §5.1). Deployed bytecode is reproducible from source alone, and a code-hash lock fails CI on unrecorded bytecode changes (Specification §5.1).

Follow [BUILDING.md](BUILDING.md) to build and test a clean checkout. The [CI workflow](.github/workflows/ci.yml) records the automated checks. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements.

## Positioning

If you lose your phone, what will you need to spend again? With a three-key glaux account, the two remaining classical keys can replace the lost one. You can use another client and reconstruct published changes from chain history. Keep a separate copy of any signed change you have yet to publish (Specification §7.4, §7.9). See how [seed-phrase wallets, passkey wallets, and wallets using multi-party computation](docs/comparison.md) handle signing and recovery.

## Documentation

The English normative specification lives in [docs/spec/](docs/spec/README.md) at tag `v0.1.0`.

- [docs/overview.md](docs/overview.md) — technical overview of the account model, architecture, and design choices.
- [docs/concepts.md](docs/concepts.md) — core concepts: key slots, commitments, lazy delivery, reserve, and MIGRA.
- [docs/primitives.md](docs/primitives.md) — full catalogue of 22 primitives, guarantees, declared limits, and prior-art references.
- [docs/keys-and-signatures.md](docs/keys-and-signatures.md) — classical key types, device classes, WebAuthn rules, EIP-712 envelope, and signing domains.
- [docs/multichain.md](docs/multichain.md) — deterministic addresses, lazy delivery, lagging networks, and on-chain recovery.
- [docs/post-quantum.md](docs/post-quantum.md) — post-quantum reserve, certificates, MIGRA, post-migration modules, and declared risks.
- [docs/threat-model.md](docs/threat-model.md) — assets, adversaries, guarantees, declared limits, and open proof obligations.
- [docs/client-guidance.md](docs/client-guidance.md) — safeguards and operational rules for wallets integrating glaux.
- [docs/comparison.md](docs/comparison.md) — personal wallet signing and recovery models, technical comparisons, and the release fee measurement method.
- [docs/whitepaper.md](docs/whitepaper.md) — technical whitepaper.
- [docs/milestones.md](docs/milestones.md) — public roadmap, release phases, open items after `v0.1.0`, and open problems.
- [docs/faq.md](docs/faq.md) — short answers to common questions.
- [docs/glossary.md](docs/glossary.md) — public terms and definitions.
- [docs/licences.md](docs/licences.md) — licences of contracts, vendored dependencies, and test-only material.

## Licence

The glaux contract source is licensed under MIT (Specification §1.2). Vendored Solidity and direct Python dependencies carry permissive licences except test-only tooling:

- `forge-std` (tests and deployment scripts) is MIT or Apache-2.0. `p256-verifier` is MIT and is compiled for tests and optional deployment as `P256SoftVerifier`. `openzeppelin-contracts` `v5.0.2` is MIT and is used only through `account-abstraction` in tests.
- `account-abstraction` `v0.7.0` is excluded from the committed release tree. CI fetches and verifies it for tests only. Its package-root licence is GPL-3.0, and sources used in tests carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers.
- Python tooling: `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` (MIT); `cryptography` (Apache-2.0 or BSD-3-Clause); external Solidity compilers are GPL-3.0, and transitive Python licences (`certifi` MPL-2.0, `typing-extensions`/`bitarray`/`aiohappyeyeballs` PSF-2.0, `regex` Apache-2.0 and CNRI-Python, `pycryptodome` BSD and Public Domain, `cffi` MIT-0) are detailed in [docs/licences.md](docs/licences.md).
- Two test-only exceptions apply: the NIST ACVP test vectors (used to test the SLH-DSA verifier, Specification §11.3-bis) and the Unlicense file in `account-abstraction`.

No patent review has been performed; this is not legal advice.

## Contributing

The repository is [`github.com/bernalli/glaux`](https://github.com/bernalli/glaux), with initial release tag `v0.1.0`. Contributions are welcome through [issues](https://github.com/bernalli/glaux/issues) and [pull requests](https://github.com/bernalli/glaux/pulls); pull requests are reviewed and merged by the repository owner. See [CONTRIBUTING.md](CONTRIBUTING.md) for repository constraints and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contact

[bernalli@proton.me](mailto:bernalli@proton.me)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Gemini, OpenCode, Claude, and Codex assisted with implementation and review.
