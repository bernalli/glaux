<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/glaux-hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/glaux-hero-light.svg" />
    <img alt="glaux: personal 2-of-3/4 EVM smart account" src="docs/assets/glaux-hero-light.svg" width="640" />
  </picture>
</p>

# glaux

[![ci](https://github.com/bernalli/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/bernalli/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

glaux is a personal two-of-three or two-of-four smart account for people who want to use convenient everyday wallets without making ownership permanent to any single app, phone, or cloud provider. You hold no seed phrase, choose supported keys for your own devices, and keep the same account address on every eligible EVM network even when you replace your phone, cloud account, or wallet software ([Specification §1.1](docs/spec/spec-part-01.md#11-intent), [§1.2](docs/spec/spec-part-01.md#12-requirements), [§5.1](docs/spec/spec-part-02.md#51-components-and-addresses)–[§5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

You can also bind post-quantum key fingerprints to your address at creation. With two usable keys in that reserve, you can later switch a network copy to post-quantum authorization (`MIGRA`) at the same address. Until `MIGRA` reaches a network, classical signatures still authorize spending there ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)–[§6.4](docs/spec/spec-part-02.md#64-migra), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)). No proven quantum resistance is claimed.

Any compatible client can integrate the account. Its name, *glaux* (γλαύξ), comes from the little owl on the Athenian silver tetradrachm.

## Status

**Unaudited reference implementation. Release `v0.1.2` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only. Constructor code-hash literals bind local test-world addresses (`COLD_HASH` / `CHECKS_HASH`), so this build is not deployable on public networks or testnets yet; do not use real funds.**

- **What `v0.1.2` (`v0.1.0` contract tree) contains:** the immutable core contracts (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), `GlauxEntry`, `P256SoftVerifier`, and `GlauxSlhVerifier`, providing network-independent constructor code (no constructor reads the chain ID, [Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)), two-of-three and two-of-four classical spending and key changes with per-slot vote binding, chain-agnostic immediate or deferred delivery, ERC-4337 (EntryPoint v0.7), ERC-1271, account creation with post-quantum fingerprints, post-quantum reserve certificates, MIGRA, and built-in post-quantum spending, together with the independent Python oracle, independent-client fixtures, and English specification ([docs/spec/](docs/spec/README.md)).
- **What is not in `v0.1.2` (`v0.1.0` contract tree):** no canonical deployments, no published deployment salts or deployment script, and no qualified networks yet (canonical salts and deployable literals arrive with the first deployable testnet release; account creation is planned on Ethereum, Base, and Arbitrum, with the final set depending on deployment and support); no public client kit; no code-update channel (specified in [Specification §8.1](docs/spec/spec-part-03.md#81-upgrade-requirements) and not implemented in `v0.1.2` bytecode, which ships 10 compact selectors, 12 public ABI functions, 8 `GlauxChecks` ports, 6 `GlauxCold` dispatch paths, and 15 operational typehashes plus `DOMAIN_TYPEHASH`); no qualified everyday post-quantum module; no bug bounty; and no verification yet of specific commercial device and wallet compatibility, runtime ERC-4337 bundler acceptance of P-256 validation through `0x100`, end-to-end ERC-6492 checks, or formal post-quantum proofs.
- **Next steps:** external security audit and a public demonstration on several test networks are planned, seeking funding (no dates). Acceptance criteria and open qualification work live in [docs/evidence.md](docs/evidence.md) and [docs/milestones.md](docs/milestones.md#open-items-after-v010).

## One rule: any two (and why a fourth key matters)

The classical account uses a fixed threshold of two distinct keys from three or four equal key seats. You can register three or four classical keys at creation (each with a `BIRTH` proof), or start with three and add a fourth seat later (`ADD`) with two current signatures and an incoming possession proof ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)). Every valid pair has equal authority, and there is no root key or single-key override.

Suppose a mobile client pairs a device-bound phone key (`A`) with an end-to-end encrypted synchronized passkey (`B`) for everyday convenience, and keeps a third key (`C`) separately. Because two keys reachable from one unlocked phone or one sync account form a **single compromise domain**, losing the phone and cloud account together leaves `C` alone, which cannot authorize classical recovery. Registering a fourth independently controlled key (`D`) creates a disjoint recovery pair (`C+D`):

```mermaid
flowchart TD
  subgraph Daily["Everyday access pattern (correlated domain if on one unlocked device/sync account)"]
    A["A: device-bound phone key"]
    B["B: synchronized passkey"]
  end
  subgraph Exit["Independent exit pattern"]
    C["C: independent signer"]
    D["D: independent signer"]
  end
  A --> G["Any 2 of 4 equal classical keys"]
  B --> G
  C --> G
  D --> G
  G --> W["Same account address"]
```

*`A+B` and `C+D` are usage patterns, not on-chain roles; any of the six pairs has equal authority. Independent recovery requires two usable keys, the account address or `BirthSegment`, public signed history, an eligible network, and native gas ([docs/recovery-walkthrough.md](docs/recovery-walkthrough.md)).*

## Core properties

- **Two keys to sign, three or four seats from birth or via `ADD`.** Any two distinct classical keys can spend or change classical keys. Register three or four keys at creation, or add a fourth seat later with two current votes and an on-chain possession proof from the incoming key. On a four-key account, `REMOVE` clears slot 3 with two current votes and no incoming signature. There is no root key or waiting period ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§5.2](docs/spec/spec-part-02.md#52-key-types), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Free choice of hardware across four closed classical key types.** Each slot holds one of four key types — raw P-256, WebAuthn P-256 (requiring user presence and user verification), raw secp256k1 (EIP-2098), or secp256k1 with a chain-agnostic EIP-712 envelope — in any combination, including all keys of one type ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)). These cover device secure elements, passkeys, FIDO2 security keys, software keys, and software or hardware wallets, with P-256 verified through precompile `0x100` (EIP-7951 / RIP-7212) and a deterministic software fallback; compatibility of specific commercial devices and wallets is not yet verified, and no specification path adds a new classical key type to an existing account ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§9](docs/spec/spec-part-03.md#9-device-compatibility)).
- **One address and signed-once key changes (immediate or deferred).** Each account is a 52-byte EIP-1167 minimal proxy clone whose CREATE2 address derives from the creation configuration commitment with a zero creation salt, independent of who sends or pays for creation and recomputable from public key data alone ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Classical key changes carry no chain ID and no expiry. Clients can deliver a classical change immediately or keep it for a later spend. Use `config` for one classical change or `updateAndSpend` for 1–255 ordered classical blocks followed by a spend signed for the resulting configuration. Deliver reserve certificates in root order, 1–4 per `pqCert` call or 0–4 at the start of `MIGRA`. Revocation takes effect per network only when delivered there; old keys remain valid on lagging networks until updates arrive ([Specification §5.7](docs/spec/spec-part-02.md#57-signature-domains), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- **No administrator, no server, and qualified recovery.** No contract has an owner, administrator function, or global pause switch ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Any submitter — relayer, ERC-4337 bundler, or another account of the holder — can send transactions, and the account itself can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment ([Specification §7.1](docs/spec/spec-part-03.md#71-native-spending), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending)). Given the account address or its creation data (`BirthSegment`), recovery rebuilds published configuration and post-quantum state from on-chain events and transaction calldata with two usable keys, without the original wallet app or a project server ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery)).
- **Post-quantum readiness from creation at classical everyday cost.** Up to four SLH-DSA-SHA2-128s fingerprints (FIPS 205) commit into the address at creation with on-chain possession proofs, while everyday spending verifies only classical signatures ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). Once two or more fingerprints exist, classical keys can never alter the reserve; only two reserve keys can rotate it via monotonic-epoch certificates or authorize chain-agnostic MIGRA, which permanently disables classical paths on each receiving network without `ecrecover` or P-256 and leaves built-in two-key SLH-DSA spending plus an optional code-hash-checked post-quantum module for future everyday schemes ([Specification §6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch)–[§6.5](docs/spec/spec-part-02.md#65-spending-after-migra)). Until MIGRA reaches a network, spending uses classical signatures and whoever breaks them first can spend ([Specification §6.1](docs/spec/spec-part-02.md#61-reserve-at-creation), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Architecture at a glance

In the canonical deployment design, every shared component deploys via CREATE2 through the deterministic deployment proxy with fixed published salts, reproducible bytecode, and constructor code-hash checks ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Canonical salts and deployment literals are not published yet in `v0.1.2`; constructor code-hash literals bind local test-world addresses (`canonical: false` in `codehash.lock`).

| Contract | Role |
|---|---|
| `GlauxAccount` | Shared immutable account implementation reached by clones via `DELEGATECALL`. Exposes 12 public ABI functions plus a closed-grammar fallback (10 compact selectors in `v0.1.2`) for ordinary classical spending, atomic `CALL`-only batches with signed per-call minimum gas and a reentrancy lock, ERC-4337 (EntryPoint v0.7), ERC-1271, initialization, `publishConfig`, receive hooks, and built-in post-quantum spending ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.3](docs/spec/spec-part-03.md#73-message-signatures), [§7.8](docs/spec/spec-part-03.md#78-migra-spending-and-module-replacement)). |
| `GlauxCold` | Immutable cold runtime reached by `GlauxAccount` via fixed `DELEGATECALL`. Executes the 6 implemented cold entry points (classical configuration changes, post-quantum certificates, MIGRA, post-quantum module changes, combined update-and-spend loop, and initialization post-quantum proofs); the [§8](docs/spec/spec-part-03.md#8-code-upgrades) upgrade-channel entry points are specified as future design and absent from `v0.1.2`. Contains no `CALL` or `DELEGATECALL` opcode and cannot move funds ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§8.1](docs/spec/spec-part-03.md#81-upgrade-requirements)). |
| `GlauxChecks` | Stateless pure verification contract reached via `STATICCALL` (8 implemented ports in `v0.1.2`; [§8](docs/spec/spec-part-03.md#8-code-upgrades) `checkUpgrade` and `classify` are future design). Evaluates grammar, digests, hash openings, quorum predicates, and signatures for cold and post-quantum paths, with no storage or logs. Callers recompute and cross-check returned values before writing state ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format)). |
| Account clone | 52-byte EIP-1167 minimal proxy deployed at the user's `CREATE2` address. Returns immediately on empty calldata so 2,300-gas transfers succeed, and delegates all other calls to `GlauxAccount` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.9](docs/spec/spec-part-02.md#59-receiving-assets)). |
| `GlauxEntry` | Stateless, permissionless entry contract. Deploys the clone if absent, initializes it with creation proofs, and forwards the first outgoing operation atomically in one transaction. Serves as the ERC-4337 factory and is designed for ERC-6492 verifiers (not yet tested end to end) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.3](docs/spec/spec-part-03.md#73-message-signatures)). |
| `P256SoftVerifier` | Vendored MIT software P-256 verifier called only when precompile `0x100` fails a known-vector check ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205, empty context, 32-byte digest), relying only on the SHA-256 precompile ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). |

For the full 22-mechanism catalogue, guarantees, limits, and prior-art classification, see [docs/primitives.md](docs/primitives.md). For the architectural walkthrough, see [docs/overview.md](docs/overview.md).

## Use cases

- **Individual without a seed phrase.** A holder pairs a phone passkey, a second-device key, and a FIDO2 security key — plus an optional fourth spare key and SLH-DSA fingerprints on capable devices — keeping one address across networks and replacing a lost device with one signed change; compatibility of specific commercial devices and passkey managers is not yet verified ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Hardware-wallet multisig across networks.** A holder combines two hardware wallets and a passkey, or three hardware wallets, signing through the chain-agnostic EIP-712 envelope at one address without per-network owner setup; hardware-wallet compatibility is not yet verified, and post-quantum hardware protection depends on devices capable of holding FIPS 205 SLH-DSA keys ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation), [§9](docs/spec/spec-part-03.md#9-device-compatibility)).
- **Wallet integration.** A wallet uses glaux as an independent MIT-licensed account layer with atomic `CALL`-only batches, gas-free ERC-1271 sign-in (and ERC-6492 simulation for undeployed accounts, not yet tested end to end), and ERC-4337 where bundlers accept it, keeping spending limits, biometrics, and client safeguards ([docs/client-guidance.md](docs/client-guidance.md)) in the client ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.3](docs/spec/spec-part-03.md#73-message-signatures), [§10.5](docs/spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Long-term holdings.** A holder keeps signing devices in separate locations and saves the public creation data and signed changes away from those devices. Registering three post-quantum fingerprints leaves two reserve keys available for MIGRA if one reserve key is lost. The security analysis assumes one holder controls the keys ([Specification §6.1](docs/spec/spec-part-02.md#61-reserve-at-creation), [§6.4](docs/spec/spec-part-02.md#64-migra), [§7.9](docs/spec/spec-part-03.md#79-recovery), [§10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries)–[§10.2](docs/spec/spec-part-04.md#102-guarantees)).

## Design boundaries and threat model

The following boundaries are permanent design choices of the contract layer. Full adversary analysis and operational rules live in [docs/threat-model.md](docs/threat-model.md) and [docs/client-guidance.md](docs/client-guidance.md).

**No single-key recovery.** With a single key, nothing can be recovered. Every operation needs two keys of the same group: before MIGRA, two classical keys spend and replace classical keys, while two keys of the post-quantum reserve authorize MIGRA and spend after MIGRA, so one key alone, of any group, recovers nothing ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](docs/spec/spec-part-02.md#64-migra)–[§6.5](docs/spec/spec-part-02.md#65-spending-after-migra), [§7.9](docs/spec/spec-part-03.md#79-recovery)); see [keys left and what can be recovered](docs/client-guidance.md#keys-left-and-what-can-be-recovered).

| Keys still usable | Recovery | How |
|---|---|---|
| Two or more classical keys | yes | Before MIGRA, replace lost classical keys with `REPLACE` and deliver the signed change on each network using the published history and gas on that network ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery)). |
| One classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); after MIGRA takes effect on a network, the account there spends only with post-quantum keys ([Specification §6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](docs/spec/spec-part-02.md#64-migra)–[§6.5](docs/spec/spec-part-02.md#65-spending-after-migra)). |
| One classical key and fewer than two reserve keys | no | Neither group has two usable keys; a classical key and a reserve key cannot combine, so neither replacement nor MIGRA can be authorized ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](docs/spec/spec-part-03.md#79-recovery)). |
| No classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); MIGRA opens only the post-quantum anchor, and after it takes effect on a network the account there spends only with post-quantum keys ([Specification §6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](docs/spec/spec-part-02.md#64-migra)–[§6.5](docs/spec/spec-part-02.md#65-spending-after-migra)). |
| Any single key alone | no | Every operation needs two keys of the same group; one key alone, of any group, recovers nothing ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](docs/spec/spec-part-03.md#79-recovery)). |

**Permanent operational trade-offs and non-goals:**

- **Lagging networks and equivocation.** Because key changes can be delivered immediately or deferred, old keys stay valid on any lagging network until undelivered changes arrive, and signing two conflicting changes for the same change counter forks the account across networks ([Specification §5.7](docs/spec/spec-part-02.md#57-signature-domains), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **MIGRA races per network.** Before MIGRA, classical signatures authorize spending and whoever breaks them first can spend; MIGRA is a per-network race with no automatic alarm, accounts with fewer than two fingerprints have no post-quantum authority, and creation with fingerprints uses the native path only because SLH-DSA signatures exceed standard ERC-4337 mempool limits ([Specification §5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation), [§6.4](docs/spec/spec-part-02.md#64-migra), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **No on-chain roles, spending limits, or waiting periods.** Spending limits, biometrics, and device locks stay in client software; the contract has no Ethereum L1 registry, remote lock, waiting periods, vetoes, transaction privacy, MPC threshold signatures, or project-paid gas ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals)).
- **Submitters and network gas.** Someone must send each transaction on the network where the account acts. The account can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment ([Specification §7.1](docs/spec/spec-part-03.md#71-native-spending), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Recovery requires chain history and account discovery data.** Server-free recovery requires the account address or `BirthSegment`, accessible on-chain events and calldata (or independently preserved off-chain copies), usable signers, and native gas. Account events (`Configured`, `KeyChanged`, `PqChanged`) carry no `indexed` fields. Without the address or `BirthSegment`, discovery from chain history requires a full-chain `topic0` scan and verification of candidate clone addresses. Pruned RPC logs can block recovery, unpublished authorizations cannot be rebuilt from chain data, and pre-creation deposits become inaccessible if creation proofs can no longer be produced ([Specification §5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.9](docs/spec/spec-part-03.md#79-recovery), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Single-holder threat model and correlated or third-party keys.** The security analysis assumes you control all three or four keys. You and your wallet client choose them. Two keys usable from one unlocked device or one sync account form a single compromise domain: someone who gains access to it can sign with both. The specification binds each vote to its key slot. Whether two signatures establish independent control when keys are related or supplied by someone else remains open ([Specification §3](docs/spec/spec-part-01.md#3-assumptions), [§5.7](docs/spec/spec-part-02.md#57-signature-domains), [§10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries)–[§10.2](docs/spec/spec-part-04.md#102-guarantees)).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace. Before expiry and `MIGRA`, the votes verify with a current opening whenever both signing slots hold their signed indices and typed key hashes; restoring those slots can make the same votes valid again. Changing an unrelated seat, the salt, or the reserve invalidates only the serialized opening, which a holder can rebuild using the original signer key preimages and configuration events ([Specification §7.3](docs/spec/spec-part-03.md#73-message-signatures)).

## Build and verify

With the toolchain installed, `src/` builds offline using only sources under `src/`. A full checkout setup also fetches and verifies the pinned `account-abstraction` dependency for tests and installs the locked Python packages. The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` for the glaux contracts (`solc 0.8.21` for the vendored software P-256 verifier), and Python `3.12`, with canonical contract settings using the legacy compiler pipeline, EVM target `prague`, optimizer enabled with `10,000` runs, and `bytecode_hash = "none"` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Deployed bytecode is reproducible from source alone, and a code-hash lock fails CI on unrecorded bytecode changes ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).

Follow [BUILDING.md](BUILDING.md) to build and test a clean checkout. The [CI workflow](.github/workflows/ci.yml) records the automated checks, including [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) for status versions, links, anchors, factual regressions, and internal-leak boundaries. Note that CI currently excludes 543 Solidity test methods on Prague and 618 on Osaka (including 132 `PqbProps` negative mutation tests / 3,262 cases blocked by a local fixture-address collision, 13 `-vvv` trace tests, and the Solidity-to-oracle parity writer), and exercises `gitleaks` / `tree_scan.py` against test fixtures rather than scanning the full release tree in CI. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements.

## Documentation

Reading paths:
- **Account holder:** [docs/overview.md](docs/overview.md) → [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) → [docs/faq.md](docs/faq.md)
- **Wallet integrator:** [docs/overview.md](docs/overview.md) → [docs/client-guidance.md](docs/client-guidance.md) → [docs/spec/](docs/spec/README.md)
- **Security reviewer:** [docs/threat-model.md](docs/threat-model.md) → [docs/spec/](docs/spec/README.md) → [docs/evidence.md](docs/evidence.md)

The English normative specification lives in [docs/spec/](docs/spec/README.md).

- [docs/overview.md](docs/overview.md) — technical overview of the account model, architecture, and design choices.
- [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) — step-by-step account lifecycle from birth through phone/cloud loss, independent recovery, and untouched networks.
- [docs/evidence.md](docs/evidence.md) — public verification matrix (`E1`–`E12`), CI scope, and open empirical questions.
- [docs/concepts.md](docs/concepts.md) — core concepts: key slots, commitments, delivery policy, reserve, and MIGRA.
- [docs/primitives.md](docs/primitives.md) — full catalogue of 22 primitives, guarantees, declared limits, and prior-art references.
- [docs/keys-and-signatures.md](docs/keys-and-signatures.md) — classical key types, device classes, WebAuthn rules, EIP-712 envelope, and signing domains.
- [docs/multichain.md](docs/multichain.md) — deterministic addresses, immediate vs deferred delivery, lagging networks, and on-chain recovery.
- [docs/post-quantum.md](docs/post-quantum.md) — post-quantum reserve, certificates, MIGRA, post-migration modules, and declared risks.
- [docs/threat-model.md](docs/threat-model.md) — assets, adversaries, guarantees, declared limits, and open proof obligations.
- [docs/client-guidance.md](docs/client-guidance.md) — safeguards, optional Independent Exit Profile, recovery descriptor, and operational rules for wallets integrating glaux.
- [docs/comparison.md](docs/comparison.md) — personal wallet signing and recovery models, untouched-network architecture comparisons, and the release fee measurement method.
- [docs/whitepaper.md](docs/whitepaper.md) — technical whitepaper.
- [docs/milestones.md](docs/milestones.md) — public roadmap, release phases, open items after `v0.1.0`, and open problems.
- [docs/faq.md](docs/faq.md) — short answers to common questions.
- [docs/glossary.md](docs/glossary.md) — public terms and definitions.
- [docs/licences.md](docs/licences.md) — licences of contracts, vendored dependencies, and test-only material.

## Licence

The glaux contract source is licensed under MIT ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements)). Vendored Solidity and direct Python dependencies carry permissive licences except test-only tooling:

- `forge-std` (tests) is MIT or Apache-2.0. `p256-verifier` is MIT and is compiled for tests and optional deployment as `P256SoftVerifier`. `openzeppelin-contracts` `v5.0.2` is MIT and is used only through `account-abstraction` in tests.
- `account-abstraction` `v0.7.0` is excluded from the committed release tree. CI fetches and verifies it for tests only. Its package-root licence is GPL-3.0, and sources used in tests carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers.
- Python tooling: `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` (MIT); `cryptography` (Apache-2.0 or BSD-3-Clause); external Solidity compilers are GPL-3.0, and transitive Python licences (`certifi` MPL-2.0, `typing-extensions`/`bitarray`/`aiohappyeyeballs` PSF-2.0, `regex` Apache-2.0 and CNRI-Python, `pycryptodome` BSD and Public Domain, `cffi` MIT-0) are detailed in [docs/licences.md](docs/licences.md).
- Two test-only exceptions apply: the NIST ACVP test vectors (used to test the SLH-DSA verifier, [Specification §11.3-bis](docs/spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)) and the Unlicense file in `account-abstraction`.

No patent review has been performed; this is not legal advice.

## Contributing

The repository is [`github.com/bernalli/glaux`](https://github.com/bernalli/glaux), with initial release tag `v0.1.0` and current pre-release tag `v0.1.2`. Contributions are welcome through [issues](https://github.com/bernalli/glaux/issues) and [pull requests](https://github.com/bernalli/glaux/pulls); pull requests are reviewed and merged by the repository owner. See [CONTRIBUTING.md](CONTRIBUTING.md) for repository constraints and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contact

[bernalli@proton.me](mailto:bernalli@proton.me)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Gemini, OpenCode, Claude, and Codex assisted with implementation and review.
