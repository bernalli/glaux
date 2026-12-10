# Primitives

The 22 entries below describe the account mechanisms defined in the [specification](spec/README.md). Check each entry’s status before relying on it in an integration.

glaux is an **unaudited reference implementation**. Release `v0.4.0` (core contract hardening with a new `src/` bytecode tree) runs in the local test bench only (the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unbroadcast, unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false` and `chains` empty until broadcast); do not use it with real funds. No network is qualified and no canonical deployment or canonical salts exist yet. Account creation is planned on Ethereum, Base and Arbitrum; the final set of networks depends on deployment and support. An independent external audit and a demonstration on several test networks are planned, seeking funding. See [milestones](milestones.md) and [evidence](evidence.md) for the full release scope, open evidence gates, and roadmap.

**Cost method.** No historical prototype or pre-release gas, fee or ratio figures appear here; the only bytecode sizes cited are the `v0.4.0` runtime sizes (with deltas vs `v0.3.0`) in [section 19](#19-an-immutable-core-with-no-administrator). Where costs apply, comparable-operation measurements are pending publication. Release measurements run on the integrated release build under isolated execution, comparing the same operations against an equivalent Safe 2-of-3 account (Safe ECDSA for non-WebAuthn pairs; matching Safe passkey configurations for WebAuthn pairs) and an ordinary single-key wallet, recording execution gas, calldata, base-layer data fees and operator fees per network and fork, with the software P-256 path measured separately ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)–[§4.4](spec/spec-part-01.md#44-network-and-release-qualification), [Specification §11.5](spec/spec-part-04.md#115-gas)). Ongoing fee reduction — including on rollups where base-layer data fees dominate — is a public roadmap item ([milestones](milestones.md)).

**Prior-art classes.** Prior-art research reviewed nine core account mechanisms against public sources and an independent cross-check. Every entry carries one of five classes:

- **Known technique (`glaux uses …`)** — public precedents exist and are cited.
- **Combination of known elements (`glaux combines …`)** — related public precedents cover the constituent parts and are cited.
- **Published standard (`glaux implements …`)** — implements a published Ethereum standard; glaux-specific details were not assessed for prior art.
- **Not assessed** — outside the scope of the prior-art research.
- **Explicitly outside scope** — excluded from the prior-art research; not presented as a glaux-specific mechanism.

## Summary

| # | Primitive | Status | Prior-art class |
|---:|---|---|---|
| 1 | [Same address on every EVM network, by construction](#1-same-address-on-every-evm-network-by-construction) | Implemented since `v0.1.0`; formal audit and network admission pending | Known technique: glaux uses it |
| 2 | [Account creation without a root key](#2-account-creation-without-a-root-key) | Implemented since `v0.1.0`; formal audit pending | Known technique: glaux uses it |
| 3 | [Any two of three or four equal keys](#3-any-two-of-three-or-four-equal-keys) | Implemented since `v0.1.0`; formal audit pending | Known technique: glaux uses it |
| 4 | [Free choice of key hardware: four key types](#4-free-choice-of-key-hardware-four-key-types) | Implemented since `v0.1.0`; device qualification pending | Known technique: glaux uses it |
| 5 | [Optional fourth key](#5-optional-fourth-key) | Implemented since `v0.1.0`; formal audit pending | Known technique: glaux uses it |
| 6 | [Configuration commitment with hash openings](#6-configuration-commitment-with-hash-openings) | Implemented since `v0.1.0`; formal audit pending | Not assessed |
| 7 | [Proof of possession for every new key](#7-proof-of-possession-for-every-new-key) | Implemented since `v0.1.0`; formal audit pending | Known technique: glaux uses it |
| 8 | [Key changes signed once and delivered to every network (lazy delivery)](#8-key-changes-signed-once-and-delivered-to-every-network-lazy-delivery) | Implemented since `v0.1.0`; formal audit pending | Known technique: glaux uses it |
| 9 | [Recovery from the chain, without a project server](#9-recovery-from-the-chain-without-a-project-server) | Implemented since `v0.1.0`; alpha TypeScript SDK recovery modules in `v0.4.0` | Known technique: glaux uses it |
| 10 | [Post-quantum ready from day one: fingerprints in the address](#10-post-quantum-ready-from-day-one-fingerprints-in-the-address) | Implemented since `v0.1.0`; formal cryptographic qualification pending | Combination of known elements: glaux combines them |
| 11 | [A post-quantum reserve with its own governance](#11-a-post-quantum-reserve-with-its-own-governance) | Implemented since `v0.1.0`; formal cryptographic qualification pending | Combination of known elements: glaux combines them |
| 12 | [MIGRA: a post-quantum migration the user decides](#12-migra-a-post-quantum-migration-the-user-decides) | Implemented since `v0.1.0`; formal cryptographic qualification pending | Combination of known elements: glaux combines them |
| 13 | [After MIGRA: built-in post-quantum spending and an optional module](#13-after-migra-built-in-post-quantum-spending-and-an-optional-module) | Built-in spend implemented in `v0.1.0`; everyday module on roadmap | Not assessed |
| 14 | [Votes bound to their slot](#14-votes-bound-to-their-slot) | Implemented since `v0.1.0`; formal cryptographic qualification pending | Not assessed |
| 15 | [Signed batches with a per-call gas minimum](#15-signed-batches-with-a-per-call-gas-minimum) | Implemented since `v0.1.0`; per-network gas bound qualification pending | Not assessed |
| 16 | [ERC-4337 support](#16-erc-4337-support) | Implemented since `v0.1.0`; runtime bundler acceptance on roadmap | Published standard: glaux implements it |
| 17 | [Message signatures and sign-in (ERC-1271, ERC-6492)](#17-message-signatures-and-sign-in-erc-1271-erc-6492) | ERC-1271 implemented since `v0.1.0`; ERC-6492 verified locally end to end since `v0.3.0` (third-party public-network verifiers pending) | Published standard: glaux implements it |
| 18 | [Receiving is always possible](#18-receiving-is-always-possible) | Implemented since `v0.1.0`; formal audit pending | Not assessed |
| 19 | [An immutable core with no administrator](#19-an-immutable-core-with-no-administrator) | Implemented across three immutable core contracts; formal audit pending | Not assessed |
| 20 | [P-256 on any EVM network: precompile first, software fallback](#20-p-256-on-any-evm-network-precompile-first-software-fallback) | Implemented since `v0.1.0`; non-precompile network qualification on roadmap | Not assessed (standard precompile interface) |
| 21 | [Code-update channel (specified, not active)](#21-code-update-channel-specified-not-active) | Specified, activation off in `v0.4.0` (public roadmap) | Explicitly outside scope |
| 22 | [Client safeguards](#22-client-safeguards) | Specified in client guidance; partly implemented in the alpha TypeScript SDK (`v0.4.0`) | Known technique: glaux uses it |

---

## 1. Same address on every EVM network, by construction

**What it does.** An account has the same address on every eligible EVM network, including networks launched in the future. The address depends only on the initial key slots, the initial post-quantum fingerprints, and the canonical deployment manifest ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

**Why it matters.** One address serves across networks with no per-network owner setup and no factory administrator. Who deploys the account or pays its gas never changes the address ([multichain](multichain.md)).

**How it works.** In the canonical deployment design (salts not yet published in `v0.4.0`), every shared component — the account implementation (`GlauxAccount`), its cold runtime (`GlauxCold`), its pure verification contract (`GlauxChecks`), the entry contract (`GlauxEntry`), the software P-256 verifier (`P256SoftVerifier`), and the SLH-DSA verifier (`GlauxSlhVerifier`) — is deployed with `CREATE2` through the widely used deterministic deployment proxy using fixed published salts. No constructor reads the chain ID, block, balance or caller ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Each user account is a 52-byte EIP-1167 minimal proxy clone whose `CREATE2` salt is the initial configuration commitment. The creation commitment requires a zero salt, so the address and initial opening can be recomputed from public key data alone ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

**Guarantees.**

- Identical initial keys and fingerprints yield the identical address on every eligible EVM network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- The submitter and fee-payment method do not enter the address derivation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- No secret random value exists whose loss would prevent recomputing the account address ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- Bytecode is reproducible from source under pinned compiler settings (`solc 0.8.28`, optimizer enabled with 10,000 runs, metadata hash disabled, Prague EVM target, legacy pipeline), and a code-hash lock fails CI on unapproved changes ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

**Declared limits.**

- A network can operate the account only after the canonical dependencies are published and qualified there. No network is qualified and no canonical deployment exists yet ([milestones](milestones.md)).
- Before an account copy is initialized on a network, configuration binding rests on the 160-bit `CREATE2` address ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Replay isolation is not guaranteed between networks that share a chain ID ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).
- Funds sent to an address before creation can become inaccessible if the required creation proofs can no longer be produced ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

**Status.** Implemented since `v0.1.0`; formal audit, canonical deployment, and network admission remain pending. Canonical deployment and network admission are on the public roadmap ([milestones](milestones.md)). Unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses deterministic `CREATE2` deployment where the account address commits to the initial configuration. Public precedents include:

- Safe proxy factory: <https://raw.githubusercontent.com/safe-global/safe-smart-account/main/contracts/proxies/SafeProxyFactory.sol> (accessed 2026-11-13)
- Coinbase Smart Wallet factory: <https://raw.githubusercontent.com/coinbase/smart-wallet/main/src/CoinbaseSmartWalletFactory.sol> (accessed 2026-11-13)
- EIP-8130 (Keystore Accounts): <https://eips.ethereum.org/EIPS/eip-8130> (accessed 2026-11-13)

---

## 2. Account creation without a root key

**What it does.** The account has no seed phrase, no deployer key, no owner key and no private key of its own. It is created and initialized inside its first outgoing transaction, and every configured classical key and registered fingerprint signs a creation proof ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

**Why it matters.** There is no master secret to back up and no single key that can bypass the threshold at setup. Creation and the first outgoing action execute in one transaction, designed for one user confirmation that has not yet been verified on real signing devices ([concepts](concepts.md)).

**How it works.** On the native path, the stateless entry contract (`GlauxEntry`) deploys the clone if it is absent, calls `initialize` if the account is not yet anchored, and forwards the first operation in a single transaction ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Initialization checks the full creation segment in strict order: uninitialized state, exact closed-grammar decoding, zero salt and canonical epoch, exact match between the commitment and the clone's `CREATE2` address, non-zero addresses and matching slot hashes for every slot, pairwise distinct key materials across all slots (including across key types of the same curve), one creation proof per classical slot, and one SLH-DSA creation proof per nonzero fingerprint (verified through `GlauxCold` and `GlauxChecks`). Only after all checks succeed does the account store the full post-quantum root and state word and emit `Configured`. Any failure in initialization or the forwarded call reverts the entire transaction. Creation proofs omit the chain ID and expiry, so the recorded creation segment can be replayed on other networks without new signatures ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

**Guarantees.**

- Every classical slot and every nonzero fingerprint has a verified on-chain creation proof bound to the full configuration commitment, its position and its key ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- Creation and the initial operation execute atomically in one transaction ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- Creation data is reusable across future networks without re-signing, even after the initial classical keys are replaced ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- Any third party can deploy an uninitialized clone or deliver a valid creation segment, but neither grants authority: only the committed configuration can be installed ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

**Declared limits.**

- Someone must send each transaction on the target network, though the account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Creation with post-quantum fingerprints uses the native path only; canonical ERC-4337 mempool rules (ERC-7562: 8,192-byte user-operation limit and 500,000 verification-gas limit) cannot admit it ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- ERC-4337 creation without fingerprints can be griefed at most once per account and network by deploying the clone ahead of the user operation; the attacker pays, authority does not change, and the user re-signs one user operation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- Creation proofs confirm key registration, not cryptographic independence between signers or future availability of the secrets ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).

**Status.** Implemented since `v0.1.0` (reference core contracts, `GlauxEntry`, `GlauxSlhVerifier`, and test harness; creation, replacement, certificates, `MIGRA`, post-quantum spends, and module rotation); formal cryptographic and audit qualification remains pending, and `v0.4.0` is local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses atomic initialization inside the first operation together with per-key proofs at setup. Public precedents include:

- ChillDKG (BIP FROST DKG): <https://github.com/BlockstreamResearch/bip-frost-dkg> (accessed 2026-11-13)
- EIP-8130 (Keystore Accounts): <https://eips.ethereum.org/EIPS/eip-8130> (accessed 2026-11-13)
- Hedera account creation: <https://docs.hedera.com/hedera/sdks-and-apis/sdks/accounts-and-hbar/create-an-account> (accessed 2026-11-13)

---

## 3. Any two of three or four equal keys

**What it does.** Every spend and every classical configuration change requires two valid signatures from two distinct key slots out of three or four. All slots hold equal authority: there are no roles, no key hierarchy and no waiting periods ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §5.2](spec/spec-part-02.md#52-key-types)).

**Why it matters.** Losing or leaking one key cannot move funds or alter keys. Any two surviving keys can spend and replace a lost key immediately, so no single device is irreplaceable ([concepts](concepts.md)).

**How it works.** Each classical operation supplies a configuration opening that reveals the two signing slots and hashes the remaining slots. The account verifies the opening against its stored commitment, checks that the two revealed keys carry distinct underlying material (comparing 64-byte coordinates for P-256 and 20-byte addresses for secp256k1, even across sibling key types of the same curve), and verifies each signature against its slot-bound vote digest ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Guarantees.**

- Two distinct keys are necessary and sufficient to spend or change the classical configuration ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- No single-key action, privileged role or waiting period exists in the contracts ([Specification §1.2](spec/spec-part-01.md#12-requirements)).
- Placing the same underlying key in two slots — even under different key types of the same curve — is rejected at creation, at key change and at authentication ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- One stolen key cannot spend or rotate keys ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Declared limits.**

- Two compromised classical keys can spend funds and change the classical configuration; if the account has fewer than two post-quantum fingerprints, they can also add fingerprints to empty reserve positions ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- The threat model assumes one holder controlling all three or four keys; keys held by different people or supplied by third parties sit outside the analysed model, and general signature independence for correlated or third-party keys remains an open question before an audit ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).

**Status.** Implemented since `v0.1.0`; formal audit pending, local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses a fixed two-of-n threshold of equal keys across heterogeneous signature types. Public precedents include:

- OpenZeppelin multisig contracts: <https://docs.openzeppelin.com/contracts/5.x/multisig> (accessed 2026-11-13)
- Argent Starknet multisig: <https://github.com/argentlabs/argent-contracts-starknet/blob/main/docs/multisig.md> (accessed 2026-11-13)
- Porto/Ithaca `MultiSigSigner`: <https://raw.githubusercontent.com/ithacaxyz/account/main/src/MultiSigSigner.sol> (accessed 2026-11-13)

---

## 4. Free choice of key hardware: four key types

**What it does.** Each key slot holds one of four specified classical key types: raw P-256, WebAuthn P-256, raw secp256k1 (EIP-2098 compact signatures) and secp256k1 with an EIP-712 envelope. Any combination is allowed, including all slots of one type ([Specification §5.2](spec/spec-part-02.md#52-key-types), [keys and signatures](keys-and-signatures.md)).

**Why it matters.** Users and wallet integrators choose the signers they trust — device secure elements, passkeys in password managers, FIDO2 security keys, software keys, and software or hardware wallets, including two hardware wallets in one account — without tying the account to a single vendor ([Specification §9](spec/spec-part-03.md#9-device-compatibility)).

**How it works.** The contract embeds one verifier per key type ([Specification §5.2](spec/spec-part-02.md#52-key-types)):

- **Raw P-256:** calls the network precompile at `0x100`. If `0x100` does not accept, `P256SoftVerifier` decides unless a two-vector probe shows that `0x100` is present: it must accept a known valid test vector and refuse the same vector with its lowest digest bit flipped.
- **WebAuthn P-256:** reconstructs the `clientDataJSON` prefix around the base64url-encoded 32-byte digest, caps total `clientDataJSON` at 2,048 bytes, requires both user-presence and user-verification flags (`0x05`), and ignores `rpIdHash` and `signCount`.
- **Raw secp256k1:** verifies low-`s` EIP-2098 compact signatures with `ecrecover` against a non-zero 20-byte address.
- **secp256k1 with EIP-712 envelope:** signs a flat, readable typed struct for each role (`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, `GlauxMessageVote`) under domain name `"Glaux"`, version `"1"`, the account as `verifyingContract`, and no `chainId` in the domain, so common wallets can display the operation fields and sign configuration changes that remain deliverable across networks ([client guidance](client-guidance.md#readable-typed-data-for-key-type-4)).

**Guarantees.**

- Any mix of the four specified key types works under the same two-key threshold ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- WebAuthn verification enforces user presence and user verification on chain ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- The chain-agnostic EIP-712 domain allows wallet-signed configuration changes to be delivered on any eligible network ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Declared limits.**

- The list of classical key types is closed: an existing account accepts only these four types, and the specification defines no path to add a new classical key type ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Future post-quantum schemes are addressed only through the optional module after MIGRA ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).
- Compatibility with specific commercial devices, password managers and hardware wallets (including WebAuthn `clientDataJSON` layouts and EIP-712 domains without `chainId`) is not yet verified on real hardware ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).
- Post-quantum protection depends on whether the chosen devices can hold SLH-DSA keys ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

**Status.** The four verifiers are implemented in `v0.1.0`; formal audit and real-device compatibility testing remain pending ([milestones](milestones.md)). Unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses heterogeneous classical signature types inside a single threshold account. Public precedents include:

- Porto/Ithaca account: <https://raw.githubusercontent.com/ithacaxyz/account/main/src/IthacaAccount.sol> (accessed 2026-11-13)
- OpenZeppelin multisig contracts: <https://docs.openzeppelin.com/contracts/5.x/multisig> (accessed 2026-11-13)

---

## 5. Optional fourth key

**What it does.** An account starts with three or four keys. With three, the holder can add a fourth later. The fourth key holds the same authority as the other three and can be removed later. No operation can reduce an account to two keys or expand it to five ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

**Why it matters.** Adding a fourth key increases redundancy without changing the threshold: with four equal keys and a threshold of two, the account survives the loss of two keys ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

**How it works.** `ADD` is valid only on a three-key account for slot index 3 and requires two current classical votes plus a possession proof from the incoming key on the same configuration digest ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). `REMOVE` is valid only on a four-key account for slot index 3 and requires two current classical votes; removing a different slot requires removing slot 3 and replacing the target slot with the former fourth key (two blocks, designed for one user confirmation; not yet verified on real signing devices). Removing the fourth classical key leaves the four-position post-quantum reserve untouched ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). Once active, every classical spend opens four slots instead of three.

**Guarantees.**

- At birth, the fourth key signs its own `BIRTH` proof. A later `ADD` requires two current votes and the incoming key’s possession proof ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- No operation takes the account below three keys or above four ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- Removing the fourth key never alters or removes any post-quantum fingerprint ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

**Declared limits.**

- Two compromised classical keys can still spend in a four-key account, just as in a three-key account ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Status.** Implemented since `v0.1.0`; formal audit pending, local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses quorum-authorized key addition with an incoming-key proof of possession under a fixed threshold. Public precedents include the threshold designs cited in [section 3](#3-any-two-of-three-or-four-equal-keys) and:

- Aptos rotation proof challenge: <https://github.com/aptos-labs/aptos-core/blob/1d2c26bf0cd60b55aa3c36dc535c8ef52ef33c0d/aptos-move/framework/aptos-framework/sources/account.move> (accessed 2026-11-13)

---

## 6. Configuration commitment with hash openings

**What it does.** The account does not store its classical public keys in contract storage. It stores a single 32-byte state word — packing counters, flags and the high 192 bits of a configuration commitment — and, in a separate storage slot, the full 256-bit post-quantum root. Every operation supplies a hash opening that matches the stored state ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word)).

**Why it matters.** Storage stays fixed and small: an ordinary classical spend reads and writes only the 32-byte state word and never reads post-quantum storage. Keys remain off chain until they sign, and the same hashing structure yields the same commitment on every network ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.5](spec/spec-part-02.md#55-write-invariants)).

**How it works.** Each classical slot is hashed with its key type (`slotHash`). A separate domain-tagged hash (`X`) binds the 256-bit post-quantum root and a 32-byte salt (zero at creation, refreshed on every classical configuration change). The configuration commitment (`c`) hashes the slot count, all slot hashes and `X` under distinct domain tags outside the key-type range so preimages of different kinds cannot collide ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Initialization sets the `ANCHORED` and `ROTATED` flags together and stores the upper 192 bits of `c` in `STATE_SLOT` alongside the full 256-bit post-quantum root in `PQ_ROOT_SLOT`. Every operation that exposes a post-quantum root must match the full 256-bit stored root ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word)).

**Guarantees.**

- Ordinary classical spends write only `STATE_SLOT` and never read `PQ_ROOT_SLOT` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.5](spec/spec-part-02.md#55-write-invariants)).
- Any operation that reads or mutates the reserve checks the full 256-bit `PQ_ROOT_SLOT`, so a collision on the truncated 192-bit commitment cannot swap the post-quantum reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).
- Overflow checks run before every counter increment: up to `2^40 - 1` spends, `65,535` (`2^16 - 1`) classical changes, `2^32 - 1` reserve changes and `2^32 - 1` post-quantum module changes per account copy ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

**Declared limits.**

- Derived binding strength is 160 bits on an uninitialized address before creation and 192 bits for the classical commitment after initialization; formal cryptographic qualification of the binding and hash assumptions remains pending ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- A classical public key becomes visible in calldata at its first signature, as with any ordinary externally owned address after its first transaction ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Clients must rebuild transport openings when delivering signed changes across networks whose state differs ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).
- After a post-quantum certificate is applied inside MIGRA or in post-quantum mode, the classical commitment is no longer maintained; current post-quantum state is read from `pqRoot()` and events ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.9](spec/spec-part-03.md#79-recovery)).

**Status.** Implemented since `v0.1.0`; formal audit pending, local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Not assessed: outside the scope of the prior-art research. The prior-art review assessed deterministic `CREATE2` commitment to initial configuration ([section 1](#1-same-address-on-every-evm-network-by-construction)) and history-based recovery ([section 9](#9-recovery-from-the-chain-without-a-project-server)), not the internal commitment and state-word layout itself.

---

## 7. Proof of possession for every new key

**What it does.** No key enters an account without signing an on-chain proof of possession: every classical key and every nonzero fingerprint signs at creation, every incoming classical key signs its `REPLACE` or `ADD` digest, and every incoming fingerprint signs its reserve addition or post-quantum certificate digest ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

**Why it matters.** On-chain possession proofs block mistyped addresses, unspendable backup slots and duplicated keys before they can silently degrade the threshold, confirming that every registered key can sign from its first day ([concepts](concepts.md)).

**How it works.** Each possession proof signs a domain-separated digest bound to the account address, the full target configuration (or old and new post-quantum roots), the slot or reserve position, and the incoming key's hash ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). The incoming key never counts as one of the two current signers authorizing its own addition or replacement ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

**Guarantees.**

- Every classical slot in an initialized account has produced a verified on-chain possession signature ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- Every fingerprint in every installed post-quantum reserve has produced a verified on-chain SLH-DSA signature — at creation, in a reserve addition, or in a certificate ([Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

**Declared limits.**

- A possession proof authenticates registration of the specified message; it does not prove cryptographic independence of signatures from correlated or third-party keys, nor does it guarantee future availability of the private key ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).

**Status.** Classical and post-quantum possession proofs at creation, in reserve additions, and in certificates are implemented in `v0.1.0`; formal cryptographic and audit qualification remains pending, local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses on-chain proofs of possession for incoming keys at creation and rotation. Public precedents include:

- Aptos rotation proof challenge: <https://github.com/aptos-labs/aptos-core/blob/1d2c26bf0cd60b55aa3c36dc535c8ef52ef33c0d/aptos-move/framework/aptos-framework/sources/account.move> (accessed 2026-11-13)
- Hedera key rotation (`CryptoUpdate`): <https://cdn.jsdelivr.net/npm/@hashgraph/proto@1.0.0/src/proto/CryptoUpdate.proto> (accessed 2026-11-13)
- KERI specification: <https://trustoverip.github.io/kswg-keri-specification/> (accessed 2026-11-13)
- EIP-8450: <https://eips.ethereum.org/EIPS/eip-8450> (accessed 2026-11-13)

---

## 8. Key changes signed once and delivered to every network (lazy delivery)

**What it does.** A classical key change is signed once and remains valid on every eligible EVM network, including networks reached years later. When the user next acts on a lagging network, pending changes are delivered in order inside that spend ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [multichain](multichain.md)).

**Why it matters.** Replacing a lost device does not require separate signatures per network, a cross-chain bridge, a central registry on Ethereum, or gas on every network at the moment of replacement.

**How it works.** Configuration-change digests carry no `chainId` and no expiry. They bind the account address, the next `updateNonce`, the operation (`REPLACE`, `ADD`, `REMOVE` or `INIT_RESERVE`), the slot index, the target subject and a fresh `newSalt` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). A combined `updateAndSpend` operation stages one or more signed change blocks through `GlauxCold` and then verifies and executes the final spend against the resulting state in `GlauxAccount`, atomically in one transaction ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Any party holding the signed blocks can deliver them, and the strict `updateNonce + 1` rule enforces a single order.

**Guarantees.**

- One signed configuration change applies on every eligible network in a single strict order ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- Pending key changes and a spend execute atomically in one transaction ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- Submitters cannot reorder, skip or forge changes ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Declared limits.**

- On a lagging network that has not yet received a key change, the old keys remain valid there until delivery ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Signing two different changes for the same `updateNonce` (equivocation) forks the account across networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- If public artifacts (creation data and signed changes) are lost and no RPC retains the chain history, future networks can become unreachable for the account ([Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Gas is still required on each network where a transaction is submitted ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- Each account copy accepts at most 65,535 (`2^16 - 1`) classical configuration changes ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

**Status.** Classical key changes and combined lazy delivery with spending are implemented in `v0.1.0`; formal audit pending, local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses chain-agnostic, counter-ordered configuration synchronization delivered lazily across networks. Public precedents include:

- Sequence Light State Sync: <https://sequence.xyz/blog/sequence-wallet-light-state-sync-full-merkle-wallets> (accessed 2026-11-13)
- Porto/Ithaca orchestrator: <https://raw.githubusercontent.com/ithacaxyz/account/v0.4.7/src/Orchestrator.sol> (accessed 2026-11-13)
- EIP-8130 (revision of 2026-04-04): <https://raw.githubusercontent.com/ethereum/EIPs/2a01729a0f/EIPS/eip-8130.md> (accessed 2026-11-13)

---

## 9. Recovery from the chain, without a project server

**What it does.** With any two valid keys, the holder replaces lost keys and delivers the change across networks. Any compliant client can reconstruct the account's current configuration and replayable history from on-chain data alone, without app backups and without a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery), [multichain](multichain.md)).

**Why it matters.** The account continues to work even if the wallet app, a device vendor or the glaux project disappears. Unlike custodial-assisted or guardian-based consumer wallets, recovery requires no provider share, guardian or waiting period ([comparison](comparison.md)).

**How it works.** Initialization emits `Configured` with the full initial configuration, and every classical or reserve change emits `KeyChanged` or `PqChanged`. Initialization also emits `Discover(bytes32 indexed slotHash)` for each slot, and `REPLACE` and `ADD` emit it for the incoming key, so a holder who still controls a classical key can locate candidate accounts by slot hash; because any contract can emit a spoofed `Discover`, clients fix one block `B` and accept an emitter only if, at `B`, its code is the canonical 52-byte clone runtime, `ANCHORED` is set, `MODE_PQ` is clear, and the slot hash holds a seat in the active configuration reconstructed from the account's own events ([Specification §7.9](spec/spec-part-03.md#79-recovery), [client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). A permissionless `publishConfig` operation verifies a `HashOpening` against the current commitment and full post-quantum root and emits `Configured` at most once per `(updateNonce, pqEpoch)` state on each copy (replaying the same state reverts with `Duplicate`) ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.9](spec/spec-part-03.md#79-recovery)). Signed creation segments and change blocks sit in the calldata of the transactions that applied them, so a client can extract them and replay them on lagging or newly reached networks without new signatures. Current post-quantum state is reconstructed from `pqRoot()`, the initial `Configured` event and `PqChanged` events, verified against the full stored root ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

**Guarantees.**

- Any two valid keys recover from lost keys with no guardian, vendor or waiting period ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- No app history and no project-operated key or recovery server are required ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §7.9](spec/spec-part-03.md#79-recovery)).
- Creation data recorded on one network can be read from chain history and reused on other networks without re-signing ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

**Declared limits.**

- With a single key, nothing can be recovered. Every operation needs two keys of the same group (two classical keys before MIGRA, or two keys of the post-quantum reserve to authorize MIGRA and post-quantum spending) ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.9](spec/spec-part-03.md#79-recovery)); see [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).
- Recovery from the chain requires accessible on-chain history: RPC endpoints that prune logs or transactions can hide needed data, and authorizations that were never published on chain cannot be reconstructed from chain data alone ([Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- `publishConfig` must be sent on its own, never batched with value or other calls, because a concurrent first publication of the same state reverts the batch with `Duplicate` ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- After a post-quantum certificate is applied inside MIGRA or in post-quantum mode, `publishConfig` fails with `BadConfig` because the classical commitment is no longer updated; post-quantum state is read via `pqRoot()` and events instead ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

**Status.** On-chain recovery paths (`publishConfig`, events and calldata replay) are implemented in `v0.1.0`; formal audit remains pending. The alpha TypeScript client SDK `@glaux-eth/sdk` (`0.1.0-alpha.0`, [TypeScript SDK](sdk.md#recovery)) ships in `v0.4.0` with recovery descriptors, chain reconstruction, and authenticated discovery; npm publication, a recovery planner, and a full end-user wallet client remain on the roadmap ([milestones](milestones.md)). Unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Known technique: glaux uses on-chain event and calldata history to reconstruct account state and replay configuration changes. Public precedents include:

- Sequence chained signatures: <https://raw.githubusercontent.com/0xsequence/wallet-contracts/master/contracts/modules/commons/submodules/auth/SequenceChainedSig.sol> (accessed 2026-11-13)
- `coinbase-smart-wallet-rescue`: <https://registry.npmjs.org/coinbase-smart-wallet-rescue> (accessed 2026-11-13)
- ERC-8403 (Account Authority Lifecycle): <https://ethereum-magicians.org/t/erc-8403-account-authority-lifecycle/29570> (accessed 2026-11-13)

---

## 10. Post-quantum ready from day one: fingerprints in the address

**What it does.** At creation, up to four fingerprints of SLH-DSA-SHA2-128s public keys (FIPS 205) are committed into the account address. The account is **post-quantum ready from day one** (quantum protection built in from birth): the fingerprints are part of the account from creation, and the holder can later move the account with MIGRA ([section 12](#12-migra-a-post-quantum-migration-the-user-decides)) to post-quantum keys only, with no server and no change of address ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [post-quantum](post-quantum.md)).

**Important limit.** This does not mean the account is quantum-resistant before MIGRA. Until MIGRA takes effect on a network, ordinary spending uses classical curve signatures, and whoever breaks those signatures first can spend and rotate classical keys on that network. No proven quantum resistance is claimed; formal post-quantum proofs (including quantum random oracle model analysis) are deferred roadmap work ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates), [milestones](milestones.md)).

**Why it matters.** Ordinary spending pays only classical verification costs because it never runs post-quantum verification ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Binding the fingerprints into the address from creation keeps the post-quantum reserve out of reach of a later attacker who compromises classical keys once at least two fingerprints are registered ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

**How it works.** Each fingerprint (`keyId`) is `keccak256(pk)` of a 32-byte SLH-DSA-SHA2-128s public key. Four reserve positions and a 32-bit epoch hash to `pqRoot`, which enters the creation commitment (and thus the `CREATE2` address) and is stored in full in `PQ_ROOT_SLOT` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Every nonzero fingerprint signs a creation proof using Pure SLH-DSA-SHA2-128s with an empty context directly over the 32-byte digest, with no external prehash, verified via `GlauxChecks` and `GlauxSlhVerifier` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Draft schemes without ACVP vectors (such as SLH-DSA-SHA2-128-24), ML-DSA fingerprints and draft-EIP schemes are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

**Guarantees.**

- Fingerprints are bound into the account address from creation and stored in full in `PQ_ROOT_SLOT` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- Ordinary classical spending performs zero post-quantum verification ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- Classical keys alone can never alter or remove registered fingerprints; with two or more fingerprints, two compromised classical keys cannot replace the reserve ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

**Declared limits.**

- Before MIGRA, spending uses classical signatures and whoever breaks them first can spend; no proven quantum resistance is claimed ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Fewer than two fingerprints grant no post-quantum authority; accounts with zero or one fingerprint have reduced protection ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- Coverage depends on the user's hardware: the contract cannot certify whether a device can hold an SLH-DSA key ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- Creation with fingerprints uses the native path only; ERC-4337 mempool rules cannot admit it ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

**Status.** Implemented since `v0.1.0` (creation with post-quantum fingerprints, conservative reserve additions, certificates, and MIGRA); formal cryptographic qualification remains pending, and `v0.4.0` is local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Combination of known elements: glaux combines classical spending keys with a separately governed post-quantum reserve committed into the account address at creation. Related public precedents include:

- Bitcoin fallback proposal (bitcoindev, 2024-12-15): <https://groups.google.com/g/bitcoindev/c/8O857bRSVV8> (accessed 2026-11-13)
- KERI specification (pre-rotation): <https://trustoverip.github.io/kswg-keri-specification/> (accessed 2026-11-13)
- Sei SIP-5: <https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md> (accessed 2026-11-20)

---

## 11. A post-quantum reserve with its own governance

**What it does.** Up to four fingerprints form a post-quantum reserve whose positions are independent of the classical key slots. Once the reserve holds at least two distinct fingerprints, only two current post-quantum keys can modify it; classical keys can never change or remove an existing fingerprint ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

**Why it matters.** Separating reserve governance from classical spending keeps an attacker who breaks or steals classical keys from replacing the migration keys, while still letting the user rotate post-quantum devices over time without changing the account address ([post-quantum](post-quantum.md)).

**How it works.** While the reserve has fewer than two fingerprints (`0` or `1`), two current classical keys can execute a conservative reserve addition (`INIT_RESERVE`) that adds distinct fingerprints only into empty positions, accompanied by an SLH-DSA possession proof for each added fingerprint; existing fingerprints cannot be removed, replaced or moved ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Once the reserve holds two or more fingerprints, `INIT_RESERVE` closes permanently — even if post-quantum keys are later lost — and every reserve change requires a post-quantum certificate signed by two current post-quantum keys (`PqPair`), plus an SLH-DSA possession proof for every fingerprint absent from the previous reserve ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). Certificates omit `chainId` and expiry, can be chained in order, and can be delivered standalone (reconstructing the transport opening if needed while classical mode is active) or attached in front of MIGRA. Every reserve change increments the 32-bit `pqEpoch` so roots never repeat ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

**Guarantees.**

- Two distinct fingerprints establish post-quantum authority; three or more tolerate the loss of one post-quantum key ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- Classical keys can never alter or remove existing fingerprints ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- Every reserve change increments `pqEpoch`, preventing root reuse and certificate replay ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- Every installed fingerprint has produced a valid on-chain SLH-DSA signature ([Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

**Declared limits.**

- With exactly two fingerprints, losing one post-quantum key permanently loses post-quantum authority ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- While fewer than two fingerprints are registered, two compromised classical keys can add their own fingerprints and gain post-quantum authority or block the path ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Replacing the device that holds the sole fingerprint requires care: adding only one fingerprint alongside an unavailable old fingerprint permanently locks out post-quantum authority on that account ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- An undelivered certificate exists only off chain; losing it after wiping the old signer can lose a live fingerprint, and old fingerprints remain valid on lagging networks until delivery ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Signing two conflicting certificates from the same root forks networks; before MIGRA, a standalone certificate opens the classical commitment and can be delayed by classical rotations (though MIGRA with pending certificates attached does not depend on the classical commitment) ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

**Status.** Reserve additions and certificates are implemented in `v0.1.0`; formal cryptographic qualification remains pending, local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Combination of known elements: glaux combines pre-committed fallback keys with independent threshold rotation and epoch-ordered certificates. Related public precedents include:

- KERI specification: <https://trustoverip.github.io/kswg-keri-specification/> (accessed 2026-11-13)
- Bitcoin fallback proposal (bitcoindev, 2024-12-15): <https://groups.google.com/g/bitcoindev/c/8O857bRSVV8> (accessed 2026-11-13)

---

## 12. MIGRA: a post-quantum migration the user decides

**What it does.** MIGRA switches an account, on each network where it is delivered, to post-quantum authorization only. Two current post-quantum keys sign it from any compliant client, with no server, no administrator and no change of address ([Specification §6.4](spec/spec-part-02.md#64-migra), [post-quantum](post-quantum.md)).

**Important limit.** MIGRA is a user decision and a race on each network: there is no automatic alarm (no "quantum canary"), and whoever breaks classical signatures before MIGRA arrives on a network can spend there. No proven quantum resistance is claimed ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

**Why it matters.** If classical elliptic-curve signatures become unsafe, the holder can disable all classical paths on every network without moving assets, without opening a new address and without depending on any third party ([Specification §6.4](spec/spec-part-02.md#64-migra)).

**How it works.** MIGRA runs through `GlauxCold` and `GlauxChecks` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). It applies up to four pending post-quantum certificates attached in front, verifies two SLH-DSA signatures (`PqPair`) over a digest binding the resulting post-quantum root and an optional module address and code hash, sets `MODE_PQ` irreversibly in `STATE_SLOT`, and records the optional module pair if provided (the module code need not exist yet on that network). Both MIGRA and its attached certificates use `PqOpening`, which checks only `PQ_ROOT_SLOT` and ignores the classical commitment, so intervening classical key changes do not invalidate a signed MIGRA. MIGRA uses neither `ecrecover` nor the P-256 precompile, and omits `chainId` and expiry so anyone holding the signed payload can deliver it on every network ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

**Guarantees.**

- Only the user's two post-quantum keys authorize MIGRA; the contract never triggers migration on its own and reads no external signal ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- Works without `ecrecover` or the P-256 precompile, even after a network fork that removes them ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- Once MIGRA executes on a network, every classical operation — native spend, configuration change, and classical ERC-4337 and ERC-1271 verification — is refused on that network while the account keeps its address; ERC-4337 and ERC-1271 then answer only through an admissible post-quantum module ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).
- Chain-agnostic: anyone holding the signed MIGRA message can deliver it on any eligible network whose reserve root matches ([Specification §6.4](spec/spec-part-02.md#64-migra)).

**Declared limits.**

- MIGRA is a race per network with no automatic alarm; until it lands on a network, classical spending remains open there ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Requires at least two available post-quantum keys ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- Signing two conflicting MIGRA messages from the same root forks networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- No proven quantum resistance is claimed ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

**Status.** Implemented since `v0.1.0` (post-quantum threshold migration and permanent classical spend cutoff); formal cryptographic qualification remains pending, and `v0.4.0` is local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Combination of known elements: glaux combines a chain-agnostic, threshold-authorized migration with permanent disabling of classical paths at the same address. Related public precedents include:

- Sei SIP-5: <https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md> (accessed 2026-11-20)

---

## 13. After MIGRA: built-in post-quantum spending and an optional module

**What it does.** After MIGRA, a built-in post-quantum spend using two SLH-DSA signatures is always available. In addition, two post-quantum keys can install, replace or remove an optional post-quantum module to adopt a cheaper everyday post-quantum signature scheme when one becomes practical ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

**Why it matters.** The account remains spendable immediately after migration with zero external module dependencies, while keeping a path to future everyday post-quantum schemes (such as a precompile-backed ML-DSA verifier) without changing the account address ([post-quantum](post-quantum.md)).

**How it works.** The built-in post-quantum spend (`SEL_PQ_SPEND`) runs directly in `GlauxAccount` (delegating verification to `GlauxChecks`), binds the current `PQ_ROOT_SLOT`, chain ID, shared `nonce`, expiry and signed call batch, enforces the re-entrancy `LOCK` and per-call gas minimums, and serves as the permanent fallback ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). Installing or changing the optional module (`SEL_PQ_MODULE`) requires two post-quantum signatures, carries no `chainId`, and increments a 32-bit `moduleEpoch` (even on removal). For non-empty unknown calldata at any call value when `MODE_PQ` is set and `LOCK` is clear, the account forwards by `DELEGATECALL` to the installed module only if its address is non-zero, its deployed code is non-empty, its current `EXTCODEHASH` matches `MODULE_HASH_SLOT`, and its first three code bytes are not the EIP-7702 delegation designator prefix `0xef0100`; on return, the core verifies that protected state flags (`LOCK`, `ROTATED`, `UPGRADED`, `ANCHORED`, reserved bits, and non-downgrade of `MODE_PQ`) were not altered, that only the low 40 `nonce` bits of the state word changed, that the `nonce` and `moduleEpoch` advanced by at most 255 each, that the module pair is unchanged or valid under a new epoch, and that `PQ_ROOT_SLOT` is still nonzero ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

**Guarantees.**

- Built-in post-quantum spending stays available as a fallback if the optional module is missing, un-deployed on a network, or removed, as long as the state word and reserve root are intact ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- The account checks non-empty code, exact `EXTCODEHASH`, and the absence of an EIP-7702 `0xef0100` designator prefix on every call forwarded to the module, and fails closed on every port when any check fails (`NoModule()`, ERC-4337 validation `1` with zero prefund, ERC-1271 `0xffffffff`) ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

**Declared limits.**

- The optional module executes via `DELEGATECALL` with full access to account storage; a buggy or malicious module can leave an unopenable nonzero `PQ_ROOT_SLOT` or modify `PUBLISHED_SLOT` despite the per-frame checks ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- No everyday post-quantum module is qualified today; future everyday schemes are planned roadmap work ([milestones](milestones.md)).
- A certificate delivered ahead of an in-flight built-in post-quantum spend changes `PQ_ROOT_SLOT` and invalidates that spend, requiring a fresh signature ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

**Status.** Built-in post-quantum spending and optional module management are implemented in `v0.1.0`. A cheaper everyday post-quantum module is planned work on the public roadmap ([milestones](milestones.md)); local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Not assessed: outside the scope of the prior-art research.

---

## 14. Votes bound to their slot

**What it does.** Every classical signature in a two-key operation signs a vote digest bound to the operation, the account, the voter's slot index and the voter's authenticated slot hash, rather than signing only the bare operation digest ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Why it matters.** Separating the message signed by each slot — and separating voter messages from incoming-key possession proofs — tightens the structural argument that two valid signatures represent two distinct slot votes ([threat model](threat-model.md)).

**How it works.** For key types `1`–`3`, from any operation family's base digest `d_F`, each current classical voter at slot index `i` signs `vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8(i), h)))`, where `h` is the voter's authenticated `slotHash(kind, key)` from the pre-state configuration opening (for key replacement, the voter's pre-state slot hash, never the replacement hash); a `SECP256K1_EIP712` (`kind = 4`) voter signs the operation's readable EIP-712 vote struct (`GlauxConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, or `GlauxMessageVote`) carrying the operation fields together with `voterIndex = i` and `voterSlotHash = h` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). This applies across native spends, configuration changes, ERC-4337 user operations, ERC-1271 messages and two-curve authorization of the specified code-update channel when fewer than two fingerprints exist. Incoming classical candidate keys in `REPLACE` and `ADD` sign the base configuration domain (`d_CONFIG` for kinds `1`–`3`, or EIP-712 `GlauxConfig` for `kind = 4`), while added post-quantum keys in `INIT_RESERVE` sign `GlauxPqReserveKey` binding `d_CONFIG`, `oldPqRoot`, `newPqRoot`, position `i`, and `newKeyId[i]` rather than a vote digest ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Guarantees.**

- Distinct slots always sign distinct vote digests, and a voter signature cannot be replayed as an incoming-key possession proof or across slots ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).
- Under the specification's stated hash and unforgeability assumptions with at most one adversarial slot, at least one honest key must have signed for its own slot ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).

**Declared limits.**

- Slot-bound voting does not by itself close the general question of signature independence for correlated keys or keys supplied by a third party; non-transferability of votes against a second adversarial key remains an open assurance item before an audit ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

**Status.** Implemented since `v0.1.0` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)); formal cryptographic qualification remains pending ([milestones](milestones.md)), local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Not assessed: outside the scope of the prior-art research.

---

## 15. Signed batches with a per-call gas minimum

**What it does.** Every spend executes an ordered batch of calls signed by two keys. Each call in the batch carries a signed minimum gas budget (`minCallGas`), and the account aborts before invoking the call if that gas cannot be delivered ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

**Why it matters.** Multi-step actions — such as a token approval followed by a swap, or a key change combined with a transfer — run atomically in one transaction, designed for one user confirmation that has not yet been verified on real signing devices. A submitter cannot pass barely enough gas to make an inner call silently fail while keeping the rest of the batch ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

**How it works.** The spend digest binds `chainId`, account, `nonce`, non-zero `validUntil` expiry and the hash of all calls (target, value, `minCallGas` and data hash) ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Every call executes as a plain `CALL` (never `DELEGATECALL`), any reverting call rolls back the entire spend, and a `LOCK` bit in `STATE_SLOT` blocks re-entering the account during execution ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). Before each call, the account checks that remaining gas — after subtracting a fixed worst-case overhead constant and applying the EVM 63/64 forwarding rule — still meets the call's signed `minCallGas`, reverting with `BadState` before the call if not ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). On the native path, the submitter fronts the transaction fee in the network's native currency. An ordinary call in the signed batch can refund the submitter in that currency, with no dedicated refund mechanism.

**Guarantees.**

- Spends bind chain ID, account, nonce, mandatory expiry and exact call parameters; any expired or zero-expiry spend is rejected ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- Calls are plain `CALL`s only, all-or-nothing, protected by a re-entrancy lock ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- Each call receives at least its signed gas minimum when the overhead bound holds for the network and fork ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

**Declared limits.**

- The per-call gas minimum guarantees the signed gas budget, not the application-level outcome: a call to an address without code can succeed, and a target contract can catch an internal failure and still return success. Clients must inspect receipts and target events ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- The overhead constant must be qualified per network and EVM fork; a network where it does not bound the pre-call costs is not qualified for spending ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- A submitter can censor or delay a signed spend within its expiry window ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Status.** Implemented since `v0.1.0`; per-network and per-fork gas-bound qualification and comparative fee measurements remain pending ([milestones](milestones.md)). Unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Not assessed: outside the scope of the prior-art research.

---

## 16. ERC-4337 support

**What it does.** The account works with ERC-4337 through EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`, fixed in code) under the same two-key threshold. Accounts without post-quantum fingerprints can also be initialized during validation of their first user operation ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

**Why it matters.** Wallet integrators can use bundlers and paymasters where convenient without tying the account to them: the native transaction path remains available at all times ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

**How it works.** Two classical keys sign slot-bound votes over a digest binding the EntryPoint `userOpHash` and a non-zero `validUntil` expiry (enforced by EntryPoint without calling `TIMESTAMP` during validation) ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Execution calldata carries `expectedConfig` and `expectedUpdateNonce`, both covered by `userOpHash`; `execute4337` checks both against current storage before executing any call, so a key change earlier in the same bundle invalidates later user operations validated under the old configuration ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). On valid ABI inputs, `validateUserOp` wraps decoding through `decodeValidation` so parsing, signature or backend errors return validation failure (`1`) rather than reverting, and, at the prefund step, attempts to send any nonzero `missingAccountFunds` from the account's native balance only to `EntryPoint` and only when anchored. The wrapper ignores the call result ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

**Guarantees.**

- Fixed EntryPoint v0.7 integration while keeping the native path independent of ERC-4337 ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- Execution checks `expectedConfig` and `expectedUpdateNonce` before any call, preventing stale user operations from executing after an intra-bundle key change ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

**Declared limits.**

- Runtime bundler acceptance of the P-256 precompile during validation is not established: source inspection of five open-source bundlers found that four refuse P-256 precompile calls during validation under default settings and one accepts them. The native path is unaffected ([milestones](milestones.md)).
- Creation with post-quantum fingerprints is inadmissible under canonical ERC-4337 mempool rules (ERC-7562 limits user operations to 8,192 bytes and 500,000 verification gas, whereas a pair of SLH-DSA-SHA2-128s signatures with public keys and slot indices alone is 15,778 bytes) and uses the native path only ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- ERC-4337 creation without fingerprints can be griefed once per account and network by deploying the clone first ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- Declared deviation from ERC-4337 factory rules: `GlauxEntry` does not restrict callers to `senderCreator`, because that check does not prevent front-running and would break native creation and ERC-6492 simulation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- After MIGRA, classical ERC-4337 validation is closed: `validateUserOp` delegates only to an admissible post-quantum module (EntryPoint caller, `ANCHORED` set, `LOCK` clear), and otherwise returns `1`. Execution uses a module selector. The classical `execute4337WithCallGas` selector reverts with `BadState()` ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

**Status.** Implemented since `v0.1.0`; runtime bundler acceptance per network is on the public roadmap ([milestones](milestones.md)); local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Published standard: glaux implements ERC-4337 (glaux-specific validation bindings were not assessed for prior art). Public references:

- ERC-4337: <https://eips.ethereum.org/EIPS/eip-4337> (accessed 2026-11-13)
- ERC-7562 (Validation Scope Rules): <https://eips.ethereum.org/EIPS/eip-7562> (accessed 2026-11-24)

---

## 17. Message signatures and sign-in (ERC-1271, ERC-6492)

**What it does.** The account signs off-chain messages under the same two-key threshold and verifies them through ERC-1271, letting users sign in to applications with the actual account at no gas cost. For an account not yet deployed on a network, the specification is designed to be compatible with ERC-6492 verifiers by simulating full creation through `GlauxEntry` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

**Why it matters.** Off-chain authentication and signed messages enforce the same two-key rule as on-chain spending, so a single compromised key cannot forge a sign-in or off-chain order ([concepts](concepts.md)).

**How it works.** `isValidSignature(bytes32 hash, bytes signature)` is declared `nonpayable` and keeps the standard `0x1626ba7e` selector and return convention; verifiers call it off chain with `eth_call` at no gas cost ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). On an un-upgraded account, the base wrapper invokes `decodeValidation` via `STATICCALL` inside a generic catch, returning `0x1626ba7e` only when the account is anchored, `MODE_PQ` and `UPGRADED` are clear, `validUntil` is non-zero and unexpired, the commitment matches, and two classical slot votes verify over the digest binding `chainId`, `hash` and `validUntil`. On any failure it returns `0xffffffff` without writing state ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). After MIGRA, the base wrapper no longer runs: the call delegates to an admissible post-quantum module when the account is `ANCHORED` (including callbacks while `LOCK` is set) and otherwise returns `0xffffffff` ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). For an absent or uninitialized clone, the design wraps full creation calldata for `GlauxEntry` in an ERC-6492 payload so the verifier simulates creation before checking the signature ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

**Guarantees.**

- Two distinct classical keys are required; off-chain verification with `eth_call` costs no gas and writes no storage ([Specification §5.5](spec/spec-part-02.md#55-write-invariants), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- After MIGRA, classical verification is refused; `isValidSignature` answers only through an admissible post-quantum module and otherwise returns `0xffffffff` ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

**Declared limits.**

- A signed message leaves no nonce trace on chain; clients must present ERC-1271 signing as an authorization, not a harmless gesture ([Specification §7.3](spec/spec-part-03.md#73-message-signatures), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- The ERC-6492 path passes local end-to-end tests against `GlauxEntry` (`test/entry/GlauxErc6492E2E.t.sol`) and counterfactual `eth_call` probes against the earlier pre-`v0.4.0` candidate DAG of `2026-12-08` on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia; external third-party ERC-6492 verifiers on public networks remain unverified, and accounts with post-quantum fingerprints stay outside ERC-6492 ([milestones](milestones.md)).
- A direct `CALL` sending positive ETH to `isValidSignature` reverts by construction because the function is `nonpayable` ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

**Status.** ERC-1271 is implemented in `v0.1.0`; formal audit remains pending. ERC-6492 compatibility is verified locally end to end against `GlauxEntry` (`test/entry/GlauxErc6492E2E.t.sol`) and via counterfactual `eth_call` probes against the earlier pre-`v0.4.0` candidate DAG of `2026-12-08` on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia, while external third-party ERC-6492 verifiers on public networks remain unverified ([milestones](milestones.md)). Unaudited.

**Cost.** Free when checked off chain with `eth_call`.

**Prior art.** Published standard: glaux implements ERC-1271 and is designed for compatibility with ERC-6492 verifiers (glaux-specific details were not assessed for prior art). Public references:

- ERC-1271: <https://eips.ethereum.org/EIPS/eip-1271> (accessed 2026-11-13)
- ERC-6492: <https://eips.ethereum.org/EIPS/eip-6492> (accessed 2026-11-13)

---

## 18. Receiving is always possible

**What it does.** The account receives native value and standard tokens at any time, including before the clone is deployed on a network ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

**Why it matters.** Anyone can send ETH or tokens to an account address as soon as the address is derived, without waiting for an activation transaction or worrying about low-gas payout contracts ([concepts](concepts.md)).

**How it works.** On empty calldata, the 52-byte minimal proxy clone returns immediately without delegating to `GlauxAccount`, so plain transfers forwarding only the 2,300-gas stipend (`transfer()` and `send()`) succeed ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). The account implements stateless receive hooks for ERC-721 (`onERC721Received`) and ERC-1155 (`onERC1155Received`, `onERC1155BatchReceived`), reports ERC-165 support for them, and exposes an empty `pure` ERC-777 `tokensReceived` function without ever registering in ERC-1820 ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). Non-empty calldata with no known selector and positive `msg.value` accepts value and returns empty before reading `LOCK` or forwarding to any module ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets), [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

**Guarantees.**

- Plain ETH transfers (including 2,300-gas stipends) and ERC-721/ERC-1155 callbacks succeed without reading `LOCK` or writing state ([Specification §5.5](spec/spec-part-02.md#55-write-invariants), [Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

**Declared limits.**

- Funds sent before account creation can become inaccessible if the required creation proofs can no longer be produced ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Funds sent by mistake directly to the shared implementation address (`GlauxAccount`) cannot be recovered by any account, because no account can be initialized at that address; clients must display the clone address only ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

**Status.** Implemented since `v0.1.0`; formal audit pending, local-test-bench-only and unaudited.

**Cost.** Not applicable.

**Prior art.** Not assessed: outside the scope of the prior-art research.

---

## 19. An immutable core with no administrator

**What it does.** No contract in the system has an owner, an administrator function or a global pause switch. The core runtime is immutable and reproducible from source alone ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

**Why it matters.** Neither the project nor any third party can freeze, upgrade or redirect an account without the account's own authorized keys ([threat model](threat-model.md)).

**How it works.** To stay within EVM bytecode-size constraints while keeping every critical path immutable, the core is split across three deterministically deployed contracts with no owners or proxy switches: `GlauxAccount` (dispatch, hot paths, `LOCK`, call execution, built-in post-quantum spending), `GlauxCold` (infrequent core transitions reached only via fixed `DELEGATECALL`, containing no `CALL`, `DELEGATECALL`, `CREATE` or `SELFDESTRUCT` opcodes), and `GlauxChecks` (pure verification predicates reached via `STATICCALL`, containing no storage, logging or value-transfer opcodes) ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The constructors of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` bind `P256SoftVerifier` by the compile-time literal `P256_SOFT_HASH`, `GlauxChecks`'s constructor also binds `GlauxSlhVerifier` by the compile-time literal `SLH_VERIFIER_HASH` alongside `P256_SOFT_HASH`, the constructors of `GlauxCold` and `GlauxAccount` also bind `GlauxChecks` and `GlauxCold` by compile-time `EXTCODEHASH` literals, and CI locks all runtime code hashes against the source. The account exposes exactly 12 public ABI functions (`validateUserOp`, `isValidSignature`, `supportsInterface`, the three ERC-721/ERC-1155 hooks, `tokensReceived`, `state()`, `module()`, `initHash()`, `pqRoot()`, and `decodeValidation`); every other operation enters `fallback` under a closed compact binary grammar that rejects any trailing byte or unlisted construct ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

**Guarantees.**

- No administrator, owner or global switch exists in any component ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- Bytecode is reproducible from source and verified by a code-hash lock ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- Closed external surface: 12 public ABI functions and an exact-consumption compact grammar ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

**Declared limits.**

- Immutability means defects in deployed contracts can be addressed only through the specified code-update channel (which is off in `v0.4.0`, [section 21](#21-code-update-channel-specified-not-active)) or by moving funds to a fresh account.
- The account trusts each network's P-256 precompile at `0x100` ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Status.** The immutable three-contract core split (`GlauxAccount`, `GlauxCold`, `GlauxChecks`) is implemented in `v0.1.0`; formal audit pending, local-test-bench-only and unaudited ([milestones](milestones.md)).

**Cost.** Not applicable. In `v0.4.0`, runtime sizes are: `GlauxAccount` 20,876 B (unlinked initcode 21,458 B; `v0.3.0` was 20,366 B / 20,948 B), `GlauxChecks` 18,121 B (initcode 18,428 B; 18,403 B at the `v0.3.0` tag, before the `SLH_VERIFIER_HASH` constructor pin was embedded, with the runtime unchanged), `GlauxCold` 15,276 B (initcode 15,596 B), `GlauxEntry` 5,428 B (unlinked initcode 5,773 B; `v0.3.0` was 5,710 B), `GlauxSlhVerifier` 2,058 B (initcode 2,086 B), and the software P-256 verifier 3,470 B (initcode 3,497 B), all below the EIP-170 limit of 24,576 B and checked under Osaka in CI ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification)).

**Prior art.** Not assessed: outside the scope of the prior-art research.

---

## 20. P-256 on any EVM network: precompile first, software fallback

**What it does.** P-256 and WebAuthn signatures are verified through the network's P-256 precompile at `0x100` where available, and through a deterministically deployed software verifier where the precompile is absent ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.2](spec/spec-part-02.md#52-key-types)).

**Why it matters.** Passkeys and device secure elements work across EVM networks without restricting the account to networks that already ship the precompile ([keys and signatures](keys-and-signatures.md)).

**How it works.** On every P-256 verification, the account calls address `0x100` and accepts the result only if it returns exactly one 32-byte word equal to `1` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Otherwise, the account probes `0x100` with a known valid test vector and, only if `0x100` accepts it, probes again with the same vector after flipping the lowest digest bit. `0x100` is treated as present only if it accepts the first probe and refuses the second; in every other case `P256SoftVerifier` decides. `P256SoftVerifier` is a deterministically deployed MIT-licensed open-source verifier using the same 160-byte input format as RIP-7212, pinned in every core constructor by `P256_SOFT_HASH` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.2](spec/spec-part-02.md#52-key-types)). Both backends must agree on malformed keys, coordinates and scalars; low-`s` normalization is not enforced on P-256, because replay protection relies on counters rather than signature bytes ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

**Guarantees.**

- Malformed or non-canonical precompile return data is always rejected ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- Genuine invalid signatures on a network with `0x100` are rejected without silently falling back to software verification ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

**Declared limits.**

- A hostile or broken network whose `0x100` precompile wrongly returns `1` on the first call would accept any P-256 signature, because the probe runs only after a rejection; the account trusts the network's precompile ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- On networks without `0x100`, software P-256 verification is substantially more expensive than precompile verification; the software path must be qualified and measured separately per network ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [milestones](milestones.md)).
- Runtime ERC-4337 bundler support for `0x100` during validation is not established ([milestones](milestones.md)).

**Status.** Implemented since `v0.1.0`; qualification of networks without the `0x100` precompile is on the public roadmap ([milestones](milestones.md)), local-test-bench-only and unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)). The software P-256 path will be reported separately.

**Prior art.** Not assessed: outside the scope of the prior-art research. The precompile interface follows a published standard:

- EIP-7951 (Precompile for secp256r1 Curve Support): <https://eips.ethereum.org/EIPS/eip-7951> (accessed 2026-11-13)

---

## 21. Code-update channel (specified, not active)

**What it does.** The specification defines a user-authorized channel for replacing an account's execution module with a qualified replacement at the same address, with no administrator and no proxy chain. Activation is off in `v0.4.0` ([Specification §8](spec/spec-part-03.md#8-code-upgrades), [milestones](milestones.md)).

**Why it matters.** It provides a documented path for fixing critical defects or adopting improvements without changing the account address or moving assets, governed strictly by the account's own keys ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)).

**How it works.** The update authorization point lives inside the immutable core (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), ahead of any module forwarding ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)). It counts the current reserve from `PQ_ROOT_SLOT`: with two or more fingerprints, only two post-quantum keys (`PqPair`) can authorize an update; with fewer than two, two current classical keys authorize it through slot-bound votes. The chain-agnostic authorization binds the account, destination address, expected code hash, a strictly increasing 32-bit update version `n`, and the current authority. An update installs only on networks where the destination has deployed code matching the signed hash, adds at most one forwarding hop (`clone → immutable core → current module`), and replaces the previous destination in place rather than chaining modules. A separate transport tag (`0x01`) routes optional post-quantum spending modules directly from the immutable core without touching the update destination ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)).

**Guarantees.**

- Specified authorization, single-hop replacement and local code-hash verification rules only; activation is off in `v0.4.0` ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements), [milestones](milestones.md)).

**Declared limits.**

- **Not active in `v0.4.0`:** the `UPGRADED` flag stays reserved-zero and fails closed across all ports until a future qualified activation ([Specification §5.4](spec/spec-part-02.md#54-state-word), [milestones](milestones.md)).
- Any installed module executes via `DELEGATECALL` with full access to account storage ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- Because the core does not bound the gap between versions, signing an update with the maximum 32-bit version (`2^32 - 1`) permanently exhausts the update channel on any copy that receives it ([Specification §8.5](spec/spec-part-03.md#85-first-and-subsequent-upgrade-costs)).
- Activation and updated-account operating costs are unmeasured ([Specification §8.4](spec/spec-part-03.md#84-required-design-and-cost-model), [Specification §8.5](spec/spec-part-03.md#85-first-and-subsequent-upgrade-costs)).

**Status.** Specified; activation is off in `v0.4.0` and deferred to the public roadmap ([milestones](milestones.md)). Unaudited.

**Cost.** Comparable-operation measurements pending publication ([cost comparison](comparison.md#cost-comparison)).

**Prior art.** Explicitly outside the scope of the prior-art research; not presented as a glaux-specific mechanism.

---

## 22. Client safeguards

**What it does.** The specification defines a compact set of operational rules for wallets and clients that integrate glaux ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations), [client guidance](client-guidance.md)). They are client protections, not contract-level security assumptions: no contract guarantee depends on any particular app ([Specification §1.2](spec/spec-part-01.md#12-requirements)).

**Why it matters.** On-chain verification cannot see what a user is shown before signing, what artifacts are stored off chain, or whether a user is about to sign two conflicting updates for the same counter. Client safeguards close those operational gaps ([client guidance](client-guidance.md)).

**How it works.** Compliant clients follow these rules ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)):

- Journal every configuration change, certificate, MIGRA, module change and code update before signing, and refuse to sign conflicting authorizations for the same counter, root or epoch.
- Display the receiving address only after collecting all creation signatures under user confirmation, display the clone address (never the shared implementation address), and show receiving only on qualified networks.
- Keep creation segments, signed changes and certificates outside the signing device, and deliver pending history in strict order before acting on a lagging network.
- Warn before wiping a device when keys are lost or unusable, and warn before adding a single fingerprint to a one-fingerprint reserve or retiring a sole reserve signer before a replacement certificate exists.
- Read nonces and confirm creation from an independent RPC view, present ERC-1271 signatures as authorizations, show fee caps before ERC-4337 submission, sign a gas budget per call (checking receipts and events afterward), and send `publishConfig` on its own rather than in a batch.
- Read `eth_getCode(module)` before signing MIGRA or `pqSetModule` and refuse any target whose code starts with the EIP-7702 designator prefix `0xef0100`, while still accepting a target with empty code for signing before deployment on a network.
- Treat every `Discover(slotHash)` emitter as a candidate only, accepting it at one fixed block `B` after its code matches the canonical clone runtime, `ANCHORED` is set, `MODE_PQ` is clear, and the slot hash holds a seat in the active configuration reconstructed from `Configured` and `KeyChanged`.
- Before funding, require classical slots spanning at least two independent key kinds or devices, and warn when one device or sync account can sign for two slots.

**Guarantees.**

- Client rules protect users against operational mistakes while the contracts enforce their own on-chain checks regardless of the client ([Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

**Declared limits.**

- Client safeguards hold only to the extent that the wallet software implements them.
- The alpha TypeScript client SDK `@glaux-eth/sdk` in `v0.4.0` implements write-before-sign journaling, per-call gas budgets, and strict decoders ([TypeScript SDK](sdk.md)), but it is unaudited and not published to npm yet, and no full end-user wallet client ships ([milestones](milestones.md)).

**Status.** Specified in the governing specification and [client guidance](client-guidance.md). Client SDK: alpha `@glaux-eth/sdk` `0.1.0-alpha.0` in [`sdk/`](../sdk/README.md); npm publication and a full end-user wallet client are planned on the public roadmap ([milestones](milestones.md)).

**Cost.** Not applicable.

**Prior art.** Known technique: glaux uses established wallet and protocol-client operational safeguards. Public precedents include:

- EIP-3076 (Slashing Protection Interchange Format): <https://eips.ethereum.org/EIPS/eip-3076> (accessed 2026-11-13)
- RFC 8554 (LMS Hash-Based Signatures): <https://www.rfc-editor.org/rfc/rfc8554.html> (accessed 2026-11-13)
- KERI specification (duplicity handling): <https://trustoverip.github.io/kswg-keri-specification/> (accessed 2026-11-13)
- BIP-129 (Bitcoin Secure Multisig Setup): <https://github.com/bitcoin/bips/blob/master/bip-0129.mediawiki> (accessed 2026-11-13)
- Unchained, resetting a hardware wallet: <https://www.unchained.com/blog/how-to-reset-bitcoin-hardware-wallet> (accessed 2026-11-13)
- Keyspace, revoking signers: <https://keyspace-client.vercel.app/revoking-signers> (accessed 2026-11-13)
- go-nitro channel lifecycle: <https://github.com/statechannels/go-nitro/blob/main/docs/protocol-tutorial/0040-lifecycle-of-a-channel.md> (accessed 2026-11-13)

---

## Prior-art method, positioning and patents

**Prior-art method.** The prior-art review examined nine core account mechanisms (covering sections 1–5, 7–12 and 22 above, where several related entries share a reviewed mechanism) against public documentation, source code, standards and proposals (sources accessed 2026-11-13, and 2026-11-20 for Sei SIP-5), verified by an independent cross-check. Related public work was found for every mechanism reviewed: each uses a known technique or combines known elements. Sections 16–17 implement published Ethereum standards (ERC-4337, ERC-1271 and ERC-6492), sections 6, 13–15 and 18–20 were outside the scope of that review, and the inactive code-update channel (section 21) was explicitly excluded from it.

**Positioning against the reviewed market.** The [comparison](comparison.md) gives the reviewed accounts, sources, and conditions for both positioning claims. Post-quantum multisignatures have precedents outside the EVM. QRL has supported them since 2020 ([QRL multisignature wallets](https://www.theqrl.org/blog/post-quantum-secure-multisignature-wallets/), [QRL Bromine hard fork](https://www.theqrl.org/blog/the-qrl-bromine-hardfork-a-look-inside), both accessed 2026-11-24).

glaux is unaudited and has no canonical deployment. Release `v0.4.0` ships only an alpha TypeScript client SDK (`@glaux-eth/sdk`, not published to npm yet) and no full end-user wallet client. Runtime ERC-4337 bundler acceptance of P-256 verification through `0x100` remains unverified ([milestones](milestones.md)). See the [comparison](comparison.md) for adoption, tooling and policy differences.

**Patents.** No patent has been filed for glaux. No patent review has been performed; this is not legal advice.
