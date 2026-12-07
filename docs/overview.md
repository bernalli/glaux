# Overview

glaux is a two-of-three or two-of-four multisig account for people who want to use their own devices without keeping a seed phrase. Choose three or four supported keys. Any two can authorize a payment or replace a lost key. You keep the same address on every eligible EVM network without relying on a particular wallet app, device vendor, or project server ([Specification §1.1](spec/spec-part-01.md#11-intent)–[§1.2](spec/spec-part-01.md#12-requirements), [§5.1](spec/spec-part-02.md#51-components-and-addresses)–[§5.3](spec/spec-part-02.md#53-configuration-commitment), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

You can also register post-quantum key fingerprints when you create the account. Two usable reserve keys let you switch to post-quantum spending later, at the same address. Until MIGRA takes effect on a network, spending there still relies on classical signatures ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.4](spec/spec-part-02.md#64-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

> **Status:** Unaudited reference implementation. Release `v0.1.2` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses; no canonical deployments or published salts yet). Do not use real funds.

This page explains the design goals, contract architecture, key model, multi-network mechanics, post-quantum reserve, integration ports, usage scenarios, security boundaries, and market positioning in one read. For definitions of every term, see [docs/glossary.md](glossary.md); for the full catalogue of mechanisms and their prior art, see [docs/primitives.md](primitives.md).

---

## Design goals and non-goals

### Problems glaux solves

- **Loss of a device.** If the lost device held just one of your three classical keys, the other two can spend and replace it. A device that can use two keys already controls a spending pair ([Specification §1.2](spec/spec-part-01.md#12-requirements), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.1](spec/spec-part-04.md#101-assets-and-adversaries)–[§10.2](spec/spec-part-04.md#102-guarantees)).
- **No vendor, app, or server lock-in.** Users mix supported key hardware freely, submit transactions through any relayer, bundler, or another account of their own, and recover state from public chain data if an app or service disappears ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §7.9](spec/spec-part-03.md#79-recovery)).
- **One identity across EVM networks.** The account keeps one address across eligible networks, including networks launched later, without an L1 registry or a bridge. Classical key changes are signed once and delivered either immediately across active networks or lazily as networks are used ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- **Quantum protection built in from birth without paying post-quantum fees every day.** Post-quantum fingerprints enter the address at creation and remain dormant during ordinary classical spending, governed separately from classical keys so compromised curve keys cannot remove an established reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Non-goals

The contract intentionally excludes features that introduce privileged roles, delays, or external dependencies ([Specification §1.3](spec/spec-part-01.md#13-non-goals)):

- **No on-chain spending limits, biometrics, or phone-level protections.** Wallets implement these as client features so no policy layer gains privileged control over the account ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).
- **No single-key recovery.** With a single key, nothing can be recovered. Every operation needs two keys of the same group (two classical keys before MIGRA, or two keys of the post-quantum reserve to authorize MIGRA and post-quantum spending) ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.9](spec/spec-part-03.md#79-recovery)); see [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).
- **No Ethereum L1 registry, remote lock, waiting periods, or vetoes.** Each network maintains its own state independently, and authorized changes apply immediately upon delivery ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §1.3](spec/spec-part-01.md#13-non-goals)).
- **No transaction privacy.** Public keys and calls appear in calldata as on ordinary EVM accounts ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **No MPC threshold signatures.** Every slot holds an individual key verified on chain ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).
- **No project-operated key backend and no gas subsidy.** Anyone can send transactions, and the account itself can bear the gas cost in the target network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch; the project does not pay users' gas and runs no required backend ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

---

## Architecture and deterministic deployment

The account identity belongs to the contract layer rather than any single wallet application:

```mermaid
flowchart TD
  A["Mobile wallet client"] --> K["Compatible client implementations"]
  B["Desktop or CLI wallet"] --> K
  C["Independent recovery client"] --> K
  K --> G["glaux account (equal-key 2-of-3/4 quorum)"]
  G --> N1["Qualified network A"]
  G --> N2["Qualified network B"]
  G --> N3["Later eligible network"]
```

*Applications and signing instruments are replaceable. The account address stays the same across eligible networks once canonical deployments exist.*

### Components

No component of glaux has an owner, an administrator function, a pause switch, or a global registry ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The immutable core is split across three contracts so that the hot path stays below the EVM 24,576-byte contract size limit (EIP-170) while separating rarely executed paths and stateless verification ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)):

| Component | Role | Deployment |
|---|---|---|
| `GlauxAccount` | Shared immutable account implementation reached by every clone via `DELEGATECALL`. Handles dispatch, ordinary classical spending, ERC-4337 and ERC-1271 wrappers, `decodeValidation`, account initialization, `publishConfig`, receive hooks, views, unknown-selector forwarding, the re-entry lock, and execution of signed batches (including the built-in post-quantum spend) ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxCold` | Immutable cold runtime of the core, reached by `GlauxAccount` via a single fixed `DELEGATECALL` helper. Executes infrequent state transitions: classical configuration blocks, post-quantum certificates, MIGRA, post-quantum module changes, the configuration-change loop of combined update-and-spend, and initialization post-quantum proofs (the [§8](spec/spec-part-03.md#8-code-upgrades) upgrade-channel entry points are specified as future design and absent from `v0.1.2`). Contains no `CALL` or `DELEGATECALL` opcode and cannot execute signed call batches or move funds ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxChecks` | Stateless, pure verification helper of the core, reached only via `STATICCALL`. Evaluates grammar, digests, openings, quorum predicates, and signatures for cold and post-quantum paths, and hosts the core's sole SLH-DSA verification driver. Holds no storage, emits no logs, rejects value, and calls only fixed verification backends and precompiles (`0x01`, `0x02`, `0x100`). Before writing state or emitting events, the calling runtime recomputes and cross-checks values returned by `GlauxChecks` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| Account clone | User account: a 52-byte EIP-1167 minimal proxy clone that returns immediately on empty calldata and delegates all other calls to `GlauxAccount` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). | `CREATE2` via the deterministic deployment proxy, using the creation configuration commitment as salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxEntry` | Stateless entry contract with no permissions. Creates a clone if absent, initializes it if uninitialized, and forwards the first operation atomically in one transaction. Also serves as the ERC-4337 factory and is designed to serve as the factory called by ERC-6492 verifiers ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `P256SoftVerifier` | Vendored MIT-licensed software P-256 verifier used as a fallback on networks where precompile `0x100` is unavailable ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.2](spec/spec-part-02.md#52-key-types)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205) with empty context, relying only on the SHA-256 precompile ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |

### Deterministic deployment and reproducible bytecode

Contract deployment is network independent: no constructor reads `chainId`, block fields, account balances, or `msg.sender` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The `GlauxCold` constructor verifies the exact runtime `EXTCODEHASH` of `GlauxChecks`, and the `GlauxAccount` constructor verifies the exact runtime `EXTCODEHASH` of both `GlauxCold` and `GlauxChecks` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Because those expected hashes are compile-time constants and every constructor takes only deterministic addresses, anyone can publish the components in order (`GlauxSlhVerifier` and `P256SoftVerifier`, then `GlauxChecks`, `GlauxCold`, `GlauxAccount`, and `GlauxEntry`) through the deterministic deployment proxy and obtain identical addresses on every eligible EVM network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

Bytecode must be reproducible from source alone. The canonical build pins Foundry 1.7.1, `solc` 0.8.28 (with optimizer enabled at 10,000 runs, metadata hash disabled, EVM target `prague`, legacy pipeline) for the core contracts, `solc` 0.8.21 for the vendored software P-256 verifier, and Python 3.12 for offline verification and tests ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). A code-hash lock in CI fails the build if any contract bytecode hash changes without an explicit lock update ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### Interface surface

`GlauxAccount` exposes exactly 12 public ABI functions: `validateUserOp`, `isValidSignature`, `supportsInterface`, the three ERC-721 and ERC-1155 receive hooks, `tokensReceived`, the four view functions `state()`, `module()`, `initHash()`, and `pqRoot()`, and `decodeValidation` ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). All other operations enter `fallback` in a compact binary format with a closed grammar: every operation must consume `calldatasize` exactly, and any trailing byte, truncated field, or unlisted construct fails with `BadEncoding` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). The account raises a closed list of eight typed errors (`BadState`, `BadEncoding`, `BadConfig`, `BadAuth`, `Expired`, `Overflow`, `Duplicate`, `NoModule`) and emits six events (`Executed`, `KeyChanged`, `PqChanged`, `Migrated`, `ModuleChanged`, `Configured`) ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)).

---

## Keys, threshold, and the configuration commitment

### Threshold and the optional fourth key

An account starts with three or four classical key slots and a fixed threshold of two ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Every slot holds equal power: there are no master keys, no key roles, and no waiting periods ([Specification §1.2](spec/spec-part-01.md#12-requirements)). Any two distinct slots can authorize a spend or a classical configuration change. Placing the same physical key in two slots—even under two different key types on the same curve—is rejected at creation and at every key replacement, and a signing pair that reveals identical key material is refused before any signature verifier runs ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

A three-key account can add an optional fourth key at any time as an extra safeguard, raising redundancy so the account survives the loss of two keys while keeping the threshold at two ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). This post-creation `ADD` requires two valid current signatures plus a possession proof from the incoming fourth key ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). The fourth slot can later be removed by two current signatures without touching the post-quantum reserve; removing a different slot requires removing slot 3 and replacing the retired slot with slot 3's key in two chained blocks ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). No operation takes an account below three keys or above four ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

### Key types: today and later

The classical key-type list is closed; no specification path adds another classical key type to an existing account ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Each slot holds one of four types, in any mix, including all slots of one type ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)):

| Type | Curve | Intended device class | Verification rules |
|---|---|---|---|
| Raw P-256 | NIST P-256 | Device secure elements and hardware keys signing raw digests ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Verified via precompile `0x100` (EIP-7951 / RIP-7212). Only an exact 32-byte return value equal to `1` counts as valid. On call failure, the contract probes `0x100` with a known valid vector and falls back to `P256SoftVerifier` only if that probe also fails ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| WebAuthn P-256 | NIST P-256 | Passkeys in password managers and FIDO2 security keys ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Rebuilds the `clientDataJSON` prefix around the base64url challenge without an on-chain JSON parser. Requires both user-presence (`UP`) and user-verification (`UV`) flags, limits `clientDataJSON` to 2,048 bytes, and ignores `rpIdHash` and `signCount` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| Raw secp256k1 | secp256k1 | Client-managed software keys ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | `ecrecover` over EIP-2098 compact signatures with low `s` and non-zero address ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| secp256k1 with an EIP-712 envelope | secp256k1 | Software and hardware wallets that do not sign raw digests directly ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Wraps the digest in EIP-712 typed data with domain name `"Glaux"`, version `"1"`, verifying contract equal to the account address, and no `chainId`, so one signed key change remains valid on every network ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |

Compatibility of specific wallet products, passkey managers, FIDO2 authenticators, and hardware wallets is not yet verified ([Specification §9](spec/spec-part-03.md#9-device-compatibility), [docs/keys-and-signatures.md](keys-and-signatures.md)). Future post-quantum signature schemes are accommodated after MIGRA through an optional post-quantum module, rather than by expanding the classical type list ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

### Possession proofs and per-slot vote binding

No key enters an account without proving on chain that it can sign ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). At creation, every classical slot signs a creation proof bound to the full creation commitment, its slot index, and its slot hash, and every registered post-quantum fingerprint signs its own creation proof ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). When replacing or adding a classical key, two current keys authorize the change and the incoming key signs the base configuration digest as its possession proof without counting toward the two-key quorum ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

To separate the messages signed by each voter and distinguish current votes from incoming-key proofs, each current classical signer signs a slot-bound vote (`GlauxVote`) committing to the base operation digest, the account address, the voter's slot index, and the voter's authenticated pre-state slot hash ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Possession proofs and slot-bound votes do not by themselves establish general signature independence when keys are correlated or supplied by a third party; that assurance question remains open ([Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Configuration commitment, state word, and batch execution

Rather than storing public keys in contract storage, an account stores a single 32-byte state word (`STATE_SLOT`) and a separate 256-bit post-quantum root (`PQ_ROOT_SLOT`), plus a publication-tracking slot (`PUBLISHED_SLOT`) and, after MIGRA or an enabled upgrade, module slots ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word)).

Each classical slot is hashed with its type (`slotHash`). The four post-quantum fingerprints and a 32-bit post-quantum epoch form `pqRoot`, which is hashed with a 32-byte `salt` into an opaque 32-byte value `X`. The configuration commitment `c` hashes the slot count `n`, all `slotHash` values, and `X` under distinct domain tags ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). The state word packs a 40-bit spend nonce (up to `2^40 - 1` spends), a 16-bit classical change counter (up to 65,535 changes), control flags (`MODE_PQ`, `LOCK`, `ROTATED`, `UPGRADED`, `ANCHORED`), and the high 192 bits of `c` ([Specification §5.4](spec/spec-part-02.md#54-state-word)). All counters check for overflow before any increment ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

On every classical spend, the transaction supplies a hash opening revealing the two signing keys and the hashes of the remaining slots plus opaque `X`; the account verifies the opening against the 192-bit commitment in `STATE_SLOT` without reading `PQ_ROOT_SLOT`, keeping ordinary spending to a single storage word ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.5](spec/spec-part-02.md#55-write-invariants), [Specification §7.1](spec/spec-part-03.md#71-native-spending)). Every operation that touches post-quantum state compares `pqRoot` against the full 256-bit `PQ_ROOT_SLOT`, so a collision on the truncated 192-bit classical commitment cannot replace an established reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

A native spend executes an ordered batch of up to 255 plain `CALL`s (never `DELEGATECALL`), protected by a re-entry lock, over a digest binding `chainId`, account, nonce, non-zero expiry, and every call ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.1](spec/spec-part-03.md#71-native-spending)). Each call carries a signed positive minimum call gas (`minCallGas`); before executing the call, the account checks that remaining gas after EVM forwarding rules and a fixed overhead bound covers that budget, reverting the entire spend atomically if not ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). Any failing inner call reverts the whole spend ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). The submitter fronts the network's native gas fee and can be reimbursed in that network's native currency through an ordinary call inside the signed batch, with no dedicated refund mechanism ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

Receiving is always possible, including before account creation on a network ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). The 52-byte clone returns immediately on empty calldata so 2,300-gas `transfer()` and `send()` calls succeed; ERC-721 and ERC-1155 receive hooks return their magic values without reading `LOCK` or writing storage, and `tokensReceived` is present as a pure hook without ERC-1820 registration ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). Funds sent before creation can become inaccessible if the required creation proofs can no longer be produced ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

---

## Multi-network behaviour

### Same address and atomic creation

An account's address is `CREATE2(proxy, c, initHash)`, where `c` is the creation configuration commitment computed with a zero salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Because neither the payer nor any random secret enters the derivation, the same initial keys and fingerprints produce the same address on every eligible EVM network, and the creation configuration can be recomputed from public key data alone ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

There is no root key or deployer key. On the native path, `GlauxEntry` deploys the clone if absent, invokes `initialize` to verify the full commitment against the address, distinctness of all key material, and every classical and post-quantum creation proof, and then forwards the first outgoing operation atomically in one transaction ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). If any check or the forwarded call reverts, nothing persists ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Anyone can deploy a clone early or deliver valid creation proofs without gaining authority, because initialization accepts only the configuration committed by the address ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)). Because creation proofs carry neither `chainId` nor expiry, the creation payload recorded on one network can be read from that transaction and reused to create the account on another network years later, even after the original classical keys were rotated ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.9](spec/spec-part-03.md#79-recovery)).

### Signed-once key changes and lazy delivery

Classical configuration changes (`REPLACE`, `ADD`, `REMOVE`, and conservative reserve additions) carry neither `chainId` nor expiry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). A change is signed once, binds the account, the next change counter (`updateNonce`), the operation, the target slot, the subject, and a fresh `newSalt`, and is valid on every network in strict counter order ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

Networks do not need to be updated immediately. When the holder later acts on a lagging network, a combined operation (`SEL_UPDATE_SPEND`) applies the pending signed changes in counter order and executes the spend against the resulting configuration in a single atomic transaction ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Immediate delivery via `config` (and `pqCert` for post-quantum certificates) is equally supported, making delivery timing a client policy choice rather than a contract constraint. Anyone holding the signed blocks can deliver them without being able to alter or reorder them ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Trade-offs of lazy delivery.** Until a key change reaches a network, the previous keys remain valid there: one stolen old key still cannot act alone, but two compromised old keys can spend on any lagging network ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Signing two conflicting changes for the same `updateNonce` (equivocation) forks the account across networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Recovery from the chain without a project server

Use the retained account address or derive it from the saved `BirthSegment`. `Configured`, `KeyChanged` and `PqChanged` have no indexed fields. Without either locator, finding candidates from chain history requires a full-chain `topic0` scan. Verify the emitting clone and match its configuration to the known keys before using it.

With any two usable keys in a network's active configuration, the holder replaces lost keys and delivers the signed change wherever needed; gas is required on each network where recovery executes ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Recovery does not depend on the history of any wallet app or on a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)). `initialize` emits `Configured` with the initial slot hashes, post-quantum epoch, fingerprints, and zero salt; `KeyChanged` and `PqChanged` record subsequent transitions; and a permissionless `publishConfig` operation lets any caller publish a `Configured` event once per `(updateNonce, pqEpoch)` state on each copy ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.9](spec/spec-part-03.md#79-recovery)). Signed update blocks live in the calldata of the transactions that applied them and can be replayed on lagging networks ([Specification §7.9](spec/spec-part-03.md#79-recovery)). After MIGRA, clients reconstruct the current post-quantum reserve from `Configured` and `PqChanged` events and verify the hash against `pqRoot()` ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Recovery still requires available on-chain history or saved public artifacts; authorizations that were never published cannot be rebuilt from chain data ([Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Network support

The contracts use network-independent constructor code ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Account creation is planned on Ethereum, Base, and Arbitrum; the final set of supported networks depends on deployment and support. No network is declared qualified yet, and no canonical deployment or published salts exist yet; release `v0.1.2` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only ([docs/multichain.md](multichain.md)).

---

## Post-quantum design

glaux is **post-quantum ready from day one** (quantum protection built in from birth): fingerprints of SLH-DSA-SHA2-128s keys (FIPS 205) are bound into the account address at creation, and the holder can move the account to post-quantum keys only via MIGRA with no server and no change of address ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.4](spec/spec-part-02.md#64-migra)). This does **not** mean the account is quantum-resistant before MIGRA: until MIGRA is executed on a given network, spending uses classical curve signatures, whoever breaks those curves first can spend and rotate classical keys, MIGRA is a race on each network with no automatic alarm, and no proven quantum resistance is claimed ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Fingerprints and the independent reserve

The post-quantum reserve has four positions, independent of whether the account has three or four classical slots, plus a 32-bit epoch that increments on every reserve change so a post-quantum root never repeats ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Each fingerprint is `keccak256(pk)` for a Pure SLH-DSA-SHA2-128s public key (empty context, signing the exact 32-byte digest with no external prehash) ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Draft parameter sets and ML-DSA are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Every fingerprint installed at creation, through an addition, or through a certificate must produce a valid on-chain SLH-DSA possession signature ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Post-quantum authority requires at least two distinct fingerprints; three or more tolerate the loss of one post-quantum key ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Accounts with zero or one fingerprint are allowed for hardware that cannot hold SLH-DSA keys, with reduced protection and no post-quantum authority ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). While a reserve holds fewer than two fingerprints, two current classical keys may add fingerprints only into empty positions (`INIT_RESERVE`), with a possession proof from each added key; nothing can be removed, replaced, or moved ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Once the reserve has two or more fingerprints, classical keys can never alter it: only a post-quantum certificate signed by two current post-quantum keys can rotate the reserve, and no certificate may reduce it below two fingerprints ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Certificates carry neither `chainId` nor expiry and can be stored off the signing device for deferred delivery, typically chained immediately before MIGRA ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)). Several declared limits apply: losing one key in a two-fingerprint reserve permanently loses post-quantum authority; with fewer than two fingerprints, two stolen classical keys can add their own fingerprints or block the quorum; replacing a device that held the sole fingerprint requires adding at least two available fingerprints in one step rather than one; and an undelivered certificate exists only off chain ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### MIGRA and post-migration spending

The holder decides when to run MIGRA and signs it with two current post-quantum keys from any client, with no server, no external signal, and no automatic alarm ([Specification §6.4](spec/spec-part-02.md#64-migra)). MIGRA optionally applies up to four pending certificates in sequence, verifies the two SLH-DSA signatures directly against `PQ_ROOT_SLOT` (without opening the classical commitment, so intervening classical key rotations cannot invalidate it), sets `MODE_PQ`, and optionally records a post-quantum module and its expected code hash ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). MIGRA uses neither `ecrecover` nor the P-256 precompile, so it keeps working even if a network disables classical signature precompiles ([Specification §6.4](spec/spec-part-02.md#64-migra)). Because MIGRA has no `chainId`, anyone holding the signed payload can deliver it on any network, including networks where the holder has no gas ([Specification §6.4](spec/spec-part-02.md#64-migra)).

Once MIGRA executes on a network, the account keeps its address and assets, and every classical operation—including classical spending, classical key changes, and classical ERC-4337 and ERC-1271 verification—is refused on that network; ERC-4337 and ERC-1271 then answer only through an admissible post-quantum module and otherwise fail ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). Two spending paths exist after MIGRA ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)):

- **Built-in post-quantum spend.** Always available as a fallback, authorized by two SLH-DSA signatures over a digest that binds `pqRoot`, `chainId`, the shared spend nonce, expiry, and the call batch ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).
- **Optional post-quantum module.** Installed, replaced, or removed only by two post-quantum keys (MIGRA or `pqSetModule`, ordered by a monotonic module epoch without `chainId`) to adopt a cheaper everyday post-quantum scheme when one becomes practical ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). The core forwards unknown zero-value calls to the module via `DELEGATECALL` only when `MODE_PQ` is set, `LOCK` is clear, code exists at the module address, and its `EXTCODEHASH` matches the stored hash; on return, the core checks that protected state bits were not corrupted ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). A module runs with full access to account storage, so only audited, qualified modules should ever be installed ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). No everyday post-quantum module is qualified today ([docs/post-quantum.md](post-quantum.md)).

### Specified code-update channel (not active)

The specification also defines a separate code-update channel (`SEL_UPGRADE`) allowing an account to replace its core execution path with a single replacement module at the same address, authorized by two post-quantum keys when the reserve has at least two fingerprints or by two current classical keys when it has fewer ([Specification §8](spec/spec-part-03.md#8-code-upgrades), [Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)). Each update replaces the previous destination in the same slot (at most one extra forwarding hop regardless of update count) and activates on a network only where the expected code hash is deployed ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)). **This channel is specified but not active**: the `UPGRADED` flag stays off in `v0.1.2` (`v0.1.0` contract tree), while routing for updated accounts is part of integrated verification and full activation is planned on the public roadmap ([Specification §5.4](spec/spec-part-02.md#54-state-word), [docs/milestones.md](milestones.md)).

---

## Integration ports

### ERC-4337

glaux implements ERC-4337 through EntryPoint v0.7 at the fixed address `0x0000000071727De22E5E9d8BAf0edAc6f37da032` ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). User operations require two classical signatures over a digest binding `userOpHash` and a non-zero expiry enforced by the EntryPoint; validation leaves expiry enforcement to EntryPoint and the per-call gas check to execution. On ABI-decodable inputs, bad compact spend data returns validation failure (`1`). At the prefund step, if the account is anchored and EntryPoint requests a nonzero top-up, `validateUserOp` attempts to send that amount from the account's native balance to EntryPoint and ignores the call result ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Execution (`execute4337`) rechecks `expectedConfig` and `expectedUpdateNonce`—both covered by `userOpHash`—before running any call, so a key change earlier in the same bundle immediately invalidates later user operations validated under old keys ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). If networks abandon EntryPoint v0.7, the native path remains available ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

Four declared limits apply to ERC-4337:

- **No post-quantum creation via ERC-4337.** ERC-7562 mempool rules cap user operation size at 8,192 bytes and verification gas at 500,000 gas [S17]. A pair of SLH-DSA signatures alone is 15,778 bytes, and verifying even one SLH-DSA signature exceeds the verification gas limit, so accounts with post-quantum fingerprints must be created on the native path through `GlauxEntry` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **Bundler acceptance of the P-256 precompile is not verified at run time.** From source reading of five open-source bundlers, four refuse a call to the P-256 precompile during validation under default settings, even on networks where the precompile exists, while one accepts it; runtime acceptance remains unverified. The native path is unaffected.
- **Declared factory deviation.** `GlauxEntry` does not restrict its caller to the EntryPoint's `SenderCreator`, because that check would not stop clone front-running via the deterministic deployment proxy and would break native creation and ERC-6492 simulation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **One-time creation griefing.** Someone who deploys or initializes an account copy before a user's `initCode` user operation lands forces that user operation to fail once on that network; the attacker pays gas, authority does not change, and the user recovers by re-signing one ordinary user operation without `initCode` (or on the native path) ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### ERC-1271 and ERC-6492

glaux implements ERC-1271 so users can sign in to applications and authorize off-chain messages with the same account that holds funds, checked via a free `eth_call` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). `isValidSignature` requires two classical signatures over a digest binding `chainId`, the message hash, and a non-zero expiry, returning `0x1626ba7e` on success and `0xffffffff` on any failure. After MIGRA, it answers only through an admissible post-quantum module and otherwise returns `0xffffffff` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Signed messages leave no on-chain nonce trace, so clients must present them as authorizations rather than harmless prompts ([Specification §7.3](spec/spec-part-03.md#73-message-signatures), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

For accounts that have not yet been deployed on a network, the specification is **designed to be compatible with ERC-6492 verifiers** by simulating full account creation through `GlauxEntry` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). This ERC-6492 path is not yet tested end to end, and accounts with post-quantum fingerprints remain outside ERC-6492 until post-quantum account creation is qualified ([docs/milestones.md](milestones.md)).

---

## Primitives

The account derives an address from the initial keys, checks possession when a key enters, and accepts a signed key change on each network in order ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)–[§5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). See the [primitive catalogue](primitives.md#summary) for guarantees and limits and the [prior-art review](primitives.md#prior-art-method-positioning-and-patents) for precedents.

---

## Usage scenarios

Each scenario below reflects what the specification supports and states its limits directly alongside it.

- **Personal account with independent exit (`A+B` everyday, `C+D` exit).** A holder registers four keys at creation (or adds the fourth later): a phone key (`A`), a synchronized passkey (`B`), and two independent signers (`C` and `D`) stored outside the phone and cloud account. Everyday spending uses `A+B`; if both disappear together, `C+D` can replace them via another compatible client without changing the address. *Limits:* unaudited reference implementation, no real funds; two keys usable from one unlocked phone or sync account form a single compromise domain; compatibility of specific devices is unverified; recovery requires the account address or `BirthSegment`, public signed history, and native gas ([recovery walkthrough](recovery-walkthrough.md), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).
- **Three-key personal account without a seed phrase.** A holder pairs a phone passkey, a second-device key, and a FIDO2 security key stored separately, plus SLH-DSA fingerprints on capable devices. Any two sign; losing one device costs one signed change across networks. *Limits:* losing two of three classical keys leaves one key, which cannot replace them (recovery then depends on two usable keys in a post-quantum reserve via `MIGRA`); specific device compatibility is unverified ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).
- **Hardware-wallet multisig across networks.** A user combines two hardware wallets and a passkey—or three hardware wallets—using the EIP-712 envelope, with one address everywhere and no per-network owner setup. *Limits:* most hardware wallets do not hold SLH-DSA keys today, leaving such an account with reduced post-quantum protection; hardware wallet compatibility with a chainless EIP-712 domain is not verified ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).
- **A wallet integrating glaux.** A wallet developer uses glaux as the account layer, choosing its own supported devices, submitter (relayer, bundler, or user account), and client-side policies (spending limits, biometrics), with ERC-1271 sign-in and optional ERC-4337. *Limits:* no public client kit ships in `v0.1.2`; bundler acceptance of P-256 validation is not verified at run time; clients must implement the [client guidance](client-guidance.md).
- **Long-term holdings.** A holder registers three or more post-quantum fingerprints so the reserve survives losing one post-quantum key, archives creation data and signed updates off the signing devices, and can sign MIGRA once for delivery on every network without changing address or relying on the project. *Limits:* MIGRA is a per-network race with no automatic alarm; no proven quantum resistance is claimed; recovery depends on available on-chain history or saved artifacts ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Sign-in with the real account.** A user signs a message with two keys to authenticate to a site via a free ERC-1271 `eth_call` (or simulated creation under ERC-6492 once verified). *Limits:* signed messages leave no on-chain nonce trace and must be displayed as authorizations; ERC-6492 is not yet tested end to end ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- **Separate-key custody outside the single-holder profile.** While technically any three or four distinct keys can participate, multi-party custody where different people hold separate keys or a third party supplies keys sits outside the analysed single-holder threat model because correlated-key independence remains open ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).

---

## Security model, declared limits, and client safeguards

The threat model assumes one holder controlling all three or four keys, correct EVM execution, canonical deployed contracts, conforming cryptographic backends, and the stated hash and signature assumptions ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.2](spec/spec-part-04.md#102-guarantees)). See [docs/threat-model.md](threat-model.md) for the complete analysis.

### Core guarantees

- **No single-key action.** One stolen key can neither spend nor change classical keys ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **Replay and order isolation.** Spends bind `chainId`, account, nonce, expiry, and calls; configuration changes apply only in strict `updateNonce` order ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Protected post-quantum authority.** Once a reserve holds two or more fingerprints, two compromised classical keys cannot modify it or invalidate a pending MIGRA ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **No external authority.** Relayers, bundlers, and paymasters cannot forge signatures, alter signed batches, or reorder changes; a hostile RPC cannot cause execution of unsigned actions ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

### Declared limits

- **Two compromised classical keys** can spend and rotate classical keys before MIGRA, and if the reserve has fewer than two fingerprints they can add their own fingerprints or block post-quantum authority ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Correlated or third-party keys.** Even with possession proofs and per-slot vote binding, proving general signature independence when keys are correlated or supplied by another party remains an open assurance obligation before audit ([Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Formal post-quantum proofs.** Formal analysis (including quantum random oracle model proofs and signing-workload bounds) is deferred work on the public roadmap ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [docs/milestones.md](milestones.md)). Published reports of lattice-signature cryptanalysis and implementation misuse in unrelated protocols do not affect glaux's P-256, secp256k1, SHA-256, Keccak-256, or hash-based SLH-DSA-SHA2-128s choices, and reinforce the need to verify the codec and signature verifiers carefully.
- **Address and commitment bit widths.** Before a copy exists on a network, the binding is the 160-bit `CREATE2` address; after initialization, classical openings match 192 bits of `c`, while post-quantum operations always match the full 256-bit `PQ_ROOT_SLOT` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Lagging networks, equivocation, and shared `chainId`.** Old keys stay valid on lagging networks until updated; conflicting changes for the same counter or root fork networks; networks that reuse the same `chainId` are not replay-isolated from each other ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Infrastructure, precompiles, and history.** Submitters can censor or delay within `validUntil`; an RPC can lie about view state; the account trusts each network's P-256 precompile (a precompile that always returns `1` would accept any P-256 signature); pruned RPC logs combined with lost off-chain artifacts can block recovery on future networks ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Client safeguards

The specification includes client rules—journaling before signing to avoid equivocation, displaying the address only after collecting creation proofs, warning before erasing keys on lagging networks or replacing a single-fingerprint device, storing creation data and certificates off the signing device, verifying nonces from an independent view, never presenting `GlauxAccount` as a deposit address, and sending `publishConfig` on its own ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). These are client guidance only; no on-chain guarantee depends on any particular client ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations), [docs/client-guidance.md](client-guidance.md)).

---

## Positioning and comparison

When choosing between a seed-phrase wallet, a passkey wallet, and an MPC wallet, ask what someone who obtains your phone can sign and what you need if the phone is lost. In glaux, access to just one classical key gives no spending authority. Two current keys can replace the lost key, and the change takes effect on each network when delivered. No provider can restore access if you have lost the required keys ([Specification §1.2](spec/spec-part-01.md#12-requirements)–[§1.3](spec/spec-part-01.md#13-non-goals), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.9](spec/spec-part-03.md#79-recovery)). See the [wallet comparison](comparison.md) for worked examples.

### Costs and measurement method

For a payment or swap, compare the total fee for the same result on the same network. The [cost comparison](comparison.md#cost-comparison) gives the single-key baseline and the matched multisig method ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)–[§4.4](spec/spec-part-01.md#44-network-and-release-qualification)).

---

## Release status and planned work

glaux is an unaudited reference implementation. Release `v0.1.2` (identical `src/` bytecode to `v0.1.0`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses; no canonical deployments or published salts yet); do not use real funds.

See [what v0.1.0 delivers](milestones.md#what-v010-delivers) for release scope and [open items after v0.1.0](milestones.md#open-items-after-v010) for network qualification, device support, and external assurance.


Contract sources are released under the MIT licence, with offline-vendored dependencies and two test-only exceptions (NIST ACVP SLH-DSA test vectors and an Unlicense file in the test-only `account-abstraction` dependency); see [docs/licences.md](licences.md). Contributions are accepted through issues and pull requests on [`github.com/bernalli/glaux`](https://github.com/bernalli/glaux) and are reviewed and merged by the repository owner.

### Where to read next

- [docs/recovery-walkthrough.md](recovery-walkthrough.md) — Step-by-step account lifecycle, independent exit, and untouched-network recovery.
- [docs/evidence.md](evidence.md) — Public verification matrix (`E1`–`E12`), CI exclusions, and open empirical questions.
- [docs/concepts.md](concepts.md) — Core concepts and walkthroughs.
- [docs/primitives.md](primitives.md) — Primitive-by-primitive design and prior-art catalogue.
- [docs/keys-and-signatures.md](keys-and-signatures.md) — Key types, verification rules, and signing domains.
- [docs/multichain.md](multichain.md) — Address derivation, lazy delivery, and recovery.
- [docs/post-quantum.md](post-quantum.md) — Reserve governance, certificates, MIGRA, and post-migration spending.
- [docs/threat-model.md](threat-model.md) — Adversaries, guarantees, and declared limits.
- [docs/client-guidance.md](client-guidance.md) — Rules for wallets integrating glaux.
- [Wallet comparison](comparison.md) — Personal wallet signing and recovery models, smart-account designs, and fee comparisons.
- [docs/milestones.md](milestones.md) — Public roadmap and open problems.
- [docs/spec/](spec/README.md) — Normative specification (English translation published at `v0.1.0`).

---

## Sources

| Ref | Source | URL | Accessed |
|---|---|---|---|
| S01 | Safe Smart Account repository (README, audits, licence) | https://github.com/safe-global/safe-smart-account | 2026-11-24 |
| S02 | `Safe.sol` (`execTransaction` and domain separator) | https://raw.githubusercontent.com/safe-global/safe-smart-account/main/contracts/Safe.sol | 2026-11-24 |
| S03 | Safe Help Center, deploying a multi-chain Safe | https://help.safe.global/articles/9317165368 | 2026-11-24 |
| S04 | Safe passkey module | https://github.com/safe-global/safe-modules/tree/main/modules/passkey | 2026-11-24 |
| S05 | Safe docs, passkeys overview | https://docs.safe.global/advanced/passkeys/overview | 2026-11-24 |
| S06 | Candide docs, Safe Unified Account | https://docs.candide.dev/wallet/guides/chain-abstraction-overview.md | 2026-11-24 |
| S07 | Coinbase Smart Wallet README and factory | https://github.com/coinbase/smart-wallet | 2026-11-24 |
| S08 | `CoinbaseSmartWallet.sol` and audits | https://raw.githubusercontent.com/coinbase/smart-wallet/main/src/CoinbaseSmartWallet.sol ; https://github.com/coinbase/smart-wallet/tree/main/audits | 2026-11-24 |
| S09 | Sequence wallet contracts v3 and ecosystem wallet configuration | https://github.com/0xsequence/wallet-contracts-v3 ; https://docs.sequence.xyz/solutions/wallets/ecosystems/wallet-config.md | 2026-11-24 |
| S10 | Sequence Code4rena contest and SDK state provider | https://github.com/code-423n4/2025-10-sequence ; https://github.com/0xsequence/sequence.js/blob/master/packages/wallet/core/src/wallet.ts | 2026-11-24 |
| S11 | OpenZeppelin Contracts docs, multisig accounts | https://docs.openzeppelin.com/contracts/5.x/multisig | 2026-11-24 |
| S12 | MetaMask Delegation Framework, `HybridDeleGator` | https://github.com/MetaMask/delegation-framework/blob/main/documents/HybridDeleGator.md | 2026-11-24 |
| S13 | MetaMask Delegation Framework, `MultisigDeleGator` | https://github.com/MetaMask/delegation-framework/blob/main/documents/MultisigDeleGator.md | 2026-11-24 |
| S14 | Zengo Help, security model | https://intercom.help/zengo/en/articles/2603678-our-security-model | 2026-11-24 |
| S15 | Fireblocks blog, MPC vs multisig | https://www.fireblocks.com/blog/mpc-vs-multi-sig | 2026-11-24 |
| S16 | PQbeat tracker README | https://raw.githubusercontent.com/ZKNoxHQ/PQbeat/main/readme.md | 2026-11-24 |
| S17 | ERC-7562, account abstraction validation scope rules | https://eips.ethereum.org/EIPS/eip-7562 | 2026-11-24 |
| S18 | EIP-8130, Keystore Accounts (draft) | https://eips.ethereum.org/EIPS/eip-8130 | 2026-11-24 |
| S19 | Bitcoin fallback proposal (bitcoindev, 2024-12-15) | https://groups.google.com/g/bitcoindev/c/8O857bRSVV8 | 2026-11-13 |
| S20 | KERI specification | https://trustoverip.github.io/kswg-keri-specification/ | 2026-11-13 |
| S21 | Sei SIP-5 | https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md | 2026-11-20 |
| S22 | Aptos rotation proof challenge | https://github.com/aptos-labs/aptos-core/blob/1d2c26bf0cd60b55aa3c36dc535c8ef52ef33c0d/aptos-move/framework/aptos-framework/sources/account.move | 2026-11-13 |
| S23 | Hedera account creation | https://docs.hedera.com/hedera/sdks-and-apis/sdks/accounts-and-hbar/create-an-account | 2026-11-13 |
| S24 | Porto / Ithaca account (`MultiSigSigner.sol`) | https://raw.githubusercontent.com/ithacaxyz/account/main/src/MultiSigSigner.sol | 2026-11-13 |
| S25 | Sequence Light State Sync | https://sequence.xyz/blog/sequence-wallet-light-state-sync-full-merkle-wallets | 2026-11-13 |
| S26 | ERC-4337 | https://eips.ethereum.org/EIPS/eip-4337 | 2026-11-24 |
| S27 | ERC-1271 | https://eips.ethereum.org/EIPS/eip-1271 | 2026-11-24 |
| S28 | ERC-6492 | https://eips.ethereum.org/EIPS/eip-6492 | 2026-11-24 |
| S29 | Ethereum Foundation Kohaku `pq-account` | https://github.com/ethereum/kohaku/tree/master/packages/pq-account | 2026-11-24 |
| S30 | PQ1 smart-wallet contracts | https://github.com/EthereumPhone/PQ1/tree/master/contracts/smart-wallet | 2026-11-24 |
| S31 | Freedom Factory, quantum wallet myths answered (PQ1) | https://freedomfactory.io/learn/25-quantum-wallet-myths-answered | 2026-11-24 |
| S32 | ERC-8443 Quantum Bridge Shield | https://ethereum-magicians.org/t/erc-8443-quantum-bridge-shield/29969 | 2026-11-24 |
| S33 | QRL blog, post-quantum secure multisignature wallets | https://www.theqrl.org/blog/post-quantum-secure-multisignature-wallets/ | 2026-11-24 |
| S34 | QRL blog, the Bromine hard fork | https://www.theqrl.org/blog/the-qrl-bromine-hardfork-a-look-inside | 2026-11-24 |
| S35 | Sui blog, making Sui quantum-ready | https://www.sui.io/blog/making-sui-quantum-ready | 2026-11-24 |
| S36 | Algorand blog, post-quantum cryptography roadmap | https://algorand.co/blog/algorand-post-quantum-cryptography-roadmap | 2026-11-24 |
| S37 | Safe Q1 2026 quarterly report | https://safefoundation.org/blog/safe-q1-2026-quarterly-report | 2026-11-24 |
| S38 | Biconomy Nexus repository | https://github.com/bcnmy/nexus | 2026-11-24 |
| S39 | ZeroDev Kernel repository and multisig docs | https://github.com/zerodevapp/kernel ; https://docs.zerodev.app/advanced/multisig | 2026-11-24 |
