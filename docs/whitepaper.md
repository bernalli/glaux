# glaux Whitepaper

glaux is a two-of-three multisig account for an individual. You keep keys on devices you choose, with no seed phrase to store. If you lose one device, the two surviving classical keys can authorize its replacement. You keep your address across eligible EVM networks and can change wallet software without a device vendor or project server approving the change (Specification §1.1–§1.2, §5.1–§5.3, §7.4, §7.9).

The address can also commit to post-quantum keys at creation. Two current reserve keys can later authorize migration (MIGRA) at that address. The switch takes effect separately on each network. Until it arrives, anyone able to forge the required classical signatures can spend there (Specification §6.1, §6.4, §10.4).

> **Status:** glaux is an unaudited reference implementation. Release `v0.1.0` (and doc-only updates on `main`) runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind local test-world addresses; no canonical deployments or published salts yet); do not use real funds. An external security audit and a demonstration on several test networks are planned, seeking funding. See the [release scope and open items](milestones.md).

The normative technical specification lives in English under [`docs/spec/`](spec/README.md). Throughout this document, section references such as Specification §5.1 point to that specification.

---

## 1. The problem and why glaux was born

We designed glaux for people who want to keep the same EVM account for years, across networks, even as their keys, wallet software and signing algorithms change. Four risks shaped the design.

1. **Loss or theft of a key.** If one secret controls spending, whoever obtains it can spend. If its only copy is lost, the holder can lose access. A three-key glaux account needs no seed phrase. Any two distinct classical keys can spend, so the holder can still use the account and authorize a replacement after losing one key ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §7.9](spec/spec-part-03.md#79-recovery)).
2. **A retired key still valid on another network.** Replacing a key on one network can leave another copy of the account using the old configuration. In glaux the holder signs the replacement once. The same signed update can be applied on each network, including one the holder uses years later. The old key remains valid on a copy until that copy applies the update ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
3. **Loss of the wallet app or its service.** If recovery depends on records held only by a wallet provider, losing access to that service can leave the holder with working keys and no way to recover the configuration. glaux lets another client reconstruct published configuration data and signed updates from account events and transaction calldata. The client needs access to the relevant chain history. A signed update that was never published on any network still needs a saved copy ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §7.9](spec/spec-part-03.md#79-recovery)).
4. **Leaving migration until classical signatures can be forged.** If a switch to post-quantum keys needs a classical signature, a holder who waits for the curve to break can lose control before making the switch. The glaux design lets the holder commit post-quantum key fingerprints at creation and later use two current post-quantum reserve keys to authorize MIGRA at the same address. Until MIGRA takes effect on a given network, someone who can forge the required classical signatures can still spend there ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.4](spec/spec-part-02.md#64-migra)).

The name *glaux* (γλαύξ) refers to the little owl on the Athenian silver tetradrachm.

---

## 2. Design invariants and explicit non-goals

The contract layer enforces a narrow, fixed set of custody invariants (Specification §1.1–§1.3):

- Any two distinct keys out of three or four equal keys authorize spending and classical configuration changes; no single key can move funds or change keys, and there are no key roles or waiting periods.
- The same initial keys and post-quantum fingerprints produce the same `CREATE2` address on every eligible EVM network, regardless of who submits or pays for deployment.
- A key change is signed once and applies on every network, including networks reached years later, in one strict order.
- Creation happens inside the first outgoing transaction, with an on-chain possession proof from every registered key and fingerprint.
- Post-quantum fingerprints enter the address at creation; classical keys alone can never alter or remove them once post-quantum authority exists; the holder decides when to execute MIGRA, from any client and without a server.
- Receiving native value and standard tokens works at any time, including before creation on a network.
- No component has an administrator, an owner, a pause switch, a blacklist, or a protocol fee.

What the contracts deliberately leave out is equally explicit (Specification §1.3):

- **No on-chain spending limits, biometrics, or phone locks.** Those belong in client applications so that no policy engine introduces privileged control over the account.
- **No single-key recovery.** With a single key, nothing can be recovered. Every operation needs two keys of the same group (two classical keys before MIGRA, or two keys of the post-quantum reserve to authorize MIGRA and post-quantum spending); see [§4](#4-security-model-and-operational-trade-offs) and [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).
- **No Ethereum L1 registry, remote lock, waiting periods, or vetoes.** Each network maintains its own state independently.
- **No transaction privacy.** All public keys revealed at creation or signing and all transaction calldata are public on chain.
- **No MPC threshold signatures.** Every slot holds an individual key verified on chain.
- **No project-paid gas and no project backend for keys or recovery.** A submitter must send each transaction on the target network, while the account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch; there is no cross-network gas payment, and any convenience service must remain strictly optional and replaceable (Specification §1.3, §7.1, §7.2).

---

## 3. Target scenarios

glaux separates custody from hardware vendors, wallet front ends, and individual EVM networks. Permanent operational boundaries shared across these scenarios are consolidated in [§4](#4-security-model-and-operational-trade-offs); post-release items sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 3.1 Everyday self-custody without a seed phrase

A holder creates an account with three keys across different devices—for example, a passkey on a phone, a secure-element key on a second device, and a FIDO2 security key stored at home (compatibility with specific commercial devices, passkey managers, and security keys is not yet verified) (Specification §5.2, §9). Any two keys spend or sign messages; no single stolen or lost key can move funds or alter keys (Specification §1.2, §10.1). The same address works across eligible EVM networks. If the phone is lost, the two remaining keys sign one replacement valid on every network, delivered lazily in order on each copy (old keys remain valid on a lagging copy until delivery), and can spend in the same transaction without a waiting period (Specification §7.4). Later, two current keys can add a fourth key of equal power—with proof of possession from the incoming key—so the account survives the loss of two classical keys (Specification §7.6). Any device capable of holding a FIPS 205 SLH-DSA key registers a fingerprint at creation so the account is post-quantum ready from day one; everyday spending uses classical signatures until MIGRA takes effect on each network (Specification §6.1, §6.7, §9).

### 3.2 Hardware-wallet multisig across networks

A user who relies on dedicated hardware wallets places two hardware wallets and a passkey—or three hardware wallets—into one account. Hardware and software wallets sign glaux digests through the EIP-712 envelope, whose domain omits `chainId` so one signed key change carries across every network through lazy in-order delivery (signing an EIP-712 domain without `chainId` on specific hardware and software wallets is not yet verified on real devices) (Specification §5.2, §7.4). The account keeps one address everywhere without requiring per-network deployment ceremonies by an owner. Post-quantum hardware protection requires FIPS 205 SLH-DSA signers; most hardware wallets do not support SLH-DSA keys today, leaving such an account with reduced or absent post-quantum authority (Specification §6.1, §9).

### 3.3 A neutral account layer for wallet developers

A wallet team integrates glaux directly from the public specification, closed binary grammar, and independent Python oracle, without licensing constraints (MIT) or dependence on a vendor backend (Specification §1.2, §5.6, §11.4). The wallet chooses its own supported signers, its submitter path (a relayer, an ERC-4337 bundler, or another user account), and its client-side spending policies or biometrics. Sites verify off-chain sign-in via ERC-1271 without gas (Specification §7.3). Integrating wallets must implement the [client safeguards](client-guidance.md).

### 3.4 Organisational and family custody without vendor lock-in

An organisation or family places three or four keys on separate devices in separate locations. Any two keys authorize batches of up to 255 calls atomically—such as payroll, supplier disbursements, or approve-and-swap sequences—under one approval pair, with a signed minimum call gas budget per call (Specification §5.6, §7.1). When a device is retired, two keys replace it once for every network through lazy in-order delivery without moving funds or changing the address (Specification §7.4). Inheritance or family access can be arranged simply by key placement (for example, holder, relative, and notary) without timers, guardian roles, or external services. The analysed threat model assumes a single holder controlling all three or four keys (correlated or third-party-supplied keys lie outside it), and the contract enforces no on-chain roles, spending caps, or waiting periods: any two key holders together hold full authority at all times (Specification §1.2–§1.3, §3, §10.1–§10.2).

### 3.5 Long-term holdings prepared for post-quantum migration

A long-term holder registers three or four FIPS 205 SLH-DSA fingerprints at creation on hardware capable of holding FIPS 205 signers—tolerating the loss of at least one post-quantum key—and stores the creation data, signed key changes, and any post-quantum certificates outside the signing devices (Specification §6.1–§6.3, §10.5). Everyday operations pay only classical verification costs, and classical signatures authorize spending until MIGRA takes effect on each network (Specification §6.1, §6.7). If elliptic-curve signatures ever become unsafe, the holder signs MIGRA once with two current post-quantum reserve keys; anyone can deliver that message to every network, even where the holder has no gas, disabling classical spending while preserving the account address and assets (Specification §6.4). Recovery and state reconstruction rely on on-chain events and calldata rather than a project server (Specification §7.9).

### 3.6 Two-key sign-in with the real account

A dApp requests a signature for authentication or off-chain authorization. The account answers with two key signatures over a digest bound to `chainId`, the account address, the message hash, and a mandatory expiry; the verifier checks it with a free `eth_call` through ERC-1271 (Specification §5.7, §7.3). After MIGRA, classical ERC-1271 checks always return the negative magic value (Specification §6.4). For accounts not yet created on that network, the design is intended to be compatible with ERC-6492 verifiers by simulating full account creation through `GlauxEntry`; the ERC-6492 path is not yet tested end to end (Specification §5.8, §7.3).

---

## 4. Security model and operational trade-offs

The complete threat model lives in [`docs/threat-model.md`](threat-model.md) and wallet rules in [`docs/client-guidance.md`](client-guidance.md). This section states what the contracts guarantee, the permanent boundaries built into the design, and the cryptographic assumptions behind them.

### 4.1 Single-holder threat model and core on-chain guarantees

glaux models an account held by **one owner** controlling all three or four keys; multi-party custody or keys supplied by third parties sit outside the analysed model (Specification §10.1). Assets are the account's balances on every network, its authorization state, its classical and post-quantum keys, and its public artifacts (creation record, salts, reserve vectors, signed updates, and certificates).

Within the single-holder model and stated cryptographic and network assumptions, the contracts enforce five core guarantees:

- **Threshold enforcement.** No single stolen key can spend or alter keys. Two votes from distinct slots and distinct key materials are required for every classical spend, message signature, or classical configuration change, and every slot carries a verified on-chain possession proof on entry (Specification §10.2).
- **Replay and ordering isolation.** Spends bind `chainId`, account, `nonce`, `validUntil`, and `callsHash`; configuration changes bind account, `updateNonce`, operation, slot, subject, and `newSalt` in strict counter order; reserve changes increment `pqEpoch` so roots never repeat (Specification §5.7, §6.2, §10.2).
- **Separate post-quantum authority.** Once `m >= 2` fingerprints exist, classical keys cannot alter or remove them, and every reserve or MIGRA operation verifies the full 256-bit `PQ_ROOT_SLOT` anchor independently of the 192-bit classical commitment. After MIGRA, all classical paths are refused on that network (Specification §6.2, §6.4, §6.7).
- **Infrastructure containment.** Relayers, bundlers, and paymasters cannot forge signatures, alter batches, or reorder changes; a hostile RPC can misreport state to a client but cannot make the contract execute an unsigned operation (Specification §10.1).
- **No privileged backdoor.** No administrator, owner, pause switch, or external registry exists; `GlauxCold` cannot execute calls or move funds; `GlauxChecks` is pure and verified by local recomputation before any state write (Specification §5.1, §10.2).

### 4.2 Permanent design boundaries and operational trade-offs

Each boundary below is a permanent property of the contract design, not a missing feature:

**No single-key recovery.** With a single key, nothing can be recovered. Every operation needs two keys of the same group. Before MIGRA, two current classical keys spend and replace classical keys, and the holder can deliver the signed change on each network using the published history and gas on that network ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Two keys of the post-quantum reserve authorize MIGRA and spend after MIGRA ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)). One key alone, of any group, therefore recovers nothing ([Specification §1.3](spec/spec-part-01.md#13-non-goals)). A holder with only one classical key who still controls two keys of the post-quantum reserve (two or more committed fingerprints) can recover through MIGRA; after MIGRA takes effect on a network, the account there spends only with post-quantum keys ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)).

| Keys still usable | Recovery | How |
|---|---|---|
| Two or more classical keys | yes | Before MIGRA, replace lost classical keys with `REPLACE` and deliver the signed change on each network using the published history and gas on that network ([Specification §7.9](spec/spec-part-03.md#79-recovery)). |
| One classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); after MIGRA takes effect on a network, the account there spends only with post-quantum keys ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)). |
| One classical key and fewer than two reserve keys | no | Neither group has two usable keys; a classical key and a reserve key cannot combine, so neither replacement nor MIGRA can be authorized ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](spec/spec-part-03.md#79-recovery)). |
| No classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (two or more committed fingerprints); MIGRA opens only the post-quantum anchor, and after it takes effect on a network the account there spends only with post-quantum keys ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)). |
| Any single key alone | no | Every operation needs two keys of the same group; one key alone, of any group, recovers nothing ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](spec/spec-part-03.md#79-recovery)). |

- **No on-chain roles, spending limits, or waiting periods.** All three or four classical slots carry equal authority; any two keys of the same group have full power at all times. Spending limits, biometrics, device locks, and guardian delays stay outside the contract (Specification §1.2–§1.3).
- **Single-holder threat model and correlated or third-party keys.** Multi-party custody and keys supplied by third parties sit outside the analysed single-holder threat model. Possession proofs confirm live signing capability at registration, not cryptographic independence between signers. Per-slot vote binding is a structural safeguard; residual quorum assurance for correlated or third-party-supplied keys remains open before external audit (Specification §3, §5.7, §10.1–§10.2).
- **Lagging networks, delayed revocation, and equivocation.** Lazy delivery means replaced classical keys and retired fingerprints stay valid on lagging copies until signed updates or certificates reach them. Signing two conflicting changes for the same `updateNonce`, or two certificates or MIGRA messages from the same `pqRoot`, forks copies across networks; clients must journal before signing (Specification §7.4, §10.4–§10.5).
- **Pre-MIGRA classical exposure and per-network MIGRA race.** "Post-quantum ready from day one" does not mean quantum-resistant before MIGRA. Until MIGRA lands on a network, two compromised classical keys—or an attacker who breaks elliptic-curve signatures—can spend funds and rotate classical keys there (and delay a standalone pre-MIGRA certificate by rotating classical keys first, up to `65,535 - updateNonce` times, which MIGRA with prefix certificates avoids by opening only `pqRoot`). MIGRA is a per-network race with no automatic alarm (no quantum canary) (Specification §6.7, §10.4).
- **Reserve size, hardware dependence, and deferred post-quantum proofs.** Accounts with zero or one fingerprint have no post-quantum authority. Below two fingerprints, two compromised classical keys can add their own fingerprints via `INIT_RESERVE` to seize authority or lock the reserve beside a single user fingerprint; retiring a device that holds the sole fingerprint requires adding at least two available new fingerprints in one step before retirement. With exactly two fingerprints, losing one ends post-quantum authority permanently; three or more tolerate one loss. Hardware-backed post-quantum custody requires devices able to hold FIPS 205 SLH-DSA keys, and no proven quantum resistance is claimed (formal QROM analysis, workload bounds, and domain qualification remain post-release roadmap work) (Specification §3, §6.1, §7.5, §9, §10.4).
- **Recovery requires chain history and preserved public artifacts.** Reconstructing state without a project server requires available on-chain events and transaction calldata; RPC nodes that prune logs can block recovery, and signed updates or certificates never published on any chain cannot be reconstructed from chain data if lost with their signers. Funds sent before creation can become inaccessible if creation proofs can no longer be produced. `publishConfig` must be sent standalone, never batched with value or other calls, because a concurrent first publication reverts with `Duplicate()`. After a certificate runs inside MIGRA or in post-quantum mode, the classical commitment is no longer maintained and state is read from `pqRoot()` and `PqChanged` events (Specification §5.8, §7.9, §10.4–§10.5).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace. Before expiry and `MIGRA`, the votes verify with a current opening whenever both signing slots hold their signed indices and typed key hashes (restoring those slots makes the same votes valid again); rotating an unrelated seat, the salt, or the reserve invalidates only the serialized opening, which a holder can rebuild using the original signer key preimages and configuration events, so clients must present message signing as an authorization rather than a harmless gesture. After MIGRA, classical ERC-1271 checks always return `0xffffffff` ([Specification §6.4](spec/spec-part-02.md#64-migra), [§7.3](spec/spec-part-03.md#73-message-signatures), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Submitters, gas payment, and RPC trust.** Because the account has no externally owned key, a submitter must send each transaction on the target network. The account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via an ordinary refund call in a native batch, with no cross-network gas payment. Submitters can censor or delay transactions within `validUntil`, and a hostile RPC can lie about nonce or state (Specification §7.1–§7.2, §10.1, §10.4–§10.5).
- **Network, precompile, commitment width, and ERC-4337 boundaries.** Replay isolation fails between networks sharing a `chainId`. The account trusts each network's `0x100` P-256 precompile: a broken precompile returning `1` would accept forged P-256 signatures. Configuration binding comparison width is 160 bits before creation and 192 bits for classical openings after creation, while `PQ_ROOT_SLOT` is always 256 bits; classical public keys are disclosed in calldata at creation and signing. Creation with post-quantum fingerprints uses the native path only because SLH-DSA proofs exceed ERC-7562 mempool rules (8,192 bytes and 500,000 verification gas); ERC-4337 creation without fingerprints can be griefed at most once per network; `GlauxEntry` intentionally omits `senderCreator` checks. Per-call `minCallGas` protects the gas budget delivered to each callee, not the callee's application outcome. Each copy caps at `2^40 - 1` spends, `65,535` classical changes, and `2^32 - 1` post-quantum or module epochs (Specification §5.2–§5.4, §5.8, §6.7, §7.1–§7.2, §10.1, §10.4).
- **Delegated module storage authority.** A post-MIGRA module (or a future code-update module) runs via `DELEGATECALL` with full access to account storage. `GlauxAccount` checks critical state flags on return, but a malicious or defective module can corrupt `PQ_ROOT_SLOT` or `nonce` (Specification §5.10, §10.4).

Check [open items after v0.1.0](milestones.md#open-items-after-v010) before relying on a particular network, device, or integration.

### 4.3 Cryptographic assumptions and published cryptanalysis

Security relies on correct EVM execution, the canonical immutable runtimes, conforming signature backends, standard collision and preimage assumptions for Keccak-256 and SHA-256, and EUF-CMA security of P-256, secp256k1, and FIPS 205 SLH-DSA-SHA2-128s under proper hedged signer entropy and bounded per-key signing workloads (Specification §3, §6.1).

The 2026 cryptanalysis and vulnerability reports cited below do not target the primitives glaux uses (P-256, secp256k1, SHA-256, Keccak-256 and FIPS 205 SLH-DSA-SHA2-128s):

- An attack found with an AI model ([NIST pqc-forum, 2026-07-28](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4/m/0_I2KOZ_CQAJ), accessed 2026-12-01) roughly halves the lattice-reduction block size needed to recover an equivalent HAWK private key, and HAWK was withdrawn from NIST's additional signature standardisation process on 2026-07-29 ([HAWK](https://hawk-sign.info/), accessed 2026-12-01). The pqc-forum post states that the result does not affect Falcon, ML-DSA or other lattice-based schemes.
- An AI-based system for discovering and validating cryptographic misuse vulnerabilities was evaluated across X.509, JWT and SAML libraries and found a previously unknown vulnerability in an SSL library ([arXiv 2606.26933, 2026-06-25](https://arxiv.org/abs/2606.26933), accessed 2026-12-01). Such results are implementation findings.

Implementation findings of this kind are a reason for strict codec and verifier testing next to a conservative choice of primitives. The known quantum threat to elliptic curves remains the reason for MIGRA.

---

## 5. Architecture and design

### 5.1 Immutable three-contract core and account clones

In the canonical deployment design, glaux deploys all shared components deterministically via `CREATE2` through the widely used deterministic deployment proxy, with fixed published salts and reproducible bytecode ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Canonical salts and manifests are not published yet in `v0.1.0`, whose constructor hashes bind local test-world addresses (`canonical: false` in `codehash.lock`). No constructor reads `chainId`, block data, balance, or `msg.sender`. Given the same deployment proxy, salts, compiler toolchain, and initial configuration, every shared component and every user account resolves to the exact same address on every eligible EVM network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

The build pins `solc` 0.8.28 (legacy pipeline, optimizer enabled at 10,000 runs, `bytecode_hash = "none"`, EVM version `prague`) for the account contracts and `solc` 0.8.21 for the vendored software P-256 verifier, with Foundry 1.7.1 and Python 3.12. Because compiler settings enter every deterministic address, a code-hash lock in CI fails the build if any component's bytecode hash changes without updating the lock (Specification §5.1).

To keep every runtime within the EVM contract code-size limit (EIP-170) without adding upgradeability or administrative indirection, the immutable core is split across three cooperating contracts, complemented by a stateless entry contract and two deterministic signature verifiers (Specification §5.1):

| Component | Role | Mutability and trust boundary |
|---|---|---|
| `GlauxAccount` | Account core: dispatcher, hot paths, batch execution, built-in post-quantum spend | Immutable; reached by `DELEGATECALL` from each clone; binds `GlauxCold` and `GlauxChecks` by code hash in its constructor |
| `GlauxCold` | Cold runtime: infrequent state transitions (config changes, PQ certificates, MIGRA, PQ module change, PQ birth step, code-update channel) | Immutable; reached only via one fixed `DELEGATECALL` helper from `GlauxAccount`; binds `GlauxChecks` by code hash; cannot execute `CALL`, `DELEGATECALL`, or move funds |
| `GlauxChecks` | Pure checks contract: parsing, digests, quorum and signature predicates, sole SLH-DSA driver in the core | Immutable; reached only via `STATICCALL`; no storage access, logs, `CALL`, `DELEGATECALL`, or fund exits |
| `GlauxEntry` | Stateless entry contract: atomic creation inside first operation, ERC-4337 factory, designed as ERC-6492 factory target (not yet tested end to end) | Immutable; no storage, no caller restriction |
| Account clone | 52-byte EIP-1167 minimal proxy with immediate return on empty calldata | Immutable per account; `CREATE2` salt is the initial configuration commitment |
| `P256SoftVerifier` | Deterministic software P-256 verifier (vendored MIT verifier) | Immutable; fallback when precompile `0x100` is absent |
| `GlauxSlhVerifier` | Stateless Pure SLH-DSA-SHA2-128s verifier (FIPS 205, SHA-256 precompile only) | Immutable; called exclusively by `GlauxChecks` |

Deployment follows a strict, permissionless dependency order on any network: `GlauxSlhVerifier` and `P256SoftVerifier`, then `GlauxChecks`, then `GlauxCold`, then `GlauxAccount`, then `GlauxEntry` (Specification §5.1). Because `GlauxCold`'s constructor verifies `EXTCODEHASH(GlauxChecks)` against a compile-time literal and `GlauxAccount`'s constructor verifies both `EXTCODEHASH(GlauxCold)` and `EXTCODEHASH(GlauxChecks)` against compile-time literals, `GlauxCold` cannot be deployed before `GlauxChecks`, and `GlauxAccount` cannot be deployed before both are present with their exact canonical runtimes (Specification §5.1). Anyone can publish the release manifest on a new network without permission from the author.

#### Account core (`GlauxAccount`)

`GlauxAccount` exposes exactly 12 public ABI functions: `validateUserOp`, `isValidSignature`, `supportsInterface`, the three ERC-721/ERC-1155 receive hooks, `tokensReceived`, the four view functions (`state()`, `module()`, `initHash()`, `pqRoot()`), and the public `view` validation decoder `decodeValidation` (Specification §5.10). Every other operation enters `fallback` using a compact big-endian binary format with a closed grammar: every operation must consume its exact `calldatasize`, one byte more or less reverts with `BadEncoding()`, and no unlisted construct exists (Specification §5.6). The account generates only eight typed errors (`BadState`, `BadEncoding`, `BadConfig`, `BadAuth`, `Expired`, `Overflow`, `Duplicate`, `NoModule`) and six events (`Executed`, `KeyChanged`, `PqChanged`, `Migrated`, `ModuleChanged`, `Configured`) (Specification §7.10).

Hot paths execute entirely inside `GlauxAccount` without ever accessing `GlauxCold` or `GlauxChecks`—not even via `EXTCODESIZE` or `EXTCODEHASH` (Specification §4.1, §5.1). These hot paths are: ordinary native spend, the final spend phase of combined update-and-spend, ERC-4337 validation (except creation with fingerprints, which uses the native path) and execution, ERC-1271 verification and `decodeValidation`, `publishConfig`, creation without post-quantum fingerprints, receiving, hooks, and views.

`GlauxAccount` is the only contract in the core that holds `LOCK` and executes signed `CALL` batches. It also executes the entire built-in post-quantum spend (`SEL_PQ_SPEND`) directly—calling `GlauxChecks` once via `STATICCALL` and never entering `GlauxCold`—so that the post-migration emergency fallback avoids an extra delegate hop (Specification §4.1, §5.1, §6.5).

#### Cold runtime (`GlauxCold`)

`GlauxCold` is not a replaceable module: no storage slot references it, no signature selects it, and no operation can change it. It exists purely as a second immutable runtime for infrequent core operations ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). In `v0.1.0`, `GlauxAccount` reaches `GlauxCold` through a single internal `DELEGATECALL` helper from a closed list of six implemented entry points: standalone configuration changes, standalone post-quantum certificates, MIGRA, post-quantum module changes, the configuration-change loop of combined update-and-spend, and step 7 of creation when fingerprints are present (the two authorization and payload-classification steps of the specified [§8](spec/spec-part-03.md#8-code-upgrades) code-update channel are future design absent from `v0.1.0`).

The boundary enforces these constraints (Specification §5.1):

- `GlauxCold` has only a `payable` `fallback`, no ABI selectors of its own, and checks `address(this) != SELF` first so direct calls always revert with `BadState()`.
- Its runtime bytecode contains no `CALL`, `CALLCODE`, `DELEGATECALL`, `SELFDESTRUCT`, `CREATE`, `CREATE2`, `TLOAD`, `TSTORE`, `BALANCE`, `SELFBALANCE`, or `ORIGIN` opcodes. It cannot transfer funds, run user batches, or delegate to external code.
- Its only outgoing calls are `STATICCALL`s to `GlauxChecks`, to the P-256 software verifier and precompiles (`0x01`, `0x02`, `0x100`) for classical quorum checks inside conservative reserve additions, and to `address(this).initHash()` to read the clone creation hash.
- For combined update-and-spend, `GlauxCold` stages all `k` undelivered configuration blocks in memory without writing storage and returns the staged state word, staged post-quantum root, and calldata cursor to `GlauxAccount`. `GlauxAccount` re-applies the full spend state guard (`LOCK` included), writes the updated root if changed, and executes the final spend atomically (Specification §5.1, §7.4).

#### Checks contract (`GlauxChecks`)

`GlauxChecks` computes pure verification predicates for the cold paths and for built-in post-quantum spending. It implements the core's sole `PqPair` authentication predicate and sole SLH-DSA verifier driver; neither `GlauxAccount` nor `GlauxCold` calls `GlauxSlhVerifier` directly (Specification §5.1, §6.2).

Its runtime bytecode contains no storage or transient-storage opcodes, no log opcodes, and no `CALL`, `DELEGATECALL`, `CREATE`, or `SELFDESTRUCT` opcodes (Specification §5.1). Every port rejects ETH value. Its only outgoing calls are `STATICCALL`s to its immutable `GlauxSlhVerifier`, its immutable `P256SoftVerifier`, and precompiles `0x01`, `0x02`, and `0x100`. Because `GlauxChecks` runs via `STATICCALL` from the clone's execution frame, `CALLER` inside `GlauxChecks` is always the clone address, which it uses directly for account-bound digest wrapping, EIP-712 domains, and `CREATE2` checks (Specification §5.1).

**Custody rule.** `GlauxChecks` is never the sole authority for any value written to storage or emitted in an event. After every successful `STATICCALL` to `GlauxChecks`, the calling runtime (`GlauxCold`, or `GlauxAccount` for built-in post-quantum spend) re-reads the signed calldata bytes with its own codec parsers, recomputes the derived digests, roots, commitments, or event records locally, and checks exact equality against the returned words—reverting with `BadState()` on any discrepancy before writing storage, emitting events, or executing calls (Specification §5.1, §5.6, §7.4, §7.7).

### 5.2 Keys, threshold, configuration commitment, and state layout

An account starts with three or four classical key slots (`n` in `{3, 4}`). Any two distinct slots form a quorum (`threshold = 2`); no operation can reduce an account to two slots or expand it to five (Specification §1.2, §7.6).

Four classical key types are specified in a closed list (Specification §5.2):

1. **Raw P-256 (`P256_RAW`, 64-byte public key `x || y`):** Verified via the network P-256 precompile at `0x100` (EIP-7951 on Ethereum, RIP-7212 on rollups). A precompile call counts as valid only if it returns exactly 32 bytes equal to `1`. If the call fails, the account tests a known valid vector on `0x100`; only if that probe also fails does it fall back to `P256SoftVerifier` (Specification §5.2).
2. **WebAuthn P-256 (`P256_WEBAUTHN`, 64-byte public key `x || y`):** Designed for passkeys and FIDO2 security keys. Instead of parsing JSON on chain, the account reconstructs `clientDataJSON` as `{"type":"webauthn.get","challenge":"<base64url(d)>",` followed by the supplied trailing fields and `}`, requires both user-presence and user-verification flags (`0x05`), caps `authenticatorData` at 37–255 bytes and total `clientDataJSON` at 2,048 bytes, and ignores `rpIdHash` and `signCount` (Specification §5.2).
3. **Raw secp256k1 (`SECP256K1_RAW`, 20-byte non-zero address):** Compact EIP-2098 signatures (`r || vs`) with low-`s` enforcement verified via `ecrecover` (Specification §5.2).
4. **secp256k1 with EIP-712 envelope (`SECP256K1_EIP712`, 20-byte non-zero address):** Designed for software and hardware wallets that do not sign raw glaux digests. It wraps the digest in `GlauxAuthorize(bytes32 digest)` under EIP-712 domain `name = "Glaux"`, `version = "1"`, `verifyingContract = account`, with no `chainId` so a signed key change works across networks (Specification §5.2).

Any mix of the four types is permitted, including all keys of the same type (Specification §9). One physical key cannot occupy two slots or vote twice, even across sibling types on the same curve (`P256_RAW` vs `P256_WEBAUTHN`, or `SECP256K1_RAW` vs `SECP256K1_EIP712`): creation checks all pairs of key material, key replacements and additions check the candidate against both sibling slot hashes of every other slot, and spending checks that the two revealed signing materials differ before invoking any signature verifier (Specification §5.2, §5.8, §7.4). Signature malleability on P-256 is accepted intentionally because no signature byte is ever used as an identifier; replay is closed exclusively by counters and domains (Specification §5.2).

#### Per-slot vote binding and signing domains

Every base operation digest is account-wrapped as `wrap_A(structHash) = keccak256(0x19 || 0x00 || account || structHash)` across 16 distinct, fixed typehashes (Specification §5.7). Whenever two current classical keys vote on an operation (native spend, configuration change, ERC-4337 user operation, ERC-1271 message, or classical code update), each voter signs a per-slot vote rather than the raw base digest:

```text
vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8(i), h)))
```

where `i` is the voter's slot index and `h` is the authenticated pre-state `slotHash` of that slot (Specification §5.7). Candidate keys in `REPLACE` and `ADD`, as well as creation proofs (`GlauxBirth`, `GlauxBirthPq`) and post-quantum proofs (`GlauxPqCertKey`, `GlauxPqReserveKey`), use dedicated role-specific digests so registration proofs never double as spend or configuration votes (Specification §5.7).

Spend, ERC-4337, ERC-1271, and post-quantum spend digests bind `chainId` (directly or via `userOpHash`) and a mandatory non-zero `validUntil` expiry. Creation proofs, configuration changes, post-quantum certificates, MIGRA, post-quantum module changes, and code-update authorizations omit `chainId` and expiry so that one signed artifact remains valid on every current and future network (Specification §5.7).

#### Configuration commitment and storage layout

The account does not store its key list in storage. Instead, it commits to the entire configuration through a tagged hash tree (Specification §5.3):

```text
slotHash(kind, key) = keccak256(uint8(kind) || key)
keyId               = keccak256(slhPublicKey)                       // 0 = empty position
pqRoot              = 0                                             // if all 4 keyIds are 0 (pqEpoch == 0)
                    = keccak256(0x12 || uint32(pqEpoch) || keyId[0..3])   // otherwise (pqEpoch >= 1)
X                   = keccak256(0x11 || pqRoot || salt)             // salt == 0 at creation
c                   = keccak256(0x10 || uint8(n) || slotHash[0..n-1] || X)
```

Tags `0x10`, `0x11`, and `0x12` lie outside the key-type range `1..4`, separating preimages across levels (Specification §5.3). At creation, `salt` must be zero so the creation commitment `c` can be recomputed from public keys and fingerprints alone with no secret random salt whose loss could lock the account. Every subsequent classical configuration change commits a fresh signed `newSalt`.

The base account uses three fixed storage slots, plus two module slots touched only after MIGRA or code-update activation (Specification §5.4–§5.5):

- **`STATE_SLOT` (packed 256-bit state word):** bits `[0, 40)` hold the 40-bit spend `nonce` (shared across classical and post-quantum spends, max `2^40 - 1`); bits `[40, 56)` hold the 16-bit `updateNonce` (max `65,535`); bits `56..60` hold flags `MODE_PQ`, `LOCK`, `ROTATED`, `UPGRADED`, and `ANCHORED`; bits `[61, 64)` are reserved zeros; bits `[64, 256)` hold `commitmentHigh`, the upper 192 bits of `c`. Every counter checks for `Overflow()` before incrementing.
- **`PQ_ROOT_SLOT` (full 256-bit post-quantum anchor):** stores `pqRoot` in full from initialization onward. `ANCHORED` distinguishes an initialized zero root from an uninitialized clone. Ordinary classical spending and ERC-1271 checks never read `PQ_ROOT_SLOT`; every configuration, reserve, certificate, `MIGRA`, post-quantum spend, and `publishConfig` path checks the full 256-bit anchor so a collision in the 192-bit `commitmentHigh` cannot swap the reserve (Specification §5.3–§5.4, §6.7).
- **`PUBLISHED_SLOT`:** stores `(1 << 48) | (updateNonce << 32) | pqEpoch` so permissionless `publishConfig` emits `Configured` at most once per `(updateNonce, pqEpoch)` state on each network copy (Specification §5.4, §7.9).
- **`MODULE_SLOT` and `MODULE_HASH_SLOT`:** store the active module address packed with its 32-bit `moduleEpoch`, and its expected `extcodehash` (Specification §5.4, §6.5).

### 5.3 Creation, spending, lazy delivery, recovery, and standard interfaces

**Atomic creation inside the first transaction.** On the native path, `GlauxEntry` receives `c`, `birthLen`, the `BirthSegment` (`HashOpening`, one classical possession signature per slot, and one SLH-DSA possession signature per non-zero fingerprint), and optional `accountCallData`. It deploys the 52-byte clone via the deterministic deployment proxy if absent, calls `initialize` if `ANCHORED` is not yet set, and forwards `accountCallData` with `msg.value` in one `CALL` (Specification §5.8). Initialization enforces exact grammar, zero creation salt, canonical epoch (`0` if `m = 0`, `1` if `m > 0`), `CREATE2` address match against full `c`, non-zero secp256k1 addresses, pairwise distinct key materials across sibling types, all classical creation proofs, and all post-quantum creation proofs before writing `PQ_ROOT_SLOT` and `STATE_SLOT` (setting both `ANCHORED` and `ROTATED`) and emitting `Configured` (Specification §5.8). Any failure reverts the entire transaction.

**Native batched spending.** A native spend verifies `ANCHORED` and clear `LOCK`/`MODE_PQ`/`UPGRADED`, checks `block.timestamp <= validUntil`, opens the configuration commitment (revealing the two signing slots and passing the remaining slots as 32-byte hashes plus opaque `X`), verifies two slot-bound votes from distinct key materials, increments `nonce` while setting `LOCK`, executes up to 255 plain `CALL`s (never `DELEGATECALL`), clears `LOCK`, and emits anonymous `Executed(d)` (Specification §7.1). Before each `CALL`, the account checks that remaining gas—after subtracting a bytecode-fixed overhead bound and applying the EVM 63/64 forwarding rule—still provides at least the call's signed `minCallGas`, reverting with `BadState()` otherwise. A submitter fronts the transaction fee in the network's native currency. The signed batch can include an ordinary call that refunds the submitter in that currency. The account has no dedicated gas-refund mechanism (Specification §7.1, §10.4). Any signed but unsubmitted spend can be cancelled by executing another spend (even a zero-call spend) with the same nonce (Specification §5.6, §7.1).

**Lazy delivery across networks.** Configuration changes (`REPLACE`, `ADD`, `REMOVE`, and conservative `INIT_RESERVE`) omit `chainId` and expiry and increment `updateNonce` strictly by one (Specification §7.4). Two current keys authorize adding or removing the fourth key; addition also requires a possession proof from the incoming key (Specification §5.6, §7.6). On a lagging network, `SEL_UPDATE_SPEND` applies `k` undelivered change blocks in order through `GlauxCold` and then executes the final spend against the resulting state in one transaction. Anyone holding the signed change blocks can deliver them without holding any key. Until delivery reaches a lagging network, the old keys remain valid there (Specification §7.4, §10.4).

**Recovery from chain data.** With two valid keys of the same group, the holder replaces lost classical keys or migrates via MIGRA and delivers the signed change across networks (Specification §6.4, §7.9). Because `initialize` emits `Configured`, changes emit `KeyChanged` and `PqChanged`, and signed payloads sit in transaction calldata, any client can reconstruct the account state and replay creation and undelivered changes on new or lagging networks without the original app's history and without a project server (Specification §7.9). A permissionless `publishConfig` function publishes a current `Configured` snapshot once per `(updateNonce, pqEpoch)` state while classical commitments remain active; after MIGRA with subsequent certificates, clients read `pqRoot()` and reconstruct the reserve vector from `Configured` and `PqChanged` events verified against `pqRoot()` (Specification §7.9).

**ERC-4337, ERC-1271, ERC-6492, and receiving.** `GlauxAccount` fixes EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`) as a constant; if networks abandon that EntryPoint, the native path remains unaffected (Specification §7.2, §10.4). On ERC-4337, the bundler submits the outer transaction and fronts its gas. EntryPoint uses the account's or the paymaster's deposit for the required prefund. At the prefund step, an anchored account attempts to send any nonzero `missingAccountFunds` from its native balance to EntryPoint and ignores the call result (Specification §7.2, §10.4). Both `validateUserOp` and `isValidSignature` isolate compact parsing and verification inside a caught self-call to `decodeValidation` so malformed inputs return failure (`1` or `0xffffffff`) rather than reverting (Specification §7.2–§7.3). Every ERC-4337 user operation encodes `expectedConfig` and `expectedUpdateNonce` inside `op.callData` (covered by `userOpHash`); `execute4337` rechecks both before executing any call so a key rotation inside the same bundle revokes later operations validated on the old keys (Specification §7.2). `GlauxEntry` intentionally omits a `senderCreator` check (declared deviation from ERC-4337 factory guidance) because that check would neither stop clone front-running through the deterministic deployment proxy nor allow native creation and ERC-6492 simulation (Specification §5.8). Receiving ETH with empty calldata returns immediately inside the 52-byte clone so 2,300-gas `transfer()`/`send()` calls succeed; ERC-721, ERC-1155, and ERC-777 receive hooks are stateless, never read `LOCK`, and never register in ERC-1820 (Specification §5.9).

### 5.4 Post-quantum reserve with hash-based signatures

glaux is **post-quantum ready from day one**: fingerprints of hash-based post-quantum keys enter the account address at creation so the holder can later move the account to post-quantum keys only, with no server and no change of address (Specification §1.1, §6.1, §6.4). This does **not** mean the account is quantum-resistant before MIGRA: until MIGRA executes on a given network, spending uses classical elliptic-curve signatures, and whoever breaks those signatures first can spend and rotate classical keys on that network (Specification §6.7, §10.4). No proven quantum resistance is claimed; formal post-quantum proofs (including quantum random oracle model analysis) remain deferred post-release roadmap work (Specification §3, §6.1).

The reserve uses **Pure SLH-DSA-SHA2-128s** from final NIST FIPS 205, with an empty context string and the exact 32-byte digest as the signed message—no external prehash and no caller-selectable mode (Specification §6.1). Each public key is 32 bytes, each signature is 7,856 bytes, and a two-key pair occupies 15,778 bytes (Specification §5.6). `GlauxSlhVerifier` relies only on the SHA-256 precompile. Draft parameter sets without test vectors (such as SLH-DSA-SHA2-128-24), on-chain ML-DSA fingerprints at creation (whose verification exceeds per-transaction gas caps), and draft-EIP schemes are excluded from the reserve (Specification §6.1).

The reserve holds four independent positions (`keyId[0..3]`, each `keccak256(pk)` or `0`) plus a 32-bit monotonic `pqEpoch` (Specification §5.3, §6.2):

- **Zero overhead on ordinary spending.** Every classical spend carries only the opaque 32-byte hash `X`, never reads `PQ_ROOT_SLOT`, and performs zero post-quantum verification (Specification §5.3, §6.1).
- **Separate governance.** Post-quantum authority (`PqPair`) requires two distinct non-zero fingerprints (`a < b`, `keyId[a] != keyId[b]`, `keccak256(pk) == keyId`, and two valid SLH-DSA signatures) (Specification §6.2). Three or four fingerprints tolerate losing one post-quantum key; exactly two fingerprints leave no redundancy if one is lost; zero or one fingerprint is permitted at creation with declared reduced protection and no post-quantum authority (Specification §6.1, §10.4).
- **Conservative addition below quorum.** Only while fewer than two fingerprints exist (`m < 2`), two current classical keys may execute `INIT_RESERVE` to add fingerprints strictly into empty positions, each accompanied by an on-chain SLH-DSA possession proof (`GlauxPqReserveKey`). Existing fingerprints can never be removed, moved, or replaced by classical keys. Once `m >= 2`, `INIT_RESERVE` closes permanently, even if post-quantum keys are later lost (Specification §6.2, §7.4–§7.5).
- **Deferred post-quantum certificates.** From `m >= 2` onward, only a certificate signed by two current post-quantum keys (`GlauxPqCert`, binding `oldPqRoot` and `newPqRoot`, no `chainId`, no expiry) can change the reserve. Every new fingerprint not present in the previous vector must include its own on-chain SLH-DSA possession proof (`GlauxPqCertKey`), and any result with fewer than two distinct fingerprints is rejected so the reserve cannot be switched off by signature (Specification §6.2–§6.3, §7.7). Because `pqEpoch` increments on every change, roots never repeat and old certificates cannot replay. A user can sign a certificate once when replacing a device, store it off the signing device, and defer on-chain delivery until MIGRA, chaining multiple certificates in order when needed (Specification §6.3). Because transport openings are separate from signed authorizations, clients can rebuild classical openings for a standalone certificate without re-signing, while certificates carried inside MIGRA or after MIGRA use `PqOpening` and do not depend on the classical commitment at all (Specification §6.3).

### 5.5 Migration (MIGRA), post-migration operation, and code updates

**User-decided MIGRA.** Only the holder triggers MIGRA, by signing `GlauxMigra(pqRoot, module, moduleCodeHash)` with two current post-quantum reserve keys from any conforming client (Specification §6.4). The contract reads no external signal, has no administrator switch, and implements no automatic "quantum canary". MIGRA can carry zero to four undelivered certificates in its prefix, verifies them and the final `PqPair` against the full `PQ_ROOT_SLOT` using `PqOpening`, sets `MODE_PQ` irreversibly, and optionally records an initial post-quantum module and code hash—even if that module's code is not yet deployed on that network (Specification §6.4).

Three properties make MIGRA resilient under curve compromise (Specification §6.4, §6.7):

1. It uses neither `ecrecover` nor the `0x100` P-256 precompile, so it still executes after a network upgrade removes classical signature precompiles.
2. It ignores the classical commitment, so an attacker who controls classical keys and rotates them cannot invalidate a signed MIGRA.
3. It carries no `chainId`, so anyone holding the signed payload can deliver it on every network—including networks where the holder has no gas.

Once MIGRA lands on a network, the account keeps its address and assets, and every classical-signature path (spending, configuration changes, ERC-4337, and ERC-1271) is permanently refused on that network (Specification §6.4).

**Built-in post-quantum spending and optional module.** After MIGRA, built-in post-quantum spending (`SEL_PQ_SPEND`) with two SLH-DSA signatures is always available in `GlauxAccount`, sharing the spend `nonce`, `LOCK`, and per-call gas guard and binding the current `pqRoot` (Specification §6.5, §7.8). Because SLH-DSA verification is costly for daily payments, two post-quantum keys can install, replace, or remove an optional post-quantum module (MIGRA or `SEL_PQ_MODULE` with monotonic `moduleEpoch`, no `chainId`) to adopt the cheapest qualified everyday post-quantum scheme of the time—for example, a future precompile-backed ML-DSA verifier (Specification §6.5). Unknown zero-value calldata forwards via `DELEGATECALL` to the module only when `MODE_PQ` is set, `LOCK` is clear, the module has non-empty code, and live `extcodehash(module)` equals `MODULE_HASH_SLOT` (Specification §5.10, §6.5). On return from any module delegation, `GlauxAccount` verifies that critical state flags (`LOCK`, `ROTATED`, `UPGRADED`, `ANCHORED`, reserved bits, and no clearing of `MODE_PQ`) were not altered, reverting with `BadState()` if violated (Specification §5.10). The module nonetheless runs with full power over account storage—a declared residual risk—while the built-in post-quantum spend remains available as a fallback as long as `STATE_SLOT` and `PQ_ROOT_SLOT` remain intact (Specification §6.5, §10.4).

**Specified code-update channel (inactive in `v0.1.0`).** The specification also defines an account-authorized code-update channel (Specification §8.1). Where enabled, an account with two or more fingerprints authorizes a destination replacement only with two post-quantum keys; an account with fewer uses two current classical keys. Each update replaces the destination in the same slot—never chaining modules—leaving at most one forwarding hop from the immutable core, and activates on a network only if the expected code is deployed there with the expected code hash. Activation stays off in `v0.1.0`, while upgraded-account routing is verified in the `v0.1.0` build.

---

## 6. Primitives

The 22 primitives below are the building blocks of glaux. Each entry summarizes how the mechanism works, its guarantees and boundaries, and its status at tag `v0.1.0`. glaux uses known techniques, combines known elements, and implements published standards; for the full standalone catalogue, prior-art classifications, public precedents, and cost posture, see [`docs/primitives.md`](primitives.md).

### 6.1 Same address on every EVM network, by construction

- **Mechanism and guarantees.** In the canonical deployment design (salts not yet published in `v0.1.0`), glaux uses deterministic `CREATE2` deployment through the deterministic deployment proxy with fixed published salts, network-independent constructors, reproducible bytecode locked by code hash, and a zero creation salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.3](spec/spec-part-02.md#53-configuration-commitment)). Identical keys and fingerprints yield the same address on every eligible EVM network, independent of who pays for creation and without any secret salt whose loss would lock the account.
- **Limits.** A network works only after canonical dependencies are deployed and qualified there; no network is qualified yet. Before a clone exists on a network, configuration binding is the 160-bit address; networks reusing a `chainId` are not isolated from each other; funds sent before creation can become inaccessible if creation proofs can no longer be produced (Specification §5.8, §10.4).
- **Status at `v0.1.0`.** Implemented in `v0.1.0`; network qualification and canonical deployment are post-release items ([`docs/milestones.md`](milestones.md#open-items-after-v010)).

### 6.2 Account creation without a root key

- **Mechanism and guarantees.** glaux uses atomic initialization inside the first outgoing transaction with per-key creation proofs. There is no seed phrase, deployer key, or owner key. `GlauxEntry` creates the clone, initializes it with full creation proofs from every classical slot and every non-zero fingerprint (all bound to the full commitment `c`, position, and key, with pairwise distinct materials), and forwards the first operation atomically in one transaction (Specification §5.8). Creation proofs omit `chainId` and expiry so the same record creates the account on future networks without new signatures. Third parties may deploy or deliver a valid creation, gaining no authority.
- **Limits.** A submitter must send each transaction; the account can bear the gas cost in the target network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment (Specification §7.1, §7.2). Creation with post-quantum fingerprints uses the native path only because SLH-DSA proof size and verification cost exceed ERC-7562 mempool rules, so a sender fronts the gas and the first operation can carry a refund (Specification §5.8, §7.1, §7.2). ERC-4337 creation without fingerprints can be griefed at most once per network by front-running deployment. Possession proofs do not establish signer independence (Specification §10.2).
- **Status at `v0.1.0`.** Creation with and without post-quantum fingerprints is included in `v0.1.0`.

### 6.3 Any two of three or four equal keys

- **Mechanism and guarantees.** glaux uses a fixed two-of-three or two-of-four threshold of equal keys. Every spend and classical configuration change requires two valid signatures from two different slots, with no roles and no waiting periods (Specification §1.2, §7.1). Operations reveal the two signing keys and pass non-signing slots as hashes; the contract rejects duplicate key material across slots and across sibling types of the same curve (Specification §5.2). One stolen key can do nothing.
- **Limits.** Two stolen classical keys can spend and rotate classical keys. Independence of two signatures from correlated or third-party keys remains an open assurance item, and the threat model assumes one holder of all keys (Specification §3, §10.1–§10.2).
- **Status at `v0.1.0`.** Included in `v0.1.0`; external audit and residual correlated-key assurance sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.4 Free choice of key hardware: four key types

- **Mechanism and guarantees.** glaux uses mixed key types under one threshold. Each slot holds one of four inline-verified types: `P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, or `SECP256K1_EIP712`, in any mix (Specification §5.2). This covers device secure elements, passkeys and FIDO2 keys (requiring UP and UV flags), client software keys, and software or hardware wallets via the chain-agnostic EIP-712 envelope, without deploying per-key signer contracts.
- **Limits.** The list of classical key types is closed; no path adds a new classical key type to an existing account (Specification §5.2). Compatibility with specific commercial devices and wallets is not yet verified. Hardware-backed post-quantum custody requires devices able to hold FIPS 205 SLH-DSA keys (Specification §9).
- **Status at `v0.1.0`.** All four verifiers are included in `v0.1.0`; commercial device and passkey compatibility sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.5 Optional fourth key

- **Mechanism and guarantees.** glaux uses quorum-authorized key addition with an incoming possession proof. An account created with three keys can activate a fourth slot of equal power at any time via `ADD` and remove it via `REMOVE` without touching post-quantum fingerprints (Specification §5.6, §7.6). Two current keys authorize adding or removing the fourth key; addition also requires a possession proof from the incoming key. The threshold stays two, so a four-key account tolerates losing two classical keys; no operation takes the account to two or five keys.
- **Limits.** Two stolen keys can still spend in a four-key account. Four-key operations carry an extra slot hash in calldata; see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.6 Configuration commitment with hash openings

- **Mechanism and guarantees.** The account stores one 32-byte `STATE_SLOT` (counters, flags, and 192-bit `commitmentHigh`) plus a separate full 256-bit `PQ_ROOT_SLOT` and `PUBLISHED_SLOT`, rather than an on-chain array of keys (Specification §5.3–§5.4). Ordinary classical spends read and write only `STATE_SLOT` and never touch post-quantum storage; every reserve-exposing operation checks the full 256-bit `PQ_ROOT_SLOT`.
- **Limits.** Derived binding strength is 160 bits before creation on a network and 192 bits for classical openings after creation, while the reserve anchor is always 256 bits (Specification §5.3–§5.4, §6.7). Classical public keys become public in calldata at creation and signing (Specification §5.8, §10.4). After MIGRA with subsequent certificates, `commitmentHigh` is no longer maintained and current post-quantum state is read from `pqRoot()` and events (Specification §5.4, §7.9).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.7 Proof of possession for every new key

- **Mechanism and guarantees.** glaux uses on-chain possession proofs for incoming keys. Every classical key and every post-quantum fingerprint signs an on-chain possession proof at creation; every incoming key in `REPLACE` or `ADD` signs the configuration digest; every new fingerprint in `INIT_RESERVE` or a post-quantum certificate signs its dedicated possession digest (Specification §5.7–§5.8, §6.2, §7.4, §7.7). An incoming key never counts as one of the two current signers authorizing its own entry. This blocks mistyped addresses and dead slots from entering the configuration.
- **Limits.** Possession proofs verify live signing capability at registration, not future secret availability or independence from correlated keys (Specification §10.2).
- **Status at `v0.1.0`.** Classical and post-quantum possession proofs are included in `v0.1.0`.

### 6.8 Key changes signed once and delivered to every network (lazy delivery)

- **Mechanism and guarantees.** glaux uses chain-agnostic configuration synchronization. Configuration changes omit `chainId` and expiry and are ordered strictly by `updateNonce` (Specification §5.7, §7.4). One signed change applies on every current and future network; `SEL_UPDATE_SPEND` applies undelivered changes in order inside the next spend on a lagging network, atomically. Any party holding the signed blocks can deliver them without being able to reorder them.
- **Limits.** Old keys remain valid on lagging networks until undelivered changes arrive there. Two conflicting changes signed for the same `updateNonce` fork networks. Lost public artifacts or pruned chain history can render future networks unreachable. Maximum 65,535 classical changes per network copy (Specification §5.4, §10.4).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.9 Recovery from the chain, without a project server

- **Mechanism and guarantees.** glaux uses history-based state reconstruction. Two valid keys of the same group replace lost classical keys or authorize MIGRA and propagate the change across networks. `initialize` emits `Configured`, changes emit `KeyChanged` and `PqChanged`, `publishConfig` emits a deduplicated snapshot per state without permission, and signed blocks remain in transaction calldata so any client can reconstruct state and replay history on lagging networks without app history or a project server (Specification §7.9).
- **Limits.** With a single key, nothing can be recovered. Every operation needs two keys of the same group: two classical keys before MIGRA, or two keys of the post-quantum reserve to authorize MIGRA and post-quantum spending (Specification §1.3, §6.2, §6.4–§6.5, §7.9); see [§4](#4-security-model-and-operational-trade-offs) and [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered). Recovery requires available on-chain history (pruned RPC logs can hide events) and cannot reconstruct off-chain authorizations that were never published (Specification §7.9, §10.4). Clients must send `publishConfig` standalone, never batched with value or other calls, because a concurrent first publication reverts with `Duplicate()` (Specification §10.5).
- **Client support.** Recovery uses published events and transaction calldata ([Specification §7.9](spec/spec-part-03.md#79-recovery)). The [public client kit](milestones.md#open-items-after-v010) is outside `v0.1.0`.

### 6.10 Post-quantum ready from day one: fingerprints in the address

- **Mechanism and guarantees.** glaux combines classical spending keys with a separately governed hash-based reserve committed into the address. Up to four `keccak256` fingerprints of FIPS 205 Pure SLH-DSA-SHA2-128s keys enter `pqRoot`, the configuration commitment, and the `CREATE2` address at creation, with an on-chain possession proof per non-zero fingerprint (Specification §5.3, §5.8, §6.1). Everyday spending incurs zero post-quantum verification overhead, and once two or more fingerprints exist, classical keys alone cannot modify or remove them.
- **Limits.** Not quantum-resistant before MIGRA: classical signatures authorize spending until MIGRA lands, and whoever breaks them first can spend (Specification §6.7). No proven quantum resistance is claimed. Hardware-backed post-quantum custody requires devices able to hold FIPS 205 SLH-DSA keys; fewer than two fingerprints grant no post-quantum authority; creation with fingerprints uses the native path only (Specification §5.8, §6.1).
- **Status at `v0.1.0`.** Included in `v0.1.0`; formal post-quantum proofs sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.11 A post-quantum reserve with its own governance

- **Mechanism and guarantees.** As part of the same combination as Primitive 6.10, the four-position reserve vector has its own 32-bit `pqEpoch` and full 256-bit `PQ_ROOT_SLOT` anchor, independent of classical key slots (Specification §5.3, §6.2). Below two fingerprints, two classical keys may only add fingerprints into empty slots with SLH-DSA possession proofs (`INIT_RESERVE`). From two fingerprints onward, only chain-agnostic certificates signed by two current post-quantum keys (plus possession proofs for every new fingerprint) can rotate the reserve, and no certificate may drop below two fingerprints (Specification §6.2–§6.3, §7.7).
- **Limits.** With exactly two fingerprints, losing one loses post-quantum authority permanently. Below two fingerprints, two stolen classical keys can add their own fingerprints and seize or block the reserve. Replacing a device that holds the sole fingerprint requires adding at least two available fingerprints in one step before retiring it. Undelivered certificates exist only off chain; two certificates from the same root fork networks (Specification §7.5, §10.4).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.12 MIGRA: a post-quantum migration the user decides

- **Mechanism and guarantees.** As part of the same combination as Primitive 6.10, two current post-quantum reserve keys sign a chain-agnostic MIGRA message (optionally carrying up to four undelivered certificates) that sets `MODE_PQ` irreversibly on each network where it is delivered, keeps the address unchanged, and refuses all classical operations thereafter (Specification §6.4). MIGRA reads no external signal, needs no server, uses neither `ecrecover` nor `0x100`, is unaffected by concurrent classical key changes, and can be delivered by anyone on any network.
- **Limits.** MIGRA is a per-network race with no automatic alarm. Two MIGRA messages from the same `pqRoot` fork networks. Requires at least two available post-quantum keys; no proven quantum resistance is claimed (Specification §6.4, §6.7, §10.4).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.13 After MIGRA: built-in post-quantum spending and an optional module

- **Mechanism and guarantees.** `SEL_PQ_SPEND` runs directly in `GlauxAccount` (calling `GlauxChecks` via `STATICCALL`, bypassing `GlauxCold`) with two SLH-DSA signatures bound to the current `pqRoot`, providing an always-available fallback (Specification §5.1, §6.5, §7.8). Two post-quantum keys may also install or rotate an optional post-quantum module (MIGRA or `SEL_PQ_MODULE` with monotonic `moduleEpoch`) to adopt a cheaper everyday post-quantum scheme once qualified; forwarding checks non-empty code and exact `extcodehash` at every call, plus post-delegation state-flag invariants (Specification §5.10, §6.5).
- **Limits.** An installed module executes via `DELEGATECALL` with full power over account storage. Built-in SLH-DSA spending is expensive relative to classical spending (see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md)). No everyday post-quantum module is qualified yet (Specification §6.5, §10.4).
- **Status at `v0.1.0`.** Built-in post-quantum spend and module routing are included in `v0.1.0`; future everyday post-quantum schemes are post-release roadmap work ([`docs/milestones.md`](milestones.md#open-items-after-v010)).

### 6.14 Votes bound to their slot

- **Mechanism and guarantees.** Every classical quorum operation wraps each voter's signature over `GlauxVote(operationDigest, voterIndex, voterSlotHash)` using the voter's authenticated pre-state slot hash, separating the signed messages of the two slots and separating current votes from candidate registration proofs (Specification §5.7).
- **Limits.** Per-slot vote binding is a structural safeguard, not a complete proof of vote independence for correlated keys or keys supplied by third parties; residual quorum assurance remains an open requirement before external audit (Specification §3, §10.2, §10.4).
- **Status at `v0.1.0`.** Included in `v0.1.0`; residual quorum assurance for correlated or third-party keys sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.15 Signed batches with a per-call gas minimum

- **Mechanism and guarantees.** Native and post-quantum spends execute ordered batches of up to 255 plain `CALL`s (never `DELEGATECALL`), atomically, under a reentrancy `LOCK` (Specification §5.6, §7.1). Each call carries a signed `minCallGas` that the account enforces before calling, preventing a submitter from starving an inner call while letting the outer batch succeed.
- **Limits.** Enforcing `minCallGas` protects the gas budget delivered to the callee, not the application outcome (a call to an empty address or a callee that catches internal failures can still return success). The fixed overhead bound must be qualified per network and fork; a submitter can delay execution until `validUntil` (Specification §7.1, §10.4–§10.5).
- **Status at `v0.1.0`.** Included in `v0.1.0`; per-network and per-fork qualification of the overhead bound is required before qualifying any network.

### 6.16 ERC-4337 support

- **Mechanism and guarantees.** glaux implements ERC-4337 through EntryPoint v0.7 (constant address) with the same two-key quorum, non-reverting validation via caught self-call, an attempted top-up to EntryPoint from the anchored account's native balance only when there is no paymaster and EntryPoint requests a nonzero amount, and execution-time checks on `expectedConfig` and `expectedUpdateNonce` so in-bundle key rotations invalidate later user operations validated on old keys (Specification §7.2). Native execution never depends on ERC-4337.
- **Limits.** Creation with post-quantum fingerprints is inadmissible under ERC-7562 mempool rules and uses the native path only. Creation without fingerprints can be griefed once per network (the user re-signs one ordinary user operation; authority does not change). `GlauxEntry` omits `senderCreator` enforcement (declared factory deviation). Source reading of five open-source bundlers showed four refuse P-256 precompile calls during validation under default settings; runtime bundler acceptance is unverified, and creation through ERC-4337 with software P-256 verification needs a high verification gas limit that some bundlers may refuse (Specification §5.8, §7.2).
- **Status at `v0.1.0`.** Included in `v0.1.0`; per-network runtime bundler acceptance and software P-256 verification gas measurement sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.17 Message signatures and sign-in (ERC-1271, ERC-6492)

- **Mechanism and guarantees.** glaux implements ERC-1271: `isValidSignature` verifies two slot-bound classical signatures over a digest binding `chainId`, account, message hash, and non-zero `validUntil`, returning the ERC-1271 magic value via a non-reverting self-call check (Specification §7.3). For accounts not yet created on a network, the design is intended to be compatible with ERC-6492 verifiers by simulating full account creation through `GlauxEntry` (Specification §5.8, §7.3). Refused after MIGRA.
- **Limits.** Signed messages leave no on-chain nonce trace (Specification §7.3). ERC-6492 is designed to be compatible with ERC-6492 verifiers but is not yet tested end to end.
- **Status at `v0.1.0`.** ERC-1271 is included in `v0.1.0`; end-to-end ERC-6492 testing sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.18 Receiving is always possible

- **Mechanism and guarantees.** The 52-byte clone returns immediately on empty calldata so 2,300-gas `transfer()`/`send()` payments succeed; ERC-721, ERC-1155, and pure ERC-777 receive hooks write nothing and ignore `LOCK`; the account never registers in ERC-1820; non-empty unknown calldata with positive value accepts value without delegating (Specification §5.9–§5.10).
- **Limits.** Funds sent before creation can become inaccessible if creation proofs can no longer be produced. Funds sent by mistake to `GlauxAccount`'s implementation address cannot be used by any account (Specification §10.4–§10.5).
- **Status at `v0.1.0`.** Included in `v0.1.0`.

### 6.19 An immutable core with no administrator

- **Mechanism and guarantees.** None of `GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `P256SoftVerifier`, or `GlauxSlhVerifier` has an owner, administrator, or global pause switch. Bytecode is reproducible offline from source and guarded by a CI code-hash lock; the ABI surface is closed at 12 functions, 8 errors, 6 events, and one exact-consumption binary grammar (Specification §5.1, §5.6, §5.10, §7.10).
- **Limits.** Immutability means defects cannot be patched unilaterally by maintainers—fixes require either the specified account-authorized code-update channel (inactive in `v0.1.0`) or migrating to a new account. The account trusts each network's `0x100` P-256 precompile (Specification §10.1, §10.4).
- **Status at `v0.1.0`.** Included in `v0.1.0`; external audit sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.20 P-256 on any EVM network: precompile first, software fallback

- **Mechanism and guarantees.** P-256 and WebAuthn signatures call `0x100` first (following EIP-7951), accepting success only on an exact 32-byte return word equal to `1`. On failure, the contract probes `0x100` with a known valid vector; only if that probe also fails does it invoke the deterministically deployed MIT-licensed `P256SoftVerifier` (Specification §5.2).
- **Limits.** A network with a broken `0x100` precompile that erroneously returns `1` would accept forged P-256 signatures (Specification §10.1). Where `0x100` is absent, software verification is substantially more expensive (see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md)). Runtime bundler acceptance of `0x100` in validation is unverified, and ERC-4337 creation with software P-256 verification needs a high verification gas limit that some bundlers may refuse (Specification §7.2).
- **Status at `v0.1.0`.** Included in `v0.1.0`; per-network software-path qualification sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.21 Code-update channel (specified, not active)

- **Mechanism and guarantees.** Specified path allowing the account itself (two post-quantum keys when `m >= 2`, two classical keys when `m < 2`) to replace its spending code in place with at most one forwarding hop, verifying target code hash locally on each network without changing address (Specification §8.1).
- **Limits.** Inactive in `v0.1.0`; any future installed replacement module would execute via `DELEGATECALL` with full storage power (Specification §8.1, §10.4).
- **Status at `v0.1.0`.** Specified; activation is off in `v0.1.0` and deferred to [`docs/milestones.md`](milestones.md#open-items-after-v010), while upgraded-account routing is verified in the `v0.1.0` build.

### 6.22 Client safeguards

- **Mechanism and guarantees.** glaux uses established client-safety practices: normative wallet-side guidance closing hazards no contract can observe—journaling before signing to prevent equivocation, revealing the receiving address only after collecting all creation proofs, warning before wiping a device or adding a single fingerprint beside a lost sole fingerprint, delivering history in order, backing up creation and certificate artifacts off the signing device, verifying state from an independent RPC view, showing receiving only on qualified networks, sending `publishConfig` standalone, and signing explicit per-call gas budgets (Specification §10.5).
- **Limits.** Client safeguards protect users only when the wallet implements them; no contract guarantee depends on any client, and `v0.1.0` ships without a public client kit (Specification §1.1, §10.5).
- **Status at `v0.1.0`.** Specified in [`docs/client-guidance.md`](client-guidance.md); the public client kit sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

---

## 7. Positioning

Evaluating an account design requires keeping product maturity levels separate. Shipped products already secure live funds on mainnet; modular frameworks and libraries provide building blocks for wallet teams; proposals, research prototypes, and pre-release implementations have not yet earned production history. glaux `v0.1.0` is an **unaudited reference implementation** running in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind local test-world addresses; no canonical deployment or published salts yet).

Every statement about third-party projects below comes from public sources accessed on 2026-11-24 (listed with URLs and access dates in [§7.8 Sources](#78-sources)); the full comparison matrix lives in [`docs/comparison.md`](comparison.md).

### 7.1 Signing and recovery for an individual

Consider three ways to keep a personal wallet: back up the seed phrase for an ordinary single-key account, enroll a passkey in a smart account, or use a wallet that splits signing across participants through multi-party computation (MPC). The practical questions are who can authorize a payment and what the holder needs after losing a device. A passkey identifies a way to sign. By itself it tells the holder neither how many signers the account requires nor who can replace them.

In glaux the account checks two distinct classical keys on chain. Either can be replaced with approval from two current keys and proof from the incoming key. A provider holds no required share, and one remaining key alone cannot restore access (Specification §1.2, §5.2, §7.4, §7.9). The [wallet comparison](comparison.md) applies these questions to specific designs and gives their sources.

### 7.2 Chain-agnostic and consumer smart accounts

- **Coinbase Smart Wallet** (shipped product, MIT) deploys deterministically to the same address across 248 chains and supports passkeys and Ethereum addresses with chain-agnostic owner changes (`executeWithoutChainIdValidation`) replayable by anyone ([S17], [S18]). It has multiple external audits, mainnet history since 2024-06-10, millions of activations (4,906,005 factory and 1,627,402 EIP-7702 activations in the BundleBear window), a first-party SDK, and a Coinbase onchain bounty up to USD 5M ([S16], [S19], [S20], [S21], [S22]). Unlike glaux, **any single owner can execute or upgrade the account**—there is no threshold—and it has no post-quantum support ([S17], [S18], [S11]).
- **Sequence v3** (shipped product and framework, Apache-2.0) is the closest architectural neighbour for multi-network multisig: it uses weighted threshold configuration trees with passkeys, timed recovery keys, and a single configuration root across chains, with multiple audits from May 2025 to May 2026 ([S23], [S24], [S25]). Chain-agnostic configuration updates (`noChainId`) are valid by contract without Sequence's server, and an optional checkpointer rejects stale configurations ([S24], [S25]). However, by default the SDK stores configuration trees and update signatures in Sequence's Key Machine service (alternative storage backends exist in the SDK), the on-chain image hash does not expose the signer list directly, and Sequence has no post-quantum support ([S23], [S26], [S27], [S11]). Polygon Labs announced definitive agreements to acquire Sequence on 2026-01-13 ([S28]).
- **Ambire** (shipped product, AGPL-3.0, live since late 2021) supports ERC-4337 v0.7, EIP-7702, ERC-1271, ERC-6492, and direct execution without a relayer, with ~10 account-related audit reports ([S29], [S30], [S31]). Any single privileged key acts alone (its multisig mode chains signers N-of-N without a configurable threshold), signatures bind `chainId`, its 2023 address-and-password design used a back-end HSM share with a 72-hour time lock, and its Immunefi bounty has been inactive since August 2025 ([S29], [S32], [S33]).
- **Other consumer wallets** have narrowed scope or wound down: **Argent** stopped new Ethereum Vault accounts and directs users to Ready on Starknet ([S34], [S35]); **Clave** and **ZKsync SSO** are single-owner passkey accounts on ZKsync Era with guardian recovery (ZKsync SSO's contract repository was archived on 2026-06-23) ([S36], [S37]); **Porto / Ithaca** implemented mixed-type multisig over EIP-7702 under MIT but was archived and deprecated on 2026-08-19 ([S38], [S39]); **Daimo** (1-of-n P-256/WebAuthn, home-chain signing only) archived its repository and instructed users to withdraw funds ([S40], [S41]). None offers post-quantum support.

### 7.3 Modular smart-account frameworks and libraries

- **ZeroDev Kernel** (MIT, live since 2023-07-29; 998,797 factory and 1,360,939 EIP-7702 activations in the BundleBear window) supports ERC-4337, ERC-7579, EIP-7702, and ERC-1271, with a weighted mixed-type multisig validator and guardian recovery ([S16], [S42], [S43], [S44], [S45]). By default it uses a single root validator that can upgrade the account; no bug bounty was found, audits cover up to v3.1 (2024), and no post-quantum feature was found ([S42], [S46], [S47], [S11]).
- **Biconomy Nexus** (MIT, ERC-7579, EIP-7702, ERC-4337, ERC-1271; audited from September 2024 to July 2026; bounty up to USD 50,000; 71,481 activations in the BundleBear window) uses a single ECDSA validator by default, supports multi-chain "supertransactions" through MEE nodes rather than cross-chain key synchronization, and has no post-quantum support ([S16], [S48], [S49], [S50], [S51]).
- **Alchemy Modular Account v2** (GPL-3.0, ERC-6900, ERC-4337 v0.7, EIP-7702, ERC-1271; audited 2024; Cantina bounty up to USD 100,000; 72,743 activations) supports direct runtime execution without a bundler, lists single-signer and WebAuthn modules with no multisig module in its README or bounty scope, and has no post-quantum support ([S16], [S52], [S53], [S54], [S11]).
- **MetaMask Smart Accounts (Delegation Framework)** (MIT/Apache-2.0; 14 audit reports from 2024 to 2026; ERC-4337, ERC-7579, EIP-7702, ERC-1271) splits mixed key types (1-of-n `HybridDeleGator`) from thresholds (EOA-only `MultisigDeleGator`), and its `DelegationManager` has an owner able to pause delegation redemption ([S55], [S56], [S57], [S58]). PQbeat rates MetaMask Stage 0 ([S11]).
- **OpenZeppelin Account** (MIT library, added v5.4.0 on 2025-07-17; Immunefi bounty up to USD 25,000; in-house audits) provides `MultiSignerERC7913` fixed and weighted mixed-type multisigs plus ERC-4337/7702/1271/7579 building blocks, leaving deployment, upgradeability, recovery, and cross-chain sync to the integrator, with no post-quantum support ([S59], [S60], [S61], [S11]).
- **Rhinestone** (ERC-7579 `OwnableValidator`, AGPL-3.0) offers threshold validation and a hosted cross-chain passkey wallet with the same address across chains, while explicitly noting that changing a signer on one chain does not update the others ([S62], [S63]). **Etherspot Modular** (MIT, ERC-7579, guardian recovery with 24-hour time lock) and **thirdweb Account** (Apache-2.0, contracts repository archived 2026-09-15; 100,145 activations) use single-owner signing without cross-chain key sync or post-quantum features ([S16], [S64], [S65], [S66]).

### 7.4 MPC and embedded wallet infrastructure

Commercial embedded and institutional stacks—**Zengo** ([S67]), **Fireblocks** ([S68]), **Dynamic** (acquired by Fireblocks, 2025-10-23) ([S69], [S70]), **Privy** ([S71], [S72]), **Turnkey** ([S73], [S74]), **Abstract Global Wallet** (ZKsync-based single chain, using Privy) ([S75], [S76]), and **Openfort** (archived unaudited EIP-7702 account; self-hostable Shamir signer) ([S77], [S78])—offer turnkey onboarding and key export or recovery paths rather than purely custodial designs. Architecturally, however, they enforce quorums off chain inside MPC shares, Shamir splits, or vendor secure enclaves, presenting a single elliptic-curve key on chain. None of the reviewed embedded stacks enforces an on-chain two-key threshold, chain-agnostic on-chain key rotation, or on-chain post-quantum signing ([S67]–[S78]).

### 7.5 Post-quantum accounts, proposals, and non-EVM chains

Post-quantum account work on EVM and other chains makes different trade-offs from glaux's dormant reserve:

- **Ethereum Foundation Kohaku `pq-account`** (framework/prototype, unaudited) is an ERC-4337 account verifying **two signatures on every operation**—one classical and one post-quantum (ML-DSA, Falcon, or EVM variants)—with verifiers on Sepolia and Arbitrum Sepolia and no post-quantum threshold ([S79], [S80]).
- **PQ1** (Freedom Factory, MIT contracts) is an ERC-4337 v0.6 smart wallet. Each operation verifies a single compressed SPHINCS+C10 signature, with a cap of 65,536 signatures per key and chain. It uses a seed-phrase backup and has no threshold. As of 2026-11-24, its external audit was incomplete and no device had shipped ([S81], [S82], [S83]).
- **EVM research prototypes and proposals:** **WOTS-39** (ERC-4337 testnet, one-time Winternitz hash-chain keys from a BIP-39 seed) ([S84]), **Ephemeral Keys Protocol** (Sepolia samples rotating keys every transaction) ([S85]), **Cointrol QuantumAccount** (Sepolia, unaudited single Falcon key) ([S86]), **`pq-evm-account`** (ECDSA plus one SPHINCS-family signature above a value threshold, not a signer threshold) ([S87]), **hidden-public-key upgrade** (ethresear.ch single-user one-tx switch) ([S88]), **EIP-7851** (EOA switch) ([S89]), and **EIP-8130** (Draft keystore accounts committing classical authenticators with chain-agnostic sync, post-quantum deferred) ([S90]). **ERC-8443 Quantum Bridge Shield** (draft ERC, 2026-10-14) requires a strict majority of distinct hash-based LMS keys, but is a chain-bound **bridge guard**, not an account ([S91], [S92]). The **Ethereum protocol roadmap** targets signature agility through account abstraction and core post-quantum infrastructure around 2029 as a planning goal ([S93]).
- **Non-EVM chains and libraries:** **QRL** has shipped weighted m-of-n multisignature addresses using stateful hash-based XMSS signatures on its own chain since 2020 ([S94], [S95]); its newer EVM-like chain **QRL 2.0 (Zond)** targets ML-DSA-87 accounts on testnet ([S96]). The **`falcon-multisig`** Rust crate derives an M-of-N address from sorted Falcon-512 keys (no classical side or migration, non-EVM) ([S97]). **Sui** has announced ML-DSA-65 accounts, Move SLH-DSA vaults, address aliases that keep the address, and ML-DSA-65 support in multisig ([S98], [S99]). **Algorand** supports Falcon logic signatures and plans mixed classical/post-quantum weighted multisig ([S100], [S101]). **Aptos AIP-137** proposes optional single-key SLH-DSA-SHA2-128s accounts, leaving multi-key thresholds open ([S102]). **Starknet** has experimental unaudited Falcon-512 accounts ([S103], [S104]). **Sei SIP-5** proposes a chain-level one-way switch for a single EOA with a creation commitment ([S105]). **Circle's Arc** chain reports SLH-DSA support without specifying an account threshold design ([S106]). Outside EVM, **Bitcoin** fallback proposals ([S109], [S107]) and **KERI** pre-rotation ([S108]) provide the closest conceptual precedents for committing dormant hash-based keys in advance.

### 7.6 Positioning in the reviewed set

Individual mechanisms in glaux have public precedents across EVM and non-EVM systems—including QRL weighted post-quantum multisignatures ([S94], [S95]), the `falcon-multisig` crate ([S97]), Sui and Algorand post-quantum multisig plans ([S98]–[S101]), and the proposed ERC-8443 bridge guard on EVM ([S91]). glaux combines the same address across eligible EVM networks, a mixed-type two-of-n classical threshold, post-quantum fingerprints committed into the address at creation, a two-key post-quantum threshold, and user-authorized chain-agnostic migration without a server. The full comparison against the accounts reviewed on 2026-11-24—including the scoped positioning claims and every condition attached to them—lives in [`docs/comparison.md`](comparison.md).

### 7.7 What a holder gives up

- **Recovery assistance.** No provider can reset a glaux account for its holder. Recovery requires two usable keys of the same group. A holder who wants assisted recovery should compare the credentials and services the recovery procedure requires (Specification §1.3, §6.2, §7.9). See the [wallet comparison](comparison.md).
- **Device support and assurance.** glaux is an unaudited reference implementation; release `v0.1.0` runs in the local test bench only. Compatibility with specific hardware wallets and passkey managers remains unverified. See [open items after v0.1.0](milestones.md#open-items-after-v010).
- **Standards breadth and bundler acceptance.** Several competitors already support EIP-7702, ERC-7579, or verified ERC-6492 flows ([S29], [S42], [S48], [S55]). glaux does not implement EIP-7702 or ERC-7579, ERC-6492 is not yet tested end to end, runtime ERC-4337 bundler acceptance of P-256 validation through `0x100` remains unverified (source reading of five open-source bundlers found four refuse it under default settings), and ERC-4337 creation with software P-256 verification needs a high verification gas limit that some bundlers may refuse.
- **Cost trade-offs.** Longer glaux signatures increase L1 data fees on data-fee rollups compared with compact ECDSA multisigs; networks without the `0x100` P-256 precompile pay substantially more for software P-256 verification; post-quantum operations (creation with fingerprints, certificates, MIGRA, and built-in post-quantum spends) are substantially more expensive than classical operations, and creation with fingerprints cannot use ERC-4337 (Specification §5.8, §6.6, §9). See [§8](#8-cost-measurement-method) and [`docs/comparison.md`](comparison.md).
- **Lazy delivery, equivocation, and submitters.** On any lagging network, replaced keys remain valid until undelivered changes arrive; two conflicting signed changes for the same counter or root fork networks; and someone must send each transaction on the target network, although the account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment (Specification §7.1, §7.2, §7.4, §10.4).
- **Open assurance items.** Vote independence for correlated or third-party-supplied keys and formal post-quantum proofs remain open work (Specification §3, §10.2).

### 7.8 Sources

All competitor and market sources [S1]–[S107] were accessed on 2026-11-24 unless marked otherwise; conceptual precedents [S108]–[S109] were accessed on 2026-11-13.

| Ref | Source | URL | Published / Date | Accessed |
|---|---|---|---|---|
| [S1] | Safe smart account repository | https://github.com/safe-global/safe-smart-account | v1.5.0 | 2026-11-24 |
| [S2] | Safe.sol | https://raw.githubusercontent.com/safe-global/safe-smart-account/main/contracts/Safe.sol | main branch | 2026-11-24 |
| [S3] | Safe docs, smart account signatures | https://docs.safe.global/advanced/smart-account-signatures | undated | 2026-11-24 |
| [S4] | Safe passkey module | https://github.com/safe-global/safe-modules/tree/main/modules/passkey | undated | 2026-11-24 |
| [S5] | Safe docs, passkeys overview | https://docs.safe.global/advanced/passkeys/overview | undated | 2026-11-24 |
| [S6] | Safe Help Center, multi-chain Safe | https://help.safe.global/articles/9317165368 | undated | 2026-11-24 |
| [S7] | Candide docs, Safe Unified Account | https://docs.candide.dev/wallet/guides/chain-abstraction-overview.md | undated | 2026-11-24 |
| [S8] | Safe 4337 module | https://github.com/safe-global/safe-modules/tree/main/modules/4337 | undated | 2026-11-24 |
| [S9] | Candide social recovery module | https://github.com/candidelabs/candide-contracts | undated | 2026-11-24 |
| [S10] | Ledger Enterprise Multisig (on Safe) | https://www.ledger.com/blog-enterprise-multisig-new-era | 2025-10-23 | 2026-11-24 |
| [S11] | PQbeat tracker (ZKNox) | https://github.com/ZKNoxHQ/PQbeat | 2026-01-30 | 2026-11-24 |
| [S12] | Safe releases | https://api.github.com/repos/safe-fndn/safe-smart-account/releases | v1.0.0–v1.5.0 | 2026-11-24 |
| [S13] | Safe Q1 2026 quarterly report | https://safefoundation.org/blog/safe-q1-2026-quarterly-report | 2026-04-23 | 2026-11-24 |
| [S14] | Safe bug bounty | https://docs.safefoundation.org/security/bug-bounty | undated | 2026-12-01 |
| [S15] | BleepingComputer, Bybit front-end breach | https://www.bleepingcomputer.com/news/security/lazarus-hacked-bybit-via-a-breached-safe-wallet-developer-machine/ | 2025-02-26 | 2026-11-24 |
| [S16] | BundleBear ERC-4337 activations | https://www.bundlebear.com/erc4337-account-activation/all | 2025-10-27 to 2026-11-16 | 2026-11-24 |
| [S17] | Coinbase Smart Wallet README | https://github.com/coinbase/smart-wallet | undated | 2026-11-24 |
| [S18] | CoinbaseSmartWallet.sol | https://raw.githubusercontent.com/coinbase/smart-wallet/main/src/CoinbaseSmartWallet.sol | main branch | 2026-11-24 |
| [S19] | Coinbase Smart Wallet audits | https://github.com/coinbase/smart-wallet/tree/main/audits | Dec 2023–Apr 2024 | 2026-11-24 |
| [S20] | Coinbase Smart Wallet releases | https://api.github.com/repos/coinbase/smart-wallet/releases | v1.0.0–v1.1.0 | 2026-11-24 |
| [S21] | Coinbase onchain bounty (Cantina) | https://cantina.xyz/bounties/55316f42-3c5e-4746-9bd0-0f18dcbc344b | 2025-07-08 | 2026-11-24 |
| [S22] | Base Account migration guide | https://docs.base.org/base-account/guides/migration-guide | undated | 2026-11-24 |
| [S23] | Sequence wallet-contracts-v3 | https://github.com/0xsequence/wallet-contracts-v3 | 2026-10-27 | 2026-11-24 |
| [S24] | Sequence ecosystem wallet configuration | https://docs.sequence.xyz/solutions/wallets/ecosystems/wallet-config.md | undated | 2026-11-24 |
| [S25] | Sequence audits & Code4rena contest | https://github.com/0xsequence/wallet-contracts-v3/tree/master/audits ; https://github.com/code-423n4/2025-10-sequence | May 2025–May 2026 | 2026-11-24 |
| [S26] | sequence.js wallet.ts | https://github.com/0xsequence/sequence.js/blob/master/packages/wallet/core/src/wallet.ts | undated | 2026-11-24 |
| [S27] | sequence.js Key Machine state provider | https://github.com/0xsequence/sequence.js/blob/master/packages/wallet/core/src/state/sequence/index.ts | undated | 2026-11-24 |
| [S28] | Polygon Labs blog, Sequence acquisition | https://polygon.technology/blog/polygon-labs-to-acquire-coinme-and-sequence-to-offer-regulated-stablecoin-payments-in-the-u-s | 2026-01-13 | 2026-11-24 |
| [S29] | Ambire account contracts (branch v2) | https://github.com/AmbireTech/ambire-common | 2026-11-24 | 2026-11-24 |
| [S30] | Ambire audits | https://github.com/AmbireTech/ambire-common/tree/v2/audits | 2023–2025-02-20 | 2026-11-24 |
| [S31] | Ambire EIP-7702 launch | https://blog.ambire.com/eip-7702-wallet/ | 2025-04-12 | 2026-11-24 |
| [S32] | Ambire EF grant proposal (address/password) | https://blog.ambire.com/ambire-ef-grant-proposal/ | 2023-04-07 | 2026-11-24 |
| [S33] | Ambire Immunefi bounty (inactive note) | https://blog.ambire.com/ambire-x-immunefy-bug-bounty-audit-our-code-and-earn-rewards/ | 2021-12-17 (note Aug 2025) | 2026-11-24 |
| [S34] | Argent Ethereum contracts | https://github.com/argentlabs/argent-contracts | undated | 2026-11-24 |
| [S35] | App Store, Argent Ethereum Vault | https://apps.apple.com/us/app/-/id6746411858 | 2025-09-09 | 2026-11-24 |
| [S36] | Clave contracts | https://github.com/getclave/clave-contracts | 2024-11-14 | 2026-11-24 |
| [S37] | ZKsync SSO contracts (archived) | https://github.com/matter-labs/zksync-sso-clave-contracts | archived 2026-06-23 | 2026-11-24 |
| [S38] | Ithaca account repository | https://github.com/ithacaxyz/account | undated | 2026-11-24 |
| [S39] | Porto repository (deprecation notice) | https://github.com/ithacaxyz/porto | archived 2026-08-19 | 2026-11-24 |
| [S40] | Daimo repository (archived) | https://github.com/daimo-eth/daimo | archived 2026-11-02 | 2026-11-24 |
| [S41] | DaimoAccountV2.sol | https://raw.githubusercontent.com/daimo-eth/daimo/master/packages/contract/src/DaimoAccountV2.sol | undated | 2026-11-24 |
| [S42] | ZeroDev Kernel v3.3 Kernel.sol & releases | https://raw.githubusercontent.com/zerodevapp/kernel/release/v3.3/src/Kernel.sol ; https://api.github.com/repos/zerodevapp/kernel/releases | 2023-07-29 to 2026-10-05 | 2026-11-24 |
| [S43] | ZeroDev docs, multisig | https://docs.zerodev.app/advanced/multisig | undated | 2026-11-24 |
| [S44] | ZeroDev docs, recovery | https://docs.zerodev.app/advanced/account-recovery/sdk-recovery | undated | 2026-11-24 |
| [S45] | ZeroDev docs, passkeys | https://docs.zerodev.app/onboarding/passkeys/overview | undated | 2026-11-24 |
| [S46] | ZeroDev Kernel audits | https://api.github.com/repos/zerodevapp/kernel/contents/audits?ref=release/v3.3 | Apr–Aug 2024 | 2026-11-24 |
| [S47] | ZeroDev security docs | https://v3-docs.zerodev.app/security | undated | 2026-11-24 |
| [S48] | Biconomy Nexus.sol | https://raw.githubusercontent.com/bcnmy/nexus/main/contracts/Nexus.sol | main branch | 2026-11-24 |
| [S49] | Biconomy contracts and audits | https://docs.biconomy.io/contracts-and-audits ; https://github.com/bcnmy/nexus | Sep 2024–Jul 2026 | 2026-11-24 |
| [S50] | Biconomy Nexus SECURITY.md | https://raw.githubusercontent.com/bcnmy/nexus/main/SECURITY.md | 2026-07-24 | 2026-11-24 |
| [S51] | Biconomy MEE versions | https://docs.biconomy.io/upgrade-migrate/mee-versions | undated | 2026-11-24 |
| [S52] | Alchemy Modular Account README | https://github.com/alchemyplatform/modular-account | undated | 2026-11-24 |
| [S53] | Alchemy Modular Account audits | https://api.github.com/repos/alchemyplatform/modular-account/contents/audits | Jan–Dec 2024 | 2026-11-24 |
| [S54] | Alchemy Modular Account v2 bounty | https://cantina.xyz/bounties/246de4d3-e138-4340-bdfc-fc4c95951491 | 2025-02-05 | 2026-11-24 |
| [S55] | MetaMask delegation framework (HybridDeleGator & MultisigDeleGator) | https://github.com/MetaMask/delegation-framework/blob/main/documents/HybridDeleGator.md ; https://github.com/MetaMask/delegation-framework/blob/main/documents/MultisigDeleGator.md | undated | 2026-11-24 |
| [S56] | MetaMask DelegationManager.sol | https://raw.githubusercontent.com/MetaMask/delegation-framework/main/src/DelegationManager.sol | main branch | 2026-11-24 |
| [S57] | MetaMask delegation framework audits | https://github.com/MetaMask/delegation-framework/tree/main/audits | 2024–2026 | 2026-11-24 |
| [S58] | MetaMask delegation framework README | https://github.com/MetaMask/delegation-framework | undated | 2026-11-24 |
| [S59] | OpenZeppelin Contracts repository | https://github.com/OpenZeppelin/openzeppelin-contracts | v5.4.0–v5.7.0 | 2026-11-24 |
| [S60] | OpenZeppelin Contracts audits | https://github.com/OpenZeppelin/openzeppelin-contracts/blob/master/audits/README.md | Jul 2025–Feb 2026 | 2026-11-24 |
| [S61] | OpenZeppelin Immunefi bounty | https://immunefi.com/bug-bounty/openzeppelin/ | live since 2021-11-15 | 2026-11-24 |
| [S62] | Rhinestone smart accounts docs | https://docs.rhinestone.dev/home/concepts/smart-accounts.md | undated | 2026-11-24 |
| [S63] | Rhinestone core-modules (OwnableValidator) | https://github.com/rhinestonewtf/core-modules | undated | 2026-11-24 |
| [S64] | Etherspot modular accounts | https://github.com/etherspot/etherspot-modular-accounts | v1.0.0 2025-02-12 | 2026-11-24 |
| [S65] | thirdweb contracts (archived) | https://github.com/thirdweb-dev/contracts | archived 2026-09-15 | 2026-11-24 |
| [S66] | thirdweb ERC-4337 Account docs | https://portal.thirdweb.com/tokens/build/base-contracts/erc-4337/account | undated | 2026-11-24 |
| [S67] | Zengo security model | https://intercom.help/zengo/en/articles/2603678-our-security-model | 2024-05-23 | 2026-11-24 |
| [S68] | Fireblocks, MPC vs multisig | https://www.fireblocks.com/blog/mpc-vs-multi-sig | updated Apr 2026 | 2026-11-24 |
| [S69] | Dynamic MPC architecture | https://www.dynamic.xyz/docs/embedded-wallets/mpc/architecture | undated | 2026-11-24 |
| [S70] | Dynamic recovery & Fireblocks acquisition | https://www.dynamic.xyz/docs/react-native/wallets/embedded-wallets/mpc/recovery ; https://www.fireblocks.com/company-news-updates/fireblocks-acquires-dynamic | 2025-10-23 | 2026-11-24 |
| [S71] | Privy security FAQ | https://docs.privy.io/security/security-faqs | undated | 2026-11-24 |
| [S72] | Privy embedded & smart wallets | https://docs.privy.io/wallets/overview/embedded ; https://docs.privy.io/wallets/using-wallets/evm-smart-wallets/overview | undated | 2026-11-24 |
| [S73] | Turnkey whitepaper, architecture | https://whitepaper.turnkey.com/architecture | Jan 2025 | 2026-11-24 |
| [S74] | Turnkey export & secret storage | https://docs.turnkey.com/wallets/export-wallets ; https://docs.turnkey.com/features/secrets | undated | 2026-11-24 |
| [S75] | Abstract Global Wallet architecture | https://docs.abs.xyz/abstract-global-wallet/architecture.md | undated | 2026-11-24 |
| [S76] | Abstract Global Wallet FAQ | https://docs.abs.xyz/abstract-global-wallet/frequently-asked-questions.md | undated | 2026-11-24 |
| [S77] | Openfort EIP-7702 account (archived) | https://github.com/openfort-xyz/openfort-7702-account | undated | 2026-11-24 |
| [S78] | Openfort OpenSigner | https://github.com/openfort-xyz/opensigner | undated | 2026-11-24 |
| [S79] | Ethereum Foundation Kohaku repository | https://github.com/ethereum/kohaku | undated | 2026-11-24 |
| [S80] | Kohaku pq-account package | https://github.com/ethereum/kohaku/tree/master/packages/pq-account | undated | 2026-11-24 |
| [S81] | Freedom Factory PQ1 | https://freedomfactory.io ; https://freedomfactory.io/learn/25-quantum-wallet-myths-answered | 2026-07-28 to 2026-08-05 | 2026-11-24 |
| [S82] | PQ1 repository | https://github.com/EthereumPhone/PQ1 | 2026-11-10 | 2026-11-24 |
| [S83] | PQ1 smart-wallet contracts | https://github.com/EthereumPhone/PQ1/tree/master/contracts/smart-wallet | undated | 2026-11-24 |
| [S84] | WOTS-39 wallet (Ethereum Magicians) | https://ethereum-magicians.org/t/post-quantum-erc-4337-wots-39-winternitz-one-time-signature-wallet-for-ethereum/28715 | 2026-06-05 | 2026-11-24 |
| [S85] | Ephemeral key pairs and AA (ethresear.ch) | https://ethresear.ch/t/achieving-quantum-safety-through-ephemeral-key-pairs-and-account-abstraction/24273 | 2026-03-04 (upd. 2026-05-20) | 2026-11-24 |
| [S86] | Cointrol QuantumAccount | https://github.com/Cointrol-Limited/QuantumAccount | 2026-03-19 | 2026-11-24 |
| [S87] | pq-evm-account | https://github.com/lvingsarcophagus/pq-evm-account | 2026 | 2026-11-24 |
| [S88] | Hidden-public-key upgrade (ethresear.ch) | https://ethresear.ch/t/upgrade-any-ethereum-wallet-to-post-quantum-security-in-one-transaction-using-zk-proofs-with-a-hidden-public-key/24754 | 2026-04-29 | 2026-11-13 |
| [S89] | EIP-7851 | https://eips.ethereum.org/EIPS/eip-7851 | 2024-12-27 | 2026-11-13 |
| [S90] | EIP-8130 Keystore Accounts | https://eips.ethereum.org/EIPS/eip-8130 | 2025-10-14 (Draft) | 2026-11-24 |
| [S91] | ERC-8443 Quantum Bridge Shield | https://ethereum-magicians.org/t/erc-8443-quantum-bridge-shield/29969 | 2026-10-14 | 2026-11-24 |
| [S92] | Quantova bridge guard repository | https://github.com/quantova-inc/Quantova-bridge-guard | undated | 2026-11-24 |
| [S93] | ethereum.org quantum resistance roadmap | https://ethereum.org/roadmap/future-proofing/quantum-resistance/ | 2026-10-23 | 2026-11-24 |
| [S94] | QRL post-quantum multisignature wallets | https://www.theqrl.org/blog/post-quantum-secure-multisignature-wallets/ | 2018-10-19 | 2026-11-24 |
| [S95] | QRL Bromine hard fork | https://www.theqrl.org/blog/the-qrl-bromine-hardfork-a-look-inside | 2020-04-07 | 2026-11-24 |
| [S96] | QRL roadmap (Zond) | https://www.theqrl.org/roadmap | 2026-10-21 | 2026-11-24 |
| [S97] | falcon-multisig 0.1.0 (docs.rs) | https://docs.rs/crate/falcon-multisig/0.1.0 | 2026 | 2026-11-24 |
| [S98] | Sui blog, making Sui quantum-ready | https://www.sui.io/blog/making-sui-quantum-ready | 2026-08-06 | 2026-11-24 |
| [S99] | Sui blog, post-quantum signature schemes | https://www.sui.io/blog/suis-post-quantum-signature-schemes | 2026-08-18 | 2026-11-24 |
| [S100] | Algorand post-quantum roadmap | https://algorand.co/blog/algorand-post-quantum-cryptography-roadmap | Aug 2026 | 2026-11-24 |
| [S101] | Algorand Falcon logic signatures | https://algorand.co/blog/technical-brief-quantum-resistant-transactions-on-algorand-with-falcon-signatures | 2025-11-03 (upd. 2026-06-01) | 2026-11-24 |
| [S102] | Aptos AIP-137 (SLH-DSA accounts) | https://gregnazario.github.io/AIPs/aips/137/ | undated | 2026-11-24 |
| [S103] | StarkWare, Starknet's quantum edge | https://starkware.co/blog/starknets-quantum-edge-starks-and-native-account-abstraction/ | 2026-07-20 | 2026-11-24 |
| [S104] | OpenZeppelin cairo-pq-verifiers | https://github.com/OpenZeppelin/cairo-pq-verifiers | undated | 2026-11-24 |
| [S105] | Sei SIP-5 | https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md | 2026-07-27 | 2026-11-20 |
| [S106] | Circle blog (Arc chain PQ plans) | https://www.circle.com/blog/the-quantum-gap-is-closing | 2026-08-31 | 2026-11-24 |
| [S107] | Quantumroot (Bitcoin Cash) | https://blog.bitjson.com/quantumroot/ | 2025-07-01 | 2026-11-13 |
| [S108] | KERI specification v1.1 | https://trustoverip.github.io/kswg-keri-specification/ | undated | 2026-11-13 |
| [S109] | Bitcoin post-quantum fallback proposal (bitcoindev) | https://groups.google.com/g/bitcoindev/c/8O857bRSVV8 | 2024-12-15 | 2026-11-13 |

---

## 8. Cost measurement method

For each operation, compare complete transactions on the same network and release build. The ordinary single-key EOA is the personal wallet baseline. The [cost comparison](comparison.md#cost-comparison) defines matched multisig operations, signer configurations, software P-256 measurements, and network fee components (Specification §4.1–§4.4, §11.5).

---

## 9. Roadmap and post-v0.1.0 work

For the scope of each release phase, see [what v0.1.0 delivers](milestones.md#what-v010-delivers). Before choosing a network or relying on a client feature, check [open items after v0.1.0](milestones.md#open-items-after-v010). The roadmap lists [candidate studies](milestones.md#candidate-items-under-study) separately.

### Repository, build, contributions, and licence

The public repository is [`github.com/bernalli/glaux`](https://github.com/bernalli/glaux) (first release tag `v0.1.0`, CI workflow `.github/workflows/ci.yml` with badge `ci`). Build and test commands are documented in `.github/workflows/ci.yml` and `CONTRIBUTING.md`; the build pins Foundry 1.7.1, `solc` 0.8.28 (account contracts), `solc` 0.8.21 (`P256SoftVerifier`), and Python 3.12. Contributions are welcome through issues and pull requests; pull requests are reviewed and merged by the repository owner.

glaux contract source files are licensed under the **MIT** licence (Specification §1.2). Vendored dependencies are `forge-std` (MIT or Apache-2.0, tests and scripts), `p256-verifier` (MIT, source of `P256SoftVerifier`), `account-abstraction` v0.7.0 (GPL-3.0 at package root; test-used files carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers; tests only), and `openzeppelin-contracts` v5.0.2 (MIT, tests only); contract sources import only other contract sources. Two test-only exceptions exist: the NIST ACVP test vectors (used to test `GlauxSlhVerifier`) and the Unlicense file in the `account-abstraction` dependency. See [`docs/licences.md`](licences.md) for the full licence inventory and patent notice.
