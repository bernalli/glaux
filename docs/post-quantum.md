# Post-quantum design

glaux is **post-quantum ready from day one** (quantum protection built in from birth): fingerprints of hash-based post-quantum keys (SLH-DSA-SHA2-128s, FIPS 205) enter the account address at creation, and the account holder can later move the account with MIGRA to post-quantum keys only, with no server and no change of address ([Specification §1.1](spec/spec-part-01.md#11-intent), [§5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.4](spec/spec-part-02.md#64-migra)). This does **not** make the account quantum-resistant before MIGRA: until MIGRA takes effect on a network, ordinary spending uses classical elliptic-curve signatures, and whoever breaks those signatures first can spend the account's funds and rotate its classical keys ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

> **Status.** glaux is an unaudited reference implementation. Release `v0.3.0` runs in the local test bench only (on the current tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false`, deployed for qualification testing on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia; this is not a canonical deployment, and no canonical salts or qualified networks exist yet). Do not hold real funds in it. The release includes the SLH-DSA verifier, reserve handling, atomic account creation with post-quantum fingerprints, MIGRA, built-in post-quantum spending, integrated release verification, and independent client fixtures. Formal proofs, including quantum random oracle model (QROM) analysis, remain open. See [milestones](milestones.md#open-items-after-v010) and [evidence](evidence.md). An external security audit and a public demonstration on several test networks are planned, seeking funding, with no dates.

```mermaid
flowchart LR
  A["Account creation"] --> B["Device replacement"]
  B --> C["Wallet client replacement"]
  C --> D["Access on a later eligible network"]
  D --> E["Optional per-network MIGRA"]
  F["Usable classical quorum and public history"] -.-> B
  F -.-> C
  F -.-> D
  G["Usable PQ quorum and timely delivery"] -.-> E
```

*Each phase preserves the account address while depending on its stated availability and delivery conditions (`E10` in [evidence](evidence.md)).*

## What "post-quantum ready from day one" means — and does not mean

Most smart accounts rely only on classical elliptic curves. Adding post-quantum keys later through a classical transaction would authorize the escape route with the very keys a quantum attacker could break. glaux avoids that bootstrap problem by committing to a dormant **post-quantum reserve** inside the account address from creation ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)).

**What the design provides:**

- **Fingerprints bound into the address from birth.** Up to four fingerprints of SLH-DSA-SHA2-128s (FIPS 205) public keys enter the configuration commitment that derives the account's deterministic CREATE2 address ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **No post-quantum verification during ordinary spending.** Everyday transactions verify classical curve keys only and never read the post-quantum reserve, so routine spending pays no post-quantum verification overhead ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **Separate governance for the reserve.** The account stores the full 256-bit post-quantum root separately from the classical commitment. Once two or more distinct fingerprints are installed, classical keys alone cannot replace or remove them ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).
- **User-decided migration at the same address.** Two post-quantum keys sign MIGRA once; anyone can deliver it to every network, disabling all classical paths there while keeping the account address and its balances intact ([Specification §6.4](spec/spec-part-02.md#64-migra)).

**What the design does not provide:**

- **Not quantum-resistant before MIGRA.** Until MIGRA lands on a given network, an attacker who breaks P-256 or secp256k1 can spend the balance and rotate classical keys on that network ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **No automatic alarm.** MIGRA is a network-by-network race. The contract reads no external signal and contains no automatic "quantum canary" ([Specification §1.2](spec/spec-part-01.md#12-requirements), [§6.4](spec/spec-part-02.md#64-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **No proven quantum resistance.** Formal post-quantum proofs—including quantum random oracle model (QROM) analysis—are deferred work on the [public roadmap](milestones.md) ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).
- **Hardware and keystore custody.** Post-quantum protection depends on where the user's clients hold SLH-DSA keys. On mobile platforms, an SLH-DSA-SHA2-128s secret key is 64 bytes (derived from a 48-byte seed) that a client can generate and seal inside hardware-backed OS keystores (such as Secure Enclave-gated Keychain items or Android StrongBox-gated Keystore) and end-to-end encrypted cloud keychains with no paper seed phrase, signing in software only for rare reserve operations (creation or addition proofs, reserve certificates, MIGRA, module changes, and fallback post-quantum spends). Standalone hardware wallets generally lack FIPS 205 firmware today, which is why the contract also permits `m = 0` or `m = 1` creation followed later by `INIT_RESERVE`. The contract cannot verify what hardware or keystore a user employs ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§9](spec/spec-part-03.md#9-device-compatibility)).

Other EVM post-quantum designs make a different trade-off: the Ethereum Foundation Kohaku `pq-account` prototype verifies one classical and one post-quantum signature on every operation, and the PQ1 smart wallet uses a single post-quantum signer per operation with no classical path ([References](#prior-art-and-references)). glaux keeps the post-quantum reserve dormant until MIGRA so ordinary spending stays on classical curves, while requiring two distinct post-quantum keys for post-quantum authority ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

The holder can establish a post-quantum reserve at creation and later authorize migration at the same address ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)–[§6.4](spec/spec-part-02.md#64-migra)). See the [primitive catalogue](primitives.md#summary).

## Fingerprints and the post-quantum reserve

### Signature scheme and fixed format

The reserve accepts a single finalized standard: **Pure SLH-DSA-SHA2-128s** (FIPS 205, stateless hash-based signatures) with an **empty context** over the exact **32-byte digest**, with no external prehash ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). The caller cannot select an alternative mode or context.

Each SLH-DSA-SHA2-128s public key is 32 bytes and each signature is 7,856 bytes ([Specification §3](spec/spec-part-01.md#3-assumptions), [§5.6](spec/spec-part-02.md#56-compact-calldata-format)). In the compact calldata grammar, one post-quantum signature entry (`PqSig`) carries a 1-byte position index, the 32-byte public key, and the 7,856-byte signature (7,889 bytes total). A pair of post-quantum signatures (`PqPair`) is 15,778 bytes ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)).

The SLH-DSA verifier is a stateless contract with no storage and no administrator; it hashes only through the EVM SHA-256 precompile ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

**Excluded from the reserve:**

- SLH-DSA-SHA2-128-24 (draft NIST SP 800-230, no NIST ACVP test vectors) ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- ML-DSA fingerprints (on-chain verification exceeds the per-transaction gas limit) ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- Draft-EIP signature schemes and any automatic quantum canary ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### Reserve positions, root, and epoch

Each **fingerprint** is the 32-byte `keccak256` hash of an SLH-DSA public key; zero marks an empty position ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Every reserve has **four positions**, independent of whether the account holds three or four classical key slots ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Removing the fourth classical key never touches a fingerprint in position 3 ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). All non-zero fingerprints in a reserve must be distinct ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

The four positions and a 32-bit **post-quantum epoch** form the **post-quantum root**:

- When all four positions are zero, the post-quantum root is `0` and the epoch must be `0` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- Otherwise, the epoch must be at least `1` and the root is `keccak256(0x12 || pqEpoch || keyId[0] || keyId[1] || keyId[2] || keyId[3])` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

At creation, the epoch is `0` if no fingerprints are registered and `1` if one to four fingerprints are registered ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Every reserve change increments the epoch by `1` after checking that `pqEpoch < 2^32 − 1` ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Because the epoch is part of the root preimage, a post-quantum root never repeats, so an old certificate cannot be replayed even if the reserve returns to a previous set of fingerprints ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

The post-quantum root hashes together with a 32-byte salt (`0` at creation) into an opaque 32-byte field inside the configuration commitment ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). At creation, the account verifies the full 256-bit creation commitment against its CREATE2 address, checks every classical creation proof and every post-quantum creation proof (`GlauxBirthPq`, binding the account, the full creation commitment, the position index, and the fingerprint), and stores the **full 256-bit post-quantum root** in a dedicated storage slot ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.7](spec/spec-part-02.md#57-signature-domains), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

Keeping the full 256-bit root outside the 32-byte state word closes a specific attack. After creation, the state word retains only the top 192 bits of the classical configuration commitment ([Specification §5.4](spec/spec-part-02.md#54-state-word)). Every operation that reads or updates the reserve compares the full 256-bit stored root, so an attacker who controls classical keys and finds a 192-bit commitment collision still cannot substitute a different reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

### How many fingerprints and why

Post-quantum authority requires **two distinct fingerprints** whose keys sign together ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Accounts with zero or one fingerprint are valid so users can adopt hardware wallets that do not support SLH-DSA today, with reduced protection declared upfront ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§9](spec/spec-part-03.md#9-device-compatibility)).

| Non-zero fingerprints | Post-quantum authority | Tolerance to key loss | Classical keys can alter reserve? |
|---|---|---|---|
| 0 | None | Not applicable | Can add fingerprints into empty positions only |
| 1 | None | None | Can add fingerprints into empty positions only; existing fingerprint cannot be removed or moved |
| 2 | Yes (2-of-2) | None: losing one key permanently loses the post-quantum threshold | No |
| 3 | Yes (2-of-3) | Survives the loss of one post-quantum key | No |
| 4 | Yes (2-of-4) | Survives the loss of two post-quantum keys | No |

Clients should register a fingerprint on every device that can hold an SLH-DSA key, and register three or four fingerprints whenever possible so one lost device does not disable migration ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

**Why a two-stage design (`SLH-DSA` reserve → `MIGRA` → post-quantum module).** Current EVM chains provide no native lattice-signature precompile (such as ML-DSA / FIPS 204), and verifying lattice signatures purely in EVM bytecode is expensive and subject to changing EIPs. By anchoring a dormant hash-based `SLH-DSA-SHA2-128s` reserve that depends only on the permanent `SHA-256` precompile (`0x02`), glaux locks in a standardized, stateless fallback at zero everyday spending cost and leaves everyday post-quantum spending open to a code-hash-pinned module installed via `MIGRA` or `pqSetModule` once EVM precompiles and hardware signers mature ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)).

**Recommended SDK policy: `m >= 2` fingerprints at creation.** A client SDK should default to registering at least two fingerprints at creation (`m >= 2`), and `m >= 3` where mobile hardware-backed keystores and separate backup devices are available. The reserve is then ready for post-quantum authority from the first block without a paper seed phrase: MIGRA can be signed at any time, and the reserve is outside the reach of classical keys from creation. `m >= 3` adds tolerance for the loss of one post-quantum key. The contract still accepts `m = 0` and `m = 1` for low-cost or staged onboarding when standalone hardware signers cannot yet hold SLH-DSA keys. Those accounts have no post-quantum authority, and two classical keys can later fill empty positions through `INIT_RESERVE` (see [Conservative additions](#conservative-additions-zero-or-one-fingerprint)). The SDK should show that reduced protection explicitly. This is a client policy, not an on-chain rule ([client guidance](client-guidance.md#collecting-keys-reserve-fingerprints-and-proofs)).

The threshold only helps if signers are diverse. Two keys reachable from one unlocked device, one sync account, or one backup medium form a single compromise domain, whatever their count on chain. As minimum guidance, a 2-of-3 setup (classical slots or reserve) needs three separate devices or media with no two sharing an unlock or sync path, and a 2-of-4 setup should keep an independent pair (`C+D`) on devices and accounts separate from the everyday pair (`A+B`). Reserve keys kept in software or on paper should sit in isolated or offline storage separate from the classical signing devices. The contract cannot observe or enforce any of this ([Threat model](threat-model.md#permanent-architectural-and-operational-boundaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)–[§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

**Dormant reserve custody before consumer FIPS 205 hardware.** Until mainstream hardware wallets sign Pure `SLH-DSA-SHA2-128s` natively, holders who register `m >= 2` reserve fingerprints should treat each reserve key as cold, single-purpose custody material: generate each key offline with independent entropy, verify its `GlauxBirthPq` possession proof locally, seal each secret on separate offline media disjoint from the classical devices and cloud backups, and keep every reserve key unused online until a certificate (`pqCert`) or `MIGRA` is genuinely needed. When consumer FIPS 205 hardware becomes available, two existing reserve keys can rotate the reserve onto hardware-held fingerprints in a single `pqCert` without changing the account address or exposing classical keys to reserve governance ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

### Creation with fingerprints uses the native path only

Creating an account with one or more fingerprints requires a native transaction through the entry contract inside the account's first outgoing operation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.2](spec/spec-part-03.md#72-erc-4337-spending)). It is not admissible in the canonical ERC-4337 public mempool: ERC-7562 limits user operations to 8,192 bytes (`MAX_USEROP_SIZE`) and 500,000 verification gas (`MAX_VERIFICATION_GAS`), which SLH-DSA creation proofs exceed (a pair of signatures alone is 15,778 bytes, and even a single SLH-DSA verification exceeds the verification gas cap) ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.2](spec/spec-part-03.md#72-erc-4337-spending); [References](#prior-art-and-references)).

## Certificates and conservative additions

Every fingerprint installed in any reserve has produced a valid Pure SLH-DSA-SHA2-128s signature verified on chain—either at creation, in a conservative addition, or in a post-quantum certificate ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

### Post-quantum certificates (two or more fingerprints)

Once an account holds two or more fingerprints, only a **post-quantum certificate** signed by **two distinct current post-quantum keys** can change the reserve ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). There is no classical override, delay, or veto path ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

A certificate specifies a new four-position fingerprint vector and increments the post-quantum epoch by `1` ([Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). The contract enforces four rules:

1. The resulting vector must contain at least **two distinct non-zero fingerprints**. A certificate cannot turn post-quantum authority off ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).
2. Two distinct current post-quantum keys (ordered by ascending position index) must sign the `GlauxPqCert` digest binding the account address, the old post-quantum root, and the new post-quantum root ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).
3. Every **new** fingerprint (non-zero and absent from all four positions of the current vector) must attach its own SLH-DSA possession proof (`GlauxPqCertKey`) binding the account, old root, new root, target index, and fingerprint. A fingerprint that only moves to another position needs no new proof, and an incoming key cannot count as one of the two current signers for its own entry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).
4. The certificate digest carries **no `chainId` and no expiry**. A user can sign it once, store it outside the signing device, and deliver it later on each network—typically carried immediately ahead of MIGRA ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)). Multiple certificates form a chain applied in strict root order, up to four certificates per transaction in the compact grammar ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Because the signed certificate binds only the account and the old and new roots, the transport opening is not part of the signed authorization. Before MIGRA, a standalone certificate updates both the stored root and the classical commitment, so a client rebuilds the current `HashOpening` from on-chain state without re-signing; conversely, a pending classical key change delivered after a certificate updates its transport opening without re-signing ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)). Certificates carried at the head of MIGRA, or delivered after MIGRA, use a `PqOpening` (epoch and four fingerprints only) and never touch the classical commitment ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Once the reserve has at least two fingerprints, changing it requires authorization from two current reserve keys ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)–[§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

### Conservative additions (zero or one fingerprint)

While an account holds zero or one fingerprint, two current classical keys can add fingerprints into empty reserve positions through a conservative reserve addition (`INIT_RESERVE`: transitions `0→1`, `0→2/3/4`, or `1→2/3/4`) ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

Strict constraints prevent weakening an existing fingerprint:

- Every existing non-zero fingerprint must stay in its exact position. Nothing can be removed, replaced, or moved ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- At least one empty position must be filled, and all resulting non-zero fingerprints must be distinct ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- Two current classical keys authorize the configuration change, and every newly added fingerprint signs an SLH-DSA possession proof (`GlauxPqReserveKey`) binding the account, configuration digest, old root, new root, position index, and fingerprint ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- Both the classical change counter and the post-quantum epoch increment by `1`, and the account emits both `PqChanged` and `KeyChanged` ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- Once the reserve reaches two or more fingerprints, conservative additions close permanently—even if a post-quantum key is later lost ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.5](spec/spec-part-03.md#75-device-replacement)). Reaching two fingerprints does not switch the account to post-quantum mode; MIGRA remains a separate step ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Replacing a device that holds the only fingerprint

When an account has only one fingerprint `K` and the user replaces that device, three outcomes are possible and clients must handle them carefully ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)):

1. **`K` remains available.** Adding `K'` produces `[K, K']` (two fingerprints), granting post-quantum authority. Later removing `K` requires a certificate signed by both `K` and `K'` installing at least two surviving fingerprints, so a third post-quantum key must be ready before `K` is retired.
2. **`K` is lost or wiped after `[K, K']` is installed.** No two post-quantum keys can sign: certificates and MIGRA become permanently impossible, and conservative additions are closed. The account remains spendable with classical keys, and regaining post-quantum protection requires opening a new account.
3. **`K` is already lost or about to be retired while only one fingerprint is registered.** Adding a single new fingerprint traps the account in outcome 2. While the count is still one, the exit is a single conservative addition (`1→3` or `1→4`) that adds at least two available new fingerprints at once; a certificate signed by the new pair can then remove `K`.

The contract cannot tell whether `K` is still accessible. Clients must warn before any single-fingerprint addition from one fingerprint and before retiring `K` prior to a replacement certificate ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

## MIGRA: who, when, and what changes

**MIGRA** moves an account copy on a network to post-quantum authorization only ([Specification §6.4](spec/spec-part-02.md#64-migra)).

- **Who triggers it.** Only the user, with two distinct post-quantum keys from the current reserve, from any client that implements the specification. No server, administrator, or third party participates ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- **When it happens.** Whenever the user decides. The contract never triggers MIGRA automatically and reads no external signal. Clients must offer MIGRA at any time and state the pre-MIGRA curve-break risk ([Specification §6.4](spec/spec-part-02.md#64-migra)).

### Execution and guarantees

A MIGRA transaction optionally applies `0` to `4` pending post-quantum certificates at its head (updating the reserve root in order), then checks two SLH-DSA signatures over the `GlauxMigra` digest binding the account address, the resulting current post-quantum root, an optional initial post-quantum module address, and its expected code hash ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§5.7](spec/spec-part-02.md#57-signature-domains), [§6.4](spec/spec-part-02.md#64-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

If the module address is zero, the expected code hash must be zero. If the module address is non-zero, the expected code hash must be non-zero and distinct from the empty-code hash (`keccak256("")`), though the module does not need to be deployed on that network yet ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

When MIGRA succeeds on a network, the account commits these changes atomically ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§6.4](spec/spec-part-02.md#64-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)):

- Sets the irreversible `MODE_PQ` bit in the state word and writes any updated post-quantum root from head certificates.
- Records the optional module address and code hash (with module epoch `1` if a module is set, `0` otherwise) and emits `Migrated`.
- **Keeps the same address**, leaving funds, positions, and approvals where they are.
- **Refuses every classical-signature operation on that network** from then on: classical spends, combined key changes and spends, and classical configuration changes revert with `BadState()`, and the public decoder `decodeValidation` stays closed. ERC-4337 (`validateUserOp`, `execute4337WithCallGas`) and ERC-1271 (`isValidSignature`) no longer verify classical signatures: they reach only an admissible post-quantum module (see [Optional post-quantum module](#optional-post-quantum-module)) and otherwise return `1`, revert with `NoModule()`, and return `0xffffffff` respectively ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.2](spec/spec-part-03.md#72-erc-4337-spending), [§7.3](spec/spec-part-03.md#73-message-signatures)).

Three structural properties make MIGRA usable under stress:

- **Independent of classical precompiles.** MIGRA calls neither `ecrecover` nor the P-256 precompile (`0x100`). It continues to work even after a network upgrade disables or removes classical signature verification ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- **Not blocked by classical key rotation.** MIGRA and its head certificates open only the 256-bit post-quantum root (`PqOpening`), never the classical commitment. An attacker who compromises classical keys and rotates them before MIGRA lands cannot invalidate MIGRA ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)). On a lagging network still below two fingerprints, authorized conservative additions reaching the quorum must be delivered first in order before MIGRA applies there ([Specification §6.4](spec/spec-part-02.md#64-migra), [§7.5](spec/spec-part-03.md#75-device-replacement)).
- **Deliverable everywhere by anyone.** The MIGRA digest has no `chainId` and no expiry. Anyone holding the signed message can deliver it to every network, including networks where the user holds no gas ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.4](spec/spec-part-02.md#64-migra)).

Once MIGRA takes effect on a network, classical keys permanently lose spending authority there ([Specification §6.4](spec/spec-part-02.md#64-migra)).

### Creating and migrating in one transaction

`GlauxEntry` deploys and initializes the clone and then forwards any first operation in the same transaction, reverting everything if either step fails ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). That first operation can be `SEL_MIGRA`. An account whose reserve holds two or more fingerprints can therefore be created and moved to `MODE_PQ` atomically (`birth + SEL_MIGRA`) in one native transaction, so that copy never sits initialized in classical mode between the two steps.

This is the supported pattern for deployments that require `MODE_PQ` from creation with zero classical-mode window on the copy the holder creates. The calldata to `GlauxEntry` is:

```text
c(32) ‖ birthLen(2) ‖ BirthSegment(birthLen) ‖ SEL_MIGRA calldata
```

where the `SEL_MIGRA` calldata is the complete MIGRA operation (selector, zero to four leading certificates, and the signed MIGRA tail), sent with zero value. The core adds no special "born in `MODE_PQ`" path: `initialize` runs exactly as for any other account, and the ordinary MIGRA operation sets `MODE_PQ` inside the same transaction. The recommended `m >= 2` policy above makes this pattern available from creation. The `GlauxMigra` digest binds the creation root, which is known before creation, so the two reserve keys can sign it in advance; clients must still not pre-sign MIGRA with a non-zero module ([Specification §6.4](spec/spec-part-02.md#64-migra), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). This is optional: the combined transaction carries the SLH-DSA creation proofs and the MIGRA pair and must fit the per-transaction gas cap, and it has not been measured as a single release transaction ([Specification §4.1](spec/spec-part-01.md#41-measurement-method), [§6.6](spec/spec-part-02.md#66-post-quantum-cost-references)). It does not remove the race on networks where anyone holding the published creation data can create the copy first with classical signatures.

## After MIGRA: built-in spend, optional module, and future schemes

### Built-in post-quantum spend

After MIGRA, the account always provides a **built-in post-quantum spend** (`SEL_PQ_SPEND`) authorized by two distinct SLH-DSA keys from the current reserve ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

Its digest (`GlauxPqSpend`) binds the account address, the current post-quantum root, `chainId`, the shared 40-bit spend nonce (checked against `2^40 − 1`), a mandatory non-zero `validUntil` expiry, and the batch of calls ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§5.7](spec/spec-part-02.md#57-signature-domains), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). Calls execute as plain `CALL`s with per-call minimum gas enforcement under the reentrancy lock, identical to classical spending ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

This built-in path lives in the account implementation (delegating only pure signature verification to the immutable verification contract) and serves as the permanent fallback whenever no post-quantum module is installed or a module is unavailable or broken on a network—as long as the state word and post-quantum root stay intact ([Specification §4.1](spec/spec-part-01.md#41-measurement-method), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Optional post-quantum module

Because two SLH-DSA signatures per transaction are heavy, MIGRA or a subsequent module-change operation (`SEL_PQ_MODULE`) can install, replace, or remove an optional **post-quantum module** ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

Changing the module requires two current post-quantum signatures over a chain-agnostic digest (`GlauxPqModule`) binding the account address, the current post-quantum root, the next 32-bit `moduleEpoch` (checked against `2^32 − 1`, never reset on removal), the module address, and its expected code hash ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

For non-empty calldata with an unknown selector and zero ETH value, while `MODE_PQ` is set and the spend lock is clear, the account forwards the call via `DELEGATECALL` to the installed module **only if** the module address is non-zero, code exists at that address (`code.length > 0`), its live `EXTCODEHASH` matches the stored expected code hash, and the first three bytes of its code are not `0xef0100` ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](spec/spec-part-02.md#65-spending-after-migra)); otherwise it reverts with `NoModule()`. Unknown-selector calls carrying positive ETH value intentionally return immediately before reading state or forwarding so a buggy or reverting module can never block incoming ETH deposits ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)), while outbound ETH transfers execute from the account's own balance inside zero-value module calls or `execute4337WithCallGas`. Verifying code presence and code hash on every call prevents execution on networks where the module has not been deployed and stops metamorphic-code substitution ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

The last condition excludes EIP-7702 delegation designators. On a delegated EOA, `EXTCODEHASH` covers only the 23-byte designator `0xef0100 || delegateAddress`, while a `DELEGATECALL` to it runs the code of the delegated address, so a matching hash would pin the designator rather than the executed code. `GlauxAccount._forwardIfAdmissible` copies the first three code bytes with `extcodecopy` (zero-padded for shorter code) and refuses to forward when they equal `0xef0100`, even if the code hash matches. A mutable EOA delegation target therefore cannot stand in for an immutable code-pinned module ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). `MIGRA` and `pqSetModule` do not test the module's code at registration, so clients should still refuse to authorize a designator. On return, the core checks that protected control bits in the state word (such as the lock, initialization, upgrade, and reserved bits, or clearing `MODE_PQ`) did not change unexpectedly and reverts with `BadState()` if they did ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

Unknown-selector forwarding is not the only route to the module. While the code-update channel is off (`UPGRADED` clear), the ERC-4337 and ERC-1271 entry points reach the same module under the same code-presence, code-hash, delegation-designator, and state-bit checks, each with its own state guard ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.2](spec/spec-part-03.md#72-erc-4337-spending), [§7.3](spec/spec-part-03.md#73-message-signatures)):

- **ERC-4337 execution** (`execute4337WithCallGas`) delegates only when EntryPoint calls an initialized (`ANCHORED`) account with the spend lock clear. Any other caller or state reverts with `BadState()` first, and a missing or non-matching module reverts with `NoModule()`.
- **ERC-4337 validation** (`validateUserOp`) delegates only when EntryPoint calls an initialized account with the spend lock clear. In every other case, including when no admissible module is installed, it returns `1` with no prefund.
- **ERC-1271** (`isValidSignature`) delegates whenever the account is initialized, including callbacks made during a spend while the lock is set, where the lock must come back unchanged. Otherwise it returns `0xffffffff`.

Summary of selective forwarding under `MODE_PQ` (code-update channel off), always subject to the four-condition admissibility test ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)):

| Entry point | Forwards to the pinned module when | Otherwise |
|---|---|---|
| Unknown selector, non-empty calldata, zero value | `ANCHORED` set and `LOCK` clear | `NoModule()` |
| `execute4337WithCallGas` | caller is EntryPoint, `ANCHORED` set, `LOCK` clear | `BadState()` on a failed guard, `NoModule()` on an inadmissible module |
| `validateUserOp` | caller is EntryPoint, `ANCHORED` set, `LOCK` clear | `1` with zero prefund |
| `isValidSignature` | `ANCHORED` set, whether `LOCK` is set or clear | `0xffffffff` |
| `SEL_PQ_SPEND`, `SEL_PQ_CERT`, `SEL_PQ_MODULE`, `SEL_MIGRA`, `SEL_PUBLISH`, `decodeValidation` | never; served or refused by the immutable core | — |

The built-in post-quantum operations (`SEL_PQ_SPEND`, `SEL_PQ_CERT`, `SEL_PQ_MODULE`, and `SEL_PUBLISH`) stay with the immutable core, and `decodeValidation` stays closed with `BadState()`. Replacing or removing the module with `SEL_PQ_MODULE` therefore also replaces or removes ERC-4337 and ERC-1271 service on that network. A module serving these interfaces must not write state during ERC-1271 checks, must enforce the EntryPoint caller, and must not execute an ERC-4337 batch that only classical validation authorized ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement), [§8.1](spec/spec-part-03.md#81-upgrade-requirements)).

A post-quantum module executes via `DELEGATECALL` with **full power over the account's storage** ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Only two post-quantum keys can install one; users and clients must restrict modules to audited, qualified code.

### Post-MIGRA certificates and state recovery

Post-quantum certificates continue to work after MIGRA to rotate reserve keys, using `PqOpening` and updating only the post-quantum root slot ([Specification §5.5](spec/spec-part-02.md#55-write-invariants), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). Different network copies of the same account can sit in different modes (some already switched to `MODE_PQ`, others still classical until `MIGRA` arrives there). Until an audited everyday post-quantum module exists, the built-in SLH-DSA spend (`pqSpend`) acts as an emergency escape hatch rather than a cheap daily payment path.

Once a certificate is applied inside MIGRA or in post-quantum mode, the classical configuration commitment is no longer maintained and `publishConfig` reverts with `BadConfig` ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§7.9](spec/spec-part-03.md#79-recovery)). To recover the current post-quantum reserve from the chain without a project server, a client reads `pqRoot()` at a fixed block, replays the account's initial `Configured` event and every `PqChanged` event up to that block in chain order, recomputes the root, and verifies that it matches `pqRoot()` ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

Discovery by classical key through `Discover` logs does not locate an account in `MODE_PQ`. A client must reject every `Discover` candidate whose state word has `MODE_PQ` set, because module code running in the clone's frame could have forged those logs ([Specification §7.9](spec/spec-part-03.md#79-recovery)). A holder therefore keeps the account address or `BirthSegment` to find a migrated copy ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)).

### Future everyday schemes (planned, not implemented)

The post-quantum module interface is designed so an account can adopt the cheapest everyday post-quantum signature scheme of the time—for example, an ML-DSA (FIPS 204) verifier backed by a future EVM precompile—without changing its address ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

**Status:** planned, not implemented ([Milestones](milestones.md)). Today only SLH-DSA-SHA2-128s is accepted in the reserve, and no post-MIGRA everyday module is qualified or shipped. While the module path leaves room for future post-quantum schemes, the specification defines no path to add a new classical key type to an existing account ([Keys and signatures](keys-and-signatures.md)).

### Code-update channel (specified, off in `v0.3.0`)

The specification defines a separate code-update channel to replace the account's spending code without changing its address; that channel is **off in `v0.3.0`** and remains on the [public roadmap](milestones.md) ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§8](spec/spec-part-03.md#8-code-upgrades)). Where enabled, an account with two or more fingerprints requires two post-quantum signatures to authorize an update, so classical keys cannot bypass the reserve through a code update ([Specification §8](spec/spec-part-03.md#8-code-upgrades), [§8.1](spec/spec-part-03.md#81-upgrade-requirements)).

## Costs

Comparable-operation gas measurements are pending publication; see the [cost comparison](comparison.md#cost-comparison) for the measurement method and current status.

Ordinary classical spending performs no post-quantum verification and carries only one fixed 32-byte commitment field for the reserve, so everyday fees do not grow with the number of registered fingerprints ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)). Operations that verify SLH-DSA signatures—creation with fingerprints, conservative reserve additions, certificates, MIGRA, built-in post-quantum spends, and module changes—are substantially heavier than classical operations because of SLH-DSA signature length and SHA-256 verification work ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.6](spec/spec-part-02.md#66-post-quantum-cost-references)).

Report post-quantum operations separately from classical payments ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)–[§4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§6.6](spec/spec-part-02.md#66-post-quantum-cost-references)). See the [measurement method](comparison.md#measurement-method).

## Declared risks, operational limits, and deferred proofs

See [Threat model](threat-model.md) and [Client guidance](client-guidance.md) for the full account security model and wallet safeguards. The post-quantum design carries these declared limits:

- **Pre-MIGRA curve break and race condition.** Whoever breaks classical signatures before MIGRA lands on a network can spend funds and rotate classical keys there. There is no automatic alarm. A standalone certificate sent before MIGRA opens the classical commitment and can be delayed by classical key rotations (up to the 65,535-change counter limit per copy), though the client can rebuild its transport without re-signing or submit MIGRA with pending certificates at its head, which bypasses the classical commitment ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Hardware coverage and reduced-protection accounts.** Most hardware wallets cannot hold SLH-DSA keys today. With zero or one fingerprint, two compromised classical keys can add their own fingerprints and gain or block post-quantum authority. With exactly two fingerprints, losing one post-quantum key permanently loses the post-quantum threshold. Replacing a single-fingerprint device by adding only one new fingerprint traps the reserve if the old key is lost ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§7.5](spec/spec-part-03.md#75-device-replacement), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Off-chain artifacts and equivocation.** An undelivered certificate exists only off chain; losing it after erasing the old signer can permanently lose a live fingerprint, and the old device's fingerprint stays valid on every network until the certificate arrives there ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Signing two conflicting certificates from the same root, two MIGRA messages from the same root, or two module changes for the same `(root, moduleEpoch)` forks copies across networks; clients must journal before signing and never pre-sign MIGRA with a non-zero module ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). Post-MIGRA recovery also requires available on-chain event history (`Configured` and `PqChanged`); pruned RPC endpoints can block recovery until history is fetched elsewhere ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Post-quantum module storage power.** A post-quantum module runs via `DELEGATECALL` with full access to account storage. The admissibility test pins its exact code and refuses EIP-7702 delegation designators, but cannot judge whether pinned code is correct. Core return checks protect critical control bits in the state word, but a faulty or malicious module can still corrupt the spend nonce or overwrite the post-quantum root slot, disabling the built-in fallback ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](spec/spec-part-02.md#65-spending-after-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **In-flight post-quantum spend invalidation.** Delivering a reserve certificate while a built-in post-quantum spend is in flight changes the root and causes that unmodified spend to revert with `BadConfig` on its `PqOpening` root check (or `BadAuth` if its opening is rewritten to the new root without re-signing). This is a disruption rather than a theft, though re-signing consumes part of the key's signing budget ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Commitment bit-widths.** Before an account copy is deployed on a network, the address binds its initial configuration at 160 bits (CREATE2 width). After creation, classical openings are checked at 192 bits while the post-quantum root is always checked at 256 bits ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.4](spec/spec-part-02.md#54-state-word), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Unenforceable signer properties.** The specification directs clients to use hedged SLH-DSA signing (a fresh 16-byte `opt_rand` per invocation per FIPS 205 from a qualified entropy source) and to track every signature across all installations within the key's signing budget. On chain, the contract accepts valid deterministic signatures too and cannot verify signer randomness, entropy, counters, or future key availability ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Deferred formal proofs.** Formal post-quantum proofs—quantum random oracle model (QROM) analysis for SLH-DSA (and future ML-DSA), the SLH-DSA security bound for the declared signing workload, and formal qualification of the creation, reserve-addition, and certificate proof domains—are deferred work on the [public roadmap](milestones.md) ([Specification §3](spec/spec-part-01.md#3-assumptions), [§5.7](spec/spec-part-02.md#57-signature-domains), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)).

## Prior art and references

### Public sources cited

| Reference | Scope in this document | URL | Accessed |
|---|---|---|---|
| ERC-7562 | Validation scope rules (`MAX_USEROP_SIZE`, `MAX_VERIFICATION_GAS`) | https://eips.ethereum.org/EIPS/eip-7562 | 2026-11-24 |
| Ethereum Foundation Kohaku `pq-account` | Contrast: hybrid classical plus post-quantum signature per operation | https://github.com/ethereum/kohaku/tree/master/packages/pq-account | 2026-11-24 |
| Freedom Factory PQ1 smart-wallet contracts | Contrast: post-quantum-only single-signer ERC-4337 wallet | https://github.com/EthereumPhone/PQ1/tree/master/contracts/smart-wallet | 2026-11-24 |
| PQbeat tracker | Safe rated Stage 0 (no post-quantum support) | https://raw.githubusercontent.com/ZKNoxHQ/PQbeat/main/readme.md | 2026-11-24 |

For the design history and patent notice, see the [prior-art review](primitives.md#prior-art-method-positioning-and-patents).

### Related documentation

- [Overview](overview.md)
- [Primitives](primitives.md)
- [Keys and signatures](keys-and-signatures.md)
- [Multi-chain behaviour](multichain.md)
- [Threat model](threat-model.md)
- [Client guidance](client-guidance.md)
- [Comparison](comparison.md)
- [Milestones](milestones.md)
- [Glossary](glossary.md)
- [Specification](spec/README.md)
