# Keys and signatures

A glaux account is controlled by three or four equal classical keys in any mix of four specified key types, with a fixed threshold of two distinct keys, no roles, no waiting periods, and no seed phrase ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §5.2](spec/spec-part-02.md#52-key-types)). Alongside the classical key slots, an account can commit up to four post-quantum SLH-DSA-SHA2-128s fingerprints into its address at creation ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

> **Status.** glaux is an unaudited reference implementation. Release `v0.6.0` is an unbroadcast candidate for the local test bench only. The computed manifest in `deploy/glaux-k1-testnet-candidate.json` and the pins in `codehash.lock` are marked `canonical: false`. There are no chain deployment records (`chains: {}`). The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds. No network is qualified yet. Broad compatibility with specific hardware devices and wallets has not been verified yet; see [Milestones](milestones.md).

## Key types and device classes

Each classical slot can hold any of the four supported key types ([Specification §5.2](spec/spec-part-02.md#52-key-types), [§5.6](spec/spec-part-02.md#56-compact-calldata-format)). See the [primitive catalogue](primitives.md#summary) for the design and its precedents.

| `kind` | Name | Key material (`key`) | Signature wire format | Designed device class |
|---:|---|---|---|---|
| `1` | `P256_RAW` | `x ‖ y` (64 bytes) | `r ‖ s` (64 bytes) | Device secure elements and hardware signers that sign raw P-256 digests |
| `2` | `P256_WEBAUTHN` | `x ‖ y` (64 bytes) | `adLen(1) ‖ authenticatorData ‖ cfLen(2) ‖ clientDataFields ‖ r(32) ‖ s(32)` | Passkeys (in a device or password manager) and FIDO2 security keys (such as YubiKey) |
| `3` | `SECP256K1_RAW` | 20-byte address (non-zero) | `r ‖ vs` (64 bytes, EIP-2098 compact) | Software keys managed by a client (or raw secp256k1 signers) |
| `4` | `SECP256K1_EIP712` | 20-byte address (non-zero) | `r ‖ vs` (64 bytes, EIP-2098 compact) | Software and hardware wallets that sign EIP-712 typed data |

Any combination of the four types is allowed across three or four slots from creation, including all slots of the same type ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§9](spec/spec-part-03.md#9-device-compatibility)). A user can mix a phone secure element, a client-managed key, and a passkey; two hardware wallets and a passkey; three hardware wallets; or three FIDO2 security keys. Adding an optional fourth key after creation follows the same type rules ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

**Compatibility caveat.** The device classes above reflect what the four key types are designed to cover. Compatibility of specific products — including YubiKey, password-manager passkeys, and specific software or hardware wallets — has not been verified yet ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §9](spec/spec-part-03.md#9-device-compatibility)). In particular, real authenticators have not yet been tested against the WebAuthn `clientDataJSON` prefix rule, and real wallets have not yet been tested against an EIP-712 domain without `chainId`.

### Distinct key materials and slot hashes

Each classical key slot is committed inside the configuration commitment through its typed slot hash ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

```text
slotHash(kind, key) = keccak256(uint8(kind) ‖ key)   // 65-byte preimage for P-256, 21-byte for secp256k1
```

The commitment tags `0x10`, `0x11`, and `0x12` lie outside the `kind` range `1..4`, so preimages of different kinds cannot collide structurally ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

One key cannot fill two slots or vote twice, even under sibling key types on the same elliptic curve (`P256_RAW` and `P256_WEBAUTHN` share a 64-byte point `x ‖ y`; `SECP256K1_RAW` and `SECP256K1_EIP712` share a 20-byte address) ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)):

- At creation, the account compares every pair of slot key materials across sibling types and reverts with `Duplicate` if any match ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- On `REPLACE` or `ADD`, the account hashes the candidate key under both its declared `kind` and its sibling `kind` (`1 ↔ 2`, `3 ↔ 4`) and checks both against every other slot, reverting with `Duplicate` on a match ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- During authentication, if the two revealed voters carry the same key material, the account reverts with `BadAuth` before calling any signature verifier ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

### Slot hashes as discovery topics (`Discover`)

The account also publishes each classical slot hash it installs as an indexed log topic, so a holder of one classical key can find the account without knowing its address ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§7.10](spec/spec-part-03.md#710-errors-and-events)):

```solidity
event Discover(bytes32 indexed slotHash); // LOG2(0, 0, DISCOVER_TOPIC, slotHash); zero data bytes
// DISCOVER_TOPIC = keccak256("Discover(bytes32)")
```

| Path | `Discover` logs | Position | Added gas (before stack operations) |
|---|---|---|---:|
| Creation (`initialize`, directly, through `GlauxEntry`, or in the ERC-4337 creation self-call) | exactly `n`, one per slot in ascending order | immediately after `Configured` | `+3,375` at `n = 3`, `+4,500` at `n = 4` |
| `REPLACE` or `ADD` block | exactly `1`, for the incoming key (`subject`) | immediately after that block's `KeyChanged` | `+1,125` |
| `REMOVE`, `INIT_RESERVE`, `publishConfig`, classical spends, ERC-4337, ERC-1271, and every post-quantum path | `0` | — | `0` |

Figures come from [Specification §4.6](spec/spec-part-01.md#46-derived-design-deltas) (`1,125` gas per zero-data `LOG2`). `Discover` authorizes nothing, enters no digest or commitment, and is never read on chain. Post-quantum fingerprints are never indexed.

A client computes `slotHash(kind, key)` for every kind the key may occupy (both sibling kinds `1 ↔ 2` or `3 ↔ 4`) and queries `eth_getLogs` with `topics = [DISCOVER_TOPIC, slotHash]` and no address filter, which avoids a full-chain `Configured` `topic0` scan. Any contract can emit the same log, and a post-MIGRA module running by `DELEGATECALL` in a genuine clone's frame can emit it from the account address. Each emitter is therefore an untrusted candidate until, at one fixed block `B`, all three checks pass ([Specification §7.9](spec/spec-part-03.md#79-recovery)):

1. `eth_getCode(acct, B)` equals the exact 52-byte glaux clone runtime of the canonical `GlauxAccount` address `I`.
2. The state word (`STATE_SLOT`) at `B` has `ANCHORED` set and `MODE_PQ` clear. Classical slots authorize nothing under `MODE_PQ`, and rejecting `MODE_PQ` excludes accounts where module code could have forged `Discover` or `Configured` logs.
3. The configuration rebuilt from the candidate's own `Configured`, `KeyChanged`, and `PqChanged` events up to `B` matches the state word and `pqRoot()` at `B`, and the queried `slotHash` occupies an active slot in `h[0..n-1]`. A `Discover` log of a replaced or removed key stays in history and fails this check.

See [client guidance](client-guidance.md#rebuilding-configuration-and-post-quantum-state-from-the-chain) for the full procedure.

### Post-quantum reserve keys

Independently of the classical key slots, an account can commit up to four fingerprints in its post-quantum reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Each fingerprint is `keyId = keccak256(pk)`, where `pk` is a 32-byte SLH-DSA-SHA2-128s public key (FIPS 205 final).

Post-quantum coverage depends on the hardware the user chooses ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). The contract cannot certify what a device supports, and most current hardware wallets and FIDO2 keys cannot hold SLH-DSA keys. Accounts with zero or one fingerprint are accepted, with reduced protection and no post-quantum authority; post-quantum authority requires at least two distinct fingerprints, and three or more tolerate the loss of one ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). See [Post-quantum](post-quantum.md) for the reserve, certificates, and MIGRA.

## Openness: today versus later

glaux separates what an account accepts today from what the design allows after migration:

- **Classical key types are closed.** Only `kind` values `1`, `2`, `3`, and `4` exist; every other value is rejected with `BadEncoding` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). An existing account registers new classical keys only from these four types. The specification defines no path to add a new classical key type to an existing account ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
- **Post-quantum reserve accepts one standard today.** The reserve accepts only SLH-DSA-SHA2-128s (FIPS 205 final) in one fixed mode ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Draft parameter sets (SLH-DSA-SHA2-128-24), ML-DSA fingerprints (whose on-chain verification exceeds the per-transaction gas cap), and draft-EIP schemes are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **Future everyday post-quantum schemes after MIGRA.** The design does not exclude future post-quantum schemes. After MIGRA, two post-quantum keys can install an optional post-quantum module designed to add the cheapest everyday post-quantum scheme available at the time — for example, an ML-DSA verifier backed by a network precompile ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). The account forwards to the module only while its code exists on that network with the exact installed code hash and does not begin with the EIP-7702 delegation designator `0xef0100`, and the built-in two-signature SLH-DSA spend remains available as a fallback as long as the state word and post-quantum root are intact ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). No everyday post-quantum module is implemented or qualified today; it is planned work on the roadmap ([Milestones](milestones.md)).
- **Core upgrades.** Two distinct current SLH-DSA reserve keys authorize each core replacement at the same account address. The signed digest binds the destination, exact runtime hash, increasing epoch, expiry, full PQ root, and account. The destination must return the expected layout sentinel. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

## Signature formats and verification rules

All compact wire integers are big-endian with no ABI padding ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Every operation must consume `calldatasize` exactly; one byte more or fewer is rejected with `BadEncoding`.

### P-256 verification: precompile first, software fallback

`P256_RAW` and `P256_WEBAUTHN` verify signatures on the NIST P-256 curve ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

- **Curve and scalar checks.** The 64-byte key `x ‖ y` must be a finite point on NIST P-256 with coordinates in the base field, and scalars must satisfy `1 ≤ r, s < n`, where `n` is the curve order ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Malformed points or scalars fail with `BadAuth`, and both verification backends must return the same verdict on invalid inputs.
- **Malleability.** Both `s` and `n − s` are accepted on purpose ([Specification §5.2](spec/spec-part-02.md#52-key-types)). No signature byte is used as an identifier; replay protection relies on counters, roots, and domain-separated digests rather than signature uniqueness. Clients do not need to normalise P-256 `s` values.
- **Precompile first.** The account first calls the network's P-256 precompile at address `0x100` (EIP-7951 on Ethereum[^eip-7951], RIP-7212 on rollups) ([Specification §5.2](spec/spec-part-02.md#52-key-types)). A result counts as valid **only** if the call succeeds and returns exactly 32 bytes equal to `1`; a failed call, empty return, other length, or other word is a rejection. If `0x100` accepts the signature, the verdict is final after one call.
- **Two-vector presence probe.** If `0x100` rejects the signature, the account checks whether `0x100` is a working verifier before treating that rejection as final ([Specification §5.2](spec/spec-part-02.md#52-key-types)). It first sends a fixed known valid test vector `(PV_H, PV_R, PV_S, PV_X, PV_Y)`. Only if `0x100` accepts it does the account send a negative probe: the same vector with the lowest digest bit flipped (`PV_H ^ 1`), which no conforming P-256 backend accepts. `0x100` counts as present only when it accepts the valid vector and rejects the flipped one; its rejection of the signature is then final. In every other case (valid vector rejected, or both vectors accepted), `0x100` decides nothing and the software verifier decides the original signature.
- **Pinned software verifier.** The software P-256 verifier (vendored from an MIT-licensed open-source verifier) is deployed deterministically, and its runtime code hash is pinned by the constant `P256_SOFT_HASH`. The `GlauxAccount`, `GlauxCold`, and `GlauxChecks` constructors each revert with `BadState()` unless the supplied software verifier carries exactly that code hash, so a deployment cannot bind a substitute fallback verifier ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.2](spec/spec-part-02.md#52-key-types)).

**Limits.**

- **Precompile trust.** The account trusts each network's P-256 precompile: a network whose precompile at `0x100` wrongly returns `1` would accept any P-256 signature ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)). The two-vector probe decides only whether a rejection by `0x100` is final, so a broken or spoofed `0x100` that rejects everything, or accepts both probe vectors, cannot block a valid signature that the software verifier accepts. An acceptance by `0x100` at the first call is never re-checked, so the probe does not protect against a `0x100` that accepts invalid signatures ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- **ERC-4337 bundler support.** Run-time bundler acceptance of a call to `0x100` during ERC-4337 validation is not established. In source reading of five open-source bundlers, four refused a call to `0x100` during validation under default settings and one accepted it. The native path is unaffected. Bundler acceptance per network is a public roadmap item ([Milestones](milestones.md)).
- **Networks without the precompile.** Software P-256 verification costs substantially more than precompile verification; qualifying the software path per network is a public roadmap item ([Milestones](milestones.md)).

### WebAuthn rules (`P256_WEBAUTHN`)

A WebAuthn signature is encoded as ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)):

```text
adLen(1) ‖ authenticatorData(adLen) ‖ cfLen(2) ‖ clientDataFields(cfLen) ‖ r(32) ‖ s(32)
```

- **Length limits.** `37 ≤ adLen ≤ 255`, and the reconstructed `clientDataJSON` must be at most 2,048 bytes (`cfLen ≤ 1,966`; 2,048 bytes is accepted, 2,049 bytes is rejected) ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Violations fail with `BadEncoding`.
- **Direct reconstruction without an on-chain JSON parser.** The account does not parse `clientDataFields` as JSON ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §10.6](spec/spec-part-04.md#106-additional-protocol-obligations)). Instead, it encodes the 32-byte digest `d` as 43 unpadded base64url characters and reconstructs `clientDataJSON` verbatim:

```text
{"type":"webauthn.get","challenge":"<base64url(d), 43 chars>",<clientDataFields>}
```

The signed message is `authenticatorData ‖ sha256(clientDataJSON)` (verified under P-256 over its SHA-256 hash) ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Because the prefix is built directly from `d`, whole classes of on-chain JSON challenge-parsing bugs do not apply. If an authenticator emits `clientDataJSON` in a different field order, verification fails closed (the signature is rejected) ([Specification §3](spec/spec-part-01.md#3-assumptions)).
- **Mandatory flags and ignored fields.** Both User Presence (`UP`) and User Verification (`UV`) must be set in `authenticatorData` (`flags & 0x05 == 0x05`) ([Specification §5.2](spec/spec-part-02.md#52-key-types)). A signature missing either flag fails even if cryptographically valid. The account does not read `rpIdHash` or `signCount` ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

### secp256k1 raw (`SECP256K1_RAW`) and readable EIP-712 (`SECP256K1_EIP712`)

Both secp256k1 key types use a 20-byte non-zero Ethereum address as key material and a 64-byte EIP-2098 compact signature `r ‖ vs` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)).

- **Key and scalar checks.** A zero address at creation or on `REPLACE`/`ADD` is rejected with `BadConfig` before any signature check ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Signatures require `1 ≤ r < n` and `s` non-zero in the lower half of the secp256k1 order (`low-s`), after unpacking the parity bit from `vs` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). If `ecrecover` returns `address(0)`, verification fails with `BadAuth`.
- **`SECP256K1_RAW` (`kind = 3`).** Calls `ecrecover` directly on the 32-byte digest `d` and checks equality with the slot's 20-byte address ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- **`SECP256K1_EIP712` (`kind = 4`).** Common software and hardware wallets do not sign raw 32-byte digests. A `kind = 4` slot therefore signs a standard EIP-712 typed-data request whose struct carries the operation's own parameters as named fields, so a hardware wallet or browser signer displays structured, human-readable fields instead of an opaque 32-byte digest ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)). `kind = 4` never verifies the digest `d` used by kinds 1–3; it verifies the EIP-712 digest of its role's flat struct, which carries the same operation fields as `d`.

The EIP-712 domain is chain-agnostic and identical on every network:

```text
EIP712Domain(string name,string version,address verifyingContract)
  name              = "Glaux"
  version           = "1"
  verifyingContract = <account address>
```

The digest verified with `ecrecover` is:

```text
keccak256(0x19 ‖ 0x01 ‖ domainSeparator ‖ structHash)
```

where `structHash` is the hash of one of the following flat structs, signed directly with no further wrapping ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

| Role | Struct signed by a `kind = 4` slot |
|---|---|
| Creation proof for slot `index` | `GlauxBirth(bytes32 config,uint8 index,bytes32 subject)` |
| Incoming key on `REPLACE` or `ADD` | `GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)` |
| Voter on `REPLACE`, `ADD`, or `REMOVE` | `GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Voter on `SET_MODULE` | `GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Voter on `INIT_RESERVE` | `GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Voter on a native spend | `GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)` |
| Voter on an ERC-4337 user operation | `GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)` |
| Voter on an ERC-1271 message | `GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)` |

In every voter struct, `voterIndex` is the voter's absolute slot index and `voterSlotHash` is its pre-state slot hash, exactly as in the per-slot vote binding below. The `bytes32[4] newKeyIds` array is encoded under the EIP-712 rule for fixed-size arrays, as `keccak256(abi.encodePacked(newKeyIds[0], newKeyIds[1], newKeyIds[2], newKeyIds[3]))` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Distinct typehashes separate the roles: an incoming-key signature presented as a vote, a vote presented under another family, a vote moved to another slot, or a signature produced for `kind = 3` presented under `kind = 4` fails with `BadAuth`.

The former blind `GlauxAuthorize(bytes32 digest)` wrapper is removed; `kind = 4` signs only the readable structs above. A `kind = 4` signature over `GlauxAuthorize` of any digest, or over a `GlauxVote` struct, fails with `BadAuth` on every path; ERC-4337 validation returns `1` and ERC-1271 returns `0xffffffff` without reverting ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Why `chainId` is omitted from the EIP-712 domain.** Omitting `chainId` from the EIP-712 domain lets a wallet sign a chain-agnostic key change or creation proof once and deliver it on every EVM network, including networks added later ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Operations that must stay bound to one network carry `chainId` explicitly inside their struct (`GlauxSpendVote`, `GlauxMessageVote`) or inside `userOpHash` (`GlauxUserOpVote`). A signature produced under any other domain, including one with a `chainId` field, fails with `BadAuth`.

**Readability limit.** A readable display shows every signed field but does not reveal the preimages of hash-valued fields (`callsHash`, `subject`, `userOpHash`, `hash`, `voterSlotHash`, `newKeyIds`). Readable typed data narrows, but does not close, the dependence on the client to present the operation honestly ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). Compatibility with specific wallets has not been verified yet.

### Post-quantum signatures (SLH-DSA-SHA2-128s)

Post-quantum signatures use Pure SLH-DSA-SHA2-128s (FIPS 205 final) with an empty context, over the exact 32-byte digest `d`, with no external prehash ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Neither mode nor context can be selected by the caller.

- **Wire format.** A single `PqSig` is 7,889 bytes: `index(1)` in `[0, 3]` ‖ `pk(32)` ‖ `sig(7,856)` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). An authorizing pair `PqPair` is the concatenation `PqSig_a ‖ PqSig_b` (15,778 bytes).
- **Authentication predicate (`PqPair`).** Against the verified post-quantum vector `keyIds[0..3]`, `PqPair(d, keyIds)` succeeds if and only if: (1) `a < b`; (2) `keyIds[a] ≠ 0` and `keyIds[b] ≠ 0`; (3) `keyIds[a] ≠ keyIds[b]`; (4) `keccak256(pk_a) == keyIds[a]` and `keccak256(pk_b) == keyIds[b]`; and (5) both SLH-DSA signatures verify over `d` ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Conditions (1)–(4) run before any verifier call (`BadAuth` on failure); an unavailable or malformed verifier fails with `BadState`.
- **Signer guidance.** Clients are expected to generate hedged SLH-DSA signatures with a fresh 16-byte `opt_rand` per invocation from a qualified entropy source and track the key's lifetime signature count across installations; the contract accepts deterministic signatures as well and cannot verify off-chain entropy or signing counters ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **Status.** The SLH-DSA verifier implementation exists; full verifier qualification, independent validation of post-quantum creation and migration, and formal post-quantum proofs (including quantum random oracle model analysis) remain open work ([Post-quantum](post-quantum.md), [Milestones](milestones.md)). No proven quantum resistance is claimed ([Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

### Signature envelopes for ERC-4337 and ERC-1271

glaux implements ERC-4337 (through EntryPoint v0.7 at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, fixed in the code) and ERC-1271 ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)):

- **ERC-1271 (`isValidSignature`).** `signature = validUntil(5) ‖ CurveOpening ‖ CurveSig ‖ CurveSig` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Returns `0x1626ba7e` only when the account is initialized, not in post-quantum mode, within `validUntil`, and both votes verify; returns `0xffffffff` otherwise, never reverting on bad input (except out-of-gas of its own frame or a value-bearing call) ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Before creation, ERC-6492 verifiers can simulate full creation through the entry contract. Local end-to-end tests against `GlauxEntry` (`test/entry/GlauxErc6492E2E.t.sol`) and counterfactual `eth_call` probes against the 2026-12-08 candidate DAG passed. On 2026-12-10, the SDK’s read-only probe locally verified the `v0.4.0` candidate counterfactual signature on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia (3/3), using live data from each deployed `GlauxEntry`. External third-party ERC-6492 verifiers on public networks remain unverified. Accounts with post-quantum fingerprints stay outside ERC-6492. See the [deployment evidence](evidence.md#public-testnet-candidate-deployment-canonical-false) and [Specification §7.3](spec/spec-part-03.md#73-message-signatures).
- **ERC-4337 (`validateUserOp`).** `userOp.signature = validUntil(5) ‖ CurveOpening ‖ CurveSig ‖ CurveSig ‖ [BirthSegment]` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). The optional `BirthSegment` suffix initializes an uninitialized clone during validation for accounts without post-quantum fingerprints; creation with post-quantum fingerprints uses the native path via the entry contract only, because ERC-7562 mempool limits cannot admit it ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Validation checks `validUntil != 0` without reading `block.timestamp` (delegating expiry enforcement to EntryPoint), returns `1` on bad input without reverting, and execution rechecks the signed `expectedConfig` and `expectedUpdateNonce` before running any call ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **After MIGRA (`MODE_PQ`).** The core no longer verifies these classical envelopes. `execute4337WithCallGas` reverts with `BadState()`. Execution uses a module selector. That selector, `validateUserOp`, and `isValidSignature` forward only to an admissible post-quantum module, each under its own state guard, and otherwise revert with `NoModule()`, return `1`, or return `0xffffffff` respectively ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). See [Optional post-quantum module](post-quantum.md#optional-post-quantum-module).

## Signing domains

Every operation family derives its base 32-byte digest with an EIP-191 version `0x00` envelope bound to the 20-byte account address ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

```text
wrap_A(x) = keccak256(0x19 ‖ 0x00 ‖ account ‖ x)
d_F       = wrap_A(structHash)
```

Binding the account address and a distinct family typehash lets one backup key serve several glaux accounts without a signature for one account being valid on another ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Kinds 1–3 and post-quantum keys sign these `0x19 ‖ 0x00` digests; a `kind = 4` slot instead signs the readable EIP-712 struct of its role under the `0x19 ‖ 0x01` framing described above, whose domain binds the same account address.

### Per-slot vote binding

For every operation authorized by two current classical keys — `SPEND`, `CONFIG`, `USEROP`, and `MESSAGE` — each voting slot signs its own slot-bound vote digest rather than the bare base digest `d_F` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

```text
vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, bytes32(d_F), uint8(i), bytes32(h))))
```

Here `i` is the voter's absolute slot index (`i0 < i1 < n`) and `h = slotHash(kind, key)` is the voter's authenticated slot hash in the **pre-state** opening ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). During a `REPLACE` where the replaced slot is one of the two voters, that slot's vote binds its previous slot hash, never the replacement hash ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). For kinds 1–3 (`P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`), the verification backend is applied once to the `vote_A` digest. A `kind = 4` voter (`SECP256K1_EIP712`) signs no `vote_A` digest: it signs the readable vote struct of its family (`GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, or `GlauxMessageVote`), which carries the same operation fields plus the same `voterIndex = i` and `voterSlotHash = h`, so it has the same slot binding and replay properties ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

By contrast, an incoming candidate key on `REPLACE` or `ADD` signs the bare base digest `d_CONFIG` (a `kind = 4` candidate signs the readable `GlauxConfig` struct with the same fields), and `INIT_RESERVE` embeds `d_CONFIG` inside `PQRESERVEKEY` whatever the voter kinds. Creation proofs and post-quantum operations sign their own family digests directly without `vote_A` (a `kind = 4` creation proof signs the readable `GlauxBirth` struct) ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Open assurance limit.** Per-slot vote binding separates the messages signed by the two voting slots and separates a current vote from an incoming key's possession proof ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). However, the threat model analyses a single owner who controls all keys; formal proof of signature independence and non-transferability for correlated or third-party-supplied keys remains open work required before an external audit ([Threat model](threat-model.md), [Milestones](milestones.md)).

### Family summary

| Family | `structHash` fields | `chainId` | Expiry | Signers |
|---|---|---:|---:|---|
| `SPEND` | `(SPEND_TYPEHASH, chainId, uint64 nonce, uint40 validUntil, callsHash)` | Yes | Yes | 2 current classical keys (`vote_A`) |
| `USEROP` | `(USEROP_TYPEHASH, userOpHash, uint40 validUntil)` | Via `userOpHash` | Yes | 2 current classical keys (`vote_A`) |
| `MESSAGE` (ERC-1271) | `(MESSAGE_TYPEHASH, chainId, hash, uint40 validUntil)` | Yes | Yes | 2 current classical keys (`vote_A`) |
| `CONFIG` | `(CONFIG_TYPEHASH, uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)` | No | No | 2 current classical keys (`vote_A`); candidate key on bare `d_CONFIG` (`REPLACE`/`ADD`); `PQRESERVEKEY` proofs (`INIT_RESERVE`) |
| `PQCERT` | `(PQCERT_TYPEHASH, oldPqRoot, newPqRoot)` | No | No | 2 current post-quantum keys (`PqPair`); `PQCERTKEY` per new fingerprint |
| `MIGRA` | `(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash)` | No | No | 2 current post-quantum keys (`PqPair`) |
| `PQSPEND` | `(PQSPEND_TYPEHASH, pqRoot, chainId, uint64 nonce, uint40 validUntil, callsHash)` | Yes | Yes | 2 current post-quantum keys (`PqPair`) |
| `PQMODULE` | `(PQMODULE_TYPEHASH, pqRoot, uint32 moduleEpoch, module, moduleCodeHash, initPolicyHash)` | No | No | 2 current post-quantum keys (`PqPair`) |
| `UPGRADE` | `(UPGRADE_TYPEHASH, destination, codeHash, uint32 n, uint40 validUntil, pqRoot, bytes32(0))` | No | Yes | Two current SLH-DSA keys from the verified reserve |
| `BIRTH` | `(BIRTH_TYPEHASH, config, uint8 index, bytes32 subject)` | No | No | Each classical slot `index` (`subject = slotHash[index]`) |
| `BIRTHPQ` | `(BIRTHPQ_TYPEHASH, config, uint8 index, bytes32 subject)` | No | No | Each non-zero fingerprint `index` (`subject = keyId[index]`) |
| `PQCERTKEY` | `(PQCERTKEY_TYPEHASH, oldPqRoot, newPqRoot, uint8 index, bytes32 subject)` | No | No | Each newly added fingerprint `index` (`subject = newKeyId[index]`) |
| `PQRESERVEKEY` | `(PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot, newPqRoot, uint8 index, bytes32 keyId)` | No | No | Each added fingerprint `index` in `INIT_RESERVE` (`configDigest = d_CONFIG`) |

The `vote_A` entries in the Signers column apply to kinds 1–3; a `kind = 4` voter signs the corresponding readable vote struct listed under [secp256k1 raw and readable EIP-712](#secp256k1-raw-secp256k1_raw-and-readable-eip-712-secp256k1_eip712). In `SPEND` and `PQSPEND`, each call in the batch is hashed with `callHash = keccak256(abi.encode(CALL_TYPEHASH, to, value, minCallGas, keccak256(data)))`, and `callsHash = keccak256(callHash_0 ‖ … ‖ callHash_{count-1})` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). In `CONFIG`, `subject` is the new `slotHash` for `REPLACE` and `ADD`, `0` for `REMOVE`, the new `pqRoot` for `INIT_RESERVE`, and `keccak256(module ‖ moduleCodeHash ‖ initPolicyHash)` for `SET_MODULE` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### Typehashes

The specification defines 21 exact operational typehash strings: 15 shared families and six vote typehashes used only by `kind = 4` voters ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). `AUTHORIZE_TYPEHASH` no longer exists. `UPGRADE_TYPEHASH` binds core upgrades authorized by two current PQ reserve keys. The 21 count excludes the EIP-712 domain type `EIP712Domain(string name,string version,address verifyingContract)`.

```solidity
VOTE_TYPEHASH         = keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
SPEND_TYPEHASH        = keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
CALL_TYPEHASH         = keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");
USEROP_TYPEHASH       = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
MESSAGE_TYPEHASH      = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
CONFIG_TYPEHASH       = keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
PQCERT_TYPEHASH       = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
MIGRA_TYPEHASH        = keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
PQSPEND_TYPEHASH      = keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
PQMODULE_TYPEHASH     = keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
UPGRADE_TYPEHASH      = keccak256("GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)");
BIRTH_TYPEHASH        = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
BIRTHPQ_TYPEHASH      = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
PQCERTKEY_TYPEHASH    = keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
PQRESERVEKEY_TYPEHASH = keccak256("GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)");

// kind = 4 voters only
CONFIG_VOTE_TYPEHASH         = keccak256("GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)");
MODULE_CONFIG_VOTE_TYPEHASH  = keccak256("GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)");
RESERVE_CONFIG_VOTE_TYPEHASH = keccak256("GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)");
SPEND_VOTE_TYPEHASH          = keccak256("GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)");
USEROP_VOTE_TYPEHASH         = keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
MESSAGE_VOTE_TYPEHASH        = keccak256("GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
```

### Why some messages carry `chainId` and expiry and others do not

- **Network-bound and expiring (`SPEND`, `USEROP`, `MESSAGE`, `PQSPEND`).** Spends and message signatures apply to balances or off-chain context on one network. Binding `chainId` (directly, or through `userOpHash` in ERC-4337) prevents replay across networks with different `chainId` values, though replay isolation is not guaranteed between networks or forks that reuse the same `chainId` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §10.2](spec/spec-part-04.md#102-guarantees)). Requiring a non-zero `validUntil` bounds how long a submitter or relying party can hold back a signed message before using it; `validUntil = 0` is always rejected with `Expired` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Note that ERC-1271 message signatures leave no on-chain nonce trace, so clients must present them as authorizations rather than harmless gestures ([Specification §7.3](spec/spec-part-03.md#73-message-signatures), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Chain-agnostic and non-expiring (`CONFIG`, `PQCERT`, `MIGRA`, `PQMODULE`, and all creation and possession proofs).** Configuration changes, post-quantum certificates, `MIGRA`, and creation proofs are signed once and delivered to every EVM network either immediately or lazily as needed, including networks added years later ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Multi-chain](multichain.md)). Adding `chainId` would require signing per network; adding an expiry would cause valid changes or creation records to expire before reaching lagging or future networks.
- **Chain-agnostic and expiring (`UPGRADE`).** The same authorization can be delivered wherever the account, root, increasing epoch, destination code and layout, and expiry checks pass. [Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)
- **Replay protection and trade-offs.** Chain-agnostic operations are ordered by strictly monotonic counters checked for overflow before any increment: `updateNonce` (up to `2^16 − 1`, or 65,535 classical changes per copy), `pqEpoch` (up to `2^32 − 1`, hashed into every non-zero `pqRoot` so a post-quantum root never repeats), and `moduleEpoch` (up to `2^32 − 1`); spends share one `nonce` (up to `2^40 − 1`) ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Every post-quantum family also binds the current 256-bit `pqRoot`, so a certificate delivered before an in-flight post-quantum spend invalidates that spend (`BadConfig` on the stale `PqOpening`, or `BadAuth` if the opening is rewritten to the new root without re-signing) ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). The declared trade-offs of chain-agnostic delivery remain: on a lagging network, old keys stay valid until pending changes arrive, and signing two conflicting changes for the same counter or root causes equivocation and can fork account state across networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates), [Multi-chain](multichain.md)).

## Possession proofs

Every incoming classical key and every incoming post-quantum fingerprint requires a possession proof verified on chain ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)–[§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). See the [primitive catalogue](primitives.md#summary).

| Event | Proof family | Who signs | What the digest binds |
|---|---|---|---|
| Account creation (classical slots) | `BIRTH` | Every classical slot `j ∈ {0..n−1}` | Account address, full creation commitment `c` (zero salt), slot index `j`, `slotHash[j]` |
| Account creation (post-quantum reserve) | `BIRTHPQ` | Every non-zero fingerprint in positions `0..3` (ascending) | Account address, full creation commitment `c`, position `j`, `keyId[j]` |
| Classical `REPLACE` or `ADD` | `CONFIG` (base digest `d_CONFIG`) | The incoming candidate key | Account address, `updateNonce`, `op`, `index`, `subject = newSlotHash`, `newSalt` |
| Conservative reserve addition (`INIT_RESERVE`, only while `m < 2`) | `PQRESERVEKEY` | Each added fingerprint in ascending position order | Account address, `d_CONFIG`, `oldPqRoot`, `newPqRoot`, position `i`, `newKeyId[i]` |
| Post-quantum certificate (`PQCERT`, `m ≥ 2`) | `PQCERTKEY` | Each non-zero fingerprint absent from all four positions of the old vector (ascending) | Account address, `oldPqRoot`, `newPqRoot`, position `j`, `newKeyId[j]` |

Key rules for integrators:

- **No self-authorization.** An incoming classical key cannot act as one of the two current voters for its own `REPLACE` or `ADD`, and an incoming fingerprint cannot act as one of the two authorizing signers of the certificate that introduces it ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). `REMOVE` (allowed only on slot 3 of a four-key account) requires two current votes and no possession proof ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Reusable creation proofs.** Creation proofs carry no `chainId` and no expiry. Once an account is created on one network, the complete `BirthSegment` (`HashOpening ‖ BirthCurveProofs ‖ BirthPqProofs`) can be read from that transaction and delivered on any other network without new signatures, even after the original keys were replaced ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.9](spec/spec-part-03.md#79-recovery)). A creation proof authorizes nothing outside creation.
- **Reserve additions versus certificates.** While the reserve holds zero or one fingerprint, two current classical keys can add fingerprints only into empty positions (`INIT_RESERVE`), with a `PQRESERVEKEY` proof for every added position; existing fingerprints do not re-sign and cannot be moved or removed ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Once the reserve holds two or more fingerprints, `INIT_RESERVE` is permanently closed and every reserve change requires a post-quantum certificate; a fingerprint that merely moves to another position in a certificate does not sign a new `PQCERTKEY` proof ([Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).
- **Declared limits.** Every classical slot in an initialized account and every fingerprint in every installed reserve has produced a valid on-chain signature ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)). However, a possession proof does not guarantee future availability of the secret key, does not certify the hardware holding it, and does not by itself prove cryptographic independence of signatures for correlated or third-party-supplied keys ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §10.2](spec/spec-part-04.md#102-guarantees)). Concrete cryptographic qualification of the post-quantum proof domains (`BIRTHPQ`, `PQCERTKEY`, `PQRESERVEKEY`) and quorum assurance for correlated keys remain open work before an external audit ([Threat model](threat-model.md), [Milestones](milestones.md)).

## Costs and qualification status

For the effect of signer choice and software P-256 verification on a complete transaction, see the [cost comparison](comparison.md#cost-comparison). Device and network qualification are tracked in [open items after v0.1.0](milestones.md#open-items-after-v010).

## Sources

[^oz-multisig]: OpenZeppelin Contracts documentation, multisig accounts: https://docs.openzeppelin.com/contracts/5.x/multisig (accessed 2026-11-24).
[^porto-multisig]: Porto/Ithaca `MultiSigSigner.sol`: https://raw.githubusercontent.com/ithacaxyz/account/main/src/MultiSigSigner.sol (accessed 2026-11-13).
[^eip-7951]: EIP-7951, Precompile for `secp256r1` Curve Support: https://eips.ethereum.org/EIPS/eip-7951 (accessed 2026-11-13).
[^aptos-rot]: Aptos framework `account.move`, rotation proof challenge: https://github.com/aptos-labs/aptos-core/blob/1d2c26bf0cd60b55aa3c36dc535c8ef52ef33c0d/aptos-move/framework/aptos-framework/sources/account.move (accessed 2026-11-13).
[^hedera-update]: Hedera `CryptoUpdate.proto`: https://cdn.jsdelivr.net/npm/@hashgraph/proto@1.0.0/src/proto/CryptoUpdate.proto (accessed 2026-11-13).
[^keri-spec]: KERI specification: https://trustoverip.github.io/kswg-keri-specification/ (accessed 2026-11-13).
[^eip-8450]: EIP-8450: https://eips.ethereum.org/EIPS/eip-8450 (accessed 2026-11-13).
[^safe-repo]: Safe smart account repository: https://github.com/safe-global/safe-smart-account (accessed 2026-11-24).
[^safe-passkey]: Safe passkey module: https://github.com/safe-global/safe-modules/tree/main/modules/passkey (accessed 2026-11-24).
