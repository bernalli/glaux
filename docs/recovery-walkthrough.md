# Recovery and account lifetime walkthrough

This page walks through the lifecycle of a personal glaux account from creation through key rotations, device and cloud loss, independent recovery, and later use on an untouched network. Normative byte layouts and validation rules live in the [Specification](spec/README.md).

> **Status:** glaux is an unaudited reference implementation. Release `v0.3.0` (pre-canonical hardening with a new `src/` bytecode tree) runs in the local test bench only (on the current tree, the constructor code-hash pins bind the deterministic NICK CREATE2 addresses of an unaudited testnet-qualification candidate, `deploy/glaux-k1-testnet-candidate.json` with `canonical: false`, deployed for qualification testing on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia; this is not a canonical deployment, and no canonical salts or qualified networks exist yet); do not use it to hold real funds. End-to-end recovery with a separately implemented client on real devices and qualified networks remains open work in [evidence](evidence.md).

## 1. Account creation (`3` or `4` classical keys)

A holder chooses three or four classical keys of any supported key type (`P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, or `SECP256K1_EIP712`), plus zero to four post-quantum SLH-DSA-SHA2-128s fingerprints ([Specification §5.2](spec/spec-part-02.md#52-key-types), [§5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)).

For a personal mobile setup designed for independent exit:

- **Everyday pair (`A` and `B`):** a device-bound phone key (`A`) and an end-to-end encrypted synchronized passkey (`B`).
- **Independent exit pair (`C` and `D`):** keep `C` outside the phone and cloud account from creation. Register `D` as slot 3 at creation, or add it later to a three-key account via `ADD` with two current votes and an incoming possession proof ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

Before displaying the receiving address, the client collects every classical `BIRTH` proof and every non-zero `BIRTHPQ` proof into the `BirthSegment` and stores both `BirthSegment` and the public [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) outside the signing devices ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). With the deployment parameters for that release, the client can recompute the `CREATE2` address from the ordered initial typed keys, reserve fingerprints and zero configuration salt ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

## 2. Everyday spending and correlated-device limits

When the holder spends on a qualified network with `A+B`, the contract verifies two distinct slot votes and executes the ordered `CALL` batch ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§7.1](spec/spec-part-03.md#71-native-spending)). All four classical slots carry equal authority: six pairs are valid, and `A+B` vs `C+D` are usage patterns rather than on-chain roles ([Specification §1.2](spec/spec-part-01.md#12-requirements)).

Because an unlocked phone or single app session may be able to trigger both `A` and `B`, two keys reachable from one device or one sync account form a single operational compromise domain (`two distinct keys` does not imply `two independent compromise domains`) ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Keeping `C` and `D` outside that domain preserves an exit route if `A` and `B` are lost together.

## 3. Losing the phone, cloud passkey, and original wallet app

Suppose the holder loses access to the phone (`A`), the cloud passkey (`B`), and the original wallet app at the same time. The holder switches to a separately implemented recovery client using `C` and `D`:

```mermaid
sequenceDiagram
  participant U as Account holder
  participant M as Original wallet client
  participant I as Independent recovery client
  participant G as glaux account copies
  U->>M: Authorize ordinary operations with A and B
  M->>G: Submit operations on active networks
  Note over U,M: Phone (A), cloud passkey (B), and original app unavailable
  U->>I: Supply C, D, and account address or recovery descriptor
  I->>G: Read state(), pqRoot(), and ordered Configured/KeyChanged/PqChanged events
  I->>I: Verify BirthSegment and signed history match on-chain commitment
  U->>I: Sign two sequential REPLACE blocks (A->E, then B->F) with incoming PoPs
  I->>G: Deliver replacements on funded networks via config or updateAndSpend
  Note over U,G: Same address, new active keys (E, F, C, D)
```

*Intended end-to-end exit workflow (`E2` in [evidence](evidence.md)). A local independent recovery CLI prototype (`scripts/recovery/cli.py`, schema `glaux.recovery-descriptor.v1`) exercises this flow and untouched-chain recovery across two local Anvil instances (`scripts/recovery/tests/test_e2e_anvil.py`); real hardware signers and public testnets remain pending qualification.*

Step by step:

1. **Locate the account and verify state.** Using the account address or saved `BirthSegment` (and any published `Configured`, `KeyChanged`, and `PqChanged` events plus transaction calldata), the independent client reconstructs the current slot hashes, `updateNonce`, and `pqRoot()` at a pinned block ([Specification §7.9](spec/spec-part-03.md#79-recovery)). If neither locator survives, the client computes the slot hash of `C` or `D` and queries `eth_getLogs` for `Discover(bytes32 indexed slotHash)` logs with topics `[TOPIC_DISCOVER, slotHash]`. Every emitter is only a candidate, because any contract can emit a spoofed `Discover` log and, after `MIGRA`, an installed module can emit one from the account address. Following [Specification §7.9](spec/spec-part-03.md#79-recovery), the client fixes one block `B` and keeps a candidate only if, at `B`, `eth_getCode(emitter)` equals the 52-byte `cloneRuntime(IMPL)` for the canonical `GlauxAccount`, `state()` has `ANCHORED` set and `MODE_PQ` clear, and the slot hash holds a seat in the active configuration reconstructed from the account's own `Configured` and `KeyChanged` events and checked against the stored commitment. A key that was later replaced or removed keeps its old `Discover` log but holds no seat, so it is rejected ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). The prototype implements these checks in `scripts/recovery/chain.py`.
2. **Replace both lost keys sequentially.** Because each `REPLACE` block changes one classical slot, replacing `A` and `B` requires two sequential `REPLACE` transitions:
   - For signed counter `u + 1`, where `u` is the pinned on-chain `updateNonce`: `C` and `D` vote to replace slot `A` with a new key `E`, together with `E`'s incoming possession proof over the base `CONFIG` digest ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
   - For signed counter `u + 2`: `C` and `D` (or `C` and `E`) vote to replace slot `B` with a new key `F`, together with `F`'s incoming possession proof.
3. **Deliver immediately on funded networks (and save history).** When keys are lost or suspected compromised, clients should submit both `REPLACE` blocks immediately via `config` (or `updateAndSpend` with a spend) on every known funded network, because each lost key remains usable on a copy until its own replacement lands there ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Before retiring `C` or `D` later, store and publish the signed blocks durably outside the signers. Each delivered `REPLACE` emits `Discover` for the incoming key, so `E` and `F` become locators on every network where their replacements land.

If the account started with three keys (`A`, `B`, `C`) and lost both `A` and `B`, `C` alone cannot replace them; recovery is then possible only through `MIGRA` if the holder still controls two keys in a post-quantum reserve of at least two fingerprints outside the lost phone and cloud account ([Specification §6.4](spec/spec-part-02.md#64-migra), [§7.9](spec/spec-part-03.md#79-recovery)).

## 4. Years later: recovering funds on an untouched network

Suppose years pass, the holder retains `E`, `F`, `C`, and `D`, and funds arrive at the account's deterministic address on a compatible EVM network that has never seen a transaction for this account (the receive-only case).

```mermaid
flowchart LR
  B["Birth: A, B, C, D"] --> H1["Signed transition 1 (A to E)"]
  H1 --> H2["Signed transition 2 (B to F)"]
  H2 --> X["Current keys: E, F, C, D"]
  B -.->|"BirthSegment (reusable, zero salt)"| N["Untouched network copy"]
  H1 -.->|"Ordered signed block 1"| N
  H2 -.->|"Ordered signed block 2"| N
  N --> F["Current quorum accepted after replay"]
```

*Birth and signed transition artifacts—never the retired private keys of `A` or `B`—bring an untouched network copy forward (`E3` in [evidence](evidence.md)). Each network applies the history independently.*

1. **Deploy and initialize from `BirthSegment`.** Any submitter calls `GlauxEntry` with the original `BirthSegment` recorded at creation; its `BIRTH` signatures carry no `chainId` and no expiry, so retired keys `A` and `B` are never needed again ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.9](spec/spec-part-03.md#79-recovery)).
2. **Replay ordered transitions.** Deliver the signed `REPLACE`, `ADD`, `REMOVE`, and any `INIT_RESERVE` blocks in strict `updateNonce` order via `config` or `updateAndSpend` (up to `255` classical blocks per `updateAndSpend` call, split across multiple transactions for longer histories), and deliver reserve certificates separately in root order, 1–4 per `pqCert` call or 0–4 at the start of an authorized `MIGRA` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
3. **Operate with the current quorum.** Once the target network reaches the current configuration, the current quorum spends normally at the same address.

If the holder has already moved to post-quantum keys elsewhere, or suspects that classical keys are compromised, the holder can instead create the untouched copy and migrate it in one native transaction. The holder appends the signed MIGRA (with up to four leading certificates) as the `accountCallData` that `GlauxEntry` forwards after `initialize` ([client guidance](client-guidance.md#submitting-creation-native-path-erc-4337-and-erc-6492), [Specification §6.4](spec/spec-part-02.md#64-migra)). This closes the gap between creation and migration inside that transaction only. A party holding the `BirthSegment` and two classical keys can still act first in an earlier transaction.

## 5. Failure boundaries: when recovery stops

Two usable keys provide signing authority, not automatic discovery or guaranteed transport. Recovery halts if any of the following conditions breaks:

- **No account address and no `BirthSegment`.** The account events `Configured`, `KeyChanged`, and `PqChanged` carry no `indexed` fields ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). Only `Discover(bytes32 indexed slotHash)` indexes a slot hash. It is emitted for each slot at creation and for each incoming key of `REPLACE` and `ADD`, never for reserve fingerprints. Any contract can emit a spoofed `Discover` log, so at one fixed block `B` a client must check `eth_getCode(emitter) == cloneRuntime(IMPL)`, require `ANCHORED` set and `MODE_PQ` clear, and confirm that the slot hash holds a seat in the active configuration reconstructed from `Configured` and `KeyChanged` before trusting a candidate address ([Specification §7.9](spec/spec-part-03.md#79-recovery), [client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). An account under `MODE_PQ` is rejected because its classical seats authorize nothing. Without the address, the `BirthSegment`, or a surviving classical key, discovery requires a full-chain `topic0` scan, verification of each candidate clone, and a match against known slot hashes. Retain the address and [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor).
- **Missing `BirthSegment` or unpublished updates.** Pre-creation funds on an untouched network cannot be recovered if `BirthSegment` was never saved or published anywhere and the original keys are gone ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Similarly, a signed key change never published on any chain and lost alongside the retired signer cannot be reconstructed ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- **Pruned RPC history without archival or mirror copies.** Standard RPC nodes that prune old logs or transaction calldata can block reconstruction unless the client kept local artifacts or queries an archival source ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Credential bound to a vanished WebAuthn domain.** Although the contract ignores `rpIdHash` ([Specification §5.2](spec/spec-part-02.md#52-key-types)), browsers and OS passkey managers bind platform passkeys to a relying-party domain. An exit pair `C+D` must not rely on a platform passkey tied to a domain the holder cannot count on; roaming FIDO2 recovery via CTAP remains conditional until qualified ([`E5`](evidence.md#verification-matrix)).
- **No native gas on the recovery network.** Someone (another user wallet, a relayer, or an ERC-4337 bundler/paymaster where eligible) must submit transactions and cover network gas ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [§7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **Conflicting branches (`equivocation`).** Signing two different updates for the same `updateNonce` or `pqRoot` forks networks irreconcilably ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
