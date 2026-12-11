# Security Policy

**glaux is an unaudited reference implementation.** Release `v0.6.0` is an unbroadcast candidate for the local test bench only. The pins in `codehash.lock` and the manifest in `deploy/glaux-k1-testnet-candidate.json` are marked `canonical: false`. There are no chain deployment records (`chains: {}`). The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds. No network is qualified yet.

## Supported versions

| Version | Status | Supported for security reports |
|---|---|---|
| `v0.6.0` | Unaudited, unbroadcast candidate with native PQ birth, opt-in module configuration, and a sender-aware static ERC-1271 relay | Yes |
| `v0.5.0` | Historical pre-canonical candidate with the PQ-only core upgrade channel | No (superseded by `v0.6.0`) |
| `v0.4.0` | Historical candidate deployed on three Sepolia testnets on 2026-12-10 | No (superseded by `v0.6.0`) |
| `v0.3.0` | Superseded pre-canonical reference build (`O(1)` update memory + linearity gate, dead `ROTATED`/`UPGRADED` branch removal + branch coverage gate, ERC-4337 recovery unwrapping & offline signature verification, local ERC-6492 E2E, bundler probe, testnet manifest/qualifier, pre-audit assurance suite) | No (superseded by `v0.4.0`) |
| `v0.2.0` | Superseded pre-canonical reference build (`Discover` event, readable `kind = 4` typed data, `MODE_PQ` ERC-4337/ERC-1271 module forwarding, EIP-7702 module guard, `P256_SOFT_HASH` constructor pin) | No (superseded by `v0.4.0`) |
| `v0.1.0`–`v0.1.2` | Superseded initial reference builds (local test bench only) | No (superseded by `v0.4.0`) |
| Earlier snapshots or branches | Pre-release development | No |

## Reporting a vulnerability

Do not open a public GitHub issue, discussion, or pull request for an undisclosed vulnerability.

Report security issues through one of these channels:

1. **GitHub private vulnerability reporting (preferred):** [github.com/glaux-eth/glaux/security/advisories/new](https://github.com/glaux-eth/glaux/security/advisories/new)
2. **Email:** [glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com)

## What to include

Provide enough detail to reproduce the issue directly:

- Release tag or commit hash, affected contract or component, and target network or local test environment.
- Clear description of the vulnerability, the violated property, and its impact.
- Minimal reproduction steps, a failing Foundry test, or the exact calldata and state trace.
- Any suggested fix or mitigation, if you have one.

Do not send private keys or sensitive credentials.

## Scope

### In scope

- The immutable core contracts (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), the entry contract (`GlauxEntry`), the optional ERC-7579 repository modules (`Glaux7579Adapter`, `FalconSessionValidator`), and the deterministic deployment and initialization paths ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).
- The signature verifiers (`GlauxSlhVerifier`, `P256Verifier`), compact encoding grammar, signing domains, configuration commitment, post-quantum reserve governance, and MIGRA migration paths ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)–[§5.7](docs/spec/spec-part-02.md#57-signature-domains), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)–[§6.7](docs/spec/spec-part-02.md#67-consequences-of-broken-curves), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.10](docs/spec/spec-part-03.md#710-errors-and-events)).
- The user-controlled upgrade channel ([Specification §8](docs/spec/spec-part-03.md#8-code-upgrades)), including `SEL_UPGRADE`, PQ-only authorization by two distinct current reserve keys, the `MODE_PQ | UPGRADED` frame invariants, and the static ERC-1271 relay.
- The security-critical `@glaux-eth/sdk` components for independent intent verification ([`intent/verifier.ts`](sdk/src/intent/verifier.ts)), anti-equivocation journaling ([`journal.ts`](sdk/src/journal.ts)), post-quantum seed custody ([`signers/pqCustody.ts`](sdk/src/signers/pqCustody.ts)), and recovery ([`recovery/`](sdk/src/recovery/)).
- Reproducible build integrity, code-hash lock checks, and reference verification code in this repository.

### Out of scope and declared limits

The following items are known declared limits or outside the scope of this repository (see [docs/threat-model.md](docs/threat-model.md) and [docs/milestones.md](docs/milestones.md)):

- Classical signature compromise before MIGRA: ordinary spending uses classical signatures until MIGRA is delivered on a network, and whoever breaks those classical signatures first can spend. There is no automatic alarm.
- Compromise of two classical keys, loss of too many keys for the 2-key threshold, or equivocation across networks. Equivocation includes signing conflicting configuration changes at the same change counter, conflicting reserve certificates or conflicting MIGRA authorizations for the same post-quantum root, conflicting scheme changes for the same post-quantum root and module epoch, or conflicting core replacements at the same core upgrade epoch.
- Hostile or pruned RPC nodes, loss of off-chain creation artifacts or undelivered signed changes, faulty network P-256 precompiles, or replay across distinct networks that reuse the same chain ID.
- Open assurance work already tracked in [docs/milestones.md](docs/milestones.md), including formal post-quantum proofs (QROM analysis) and the open quorum-independence question for correlated or third-party-supplied keys.
- External wallet applications, hardware devices, relayers, bundlers, and paymasters. Specific device compatibility and runtime ERC-4337 bundler acceptance are not yet verified.

## Response process

Reports are triaged manually by the repository owner. This project does not publish guaranteed response or resolution timelines.

When a report arrives, the maintainer reviews the reproduction against the specification and current code, develops and verifies a fix when confirmed, and coordinates public disclosure after a fix or advisory is ready.

## Audit status and bug bounty

- **External audit and red-team review:** Not performed. An external audit, red-team review, and an end-to-end multi-testnet recovery demonstration are planned, seeking funding, with no fixed dates.
- **Bug bounty:** No bug bounty program exists.
- **Mainnet policy:** Do not use glaux with real funds. Mainnet use is excluded until the assurance and qualification milestones in [docs/milestones.md](docs/milestones.md) are completed.
