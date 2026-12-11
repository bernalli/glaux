# Licences

This page lists the licences of the contract source, vendored Solidity dependencies, test material, and build tooling. Release `v0.5.0` is an unbroadcast candidate for the local test bench only. The computed manifest in `deploy/glaux-k1-testnet-candidate.json` and the pins in `codehash.lock` are marked `canonical: false`. There are no chain deployment records (`chains: {}`). The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use real funds. The TypeScript SDK is MIT-licensed and uses the MIT-licensed `@noble/hashes` and `@noble/curves` at runtime. [SDK](sdk.md)

## Contract source

All glaux contract source files in `src/` are licensed under the MIT licence ([Specification §1.2](spec/spec-part-01.md#12-requirements)). Every contract source file carries an MIT SPDX identifier and a 2026 copyright notice. The full licence text and attribution notices are in `LICENSE` and `NOTICE` at the repository root.

glaux contract sources import only other glaux contract sources. `scripts/tools/check_licences.py` checks that every Solidity import under `src/` resolves within `src/`. The ERC-4337 wire format is declared in glaux's MIT-licensed `src/interfaces/PackedUserOperation.sol`.

By project policy, MIT, Apache, BSD, and ISC are the default allowed licences for dependencies ([Specification §1.2](spec/spec-part-01.md#12-requirements)). With the installed toolchain, the source-only build runs offline using only `src/`. The committed release checkout contains the vendored libraries listed below. CI fetches and verifies the pinned `account-abstraction` test dependency before running the full Solidity build and tests offline. See [BUILDING.md](../BUILDING.md).

## Solidity dependencies

| Dependency | Version | Licence | Scope | Role |
|---|---|---|---|---|
| `p256-verifier` | Vendored | MIT | Tests and optional deployment | Compiled with `solc 0.8.21` for tests and for optional deployment as `P256SoftVerifier`, the deterministic software fallback where the P-256 precompile at `0x100` is unavailable ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `forge-std` | Vendored | MIT or Apache-2.0 | Tests and scripts only | Standard library for tests and scripts. |
| `openzeppelin-contracts` | `v5.0.2` | MIT | Tests only | Vendored for use only through `account-abstraction` in tests. The release copy omits the upstream `audits/` directory. See the [vendoring inventory](../lib/VENDORED.md#local-modification). |
| `account-abstraction` | `v0.7.0` | GPL-3.0 at package root; files used by the tests carry `GPL-3.0`, `GPL-3.0-only`, and `LGPL-3.0-only` identifiers | Tests only | Excluded from the committed release tree. CI fetches and verifies the pinned commit and Git tree for tests that exercise the ERC-4337 EntryPoint and paymaster. |

## Test-only material and exceptions

Two test-only items are recorded as exceptions outside the default dependency licence set:

- **NIST ACVP test vectors.** FIPS 205 `sigVer` vectors used only to test the SLH-DSA verifier (`GlauxSlhVerifier`, SLH-DSA-SHA2-128s, [Specification §11.3-bis](spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)).
- **Unlicense file in `account-abstraction`.** A file carrying an Unlicense notice inside the pinned `account-abstraction` test dependency.

In addition, `account-abstraction` itself (`GPL-3.0`, `GPL-3.0-only`, and `LGPL-3.0-only`) is restricted to test execution and does not enter deployed glaux contracts.

## Tooling and build dependencies

The documented offline workflow uses Python 3.12 tooling and external Solidity compilers. None of these packages is deployed on chain.

### Declared Python dependencies

| Package | Licence |
|---|---|
| `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` | MIT |
| `cryptography` | Apache-2.0 or BSD-3-Clause |

### Additional Python tooling dependencies

The Python tooling inventory also records the following licences:

| Package | Licence |
|---|---|
| `certifi` | MPL-2.0 |
| `typing-extensions`, `bitarray`, `aiohappyeyeballs` | PSF-2.0 |
| `regex` | Apache-2.0 and CNRI-Python |
| `pycryptodome` | BSD and Public Domain metadata |
| `cffi` | MIT-0 |

### External Solidity compilers

The external Solidity compilers (`solc 0.8.28` for the glaux contracts and `solc 0.8.21` for the vendored `p256-verifier`) are licensed under GPL-3.0.

## Patents

No patent review has been performed; this is not legal advice.
