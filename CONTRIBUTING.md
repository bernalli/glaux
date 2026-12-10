# Contributing to glaux

Contributions to glaux are welcome through [GitHub issues](https://github.com/glaux-eth/glaux/issues) and [pull requests](https://github.com/glaux-eth/glaux/pulls).

## Before you start

- Read [README.md](README.md), [docs/overview.md](docs/overview.md), [docs/threat-model.md](docs/threat-model.md), [docs/milestones.md](docs/milestones.md), and the normative specification in [docs/spec/](docs/spec/README.md).
- Check open issues and [docs/milestones.md](docs/milestones.md) to see what work is already tracked.
- For security vulnerabilities, do not open a public issue; follow [SECURITY.md](SECURITY.md).
- Participation in this repository is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Review and merge

The repository owner reviews and merges all pull requests. Contributions require the owner's approval before they are merged.

Open an issue first if your change affects contract interfaces, the compact encoding grammar, signing domains, or deterministic deployment settings.

## Environment, build, and tests

The documented toolchain pins:

- Foundry `1.7.1`
- `solc 0.8.28` for the glaux contracts (`solc 0.8.21` for the vendored software P-256 verifier)
- Python `3.12`

The source-only Solidity build runs offline with the installed toolchain. For the full build and tests, CI fetches `account-abstraction` at a pinned commit, verifies its Git tree, and installs the locked Python packages from PyPI. The subsequent Solidity builds and tests run offline.

Commands currently specified in the project documentation:

```sh
forge build --sizes
forge test --isolate
```

- `forge build --sizes` builds the contracts and reports creation and runtime bytecode sizes ([Specification §11.5](docs/spec/spec-part-04.md#115-gas)).
- `forge test --isolate` runs isolated Foundry tests under Foundry `1.7.1` with Osaka execution rules ([Specification §4.1](docs/spec/spec-part-01.md#41-measurement-method), [§11.5](docs/spec/spec-part-04.md#115-gas)).

Follow [BUILDING.md](BUILDING.md) for clean-checkout setup, builds, and tests, including the Python oracle and parity checks. The [CI workflow](.github/workflows/ci.yml) defines the automated setup and verification steps.

For changes affecting gas or bytecode size, use the [release measurement method](docs/comparison.md#measurement-method).

## Hard constraints

Every contribution must respect these project constraints:

- **Licences:** Contract source files in `src/` must be licensed under MIT and carry an MIT SPDX licence identifier ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements)). Default allowed dependency licences are MIT, Apache, BSD, and ISC. Do not introduce dependencies with incompatible licences. See [NOTICE](NOTICE) and [docs/licences.md](docs/licences.md) for the test-only exceptions.
- **Vendored dependencies and source isolation:** Contract sources import only other contract sources. `scripts/tools/check_licences.py` enforces that all `src/` imports resolve within `src/`. Keep vendored Solidity dependencies under `lib/`. CI checks out the repository with submodules disabled and fetches and verifies `account-abstraction` for tests after the source-only build.
- **Frozen compiler settings and reproducible bytecode:** Canonical contract compilation uses `solc 0.8.28`, the legacy compiler pipeline, EVM version `prague`, optimizer enabled with `10,000` runs, and `bytecode_hash = "none"` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). These settings enter every deterministic CREATE2 address. Deployed bytecode must be reproducible from source alone, and the CI code-hash lock fails the build if a component's code hash changes without an explicit lock update ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).
- **Runtime size limits:** Each core contract (`GlauxAccount`, `GlauxCold`, `GlauxChecks`) must remain within the EIP-170 runtime bytecode limit of 24,576 bytes without removing specified behaviour or changing compiler settings ([Specification §4.1](docs/spec/spec-part-01.md#41-measurement-method), [§11.5](docs/spec/spec-part-04.md#115-gas)).
- **Network independence and immutable core:** No constructor may read the chain ID, and no component may introduce an administrator function, owner, global switch, single-key recovery path, or on-chain spending limit ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§1.3](docs/spec/spec-part-01.md#13-non-goals), [§5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).
- **Terminology:** Public documentation uses plain technical English and the terms defined in [docs/glossary.md](docs/glossary.md).

## What a good change looks like

- Focuses on one well-scoped issue or specification requirement.
- Cites the relevant section of [docs/spec/](docs/spec/README.md) for any normative change and keeps code, specification, and independent parity vectors aligned.
- Includes both positive and negative tests; each negative test starts from a valid case and isolates one cause of failure ([Specification §11.3-bis](docs/spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)).
- Keeps `.github/workflows/ci.yml` passing and preserves reproducible bytecode and the code-hash lock.
- Updates the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) when user-facing behaviour changes.
