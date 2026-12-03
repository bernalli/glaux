# Vendored dependencies

The release checkout includes the vendored dependencies listed below, with the
changes documented under Local modification. It omits `lib/account-abstraction`.
CI fetches that dependency at the pinned commit and verifies its Git tree for
tests after the source-only build.

| Path | Upstream | Ref | Commit | Used for |
|---|---|---|---|---|
| `lib/forge-std` | https://github.com/foundry-rs/forge-std | `v1.16.2` | `bf647bd6046f2f7da30d0c2bf435e5c76a780c1b` | test framework and deployment-script tooling (`script/Deploy.s.sol`) |
| `lib/account-abstraction` | https://github.com/eth-infinitism/account-abstraction | `v0.7.0` | `7af70c8993a6f42973f520ae0752386a5032abe7` | Fetched and verified by CI for ERC-4337 EntryPoint and paymaster tests |
| `lib/p256-verifier` | https://github.com/daimo-eth/p256-verifier | `master` | `607d3ec8377a3f59d65eca60d87dee8485d2ebcc` | Compiled for tests and optional deployment as `P256SoftVerifier` |
| `lib/openzeppelin-contracts` | https://github.com/OpenZeppelin/openzeppelin-contracts | `v5.0.2` | `dbb6104ce834628e473d2173bbc9d47f81a9eec3` | Used only through `account-abstraction` in tests |

Every import under `src/` resolves within `src/`. CI enforces this boundary
with `scripts/tools/check_licences.py`. glaux declares its MIT-licensed
ERC-4337 packed wire format in `src/interfaces/PackedUserOperation.sol`.

## Why vendored instead of submodules

Vendoring keeps the committed dependencies available directly in the checkout.
The source-only Solidity build runs offline with the installed toolchain using
only `src/`. CI disables submodule checkout and prepares the pinned test
dependency before running the full Solidity build and tests offline.

## Verifying a vendored copy against upstream

```bash
git clone --depth 1 --branch <ref> <upstream> /tmp/verify
diff -r --exclude=.git /tmp/verify lib/<name>
```

For `lib/openzeppelin-contracts`, compare against tag `v5.0.2` and exclude the
upstream audit directory. The expected diff includes the README link change
documented below.

```bash
diff -r --exclude=.git --exclude=audits /tmp/verify lib/openzeppelin-contracts
```

## Local modification

The release copy of `lib/openzeppelin-contracts` deliberately omits the upstream
`audits/` directory. It contains seven documents:

- `2017-03.md`
- `2018-10.pdf`
- `2022-10-Checkpoints.pdf`
- `2022-10-ERC4626.pdf`
- `2023-05-v4.9.pdf`
- `2023-10-v5.0.pdf`
- `README.md`

No Solidity source or licence files in OpenZeppelin Contracts were altered or removed.
The release copy of the OpenZeppelin Contracts README links to the upstream audit directory.
The omitted audit reports are available in the [upstream audit directory](https://github.com/OpenZeppelin/openzeppelin-contracts/tree/dbb6104ce834628e473d2173bbc9d47f81a9eec3/audits).

### `lib/p256-verifier`

Four paths were removed from `lib/p256-verifier`:

- `lib/` — the dependency's own development dependencies
  (`openzeppelin-contracts`, `forge-std`, `erc4626-tests`, ~10 MB). Nothing under
  it is reachable from this project's imports: only
  `p256-verifier/P256Verifier.sol` and its local `./P256.sol` are compiled.
- `script/` — upstream deployment script (`Deploy.s.sol`, carrying an `UNLICENSED` SPDX identifier), unused by glaux builds and tests.
- `.gitmodules` and `.vscode/` — inert here: the submodules the first describes
  are gone with the directory above, and the second is editor configuration for
  a different project.

The Solidity sources this project compiles from the vendored copies are
unmodified.

## Licensing of vendored code

- CI fetches `lib/account-abstraction` for tests only. The checkout retains the
  upstream GPL-3.0 root licence and the original source licence identifiers,
  including LGPL-3.0-only. Tests use its EntryPoint and paymaster code.
- `src/interfaces/PackedUserOperation.sol` declares glaux's MIT-licensed
  nine-field ERC-4337 packed wire format.
- `lib/forge-std` is available under MIT or Apache-2.0 and is used by
  tests and deployment-script tooling, including `script/Deploy.s.sol`.
- `lib/p256-verifier` is MIT. Its Solidity sources are compiled with `solc 0.8.21`
  for tests and optional deployment as `P256SoftVerifier`.
- `lib/openzeppelin-contracts` is MIT and is used only through
  `account-abstraction` in tests.
